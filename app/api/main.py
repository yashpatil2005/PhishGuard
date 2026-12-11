"""PhishGuard FastAPI application: secured API router + Admin Console router."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from sqlalchemy import desc, func, or_, text
from sqlalchemy.orm import Session, joinedload

from app import __version__
from app.api.admin import router as admin_router
from app.api.schemas import (
    CheckUrlRequest,
    CheckUrlResponse,
    FeatureContributionItem,
    HealthResponse,
    ListEntryCreate,
    ListEntryResponse,
    ModelVersionResponse,
    ReportCreate,
    ReportResolveRequest,
    ReportResponse,
    TopFlaggedDomainItem,
    VerdictHistoryItem,
)
from app.api.security import rate_limit_dep, require_api_key_dep, validate_url_input
from app.db.models import ListEntry, ModelVersion, Report, UrlRecord, Verdict, utc_now
from app.db.session import SessionLocal, get_db, init_db
from app.ml.features import normalize_url, parse_url_parts
from app.services.checker import evaluate_and_record_url
from app.services.model_registry import (
    VERDICT_CACHE,
    activate_model_version,
    get_cached_artifact,
    load_model_artifact,
)

# Backwards-compatible alias used in tests
_VERDICT_CACHE = VERDICT_CACHE


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with SessionLocal() as db:
        load_model_artifact(db=db)
    yield


app = FastAPI(
    title="PhishGuard API",
    version=__version__,
    description="Explainable phishing link checker service with browser extension and admin console.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

api_v1 = APIRouter(
    prefix="/api/v1",
    tags=["phishguard-v1"],
    dependencies=[Depends(require_api_key_dep), Depends(rate_limit_dep)],
)


@app.get("/", include_in_schema=False)
def root_redirect() -> RedirectResponse:
    """Redirect root URL to the Admin Console."""
    return RedirectResponse(url="/admin", status_code=302)


@app.get("/health", response_model=HealthResponse)
def health(db: Session = Depends(get_db)) -> HealthResponse:
    """Public readiness endpoint returning service, DB, model, and cache status."""
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_status = "error"

    artifact = get_cached_artifact(db=db)
    return HealthResponse(
        status="ok" if db_status == "ok" and artifact is not None else "degraded",
        model_loaded=artifact is not None,
        model_version=artifact.get("version_tag") if artifact else None,
        database=db_status,
        cache=VERDICT_CACHE.stats(),
    )


@api_v1.post("/check", response_model=CheckUrlResponse)
def check_url(payload: CheckUrlRequest, db: Session = Depends(get_db)) -> CheckUrlResponse:
    """Check a URL against allow/block lists, TTL cache, ML classifier, and optional sandbox fetch."""
    artifact = get_cached_artifact(db=db)
    if artifact is None:
        raise HTTPException(status_code=503, detail="No trained model artifact is loaded.")

    try:
        result = evaluate_and_record_url(
            db=db,
            raw_url=payload.url,
            requested_by=payload.requested_by,
            artifact=artifact,
            cache=VERDICT_CACHE,
            source="api",
            fetch_page=payload.fetch_page,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return CheckUrlResponse(
        verdict_id=result.verdict_row.id,
        url=payload.url,
        normalized_url=result.normalized_url,
        domain=result.domain,
        verdict=result.verdict_row.verdict,
        score=result.verdict_row.score,
        decision_source=result.verdict_row.decision_source,
        cached=result.cached,
        sandbox_status=result.sandbox_status,
        reasons=result.reasons,
        top_contributions=[FeatureContributionItem(**c) for c in result.top_contributions],
        model_version=result.model_version,
        latency_ms=result.verdict_row.latency_ms,
        checked_at=result.verdict_row.created_at,
    )


@api_v1.get("/verdicts", response_model=list[VerdictHistoryItem])
def list_verdicts(
    verdict: str | None = Query(default=None, pattern="^(safe|suspicious|phishing)$"),
    search: str | None = Query(default=None, max_length=200),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> list[VerdictHistoryItem]:
    """Return persisted verdict history with timestamps, users, and plain-English reasons."""
    query = (
        db.query(Verdict)
        .join(UrlRecord, Verdict.url_id == UrlRecord.id)
        .options(joinedload(Verdict.url_record), joinedload(Verdict.model_version))
    )
    if verdict:
        query = query.filter(Verdict.verdict == verdict)
    if search:
        like = f"%{search.strip()}%"
        query = query.filter(
            or_(
                Verdict.raw_url.ilike(like),
                UrlRecord.domain.ilike(like),
                Verdict.requested_by.ilike(like),
            )
        )
    rows = query.order_by(Verdict.created_at.desc(), Verdict.id.desc()).offset(offset).limit(limit).all()
    return [
        VerdictHistoryItem(
            id=r.id,
            raw_url=r.raw_url,
            normalized_url=r.url_record.normalized_url,
            domain=r.url_record.domain,
            verdict=r.verdict,
            score=r.score,
            decision_source=r.decision_source,
            reasons=json.loads(r.reasons_json or "[]"),
            model_version=r.model_version.version_tag if r.model_version else None,
            requested_by=r.requested_by,
            latency_ms=r.latency_ms,
            created_at=r.created_at,
        )
        for r in rows
    ]


@api_v1.get("/analytics/top-domains", response_model=list[TopFlaggedDomainItem])
def top_flagged_domains(
    limit: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_db),
) -> list[TopFlaggedDomainItem]:
    """Aggregate the most frequently flagged (phishing or suspicious) domains."""
    rows = (
        db.query(
            UrlRecord.domain,
            func.count(Verdict.id).label("flagged_count"),
            func.max(Verdict.score).label("max_score"),
            func.max(Verdict.created_at).label("last_seen_at"),
        )
        .join(Verdict, Verdict.url_id == UrlRecord.id)
        .filter(Verdict.verdict.in_(["phishing", "suspicious"]))
        .group_by(UrlRecord.domain)
        .order_by(desc("flagged_count"), desc("max_score"))
        .limit(limit)
        .all()
    )
    return [
        TopFlaggedDomainItem(
            domain=row.domain,
            flagged_count=int(row.flagged_count),
            max_score=round(float(row.max_score), 4),
            last_seen_at=row.last_seen_at,
        )
        for row in rows
    ]


@api_v1.get("/lists", response_model=list[ListEntryResponse])
def get_list_entries(
    list_type: str | None = Query(default=None, pattern="^(allow|block)$"),
    db: Session = Depends(get_db),
) -> list[ListEntryResponse]:
    """List active allow and block list entries."""
    query = db.query(ListEntry).filter(ListEntry.is_active.is_(True))
    if list_type:
        query = query.filter(ListEntry.list_type == list_type)
    rows = query.order_by(ListEntry.created_at.desc()).all()
    return [
        ListEntryResponse(
            id=r.id,
            list_type=r.list_type,
            match_type=r.match_type,
            pattern=r.pattern,
            reason=r.reason,
            added_by=r.added_by,
            is_active=r.is_active,
            created_at=r.created_at,
        )
        for r in rows
    ]


@api_v1.post("/lists", response_model=ListEntryResponse, status_code=201)
def create_list_entry(payload: ListEntryCreate, db: Session = Depends(get_db)) -> ListEntryResponse:
    """Add or reactivate an allow or block list rule and invalidate the verdict cache."""
    cleaned = payload.pattern.strip()
    if not cleaned or cleaned in {"*", ".", "*.*"} or any(ch.isspace() for ch in cleaned):
        raise HTTPException(status_code=422, detail="Invalid list pattern.")

    norm_pattern = (
        normalize_url(cleaned)
        if payload.match_type == "exact_url"
        else cleaned.lower().lstrip(".")
    )

    existing = (
        db.query(ListEntry)
        .filter(
            ListEntry.list_type == payload.list_type,
            ListEntry.match_type == payload.match_type,
            ListEntry.pattern == norm_pattern,
        )
        .first()
    )
    if existing:
        existing.is_active = True
        existing.reason = payload.reason
        existing.added_by = payload.added_by
        entry = existing
    else:
        entry = ListEntry(
            list_type=payload.list_type,
            match_type=payload.match_type,
            pattern=norm_pattern,
            reason=payload.reason,
            added_by=payload.added_by,
            is_active=True,
        )
        db.add(entry)

    db.commit()
    db.refresh(entry)
    VERDICT_CACHE.invalidate_all()

    return ListEntryResponse(
        id=entry.id,
        list_type=entry.list_type,
        match_type=entry.match_type,
        pattern=entry.pattern,
        reason=entry.reason,
        added_by=entry.added_by,
        is_active=entry.is_active,
        created_at=entry.created_at,
    )


@api_v1.delete("/lists/{entry_id}")
def delete_list_entry(entry_id: int, db: Session = Depends(get_db)) -> dict[str, str]:
    """Deactivate an allow or block list rule and invalidate the verdict cache."""
    entry = db.query(ListEntry).filter(ListEntry.id == entry_id).first()
    if entry is None:
        raise HTTPException(status_code=404, detail="List entry not found.")
    entry.is_active = False
    db.commit()
    VERDICT_CACHE.invalidate_all()
    return {"status": "deleted", "id": str(entry_id)}


@api_v1.post("/reports", response_model=ReportResponse, status_code=201)
def create_report(payload: ReportCreate, db: Session = Depends(get_db)) -> ReportResponse:
    """Create a staff false-positive or false-negative report."""
    try:
        validated = validate_url_input(payload.url)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    parts = parse_url_parts(validated)
    if not parts.hostname:
        raise HTTPException(status_code=422, detail="Invalid URL: missing hostname.")

    verdict_id = payload.verdict_id
    if verdict_id is not None and db.query(Verdict).filter(Verdict.id == verdict_id).first() is None:
        verdict_id = None

    report = Report(
        verdict_id=verdict_id,
        url=parts.normalized_url,
        domain=parts.domain or parts.hostname,
        reported_by=payload.reported_by,
        report_type=payload.report_type,
        comment=payload.comment,
        status="open",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    return ReportResponse(
        id=report.id,
        verdict_id=report.verdict_id,
        url=report.url,
        domain=report.domain,
        reported_by=report.reported_by,
        report_type=report.report_type,
        comment=report.comment,
        status=report.status,
        resolved_by=report.resolved_by,
        resolution_note=report.resolution_note,
        created_at=report.created_at,
        resolved_at=report.resolved_at,
    )


@api_v1.get("/reports", response_model=list[ReportResponse])
def list_reports(
    status: str | None = Query(default=None, pattern="^(open|approved_allow|confirmed_phishing|dismissed)$"),
    db: Session = Depends(get_db),
) -> list[ReportResponse]:
    """List staff false-positive and false-negative reports."""
    query = db.query(Report)
    if status:
        query = query.filter(Report.status == status)
    rows = query.order_by(Report.created_at.desc(), Report.id.desc()).all()
    return [
        ReportResponse(
            id=r.id,
            verdict_id=r.verdict_id,
            url=r.url,
            domain=r.domain,
            reported_by=r.reported_by,
            report_type=r.report_type,
            comment=r.comment,
            status=r.status,
            resolved_by=r.resolved_by,
            resolution_note=r.resolution_note,
            created_at=r.created_at,
            resolved_at=r.resolved_at,
        )
        for r in rows
    ]


@api_v1.post("/reports/{report_id}/resolve", response_model=ReportResponse)
def resolve_report(
    report_id: int,
    payload: ReportResolveRequest,
    db: Session = Depends(get_db),
) -> ReportResponse:
    """Resolve a staff report and optionally add the domain to the allow or block list."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")

    if payload.action == "approve_allow":
        report.status = "approved_allow"
        _upsert_list_rule(
            db=db,
            list_type="allow",
            pattern=report.domain,
            reason=payload.resolution_note or f"Approved from staff report #{report.id}",
            added_by=payload.resolved_by,
        )
    elif payload.action == "confirm_phishing":
        report.status = "confirmed_phishing"
        _upsert_list_rule(
            db=db,
            list_type="block",
            pattern=report.domain,
            reason=payload.resolution_note or f"Confirmed phishing from report #{report.id}",
            added_by=payload.resolved_by,
        )
    else:
        report.status = "dismissed"

    report.resolved_by = payload.resolved_by
    report.resolution_note = payload.resolution_note
    report.resolved_at = utc_now()
    db.commit()
    db.refresh(report)
    VERDICT_CACHE.invalidate_all()

    return ReportResponse(
        id=report.id,
        verdict_id=report.verdict_id,
        url=report.url,
        domain=report.domain,
        reported_by=report.reported_by,
        report_type=report.report_type,
        comment=report.comment,
        status=report.status,
        resolved_by=report.resolved_by,
        resolution_note=report.resolution_note,
        created_at=report.created_at,
        resolved_at=report.resolved_at,
    )


def _upsert_list_rule(db: Session, list_type: str, pattern: str, reason: str, added_by: str) -> None:
    norm = pattern.strip().lower().lstrip(".")
    existing = (
        db.query(ListEntry)
        .filter(
            ListEntry.list_type == list_type,
            ListEntry.match_type == "domain",
            ListEntry.pattern == norm,
        )
        .first()
    )
    if existing:
        existing.is_active = True
        existing.reason = reason
        existing.added_by = added_by
    else:
        db.add(
            ListEntry(
                list_type=list_type,
                match_type="domain",
                pattern=norm,
                reason=reason,
                added_by=added_by,
                is_active=True,
            )
        )


@api_v1.get("/models", response_model=list[ModelVersionResponse])
def list_models(db: Session = Depends(get_db)) -> list[ModelVersionResponse]:
    """List registered ML model versions and their evaluation metrics."""
    rows = db.query(ModelVersion).order_by(ModelVersion.trained_at.desc(), ModelVersion.id.desc()).all()
    return [
        ModelVersionResponse(
            id=r.id,
            version_tag=r.version_tag,
            algorithm=r.algorithm,
            dataset_summary=json.loads(r.dataset_summary_json or "{}"),
            metrics=json.loads(r.metrics_json or "{}"),
            feature_names=json.loads(r.feature_names_json or "[]"),
            artifact_path=r.artifact_path,
            is_active=r.is_active,
            trained_at=r.trained_at,
            notes=r.notes,
        )
        for r in rows
    ]


@api_v1.post("/models/{version_tag}/activate", response_model=ModelVersionResponse)
def activate_model(version_tag: str, db: Session = Depends(get_db)) -> ModelVersionResponse:
    """Switch the active ML model version used by the checking API."""
    try:
        mv = activate_model_version(db=db, version_tag=version_tag)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return ModelVersionResponse(
        id=mv.id,
        version_tag=mv.version_tag,
        algorithm=mv.algorithm,
        dataset_summary=json.loads(mv.dataset_summary_json or "{}"),
        metrics=json.loads(mv.metrics_json or "{}"),
        feature_names=json.loads(mv.feature_names_json or "[]"),
        artifact_path=mv.artifact_path,
        is_active=mv.is_active,
        trained_at=mv.trained_at,
        notes=mv.notes,
    )


app.include_router(api_v1)
app.include_router(admin_router)
