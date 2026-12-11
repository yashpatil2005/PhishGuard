"""Server-rendered Admin Console routes for PhishGuard."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import desc, func, or_
from sqlalchemy.orm import Session, joinedload

from app.api.security import optional_admin_auth_dep
from app.db.models import ListEntry, ModelVersion, Report, UrlRecord, Verdict, utc_now
from app.db.session import get_db
from app.ml.features import normalize_url
from app.services.checker import evaluate_and_record_url
from app.services.model_registry import VERDICT_CACHE, activate_model_version, get_cached_artifact

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(
    prefix="/admin",
    tags=["admin-console"],
    include_in_schema=False,
    dependencies=[Depends(optional_admin_auth_dep)],
)


def _open_reports_count(db: Session) -> int:
    return int(db.query(func.count(Report.id)).filter(Report.status == "open").scalar() or 0)


@router.get("", response_class=HTMLResponse)
def admin_dashboard(
    request: Request,
    verdict: str | None = Query(default=None),
    search: str | None = Query(default=None),
    msg: str | None = Query(default=None),
    err: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Render Admin Console overview: KPIs, top flagged domains, and verdict history."""
    total_checks = int(db.query(func.count(Verdict.id)).scalar() or 0)
    flagged_checks = int(
        db.query(func.count(Verdict.id)).filter(Verdict.verdict.in_(["phishing", "suspicious"])).scalar() or 0
    )
    active_rules = int(db.query(func.count(ListEntry.id)).filter(ListEntry.is_active.is_(True)).scalar() or 0)
    open_reports = _open_reports_count(db)
    artifact = get_cached_artifact(db=db)

    top_domains_raw = (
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
        .limit(8)
        .all()
    )
    max_domain_hits = max((int(r.flagged_count) for r in top_domains_raw), default=1)
    top_domains = [
        {
            "domain": r.domain,
            "flagged_count": int(r.flagged_count),
            "max_score": round(float(r.max_score), 3),
            "pct": max(10, int((int(r.flagged_count) / max_domain_hits) * 100)),
            "last_seen_at": r.last_seen_at,
        }
        for r in top_domains_raw
    ]

    v_query = (
        db.query(Verdict)
        .join(UrlRecord, Verdict.url_id == UrlRecord.id)
        .options(joinedload(Verdict.url_record), joinedload(Verdict.model_version))
    )
    if verdict in {"safe", "suspicious", "phishing"}:
        v_query = v_query.filter(Verdict.verdict == verdict)
    if search:
        like = f"%{search.strip()}%"
        v_query = v_query.filter(
            or_(
                Verdict.raw_url.ilike(like),
                UrlRecord.domain.ilike(like),
                Verdict.requested_by.ilike(like),
            )
        )
    verdict_rows = v_query.order_by(Verdict.created_at.desc(), Verdict.id.desc()).limit(100).all()
    verdicts = [
        {
            "id": r.id,
            "raw_url": r.raw_url,
            "domain": r.url_record.domain,
            "verdict": r.verdict,
            "score": r.score,
            "decision_source": r.decision_source,
            "reasons": json.loads(r.reasons_json or "[]"),
            "requested_by": r.requested_by,
            "latency_ms": r.latency_ms,
            "created_at": r.created_at,
        }
        for r in verdict_rows
    ]

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "active_tab": "overview",
            "open_reports": open_reports,
            "total_checks": total_checks,
            "flagged_checks": flagged_checks,
            "active_rules": active_rules,
            "active_model": artifact.get("version_tag") if artifact else "Not loaded",
            "cache_stats": VERDICT_CACHE.stats(),
            "top_domains": top_domains,
            "verdicts": verdicts,
            "filter_verdict": verdict or "",
            "search": search or "",
            "msg": msg,
            "err": err,
        },
    )


@router.post("/check", response_class=RedirectResponse)
def admin_quick_check(
    url: str = Form(...),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Allow an admin to test a URL directly from the Admin Console."""
    artifact = get_cached_artifact(db=db)
    if artifact is None:
        return RedirectResponse(url="/admin?err=No+trained+model+loaded", status_code=303)
    try:
        res = evaluate_and_record_url(
            db=db,
            raw_url=url,
            requested_by="admin-console",
            artifact=artifact,
            cache=VERDICT_CACHE,
            source="admin",
        )
        summary = f"Checked+{res.domain}:+{res.verdict.upper()}+(score+{res.verdict_row.score:.2f})"
        return RedirectResponse(url=f"/admin?msg={summary}", status_code=303)
    except ValueError as exc:
        return RedirectResponse(url=f"/admin?err={str(exc).replace(' ', '+')}", status_code=303)


@router.get("/lists", response_class=HTMLResponse)
def admin_lists(
    request: Request,
    msg: str | None = Query(default=None),
    err: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Render allow and block list management page."""
    entries = (
        db.query(ListEntry)
        .filter(ListEntry.is_active.is_(True))
        .order_by(ListEntry.created_at.desc(), ListEntry.id.desc())
        .all()
    )
    allow_entries = [e for e in entries if e.list_type == "allow"]
    block_entries = [e for e in entries if e.list_type == "block"]

    return templates.TemplateResponse(
        request,
        "lists.html",
        {
            "active_tab": "lists",
            "open_reports": _open_reports_count(db),
            "allow_entries": allow_entries,
            "block_entries": block_entries,
            "msg": msg,
            "err": err,
        },
    )


@router.post("/lists/add", response_class=RedirectResponse)
def admin_add_list_entry(
    list_type: str = Form(...),
    match_type: str = Form("domain"),
    pattern: str = Form(...),
    reason: str = Form("Managed by IT administrator"),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Create or reactivate an allow/block list rule from the Admin Console."""
    if list_type not in {"allow", "block"} or match_type not in {"domain", "exact_url"}:
        return RedirectResponse(url="/admin/lists?err=Invalid+rule+type", status_code=303)

    cleaned = pattern.strip()
    if len(cleaned) < 3:
        return RedirectResponse(url="/admin/lists?err=Pattern+must+be+at+least+3+characters", status_code=303)

    norm_pattern = normalize_url(cleaned) if match_type == "exact_url" else cleaned.lower().lstrip(".")
    existing = (
        db.query(ListEntry)
        .filter(
            ListEntry.list_type == list_type,
            ListEntry.match_type == match_type,
            ListEntry.pattern == norm_pattern,
        )
        .first()
    )
    if existing:
        existing.is_active = True
        existing.reason = reason.strip() or "Managed by IT administrator"
        existing.added_by = "admin-console"
    else:
        db.add(
            ListEntry(
                list_type=list_type,
                match_type=match_type,
                pattern=norm_pattern,
                reason=reason.strip() or "Managed by IT administrator",
                added_by="admin-console",
                is_active=True,
            )
        )
    db.commit()
    VERDICT_CACHE.invalidate_all()
    return RedirectResponse(url=f"/admin/lists?msg=Added+{list_type}+rule+for+{norm_pattern}", status_code=303)


@router.post("/lists/{entry_id}/delete", response_class=RedirectResponse)
def admin_delete_list_entry(entry_id: int, db: Session = Depends(get_db)) -> RedirectResponse:
    """Deactivate a list entry from the Admin Console."""
    entry = db.query(ListEntry).filter(ListEntry.id == entry_id).first()
    if entry is None:
        return RedirectResponse(url="/admin/lists?err=Rule+not+found", status_code=303)
    entry.is_active = False
    db.commit()
    VERDICT_CACHE.invalidate_all()
    return RedirectResponse(url=f"/admin/lists?msg=Removed+rule+for+{entry.pattern}", status_code=303)


@router.get("/reports", response_class=HTMLResponse)
def admin_reports(
    request: Request,
    status: str = Query(default="all"),
    msg: str | None = Query(default=None),
    err: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Render staff false-positive and false-negative reports triage page."""
    query = db.query(Report).options(joinedload(Report.verdict_record))
    if status == "open":
        query = query.filter(Report.status == "open")
    elif status == "resolved":
        query = query.filter(Report.status != "open")

    reports_rows = query.order_by(Report.created_at.desc(), Report.id.desc()).all()
    reports = [
        {
            "id": r.id,
            "url": r.url,
            "domain": r.domain,
            "reported_by": r.reported_by,
            "report_type": r.report_type,
            "comment": r.comment,
            "status": r.status,
            "resolved_by": r.resolved_by,
            "resolution_note": r.resolution_note,
            "created_at": r.created_at,
            "resolved_at": r.resolved_at,
            "verdict_reasons": json.loads(r.verdict_record.reasons_json or "[]") if r.verdict_record else [],
            "verdict_score": r.verdict_record.score if r.verdict_record else None,
        }
        for r in reports_rows
    ]

    return templates.TemplateResponse(
        request,
        "reports.html",
        {
            "active_tab": "reports",
            "open_reports": _open_reports_count(db),
            "reports": reports,
            "filter_status": status,
            "msg": msg,
            "err": err,
        },
    )


@router.post("/reports/{report_id}/resolve", response_class=RedirectResponse)
def admin_resolve_report(
    report_id: int,
    action: str = Form(...),
    resolution_note: str = Form(""),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Resolve a staff report and apply allow/block override when appropriate."""
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None:
        return RedirectResponse(url="/admin/reports?err=Report+not+found", status_code=303)

    note = resolution_note.strip()
    if action == "approve_allow":
        report.status = "approved_allow"
        _admin_upsert_list(db, "allow", report.domain, note or f"Approved from staff report #{report.id}")
    elif action == "confirm_phishing":
        report.status = "confirmed_phishing"
        _admin_upsert_list(db, "block", report.domain, note or f"Confirmed phishing from report #{report.id}")
    elif action == "dismiss":
        report.status = "dismissed"
    else:
        return RedirectResponse(url="/admin/reports?err=Unknown+action", status_code=303)

    report.resolved_by = "admin-console"
    report.resolution_note = note or None
    report.resolved_at = utc_now()
    db.commit()
    VERDICT_CACHE.invalidate_all()
    return RedirectResponse(url=f"/admin/reports?msg=Report+%23{report.id}+updated+({report.status})", status_code=303)


def _admin_upsert_list(db: Session, list_type: str, domain: str, reason: str) -> None:
    norm = domain.strip().lower().lstrip(".")
    existing = (
        db.query(ListEntry)
        .filter(ListEntry.list_type == list_type, ListEntry.match_type == "domain", ListEntry.pattern == norm)
        .first()
    )
    if existing:
        existing.is_active = True
        existing.reason = reason
        existing.added_by = "admin-console"
    else:
        db.add(
            ListEntry(
                list_type=list_type,
                match_type="domain",
                pattern=norm,
                reason=reason,
                added_by="admin-console",
                is_active=True,
            )
        )


@router.get("/models", response_class=HTMLResponse)
def admin_models(
    request: Request,
    msg: str | None = Query(default=None),
    err: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Render model versions, confusion matrix, evaluation metrics, and feature importances."""
    rows = db.query(ModelVersion).order_by(ModelVersion.trained_at.desc(), ModelVersion.id.desc()).all()
    models = [
        {
            "id": r.id,
            "version_tag": r.version_tag,
            "algorithm": r.algorithm,
            "dataset_summary": json.loads(r.dataset_summary_json or "{}"),
            "metrics": json.loads(r.metrics_json or "{}"),
            "feature_count": len(json.loads(r.feature_names_json or "[]")),
            "artifact_path": r.artifact_path,
            "is_active": r.is_active,
            "trained_at": r.trained_at,
            "notes": r.notes,
        }
        for r in rows
    ]
    active_model = next((m for m in models if m["is_active"]), models[0] if models else None)

    return templates.TemplateResponse(
        request,
        "models.html",
        {
            "active_tab": "models",
            "open_reports": _open_reports_count(db),
            "models": models,
            "active_model": active_model,
            "msg": msg,
            "err": err,
        },
    )


@router.post("/models/{version_tag}/activate", response_class=RedirectResponse)
def admin_activate_model(version_tag: str, db: Session = Depends(get_db)) -> RedirectResponse:
    """Activate a registered model version from the Admin Console."""
    try:
        activate_model_version(db=db, version_tag=version_tag)
        return RedirectResponse(url=f"/admin/models?msg=Activated+model+{version_tag}", status_code=303)
    except Exception as exc:
        return RedirectResponse(url=f"/admin/models?err={str(exc).replace(' ', '+')}", status_code=303)
