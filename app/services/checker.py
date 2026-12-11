"""URL evaluation pipeline: allow/block list overrides, TTL cache, ML scoring, optional sandbox fetch."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

import numpy as np
from sqlalchemy.orm import Session

from app.api.security import validate_url_input
from app.db.models import ListEntry, ModelVersion, UrlRecord, Verdict, utc_now
from app.ml.explain import compute_feature_contributions, generate_plain_english_reasons
from app.ml.features import (
    FEATURE_NAMES,
    ParsedUrl,
    extract_url_feature_details,
    features_to_vector,
    normalize_url,
    parse_url_parts,
)
from app.services.cache import CachedVerdict, VerdictCache
from app.services.sandbox_fetch import inspect_page_in_sandbox


@dataclass
class EvaluationOutput:
    """Structured result returned by evaluate_and_record_url."""

    verdict_row: Verdict
    normalized_url: str
    domain: str
    reasons: list[str]
    top_contributions: list[dict[str, Any]]
    model_version: str | None
    cached: bool
    sandbox_status: str = "skipped"


def _matches_entry(parts: ParsedUrl, entry: ListEntry) -> bool:
    """Check whether an active allow/block rule matches the parsed URL."""
    pattern = entry.pattern.strip().lower()
    if not pattern:
        return False
    if entry.match_type == "exact_url":
        return parts.normalized_url == normalize_url(pattern)
    return (
        parts.hostname == pattern
        or parts.domain == pattern
        or parts.hostname.endswith(f".{pattern}")
    )


def find_list_override(db: Session, parts: ParsedUrl) -> ListEntry | None:
    """Return matching allowlist entry first, then matching blocklist entry, or None."""
    active_entries = db.query(ListEntry).filter(ListEntry.is_active.is_(True)).all()
    allow_matches = [e for e in active_entries if e.list_type == "allow" and _matches_entry(parts, e)]
    if allow_matches:
        return allow_matches[0]
    block_matches = [e for e in active_entries if e.list_type == "block" and _matches_entry(parts, e)]
    if block_matches:
        return block_matches[0]
    return None


def _upsert_url_record(db: Session, parts: ParsedUrl, source: str = "api") -> UrlRecord:
    row = db.query(UrlRecord).filter(UrlRecord.normalized_url == parts.normalized_url).first()
    if row is None:
        row = UrlRecord(
            normalized_url=parts.normalized_url,
            hostname=parts.hostname,
            domain=parts.domain,
            tld=parts.tld,
            source=source,
        )
        db.add(row)
        db.flush()
    else:
        row.last_seen_at = utc_now()
    return row


def _score_to_verdict(score: float, artifact: dict[str, Any]) -> str:
    if score >= artifact.get("threshold_phishing", 0.50):
        return "phishing"
    if score >= artifact.get("threshold_suspicious", 0.30):
        return "suspicious"
    return "safe"


def evaluate_and_record_url(
    db: Session,
    raw_url: str,
    requested_by: str,
    artifact: dict[str, Any],
    cache: VerdictCache,
    source: str = "api",
    fetch_page: bool = False,
) -> EvaluationOutput:
    """Evaluate a URL with validation -> overrides -> cache -> ML + optional sandbox fetch."""
    t0 = time.perf_counter()
    validated_url = validate_url_input(raw_url)
    parts = parse_url_parts(validated_url)
    if not parts.hostname:
        raise ValueError("Invalid URL: missing hostname.")

    url_row = _upsert_url_record(db, parts, source=source)
    version_tag = artifact.get("version_tag") or "unknown"

    # 1. Allow/block list overrides (allow list always takes precedence)
    override = find_list_override(db, parts)
    if override is not None:
        is_allow = override.list_type == "allow"
        verdict_label = "safe" if is_allow else "phishing"
        score = 0.0 if is_allow else 1.0
        decision_source = "allowlist" if is_allow else "blocklist"
        if is_allow:
            reasons = [
                f"Allowed by administrator rule for '{override.pattern}': {override.reason}.",
                "Allow-listed domains are never blocked by automated phishing checks.",
            ]
        else:
            reasons = [
                f"Blocked by administrator rule for '{override.pattern}': {override.reason}.",
                f"Access to '{parts.hostname}' is restricted by organization security policy.",
            ]

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        verdict_row = Verdict(
            url_id=url_row.id,
            raw_url=validated_url,
            verdict=verdict_label,
            score=score,
            decision_source=decision_source,
            reasons_json=json.dumps(reasons),
            features_json=json.dumps({}),
            model_version_id=None,
            requested_by=requested_by,
            latency_ms=latency_ms,
        )
        db.add(verdict_row)
        db.commit()
        db.refresh(verdict_row)
        return EvaluationOutput(
            verdict_row=verdict_row,
            normalized_url=parts.normalized_url,
            domain=parts.domain,
            reasons=reasons,
            top_contributions=[],
            model_version=None,
            cached=False,
            sandbox_status="skipped",
        )

    # 2. Check TTL cache when sandbox fetch is not explicitly requested
    if not fetch_page:
        cached_entry = cache.get(version_tag, parts.normalized_url)
        if cached_entry is not None:
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            verdict_row = Verdict(
                url_id=url_row.id,
                raw_url=validated_url,
                verdict=cached_entry.verdict,
                score=cached_entry.score,
                decision_source="cache",
                reasons_json=json.dumps(cached_entry.reasons),
                features_json=json.dumps(cached_entry.features),
                model_version_id=cached_entry.model_version_id,
                requested_by=requested_by,
                latency_ms=latency_ms,
            )
            db.add(verdict_row)
            db.commit()
            db.refresh(verdict_row)
            return EvaluationOutput(
                verdict_row=verdict_row,
                normalized_url=parts.normalized_url,
                domain=parts.domain,
                reasons=cached_entry.reasons,
                top_contributions=cached_entry.contributions,
                model_version=cached_entry.model_version_tag,
                cached=True,
                sandbox_status="skipped",
            )

    # 3. Extract features, run ML model, and compute per-feature contributions
    details = extract_url_feature_details(parts.normalized_url)
    feature_names = artifact.get("feature_names") or FEATURE_NAMES
    vec = np.asarray([features_to_vector(details.features)], dtype=np.float32)
    score = float(artifact["model"].predict_proba(vec)[0, 1])

    sandbox_status = "skipped"
    sandbox_reasons: list[str] = []
    if fetch_page:
        sb = inspect_page_in_sandbox(parts.normalized_url)
        sandbox_status = sb.status
        if sb.risk_boost > 0:
            score = min(1.0, score + sb.risk_boost)
        sandbox_reasons = sb.reasons

    verdict_label = _score_to_verdict(score, artifact)

    benign_baseline = artifact.get("benign_baseline") or [0.0] * len(feature_names)
    contribs = compute_feature_contributions(
        model=artifact["model"],
        features=details.features,
        benign_baseline=benign_baseline,
        feature_names=feature_names,
    )
    reasons = generate_plain_english_reasons(verdict_label, details, contribs)
    for sb_reason in sandbox_reasons:
        if sb_reason not in reasons:
            reasons.insert(0, sb_reason)

    top_contributions = [
        {"feature": c.feature, "value": c.value, "contribution": c.contribution}
        for c in contribs[:5]
    ]

    mv = db.query(ModelVersion).filter(ModelVersion.version_tag == version_tag).first()
    mv_id = mv.id if mv else None
    rounded_score = round(score, 4)

    if not fetch_page:
        cache.set(
            version_tag,
            parts.normalized_url,
            CachedVerdict(
                verdict=verdict_label,
                score=rounded_score,
                reasons=reasons,
                features=details.features,
                contributions=top_contributions,
                model_version_tag=version_tag,
                model_version_id=mv_id,
                expires_at=time.monotonic() + cache.ttl_seconds,
            ),
        )

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    verdict_row = Verdict(
        url_id=url_row.id,
        raw_url=validated_url,
        verdict=verdict_label,
        score=rounded_score,
        decision_source="model",
        reasons_json=json.dumps(reasons),
        features_json=json.dumps(details.features),
        model_version_id=mv_id,
        requested_by=requested_by,
        latency_ms=latency_ms,
    )
    db.add(verdict_row)
    db.commit()
    db.refresh(verdict_row)

    return EvaluationOutput(
        verdict_row=verdict_row,
        normalized_url=parts.normalized_url,
        domain=parts.domain,
        reasons=reasons,
        top_contributions=top_contributions,
        model_version=version_tag,
        cached=False,
        sandbox_status=sandbox_status,
    )
