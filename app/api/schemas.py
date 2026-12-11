"""Pydantic request and response schemas for the PhishGuard API."""

from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field


class FeatureContributionItem(BaseModel):
    """Top feature contribution explaining a model decision."""

    feature: str
    value: float
    contribution: float


class CheckUrlRequest(BaseModel):
    """Payload to check a URL for phishing risk."""

    url: str = Field(..., min_length=4, max_length=2048, examples=["http://paypa1-secure-login.xyz/verify"])
    requested_by: str = Field(default="staff-browser", min_length=1, max_length=128)
    fetch_page: bool = Field(
        default=False,
        description="Optionally inspect page DOM in an isolated sandboxed headless browser.",
    )


class CheckUrlResponse(BaseModel):
    """Verdict returned for a checked URL."""

    verdict_id: int
    url: str
    normalized_url: str
    domain: str
    verdict: str  # safe | suspicious | phishing
    score: float
    decision_source: str  # allowlist | blocklist | model | cache
    cached: bool = False
    sandbox_status: str = "skipped"
    reasons: list[str]
    top_contributions: list[FeatureContributionItem] = Field(default_factory=list)
    model_version: str | None
    latency_ms: float
    checked_at: datetime


class VerdictHistoryItem(BaseModel):
    """Persisted verdict entry shown in the Admin Console and API."""

    id: int
    raw_url: str
    normalized_url: str
    domain: str
    verdict: str
    score: float
    decision_source: str
    reasons: list[str]
    model_version: str | None
    requested_by: str
    latency_ms: float
    created_at: datetime


class TopFlaggedDomainItem(BaseModel):
    """Aggregated top flagged domain summary."""

    domain: str
    flagged_count: int
    max_score: float
    last_seen_at: datetime


class ListEntryCreate(BaseModel):
    """Create an allow or block list rule."""

    list_type: Literal["allow", "block"]
    match_type: Literal["domain", "exact_url"] = "domain"
    pattern: str = Field(..., min_length=2, max_length=2048)
    reason: str = Field(default="Managed by IT administrator", min_length=2, max_length=512)
    added_by: str = Field(default="admin", min_length=1, max_length=128)


class ListEntryResponse(BaseModel):
    """Allow or block list rule representation."""

    id: int
    list_type: str
    match_type: str
    pattern: str
    reason: str
    added_by: str
    is_active: bool
    created_at: datetime


class ReportCreate(BaseModel):
    """Staff false-positive or false-negative report payload."""

    verdict_id: int | None = None
    url: str = Field(..., min_length=4, max_length=2048)
    reported_by: str = Field(default="staff-browser", min_length=1, max_length=128)
    report_type: Literal["false_positive", "false_negative"] = "false_positive"
    comment: str | None = Field(default=None, max_length=1000)


class ReportResolveRequest(BaseModel):
    """Admin decision on a staff report."""

    action: Literal["approve_allow", "confirm_phishing", "dismiss"]
    resolved_by: str = Field(default="admin", min_length=1, max_length=128)
    resolution_note: str | None = Field(default=None, max_length=512)


class ReportResponse(BaseModel):
    """Staff report representation."""

    id: int
    verdict_id: int | None
    url: str
    domain: str
    reported_by: str
    report_type: str
    comment: str | None
    status: str
    resolved_by: str | None
    resolution_note: str | None
    created_at: datetime
    resolved_at: datetime | None


class ModelVersionResponse(BaseModel):
    """Registered ML model version with metrics and dataset metadata."""

    id: int
    version_tag: str
    algorithm: str
    dataset_summary: dict[str, Any]
    metrics: dict[str, Any]
    feature_names: list[str]
    artifact_path: str
    is_active: bool
    trained_at: datetime
    notes: str | None


class HealthResponse(BaseModel):
    """Service health and cache telemetry."""

    status: str
    model_loaded: bool
    model_version: str | None
    database: str
    cache: dict[str, int]
