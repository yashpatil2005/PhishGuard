"""Core relational data model: urls, verdicts, lists, reports, model_versions."""

from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class UrlRecord(Base):
    """Canonical URL inventory observed by the service or feeds."""

    __tablename__ = "urls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    normalized_url: Mapped[str] = mapped_column(String(2048), unique=True, index=True, nullable=False)
    hostname: Mapped[str] = mapped_column(String(512), index=True, nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    tld: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    source: Mapped[str] = mapped_column(String(64), default="api", nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    verdicts: Mapped[list["Verdict"]] = relationship(back_populates="url_record", cascade="all, delete-orphan")


class ModelVersion(Base):
    """Trained ML model versions, dataset provenance, and evaluation metrics."""

    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version_tag: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset_summary_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    metrics_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    feature_names_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(512), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=False, index=True, nullable=False)
    trained_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    verdicts: Mapped[list["Verdict"]] = relationship(back_populates="model_version")


class Verdict(Base):
    """Every URL check decision with plain-English reasons and audit metadata."""

    __tablename__ = "verdicts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    url_id: Mapped[int] = mapped_column(ForeignKey("urls.id", ondelete="CASCADE"), index=True, nullable=False)
    raw_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    verdict: Mapped[str] = mapped_column(String(32), index=True, nullable=False)  # safe | suspicious | phishing
    score: Mapped[float] = mapped_column(Float, nullable=False)
    decision_source: Mapped[str] = mapped_column(String(32), nullable=False)  # allowlist | blocklist | model | cache
    reasons_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    features_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    model_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("model_versions.id", ondelete="SET NULL"), index=True, nullable=True
    )
    requested_by: Mapped[str] = mapped_column(String(128), default="anonymous", index=True, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)

    url_record: Mapped[UrlRecord] = relationship(back_populates="verdicts")
    model_version: Mapped[ModelVersion | None] = relationship(back_populates="verdicts")
    reports: Mapped[list["Report"]] = relationship(back_populates="verdict_record")


class ListEntry(Base):
    """Admin-managed allow and block list entries that override the ML model."""

    __tablename__ = "lists"
    __table_args__ = (UniqueConstraint("list_type", "match_type", "pattern", name="uq_list_entry"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    list_type: Mapped[str] = mapped_column(String(16), index=True, nullable=False)  # allow | block
    match_type: Mapped[str] = mapped_column(String(16), default="domain", nullable=False)  # domain | exact_url
    pattern: Mapped[str] = mapped_column(String(2048), index=True, nullable=False)
    reason: Mapped[str] = mapped_column(String(512), default="Managed by IT administrator", nullable=False)
    added_by: Mapped[str] = mapped_column(String(128), default="admin", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)


class Report(Base):
    """Staff-submitted false-positive or false-negative reports for review and retraining."""

    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    verdict_id: Mapped[int | None] = mapped_column(
        ForeignKey("verdicts.id", ondelete="SET NULL"), index=True, nullable=True
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    reported_by: Mapped[str] = mapped_column(String(128), default="staff", nullable=False)
    report_type: Mapped[str] = mapped_column(String(32), default="false_positive", nullable=False)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="open", index=True, nullable=False)
    resolved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    verdict_record: Mapped[Verdict | None] = relationship(back_populates="reports")
