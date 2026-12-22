"""SQLAlchemy models. Keep src/db/migrations in step with this file."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, Optional

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# JSONB on PostgreSQL, plain JSON elsewhere (SQLite).
JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


class Base(DeclarativeBase):
    pass


class Detection(Base):
    """A Falcon detection we have ingested.

    All timestamps are naive UTC. ``state`` is one of:
    new, queued, done, failed, duplicate.
    """

    __tablename__ = "detections"

    id: Mapped[str] = mapped_column(sa.String(255), primary_key=True)  # Falcon composite_id
    endpoint_id: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    severity: Mapped[Optional[str]] = mapped_column(sa.String(32))
    severity_rank: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    detection_type: Mapped[Optional[str]] = mapped_column(sa.String(32))
    description: Mapped[Optional[str]] = mapped_column(sa.Text)
    file_hash: Mapped[Optional[str]] = mapped_column(sa.String(128))

    created_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)  # when Falcon raised it
    first_seen_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)  # when we ingested it
    last_seen_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)
    source: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="poll")

    dedupe_key: Mapped[str] = mapped_column(sa.String(64), nullable=False)
    state: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="new")
    duplicate_of: Mapped[Optional[str]] = mapped_column(sa.ForeignKey("detections.id"))
    duplicate_count: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    last_duplicate_at: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)

    attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    claimed_at: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)
    claimed_by: Mapped[Optional[str]] = mapped_column(sa.String(128))
    processed_at: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)
    run_ref: Mapped[Optional[str]] = mapped_column(sa.String(128))
    last_error: Mapped[Optional[str]] = mapped_column(sa.Text)

    payload: Mapped[Dict[str, Any]] = mapped_column(JSONType, nullable=False)

    __table_args__ = (
        sa.Index("ix_detections_endpoint_id", "endpoint_id"),
        sa.Index("ix_detections_state_rank", "state", "severity_rank", "created_at"),
        sa.Index("ix_detections_dedupe", "dedupe_key", "created_at"),
    )


class Job(Base):
    """One triage job: run the agent on one detection.

    ``state``: queued, running, succeeded, failed. ``priority`` is the detection's severity rank,
    so the most severe jobs are claimed first. A running job is owned by ``locked_by`` until
    ``locked_until``; a worker that dies simply lets the lease run out.
    """

    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(sa.String(36), primary_key=True)
    detection_id: Mapped[str] = mapped_column(sa.String(255), sa.ForeignKey("detections.id"), nullable=False)
    state: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="queued")
    priority: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=3)
    available_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)  # not claimable before this
    locked_by: Mapped[Optional[str]] = mapped_column(sa.String(128))
    locked_until: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)
    started_at: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)
    finished_at: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)
    last_error: Mapped[Optional[str]] = mapped_column(sa.Text)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)

    __table_args__ = (
        sa.Index("ix_jobs_claim", "state", "available_at", "priority"),
        sa.Index("ix_jobs_detection", "detection_id"),
    )


class Finding(Base):
    """The agent's structured verdict for one detection, with the evidence behind it."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(sa.String(36), primary_key=True)
    job_id: Mapped[str] = mapped_column(sa.String(36), sa.ForeignKey("jobs.id"), nullable=False)
    detection_id: Mapped[str] = mapped_column(sa.String(255), sa.ForeignKey("detections.id"), nullable=False)
    verdict: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    confidence: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    summary: Mapped[str] = mapped_column(sa.Text, nullable=False)
    evidence: Mapped[Any] = mapped_column(JSONType, nullable=False)  # list of strings
    tool_trace: Mapped[Any] = mapped_column(JSONType, nullable=False)  # compact record of the tool calls
    provider: Mapped[Optional[str]] = mapped_column(sa.String(32))
    model: Mapped[Optional[str]] = mapped_column(sa.String(128))
    usage: Mapped[Any] = mapped_column(JSONType, nullable=False)  # token counts
    answer: Mapped[str] = mapped_column(sa.Text, nullable=False)  # the model's final text, kept for audit
    duration_seconds: Mapped[Optional[float]] = mapped_column(sa.Float)
    # Whether the model was kept from seeing the analyst's decision. Only blind findings say anything about
    # the model's own judgement. Findings from before this column existed are not blind.
    blind: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, default=False, server_default=sa.false())
    # What was done to the data sent to the model: emails_masked, fields_hidden, blocked_tools.
    redaction: Mapped[Any] = mapped_column(JSONType, nullable=False, default=dict, server_default=sa.text("'{}'"))
    # The assessment and the checks of the skill that was used. Empty for findings made before they existed.
    assessment: Mapped[Any] = mapped_column(JSONType, nullable=True)  # observed facts, rule fit, authorization, impact, unknowns
    checks: Mapped[Any] = mapped_column(JSONType, nullable=True)  # one per check: status counted/unverified/unknown
    extra_findings: Mapped[Any] = mapped_column(JSONType, nullable=True)
    checks_answered: Mapped[Optional[int]] = mapped_column(sa.Integer)
    checks_total: Mapped[Optional[int]] = mapped_column(sa.Integer)
    model_verdict: Mapped[Optional[str]] = mapped_column(sa.String(32))  # what the model said before any downgrade
    verdict_note: Mapped[Optional[str]] = mapped_column(sa.Text)
    skill: Mapped[Optional[str]] = mapped_column(sa.String(64))
    skill_hash: Mapped[Optional[str]] = mapped_column(sa.String(16))
    # What the intel sources said about the file hashes of the alert, as the model was shown it. None means the
    # lookup did not run (no keys, or switched off).
    intel: Mapped[Any] = mapped_column(JSONType, nullable=True)
    # Multi-IOC and contextual CTI enrichment from Vareon Intelligence (IPs, domains, URLs, MD5, D3FEND).
    cti: Mapped[Any] = mapped_column(JSONType, nullable=True)
    # Bounded NGSIEM query metadata and events shown to the model. None means it was unavailable.
    ngsiem: Mapped[Any] = mapped_column(JSONType, nullable=True)
    # Deterministically decoded command-line payloads shown to the model. None means nothing needed decoding.
    decoded: Mapped[Any] = mapped_column(JSONType, nullable=True)
    # Blind-safe local cross-host fleet blast-radius metrics shown to the model. None means unavailable.
    fleet: Mapped[Any] = mapped_column(JSONType, nullable=True)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)

    __table_args__ = (
        sa.Index("ix_findings_detection", "detection_id"),
        sa.Index("ix_findings_verdict", "verdict", "created_at"),
    )


class IntelLookup(Base):
    """One cached answer of one intel source about one file hash. Only answers are kept, never errors."""

    __tablename__ = "intel_lookups"

    sha256: Mapped[str] = mapped_column(sa.String(64), primary_key=True)
    source: Mapped[str] = mapped_column(sa.String(32), primary_key=True)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False)  # found, clean, not_found
    summary: Mapped[str] = mapped_column(sa.Text, nullable=False)
    data: Mapped[Any] = mapped_column(JSONType, nullable=False, default=dict)
    checked_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)


class CtiLookup(Base):
    """One cached CTI lookup for any indicator type (ip, domain, url, md5, sha256, technique)."""

    __tablename__ = "cti_lookups"

    ioc_type: Mapped[str] = mapped_column(sa.String(16), primary_key=True)
    ioc_value: Mapped[str] = mapped_column(sa.String(512), primary_key=True)
    source: Mapped[str] = mapped_column(sa.String(32), primary_key=True)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False)  # found, clean, not_found
    summary: Mapped[str] = mapped_column(sa.Text, nullable=False)
    data: Mapped[Any] = mapped_column(JSONType, nullable=False, default=dict)
    checked_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)


class Recommendation(Base):
    """A suggested next step for an analyst. Text only: nothing here runs anything."""

    __tablename__ = "recommendations"

    id: Mapped[str] = mapped_column(sa.String(36), primary_key=True)
    finding_id: Mapped[str] = mapped_column(sa.String(36), sa.ForeignKey("findings.id"), nullable=False)
    kind: Mapped[str] = mapped_column(sa.String(32), nullable=False)
    detail: Mapped[str] = mapped_column(sa.Text, nullable=False)
    status: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="proposed")
    decided_by: Mapped[Optional[str]] = mapped_column(sa.String(128))
    decided_at: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)

    __table_args__ = (
        sa.Index("ix_recommendations_finding", "finding_id"),
        sa.Index("ix_recommendations_status", "status"),
    )


class WorkerHeartbeat(Base):
    """Last known runtime status for a separately deployed triage worker."""

    __tablename__ = "worker_heartbeats"

    worker_id: Mapped[str] = mapped_column(sa.String(128), primary_key=True)
    state: Mapped[str] = mapped_column(sa.String(16), nullable=False, default="running")
    started_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)
    stopped_at: Mapped[Optional[datetime]] = mapped_column(sa.DateTime)
    snapshot: Mapped[Dict[str, Any]] = mapped_column(JSONType, nullable=False, default=dict)

    __table_args__ = (
        sa.Index("ix_worker_heartbeats_state_seen", "state", "last_seen_at"),
    )


class WorkerControl(Base):
    """Desired runtime state for the externally managed triage components."""

    __tablename__ = "worker_controls"

    id: Mapped[int] = mapped_column(sa.Integer, primary_key=True)
    poller_enabled: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, default=True, server_default=sa.true())
    worker_enabled: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, default=True, server_default=sa.true())
    poll_interval_seconds: Mapped[float] = mapped_column(sa.Float, nullable=False, default=120.0, server_default="120")
    hours_back: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=24, server_default="24")
    include_closed: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, default=False, server_default=sa.false())
    max_alerts: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=200, server_default="200")
    concurrency: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=2, server_default="2")
    ngsiem_max_window_hours: Mapped[int] = mapped_column(
        sa.Integer, nullable=False, default=168, server_default="168"
    )
    settings_configured: Mapped[bool] = mapped_column(sa.Boolean, nullable=False, default=False, server_default=sa.false())


class ToolPermissionAudit(Base):
    """Audit record for an AI tool permission decision made by the triage guard."""

    __tablename__ = "tool_permission_audits"

    id: Mapped[str] = mapped_column(sa.String(36), primary_key=True)
    detection_id: Mapped[Optional[str]] = mapped_column(sa.String(255))
    tool_name: Mapped[str] = mapped_column(sa.String(128), nullable=False)
    decision: Mapped[str] = mapped_column(sa.String(16), nullable=False)
    reason: Mapped[str] = mapped_column(sa.String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)

    __table_args__ = (
        sa.Index("ix_tool_permission_audits_detection", "detection_id", "created_at"),
    )


class IncidentReport(Base):
    """A draft incident report as it is shown on the page, with the analyst's corrections."""

    __tablename__ = "incident_reports"

    id: Mapped[str] = mapped_column(sa.String(36), primary_key=True)
    title: Mapped[str] = mapped_column(sa.Text, nullable=False)
    detection_id: Mapped[str] = mapped_column(sa.String(255), nullable=False)  # the alert it was made from
    host: Mapped[Optional[str]] = mapped_column(sa.String(255))
    severity: Mapped[Optional[str]] = mapped_column(sa.String(32))
    priority: Mapped[Optional[str]] = mapped_column(sa.String(8))
    alert_count: Mapped[int] = mapped_column(sa.Integer, nullable=False, default=1)
    document: Mapped[Dict[str, Any]] = mapped_column(JSONType, nullable=False)
    created_by: Mapped[Optional[str]] = mapped_column(sa.String(128))
    created_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(sa.DateTime, nullable=False)

    __table_args__ = (
        sa.Index("ix_incident_reports_created", "created_at"),
    )
