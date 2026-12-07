"""SQLAlchemy 2.0 models for the audit anomaly alert engine.

Conventions inherited from the platform brief:
* every business table carries id (UUID), org_id, site_id, created_at,
  created_by, updated_at, deleted_at (soft delete);
* monetary values are stored as integer cents;
* no credential or endpoint is hard coded -- connections come from the
  environment.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import BigInteger, DateTime, Integer, String, Text, Uuid
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import JSON

from audit_alert.timeutil import utcnow


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    """Soft delete friendly bookkeeping columns shared by every table."""

    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default='system')
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=None)


class AuditEvent(TimestampMixin, Base):
    """One audit stream record produced by the platform audit log module."""

    __tablename__ = 'audit_event'

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    site_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_role: Mapped[str] = mapped_column(String(64), nullable=False, default='')
    action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False, default='')
    target_id: Mapped[str] = mapped_column(String(64), nullable=False, default='')
    ip_digest: Mapped[str] = mapped_column(String(128), nullable=False, default='', index=True)
    user_agent: Mapped[str] = mapped_column(String(256), nullable=False, default='')
    occurred_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    # Amounts are kept as integer cents, never as floating point.
    amount_cents: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class SecurityAlert(TimestampMixin, Base):
    """An alert raised when a rule matched the audit stream."""

    __tablename__ = 'security_alert'

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    site_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(256), nullable=False, default='')
    rule_type: Mapped[str] = mapped_column(String(64), nullable=False, default='')
    subject_user_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default='medium')
    status: Mapped[str] = mapped_column(String(16), nullable=False, default='open')
    title: Mapped[str] = mapped_column(String(256), nullable=False, default='')
    detail: Mapped[str] = mapped_column(Text, nullable=False, default='')
    evidence: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    suppressed_hit_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_hit_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    last_hit_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    notified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, default=None)


class AlertNotification(TimestampMixin, Base):
    """Delivery record proving an auditor was notified (or why it was not)."""

    __tablename__ = 'alert_notification'

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    site_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    alert_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False, index=True)
    channel: Mapped[str] = mapped_column(String(32), nullable=False, default='')
    recipient: Mapped[str] = mapped_column(String(128), nullable=False, default='')
    status: Mapped[str] = mapped_column(String(16), nullable=False, default='sent')
    detail: Mapped[str] = mapped_column(Text, nullable=False, default='')
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
