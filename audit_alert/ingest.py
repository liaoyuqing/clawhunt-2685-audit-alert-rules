"""Helpers to turn raw audit records into AuditEvent rows.

The platform audit module is an external dependency for this ticket, so the
engine accepts plain dictionaries (the shape the audit stream publishes) and
maps them onto the local table. This keeps the coupling to one function.
"""

from __future__ import annotations

from datetime import datetime

from audit_alert.models import AuditEvent
from audit_alert.timeutil import to_naive_utc, utcnow


def event_from_payload(payload: dict) -> AuditEvent:
    """Build an AuditEvent from a raw audit record."""
    occurred_at = payload.get('occurred_at')
    if isinstance(occurred_at, str):
        occurred_at = datetime.fromisoformat(occurred_at.replace('Z', '+00:00'))
    occurred_at = to_naive_utc(occurred_at) or utcnow()
    return AuditEvent(
        org_id=str(payload.get('org_id') or ''),
        site_id=str(payload.get('site_id') or ''),
        actor_id=str(payload.get('actor_id') or ''),
        actor_role=str(payload.get('actor_role') or ''),
        action=str(payload.get('action') or ''),
        target_type=str(payload.get('target_type') or ''),
        target_id=str(payload.get('target_id') or ''),
        ip_digest=str(payload.get('ip_digest') or ''),
        user_agent=str(payload.get('user_agent') or ''),
        occurred_at=occurred_at,
        amount_cents=int(payload.get('amount_cents') or 0),
        payload=dict(payload.get('payload') or {}),
    )
