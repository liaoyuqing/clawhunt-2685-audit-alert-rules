"""Scenario builders for audit events.

These helpers live in the package (not in the test folder) so that an
integrating team can reuse exactly the same event shapes in its own tests.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from audit_alert.models import AuditEvent

PHONE_VIEW_ACTION = 'member.phone.view_plaintext'


def make_event(
    actor_id='u-alice',
    action=PHONE_VIEW_ACTION,
    occurred_at: datetime | None = None,
    org_id='org-1',
    site_id='site-1',
    actor_role='crm_agent',
    ip_digest='ip-digest-1',
    payload=None,
    amount_cents=0,
) -> AuditEvent:
    """Build an audit event row (not yet persisted)."""
    return AuditEvent(
        org_id=org_id,
        site_id=site_id,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        target_type='member',
        target_id='member-0001',
        ip_digest=ip_digest,
        user_agent='pytest',
        occurred_at=occurred_at or datetime(2026, 3, 2, 10, 0, 0),
        amount_cents=amount_cents,
        payload=payload or {},
    )


def spaced_events(
    count: int,
    action=PHONE_VIEW_ACTION,
    actor_id='u-alice',
    start: datetime | None = None,
    step_seconds: int = 30,
) -> list:
    """count events evenly spaced so they all fall in one window."""
    start = start or datetime(2026, 3, 2, 10, 0, 0)
    return [
        make_event(
            actor_id=actor_id,
            action=action,
            occurred_at=start + timedelta(seconds=step_seconds * index),
        )
        for index in range(count)
    ]
