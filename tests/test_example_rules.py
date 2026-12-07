"""The three remaining example rules: off-hours export, multi IP, escalation.

These tests guard the behaviour described in the requirement text so the
example YAML cannot silently rot.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import select

from audit_alert.models import SecurityAlert
from audit_alert.scenarios import make_event


def test_off_hours_export_alerts_and_working_hours_export_does_not(alert_engine, session, clean_tables):
    """02:00 local is off hours, 10:00 local is working time."""
    night = make_event(
        action="member.export",
        actor_id="u-frank",
        occurred_at=datetime(2026, 3, 2, 18, 0, 0),
        payload={"record_count": 800},
        amount_cents=120000,
    )
    day = make_event(
        action="member.export",
        actor_id="u-grace",
        occurred_at=datetime(2026, 3, 2, 2, 0, 0),
        payload={"record_count": 800},
        amount_cents=120000,
    )
    session.add_all([night, day])
    session.commit()
    alert_engine.process_events([night, day])

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(SecurityAlert.rule_id == "off-hours-bulk-export")
        )
    )
    assert len(alerts) == 1
    assert alerts[0].subject_user_id == "u-frank"
    assert alerts[0].evidence["batch_size"] == 800


def test_multi_ip_login_alerts(alert_engine, session, clean_tables):
    """Three distinct IP digests inside 15 minutes trip the rule."""
    start = datetime(2026, 3, 2, 10, 0, 0)
    events = [
        make_event(
            action="auth.login",
            actor_id="u-heidi",
            occurred_at=start.replace(minute=index),
            ip_digest=f"digest-{index}",
        )
        for index in range(3)
    ]
    session.add_all(events)
    session.commit()
    alert_engine.process_events(events)

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(SecurityAlert.rule_id == "multi-ip-login")
        )
    )
    assert len(alerts) == 1
    assert alerts[0].evidence["distinct_ip_count"] == 3


def test_permission_change_then_export_alerts(alert_engine, session, clean_tables):
    """An export right after a permission change is an escalation alert."""
    start = datetime(2026, 3, 2, 10, 0, 0)
    change = make_event(
        action="member.permission.change",
        actor_id="u-ivan",
        occurred_at=start,
    )
    export = make_event(
        action="member.export",
        actor_id="u-ivan",
        occurred_at=start.replace(minute=5),
        payload={"record_count": 300},
    )
    session.add_all([change, export])
    session.commit()
    alert_engine.process_events([change, export])

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(SecurityAlert.rule_id == "permission-change-then-export")
        )
    )
    assert len(alerts) == 1
    assert alerts[0].severity == "critical"
    assert alerts[0].evidence["gap_seconds"] == 300


def test_export_without_permission_change_does_not_alert(alert_engine, session, clean_tables):
    """The escalation rule needs both halves of the pattern."""
    export = make_event(
        action="member.export",
        actor_id="u-jane",
        occurred_at=datetime(2026, 3, 2, 10, 0, 0),
        payload={"record_count": 300},
    )
    session.add(export)
    session.commit()
    alert_engine.process_events([export])

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(SecurityAlert.rule_id == "permission-change-then-export")
        )
    )
    assert alerts == []