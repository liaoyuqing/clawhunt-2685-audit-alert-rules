"""AC 1 -- 21 clear-text mobile number views produce exactly one alert.

Requirement text: "构造 21 次查看手机号明文事件后产生 1 条告警（测试通过）".
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select

from audit_alert.models import AlertNotification, SecurityAlert
from audit_alert.scenarios import make_event, spaced_events


def test_twentyone_plaintext_views_create_exactly_one_alert(alert_engine, session, sink, clean_tables):
    """21 views inside 10 minutes -> 1 alert row, 1 notification round."""
    events = spaced_events(21, action="member.phone.view_plaintext", actor_id="u-alice")
    for event in events:
        session.add(event)
    session.commit()

    outcomes = alert_engine.process_events(events)

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(SecurityAlert.rule_id == "sensitive-view-burst")
        )
    )
    assert len(alerts) == 1, "expected exactly 1 alert, got " + str(len(alerts))
    assert alerts[0].subject_user_id == "u-alice"
    assert alerts[0].hit_count == 21
    assert alerts[0].evidence["count"] == 21
    assert alerts[0].evidence["threshold"] == 20
    assert alerts[0].severity == "high"
    assert alerts[0].status == "open"
    assert alerts[0].notified_at is not None

    raised = [outcome for outcome in outcomes if outcome.alert_count]
    assert len(raised) == 1
    assert raised[0].alerts[0].id == alerts[0].id
    assert raised[0].suppressed_count == 0

    notifications = list(session.scalars(select(AlertNotification)))
    assert len(notifications) == 2, "one notification per configured auditor"
    assert {row.recipient for row in notifications} == {
        "auditor-a@example.invalid",
        "auditor-b@example.invalid",
    }
    assert len(sink.deliveries) == 1, "the auditor was notified once"


def test_twenty_views_do_not_alert(alert_engine, session, clean_tables):
    """Boundary: 20 is not more than 20, so no alert is raised."""
    events = spaced_events(20, action="member.phone.view_plaintext", actor_id="u-alice")
    for event in events:
        session.add(event)
    session.commit()

    outcomes = alert_engine.process_events(events)

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(SecurityAlert.rule_id == "sensitive-view-burst")
        )
    )
    assert alerts == [], "20 views must stay below the threshold of 20"
    assert sum(outcome.alert_count for outcome in outcomes) == 0


def test_views_outside_the_window_do_not_alert(alert_engine, session, clean_tables):
    """Boundary: 21 views spread over more than 10 minutes never trip the rule."""
    start = datetime(2026, 3, 2, 10, 0, 0)
    events = [
        make_event(
            actor_id="u-alice",
            action="member.phone.view_plaintext",
            occurred_at=start + timedelta(minutes=1) * index,
        )
        for index in range(21)
    ]
    for event in events:
        session.add(event)
    session.commit()

    alert_engine.process_events(events)

    alerts = list(
        session.scalars(
            select(SecurityAlert).where(SecurityAlert.rule_id == "sensitive-view-burst")
        )
    )
    assert alerts == [], "the 10 minute window must not stretch over 21 minutes"


def test_two_users_each_get_their_own_alert(alert_engine, session, clean_tables):
    """The suppression key is rule + subject, so other users are not blocked."""
    alice = spaced_events(21, actor_id="u-alice")
    bob = spaced_events(21, actor_id="u-bob", start=datetime(2026, 3, 2, 11, 0, 0))
    for event in alice + bob:
        session.add(event)
    session.commit()

    alert_engine.process_events(alice + bob)

    alerts = list(session.scalars(select(SecurityAlert)))
    assert len(alerts) == 2
    assert {alert.subject_user_id for alert in alerts} == {"u-alice", "u-bob"}