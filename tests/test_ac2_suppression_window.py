"""AC 2 -- the same rule for the same user notifies only once per hour.

Requirement text: "同一规则 1 小时内重复命中不重复通知（测试通过）".
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select

from audit_alert.models import AlertNotification, SecurityAlert
from audit_alert.scenarios import spaced_events


def test_repeat_hits_inside_one_hour_do_not_notify_again(alert_engine, session, sink, clean_tables):
    """First hit notifies, the repeats inside 60 minutes stay silent."""
    start = datetime(2026, 3, 2, 10, 0, 0)
    first_batch = spaced_events(21, actor_id="u-alice", start=start)
    for event in first_batch:
        session.add(event)
    session.commit()
    alert_engine.process_events(first_batch)

    alerts = list(session.scalars(select(SecurityAlert)))
    assert len(alerts) == 1
    assert len(sink.deliveries) == 1
    assert len(list(session.scalars(select(AlertNotification)))) == 2

    second_start = start + timedelta(minutes=30)
    second_batch = spaced_events(21, actor_id="u-alice", start=second_start)
    for event in second_batch:
        session.add(event)
    session.commit()
    outcomes = alert_engine.process_events(second_batch)

    alerts = list(session.scalars(select(SecurityAlert)))
    assert len(alerts) == 1, "the running alert is reused instead of a new one"
    assert alerts[0].suppressed_hit_count == 1, "the repeat hit was suppressed"
    assert alerts[0].hit_count == 42, "21 evidence events from each burst are accumulated"
    assert len(sink.deliveries) == 1, "no second notification inside the window"
    assert len(list(session.scalars(select(AlertNotification)))) == 2
    assert sum(outcome.alert_count for outcome in outcomes) == 0
    assert sum(outcome.suppressed_count for outcome in outcomes) == 1


def test_new_alert_after_the_suppression_window_expires(alert_engine, session, sink, clean_tables):
    """Boundary: a hit after 60 minutes opens a new alert and notifies again."""
    start = datetime(2026, 3, 2, 10, 0, 0)
    first_batch = spaced_events(21, actor_id="u-alice", start=start)
    for event in first_batch:
        session.add(event)
    session.commit()
    alert_engine.process_events(first_batch)

    later_start = start + timedelta(minutes=61)
    second_batch = spaced_events(21, actor_id="u-alice", start=later_start)
    for event in second_batch:
        session.add(event)
    session.commit()
    alert_engine.process_events(second_batch)

    alerts = list(session.scalars(select(SecurityAlert)))
    assert len(alerts) == 2, "a hit outside the window starts a fresh alert"
    assert len(sink.deliveries) == 2, "the auditor is notified again after the window"
    assert len(list(session.scalars(select(AlertNotification)))) == 4


def test_suppression_is_scoped_to_one_user(alert_engine, session, sink, clean_tables):
    """A different user is not silenced by another user alert."""
    start = datetime(2026, 3, 2, 10, 0, 0)
    alice = spaced_events(21, actor_id="u-alice", start=start)
    bob = spaced_events(21, actor_id="u-bob", start=start)
    for event in alice + bob:
        session.add(event)
    session.commit()
    alert_engine.process_events(alice + bob)

    assert len(list(session.scalars(select(SecurityAlert)))) == 2
    assert len(sink.deliveries) == 2