"""Rule evaluation logic.

Every evaluator is a pure function of (rule, current event, history window).
The engine supplies the history window, so the evaluators stay easy to unit
test and free of database access.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from audit_alert.rules import Rule


@dataclass(frozen=True)
class Hit:
    """The outcome of evaluating one rule against one audit event."""

    rule_id: str
    rule_name: str
    rule_type: str
    severity: str
    subject_user_id: str
    title: str
    detail: str
    evidence: dict
    hit_count: int = 1


def _matches_any(action: str, patterns) -> bool:
    if not patterns:
        return False
    lowered = (action or '').lower()
    return any(lowered == p.lower() or lowered.startswith(p.lower()) for p in patterns)


def _window_slice(events, current, minutes: int):
    """Events of the same actor inside [current - minutes, current]."""
    start = current.occurred_at - timedelta(minutes=minutes)
    return [
        event
        for event in events
        if event.actor_id == current.actor_id
        and event.occurred_at >= start
        and event.occurred_at <= current.occurred_at
    ]


def _compare(count: int, threshold: int, comparison: str) -> bool:
    if comparison == 'gte':
        return count >= threshold
    return count > threshold


def _local_hour_and_weekday(occurred_at: datetime, offset_hours: int):
    local = occurred_at + timedelta(hours=offset_hours)
    return local.hour, local.isoweekday()


def _batch_size(event, field: str) -> int:
    payload = event.payload or {}
    raw = payload.get(field)
    if raw is None:
        raw = event.amount_cents
    try:
        return int(raw)
    except (TypeError, ValueError):
        return 0


def evaluate_count_in_window(rule: Rule, current, history) -> Hit | None:
    """Same actor performed a sensitive action more than N times in a window."""
    if not rule.matches_action(current.action):
        return None
    if not rule.matches_role(current.actor_role):
        return None
    window_events = _window_slice(history, current, rule.window_minutes)
    hits = [
        event
        for event in window_events
        if rule.matches_action(event.action) and rule.matches_role(event.actor_role)
    ]
    comparison = str(rule.raw.get('comparison') or 'gt')
    if not _compare(len(hits), rule.threshold, comparison):
        return None
    return Hit(
        rule_id=rule.id,
        rule_name=rule.name,
        rule_type=rule.type,
        severity=rule.severity,
        subject_user_id=current.actor_id,
        title=rule.name + ': ' + current.actor_id + ' triggered ' + rule.type,
        detail=(
            str(len(hits)) + ' matching events in ' + str(rule.window_minutes) + ' minutes '
            '(threshold ' + str(rule.threshold) + ', comparison ' + comparison + ')'
        ),
        evidence={
            'count': len(hits),
            'threshold': rule.threshold,
            'comparison': comparison,
            'window_minutes': rule.window_minutes,
            'first_event_at': hits[0].occurred_at.isoformat(),
            'last_event_at': hits[-1].occurred_at.isoformat(),
            'event_ids': [str(event.id) for event in hits],
            'actions': sorted({event.action for event in hits}),
        },
        hit_count=len(hits),
    )


def evaluate_off_hours_bulk_export(rule: Rule, current, history) -> Hit | None:
    """A bulk export performed outside the configured working hours."""
    if not _matches_any(current.action, rule.export_actions):
        return None
    if not rule.matches_role(current.actor_role):
        return None
    hour, weekday = _local_hour_and_weekday(current.occurred_at, rule.work_utc_offset_hours)
    in_working_day = weekday in tuple(int(d) for d in rule.workdays)
    in_working_time = rule.work_start_hour <= hour < rule.work_end_hour
    if in_working_day and in_working_time:
        return None
    batch = _batch_size(current, rule.batch_size_field)
    if not _compare(batch, rule.threshold, 'gte'):
        return None
    if rule.min_amount_cents and current.amount_cents < rule.min_amount_cents:
        return None
    return Hit(
        rule_id=rule.id,
        rule_name=rule.name,
        rule_type=rule.type,
        severity=rule.severity,
        subject_user_id=current.actor_id,
        title=rule.name + ': off-hours bulk export by ' + current.actor_id,
        detail=(
            'export of ' + str(batch) + ' records at local hour ' + str(hour) + ' '
            'outside working hours ' + str(rule.work_start_hour) + '-' + str(rule.work_end_hour)
        ),
        evidence={
            'batch_size': batch,
            'threshold': rule.threshold,
            'local_hour': hour,
            'local_weekday': weekday,
            'working_hours': str(rule.work_start_hour) + '-' + str(rule.work_end_hour),
            'amount_cents': current.amount_cents,
            'event_id': str(current.id),
        },
        hit_count=batch,
    )


def evaluate_multi_ip_login(rule: Rule, current, history) -> Hit | None:
    """One account logging in from several distinct IP digests in a window."""
    if not rule.matches_action(current.action):
        return None
    window_events = _window_slice(history, current, rule.window_minutes)
    logins = [event for event in window_events if rule.matches_action(event.action)]
    digests = sorted({event.ip_digest for event in logins if event.ip_digest})
    comparison = str(rule.raw.get('comparison') or 'gte')
    if not _compare(len(digests), rule.threshold, comparison):
        return None
    return Hit(
        rule_id=rule.id,
        rule_name=rule.name,
        rule_type=rule.type,
        severity=rule.severity,
        subject_user_id=current.actor_id,
        title=rule.name + ': ' + current.actor_id + ' used ' + str(len(digests)) + ' IP digests',
        detail=(
            str(len(digests)) + ' distinct IP digests within ' + str(rule.window_minutes) + ' minutes '
            '(threshold ' + str(rule.threshold) + ', comparison ' + comparison + ')'
        ),
        evidence={
            'distinct_ip_count': len(digests),
            'threshold': rule.threshold,
            'comparison': comparison,
            'window_minutes': rule.window_minutes,
            'ip_digest_count': len(digests),
            'event_ids': [str(event.id) for event in logins],
        },
        hit_count=len(digests),
    )


def evaluate_permission_change_then_export(rule: Rule, current, history) -> Hit | None:
    """A data export performed right after a permission change."""
    if not _matches_any(current.action, rule.export_actions):
        return None
    window_events = _window_slice(history, current, rule.window_minutes)
    changes = [
        event
        for event in window_events
        if _matches_any(event.action, rule.permission_actions)
    ]
    if not changes:
        return None
    latest = max(changes, key=lambda event: event.occurred_at)
    gap_seconds = int((current.occurred_at - latest.occurred_at).total_seconds())
    return Hit(
        rule_id=rule.id,
        rule_name=rule.name,
        rule_type=rule.type,
        severity=rule.severity,
        subject_user_id=current.actor_id,
        title=rule.name + ': export after permission change by ' + current.actor_id,
        detail=(
            'permission change ' + str(gap_seconds) + 's before export of '
            + str(_batch_size(current, rule.batch_size_field)) + ' records'
        ),
        evidence={
            'gap_seconds': gap_seconds,
            'window_minutes': rule.window_minutes,
            'permission_change_event_id': str(latest.id),
            'export_event_id': str(current.id),
            'batch_size': _batch_size(current, rule.batch_size_field),
        },
        hit_count=1,
    )


EVALUATORS = {
    'count_in_window': evaluate_count_in_window,
    'off_hours_bulk_export': evaluate_off_hours_bulk_export,
    'multi_ip_login': evaluate_multi_ip_login,
    'permission_change_then_export': evaluate_permission_change_then_export,
}


def evaluate_rule(rule: Rule, current, history) -> Hit | None:
    """Dispatch to the evaluator declared by the rule type."""
    evaluator = EVALUATORS.get(rule.type)
    if evaluator is None:
        raise KeyError('no evaluator registered for rule type ' + repr(rule.type))
    return evaluator(rule, current, history)
