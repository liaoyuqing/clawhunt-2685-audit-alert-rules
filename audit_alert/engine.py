"""The alert engine: audit stream in, alert plus notification out.

Flow for a single audit event:

1. every enabled rule is evaluated against the event and the audit history
   of the same actor;
2. a matching rule raises a SecurityAlert;
3. the engine checks the suppression window -- the same rule for the same
   subject user inside suppress_minutes reuses the existing alert and is
   not notified again;
4. the first alert of a window is delivered to the configured auditors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta

from sqlalchemy import select

from audit_alert.evaluators import evaluate_rule
from audit_alert.models import AlertNotification, AuditEvent, SecurityAlert
from audit_alert.notifier import CollectingNotificationSink, NotificationSink
from audit_alert.rules import RuleSet
from audit_alert.timeutil import to_iso, utcnow


@dataclass
class EventOutcome:
    """What the engine did with one audit event."""

    event_id: str
    action: str
    actor_id: str
    alerts: list = field(default_factory=list)
    suppressed: list = field(default_factory=list)
    notifications: list = field(default_factory=list)

    @property
    def alert_count(self) -> int:
        return len(self.alerts)

    @property
    def suppressed_count(self) -> int:
        return len(self.suppressed)


class AlertEngine:
    """Evaluates audit events against the YAML rule set."""

    def __init__(self, session, rule_set: RuleSet, sink: NotificationSink | None = None, recipients=()):
        self.session = session
        self.rule_set = rule_set
        self.sink = sink or CollectingNotificationSink()
        self.recipients = tuple(recipients)

    # ------------------------------------------------------------------
    # history helpers
    # ------------------------------------------------------------------
    def _history_for(self, event, minutes: int) -> list:
        """Audit events of the same actor inside the window, oldest first."""
        start = event.occurred_at - timedelta(minutes=minutes)
        statement = (
            select(AuditEvent)
            .where(
                AuditEvent.actor_id == event.actor_id,
                AuditEvent.occurred_at >= start,
                AuditEvent.occurred_at <= event.occurred_at,
                AuditEvent.deleted_at.is_(None),
            )
            .order_by(AuditEvent.occurred_at.asc())
        )
        return list(self.session.scalars(statement))

    def _open_alert(self, rule, event, hit):
        """Find an alert for the same rule and subject inside the window."""
        lower = event.occurred_at - timedelta(minutes=rule.suppress_minutes)
        statement = (
            select(SecurityAlert)
            .where(
                SecurityAlert.rule_id == rule.id,
                SecurityAlert.subject_user_id == event.actor_id,
                SecurityAlert.last_hit_at >= lower,
                SecurityAlert.last_hit_at <= event.occurred_at,
                SecurityAlert.deleted_at.is_(None),
            )
            .order_by(SecurityAlert.last_hit_at.desc())
        )
        return self.session.scalars(statement).first()

    # ------------------------------------------------------------------
    # public API
    # ------------------------------------------------------------------
    def process_event(self, event) -> EventOutcome:
        """Evaluate one audit event and persist the resulting alerts."""
        outcome = EventOutcome(
            event_id=str(event.id), action=event.action, actor_id=event.actor_id
        )
        rules = self.rule_set.enabled_rules()
        if not rules:
            return outcome
        widest = max(rule.window_minutes for rule in rules)
        history = self._history_for(event, widest)
        for rule in rules:
            hit = evaluate_rule(rule, event, history)
            if hit is None:
                continue
            existing = self._open_alert(rule, event, hit)
            if existing is not None:
                existing.hit_count += hit.hit_count
                existing.suppressed_hit_count += 1
                existing.last_hit_at = event.occurred_at
                existing.updated_at = utcnow()
                outcome.suppressed.append(existing)
                continue
            alert = SecurityAlert(
                org_id=event.org_id,
                site_id=event.site_id,
                rule_id=rule.id,
                rule_name=rule.name,
                rule_type=rule.type,
                subject_user_id=event.actor_id,
                severity=rule.severity,
                status='open',
                title=hit.title,
                detail=hit.detail,
                evidence=hit.evidence,
                hit_count=hit.hit_count,
                suppressed_hit_count=0,
                first_hit_at=event.occurred_at,
                last_hit_at=event.occurred_at,
            )
            self.session.add(alert)
            self.session.flush()
            deliveries = self._notify(alert, event)
            outcome.notifications.extend(deliveries)
            outcome.alerts.append(alert)
        self.session.commit()
        return outcome

    def _notify(self, alert, event) -> list:
        recipients = self.recipients
        if not recipients:
            recipients = ('auditor-of:' + event.org_id,)
        try:
            deliveries = self.sink.deliver(alert, recipients)
            status = 'sent'
            detail = ''
        except Exception as exc:  # pragma: no cover - defensive path
            deliveries = []
            status = 'failed'
            detail = type(exc).__name__ + ': ' + str(exc)
        for recipient in recipients:
            self.session.add(
                AlertNotification(
                    org_id=event.org_id,
                    site_id=event.site_id,
                    alert_id=alert.id,
                    channel=self.sink.name,
                    recipient=recipient,
                    status=status,
                    detail=detail,
                    payload={'rule_id': alert.rule_id, 'subject_user_id': alert.subject_user_id},
                )
            )
        alert.notified_at = utcnow()
        return deliveries

    def process_events(self, events) -> list:
        """Process a batch of audit events, oldest first."""
        ordered = sorted(events, key=lambda item: item.occurred_at)
        return [self.process_event(event) for event in ordered]


def serialize_alert(alert) -> dict:
    """JSON friendly view of an alert, used by the API layer."""
    return {
        'id': str(alert.id),
        'org_id': alert.org_id,
        'site_id': alert.site_id,
        'rule_id': alert.rule_id,
        'rule_name': alert.rule_name,
        'rule_type': alert.rule_type,
        'subject_user_id': alert.subject_user_id,
        'severity': alert.severity,
        'status': alert.status,
        'title': alert.title,
        'detail': alert.detail,
        'evidence': alert.evidence,
        'hit_count': alert.hit_count,
        'suppressed_hit_count': alert.suppressed_hit_count,
        'first_hit_at': to_iso(alert.first_hit_at),
        'last_hit_at': to_iso(alert.last_hit_at),
        'notified_at': to_iso(alert.notified_at),
    }