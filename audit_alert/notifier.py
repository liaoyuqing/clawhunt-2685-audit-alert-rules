"""Auditor notification channels.

The engine only ever talks to a notification sink. The default sink writes one
JSON line per delivered notification to a log file, which keeps the whole
flow runnable without any third party service. A webhook sink is available
for the real deployment; its URL and headers are read from the environment.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path


class NotificationSink:
    """Interface implemented by every notification channel."""

    name = 'sink'

    def deliver(self, alert, recipients) -> list:
        raise NotImplementedError


class LogNotificationSink(NotificationSink):
    """Append one JSON line per notification to a local log file."""

    name = 'log'

    def __init__(self, path: str | Path):
        self.path = Path(path)

    def deliver(self, alert, recipients) -> list:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        records = []
        with self.path.open('a', encoding='utf-8') as handle:
            for recipient in recipients:
                record = {
                    'alert_id': str(alert.id),
                    'rule_id': alert.rule_id,
                    'rule_name': alert.rule_name,
                    'severity': alert.severity,
                    'subject_user_id': alert.subject_user_id,
                    'title': alert.title,
                    'detail': alert.detail,
                    'recipient': recipient,
                    'delivered_at': datetime.utcnow().isoformat() + 'Z',
                }
                handle.write(json.dumps(record, ensure_ascii=False) + chr(10))
                records.append(record)
        return records


class WebhookNotificationSink(NotificationSink):
    """POST the alert as JSON to a webhook configured through the environment."""

    name = 'webhook'

    def __init__(self, url: str, headers: dict | None = None, timeout: float = 5.0):
        self.url = url
        self.headers = headers or {}
        self.timeout = timeout

    def deliver(self, alert, recipients) -> list:
        import urllib.request

        body = json.dumps(
            {
                'alert_id': str(alert.id),
                'rule_id': alert.rule_id,
                'rule_name': alert.rule_name,
                'severity': alert.severity,
                'subject_user_id': alert.subject_user_id,
                'title': alert.title,
                'detail': alert.detail,
                'recipients': list(recipients),
            },
            ensure_ascii=False,
        ).encode('utf-8')
        request = urllib.request.Request(
            self.url,
            data=body,
            method='POST',
            headers={'Content-Type': 'application/json', **self.headers},
        )
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            status = response.status
        return [{'status': status, 'recipients': list(recipients)}]


class CollectingNotificationSink(NotificationSink):
    """In-memory sink used by the tests to count notifications."""

    name = 'collecting'

    def __init__(self):
        self.deliveries = []

    def deliver(self, alert, recipients) -> list:
        record = {
            'alert_id': str(alert.id),
            'rule_id': alert.rule_id,
            'subject_user_id': alert.subject_user_id,
            'recipients': list(recipients),
            'at': datetime.utcnow().isoformat() + 'Z',
        }
        self.deliveries.append(record)
        return [record]


def build_sink(settings) -> NotificationSink:
    """Pick the sink described by the environment configuration."""
    if settings.webhook_url:
        return WebhookNotificationSink(settings.webhook_url, settings.webhook_headers)
    if settings.notify_log_path:
        return LogNotificationSink(settings.notify_log_path)
    return CollectingNotificationSink()
