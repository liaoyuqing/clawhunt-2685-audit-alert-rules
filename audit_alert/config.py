"""Runtime configuration. Every value is read from environment variables only;
no secret or host address is stored in the repository."""

import json
import os
from dataclasses import dataclass
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parent


@dataclass(frozen=True)
class Settings:
    database_url: str
    rules_dir: str
    notify_log_path: str
    webhook_url: str
    webhook_headers: dict
    auditors: tuple
    dedupe_window_minutes: int
    max_batch: int


def default_rules_dir() -> str:
    return str(PROJECT_ROOT / 'rules' / 'examples')


def _split(value):
    if not value:
        return []
    return [item.strip() for item in value.split(',') if item.strip()]


def load_settings(env=None) -> Settings:
    env = os.environ if env is None else env
    headers = {}
    raw_headers = env.get('AUDIT_ALERT_WEBHOOK_HEADERS_JSON', '').strip()
    if raw_headers:
        headers = json.loads(raw_headers)
    return Settings(
        database_url=env.get('AUDIT_ALERT_DATABASE_URL', '').strip(),
        rules_dir=env.get('AUDIT_ALERT_RULES_DIR', '').strip() or default_rules_dir(),
        notify_log_path=env.get('AUDIT_ALERT_NOTIFY_LOG_PATH', '').strip(),
        webhook_url=env.get('AUDIT_ALERT_WEBHOOK_URL', '').strip(),
        webhook_headers=headers,
        auditors=tuple(_split(env.get('AUDIT_ALERT_AUDITORS', ''))),
        dedupe_window_minutes=int(env.get('AUDIT_ALERT_DEDUPE_MINUTES', '60') or 60),
        max_batch=int(env.get('AUDIT_ALERT_MAX_BATCH', '500') or 500),
    )
