"""Shared pytest fixtures.

The default backend is a temporary SQLite file so the unit tests stay fast and
self contained. Set AUDIT_ALERT_TEST_DATABASE_URL to point the same suite at
PostgreSQL 16 instead; the schema and the assertions are backend agnostic.
"""

from __future__ import annotations

import os
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from audit_alert.db import build_engine, build_session_factory, create_all
from audit_alert.engine import AlertEngine
from audit_alert.models import AuditEvent
from audit_alert.notifier import CollectingNotificationSink
from audit_alert.rules import load_rule_set

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_RULES_DIR = REPO_ROOT / 'rules' / 'examples'


@pytest.fixture(scope='session')
def database_url() -> str:
    url = os.environ.get('AUDIT_ALERT_TEST_DATABASE_URL', '').strip()
    if url:
        return url
    handle, path = tempfile.mkstemp(suffix='.db')
    os.close(handle)
    return 'sqlite:///' + path


@pytest.fixture(scope='session')
def engine(database_url):
    engine = build_engine(database_url)
    create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture()
def session(engine) -> Session:
    factory = build_session_factory(engine)
    session = factory()
    yield session
    session.rollback()
    session.close()


@pytest.fixture()
def rule_set():
    return load_rule_set(EXAMPLE_RULES_DIR)


@pytest.fixture()
def sink() -> CollectingNotificationSink:
    return CollectingNotificationSink()


@pytest.fixture()
def alert_engine(session, rule_set, sink) -> AlertEngine:
    return AlertEngine(
        session=session,
        rule_set=rule_set,
        sink=sink,
        recipients=('auditor-a@example.invalid', 'auditor-b@example.invalid'),
    )


@pytest.fixture()
def clean_tables(engine):
    """Delete every row so each test starts from a known state."""
    from audit_alert.models import AlertNotification, AuditEvent, SecurityAlert

    factory = build_session_factory(engine)
    session = factory()
    for model in (AlertNotification, SecurityAlert, AuditEvent):
        session.query(model).delete()
    session.commit()
    session.close()
    yield
