"""FastAPI surface of the audit alert engine.

The endpoints are deliberately thin: they translate HTTP into engine calls.
The audit stream itself is an external dependency, so events arrive through
POST /api/v1/audit/events (a stub of the audit module contract) and through
POST /api/v1/audit/events/batch.
"""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from audit_alert.config import load_settings
from audit_alert.db import build_engine, build_session_factory, create_all
from audit_alert.engine import AlertEngine, serialize_alert
from audit_alert.ingest import event_from_payload
from audit_alert.models import AlertNotification, SecurityAlert
from audit_alert.notifier import build_sink
from audit_alert.rules import load_rule_set


class EventIn(BaseModel):
    """One audit record as published by the audit stream."""

    org_id: str = Field(min_length=1, max_length=64)
    site_id: str = Field(min_length=1, max_length=64)
    actor_id: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=128)
    actor_role: str = Field(default='', max_length=64)
    target_type: str = Field(default='', max_length=64)
    target_id: str = Field(default='', max_length=64)
    ip_digest: str = Field(default='', max_length=128)
    user_agent: str = Field(default='', max_length=256)
    occurred_at: str = Field(default='')
    amount_cents: int = 0
    payload: dict = Field(default_factory=dict)


class BatchIn(BaseModel):
    events: list = Field(default_factory=list)


def create_app(settings=None) -> FastAPI:
    """Build the FastAPI application."""
    settings = settings or load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        engine = build_engine(settings.database_url)
        create_all(engine)
        app.state.engine = engine
        app.state.session_factory = build_session_factory(engine)
        app.state.rule_set = load_rule_set(settings.rules_dir)
        app.state.sink = build_sink(settings)
        app.state.settings = settings
        yield
        engine.dispose()

    app = FastAPI(title='Audit Anomaly Alert Engine', version='1.0.0', lifespan=lifespan)

    def session_dependency():
        session = app.state.session_factory()
        try:
            yield session
        finally:
            session.close()

    def engine_dependency(session: Session = Depends(session_dependency)):
        return AlertEngine(
            session=session,
            rule_set=app.state.rule_set,
            sink=app.state.sink,
            recipients=settings.auditors,
        )

    @app.get('/healthz')
    def healthz():
        return {'status': 'ok', 'rules': len(app.state.rule_set)}

    @app.get('/api/v1/audit/rules')
    def list_rules():
        return [
            {
                'id': rule.id,
                'name': rule.name,
                'type': rule.type,
                'enabled': rule.enabled,
                'severity': rule.severity,
                'window_minutes': rule.window_minutes,
                'threshold': rule.threshold,
                'suppress_minutes': rule.suppress_minutes,
            }
            for rule in app.state.rule_set.rules
        ]

    @app.post('/api/v1/audit/events', status_code=201)
    def ingest_event(body: EventIn, engine: AlertEngine = Depends(engine_dependency)):
        session = engine.session
        event = event_from_payload(body.model_dump())
        session.add(event)
        session.commit()
        session.refresh(event)
        outcome = engine.process_event(event)
        return {
            'event_id': str(event.id),
            'alerts': [serialize_alert(alert) for alert in outcome.alerts],
            'suppressed': len(outcome.suppressed),
            'notified': len(outcome.notifications),
        }

    @app.post('/api/v1/audit/events/batch', status_code=201)
    def ingest_batch(body: BatchIn, engine: AlertEngine = Depends(engine_dependency)):
        session = engine.session
        created = []
        for raw in body.events:
            event = event_from_payload(raw)
            session.add(event)
            session.flush()
            created.append(event)
        session.commit()
        outcomes = engine.process_events(created)
        return {
            'processed': len(outcomes),
            'alerts': sum(len(outcome.alerts) for outcome in outcomes),
            'suppressed': sum(len(outcome.suppressed) for outcome in outcomes),
        }

    @app.get('/api/v1/audit/alerts')
    def list_alerts(
        rule_id: str | None = Query(default=None),
        subject_user_id: str | None = Query(default=None),
        session: Session = Depends(session_dependency),
    ):
        statement = select(SecurityAlert).where(SecurityAlert.deleted_at.is_(None))
        if rule_id:
            statement = statement.where(SecurityAlert.rule_id == rule_id)
        if subject_user_id:
            statement = statement.where(SecurityAlert.subject_user_id == subject_user_id)
        statement = statement.order_by(SecurityAlert.first_hit_at.asc())
        return [serialize_alert(alert) for alert in session.scalars(statement)]

    def _alert_uuid(alert_id: str) -> uuid.UUID:
        try:
            return uuid.UUID(alert_id)
        except ValueError:
            raise HTTPException(status_code=404, detail='alert not found')

    @app.get('/api/v1/audit/alerts/{alert_id}')
    def get_alert(alert_id: str, session: Session = Depends(session_dependency)):
        alert = session.get(SecurityAlert, _alert_uuid(alert_id))
        if alert is None:
            raise HTTPException(status_code=404, detail='alert not found')
        return serialize_alert(alert)

    @app.get('/api/v1/audit/alerts/{alert_id}/notifications')
    def get_notifications(alert_id: str, session: Session = Depends(session_dependency)):
        statement = (
            select(AlertNotification)
            .where(AlertNotification.alert_id == _alert_uuid(alert_id))
            .order_by(AlertNotification.created_at.asc())
        )
        return [
            {
                'id': str(row.id),
                'channel': row.channel,
                'recipient': row.recipient,
                'status': row.status,
                'detail': row.detail,
                'created_at': row.created_at.isoformat() + 'Z',
            }
            for row in session.scalars(statement)
        ]

    return app


def build_default_app() -> FastAPI:
    """Entry point used by uvicorn audit_alert.api:build_default_app --factory."""
    return create_app()