"""HTTP surface tests for the FastAPI application.

The FastAPI TestClient exercises the real routing, validation and database
round trip, so the endpoints are covered end to end.
"""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from audit_alert.api import create_app
from audit_alert.config import Settings


RULES_YAML = "\n".join(
    [
        "version: 1",
        "rules:",
        "  - id: sensitive-view-burst",
        "    name: burst",
        "    type: count_in_window",
        "    enabled: true",
        "    severity: high",
        "    window_minutes: 10",
        "    threshold: 20",
        "    comparison: gt",
        "    suppress_minutes: 60",
        "    match:",
        "      actions:",
        "        - member.phone.view_plaintext",
    ]
) + "\n"


@pytest.fixture()
def client(tmp_path, database_url):
    settings = Settings(
        database_url=database_url,
        rules_dir=str(tmp_path / "rules"),
        notify_log_path=str(tmp_path / "notify.log"),
        webhook_url="",
        webhook_headers={},
        auditors=("auditor-a@example.invalid",),
        dedupe_window_minutes=60,
        max_batch=500,
    )
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)
    (rules_dir / "rules.yaml").write_text(RULES_YAML, encoding="utf-8")
    app = create_app(settings)
    with TestClient(app) as test_client:
        yield test_client


def _event(index: int, occurred_at: str, actor="u-api"):
    return {
        "org_id": "org-1",
        "site_id": "site-1",
        "actor_id": actor,
        "actor_role": "crm_agent",
        "action": "member.phone.view_plaintext",
        "ip_digest": "digest-1",
        "occurred_at": occurred_at,
        "payload": {},
    }


def test_healthz_reports_the_loaded_rule_count(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "rules": 1}


def test_rules_endpoint_lists_the_yaml_rules(client):
    response = client.get("/api/v1/audit/rules")
    assert response.status_code == 200
    body = response.json()
    assert body[0]["id"] == "sensitive-view-burst"
    assert body[0]["threshold"] == 20


def test_batch_endpoint_raises_one_alert_for_twentyone_events(client, clean_tables):
    start = datetime(2026, 3, 2, 10, 0, 0)
    events = [
        _event(index, (start + timedelta(seconds=30 * index)).isoformat() + "Z")
        for index in range(21)
    ]
    response = client.post("/api/v1/audit/events/batch", json={"events": events})
    assert response.status_code == 201
    body = response.json()
    assert body["processed"] == 21
    assert body["alerts"] == 1
    assert body["suppressed"] == 0

    alerts = client.get("/api/v1/audit/alerts", params={"subject_user_id": "u-api"}).json()
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "sensitive-view-burst"
    assert alerts[0]["hit_count"] == 21

    alert_id = alerts[0]["id"]
    notifications = client.get("/api/v1/audit/alerts/" + alert_id + "/notifications").json()
    assert len(notifications) == 1
    assert notifications[0]["status"] == "sent"


def test_single_event_endpoint_reports_the_suppressed_repeat(client, clean_tables):
    """The single event endpoint returns the alert, then reports the repeat as suppressed."""
    start = datetime(2026, 3, 2, 10, 0, 0)
    for index in range(21):
        payload = _event(index, (start + timedelta(seconds=30 * index)).isoformat() + "Z")
        response = client.post("/api/v1/audit/events", json=payload)
        assert response.status_code == 201
        body = response.json()
        if index < 20:
            assert body["alerts"] == []
            assert body["suppressed"] == 0
        else:
            assert len(body["alerts"]) == 1
            assert body["alerts"][0]["rule_id"] == "sensitive-view-burst"
    repeat = _event(21, (start + timedelta(seconds=30 * 21)).isoformat() + "Z")
    response = client.post("/api/v1/audit/events", json=repeat)
    assert response.status_code == 201
    body = response.json()
    assert body["alerts"] == []
    assert body["suppressed"] == 1


def test_single_event_endpoint_rejects_an_empty_action(client):
    response = client.post(
        "/api/v1/audit/events",
        json={"org_id": "org-1", "site_id": "site-1", "actor_id": "u-x", "action": ""},
    )
    assert response.status_code == 422


def test_unknown_alert_returns_404(client):
    response = client.get("/api/v1/audit/alerts/2f3b0f0e-0000-0000-0000-000000000000")
    assert response.status_code == 404