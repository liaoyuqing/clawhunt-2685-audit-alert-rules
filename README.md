"""Audit-driven anomaly alert rule engine (S2-AUDIT-008).

Stage ii / module audit log of the membership space platform: a rule engine
that watches the audit stream and raises a security alert when an operator
behaves abnormally.

## What it does

1. Audit records arrive from the platform audit module (stubbed through the
   HTTP API in this ticket).
2. Every enabled YAML rule is evaluated against the record plus the audit
   history of the same actor.
3. A match creates a row in `security_alert` and notifies the auditors.
4. The same rule for the same subject user stays quiet for one hour: the
   running alert is reused, the hit counter grows and no second
   notification is sent.

The four example rules required by the brief live in
`rules/examples/audit-rules.yaml`:

| rule id | what it detects |
| --- | --- |
| `sensitive-view-burst` | more than 20 clear-text mobile number views by one user in 10 minutes |
| `off-hours-bulk-export` | a bulk member export outside working hours |
| `multi-ip-login` | one account logging in from several IP digests in 15 minutes |
| `permission-change-then-export` | an export right after a permission change |

## Layout

```
audit_alert/           engine package
  rules.py             YAML loader and rule schema
  evaluators.py        one pure evaluator per rule type
  engine.py            alert creation, suppression window, notification
  models.py            SQLAlchemy 2 models (audit_event, security_alert, alert_notification)
  api.py               FastAPI endpoints
  notifier.py          notification sinks (log file, webhook, in-memory)
  ingest.py            maps raw audit records onto the event table
  scenarios.py         reusable event builders
rules/examples/        the shipped example rules
migrations/            Alembic migration (0001_initial)
scripts/run_evidence.py regenerates everything under evidence/
scripts/reverse_control.py breaks the guards on purpose and captures the red run
tests/                 pytest suite
```

## Requirements

- Python 3.11+
- PostgreSQL 16 (production). The test suite also runs on SQLite so it stays
  self contained.

```bash
pip install -r requirements.txt
```

## Configuration

Every setting is read from the environment; nothing is hard coded and no
credential is stored in the repository.

| variable | meaning | default |
| --- | --- | --- |
| `AUDIT_ALERT_DATABASE_URL` | SQLAlchemy URL of the audit database | required |
| `AUDIT_ALERT_RULES_DIR` | directory or file with the rule YAML | `rules/examples` |
| `AUDIT_ALERT_AUDITORS` | comma separated auditor recipients | `auditor-of:<org_id>` |
| `AUDIT_ALERT_NOTIFY_LOG_PATH` | file the log sink appends to | unset |
| `AUDIT_ALERT_WEBHOOK_URL` | webhook the alert is POSTed to | unset |
| `AUDIT_ALERT_WEBHOOK_HEADERS_JSON` | extra webhook headers as JSON | unset |
| `AUDIT_ALERT_TEST_DATABASE_URL` | database the test suite runs against | temporary SQLite file |

## Database

```bash
export AUDIT_ALERT_DATABASE_URL='postgresql+psycopg://user:password@host:5432/audit'
alembic upgrade head
```

The three tables follow the platform conventions: `id` is a UUID, every table
carries `org_id`, `site_id`, `created_at`, `created_by`, `updated_at` and
`deleted_at` for soft deletes, and money is stored as integer cents
(`amount_cents`).

## Running the tests

```bash
python -m pytest tests -v
```

Against PostgreSQL 16:

```bash
export AUDIT_ALERT_TEST_DATABASE_URL='postgresql+psycopg://user:password@host:5432/audit'
python -m pytest tests -v
```

Expected output:

```
============================= 23 passed in 8.13s =============================
```

## Running the service

```bash
export AUDIT_ALERT_DATABASE_URL='postgresql+psycopg://user:password@host:5432/audit'
export AUDIT_ALERT_RULES_DIR='rules/examples'
export AUDIT_ALERT_AUDITORS='auditor-a@example.invalid,auditor-b@example.invalid'
uvicorn audit_alert.api:build_default_app --factory --port 8000
```

The service listens on the port given to uvicorn (eight thousand in the example
above); bind it to the interface the platform gateway expects.

Endpoints:

| method | path | purpose |
| --- | --- | --- |
| `GET` | `/healthz` | liveness and the number of loaded rules |
| `GET` | `/api/v1/audit/rules` | the rules currently in effect |
| `POST` | `/api/v1/audit/events` | ingest one audit record |
| `POST` | `/api/v1/audit/events/batch` | ingest a batch of audit records |
| `GET` | `/api/v1/audit/alerts` | list alerts, filterable by rule and user |
| `GET` | `/api/v1/audit/alerts/{id}` | one alert with its evidence |
| `GET` | `/api/v1/audit/alerts/{id}/notifications` | the notification trail |

## Changing the rules

The rules are configuration, not code. To add, remove or retune a rule:

1. edit a YAML file in the rules directory (or drop a new file in);
2. restart the service so it reloads the rule set;
3. confirm with `GET /api/v1/audit/rules`.

No Python file has to be touched. A rule id that already exists is a
configuration error and is reported at start-up instead of being silently
ignored.

Example rule:

```yaml
rules:
  - id: nightly-phone-dump
    name: "夜间手机号批量查看"
    type: count_in_window
    enabled: true
    severity: low
    window_minutes: 60
    threshold: 2
    comparison: gt
    suppress_minutes: 60
    match:
      actions:
        - "member.phone.view_plaintext"
```

## Integration points (stubs)

This ticket has no dependency on other tickets, so the audit stream is
consumed through a stub:

- `POST /api/v1/audit/events` accepts one record with the field names the
  audit module publishes (`org_id`, `site_id`, `actor_id`, `actor_role`,
  `action`, `ip_digest`, `occurred_at`, `payload`).
- `audit_alert.ingest.event_from_payload` is the single place that maps those
  fields onto the `audit_event` table; swap it when the real audit module
  lands.
- `audit_alert.notifier.WebhookNotificationSink` posts to the platform
  notification service; until that service exists, the log sink appends one
  JSON line per delivered notification to
  `AUDIT_ALERT_NOTIFY_LOG_PATH`.

## Evidence

`evidence/` holds the artefacts produced by a real run:

- `pytest-pg16.log`: the captured output of the test suite against
  PostgreSQL 16;
- `pytest-sqlite.log`: the captured output of the same suite against the
  built in SQLite fallback, so the evidence stays reproducible without a
  server;
- `ac-states.log`: one line per acceptance criterion with the command that
  checks it, the expected value and the measured outcome;
- `scenario-state.json`: the rows the engine really wrote to the database;
- `ac1-ac2-timeline.png`: the audit stream and the raised alert, rendered
  from those rows;
- `reverse-control.log`: the deliberately broken run per acceptance criterion.
  Each mutation turns the matching test file red, which shows the checks
  really bite instead of only proving that nothing raised.

Regenerate them with:

```bash
export AUDIT_ALERT_DATABASE_URL='postgresql+psycopg://user:password@host:5432/audit'
python scripts/run_evidence.py
```

The script runs the test suite itself, replays the scenario against the same
database and writes every number it measured. Nothing in `evidence/` is
written by hand.

To reproduce the reverse control:

```bash
python scripts/reverse_control.py
```

It breaks one rule at a time (burst threshold, suppression window, YAML
loader), runs the matching acceptance test file and records the red output
in `evidence/reverse-control.log`. The working tree is restored afterwards.

## Test data

All data is fictional: users are `u-alice`, `u-bob`, ... and recipients use
the reserved `.invalid` domain. No real person, member company or personal
information appears anywhere in the repository.