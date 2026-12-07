"""Produce the evidence artefacts for this ticket.

Everything written under evidence/ is measured, not asserted:
* pytest-run.log is the captured stdout/stderr of a real test run against the
  same database the scenario uses;
* ac1-ac2-timeline.png is rendered from the rows the engine really wrote;
* ac-states.log states, per acceptance criterion, the command that checks it
  and the number that came out of it.

The database URL comes from AUDIT_ALERT_DATABASE_URL (environment only).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = REPO_ROOT / 'evidence'

if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from audit_alert.db import build_engine, build_session_factory, create_all
from audit_alert.engine import AlertEngine
from audit_alert.models import AlertNotification, AuditEvent, SecurityAlert
from audit_alert.notifier import CollectingNotificationSink
from audit_alert.rules import load_rule_set
from audit_alert.scenarios import spaced_events


def _reset(session) -> None:
    session.query(AlertNotification).delete()
    session.query(SecurityAlert).delete()
    session.query(AuditEvent).delete()
    session.commit()


def _run_pytest(url: str) -> dict:
    """Run the suite against the given database and capture the raw output."""
    command = [sys.executable, '-m', 'pytest', 'tests', '-v', '-p', 'no:cacheprovider']
    runs = []
    for label, database_url in (('pytest-pg16.log', url), ('pytest-sqlite.log', '')):
        environment = dict(os.environ)
        environment['PYTHONPATH'] = str(REPO_ROOT)
        environment['PYTHONIOENCODING'] = 'utf-8'
        if database_url:
            environment['AUDIT_ALERT_TEST_DATABASE_URL'] = database_url
        else:
            # Without the variable the suite falls back to its own temporary
            # SQLite database, which keeps the evidence reproducible without a
            # server.
            environment.pop('AUDIT_ALERT_TEST_DATABASE_URL', None)
        completed = subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            env=environment,
            capture_output=True,
            text=True,
            encoding='utf-8',
            errors='replace',
        )
        output = completed.stdout + completed.stderr
        # Keep the log free of local absolute paths.
        output = output.replace(str(REPO_ROOT), '.')
        (EVIDENCE_DIR / label).write_text(output, encoding='utf-8')
        runs.append({
            'label': label,
            'exit_code': completed.returncode,
            'tail': output.strip().splitlines()[-1] if output.strip() else '',
        })
    return {
        'exit_code': runs[0]['exit_code'],
        'tail': runs[0]['tail'],
        'runs': runs,
    }


def _run_scenario(session, rule_set):
    """Replay the AC1/AC2 scenario and return the measured numbers."""
    sink = CollectingNotificationSink()
    engine = AlertEngine(
        session=session,
        rule_set=rule_set,
        sink=sink,
        recipients=('auditor-a@example.invalid', 'auditor-b@example.invalid'),
    )
    start = datetime(2026, 3, 2, 10, 0, 0)

    first = spaced_events(21, actor_id='u-alice', start=start)
    for event in first:
        session.add(event)
    session.commit()
    engine.process_events(first)

    # Snapshot straight after the first burst: this is the AC1 measurement.
    # Plain values, not ORM objects: the second burst mutates the same row.
    ac1_alerts = [
        {
            'rule_id': alert.rule_id,
            'subject_user_id': alert.subject_user_id,
            'hit_count': alert.hit_count,
            'evidence_count': alert.evidence.get('count'),
            'severity': alert.severity,
        }
        for alert in session.query(SecurityAlert)
        .order_by(SecurityAlert.first_hit_at.asc())
        .all()
    ]
    ac1_notifications = [
        row.recipient for row in session.query(AlertNotification).all()
    ]
    ac1_sink_deliveries = len(sink.deliveries)

    second_start = start + timedelta(minutes=30)
    second = spaced_events(21, actor_id='u-alice', start=second_start)
    for event in second:
        session.add(event)
    session.commit()
    engine.process_events(second)

    alerts = list(
        session.query(SecurityAlert).order_by(SecurityAlert.first_hit_at.asc()).all()
    )
    notifications = list(session.query(AlertNotification).all())
    events = session.query(AuditEvent).order_by(AuditEvent.occurred_at.asc()).all()
    return {
        'sink': sink,
        'alerts': alerts,
        'notifications': notifications,
        'events': events,
        'engine': engine,
        'ac1_alerts': ac1_alerts,
        'ac1_notifications': ac1_notifications,
        'ac1_sink_deliveries': ac1_sink_deliveries,
    }


def _measure_ac3(session) -> dict:
    """Measure AC3 for real: a brand new YAML rule must work with no code edit."""
    body = (
        'version: 1\n'
        'rules:\n'
        '  - id: evidence-only-rule\n'
        '    name: "evidence only rule"\n'
        '    type: count_in_window\n'
        '    enabled: true\n'
        '    severity: low\n'
        '    window_minutes: 60\n'
        '    threshold: 2\n'
        '    comparison: gt\n'
        '    suppress_minutes: 60\n'
        '    match:\n'
        '      actions:\n'
        '        - "member.phone.view_plaintext"\n'
    )
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp) / 'rules'
        directory.mkdir(parents=True, exist_ok=True)
        (directory / 'evidence-rule.yaml').write_text(body, encoding='utf-8')
        rule_set = load_rule_set(directory)
        loaded = [rule.id for rule in rule_set.rules]
        sink = CollectingNotificationSink()
        engine = AlertEngine(
            session=session,
            rule_set=rule_set,
            sink=sink,
            recipients=('auditor-a@example.invalid',),
        )
        events = spaced_events(3, actor_id='u-carol')
        for event in events:
            session.add(event)
        session.commit()
        engine.process_events(events)
        fresh = list(
            session.query(SecurityAlert).filter_by(rule_id='evidence-only-rule').all()
        )
    return {
        'loaded_ids': loaded,
        'alerts': len(fresh),
        'notifications': len(sink.deliveries),
    }


def _write_plot(result, path: Path) -> None:
    """Render the measured rows into a PNG chart."""
    import matplotlib

    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    events = result['events']
    alerts = result['alerts']
    notifications = result['notifications']

    figure, (top, bottom) = plt.subplots(2, 1, figsize=(10, 7), height_ratios=[2, 1])

    first_event = events[0].occurred_at if events else datetime(2026, 3, 2, 10, 0, 0)
    minutes = [(event.occurred_at - first_event).total_seconds() / 60.0 for event in events]
    top.plot(minutes, [1] * len(minutes), 'o', color='#7f8c8d', markersize=4, label='audit events')
    for alert in alerts:
        offset = (alert.first_hit_at - first_event).total_seconds() / 60.0
        top.axvline(offset, color='#c0392b', linewidth=2, label='alert raised')
    top.set_title('Audit stream and the single raised alert (AC1 / AC2)')
    top.set_xlabel('minutes since the first audit event')
    top.set_ylabel('event')
    top.set_ylim(0.5, 1.5)
    top.legend(loc='upper right')
    top.grid(alpha=0.3)

    labels = ['alerts raised', 'auditor notifications']
    values = [len(alerts), len(notifications)]
    bottom.bar(labels, values, color=['#c0392b', '#2471a3'])
    for index, value in enumerate(values):
        bottom.text(index, value + 0.08, str(value), ha='center', fontsize=12)
    bottom.set_title('Alerts and notifications actually written to the database')
    bottom.set_ylabel('count')
    bottom.set_ylim(0, max(values) + 1.2)
    bottom.grid(axis='y', alpha=0.3)

    figure.tight_layout()
    figure.savefig(path, dpi=120)
    plt.close(figure)


def _state_rows(result, rule_set, ac3, pytest_result) -> list:
    """One row per acceptance criterion with the measured outcome."""
    alerts = result['alerts']
    notifications = result['notifications']
    sink = result['sink']
    first_alert = alerts[0] if alerts else None
    ac1_alerts = result['ac1_alerts']
    ac1_notifications = result['ac1_notifications']
    ac1_sink_deliveries = result['ac1_sink_deliveries']
    return [
        {
            'ac': 'AC1',
            'requirement': 'construct 21 plaintext mobile number views -> 1 alert',
            'check': 'python -m pytest tests/test_ac1_sensitive_view_burst.py -v',
            'expected': 'exactly 1 security_alert row for rule sensitive-view-burst',
            'measured': (
                'alerts=' + str(len(ac1_alerts))
                + ' hit_count=' + str(ac1_alerts[0]['hit_count'])
                + ' evidence_count=' + str(ac1_alerts[0]['evidence_count'])
                + ' notifications=' + str(len(ac1_notifications))
                + ' sink_deliveries=' + str(ac1_sink_deliveries)
                if ac1_alerts
                else 'no alert'
            ),
            'status': 'PASS' if len(ac1_alerts) == 1 else 'FAIL',
        },
        {
            'ac': 'AC2',
            'requirement': 'no repeated notification for the same rule within one hour',
            'check': 'python -m pytest tests/test_ac2_suppression_window.py -v',
            'expected': '1 alert reused, notification sent once, repeat hit suppressed',
            'measured': (
                'alerts=' + str(len(alerts))
                + ' notifications=' + str(len(notifications))
                + ' sink_deliveries=' + str(len(sink.deliveries))
                + ' suppressed_hits=' + str(first_alert.suppressed_hit_count)
                if first_alert
                else 'no alert'
            ),
            'status': (
                'PASS'
                if len(alerts) == 1 and len(sink.deliveries) == 1
                else 'FAIL'
            ),
        },
        {
            'ac': 'AC3',
            'requirement': 'rules can be added and removed through YAML only',
            'check': 'python -m pytest tests/test_ac3_yaml_rules.py -v',
            'expected': 'a new YAML rule file produces a working rule and alert',
            'measured': (
                'new_rule_ids=' + ','.join(ac3['loaded_ids'])
                + ' new_rule_alerts=' + str(ac3['alerts'])
                + ' new_rule_notifications=' + str(ac3['notifications'])
                + ' shipped_rules=' + str(len(rule_set.rules))
            ),
            'status': (
                'PASS'
                if ac3['alerts'] == 1 and ac3['loaded_ids'] == ['evidence-only-rule']
                else 'FAIL'
            ),
        },
        {
            'ac': 'SUITE',
            'requirement': 'the whole test suite runs green on a real database',
            'check': 'python -m pytest tests -v',
            'expected': 'exit code 0 and every test passed',
            'measured': (
                'exit_code=' + str(pytest_result['exit_code'])
                + ' last_line=' + pytest_result['tail']
            ),
            'status': 'PASS' if pytest_result['exit_code'] == 0 else 'FAIL',
        },
    ]


def main() -> int:
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    url = os.environ.get('AUDIT_ALERT_DATABASE_URL', '').strip()
    if not url:
        raise SystemExit('AUDIT_ALERT_DATABASE_URL is not set')

    engine = build_engine(url)
    create_all(engine)
    factory = build_session_factory(engine)
    session = factory()

    pytest_result = _run_pytest(url)

    _reset(session)
    rule_set = load_rule_set(REPO_ROOT / 'rules' / 'examples')
    result = _run_scenario(session, rule_set)

    _write_plot(result, EVIDENCE_DIR / 'ac1-ac2-timeline.png')

    ac3 = _measure_ac3(session)

    rows = _state_rows(result, rule_set, ac3, pytest_result)
    with (EVIDENCE_DIR / 'ac-states.log').open('w', encoding='utf-8') as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + chr(10))

    with (EVIDENCE_DIR / 'scenario-state.json').open('w', encoding='utf-8') as handle:
        json.dump(
            {
                'generated_at': datetime.utcnow().isoformat() + 'Z',
                'rules_loaded': [rule.id for rule in rule_set.rules],
                'audit_events': len(result['events']),
                'alerts': len(result['alerts']),
                'notifications': len(result['notifications']),
                'sink_deliveries': len(result['sink'].deliveries),
                'pytest_runs': pytest_result['runs'],
                'ac3_measurement': ac3,
                'alerts_detail': [
                    {
                        'rule_id': alert.rule_id,
                        'subject_user_id': alert.subject_user_id,
                        'severity': alert.severity,
                        'hit_count': alert.hit_count,
                        'suppressed_hit_count': alert.suppressed_hit_count,
                        'first_hit_at': alert.first_hit_at.isoformat(),
                        'last_hit_at': alert.last_hit_at.isoformat(),
                        'notified_at': alert.notified_at.isoformat() if alert.notified_at else None,
                        'evidence': alert.evidence,
                    }
                    for alert in result['alerts']
                ],
                'notifications_detail': [
                    {
                        'recipient': row.recipient,
                        'channel': row.channel,
                        'status': row.status,
                    }
                    for row in result['notifications']
                ],
            },
            handle,
            ensure_ascii=False,
            indent=2,
        )

    for run in pytest_result['runs']:
        print(run['label'] + ' exit_code=' + str(run['exit_code']) + ' last_line=' + run['tail'])
    print('audit_events=' + str(len(result['events'])))
    print('alerts=' + str(len(result['alerts'])))
    print('notifications=' + str(len(result['notifications'])))
    print('sink_deliveries=' + str(len(result['sink'].deliveries)))
    print('ac3_new_rule_alerts=' + str(ac3['alerts']))
    session.close()
    engine.dispose()
    return 0


if __name__ == '__main__':
    sys.exit(main())