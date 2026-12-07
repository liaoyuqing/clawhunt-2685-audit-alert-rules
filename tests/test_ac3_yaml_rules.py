"""AC 3 -- rules are pure YAML, adding or removing one needs no code change.

Requirement text: "规则可通过 YAML 增减，无需改代码".
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
from sqlalchemy import select

from audit_alert.engine import AlertEngine
from audit_alert.models import SecurityAlert
from audit_alert.notifier import CollectingNotificationSink
from audit_alert.rules import RuleConfigError, load_rule_set
from audit_alert.scenarios import make_event, spaced_events


def _write_rules(tmp_path: Path, body: str) -> Path:
    directory = tmp_path / "rules"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "custom-rules.yaml"
    path.write_text(body, encoding="utf-8")
    return directory


def test_new_rule_in_yaml_creates_a_new_alert_without_code_change(session, clean_tables):
    """A brand new rule file produces a working rule and a working alert."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = _write_rules(
            Path(tmp),
            """
version: 1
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
""",
        )
        rule_set = load_rule_set(directory)
        assert [rule.id for rule in rule_set.rules] == ["nightly-phone-dump"]

        sink = CollectingNotificationSink()
        engine = AlertEngine(session=session, rule_set=rule_set, sink=sink, recipients=("auditor-a@example.invalid",))
        events = spaced_events(3, actor_id="u-carol")
        for event in events:
            session.add(event)
        session.commit()
        engine.process_events(events)

    alerts = list(session.scalars(select(SecurityAlert)))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "nightly-phone-dump"
    assert alerts[0].severity == "low"
    assert len(sink.deliveries) == 1


def test_removing_a_rule_from_yaml_disables_it(session, clean_tables):
    """Removing the rule file removes the behaviour, again without code."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = _write_rules(
            Path(tmp),
            """
version: 1
rules:
  - id: sensitive-view-burst
    name: "burst"
    type: count_in_window
    enabled: false
    window_minutes: 10
    threshold: 20
    comparison: gt
    suppress_minutes: 60
    match:
      actions:
        - "member.phone.view_plaintext"
""",
        )
        rule_set = load_rule_set(directory)
        assert rule_set.enabled_rules() == []

        engine = AlertEngine(session=session, rule_set=rule_set, sink=CollectingNotificationSink())
        events = spaced_events(21, actor_id="u-dave")
        for event in events:
            session.add(event)
        session.commit()
        engine.process_events(events)

    assert list(session.scalars(select(SecurityAlert))) == []


def test_retuning_the_threshold_is_pure_configuration(session, clean_tables):
    """Lowering the threshold in YAML changes the outcome with no code edit."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        directory = _write_rules(
            Path(tmp),
            """
version: 1
rules:
  - id: sensitive-view-burst
    name: "burst"
    type: count_in_window
    enabled: true
    window_minutes: 10
    threshold: 5
    comparison: gt
    suppress_minutes: 60
    match:
      actions:
        - "member.phone.view_plaintext"
""",
        )
        rule_set = load_rule_set(directory)
        engine = AlertEngine(session=session, rule_set=rule_set, sink=CollectingNotificationSink())
        events = spaced_events(6, actor_id="u-erin")
        for event in events:
            session.add(event)
        session.commit()
        engine.process_events(events)

    alerts = list(session.scalars(select(SecurityAlert)))
    assert len(alerts) == 1
    assert alerts[0].evidence["threshold"] == 5


def test_example_rule_files_load_and_expose_the_documented_rules():
    """The shipped example YAML keeps the four rules named in the requirement."""
    from audit_alert.config import default_rules_dir

    EXAMPLE_RULES_DIR = Path(default_rules_dir())

    rule_set = load_rule_set(EXAMPLE_RULES_DIR)
    ids = {rule.id for rule in rule_set.rules}
    assert {
        "sensitive-view-burst",
        "off-hours-bulk-export",
        "multi-ip-login",
        "permission-change-then-export",
    }.issubset(ids)


def test_unknown_rule_type_is_rejected(tmp_path):
    """A typo in the YAML is reported instead of being silently ignored."""
    directory = _write_rules(
        tmp_path,
        """
version: 1
rules:
  - id: broken
    name: "broken"
    type: no_such_type
    match:
      actions: ["x"]
""",
    )
    with pytest.raises(RuleConfigError):
        load_rule_set(directory)


def test_duplicate_rule_id_is_rejected(tmp_path):
    """Two rules sharing an id are a configuration error."""
    directory = _write_rules(
        tmp_path,
        """
version: 1
rules:
  - id: same-id
    name: "a"
    type: count_in_window
    window_minutes: 10
    threshold: 1
    match:
      actions: ["a"]
""",
    )
    (directory / "second.yaml").write_text(
        """
version: 1
rules:
  - id: same-id
    name: "b"
    type: count_in_window
    window_minutes: 10
    threshold: 2
    match:
      actions: ["b"]
""",
        encoding="utf-8",
    )
    with pytest.raises(RuleConfigError):
        load_rule_set(directory)