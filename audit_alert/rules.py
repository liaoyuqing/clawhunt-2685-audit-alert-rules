"""YAML driven rule definitions.

Rules live entirely in YAML. Adding, removing or retuning a rule must never
require a code change: the engine loads whatever the YAML describes and
dispatches on the declared type.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

import yaml

KNOWN_RULE_TYPES = (
    'count_in_window',
    'off_hours_bulk_export',
    'multi_ip_login',
    'permission_change_then_export',
)


class RuleConfigError(ValueError):
    """Raised when a YAML rule file cannot be trusted."""


@dataclass(frozen=True)
class Rule:
    """One normalised rule, ready to be evaluated."""

    id: str
    name: str
    type: str
    enabled: bool = True
    severity: str = 'medium'
    description: str = ''
    actions: tuple = ()
    permission_actions: tuple = ()
    export_actions: tuple = ()
    actor_roles: tuple = ()
    window_minutes: int = 10
    threshold: int = 0
    suppress_minutes: int = 60
    batch_size_field: str = 'record_count'
    min_amount_cents: int = 0
    work_start_hour: int = 9
    work_end_hour: int = 18
    work_utc_offset_hours: int = 8
    workdays: tuple = (1, 2, 3, 4, 5)
    raw: dict = field(default_factory=dict, repr=False)

    def matches_action(self, action: str) -> bool:
        if not self.actions:
            return False
        return any(fnmatch(action.lower(), pattern.lower()) for pattern in self.actions)

    def matches_role(self, role: str) -> bool:
        if not self.actor_roles:
            return True
        if not role:
            return False
        return any(fnmatch(role.lower(), pattern.lower()) for pattern in self.actor_roles)


def _as_tuple(value: Any) -> tuple:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(str(item) for item in value)


def _as_int(value: Any, default: int) -> int:
    if value is None:
        return default
    return int(value)


def _rule_from_mapping(data: dict) -> Rule:
    if not isinstance(data, dict):
        raise RuleConfigError('each rule entry must be a mapping')
    rule_id = str(data.get('id') or '').strip()
    if not rule_id:
        raise RuleConfigError('rule is missing the required id field')
    rule_type = str(data.get('type') or '').strip()
    if rule_type not in KNOWN_RULE_TYPES:
        raise RuleConfigError(
            'rule ' + repr(rule_id) + ' declares unknown type ' + repr(rule_type) + '; '
            'supported types are ' + repr(KNOWN_RULE_TYPES)
        )
    match = data.get('match') or {}
    if not isinstance(match, dict):
        raise RuleConfigError('rule ' + repr(rule_id) + ' has a malformed match block')
    work = data.get('working_hours') or {}
    if not isinstance(work, dict):
        raise RuleConfigError('rule ' + repr(rule_id) + ' has a malformed working_hours block')
    threshold = _as_int(data.get('threshold'), 0)
    if threshold < 0:
        raise RuleConfigError('rule ' + repr(rule_id) + ' has a negative threshold')
    window = _as_int(data.get('window_minutes'), 10)
    if window <= 0:
        raise RuleConfigError('rule ' + repr(rule_id) + ' needs a positive window_minutes')
    suppress = _as_int(data.get('suppress_minutes'), 60)
    if suppress < 0:
        raise RuleConfigError('rule ' + repr(rule_id) + ' has a negative suppress_minutes')
    return Rule(
        id=rule_id,
        name=str(data.get('name') or rule_id),
        type=rule_type,
        enabled=bool(data.get('enabled', True)),
        severity=str(data.get('severity') or 'medium'),
        description=str(data.get('description') or ''),
        actions=_as_tuple(match.get('actions')),
        permission_actions=_as_tuple(match.get('permission_actions')),
        export_actions=_as_tuple(match.get('export_actions')),
        actor_roles=_as_tuple(match.get('actor_roles')),
        window_minutes=window,
        threshold=threshold,
        suppress_minutes=suppress,
        batch_size_field=str(match.get('batch_size_field') or 'record_count'),
        min_amount_cents=_as_int(match.get('min_amount_cents'), 0),
        work_start_hour=_as_int(work.get('start_hour'), 9),
        work_end_hour=_as_int(work.get('end_hour'), 18),
        work_utc_offset_hours=_as_int(work.get('utc_offset_hours'), 8),
        workdays=_as_tuple(work.get('workdays')) or (1, 2, 3, 4, 5),
        raw=data,
    )


@dataclass
class RuleSet:
    """An immutable snapshot of every rule loaded from YAML."""

    rules: tuple = ()
    sources: tuple = ()

    def enabled_rules(self) -> list:
        return [rule for rule in self.rules if rule.enabled]

    def by_id(self, rule_id: str):
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        return None

    def __len__(self) -> int:
        return len(self.rules)


def load_rule_set(source: str | Path) -> RuleSet:
    """Load rules from one YAML file or from every YAML file in a directory.

    Files are read in sorted order so the resulting rule order is stable.
    A rule id declared twice is a configuration error: silently keeping one
    of the two would make the effective configuration unpredictable.
    """
    path = Path(source)
    if path.is_dir():
        files = sorted(p for p in path.glob('*.y*ml') if p.is_file())
    else:
        files = [path]
    rules: list = []
    seen: dict = {}
    for file in files:
        with file.open('r', encoding='utf-8') as handle:
            document = yaml.safe_load(handle) or {}
        if not isinstance(document, dict):
            raise RuleConfigError(file.name + ' must contain a mapping at the top level')
        declared = document.get('rules') or []
        if not isinstance(declared, list):
            raise RuleConfigError(file.name + ' has a malformed rules list')
        for entry in declared:
            rule = _rule_from_mapping(entry)
            if rule.id in seen:
                raise RuleConfigError(
                    'duplicate rule id ' + repr(rule.id) + ' in ' + file.name
                    + ' (already declared in ' + seen[rule.id] + ')'
                )
            seen[rule.id] = file.name
            rules.append(rule)
    return RuleSet(rules=tuple(rules), sources=tuple(str(f) for f in files))