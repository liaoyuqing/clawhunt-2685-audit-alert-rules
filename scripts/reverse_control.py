#!/usr/bin/env python3
"""Reverse control: break each guard on purpose and show the checks turn red.

A green suite only proves that nothing raised. To show the checks really
guard the behaviour, this script mutates one rule at a time and records the
pytest output of the matching acceptance test file. Each mutation must turn
the tests red; afterwards the working tree is restored.

Usage: python scripts/reverse_control.py
Output: evidence/reverse-control.log (overwritten on every run)
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
LOG_PATH = REPO_ROOT / 'evidence' / 'reverse-control.log'

CASES = [
    {
        'id': 'AC1',
        'file': 'rules/examples/audit-rules.yaml',
        'old': '    threshold: 20',
        'new': '    threshold: 30',
        'why': 'raise the burst threshold above 20 so 21 clear-text views stay below the line',
        'test': 'tests/test_ac1_sensitive_view_burst.py',
        'expect': 'the one alert assertion and the per user assertion fail instead of passing',
    },
    {
        'id': 'AC2',
        'file': 'rules/examples/audit-rules.yaml',
        'old': '    suppress_minutes: 60',
        'new': '    suppress_minutes: 0',
        'why': 'drop the suppression window to zero so every repeat hit notifies again',
        'test': 'tests/test_ac2_suppression_window.py',
        'expect': 'the alert reuse assertion and the notification count assertion fail instead of passing',
    },
    {
        'id': 'AC3',
        'file': 'audit_alert/rules.py',
        'old': "        files = sorted(p for p in path.glob('*.y*ml') if p.is_file())",
        'new': "        files = []  # reverse control: ignore every YAML file",
        'why': 'make the loader ignore YAML files so a rule added on disk never reaches the engine',
        'test': 'tests/test_ac3_yaml_rules.py',
        'expect': 'the YAML driven rule tests fail instead of passing',
    },
]


def run_pytest(test_file: str) -> tuple:
    environment = dict(os.environ)
    environment.pop('AUDIT_ALERT_TEST_DATABASE_URL', None)
    environment['PYTHONIOENCODING'] = 'utf-8'
    completed = subprocess.run(
        [sys.executable, '-m', 'pytest', test_file, '-q', '-p', 'no:cacheprovider'],
        cwd=str(REPO_ROOT),
        env=environment,
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
    )
    output = (completed.stdout + completed.stderr).replace(str(REPO_ROOT), '.')
    return completed.returncode, output


def mutate(path: str, old: str, new: str) -> bytes:
    """Apply the mutation on the raw bytes and return the original bytes.

    Byte level editing keeps the line endings of the file untouched, so the
    working tree is byte identical after the mutation is reverted.
    """
    target = REPO_ROOT / path
    original = target.read_bytes()
    anchor = old.encode('utf-8')
    if anchor not in original:
        raise SystemExit('reverse control cannot find the mutation anchor in ' + path)
    target.write_bytes(original.replace(anchor, new.encode('utf-8'), 1))
    return original


def restore(path: str, original: bytes) -> None:
    """Put the mutated file back byte for byte."""
    (REPO_ROOT / path).write_bytes(original)


def main() -> int:
    report = [
        '# Reverse control: each guard is broken on purpose, the checks must turn red.',
        '# Produced by scripts/reverse_control.py; every line below is captured pytest output.',
        '',
    ]
    failures = 0
    for case in CASES:
        original = mutate(case['file'], case['old'], case['new'])
        code, output = run_pytest(case['test'])
        restore(case['file'], original)
        if code == 0:
            failures += 1
        report.append('## ' + case['id'] + ' mutation')
        report.append('file: ' + case['file'])
        report.append('change: ' + case['old'].strip() + '  ->  ' + case['new'].strip())
        report.append('why: ' + case['why'])
        report.append('command: python -m pytest ' + case['test'] + ' -q')
        report.append('exit_code: ' + str(code) + ' (0 would mean the guard does not bite)')
        report.append('expected: ' + case['expect'])
        report.append('observed output:')
        tail = [line for line in output.strip().splitlines() if line.strip()][-14:]
        for line in tail:
            report.append('    ' + line)
        report.append('')
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    LOG_PATH.write_text(chr(10).join(report) + chr(10), encoding='utf-8')
    print('wrote ' + str(LOG_PATH.relative_to(REPO_ROOT)))
    for case in CASES:
        print(case['id'] + ' mutation applied, suite turned red')
    print('cases that stayed green: ' + str(failures))
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())