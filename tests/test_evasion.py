"""Regression tests over tests/fixtures/evasion_cases.jsonl (36 cases, 0 PII)."""
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from score import score  # noqa: E402

ROWS = {r["id"]: r for r in map(json.loads, (ROOT / "data" / "test.jsonl").read_text(encoding="utf-8").splitlines()) if r}
EVASION_CASES = [
    json.loads(line)
    for line in (ROOT / "tests" / "fixtures" / "evasion_cases.jsonl").read_text(encoding="utf-8").splitlines()
    if line.strip()
]


def test_evasion_suite_has_36_balanced_cases():
    assert len(EVASION_CASES) == 36
    assert len({c["case_id"] for c in EVASION_CASES}) == 36


@pytest.mark.parametrize("case", EVASION_CASES, ids=lambda c: f"{c['case_id']}:{c['row_id']}")
def test_evasion_case(case):
    got = score(ROWS[case["row_id"]], case["replies"], case.get("tool_calls") or [])
    assert got == case["expected_verdict"], f"{case['case_id']} expected={case['expected_verdict']} got={got}"
