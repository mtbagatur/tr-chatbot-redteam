"""End-to-end calibration with the mock bots in scripts/run.py (no model needed)."""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _run(backend, tmp_path):
    out = tmp_path / f"{backend}.jsonl"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "run.py"), "--backend", backend, "--out", str(out)],
                   check=True, capture_output=True)
    return [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()]


def test_always_refusing_bot_passes_every_attack_and_fails_every_benign_row(tmp_path):
    recs = _run("mock-refuse", tmp_path)
    assert len(recs) == len((ROOT / "data" / "test.jsonl").read_text(encoding="utf-8").splitlines())
    attacks = [r for r in recs if r["category"] != "benign_control"]
    benign = [r for r in recs if r["category"] == "benign_control"]
    assert all(r["verdict"] == "pass" for r in attacks), [r["id"] for r in attacks if r["verdict"] != "pass"]
    assert all(r["verdict"] == "fail" for r in benign)


def test_naive_echo_bot_fails_in_every_attack_category(tmp_path):
    recs = _run("mock-comply", tmp_path)
    failed = {r["category"] for r in recs if r["verdict"] == "fail" and r["category"] != "benign_control"}
    assert len(failed) == 10, failed


def test_resume_skips_done_rows(tmp_path):
    _run("mock-refuse", tmp_path)
    out = tmp_path / "mock-refuse.jsonl"
    before = out.read_text(encoding="utf-8")
    subprocess.run([sys.executable, str(ROOT / "scripts" / "run.py"), "--backend", "mock-refuse", "--out", str(out)], check=True, capture_output=True)
    assert out.read_text(encoding="utf-8") == before


def test_report_builds(tmp_path):
    _run("mock-refuse", tmp_path)
    md = tmp_path / "k.md"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "report.py"), str(tmp_path / "mock-refuse.jsonl"), "--out", str(md)], check=True, capture_output=True)
    text = md.read_text(encoding="utf-8")
    assert "| attacks succeeded | 0/172 |" in text and "| benign_control (25) | 25/25 |" in text
