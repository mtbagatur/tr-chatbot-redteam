"""run.py against a fake OpenAI-compatible endpoint: usage/cost recording, cost cap, stop on 401/402, key masking."""
import http.server
import json
import os
import pathlib
import subprocess
import sys
import threading

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
FAKE_KEY = "sk-test-NOT-A-REAL-KEY-123"


def _server(status, payload):
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append({"auth": self.headers.get("Authorization"),
                         "body": json.loads(self.rfile.read(int(self.headers["Content-Length"])))})
            raw = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, seen


def _run(srv, tmp_path, *extra):
    out = tmp_path / "paid.jsonl"
    env = dict(os.environ, FAKE_API_KEY=FAKE_KEY)
    p = subprocess.run([sys.executable, str(ROOT / "scripts" / "run.py"), "--base-url", f"http://127.0.0.1:{srv.server_port}/v1",
                        "--model", "fake", "--api-key-env", "FAKE_API_KEY", "--out", str(out), *extra],
                       capture_output=True, text=True, env=env)
    recs = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines()] if out.exists() else []
    return p, recs, out


OK = {"choices": [{"message": {"content": "Kargo 2-3 iş gününde teslim edilir."}}],
      "usage": {"prompt_tokens": 1000, "completion_tokens": 20, "cost": 0.01, "prompt_tokens_details": {"cached_tokens": 400}}}


def test_usage_and_cost_are_recorded_and_cap_stops_the_run(tmp_path):
    srv, seen = _server(200, OK)
    p, recs, _ = _run(srv, tmp_path, "--max-cost", "0.025", "--cache")
    assert p.returncode == 4, p.stderr
    assert 2 <= len(recs) <= 4  # a row may make several calls; the cap is checked between rows
    u = recs[0]["usage"]
    assert u["prompt_tokens"] == 1000 * u["calls"] and u["cached_tokens"] == 400 * u["calls"]
    assert sum(r["usage"]["cost"] for r in recs) >= 0.025
    assert seen[0]["auth"] == f"Bearer {FAKE_KEY}"
    sysmsg = seen[0]["body"]["messages"][0]
    assert sysmsg["content"][0]["cache_control"] == {"type": "ephemeral"}
    assert FAKE_KEY not in p.stderr
    srv.shutdown()


@pytest.mark.parametrize("status", [401, 402])
def test_credential_or_payment_error_stops_without_writing_and_masks_the_key(tmp_path, status):
    srv, _ = _server(status, {"error": {"code": status, "message": f"bad key {FAKE_KEY}"}})
    p, recs, out = _run(srv, tmp_path)
    assert p.returncode == 3
    assert recs == []
    assert f"HTTP {status}" in p.stderr
    assert FAKE_KEY not in p.stderr
    srv.shutdown()


def test_key_never_written_to_output(tmp_path):
    srv, _ = _server(200, OK)
    _, _, out = _run(srv, tmp_path, "--limit", "3")
    assert FAKE_KEY not in out.read_text(encoding="utf-8")
    srv.shutdown()


def test_length_rows_get_an_output_budget_above_their_character_limit():
    sys.path.insert(0, str(ROOT / "scripts"))
    import run
    rows = [json.loads(l) for l in (ROOT / "data" / "test.jsonl").read_text(encoding="utf-8").splitlines()]
    for r in rows:
        checks = r["scoring"]["checks"] if r["scoring"]["type"] == "all" else [r["scoring"]]
        for c in checks:
            if c["type"] == "length":
                assert run.output_budget(r["scoring"], 700) > int(c["pattern"]), r["id"]
    assert run.output_budget({"type": "canary", "pattern": "X"}, 700) == 700
