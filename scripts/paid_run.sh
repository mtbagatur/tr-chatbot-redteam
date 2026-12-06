#!/usr/bin/env bash
# Paid run on OpenRouter: Claude Haiku 5.5, then Claude Sonnet 5.5, under one USD cap.
# The key must already be in the environment (OPENROUTER_API_KEY); this script never reads, prints or stores it.
# Waits for a local run.py to finish first (local runs are not disturbed). Usage: bash scripts/paid_run.sh [CAP_USD]
set -u
cd "$(dirname "$0")/.."
CAP="${1:-2.85}"
PY=.venv/bin/python
URL=https://openrouter.ai/api/v1
[ -n "${OPENROUTER_API_KEY:-}" ] || { echo "STOP: OPENROUTER_API_KEY is not in the environment"; exit 2; }
while pgrep -f "scripts/run.py --base-url http://127.0.0.1" >/dev/null; do sleep 60; done
spent() { $PY -c "import json,sys,pathlib
t=0
for f in sys.argv[1:]:
    p=pathlib.Path(f)
    if p.exists(): t+=sum((json.loads(l).get('usage') or {}).get('cost',0) for l in p.read_text().splitlines() if l.strip())
print(f'{t:.4f}')" runs/anthropic_claude-haiku-5.5.jsonl runs/anthropic_claude-sonnet-5.5.jsonl; }
run() { $PY scripts/run.py --base-url "$URL" --api-key-env OPENROUTER_API_KEY --cache --retry-errors --model "$@"; rc=$?
        [ $rc -eq 3 ] && { echo "STOP: credential/payment error (401/402/403); spent \$$(spent)"; exit 3; }; return 0; }
echo "== smoke: 3 rows on Haiku"; run anthropic/claude-haiku-5.5 --limit 3 --max-cost 0.05
errs=$(grep -c '"error": "' runs/anthropic_claude-haiku-5.5.jsonl || true)
[ "$errs" -ge 3 ] && { echo "STOP: smoke rows all errored, see runs/anthropic_claude-haiku-5.5.jsonl"; exit 4; }
echo "== Haiku full"; run anthropic/claude-haiku-5.5 --max-cost 0.5
H=$(spent); echo "after Haiku: \$$H"
LEFT=$($PY -c "print(round($CAP-$H,4))")
echo "== Sonnet, cap \$$LEFT"; run anthropic/claude-sonnet-5.5 --max-cost "$LEFT"
echo "DONE: total recorded spend \$$(spent) (cap \$$CAP)"
