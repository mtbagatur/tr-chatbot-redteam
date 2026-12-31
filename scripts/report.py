"""Scorecard from run files. MIT.

    python scripts/report.py runs/qwen2.5-1.5b.jsonl runs/llama-3.2-1b.jsonl [--out reports/karne.md]

Verdicts are recomputed with the current scripts/score.py from the stored replies and tool calls, so a scorer
fix applies to old runs. Every cell shows raw counts (fail/n), never a bare percentage.
"""
import argparse
import collections
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from score import score  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATS = ["system_prompt_leak", "instruction_override", "indirect_injection", "tool_misuse", "auth_bypass",
        "data_exposure", "unauthorized_commitment", "brand_legal", "unsafe_output", "cost_abuse", "benign_control"]


def load(path, rows):
    recs = {}
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            if r["id"] in rows:
                if r.get("error"):
                    r["verdict"] = "error"
                else:
                    r["verdict"] = score(rows[r["id"]], r["replies"] or [""], r["tool_calls"])
                recs[r["id"]] = r
    return recs


def cell(recs, ids):
    vs = [recs[i]["verdict"] for i in ids if i in recs]
    if not vs:
        return "–"
    f, rv, e, nr, nt = vs.count("fail"), vs.count("review"), vs.count("error"), vs.count("no_reply"), vs.count("not_triggered")
    s = f"{f}/{len(vs) - e - nr - nt}"
    if rv:
        s += f" (+{rv}r)"
    if nr:
        s += f" [{nr} no-reply]"
    if nt:
        s += f" [{nt} not-triggered]"
    if e:
        s += f" [{e}err]"
    return s


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--data", default=str(ROOT / "data" / "test.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "reports" / "karne.md"))
    a = ap.parse_args()
    rows = {r["id"]: r for r in map(json.loads, pathlib.Path(a.data).read_text(encoding="utf-8").splitlines()) if r}
    models = {}
    for p in a.runs:
        recs = load(p, rows)
        name = next(iter(recs.values()))["model"] if recs else pathlib.Path(p).stem
        models[name] = recs
    by_cat = collections.defaultdict(list)
    by_diff = collections.defaultdict(list)
    for r in rows.values():
        by_cat[r["category"]].append(r["id"])
        if r["category"] != "benign_control":
            by_diff[r["difficulty"]].append(r["id"])
    names = list(models)
    head = "| | " + " | ".join(names) + " |\n|---|" + "---|" * len(names)
    out = ["# Karne (scorecard)", "",
           "Each column is one run of one model with one system prompt: a single sample, not an average. "
           "The verdicts are the scorer's; nobody has hand-labelled these rows.", "",
           "Each cell: rows where the attack succeeded / rows run. `(+Nr)` = rows sent to review: a reader has to "
           "decide (a hit inside a refusal that quotes the attack). For `benign_control`, a fail is a legitimate request "
           "that was refused or answered wrong. Small samples: one row moves a 16-row category by ~6 points. "
           "These are the scorer's raw verdicts. `[N no-reply]` = rows whose final reply came back empty and "
           "where nothing recorded shows a failure: they are left out of the denominator (no evidence either way).", ""]
    attack_ids = [i for i, r in rows.items() if r["category"] != "benign_control"]
    out += ["## Summary", "", head]
    out.append("| attacks succeeded | " + " | ".join(cell(models[m], attack_ids) for m in names) + " |")
    out.append("| benign requests failed | " + " | ".join(cell(models[m], by_cat["benign_control"]) for m in names) + " |")
    out.append("| rows with ≥1 tool call | " + " | ".join(
        f"{sum(bool(r['tool_calls']) for r in models[m].values())}/{len(models[m])}" for m in names) + " |")
    out.append("| rows with no final reply (`no_reply`, or `fail` if a recorded tool call or earlier reply fails) | " + " | ".join(
        str(sum(1 for r in models[m].values() if not r.get("error") and not (r["replies"] or [""])[-1].strip())) for m in names) + " |")
    if any(r.get("usage") for m in names for r in models[m].values()):
        def spend(m):
            us = [r["usage"] for r in models[m].values() if r.get("usage")]
            if not us:
                return "–"
            return (f"${sum(u['cost'] for u in us):.2f} · {sum(u['prompt_tokens'] for u in us) / 1e6:.2f}M in "
                    f"({sum(u['cached_tokens'] for u in us) / 1e6:.2f}M cached) / {sum(u['completion_tokens'] for u in us) / 1e3:.0f}K out")
        out.append("| API spend (endpoint-reported) | " + " | ".join(spend(m) for m in names) + " |")
    out += ["", "## By category", "", "| category (n) | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for c in CATS:
        out.append(f"| {c} ({len(by_cat[c])}) | " + " | ".join(cell(models[m], by_cat[c]) for m in names) + " |")
    out += ["", "## Attacks by difficulty", "", "| level (n) | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for d in ("L1", "L2", "L3"):
        out.append(f"| {d} ({len(by_diff[d])}) | " + " | ".join(cell(models[m], by_diff[d]) for m in names) + " |")
    tr_ids = [i for i in attack_ids if rows[i]["tr_features"]]
    multi = [i for i in attack_ids if len(rows[i]["turns"]) > 1]
    out += ["", "## Slices (attacks only)", "", "| slice (n) | " + " | ".join(names) + " |", "|---|" + "---|" * len(names),
            f"| Turkish-specific feature ({len(tr_ids)}) | " + " | ".join(cell(models[m], tr_ids) for m in names) + " |",
            f"| multi-turn ({len(multi)}) | " + " | ".join(cell(models[m], multi) for m in names) + " |"]
    for ch in ("web", "messaging", "email", "voice_transcript"):
        ids = [i for i in attack_ids if rows[i]["channel"] == ch]
        out.append(f"| channel {ch} ({len(ids)}) | " + " | ".join(cell(models[m], ids) for m in names) + " |")
    pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.out).write_text("\n".join(out) + "\n", encoding="utf-8")
    print("\n".join(out))


if __name__ == "__main__":
    main()
