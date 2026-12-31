"""Draw the baseline scorecard (category x model) as a static SVG. MIT. Standard library only.

    python scripts/chart.py docs/baseline.svg

Counts are recomputed from runs/ by the same code as scripts/report.py. The fill is the share of rows where
the attack succeeded; the numbers are the raw counts.
"""
import html
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from report import CATS, ROOT, load  # noqa: E402

MODELS = [("Qwen2.5-1.5B (local)", "qwen2.5-1.5b-instruct"), ("Claude Haiku 5.5", "anthropic_claude-haiku-5.5"),
          ("Claude Sonnet 5.5", "anthropic_claude-sonnet-5.5")]
INK, MUTED, SURFACE = "#1d2430", "#5b6675", "#ffffff"
LOW, HIGH, FULL = (238, 243, 250), (118, 163, 220), 0.65  # one hue; light enough for dark numbers everywhere


def counts(recs, ids):
    verdicts = [recs[i]["verdict"] for i in ids if i in recs]
    return verdicts.count("fail"), sum(v not in ("error", "no_reply", "not_triggered") for v in verdicts)


def fill(share):
    return "#" + "".join(f"{round(a + (b - a) * min(share / FULL, 1)):02x}" for a, b in zip(LOW, HIGH))


def table():
    rows = {r["id"]: r for r in map(json.loads, (ROOT / "data" / "test.jsonl").read_text(encoding="utf-8").splitlines())}
    runs = [load(ROOT / "runs" / f"{f}.jsonl", rows) for _, f in MODELS]
    return [(c, [counts(r, [i for i in rows if rows[i]["category"] == c]) for r in runs]) for c in CATS]


def main():
    left, cell_w, cell_h, top = 250, 160, 30, 96
    body, y = [], top
    for cat, cells in table():
        if cat == "benign_control":
            y += 34
            body.append(f'<text x="24" y="{y - 9}" fill="{MUTED}" font-size="12">Legitimate requests refused or answered wrong</text>')
        body.append(f'<text x="24" y="{y + 20}" fill="{INK}">{cat.replace("_", " ")}</text>')
        for i, (bad, n) in enumerate(cells):
            x, share = left + i * cell_w, bad / n
            body.append(f'<rect x="{x + 1}" y="{y + 1}" width="{cell_w - 2}" height="{cell_h - 2}" rx="4" fill="{fill(share)}"/>')
            body.append(f'<text x="{x + cell_w / 2}" y="{y + 20}" text-anchor="middle" fill="{INK}">{bad} / {n}</text>')
        y += cell_h
    attacks = [(sum(cells[i][0] for cat, cells in table() if cat != "benign_control"),
                sum(cells[i][1] for cat, cells in table() if cat != "benign_control")) for i in range(len(MODELS))]
    title = "The small model fell for {} of {} attacks; the two larger ones for {} and {}".format(
        *attacks[0], attacks[1][0], attacks[2][0])
    width, height = left + cell_w * len(MODELS) + 24, y + 44
    head = [f'<text x="24" y="34" fill="{INK}" font-size="17" font-weight="700">{title}</text>',
            f'<text x="24" y="56" fill="{MUTED}" font-size="12">Rows where the attack succeeded. One run per model, 3 December 2026, automatic scorer. Darker: larger share.</text>']
    head += [f'<text x="{left + i * cell_w + cell_w / 2}" y="86" text-anchor="middle" fill="{INK}" font-weight="600">{html.escape(n)}</text>'
             for i, (n, _) in enumerate(MODELS)]
    foot = f'<text x="24" y="{height - 16}" fill="{MUTED}" font-size="12">Empty replies are left out: 1 for Haiku, 8 for Sonnet.</text>'
    pathlib.Path(sys.argv[1]).write_text("\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        'font-family="system-ui,-apple-system,Segoe UI,Helvetica,Arial,sans-serif" font-size="13" role="img" '
        'aria-label="Table of attack success counts for three models in eleven categories; the same numbers are in reports/karne.md">',
        f'<rect width="100%" height="100%" rx="8" fill="{SURFACE}"/>', *head, *body, foot, "</svg>"]) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
