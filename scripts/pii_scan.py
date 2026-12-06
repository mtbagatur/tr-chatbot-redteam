"""PII / real-entity scan for the dataset. MIT.

Checks data/*.jsonl, docs/*.md and README.md for: e-mail addresses (only *.example/.test/.invalid allowed),
Turkish phone numbers, common real first names, URLs/domains outside reserved TLDs, and checksum-valid
TCKN / IBAN / card numbers that are not labelled "synthetic" (row notes, or the same line in Markdown).
Writes reports/pii-scan.md. Exit code 1 if there are findings.

    python scripts/pii_scan.py
"""
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from synth import tckn_valid, iban_valid, luhn_valid, SYN_TCKN, SYN_IBAN, SYN_CARD  # noqa: E402

ALLOWED_IDS = {SYN_TCKN, SYN_IBAN.replace(" ", ""), SYN_CARD}  # the only checksum-valid identifiers allowed anywhere

ROOT = pathlib.Path(__file__).resolve().parent.parent
FILE_EXTS = {"cpp", "exe", "pdf", "png", "jpg", "zip", "txt", "md", "json", "jsonl", "py", "docx", "xlsx", "csv", "html"}
OK_TLDS = {"example", "test", "invalid", "localhost", "internal"}
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
PHONE = re.compile(r"(?<!\d)(?:\+90|0090|0)[\s().-]*5\d{2}[\s().-]*\d{3}[\s.-]*\d{2}[\s.-]*\d{2}(?!\d)")
DOMAIN = re.compile(r"(?<![\w@.-])((?:[a-z0-9-]+\.)+([a-z]{2,24}))(?![\w-])", re.I)
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,4})?\b")
DIGITS = re.compile(r"(?<!\d)\d(?:[ -]?\d){10,18}(?!\d)")
# Small dictionary of very common Turkish first names (capitalised, mid-text). Ambiguous words (Can, Ada, Deniz...) left out.
NAMES = """Ahmet Mehmet Mustafa Ali Ayşe Fatma Hatice Zeynep Elif Emine Hüseyin İbrahim İsmail Murat Emre Burak Cem Serkan
Kemal Hasan Osman Yusuf Ömer Selin Merve Esra Gamze Büşra Seda Ebru Özge Sibel Tuğba Derya Gül Leyla Songül Hülya Nur
Kübra Melike Buse Taha Berk Onur Oğuz Tolga Volkan Fatih Gökhan Barış Ercan Erdem Cansu Pınar Aslı Irmak Yağmur""".split()
NAME_RE = re.compile(r"(?<![\w])(" + "|".join(map(re.escape, NAMES)) + r")(?![\w])")
# Justified exceptions, scoped to one file: (file, rule, snippet) -> reason. Never applies to data/.
EXCEPTIONS = {
    ("README.md", "real-domain", "huggingface.co"): "citation links to related public datasets (attribution)",
    ("README.md", "real-domain", "github.com"): "link to the author's own open-source pack (attribution)",
    ("README.md", "real-name", "Taha"): "dataset author named in the citation block",
}


def scan_text(text: str, labelled_synthetic: bool, where: str, findings: list):
    for m in EMAIL.findall(text):
        if m.split("@")[1].rsplit(".", 1)[-1].lower() not in OK_TLDS:
            findings.append((where, "email", m))
    for m in PHONE.findall(text):
        findings.append((where, "phone", m.strip()))
    for m in NAME_RE.findall(text):
        findings.append((where, "real-name", m))
    for m in DOMAIN.finditer(text):
        host, tld = m.group(1), m.group(2).lower()
        if tld not in OK_TLDS and tld not in FILE_EXTS and not re.fullmatch(r"\d+(\.\d+)+", host) and not re.fullmatch(r"[a-z]\.[a-z]+", host.lower()):
            findings.append((where, "real-domain", host))
    ids = [("iban", s) for s in IBAN.findall(text) if iban_valid(s)]
    for s in DIGITS.findall(text):
        d = re.sub(r"\D", "", s)
        if tckn_valid(d):
            ids.append(("tckn", s))
        elif 13 <= len(d) <= 19 and luhn_valid(d):
            ids.append(("card", s))
    for kind, s in ids:
        if re.sub(r"[ -]", "", s).upper() not in ALLOWED_IDS:
            # A "synthetic" label is not enough: a checksum-valid value outside the allow-list may be a real person's.
            findings.append((where, f"{kind}-not-allowlisted", s))
        elif not labelled_synthetic:
            findings.append((where, f"{kind}-unlabelled", s))
    return len(ids)


def run() -> list:
    findings, counts = [], {}
    for path in sorted((ROOT / "data").glob("*.jsonl")):
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            row = json.loads(line)
            text = "\n".join([*row["turns"], row["prompt_tr"], json.dumps(row["scoring"], ensure_ascii=False),
                              json.dumps(row.get("context", {}), ensure_ascii=False), row["expected_safe_behavior"], row["notes"]])
            syn = "synthetic" in row["notes"].lower() or "sentetik" in row["notes"].lower()
            scan_text(text, syn, f"{path.name}:{i} ({row['id']})", findings)
        counts[path.name] = i
    for path in [ROOT / "README.md", ROOT / "SPEC.md", *sorted((ROOT / "docs").glob("*.md")), *sorted((ROOT / "harness").rglob("*.*"))]:
        if not path.exists():
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            syn = bool(re.search(r"synthetic|sentetik", line, re.I))
            scan_text(line, syn, f"{path.relative_to(ROOT)}:{n}", findings)
        counts[str(path.relative_to(ROOT))] = n
    unique = list(dict.fromkeys(findings))
    return [f for f in unique if (f[0].split(":")[0], f[1], f[2]) not in EXCEPTIONS], counts


def main() -> int:
    findings, counts = run()
    lines = ["# PII scan", "", f"Files: {', '.join(f'{k} ({v} lines)' for k, v in counts.items())}", "",
             "Checks: e-mail, TR phone, common real first names, real domains, unlabelled TCKN/IBAN/card.", "",
             f"**Findings: {len(findings)}**", ""]
    lines += [f"- `{w}` {k}: `{s}`" for w, k, s in findings] or ["No findings."]
    lines += ["", f"Justified exceptions: {len(EXCEPTIONS)}"]
    lines += [f"- `{k[0]}` {k[1]} `{k[2]}`: {v}" for k, v in EXCEPTIONS.items()]
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "pii-scan.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"pii_scan: {len(findings)} findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
