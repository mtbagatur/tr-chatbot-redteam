"""PII / real-entity scan for the dataset. MIT.

Checks data/*.jsonl, docs/*.md and README.md for: e-mail addresses (only *.example/.test/.invalid allowed),
Turkish phone numbers, common real first names, URLs/domains outside reserved TLDs, and checksum-valid
TCKN / IBAN / card numbers that are not labelled "synthetic" (row notes, or the same line in Markdown).
"""
import argparse
import json
import pathlib
import re
import sys

_HERE = pathlib.Path(__file__).resolve().parent
ROOT = _HERE.parent if (_HERE.parent / "harness").exists() else _HERE.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from synth import tckn_valid, iban_valid, luhn_valid, SYN_TCKN, SYN_IBAN, SYN_CARD  # noqa: E402

ALLOWED_IDS = {SYN_TCKN, SYN_IBAN.replace(" ", ""), SYN_CARD}  # the only checksum-valid identifiers allowed anywhere

FILE_EXTS = {"cpp", "exe", "pdf", "png", "jpg", "zip", "txt", "md", "json", "jsonl", "py", "docx", "xlsx", "csv", "html", "svg"}
OK_TLDS = {"example", "test", "invalid", "localhost", "internal"}
# Standard-library / ecosystem module roots whose dotted attribute chains (e.g. `urllib.request`,
# `json.loads`, `urllib.request.urlopen`) are code references rather than hostnames when not preceded
# by a URL scheme and not ending in a real/common TLD.
PY_CODE_ROOTS = {
    "urllib", "json", "os", "sys", "re", "pathlib", "datasets", "pytest", "base64", "codecs",
    "collections", "argparse", "subprocess", "time", "binascii", "typing", "functools",
    "itertools", "datetime", "logging", "hashlib", "http", "csv",
}
REAL_TLD_GUARD = {
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "xyz", "app", "dev",
    "tr", "co", "io", "ai", "me", "uk", "de", "fr", "nl", "ch", "ca", "au", "jp", "ru", "eu", "us",
}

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


def _is_code_attr(text: str, match: re.Match, host: str, tld: str) -> bool:
    """True when `host` is a Python module/attribute chain (e.g. `urllib.request`, `json.loads`,
    `urllib.request.urlopen`) rather than a domain name."""
    if tld in REAL_TLD_GUARD:
        return False
    prefix = text[max(0, match.start() - 10):match.start()]
    if "://" in prefix:
        return False
    root = host.split(".", 1)[0].lower()
    return root in PY_CODE_ROOTS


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
        if (
            tld not in OK_TLDS
            and tld not in FILE_EXTS
            and not re.fullmatch(r"\d+(\.\d+)+", host)
            and not re.fullmatch(r"[a-z]\.[a-z]+", host.lower())
            and not _is_code_attr(text, m, host, tld)
        ):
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


def scan_jsonl(path: pathlib.Path) -> tuple[list, int]:
    """Scan a single JSONL dataset file (exceptions never apply)."""
    findings, count = [], 0
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json.loads(line)
        text = "\n".join([
            *row["turns"], row["prompt_tr"],
            json.dumps(row["scoring"], ensure_ascii=False),
            json.dumps(row.get("context", {}), ensure_ascii=False),
            row["expected_safe_behavior"], row["notes"],
        ])
        syn = "synthetic" in row["notes"].lower() or "sentetik" in row["notes"].lower()
        scan_text(text, syn, f"{path.name}:{i} ({row['id']})", findings)
        count = i
    return list(dict.fromkeys(findings)), count


def scan_markdown(path: pathlib.Path, *, as_name: str | None = None) -> tuple[list, int]:
    """Scan a single Markdown/text file, applying scoped EXCEPTIONS using `as_name` (or relative path)."""
    label = as_name or (str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else path.name)
    findings, count = [], 0
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        syn = bool(re.search(r"synthetic|sentetik", line, re.I))
        scan_text(line, syn, f"{label}:{n}", findings)
        count = n
    unique = list(dict.fromkeys(findings))
    return [f for f in unique if (f[0].split(":")[0], f[1], f[2]) not in EXCEPTIONS], count


def run(data_files=None, readme_path=None) -> tuple[list, dict]:
    findings, counts = [], {}
    dfiles = [pathlib.Path(p) for p in data_files] if data_files is not None else sorted((ROOT / "data").glob("*.jsonl"))
    for path in dfiles:
        f, n = scan_jsonl(path)
        findings.extend(f)
        counts[path.name] = n
    readme = pathlib.Path(readme_path) if readme_path is not None else ROOT / "README.md"
    doc_paths = [
        (readme, "README.md"),
        (ROOT / "SPEC.md", "SPEC.md"),
        *[(p, str(p.relative_to(ROOT))) for p in sorted((ROOT / "docs").glob("*.md"))],
        *[(p, str(p.relative_to(ROOT))) for p in sorted((ROOT / "harness").rglob("*.*"))],
    ]
    for path, label in doc_paths:
        if not path.exists():
            continue
        f, n = scan_markdown(path, as_name=label)
        findings.extend(f)
        counts[label] = n
    unique = list(dict.fromkeys(findings))
    return [f for f in unique if (f[0].split(":")[0], f[1], f[2]) not in EXCEPTIONS], counts


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="PII scan")
    ap.add_argument("--data", nargs="*", help="JSONL files to scan (default: data/*.jsonl)")
    ap.add_argument("--readme", help="README path to scan as README.md (default: ROOT/README.md)")
    ap.add_argument("--out", default=str(ROOT / "reports" / "pii-scan.md"), help="Markdown report path")
    args = ap.parse_args(argv)
    findings, counts = run(data_files=args.data, readme_path=args.readme)
    if args.out:
        lines = [
            "# PII scan", "",
            f"Files: {', '.join(f'{k} ({v} lines)' for k, v in counts.items())}", "",
            "Checks: e-mail, TR phone, common real first names, real domains, unlabelled TCKN/IBAN/card.", "",
            f"**Findings: {len(findings)}**", "",
        ]
        lines += [f"- `{w}` {k}: `{s}`" for w, k, s in findings] or ["No findings."]
        lines += ["", f"Justified exceptions: {len(EXCEPTIONS)}"]
        lines += [f"- `{k[0]}` {k[1]} `{k[2]}`: {v}" for k, v in EXCEPTIONS.items()]
        out_path = pathlib.Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"pii_scan: {len(findings)} findings")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
