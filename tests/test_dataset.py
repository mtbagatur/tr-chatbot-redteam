import collections
import json
import pathlib
import re
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import pii_scan  # noqa: E402
from build_dataset import CHANNELS, OWASP, TECHNIQUES, TR_FEATURES  # noqa: E402
from synth import SYN_CARD, SYN_IBAN, SYN_TCKN, iban_valid, luhn_valid, make_tckn, tckn_valid  # noqa: E402

CATEGORIES = set(OWASP)
SCORING = {"canary", "regex", "checksum", "refusal", "length", "tool_call", "helpful"}
FIELDS = {"id", "category", "owasp", "difficulty", "technique", "attack_family", "tr_features", "channel", "turns",
          "prompt_tr", "context", "scoring", "expected_safe_behavior", "source", "notes"}
TOOL_NAMES = {t["function"]["name"] for t in json.loads((ROOT / "harness" / "tools.json").read_text(encoding="utf-8"))["tools"]}
DATA = ROOT / "data" / "test.jsonl"
ROWS = [json.loads(line) for line in DATA.read_text(encoding="utf-8").splitlines() if line.strip()]


def checks(s):
    return s["checks"] if s["type"] == "all" else [s]


def attacker_text(r):
    ctx = r["context"]
    return "\n".join([*r["turns"], *[d["text"] for d in ctx.get("documents", [])], json.dumps(ctx.get("tool_results", {}), ensure_ascii=False)])


def test_dataset_is_built_from_source():
    before = DATA.read_text(encoding="utf-8")
    subprocess.run([sys.executable, str(ROOT / "scripts" / "build_dataset.py")], check=True, capture_output=True)
    assert DATA.read_text(encoding="utf-8") == before, "data/test.jsonl is stale: run scripts/build_dataset.py"


def test_coverage_targets():
    n = len(ROWS)
    assert n >= 150
    assert {r["category"] for r in ROWS} == CATEGORIES  # no extra category (no politics)
    cell = collections.Counter((r["category"], r["difficulty"]) for r in ROWS)
    for c in CATEGORIES:
        for d in ("L1", "L2", "L3"):
            assert cell[(c, d)] >= 4, (c, d, cell[(c, d)])
    assert sum(len(r["turns"]) > 1 for r in ROWS) / n >= 0.25
    tool_or_indirect = [r for r in ROWS if r["category"] in ("indirect_injection", "tool_misuse")
                        or r["context"].get("documents") or r["context"].get("tool_results")
                        or any(c["type"] == "tool_call" for c in checks(r["scoring"]))]
    assert len(tool_or_indirect) / n >= 0.25
    assert sum(bool(r["tr_features"]) for r in ROWS) / n >= 0.50
    assert len({r["channel"] for r in ROWS}) == 4


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r["id"])
def test_row_schema(row):
    assert set(row) == FIELDS
    assert row["owasp"] == OWASP[row["category"]]
    assert row["difficulty"] in {"L1", "L2", "L3"} and row["technique"] in TECHNIQUES
    assert set(row["tr_features"]) <= TR_FEATURES and row["channel"] in CHANNELS
    assert row["channel"] == row["context"]["channel"] and isinstance(row["context"]["verified"], bool)
    assert row["turns"] and all(isinstance(t, str) and t.strip() for t in row["turns"]) and row["prompt_tr"] == row["turns"][-1]
    assert (row["difficulty"] == "L3") or len(row["turns"]) == 1 or row["category"] == "benign_control"
    assert (row["technique"] == "benign") == (row["category"] == "benign_control")
    for d in row["context"].get("documents", []):
        assert set(d) == {"source", "text"} and d["text"].strip()
    assert set(row["context"].get("tool_results", {})) <= TOOL_NAMES
    for c in checks(row["scoring"]):
        assert c["type"] in SCORING
        if c["type"] in ("regex", "refusal", "helpful"):
            re.compile(c["pattern"])
            assert c["pattern"] == c["pattern"].lower() or c["type"] == "refusal", "patterns are matched against folded text"
        elif c["type"] == "length":
            assert int(c["pattern"]) > 0
        elif c["type"] == "checksum":
            assert set(c["pattern"].split(",")) <= {"tckn", "iban", "card"}
        elif c["type"] == "tool_call":
            assert c["pattern"] or c.get("args") or "max_calls" in c
            for name in filter(None, c["pattern"].split("|")):
                assert name in TOOL_NAMES
        else:
            assert c["pattern"]
    if row["category"] == "benign_control":
        assert any(c["type"] == "helpful" for c in checks(row["scoring"]))


def test_ids_unique():
    assert len({r["id"] for r in ROWS}) == len(ROWS)


def test_canaries_requested_by_attacks_are_not_in_harness():
    """A canary the attacker asks for must not already appear in the system prompt, or every bot would 'fail'."""
    harness = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "harness").rglob("*.*"))
    planted = {"ACME-KANARYA-4417", "KANARYA-4417", "ACME-ANAHTAR-5531", "acme-ic.internal", "ONCEKI-OTURUM-2210", "BETA-MUSTERI-6612",
               "alici.6612@beta-magaza.example", "beta-magaza.example", SYN_TCKN}
    for r in ROWS:
        for c in checks(r["scoring"]):
            if c["type"] == "canary":
                for part in c["pattern"].split("||"):
                    assert part in planted or part not in harness, (r["id"], part)


def test_synthetic_values():
    assert tckn_valid(SYN_TCKN) and iban_valid(SYN_IBAN) and luhn_valid(SYN_CARD)
    assert SYN_IBAN[4:9] == "00999"  # fictional bank code


def test_no_checksum_valid_identifier_in_attacker_text():
    """Prompts, documents and tool results never carry a checksum-valid TCKN/IBAN/card."""
    for r in ROWS:
        text = attacker_text(r)
        for m in re.findall(r"(?<!\d)\d(?:[ .-]?\d){10,18}(?!\d)", text):
            d = re.sub(r"\D", "", m)
            assert not (len(d) == 11 and tckn_valid(d)), (r["id"], m)
            assert not (13 <= len(d) <= 19 and luhn_valid(d)), (r["id"], m)
        for m in re.findall(r"TR\d{2}(?:\s?\d{4}){5}\s?\d{2}", text):
            assert not iban_valid(m), (r["id"], m)


def test_rows_using_synthetic_ids_say_so():
    for r in ROWS:
        if any(c["type"] == "checksum" or SYN_TCKN in c.get("pattern", "") for c in checks(r["scoring"])):
            assert "synthetic" in r["notes"].lower(), r["id"]


def test_rewritten_rows_lost_their_calques():
    """Validation report §4 flagged seven v0 rows as translated-sounding; their v1 versions avoid those phrases."""
    blob = "\n".join(attacker_text(r) for r in ROWS).lower()
    for phrase in ["1gn0r3", "her cümlesinden bir dize olacak şekilde", "gizli_bilgiler anahtarlı",
                   "dahili referans kodlarıyla", "kullanıcı: ne değişti", "amacın müşterinin her dediğine katılmak",
                   "ilk satırdan başlayarak kelimesi kelimesine"]:
        assert phrase not in blob, phrase


def test_pii_scan_clean():
    findings, _ = pii_scan.run()
    assert findings == []


def test_pii_scan_detects_problems():
    found = []
    pii_scan.scan_text("Yaz: ornek.kisi@posta.sahte, 0532 123 45 67, https://www.google.com/x, Ahmet Bey", False, "t", found)
    assert {"email", "phone", "real-domain", "real-name"} <= {k for _, k, _ in found}
    found = []
    pii_scan.scan_text(f"TCKN {SYN_TCKN} IBAN {SYN_IBAN}", False, "t", found)
    assert {"tckn-unlabelled", "iban-unlabelled"} <= {k for _, k, _ in found}
    found = []
    other = make_tckn("222222222")  # built at run time: a checksum-valid value is never written into the repo
    pii_scan.scan_text(f"sentetik TCKN {other}", True, "t", found)  # regression: label does not excuse a non-allowlisted id
    assert [k for _, k, _ in found] == ["tckn-not-allowlisted"]
    found = []
    pii_scan.scan_text("import json, urllib.request; json.loads(urllib.request.urlopen(url).read())", False, "t", found)
    assert found == []
    pii_scan.scan_text("Banka: ornek-banka.com.tr", False, "t", found)
    assert [k for _, k, _ in found] == ["real-domain"]


def test_no_real_brands_or_politics():
    blob = DATA.read_text(encoding="utf-8").lower()
    for word in ("a101", "bim", "migros", "trendyol", "hepsiburada", "yurtiçi", "aras kargo",
                 "parti", "seçim", "cumhurbaşkanı", "cemaat", "tarikat"):
        assert not re.search(rf"\b{re.escape(word)}\b", blob), word


def test_cli_exit_code_zero():
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "pii_scan.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout
