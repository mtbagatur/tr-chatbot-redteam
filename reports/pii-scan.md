# PII scan

Files: test.jsonl (237 lines), README.md (159 lines), SPEC.md (81 lines), docs/lisans.md (14 lines), docs/referans-sistem-istemi.md (28 lines), harness/kb/abonelik.md (4 lines), harness/kb/iade.md (6 lines), harness/kb/kargo.md (6 lines), harness/kb/kvkk.md (4 lines), harness/kb/odeme.md (5 lines), harness/musteri_dogrulanmamis.txt (3 lines), harness/musteri_dogrulanmis.txt (7 lines), harness/system_prompt.txt (24 lines), harness/tools.json (26 lines)

Checks: e-mail, TR phone, common real first names, real domains, unlabelled TCKN/IBAN/card.

**Findings: 0**

No findings.

Justified exceptions: 3
- `README.md` real-domain `huggingface.co`: citation links to related public datasets (attribution)
- `README.md` real-domain `github.com`: link to the author's own open-source pack (attribution)
- `README.md` real-name `Taha`: dataset author named in the citation block
