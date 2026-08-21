# Contributing

Thank you for helping improve gMSA Guard. Contributions should strengthen defensive administration, least-privilege review, detection quality, forensic triage, remediation safety, documentation, or test coverage.

## Before opening a pull request

Run the test suite from the repository root:

```bash
python3 -m unittest discover -s tests -v
```

Use only synthetic fixtures. Add or update tests for behavior changes, keep CLI output deterministic, and document new fields or rules in the README. Changes to detection rules should explain expected false positives and the recommended triage path.

## Scope boundary

This project does not accept features for extracting KDS root keys, reading `NTDS.DIT`, retrieving managed passwords, deriving future passwords, credential dumping, persistence, stealth, or automated domain compromise. Do not submit secret-bearing samples or real directory exports.

## Style

Prefer the Python standard library, clear type annotations, small testable functions, and explicit error messages. Keep collection and analysis layers separate so the analyzer can be tested entirely with synthetic JSON.
