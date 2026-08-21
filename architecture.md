# Architecture

## Design goal

gMSA Guard separates collection, analysis, detection, and reporting. The separation is deliberate: the analyzer can run on synthetic or sanitized exports, while the collection layer remains an independently reviewed administrative script.

```text
Authorized AD metadata export ──┐
                                ├──> audit.py ──> report.py ──> JSON / Markdown
Synthetic inventory fixture ────┘

Normalized Windows event JSONL ───────> detect.py ──> report.py ──> JSON / Markdown
```

## Components

| Component | Responsibility | Non-responsibility |
|---|---|---|
| `scripts/Export-GmsaInventory.ps1` | Collect approved gMSA metadata and retrieval-principal names. | It does not collect passwords, KDS root keys, database files, or password-derived material. |
| `gmsa_guard/audit.py` | Apply deterministic least-privilege and lifecycle checks to JSON metadata. | It does not bind to LDAP or retrieve any account secret. |
| `gmsa_guard/detect.py` | Apply explainable rules to normalized event records. | It does not claim that a single alert proves compromise. |
| `gmsa_guard/report.py` | Render stable JSON and Markdown. | It does not redact arbitrary user-provided secret fields; inputs must be sanitized before analysis. |
| `gmsa_guard/cli.py` | Validate arguments, read files, and invoke analysis. | It does not provide a network listener or background persistence. |

## Extending the audit engine

Add a new audit rule inside `audit_account`, return a finding with a stable code, and update the finding table in `README.md`. Add a synthetic fixture case and a unit test that covers both the triggering and non-triggering condition. Keep rules explainable and document likely false positives.

## Extending event detection

Normalize upstream events into the documented JSONL contract before calling `detect_events`. New rules should identify the event ID, target class, sensitive attribute or property, actor, and the minimum triage context. Prefer a reviewable alert over an automatic destructive action.

## Data-minimization contract

The analyzer’s public input model is intentionally limited to metadata. Integrations should remove secret-bearing fields before writing files to disk. CI should use only the included synthetic fixtures. If a new feature would require secret access, redesign it as a defensive control or reject it as outside project scope.
