# gMSA Guard

**gMSA Guard** is a defensive, metadata-only security utility for reviewing Active Directory group Managed Service Accounts (gMSAs), detecting suspicious directory changes, and producing evidence-preserving reports for blue teams and authorized incident responders.

> This repository intentionally does **not** extract KDS root keys, read `NTDS.DIT`, retrieve managed passwords, derive password material, or calculate future gMSA passwords. Those capabilities would enable credential theft and durable domain persistence. The project instead helps defenders identify excessive password-retrieval permissions, risky lifecycle configuration, and suspicious directory-service activity.

## Why this project exists

A gMSA is designed to reduce operational password handling by allowing Windows to manage the account password across multiple service hosts. Microsoft documents that the Key Distribution Service provides key material used by a domain controller when computing a gMSA password and that member hosts can obtain current and preceding password values through a domain controller [1]. That design makes the access-control boundary around **who may retrieve the managed password** a high-value defensive review point.

Microsoft also documents that Directory Service Changes auditing can record modifications to configured Active Directory objects when the relevant SACLs match, and that this auditing subcategory logs on domain controllers [2]. gMSA Guard consumes an authorized metadata export and normalized event records so teams can review those boundaries without handling secrets.

## Capabilities

| Capability | Description | Secret handling |
|---|---|---|
| Inventory audit | Scores gMSA metadata and produces findings for broad or privileged retrieval principals, oversized allow-lists, missing owners, absent SPNs, and rotation metadata above policy threshold. | No secrets accepted or emitted |
| Event detection | Reviews normalized event JSONL for sensitive gMSA-related changes and delegation-related computer-account changes. | Event metadata only |
| PowerShell collection | Exports account metadata and retrieval principals using the ActiveDirectory module. | Explicitly avoids passwords, KDS root keys, and `NTDS.DIT` |
| Reporting | Produces stable JSON or Markdown reports suitable for ticketing and GitHub examples. | Evidence is metadata only |
| Synthetic lab | Includes safe fixtures and unit tests; all domain names and identities are fictional. | No production data |

## Repository layout

```text
.
├── gmsa_guard/                  # Python package and CLI
│   ├── audit.py                 # Inventory checks
│   ├── detect.py                # Event rules
│   ├── report.py                # JSON and Markdown renderers
│   └── cli.py                   # Command-line interface
├── fixtures/
│   ├── gmsa_inventory.json      # Synthetic metadata-only inventory
│   └── events.jsonl             # Synthetic normalized events
├── scripts/
│   └── Export-GmsaInventory.ps1 # Metadata-only AD PowerShell collector
├── tests/
│   └── test_core.py             # Standard-library unit tests
├── docs/
│   ├── lab.md                   # Safe lab exercise
│   ├── threat-model.md          # Defensive threat model and response plan
│   └── source-notes.md          # Preparation notes for cited sources
├── pyproject.toml
└── README.md
```

## Installation

The runtime has no third-party Python dependencies. Python 3.10 or newer is required.

```bash
git clone https://github.com/YOUR-ORG/gmsa-guard.git
cd gmsa-guard
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

The package can also be run without installation from the repository root:

```bash
python3 -m gmsa_guard --help
```

## Quick start with synthetic data

Audit the included inventory and render Markdown:

```bash
gmsa-guard audit-json fixtures/gmsa_inventory.json --format markdown --output audit-report.md
```

Produce machine-readable output:

```bash
gmsa-guard audit-json fixtures/gmsa_inventory.json --format json --output audit-report.json
```

Detect suspicious activity from normalized JSON Lines:

```bash
gmsa-guard detect-events fixtures/events.jsonl \
  --approved-actor 'CN=svc-directory-change,OU=Service Accounts,DC=corp,DC=example,DC=test' \
  --format markdown --output detection-report.md
```

The sample data intentionally produces findings and alerts so the output is easy to verify. It contains no real domain data or credentials.

## Inventory input contract

`audit-json` expects a JSON object with an `accounts` array. The following fields are supported:

| Field | Type | Required | Meaning |
|---|---|---:|---|
| `domain` | string | No | Domain label used in the report. |
| `generated_from` | string | No | Collection provenance label. |
| `accounts` | array | Yes | gMSA metadata records. |
| `sam_account_name` | string | Recommended | Account identifier. |
| `distinguished_name` | string | No | Distinguished name. |
| `enabled` | boolean | No | Defaults to `true` if omitted. |
| `service_principal_names` | array of strings | No | SPNs visible in the export. |
| `principals_allowed` | array | Recommended | Allowed retrieval principals, each as a string or object with `name`, `type`, and optional `is_privileged`. |
| `password_rotation_days` | integer | No | Exported policy or configuration metadata used for threshold comparison. |
| `owner` or `owners` | string/array | No | Documented service owner. |

Example record:

```json
{
  "sam_account_name": "svc-api$",
  "enabled": true,
  "owner": "Platform Engineering",
  "service_principal_names": ["HTTP/api01.corp.example.test"],
  "password_rotation_days": 30,
  "principals_allowed": [
    {"name": "API01$", "type": "computer", "is_privileged": false}
  ]
}
```

The audit engine does not infer a password, inspect a password hash, or accept secret-bearing fields. If a source export contains such fields, remove them before processing and follow your organization’s data-handling policy.

## Audit findings

| Code | Severity | Trigger | Defensive response |
|---|---|---|---|
| `GMSA001` | High | Enabled account has no declared retrieval principals. | Confirm the export and configuration; define a minimal allow-list if the account is used. |
| `GMSA002` | High | A privileged or explicitly marked privileged principal can retrieve the managed password. | Remove unnecessary privileged access and review recent changes. |
| `GMSA003` | High | Broad principal such as `Authenticated Users`, `Domain Users`, `Everyone`, or `Users` is present. | Replace with named service hosts or a tightly scoped group. |
| `GMSA004` | Medium | More than ten retrieval principals are present. | Validate each host and reduce the set where possible. |
| `GMSA005` | Low | Enabled account has no SPN in the export. | Determine whether the account is orphaned, incomplete, or used by a service that does not need an SPN. |
| `GMSA006` | Medium | Rotation metadata exceeds the configured threshold, default 30 days, or is non-numeric. | Compare with organizational policy and service compatibility. |
| `GMSA007` | Low | No service owner is documented. | Assign an accountable owner and service purpose. |

The threshold is configurable:

```bash
gmsa-guard audit-json inventory.json --rotation-threshold-days 45 --format json
```

These are review signals, not automatic proof of compromise. A finding must be correlated with directory configuration, change records, host telemetry, and service ownership.

## Event input contract

`detect-events` consumes one JSON object per line. A minimal event can contain:

```json
{
  "timestamp": "2026-08-20T10:00:00Z",
  "event_id": 5136,
  "actor": "alice",
  "target": "svc-backup$",
  "target_class": "msDS-GroupManagedServiceAccount",
  "attributes": ["PrincipalsAllowedToRetrieveManagedPassword"],
  "source_host": "WKSTN-22"
}
```

The detector recognizes the following review rules:

| Rule | Event context | Severity | Intent |
|---|---|---:|---|
| `GMSA-DET-001` | Event `5136`, gMSA target, sensitive attribute, actor not in approved list. | High | Escalate an unapproved gMSA-related directory change. |
| `GMSA-DET-002` | Same context, actor explicitly approved. | Low | Preserve the event for change-ticket correlation. |
| `GMSA-DET-003` | Event `4662`, gMSA target, sensitive property reference. | Medium | Correlate directory-service access with actor and source host. |
| `GMSA-DET-004` | Event `4742` with delegation-related attribute change. | High | Review unexpected computer-account delegation changes. |

The `--approved-actor` option is intentionally explicit and repeatable. In a production pipeline, populate it from a version-controlled change-management or identity-governance source rather than maintaining an undocumented local exception.

## Authorized collection from Active Directory

The included PowerShell script is a metadata-only collector. It is intended for an authorized administrator in a lab or production environment with appropriate approval:

```powershell
.\scripts\Export-GmsaInventory.ps1 -OutputPath .\inventory.json
```

To target a specific domain controller:

```powershell
.\scripts\Export-GmsaInventory.ps1 `
  -Server dc01.corp.example.test `
  -OutputPath .\inventory.json
```

The script requests account metadata and retrieval principals but deliberately does not request managed-password attributes, read database files, or derive secrets. Protect the resulting JSON because directory metadata can still be sensitive.

## Safe lab exercise

The lab exercise in [`docs/lab.md`](docs/lab.md) uses only the included synthetic fixture. It demonstrates how to create a report, inspect a flagged principal, add an approved actor, and compare JSON and Markdown output. It does not require a domain controller, real identities, or credential material.

For an authorized enterprise deployment, first validate the collector and rules in a disposable test domain. Record expected administrative actors, tune thresholds to local policy, and test the rules against normal service-management activity before routing alerts to an incident queue.

## Tests

Run the standard-library test suite:

```bash
python3 -m unittest discover -s tests -v
```

The tests cover narrow allow-lists, privileged and broad principals, rotation thresholds, missing metadata, approved and unapproved changes, delegation changes, report rendering, and timestamp validation.

## Security and ethical boundary

This project is for defensive administration, security engineering, incident response, and authorized lab research. Do not run the collector against a domain without written authorization. Do not place passwords, password hashes, KDS root keys, database files, tickets, or other secrets in fixtures, issue reports, pull requests, or CI artifacts.

Requests to add secret extraction, password derivation, persistence, stealth, credential dumping, or domain-compromise automation are out of scope. A future contribution should improve detection, least-privilege analysis, audit coverage, incident triage, or remediation safety instead.

## License

MIT. See [`LICENSE`](LICENSE).

## References

[1]: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview "Microsoft Learn: Group Managed Service Accounts overview"

[2]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes "Microsoft Learn: Audit Directory Service Changes"
