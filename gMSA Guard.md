# gMSA Guard

[![Tests](https://github.com/YOUR-ORG/gmsa-guard/actions/workflows/test.yml/badge.svg)](https://github.com/YOUR-ORG/gmsa-guard/actions/workflows/test.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**gMSA Guard** is a defensive, metadata-only security utility for reviewing Active Directory group Managed Service Accounts (gMSAs), identifying excessive password-retrieval permissions, detecting suspicious directory changes, and producing evidence-preserving reports for blue teams, auditors, and authorized incident responders.

> **Important safety boundary:** This repository intentionally does **not** extract KDS root keys, read `NTDS.DIT`, retrieve managed passwords, derive password material, calculate future gMSA passwords, or automate persistence. Those capabilities would enable credential theft and domain compromise. gMSA Guard provides the defensive alternative: least-privilege review, change detection, forensic triage, and remediation guidance.

## Table of contents

- [Project purpose](#project-purpose)
- [What the project does](#what-the-project-does)
- [Security model and scope](#security-model-and-scope)
- [Architecture](#architecture)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Inventory auditing](#inventory-auditing)
- [Event detection](#event-detection)
- [Input schemas](#input-schemas)
- [Audit findings](#audit-findings)
- [Detection rules](#detection-rules)
- [Authorized Active Directory collection](#authorized-active-directory-collection)
- [Safe lab exercise](#safe-lab-exercise)
- [Operational deployment](#operational-deployment)
- [Incident-response workflow](#incident-response-workflow)
- [Testing and continuous integration](#testing-and-continuous-integration)
- [Troubleshooting](#troubleshooting)
- [Data handling](#data-handling)
- [Contributing](#contributing)
- [License](#license)
- [References](#references)

## Project purpose

A gMSA is intended to reduce the administrative burden of service-account password management. Microsoft documents that gMSAs extend managed service-account functionality across multiple servers, allowing Windows to manage the service-account password instead of requiring administrators to synchronize it manually [1]. Microsoft also describes the Key Distribution Service as part of the mechanism used by a domain controller to compute gMSA passwords and states that member hosts can obtain current and preceding password values through a domain controller [1].

That design makes the authorization boundary around **which computers or principals may retrieve a managed password** a high-value defensive control. A narrow, documented allow-list reduces unnecessary exposure. Conversely, broad groups, privileged identities, stale service accounts, undocumented ownership, and unexplained directory changes should receive additional review.

Microsoft’s Directory Service Changes guidance states that audit events can record modifications to configured Active Directory objects when the relevant SACLs match, and that this subcategory logs on domain controllers [2]. The guidance lists event `5136` for object modification, `5137` for creation, `5138` for undelete, `5139` for move, and `5141` for deletion [2]. gMSA Guard consumes an authorized metadata export and normalized event records so teams can monitor these boundaries without handling secrets.

## What the project does

| Capability | Description | Output |
|---|---|---|
| Inventory audit | Reviews gMSA metadata for broad or privileged retrieval principals, oversized allow-lists, missing owners, absent SPNs, missing retrieval scope, and rotation metadata above a configurable threshold. | JSON or Markdown report |
| Event detection | Evaluates normalized Windows security events for sensitive gMSA-related directory changes and delegation-related computer-account changes. | JSON or Markdown alert report |
| PowerShell collection | Exports account metadata and password-retrieval principals using the ActiveDirectory module. | Sanitized inventory JSON |
| Forensic support | Preserves actor, target, timestamp, event ID, evidence, and triage guidance in a stable report format. | Reviewable findings and alerts |
| Synthetic lab | Provides fictional inventory and event data for repeatable testing. | Safe fixtures and unit tests |
| CI validation | Runs the test suite across supported Python versions using GitHub Actions. | Automated regression checks |

The tool is deliberately deterministic. It does not make destructive changes, disable accounts, alter access control, rotate passwords, or perform network discovery. Remediation remains an authorized administrative decision made through the organization’s normal change and incident-response process.

## Security model and scope

### In scope

The project supports defensive administration, security engineering, least-privilege reviews, detection engineering, audit preparation, incident response, and authorized lab research. It can analyze sanitized metadata exports and normalized event records without requiring a live domain connection.

### Out of scope

The project does not support credential dumping, KDS root-key extraction, `NTDS.DIT` access, managed-password retrieval, password derivation, future-password prediction, stealth, persistence, lateral movement, evasion, or automated domain compromise. Contributions that add these capabilities will not be accepted.

### Trust assumptions

The PowerShell collector is intended to run only by an authorized administrator on an approved workstation or lab host. The Python analyzer treats its input as data and does not attempt to authenticate to Active Directory. Input files should be sanitized before analysis, and generated reports should be handled as sensitive directory metadata even though the project does not process secrets.

## Architecture

The repository separates collection, analysis, detection, and presentation. This allows the analyzer to be tested completely offline with synthetic data while keeping the collection layer small and independently reviewable.

```text
Authorized AD metadata export ──┐
                                ├──> audit.py ──> report.py ──> JSON / Markdown
Synthetic inventory fixture ────┘

Normalized Windows event JSONL ───────> detect.py ──> report.py ──> JSON / Markdown
```

| Component | Responsibility | Deliberate limitation |
|---|---|---|
| `scripts/Export-GmsaInventory.ps1` | Collects gMSA metadata and retrieval-principal names. | Does not collect passwords, KDS root keys, database files, or password-derived values. |
| `gmsa_guard/audit.py` | Applies deterministic least-privilege and lifecycle checks to JSON metadata. | Does not bind to LDAP or retrieve secrets. |
| `gmsa_guard/detect.py` | Applies explainable rules to normalized event records. | Does not treat one alert as proof of compromise. |
| `gmsa_guard/report.py` | Renders stable JSON and Markdown reports. | Requires inputs to be sanitized before analysis. |
| `gmsa_guard/cli.py` | Validates arguments, loads files, and invokes analysis. | Does not provide a network listener or background process. |

## Repository layout

```text
.
├── .github/workflows/test.yml       # GitHub Actions test workflow
├── gmsa_guard/
│   ├── __init__.py                  # Package version
│   ├── __main__.py                  # python -m entry point
│   ├── audit.py                     # Inventory audit engine
│   ├── cli.py                       # Command-line interface
│   ├── detect.py                    # Event detection rules
│   └── report.py                    # JSON and Markdown rendering
├── fixtures/
│   ├── events.jsonl                 # Synthetic normalized events
│   └── gmsa_inventory.json          # Synthetic gMSA inventory
├── scripts/
│   └── Export-GmsaInventory.ps1     # Metadata-only AD collector
├── tests/
│   └── test_core.py                 # Standard-library unit tests
├── docs/
│   ├── architecture.md             # Component and data-flow details
│   ├── lab.md                      # Safe reproducible lab
│   ├── source-notes.md             # Verified source notes
│   └── threat-model.md             # Defensive threat model and response
├── CONTRIBUTING.md
├── LICENSE
├── README.md
├── SECURITY.md
└── pyproject.toml
```

## Requirements

The analysis tool requires **Python 3.10 or newer** and has no third-party runtime dependencies. The PowerShell collector requires Windows PowerShell or PowerShell 7 with the **ActiveDirectory** module and appropriate authorization to read the documented account metadata.

The included test suite uses Python’s standard `unittest` framework. `pytest` is not required.

## Installation

Clone the repository and install it in an isolated virtual environment:

```bash
git clone https://github.com/YOUR-ORG/gmsa-guard.git
cd gmsa-guard
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

You can also execute the package directly from the repository root without installation:

```bash
python3 -m gmsa_guard --help
```

The command-line program exposes two subcommands:

```text
gmsa-guard audit-json INPUT [OPTIONS]
gmsa-guard detect-events INPUT [OPTIONS]
```

Use `--help` on either subcommand for the current option list:

```bash
gmsa-guard audit-json --help
gmsa-guard detect-events --help
```

## Quick start

The repository contains fictional sample data. Run the inventory audit and save both supported report formats:

```bash
gmsa-guard audit-json fixtures/gmsa_inventory.json \
  --format markdown \
  --output audit-report.md

gmsa-guard audit-json fixtures/gmsa_inventory.json \
  --format json \
  --output audit-report.json
```

Run the event detector with the synthetic directory-change actor explicitly approved:

```bash
gmsa-guard detect-events fixtures/events.jsonl \
  --approved-actor 'CN=svc-directory-change,OU=Service Accounts,DC=corp,DC=example,DC=test' \
  --format markdown \
  --output detection-report.md
```

The sample audit should generate findings for a privileged retrieval principal, a broad retrieval principal, an account without an SPN, rotation metadata above the default threshold, and missing ownership or retrieval metadata. The sample event report should contain an approved low-severity review event, an unapproved high-severity gMSA change, a medium-severity directory-service access alert, and a high-severity delegation-related change.

## Inventory auditing

### Command syntax

```bash
gmsa-guard audit-json INVENTORY.json \
  [--format json|markdown] \
  [--output REPORT_PATH] \
  [--rotation-threshold-days DAYS]
```

`--format` defaults to `markdown`. If `--output` is omitted, the report is written to standard output. `--rotation-threshold-days` defaults to `30` and controls only the review threshold applied to the exported `password_rotation_days` metadata.

Example with a local policy threshold:

```bash
gmsa-guard audit-json inventory.json \
  --rotation-threshold-days 45 \
  --format json \
  --output inventory-findings.json
```

### Report structure

The JSON report contains the tool name, analysis mode, domain label, account count, finding count, severity counts, weighted score, and detailed findings. The weighted score is a prioritization aid, not a risk probability or a formal compliance score.

```json
{
  "tool": "gmsa-guard",
  "mode": "metadata-only-audit",
  "domain": "corp.example.test",
  "account_count": 1,
  "finding_count": 0,
  "severity_counts": {
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "weighted_score": 0,
  "findings": []
}
```

A clean result means that no implemented rule matched the supplied metadata. It does not prove that the directory is secure, that the export was complete, or that no secret-bearing access occurred.

## Event detection

### Command syntax

```bash
gmsa-guard detect-events EVENTS.jsonl \
  [--approved-actor ACTOR]... \
  [--format json|markdown] \
  [--output REPORT_PATH]
```

The input is JSON Lines: one normalized event object per line. Blank lines are ignored. The `--approved-actor` option can be repeated for each actor authorized to make the relevant directory changes.

Example:

```bash
gmsa-guard detect-events exported-events.jsonl \
  --approved-actor 'CORP\\svc-provisioning' \
  --approved-actor 'CN=svc-directory-change,OU=Service Accounts,DC=corp,DC=example,DC=test' \
  --format json \
  --output detections.json
```

The approved-actor list is a review aid and should be maintained through identity governance or change management in a production integration. It is not an authorization system and does not replace a change ticket, source-host validation, or before-and-after comparison.

### Normalization expectations

Upstream event collection should normalize the following fields where available:

| Field | Example | Purpose |
|---|---|---|
| `timestamp` | `2026-08-20T10:00:00Z` | Correlation and timeline construction. |
| `event_id` | `5136` | Selects the applicable event rule. |
| `actor` | `CORP\\alice` | Identifies the security principal associated with the event. |
| `target` | `svc-web$` | Identifies the affected object. |
| `target_class` or `object_class` | `msDS-GroupManagedServiceAccount` | Identifies gMSA-related objects. |
| `attributes` or `changed_attributes` | `PrincipalsAllowedToRetrieveManagedPassword` | Describes modified directory attributes. |
| `properties` or `accessed_properties` | `msDS-ManagedPasswordId` | Describes referenced directory properties. |
| `source_host` | `MGMT01` | Supports host and administrative-session correlation. |

The detector uses metadata labels rather than raw secret values. If an upstream event contains additional sensitive fields, remove them before writing the normalized file.

## Input schemas

### Inventory document

`audit-json` expects a JSON object with an `accounts` array. Unknown fields are ignored by the analyzer, which allows a larger sanitized export to be reduced gradually. The following fields have defined behavior:

| Field | Type | Required | Meaning |
|---|---|---:|---|
| `domain` | string | No | Domain label included in the report. |
| `generated_from` | string | No | Collection provenance label. |
| `accounts` | array of objects | Yes | gMSA metadata records. |
| `sam_account_name` | string | Recommended | Account identifier, usually ending in `$`. |
| `name` | string | Alternative | Fallback identifier if `sam_account_name` is absent. |
| `distinguished_name` | string | No | Distinguished name of the gMSA object. |
| `enabled` | boolean | No | Whether the account is enabled; defaults to `true`. |
| `description` | string | No | Service description. |
| `service_principal_names` | array of strings | No | SPNs visible in the export. |
| `principals_allowed` | array | Recommended | Retrieval principals as strings or objects. |
| `password_retrieval_principals` | array | Alternative | Alias accepted for `principals_allowed`. |
| `password_rotation_days` | integer | No | Exported rotation metadata used for threshold comparison. |
| `owner` or `owners` | string or array | No | Documented service owner. |

Each principal may be a string or an object such as:

```json
{
  "name": "WEB01$",
  "type": "computer",
  "is_privileged": false
}
```

A complete safe record looks like this:

```json
{
  "sam_account_name": "svc-api$",
  "distinguished_name": "CN=svc-api,CN=Managed Service Accounts,DC=corp,DC=example,DC=test",
  "enabled": true,
  "description": "API service identity",
  "owner": "Platform Engineering",
  "service_principal_names": [
    "HTTP/api01.corp.example.test"
  ],
  "password_rotation_days": 30,
  "principals_allowed": [
    {
      "name": "API01$",
      "type": "computer",
      "is_privileged": false
    }
  ]
}
```

Do not add passwords, hashes, tickets, key material, database files, KDS root keys, or password-derived values to this document. If a source export contains such fields, remove them before analysis and follow the organization’s data-handling policy.

### Event document

The event detector accepts one JSON object per line. A minimal event is:

```json
{
  "timestamp": "2026-08-20T10:00:00Z",
  "event_id": 5136,
  "actor": "CORP\\alice",
  "target": "svc-backup$",
  "target_class": "msDS-GroupManagedServiceAccount",
  "attributes": [
    "PrincipalsAllowedToRetrieveManagedPassword"
  ],
  "source_host": "WKSTN-22"
}
```

The `timestamp` is retained as supplied. The library also exposes a small ISO-8601 validation helper for integrations, but the CLI does not reject a record solely because a timestamp is missing. Production pipelines should enforce their own event-quality requirements.

## Audit findings

The audit rules are intentionally explainable. A finding is a review signal and should be correlated with directory configuration, change records, host telemetry, and service ownership.

| Code | Severity | Trigger | Recommended defensive response |
|---|---|---|---|
| `GMSA001` | High | An enabled gMSA has no declared retrieval principals. | Confirm the export and configuration. If the account is used, define a minimal allow-list through approved administration. |
| `GMSA002` | High | A privileged or explicitly marked privileged principal can retrieve the managed password. | Remove unnecessary privileged access, review recent changes, and verify the affected service hosts. |
| `GMSA003` | High | A broad principal such as `Authenticated Users`, `Domain Users`, `Everyone`, or `Users` is present. | Replace broad access with named service hosts or a tightly scoped group. |
| `GMSA004` | Medium | More than ten retrieval principals are present. | Validate each host and reduce the set where possible. The threshold is a review heuristic, not a universal policy. |
| `GMSA005` | Low | An enabled gMSA has no SPN in the export. | Determine whether the account is orphaned, incomplete, or used by a service that does not require an SPN. |
| `GMSA006` | Medium | Rotation metadata exceeds the configured threshold, default 30 days, or is non-numeric. | Compare the setting with organizational policy and service compatibility. |
| `GMSA007` | Low | No service owner is documented. | Assign an accountable owner and record the service purpose. |

The default scoring weights are `critical=10`, `high=7`, `medium=3`, and `low=1`. These weights only help sort a report and should not be interpreted as a formal quantitative risk model.

## Detection rules

| Rule | Event context | Severity | Intent and triage |
|---|---|---:|---|
| `GMSA-DET-001` | Event `5136`, gMSA target, sensitive attribute, actor not in approved list. | High | Validate the change ticket, actor logon, originating host, and before/after values. |
| `GMSA-DET-002` | Same context, actor explicitly approved. | Low | Preserve the event and confirm that it matches the approved request. |
| `GMSA-DET-003` | Event `4662`, gMSA target, sensitive property reference. | Medium | Correlate actor, workstation, event volume, and timing with normal service-management activity. |
| `GMSA-DET-004` | Event `4742` with a delegation-related attribute change. | High | Review the actor and target computer for unauthorized delegation or unexpected service-host changes. |

The detector currently recognizes these metadata labels as sensitive: `PrincipalsAllowedToRetrieveManagedPassword`, `msDS-GroupMSAMembership`, `msDS-ManagedPasswordId`, and `msDS-AllowedToActOnBehalfOfOtherIdentity`. Label matching is normalized for case, hyphens, and underscores, but the detector does not attempt to decode arbitrary binary event payloads.

A single alert is not proof of compromise. It is a prompt to correlate the event with directory state, administrative sessions, change management, endpoint telemetry, and other events in the same time window.

## Authorized Active Directory collection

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

The script requests account metadata, SPNs, and retrieval-principal information. It deliberately does not request managed-password values, read database files, access a KDS root key, or derive secrets. It also emits an explicit collection note in the resulting JSON.

Protect the output because directory metadata can still be sensitive. Before sharing it with a ticket, CI system, or public repository, replace real names and distinguished names with synthetic values and remove any fields added by local modifications.

## Safe lab exercise

The lab exercise in [`docs/lab.md`](docs/lab.md) is self-contained and uses fictional identities. It does not require a domain controller or credential material.

Run the full sample workflow:

```bash
python3 -m gmsa_guard audit-json fixtures/gmsa_inventory.json \
  --format markdown \
  --output /tmp/gmsa-audit.md

python3 -m gmsa_guard detect-events fixtures/events.jsonl \
  --approved-actor 'CN=svc-directory-change,OU=Service Accounts,DC=corp,DC=example,DC=test' \
  --format markdown \
  --output /tmp/gmsa-detections.md

cat /tmp/gmsa-audit.md
cat /tmp/gmsa-detections.md
```

To experiment safely, copy a fixture to `/tmp`, change only fictional metadata, and rerun the analyzer:

```bash
cp fixtures/gmsa_inventory.json /tmp/gmsa-inventory-lab.json
# Edit only /tmp/gmsa-inventory-lab.json.
python3 -m gmsa_guard audit-json /tmp/gmsa-inventory-lab.json --format json
```

Do not add real account names, passwords, hashes, Kerberos tickets, KDS root keys, `NTDS.DIT`, or production event exports to the fixture.

## Operational deployment

An enterprise pilot should begin in a disposable test domain or a narrowly scoped organizational unit. Obtain written authorization, identify the data owner, validate the PowerShell module, and protect the resulting metadata export. Start with the collector’s default behavior and review the output before introducing local transformations.

For an event pipeline, forward only the fields required for triage, normalize timestamps to ISO 8601, and maintain the approved-actor list through identity governance or change management. Test normal provisioning, service-host replacement, account disablement, and approved retrieval-group changes before enabling paging.

A practical deployment pattern is:

| Stage | Activity | Exit criterion |
|---|---|---|
| Baseline | Export sanitized inventory and collect representative events. | Owners, service hosts, and normal administrative actors are known. |
| Tune | Adjust rotation threshold and approved actors; document exceptions. | Expected administrative changes do not create unexplained high-severity noise. |
| Validate | Compare findings with directory configuration and change records. | Findings are actionable and false-positive causes are documented. |
| Integrate | Publish JSON into a SIEM, ticketing queue, or scheduled review. | Reports retain timestamps, actor, target, evidence, and triage context. |
| Operate | Review findings periodically and after identity-management changes. | Exceptions expire, owners remain current, and tests protect rule behavior. |

The tool should run from a controlled automation environment or approved administrator workstation. It should not be installed as a service, scheduled task, persistence mechanism, or agent on domain controllers.

## Incident-response workflow

When a high-severity finding or alert appears, preserve the original event and metadata before making changes. Record the event ID, timestamp, actor, target, source host, before-and-after directory values where permitted, associated ticket, and relevant host telemetry. Do not copy secret-bearing attributes into the report.

Next, validate authorization. Determine whether the actor and source host match an approved identity-management or service-management change. If the change is not authorized, follow the organization’s incident process for containment, scoping, credential hygiene, host isolation, and recovery. Remediation should be performed through supported administrative procedures rather than by modifying this analyzer.

Scope the review across related gMSAs, privileged groups, computer-account delegation attributes, service installation, scheduled tasks, and logon activity during the same time window. Finally, restore the intended least-privilege state, document root cause, and add a regression test or detection rule for the observed pattern.

The complete defensive threat model and response guidance is available in [`docs/threat-model.md`](docs/threat-model.md).

## Testing and continuous integration

Run the local test suite:

```bash
python3 -m unittest discover -s tests -v
```

Run a syntax check for the package:

```bash
python3 -m compileall -q gmsa_guard
```

Run the CLI end to end:

```bash
python3 -m gmsa_guard audit-json fixtures/gmsa_inventory.json --format json
python3 -m gmsa_guard detect-events fixtures/events.jsonl --format json
```

The GitHub Actions workflow in `.github/workflows/test.yml` tests Python 3.10, 3.11, and 3.12. It installs the package in editable mode and executes the same standard-library test suite. The workflow requests read-only repository contents permission.

The tests cover narrow allow-lists, privileged and broad principals, rotation thresholds, missing metadata, approved and unapproved changes, delegation changes, report rendering, and timestamp validation.

## Troubleshooting

| Symptom | Likely cause | Resolution |
|---|---|---|
| `Input file not found` | The path is relative to the current working directory. | Run the command from the repository root or pass an absolute path. |
| `Invalid JSON` | The inventory is not valid JSON or an event line is malformed. | Validate the file and ensure JSONL contains one object per non-empty line. |
| `Inventory root must be a JSON object` | The inventory file contains an array or scalar at the root. | Wrap records in an object with an `accounts` array. |
| No findings appear | The data does not match the implemented rules or the export is incomplete. | Review the input schema, compare with directory metadata, and do not interpret a clean report as proof of security. |
| Approved event is still high severity | The actor string does not exactly match the supplied approved value after normalization. | Compare the normalized actor identity and pass the correct `--approved-actor` value. |
| PowerShell module cannot be imported | The ActiveDirectory module is not installed or the host is not an approved administrative system. | Use an authorized Windows management host and install or enable the module according to Microsoft’s supported administration process. |

## Data handling

Treat inventory exports and event reports as sensitive directory metadata. Store them only in approved locations, restrict access, and apply retention rules appropriate to your environment. Public examples should use fictional domains and identities.

The analyzer does not intentionally process secret values. Nevertheless, it cannot guarantee that arbitrary user-provided input is free of secrets. Sanitization is the caller’s responsibility. Never commit credentials, hashes, tickets, KDS root keys, `NTDS.DIT`, or password-derived material to Git, CI artifacts, issues, pull requests, or logs.

## Contributing

Contributions should strengthen defensive administration, least-privilege review, detection quality, forensic triage, remediation safety, documentation, or test coverage. New rules should include synthetic fixture coverage, a clear finding or alert code, an explanation of likely false positives, and a recommended triage path.

Before opening a pull request, run:

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q gmsa_guard
```

Please read [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md). Pull requests must not include real directory exports or secret-bearing samples.

## License

This project is released under the MIT License. See [`LICENSE`](LICENSE).

## References

[1]: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/group-managed-service-accounts-overview "Microsoft Learn: Group Managed Service Accounts overview"

[2]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-directory-service-changes "Microsoft Learn: Audit Directory Service Changes"
