# Safe Lab Guide

This exercise is intentionally self-contained. It uses fictional identities and event data so a contributor can validate the project without a domain controller or any credential material.

## Prerequisites

Use Python 3.10 or newer. From the repository root, create and activate a virtual environment, then install the package in editable mode:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

## Exercise 1: Inventory review

Run the synthetic audit:

```bash
gmsa-guard audit-json fixtures/gmsa_inventory.json --format markdown --output /tmp/gmsa-audit.md
cat /tmp/gmsa-audit.md
```

The report should identify the synthetic privileged `Backup Operators` principal, the broad `Authenticated Users` principal, the legacy account with no SPN, the account whose rotation metadata exceeds the default threshold, and any missing owner or retrieval scope metadata.

Export the same result as JSON when integrating with a CI job or ticketing workflow:

```bash
gmsa-guard audit-json fixtures/gmsa_inventory.json --format json --output /tmp/gmsa-audit.json
```

## Exercise 2: Event review

Run the normalized event detector with the fictional directory-change actor approved:

```bash
gmsa-guard detect-events fixtures/events.jsonl \
  --approved-actor 'CN=svc-directory-change,OU=Service Accounts,DC=corp,DC=example,DC=test' \
  --format markdown --output /tmp/gmsa-detections.md
cat /tmp/gmsa-detections.md
```

The first synthetic `5136` event is retained as a low-severity approved change. The second is high severity because the actor is not on the explicit approved list. The synthetic `4662` event produces a medium review alert, and the `4742` delegation-related change produces a high review alert.

## Exercise 3: Test changes safely

Copy a fixture to a temporary location and change only metadata. For example, add a fictional computer principal to `svc-web$`, run the audit again, and review how the evidence changes. Do not add passwords, hashes, tickets, database files, KDS root keys, or real identities.

```bash
cp fixtures/gmsa_inventory.json /tmp/gmsa-inventory-lab.json
# Edit only /tmp/gmsa-inventory-lab.json with a text editor.
gmsa-guard audit-json /tmp/gmsa-inventory-lab.json --format json
```

## Authorized enterprise pilot

A pilot should begin with a disposable test domain or a narrowly scoped organizational unit. Obtain written authorization, identify the data owner, validate that the PowerShell ActiveDirectory module is available, and protect the resulting metadata export. Start with the collector’s default behavior and review the output before adding any local transformations.

For event detection, forward only the fields required for triage, normalize timestamps to ISO 8601, and maintain the approved-actor list through identity governance or change management. Test normal provisioning, service-host replacement, account disablement, and approved retrieval-group changes before enabling paging.

The collector does not read managed-password attributes, KDS root keys, database files, or password-derived material. If the collection process is modified, preserve this boundary in code review and add a regression test that rejects secret-bearing fields.

## Cleanup

The exercise writes only files under the repository and the temporary paths shown above. Remove temporary reports when finished:

```bash
rm -f /tmp/gmsa-audit.md /tmp/gmsa-audit.json /tmp/gmsa-detections.md /tmp/gmsa-inventory-lab.json
```
