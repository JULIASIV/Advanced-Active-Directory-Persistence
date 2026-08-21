"""Human-readable report rendering."""

from __future__ import annotations

import json
from typing import Any


def to_json(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2, sort_keys=True) + "\n"


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def audit_to_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# gMSA Guard Audit Report",
        "",
        "> This report is metadata-only. It does not contain passwords, KDS root keys, NTDS.DIT material, or password-derived data.",
        "",
        f"**Domain:** `{_cell(report.get('domain') or 'not specified')}`  ",
        f"**Accounts reviewed:** {report.get('account_count', 0)}  ",
        f"**Findings:** {report.get('finding_count', 0)}  ",
        f"**Weighted score:** {report.get('weighted_score', 0)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for level, count in report.get("severity_counts", {}).items():
        lines.append(f"| {_cell(level)} | {count} |")
    lines += ["", "## Findings", "", "| Severity | Code | Account | Message | Recommendation |", "|---|---|---|---|---|"]
    for finding in report.get("findings", []):
        lines.append("| " + " | ".join(_cell(finding.get(key)) for key in ("severity", "code", "account", "message", "recommendation")) + " |")
    if not report.get("findings"):
        lines.append("| — | — | — | No findings | Continue periodic review. |")
    lines += ["", "## Evidence Detail", ""]
    for index, finding in enumerate(report.get("findings", []), 1):
        lines += [f"### {index}. `{finding.get('code')}` — {finding.get('account')}", "", f"{finding.get('message')}", "", f"**Evidence:** `{json.dumps(finding.get('evidence', {}), sort_keys=True)}`", ""]
    return "\n".join(lines) + "\n"


def detection_to_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# gMSA Guard Detection Report",
        "",
        "> Alerts are generated from normalized event metadata. Investigate and validate each alert against approved change records and host telemetry.",
        "",
        f"**Alerts:** {report.get('alert_count', 0)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "|---|---:|",
    ]
    for level, count in report.get("severity_counts", {}).items():
        lines.append(f"| {_cell(level)} | {count} |")
    lines += ["", "## Alerts", "", "| Severity | Rule | Event | Actor | Target | Reason |", "|---|---|---|---|---|---|"]
    for alert in report.get("alerts", []):
        lines.append("| " + " | ".join(_cell(alert.get(key)) for key in ("severity", "rule_id", "event_id", "actor", "target", "reason")) + " |")
    if not report.get("alerts"):
        lines.append("| — | — | — | — | — | No alerts |")
    lines += ["", "## Triage Guidance", ""]
    for index, alert in enumerate(report.get("alerts", []), 1):
        lines += [f"{index}. **{alert.get('rule_id')}**: {alert.get('triage')}"]
    return "\n".join(lines) + "\n"
