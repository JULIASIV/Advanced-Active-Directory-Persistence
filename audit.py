"""Metadata-only security checks for Active Directory gMSA inventories.

This module intentionally never accepts or processes passwords, KDS root keys,
NTDS.DIT data, or password-derived material. It evaluates exported inventory
metadata and access-control relationships for defensive review.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

SEVERITY_WEIGHT = {"low": 1, "medium": 3, "high": 7, "critical": 10}
BROAD_PRINCIPALS = {
    "everyone",
    "authenticated users",
    "domain users",
    "domain computers",
    "users",
}
PRIVILEGED_MARKERS = {
    "domain admins",
    "enterprise admins",
    "schema admins",
    "administrators",
    "account operators",
    "backup operators",
}


def _norm(value: Any) -> str:
    return str(value or "").strip().casefold()


def _finding(code: str, severity: str, account: dict[str, Any], message: str, evidence: dict[str, Any]) -> dict[str, Any]:
    return {
        "code": code,
        "severity": severity,
        "account": account.get("sam_account_name") or account.get("name") or "unknown",
        "distinguished_name": account.get("distinguished_name"),
        "message": message,
        "evidence": evidence,
        "recommendation": {
            "GMSA001": "Define the smallest set of computer or service identities that genuinely require managed-password retrieval.",
            "GMSA002": "Remove privileged users or groups from password-retrieval permissions; use narrowly scoped computer accounts instead.",
            "GMSA003": "Replace broad directory principals with an explicit allow-list and review the change through normal change control.",
            "GMSA004": "Reduce the retrieval group to the minimum set of service hosts and document the business owner.",
            "GMSA005": "Confirm whether the account is still used. Disable or retire unused accounts through an approved process.",
            "GMSA006": "Review the password-rotation configuration and align it with organizational policy and service compatibility.",
            "GMSA007": "Assign a technical owner and service purpose so access and lifecycle decisions are accountable.",
        }.get(code, "Review the account and remediate according to local policy."),
    }


def audit_account(account: dict[str, Any], rotation_threshold_days: int = 30) -> list[dict[str, Any]]:
    """Return findings for one metadata-only gMSA record."""
    findings: list[dict[str, Any]] = []
    name = account.get("sam_account_name") or account.get("name") or "unknown"
    principals = account.get("principals_allowed", []) or account.get("password_retrieval_principals", [])
    principal_names = [_norm(p.get("name") if isinstance(p, dict) else p) for p in principals]
    enabled = bool(account.get("enabled", True))

    if enabled and not principals:
        findings.append(_finding("GMSA001", "high", account, f"Enabled gMSA {name} has no declared password-retrieval principals.", {"principal_count": 0}))

    privileged = [
        p.get("name", str(p)) if isinstance(p, dict) else str(p)
        for p in principals
        if (_norm(p.get("name") if isinstance(p, dict) else p) in PRIVILEGED_MARKERS)
        or (isinstance(p, dict) and bool(p.get("is_privileged")))
    ]
    if privileged:
        findings.append(_finding("GMSA002", "high", account, f"gMSA {name} permits password retrieval by a privileged identity or group.", {"privileged_principals": privileged}))

    broad = [p.get("name", str(p)) if isinstance(p, dict) else str(p) for p in principals if _norm(p.get("name") if isinstance(p, dict) else p) in BROAD_PRINCIPALS]
    if broad:
        findings.append(_finding("GMSA003", "high", account, f"gMSA {name} uses a broad directory principal for password retrieval.", {"broad_principals": broad}))

    if len(principals) > 10:
        findings.append(_finding("GMSA004", "medium", account, f"gMSA {name} has an unusually large retrieval allow-list.", {"principal_count": len(principals), "review_threshold": 10}))

    spns = account.get("service_principal_names", []) or []
    if enabled and not spns:
        findings.append(_finding("GMSA005", "low", account, f"Enabled gMSA {name} has no service principal names in the export.", {"spn_count": 0}))

    rotation_days = account.get("password_rotation_days")
    if rotation_days is not None:
        try:
            if int(rotation_days) > rotation_threshold_days:
                findings.append(_finding("GMSA006", "medium", account, f"gMSA {name} reports a password-rotation interval above the configured threshold.", {"rotation_days": int(rotation_days), "threshold_days": rotation_threshold_days}))
        except (TypeError, ValueError):
            findings.append(_finding("GMSA006", "medium", account, f"gMSA {name} contains a non-numeric password-rotation interval.", {"rotation_days": rotation_days, "threshold_days": rotation_threshold_days}))

    if not account.get("owner") and not account.get("owners"):
        findings.append(_finding("GMSA007", "low", account, f"gMSA {name} has no documented service owner.", {}))

    return findings


def audit_inventory(document: dict[str, Any], rotation_threshold_days: int = 30) -> dict[str, Any]:
    """Audit an exported inventory and return a stable JSON-serializable report."""
    accounts = document.get("accounts", [])
    if not isinstance(accounts, list):
        raise ValueError("inventory field 'accounts' must be a list")
    findings = [finding for account in accounts if isinstance(account, dict) for finding in audit_account(account, rotation_threshold_days)]
    counts = Counter(f["severity"] for f in findings)
    weighted_score = sum(SEVERITY_WEIGHT[f["severity"]] for f in findings)
    return {
        "tool": "gmsa-guard",
        "mode": "metadata-only-audit",
        "domain": document.get("domain"),
        "generated_from": document.get("generated_from"),
        "account_count": len(accounts),
        "finding_count": len(findings),
        "severity_counts": {severity: counts.get(severity, 0) for severity in ("critical", "high", "medium", "low")},
        "weighted_score": weighted_score,
        "findings": findings,
    }
