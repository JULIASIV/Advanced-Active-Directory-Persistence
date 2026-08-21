"""Detection rules for normalized Windows security events.

Input is JSON Lines with one event per line. The detector is deliberately
conservative: it creates reviewable alerts from event metadata and does not
retrieve secrets or query password material.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

SENSITIVE_ATTRIBUTES = {
    "principalsallowedtoretrievemanagedpassword",
    "msds-groupmsamembership",
    "msds-managedpasswordid",
    "msds-allowedtoactonbehalfofotheridentity",
}
GMSA_CLASSES = {"msds-groupmanagedserviceaccount", "groupmanagedserviceaccount", "gmsa"}


def _norm(value: Any) -> str:
    return str(value or "").strip().casefold().replace("_", "").replace("-", "")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_gmsa(event: dict[str, Any]) -> bool:
    object_class = _norm(event.get("target_class") or event.get("object_class"))
    target = _norm(event.get("target"))
    return object_class in {_norm(x) for x in GMSA_CLASSES} or "managedserviceaccount" in target or "gmsa" in target


def _alert(rule_id: str, severity: str, event: dict[str, Any], reason: str, triage: str) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "severity": severity,
        "timestamp": event.get("timestamp"),
        "event_id": event.get("event_id"),
        "actor": event.get("actor"),
        "target": event.get("target"),
        "reason": reason,
        "triage": triage,
    }


def detect_event(event: dict[str, Any], approved_actors: Iterable[str] = ()) -> list[dict[str, Any]]:
    """Evaluate one normalized event and return zero or more alerts."""
    event_id = str(event.get("event_id") or event.get("id") or "")
    actor = _norm(event.get("actor"))
    approved = {_norm(item) for item in approved_actors}
    attributes = {_norm(item) for item in _as_list(event.get("attributes") or event.get("changed_attributes"))}
    properties = {_norm(item) for item in _as_list(event.get("properties") or event.get("accessed_properties"))}
    alerts: list[dict[str, Any]] = []

    if event_id == "5136" and _is_gmsa(event) and attributes & SENSITIVE_ATTRIBUTES:
        if actor not in approved:
            changed = sorted(attributes & SENSITIVE_ATTRIBUTES)
            alerts.append(_alert("GMSA-DET-001", "high", event, "An unapproved actor changed a sensitive gMSA-related directory attribute.", f"Validate the change ticket, actor logon, originating host, and before/after values for: {', '.join(changed)}."))
        else:
            alerts.append(_alert("GMSA-DET-002", "low", event, "An approved actor changed a sensitive gMSA-related directory attribute.", "Confirm the change matches the approved request and preserve the event with the change record."))

    if event_id == "4662" and _is_gmsa(event) and properties & SENSITIVE_ATTRIBUTES:
        alerts.append(_alert("GMSA-DET-003", "medium", event, "A directory-service access event references a sensitive gMSA-related property.", "Correlate actor, workstation, volume, and time window. Distinguish normal service-management activity from unusual reconnaissance or access."))

    if event_id == "4742" and attributes & {"msdsallowedtoactonbehalfofotheridentity"}:
        alerts.append(_alert("GMSA-DET-004", "high", event, "A computer account delegation-related attribute changed.", "Review the actor and target computer, confirm the change is authorized, and inspect for delegation abuse or unexpected service-host changes."))

    return alerts


def detect_events(events: Iterable[dict[str, Any]], approved_actors: Iterable[str] = ()) -> dict[str, Any]:
    alerts = [alert for event in events if isinstance(event, dict) for alert in detect_event(event, approved_actors)]
    severity_counts = {level: sum(1 for alert in alerts if alert["severity"] == level) for level in ("critical", "high", "medium", "low")}
    return {
        "tool": "gmsa-guard",
        "mode": "normalized-event-detection",
        "alert_count": len(alerts),
        "severity_counts": severity_counts,
        "alerts": alerts,
    }


def validate_timestamp(value: str | None) -> bool:
    """Small helper used by callers to validate ISO-8601 fixture timestamps."""
    if not value:
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return True
    except ValueError:
        return False
