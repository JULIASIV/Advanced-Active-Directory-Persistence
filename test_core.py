import json
from pathlib import Path
import unittest

from gmsa_guard.audit import audit_account, audit_inventory
from gmsa_guard.detect import detect_event, detect_events, validate_timestamp
from gmsa_guard.report import audit_to_markdown, detection_to_markdown


class AuditTests(unittest.TestCase):
    def test_narrow_account_is_not_flagged_for_access_scope(self):
        account = {
            "sam_account_name": "svc-api$",
            "enabled": True,
            "owner": "Engineering",
            "service_principal_names": ["HTTP/api"],
            "password_rotation_days": 30,
            "principals_allowed": [{"name": "API01$", "type": "computer"}],
        }
        codes = {finding["code"] for finding in audit_account(account)}
        self.assertNotIn("GMSA001", codes)
        self.assertNotIn("GMSA002", codes)
        self.assertNotIn("GMSA003", codes)
        self.assertNotIn("GMSA004", codes)
        self.assertNotIn("GMSA005", codes)
        self.assertNotIn("GMSA006", codes)
        self.assertNotIn("GMSA007", codes)

    def test_inventory_fixture_has_expected_categories(self):
        document = json.loads(Path("fixtures/gmsa_inventory.json").read_text())
        report = audit_inventory(document)
        codes = {finding["code"] for finding in report["findings"]}
        self.assertTrue({"GMSA002", "GMSA003", "GMSA005", "GMSA006"}.issubset(codes))
        self.assertGreaterEqual(report["finding_count"], 4)
        self.assertIn("metadata-only-audit", report["mode"])

    def test_markdown_report_has_table(self):
        report = audit_inventory({"domain": "test", "accounts": []})
        markdown = audit_to_markdown(report)
        self.assertIn("| Severity | Count |", markdown)
        self.assertIn("No findings", markdown)


class DetectionTests(unittest.TestCase):
    def test_unapproved_sensitive_change_is_high(self):
        event = {
            "event_id": 5136,
            "actor": "alice",
            "target": "svc-web$",
            "target_class": "msDS-GroupManagedServiceAccount",
            "attributes": ["PrincipalsAllowedToRetrieveManagedPassword"],
        }
        alerts = detect_event(event, approved_actors=["svc-directory-change"])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertEqual(alerts[0]["rule_id"], "GMSA-DET-001")

    def test_approved_sensitive_change_is_reviewable(self):
        event = {
            "event_id": "5136",
            "actor": "svc-directory-change",
            "target": "svc-web$",
            "target_class": "msDS-GroupManagedServiceAccount",
            "attributes": ["PrincipalsAllowedToRetrieveManagedPassword"],
        }
        alerts = detect_event(event, approved_actors=["svc-directory-change"])
        self.assertEqual(alerts[0]["severity"], "low")
        self.assertEqual(alerts[0]["rule_id"], "GMSA-DET-002")

    def test_detection_report_and_timestamp_helper(self):
        events = [{
            "event_id": 4742,
            "actor": "provisioning",
            "target": "WEB03$",
            "attributes": ["msDS-AllowedToActOnBehalfOfOtherIdentity"],
        }]
        report = detect_events(events)
        self.assertEqual(report["alert_count"], 1)
        self.assertIn("# gMSA Guard Detection Report", detection_to_markdown(report))
        self.assertTrue(validate_timestamp("2026-08-20T09:15:00Z"))
        self.assertFalse(validate_timestamp("not-a-timestamp"))


if __name__ == "__main__":
    unittest.main()
