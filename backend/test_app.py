import os
import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import app as backend_app
import aws_services


class AppRoutesTestCase(unittest.TestCase):
    def setUp(self):
        self.client = backend_app.app.test_client()
        self._orig_api_key = backend_app.API_KEY
        backend_app.API_KEY = ""

    def tearDown(self):
        backend_app.API_KEY = self._orig_api_key

    def test_index_and_health(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["status"], "ok")

        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["mode"], "mock")

    def test_guardduty_cloudtrail_securityhub_mock(self):
        gd = self.client.get("/api/guardduty")
        self.assertEqual(gd.status_code, 200)
        self.assertEqual(gd.get_json()["count"], 4)

        ct = self.client.get("/api/cloudtrail")
        self.assertEqual(ct.status_code, 200)
        self.assertEqual(len(ct.get_json()["events"]), 4)

        sh = self.client.get("/api/securityhub")
        self.assertEqual(sh.status_code, 200)
        self.assertEqual(sh.get_json()["count"], 2)

    def test_logs_validation(self):
        ok = self.client.get("/api/logs?group=/aws/lambda/auth&minutes=15")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["minutes"], 15)

        for bad in ("abc", "0", "-5", "99999999"):
            res = self.client.get(f"/api/logs?minutes={bad}")
            self.assertEqual(res.status_code, 400, f"Expected 400 for minutes={bad}")

    def test_alert_validation_and_subject_sanitization(self):
        non_json = self.client.post("/api/alert", data="bad", content_type="text/plain")
        self.assertEqual(non_json.status_code, 400)

        missing_msg = self.client.post("/api/alert", json={"subject": "Test"})
        self.assertEqual(missing_msg.status_code, 400)

        long_subject = "Line1\nLine2 " + ("X" * 120)
        with patch.object(backend_app, "send_sns_alert", return_value="msg-1") as mock_sns:
            ok = self.client.post(
                "/api/alert",
                json={"subject": long_subject, "message": "Threat detected"},
            )
            self.assertEqual(ok.status_code, 200)
            sent_subject = mock_sns.call_args[0][1]
            self.assertLessEqual(len(sent_subject), 100)
            self.assertNotIn("\n", sent_subject)

    def test_optional_api_key_auth(self):
        backend_app.API_KEY = "secret-token"
        self.assertEqual(self.client.get("/api/health").status_code, 200)
        self.assertEqual(self.client.get("/api/guardduty").status_code, 401)

        with_header = self.client.get(
            "/api/guardduty", headers={"X-API-Key": "secret-token"}
        )
        self.assertEqual(with_header.status_code, 200)

        with_bearer = self.client.get(
            "/api/guardduty", headers={"Authorization": "Bearer secret-token"}
        )
        self.assertEqual(with_bearer.status_code, 200)

    def test_not_found_returns_json(self):
        res = self.client.get("/does-not-exist")
        self.assertEqual(res.status_code, 404)
        self.assertIn("error", res.get_json())


class AwsServicesTestCase(unittest.TestCase):
    @patch.dict(os.environ, {"AWS_DEFAULT_REGION": "us-west-2"}, clear=False)
    @patch("aws_services.boto3.client")
    def test_guardduty_empty_detectors(self, mock_client):
        gd = MagicMock()
        gd.list_detectors.return_value = {"DetectorIds": []}
        mock_client.return_value = gd

        findings = aws_services.get_guardduty_findings()
        self.assertEqual(findings, [])
        mock_client.assert_called_once_with("guardduty", region_name="us-west-2")

    @patch("aws_services.boto3.client")
    def test_cloudtrail_handles_malformed_json_and_iso_time(self, mock_client):
        ct = MagicMock()
        dt = datetime(2026, 3, 18, 10, 0, 0, tzinfo=timezone.utc)
        ct.lookup_events.return_value = {
            "Events": [
                {
                    "EventName": "ConsoleLogin",
                    "Username": "alice",
                    "EventTime": dt,
                    "CloudTrailEvent": "not-json",
                }
            ]
        }
        mock_client.return_value = ct

        events = aws_services.get_cloudtrail_events()
        self.assertEqual(events[0]["event_time"], "2026-03-18T10:00:00+00:00")
        self.assertEqual(events[0]["source_ip"], "N/A")

    @patch("aws_services.boto3.client")
    def test_security_hub_handles_missing_optional_fields(self, mock_client):
        sh = MagicMock()
        sh.get_findings.return_value = {
            "Findings": [{"Id": "f1", "Title": "Issue", "Description": "Short"}]
        }
        mock_client.return_value = sh

        findings = aws_services.get_security_hub_findings()
        self.assertEqual(findings[0]["severity"], "LOW")
        self.assertEqual(findings[0]["product"], "Security Hub")


if __name__ == "__main__":
    unittest.main()
