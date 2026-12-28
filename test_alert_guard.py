"""Tests for Phase 4 DNS protection & optional webhook notifications (alert_guard.py).

Run with:
    py -m unittest -v test_alert_guard.py
"""
import os
import unittest
from unittest import mock

import alert_guard


class AlertGuardTests(unittest.TestCase):
    def setUp(self):
        with alert_guard._alert_lock:
            alert_guard._last_sent.clear()

    def test_classify_dns_servers(self):
        unprotected = alert_guard.classify_dns_servers(["192.168.1.1", "8.8.8.8"])
        self.assertFalse(unprotected["protected"])
        self.assertEqual(unprotected["providers"], [])
        self.assertIsNotNone(unprotected["recommendation"])

        protected = alert_guard.classify_dns_servers(["1.1.1.2", "94.140.14.14"])
        self.assertTrue(protected["protected"])
        self.assertIn("Cloudflare Malware Blocking", protected["providers"])
        self.assertIn("AdGuard Ad & Malware Blocking", protected["providers"])
        self.assertIsNone(protected["recommendation"])

    def test_detect_dns_change(self):
        self.assertEqual(alert_guard.detect_dns_change(["192.168.1.1"], ["192.168.1.1"]), [])
        # Switching to a known security resolver is not flagged as a hijack.
        self.assertEqual(alert_guard.detect_dns_change(["192.168.1.1"], ["1.1.1.2"]), [])
        # Unexpected unknown DNS server IS flagged.
        warnings = alert_guard.detect_dns_change(["192.168.1.1"], ["192.168.1.1", "203.0.113.55"])
        self.assertEqual(warnings, ["DNS server changed to: 203.0.113.55"])

    def test_webhook_validation_and_rate_limit(self):
        self.assertFalse(alert_guard.is_valid_webhook_url(""))
        self.assertFalse(alert_guard.is_valid_webhook_url("http://insecure.example.com/hook"))
        self.assertTrue(alert_guard.is_valid_webhook_url("https://hooks.example.com/notify"))

        # Unconfigured webhook does nothing.
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WEBCAMGUARD_ALERT_WEBHOOK", None)
            with mock.patch.object(alert_guard.requests, "post") as mpost:
                self.assertFalse(alert_guard.send_security_alert("Test", "details"))
                mpost.assert_not_called()

        # Configured HTTPS webhook sends once and rate-limits immediate duplicates.
        fake_resp = mock.Mock(status_code=204)
        with mock.patch.dict(os.environ, {"WEBCAMGUARD_ALERT_WEBHOOK": "https://hooks.example.com/abc"}, clear=False), \
             mock.patch.object(alert_guard.requests, "post", return_value=fake_resp) as mpost:
            self.assertTrue(alert_guard.send_security_alert("Test", "same-detail"))
            self.assertFalse(alert_guard.send_security_alert("Test", "same-detail"))
            self.assertEqual(mpost.call_count, 1)

        # Network errors return False without raising.
        with mock.patch.dict(os.environ, {"WEBCAMGUARD_ALERT_WEBHOOK": "https://hooks.example.com/abc"}, clear=False), \
             mock.patch.object(alert_guard.requests, "post", side_effect=ConnectionError("offline")):
            self.assertFalse(alert_guard.send_security_alert("Test", "other-detail"))

    def test_live_readonly_dns_check(self):
        report = alert_guard.check_dns_protection()
        self.assertIsInstance(report["servers"], list)
        self.assertIsInstance(report["protected"], bool)

    def test_elevated_adblock_dns_helpers(self):
        with mock.patch.object(alert_guard.ctypes.windll.shell32, "ShellExecuteW", return_value=42) as mexec:
            self.assertTrue(alert_guard.enable_adblock_dns())
            self.assertTrue(alert_guard.disable_adblock_dns())
            self.assertEqual(mexec.call_count, 2)
            self.assertEqual(mexec.call_args_list[0].args[1], "runas")
            self.assertIn("-EncodedCommand", mexec.call_args_list[0].args[3])
            self.assertEqual(mexec.call_args_list[1].args[1], "runas")


if __name__ == "__main__":
    unittest.main()
