"""Tests for Phase 2 read-only system health & reputation checks (system_health.py).

Run with:
    py -m unittest -v test_system_health.py
"""
import os
import unittest
from unittest import mock

import system_health


class SystemHealthTests(unittest.TestCase):
    def setUp(self):
        with system_health._rep_lock:
            system_health._rep_cache.clear()

    def test_parse_hosts_entries(self):
        sample = """
        # Default Windows hosts file
        127.0.0.1   localhost
        ::1         localhost
        127.0.0.1   mybank.com # inline comment
        10.0.0.5    ads.example.net update.vendor.test
        """
        entries = system_health.parse_hosts_entries(sample)
        self.assertEqual(
            entries,
            [
                ("10.0.0.5", "ads.example.net"),
                ("10.0.0.5", "update.vendor.test"),
                ("127.0.0.1", "mybank.com"),
            ],
        )

    def test_evaluate_health_warnings_baseline_and_changes(self):
        healthy = {
            "defender": {"available": True, "realtime": True, "antivirus": True, "tamper": True},
            "firewall": {"Domain": True, "Private": True, "Public": True},
            "proxy": {"enabled": False, "server": None, "auto_config_url": None},
            "hosts": [],
        }
        self.assertEqual(system_health.evaluate_health_warnings(healthy, baseline=None), [])
        self.assertEqual(system_health.evaluate_health_warnings(healthy, baseline=healthy), [])

        compromised = {
            "defender": {"available": True, "realtime": False, "antivirus": True, "tamper": False},
            "firewall": {"Domain": True, "Private": False, "Public": False},
            "proxy": {"enabled": True, "server": "127.0.0.1:8888", "auto_config_url": "http://bad.test/pac.js"},
            "hosts": [("127.0.0.1", "windowsupdate.microsoft.com")],
        }
        warnings = system_health.evaluate_health_warnings(compromised, baseline=healthy)
        self.assertEqual(len(warnings), 5)
        self.assertTrue(any("Defender" in w for w in warnings))
        self.assertTrue(any("Private, Public" in w for w in warnings))
        self.assertTrue(any("127.0.0.1:8888" in w for w in warnings))
        self.assertTrue(any("http://bad.test/pac.js" in w for w in warnings))
        self.assertTrue(any("windowsupdate.microsoft.com" in w for w in warnings))

        # No duplicate warnings when state stays unchanged on the next poll.
        self.assertEqual(system_health.evaluate_health_warnings(compromised, baseline=compromised), [])

    def test_hash_reputation_without_keys_and_invalid_hash(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WEBCAMGUARD_VT_API_KEY", None)
            os.environ.pop("WEBCAMGUARD_MB_API_KEY", None)
            self.assertEqual(system_health.check_hash_reputation("short")["status"], "unknown")
            with mock.patch.object(system_health.requests, "get") as mget, \
                 mock.patch.object(system_health.requests, "post") as mpost:
                res = system_health.check_hash_reputation("a" * 64)
                self.assertEqual(res["status"], "unknown")
                mget.assert_not_called()
                mpost.assert_not_called()

    def test_hash_reputation_virustotal_malicious_and_cached(self):
        fake_resp = mock.Mock(status_code=200)
        fake_resp.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 9, "suspicious": 1}}}
        }
        with mock.patch.dict(os.environ, {"WEBCAMGUARD_VT_API_KEY": "test-vt-key"}, clear=False), \
             mock.patch.object(system_health.requests, "get", return_value=fake_resp) as mget:
            res1 = system_health.check_hash_reputation("b" * 64)
            res2 = system_health.check_hash_reputation("b" * 64)
            self.assertEqual(res1["status"], "malicious")
            self.assertEqual(res1["source"], "VirusTotal")
            self.assertIn("9 malicious", res1["detail"])
            self.assertEqual(res1, res2)
            self.assertEqual(mget.call_count, 1)

    def test_hash_reputation_malwarebazaar_and_offline_fallback(self):
        fake_resp = mock.Mock(status_code=200)
        fake_resp.json.return_value = {"query_status": "ok", "data": [{"signature": "RedLineStealer"}]}
        env = {"WEBCAMGUARD_MB_API_KEY": "test-mb-key"}
        with mock.patch.dict(os.environ, env, clear=False):
            os.environ.pop("WEBCAMGUARD_VT_API_KEY", None)
            with mock.patch.object(system_health.requests, "post", return_value=fake_resp):
                res = system_health.check_hash_reputation("c" * 64)
                self.assertEqual(res["status"], "malicious")
                self.assertEqual(res["source"], "MalwareBazaar")
                self.assertEqual(res["detail"], "RedLineStealer")

            # Offline/network error returns unknown cleanly without caching failure.
            with mock.patch.object(system_health.requests, "post", side_effect=ConnectionError("offline")):
                res_err = system_health.check_hash_reputation("d" * 64)
                self.assertEqual(res_err["status"], "unknown")

    def test_live_readonly_firewall_and_proxy_checks(self):
        fw = system_health.check_firewall()
        self.assertEqual(set(fw.keys()), {"Domain", "Private", "Public"})
        proxy = system_health.check_proxy()
        self.assertIn("enabled", proxy)
        self.assertIsInstance(proxy["enabled"], bool)


if __name__ == "__main__":
    unittest.main()
