"""Tests for on-demand laptop security scanner (scanner.py).

Run with:
    py -m unittest -v test_scanner.py
"""
import json
import unittest
from unittest import mock

import scanner


class ScannerTests(unittest.TestCase):
    def test_detect_document_script_chains(self):
        rows = [
            (100, 1, "explorer.exe"),
            (200, 100, "WINWORD.EXE"),
            (300, 200, "powershell.exe"),   # malicious document pattern
            (400, 100, "AcroRd32.exe"),
            (500, 400, "cmd.exe"),          # malicious PDF pattern
            (600, 100, "cmd.exe"),          # normal user cmd launched from Explorer
        ]
        findings = scanner.detect_document_script_chains(rows=rows)
        self.assertEqual(len(findings), 2)
        titles = {f["title"] for f in findings}
        self.assertIn("Microsoft Word launched powershell.exe", titles)
        self.assertIn("Adobe Reader launched cmd.exe", titles)
        self.assertTrue(all(f["severity"] == "high" for f in findings))

    def test_summarize_findings(self):
        self.assertEqual(scanner.summarize_findings([]), ("safe", "No threats or suspicious programs found"))
        self.assertEqual(
            scanner.summarize_findings([{"severity": "warn"}]),
            ("warn", "1 warning found, no high-risk threats"),
        )
        self.assertEqual(
            scanner.summarize_findings([{"severity": "high"}, {"severity": "warn"}, {"severity": "warn"}]),
            ("high", "1 high-risk issue and 2 warnings found"),
        )

    def test_run_scan_clean_report_structure(self):
        healthy = {
            "defender": {"available": True, "realtime": True, "antivirus": True, "tamper": True},
            "firewall": {"Domain": True, "Private": True, "Public": True},
            "proxy": {"enabled": False, "server": None, "auto_config_url": None},
            "hosts": [],
        }
        with mock.patch.object(scanner.system_health, "snapshot_health", return_value=healthy), \
             mock.patch.object(scanner, "defender_threats", return_value=[]), \
             mock.patch.object(scanner, "detect_document_script_chains", return_value=[]), \
             mock.patch.object(scanner, "scan_running_processes", return_value=[]), \
             mock.patch.object(scanner.privacy_guard, "snapshot_remote_tools", return_value={}), \
             mock.patch.object(scanner.security_guard, "snapshot_startup", return_value={}), \
             mock.patch.object(scanner.alert_guard, "check_dns_protection", return_value={"protected": True}):
            report = scanner.run_scan(scan_type="fast")

        self.assertEqual(report["status"], "complete")
        self.assertEqual(report["riskLevel"], "safe")
        self.assertTrue(report["defenderActive"])
        self.assertTrue(report["firewallActive"])
        self.assertTrue(report["adBlockActive"])
        self.assertEqual(json.loads(report["findingsJson"]), [])

    def test_run_scan_detects_threats_and_unprotected_dns(self):
        unhealthy = {
            "defender": {"available": True, "realtime": False, "antivirus": True, "tamper": False},
            "firewall": {"Domain": True, "Private": True, "Public": False},
            "proxy": {"enabled": True, "server": "127.0.0.1:9090", "auto_config_url": None},
            "hosts": [],
        }
        threats = [{"threatId": "Trojan:Win32/Test", "resources": ["C:\\Users\\User\\Downloads\\bad.exe"], "actionSuccess": False}]
        with mock.patch.object(scanner.system_health, "snapshot_health", return_value=unhealthy), \
             mock.patch.object(scanner, "defender_threats", return_value=threats), \
             mock.patch.object(scanner, "detect_document_script_chains", return_value=[]), \
             mock.patch.object(scanner, "scan_running_processes", return_value=[]), \
             mock.patch.object(scanner.privacy_guard, "snapshot_remote_tools", return_value={}), \
             mock.patch.object(scanner.security_guard, "snapshot_startup", return_value={}), \
             mock.patch.object(scanner.alert_guard, "check_dns_protection", return_value={"protected": False}):
            report = scanner.run_scan(scan_type="fast")

        self.assertEqual(report["riskLevel"], "high")
        self.assertFalse(report["defenderActive"])
        self.assertFalse(report["firewallActive"])
        self.assertFalse(report["adBlockActive"])
        findings = json.loads(report["findingsJson"])
        self.assertTrue(any("Unresolved Defender threat" in f["title"] for f in findings))
        self.assertTrue(any("Defender" in f["title"] for f in findings))
        self.assertTrue(any("proxy" in f["title"].lower() for f in findings))


if __name__ == "__main__":
    unittest.main()
