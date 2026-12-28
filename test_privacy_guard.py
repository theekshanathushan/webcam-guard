"""Tests for Phase 3 read-only privacy protection (privacy_guard.py).

Run with:
    py -m unittest -v test_privacy_guard.py
"""
import os
import unittest

import privacy_guard


class PrivacyGuardTests(unittest.TestCase):
    def test_decode_consent_subkey(self):
        name, path, pfn = privacy_guard.decode_consent_subkey(
            "C:#Program Files#Google#Chrome#Application#chrome.exe", packaged=False
        )
        self.assertEqual(name, "chrome.exe")
        self.assertEqual(path, r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        self.assertIsNone(pfn)

        pname, ppath, ppfn = privacy_guard.decode_consent_subkey(
            "Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe", packaged=True
        )
        self.assertEqual(pname, "Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe")
        self.assertIsNone(ppath)
        self.assertEqual(ppfn, "Microsoft.WindowsSoundRecorder_8wekyb3d8bbwe")

    def test_detect_new_microphone_use(self):
        baseline = {
            (False, "C:#Apps#zoom.exe"): {"name": "zoom.exe", "started_at": 1000},
        }
        current = {
            (False, "C:#Apps#zoom.exe"): {"name": "zoom.exe", "started_at": 1000},
            (False, "C:#Users#User#Downloads#rec.exe"): {"name": "rec.exe", "started_at": 2000},
        }
        found = privacy_guard.detect_new_microphone_use(baseline, current)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["name"], "rec.exe")

        # Restarted session with a newer timestamp is also detected.
        restarted = {
            (False, "C:#Apps#zoom.exe"): {"name": "zoom.exe", "started_at": 3000},
        }
        found_restart = privacy_guard.detect_new_microphone_use(baseline, restarted)
        self.assertEqual(len(found_restart), 1)
        self.assertEqual(found_restart[0]["name"], "zoom.exe")

    def test_detect_new_remote_tools(self):
        baseline = {
            100: {"pid": 100, "name": "TeamViewer.exe", "label": "TeamViewer"},
        }
        current = {
            100: {"pid": 100, "name": "TeamViewer.exe", "label": "TeamViewer"},
            200: {"pid": 200, "name": "AnyDesk.exe", "label": "AnyDesk"},
        }
        found = privacy_guard.detect_new_remote_tools(baseline, current)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["pid"], 200)
        self.assertEqual(found[0]["label"], "AnyDesk")

    def test_non_local_ipv4_filter(self):
        self.assertFalse(privacy_guard._is_non_local_ipv4("0.0.0.0"))
        self.assertFalse(privacy_guard._is_non_local_ipv4("127.0.0.1"))
        self.assertFalse(privacy_guard._is_non_local_ipv4("127.0.0.53"))
        self.assertTrue(privacy_guard._is_non_local_ipv4("93.184.216.34"))

    def test_live_readonly_calls(self):
        self.assertIsInstance(privacy_guard.snapshot_microphone(), dict)
        self.assertIsInstance(privacy_guard.snapshot_remote_tools(), dict)
        self.assertIsInstance(privacy_guard.outbound_connections(os.getpid()), list)


if __name__ == "__main__":
    unittest.main()
