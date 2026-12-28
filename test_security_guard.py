"""Tests for Phase 1 read-only security checks (security_guard.py).

Run with:
    py -m unittest -v test_security_guard.py
"""
import os
import tempfile
import unittest

import security_guard


class SecurityGuardTests(unittest.TestCase):
    def test_suspicious_paths_and_safe_paths(self):
        home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        temp_dir = os.environ.get("TEMP") or tempfile.gettempdir()
        appdata = os.environ.get("APPDATA")

        # Program Files is not flagged.
        self.assertEqual(
            security_guard.path_risks(r"C:\Program Files\Google\Chrome\Application\chrome.exe", verified=True),
            [],
        )
        # Downloads and Temp are flagged even if verified.
        downloads_exe = os.path.join(home, "Downloads", "setup.exe")
        self.assertIn("Running from Downloads folder", security_guard.path_risks(downloads_exe, verified=False))
        temp_exe = os.path.join(temp_dir, "helper.exe")
        self.assertIn("Running from Temp folder", security_guard.path_risks(temp_exe, verified=False))

        # AppData Roaming is flagged when unverified, allowed quietly when verified.
        if appdata:
            appdata_exe = os.path.join(appdata, "SomeApp", "app.exe")
            self.assertIn("Running from AppData Roaming folder", security_guard.path_risks(appdata_exe, verified=False))
            self.assertEqual(security_guard.path_risks(appdata_exe, verified=True), [])

    def test_suspicious_parent_processes(self):
        self.assertEqual(security_guard.parent_risks("explorer.exe"), [])
        self.assertEqual(security_guard.parent_risks("powershell.exe"), ["Launched by powershell.exe"])
        self.assertEqual(security_guard.parent_risks("CMD.EXE"), ["Launched by CMD.EXE"])
        self.assertEqual(security_guard.parent_risks("wscript.exe"), ["Launched by wscript.exe"])
        self.assertEqual(security_guard.parent_risks(None), [])

    def test_extract_command_path(self):
        self.assertEqual(
            security_guard.extract_command_path(r'"C:\Program Files\App\app.exe" --minimized'),
            r"C:\Program Files\App\app.exe",
        )
        self.assertEqual(
            security_guard.extract_command_path(r"C:\Tools\helper.exe /silent"),
            r"C:\Tools\helper.exe",
        )
        self.assertIsNone(security_guard.extract_command_path("   "))

    def test_detect_new_startup_entries(self):
        baseline = {
            ("HKCU\\Run", "OneDrive"): {
                "source": "HKCU\\Run",
                "name": "OneDrive",
                "command": r'"C:\Users\User\AppData\Local\Microsoft\OneDrive\OneDrive.exe" /background',
                "path": r"C:\Users\User\AppData\Local\Microsoft\OneDrive\OneDrive.exe",
            }
        }
        current = dict(baseline)
        # WebcamGuard itself is ignored.
        current[("HKCU\\Run", "WebcamGuard")] = {
            "source": "HKCU\\Run",
            "name": "WebcamGuard",
            "command": r'"C:\Apps\WebcamGuard.exe"',
            "path": r"C:\Apps\WebcamGuard.exe",
        }
        # New suspicious startup entry added.
        current[("HKCU\\Run", "FreeAdHelper")] = {
            "source": "HKCU\\Run",
            "name": "FreeAdHelper",
            "command": r'"C:\Users\User\Downloads\adhelper.exe"',
            "path": r"C:\Users\User\Downloads\adhelper.exe",
        }

        found = security_guard.detect_new_startup_entries(baseline, current)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["name"], "FreeAdHelper")

        # Modifying an existing startup command is also detected.
        modified = dict(baseline)
        modified[("HKCU\\Run", "OneDrive")] = {
            "source": "HKCU\\Run",
            "name": "OneDrive",
            "command": r'"C:\Users\User\Downloads\fake.exe"',
            "path": r"C:\Users\User\Downloads\fake.exe",
        }
        found_mod = security_guard.detect_new_startup_entries(baseline, modified)
        self.assertEqual(len(found_mod), 1)
        self.assertEqual(found_mod[0]["name"], "OneDrive")

    def test_live_parent_lookup_for_current_process(self):
        ppid, pname = security_guard.parent_process_info(os.getpid())
        self.assertIsNotNone(ppid)
        self.assertTrue(isinstance(pname, str) and len(pname) > 0)


if __name__ == "__main__":
    unittest.main()
