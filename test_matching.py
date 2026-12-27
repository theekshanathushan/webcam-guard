"""Tests for Webcam Guard app identity and rule-matching logic.

Run with:
    py -m unittest -v test_matching.py
"""
import ast
import os
import unittest

import identity

AGENT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.py")
RULE_FUNCTIONS = {
    "clean",
    "same_name",
    "rule_kind",
    "allows",
    "blocks",
    "same_rule",
    "rule_input",
    "has_identity_mismatch",
    "who",
}

GOOGLE_SUBJECT = "CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US"
FAKE_SUBJECT = "CN=Google LLC, O=Google LLC, L=Elsewhere, S=Nowhere, C=XX"
CAMERA_PFN = "Microsoft.WindowsCamera_8wekyb3d8bbwe"


def load_agent_rules():
    """Load the pure matching functions from agent.py without starting the GUI or AWS client."""
    with open(AGENT_PATH, encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=AGENT_PATH)
    funcs = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name in RULE_FUNCTIONS
    ]
    missing = RULE_FUNCTIONS - {node.name for node in funcs}
    if missing:
        raise AssertionError("Missing expected functions in agent.py: %s" % sorted(missing))
    namespace = {"rules": {"Trusted": [], "Blocked": []}}
    exec(compile(ast.Module(body=funcs, type_ignores=[]), AGENT_PATH, "exec"), namespace)
    return namespace


def make_app(
    name,
    status,
    publisher=None,
    subject=None,
    sha256="aa" * 32,
    package_family_name=None,
    unverified_subject=None,
):
    info = {
        "name": name,
        "path": r"C:\Apps\\" + name,
        "status": status,
        "verified": status == "Valid",
        "publisher": publisher if status == "Valid" else None,
        "signer_subject": subject if status == "Valid" else None,
        "unverified_publisher": publisher if status != "Valid" else None,
        "unverified_signer_subject": unverified_subject,
        "sha256": sha256,
        "package_family_name": package_family_name,
    }
    return {
        "name": name,
        "pid": 1234,
        "path": info["path"],
        "info": info,
        "basis": identity.trust_basis(info),
    }


class MatchingLogicTests(unittest.TestCase):
    def setUp(self):
        self.agent = load_agent_rules()
        self.allows = self.agent["allows"]
        self.blocks = self.agent["blocks"]
        self.rule_input = self.agent["rule_input"]
        self.same_rule = self.agent["same_rule"]
        self.has_mismatch = self.agent["has_identity_mismatch"]
        self.who = self.agent["who"]

    def test_real_signed_app(self):
        chrome = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32)
        rule = self.rule_input("Trusted", chrome)
        self.agent["rules"]["Trusted"] = [rule]

        self.assertEqual(chrome["basis"], ("publisher", GOOGLE_SUBJECT))
        self.assertEqual(rule.get("signer"), GOOGLE_SUBJECT)
        self.assertEqual(rule.get("publisher"), "Google LLC")
        self.assertNotIn("sha256", rule)
        self.assertTrue(self.allows(rule, chrome))
        self.assertFalse(self.has_mismatch(chrome))
        self.assertEqual(self.who(chrome), "Verified: Google LLC")

    def test_unsigned_copy_with_same_name(self):
        chrome = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32)
        fake_unsigned = make_app("chrome.exe", "NotSigned", sha256="33" * 32)
        fake_other_signer = make_app("chrome.exe", "Valid", "Google LLC", FAKE_SUBJECT, sha256="44" * 32)

        allow_chrome = self.rule_input("Trusted", chrome)
        self.agent["rules"]["Trusted"] = [allow_chrome]

        self.assertFalse(self.allows(allow_chrome, fake_unsigned))
        self.assertTrue(self.has_mismatch(fake_unsigned))
        self.assertEqual(self.who(fake_unsigned), "Unverified")

        # Same simple display name but different full certificate subject must not match.
        self.assertFalse(self.allows(allow_chrome, fake_other_signer))
        self.assertTrue(self.has_mismatch(fake_other_signer))

        # Blocking the unsigned fake by hash blocks the fake without blocking real Chrome.
        block_fake = self.rule_input("Blocked", fake_unsigned)
        self.assertTrue(self.blocks(block_fake, fake_unsigned))
        self.assertFalse(self.blocks(block_fake, chrome))

    def test_updated_version(self):
        chrome_v1 = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32)
        chrome_v2 = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="22" * 32)
        other_exe_same_signer = make_app("updater.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="22" * 32)

        allow_chrome = self.rule_input("Trusted", chrome_v1)
        self.assertTrue(self.allows(allow_chrome, chrome_v2))
        self.assertTrue(self.same_rule(allow_chrome, self.rule_input("Trusted", chrome_v2)))
        self.assertFalse(self.allows(allow_chrome, other_exe_same_signer))

        # Unsigned apps are pinned by SHA-256, so a rebuilt version must ask again.
        tool_v1 = make_app("tool.exe", "NotSigned", sha256="99" * 32)
        tool_v2 = make_app("tool.exe", "NotSigned", sha256="98" * 32)
        allow_tool = self.rule_input("Trusted", tool_v1)
        self.assertTrue(self.allows(allow_tool, tool_v1))
        self.assertFalse(self.allows(allow_tool, tool_v2))

    def test_store_app(self):
        cam_v1 = make_app("WindowsCamera.exe", "NotSigned", sha256="66" * 32, package_family_name=CAMERA_PFN)
        cam_v2 = make_app(
            "WindowsCamera.exe",
            "Valid",
            "Microsoft Corporation",
            "CN=Microsoft Corporation",
            sha256="77" * 32,
            package_family_name=CAMERA_PFN,
        )
        cam_tampered = make_app("WindowsCamera.exe", "HashMismatch", sha256="88" * 32, package_family_name=CAMERA_PFN)

        allow_cam = self.rule_input("Trusted", cam_v1)
        self.assertEqual(allow_cam.get("packageFamily"), CAMERA_PFN)
        self.assertTrue(self.allows(allow_cam, cam_v1))
        self.assertTrue(self.allows(allow_cam, cam_v2))
        self.assertEqual(self.who(cam_v1), "Verified: " + CAMERA_PFN)
        self.assertEqual(self.who(cam_v2), "Verified: Microsoft Corporation")
        self.assertFalse(self.allows(allow_cam, cam_tampered))

    def test_verification_failure(self):
        chrome = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32)
        tampered = make_app("chrome.exe", "HashMismatch", sha256="55" * 32, unverified_subject=GOOGLE_SUBJECT)
        not_trusted = make_app("chrome.exe", "NotTrusted", sha256="56" * 32, unverified_subject=GOOGLE_SUBJECT)
        check_failed = make_app("chrome.exe", "Unknown", sha256=None)

        allow_chrome = self.rule_input("Trusted", chrome)
        self.agent["rules"]["Trusted"] = [allow_chrome]

        for bad in (tampered, not_trusted, check_failed):
            self.assertIsNone(bad["basis"])
            self.assertFalse(self.allows(allow_chrome, bad))
            self.assertTrue(self.has_mismatch(bad))
            self.assertEqual(self.who(bad), "Unverified")
            with self.assertRaises(ValueError):
                self.rule_input("Trusted", bad)

        # Blocking a tampered app still works (pinned by its hash when available).
        block_tampered = self.rule_input("Blocked", tampered)
        self.assertEqual(block_tampered.get("sha256"), "55" * 32)
        self.assertTrue(self.blocks(block_tampered, tampered))

        # A publisher block also catches tampered copies claiming that publisher.
        block_chrome = self.rule_input("Blocked", chrome)
        self.assertTrue(self.blocks(block_chrome, tampered))

    def test_old_name_only_rule(self):
        chrome = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32)
        fake = make_app("chrome.exe", "NotSigned", sha256="33" * 32)
        check_failed = make_app("chrome.exe", "Unknown", sha256=None)

        legacy_allow = {"appName": "chrome.exe"}
        legacy_block = {"appName": "chrome.exe"}
        self.agent["rules"]["Trusted"] = [legacy_allow]

        # Old name-only Allow rules never auto-allow and do not trigger an identity-mismatch warning.
        for candidate in (chrome, fake, check_failed):
            self.assertFalse(self.allows(legacy_allow, candidate))
            self.assertFalse(self.has_mismatch(candidate))

        # Old name-only Block rules still block by file name.
        for candidate in (chrome, fake, check_failed):
            self.assertTrue(self.blocks(legacy_block, candidate))


if __name__ == "__main__":
    unittest.main()
