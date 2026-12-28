"""Tests for Webcam Guard offline protection, DPAPI cache, and event queue.

Run with:
    py -m unittest -v test_offline.py
"""
import ast
import ctypes
from ctypes import POINTER, byref, wintypes
from datetime import datetime, timezone
import hashlib
import json
import os
import platform
import queue
import tempfile
import threading
import unittest
import uuid
from botocore.exceptions import ClientError

import identity
import alert_guard

AGENT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "agent.py")
LOAD_DEFS = {
    "Blob",
    "dpapi",
    "user_key",
    "cache_path",
    "write_encrypted",
    "read_encrypted",
    "save_rules_cache",
    "load_rules_cache",
    "load_event_queue",
    "save_event_queue",
    "enqueue_event",
    "clear_user_cache",
    "is_auth_rejection",
    "saved_user",
    "remember",
    "clean",
    "same_name",
    "rule_kind",
    "allows",
    "blocks",
    "same_rule",
    "rule_input",
    "refresh_rules",
    "is_duplicate_error",
    "flush_queue",
    "record",
    "block",
    "has_identity_mismatch",
    "new_use",
    "enforce",
    "sign_out",
}

GOOGLE_SUBJECT = "CN=Google LLC, O=Google LLC, L=Mountain View, S=California, C=US"


def load_agent_offline(cache_dir, max_queue=500):
    """Load offline cache/session/enforcement code from agent.py in an isolated namespace."""
    with open(AGENT_PATH, encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=AGENT_PATH)
    nodes = [
        node for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in LOAD_DEFS
    ]
    missing = LOAD_DEFS - {node.name for node in nodes}
    if missing:
        raise AssertionError("Missing expected definitions in agent.py: %s" % sorted(missing))

    ns = {
        "ctypes": ctypes,
        "wintypes": wintypes,
        "POINTER": POINTER,
        "byref": byref,
        "hashlib": hashlib,
        "json": json,
        "os": os,
        "platform": platform,
        "threading": threading,
        "uuid": uuid,
        "datetime": datetime,
        "timezone": timezone,
        "ClientError": ClientError,
        "CACHE_DIR": cache_dir,
        "SESSION": os.path.join(cache_dir, "session.bin"),
        "MAX_EVENT_QUEUE": max_queue,
        "cache_lock": threading.Lock(),
        "lock": threading.Lock(),
        "streaming": {},
        "handled": set(),
        "alerts": queue.Queue(),
        "rules": {"Trusted": [], "Blocked": []},
        "RULE_FIELDS": "id appName packageFamily signer publisher sha256 path",
        "CREATE": "mutation CreateCameraEvent",
        "alert_guard": alert_guard,
    }
    exec(compile(ast.Module(body=nodes, type_ignores=[]), AGENT_PATH, "exec"), ns)
    return ns


def make_app(name, status, publisher=None, subject=None, sha256="aa" * 32, pid=100):
    info = {
        "name": name,
        "path": r"C:\Apps\\" + name,
        "status": status,
        "verified": status == "Valid",
        "publisher": publisher if status == "Valid" else None,
        "signer_subject": subject if status == "Valid" else None,
        "unverified_publisher": publisher if status != "Valid" else None,
        "unverified_signer_subject": None,
        "sha256": sha256,
        "package_family_name": None,
    }
    return {
        "name": name,
        "pid": pid,
        "path": info["path"],
        "info": info,
        "basis": identity.trust_basis(info),
    }


class FakeUser:
    def __init__(self, username, refresh_token="tok-123", renew_error=None):
        self.username = username
        self.refresh_token = refresh_token
        self.id_token = None
        self._renew_error = renew_error

    def renew_access_token(self):
        if self._renew_error is not None:
            raise self._renew_error
        self.id_token = "fresh-id-token"


class OfflineProtectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ns = load_agent_offline(self.tmp.name, max_queue=5)
        self.ns["user"] = FakeUser("alice@example.com")

    def tearDown(self):
        self.tmp.cleanup()

    def test_dpapi_cache_encrypted_and_per_user(self):
        alice_rules = {
            "Trusted": [{"appName": "chrome.exe", "signer": GOOGLE_SUBJECT, "publisher": "Google LLC"}],
            "Blocked": [{"appName": "bad.exe", "sha256": "bb" * 32}],
        }
        bob_rules = {
            "Trusted": [],
            "Blocked": [{"appName": "zoom.exe"}],
        }
        self.ns["save_rules_cache"]("alice@example.com", alice_rules)
        self.ns["save_rules_cache"]("bob@example.com", bob_rules)

        alice_file = self.ns["cache_path"]("rules", "alice@example.com")
        bob_file = self.ns["cache_path"]("rules", "bob@example.com")
        self.assertNotEqual(alice_file, bob_file)

        # Stored bytes must be DPAPI-encrypted, not plaintext JSON.
        with open(alice_file, "rb") as f:
            raw = f.read()
        self.assertNotIn(b"chrome.exe", raw)
        self.assertNotIn(b"Google LLC", raw)

        self.assertEqual(self.ns["load_rules_cache"]("alice@example.com"), alice_rules)
        self.assertEqual(self.ns["load_rules_cache"]("bob@example.com"), bob_rules)

        # Copying Alice's encrypted file to Bob's cache path must be rejected.
        with open(bob_file, "wb") as f:
            f.write(raw)
        self.assertEqual(self.ns["load_rules_cache"]("bob@example.com"), {"Trusted": [], "Blocked": []})

    def test_damaged_or_missing_cache_never_auto_allows(self):
        chrome = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32)
        path = self.ns["cache_path"]("rules", "alice@example.com")

        # 1. Missing cache
        loaded = self.ns["load_rules_cache"]("alice@example.com")
        self.assertEqual(loaded, {"Trusted": [], "Blocked": []})
        self.assertFalse(any(self.ns["allows"](r, chrome) for r in loaded["Trusted"]))

        # 2. Corrupted / truncated bytes
        with open(path, "wb") as f:
            f.write(b"not-valid-dpapi-ciphertext")
        loaded = self.ns["load_rules_cache"]("alice@example.com")
        self.assertEqual(loaded, {"Trusted": [], "Blocked": []})
        self.assertFalse(any(self.ns["allows"](r, chrome) for r in loaded["Trusted"]))

        # 3. Valid DPAPI blob but malformed structure
        self.ns["write_encrypted"](path, {"user": "alice@example.com", "Trusted": "bad", "Blocked": []})
        loaded = self.ns["load_rules_cache"]("alice@example.com")
        self.assertEqual(loaded, {"Trusted": [], "Blocked": []})

    def test_offline_enforcement_and_identity_verification(self):
        chrome = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32, pid=101)
        fake_chrome = make_app("chrome.exe", "NotSigned", sha256="22" * 32, pid=102)
        blocked_app = make_app("spy.exe", "NotSigned", sha256="33" * 32, pid=103)

        self.ns["rules"] = {
            "Trusted": [{"appName": "chrome.exe", "signer": GOOGLE_SUBJECT, "publisher": "Google LLC"}],
            "Blocked": [{"appName": "spy.exe", "sha256": "33" * 32}],
        }
        apps_by_pid = {101: chrome, 102: fake_chrome, 103: blocked_app}
        closed = []

        def offline_graphql(query, variables=None):
            raise ConnectionError("offline")

        self.ns["graphql"] = offline_graphql
        self.ns["describe"] = lambda pid: apps_by_pid[pid]
        self.ns["close_app"] = lambda pid, path: (closed.append((pid, path)), "App closed.")[1]

        # Real Chrome is allowed using cached identity rule; fake chrome.exe prompts with mismatch warning.
        self.ns["new_use"](101)
        self.ns["new_use"](102)
        self.assertTrue(closed == [])
        asked = self.ns["alerts"].get_nowait()
        self.assertEqual(asked["pid"], 102)
        self.assertTrue(asked["mismatch"])
        self.assertTrue(self.ns["alerts"].empty())

        # enforce() must still block active processes when refresh_rules() fails offline.
        self.ns["streaming"]["cam0"] = {103}
        self.ns["enforce"]()
        self.assertEqual(closed, [(103, blocked_app["path"])])

        # All 3 offline events (Allowed, Asked, Blocked) were queued with original timestamps.
        queued = self.ns["load_event_queue"]("alice@example.com")
        self.assertEqual([e["action"] for e in queued], ["Allowed", "Asked", "Blocked"])

    def test_event_queue_limit_original_time_and_deduplicated_flush(self):
        app = make_app("chrome.exe", "Valid", "Google LLC", GOOGLE_SUBJECT, sha256="11" * 32)
        uploaded = []
        server_ids = set()

        # Start offline: queue 7 events when MAX_EVENT_QUEUE is 5 -> oldest 2 dropped.
        self.ns["graphql"] = lambda query, variables=None: (_ for _ in ()).throw(ConnectionError("offline"))
        for i in range(7):
            self.ns["record"](app, "Allowed-%d" % i)

        queued = self.ns["load_event_queue"]("alice@example.com")
        self.assertEqual(len(queued), 5)
        self.assertEqual([e["action"] for e in queued], ["Allowed-2", "Allowed-3", "Allowed-4", "Allowed-5", "Allowed-6"])
        original_times = {e["id"]: e["usedAt"] for e in queued}

        # Simulate flaky network: event 0 succeeds on server AND raises a lost-response error,
        # then on retry the server returns ConditionalCheckFailedException (duplicate id).
        flaky_once = {"triggered": False}

        def flaky_graphql(query, variables=None):
            item = variables["input"]
            if item["id"] in server_ids:
                raise RuntimeError("The conditional request failed (ConditionalCheckFailedException)")
            server_ids.add(item["id"])
            uploaded.append(dict(item))
            if not flaky_once["triggered"]:
                flaky_once["triggered"] = True
                raise ConnectionError("response lost after server commit")
            return {"createCameraEvent": item}

        self.ns["graphql"] = flaky_graphql
        self.ns["flush_queue"]("alice@example.com")
        # First flush stopped after lost response; event 0 stays in queue for retry.
        self.assertEqual(len(self.ns["load_event_queue"]("alice@example.com")), 5)

        # Second flush retries event 0 (server reports duplicate -> treated as done), then uploads 1..4.
        self.ns["flush_queue"]("alice@example.com")
        self.assertEqual(self.ns["load_event_queue"]("alice@example.com"), [])
        self.assertEqual(len(uploaded), 5)
        self.assertEqual(len({e["id"] for e in uploaded}), 5)
        for item in uploaded:
            self.assertEqual(item["usedAt"], original_times[item["id"]])

    def test_offline_startup_with_saved_session_vs_auth_rejection(self):
        self.ns["remember"](FakeUser("alice@example.com", refresh_token="saved-refresh"))

        # Network error during token renewal -> still starts with saved session.
        self.ns["new_user"] = lambda **kw: FakeUser(
            kw["username"], kw["refresh_token"], renew_error=ConnectionError("no internet")
        )
        account = self.ns["saved_user"]()
        self.assertIsNotNone(account)
        self.assertEqual(account.username, "alice@example.com")
        self.assertEqual(account.refresh_token, "saved-refresh")

        # Cognito auth rejection -> returns None so login prompt is shown.
        auth_err = ClientError({"Error": {"Code": "NotAuthorizedException", "Message": "Revoked"}}, "InitiateAuth")
        self.ns["new_user"] = lambda **kw: FakeUser(
            kw["username"], kw["refresh_token"], renew_error=auth_err
        )
        self.assertIsNone(self.ns["saved_user"]())

        # Corrupted session file -> returns None.
        with open(self.ns["SESSION"], "wb") as f:
            f.write(b"corrupt")
        self.assertIsNone(self.ns["saved_user"]())

    def test_sign_out_deletes_user_cache_and_session(self):
        self.ns["remember"](FakeUser("alice@example.com", refresh_token="saved-refresh"))
        self.ns["save_rules_cache"]("alice@example.com", {"Trusted": [], "Blocked": [{"appName": "spy.exe"}]})
        self.ns["enqueue_event"]("alice@example.com", {"id": "e1", "usedAt": "2026-12-28T00:00:00+00:00"})
        self.ns["save_rules_cache"]("bob@example.com", {"Trusted": [], "Blocked": [{"appName": "zoom.exe"}]})

        quit_called = []
        self.ns["root"] = type("Root", (), {"quit": lambda self: quit_called.append(True)})()

        self.ns["sign_out"]()
        self.assertEqual(quit_called, [True])
        self.assertFalse(os.path.exists(self.ns["SESSION"]))
        self.assertFalse(os.path.exists(self.ns["cache_path"]("rules", "alice@example.com")))
        self.assertFalse(os.path.exists(self.ns["cache_path"]("queue", "alice@example.com")))
        # Other user's cache stays intact.
        self.assertTrue(os.path.exists(self.ns["cache_path"]("rules", "bob@example.com")))


if __name__ == "__main__":
    unittest.main()
