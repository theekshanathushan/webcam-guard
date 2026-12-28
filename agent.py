import ctypes, hashlib, json, os, sys, time, getpass, platform, queue, signal, threading, uuid, requests
import tkinter as tk
from tkinter import messagebox
from ctypes import wintypes, POINTER, WINFUNCTYPE, byref, c_void_p, c_long, c_ulong
from datetime import datetime, timezone
from pycognito import Cognito
from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError
import winreg
import identity
import security_guard
import system_health
import privacy_guard
import alert_guard
import scanner

DEBUG = "--debug" in sys.argv

# ---------- Camera detection (Windows sensor activity monitor) ----------
def call(ptr, index, argtypes, *args):
    """Call method number `index` of a Windows COM object."""
    table = ctypes.cast(ptr, POINTER(POINTER(c_void_p))).contents
    method = WINFUNCTYPE(c_long, c_void_p, *argtypes)(table[index])
    result = method(ptr, *args)
    if result < 0:
        raise OSError("Windows error 0x%08X" % (result & 0xFFFFFFFF))

def release(ptr):
    table = ctypes.cast(ptr, POINTER(POINTER(c_void_p))).contents
    WINFUNCTYPE(c_ulong, c_void_p)(table[2])(ptr)

started = queue.Queue()   # process IDs that just started using a camera
streaming = {}            # camera id -> set of process IDs
lock = threading.Lock()

def read_report(report):
    count = c_ulong()
    call(report, 3, [POINTER(c_ulong)], byref(count))
    for i in range(count.value):
        sensor = c_void_p()
        call(report, 4, [c_ulong, POINTER(c_void_p)], i, byref(sensor))
        try:
            name = ctypes.create_unicode_buffer(1024)
            call(sensor, 4, [wintypes.LPWSTR, c_ulong, POINTER(c_ulong)],
                 name, 1024, byref(c_ulong()))
            total = c_ulong()
            call(sensor, 5, [POINTER(c_ulong)], byref(total))
            pids = set()
            for j in range(total.value):
                activity = c_void_p()
                call(sensor, 6, [c_ulong, POINTER(c_void_p)], j, byref(activity))
                try:
                    pid, active = c_ulong(), wintypes.BOOL()
                    call(activity, 3, [POINTER(c_ulong)], byref(pid))
                    call(activity, 4, [POINTER(wintypes.BOOL)], byref(active))
                    if DEBUG:
                        print("debug: PID", pid.value, "streaming =", bool(active.value))
                    if active.value:
                        pids.add(pid.value)
                finally:
                    release(activity)
            with lock:
                known = set().union(*streaming.values()) if streaming else set()
                streaming[name.value] = pids
            for new_pid in pids - known:
                started.put(new_pid)
        finally:
            release(sensor)

IIDS = {uuid.UUID("00000000-0000-0000-C000-000000000046").bytes_le,
        uuid.UUID("DE5072EE-DBE3-46DC-8A87-B6F631194751").bytes_le}
QI = WINFUNCTYPE(c_long, c_void_p, c_void_p, POINTER(c_void_p))
REF = WINFUNCTYPE(c_ulong, c_void_p)
REPORT = WINFUNCTYPE(c_long, c_void_p, c_void_p)

def query_interface(this, iid, out):
    if ctypes.string_at(iid, 16) in IIDS:
        out[0] = this
        return 0
    out[0] = None
    return -2147467262  # E_NOINTERFACE

def on_report(this, report):
    try:
        read_report(report)
    except Exception as error:
        print("Could not read camera report:", error)
    return 0

methods = (QI(query_interface), REF(lambda this: 1), REF(lambda this: 1), REPORT(on_report))
vtable = (c_void_p * 4)(*[ctypes.cast(m, c_void_p) for m in methods])
callback = c_void_p(ctypes.addressof(vtable))

def monitor_thread():
    try:
        ctypes.OleDLL("ole32").CoInitializeEx(None, 0)
        ctypes.OleDLL("mfplat").MFStartup(0x00020070, 0)
        create = ctypes.OleDLL("mfsensorgroup").MFCreateSensorActivityMonitor
        create.argtypes = [c_void_p, POINTER(c_void_p)]
        monitor = c_void_p()
        create(byref(callback), byref(monitor))
        call(monitor, 3, [])  # Start
    except Exception as error:
        print("Could not start the camera monitor:", error)
        return
    while True:
        time.sleep(1)

# ---------- Processes ----------
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, POINTER(wintypes.DWORD)]
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

PROTECTED = {"system", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
             "winlogon.exe", "svchost.exe", "dwm.exe", "explorer.exe",
             "applicationframehost.exe", "runtimebroker.exe"}

def image_path(handle):
    buffer = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(buffer))
    ok = kernel32.QueryFullProcessImageNameW(handle, 0, buffer, byref(size))
    return buffer.value if ok else None

def path_of(pid):
    handle = kernel32.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        return image_path(handle)
    finally:
        kernel32.CloseHandle(handle)

def close_app(pid, path):
    name = os.path.basename(path).casefold()
    windows = os.environ.get("WINDIR", r"C:\Windows").casefold() + "\\"
    if name in PROTECTED or path.casefold().startswith(windows):
        return "Windows system process. It was left open."
    handle = kernel32.OpenProcess(0x1001, False, pid)
    if not handle:
        return "Could not open the app. It may have closed already."
    try:
        if image_path(handle) == path and kernel32.TerminateProcess(handle, 1):
            return "App closed."
        return "Could not close the app."
    finally:
        kernel32.CloseHandle(handle)

# ---------- AWS ----------
base = getattr(sys, "_MEIPASS", os.getcwd())   # inside the .exe, or current folder
with open(os.path.join(base, "amplify_outputs.json")) as f:
    cfg = json.load(f)

def graphql(query, variables=None):
    if not getattr(user, "id_token", None):
        user.renew_access_token()
    else:
        user.check_token()
    response = requests.post(cfg["data"]["url"], timeout=10,
                             headers={"Authorization": user.id_token},
                             json={"query": query, "variables": variables or {}})
    response.raise_for_status()
    payload = response.json()
    if payload.get("errors"):
        raise RuntimeError(payload["errors"][0].get("message"))
    return payload["data"]

# Every field is selected so the dashboard's live updates receive all of them.
RULE_FIELDS = "id appName packageFamily signer publisher sha256 path owner createdAt updatedAt"
EVENT_FIELDS = ("id appName device usedAt action packageFamily signer publisher sha256 path "
                "verification owner createdAt updatedAt")
REPORT_FIELDS = ("id device scanType status riskLevel summary adBlockActive defenderActive "
                 "firewallActive findingsJson scannedAt owner createdAt updatedAt")
CREATE = """mutation($input: CreateCameraEventInput!) {
  createCameraEvent(input: $input) { %s }
}""" % EVENT_FIELDS
UPDATE_REPORT = """mutation($input: UpdateSecurityReportInput!) {
  updateSecurityReport(input: $input) { %s }
}""" % REPORT_FIELDS

# ---------- Sign in (remembered, encrypted for this Windows user) ----------
CACHE_DIR = os.path.join(os.environ["APPDATA"], "WebcamGuard")
SESSION = os.path.join(CACHE_DIR, "session.bin")
MAX_EVENT_QUEUE = 500
cache_lock = threading.Lock()

class Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", POINTER(ctypes.c_char))]

def dpapi(function, raw):
    """Encrypt or decrypt with Windows Data Protection."""
    buffer = ctypes.create_string_buffer(raw, len(raw))
    source = Blob(len(raw), ctypes.cast(buffer, POINTER(ctypes.c_char)))
    result = Blob()
    if not getattr(ctypes.windll.crypt32, function)(
            byref(source), None, None, None, None, 0, byref(result)):
        raise OSError("Windows could not protect the sign-in")
    value = ctypes.string_at(result.data, result.size)
    ctypes.windll.kernel32.LocalFree(result.data)
    return value

def user_key(username):
    return hashlib.sha256(username.strip().lower().encode("utf-8")).hexdigest()[:24]

def cache_path(kind, username):
    return os.path.join(CACHE_DIR, "{}_{}.bin".format(kind, user_key(username)))

def write_encrypted(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    encrypted = dpapi("CryptProtectData", json.dumps(payload).encode("utf-8"))
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(encrypted)
    os.replace(tmp, path)

def read_encrypted(path):
    with open(path, "rb") as f:
        return json.loads(dpapi("CryptUnprotectData", f.read()).decode("utf-8"))

def save_rules_cache(username, current_rules):
    with cache_lock:
        write_encrypted(cache_path("rules", username), {
            "user": username.strip().lower(),
            "Trusted": list(current_rules.get("Trusted", [])),
            "Blocked": list(current_rules.get("Blocked", [])),
        })

def load_rules_cache(username):
    """Load cached rules for this user. Missing or damaged cache always returns empty rules."""
    empty = {"Trusted": [], "Blocked": []}
    try:
        with cache_lock:
            data = read_encrypted(cache_path("rules", username))
        if not isinstance(data, dict) or data.get("user") != username.strip().lower():
            return empty
        loaded = {}
        for model in ("Trusted", "Blocked"):
            items = data.get(model)
            if not isinstance(items, list):
                return empty
            loaded[model] = [
                r for r in items
                if isinstance(r, dict) and isinstance(r.get("appName"), str) and r["appName"].strip()
            ]
        return loaded
    except Exception:
        return empty

def load_event_queue(username):
    try:
        with cache_lock:
            data = read_encrypted(cache_path("queue", username))
        if not isinstance(data, dict) or data.get("user") != username.strip().lower():
            return []
        events = data.get("events")
        if not isinstance(events, list):
            return []
        return [
            e for e in events
            if isinstance(e, dict) and isinstance(e.get("id"), str) and isinstance(e.get("usedAt"), str)
        ][-MAX_EVENT_QUEUE:]
    except Exception:
        return []

def save_event_queue(username, events):
    trimmed = events[-MAX_EVENT_QUEUE:]
    with cache_lock:
        write_encrypted(cache_path("queue", username), {
            "user": username.strip().lower(),
            "events": trimmed,
        })

def enqueue_event(username, event):
    queued = load_event_queue(username)
    if any(e.get("id") == event.get("id") for e in queued):
        return
    queued.append(event)
    save_event_queue(username, queued)

def clear_user_cache(username):
    with cache_lock:
        for kind in ("rules", "queue"):
            path = cache_path(kind, username)
            for target in (path, path + ".tmp"):
                try:
                    if os.path.exists(target):
                        os.remove(target)
                except OSError:
                    pass

def is_auth_rejection(error):
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")
        return code in ("NotAuthorizedException", "UserNotFoundException",
                        "UserNotConfirmedException", "PasswordResetRequiredException")
    return False

def new_user(**extra):
    return Cognito(cfg["auth"]["user_pool_id"], cfg["auth"]["user_pool_client_id"],
                   botocore_config=Config(signature_version=UNSIGNED), **extra)

def saved_user():
    try:
        with open(SESSION, "rb") as f:
            data = json.loads(dpapi("CryptUnprotectData", f.read()))
        email, token = data["email"], data["token"]
        if not email or not token:
            return None
    except Exception:
        return None
    account = new_user(username=email, refresh_token=token)
    try:
        account.renew_access_token()
    except Exception as error:
        if is_auth_rejection(error):
            return None
        print("Starting offline with saved session:", error)
    return account

def remember(user):
    os.makedirs(os.path.dirname(SESSION), exist_ok=True)
    data = json.dumps({"email": user.username, "token": user.refresh_token})
    with open(SESSION, "wb") as f:
        f.write(dpapi("CryptProtectData", data.encode()))

def ask_login():
    win = tk.Tk()
    win.title("TrustGuard - Sign in")
    win.configure(bg="#111713", padx=28, pady=22)
    result = {}

    def label(text, color="#f2f7f3", size=10):
        widget = tk.Label(win, text=text, bg="#111713", fg=color, font=("Segoe UI", size))
        widget.pack(anchor="w", pady=(6, 2))
        return widget

    label("TrustGuard", "#b5f36a", 16)
    label("Email")
    email = tk.Entry(win, width=34, font=("Segoe UI", 11))
    email.pack(ipady=4)
    label("Password")
    password = tk.Entry(win, width=34, show="*", font=("Segoe UI", 11))
    password.pack(ipady=4)
    message = label("", "#ff6b6b")

    def submit(event=None):
        try:
            user = new_user(username=email.get().strip())
            user.authenticate(password=password.get())
            remember(user)
            result["user"] = user
            win.destroy()
        except Exception as error:
            message.config(text="Sign in failed: {}".format(type(error).__name__))

    tk.Button(win, text="Sign in", command=submit, bg="#b5f36a", fg="#10160f",
              font=("Segoe UI Semibold", 11), relief="flat", pady=6).pack(fill="x", pady=(8, 0))
    win.bind("<Return>", submit)
    email.focus_force()
    win.mainloop()
    return result.get("user")

def start_with_windows():
    if not getattr(sys, "frozen", False):
        return   # only for the .exe
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                        r"Software\Microsoft\Windows\CurrentVersion\Run",
                        0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, "WebcamGuard", 0, winreg.REG_SZ, '"{}"'.format(sys.executable))

# allow only one copy to run
mutex = kernel32.CreateMutexW(None, False, "WebcamGuardAgent")
if ctypes.get_last_error() == 183:   # already running
    sys.exit()

user = saved_user()
remembered = user is not None
if not user:
    user = ask_login()
if not user:
    sys.exit()
start_with_windows()

# ---------- Permissions ----------
jobs = queue.Queue()    # network work, done in one background thread
alerts = queue.Queue()  # popups waiting to be shown
startup_alerts = queue.Queue()  # read-only alerts for newly added startup apps
health_alerts = queue.Queue()   # read-only alerts for Defender/Firewall/proxy/hosts changes
privacy_alerts = queue.Queue()  # read-only alerts for microphone and remote-access tools
open_popups = set()
scan_lock = threading.Lock()
rules = load_rules_cache(user.username)  # last known rules, encrypted per user
handled = set()         # blocked process IDs already dealt with

# An app here is: {"name", "pid", "path", "info": identity.identify(), "basis": identity.trust_basis()}
def describe(pid):
    info = identity.identify(pid)
    for problem in info["errors"]:
        print("Identity of PID {}: {}".format(pid, problem))
    try:
        risks = security_guard.assess_process(pid, info["path"], verified=info["verified"])
    except Exception:
        risks = []
    if not info["verified"] and info.get("sha256"):
        try:
            rep = system_health.check_hash_reputation(info["sha256"])
            if rep.get("status") == "malicious":
                risks.insert(0, "Flagged by {}: {}".format(rep["source"], rep["detail"]))
        except Exception:
            pass
    if not info["verified"] or risks:
        try:
            conns = privacy_guard.outbound_connections(pid, limit=3)
            if conns:
                risks.append("Connected to: " + ", ".join(conns))
        except Exception:
            pass
    return {"name": info["name"] or "PID {}".format(pid), "pid": pid, "path": info["path"],
            "info": info, "basis": identity.trust_basis(info), "risks": risks}

def clean(value):
    return (value or "").strip()

def same_name(rule, app):
    return clean(rule.get("appName")).lower() == app["name"].lower()

def rule_kind(rule):
    """package, publisher or hash, or None for an old name-only rule."""
    if clean(rule.get("packageFamily")):
        return "package"
    if clean(rule.get("signer")):
        return "publisher"
    if clean(rule.get("sha256")):
        return "hash"
    return None

def allows(rule, app):
    """Allow rules match only a verified identity. Name-only rules never match."""
    basis = app["basis"]
    if basis is None or rule_kind(rule) != basis[0]:
        return False
    kind, value = basis
    if kind == "package":
        return clean(rule["packageFamily"]).lower() == value
    if kind == "publisher":
        return clean(rule["signer"]) == value and same_name(rule, app)
    return clean(rule["sha256"]).lower() == value

def blocks(rule, app):
    """Block rules match by identity, or by name for old name-only rules.
    Blocking too much is the safe direction, so unverified signer names also count here."""
    info, kind = app["info"], rule_kind(rule)
    if kind is None:
        return same_name(rule, app)
    if kind == "package":
        return clean(info["package_family_name"]).lower() == clean(rule["packageFamily"]).lower()
    if kind == "publisher":
        signers = {clean(info["signer_subject"]), clean(info["unverified_signer_subject"])} - {""}
        return clean(rule["signer"]) in signers and same_name(rule, app)
    return clean(info["sha256"]).lower() == clean(rule["sha256"]).lower()

def same_rule(a, b):
    kind = rule_kind(a)
    if kind != rule_kind(b):
        return False
    if kind == "package":
        return clean(a["packageFamily"]).lower() == clean(b["packageFamily"]).lower()
    if kind == "hash":
        return clean(a["sha256"]).lower() == clean(b["sha256"]).lower()
    same = clean(a["appName"]).lower() == clean(b["appName"]).lower()
    return same and (kind is None or clean(a["signer"]) == clean(b["signer"]))

def rule_input(model, app):
    """The record to save for an Always allow / Always block choice."""
    info, basis = app["info"], app["basis"]
    data = {"appName": app["name"], "path": app["path"],
            "publisher": info["publisher"] if info["verified"] else None}
    if basis:
        field = {"package": "packageFamily", "publisher": "signer", "hash": "sha256"}[basis[0]]
        data[field] = info["package_family_name"] if basis[0] == "package" else basis[1]
    elif model == "Trusted":
        raise ValueError("{} could not be verified, so it cannot be always allowed".format(app["name"]))
    elif info["sha256"]:
        data["sha256"] = info["sha256"]   # block this exact file
    return {k: v for k, v in data.items() if v}

def refresh_rules():
    fresh = {}
    for model in ("Trusted", "Blocked"):
        data = graphql("query { list%sApps(limit: 1000) { items { %s } } }" % (model, RULE_FIELDS))
        fresh[model] = [i for i in data["list%sApps" % model]["items"] if i and i.get("appName")]
    rules["Trusted"] = fresh["Trusted"]
    rules["Blocked"] = fresh["Blocked"]
    try:
        save_rules_cache(user.username, rules)
    except Exception as error:
        print("Could not save offline rules cache:", error)

def delete_rule(model, rule):
    graphql("mutation($input: Delete%sAppInput!) { delete%sApp(input: $input) { %s } }"
            % (model, model, RULE_FIELDS), {"input": {"id": rule["id"]}})

def save_rule(model, app):
    new = rule_input(model, app)
    refresh_rules()
    if model == "Trusted":
        # a block that matches this app would win, and old name-only allows are replaced
        stale = [("Blocked", r) for r in rules["Blocked"] if blocks(r, app)]
        stale += [("Trusted", r) for r in rules["Trusted"] if rule_kind(r) is None and same_name(r, app)]
    else:
        stale = [("Trusted", r) for r in rules["Trusted"] if allows(r, app)]
    for other, rule in stale:
        delete_rule(other, rule)
    if not any(same_rule(r, new) for r in rules[model]):
        graphql("mutation($input: Create%sAppInput!) { create%sApp(input: $input) { %s } }"
                % (model, model, RULE_FIELDS), {"input": new})
    refresh_rules()
    print(model + ":", app["name"], app["basis"] or "(name/file only)")

def is_duplicate_error(error):
    text = str(error).lower()
    return "conditionalcheckfailed" in text or "conditional request failed" in text or "already exists" in text

def flush_queue(username):
    queued = load_event_queue(username)
    while queued:
        event = queued[0]
        try:
            graphql(CREATE, {"input": event})
        except Exception as error:
            if not is_duplicate_error(error):
                break
        queued.pop(0)
        save_event_queue(username, queued)

def record(app, action):
    info = app["info"]
    print(action + ":", app["name"], app["basis"] or "(not verified: %s)" % info["status"])
    data = {"id": str(uuid.uuid4()), "appName": app["name"], "device": platform.node(),
            "action": action, "usedAt": datetime.now(timezone.utc).isoformat(),
            "packageFamily": info["package_family_name"],
            "signer": info["signer_subject"] if info["verified"] else None,
            "publisher": info["publisher"] if info["verified"] else None,
            "sha256": info["sha256"], "path": app["path"], "verification": info["status"]}
    event = {k: v for k, v in data.items() if v}
    try:
        graphql(CREATE, {"input": event})
    except Exception as error:
        if not is_duplicate_error(error):
            enqueue_event(user.username, event)
            print("Queued offline event:", app["name"], error)

def block(app):
    handled.add(app["pid"])
    closed = app["path"] is not None and close_app(app["pid"], app["path"]) == "App closed."
    record(app, "Blocked" if closed else "Block failed")

def has_identity_mismatch(app):
    """True when an app shares a name with a verified trusted rule but has a different identity."""
    if any(allows(r, app) for r in rules["Trusted"]):
        return False
    return any(rule_kind(r) is not None and same_name(r, app) for r in rules["Trusted"])

def new_use(pid):
    handled.discard(pid)
    app = describe(pid)
    try:
        refresh_rules()
    except Exception as error:
        print("Using last known permissions:", error)
    if any(blocks(r, app) for r in rules["Blocked"]):
        block(app)
    elif any(allows(r, app) for r in rules["Trusted"]):
        record(app, "Allowed")
    else:
        app["mismatch"] = has_identity_mismatch(app)
        alerts.put(app)
        if app["mismatch"] or app.get("risks"):
            detail = app["name"]
            if app["mismatch"]:
                detail += " (identity mismatch with trusted app)"
            if app.get("risks"):
                detail += " - " + "; ".join(app["risks"])
            alert_guard.send_security_alert("Suspicious camera access", detail)
        record(app, "Asked")

def enforce():
    """Stop blocked apps that are using the camera right now."""
    try:
        refresh_rules()
    except Exception as error:
        print("Using cached permissions:", error)
    with lock:
        active = set().union(*streaming.values()) if streaming else set()
    handled.intersection_update(active)
    for pid in active - handled:
        app = describe(pid)   # cached, so cheap for apps already checked
        if app["path"] and any(blocks(r, app) for r in rules["Blocked"]):
            block(app)

def run_requested_scan(report_id, scan_type):
    """Run an on-demand security scan in a background thread so camera enforcement never blocks."""
    try:
        result = scanner.run_scan(scan_type=scan_type)
        result["id"] = report_id
        graphql(UPDATE_REPORT, {"input": result})
    except Exception as error:
        try:
            graphql(UPDATE_REPORT, {"input": {
                "id": report_id, "device": platform.node(), "status": "failed",
                "summary": "Scan failed: {}".format(error),
                "scannedAt": datetime.now(timezone.utc).isoformat(),
            }})
        except Exception:
            pass
    finally:
        scan_lock.release()

def check_scan_requests():
    """Check AWS for a pending SecurityReport requested from the dashboard."""
    if not scan_lock.acquire(blocking=False):
        return
    started_thread = False
    try:
        data = graphql("query { listSecurityReports(limit: 50) { items { %s } } }" % REPORT_FIELDS)
        items = data.get("listSecurityReports", {}).get("items") or []
        me = platform.node().lower()
        pending = [
            r for r in items
            if r and r.get("status") == "requested"
            and (clean(r.get("device")).lower() in (me, "any", ""))
        ]
        if not pending:
            return
        req = pending[0]
        scan_type = "defender" if req.get("scanType") == "defender" else "fast"
        graphql(UPDATE_REPORT, {"input": {
            "id": req["id"], "device": platform.node(), "status": "scanning",
            "summary": "Scanning your laptop...",
        }})
        threading.Thread(target=run_requested_scan, args=(req["id"], scan_type), daemon=True).start()
        started_thread = True
    finally:
        if not started_thread:
            scan_lock.release()

def worker():
    next_check = 0
    next_scan_poll = 0
    next_privacy = 0
    next_startup = 0
    next_health = 0
    try:
        mic_baseline = privacy_guard.snapshot_microphone()
    except Exception:
        mic_baseline = {}
    try:
        remote_baseline = privacy_guard.snapshot_remote_tools()
    except Exception:
        remote_baseline = {}
    try:
        startup_baseline = security_guard.snapshot_startup()
    except Exception:
        startup_baseline = {}
    try:
        health_baseline = system_health.snapshot_health()
    except Exception:
        health_baseline = None
    try:
        dns_baseline = alert_guard.configured_dns_servers()
    except Exception:
        dns_baseline = None
    while True:
        try:
            try:
                jobs.get(timeout=1)()
            except queue.Empty:
                pass
            now = time.time()
            if now >= next_check:
                next_check = now + 3
                enforce()
                flush_queue(user.username)
            if now >= next_scan_poll:
                next_scan_poll = now + 8
                try:
                    check_scan_requests()
                except Exception:
                    pass
            if now >= next_privacy:
                next_privacy = now + 5
                try:
                    cur_mic = privacy_guard.snapshot_microphone()
                    for entry in privacy_guard.detect_new_microphone_use(mic_baseline, cur_mic):
                        privacy_alerts.put(("microphone", privacy_guard.inspect_microphone_entry(entry)))
                    mic_baseline = cur_mic
                except Exception as error:
                    print("Microphone monitor error:", error)
                try:
                    cur_remote = privacy_guard.snapshot_remote_tools()
                    for entry in privacy_guard.detect_new_remote_tools(remote_baseline, cur_remote):
                        inspected = privacy_guard.inspect_remote_tool(entry)
                        privacy_alerts.put(("remote", inspected))
                        if not inspected.get("verified"):
                            alert_guard.send_security_alert(
                                "Unverified remote-access tool",
                                "{} ({})".format(inspected.get("label") or inspected.get("name"),
                                                 inspected.get("path") or "unknown path"),
                            )
                    remote_baseline = cur_remote
                except Exception as error:
                    print("Remote-access monitor error:", error)
            if now >= next_startup:
                next_startup = now + 30
                try:
                    current = security_guard.snapshot_startup()
                    for entry in security_guard.detect_new_startup_entries(startup_baseline, current):
                        inspected = security_guard.inspect_startup_entry(entry)
                        startup_alerts.put(inspected)
                        if not inspected.get("verified"):
                            alert_guard.send_security_alert(
                                "Unverified startup app added",
                                "{} ({}) -> {}".format(inspected.get("name"), inspected.get("source"),
                                                       inspected.get("path") or inspected.get("command")),
                            )
                    startup_baseline = current
                except Exception as error:
                    print("Startup monitor error:", error)
            if now >= next_health:
                next_health = now + 60
                try:
                    warnings = []
                    current_health = system_health.snapshot_health()
                    if health_baseline is not None:
                        warnings.extend(system_health.evaluate_health_warnings(current_health, baseline=health_baseline))
                    health_baseline = current_health
                    current_dns = alert_guard.configured_dns_servers()
                    if dns_baseline is not None:
                        warnings.extend(alert_guard.detect_dns_change(dns_baseline, current_dns))
                    dns_baseline = current_dns
                    if warnings:
                        health_alerts.put(warnings)
                        alert_guard.send_security_alert("Security health warning", "; ".join(warnings))
                except Exception as error:
                    print("Health monitor error:", error)
        except Exception as error:
            print("AWS error:", error)

# ---------- Popups ----------
CARD, PANEL, TEXT, MUTED = "#111713", "#1d2620", "#f2f7f3", "#93a398"
LIME, RED = "#b5f36a", "#ff6b6b"

def pill(parent, text, command, bg, fg, hover):
    button = tk.Label(parent, text=text, bg=bg, fg=fg, cursor="hand2",
                      font=("Segoe UI Semibold", 10), pady=9)
    button.bind("<Enter>", lambda e: button.config(bg=hover))
    button.bind("<Leave>", lambda e: button.config(bg=bg))
    button.bind("<Button-1>", lambda e: command())
    return button

def popup_key(app):
    return app["basis"] or ("unverified", app["name"].lower(), app["info"]["sha256"])

def who(app):
    """Show 'Verified: <publisher>' or 'Unverified'."""
    info, basis = app["info"], app["basis"]
    if basis and basis[0] == "publisher":
        return "Verified: " + (info["publisher"] or info["signer_subject"])
    if basis and basis[0] == "package":
        return "Verified: " + (info["publisher"] or info["package_family_name"])
    return "Unverified"

def show_popup(app):
    key = popup_key(app)
    if key in open_popups:
        return
    open_popups.add(key)
    name, pid, path = app["name"], app["pid"], app["path"]
    win = tk.Toplevel(root)
    win.overrideredirect(True)          # no old Windows title bar
    win.attributes("-topmost", True)
    win.attributes("-alpha", 0.0)
    win.configure(bg=RED)               # thin coloured border
    card = tk.Frame(win, bg=CARD, padx=20, pady=16)
    card.pack(fill="both", expand=True, padx=(5, 1), pady=1)

    def done():
        open_popups.discard(key)
        win.destroy()

    top = tk.Frame(card, bg=CARD)
    top.pack(fill="x")
    tk.Label(top, text="\u25cf  TRUSTGUARD", bg=CARD, fg=LIME,
             font=("Segoe UI Semibold", 9)).pack(side="left")
    close_x = tk.Label(top, text="\u2715", bg=CARD, fg=MUTED, cursor="hand2",
                       font=("Segoe UI", 11))
    close_x.pack(side="right")
    close_x.bind("<Button-1>", lambda e: done())

    body = tk.Frame(card, bg=CARD)
    body.pack(fill="x", pady=(14, 16))
    icon = tk.Canvas(body, width=58, height=58, bg=CARD, highlightthickness=0)
    icon.pack(side="left", padx=(0, 14))
    ring = icon.create_oval(3, 3, 55, 55, outline=RED, width=2)
    icon.create_oval(13, 13, 45, 45, fill=PANEL, outline=MUTED, width=2)
    icon.create_oval(22, 22, 36, 36, fill=RED, outline="")
    icon.create_oval(25, 25, 29, 29, fill=TEXT, outline="")
    words = tk.Frame(body, bg=CARD)
    words.pack(side="left", fill="x")
    tk.Label(words, text="Camera is being used", bg=CARD, fg=TEXT,
             font=("Segoe UI Semibold", 15)).pack(anchor="w")
    detail = tk.Label(words, text=name, bg=CARD, fg=MUTED, font=("Segoe UI", 10),
                      wraplength=280, justify="left")
    detail.pack(anchor="w")
    tk.Label(words, text=who(app), bg=CARD, fg=LIME if app["basis"] and app["basis"][0] != "hash" else RED,
             font=("Segoe UI", 9), wraplength=280, justify="left").pack(anchor="w")
    if app.get("mismatch"):
        tk.Label(card, text="Warning: Different identity from your trusted {}. This may be a fake or tampered app.".format(name),
                 bg="#3a1e1e", fg="#ffb4b4", font=("Segoe UI Semibold", 9),
                 wraplength=360, justify="left", padx=10, pady=8).pack(fill="x", pady=(0, 12))
    if app.get("risks"):
        tk.Label(card, text="Security notice: " + " \u00b7 ".join(app["risks"]),
                 bg="#3a2f15", fg="#ffd166", font=("Segoe UI Semibold", 9),
                 wraplength=360, justify="left", padx=10, pady=8).pack(fill="x", pady=(0, 12))

    buttons = tk.Frame(card, bg=CARD)
    buttons.pack(fill="x")
    buttons.columnconfigure((0, 1), weight=1, uniform="b")

    def stop():
        message = close_app(pid, path) if path else "Could not identify the app."
        if message == "App closed.":
            jobs.put(lambda: record(app, "Stopped"))
        buttons.destroy()
        detail.config(text=message, fg=LIME if message == "App closed." else RED)
        win.after(2500, done)

    def rule(model):
        jobs.put(lambda: save_rule(model, app))
        done()

    if app["basis"]:
        allow = ("Always allow", lambda: rule("Trusted"), PANEL, LIME, "#2b382f")
    else:   # never offer to auto-allow an app that failed verification
        allow = ("Can't always allow", lambda: None, PANEL, MUTED, PANEL)
    choices = (
        ("Continue", done, PANEL, TEXT, "#2b382f"),
        ("Stop now", stop, RED, CARD, "#ff8f8f"),
        allow,
        ("Always block", lambda: rule("Blocked"), PANEL, RED, "#2b382f"),
    )
    for i, (text, command, bg, fg, hover) in enumerate(choices):
        pill(buttons, text, command, bg, fg, hover).grid(
            row=i // 2, column=i % 2, sticky="ew", padx=4, pady=4)

    win.update_idletasks()
    width, height = max(420, win.winfo_reqwidth()), win.winfo_reqheight()
    x = win.winfo_screenwidth() - width - 20
    y = win.winfo_screenheight() - height - 60

    def slide(step=0):                  # slide up and fade in
        if not win.winfo_exists():
            return
        win.geometry("{}x{}+{}+{}".format(width, height, x, y + (12 - step) * 5))
        win.attributes("-alpha", step / 12)
        if step < 12:
            win.after(16, slide, step + 1)

    def pulse(on=True):                 # blinking ring around the camera
        if not win.winfo_exists():
            return
        icon.itemconfig(ring, outline=RED if on else CARD)
        win.after(600, pulse, not on)

    slide()
    pulse()

def show_startup_popup(entry):
    key = ("startup", entry.get("source"), entry.get("name"), entry.get("command"))
    if key in open_popups:
        return
    open_popups.add(key)
    win = tk.Toplevel(root)
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    win.configure(bg="#ffd166" if entry.get("verified") else RED)
    card = tk.Frame(win, bg=CARD, padx=20, pady=16)
    card.pack(fill="both", expand=True, padx=(5, 1), pady=1)

    def done():
        open_popups.discard(key)
        win.destroy()

    top = tk.Frame(card, bg=CARD)
    top.pack(fill="x")
    tk.Label(top, text="\u25cf  TRUSTGUARD", bg=CARD, fg=LIME,
             font=("Segoe UI Semibold", 9)).pack(side="left")
    close_x = tk.Label(top, text="\u2715", bg=CARD, fg=MUTED, cursor="hand2",
                       font=("Segoe UI", 11))
    close_x.pack(side="right")
    close_x.bind("<Button-1>", lambda e: done())

    tk.Label(card, text="New startup app detected", bg=CARD, fg=TEXT,
             font=("Segoe UI Semibold", 14)).pack(anchor="w", pady=(12, 2))
    tk.Label(card, text="{} ({})".format(entry.get("name"), entry.get("source")),
             bg=CARD, fg=MUTED, font=("Segoe UI", 10), wraplength=360, justify="left").pack(anchor="w")
    status = "Verified: " + entry["publisher"] if entry.get("verified") and entry.get("publisher") else "Unverified"
    tk.Label(card, text=status, bg=CARD, fg=LIME if entry.get("verified") else RED,
             font=("Segoe UI Semibold", 9)).pack(anchor="w", pady=(2, 4))
    if entry.get("path"):
        tk.Label(card, text=entry["path"], bg=CARD, fg=MUTED,
                 font=("Segoe UI", 8), wraplength=360, justify="left").pack(anchor="w", pady=(0, 8))
    if entry.get("risks"):
        tk.Label(card, text="Security notice: " + " \u00b7 ".join(entry["risks"]),
                 bg="#3a2f15", fg="#ffd166", font=("Segoe UI Semibold", 9),
                 wraplength=360, justify="left", padx=10, pady=8).pack(fill="x", pady=(0, 10))
    pill(card, "Dismiss", done, PANEL, TEXT, "#2b382f").pack(fill="x")

    win.update_idletasks()
    width, height = max(420, win.winfo_reqwidth()), win.winfo_reqheight()
    x = win.winfo_screenwidth() - width - 20
    y = win.winfo_screenheight() - height - 60
    win.geometry("{}x{}+{}+{}".format(width, height, x, y))

def show_health_popup(warnings):
    key = ("health", tuple(warnings))
    if key in open_popups:
        return
    open_popups.add(key)
    win = tk.Toplevel(root)
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    win.configure(bg=RED)
    card = tk.Frame(win, bg=CARD, padx=20, pady=16)
    card.pack(fill="both", expand=True, padx=(5, 1), pady=1)

    def done():
        open_popups.discard(key)
        win.destroy()

    top = tk.Frame(card, bg=CARD)
    top.pack(fill="x")
    tk.Label(top, text="\u25cf  TRUSTGUARD", bg=CARD, fg=LIME,
             font=("Segoe UI Semibold", 9)).pack(side="left")
    close_x = tk.Label(top, text="\u2715", bg=CARD, fg=MUTED, cursor="hand2",
                       font=("Segoe UI", 11))
    close_x.pack(side="right")
    close_x.bind("<Button-1>", lambda e: done())

    tk.Label(card, text="Security health warning", bg=CARD, fg=TEXT,
             font=("Segoe UI Semibold", 14)).pack(anchor="w", pady=(12, 6))
    for item in warnings:
        tk.Label(card, text="\u2022  " + item, bg="#3a1e1e", fg="#ffb4b4",
                 font=("Segoe UI Semibold", 9), wraplength=360, justify="left",
                 padx=10, pady=6).pack(fill="x", pady=(0, 6))
    pill(card, "Dismiss", done, PANEL, TEXT, "#2b382f").pack(fill="x", pady=(4, 0))

    win.update_idletasks()
    width, height = max(420, win.winfo_reqwidth()), win.winfo_reqheight()
    x = win.winfo_screenwidth() - width - 20
    y = win.winfo_screenheight() - height - 60
    win.geometry("{}x{}+{}+{}".format(width, height, x, y))

def show_privacy_popup(kind, entry):
    key = ("privacy", kind, entry.get("name"), entry.get("pid"), entry.get("started_at"))
    if key in open_popups:
        return
    open_popups.add(key)
    win = tk.Toplevel(root)
    win.overrideredirect(True)
    win.attributes("-topmost", True)
    win.configure(bg="#ffd166" if entry.get("verified") else RED)
    card = tk.Frame(win, bg=CARD, padx=20, pady=16)
    card.pack(fill="both", expand=True, padx=(5, 1), pady=1)

    def done():
        open_popups.discard(key)
        win.destroy()

    top = tk.Frame(card, bg=CARD)
    top.pack(fill="x")
    tk.Label(top, text="\u25cf  TRUSTGUARD", bg=CARD, fg=LIME,
             font=("Segoe UI Semibold", 9)).pack(side="left")
    close_x = tk.Label(top, text="\u2715", bg=CARD, fg=MUTED, cursor="hand2",
                       font=("Segoe UI", 11))
    close_x.pack(side="right")
    close_x.bind("<Button-1>", lambda e: done())

    heading = "Microphone is being used" if kind == "microphone" else "Remote-access tool started"
    subtitle = entry.get("label") or entry.get("name") or "Unknown app"
    tk.Label(card, text=heading, bg=CARD, fg=TEXT,
             font=("Segoe UI Semibold", 14)).pack(anchor="w", pady=(12, 2))
    tk.Label(card, text=subtitle, bg=CARD, fg=MUTED, font=("Segoe UI", 10),
             wraplength=360, justify="left").pack(anchor="w")
    status = "Verified: " + entry["publisher"] if entry.get("verified") and entry.get("publisher") else "Unverified"
    tk.Label(card, text=status, bg=CARD, fg=LIME if entry.get("verified") else RED,
             font=("Segoe UI Semibold", 9)).pack(anchor="w", pady=(2, 4))
    if entry.get("path"):
        tk.Label(card, text=entry["path"], bg=CARD, fg=MUTED,
                 font=("Segoe UI", 8), wraplength=360, justify="left").pack(anchor="w", pady=(0, 6))
    notes = list(entry.get("risks") or [])
    if entry.get("connections"):
        notes.append("Connected to: " + ", ".join(entry["connections"]))
    if notes:
        tk.Label(card, text="Security notice: " + " \u00b7 ".join(notes),
                 bg="#3a2f15", fg="#ffd166", font=("Segoe UI Semibold", 9),
                 wraplength=360, justify="left", padx=10, pady=8).pack(fill="x", pady=(0, 10))
    pill(card, "Dismiss", done, PANEL, TEXT, "#2b382f").pack(fill="x")

    win.update_idletasks()
    width, height = max(420, win.winfo_reqwidth()), win.winfo_reqheight()
    x = win.winfo_screenwidth() - width - 20
    y = win.winfo_screenheight() - height - 60
    win.geometry("{}x{}+{}+{}".format(width, height, x, y))

def poll():
    while not started.empty():
        pid = started.get()
        jobs.put(lambda p=pid: new_use(p))
    while not alerts.empty():
        show_popup(alerts.get())
    while not startup_alerts.empty():
        show_startup_popup(startup_alerts.get())
    while not health_alerts.empty():
        show_health_popup(health_alerts.get())
    while not privacy_alerts.empty():
        show_privacy_popup(*privacy_alerts.get())
    root.after(300, poll)

def sign_out():
    clear_user_cache(user.username)
    if os.path.exists(SESSION):
        os.remove(SESSION)
    root.quit()

root = tk.Tk()
root.title("TrustGuard")
root.configure(bg="#111713", padx=30, pady=22)
tk.Label(root, text="\u25cf  Protection is on", bg="#111713", fg="#b5f36a",
         font=("Segoe UI Semibold", 14)).pack()
tk.Label(root, text=user.username, bg="#111713", fg="#93a398",
         font=("Segoe UI", 10)).pack(pady=(4, 10))
ad_status = tk.Label(root, text="", bg="#111713", fg="#93a398", font=("Segoe UI", 9))
ad_status.pack(pady=(0, 8))
ad_btn = tk.Button(root, text="Enable Ad Blocker", width=22)
ad_btn.pack(pady=(0, 12))

def refresh_ad_button():
    try:
        protected = alert_guard.check_dns_protection().get("protected", False)
    except Exception:
        protected = False
    if protected:
        ad_status.config(text="Ad & Malware DNS Blocker: ON", fg="#b5f36a")
        ad_btn.config(text="Turn Off Ad Blocker", command=lambda: toggle_adblock(False))
    else:
        ad_status.config(text="Ad & Malware DNS Blocker: OFF", fg="#ffd166")
        ad_btn.config(text="Turn On Ad Blocker", command=lambda: toggle_adblock(True))

def poll_adblock(want_on, attempts=15):
    try:
        protected = alert_guard.check_dns_protection().get("protected", False)
    except Exception:
        protected = False
    if protected == want_on or attempts <= 0:
        refresh_ad_button()
        return
    root.after(1000, poll_adblock, want_on, attempts - 1)

def toggle_adblock(enable):
    ok = alert_guard.enable_adblock_dns() if enable else alert_guard.disable_adblock_dns()
    if ok:
        ad_status.config(text="Waiting for Windows permission...", fg="#93a398")
        root.after(1500, poll_adblock, enable, 15)
    else:
        ad_status.config(text="Permission cancelled", fg="#ff9a9a")
        root.after(2000, refresh_ad_button)

refresh_ad_button()
controls = tk.Frame(root, bg="#111713")
controls.pack()
for text, command in (("Hide", root.iconify), ("Sign out", sign_out), ("Exit", root.quit)):
    tk.Button(controls, text=text, width=9, command=command).pack(side="left", padx=4)
root.protocol("WM_DELETE_WINDOW", root.iconify)
if remembered:
    root.iconify()
signal.signal(signal.SIGINT, lambda *args: root.quit())
threading.Thread(target=monitor_thread, daemon=True).start()
threading.Thread(target=worker, daemon=True).start()
poll()
root.mainloop()