import ctypes, json, os, sys, time, getpass, platform, queue, signal, threading, uuid, requests
import tkinter as tk
from tkinter import messagebox
from ctypes import wintypes, POINTER, WINFUNCTYPE, byref, c_void_p, c_long, c_ulong
from datetime import datetime, timezone
from pycognito import Cognito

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
with open("amplify_outputs.json") as f:
    cfg = json.load(f)

def graphql(query, variables=None):
    user.check_token()
    response = requests.post(cfg["data"]["url"], timeout=10,
                             headers={"Authorization": user.id_token},
                             json={"query": query, "variables": variables or {}})
    response.raise_for_status()
    payload = response.json()
    if payload.get("errors"):
        raise RuntimeError(payload["errors"][0].get("message"))
    return payload["data"]

CREATE = """mutation($input: CreateCameraEventInput!) {
  createCameraEvent(input: $input) { id appName device usedAt action owner createdAt updatedAt }
}"""

user = Cognito(cfg["auth"]["user_pool_id"], cfg["auth"]["user_pool_client_id"],
               username=input("Email: "))
user.authenticate(password=getpass.getpass())

# ---------- Permissions ----------
jobs = queue.Queue()    # network work, done in one background thread
alerts = queue.Queue()  # popups waiting to be shown
open_popups = set()
rules = {"Trusted": set(), "Blocked": set()}
handled = set()         # blocked process IDs already dealt with

def list_names(model):
    data = graphql("query { list%sApps(limit: 1000) { items { appName } } }" % model)
    items = data["list%sApps" % model]["items"]
    return {i["appName"].strip().lower() for i in items if i and i.get("appName")}

def refresh_rules():
    for model in rules:
        rules[model] = list_names(model)

def save_rule(model, other, app):
    query = "query { list%sApps(limit: 1000) { items { id appName } } }" % other
    for item in graphql(query)["list%sApps" % other]["items"]:
        if item and item["appName"].strip().lower() == app.lower():
            graphql("mutation($input: Delete%sAppInput!) { delete%sApp(input: $input) "
                    "{ id appName owner createdAt updatedAt } }" % (other, other),
                    {"input": {"id": item["id"]}})
    if app.lower() not in list_names(model):
        graphql("mutation($input: Create%sAppInput!) { create%sApp(input: $input) "
                "{ id appName owner createdAt updatedAt } }" % (model, model),
                {"input": {"appName": app}})
    refresh_rules()
    print(model + ":", app)

def record(app, action):
    print(action + ":", app)
    graphql(CREATE, {"input": {"appName": app, "device": platform.node(), "action": action,
                               "usedAt": datetime.now(timezone.utc).isoformat()}})

def block(app, pid, path):
    handled.add(pid)
    closed = path is not None and close_app(pid, path) == "App closed."
    record(app, "Blocked" if closed else "Block failed")

def app_name(pid, path):
    return os.path.basename(path) if path else "PID {}".format(pid)

def new_use(pid):
    handled.discard(pid)
    path = path_of(pid)
    app = app_name(pid, path)
    try:
        refresh_rules()
    except Exception as error:
        print("Using last known permissions:", error)
    if app.lower() in rules["Blocked"]:
        block(app, pid, path)
    elif app.lower() in rules["Trusted"]:
        record(app, "Allowed")
    else:
        alerts.put((app, pid, path))
        record(app, "Asked")

def enforce():
    """Stop blocked apps that are using the camera right now."""
    refresh_rules()
    with lock:
        active = set().union(*streaming.values()) if streaming else set()
    handled.intersection_update(active)
    for pid in active - handled:
        path = path_of(pid)
        if path and app_name(pid, path).lower() in rules["Blocked"]:
            block(app_name(pid, path), pid, path)

def worker():
    next_check = 0
    while True:
        try:
            try:
                jobs.get(timeout=1)()
            except queue.Empty:
                pass
            if time.time() >= next_check:
                next_check = time.time() + 3
                enforce()
        except Exception as error:
            print("AWS error:", error)

# ---------- Popups ----------
def show_popup(app, pid, path):
    if app in open_popups:
        return
    open_popups.add(app)
    win = tk.Toplevel(root)
    win.title("Webcam Guard")
    win.attributes("-topmost", True)
    win.resizable(False, False)
    tk.Label(win, text="{} is using your camera".format(app),
             font=("Segoe UI", 12, "bold"), padx=24, pady=16).pack()
    row = tk.Frame(win, padx=16, pady=12)
    row.pack()

    def done():
        open_popups.discard(app)
        win.destroy()

    def stop():
        done()
        message = close_app(pid, path) if path else "Could not identify the app."
        if message == "App closed.":
            jobs.put(lambda: record(app, "Stopped"))
        messagebox.showinfo("Webcam Guard", message)

    def always_allow():
        done()
        jobs.put(lambda: save_rule("Trusted", "Blocked", app))

    def always_block():
        done()
        jobs.put(lambda: save_rule("Blocked", "Trusted", app))  # enforced within seconds

    for text, command in (("Continue", done), ("Stop", stop),
                          ("Always allow", always_allow), ("Always block", always_block)):
        tk.Button(row, text=text, width=12, command=command).pack(side="left", padx=4)
    win.protocol("WM_DELETE_WINDOW", done)

def poll():
    while not started.empty():
        pid = started.get()
        jobs.put(lambda p=pid: new_use(p))
    while not alerts.empty():
        show_popup(*alerts.get())
    root.after(300, poll)

root = tk.Tk()
root.withdraw()
signal.signal(signal.SIGINT, lambda *args: root.quit())
threading.Thread(target=monitor_thread, daemon=True).start()
threading.Thread(target=worker, daemon=True).start()
print("Watching the camera. Press Ctrl + C to stop.")
poll()
root.mainloop()
print("Stopped.")