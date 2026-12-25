import ctypes, json, os, sys, time, getpass, platform, queue, threading, uuid, requests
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

def start_monitor():
    ctypes.OleDLL("ole32").CoInitializeEx(None, 0)
    ctypes.OleDLL("mfplat").MFStartup(0x00020070, 0)
    create = ctypes.OleDLL("mfsensorgroup").MFCreateSensorActivityMonitor
    create.argtypes = [c_void_p, POINTER(c_void_p)]
    monitor = c_void_p()
    create(byref(callback), byref(monitor))
    call(monitor, 3, [])  # Start
    return monitor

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
        print("Windows system process; leaving it open.")
        return
    if input("Type CLOSE to end PID {} ({}): ".format(pid, path)) != "CLOSE":
        print("Left the app running.")
        return
    handle = kernel32.OpenProcess(0x1001, False, pid)
    if not handle:
        print("Could not open the process (it may have closed).")
        return
    try:
        if image_path(handle) == path and kernel32.TerminateProcess(handle, 1):
            print("Closed.")
        else:
            print("Could not close it.")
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
  createCameraEvent(input: $input) { id appName device usedAt owner createdAt updatedAt }
}"""
TRUSTED = "query { listTrustedApps { items { appName } } }"

user = Cognito(cfg["auth"]["user_pool_id"], cfg["auth"]["user_pool_client_id"],
               username=input("Email: "))
user.authenticate(password=getpass.getpass())
ask_close = input("Ask to close untrusted camera apps? [y/N]: ").strip().lower() == "y"

monitor = start_monitor()
print("Watching the camera. Press Ctrl + C to stop.")
try:
    while True:
        try:
            pid = started.get_nowait()
        except queue.Empty:
            time.sleep(0.5)
            continue
        path = path_of(pid)
        app = os.path.basename(path) if path else "PID {}".format(pid)
        print("Camera in use by:", app)
        try:
            graphql(CREATE, {"input": {"appName": app, "device": platform.node(),
                    "usedAt": datetime.now(timezone.utc).isoformat()}})
            print("Saved to dashboard.")
            if ask_close and path:
                items = graphql(TRUSTED)["listTrustedApps"]["items"]
                trusted = {i["appName"].strip().lower() for i in items if i and i.get("appName")}
                if app.lower() in trusted:
                    print("Trusted app; leaving it open.")
                else:
                    close_app(pid, path)
        except Exception as error:
            print("AWS error:", error)
except KeyboardInterrupt:
    call(monitor, 4, [])  # Stop
    print("Stopped.")