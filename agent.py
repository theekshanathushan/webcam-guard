import csv, ctypes, json, os, subprocess, time, getpass, platform, winreg, requests
from ctypes import wintypes
from datetime import datetime, timezone
from pycognito import Cognito

with open("amplify_outputs.json") as f:
    cfg = json.load(f)

user = Cognito(cfg["auth"]["user_pool_id"], cfg["auth"]["user_pool_client_id"],
               username=input("Email: "))
user.authenticate(password=getpass.getpass())
close_prompt_enabled = input(
    "Enable confirmation prompts to close untrusted camera apps? [y/N]: "
).strip().casefold() == "y"

ROOT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
QUERY = """mutation($input: CreateCameraEventInput!) {
  createCameraEvent(input: $input) { id appName device usedAt owner createdAt updatedAt }
}"""
TRUSTED_QUERY = """query {
  listTrustedApps { items { appName } }
}"""

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE = 0x0001
PROTECTED_PROCESS_NAMES = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe", "dwm.exe",
    "explorer.exe", "applicationframehost.exe", "runtimebroker.exe",
    "shellexperiencehost.exe", "startmenuexperiencehost.exe", "searchhost.exe",
}

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.TerminateProcess.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL


def trusted_app_names():
    user.check_token()
    response = requests.post(
        cfg["data"]["url"], timeout=10,
        headers={"Authorization": user.id_token},
        json={"query": TRUSTED_QUERY},
    )
    response.raise_for_status()
    payload = response.json()
    if payload.get("errors"):
        raise RuntimeError(payload["errors"][0].get("message", "Trusted-app query failed"))
    try:
        items = payload["data"]["listTrustedApps"]["items"] or []
    except (KeyError, TypeError):
        raise RuntimeError("Trusted-app query returned an unexpected response")
    return {item["appName"].strip().casefold() for item in items if item.get("appName")}


def executable_path_for(app, path=ROOT):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
        entry = path.split("\\")[-1]
        if len(entry) > 3 and entry[0].isalpha() and entry[1:3] == ":#":
            executable = entry.replace("#", "\\")
            if os.path.basename(executable).casefold() == app.casefold():
                return executable
        for index in range(winreg.QueryInfoKey(key)[0]):
            child_path = path + "\\" + winreg.EnumKey(key, index)
            executable = executable_path_for(app, child_path)
            if executable:
                return executable
    return None


def normalized_path(path):
    normalized = os.path.normcase(os.path.abspath(path))
    if normalized.startswith("\\\\?\\"):
        normalized = normalized[4:]
    return normalized


def is_protected_process(name, executable):
    if name.casefold() in PROTECTED_PROCESS_NAMES:
        return True
    protected_directories = [
        os.environ.get("WINDIR", r"C:\Windows"),
        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "WindowsApps"),
    ]
    executable = normalized_path(executable)
    for directory in protected_directories:
        directory = normalized_path(directory)
        try:
            if os.path.commonpath([executable, directory]) == directory:
                return True
        except ValueError:
            pass
    return False


def process_image_path(handle):
    buffer = ctypes.create_unicode_buffer(32768)
    length = wintypes.DWORD(len(buffer))
    if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(length)):
        return None
    return buffer.value


def close_untrusted_app(app):
    expected_path = executable_path_for(app)
    if not expected_path:
        print("Cannot safely map this packaged app to an executable; leaving it open.")
        return
    if is_protected_process(app, expected_path):
        print("The app resolves to a protected Windows path; refusing to close it.")
        return

    try:
        listing = subprocess.run(
            ["tasklist.exe", "/FO", "CSV", "/NH"],
            check=True, capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as error:
        print("Could not inspect running processes; refusing to close anything:", error)
        return

    processes = []
    for row in csv.reader(listing.stdout.splitlines()):
        if len(row) < 4 or row[0].casefold() != os.path.basename(expected_path).casefold():
            continue
        try:
            process_id = int(row[1])
            session_id = int(row[3])
        except ValueError:
            continue
        if session_id == 0:
            continue
        handle = kernel32.OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, False, process_id
        )
        if not handle:
            continue
        actual_path = process_image_path(handle)
        if (actual_path and normalized_path(actual_path) == normalized_path(expected_path)
                and not is_protected_process(row[0], actual_path)):
            processes.append((process_id, handle, actual_path))
        else:
            kernel32.CloseHandle(handle)

    if not processes:
        print("No safely identifiable running process matches this registry entry.")
        return

    print("Matching process(es):")
    for process_id, _, executable in processes:
        print("  PID {}: {}".format(process_id, executable))
    print("The registry does not identify which PID owns the camera session.")
    confirmation = input("Type CLOSE to terminate all listed matching processes: ")
    if confirmation != "CLOSE":
        print("Left the app running.")
        for _, handle, _ in processes:
            kernel32.CloseHandle(handle)
        return

    for process_id, handle, _ in processes:
        try:
            if kernel32.TerminateProcess(handle, 1):
                print("Closed PID {}.".format(process_id))
            else:
                print("Could not close PID {} (permission or process state).".format(process_id))
        finally:
            kernel32.CloseHandle(handle)

def active(path=ROOT):
    found = set()
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
        try:
            if winreg.QueryValueEx(key, "LastUsedTimeStop")[0] == 0:
                found.add(path.split("\\")[-1].split("#")[-1])
        except FileNotFoundError:
            pass
        for i in range(winreg.QueryInfoKey(key)[0]):
            found |= active(path + "\\" + winreg.EnumKey(key, i))
    return found


def usage_starts(path=ROOT):
    starts = {}
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
        try:
            timestamp = winreg.QueryValueEx(key, "LastUsedTimeStart")[0]
            if path != ROOT:
                app = path.split("\\")[-1].split("#")[-1]
                starts[path] = (app, timestamp)
        except FileNotFoundError:
            pass
        for index in range(winreg.QueryInfoKey(key)[0]):
            child_path = path + "\\" + winreg.EnumKey(key, index)
            starts.update(usage_starts(child_path))
    return starts


print("Watching the camera. Press Ctrl + C to stop.")
previous = set()
previous_starts = usage_starts()
while True:
    current = active()
    current_starts = usage_starts()
    newly_started = {
        app
        for registry_path, (app, timestamp) in current_starts.items()
        if previous_starts.get(registry_path) != (app, timestamp)
    }
    for app in (current - previous) | newly_started:
        print("Camera in use by:", app)
        user.check_token()
        event = {"appName": app, "device": platform.node(),
                 "usedAt": datetime.now(timezone.utc).isoformat()}
        r = requests.post(cfg["data"]["url"], timeout=10,
                          headers={"Authorization": user.id_token},
                          json={"query": QUERY, "variables": {"input": event}})
        print(r.json())
        if close_prompt_enabled:
            try:
                trusted = trusted_app_names()
            except Exception as error:
                print("Could not verify trusted apps; refusing to close anything:", error)
                continue
            if app.strip().casefold() in trusted:
                print("Trusted app; leaving it open.")
            else:
                close_untrusted_app(app)
    previous = current
    previous_starts = current_starts
    time.sleep(3)