"""Phase 1 read-only security checks for Webcam Guard.

This module only inspects processes and Windows startup locations. It never
deletes files, modifies the registry, or terminates processes.

Provides:
  * assess_process(pid, path, verified=False) -> list of risk warnings
    (suspicious user-writable folder, suspicious script/LOLBin parent process)
  * snapshot_startup() -> dict of current Windows auto-start entries
  * detect_new_startup_entries(baseline, current) -> newly added or changed entries

Command line inspection (read-only):
    py security_guard.py
"""
import ctypes
from ctypes import wintypes, byref
import json
import os
import sys
import winreg

import identity

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
MAX_PATH = 260

SUSPICIOUS_PARENTS = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "bitsadmin.exe",
    "certutil.exe",
}

STARTUP_REG_KEYS = (
    ("HKCU\\Run", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU\\RunOnce", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM\\Run", winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
)


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * MAX_PATH),
    ]


kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]


def parent_process_info(pid):
    """Return (parent_pid, parent_exe_name) for pid, or (None, None) if unavailable."""
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == INVALID_HANDLE_VALUE:
        return (None, None)
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if not kernel32.Process32FirstW(snapshot, byref(entry)):
            return (None, None)
        parents = {}
        names = {}
        while True:
            parents[entry.th32ProcessID] = entry.th32ParentProcessID
            names[entry.th32ProcessID] = entry.szExeFile
            if not kernel32.Process32NextW(snapshot, byref(entry)):
                break
        ppid = parents.get(pid)
        if not ppid:
            return (None, None)
        return (ppid, names.get(ppid))
    finally:
        kernel32.CloseHandle(snapshot)


def _norm_dir(value):
    if not value:
        return None
    return os.path.normcase(os.path.abspath(value)).rstrip("\\") + "\\"


def _suspicious_locations():
    """High-risk user-writable folders commonly used by malware and adware."""
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    locations = []
    pairs = (
        ("Temp folder", os.environ.get("TEMP")),
        ("Temp folder", os.environ.get("TMP")),
        ("Downloads folder", os.path.join(home, "Downloads") if home else None),
        ("Public folder", os.environ.get("PUBLIC")),
        ("AppData Roaming folder", os.environ.get("APPDATA")),
        ("Local Temp folder", os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp")
         if os.environ.get("LOCALAPPDATA") else None),
    )
    seen = set()
    for label, folder in pairs:
        norm = _norm_dir(folder)
        if norm and norm not in seen:
            seen.add(norm)
            locations.append((label, norm))
    return locations


def path_risks(path, verified=False):
    """Return risk warnings for an executable path."""
    if not path:
        return []
    norm = os.path.normcase(os.path.abspath(path))
    reasons = []
    for label, prefix in _suspicious_locations():
        if norm.startswith(prefix):
            # Signed apps occasionally install in AppData (e.g. Zoom/Discord),
            # so only flag AppData Roaming when the app is unverified.
            if label == "AppData Roaming folder" and verified:
                continue
            reasons.append("Running from {}".format(label))
            break
    return reasons


def parent_risks(parent_name):
    """Return risk warnings if launched by a script engine or LOLBin."""
    if not parent_name:
        return []
    lower = parent_name.strip().lower()
    if lower in SUSPICIOUS_PARENTS:
        return ["Launched by {}".format(parent_name.strip())]
    return []


def assess_process(pid, path, verified=False):
    """Read-only risk assessment for a running process."""
    reasons = path_risks(path, verified=verified)
    try:
        _, parent_name = parent_process_info(pid)
        reasons.extend(parent_risks(parent_name))
    except Exception:
        pass
    return reasons


def extract_command_path(command):
    """Extract the executable path from a Windows Run registry command string."""
    text = (command or "").strip()
    if not text:
        return None
    if text.startswith('"'):
        end = text.find('"', 1)
        if end > 1:
            return os.path.expandvars(text[1:end].strip())
    # Unquoted: try longest prefix that exists on disk, else first token.
    expanded = os.path.expandvars(text)
    if os.path.exists(expanded):
        return expanded
    parts = expanded.split()
    for i in range(len(parts), 0, -1):
        candidate = " ".join(parts[:i])
        if os.path.exists(candidate):
            return candidate
    return parts[0] if parts else None


def _startup_folder():
    appdata = os.environ.get("APPDATA")
    if not appdata:
        return None
    return os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")


def snapshot_startup():
    """Read-only snapshot of current Windows startup entries.

    Returns a dict keyed by (source, name) -> {"source", "name", "command", "path"}.
    """
    entries = {}
    for source, hive, subkey in STARTUP_REG_KEYS:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as key:
                index = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, index)
                        index += 1
                    except OSError:
                        break
                    if isinstance(value, str):
                        entries[(source, name)] = {
                            "source": source,
                            "name": name,
                            "command": value.strip(),
                            "path": extract_command_path(value),
                        }
        except OSError:
            continue

    folder = _startup_folder()
    if folder and os.path.isdir(folder):
        try:
            for item in os.listdir(folder):
                if item.lower() == "desktop.ini":
                    continue
                full = os.path.join(folder, item)
                if os.path.isfile(full):
                    entries[("StartupFolder", item)] = {
                        "source": "StartupFolder",
                        "name": item,
                        "command": full,
                        "path": full,
                    }
        except OSError:
            pass
    return entries


def inspect_startup_entry(entry):
    """Attach read-only signature verification and path risks to a startup entry."""
    result = dict(entry)
    target = entry.get("path")
    result["verified"] = False
    result["publisher"] = None
    result["status"] = "Unknown"
    result["risks"] = []
    if target and os.path.isfile(target):
        _, signature, _ = identity._file_facts(target)
        if signature is not None:
            result["status"] = signature.get("status") or "Unknown"
            result["verified"] = result["status"] == "Valid"
            if result["verified"]:
                result["publisher"] = signature.get("publisher")
        result["risks"] = path_risks(target, verified=result["verified"])
    else:
        result["risks"] = ["Target file not found"]
    return result


def detect_new_startup_entries(baseline, current, ignore_names=("webcamguard",)):
    """Return newly added or changed startup entries compared to baseline."""
    ignored = {n.strip().lower() for n in ignore_names}
    found = []
    for key, entry in current.items():
        if entry["name"].strip().lower() in ignored:
            continue
        prev = baseline.get(key)
        if prev is None or prev.get("command") != entry.get("command"):
            found.append(entry)
    return found


def main():
    entries = snapshot_startup()
    out = [inspect_startup_entry(e) for e in entries.values()]
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
