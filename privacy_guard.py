"""Phase 3 read-only privacy protection checks for Webcam Guard.

Strictly read-only: never terminates processes, never modifies Windows
settings, and never records audio, video, or network packet payloads.

Provides:
  * snapshot_microphone() / detect_new_microphone_use(baseline, current)
    Read-only Windows ConsentStore microphone activity check.
  * snapshot_remote_tools() / detect_new_remote_tools(baseline, current)
    Read-only detection of newly started remote-access / screen-control tools.
  * outbound_connections(pid)
    Read-only IPv4 outbound TCP endpoints (remote_ip:port) for a process via iphlpapi.

Command line inspection (read-only):
    py privacy_guard.py
"""
import ctypes
from ctypes import wintypes, byref
import json
import os
import socket
import struct
import sys
import winreg

import identity
import security_guard

AF_INET = 2
TCP_TABLE_OWNER_PID_ALL = 5
ERROR_INSUFFICIENT_BUFFER = 122
TCP_ACTIVE_STATES = {3, 4, 5}  # SYN_SENT, SYN_RCVD, ESTABLISHED

MIC_CONSENT_KEY = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone"

REMOTE_ACCESS_TOOLS = {
    "anydesk.exe": "AnyDesk",
    "teamviewer.exe": "TeamViewer",
    "teamviewer_service.exe": "TeamViewer Service",
    "rustdesk.exe": "RustDesk",
    "screenconnect.client.exe": "ScreenConnect",
    "tvnserver.exe": "TightVNC",
    "winvnc.exe": "VNC Server",
    "vncserver.exe": "VNC Server",
    "ammyy.exe": "Ammyy Admin",
    "splashtop.exe": "Splashtop",
    "srstreamer.exe": "Splashtop Streamer",
    "parsec.exe": "Parsec",
    "parsecd.exe": "Parsec",
    "aeroadmin.exe": "AeroAdmin",
    "ultraviewer_desktop.exe": "UltraViewer",
    "mstsc.exe": "Remote Desktop (mstsc)",
    "quickassist.exe": "Windows Quick Assist",
}


class MIB_TCPROW_OWNER_PID(ctypes.Structure):
    _fields_ = [
        ("dwState", wintypes.DWORD),
        ("dwLocalAddr", wintypes.DWORD),
        ("dwLocalPort", wintypes.DWORD),
        ("dwRemoteAddr", wintypes.DWORD),
        ("dwRemotePort", wintypes.DWORD),
        ("dwOwningPid", wintypes.DWORD),
    ]


try:
    iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        wintypes.DWORD,
        wintypes.ULONG,
    ]
    iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD
except OSError:
    iphlpapi = None


def _is_non_local_ipv4(ip):
    return bool(ip) and ip != "0.0.0.0" and not ip.startswith("127.")


def outbound_connections(pid, limit=5):
    """Return sorted unique 'ip:port' outbound TCP endpoints for a PID (read-only)."""
    if not iphlpapi or not pid:
        return []
    size = wintypes.DWORD(0)
    res = iphlpapi.GetExtendedTcpTable(None, byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    if res != ERROR_INSUFFICIENT_BUFFER or size.value < 4:
        return []
    buf = ctypes.create_string_buffer(size.value)
    res = iphlpapi.GetExtendedTcpTable(buf, byref(size), False, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0)
    if res != 0:
        return []

    count = struct.unpack_from("<I", buf.raw, 0)[0]
    row_size = ctypes.sizeof(MIB_TCPROW_OWNER_PID)
    endpoints = set()
    offset = 4
    for _ in range(count):
        if offset + row_size > size.value:
            break
        row = MIB_TCPROW_OWNER_PID.from_buffer_copy(buf.raw, offset)
        offset += row_size
        if row.dwOwningPid != pid or row.dwState not in TCP_ACTIVE_STATES:
            continue
        remote_ip = socket.inet_ntoa(struct.pack("<I", row.dwRemoteAddr))
        remote_port = socket.ntohs(row.dwRemotePort & 0xFFFF)
        if remote_port > 0 and _is_non_local_ipv4(remote_ip):
            endpoints.add("{}:{}".format(remote_ip, remote_port))
    return sorted(endpoints)[:limit]


def decode_consent_subkey(subkey_name, packaged=False):
    """Convert a ConsentStore subkey name to (display_name, path_or_none, package_family_or_none)."""
    if packaged:
        return (subkey_name, None, subkey_name)
    path = subkey_name.replace("#", "\\")
    return (os.path.basename(path) or subkey_name, path, None)


def _read_consent_group(base_key, subkey_path, packaged=False):
    """Read active microphone entries (LastUsedTimeStart > 0 and LastUsedTimeStop == 0)."""
    active = {}
    try:
        with winreg.OpenKey(base_key, subkey_path, 0, winreg.KEY_READ) as root_key:
            index = 0
            while True:
                try:
                    sub = winreg.EnumKey(root_key, index)
                    index += 1
                except OSError:
                    break
                if sub == "NonPackaged":
                    continue
                try:
                    with winreg.OpenKey(root_key, sub, 0, winreg.KEY_READ) as app_key:
                        start, _ = winreg.QueryValueEx(app_key, "LastUsedTimeStart")
                        stop, _ = winreg.QueryValueEx(app_key, "LastUsedTimeStop")
                except OSError:
                    continue
                if isinstance(start, int) and start > 0 and stop == 0:
                    name, path, pfn = decode_consent_subkey(sub, packaged=packaged)
                    active[(packaged, sub)] = {
                        "name": name,
                        "path": path,
                        "package_family_name": pfn,
                        "started_at": start,
                    }
    except OSError:
        pass
    return active


def snapshot_microphone():
    """Read-only snapshot of apps currently using the microphone."""
    active = {}
    active.update(_read_consent_group(winreg.HKEY_CURRENT_USER, MIC_CONSENT_KEY, packaged=True))
    active.update(_read_consent_group(
        winreg.HKEY_CURRENT_USER, MIC_CONSENT_KEY + r"\NonPackaged", packaged=False
    ))
    return active


def detect_new_microphone_use(baseline, current):
    """Return microphone entries that newly started (or restarted) compared to baseline."""
    found = []
    for key, entry in current.items():
        prev = baseline.get(key)
        if prev is None or prev.get("started_at") != entry.get("started_at"):
            found.append(entry)
    return found


def inspect_microphone_entry(entry):
    """Attach read-only verification and path risks to a microphone entry."""
    result = dict(entry)
    result["verified"] = False
    result["publisher"] = None
    result["risks"] = []
    if entry.get("package_family_name"):
        result["verified"] = True
        result["publisher"] = entry["package_family_name"]
        return result
    path = entry.get("path")
    if path and os.path.isfile(path):
        _, signature, _ = identity._file_facts(path)
        if signature and signature.get("status") == "Valid":
            result["verified"] = True
            result["publisher"] = signature.get("publisher")
        result["risks"] = security_guard.path_risks(path, verified=result["verified"])
    return result


def snapshot_remote_tools():
    """Read-only snapshot of currently running remote-access tools keyed by PID."""
    snapshot = security_guard.kernel32.CreateToolhelp32Snapshot(security_guard.TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == security_guard.INVALID_HANDLE_VALUE:
        return {}
    found = {}
    try:
        entry = security_guard.PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(security_guard.PROCESSENTRY32W)
        if not security_guard.kernel32.Process32FirstW(snapshot, byref(entry)):
            return {}
        while True:
            exe = (entry.szExeFile or "").strip()
            label = REMOTE_ACCESS_TOOLS.get(exe.lower())
            if label:
                found[int(entry.th32ProcessID)] = {
                    "pid": int(entry.th32ProcessID),
                    "name": exe,
                    "label": label,
                }
            if not security_guard.kernel32.Process32NextW(snapshot, byref(entry)):
                break
    finally:
        security_guard.kernel32.CloseHandle(snapshot)
    return found


def detect_new_remote_tools(baseline, current):
    """Return remote-access processes newly started since baseline."""
    return [entry for pid, entry in current.items() if pid not in baseline]


def inspect_remote_tool(entry):
    """Attach read-only identity and outbound connections to a remote-access tool."""
    result = dict(entry)
    info = identity.identify(entry["pid"])
    result["path"] = info.get("path")
    result["verified"] = bool(info.get("verified"))
    result["publisher"] = info.get("publisher")
    result["connections"] = outbound_connections(entry["pid"])
    result["risks"] = security_guard.path_risks(result["path"], verified=result["verified"])
    return result


def main():
    report = {
        "microphone_active": [inspect_microphone_entry(e) for e in snapshot_microphone().values()],
        "remote_tools": [inspect_remote_tool(e) for e in snapshot_remote_tools().values()],
        "self_outbound_connections": outbound_connections(os.getpid()),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
