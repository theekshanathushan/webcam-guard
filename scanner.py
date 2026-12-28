"""On-demand laptop security scanner for Webcam Guard (Device Security page).

Strictly non-destructive: inspects Windows Defender, Firewall, proxy/hosts,
DNS ad-blocking, running processes, startup apps, remote-access tools, and
document-spawned script chains. Never deletes files or modifies Windows settings.

Command line test:
    py scanner.py
    py scanner.py --defender
"""
import base64
import ctypes
from ctypes import wintypes, byref
from datetime import datetime, timezone
import json
import os
import platform
import subprocess
import sys

import alert_guard
import identity
import privacy_guard
import security_guard
import system_health

CREATE_NO_WINDOW = 0x08000000
MAX_FINDINGS = 50

DOCUMENT_VIEWERS = {
    "winword.exe": "Microsoft Word",
    "excel.exe": "Microsoft Excel",
    "powerpnt.exe": "Microsoft PowerPoint",
    "outlook.exe": "Microsoft Outlook",
    "acrord32.exe": "Adobe Reader",
    "acrobat.exe": "Adobe Acrobat",
    "foxitpdfreader.exe": "Foxit PDF Reader",
    "sumatrapdf.exe": "SumatraPDF",
    "wps.exe": "WPS Office",
}

THREATS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
try {
  $items = @(Get-MpThreatDetection | Select-Object -First 10 | ForEach-Object {
    [ordered]@{
      threatId = [string]$_.ThreatID
      resources = @($_.Resources)
      actionSuccess = [bool]$_.ActionSuccess
      time = if ($_.InitialDetectionTime) { $_.InitialDetectionTime.ToUniversalTime().ToString('o') } else { $null }
    }
  })
  @{ ok = $true; items = $items } | ConvertTo-Json -Compress -Depth 4
} catch {
  @{ ok = $false; items = @(); error = [string]$_.Exception.Message } | ConvertTo-Json -Compress
}
"""
ENCODED_THREATS_SCRIPT = base64.b64encode(THREATS_SCRIPT.encode("utf-16-le")).decode("ascii")

QUICK_SCAN_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
try {
  Start-MpScan -ScanType QuickScan
  @{ ok = $true } | ConvertTo-Json -Compress
} catch {
  @{ ok = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Compress
}
"""
ENCODED_QUICK_SCAN_SCRIPT = base64.b64encode(QUICK_SCAN_SCRIPT.encode("utf-16-le")).decode("ascii")


def _powershell():
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def defender_threats(timeout=20):
    """Read-only list of recent Windows Defender threat detections."""
    try:
        completed = subprocess.run(
            [_powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", ENCODED_THREATS_SCRIPT],
            capture_output=True, timeout=timeout, shell=False,
            stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW,
        )
        out = completed.stdout.decode("utf-8-sig", "replace").strip()
        data = json.loads(out) if out else {}
        items = data.get("items")
        if isinstance(items, dict):
            return [items]
        return items if isinstance(items, list) else []
    except Exception:
        return []


def run_defender_quick_scan(timeout=300):
    """Trigger Windows Defender's built-in Quick Scan."""
    try:
        completed = subprocess.run(
            [_powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", ENCODED_QUICK_SCAN_SCRIPT],
            capture_output=True, timeout=timeout, shell=False,
            stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW,
        )
        out = completed.stdout.decode("utf-8-sig", "replace").strip()
        data = json.loads(out) if out else {}
        return bool(data.get("ok")), data.get("error")
    except Exception as error:
        return False, str(error)


def _process_table():
    """Return list of (pid, ppid, exe_name) from Windows Toolhelp snapshot."""
    snapshot = security_guard.kernel32.CreateToolhelp32Snapshot(security_guard.TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == security_guard.INVALID_HANDLE_VALUE:
        return []
    rows = []
    try:
        entry = security_guard.PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(security_guard.PROCESSENTRY32W)
        if not security_guard.kernel32.Process32FirstW(snapshot, byref(entry)):
            return []
        while True:
            rows.append((int(entry.th32ProcessID), int(entry.th32ParentProcessID), (entry.szExeFile or "").strip()))
            if not security_guard.kernel32.Process32NextW(snapshot, byref(entry)):
                break
    finally:
        security_guard.kernel32.CloseHandle(snapshot)
    return rows


def detect_document_script_chains(rows=None):
    """Detect script engines spawned by Office or PDF document viewers (malicious document behavior)."""
    procs = _process_table() if rows is None else rows
    names_by_pid = {pid: name for pid, _, name in procs}
    findings = []
    for pid, ppid, exe in procs:
        if exe.lower() not in security_guard.SUSPICIOUS_PARENTS:
            continue
        parent = (names_by_pid.get(ppid) or "").strip()
        viewer = DOCUMENT_VIEWERS.get(parent.lower())
        if viewer:
            findings.append({
                "severity": "high",
                "category": "Document Guard",
                "title": "{} launched {}".format(viewer, exe),
                "detail": "A document viewer started a script/command tool (PID {}). This is a common malware-in-document pattern.".format(pid),
                "path": None,
                "verified": False,
                "publisher": None,
            })
    return findings


def _image_path_for_pid(pid):
    handle = identity.kernel32.OpenProcess(identity.PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return None
    try:
        return identity._image_path(handle)
    except OSError:
        return None
    finally:
        identity.kernel32.CloseHandle(handle)


def scan_running_processes():
    """Scan running user processes for suspicious folders or script-launched unsigned apps."""
    rows = _process_table()
    names_by_pid = {pid: name for pid, _, name in rows}
    windows_dir = os.path.normcase(os.environ.get("WINDIR") or r"C:\Windows").rstrip("\\") + "\\"
    seen_paths = set()
    findings = []

    for pid, ppid, exe in rows:
        if pid <= 4 or pid == os.getpid():
            continue
        path = _image_path_for_pid(pid)
        if not path:
            continue
        norm = os.path.normcase(path)
        if norm.startswith(windows_dir) or norm in seen_paths:
            continue

        parent = names_by_pid.get(ppid)
        p_risks = security_guard.path_risks(path, verified=False)
        par_risks = security_guard.parent_risks(parent)
        if not p_risks and not par_risks:
            continue

        seen_paths.add(norm)
        sha, sig, _ = identity._file_facts(path)
        verified = bool(sig and sig.get("status") == "Valid")
        publisher = sig.get("publisher") if verified else None
        # Re-evaluate path risks with verified status (e.g., signed apps in AppData are normal).
        final_risks = security_guard.path_risks(path, verified=verified) + par_risks
        if not final_risks:
            continue

        rep = system_health.check_hash_reputation(sha) if (not verified and sha) else {"status": "unknown"}
        severity = "high" if rep.get("status") == "malicious" or (not verified and par_risks) else "warn"
        if rep.get("status") == "malicious":
            final_risks.insert(0, "Flagged by {}: {}".format(rep["source"], rep["detail"]))

        findings.append({
            "severity": severity,
            "category": "Running Program",
            "title": exe,
            "detail": " · ".join(final_risks),
            "path": path,
            "verified": verified,
            "publisher": publisher,
        })
        if len(findings) >= 20:
            break
    return findings


def summarize_findings(findings):
    high = sum(1 for f in findings if f.get("severity") == "high")
    warn = sum(1 for f in findings if f.get("severity") == "warn")
    if high > 0:
        return "high", "{} high-risk issue{} and {} warning{} found".format(
            high, "" if high == 1 else "s", warn, "" if warn == 1 else "s"
        )
    if warn > 0:
        return "warn", "{} warning{} found, no high-risk threats".format(warn, "" if warn == 1 else "s")
    return "safe", "No threats or suspicious programs found"


def run_scan(scan_type="fast"):
    """Run a complete non-destructive security scan and return a SecurityReport dict."""
    findings = []

    if scan_type == "defender":
        ok, err = run_defender_quick_scan()
        if not ok:
            findings.append({
                "severity": "warn",
                "category": "Windows Defender",
                "title": "Defender Quick Scan could not complete",
                "detail": err or "Check Windows Security manually.",
                "path": None,
                "verified": False,
                "publisher": None,
            })

    health = system_health.snapshot_health()
    for w in system_health.evaluate_health_warnings(health, baseline=None):
        sev = "high" if ("Defender" in w or "Firewall" in w or "hosts" in w) else "warn"
        findings.append({
            "severity": sev,
            "category": "System Health",
            "title": w,
            "detail": "Review this setting in Windows Security or Network Settings.",
            "path": None,
            "verified": False,
            "publisher": None,
        })

    for threat in defender_threats():
        if threat.get("actionSuccess") is False:
            res = ", ".join(threat.get("resources") or []) or "Unknown file"
            findings.append({
                "severity": "high",
                "category": "Windows Defender",
                "title": "Unresolved Defender threat ({})".format(threat.get("threatId") or "detected"),
                "detail": res,
                "path": None,
                "verified": False,
                "publisher": None,
            })

    findings.extend(detect_document_script_chains())
    findings.extend(scan_running_processes())

    for entry in privacy_guard.snapshot_remote_tools().values():
        inspected = privacy_guard.inspect_remote_tool(entry)
        findings.append({
            "severity": "warn" if inspected.get("verified") else "high",
            "category": "Remote Access",
            "title": "{} is running".format(inspected.get("label") or inspected.get("name")),
            "detail": (
                "Connected to: " + ", ".join(inspected["connections"])
                if inspected.get("connections") else "Active remote-access program."
            ),
            "path": inspected.get("path"),
            "verified": bool(inspected.get("verified")),
            "publisher": inspected.get("publisher"),
        })

    for entry in security_guard.snapshot_startup().values():
        if entry["name"].strip().lower() == "webcamguard":
            continue
        inspected = security_guard.inspect_startup_entry(entry)
        if not inspected.get("verified") or inspected.get("risks"):
            detail = " · ".join(inspected["risks"]) if inspected.get("risks") else "Starts automatically with Windows ({})".format(inspected.get("source"))
            findings.append({
                "severity": "high" if (not inspected.get("verified") and inspected.get("risks")) else "warn",
                "category": "Startup Program",
                "title": inspected.get("name") or "Unknown startup item",
                "detail": detail,
                "path": inspected.get("path"),
                "verified": bool(inspected.get("verified")),
                "publisher": inspected.get("publisher"),
            })

    dns_info = alert_guard.check_dns_protection()
    ad_block_active = bool(dns_info.get("protected"))
    defender = health.get("defender") or {}
    defender_active = bool(defender.get("available") and defender.get("realtime"))
    firewall = health.get("firewall") or {}
    firewall_active = any(v is True for v in firewall.values()) and not any(v is False for v in firewall.values())

    findings = findings[:MAX_FINDINGS]
    risk_level, summary = summarize_findings(findings)
    return {
        "device": platform.node(),
        "scanType": scan_type,
        "status": "complete",
        "riskLevel": risk_level,
        "summary": summary,
        "adBlockActive": ad_block_active,
        "defenderActive": defender_active,
        "firewallActive": firewall_active,
        "findingsJson": json.dumps(findings, ensure_ascii=False),
        "scannedAt": datetime.now(timezone.utc).isoformat(),
    }


def main(argv):
    scan_type = "defender" if "--defender" in argv else "fast"
    report = run_scan(scan_type=scan_type)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
