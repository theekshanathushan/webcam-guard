"""Phase 2 read-only system security health & reputation checks for Webcam Guard.

Strictly read-only: never modifies Windows settings, Defender, Firewall,
proxy settings, or the hosts file, and never uploads local files.

Checks:
  * Windows Defender Real-Time Protection status (read-only PowerShell)
  * Windows Firewall profiles (Domain, Private, Public via registry KEY_READ)
  * System proxy / PAC hijack settings (HKCU Internet Settings via KEY_READ)
  * Windows hosts file redirections (read-only parse, ignoring localhost)
  * Optional hash-only threat reputation lookup (VirusTotal / MalwareBazaar)
    for unverified executables when API keys are set in environment variables:
      WEBCAMGUARD_VT_API_KEY / WEBCAMGUARD_MB_API_KEY

Command line inspection (read-only):
    py system_health.py
"""
import base64
import json
import os
import subprocess
import sys
import threading
import winreg
import requests

CREATE_NO_WINDOW = 0x08000000

FIREWALL_PROFILES = (
    ("Domain", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
    ("Private", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
    ("Public", r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"),
)

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

DEFENDER_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
try {
  $s = Get-MpComputerStatus
  [ordered]@{
    available = $true
    realtime = [bool]$s.RealTimeProtectionEnabled
    antivirus = [bool]$s.AntivirusEnabled
    tamper = [bool]$s.IsTamperProtected
  } | ConvertTo-Json -Compress
} catch {
  @{ available = $false; error = [string]$_.Exception.Message } | ConvertTo-Json -Compress
}
"""
ENCODED_DEFENDER_SCRIPT = base64.b64encode(DEFENDER_SCRIPT.encode("utf-16-le")).decode("ascii")

_rep_cache = {}
_rep_lock = threading.Lock()


def _powershell():
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def check_defender(timeout=15):
    """Read-only Windows Defender status via fixed EncodedCommand script."""
    try:
        completed = subprocess.run(
            [_powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", ENCODED_DEFENDER_SCRIPT],
            capture_output=True, timeout=timeout, shell=False,
            stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW,
        )
        output = completed.stdout.decode("utf-8-sig", "replace").strip()
        if not output:
            return {"available": False, "realtime": None, "antivirus": None, "tamper": None}
        data = json.loads(output)
        return {
            "available": bool(data.get("available")),
            "realtime": data.get("realtime"),
            "antivirus": data.get("antivirus"),
            "tamper": data.get("tamper"),
        }
    except Exception:
        return {"available": False, "realtime": None, "antivirus": None, "tamper": None}


def check_firewall():
    """Read-only Windows Firewall profile status from HKLM registry."""
    status = {}
    for name, subkey in FIREWALL_PROFILES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ) as key:
                value, _ = winreg.QueryValueEx(key, "EnableFirewall")
                status[name] = bool(value)
        except OSError:
            status[name] = None
    return status


def check_proxy():
    """Read-only check of Windows user proxy / PAC settings (common adware hijack)."""
    result = {"enabled": False, "server": None, "auto_config_url": None}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY, 0, winreg.KEY_READ) as key:
            try:
                enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
                result["enabled"] = bool(enabled)
            except OSError:
                pass
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
                if isinstance(server, str) and server.strip():
                    result["server"] = server.strip()
            except OSError:
                pass
            try:
                pac, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                if isinstance(pac, str) and pac.strip():
                    result["auto_config_url"] = pac.strip()
            except OSError:
                pass
    except OSError:
        pass
    return result


def hosts_file_path():
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "drivers", "etc", "hosts")


def parse_hosts_entries(text):
    """Return sorted list of non-localhost (ip, hostname) mappings from a hosts file."""
    entries = set()
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = parts[0].strip()
        for host in parts[1:]:
            h = host.strip().lower()
            if h in ("localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback"):
                continue
            entries.add((ip, h))
    return sorted(entries)


def check_hosts(path=None):
    """Read-only list of non-localhost entries in the Windows hosts file."""
    target = path or hosts_file_path()
    try:
        with open(target, "r", encoding="utf-8", errors="replace") as f:
            return parse_hosts_entries(f.read())
    except OSError:
        return []


def snapshot_health():
    """Take a complete read-only snapshot of Windows security health."""
    return {
        "defender": check_defender(),
        "firewall": check_firewall(),
        "proxy": check_proxy(),
        "hosts": check_hosts(),
    }


def evaluate_health_warnings(snapshot, baseline=None):
    """Return human-readable security warnings for the current health snapshot.

    When baseline is provided, only returns warnings that are newly triggered
    compared to baseline (so existing user settings don't spam repeatedly).
    """
    warnings = []
    defender = snapshot.get("defender") or {}
    prev_def = (baseline or {}).get("defender") or {}
    if defender.get("available") and defender.get("realtime") is False:
        if baseline is None or prev_def.get("realtime") is not False:
            warnings.append("Windows Defender real-time protection is turned off")

    firewall = snapshot.get("firewall") or {}
    prev_fw = (baseline or {}).get("firewall") or {}
    off_profiles = [
        name for name, enabled in firewall.items()
        if enabled is False and (baseline is None or prev_fw.get(name) is not False)
    ]
    if off_profiles:
        warnings.append("Windows Firewall is disabled for: " + ", ".join(sorted(off_profiles)))

    proxy = snapshot.get("proxy") or {}
    prev_proxy = (baseline or {}).get("proxy") or {}
    if proxy.get("enabled"):
        if baseline is None or not prev_proxy.get("enabled") or proxy.get("server") != prev_proxy.get("server"):
            server = proxy.get("server") or "unknown proxy"
            warnings.append("System proxy is enabled ({})".format(server))
    if proxy.get("auto_config_url"):
        if baseline is None or proxy.get("auto_config_url") != prev_proxy.get("auto_config_url"):
            warnings.append("Proxy auto-config URL is set ({})".format(proxy["auto_config_url"]))

    hosts = set(tuple(item) for item in (snapshot.get("hosts") or []))
    prev_hosts = set(tuple(item) for item in ((baseline or {}).get("hosts") or []))
    added_hosts = sorted(hosts - prev_hosts) if baseline is not None else sorted(hosts)
    if added_hosts:
        sample = ", ".join(h for _, h in added_hosts[:3])
        extra = " (+{} more)".format(len(added_hosts) - 3) if len(added_hosts) > 3 else ""
        prefix = "New hosts file redirections detected: " if baseline is not None else "Custom hosts file entries: "
        warnings.append(prefix + sample + extra)

    return warnings


def check_hash_reputation(sha256, timeout=6):
    """Optional hash-only reputation lookup (never uploads files).

    Uses VirusTotal (WEBCAMGUARD_VT_API_KEY) or MalwareBazaar (WEBCAMGUARD_MB_API_KEY)
    if configured in the environment. Returns {"status", "source", "detail"}.
    """
    digest = (sha256 or "").strip().lower()
    if len(digest) != 64:
        return {"status": "unknown", "source": None, "detail": None}

    with _rep_lock:
        if digest in _rep_cache:
            return _rep_cache[digest]

    result = {"status": "unknown", "source": None, "detail": None}
    vt_key = (os.environ.get("WEBCAMGUARD_VT_API_KEY") or "").strip()
    mb_key = (os.environ.get("WEBCAMGUARD_MB_API_KEY") or "").strip()

    if vt_key:
        try:
            resp = requests.get(
                "https://www.virustotal.com/api/v3/files/" + digest,
                headers={"x-apikey": vt_key},
                timeout=timeout,
            )
            if resp.status_code == 200:
                stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                malicious = int(stats.get("malicious", 0))
                suspicious = int(stats.get("suspicious", 0))
                if malicious > 0 or suspicious >= 2:
                    result = {
                        "status": "malicious",
                        "source": "VirusTotal",
                        "detail": "{} malicious, {} suspicious detections".format(malicious, suspicious),
                    }
                else:
                    result = {"status": "clean", "source": "VirusTotal", "detail": "0 detections"}
        except Exception:
            pass
    elif mb_key:
        try:
            resp = requests.post(
                "https://mb-api.abuse.ch/api/v1/",
                headers={"Auth-Key": mb_key},
                data={"query": "get_info", "hash": digest},
                timeout=timeout,
            )
            if resp.status_code == 200:
                payload = resp.json()
                if payload.get("query_status") == "ok" and payload.get("data"):
                    sig = payload["data"][0].get("signature") or "known malware"
                    result = {"status": "malicious", "source": "MalwareBazaar", "detail": sig}
                elif payload.get("query_status") == "hash_not_found":
                    result = {"status": "clean", "source": "MalwareBazaar", "detail": "not listed"}
        except Exception:
            pass

    if result["status"] != "unknown":
        with _rep_lock:
            if len(_rep_cache) > 500:
                _rep_cache.clear()
            _rep_cache[digest] = result
    return result


def main():
    snap = snapshot_health()
    report = {
        "snapshot": snap,
        "warnings": evaluate_health_warnings(snap, baseline=None),
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
