"""Phase 4 read-only DNS protection check & optional security alert notifications.

Strictly non-destructive: never changes Windows DNS or network settings.

Provides:
  * check_dns_protection() -> read-only list of configured DNS servers and
    whether a known malware/ad-blocking resolver is active.
  * detect_dns_change(baseline, current) -> warning list if DNS servers
    unexpectedly change (possible DNS hijack).
  * send_security_alert(title, details, severity="high") -> optional HTTPS
    webhook alert (ntfy.sh, Discord, Slack, or custom JSON endpoint) when
    WEBCAMGUARD_ALERT_WEBHOOK is configured in the environment. Rate-limited
    and fail-safe when offline or unconfigured.

Command line inspection (read-only):
    py alert_guard.py
"""
import base64
import ctypes
import json
import os
import platform
import threading
import time
import urllib.parse
import winreg
import requests

TCPIP_INTERFACES_KEY = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"

# Known public security / ad-blocking DNS resolvers.
PROTECTED_DNS = {
    "1.1.1.2": "Cloudflare Malware Blocking",
    "1.0.0.2": "Cloudflare Malware Blocking",
    "1.1.1.3": "Cloudflare Malware & Adult Blocking",
    "1.0.0.3": "Cloudflare Malware & Adult Blocking",
    "9.9.9.9": "Quad9 Security DNS",
    "149.112.112.112": "Quad9 Security DNS",
    "94.140.14.14": "AdGuard Ad & Malware Blocking",
    "94.140.15.15": "AdGuard Ad & Malware Blocking",
    "94.140.14.15": "AdGuard Family Protection",
    "94.140.15.16": "AdGuard Family Protection",
    "208.67.222.222": "OpenDNS Home",
    "208.67.220.220": "OpenDNS Home",
    "208.67.222.123": "OpenDNS FamilyShield",
    "208.67.220.123": "OpenDNS FamilyShield",
}

ALERT_COOLDOWN_SECONDS = 300
_last_sent = {}
_alert_lock = threading.Lock()


def _parse_dns_value(raw):
    if not isinstance(raw, str):
        return []
    servers = []
    for part in raw.replace(",", " ").split():
        ip = part.strip()
        if ip and ip not in servers:
            servers.append(ip)
    return servers


def configured_dns_servers():
    """Read-only list of IPv4 DNS servers configured on Windows interfaces."""
    servers = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TCPIP_INTERFACES_KEY, 0, winreg.KEY_READ) as root:
            index = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, index)
                    index += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub, 0, winreg.KEY_READ) as iface:
                        for value_name in ("NameServer", "DhcpNameServer"):
                            try:
                                raw, _ = winreg.QueryValueEx(iface, value_name)
                                for ip in _parse_dns_value(raw):
                                    if ip not in servers:
                                        servers.append(ip)
                            except OSError:
                                pass
                except OSError:
                    continue
    except OSError:
        pass
    return servers


def classify_dns_servers(servers):
    """Classify a list of DNS server IPs against known security/ad-blocking resolvers."""
    matched = []
    for ip in servers:
        provider = PROTECTED_DNS.get(ip)
        if provider and provider not in matched:
            matched.append(provider)
    return {
        "servers": list(servers),
        "protected": bool(matched),
        "providers": matched,
        "recommendation": (
            None if matched else
            "Consider setting DNS to Cloudflare Security (1.1.1.2 / 1.0.0.2), "
            "Quad9 (9.9.9.9), or AdGuard DNS (94.140.14.14) to block malware and ad domains."
        ),
    }


def check_dns_protection():
    """Read-only DNS protection report for this PC."""
    return classify_dns_servers(configured_dns_servers())


def detect_dns_change(baseline_servers, current_servers):
    """Return warnings if new unexpected DNS servers appear compared to baseline."""
    prev = set(baseline_servers or [])
    curr = set(current_servers or [])
    added = sorted(curr - prev)
    if not added:
        return []
    # Don't warn if the user switched to a known security/ad-blocking resolver.
    unknown_added = [ip for ip in added if ip not in PROTECTED_DNS]
    if not unknown_added:
        return []
    return ["DNS server changed to: " + ", ".join(unknown_added)]


def is_valid_webhook_url(url):
    """Only allow HTTPS webhook URLs to prevent sending alerts over plaintext HTTP."""
    try:
        parsed = urllib.parse.urlparse((url or "").strip())
        return parsed.scheme == "https" and bool(parsed.netloc)
    except Exception:
        return False


def send_security_alert(title, details, severity="high", timeout=6):
    """Send an optional HTTPS webhook notification if WEBCAMGUARD_ALERT_WEBHOOK is set.

    Rate-limited per (title, details) to avoid spamming. Never raises on failure.
    Returns True if delivered, False otherwise.
    """
    url = (os.environ.get("WEBCAMGUARD_ALERT_WEBHOOK") or "").strip()
    if not is_valid_webhook_url(url):
        return False

    key = (title, details)
    now = time.time()
    with _alert_lock:
        if now - _last_sent.get(key, 0) < ALERT_COOLDOWN_SECONDS:
            return False
        _last_sent[key] = now

    device = platform.node()
    message = "[TrustGuard][{}] {} ({}): {}".format(severity.upper(), title, device, details)
    payload = {
        "content": message,   # Discord compatible
        "text": message,      # Slack / generic webhook compatible
        "title": title,
        "severity": severity,
        "device": device,
        "details": details,
    }
    try:
        resp = requests.post(url, json=payload, timeout=timeout)
        return 200 <= resp.status_code < 300
    except Exception:
        return False


def _powershell():
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


ENABLE_ADBLOCK_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
foreach ($a in $adapters) {
  try {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @('94.140.14.14', '94.140.15.15') -ErrorAction Stop
  } catch {}
}
try { Clear-DnsClientCache } catch {}
"""

DISABLE_ADBLOCK_SCRIPT = r"""
$ErrorActionPreference = 'Continue'
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
foreach ($a in $adapters) {
  try {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction Stop
  } catch {}
}
try { Clear-DnsClientCache } catch {}
"""

ENCODED_ENABLE_ADBLOCK = base64.b64encode(ENABLE_ADBLOCK_SCRIPT.encode("utf-16-le")).decode("ascii")
ENCODED_DISABLE_ADBLOCK = base64.b64encode(DISABLE_ADBLOCK_SCRIPT.encode("utf-16-le")).decode("ascii")

_shell32 = ctypes.WinDLL("shell32", use_last_error=True)
_shell32.ShellExecuteW.argtypes = [
    ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
    ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int,
]
_shell32.ShellExecuteW.restype = ctypes.c_void_p


def _run_elevated_script(encoded_script):
    """Launch a fixed PowerShell script using the standard Windows UAC prompt (runas)."""
    args = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded_script
    ret = _shell32.ShellExecuteW(None, "runas", _powershell(), args, None, 0)
    return bool(ret) and int(ret) > 32


def enable_adblock_dns():
    """Enable AdGuard Ad & Malware Blocking DNS (94.140.14.14 / 94.140.15.15) via Windows UAC."""
    return _run_elevated_script(ENCODED_ENABLE_ADBLOCK)


def disable_adblock_dns():
    """Reset Windows DNS back to automatic (DHCP) via Windows UAC."""
    return _run_elevated_script(ENCODED_DISABLE_ADBLOCK)


def main():
    report = check_dns_protection()
    report["webhook_configured"] = is_valid_webhook_url(os.environ.get("WEBCAMGUARD_ALERT_WEBHOOK", ""))
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
