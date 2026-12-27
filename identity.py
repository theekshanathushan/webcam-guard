"""Work out which app a Windows process really is.

identify(pid) returns a dict with:
    pid, path, name, status, verified, publisher, signer_subject,
    unverified_publisher, unverified_signer_subject, thumbprint,
    signature_type, sha256, package_family_name, errors

Only a signature with status "Valid" counts as verified. "publisher" (the
signer's simple name) and "signer_subject" (the signer certificate's full
subject, e.g. "CN=Google LLC, O=Google LLC, L=Mountain View, S=California,
C=US") are filled in only when the signature is valid. The names on an invalid
or untrusted signature go in the "unverified_*" fields and must never be
trusted.

trust_basis(info) is the only thing that should be used to decide whether an
"Always allow" rule can match. It returns one of:
    ("package", family name)   Store/MSIX app (stable across updates)
    ("publisher", subject)     validly signed app, matched with its file name
                               (stable across updates while the publisher
                               keeps the same certificate subject)
    ("hash", sha256)           unsigned app (a new build has a new hash)
    None                       verification failed: never auto-allow

How it works:
  * ctypes gets the image path and the Store package family name from the
    process, and hashlib hashes the file.
  * The signature is checked by Windows PowerShell's Get-AuthenticodeSignature,
    which also checks catalog signatures. The script is a fixed string sent
    with -EncodedCommand. The file path goes through an environment variable
    and is read with -LiteralPath, so it is never part of a command string.
  * Hash and signature results are cached by path, size and modified time,
    so checking the same running app again is cheap.

Command line test:
    py identity.py <PID>
"""
import base64, ctypes, hashlib, json, os, subprocess, sys, threading
from ctypes import wintypes, byref

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_INSUFFICIENT_BUFFER = 122
APPMODEL_ERROR_NO_PACKAGE = 15700
CREATE_NO_WINDOW = 0x08000000
PATH_VARIABLE = "WEBCAMGUARD_IDENTITY_FILE"
# Statuses that mean "the signature check worked". Anything else is a failure.
CHECKED = ("Valid", "NotSigned")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
try:  # Windows 8 and later
    kernel32.GetPackageFamilyName.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(ctypes.c_uint32), wintypes.LPWSTR]
    kernel32.GetPackageFamilyName.restype = wintypes.LONG
except AttributeError:
    pass

# Fixed script. It reads the path from the environment, never from its own text.
SIGNATURE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
try {
$s = Get-AuthenticodeSignature -LiteralPath $env:WEBCAMGUARD_IDENTITY_FILE
$c = $s.SignerCertificate
$o = [ordered]@{ status = [string]$s.Status; message = [string]$s.StatusMessage;
                 publisher = $null; subject = $null; thumbprint = $null; type = $null }
if ($c) {
  $o.publisher = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
  $o.subject = $c.Subject
  $o.thumbprint = $c.Thumbprint
}
if ($s.PSObject.Properties['SignatureType']) { $o.type = [string]$s.SignatureType }
$o | ConvertTo-Json -Compress
} catch {
  @{ error = [string]$_.Exception.Message } | ConvertTo-Json -Compress
  exit 1
}
"""
ENCODED_SCRIPT = base64.b64encode(SIGNATURE_SCRIPT.encode("utf-16-le")).decode("ascii")

_cache = {}
_cache_lock = threading.Lock()


def _powershell():
    """Full path to Windows PowerShell, so a powershell.exe elsewhere on PATH is never used."""
    root = os.environ.get("SystemRoot") or os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def _image_path(handle):
    buffer = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(buffer))
    if not kernel32.QueryFullProcessImageNameW(handle, 0, buffer, byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    return buffer.value


def _package_family_name(handle):
    """Package family name for Store/MSIX apps, or None for normal desktop apps."""
    if not hasattr(kernel32, "GetPackageFamilyName"):
        return None
    length = ctypes.c_uint32(0)
    result = kernel32.GetPackageFamilyName(handle, byref(length), None)
    if result == APPMODEL_ERROR_NO_PACKAGE:
        return None
    if result != ERROR_INSUFFICIENT_BUFFER:
        raise ctypes.WinError(result)
    buffer = ctypes.create_unicode_buffer(length.value)
    result = kernel32.GetPackageFamilyName(handle, byref(length), buffer)
    if result != 0:
        raise ctypes.WinError(result)
    return buffer.value


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def signature_of(path, timeout=20):
    """Check the Authenticode or catalog signature. The path goes through an environment variable only."""
    env = dict(os.environ)
    env[PATH_VARIABLE] = path
    completed = subprocess.run(
        [_powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-EncodedCommand", ENCODED_SCRIPT],
        env=env, capture_output=True, timeout=timeout, shell=False,
        stdin=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
    output = completed.stdout.decode("utf-8-sig", "replace").strip()
    try:
        result = json.loads(output) if output else {}
    except ValueError:
        result = {}
    if completed.returncode != 0 or "error" in result or "status" not in result:
        raise RuntimeError("signature check failed: %s" % (
            result.get("error") or "exit code %d" % completed.returncode))
    return result


def _file_facts(path):
    """(sha256, signature, errors) for a file, cached while the file is unchanged."""
    try:
        stat = os.stat(path)
        cache_key = (os.path.normcase(path), stat.st_size, stat.st_mtime_ns)
    except OSError:
        cache_key = None
    if cache_key:
        with _cache_lock:
            if cache_key in _cache:
                return _cache[cache_key]

    errors, sha, signature = [], None, None
    try:
        sha = sha256_of(path)
    except OSError as error:
        errors.append("sha256: %s" % error)
    try:
        signature = signature_of(path)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        errors.append("signature: %s" % error)

    facts = (sha, signature, errors)
    # Only cache complete answers, so a temporary failure is retried next time.
    if cache_key and signature is not None and not errors:
        with _cache_lock:
            if len(_cache) > 500:
                _cache.clear()
            _cache[cache_key] = facts
    return facts


def identify(pid):
    info = {"pid": pid, "path": None, "name": None, "status": "Unknown", "verified": False,
            "publisher": None, "signer_subject": None,
            "unverified_publisher": None, "unverified_signer_subject": None,
            "thumbprint": None, "signature_type": None, "sha256": None,
            "package_family_name": None, "errors": []}

    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        info["errors"].append("open process: %s" % ctypes.WinError(ctypes.get_last_error()))
        return info
    try:
        try:
            info["path"] = _image_path(handle)
            info["name"] = os.path.basename(info["path"])
        except OSError as error:
            info["errors"].append("image path: %s" % error)
        try:
            info["package_family_name"] = _package_family_name(handle)
        except OSError as error:
            info["errors"].append("package family name: %s" % error)
    finally:
        kernel32.CloseHandle(handle)

    if not info["path"]:
        return info

    sha, signature, errors = _file_facts(info["path"])
    info["sha256"] = sha
    info["errors"].extend(errors)
    if signature is not None:
        info["status"] = signature.get("status") or "Unknown"
        info["signature_type"] = signature.get("type")
        info["verified"] = info["status"] == "Valid"
        if info["verified"]:
            info["publisher"] = signature.get("publisher")
            info["signer_subject"] = signature.get("subject")
            info["thumbprint"] = signature.get("thumbprint")
        else:
            info["unverified_publisher"] = signature.get("publisher")
            info["unverified_signer_subject"] = signature.get("subject")
            if signature.get("message") and info["status"] != "NotSigned":
                info["errors"].append("signature: %s" % signature["message"])
    return info


def trust_basis(info):
    """What an "Always allow" rule for this app is tied to, or None if it must never be auto-allowed."""
    if info.get("status") not in CHECKED:
        return None   # tampered, untrusted, or the check itself failed
    if info.get("package_family_name"):
        return ("package", info["package_family_name"].strip().lower())
    if info["status"] == "Valid" and info.get("verified") and info.get("signer_subject") and info.get("name"):
        return ("publisher", info["signer_subject"].strip())
    if info["status"] == "NotSigned" and info.get("sha256"):
        return ("hash", info["sha256"].strip().lower())
    return None


def main(argv):
    if len(argv) != 2 or not argv[1].isdigit():
        print("Usage: py identity.py <PID>", file=sys.stderr)
        return 2
    info = identify(int(argv[1]))
    info["trust_basis"] = trust_basis(info)
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0 if info["path"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
