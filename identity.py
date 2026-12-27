"""Work out which app a Windows process really is.

identify(pid) returns a dict with:
    pid, path, status, verified, publisher, unverified_publisher,
    thumbprint, signature_type, sha256, package_family_name, errors

Only a signature with status "Valid" counts as verified. "publisher" is filled
in only when the signature is valid. The name on an invalid or untrusted
signature goes in "unverified_publisher" and must never be trusted.

How it works:
  * ctypes gets the image path and the Store package family name from the
    process, and hashlib hashes the file.
  * The signature is checked by Windows PowerShell's Get-AuthenticodeSignature,
    which also checks catalog signatures. The script is a fixed string sent
    with -EncodedCommand. The file path goes through an environment variable
    and is read with -LiteralPath, so it is never part of a command string.

Command line test:
    py identity.py <PID>
"""
import base64, ctypes, hashlib, json, os, subprocess, sys
from ctypes import wintypes, byref

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
ERROR_INSUFFICIENT_BUFFER = 122
APPMODEL_ERROR_NO_PACKAGE = 15700
CREATE_NO_WINDOW = 0x08000000
PATH_VARIABLE = "WEBCAMGUARD_IDENTITY_FILE"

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
                 publisher = $null; thumbprint = $null; type = $null }
if ($c) {
  $o.publisher = $c.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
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


def identify(pid):
    info = {"pid": pid, "path": None, "status": "Unknown", "verified": False,
            "publisher": None, "unverified_publisher": None, "thumbprint": None,
            "signature_type": None, "sha256": None, "package_family_name": None,
            "errors": []}

    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        info["errors"].append("open process: %s" % ctypes.WinError(ctypes.get_last_error()))
        return info
    try:
        try:
            info["path"] = _image_path(handle)
        except OSError as error:
            info["errors"].append("image path: %s" % error)
        try:
            info["package_family_name"] = _package_family_name(handle)
        except OSError as error:
            info["errors"].append("package family name: %s" % error)
    finally:
        kernel32.CloseHandle(handle)

    path = info["path"]
    if not path:
        return info

    try:
        info["sha256"] = sha256_of(path)
    except OSError as error:
        info["errors"].append("sha256: %s" % error)

    try:
        signature = signature_of(path)
        info["status"] = signature.get("status") or "Unknown"
        info["signature_type"] = signature.get("type")
        info["verified"] = info["status"] == "Valid"
        if info["verified"]:
            info["publisher"] = signature.get("publisher")
            info["thumbprint"] = signature.get("thumbprint")
        else:
            info["unverified_publisher"] = signature.get("publisher")
            if signature.get("message") and info["status"] != "NotSigned":
                info["errors"].append("signature: %s" % signature["message"])
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        info["errors"].append("signature: %s" % error)

    return info


def main(argv):
    if len(argv) != 2 or not argv[1].isdigit():
        print("Usage: py identity.py <PID>", file=sys.stderr)
        return 2
    info = identify(int(argv[1]))
    print(json.dumps(info, indent=2, ensure_ascii=False))
    return 0 if info["path"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
