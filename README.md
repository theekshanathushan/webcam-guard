# TrustGuard

TrustGuard monitors webcam, microphone, app identity, startup persistence, Windows security health, and DNS ad/malware blocking on Windows, with an authenticated React + AWS Amplify Gen 2 dashboard.

## Architecture

- `src/` — React + TypeScript dashboard built with Vite. Amplify UI provides email sign-in; the dashboard subscribes to `CameraEvent`, `TrustedApp`, and `BlockedApp` records.
- `amplify/` — Amplify Gen 2 backend (`auth` and `data`). All models use owner authorization so signed-in users access only their own records.
- `agent.py` — Windows background detector using the Windows Media Foundation sensor activity monitor (`MFCreateSensorActivityMonitor`). It verifies each camera-using process, enforces Allow/Block rules, shows desktop popups, and logs events to Amplify.
- `identity.py` — Process identity verifier used by `agent.py`. Uses `ctypes` for the full executable path and Store package family name, `hashlib` for SHA-256, and Windows PowerShell `Get-AuthenticodeSignature` (via a fixed `-EncodedCommand` script and an environment variable) for Authenticode and catalog signature verification.
- `security_guard.py` — Read-only suspicious path/parent-process checks and Windows startup/persistence monitor.
- `system_health.py` — Read-only Windows Defender, Firewall, system proxy, and `hosts` file health checks, plus optional hash-only VirusTotal/MalwareBazaar lookup (`WEBCAMGUARD_VT_API_KEY` / `WEBCAMGUARD_MB_API_KEY`).
- `privacy_guard.py` — Read-only microphone activity monitor, remote-access tool detector, and outbound TCP endpoint viewer.
- `alert_guard.py` — Read-only DNS security/hijack checker and optional rate-limited HTTPS webhook alerts (`WEBCAMGUARD_ALERT_WEBHOOK`).
- `test_*.py` — Unit tests for identity matching, offline protection, and all four security guard modules.
- `WebcamGuard.spec` — PyInstaller build specification bundling `agent.py`, all guard modules, and `prod/amplify_outputs.json`.

## App Identity Verification

Allow rules never match on the executable file name alone:

| App type | Allow rule matches on | Behavior on app update |
| --- | --- | --- |
| Store / MSIX app | Package family name | Stays allowed |
| Signed desktop app | Full signing certificate subject + file name | Stays allowed while the publisher keeps the same certificate subject |
| Unsigned app | SHA-256 file hash | Prompts again (new build has a new hash) |
| Verification failed (`HashMismatch`, `NotTrusted`, `Unknown`, etc.) | Never auto-allowed | Always prompts; "Always allow" is disabled |

- **Old name-only Allow rules** never auto-allow and prompt once to re-confirm with verified identity.
- **Old name-only Block rules** still block by file name; new Block rules save identity so blocking a fake `chrome.exe` does not block real Chrome.
- **UI indicators:** Both the popup and dashboard show `Verified: <publisher>` or `Unverified`, and display a clear warning if an app uses a trusted file name with a different identity.

## Setup

### Web app and backend

Prerequisites: Node.js, npm, and AWS credentials authorized to deploy Amplify resources.

1. Install JavaScript dependencies:

   ```powershell
   npm install
   ```

2. Deploy the Amplify Gen 2 backend (sandbox or pipeline) so `CameraEvent`, `TrustedApp`, and `BlockedApp` include the optional identity fields (`packageFamily`, `signer`, `publisher`, `sha256`, `path`, and `verification`):

   ```powershell
   npx ampx sandbox
   ```

3. Run the web dashboard:

   ```powershell
   npm run dev
   ```

Build and lint with `npm run build` and `npm run lint`.

### Windows detector

Prerequisites: Windows, Python 3.12+, and a deployed Amplify backend with `amplify_outputs.json`.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py agent.py
```

### Testing

- Run the matching logic unit tests:

  ```powershell
  py -m unittest -v test_matching.py
  ```

- Inspect a live Windows process identity from the command line:

  ```powershell
  py identity.py <PID>
  ```

### Building the Windows executable

`WebcamGuard.spec` explicitly includes `identity.py` (`pathex=['.']`, `hiddenimports=['identity']`). With PyInstaller installed and `prod/amplify_outputs.json` present:

```powershell
py -m PyInstaller WebcamGuard.spec
```

## Privacy

- TrustGuard reads camera/microphone activity metadata and process identity only; it never captures, stores, or transmits video frames or audio.
- Camera events record the app name, device hostname, UTC timestamp, action, and optional identity fields (`packageFamily`, `signer`, `publisher`, `sha256`, `path`, `verification`) scoped to the signed-in Cognito user.
- Credentials are never stored in source control; `agent.py` encrypts the remembered refresh token for the current Windows user with DPAPI.
