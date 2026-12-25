# Webcam Guard

Webcam Guard records which applications access the webcam on a Windows device and shows those events in an authenticated dashboard. Users can mark application names as trusted; untrusted events are highlighted, and the optional Windows detector can ask before closing an untrusted app.
## Architecture

- `src/` is a React and TypeScript dashboard built with Vite. Amplify UI provides email sign-in; the dashboard subscribes to camera events and trusted apps.
- `amplify/` defines an Amplify Gen 2 backend. `CameraEvent` and `TrustedApp` records use owner authorization, so signed-in users access their own records.
- `agent.py` is a separate Windows process. It polls the current user's webcam ConsentStore registry, sends event records to the Amplify data API, and can query the signed-in user's trusted-app list before offering to close a process.
- `requirements.txt` lists the Python packages used by the detector.

## Setup
### Web app and backend

Prerequisites: Node.js and npm, an AWS account, and AWS credentials authorized to deploy Amplify resources in `ap-southeast-2`.
1. Install JavaScript dependencies:

  ```powershell
  npm install
  ```

2. Configure AWS credentials locally, then start an Amplify Gen 2 sandbox in `ap-southeast-2`:

  ```powershell
  $env:AWS_REGION = "ap-southeast-2"
  npx ampx sandbox
  ```

  The sandbox deploys the auth and data resources and generates `amplify_outputs.json` in the project root. Keep this generated file local; it is ignored by Git.

3. In another terminal, run the web app:

  ```powershell
  npm run dev
  ```

4. Sign in with an email account created for the deployed Cognito user pool. Deploy backend schema changes before using the `TrustedApp` controls.

Build and lint with `npm run build` and `npm run lint`.

### Windows detector

Prerequisites: Windows, Python 3.12 or newer, and a deployed Amplify backend with `CameraEvent` and `TrustedApp` models.

Run these commands from the project root so the detector can load the generated outputs file:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt
py agent.py
```

The detector prompts for the Cognito email and password. After sign-in, choose whether to enable close prompts. If enabled, it checks the owner-scoped trusted-app list for newly observed activity. For an untrusted app, it lists safely matched processes; closing requires typing `CLOSE`.

## Limitations

- The detector is Windows-only and depends on the current user's `CapabilityAccessManager\ConsentStore\webcam` registry data.
- It polls every three seconds. A new `LastUsedTimeStart` value is treated as new activity; existing timestamps are baselined when the agent starts. The registry does not reliably identify the camera-owning process or prove that camera use is still active when a prompt appears.
- Packaged app registry entries generally do not expose an executable path, so the detector skips closing them. Closing is offered only for processes whose executable path exactly matches a non-packaged registry entry.
- If several processes use the same executable path, the confirmation applies to all listed matches. This can close other windows or sessions of that application.
- Windows-directory and WindowsApps executables, session-0 processes, and known critical Windows process names are excluded. Process access can still be denied by Windows. The detector fails closed when it cannot verify trust or safely match a process.
- The close prompt is interactive and requires the detector to remain attached to a terminal. It is not a background service.

## Privacy

- Webcam Guard reads webcam access metadata from the Windows registry; it does not capture, store, or transmit camera frames or audio.
- A camera event contains the application name, device hostname, and UTC event time. Trusted-app records contain the application name. Amplify owner authorization scopes records to the signed-in user.
- The detector sends these records to the configured Amplify data API. It needs network access and a valid Cognito session to record events or verify trust status.
- The detector asks for credentials interactively; do not put passwords, tokens, or generated Amplify configuration in source control. `.gitignore` excludes `amplify_outputs*`, local environment files, and Python virtualenv/cache artifacts.

Currently, two official plugins are available:

- [@vitejs/plugin-react](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react) uses [Oxc](https://oxc.rs)
- [@vitejs/plugin-react-swc](https://github.com/vitejs/vite-plugin-react/blob/main/packages/plugin-react-swc) uses [SWC](https://swc.rs/)

## React Compiler

The React Compiler is not enabled on this template because of its impact on dev & build performances. To add it, see [this documentation](https://react.dev/learn/react-compiler/installation).

## Expanding the Oxlint configuration

If you are developing a production application, we recommend enabling type-aware lint rules by installing `tsrs` and editing `.oxlintrc.json`:

```json
{
  "$schema": "./node_modules/oxlint/configuration_schema.json",
  "plugins": ["react", "typescript", "oxc"],
  "options": {
    "typeAware": true
  },
  "rules": {
    "react/rules-of-hooks": "error",
    "react/only-export-components": ["warn", { "allowConstantExport": true }]
  }
}
```

See the [Oxlint rules documentation](https://oxc.rs/docs/guide/usage/linter/rules) for the full list of rules and categories.
