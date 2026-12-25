# AEGIS local-first quickstart

This starts the supported single-node local runtime. It does not require AWS,
a paid cloud account or an external AI API. Docker Engine must be installed and
running. The API binds to loopback only.

## 1. Prepare the environment (PowerShell 7)

From a clean AEGIS checkout:

```powershell
python --version
docker info
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
New-Item -ItemType Directory -Force .\build-contexts | Out-Null
```

Use Python 3.11 or newer. If Docker is unavailable, start Docker Desktop and
wait until `docker info` succeeds before continuing.

## 2. Configure the local control plane

Run this in the same PowerShell terminal. The token is generated randomly and
kept only in the current process environment:

```powershell
$tokenBytes = [byte[]]::new(32)
[System.Security.Cryptography.RandomNumberGenerator]::Fill($tokenBytes)
$env:AEGIS_API_TOKEN = [Convert]::ToBase64String($tokenBytes)
$env:AEGIS_NODE_ID = "node-local"
$env:AEGIS_BUILD_ROOTS = (Resolve-Path .\build-contexts).Path
$env:AEGIS_DATA_DIR = Join-Path $env:LOCALAPPDATA "AEGIS\data"
$env:AEGIS_API_PORT = "8765"
```

Keep the token available in this terminal for API/CLI calls. Do not commit it,
paste it into issue trackers, or put it in command-line arguments. The data
directory contains persistent control-plane, node, IAM, audit, provider and
operational-evidence databases; back it up and protect it with the same care as
deployment metadata.

If you use the encrypted project secret store, configure a persistent
`AEGIS_SECRET_KEY` out-of-band before first start and preserve it securely.
Losing or changing that key makes previously encrypted secret values
undecryptable.

## 3. Start AEGIS

```powershell
python -m control_plane.server
```

Leave this process running. Stop it with Ctrl+C; the runtime performs bounded
shutdown and closes its local services.

## 4. Verify the runtime from a second terminal

Set the token in the second terminal to the value generated in the first, then:

```powershell
Invoke-RestMethod http://127.0.0.1:8765/healthz
$headers = @{ Authorization = "Bearer $env:AEGIS_API_TOKEN" }
Invoke-RestMethod -Headers $headers http://127.0.0.1:8765/v1/providers
python -m control_plane.cli --help
```

Expected health response includes `status = ok`. The provider catalogue should
include the local node adapter. The dashboard is available at
`http://127.0.0.1:8765/dashboard`; the authenticated API contract is at
`http://127.0.0.1:8765/openapi.json`.

## 5. Run the full test suite

Stop the server or use a separate checkout, then run:

```powershell
python -m unittest discover -s tests -v
python -m compileall -q control_plane intelligence agents
```

The GitHub Actions suite also validates shell scripts. The exact mainline
merge commit is tested in CI; local tests verify the current machine/runtime
configuration.

## 6. Configure optional integrations

- OIDC bearer authentication and browser SSO: follow [OIDC-SETUP.md](OIDC-SETUP.md).
- F/G/H feature acceptance and lifecycle examples: follow
  [FGH-LOCAL-ACCEPTANCE-LAB.md](FGH-LOCAL-ACCEPTANCE-LAB.md).
- Threat boundaries and remaining external release gates:
  [THREAT-MODEL-F-G-H.md](THREAT-MODEL-F-G-H.md).

Do not expose the loopback API directly to a LAN or the Internet. Browser SSO
requires a trusted HTTPS reverse proxy. Remote nodes require their own
certificate enrollment, trusted credentials and mTLS transport configuration.
The local provider is the supported default; external cloud providers and
managed hosting are not implied by the local runtime.
