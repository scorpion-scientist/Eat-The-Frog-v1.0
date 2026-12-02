# Development and installation

This repository contains a runnable developer v1, not signed app-store/installer
releases. Run the automated checks, then complete the real-device gates in
[acceptance.md](acceptance.md) before relying on native enforcement.

## Backend without containers

Install Python 3.12+ and uv. From `backend/`:

```sh
uv sync --locked
export FOCUS_DEV_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run alembic upgrade head
uv run uvicorn focus.main:app --host 127.0.0.1 --port 3000
```

Development uses SQLite and one local account. Use one API worker with SQLite;
PostgreSQL is mandatory for production and cross-worker locking guarantees.
If you used the automatic development schema before Alembic, start with a fresh
development database or deliberately stamp the initial migration after checking
the schema. Do not stamp an unchecked production database.

The API documentation is at `http://127.0.0.1:3000/docs`; enter the value of
`FOCUS_DEV_TOKEN` in Authorize. Never commit this value. Device credentials cannot
list devices or create sessions. The API contract lives in `protocol/openapi.json`.

## Local PostgreSQL and Docker

Requires Docker Compose. From `infra/`, copy `.env.example` to `.env`. Replace
the password with `python -c 'import secrets; print(secrets.token_hex(32))'` and
the dev token with `python -c 'import secrets; print(secrets.token_urlsafe(32))'`.

```sh
docker compose up --build
```

Only `127.0.0.1:3000` is published. PostgreSQL is internal. Migrations run before
the API accepts requests. Database data survives container recreation.

## Android

Open `android/` in Android Studio. Install JDK 17 and Android SDK 35, or let
Android Studio configure them. Gradle's wrapper is checked in.

```sh
cd android
./gradlew testDebugUnitTest assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

1. In Settings, use API `http://10.0.2.2:3000` for an emulator. Paste your dev
   bearer token and save the development connection. Only debug builds expose
   this option. For a USB-connected physical Android device, use
   `adb reverse tcp:3000 tcp:3000`, then API `http://127.0.0.1:3000`.
2. In Devices, tap **Pair this Android phone**. This creates a one-use token and
   immediately exchanges it for a separate device credential.
3. In Settings, read the disclosures and enable accessibility and local DNS VPN
   permissions separately. Accept Android's VPN consent only if replacing any
   existing VPN is acceptable. Grant notification permission for visible status.
4. In Focus, select the phone, choose rules and duration, then start. Applied
   state and current permission/health reports appear separately.
5. Reopen the app and choose **Resume device synchronization** after a process
   restart. No boot receiver silently starts a VPN or accessibility service.

Debug HTTP is limited to localhost and the emulator host. Real cross-device use
requires HTTPS. Use an operator-controlled TLS endpoint when pairing a Windows
computer and a physical phone on separate hosts.

## Configurable production sign-in

Use an established OIDC provider with RS256 access tokens. Configure:

| API environment variable | Meaning |
| --- | --- |
| `FOCUS_ENVIRONMENT` | `production` |
| `FOCUS_DATABASE_URL` | `postgresql+psycopg://...` |
| `FOCUS_DEV_TOKEN` | Empty; startup rejects any production value |
| `FOCUS_OIDC_ISSUER` | Exact HTTPS issuer, including its trailing slash if any |
| `FOCUS_OIDC_AUDIENCE` | API access-token audience |
| `FOCUS_OIDC_JWKS_URL` | Trusted issuer signing-key endpoint |

Register Android as a public native OAuth client with Authorization Code + PKCE,
refresh tokens, and redirect `com.eatthefrog.focus:/oauth2redirect`. Enter the
issuer and public client ID in Settings. The provider must issue API-audience
access tokens for this client; configure the provider's default API resource.
Providers requiring a custom `audience` request parameter need a small provider
adapter in `MainActivity.beginSignIn`; no proprietary provider is assumed.

Account access/refresh state and device tokens are separately encrypted with an
Android Keystore key. Unpair before changing API or account. No client secret
belongs inside a native application.

For a VPS, configure `.env`, point DNS at it, and allow inbound TCP 80/443:

```sh
docker compose -f compose.yaml -f compose.production.yaml up --build -d
```

Caddy supplies TLS. Do not expose the API or PostgreSQL directly. Incoming proxy
headers are not trusted by the API, so enrollment IP rate limits aggregate at
Caddy's internal IP; account-based token creation limits remain separate. Adjust
rate limiting at a trusted edge before larger-scale deployment. Back up the
PostgreSQL volume and rehearse restoration before production.

## Windows agent

Build with Go 1.23+ from `desktop-agent/`:

```sh
go mod download
go test ./...
go build -o bin/focus-agent.exe ./cmd/focus-agent
```

Build on Windows, or prefix the build with `GOOS=windows GOARCH=amd64` when
cross-compiling from a Unix shell. On Windows, use an elevated PowerShell terminal:

```powershell
.\install.ps1
& "$env:ProgramFiles\EatTheFrog\focus-agent.exe" enroll --api https://YOUR-API --name 'My Windows PC'
# Paste the 5-minute token created by Android's Pair a Windows computer button.
Start-Service EatTheFrog
```

The token is read from stdin, not a command argument. DPAPI protects the returned
device secret; ProgramData ACLs restrict both it and the DNS recovery journal to
SYSTEM/administrators. The service only changes DNS while an active policy needs
it. An existing listener on port 53 prevents activation without changing DNS.
Only one active physical default-route interface without NRPT/split DNS is
supported. Unsupported networks report failure and preserve connectivity.

For loopback development on the same Windows machine, `--api
http://127.0.0.1:3000` is accepted. Remote plain HTTP is rejected.

See [recovery.md](recovery.md) before forced-kill or restart testing. This v1
provides PowerShell installation, not a signed MSI or automatic updater.

## Updating generated OpenAPI

From `backend/`:

```sh
uv run python -c "import json; from pathlib import Path; from focus.app import create_app; Path('../protocol/openapi.json').write_text(json.dumps(create_app().openapi(), indent=2)+'\n')"
```

Review the contract diff alongside corresponding Go/Kotlin changes. CI checks
backend tests, PostgreSQL concurrency, Go tests, Windows builds and Android APKs.
