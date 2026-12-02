# Eat the Frog · v1

A voluntary focus system for Android and Windows. The backend coordinates
account-owned, time-limited policies; each installed device enforces and expires
its own copy. Guests and router settings are outside the system.

The original [design document](docs/design-v0.3.html) is the product reference.
Code comments explain each module's purpose, state transitions and recovery
constraints. Start with [architecture](docs/architecture.md) and
[development](docs/development.md). See [verification](docs/verification.md) for
the checks actually completed and the remaining real-device release gates.

## Repository map

| Directory | Purpose |
| --- | --- |
| `backend/` | FastAPI, SQLAlchemy, OIDC, pairing, versioned policies and delivery status |
| `android/` | Kotlin/Compose controller, Accessibility app guard and local DNS VPN |
| `desktop-agent/` | Go Windows DNS agent, secure credential storage and recovery |
| `protocol/` | Generated OpenAPI and cross-language policy examples |
| `infra/` | Local/production Compose and TLS reverse proxy |
| `docs/` | Setup, architecture, security and real-device acceptance checks |

## Start the API locally

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```sh
cd backend
uv sync --locked
export FOCUS_DEV_TOKEN="$(python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run uvicorn focus.main:app --host 127.0.0.1 --port 3000
```

Open `http://127.0.0.1:3000/docs`. Authorize with the generated development
token to create pairing tokens and sessions. Device tokens only access agent
endpoints. Production disables development authentication and requires an OIDC
issuer/audience/JWKS URL, PostgreSQL and HTTPS.

## Verification

```sh
cd backend && uv run pytest
# Go 1.23+; run from desktop-agent:
go test ./...
GOOS=windows GOARCH=amd64 go build ./cmd/focus-agent
# JDK 17+, Android SDK 35; run from android:
./gradlew testDebugUnitTest assembleDebug
```

Native enforcement requires user permission and real-device verification before
distribution. DNS-only filtering cannot stop existing streams or arbitrary
encrypted DNS. Read the documented platform limitations and recovery procedure
before installing agents.
