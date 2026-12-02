# Architecture and code reading guide

Eat the Frog has a **central control plane and local enforcement**. HTTPS carries
rules and status, never ordinary browsing traffic. A guest device has no agent,
no device credential and no policy. The router stays unchanged.

## Read the backend in this order

1. `backend/focus/contracts.py` defines accepted inputs and domain normalization.
2. `models.py` separates desired policy, historical delivery and current health.
3. `auth.py` separates OIDC accounts from opaque device credentials.
4. `service.py` owns transactions, version allocation and state transitions.
5. `app.py` exposes account and device routes and commits successful requests.
6. `tests/test_api.py` exercises API-level security and policy invariants.

Comments explain the *reason* for state and locking decisions. For example, the
account lock comes before sorted device locks so session creation, cancellation,
revocation and reconciliation share a consistent ordering across API workers.

## Policy lifecycle

```mermaid
sequenceDiagram
    participant Phone as Android controller
    participant API as FastAPI + PostgreSQL
    participant Agent as Enrolled device
    Phone->>API: Create one-use pairing token (account identity)
    Agent->>API: Redeem token atomically
    API-->>Agent: Unique device credential (returned once)
    Phone->>API: Start session + Idempotency-Key
    API->>API: Lock account and devices; save rules and newer snapshots
    Agent->>API: Poll full policy (device identity)
    API-->>Agent: Snapshot + remaining TTL + server time
    Agent->>Agent: Validate identity/version, persist, enforce
    Agent->>API: ACK and independent health heartbeat
    Agent->>Agent: Expire locally even when disconnected
```

Only one session may be `ACTIVE` per account. A PostgreSQL partial unique index
backs up the account row lock. A retry with the same idempotency key returns its
original creation result; a changed request with that key returns 409.

Each device has a lifetime version counter. Cancellation and backend expiry
publish a newer `ENDED` snapshot with empty rules and zero TTL. Repeated
cancellation does not allocate extra versions. Windows receives domain rules;
Android additionally receives exact package rules.

## Local time and restarts

Agents subtract the complete request duration from the server's remaining TTL.
Repeated identical versions can shorten but never extend their local deadline.
Android uses `elapsedRealtime`, which includes device sleep. Go uses monotonic
deadlines in-process; sleep/resume and clock changes remain real-device test
gates on Windows. Restarted agents retain the version floor but require a fresh
authenticated fetch before enforcing again. This intentionally fails open when
the previous deadline cannot be trusted.

## Android modules

| File | Responsibility |
| --- | --- |
| `MainActivity.kt` | Compose screens, browser OAuth/PKCE, OS consent |
| `FocusViewModel.kt` | Account requests, rule editing, pairing and safe start retries |
| `Api.kt` | Bounded TLS requests and AppAuth token refresh |
| `Storage.kt` | Room policy persistence and Keystore-backed secrets |
| `Policy.kt` | Snapshot validation, label matching, monotonic countdown |
| `FocusAgentService.kt` | Polling, ACKs, heartbeat and independent expiry |
| `AppGuardService.kt` | Foreground package intervention and focus reminder |
| `FocusVpnService.kt` | DNS-only TUN, protected upstream sockets, network lifecycle |
| `DnsPackets.kt` | IPv4/IPv6 framing, UDP/TCP replies and bounded DNS parsing |

The VPN routes only synthetic DNS addresses. It does not implement a general
internet tunnel. Allowed DNS requests go to the original network's resolvers.
The TCP adapter serves only DNS framing on those addresses; it requires physical
device testing for resolver retries, large replies and network transitions.

## Windows modules

`internal/policy` is independent of Windows and owns deadline/version/domain
rules. `internal/resolver` owns loopback-only UDP/TCP DNS and upstream fallback.
`internal/agent` coordinates outbound polling with local expiry.
`internal/platform` contains DPAPI, atomic persistence, SCM integration and an
embedded PowerShell DNS adapter. `install.ps1` installs both the agent and a
separate recovery service, plus boot recovery.

Before DNS mutation, the adapter journals original DHCP/static IPv4/IPv6 values
per interface GUID. Restore touches only values still pointing at the agent's
loopback resolver. A machine-wide mutex serializes agent/watchdog DNS operations.
No LAN listener is opened. Unsupported multi-interface, virtual or split-DNS
setups are rejected instead of changing unfamiliar resolver settings.

## Health semantics

`pending`, `applied`, `partial` and `failed` are delivery outcomes. A later
heartbeat separately records the applied version, accessibility permission,
network guard and probe status. Devices not seen for 90 seconds are stale.
An ACK is never promoted to a claim of universal blocking. Neither agent sends
visited domains, page contents or a browsing history.
