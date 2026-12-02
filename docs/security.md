# Security and privacy boundaries

This is voluntary distraction reduction on personally authorized devices. Local
administrators can disable an agent. Fail-open recovery is more important than
adversarial lockdown. There is no TLS interception, router administration, LAN
discovery listener or browsing-history collection.

Account requests use verified RS256 OIDC access tokens (issuer, audience, expiry
and subject required). Device requests use separate 256-bit opaque credentials.
Pairing tokens have 256 random bits, five-minute expiry, hash-at-rest storage and
an atomic consume operation. Token creation and redemption have durable rate
limits. Production startup rejects development tokens and SQLite.

The backend stores token hashes, account identity, device names, rules, session
times and minimal delivery/health state. It never needs a raw device token after
enrollment. The native device stores its token using DPAPI or Android Keystore.
Pairing secrets are returned once, must not be logged, and should only be shared
with the intended device. Revocation prevents future authenticated device calls;
an offline device cannot learn about early cancellation and expires independently.

No custom password store or cryptographic algorithm is implemented. Windows
machine-scoped DPAPI is combined with SYSTEM/administrator ACLs. Android uses
AES-GCM with a non-exportable key and disables application backups.

HTTPS is mandatory for remote APIs. Debug Android and Windows loopback development
are the only plain-HTTP exceptions. OIDC discovery always uses HTTPS. Redirects
are disabled on bearer API clients. Do not expose a development token/API to a
public host. PostgreSQL should remain private and backups should be encrypted.

Operational retention is operator-controlled in v1. Pairing/rate-limit rows,
historical deliveries, sessions and idempotency responses are not automatically
purged; establish a retention policy and database cleanup schedule before
long-running production use. Never delete idempotency records within an agreed
retry horizon. Structured application errors avoid credentials and query names;
review reverse-proxy/hosting logs before enabling request logging.

Known enforcement limits include encrypted DNS, cached answers, established
streams and applications with their own resolvers. The Android DNS TCP adapter
is a small native prototype and requires the acceptance matrix before release.
ACK and resolver-probe results describe only the paths tested, not proof of
blocking every application. Real-device feasibility and platform policy reviews
from milestone 0 remain release gates, as the design requires.
