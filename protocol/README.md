# Protocol v1

`openapi.json` is generated from the API's request models and routes.
`policy.schema.json` describes the full desired snapshot consumed by native
agents; it contains field descriptions instead of comments, since JSON has no
comment syntax. The Kotlin and Go policy modules enforce additional platform and
version/deadline invariants beyond shape validation.

- All requests use HTTPS and bearer authentication except token redemption.
- Account and device tokens have separate authority.
- Versions increase per device, not per session. Snapshots replace all rules.
- `ACTIVE` needs session/expiry; `INACTIVE` and `ENDED` have no rules and zero TTL.
- `ttl_seconds` is remaining time at fetch, not the original session duration.
- Reject another device ID, unknown schema, stale version and changed content
  at an equal version. An equal version must never extend the local deadline.
- `server_time` and `ttl_seconds` change between fetches of the same revision;
  state/session/rules/expiry identify the immutable revision.
- Heartbeats are independent of ACKs. No payload contains browsing history.

Polling uses five-second normal intervals with bounded exponential backoff during
failure. Device-side expiry never waits for successful network communication.
