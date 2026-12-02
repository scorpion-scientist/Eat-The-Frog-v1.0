# Verification and release gates

Automated checks cover protocol and control-plane behavior. **Physical Android
and Windows acceptance remains required before distribution.** A Linux compiler
or unit test cannot certify VPN lifecycle, Accessibility behavior, Play policy,
Windows resolver ownership or crash recovery on a real installation.

## Automated coverage

| Area | Checks |
| --- | --- |
| Pairing | One-use redemption, expiration, invalid-attempt rate limits |
| Authorization | Account/device separation, target ownership and revocation |
| Sessions | Idempotent start, overlapping starts, version increases, cancellation |
| PostgreSQL | Migration and concurrent starts through independent requests |
| Policy | Wrong identity/schema/version, equal-version deadline behavior, reboot floor |
| Domains | IDNA, case/trailing dots, exact label boundaries, malformed values |
| DNS | NXDOMAIN/SOA, allowed forwarding, IPv4/IPv6 packet framing |
| Builds | Android debug APK and Windows amd64 executable |

## Android acceptance (record OS/device/version and results)

- [ ] Pair a phone and Windows agent through the same backend account.
- [ ] Block selected launcher apps; verify unselected apps still open.
- [ ] Revoke accessibility permission while a session runs: UI reports partial or
      denied app enforcement, while DNS filtering continues independently.
- [ ] Test new A and AAAA lookups on Wi-Fi and cellular, including long DNS replies
      and UDP truncation/TCP fallback. Compare allowed domains to baseline.
- [ ] Check OS Private DNS, browser Secure DNS and an existing VPN. The guard must
      never claim universal coverage. Record compatible settings explicitly.
- [ ] Switch Wi-Fi/cellular, lose upstream DNS, sleep/wake and rotate the device.
      Unsupported network states must close the tunnel and preserve connectivity.
- [ ] Kill the app/foreground service, reopen offline and online, and restart the
      device. No untrusted persisted timer may reactivate blocking.
- [ ] Leave the server unreachable past expiry. App blocking and VPN rules end
      locally without waiting for a network call.
- [ ] End a session with a device offline; verify it uses the original deadline
      and reconciles a newer ended policy after reconnecting.
- [ ] Uninstall and verify the VPN interface disappears and apps open normally.

## Windows acceptance

- [ ] Confirm UDP/TCP 53 are bound only to 127.0.0.1 and ::1; a separate LAN host
      cannot query the proxy. An existing DNS listener prevents activation.
- [ ] Test blocked/allowed A and AAAA names, subdomains, lookalikes, CNAMEs,
      negative TTL, upstream failure and truncated UDP/TCP fallback.
- [ ] Test browser/OS DoH/DoT enabled and disabled. DNS filtering has no arbitrary
      encrypted-DNS prevention and cannot terminate existing HTTPS streams.
- [ ] Confirm original per-interface DHCP/static IPv4/IPv6 values are journaled
      before mutation and restored after expiry, stop and uninstall.
- [ ] Force-kill the agent, disable restart once, and verify independent watchdog
      restoration. Disable the watchdog and verify boot recovery separately.
- [ ] Switch adapters, unplug Ethernet, change DNS externally, sleep/wake and
      reboot. Restore only settings still owned by the agent.
- [ ] Test VPN, multiple default routes and NRPT/split DNS. Unsupported cases must
      preserve connectivity and report degraded/failed enforcement.
- [ ] Check DPAPI/ACL restrictions from an unprivileged account. Device tokens and
      state must not be readable or replaceable by other local users.

## Cross-device and distribution gates

- [ ] Two accounts cannot list, revoke, target or end one another's resources.
- [ ] Unregistered devices on the same Wi-Fi keep ordinary DNS and internet.
- [ ] Report desired, applied, partial/failed, offline and stale states accurately.
- [ ] Review Android Accessibility/VPN disclosure and Play declarations before
      distribution. Sideloading a prototype does not imply Play approval.
- [ ] Configure real OIDC, verify provider refresh/revocation and API audience.
- [ ] Enable TLS, backups, restore drills, edge rate limits and operational alerts.
- [ ] Sign release artifacts and plan an installer/update/rollback strategy.

## Deliberately deferred

WFP packet enforcement, arbitrary DoH/DoT controls, existing-flow teardown,
tamper resistance, signed MSI/automatic updates, browser extensions, overlapping
sessions, other desktop/mobile OSes, and enterprise/captive-portal compatibility.
The supplied design's web dashboard remains a future feature.
