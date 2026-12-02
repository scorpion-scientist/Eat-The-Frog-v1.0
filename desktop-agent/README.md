# Windows focus agent

This directory contains the Go Windows service, loopback DNS resolver and
independent recovery service. The code is deliberately split at OS boundaries;
policy and DNS tests run without changing the host's resolver settings.

Build on Windows with Go 1.23+:

```powershell
go test ./...
go build -o bin/focus-agent.exe ./cmd/focus-agent
```

From an elevated PowerShell terminal, review and run `install.ps1`, then enroll:

```powershell
.\install.ps1
& "$env:ProgramFiles\EatTheFrog\focus-agent.exe" enroll --api https://YOUR-API --name 'My Windows PC'
# Paste the one-use pairing token from the Android controller when prompted.
Start-Service EatTheFrog
```

For a downloaded developer ZIP, the executable is already in `bin/`; Go is not
needed to install it. This executable is unsigned. Run only on devices you own
or are authorized to administer, and complete the real-device acceptance checks
before relying on its DNS changes.

The Windows agent requires one active physical default-route adapter, ordinary
DHCP/static DNS and no NRPT/split DNS. It does not support enterprise VPNs or
arbitrary encrypted-DNS enforcement. Port 53 is loopback-only. Enrollment tokens
are read from stdin; returned device credentials are protected with DPAPI and
SYSTEM/administrator ACLs.

Read `docs/recovery.md` before crash, network-switch or restart testing. Run
`uninstall.ps1` as Administrator to restore owned DNS settings before removing
services. Keep the recovery journal until connectivity is verified.

In the source repository the documentation is one directory up, at `../docs/`.
In the developer ZIP, it is included alongside this file at `docs/`.
