# Windows DNS recovery

Read this before installing or deliberately crashing the agent. The agent changes
only local interface DNS while enforcing an active domain policy. It listens on
127.0.0.1 and ::1, not the LAN. A journal records the original interface GUID,
IPv4/IPv6 servers and DHCP/static mode before the first setting changes.

## Normal stop and uninstall

Use an elevated PowerShell:

```powershell
Stop-Service EatTheFrog
& "$env:ProgramFiles\EatTheFrog\focus-agent.exe" recover
```

The normal stop path restores settings before closing the proxy. The independent
recovery service checks process freshness every 5 seconds and restores a journal
when the agent has not refreshed its liveness file for 25 seconds. Boot recovery
runs independently through Task Scheduler. Automatic service recovery may restart
the agent before the watchdog needs to act.

Run `desktop-agent/uninstall.ps1` as Administrator to stop both services, restore
DNS, and remove service registrations and binaries. It aborts removal if recovery
fails. It retains enrollment state in `%ProgramData%\EatTheFrog`; revoke the device
from Android before deliberately deleting retained state.

## Manual recovery if the agent cannot run

1. Disconnect VPN software and identify the affected physical network adapter.
2. Open `%ProgramData%\EatTheFrog\dns-journal.json` as an administrator. The
   journal contains network settings, not device credentials or browsing history.
3. In Windows **Network & Internet → Advanced network settings**, open that
   adapter's DNS settings. Restore each protocol family's original configuration.
   Use **Automatic (DHCP)** only if its journal entry says `dynamic: true`.
   For static configurations, restore the recorded addresses; do not replace a
   corporate/static resolver with an arbitrary public DNS provider.
4. Run `Clear-DnsClientCache` and verify ordinary name resolution.
5. Retain the journal until both IPv4/IPv6 settings and connectivity are verified.
   Do not delete a journal merely to make a failed capture succeed.

The automated restore checks interface GUIDs and only changes values still equal
to the agent's loopback settings. If another program/user changed DNS afterward,
their settings are preserved. A removed interface leaves the journal available
for later recovery. Multiple default-route adapters, VPN adapters, NRPT/split DNS
and unfamiliar network configurations are unsupported and must fail open.

## Test recovery deliberately

On a disposable or personally controlled Windows test device, record a baseline
of `Get-DnsClientServerAddress`, then use [acceptance.md](acceptance.md). Include
static IPv4, DHCP IPv4, IPv6, forced service termination, disabled watchdog,
startup recovery, network switching and sleep/wake. Native build success does
not establish these behaviors on a Windows host.
