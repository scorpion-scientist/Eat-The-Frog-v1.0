# Purpose: preserve and restore per-interface IPv4/IPv6 DNS without touching a
# router. This script only supports one active physical default-route adapter.
# Complex/VPN/NRPT networks fail open. Never replace a captured journal while it
# is owned: it is the recovery source after a process crash or reboot.
param(
    [Parameter(Mandatory=$true)][ValidateSet('capture','apply','restore','check','recover')][string]$Action,
    [Parameter(Mandatory=$true)][string]$StateDirectory
)
$ErrorActionPreference = 'Stop'
$journalPath = Join-Path $StateDirectory 'dns-journal.json'
if ($Action -eq 'recover') {
    $alivePath = Join-Path $StateDirectory 'alive.json'
    if (Test-Path -LiteralPath $alivePath) {
        if (((Get-Date).ToUniversalTime() - (Get-Item -LiteralPath $alivePath).LastWriteTimeUtc).TotalSeconds -lt 25) { exit 0 }
    }
    $Action = 'restore'
}

function Get-SupportedAdapter {
    # Both protocol families must identify the same physical adapter. Refuse
    # virtual adapters and split DNS rather than guessing an upstream network.
    if (@(Get-DnsClientNrptPolicy -Effective).Count -gt 0) { throw 'Split DNS is unsupported' }
    $indices = @(Get-NetRoute | Where-Object {
        $_.DestinationPrefix -in @('0.0.0.0/0','::/0') -and $_.State -eq 'Alive'
    } | Select-Object -ExpandProperty InterfaceIndex -Unique)
    if ($indices.Count -ne 1) { throw 'Requires one physical default-route interface' }
    $adapter = Get-NetAdapter | Where-Object { $_.ifIndex -eq $indices[0] }
    if (-not $adapter.HardwareInterface -or $adapter.Status -ne 'Up') { throw 'VPN or virtual networks are unsupported' }
    return $adapter
}

function Read-Journal { return (Get-Content -Raw -LiteralPath $journalPath | ConvertFrom-Json) }

function Get-Servers($index,$family) {
    return @(Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily $family | Select-Object -ExpandProperty ServerAddresses)
}

function Test-Same($left,$right) { return (($left -join ',') -eq ($right -join ',')) }

if ($Action -eq 'capture') {
    if (Test-Path -LiteralPath $journalPath) { throw 'Restore the previous DNS journal first' }
    $adapter = Get-SupportedAdapter
    $families = @()
    $upstreams = @()
    foreach ($family in @('IPv4','IPv6')) {
        $servers = @(Get-Servers $adapter.ifIndex $family)
        $registry = if ($family -eq 'IPv4') { 'Tcpip' } else { 'Tcpip6' }
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$registry\Parameters\Interfaces\$($adapter.InterfaceGuid.ToString('B'))"
        $static = (Get-ItemProperty -LiteralPath $key -Name NameServer -ErrorAction SilentlyContinue).NameServer
        foreach ($server in $servers) {
            $ip = [System.Net.IPAddress]::Parse($server)
            if ([System.Net.IPAddress]::IsLoopback($ip)) { throw 'Existing loopback DNS is unsupported' }
            $upstreams += if ($ip.AddressFamily -eq 'InterNetworkV6') { "[$server]:53" } else { "${server}:53" }
        }
        $families += @{ family=$family; dynamic=[string]::IsNullOrWhiteSpace($static); servers=$servers }
    }
    if ($upstreams.Count -eq 0) { throw 'No usable upstream resolver' }
    $journal = @{ interface_guid=$adapter.InterfaceGuid.ToString(); families=$families }
    # Atomic rename happens before the first OS setting changes.
    $temp = "$journalPath.tmp"
    $journal | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $temp -Encoding UTF8
    Move-Item -LiteralPath $temp -Destination $journalPath -Force
    ConvertTo-Json -InputObject @($upstreams | Select-Object -Unique) -Compress
    exit 0
}

if (-not (Test-Path -LiteralPath $journalPath)) {
    if ($Action -eq 'restore') { exit 0 }
    throw 'Missing DNS recovery journal'
}
$journal = Read-Journal
$adapter = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid.ToString() -eq $journal.interface_guid }
if (-not $adapter) { throw 'Journaled interface unavailable; retain journal for recovery' }
if ($Action -in @('apply','check')) {
    $supported = Get-SupportedAdapter
    if ($supported.InterfaceGuid.ToString() -ne $journal.interface_guid) { throw 'Network changed; restore DNS' }
}
foreach ($entry in $journal.families) {
    $owned = if ($entry.family -eq 'IPv4') { @('127.0.0.1') } else { @('::1') }
    $current = @(Get-Servers $adapter.ifIndex $entry.family)
    $inputObject = Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily $entry.family
    if ($Action -eq 'apply') {
        if (-not (Test-Same $current $entry.servers)) { throw 'DNS changed after capture; refusing overwrite' }
        $inputObject | Set-DnsClientServerAddress -ServerAddresses $owned
    } elseif ($Action -eq 'check') {
        if (-not (Test-Same $current $owned)) { throw 'Resolver settings no longer owned' }
    } elseif (Test-Same $current $owned) {
        # Restore only settings still pointing at this agent. External changes
        # are preserved, including a user's choice to stop using local DNS.
        if ($entry.dynamic) { $inputObject | Set-DnsClientServerAddress -ResetServerAddresses }
        else { $inputObject | Set-DnsClientServerAddress -ServerAddresses @($entry.servers) }
    }
}
if ($Action -ne 'check') { Clear-DnsClientCache }
if ($Action -eq 'restore') { Remove-Item -LiteralPath $journalPath }
