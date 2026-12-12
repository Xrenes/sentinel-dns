<#
.SYNOPSIS
    Let phones on this laptop's Mobile Hotspot use Sentinel DNS in the VM directly, so the dashboard shows each
    phone as its own device (with its own address) instead of one "Windows PC".

.DESCRIPTION
    Windows Mobile Hotspot gives phones addresses in 192.168.137.0/24 and its own DNS proxy (192.168.137.1).
    Through that proxy every phone looks like this PC. To see each phone, the phone asks Sentinel
    (192.168.56.10, the VM on the host-only network) itself, and Windows passes those packets between the hotspot
    and the host-only network:

        on      forward IPv4 between the hotspot and the VirtualBox host-only adapter (needs administrator rights)
        off     put both adapters back the way "on" found them
        status  show the adapters and what to set on a phone

    The VM sends its answers back through this PC (scripts/install.sh adds the route 192.168.137.0/24 via
    192.168.56.1) and Sentinel's recursion ACL must include 192.168.137.0/24 (dnsctl acl ...).
    Nothing else changes: phones that keep the hotspot's DNS still work exactly as before.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\windows\hotspot-dns.ps1 on
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][ValidateSet('on', 'off', 'status')][string]$Action = 'status',
    [string]$Server = '192.168.56.10',
    [string]$HotspotAddress = '192.168.137.1',
    [string]$HostOnlyAddress = '192.168.56.1'
)

$ErrorActionPreference = 'Stop'
$StateFile = Join-Path $env:LOCALAPPDATA 'SentinelDNS\hotspot-forwarding.txt'

function Test-Admin {
    $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Adapter([string]$Address) {
    $ip = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $Address -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $ip) { return $null }
    return Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $ip.InterfaceIndex
}

function Show-Phone {
    ''
    'On each phone (Wi-Fi settings of the hotspot network):'
    "  iPhone : (i) > Configure DNS > Manual > remove $HotspotAddress, add $Server"
    "  Android: Private DNS = Off; network > IP settings = Static, IP 192.168.137.50 (one per phone),"
    "           gateway $HotspotAddress, prefix 24, DNS 1 = $Server"
    'Then open the Sentinel dashboard > Devices: the phone appears with its own 192.168.137.x address.'
}

function Show-Status {
    $hotspot = Get-Adapter $HotspotAddress
    $hostOnly = Get-Adapter $HostOnlyAddress
    if ($hotspot) { "Hotspot    : $($hotspot.InterfaceAlias), forwarding $($hotspot.Forwarding)" }
    else { "Hotspot    : off (no adapter has $HotspotAddress - turn on Mobile hotspot in Windows settings)" }
    if ($hostOnly) { "Host-only  : $($hostOnly.InterfaceAlias), forwarding $($hostOnly.Forwarding)" }
    else { "Host-only  : not found (no adapter has $HostOnlyAddress - is VirtualBox's host-only adapter on?)" }
    $on = $hotspot -and $hostOnly -and $hotspot.Forwarding -eq 'Enabled' -and $hostOnly.Forwarding -eq 'Enabled'
    "Phones     : $(if ($on) { "can use Sentinel at $Server directly" } else { 'use the hotspot DNS (all phones show as this PC)' })"
    if ($on) { Show-Phone }
}

function Invoke-Elevated {
    Write-Host 'Windows will ask for administrator rights...'
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $Action -Server $Server " +
        "-HotspotAddress $HotspotAddress -HostOnlyAddress $HostOnlyAddress"
    try {
        $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    } catch {
        Write-Host 'Administrator rights were not granted; nothing was changed.'
        exit 1
    }
    Show-Status
    exit $process.ExitCode
}

function Enable-Forwarding {
    $hotspot = Get-Adapter $HotspotAddress
    $hostOnly = Get-Adapter $HostOnlyAddress
    if (-not $hotspot) { throw "Turn on Mobile hotspot first (no adapter has $HotspotAddress)." }
    if (-not $hostOnly) { throw "VirtualBox's host-only adapter ($HostOnlyAddress) was not found." }
    # remember how "on" found them, so "off" never disables forwarding that Windows' hotspot set up itself
    if (-not (Test-Path -LiteralPath $StateFile)) {
        New-Item -ItemType Directory -Force -Path (Split-Path $StateFile) | Out-Null
        @($hotspot, $hostOnly) | ForEach-Object { "$($_.InterfaceAlias)=$($_.Forwarding)" } |
            Set-Content -LiteralPath $StateFile -Encoding ASCII
    }
    foreach ($adapter in @($hotspot, $hostOnly)) {
        Set-NetIPInterface -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -Forwarding Enabled
    }
    'Phones on the hotspot can now reach Sentinel directly.'
}

function Restore-Forwarding {
    if (-not (Test-Path -LiteralPath $StateFile)) { 'Nothing to undo: "on" was not used.'; return }
    foreach ($line in Get-Content -LiteralPath $StateFile) {
        $alias, $state = $line -split '=', 2
        $adapter = Get-NetIPInterface -AddressFamily IPv4 -InterfaceAlias $alias -ErrorAction SilentlyContinue
        if ($adapter -and $state -in @('Enabled', 'Disabled')) {
            Set-NetIPInterface -InterfaceIndex $adapter.InterfaceIndex -AddressFamily IPv4 -Forwarding $state
        }
    }
    Remove-Item -LiteralPath $StateFile -Force
    'Forwarding is back to how it was. Phones use the hotspot DNS again.'
}

if ($Action -eq 'status') { Show-Status; exit 0 }
if (-not (Test-Admin)) { Invoke-Elevated }
try {
    if ($Action -eq 'on') { Enable-Forwarding } else { Restore-Forwarding }
} catch {
    Write-Host "hotspot-dns $Action failed: $($_.Exception.Message)"
    Start-Sleep -Seconds 10  # leave the message readable in the elevated window
    exit 1
}
