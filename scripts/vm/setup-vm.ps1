<#
.SYNOPSIS
    Prepare the VirtualBox VM for Sentinel DNS: 2 vCPUs, a host-only network adapter (192.168.56.0/24)
    and a shared folder with this project. Run on Windows while the VM is powered off.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\vm\setup-vm.ps1 -Start

.NOTES
    Safe to run again: settings that are already in place are left alone. -DryRun prints the
    VBoxManage commands without running them.
#>
[CmdletBinding()]
param(
    [string]$VmName = "Ubuntu 24.04 (64bit)",
    [string]$ProjectPath = "",
    [string]$HostOnlyAdapter = "VirtualBox Host-Only Ethernet Adapter",
    [int]$Cpus = 2,
    [switch]$Start,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ShareName = "sentinel"
$MountPoint = "/media/sf_sentinel"

function Find-VBoxManage {
    $command = Get-Command VBoxManage -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    foreach ($root in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if (-not $root) { continue }
        $candidate = Join-Path $root "Oracle\VirtualBox\VBoxManage.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    throw "VBoxManage.exe not found - is VirtualBox installed?"
}

function Invoke-VBox {
    param([string[]]$Arguments, [switch]$Change)
    if ($Change -and $DryRun) {
        Write-Host "[dry-run] VBoxManage $($Arguments -join ' ')"
        return @()
    }
    $output = & $script:VBox @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "VBoxManage $($Arguments[0]) failed: $output" }
    return $output
}

function Get-VmSettings {
    $settings = @{}
    foreach ($line in (Invoke-VBox -Arguments @("showvminfo", $VmName, "--machinereadable"))) {
        if ("$line" -match '^"?([^"=]+)"?="?(.*?)"?$') { $settings[$Matches[1]] = $Matches[2] }
    }
    return $settings
}

function Assert-HostOnlyAdapter {
    $adapters = Invoke-VBox -Arguments @("list", "hostonlyifs") | Where-Object { "$_" -match '^Name:' }
    $names = $adapters | ForEach-Object { ("$_" -replace '^Name:\s*', '').Trim() }
    if ($names -notcontains $HostOnlyAdapter) {
        throw "Host-only adapter '$HostOnlyAdapter' not found. Available: $($names -join ', ')"
    }
}

function Set-VmHardware([hashtable]$Settings) {
    if ([int]$Settings["cpus"] -lt $Cpus) {
        Invoke-VBox -Change -Arguments @("modifyvm", $VmName, "--cpus", "$Cpus") | Out-Null
        Write-Host "CPUs: $Cpus"
    }
    if ($Settings["nic2"] -eq "hostonly" -and $Settings["hostonlyadapter2"] -eq $HostOnlyAdapter) {
        Write-Host "Adapter 2 is already host-only ($HostOnlyAdapter)"
    } else {
        Invoke-VBox -Change -Arguments @("modifyvm", $VmName, "--nic2", "hostonly", "--hostonlyadapter2",
            $HostOnlyAdapter, "--cableconnected2", "on") | Out-Null
        Write-Host "Adapter 2: host-only on $HostOnlyAdapter (192.168.56.0/24)"
    }
}

function Set-SharedFolder([hashtable]$Settings) {
    $existing = $Settings.Keys | Where-Object { $_ -like "SharedFolderNameMachineMapping*" -and $Settings[$_] -eq $ShareName }
    if ($existing) {
        Write-Host "Shared folder '$ShareName' already configured"
        return
    }
    Invoke-VBox -Change -Arguments @("sharedfolder", "add", $VmName, "--name", $ShareName, "--hostpath",
        $ProjectPath, "--automount", "--auto-mount-point", $MountPoint) | Out-Null
    Write-Host "Shared folder: $ProjectPath -> $MountPoint"
}

$script:VBox = Find-VBoxManage
if (-not $ProjectPath) { $ProjectPath = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path }
$settings = Get-VmSettings
if ($settings["VMState"] -notin @("poweroff", "aborted")) {
    throw "The VM '$VmName' is '$($settings["VMState"])' - shut it down first (VirtualBox cannot change adapters of a running VM)."
}
Assert-HostOnlyAdapter
Set-VmHardware $settings
Set-SharedFolder $settings
if ($Start) {
    Invoke-VBox -Change -Arguments @("startvm", $VmName, "--type", "gui") | Out-Null
    Write-Host "Started '$VmName'"
}
Write-Host ""
Write-Host "Next, inside the VM (terminal):  sudo bash $MountPoint/scripts/install.sh"
