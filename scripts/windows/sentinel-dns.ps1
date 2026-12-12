<#
.SYNOPSIS
    Sends this Windows PC's DNS to Sentinel only while Sentinel is running and working.

.DESCRIPTION
    Windows can send every lookup to Sentinel through a DNS policy rule (NRPT, namespace "."). A rule that
    stays in place breaks the internet on every network as soon as Sentinel is not there: WSL stops when it
    is idle, its address changes after a restart, the PC is shut down. Networks whose router answers every
    DNS packet itself hide the problem; all other networks show "connected, no internet".

    This script manages that rule so it only exists while Sentinel answers:

      install    Removes any old rule, installs the guard (starts hidden at logon) and a reset that runs at
                 startup, then starts the guard. Asks for administrator rights once.
      uninstall  Removes the guard, the reset and the rule. Windows DNS is back to normal.
      status     Shows whether the rule is on and what the guard did last (no administrator rights needed).
      guard      The loop the logon task runs. The rule is added while Sentinel is running, answers for its
                 own zone (an ISP resolver that intercepts DNS does not) and can resolve internet names on
                 the current network. Otherwise it is removed within seconds and the PC uses the network's
                 own DNS. Stopping the guard removes the rule.
      reset      Removes the rule. Runs at startup, so the PC always starts with normal DNS.
      on / off   The switch (no administrator rights). Off is the default: the PC uses Sentinel only after
                 "on". "on" also starts Sentinel in WSL and keeps it awake; "off" lets WSL idle again.
      tray       The switch as a taskbar icon (started at logon by "install"): grey = off, green = on,
                 amber = on but Sentinel is not answering (normal DNS meanwhile). Click to switch.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\windows\sentinel-dns.ps1 install
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\windows\sentinel-dns.ps1 status
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File scripts\windows\sentinel-dns.ps1 off
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'uninstall', 'status', 'guard', 'reset', 'on', 'off', 'tray')]
    [string]$Action = 'status',
    # Sentinel's own zone (SENTINEL_ZONE): only the real Sentinel answers for it.
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*$')]
    [string]$Zone = 'lab.local',
    # A fixed Sentinel address (bridged VM, Raspberry Pi). Empty: find Sentinel in WSL.
    [string]$Server = '',
    # The account whose logon starts the guard (passed on when the script asks for administrator rights).
    [string]$ForUser = ''
)

$ErrorActionPreference = 'Stop'

$RuleComment = 'Sentinel DNS'
$GuardTask = 'Sentinel DNS guard'
$ResetTask = 'Sentinel DNS reset at startup'
$InstallDir = Join-Path $env:ProgramData 'SentinelDNS'
$InstalledScript = Join-Path $InstallDir 'sentinel-dns.ps1'
$LogFile = Join-Path $InstallDir 'guard.log'
$LoopSeconds = 5        # how quickly a stopped Sentinel is noticed
$RecheckSeconds = 300   # full DNS check while everything works (2 queries in Sentinel's log each time)
$RetrySeconds = 60      # full DNS check after a failed one
# The switch lives in the user's own profile, so turning Sentinel on or off needs no administrator rights.
# The guard runs as the same user and reads it; a missing file means OFF.
$SwitchDir = Join-Path $env:LOCALAPPDATA 'SentinelDNS'
$SwitchFile = Join-Path $SwitchDir 'switch-on'
$KeepAwakeFile = Join-Path $SwitchDir 'keep-awake.pid'
$TrayShortcut = 'Sentinel DNS switch.lnk'
$DefaultDistro = 'Ubuntu-24.04'

if ($Server) {
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($Server, [ref]$parsed)) { throw "-Server must be an IP address, not '$Server'" }
}
if ($ForUser -match '"') { throw '-ForUser must not contain quotes' }
$script:WslDistro = $null

function Test-Admin {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Log([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message
    Write-Host $line
    if (-not (Test-Path $InstallDir)) { return }
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 1MB) { Move-Item $LogFile "$LogFile.old" -Force }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch { }
}

# --- the DNS rule ----------------------------------------------------------------------------------------

function Get-SentinelRules {
    # The leading comma keeps a one-rule result a list (PowerShell would unwrap it, and a rule has no .Count).
    return , @(Get-DnsClientNrptRule | Where-Object { $_.Comment -eq $RuleComment })
}

function Remove-SentinelRule {
    # Returns $true when a rule was removed.
    $rules = Get-SentinelRules
    if ($rules.Count -eq 0) { return $false }
    foreach ($rule in $rules) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
    Clear-DnsClientCache
    return $true
}

function Set-SentinelRule([string]$Address) {
    $rules = Get-SentinelRules
    if ($rules.Count -eq 1 -and (@($rules[0].NameServers) -join ',') -eq $Address) { return }
    foreach ($rule in $rules) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
    Add-DnsClientNrptRule -Namespace '.' -NameServers $Address -Comment $RuleComment
    Clear-DnsClientCache
    Write-Log "Sentinel DNS on: every lookup goes to Sentinel at $Address"
}

# --- finding and checking Sentinel -----------------------------------------------------------------------

function Test-WslRunning {
    # `wsl --list --running` never starts WSL; anything that is not a distribution name (a message) is ignored.
    $ErrorActionPreference = 'Continue'
    $env:WSL_UTF8 = '1'
    try { $lines = @(& wsl.exe --list --running --quiet 2>$null) } catch { $lines = @() }
    $names = @($lines | ForEach-Object { ([string]$_ -replace "`0", '').Trim() } | Where-Object { $_ -and $_ -notmatch '\s' })
    $script:WslDistro = if ($names.Count -gt 0) { $names[0] } else { $null }
    return ($names.Count -gt 0)
}

function Test-DnsPort([string]$Address) {
    # A TCP connect to port 53: quick, and unlike a query it does not show up in Sentinel's query log.
    $ip = [System.Net.IPAddress]::Parse($Address)
    $client = New-Object System.Net.Sockets.TcpClient($ip.AddressFamily)
    try { return ($client.ConnectAsync($ip, 53).Wait(1500) -and $client.Connected) }
    catch { return $false }
    finally { $client.Close() }
}

function Find-WslSentinel {
    # Sentinel's address in WSL changes when WSL restarts, so it is looked up again each time.
    if (-not $script:WslDistro) { return $null }
    $ErrorActionPreference = 'Continue'
    $env:WSL_UTF8 = '1'
    try { $text = (& wsl.exe -d $script:WslDistro -e hostname -I 2>$null) -join ' ' } catch { return $null }
    foreach ($candidate in (($text -replace "`0", '') -split '\s+')) {
        if ($candidate -match '^\d{1,3}(\.\d{1,3}){3}$' -and (Test-DnsPort $candidate)) { return $candidate }
    }
    return $null
}

function Test-Sentinel([string]$Address) {
    # Returns $null when Sentinel can serve this PC, otherwise the reason it cannot.
    # 1. The real Sentinel answers for its own zone; an ISP resolver that answers every DNS packet does not.
    try {
        $soa = @(Resolve-DnsName -Name $Zone -Type SOA -Server $Address -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop |
            Where-Object { $_.Section -eq 'Answer' -and $_.Type -eq 'SOA' })
    } catch { $soa = @() }
    if ($soa.Count -eq 0) { return "$Address does not answer for $Zone (not Sentinel)" }
    # 2. A random .com name is never cached, so an answer (NXDOMAIN) proves Sentinel reaches the internet here.
    $probe = 'sentinel-check-{0}.com' -f [guid]::NewGuid().ToString('N').Substring(0, 16)
    try { Resolve-DnsName -Name $probe -Type A -Server $Address -DnsOnly -NoHostsFile -ErrorAction Stop | Out-Null }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'DNS_ERROR_RCODE_NAME_ERROR*') {
            return 'Sentinel cannot resolve internet names on this network'
        }
    }
    return $null
}

function Get-NetworkKey {
    # Changes when the PC joins another network, even one with the same router address.
    $profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.InterfaceIndex)=$($_.Name)" })
    $routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { "$($_.ifIndex)>$($_.NextHop)" })
    return ((@($profiles) + @($routes)) | Sort-Object) -join ';'
}

# --- the switch ------------------------------------------------------------------------------------------

function Test-SwitchOn { return (Test-Path -LiteralPath $SwitchFile) }

function Stop-KeepAwake {
    if (-not (Test-Path -LiteralPath $KeepAwakeFile)) { return }
    $id = (Get-Content -LiteralPath $KeepAwakeFile -ErrorAction SilentlyContinue | Select-Object -First 1) -as [int]
    if ($id) {
        $process = Get-Process -Id $id -ErrorAction SilentlyContinue
        if ($process -and $process.ProcessName -eq 'wsl') { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    }
    Remove-Item -LiteralPath $KeepAwakeFile -Force -ErrorAction SilentlyContinue
}

function Start-KeepAwake {
    # WSL stops a few seconds after its last process ends; one idle process keeps Sentinel running.
    if ($Server) { return }  # a VM or Raspberry Pi runs on its own
    if (Test-Path -LiteralPath $KeepAwakeFile) {
        $id = (Get-Content -LiteralPath $KeepAwakeFile -ErrorAction SilentlyContinue | Select-Object -First 1) -as [int]
        if ($id -and (Get-Process -Id $id -ErrorAction SilentlyContinue)) { return }
    }
    $distro = if ($script:WslDistro) { $script:WslDistro } else { $DefaultDistro }
    $process = Start-Process -FilePath 'wsl.exe' -ArgumentList @('-d', $distro, '--', 'sleep', 'infinity') `
        -WindowStyle Hidden -PassThru
    Set-Content -LiteralPath $KeepAwakeFile -Value $process.Id -Encoding ASCII
}

function Set-Switch([bool]$On) {
    if (-not (Test-Path -LiteralPath $SwitchDir)) { New-Item -ItemType Directory -Path $SwitchDir | Out-Null }
    if ($On) {
        Set-Content -LiteralPath $SwitchFile -Value (Get-Date -Format s) -Encoding ASCII
        Start-KeepAwake
        'Sentinel DNS switched ON: this PC uses Sentinel as soon as it answers (a few seconds).'
    } else {
        Remove-Item -LiteralPath $SwitchFile -Force -ErrorAction SilentlyContinue
        Stop-KeepAwake
        'Sentinel DNS switched OFF: this PC is back on normal DNS within a few seconds.'
    }
}

# --- the guard -------------------------------------------------------------------------------------------

function Invoke-Guard {
    if (-not (Test-Admin)) { throw 'The guard needs administrator rights: run "install" instead.' }
    $mutex = New-Object System.Threading.Mutex($false, 'Global\SentinelDnsGuard')
    try { $owned = $mutex.WaitOne(0) } catch {
        # the previous guard was killed while holding it: the mutex is ours now
        if ($_.Exception.InnerException -is [System.Threading.AbandonedMutexException]) { $owned = $true } else { throw }
    }
    if (-not $owned) { Write-Log 'Another guard is already running'; return }

    Write-Log 'Guard started'
    if (Remove-SentinelRule) { Write-Log 'Normal DNS: removed the rule left from before' }
    $address = $null
    $lastNetwork = $null
    $lastReason = $null
    $nextFull = [datetime]::MinValue
    $nextFind = [datetime]::MinValue
    try {
        while ($true) {
            try {
                $now = Get-Date
                $network = Get-NetworkKey
                if ($network -ne $lastNetwork) { $lastNetwork = $network; $nextFull = $now }  # another network: check now
                $reason = $null
                if (-not (Test-SwitchOn)) {
                    $reason = 'switched off'
                    $nextFull = [datetime]::MinValue  # check at once when switched back on
                } elseif ($Server) {
                    $address = $Server
                } elseif (-not (Test-WslRunning)) {
                    $address = $null
                    $nextFind = [datetime]::MinValue
                    $reason = 'Sentinel is not running (WSL is stopped)'
                } elseif (-not $address) {
                    if ($now -ge $nextFind) {
                        $address = Find-WslSentinel
                        $nextFind = $now.AddSeconds(30)
                        if ($address) { $nextFull = $now }
                    }
                    if (-not $address) { $reason = 'Sentinel is not answering in WSL' }
                }
                if (-not $reason -and -not $address) { $reason = 'Sentinel is not answering' }
                if (-not $reason -and -not (Test-DnsPort $address)) {
                    Start-Sleep -Seconds 1
                    if (-not (Test-DnsPort $address)) {
                        $reason = "Sentinel at $address stopped answering"
                        $nextFull = [datetime]::MinValue
                        if (-not $Server) { $address = $null }  # WSL may come back with another address
                    }
                }
                if (-not $reason -and $now -ge $nextFull) {
                    $reason = Test-Sentinel $address
                    $nextFull = $now.AddSeconds($(if ($reason) { $RetrySeconds } else { $RecheckSeconds }))
                    if (-not $reason) { Set-SentinelRule $address }
                }
                if ($reason) {
                    $removed = Remove-SentinelRule
                    if ($removed -or $reason -ne $lastReason) { Write-Log "Normal DNS: $reason" }
                }
                $lastReason = $reason
            } catch {
                Write-Log "Guard error: $($_.Exception.Message)"
                try { if (Remove-SentinelRule) { Write-Log 'Normal DNS: removed the rule after the error' } } catch { }
            }
            Start-Sleep -Seconds $LoopSeconds
        }
    } finally {
        if (Remove-SentinelRule) { Write-Log 'Normal DNS: guard stopped' }
        $mutex.ReleaseMutex()
    }
}

# --- the tray icon ---------------------------------------------------------------------------------------

function New-DotIcon([System.Drawing.Color]$Color) {
    $bitmap = New-Object System.Drawing.Bitmap 16, 16
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $graphics.FillEllipse((New-Object System.Drawing.SolidBrush $Color), 1, 1, 14, 14)
    $graphics.DrawEllipse((New-Object System.Drawing.Pen ([System.Drawing.Color]::White), 1.5), 1, 1, 14, 14)
    $graphics.Dispose()
    return [System.Drawing.Icon]::FromHandle($bitmap.GetHicon())
}

function Get-TrayState {
    if (-not (Test-SwitchOn)) { return 'off' }
    if ((Get-SentinelRules).Count -gt 0) { return 'on' }
    return 'waiting'
}

function Invoke-Tray {
    $mutex = New-Object System.Threading.Mutex($false, 'Local\SentinelDnsTray')
    if (-not $mutex.WaitOne(0)) { return }  # one icon per user
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $icons = @{
        off     = New-DotIcon ([System.Drawing.Color]::FromArgb(140, 140, 140))
        on      = New-DotIcon ([System.Drawing.Color]::FromArgb(34, 197, 94))
        waiting = New-DotIcon ([System.Drawing.Color]::FromArgb(234, 179, 8))
    }
    $texts = @{
        off     = 'Sentinel DNS: OFF - normal DNS'
        on      = 'Sentinel DNS: ON - lookups go to Sentinel'
        waiting = 'Sentinel DNS: ON, waiting - normal DNS until Sentinel answers'
    }
    $tray = New-Object System.Windows.Forms.NotifyIcon
    $menu = New-Object System.Windows.Forms.ContextMenuStrip
    $toggle = $menu.Items.Add('Turn ON')
    $dashboard = $menu.Items.Add('Open dashboard')
    [void]$menu.Items.Add('-')
    $quit = $menu.Items.Add('Hide this icon (switch keeps its state)')
    $tray.ContextMenuStrip = $menu
    $script:trayState = $null

    $refresh = {
        $state = Get-TrayState
        if ($state -ne $script:trayState) {
            if ($script:trayState) { $tray.ShowBalloonTip(3000, 'Sentinel DNS', $texts[$state], 'Info') }
            $script:trayState = $state
            $tray.Icon = $icons[$state]
            $tray.Text = $texts[$state]
            $toggle.Text = if ($state -eq 'off') { 'Turn ON' } else { 'Turn OFF' }
        }
    }
    $switch = {
        Set-Switch (-not (Test-SwitchOn)) | Out-Null
        & $refresh
    }
    $toggle.add_Click($switch)
    $tray.add_MouseClick({ param($sender, $e) if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) { & $switch } })
    $dashboard.add_Click({
        $url = if ($Server) { "https://$Server/" } else { 'https://localhost/' }
        Start-Process $url
    })
    $quit.add_Click({ $tray.Visible = $false; [System.Windows.Forms.Application]::Exit() })

    $timer = New-Object System.Windows.Forms.Timer
    $timer.Interval = 2000
    $timer.add_Tick($refresh)
    & $refresh
    $tray.Visible = $true
    $timer.Start()
    try { [System.Windows.Forms.Application]::Run() } finally {
        $timer.Stop(); $tray.Visible = $false; $tray.Dispose(); $mutex.ReleaseMutex()
    }
}

function Set-TrayShortcuts([string]$ScriptPath, [bool]$Create) {
    $shell = New-Object -ComObject WScript.Shell
    $folders = @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('Desktop'))
    foreach ($folder in $folders) {
        $path = Join-Path $folder $TrayShortcut
        if (-not $Create) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue; continue }
        $link = $shell.CreateShortcut($path)
        $link.TargetPath = Join-Path $PSHOME 'powershell.exe'
        $options = "-Zone $Zone"
        if ($Server) { $options += " -Server $Server" }
        $link.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`" tray $options"
        $link.Description = 'Sentinel DNS on/off switch (taskbar icon)'
        $link.IconLocation = "$env:SystemRoot\System32\imageres.dll,101"
        $link.Save()
    }
}

# --- install / uninstall / status ------------------------------------------------------------------------

function Stop-OldCopies {
    # A guard that is still running keeps the code it started with (and the task refuses a second copy), and
    # an old tray icon keeps its old -Server: stop both so the new copy takes over.
    if (Get-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $GuardTask -ErrorAction SilentlyContinue
    }
    $old = @(Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -match 'sentinel-dns\.ps1"?\s+(guard|tray)\b' } |
        ForEach-Object { $_.ProcessId })
    foreach ($id in $old) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    if ($old.Count -gt 0) { Wait-Process -Id $old -Timeout 10 -ErrorAction SilentlyContinue }
}

function Start-TrayAsUser {
    # Started through Explorer, the icon runs with the user's normal rights (not this elevated installer's)
    # and is not a child of it, so "install" returns at once.
    $shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) $TrayShortcut
    if (Test-Path -LiteralPath $shortcut) { Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$shortcut`"" }
}

function Install-Guard {
    $user = if ($ForUser) { $ForUser } else { [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    Stop-OldCopies
    # A fresh folder that only administrators can change: the guard runs this copy with administrator rights.
    if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }
    New-Item -ItemType Directory -Path $InstallDir | Out-Null
    & icacls.exe $InstallDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls could not protect $InstallDir" }
    Copy-Item -LiteralPath $PSCommandPath -Destination $InstalledScript
    if (Remove-SentinelRule) { Write-Log 'Normal DNS: removed the old fixed rule' }

    $powershell = Join-Path $PSHOME 'powershell.exe'
    $run = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$InstalledScript`""
    $options = "-Zone $Zone"
    if ($Server) { $options += " -Server $Server" }
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
    $guard = @{
        TaskName    = $GuardTask
        Description = 'Sends DNS to Sentinel only while Sentinel answers; normal DNS otherwise.'
        Action      = New-ScheduledTaskAction -Execute $powershell -Argument "$run guard $options"
        Trigger     = New-ScheduledTaskTrigger -AtLogOn -User $user
        Principal   = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
        Settings    = $settings
    }
    $reset = @{
        TaskName    = $ResetTask
        Description = 'Removes the Sentinel DNS rule at startup, so the PC always starts with normal DNS.'
        Action      = New-ScheduledTaskAction -Execute $powershell -Argument "$run reset"
        Trigger     = New-ScheduledTaskTrigger -AtStartup
        Principal   = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Settings    = $settings
    }
    Register-ScheduledTask @guard -Force | Out-Null
    Register-ScheduledTask @reset -Force | Out-Null
    Set-TrayShortcuts $InstalledScript $true
    Write-Log "Guard installed for $user (switch: $(if (Test-SwitchOn) { 'ON' } else { 'OFF' }))"
    Start-ScheduledTask -TaskName $GuardTask
    Start-TrayAsUser
}

function Uninstall-Guard {
    Stop-OldCopies
    foreach ($name in @($GuardTask, $ResetTask)) {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $name -Confirm:$false
        }
    }
    Remove-SentinelRule | Out-Null
    Set-TrayShortcuts '' $false
    Stop-KeepAwake
    if (Test-Path $InstallDir) { Remove-Item $InstallDir -Recurse -Force }
    Write-Host 'Sentinel DNS guard removed. Windows DNS is back to normal.'
}

function Show-Status {
    if (Test-SwitchOn) { 'Switch   : ON  (turn off: tray icon, or "sentinel-dns.ps1 off")' } else { 'Switch   : OFF (turn on: tray icon, or "sentinel-dns.ps1 on")' }
    $rules = Get-SentinelRules
    if ($rules.Count -gt 0) {
        "DNS rule : ON  - every lookup goes to Sentinel at $(@($rules[0].NameServers) -join ', ')"
    } else {
        "DNS rule : off - this PC uses the network's own DNS (normal)"
    }
    try {
        $task = Get-ScheduledTask -TaskName $GuardTask -ErrorAction Stop
        "Guard    : installed ($($task.State))"
    } catch {
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { 'Guard    : not installed' } else { 'Guard    : unknown (needs administrator rights to read)' }
    }
    if (-not $Server) { if (Test-WslRunning) { "WSL      : running ($script:WslDistro)" } else { 'WSL      : stopped' } }
    if (Test-Path $LogFile) {
        ''
        'Last guard events:'
        Get-Content $LogFile -Tail 8 | ForEach-Object { "  $_" }
    }
}

function Invoke-Elevated {
    $user = if ($ForUser) { $ForUser } else { [Security.Principal.WindowsIdentity]::GetCurrent().Name }
    $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" $Action -Zone $Zone -ForUser `"$user`""
    if ($Server) { $arguments += " -Server $Server" }
    Write-Host 'Windows will ask for administrator rights...'
    try {
        $process = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList $arguments -Verb RunAs -Wait -PassThru
    } catch {
        Write-Host 'Administrator rights were not granted; nothing was changed.'
        exit 1
    }
    Show-Status
    exit $process.ExitCode
}

if ($Action -eq 'status') {
    Show-Status
    exit 0
}
if ($Action -in @('on', 'off')) {
    if ($Action -eq 'on' -and -not $Server) { Test-WslRunning | Out-Null }
    Set-Switch ($Action -eq 'on')
    exit 0
}
if ($Action -eq 'tray') {
    Invoke-Tray
    exit 0
}
if ($Action -ne 'guard' -and -not (Test-Admin)) { Invoke-Elevated }
try {
    switch ($Action) {
        'install'   { Install-Guard }
        'uninstall' { Uninstall-Guard }
        'reset'     { if (Remove-SentinelRule) { Write-Log 'Normal DNS: PC started, rule removed until Sentinel answers' } }
        'guard'     { Invoke-Guard }
    }
} catch {
    Write-Log "$Action failed: $($_.Exception.Message)"
    if ($Action -in @('install', 'uninstall')) { Start-Sleep -Seconds 15 }  # leave the error readable in the window
    exit 1
}
