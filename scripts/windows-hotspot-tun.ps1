<#
.SYNOPSIS
    Bind Windows 10/11 Mobile Hotspot natively to Pulse TUN (utun100) via WinRT & icssvc.
.DESCRIPTION
    Must be executed in an Administrator PowerShell (PS 5.1 or PS 7+) terminal.
    Why WinRT + icssvc instead of legacy HNetCfg.EnableSharing():
    On Windows 10/11, calling legacy COM `EnableSharing(0)` while Mobile Hotspot (`icssvc`)
    is active fails with 0x80040201 because `icssvc` holds `ipnathlp.dll` exclusively.
    Instead, this script:
      1. Clears any orphaned WMI `HNet_ConnectionProperties` entries in-place via ManagementObject.Put().
      2. Cleanly stops any current Mobile Hotspot session (if bound to Ethernet/another adapter).
      3. Pins `HKLM:\SYSTEM\CurrentControlSet\Services\icssvc\Settings\PreferredPublicInterface`
         to the deterministic GUID of `utun100` (backing up the previous value).
      4. Starts Windows Mobile Hotspot directly against `utun100`'s WinRT `ConnectionProfile`.
.EXAMPLE
    .\scripts\windows-hotspot-tun.ps1 -BindIcsOnly -TunName utun100
    .\scripts\windows-hotspot-tun.ps1 -Config .\pulse-tun.local.toml
    .\scripts\windows-hotspot-tun.ps1 -RestoreDefault
#>
param(
    [string]$PulseExe = ".\target\release\pulse.exe",
    [string]$Config = ".\pulse-tun.local.toml",
    [string]$TunName = "utun100",
    [switch]$StopMihomo,
    [switch]$BindIcsOnly,
    [switch]$RestoreDefault
)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)
if (-not $isAdmin) {
    Write-Error "Please run this script in an Administrator PowerShell terminal (required for Wintun & Mobile Hotspot)."
    exit 1
}

$IcssvcReg = "HKLM:\SYSTEM\CurrentControlSet\Services\icssvc\Settings"

function Invoke-WinRtTethering {
    param(
        [ValidateSet("Start", "Stop")]
        [string]$Action,
        [string]$ProfileName = ""
    )
    # WinRT NetworkOperatorTetheringManager requires Windows PowerShell 5.1 (.NET Framework)
    $tmp = Join-Path $env:TEMP "pulse_winrt_tethering.ps1"
    @"
Add-Type -AssemblyName System.Runtime.WindowsRuntime
`$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    `$_.Name -eq 'AsTask' -and `$_.GetParameters().Count -eq 1 -and `$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation``1'
})[0]
function Await(`$WinRtTask, `$ResultType) {
    `$asTask = `$asTaskGeneric.MakeGenericMethod(`$ResultType)
    `$netTask = `$asTask.Invoke(`$null, @(`$WinRtTask))
    `$netTask.Wait(-1) | Out-Null
    `$netTask.Result
}
`$profiles = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetConnectionProfiles()
`$p = if ('$ProfileName' -ne '') {
    `$profiles | Where-Object { `$_.ProfileName -eq '$ProfileName' } | Select-Object -First 1
} else {
    [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile()
}
if (-not `$p) { throw "WinRT ConnectionProfile not found (requested='$ProfileName')." }
`$mgr = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile(`$p)
if ('$Action' -eq 'Stop') {
    if (`$mgr.TetheringOperationalState -eq 'On') {
        `$r = Await (`$mgr.StopTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
        Write-Output "StopTethering(`$(`$p.ProfileName)): Status=`$(`$r.Status) $($r.AdditionalErrorMessage)"
    } else {
        Write-Output "Hotspot already Off"
    }
} else {
    `$r = Await (`$mgr.StartTetheringAsync()) ([Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult])
    `$ssid = `$mgr.GetCurrentAccessPointConfiguration().Ssid
    Write-Output "StartTethering(`$(`$p.ProfileName)): Status=`$(`$r.Status) State=`$(`$mgr.TetheringOperationalState) SSID=`$ssid $($r.AdditionalErrorMessage)"
    if (`$r.Status -ne 'Success') { exit 2 }
}
"@ | Set-Content -Path $tmp -Encoding UTF8
    try {
        & C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp
    } finally {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

function Clear-OrphanedWmiIcs {
    # Clear any legacy COM/WMI IsIcsPublic/Private entries cleanly via ManagementObject.Put(),
    # and ensure HNet_IcsSettings has DhcpEnabled=True & DnsEnabled=True so Windows ICS DHCP
    # reliably hands out Option 6 (192.168.137.1) to hotspot phones (which Pulse answers directly!).
    $tmp = Join-Path $env:TEMP "pulse_clear_wmi_ics.ps1"
    @'
$scope = New-Object System.Management.ManagementScope('\\.\root\Microsoft\HomeNet')
$scope.Connect()
$query = New-Object System.Management.ObjectQuery('SELECT * FROM HNet_ConnectionProperties WHERE IsIcsPublic = TRUE OR IsIcsPrivate = TRUE')
$results = (New-Object System.Management.ManagementObjectSearcher($scope, $query)).Get()
foreach ($mo in $results) {
    $mo['IsIcsPublic'] = $false
    $mo['IsIcsPrivate'] = $false
    $mo.Put() | Out-Null
    Write-Output "Cleared orphaned WMI ICS property: $($mo.Path.Path)"
}
$q2 = New-Object System.Management.ObjectQuery('SELECT * FROM HNet_IcsSettings')
foreach ($s in (New-Object System.Management.ManagementObjectSearcher($scope, $q2)).Get()) {
    if (-not $s['DhcpEnabled'] -or -not $s['DnsEnabled']) {
        $s['DhcpEnabled'] = $true
        $s['DnsEnabled'] = $true
        $s.Put() | Out-Null
        Write-Output "Enabled HNet_IcsSettings DhcpEnabled=True, DnsEnabled=True"
    }
}
'@ | Set-Content -Path $tmp -Encoding UTF8
    try {
        & C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmp
    } finally {
        Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    }
}

function Bind-HotspotToTun {
    param([string]$PublicAdapterName)

    $na = Get-NetAdapter -Name $PublicAdapterName -ErrorAction Stop
    $tunGuid = [guid]$na.InterfaceGuid

    # 1. Stop any active hotspot session & clear orphaned legacy WMI ICS flags
    Invoke-WinRtTethering -Action Stop | ForEach-Object { Write-Host $_ }
    Start-Sleep -Seconds 1
    Clear-OrphanedWmiIcs | ForEach-Object { if ($_) { Write-Host $_ -ForegroundColor Yellow } }

    # 2. Backup original PreferredPublicInterface once, then pin it to utun#'s deterministic GUID
    $curBytes = (Get-ItemProperty -Path $IcssvcReg -Name "PreferredPublicInterface" -ErrorAction SilentlyContinue).PreferredPublicInterface
    $hasBackup = (Get-ItemProperty -Path $IcssvcReg -Name "PulseOriginalPublicInterface" -ErrorAction SilentlyContinue).PulseOriginalPublicInterface
    if ($curBytes -and -not $hasBackup) {
        $curGuid = [guid]::new([byte[]]$curBytes[0..15])
        if ($curGuid -ne $tunGuid) {
            Set-ItemProperty -Path $IcssvcReg -Name "PulseOriginalPublicInterface" -Value $curBytes -Type Binary
        }
    }
    Set-ItemProperty -Path $IcssvcReg -Name "PreferredPublicInterface" -Value ($tunGuid.ToByteArray()) -Type Binary
    Restart-Service icssvc -Force
    Start-Sleep -Seconds 1

    # 3. Start Mobile Hotspot directly on utun#'s WinRT ConnectionProfile
    Write-Host "Starting Windows Mobile Hotspot bound to '$PublicAdapterName' ($($tunGuid.ToString()))..."
    Invoke-WinRtTethering -Action Start -ProfileName $PublicAdapterName | ForEach-Object { Write-Host $_ -ForegroundColor Green }
    Start-Sleep -Seconds 2

    $hs = Get-NetAdapter | Where-Object { $_.InterfaceDescription -like "Microsoft Wi-Fi Direct Virtual Adapter*" -and $_.Status -eq "Up" } | Select-Object -First 1
    if ($hs) {
        $hsIp = (Get-NetIPAddress -InterfaceIndex $hs.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
        Write-Host "Hotspot ready: '$($hs.Name)' IP=$hsIp -> Public='$PublicAdapterName'" -ForegroundColor Green
    }
}

function Restore-OriginalHotspotPublic {
    Invoke-WinRtTethering -Action Stop | ForEach-Object { Write-Host $_ }
    Start-Sleep -Seconds 1
    $bak = (Get-ItemProperty -Path $IcssvcReg -Name "PulseOriginalPublicInterface" -ErrorAction SilentlyContinue).PulseOriginalPublicInterface
    if ($bak) {
        Set-ItemProperty -Path $IcssvcReg -Name "PreferredPublicInterface" -Value $bak -Type Binary
        Remove-ItemProperty -Path $IcssvcReg -Name "PulseOriginalPublicInterface" -ErrorAction SilentlyContinue
        Restart-Service icssvc -Force -ErrorAction SilentlyContinue
        Write-Host "Restored original icssvc PreferredPublicInterface." -ForegroundColor Yellow
    }
}

if ($RestoreDefault) {
    Restore-OriginalHotspotPublic
    exit 0
}

if ($BindIcsOnly) {
    Bind-HotspotToTun -PublicAdapterName $TunName
    exit 0
}

if ($StopMihomo) {
    $mihomo = Get-Process -Name "mihomo*" -ErrorAction SilentlyContinue
    if ($mihomo) {
        Write-Host "Stopping existing mihomo process(es): $($mihomo.Id -join ', ')..."
        $mihomo | Stop-Process -Force
        Start-Sleep -Seconds 1
    }
}

$resolvedExe = (Resolve-Path $PulseExe).Path
$resolvedCfg = (Resolve-Path $Config).Path
Write-Host "Starting Pulse TUN: $resolvedExe run -c $resolvedCfg"
$proc = Start-Process -FilePath $resolvedExe -ArgumentList @("run", "-c", $resolvedCfg) -PassThru -NoNewWindow

try {
    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        if ($proc.HasExited) {
            throw "Pulse exited prematurely with code $($proc.ExitCode)"
        }
        $na = Get-NetAdapter -Name $TunName -ErrorAction SilentlyContinue
        if ($na -and $na.Status -eq "Up") {
            $ready = $true
            break
        }
    }
    if ($ready) {
        Bind-HotspotToTun -PublicAdapterName $TunName
    } else {
        Write-Warning "Timed out waiting for '$TunName' to come up."
    }
    Write-Host "Pulse TUN + Mobile Hotspot is running (PID=$($proc.Id)). Press Ctrl+C to stop and restore." -ForegroundColor Cyan
    $proc.WaitForExit()
} finally {
    Restore-OriginalHotspotPublic
    if (-not $proc.HasExited) {
        Write-Host "Stopping Pulse (PID=$($proc.Id))..."
        Stop-Process -Id $proc.Id -ErrorAction SilentlyContinue
    }
}
