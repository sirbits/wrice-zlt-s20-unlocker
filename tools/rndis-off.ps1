<#
  rndis-off.ps1 - stop the ZLT S20's USB RNDIS interface from killing Wi-Fi.

  When the device is plugged in over USB it exposes an RNDIS network adapter
  that Windows makes the DEFAULT route, so the PC loses Wi-Fi internet. This
  script disables any RNDIS adapter and pins Wi-Fi to the best metric so it
  always wins. Because a fresh RNDIS adapter appears on every reconnect, the
  -Install mode registers a scheduled task that re-applies this automatically
  at logon and whenever any network connects.

  Usage (run in an ELEVATED PowerShell - right-click > Run as administrator):
     powershell -ExecutionPolicy Bypass -File tools\rndis-off.ps1 -Install   # make it automatic (recommended)
     powershell -ExecutionPolicy Bypass -File tools\rndis-off.ps1            # apply once now
     powershell -ExecutionPolicy Bypass -File tools\rndis-off.ps1 -Uninstall # remove the task, re-enable RNDIS

  Note: this disables the RNDIS *network* path only. This app reaches a device
  over IP, so with RNDIS off the app cannot manage the USB device; use it for
  the Wi-Fi/LAN device (192.168.1.1). Re-enable RNDIS (-Uninstall) if you later
  want to reach the USB device at its RNDIS IP (usually 192.168.0.1).
#>
param([switch]$Install, [switch]$Uninstall)

$TaskName = 'ZLT-RNDIS-Off'
$RndisMatch = 'RNDIS|Remote NDIS|Internet Sharing|NDIS based'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltinRole]::Administrator)
}

function Set-WifiPreferred {
    Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match 'Wireless|Wi-Fi|WiFi|802\.11' } |
        ForEach-Object { Set-NetIPInterface -InterfaceIndex $_.ifIndex -InterfaceMetric 1 -ErrorAction SilentlyContinue }
}

function Disable-Rndis {
    $found = 0
    Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceDescription -match $RndisMatch } |
        ForEach-Object {
            Disable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue
            $found++
            Write-Host ("disabled RNDIS adapter: {0}" -f $_.InterfaceDescription)
        }
    Set-WifiPreferred
    if ($found -eq 0) { Write-Host 'no RNDIS adapter present (Wi-Fi pinned as preferred).' }
}

function Enable-Rndis {
    Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceDescription -match $RndisMatch } |
        ForEach-Object { Enable-NetAdapter -Name $_.Name -Confirm:$false -ErrorAction SilentlyContinue }
}

if ($Uninstall) {
    if (-not (Test-Admin)) { Write-Error 'Run this in an elevated PowerShell.'; exit 1 }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Enable-Rndis
    Write-Host 'Removed the scheduled task and re-enabled RNDIS.'
    exit 0
}

if ($Install) {
    if (-not (Test-Admin)) { Write-Error 'Run this in an elevated PowerShell (Run as administrator).'; exit 1 }
    $self = $MyInvocation.MyCommand.Path
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f $self)
    $atLogon = New-ScheduledTaskTrigger -AtLogOn
    # Also fire whenever any network connects (NetworkProfile Operational, event 10000).
    $cls = Get-CimClass -Namespace root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger
    $onNet = New-CimInstance -CimClass $cls -ClientOnly
    $onNet.Enabled = $true
    $onNet.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational">' +
        '<Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[(EventID=10000)]]</Select></Query></QueryList>'
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $atLogon, $onNet `
        -Principal $principal -Force | Out-Null
    Write-Host ("Installed scheduled task '{0}' (runs at logon and on every network connect)." -f $TaskName)
    Disable-Rndis
    Write-Host 'Applied now. RNDIS will be auto-disabled on every reconnect; Wi-Fi stays your internet.'
    exit 0
}

# No switch: just apply once now.
if (-not (Test-Admin)) { Write-Error 'Run this in an elevated PowerShell (Run as administrator).'; exit 1 }
Disable-Rndis
