<#
  box2-usb-isolate.ps1 - keep box 1 (Wi-Fi) as the internet path while box 2's
  USB-RNDIS is connected, so the PC never loses internet and both boxes can be
  managed at once.

  Core guarantee: Wi-Fi's interface metric is pinned to 1, so its default route
  always outranks box 2's RNDIS default route regardless of connect timing.
  Additionally, any RNDIS adapter that is up is demoted (high metric + its
  default route dropped) so no traffic is sent to box 2 (which has no internet).

  Every run appends what it did to box2-apply-log.txt next to this script.

  Usage (ELEVATED PowerShell / via run-box2-isolate.cmd):
    ... -File box2-usb-isolate.ps1 -Install    # apply now + auto re-apply at logon and on every network connect
    ... -File box2-usb-isolate.ps1             # apply once now
    ... -File box2-usb-isolate.ps1 -Uninstall  # remove the scheduled task
#>
param([switch]$Install, [switch]$Uninstall)

$ErrorActionPreference = 'SilentlyContinue'
$TaskName   = 'ZLT-Box2-USB-Isolate'
$RndisMatch = 'RNDIS|Remote NDIS|Internet Sharing|NDIS based'
$WifiMatch  = 'Wireless|Wi-Fi|WiFi|802\.11'
$Log        = Join-Path $PSScriptRoot 'box2-apply-log.txt'

function L($t) { ("{0}  {1}" -f (Get-Date -Format 'HH:mm:ss'), $t) | Out-File -FilePath $Log -Append -Encoding utf8 }

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltinRole]::Administrator)
}

function Set-Links {
    $admin = Test-Admin
    L ("----- run (admin=$admin, install=$Install, uninstall=$Uninstall) -----")
    if (-not $admin) { L "NOT ELEVATED - metric/route changes will fail. Re-run via run-box2-isolate.cmd." }

    # 1) Pin Wi-Fi metric = 1 (the guarantee). Stable adapter, survives replugs.
    $wifi = 0
    Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match $WifiMatch } | ForEach-Object {
        Set-NetIPInterface -InterfaceIndex $_.ifIndex -InterfaceMetric 1
        $m = (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric
        L ("Wi-Fi '{0}' (ifIndex {1}) metric set -> now {2}" -f $_.Name, $_.ifIndex, $m)
        $wifi++
    }
    if ($wifi -eq 0) { L "WARNING: no Wi-Fi adapter Up - connect box 1 over Wi-Fi." }

    # 2) Demote any RNDIS adapter and drop its default route.
    $rndis = 0
    Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match $RndisMatch } | ForEach-Object {
        $idx = $_.ifIndex
        Set-NetIPInterface -InterfaceIndex $idx -InterfaceMetric 95
        $routes = Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0'
        $routes | Remove-NetRoute -Confirm:$false
        $ip = (Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 | Select-Object -First 1 -ExpandProperty IPAddress)
        L ("RNDIS '{0}' (ifIndex {1}, ip {2}) demoted to metric 95, {3} default route(s) removed" -f $_.InterfaceDescription, $idx, $ip, ($routes | Measure-Object).Count)
        $rndis++
    }
    if ($rndis -eq 0) { L "note: no RNDIS adapter Up right now (fine - Wi-Fi=1 still protects internet when box 2 is plugged in)." }

    # 3) Log the resulting default route(s).
    Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | ForEach-Object {
        $a = (Get-NetAdapter -InterfaceIndex $_.ifIndex).InterfaceDescription
        L ("default route: via {0} nexthop {1} routemetric {2}" -f $a, $_.NextHop, $_.RouteMetric)
    }
}

if ($Uninstall) {
    if (-not (Test-Admin)) { Write-Error 'Run elevated.'; L 'uninstall attempted without admin'; exit 1 }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    L "scheduled task '$TaskName' unregistered"
    exit 0
}

Set-Links

if ($Install) {
    if (-not (Test-Admin)) { Write-Error 'Run elevated.'; L 'install attempted without admin - task NOT created'; exit 1 }
    try {
        $self = Join-Path $PSScriptRoot 'box2-usb-isolate.ps1'
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
            -Argument ('-NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f $self)
        $atLogon = New-ScheduledTaskTrigger -AtLogOn
        $cls  = Get-CimClass -Namespace root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger -ErrorAction Stop
        $onNet = New-CimInstance -CimClass $cls -ClientOnly
        $onNet.Enabled = $true
        $onNet.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational">' +
            '<Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[(EventID=10000)]]</Select></Query></QueryList>'
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $atLogon, $onNet -Principal $principal -Force -ErrorAction Stop | Out-Null
        $state = (Get-ScheduledTask -TaskName $TaskName).State
        L ("scheduled task '$TaskName' registered OK (state $state)")
    } catch {
        L ("ERROR registering scheduled task: " + $_.Exception.Message)
        # Fallback: schtasks on logon only (no event trigger) so there is still some persistence.
        try {
            schtasks /Create /TN $TaskName /TR ('powershell -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f $self) /SC ONLOGON /RL HIGHEST /RU SYSTEM /F | Out-Null
            L "fallback: registered logon-only task via schtasks"
        } catch { L ("fallback schtasks also failed: " + $_.Exception.Message) }
    }
    exit 0
}
