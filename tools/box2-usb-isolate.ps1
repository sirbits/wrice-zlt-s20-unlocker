<#
  box2-usb-isolate.ps1 - work box 1 (Wi-Fi) and box 2 (USB-RNDIS) at the same
  time without losing internet.

  Plugged in over USB, box 2 exposes an RNDIS network adapter and its DHCP
  hands the PC a default gateway. Windows then routes ALL internet traffic to
  box 2 - which has no internet - so the whole PC goes offline. rndis-off.ps1
  fixes that by DISABLING RNDIS, but then you cannot manage box 2 either.

  This script keeps the RNDIS adapter UP (so box 2 stays reachable on its own
  subnet, e.g. 192.168.0.1) but demotes it: Wi-Fi (box 1) is pinned as the
  preferred default route, and the RNDIS adapter's default route is removed so
  internet is never channelled to box 2. Both boxes are reachable at once; the
  app already binds each box to its own link.

  Usage (ELEVATED PowerShell - right-click > Run as administrator):
    powershell -ExecutionPolicy Bypass -File tools\box2-usb-isolate.ps1 -Install    # automatic: re-applies at logon and on every network/USB reconnect (recommended)
    powershell -ExecutionPolicy Bypass -File tools\box2-usb-isolate.ps1             # apply once now
    powershell -ExecutionPolicy Bypass -File tools\box2-usb-isolate.ps1 -Uninstall  # remove the scheduled task (leaves current metrics)

  Note: DHCP re-adds box 2's default route on every reconnect, so -Install is
  what keeps this reliable. If name resolution ever flakes while box 2 is in,
  it is because box 2 handed out a dead DNS server; the high metric makes
  Windows prefer Wi-Fi DNS, but you can also clear the RNDIS adapter's DNS.
#>
param([switch]$Install, [switch]$Uninstall)

$TaskName   = 'ZLT-Box2-USB-Isolate'
$RndisMatch = 'RNDIS|Remote NDIS|Internet Sharing|NDIS based'
$WifiMatch  = 'Wireless|Wi-Fi|WiFi|802\.11'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltinRole]::Administrator)
}

function Set-Links {
    # 1) Wi-Fi (box 1) preferred for the default route -> internet.
    $wifi = 0
    Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match $WifiMatch } |
        ForEach-Object {
            Set-NetIPInterface -InterfaceIndex $_.ifIndex -InterfaceMetric 1 -ErrorAction SilentlyContinue
            $wifi++
        }
    if ($wifi -eq 0) { Write-Host 'warning: no Wi-Fi adapter is Up - connect box 1 over Wi-Fi first.' }

    # 2) Box 2 RNDIS kept UP, but demoted and stripped of its default route so
    #    the PC never sends internet to it.
    $found = 0
    Get-NetAdapter -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -match $RndisMatch } |
        ForEach-Object {
            $idx = $_.ifIndex
            Set-NetIPInterface -InterfaceIndex $idx -InterfaceMetric 95 -ErrorAction SilentlyContinue
            Get-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
                Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
            $found++
            $ip = (Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                   Select-Object -First 1 -ExpandProperty IPAddress)
            Write-Host ("box 2 RNDIS kept up + demoted (metric 95, no default route): {0}  [PC side {1}]" -f $_.InterfaceDescription, $ip)
        }
    if ($found -eq 0) { Write-Host 'no RNDIS adapter present yet - plug box 2 in over USB; the scheduled task will handle it on connect.' }

    # 3) Show who owns the default route now (should be the Wi-Fi gateway).
    $def = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
           Sort-Object RouteMetric, @{e={ (Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4).InterfaceMetric }} |
           Select-Object -First 1
    if ($def) {
        $da = (Get-NetAdapter -InterfaceIndex $def.ifIndex -ErrorAction SilentlyContinue).InterfaceDescription
        Write-Host ("internet default route -> {0} via {1}" -f $da, $def.NextHop)
    }
}

if ($Uninstall) {
    if (-not (Test-Admin)) { Write-Error 'Run this in an ELEVATED PowerShell (Run as administrator).'; exit 1 }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host ("Removed scheduled task '{0}'. Current metrics/routes are left as they are; reconnect box 2 to restore its DHCP default route if you want it back." -f $TaskName)
    exit 0
}

if ($Install) {
    if (-not (Test-Admin)) { Write-Error 'Run this in an ELEVATED PowerShell (Run as administrator).'; exit 1 }
    Set-Links
    $self = $MyInvocation.MyCommand.Path
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}"' -f $self)
    $atLogon = New-ScheduledTaskTrigger -AtLogOn
    # Re-apply whenever any network connects (NetworkProfile Operational, event 10000) -
    # this is what catches box 2 being re-plugged and re-stamps the metric/route.
    $cls  = Get-CimClass -Namespace root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger
    $onNet = New-CimInstance -CimClass $cls -ClientOnly
    $onNet.Enabled = $true
    $onNet.Subscription = '<QueryList><Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational">' +
        '<Select Path="Microsoft-Windows-NetworkProfile/Operational">*[System[(EventID=10000)]]</Select></Query></QueryList>'
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $atLogon, $onNet `
        -Principal $principal -Force | Out-Null
    Write-Host ("Installed scheduled task '{0}' (re-applies at logon and on every network connect)." -f $TaskName)
    exit 0
}

# default: apply once now (no admin strictly required for metric changes, but
# removing a route and reliable operation want elevation)
Set-Links
