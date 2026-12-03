$ErrorActionPreference='SilentlyContinue'
$log = Join-Path $PSScriptRoot 'box2-diag.txt'
"===== box2 diag $(Get-Date) =====" | Out-File $log -Encoding utf8
function W($t){ $t | Out-File -FilePath $log -Append -Encoding utf8 }
W "### adapters (Up)"
W ((Get-NetAdapter | Where-Object Status -eq 'Up' | Sort-Object ifIndex | Format-Table ifIndex,Name,InterfaceDescription -Auto | Out-String -Width 320))
W "### IPv4 interfaces by metric"
W ((Get-NetIPInterface -AddressFamily IPv4 | Sort-Object InterfaceMetric | Format-Table ifIndex,InterfaceAlias,InterfaceMetric,Dhcp,ConnectionState -Auto | Out-String -Width 320))
W "### IPv4 addresses"
W ((Get-NetIPAddress -AddressFamily IPv4 | Format-Table ifIndex,InterfaceAlias,IPAddress,PrefixLength -Auto | Out-String -Width 320))
W "### default routes 0.0.0.0/0"
W ((Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Format-Table ifIndex,InterfaceAlias,NextHop,RouteMetric -Auto | Out-String -Width 320))
W "### DNS servers"
W ((Get-DnsClientServerAddress -AddressFamily IPv4 | Format-Table InterfaceAlias,ServerAddresses -Auto | Out-String -Width 320))
W "### scheduled task"
W ((Get-ScheduledTask -TaskName 'ZLT-Box2-USB-Isolate' | Format-List TaskName,State | Out-String))
W "DONE"
