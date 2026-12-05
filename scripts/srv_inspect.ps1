# Read-only inspection of Server_SPL: Suricata install, rules, Splunk inputs for network index, nta_lab alerts.
$o = 'Z:\logs\srv_inspect.txt'; "== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $((Get-TimeZone).Id)" | Out-File $o -Encoding utf8
function L($t) { $t | Out-File $o -Append -Encoding utf8 }
L "-- Suricata dir"; Get-ChildItem 'C:\Program Files\Suricata' -EA 0 | Select Name, Length, LastWriteTime | Out-String -Width 200 | % { L $_ }
L "-- Suricata service"; Get-Service *suricata* -EA 0 | Select Name, Status, StartType | Out-String | % { L $_ }
Get-CimInstance Win32_Service | Where-Object Name -like '*uricata*' | Select PathName | Out-String -Width 300 | % { L $_ }
L "-- rules dir"; Get-ChildItem 'C:\Program Files\Suricata\rules' -EA 0 | Select Name, Length, LastWriteTime | Out-String -Width 200 | % { L $_ }
L "-- local rules"; Get-ChildItem 'C:\Program Files\Suricata\rules\local*.rules', 'C:\Program Files\Suricata\*.rules' -EA 0 | % { "## $($_.FullName)"; Get-Content $_ } | % { L $_ }
L "-- yaml: rule-files / outputs / HOME_NET / interfaces"; Select-String -Path 'C:\Program Files\Suricata\suricata.yaml' -Pattern 'HOME_NET:|default-rule-path|rule-files|- .*\.rules|eve-log|filename: eve|community-id|^\s*- interface|pcap:|npcap' -EA 0 | % { L ("{0}: {1}" -f $_.LineNumber, $_.Line) }
L "-- Splunk inputs (monitor stanzas)"; Get-ChildItem 'C:\Program Files\Splunk\etc\apps\*\local\inputs.conf', 'C:\Program Files\Splunk\etc\system\local\inputs.conf' -EA 0 | % { "## $($_.FullName)"; Get-Content $_ } | % { L $_ }
L "-- props for suricata"; Get-ChildItem 'C:\Program Files\Splunk\etc\apps\*\local\props.conf' -EA 0 | % { "## $($_.FullName)"; Get-Content $_ } | % { L $_ }
L "-- nta_lab savedsearches (names, cron, disabled, action)"; Select-String -Path 'C:\Program Files\Splunk\etc\apps\nta_lab\local\savedsearches.conf' -Pattern '^\[|^cron_schedule|^disabled|^dispatch\.earliest|^dispatch\.latest|^alert\.suppress|^action\.webhook =|^actions|^enableSched|^counttype|^relation|^quantity' -EA 0 | % { L $_.Line }
L "-- lookups"; Get-ChildItem 'C:\Program Files\Splunk\etc\apps\nta_lab\lookups' -EA 0 | Select Name, Length, LastWriteTime | Out-String | % { L $_ }
L "-- eve.json"; Get-ChildItem 'C:\Program Files\Suricata\log' -EA 0 | Select Name, Length, LastWriteTime | Out-String | % { L $_ }
L "-- free"; Get-PSDrive C, D | Select Name, @{n = 'FreeMB'; e = { [int]($_.Free / 1MB) } } | Out-String | % { L $_ }
L "DONE"
