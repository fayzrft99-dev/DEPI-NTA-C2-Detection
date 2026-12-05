$o='Z:\logs\srv_check.txt'; "== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $o -Encoding utf8
function L($t){ $t | Out-File $o -Append -Encoding utf8 }
$s=Get-Service Suricata; L "Suricata service: $($s.Status)"
$p=Get-CimInstance Win32_Process -Filter "Name='suricata.exe'"; L ("suricata.exe start: " + ($p | % { $_.CreationDate }) )
L "-- suricata.log tail"; Get-Content 'C:\Program Files\Suricata\log\suricata.log' -Tail 15 | % { L $_ }
L "-- local.rules sids"; Select-String -Path 'C:\Program Files\Suricata\rules\local.rules' -Pattern 'sid:(\d+)' | % { L $_.Matches[0].Groups[1].Value }
L "-- yaml"; Select-String -Path 'C:\Program Files\Suricata\suricata.yaml' -Pattern '^\s+midstream:|^\s+depth: 16|response-body-limit: 16' | % { L "$($_.LineNumber): $($_.Line.Trim())" }
$e=Get-Item 'C:\Program Files\Suricata\log\eve.json'; L "eve.json last write: $($e.LastWriteTime) size $($e.Length)"
L "-- webhook target (host:port only)"
Select-String -Path 'C:\Program Files\Splunk\etc\apps\nta_lab\local\savedsearches.conf' -Pattern 'action\.webhook\.param\.url\s*=\s*(https?)://([^/\s]+)' | % { "$($_.Matches[0].Groups[1].Value)://$($_.Matches[0].Groups[2].Value)" } | Sort -Unique | % { L $_ }
"DONE" | Out-File $o -Append -Encoding utf8
