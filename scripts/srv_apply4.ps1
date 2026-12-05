$o='Z:\logs\srv_apply4.txt'; $ss='C:\Program Files\Splunk\etc\apps\nta_lab\local\savedsearches.conf'
Copy-Item $ss "C:\NTA\savedsearches.conf.before_5013_fix_$(Get-Date -Format HHmmss)"
$t=[IO.File]::ReadAllText($ss)
$a='(EventCode IN (1116,1117,5001,5004,1013,5013) OR (EventCode=5007 "Disable"))'
$b='(EventCode IN (1116,1117,5001,5004,1013,5013) OR (EventCode=5007 "Disable")) NOT (EventCode=5013 "-> 0")'
"found: $($t.Contains($a)); already: $($t.Contains($b))" | Out-File $o -Encoding utf8
if(-not $t.Contains($b)){ $t=$t.Replace($a,$b); [IO.File]::WriteAllText($ss,$t,(New-Object Text.UTF8Encoding $false)) }
"DONE" | Out-File $o -Append -Encoding utf8
