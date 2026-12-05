$o='Z:\logs\srv_apply3.txt'; $ss='C:\Program Files\Splunk\etc\apps\nta_lab\local\savedsearches.conf'
Copy-Item $ss "C:\NTA\savedsearches.conf.before_fp_fix_$(Get-Date -Format HHmmss)"
$t=[IO.File]::ReadAllText($ss)
$a='OR like(r,"%sourceimage: c:_programdata_%"))'; $b='OR (like(r,"%sourceimage: c:_programdata_%") AND NOT like(r,"%sourceimage: c:_programdata_microsoft_windows defender_%")))'
$c='| rex "CommandLine: (?<cmd>[^\r\n]{1,200})" | rex "ParentImage: (?<parent>[^\r\n]+)"'; $d='| rex "CommandLine: (?<cmd>[^\r\n]{1,200})" | where match(lower(cmd),"advfirewall\s+firewall\s+add\s+rule") | rex "ParentImage: (?<parent>[^\r\n]+)"'
"lsass fix found: $($t.Contains($a)); netsh fix found: $($t.Contains($c))" | Out-File $o -Encoding utf8
$t=$t.Replace($a,$b).Replace($c,$d); [IO.File]::WriteAllText($ss,$t,(New-Object Text.UTF8Encoding $false))
"DONE" | Out-File $o -Append -Encoding utf8
