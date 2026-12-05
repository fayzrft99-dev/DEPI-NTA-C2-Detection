$o='Z:\logs\srv_apply2.txt'; $yaml='C:\Program Files\Suricata\suricata.yaml'
Copy-Item $yaml "C:\NTA\suricata.yaml.before_midstream_$(Get-Date -Format HHmmss)"
$y=Get-Content $yaml; if($y[1728] -match '^  #midstream: false'){ $y[1728]='  midstream: true'; $y | Set-Content $yaml -Encoding utf8; "line 1729 -> $($y[1728])" | Out-File $o -Encoding utf8 } else { "line 1729 unexpected: $($y[1728])" | Out-File $o -Encoding utf8 }
$t = & 'C:\Program Files\Suricata\suricata.exe' -T -c $yaml 2>&1 | Out-String
if($t -match 'successfully loaded'){ Restart-Service Suricata; Start-Sleep 5; "test OK; Suricata $((Get-Service Suricata).Status)" | Out-File $o -Append -Encoding utf8 } else { "TEST FAILED: $t" | Out-File $o -Append -Encoding utf8 }
"DONE" | Out-File $o -Append -Encoding utf8
