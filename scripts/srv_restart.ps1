$o='Z:\logs\srv_restart.txt'; "before: $(Get-Date -Format HH:mm:ss) pid start $((Get-CimInstance Win32_Process -Filter "Name='suricata.exe'").CreationDate)" | Out-File $o -Encoding utf8
Restart-Service Suricata; Start-Sleep 20
"after: $(Get-Date -Format HH:mm:ss) status $((Get-Service Suricata).Status) pid start $((Get-CimInstance Win32_Process -Filter "Name='suricata.exe'").CreationDate)" | Out-File $o -Append -Encoding utf8
Get-Content 'C:\Program Files\Suricata\log\suricata.log' -Tail 12 | Select-String 'rules successfully loaded|Engine started' | % { $_.Line } | Out-File $o -Append -Encoding utf8
"DONE" | Out-File $o -Append -Encoding utf8
