$o='Z:\logs\srv_replay2.txt'; "== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $o -Encoding utf8
$y='C:\Program Files\Suricata\suricata.yaml'
"-- yaml stream/http limits" | Out-File $o -Append -Encoding utf8
Select-String -Path $y -Pattern '^\s*(depth|request-body-limit|response-body-limit|memcap|timestamp|eve-log|types)\b|^stream:|reassembly:' | % { "{0}: {1}" -f $_.LineNumber,$_.Line } | Out-File $o -Append -Encoding utf8
"-- tz: $((Get-TimeZone).Id) $((Get-TimeZone).BaseUtcOffset)" | Out-File $o -Append -Encoding utf8
$exe='C:\Program Files\Suricata\suricata.exe'
foreach($n in 'clean_attackday_no_attacker','clean_W1_no_attacker'){
  $d="C:\NTA\suricata-offline\$n"; New-Item -ItemType Directory -Force $d | Out-Null
  & $exe -c $y -r "Z:\pcap\$n.pcapng" -l $d -k none 2>&1 | Out-File $o -Append -Encoding utf8
  "-- $n fast.log:" | Out-File $o -Append -Encoding utf8; Get-Content "$d\fast.log" | Out-File $o -Append -Encoding utf8
  Copy-Item "$d\fast.log" "Z:\results\suricata_$($n)_fast.log"; Copy-Item "$d\eve.json" "Z:\results\suricata_$($n)_eve.json"
}
"DONE" | Out-File $o -Append -Encoding utf8
