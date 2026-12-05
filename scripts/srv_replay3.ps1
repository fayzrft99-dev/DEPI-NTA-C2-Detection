$o='Z:\logs\srv_replay3.txt'; "== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $o -Encoding utf8
$exe='C:\Program Files\Suricata\suricata.exe'; $y='C:\Program Files\Suricata\suricata.yaml'
foreach($n in 'PC1_V_attack_2026-12-03','clean_attackday_no_attacker'){
  $d="C:\NTA\tuning_test\$n"; New-Item -ItemType Directory -Force $d | Out-Null
  & $exe -c $y -r "Z:\pcap\$n.pcapng" -l $d -k none --set stream.midstream=true --set stream.reassembly.depth=16mb --set app-layer.protocols.http.libhtp.default-config.response-body-limit=16mb 2>&1 | Out-File $o -Append -Encoding utf8
  "-- $n fast.log:" | Out-File $o -Append -Encoding utf8; Get-Content "$d\fast.log" | Out-File $o -Append -Encoding utf8
  Copy-Item "$d\fast.log" "Z:\results\suricata_tuned_$($n)_fast.log"; Copy-Item "$d\eve.json" "Z:\results\suricata_tuned_$($n)_eve.json"
}
"DONE" | Out-File $o -Append -Encoding utf8
