# Offline Suricata replay of the attack PCAP and a clean baseline PCAP (read-only for evidence; no malware runs).
$o='Z:\logs\srv_replay.txt'; "== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $o -Encoding utf8
$exe='C:\Program Files\Suricata\suricata.exe'; $cfg='C:\Program Files\Suricata\suricata.yaml'
foreach($r in @(@{n='attack_20261203';p='Z:\pcap\PC1_V_attack_2026-12-03.pcapng'},@{n='baseline_W1';p='Z:\pcap\baseline_W1.pcapng'})){
  $d="C:\NTA\suricata-offline\$($r.n)"; New-Item -ItemType Directory -Force $d | Out-Null
  "-- $($r.n) start $(Get-Date -Format HH:mm:ss)" | Out-File $o -Append -Encoding utf8
  & $exe -c $cfg -r $r.p -l $d -k none --set outputs.1.eve-log.enabled=yes 2>&1 | Out-File $o -Append -Encoding utf8
  "-- $($r.n) end $(Get-Date -Format HH:mm:ss)" | Out-File $o -Append -Encoding utf8
  Get-ChildItem $d | Select Name,Length | Out-String | Out-File $o -Append -Encoding utf8
  Copy-Item "$d\fast.log" "Z:\results\suricata_$($r.n)_fast.log" -EA 0
  Copy-Item "$d\eve.json" "Z:\results\suricata_$($r.n)_eve.json" -EA 0
}
"DONE" | Out-File $o -Append -Encoding utf8
