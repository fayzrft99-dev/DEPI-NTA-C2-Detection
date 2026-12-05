$o='Z:\logs\srv_replay5.txt'; "== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $o -Encoding utf8
$exe='C:\Program Files\Suricata\suricata.exe'; $y='C:\Program Files\Suricata\suricata.yaml'
foreach($mode in 'default','tuned'){ foreach($n in 'PC1_V_attack_2026-12-03','clean_attackday_no_attacker','clean_W1_no_attacker'){
  $d="C:\NTA\tuning_test\newrules_$($mode)_$n"; New-Item -ItemType Directory -Force $d | Out-Null
  $a=@('-c',$y,'-r',"Z:\pcap\$n.pcapng",'-l',$d,'-k','none','-s','Z:\rules_test\new_local.rules')
  if($mode -eq 'tuned'){ $a+=@('--set','stream.midstream=true','--set','stream.reassembly.depth=16mb','--set','app-layer.protocols.http.libhtp.default-config.response-body-limit=16mb') }
  & $exe @a 2>&1 | ? { $_ -match '^E:|error|1000009|1000010|1000011' } | Out-File $o -Append -Encoding utf8
  "-- $mode $n alerts:" | Out-File $o -Append -Encoding utf8; Get-Content "$d\fast.log" | Out-File $o -Append -Encoding utf8
  Copy-Item "$d\fast.log" "Z:\results\suricata_newrules_$($mode)_$($n)_fast.log"
}}
"DONE" | Out-File $o -Append -Encoding utf8
