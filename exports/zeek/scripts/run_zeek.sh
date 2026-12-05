#!/bin/bash
# Runs as root inside WSL1 on PC1_V. Zeek reads each lab PCAP offline (read-only) and writes one log folder per capture.
# Input and output are on the VirtualBox share \\VBOXSVR\nta mounted at /mnt/nta. Nothing is extracted or executed from the traffic.
set -u
ZEEK=/opt/zeek/bin/zeek
IN=/mnt/nta/pcap
OUT=/mnt/nta/zeek/logs
$ZEEK --version
for p in PC1_V_attack_2026-12-03 clean_attackday_no_attacker clean_W1_no_attacker; do
  d=/root/zeek_runs/$p
  rm -rf "$d"; mkdir -p "$d"; cd "$d" || exit 1
  echo "== $p  start $(date -u +%H:%M:%S)"
  if [ -f /opt/zeek/share/zeek/site/local.zeek ]; then pol=local; else pol=; fi
  $ZEEK -C -r "$IN/$p.pcapng" $pol 'Site::local_nets += { 192.168.1.0/24 }' 2> zeek_stderr.txt
  echo "rc=$?  end $(date -u +%H:%M:%S)"
  wc -l *.log | tail -n +1
  mkdir -p "$OUT/$p" && cp -f ./*.log zeek_stderr.txt "$OUT/$p/"
done
echo RUN_OK
