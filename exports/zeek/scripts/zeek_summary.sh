#!/bin/bash
# Runs as root inside WSL1 on PC1_V after run_zeek.sh. Prints the Zeek findings with zeek-cut (Zeek's own tool) for the screenshots.
# Usage: bash zeek_summary.sh <capture-name> <section>   section = conn | dns | http | files | notice
set -u
mkdir -p /mnt/nta; mountpoint -q /mnt/nta || mount -t drvfs Z: /mnt/nta
L=/root/zeek_runs/$1
CUT=/opt/zeek/bin/zeek-cut
cd "$L" || exit 1
case "$2" in
  overview)
    echo "# Zeek on PC1_V (WSL1 Ubuntu 24.04): version, run command, packets read, capture loss"
    /opt/zeek/bin/zeek --version; uname -sr; grep -o 'Microsoft' /proc/version | head -1
    echo "command: zeek -C -r /mnt/nta/pcap/$1.pcapng local 'Site::local_nets += { 192.168.1.0/24 }'"
    echo "packets processed: $($CUT pkts_proc < stats.log | awk '{s+=$1} END {print s}')"
    echo "capture loss (zeek):"; $CUT ts_delta gaps acks percent_lost < capture_loss.log
    echo "logs:"; wc -l *.log | grep -v loaded_scripts
    ;;
  conn)
    echo "# $1 - conn.log: top 8 peers by bytes (orig+resp)   [zeek-cut id.orig_h id.resp_h id.resp_p proto service orig_bytes resp_bytes]"
    $CUT id.orig_h id.resp_h id.resp_p proto service orig_bytes resp_bytes < conn.log | awk '{k=$1" -> "$2":"$3" "$4" "$5; o[k]+=($6=="-"?0:$6); r[k]+=($7=="-"?0:$7); n[k]++} END {for (k in o) printf "%-58s conns=%-6d orig_MB=%9.2f resp_MB=%9.2f\n", k, n[k], o[k]/1e6, r[k]/1e6}' | sort -t= -k3 -nr | head -8
    echo; echo "# connections to 192.168.1.87 by port and conn_state"
    $CUT id.resp_h id.resp_p conn_state < conn.log | awk '$1=="192.168.1.87"{c[$2" "$3]++} END{for(k in c) print "192.168.1.87:"k, c[k]}' | sort | grep . || echo "none: 0 connections to 192.168.1.87"
    ;;
  mailhog)
    echo "# $1 - conn.log: every connection to MailHog 192.168.1.87:8025   [zeek-cut -d ts id.orig_p conn_state history service orig_bytes resp_bytes]"
    echo "# history: S = SYN seen. No S = the connection was already open when the capture started (state OTH)"
    $CUT -d ts id.resp_h id.resp_p id.orig_p conn_state history service orig_bytes resp_bytes < conn.log | awk '$2=="192.168.1.87" && $3=="8025"' | sort
    echo "first connection in this capture (conn.log, earliest ts): $($CUT ts < conn.log | sort -n | head -1 | xargs -I{} date -d @{} '+%Y-%m-%d %H:%M:%S %Z')"
    ;;
  dns)
    echo "# $1 - dns.log: queries, rcode, top names   [zeek-cut query rcode_name]"
    echo "queries: $(grep -vc '^#' dns.log)"
    $CUT rcode_name < dns.log | sort | uniq -c | sort -nr
    $CUT query < dns.log | sort | uniq -c | sort -nr | head -10
    echo "longest name: $($CUT query < dns.log | awk '{print length($0)}' | sort -n | tail -1) chars"
    ;;
  http)
    echo "# $1 - http.log: requests to 192.168.1.87   [zeek-cut ts id.resp_p method host uri status_code resp_mime_types]"
    $CUT -d ts id.resp_h id.resp_p method uri status_code resp_mime_types < http.log | awk '$2=="192.168.1.87"' | cut -c1-150 | head -12
    echo "methods (all): $($CUT method < http.log | sort | uniq -c | tr '\n' ' ')"
    ;;
  files)
    echo "# $1 - files.log: executables seen on the wire   [zeek-cut ts source mime_type filename total_bytes seen_bytes]"
    $CUT -d ts source mime_type filename total_bytes seen_bytes < files.log | grep -iE 'dosexec|msdownload|\.exe' | head -10
    echo; echo "# weird.log top names"; [ -f weird.log ] && $CUT name < weird.log | sort | uniq -c | sort -nr | head -6
    echo; echo "# notice.log"; [ -f notice.log ] && $CUT note msg < notice.log | sort | uniq -c | head -6 || echo "no notice.log"
    ;;
  ssl)
    echo "# $1 - ssl.log: TLS server names   [zeek-cut server_name]"
    $CUT server_name < ssl.log | sort | uniq -c | sort -nr | head -10
    echo "TLS to 192.168.1.87: $($CUT id.resp_h < ssl.log | grep -c '^192.168.1.87$')"
    ;;
esac
