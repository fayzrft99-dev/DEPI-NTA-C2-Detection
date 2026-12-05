#!/usr/bin/env bash
# Deep Wireshark (tshark) extraction for the 3 Dec 2026 attack capture, mirroring the Week 1 report sections.
# Output: Project/exports/tshark_deep/*.  Read-only on the capture.
set -u
T="/c/Program Files/Wireshark/tshark.exe"; C="/c/Program Files/Wireshark/capinfos.exe"
P="C:/Users/Fayez/Desktop/prg DEPI/Project/pcap/PC1_V_attack_2026-12-03.pcapng"
O="/c/Users/Fayez/Desktop/prg DEPI/Project/exports/tshark_deep"; mkdir -p "$O"
V=192.168.1.152; A=192.168.1.87
"$C" -A "$P" > "$O/E01_capinfos.txt" 2>&1
"$T" -r "$P" -q -z io,phs > "$O/E02_protocol_hierarchy.txt" 2>/dev/null
"$T" -r "$P" -q -z conv,ip > "$O/E03_conv_ip.txt" 2>/dev/null
"$T" -r "$P" -q -z conv,tcp > "$O/E04_conv_tcp.txt" 2>/dev/null
"$T" -r "$P" -q -z endpoints,ip > "$O/E03b_endpoints_ip.txt" 2>/dev/null
# HTTP to the adversary host (all requests with frame/time/stream)
"$T" -r "$P" -Y "http.request and ip.dst==$A" -T fields -E header=y -E separator=$'\t' -e frame.number -e frame.time -e tcp.stream -e tcp.srcport -e tcp.dstport -e http.request.method -e http.request.uri -e http.user_agent > "$O/E06_http_to_attacker.tsv" 2>/dev/null
"$T" -r "$P" -Y "http.response and ip.src==$A" -T fields -E header=y -E separator=$'\t' -e frame.number -e frame.time -e tcp.stream -e http.response.code -e http.content_type -e http.content_length -e http.response_for.uri -e http.content_disposition > "$O/E06b_http_responses_from_attacker.tsv" 2>/dev/null
"$T" -r "$P" -Y "http.request" -T fields -E header=y -E separator=$'\t' -e frame.number -e frame.time -e ip.dst -e http.host -e http.request.method -e http.request.uri > "$O/E08_http_requests_all.tsv" 2>/dev/null
# MailHog JSON bodies (message list / message) for header recovery
"$T" -r "$P" -Y "tcp.srcport==8025 and http.response" -T fields -e frame.number -e tcp.stream -e http.response_for.uri -e http.file_data > "$O/E05_mailhog_bodies.tsv" 2>/dev/null
# C2 4444 / 4445 sessions
"$T" -r "$P" -Y "tcp.port==4444 and tcp.flags.syn==1" -T fields -E header=y -E separator=$'\t' -e frame.number -e frame.time -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.flags.ack > "$O/E10_c2_4444_handshakes.tsv" 2>/dev/null
"$T" -r "$P" -Y "tcp.port==4444 and tcp.len>0" -T fields -E header=y -E separator=$'\t' -e frame.number -e frame.time_epoch -e frame.time -e tcp.stream -e ip.src -e tcp.len -e frame.len -e tcp.seq -e tcp.ack > "$O/E13_c2_4444_payload_packets.tsv" 2>/dev/null
"$T" -r "$P" -Y "ip.src==$V and ip.dst==$A and frame.len>1514" -T fields -E header=y -E separator=$'\t' -e frame.number -e frame.time -e tcp.stream -e tcp.dstport -e frame.len -e tcp.seq -e tcp.ack > "$O/E17_oversized_outbound.tsv" 2>/dev/null
"$T" -r "$P" -Y "tcp.port==4445" -T fields -E header=y -E separator=$'\t' -e frame.number -e frame.time -e tcp.stream -e ip.src -e tcp.srcport -e tcp.flags.str -e frame.len > "$O/E21_4445_all.tsv" 2>/dev/null
# negative checks
for f in "smtp" "ssh or rdp" "dns.qry.name contains \"winrar\"" "dns.qry.name.len > 40" "ip.dst==$A and (http.request.method==\"POST\" or http.request.method==\"PUT\" or websocket or icmp)" "dns" "smb or smb2 or ftp or ftp-data" "tls.handshake.type==1 and ip.dst==$A" "tcp.analysis.lost_segment" "tcp.analysis.lost_segment and tcp.port==8025" "tcp.analysis.lost_segment and tcp.port==4444"; do
  n=$("$T" -r "$P" -Y "$f" 2>/dev/null | wc -l); printf '%s\t%s\n' "$f" "$n"
done > "$O/E24_negative_checks.tsv"
"$T" -r "$P" -Y "dns.flags.response==0" -T fields -E separator=$'\t' -e frame.time -e ip.dst -e dns.qry.name > "$O/E24_dns_queries.tsv" 2>/dev/null
"$T" -r "$P" -Y "tls.handshake.type==1" -T fields -E separator=$'\t' -e frame.time -e ip.dst -e tls.handshake.extensions_server_name > "$O/E24_tls_sni.tsv" 2>/dev/null
"$T" -r "$P" -q -z expert > "$O/E01b_expert.txt" 2>/dev/null
echo done
