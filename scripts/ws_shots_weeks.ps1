# Wireshark screenshots that give the W1-W3 report sections their own visual evidence (added 4 Dec 2026).
# Opens Wireshark read-only on the PCAPs; nothing is executed from the captures.
$S2 = 'C:\Users\Fayez\Desktop\prg DEPI\Project\scripts\ws_shot2.ps1'
$A = 'C:\Users\Fayez\Desktop\prg DEPI\Project\pcap\PC1_V_attack_2026-12-03.pcapng'
$B = 'C:\Users\Fayez\Desktop\New folder\vmshare\pcap\clean_W1_no_attacker.pcapng'
$D = 'C:\Users\Fayez\Desktop\prg DEPI\Project\screenshots\weeks'
New-Item -ItemType Directory -Force $D | Out-Null
# name, pcap, filter, stat, dialog title
$list = @(
  @('W1-02_wireshark_baseline_protocol_hierarchy', $B, '', 'io,phs', '*Protocol Hierarchy*'),
  @('W1-03_wireshark_baseline_conversations_ipv4', $B, '', 'conv,ip', '*Conversations*'),
  @('W1-04_wireshark_baseline_dns_queries', $B, 'dns.flags.response == 0', '', ''),
  @('W1-05_wireshark_baseline_tls_sni', $B, 'tls.handshake.type == 1', '', ''),
  @('W1-06_wireshark_baseline_http_requests', $B, 'http.request', '', ''),
  @('W1-07_wireshark_attack_protocol_hierarchy', $A, '', 'io,phs', '*Protocol Hierarchy*'),
  @('W1-08_wireshark_attack_dest_port_4444', $A, 'tcp.port == 4444 and tcp.flags.syn == 1', '', ''),
  @('W1-09_wireshark_filter_syn_only_attack', $A, 'tcp.flags.syn == 1 and tcp.flags.ack == 0', '', ''),
  @('W1-10_wireshark_filter_syn_only_baseline', $B, 'tcp.flags.syn == 1 and tcp.flags.ack == 0', '', ''),
  @('W2-01_wireshark_exe_download_http_200', $A, 'http.response and http.content_type contains "octet"', '', ''),
  @('W3-01_wireshark_attacker_conversations_tcp', $A, 'ip.addr == 192.168.1.87', 'conv,tcp,ip.addr==192.168.1.87', '*Conversations*'),
  @('W3-02_wireshark_exfil_outbound_4444', $A, 'ip.src == 192.168.1.152 and tcp.dstport == 4444 and tcp.len > 1000', '', ''),
  @('W3-03_wireshark_io_graph_attacker', $A, '', 'io,stat,10,ip.src==192.168.1.152&&ip.dst==192.168.1.87', '*I/O*')
)
foreach ($x in $list) {
  $out = Join-Path $D ($x[0] + '.png')
  if (Test-Path $out) { "skip $($x[0])"; continue }
  $a = @('-ExecutionPolicy', 'Bypass', '-File', $S2, '-Pcap', $x[1], '-Out', $out, '-Wait', '8')
  if ($x[2]) { $a += @('-Filter', $x[2]) }
  if ($x[3]) { $a += @('-Stat', $x[3]) }
  if ($x[4]) { $a += @('-Title', $x[4]) }
  & powershell @a 2>&1 | Select-Object -Last 1
}
Get-Process Wireshark -EA 0 | Stop-Process -Force
'WEEKS BATCH DONE'
