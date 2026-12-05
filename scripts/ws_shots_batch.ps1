# Takes every Wireshark screenshot used as evidence in the deep Wireshark report (3 Dec 2026 capture).
$S2 = 'C:\Users\Fayez\Desktop\prg DEPI\Project\scripts\ws_shot2.ps1'; $SD = 'C:\Users\Fayez\Desktop\prg DEPI\Project\scripts\ws_dialog.ps1'
$P = 'C:\Users\Fayez\Desktop\prg DEPI\Project\pcap\PC1_V_attack_2026-12-03.pcapng'; $D = 'C:\Users\Fayez\Desktop\prg DEPI\Project\screenshots'
$list = @(
  @('W-E05_wireshark_gophish_email_frames', 'frame contains "gophish" or frame contains "Content-Disposition: attachment"', 25146),
  @('W-E07_wireshark_attachment_download_response', 'tcp.stream eq 6 and frame.number >= 50967 and frame.number <= 50975', 50969),
  @('W-E08_wireshark_all_http_requests', 'http.request', 50967),
  @('W-E09_wireshark_lure_link_host_never_contacted', 'ip.addr == 192.168.56.104 or tcp.port == 8080 or http.request.uri contains "track"', 0),
  @('W-E10_wireshark_c2_stream24_stage_MZARUH', 'tcp.stream eq 24', 71724),
  @('W-E10b_wireshark_c2_stage_length_prefix', 'tcp.stream eq 24 and tcp.len > 0', 71723),
  @('W-E12_wireshark_c2_victim_first_tlv_xor_header', 'tcp.stream eq 24 and ip.src == 192.168.1.152 and tcp.len > 0', 72109),
  @('W-E12b_wireshark_c2_stream25_second_session', 'tcp.stream eq 25 and tcp.len > 0', 71921),
  @('W-E13_wireshark_exfil_outbound_payload_stream24', 'tcp.stream eq 24 and ip.src == 192.168.1.152 and tcp.len > 0', 222354),
  @('W-E17_wireshark_oversized_outbound_frames', 'ip.src == 192.168.1.152 and ip.dst == 192.168.1.87 and frame.len > 1514', 72410),
  @('W-E19_wireshark_other_protocols_to_attacker', 'ip.dst == 192.168.1.87 and (http.request.method == "POST" or http.request.method == "PUT" or websocket or icmp)', 0),
  @('W-E20_wireshark_long_dns_names', 'dns.qry.name.len > 40', 0),
  @('W-E21_wireshark_4445_syn_rst', 'tcp.port == 4445', 0),
  @('W-E21b_wireshark_4445_syn_only_count', 'tcp.port == 4445 and tcp.flags.syn == 1 and tcp.flags.ack == 0', 0),
  @('W-E23_wireshark_attacker_first_seconds', 'ip.addr == 192.168.1.87', 0),
  @('W-E24_wireshark_dns_all', 'dns', 0),
  @('W-E25_wireshark_dns_winrar', 'dns.qry.name contains "winrar"', 0),
  @('W-E26_wireshark_smtp', 'smtp', 0),
  @('W-E27_wireshark_ssh_rdp', 'ssh or rdp', 0),
  @('W-E28_wireshark_lost_segments_on_c2', 'tcp.analysis.lost_segment and tcp.port == 4444', 0),
  @('W-E29_wireshark_lost_segments_on_mailhog', 'tcp.analysis.lost_segment and tcp.port == 8025', 0)
)
foreach ($x in $list) {
  $out = Join-Path $D ($x[0] + '.png')
  if (Test-Path $out) { "skip $($x[0])"; continue }
  $args_ = @('-ExecutionPolicy', 'Bypass', '-File', $S2, '-Pcap', $P, '-Out', $out, '-Filter', $x[1], '-Wait', '6')
  if ($x[2]) { $args_ += @('-Goto', [string]$x[2]) }
  & powershell @args_ 2>&1 | Select-Object -Last 1
}
# dialogs (keyboard shortcuts, only while Wireshark is in front)
$dl = @(
  @('W-E11_wireshark_follow_tcp_stream25_ascii', '', 71921, @('^%+t'), '*Follow TCP Stream*'),
  @('W-E14_wireshark_capture_properties_exfil_filter', 'tcp.stream eq 24 and ip.src == 192.168.1.152 and tcp.len > 0', 0, @('^%+c'), '*Capture File Properties*'),
  @('W-E05b_wireshark_follow_stream6_mailhog', '', 25146, @('^%+t'), '*Follow TCP Stream*')
)
foreach ($x in $dl) {
  $out = Join-Path $D ($x[0] + '.png')
  if (Test-Path $out) { "skip $($x[0])"; continue }
  $args_ = @('-ExecutionPolicy', 'Bypass', '-File', $SD, '-Pcap', $P, '-Out', $out, '-Title', $x[4], '-Settle', '20', '-Keys') + $x[3]
  if ($x[1]) { $args_ += @('-Filter', $x[1]) }
  if ($x[2]) { $args_ += @('-Goto', [string]$x[2]) }
  & powershell @args_ 2>&1 | Select-Object -Last 1
}
Get-Process Wireshark -EA 0 | Stop-Process -Force
'BATCH DONE'
