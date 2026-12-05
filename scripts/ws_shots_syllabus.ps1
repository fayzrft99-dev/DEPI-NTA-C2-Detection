# Wireshark GUI screenshots for every W1-W3 syllabus item (4 Dec 2026). Read-only on the PCAPs.
# Dialogs are opened through Wireshark's own Statistics menu (Alt+S + mnemonic); filters through the display-filter bar.
$S2 = 'C:\Users\Fayez\Desktop\prg DEPI\Project\scripts\ws_shot2.ps1'; $SD = 'C:\Users\Fayez\Desktop\prg DEPI\Project\scripts\ws_dialog.ps1'
$A = 'C:\Users\Fayez\Desktop\prg DEPI\Project\pcap\PC1_V_attack_2026-12-03.pcapng'
$B = 'C:\Users\Fayez\Desktop\New folder\vmshare\pcap\clean_W1_no_attacker.pcapng'
$D = 'C:\Users\Fayez\Desktop\prg DEPI\Project\screenshots\weeks'
$dialogs = @(
  @('W1-01_wireshark_baseline_capture_file_properties', $B, @('^%+c'), '*Capture File Properties*', @()),
  @('W1-03_wireshark_baseline_conversations', $B, @('%sc'), '*Conversations*', @('SLEEP6')),
  @('W1-07_wireshark_baseline_endpoints', $B, @('%se'), '*Endpoints*', @('SLEEP6'))
)
foreach ($x in $dialogs) {
  $out = Join-Path $D ($x[0] + '.png'); if (Test-Path $out) { "skip $($x[0])"; continue }
  $a = @('-ExecutionPolicy', 'Bypass', '-File', $SD, '-Pcap', $x[1], '-Out', $out, '-Title', $x[3], '-Settle', '8', '-Keys') + $x[2]
  if ($x[4].Count) { $a += @('-DialogKeys') + $x[4] }
  & powershell @a 2>&1 | Select-Object -Last 1
}
$filters = @(
  @('W1-16_wireshark_baseline_smb_ssh_rdp_smtp_ftp', $B, 'smb or smb2 or ssh or rdp or smtp or ftp or ftp-data'),
  @('W1-17_wireshark_attack_smb_ssh_rdp_smtp_ftp', $A, 'smb or smb2 or ssh or rdp or smtp or ftp or ftp-data'),
  @('W1-18_wireshark_attack_tcp_three_way_handshake', $A, 'tcp.stream eq 24 and frame.number <= 71178'),
  @('W1-19_wireshark_baseline_file_transfer_http', $B, 'http.content_type contains "octet-stream"'),
  @('W2-05_wireshark_attack_tls_clienthello_sni', $A, 'tls.handshake.type == 1'),
  @('W2-06_wireshark_attack_dns_nxdomain', $A, 'dns.flags.rcode == 3'),
  @('W2-07_wireshark_attack_dns_tunnel_check', $A, 'dns.qry.type == 16 or dns.qry.type == 10 or dns.qry.name.len > 40'),
  @('W3-07_wireshark_attack_nmap_fingerprint_check', $A, '(tcp.flags.syn == 1 and tcp.window_size_value == 1024) or tcp.flags == 0x000 or tcp.flags == 0x029 or icmp.type == 8 or icmp.type == 13'),
  @('W3-08_wireshark_baseline_nmap_fingerprint_check', $B, '(tcp.flags.syn == 1 and tcp.window_size_value == 1024) or tcp.flags == 0x000 or tcp.flags == 0x029 or icmp.type == 8 or icmp.type == 13'),
  @('W3-09_wireshark_attack_web_shell_check', $A, 'http.request.method == "POST" or http.request.uri contains ".php" or http.request.uri contains ".asp" or http.request.uri contains ".jsp" or http.request.uri contains "cmd="')
)
foreach ($x in $filters) {
  $out = Join-Path $D ($x[0] + '.png'); if (Test-Path $out) { "skip $($x[0])"; continue }
  & powershell -ExecutionPolicy Bypass -File $S2 -Pcap $x[1] -Out $out -Filter $x[2] -Wait 8 2>&1 | Select-Object -Last 1
}
Get-Process Wireshark -EA 0 | Stop-Process -Force
'SYLLABUS GUI BATCH DONE'
