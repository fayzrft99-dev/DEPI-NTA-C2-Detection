"""Build the three NTA reports as HTML (A4, print CSS) from verified project facts.
Usage: python -I build_reports.py <project_dir>  -> reports/html/{final,splunk,wireshark}_report.html
Word COM (scripts/html_to_docx_pdf.ps1) turns them into DOCX + PDF. Every finding carries a verdict:
Confirmed / Inferred / Not proven. Times PST (UTC-8). KB = 1000 bytes."""
import html, json, os, sys

P = sys.argv[1]
OUT = os.path.join(P, "reports", "html"); os.makedirs(OUT, exist_ok=True)
TEAM = json.load(open(os.path.join(P, "team.json"), encoding="utf-8"))
SS = "../../screenshots/"; AS = "../assets/"; WK = SS + "weeks/"
E = html.escape

CSS = """
@page { size: A4; margin: 18mm 16mm 18mm 16mm; }
body { font-family: 'Segoe UI', Calibri, Arial, sans-serif; font-size: 10.5pt; color: #191919; line-height: 1.38; }
h1 { font-size: 20pt; color: #1e3a8a; margin: 0 0 6pt 0; }
h2 { font-size: 15pt; color: #1e3a8a; border-bottom: 2px solid #257de0; padding-bottom: 3pt; margin-top: 18pt; page-break-after: avoid; }
h3 { font-size: 12pt; color: #6a4ce2; margin-top: 12pt; page-break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: 6pt 0 10pt 0; font-size: 9pt; }
th { background: #1e3a8a; color: #ffffff; text-align: left; padding: 4pt 5pt; border: 1px solid #1e3a8a; }
td { border: 1px solid #c9d1dc; padding: 3pt 5pt; vertical-align: top; }
tr:nth-child(even) td { background: #f4f7fb; }
code, .mono { font-family: Consolas, 'Courier New', monospace; font-size: 8.5pt; }
pre { font-family: Consolas, 'Courier New', monospace; font-size: 8pt; background: #f4f7fb; border: 1px solid #c9d1dc; padding: 6pt; white-space: pre-wrap; word-wrap: break-word; }
.v-c { color: #ffffff; background: #008a17; padding: 0 4pt; font-weight: bold; }
.v-i { color: #191919; background: #f2a600; padding: 0 4pt; font-weight: bold; }
.v-n { color: #ffffff; background: #ec4647; padding: 0 4pt; font-weight: bold; }
.note { border-left: 4px solid #00b894; background: #effaf7; padding: 5pt 8pt; margin: 6pt 0; }
.warn { border-left: 4px solid #f47230; background: #fff4ee; padding: 5pt 8pt; margin: 6pt 0; }
.fig { text-align: center; margin: 8pt 0; page-break-inside: avoid; }
.fig img { max-width: 100%; border: 1px solid #c9d1dc; }
.cap { font-size: 8.5pt; color: #666666; text-align: center; margin-top: 2pt; }
.cover { text-align: center; page-break-after: always; }
.cover .prog { font-size: 12pt; color: #6a4ce2; letter-spacing: 2pt; margin-top: 30pt; }
.cover .title { font-size: 24pt; font-weight: bold; color: #1e3a8a; margin: 18pt 0 6pt 0; }
.cover .sub { font-size: 14pt; color: #257de0; margin-bottom: 20pt; }
.cover table { width: 80%; margin: 10pt auto; font-size: 10pt; }
.pb { page-break-before: always; }
.small { font-size: 8.5pt; color: #666666; }
"""

V = {"C": "<span class='v-c'>Confirmed</span>", "I": "<span class='v-i'>Inferred</span>", "N": "<span class='v-n'>Not&nbsp;proven</span>"}


def table(head, rows, raw=False):
    h = "".join(f"<th>{E(x)}</th>" for x in head)
    b = "".join("<tr>" + "".join(f"<td>{c if raw else E(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{h}</tr>{b}</table>"


def vt(head, rows):
    """table whose last column is a verdict key C/I/N; other cells are trusted HTML-free text (escaped)"""
    out = []
    for r in rows:
        out.append([E(str(c)) for c in r[:-1]] + [V[r[-1]]])
    return table(head, out, raw=True)


def fig(src, cap, width=640):
    import struct
    fp = os.path.normpath(os.path.join(OUT, src))
    with open(fp, "rb") as fh: pw, ph = struct.unpack(">II", fh.read(24)[16:24])
    width = min(width, 640)
    w = f" width='{width}' height='{round(width * ph / pw)}'"
    return f"<div class='fig'><img src='{src}'{w}><div class='cap'>{E(cap)}</div></div>"


def cover(kind, subtitle):
    rows = "".join(f"<tr><td>{i}</td><td>{E(m['name'])}</td></tr>" for i, m in enumerate(TEAM["team"], 1))
    return f"""<div class='cover'>
<div class='prog'>DEPI &nbsp;|&nbsp; DIGITAL EGYPT PIONEERS INITIATIVE</div>
<div class='small'>Track: {E(TEAM['track'])}</div>
<div class='title'>{E(TEAM['project'])}</div>
<div class='sub'>{E(kind)}</div>
<p>{E(subtitle)}</p>
<p><b>Supervisor / Instructor:</b> {E(TEAM['supervisor'])}</p>
<table><tr><th>#</th><th>Team member</th></tr>{rows}</table>
<p class='small'>Lab investigation of 3 December 2026 &middot; DEPI &middot; {E(TEAM['track'])}</p>
</div>
<div class='note'><b>How to read this document.</b> All times are PST (UTC-8); 1 KB = 1,000 bytes. Every finding carries a verdict:
{V['C']} seen directly in evidence &nbsp; {V['I']} follows from evidence, not seen directly &nbsp; {V['N']} not shown by evidence.
Lab training material: the malware sample is kept defanged (<code>.MALWARE-EVIDENCE-DO-NOT-RUN</code>); webhook URLs and passwords are not printed.</div>"""


def doc(name, title, body):
    s = f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>{E(title)}</title><style>{CSS}</style></head><body>{body}</body></html>"
    open(os.path.join(OUT, name), "w", encoding="utf-8").write(s)
    print("wrote", name, len(s))


# ------------------------------------------------------------------ shared facts
LAB = table(["VM", "Role", "Address / software"], [
    ["PC1_V (DESKTOP-S2FPJLL, user Soso)", "Victim", "192.168.1.152, Windows 10, Sysmon64, Splunk UF → 9997, Defender + Tamper Protection, Wireshark 4.6.7 (dumpcap)"],
    ["Attcker (Kali)", "Attacker", "192.168.1.87: MailHog :8025 (lure + attachment), Metasploit handler :4444, listener :4445 (not listening)"],
    ["Server_SPL", "SIEM / IDS / SOAR client", "192.168.1.187: Splunk Enterprise 10.2.1 (indexes depi, network), Suricata 8.0.8 (-i 192.168.1.187, ET Open + local rules), app nta_lab (14 alerts, webhook)"],
    ["shuffler.io (cloud)", "SOAR", "Workflow 'NTA - Splunk Alert Triage': webhook → Build incident record"],
    ["Host", "Analysis", "tshark/editcap 4.6.7, Python 3 stdlib scripts, Ollama 127.0.0.1:11434 (llama3.2:3b)"],
])

STAGES = [
    ["1 Defender evasion", "Hidden PowerShell Set-MpPreference -DisableRealtimeMonitoring/IOAV/ScriptScanning $true (10:42:40, 10:42:41); 12 × Defender 5013 'Tamper Protection blocked a change' 10:43:07–10:43:14", "Sysmon 1, 4688, Defender 5013 (Splunk + EVTX)", "C"],
    ["1b RTP actually off", "Get-MpComputerStatus at 11:31: RealTimeProtectionEnabled=False although all 12 writes were blocked; how it went off is not shown in any log", "Victim state", "N"],
    ["2 Self-migration", "Copy to C:\\Users\\Soso\\AppData\\Roaming\\Microsoft\\Windows\\WinRarUpdate.exe (PID 9624, 10:42:41), original deleted by cmd 'timeout /t 2 & del'", "Sysmon 1, 4688", "C"],
    ["2b Meterpreter process migrate", "No CreateRemoteThread into another process by the payload; lsass opened (Sysmon 10) only", "Sysmon 8/10", "N"],
    ["3 XOR 0x5A encryption + note", "6 files *.locked at 10:42:41 (Downloads PDF, desktop.ini, 4 Sysmon files); README_Black_Eagle.txt 10:42:41/10:42:53; XOR 0x5A of the .locked PDF copy = original hash", "Sysmon 11, file system, hash test", "C"],
    ["4 Decoy installer", "winrar-x64-701.exe (Temp, signed win.rar GmbH) started 10:42:52 / 10:42:56 by each WinRarUpdate.exe", "Sysmon 1", "C"],
    ["5 netsh firewall rules", "4 rules per chain × 2 chains = 8 netsh: 'Windows Update Service' in/out 4444, 'Windows Telemetry' out 4445, 'WinRAR Application' program allow; Firewall 2097", "Sysmon 1, Firewall log", "C"],
    ["6 Persistence", "HKCU Run 'WindowsRarUpdate' + task \\WindowsRarUpdate /sc onlogon /rl HIGHEST (4698 at 10:42:43)", "Sysmon 13, 4698, schtasks cmd", "C"],
    ["7a C2 Meterpreter :4444", "2 sessions (51158, 51159) from 10:43:04 (PCAP); 273,851,134 B victim → attacker, 991,526 B attacker → victim; still ESTABLISHED 11:31", "PCAP, Sysmon 3, Get-NetTCPConnection", "C"],
    ["7b PowerShell reverse shell :4445", "Loop TCPClient('192.168.1.87',4445) + iex, Start-Sleep 30: 150 SYN, 150 RST (port closed) – never connected", "Sysmon 1, PCAP", "C"],
    ["7c getsystem", "Service 'rylubd' → cmd.exe /c echo rylubd > \\\\.\\pipe\\rylubd as SYSTEM (10:44:29; 7045/4697)", "System 7045, Security 4697, Sysmon 1", "C"],
    ["7d Content of 273.85 MB upload", "Meterpreter traffic is encrypted; what was sent cannot be read", "PCAP", "N"],
]

TIMELINE = [
    ["10:41:46.700", "Wireshark", "Capture starts on PC1_V (dumpcap)", "C"],
    ["10:41:48.53", "Wireshark fr 3949", "MailHog API JSON contains base64 PE header TVqQAAMAAAAEAAAA (attachment)", "C"],
    ["10:41:57", "Suricata (offline, tuned)", "SID 1000010 base64 MZ in HTTP body (also 10:42:02)", "C"],
    ["10:42:14.90", "Wireshark fr 50967", "GET /api/v1/messages/…/mime/part/1/download → WinRAR_Update_v7.01.exe 4,255,744 B", "C"],
    ["10:42:36", "Sysmon 1 / 4688", "WinRAR_Update_v7.01.exe started by msedge (medium) – 4 starts in total", "C"],
    ["10:42:40", "Sysmon 1", "Elevated instance PID 9132 → hidden PowerShell Defender disable", "C"],
    ["10:42:41", "Sysmon 1/11", "Self-copy WinRarUpdate.exe, delete original, netsh ×4, schtasks, 6 × .locked, ransom note", "C"],
    ["10:42:43", "Security 4698", "Task \\WindowsRarUpdate created", "C"],
    ["10:42:44–10:42:53", "Sysmon 1", "Second elevated chain (9692 → 4680) repeats every step", "C"],
    ["10:42:52", "Sysmon 1", "Decoy winrar-x64-701.exe (signed) starts", "C"],
    ["10:42:57 / 10:43:02", "Sysmon 1", "PowerShell reverse-shell loops 11272 / 9860", "C"],
    ["10:42:58.9 (Sysmon) / 10:43:04.4 (PCAP)", "Sysmon 3 / Wireshark fr 71175", "First C2 connection 51158 → 192.168.1.87:4444 (tool clocks differ ≈5 s)", "C"],
    ["10:43:07–10:43:14", "Defender 5013", "12 Tamper Protection blocks", "C"],
    ["10:43:19.20", "Wireshark fr 73053", "First 4445 SYN burst (then every 32.2 s, 15 bursts)", "C"],
    ["10:43:34", "Splunk nta_lab", "Threat intel match alert fires (results=3), webhook 200", "C"],
    ["10:44:29", "System 7045 / Sysmon 1", "getsystem named-pipe service rylubd (SYSTEM)", "C"],
    ["10:44:30", "Shuffle", "First listed FINISHED workflow run", "C"],
    ["10:44:58", "Splunk", "Persistence alert fires (results=4); one webhook timed out", "C"],
    ["10:45:08", "Splunk", "C2 4444-4445 alert fires (results=1)", "C"],
    ["10:46:16", "Sysmon 10", "WinRarUpdate.exe opens lsass.exe (4 events)", "C"],
    ["10:46:51 / 10:47:01", "Suricata (offline)", "SID 1000005 >500 KB out; SID 1000011 >10 MB on 4444", "C"],
    ["10:47:18", "Splunk", "Suspicious process from user-writable path fires", "C"],
    ["10:49:25", "Splunk", "Hidden or encoded PowerShell fires (results=9)", "C"],
    ["10:49:44.24", "Wireshark fr 333231", "Last >1000 B segment victim → attacker on 4444", "C"],
    ["10:50:52.99 / 10:51:01.787", "Wireshark", "Last 4445 SYN / capture end", "C"],
    ["11:10:01", "Splunk", "Port scan alert fires – no scan in PCAP; source not identified", "N"],
    ["11:31", "Victim (read-only)", "2 Meterpreter sessions still ESTABLISHED, RTP off, persistence present – not contained", "C"],
    ["12:41–12:55", "Server_SPL", "New rules/alerts applied (team-approved), Suricata restarted 12:54:35", "C"],
    ["12:49:40–12:50:07", "Defender 5013/5007/5000", "Real-time protection re-enabled (not by malware)", "I"],
    ["13:17–13:29", "Splunk → Shuffle", "Pipeline end-to-end test: 4 FINISHED runs, all fields present", "C"],
]

MITRE = [
    ["Reconnaissance / Discovery", "T1595 Active Scanning, T1046 Network Service Discovery", "Checked, not observed: no Nmap SYN/NULL/XMAS probes, no ping sweep, max 4 ports per source in 10 s (W3-07, W3-08)", "PCAP", "N"],
    ["Initial Access", "T1566.001 Spearphishing Attachment", "Email in MailHog with WinRAR_Update_v7.01.exe attachment, downloaded 10:42:14", "PCAP fr 50967", "C"],
    ["Execution", "T1204.002 User Execution: Malicious File", "msedge → WinRAR_Update_v7.01.exe ×4", "Sysmon 1, 4688", "C"],
    ["Execution", "T1059.001 PowerShell", "Defender disable + reverse-shell loop", "Sysmon 1, 4104", "C"],
    ["Execution", "T1059.003 Windows Command Shell", "cmd timeout/del, cmd echo to pipe", "Sysmon 1", "C"],
    ["Persistence", "T1547.001 Registry Run Keys", "HKCU Run WindowsRarUpdate", "Sysmon 13", "C"],
    ["Persistence", "T1053.005 Scheduled Task", "\\WindowsRarUpdate onlogon HIGHEST", "4698, Sysmon 1", "C"],
    ["Privilege Escalation", "T1134.001 Token Impersonation (getsystem)", "named pipe \\\\.\\pipe\\rylubd", "7045, Sysmon 1", "C"],
    ["Privilege Escalation / Persistence", "T1543.003 Windows Service", "service rylubd created", "7045 / 4697", "C"],
    ["Defense Evasion", "T1562.001 Disable or Modify Tools", "Set-MpPreference attempts (blocked ×12)", "Sysmon 1, 5013", "C"],
    ["Defense Evasion", "T1562.004 Disable or Modify System Firewall", "netsh add rule ×8", "Sysmon 1, 2097", "C"],
    ["Defense Evasion", "T1036.005 Masquerading", "WinRAR names, rule names 'Windows Telemetry', 'Windows Update Service'", "Sysmon 1", "C"],
    ["Defense Evasion", "T1070.004 File Deletion", "original download deleted", "Sysmon 1", "C"],
    ["Defense Evasion", "T1564.003 Hidden Window", "-WindowStyle Hidden", "Sysmon 1", "C"],
    ["Discovery", "T1057 Process Discovery", "118 processes opened in 1 s at 10:46:16 (Meterpreter ps pattern)", "Sysmon 10", "I"],
    ["Credential Access", "T1003.001 LSASS Memory", "lsass opened 10:46:16 with the same mask as 117 other processes; no dump file", "Sysmon 10", "N"],
    ["Command and Control", "T1571 Non-Standard Port", "4444, 4445", "PCAP, Sysmon 3", "C"],
    ["Command and Control", "T1573 Encrypted Channel", "Meterpreter payload unreadable", "PCAP", "I"],
    ["Command and Control", "T1105 Ingress Tool Transfer", "991,526 B attacker → victim on 4444 (stage)", "PCAP", "I"],
    ["Exfiltration", "T1041 Exfiltration over C2 Channel", "273.85 MB victim → attacker; content unknown", "PCAP", "I"],
    ["Impact", "T1486 Data Encrypted for Impact", "6 × .locked, XOR 0x5A verified, ransom note", "Sysmon 11, hash test", "C"],
]

IOCS = [
    ["IP", "192.168.1.87", "Attacker: MailHog 8025, C2 4444/4445", "C"],
    ["Port", "TCP 4444 / 4445 / 8025", "Meterpreter / PowerShell shell / lure", "C"],
    ["SHA256", "8166b83c45ad29f3cf92a48298ed74b447f638981a86d8b1f869b855571f84e6", "WinRAR_Update_v7.01.exe = WinRarUpdate.exe (4,255,744 B, unsigned)", "C"],
    ["File", "C:\\Users\\Soso\\Downloads\\WinRAR_Update_v7.01.exe", "Dropper (deleted after run)", "C"],
    ["File", "C:\\Users\\Soso\\AppData\\Roaming\\Microsoft\\Windows\\WinRarUpdate.exe", "Persistent payload", "C"],
    ["File", "%TEMP%\\winrar-x64-701.exe", "Decoy, validly signed (benign by itself)", "C"],
    ["File", "README_Black_Eagle.txt, *.locked", "Ransom note / encrypted files", "C"],
    ["Registry", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsRarUpdate", "Persistence", "C"],
    ["Task", "\\WindowsRarUpdate (onlogon, HIGHEST)", "Persistence", "C"],
    ["Service / pipe", "rylubd, \\\\.\\pipe\\rylubd", "getsystem", "C"],
    ["Firewall rule", "Windows Update Service, Windows Telemetry, WinRAR Application", "Opened 4444/4445 (names also left from earlier runs)", "C"],
    ["URL path", "http://192.168.1.87:8025/api/v1/messages/<id>/mime/part/1/download", "Delivery", "C"],
    ["Network pattern", "10 SYN to :4445 every 32.2 s (cv 0.6 %)", "Beacon / retry loop", "C"],
    ["File", "C:\\Users\\Soso\\AppData\\Local\\Temp\\VlVXUn.exe (10:32:42, before capture)", "Unknown – file gone at 11:31", "N"],
]

GAPS = [
    ["Live Suricata blind to victim ↔ attacker", "Sensor sniffs only 192.168.1.187's own traffic (12,927 events, none .152↔.87)", "SPAN / mirror port or sensor on the victim segment", "C"],
    ["Delivery not alerted by IDS", "No SYN on stream 6, midstream off, depth 1 MiB, URI rule needs .exe, capture gaps", "midstream on, depth 16 MiB, new SIDs 1000009/1000010 (applied)", "C"],
    ["Capture loss on delivery stream", "Only 1,992,345 of 4,255,744 B captured → no full hash from PCAP", "Capture on a sensor, not on the victim under load", "C"],
    ["Defender tamper alert missed", "5013 not in the search", "5013 added, re-enable '-> 0' excluded (applied)", "C"],
    ["Sysmon log overwritten in ~20 min", "512 MB log, EID 12 flood (exclude-only config)", "Tune Sysmon config (user decision pending)", "C"],
    ["Webhook has no retry", "6 of 25 POSTs WinError 10060, no Shuffle run", "Local Shuffle or retry wrapper / queue", "C"],
    ["Shuffle list misses 2 early runs", "Splunk 200s at 10:43:34 and 10:44:04 not listed", "Check Shuffle retention / paging", "N"],
    ["Clock drift", "Server_SPL ≈2 min 48 s slow at 13:29; PCAP ≈5 s later than Sysmon; Suricata EVE -0900", "w32time / VirtualBox time sync; keep tool times separate", "C"],
    ["Rule 1000008 false positive", "Counts SYNs, not distinct ports (fires on 4445 retry storm)", "dc(dest_port) logic in Splunk", "C"],
    ["W1 'baseline' not clean", "Contains 4444/4445/rid= traffic from earlier runs", "Use clean_W1_no_attacker.pcapng", "C"],
    ["No 4663 for Downloads", "No SACL on the folder", "Add SACL for user data folders", "C"],
    ["TheHive", "Not deployed – no case management", "Deploy TheHive or use Shuffle records as cases", "C"],
    ["Port scan / Large outbound results=1 12:48–13:18", "Source not identified (likely replayed EVE indexed with +1 h)", "Open item", "N"],
    ["Attack still active", "Sessions up at 11:31; no containment", "Owner's decision (see remediation)", "C"],
]

REMED = """<ol>
<li><b>Contain (owner's decision):</b> isolate PC1_V from the network; stop PIDs 9624, 4680 (WinRarUpdate.exe) and 11272, 9860 (PowerShell loops); block 192.168.1.87 at the host firewall.</li>
<li><b>Eradicate:</b> delete Run value and task <code>WindowsRarUpdate</code>, service <code>rylubd</code>, the 3 malicious firewall rule names (all copies from earlier runs too), and <code>WinRarUpdate.exe</code> (keep the defanged evidence copy).</li>
<li><b>Recover:</b> XOR 0x5A restores the .locked files (verified on the PDF); prefer restore from clean copy or re-image, because SYSTEM was obtained.</li>
<li><b>Credentials:</b> lsass was opened by the payload → reset the Soso password and any cached credentials (Inferred risk).</li>
<li><b>Defender:</b> keep Tamper Protection on (it blocked 12 changes); find why RTP was off at 11:31 before trusting the host.</li>
<li><b>Visibility:</b> SPAN/mirror for Suricata; Sysmon config with include rules; SACL on user folders; fix time sync; local SOAR or webhook retry; deploy TheHive.</li>
</ol>"""


def detection_pack():
    s = "<h3>Splunk (nta_lab, applied and tested on attack vs clean)</h3>"
    s += table(["Detection", "Attack 10:30–11:00", "Clean 04:00–10:30", "First–last", "Verdict"], [
        ["D1 Ransom note created (Sysmon 11)", "4 (2 are decoy Readme files)", "0", "10:42:42–10:47:00", "Confirmed"],
        ["D2 netsh advfirewall add rule (Sysmon 1)", "16 → 8 after FP fix", "0", "10:42:41–10:42:53", "Confirmed"],
        ["D3 getsystem service echo to pipe (7045 / Sysmon 1)", "1 + 1", "0", "10:44:29", "Confirmed"],
        ["D4 Defender 5013 tamper block (not '-> 0')", "12", "0", "10:43:07–10:43:14", "Confirmed"],
        ["D5 lsass access from C:\\Users (Defender path excluded)", "4", "0 (after removing 15 MsMpEng FPs)", "10:46:16", "Confirmed"],
        ["Scan: dc(dest_port) ≥ 20 per src per 60 s (replaces 1000008)", "0 (no scan in data)", "0", "–", "Not proven (no true-positive test data)"],
    ])
    s += "<pre>index=depi (EventCode IN (1,11) source=\"*Sysmon*\") OR (EventCode=10 source=\"*Sysmon*\" \"lsass.exe\") OR (EventCode=5013 sourcetype=\"*Defender*\" NOT \"-&gt; 0\") OR EventCode=7045\n| eval r=lower(_raw)\n| eval det=case(EventCode=11 AND match(r,\"targetfilename: [^\\r\\n]*(readme|how_to|decrypt|restore)[^\\r\\n]*\\.(txt|hta|html?)\"),\"D1 ransom note\",\n   EventCode=1 AND match(r,\"advfirewall\\s+firewall\\s+add\\s+rule\"),\"D2 netsh rule\",\n   EventCode=7045 AND like(r,\"%echo%pipe%\"),\"D3 getsystem\", EventCode=5013,\"D4 tamper block\",\n   EventCode=10 AND like(r,\"%targetimage: c:_windows_system32_lsass.exe%\") AND like(r,\"%sourceimage: c:_users_%\"),\"D5 lsass from user path\")\n| where isnotnull(det) | stats count min(_time) as first_seen max(_time) as last_seen by det\n\n/* scan logic replacing 1000008 */\nindex=network sourcetype=suricata event_type=flow | bin _time span=60s\n| stats dc(dest_port) as ports dc(dest_ip) as hosts by _time src_ip | where ports&gt;=20</pre>"
    s += "<h3>Suricata (local.rules, live on Server_SPL since 12:54:35)</h3>"
    s += table(["SID", "Logic", "Attack (default)", "Attack (tuned)", "Clean ×2", "Verdict"], [
        ["1000009", "Response header attachment filename=*.exe|scr|dll|msi", "0", "0 (response lost in capture gap)", "0", "Not proven"],
        ["1000010", "file.data contains TVqQAAMAAAAEAAAA (base64 MZ)", "0", "2 (10:41:57, 10:42:02)", "0", "Confirmed with tuning"],
        ["1000011", "4444 session, client sent > 10 MB", "1 (10:47:01)", "1", "0", "Confirmed"],
        ["1000001/2/5/6 (existing)", "4444 connect, 4445 RST, >500 KB out, SYN loop", "7 alerts", "7", "0", "Confirmed"],
        ["1000008 (existing)", "≥100 SYN / 10 s by_src", "0", "0", "8 on W1 file (FP)", "Confirmed FP"],
    ])
    s += "<pre>alert http $HOME_NET any -&gt; $HOME_NET any (msg:\"LOCAL Executable attachment served over HTTP (Content-Disposition filename .exe)\"; flow:established,to_client; http.header; content:\"attachment\"; nocase; pcre:\"/filename=\\\"?[^\\\"\\r\\n\\x3b]+\\.(exe|scr|dll|msi)\\\"?/Hi\"; classtype:trojan-activity; sid:1000009; rev:1;)\nalert http $HOME_NET any -&gt; $HOME_NET any (msg:\"LOCAL Base64 PE header in HTTP body\"; flow:established,to_client; file.data; content:\"TVqQAAMAAAAEAAAA\"; classtype:trojan-activity; sid:1000010; rev:1;)\nalert tcp $HOME_NET any -&gt; $HOME_NET 4444 (msg:\"LOCAL Large upload on Metasploit port\"; flow:established,to_server; stream_size:client,&gt;,10000000; classtype:trojan-activity; sid:1000011; rev:1;)</pre>"
    s += "<h3>Sigma (detections/sigma, tested with scripts/sigma_test.py on 61,270 events)</h3>"
    s += table(["Rule", "Pre-attack 10:30–10:42", "Attack 10:42–11:00", "First–last", "Level"], [
        ["Ransom note / .locked by user-path process", "0", "2", "10:42:42–10:42:53", "critical"],
        ["netsh advfirewall add rule", "0", "8", "10:42:41–10:42:53", "high"],
        ["getsystem: services.exe → cmd echo \\\\.\\pipe\\", "0", "1", "10:44:29", "critical"],
        ["Defender 5013 (not re-enable)", "0", "12", "10:43:07–10:43:14", "high"],
        ["lsass opened from C:\\Users", "0", "4", "10:46:16", "high"],
        ["PowerShell TCPClient + iex", "0", "2", "10:42:57–10:43:02", "critical"],
        ["schtasks /create onlogon → AppData", "0", "2", "10:42:41–10:42:53", "high"],
        ["Connection to TCP 4444/4445", "0", "2", "10:42:58–10:43:03", "critical"],
    ])
    s += "<p class='small'>Limitation: sigma-cli was not installed (no downloads allowed); the evaluator supports only the modifiers used (contains, endswith, startswith, all, lists, 'and not'). The Sigma clean window is short; the same logic in SPL was tested on 6.5 clean hours.</p>"
    return s


W1W3 = f"""
<h3>W1 – Protocol map and baseline (clean W1 = W1 capture without 192.168.1.87)</h3>
<p>Capture 28 Nov 2026 03:48:34–04:17:43 PST, 1,749.7 s, 131,969 packets. The W1 file as delivered is <b>not clean</b>: it contains 4444/4445/rid= traffic of an earlier run, so the attacker's IP was filtered out (<code>!(ip.addr==192.168.1.87)</code>) and both versions were kept. {V['C']}</p>
{table(["Protocol / port", "Baseline (clean W1)", "Attack (3 Dec)", "Meaning"], [
    ["HTTP requests", "1,166 (Windows Update 2.au.download.windowsupdate.com 1,095)", "179 (WU + MailHog 29)", "expected / lure"],
    ["QUIC / UDP 443", "1,046 packets, 597 flows", "153 packets", "Edge / Bing"],
    ["TLS ClientHello", "98 (v10.events.data.microsoft.com, www.bing.com)", "8", "expected"],
    ["DNS queries / NXDOMAIN", "222 / 31", "18 / 6", "TE Data resolver; wpad.home NX"],
    ["TCP 9997 (UF → Splunk)", "424 frames", "112,117 frames (100.93 MB)", "logging volume rises with Sysmon flood"],
    ["TCP 8089 to 192.168.56.101", "116 SYN, no answer", "40", "old deployment server – misconfiguration"],
    ["TCP 4444 / 4445", "0 / 0", "12,888 / 300 frames", "C2 – only in attack"],
    ["TCP 8025 (MailHog)", "0", "41,789 frames", "delivery"],
    ["ARP / ICMP", "673 / 2", "92 / 0", "L2 normal"],
])}
{fig(WK + "W1-03_wireshark_baseline_conversations.png", "W1-03 – Wireshark, Statistics → Conversations (IPv4) on the clean baseline: only Microsoft/CDN peers, no 192.168.1.87", 600)}
{fig(WK + "W1-08_wireshark_attack_dest_port_4444.png", "W1-08 – Wireshark, attack capture, filter tcp.port==4444 and SYN: the two C2 sessions open at 18:43:04 / 18:43:08 UTC (= 10:43 PST)", 600)}
<h3>W1 – Tested display-filter cheat sheet (28 filters, counts from tshark)</h3>
{table(["Purpose", "Display filter", "Baseline", "Attack"], [
    ["Connection attempts", "tcp.flags.syn==1 && tcp.flags.ack==0", "641", "219"],
    ["Meterpreter port", "tcp.port==4444", "0", "12,888"],
    ["Beacon SYNs", "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==4445", "0", "150"],
    ["Refused by attacker", "tcp.srcport==4445 && tcp.flags.reset==1", "0", "150"],
    ["Upload to attacker", "ip.src==192.168.1.152 && ip.dst==192.168.1.87 && tcp.len>0", "0", "6,769"],
    ["IOC pivot", "ip.addr==192.168.1.87", "0", "54,977"],
    ["Download request", "http.request.uri contains \"/download\"", "0", "1"],
    ["Attachment header", "frame contains \"Content-Disposition: attachment\"", "65", "8"],
    ["Base64 PE in body", "frame contains \"TVqQAAMAAAAEAAAA\"", "0", "11"],
    ["GoPhish rid=", "http.request.uri contains \"rid=\"", "0", "0"],
    ["Capture loss", "tcp.analysis.lost_segment", "6,641", "11,312"],
    ["Zero window", "tcp.analysis.zero_window", "0", "118"],
])}
{fig(WK + "W1-20_wireshark_capture_filter_valid.png", "W1-20 – Wireshark start page: capture filter (BPF) host 192.168.1.152 and (tcp port 4444 or tcp port 4445) accepted (green); no capture was started", 600)}
{fig(WK + "W1-21_wireshark_display_syntax_rejected_as_capture_filter.png", "W1-21 – the display-filter syntax ip.addr == 192.168.1.87 is rejected (red) in the capture-filter field: capture filters use BPF, display filters use Wireshark fields", 600)}
{fig(WK + "W1-09_wireshark_filter_syn_only_attack.png", "W1-09 – Wireshark: SYN-only filter on the attack capture, status bar Displayed: 219", 600)}
<p class='small'>Full list with byte counts: exports/w1_w3/W1_filter_cheatsheet_tested.csv. Annotated PCAP with 10 frame comments: exports/w1_w3/W1_annotated_attack_2026-12-03.pcapng.</p>
<h3>W2 – Protocol analysis and IDS review</h3>
<p>Delivery was a MailHog email attachment over plain HTTP :8025 – not GoPhish (no rid=, no :8080). The download response carried <code>Content-Disposition: attachment; filename="WinRAR_Update_v7.01.exe"</code>, type <code>application/x-msdos-program</code>, body starting MZ. {V['C']} The captured part (1,992,345 B) is byte-identical to the victim's file; the full hash cannot be computed from the PCAP because of capture loss. {V['C']}</p>
<p>Suricata review: the live sensor produced 0 alerts for the attack (placement). Offline replay: 7 alerts, 0 ET Open hits; clean sets 0. After tuning and new SIDs the delivery is seen 47 s <i>before</i> the download (base64 PE in the MailHog JSON preview).</p>
{fig(SS + "W-E07_wireshark_attachment_download_response.png", "W-E07 – Wireshark: the download response with Content-Disposition: attachment; filename=WinRAR_Update_v7.01.exe", 600)}
{fig(WK + "W2-02_console_suricata_fast_log_attack.png", "W2-02 – Suricata's own fast.log from the offline replay of the attack PCAP: the 7 alerts", 640)}
{fig(WK + "W2-03_console_suricata_alert_counts_per_capture.png", "W2-03 – alert count in each fast.log: 7 on the attack, 0 on both clean captures, 36 on the original (not clean) W1 file", 600)}
<h3>W3 – Scan, C2 and exfiltration analysis</h3>
{fig(AS + "chart_beacon_4445.png", "Figure – 15 retry bursts to 4445: interval mean 32.23 s, sd 0.20 s, min 32.06 s, max 32.64 s (cv 0.6 %). Source: exports/w1_w3/W3_beacon_4445_bursts.csv")}
{fig(AS + "chart_bytes_per_peer.png", "Figure – TCP payload per direction in the attack PCAP. Source: exports/tshark/streams_tcp.csv")}
{vt(["Question", "Answer", "Verdict"], [
    ["Port scan in any PCAP?", "No. Max distinct destination ports by one source in any 10 s window = 5 (attack 4, clean 4, W1 file 5)", "C"],
    ["Is Suricata 1000008 on W1 a scan?", "No. All 8 hits are the victim's 4445 retry storm to one port: false positive by design", "C"],
    ["Beaconing?", "Yes. Fixed 32.2 s period, 0.6 % jitter, identical burst size 10 – automated loop (Start-Sleep 30)", "C"],
    ["C2 channel", "Two TCP sessions to :4444 from 10:43:04, still open at 11:31", "C"],
    ["Exfiltration volume", "273,851,134 B victim → attacker (276× the 0.99 MB received)", "C"],
    ["What was exfiltrated", "Encrypted Meterpreter traffic – unknown", "N"],
])}
{fig(WK + "W3-07_wireshark_attack_nmap_fingerprint_check.png", "W3-07 – Wireshark, attack capture: Nmap/fingerprint signatures (SYN window 1024, NULL, XMAS, ICMP echo/timestamp) – Displayed: 0", 600)}
{fig(WK + "W3-08_wireshark_baseline_nmap_fingerprint_check.png", "W3-08 – the same filter on the baseline – Displayed: 0", 600)}
{fig(WK + "W3-02_wireshark_exfil_outbound_4444.png", "W3-02 – Wireshark: victim → attacker segments on 4444 larger than 1000 B (Displayed: 6,535)", 600)}
<h3>W3 – Beaconing and exfiltration detection logic</h3>
<pre>/* beacon: regular interval between connection attempts to the same dest:port */
index=depi source="*Sysmon*" EventCode=3 | bin _time span=1s | stats count by _time src_ip dest_ip dest_port
| streamstats current=f last(_time) as prev by src_ip dest_ip dest_port | eval gap=_time-prev | where gap&gt;5
| stats count avg(gap) as mean stdev(gap) as sd by src_ip dest_ip dest_port | eval cv=sd/mean | where count&gt;=6 AND cv&lt;0.1

/* exfil: internal client sends far more than it receives to a non-server peer */
index=network sourcetype=suricata event_type=flow | stats sum(flow.bytes_toserver) as up sum(flow.bytes_toclient) as down by src_ip dest_ip dest_port
| where up&gt;10000000 AND up&gt;20*down</pre>
<p class='small'>The beacon test was run offline on the PCAP with the same rule (gap &gt; 5 s splits bursts; cv = 0.006 &lt; 0.1 → beacon). The exfil ratio on the PCAP: 273.85 MB / 0.99 MB = 276 → fires; Splunk UF 9997 (100.93 MB up / 3,384 B down) would also fire, so 192.168.1.187:9997 must be excluded (as the existing Large-outbound alert does). The live sensor still cannot see .152↔.87, so the SPL versions are {V['N']} on live data.</p>
{fig(SS + "W-E04_wireshark_conversations_tcp.png", "W-E04 – Wireshark, Statistics → Conversations (TCP): stream 24 to 192.168.1.87:4444 carries 274 MB from the victim", 600)}
"""

W4 = f"""
<p>Ollama runs on the host, bound to <b>127.0.0.1:11434</b> only (netstat LISTENING 127.0.0.1), model llama3.2:3b Q4_K_M, temperature 0, seed 42. Seven prompts (prompt library W4/prompt_library.json): alert triage, beacon analysis, command explanation, kill-chain summary, IOC extraction, IDS false-positive review, executive summary. Every answer was checked by an analyst (W4/human_validation.md).</p>
{fig(WK + "W4-02_console_prompt_library.png", "W4-02 – W4/prompt_library.json: model, local endpoint 127.0.0.1:11434, temperature 0, seed 42, 7 prompts. The netstat check (127.0.0.1:11434 LISTENING) was recorded in W4/human_validation.md; Ollama is no longer installed on the host, so no new screenshot of it could be taken", 600)}
{fig(AS + "chart_ollama_validation.png", "Figure – 21 claims checked: 6 correct, 5 partly correct, 10 wrong")}
{table(["Prompt", "Useful part", "Main error found by the analyst"], [
    ["P1 alert triage", "true positive", "MITRE T1003/T1210 wrong; correct T1571 / T1573"],
    ["P2 beacon", "copied interval/jitter", "verdict 'Not beaconing' contradicts its own text"],
    ["P3 command", "step-by-step explanation", "invented MITRE T1210–T1212; correct T1059.001, T1571, T1564.003"],
    ["P4 kill chain", "stage list", "5 events in wrong stage; task time changed 10:42:43 → 10:43:43"],
    ["P5 IOC extraction", "IPs, hash, key, task, URL", "invented a path; 'getsystem' listed as a service"],
    ["P6 FP review", "'not a scan' correct", "wrong reasoning about RST; '65,535 ports' threshold"],
    ["P7 exec summary", "structure, not contained", "'sensitive data' exfiltrated – not proven"],
])}
<p><b>Rule adopted:</b> LLM output is a draft. MITRE IDs, times, numbers and verdicts in this report come only from evidence, never from the model.</p>
"""


def splunk_section():
    return f"""
<h2>Splunk: data coverage</h2>
<p>Index <b>depi</b> holds the victim's Windows logs (Sysmon, Security, PowerShell, Defender, Firewall, System); index <b>network</b> holds Suricata EVE. The attack window export (S-04) has 61,270 events 10:30:42–10:59:51 (Sysmon 59,971; PowerShell/Operational 548; Security 379; Windows PowerShell 344; Defender 13; Firewall 8; System 7). {V['C']}</p>
{fig(SS + "S-02_splunk_depi_coverage_per_minute.png", "S-02 – depi events per minute: no gap in the attack window", 560)}
{fig(SS + "S-03_splunk_sysmon1_process_tree.png", "S-03 – Sysmon EID 1 process tree of the malware", 560)}
{fig(SS + "S-01_splunk_disk_and_index_size.png", "S-01 – index sizes: depi 222.7 MB, network 59.8 MB; free disk on the server", 560)}
{fig(SS + "S-07_splunk_network_index_overview.png", "S-07 – index=network in the attack window: only Suricata event types from the server's own traffic", 560)}
<h2>Splunk: nta_lab alerts during the attack</h2>
{table(["Alert", "First fire (PST)", "Results", "Verdict"], [
    ["Threat intel match (IOC lookup)", "10:43:34", "3", "Fired"],
    ["Persistence (Run key or scheduled task)", "10:44:58", "4", "Fired (1 webhook timeout)"],
    ["C2 connection to 4444-4445 (Sysmon 3)", "10:45:08", "1", "Fired – 2 min 10 s after Sysmon 3, 2 min 4 s after PCAP SYN"],
    ["Suspicious process from user-writable path", "10:47:18", "2", "Fired"],
    ["Hidden or encoded PowerShell", "10:49:25", "9", "Fired"],
    ["Port scan (1000008 / fan-out)", "11:10:01", "–", "Fired; no scan in PCAP – source not identified"],
    ["Defender detection or tampering", "–", "0", "Missed (5013 not covered) → fixed"],
    ["Large outbound transfer (Suricata flow)", "–", "0", "Missed – live sensor blind"],
    ["Suricata alert", "–", "0", "Missed – same cause"],
])}
<p>Time to first alert: first malicious process 10:42:36 → first alert 10:43:34 = <b>58 s</b>; C2 alert 2 min 10 s after the first C2 connection (5-minute cron with staggered offsets). {V['C']}</p>
{fig(SS + "D-12_splunk_nta_lab_alert_definitions.png", "D-12 – the nta_lab alert definitions (search, cron, suppression) before the changes", 560)}
{fig(SS + "D-10_splunk_nta_lab_alert_runs_attack_window.png", "D-10 – scheduler runs of the nta_lab alerts in the attack window", 560)}
{fig(SS + "D-11_splunk_alert_fires_and_webhook_results.png", "D-11 – alert fires and webhook results (URL redacted)", 560)}
<h3>Webhook delivery (Splunk side)</h3>
<p>25 POSTs, 19 HTTP 200, 6 failed with WinError 10060 (≈22 s connect timeout, exit code 2). The Splunk webhook action has no retry, so those 6 alerts never reached Shuffle (D-11). {V['C']}</p>
<h2>Splunk: changes applied (team-approved) and verified</h2>
<ul>
<li>Defender alert: + EventCode 5013, excluding re-enable events (<code>NOT (EventCode=5013 "-&gt; 0")</code>). Verified: only the 12 attack 5013s + 5001 at 10:12:32 (D-22).</li>
<li>4 new scheduled alerts: Ransom note created; Firewall rule added by netsh; getsystem named-pipe service; lsass access from user-writable path – with false-positive fixes (MsMpEng.exe 15×, conhost.exe 8×).</li>
<li>Field normalisation on all 14 NTA searches: host, src_ip, dest_ip, dest_port, mitre, severity always present (fixes 3 Shuffle shuffle_variable_error runs).</li>
<li>Reload by /debug/refresh (no restart). Scheduler 12:45–13:20: all 14 alerts every 5 min, status success (D-27).</li>
</ul>
{fig(SS + "D-21_splunk_defender_5013_values_today.png", "D-21 – Defender 5013 events: the 12 blocked disable attempts at 10:43 and the re-enable events", 560)}
{fig(SS + "D-14_splunk_nta_lab_alerts_after_apply.png", "D-14 – 14 NTA alerts after the change: scheduled, webhook action, has_5013 = yes on the Defender alert", 560)}
{fig(SS + "D-15_splunk_new_alerts_savedsearch_on_attack.png", "D-15 – the 4 new saved searches run on the attack window", 560)}
{fig(SS + "D-16_splunk_new_alerts_after_fp_fix.png", "D-16 – new alerts on the attack after the false-positive fixes", 560)}
{fig(SS + "D-22_splunk_defender_alert_after_5013_fix.png", "D-22 – Defender alert after the 5013 fix", 560)}
{fig(SS + "D-25_splunk_alert_fields_normalised.png", "D-25 – every alert now emits the same fields", 560)}
{fig(SS + "D-27_splunk_scheduler_after_apply.png", "D-27 – scheduler after the change: every NTA alert runs with status success", 560)}
<h2>Shuffle (SOAR) verification</h2>
<p>Workflow 'NTA - Splunk Alert Triage' on shuffler.io: 18 runs listed, all FINISHED, 0 aborted; 17 match Splunk's HTTP 200s one to one (≈1 s earlier than Splunk's log line). {V['C']} Splunk 200s at 10:43:34 and 10:44:04 are not in the list. {V['N']} End-to-end test after the field fix (13:17–13:29): 4 FINISHED runs, no warning, payload complete. {V['C']}</p>
{fig(SS + "D-17_shuffle_workflow_runs.png", "D-17 – Shuffle workflow runs", 560)}
{fig(SS + "D-18_shuffle_runs_aborted.png", "D-18 – Shuffle, filter Aborted: no executions", 560)}
{fig(SS + "D-24_shuffle_run_notifications.png", "D-24 – Shuffle notifications: shuffle_variable_error (missing dest_ip / severity) – the reason for the field normalisation", 560)}
{fig(SS + "D-29_shuffle_pipeline_test_run_payload.png", "D-29 – pipeline test payload with all normalised fields", 560)}
<h2>Threat intel</h2>
<p>Lookup <code>nta_threat_intel</code> matched the attacker IP/port and hash in Sysmon and Suricata data: first fire 10:43:34 (3 results), again 10:48:20 and 10:53:09 (6). {V['C']} Re-running the lookup on the attack window shows the three indicators it matched: the sample's SHA256 in 6 process starts (10:42:36–10:42:53), 192.168.1.87:4444 in 2 connections (10:42:58–10:43:03) and the MailHog mailbox 192.168.1.87:8025 in 15 connections (10:33:31–10:41:56). {V['C']}</p>
{fig(SS + "D-36_splunk_threat_intel_lookup_matches.png", "D-36 – Splunk: nta_threat_intel lookup on the attack window – hash, 192.168.1.87:4444 and :8025 matched (case NTA-2026-12-02)", 600)}
"""


def wireshark_section():
    return f"""
<h2>Capture and evidence quality</h2>
{table(["Item", "Value"], [
    ["File", "pcap/PC1_V_attack_2026-12-03.pcapng (dumpcap 4.6.7 on PC1_V)"],
    ["SHA256", "bf3620e93527fb74dfebb13192c34e0d553837de81df8d04f4ce86dbfbf3a954"],
    ["Window", "10:41:46.700 → 10:51:01.787 PST, 555.087 s, 369,333 packets, 622,164,516 B"],
    ["Loss", "11,312 lost-segment frames; delivery stream 6 has 1,992,345 of 4,255,744 B; streams 24/25 (:4444) have 0 lost segments"],
    ["Clock", "dumpcap times ≈5.1–5.5 s later than Sysmon for the same connections (Inferred)"],
])}
{fig(SS + "A-01_wireshark_annotated_key_frames_download.png", "A-01 – Wireshark, filter frame.comment: the 10 annotated key frames; frame 50967 (EXE download) selected with its comment. Times shown in UTC (= PST + 8 h)", 600)}
{fig(SS + "A-02_wireshark_4445_beacon_syn_bursts.png", "A-02 – Wireshark: 150 SYNs to 192.168.1.87:4445 in bursts of 10, ~32 s apart (UTC shown)", 600)}
<h2>Key frames (annotated PCAP)</h2>
{table(["Frame", "Time PST", "Comment"], [
    ["3949", "10:41:48.53", "MailHog API JSON carries base64 PE header of the attachment"],
    ["6237", "10:41:49.10", "first lost segment on 8025 – response not dissected later"],
    ["50967", "10:42:14.90", "GET …/mime/part/1/download (EXE download)"],
    ["71175", "10:43:04.43", "first SYN victim → 192.168.1.87:4444"],
    ["71374", "10:43:08.68", "SYN/ACK for second session (51159)"],
    ["72410", "10:43:14.28", "first > 1000 B segment victim → attacker"],
    ["73053 / 73054", "10:43:19.20", "first 4445 SYN and its RST"],
    ["333231", "10:49:44.24", "last > 1000 B segment victim → attacker"],
    ["365090", "10:50:52.99", "last 4445 SYN"],
])}
{W1W3}
"""


def zeek_section(h="h2"):
    """Zeek run on PC1_V (WSL1) - real console screenshots Z-01..Z-10, logs in exports/zeek/"""
    Z = SS + "zeek/"
    return f"""
<{h}>Zeek analysis of the three captures (Zeek 9.0.2 on PC1_V, WSL1)</{h}>
<p><b>How it was run.</b> On 4 Dec 2026 the official <code>zeek-lts-core</code> 9.0.2 package (Zeek project repository) was installed in WSL1 Ubuntu 24.04 (Canonical rootfs) on the victim PC1_V, by team decision. Zeek read copies of the PCAPs from the VirtualBox share offline: <code>zeek -C -r &lt;pcap&gt; local 'Site::local_nets += {{ 192.168.1.0/24 }}'</code>. It read all 369,333 packets of the attack capture; Zeek's own capture-loss estimate is 0.03 % or less. This is not the same measure as dumpcap's counter (33.4 % of packets dropped by the driver, W-E01): Zeek only counts gaps in data that was later acknowledged inside the packets it read. The :4444 streams have no lost segment in either tool (W-E28). Logs: <code>exports/zeek/&lt;capture&gt;/</code>, scripts in <code>exports/zeek/scripts/</code>. Zeek only parses packets; the malware stays defanged. Running an analysis tool on the infected host is not normal practice; an analyst VM is better.</p>
{vt(["Zeek check", "Attack 3 Dec", "Clean attack day", "Clean W1", "Verdict"], [
    ["Connections in conn.log", "251", "91", "746", "C"],
    ["Connections with 192.168.1.87", "160", "0", "0", "C"],
    [":4445 (PowerShell retry loop)", "150, all REJ (refused)", "0", "0", "C"],
    [":4444 (Meterpreter)", "2 sessions (S1); victim sent 272.77 MB, received 0.99 MB", "0", "0", "C"],
    [":8025 (MailHog)", "8 connections; 7 were already open when the capture started (no SYN, state OTH)", "0", "0", "C"],
    ["DNS", "18 queries, 6 NXDOMAIN, longest name 34 chars", "18 queries", "225 queries", "C"],
    ["EXE download in http.log / files.log", "Not logged: only the MailHog websocket upgrade (101) is in http.log; files.log has no executable", "–", "–", "N"],
    ["notice.log", "none", "none", "10 SSL::Invalid_Server_Cert (missing issuer certificate, benign)", "C"],
    ["weird.log", "8 (TCP misorder / hole)", "8", "15", "C"],
])}
<p><b>Zeek vs Wireshark.</b> The C2 and exfiltration findings match: 150 refused :4445 attempts and two :4444 sessions. Zeek gives 272.77 MB victim &rarr; attacker, Wireshark 273.85 MB. Zeek counts sequence space without retransmitted bytes, while Wireshark sums every TCP payload, retransmissions included. {V['I']} Zeek did <b>not</b> log the EXE delivery. Edge's MailHog connections were opened before the capture started, so Zeek never saw their start and did not parse their HTTP. Wireshark dissects each packet and shows the download (frame 50967). {V['C']} For those 7 connections Zeek's byte counts come from sequence numbers and are not reliable: 316 MB on :8025 in Zeek vs 57.50 MB of payload in Wireshark. {V['I']} <b>Lesson:</b> start the sensor before the victim opens the browser.</p>
{fig(Z + "Z-01_pc1v_wsl_zeek_overview_attack.png", "Z-01 – PC1_V console: Zeek 9.0.2 in WSL1 (Linux 4.4.0-19041-Microsoft), run command, 369,333 packets, capture loss, logs", 600)}
{fig(Z + "Z-02_pc1v_wsl_zeek_run_all_three_pcaps_rc0.png", "Z-02 – end of the run: Zeek finished all three captures with rc=0 (RUN_OK)", 600)}
{fig(Z + "Z-03_pc1v_zeek_attack_conn_top_peers_and_87.png", "Z-03 – attack conn.log: top peers by bytes, 4444 = 272.77 MB out; connections to .87: 4444 S1 2, 4445 REJ 150, 8025 OTH 6 / S1 1 / SF 1", 600)}
{fig(Z + "Z-10_pc1v_zeek_attack_mailhog_conns_started_before_capture.png", "Z-10 – every :8025 connection: 7 of 8 have no SYN in their history (already open when the capture started 10:41:46)", 600)}
{fig(Z + "Z-05_pc1v_zeek_attack_http_to_87.png", "Z-05 – attack http.log to .87: only the MailHog websocket upgrade (101); the EXE download is not in Zeek", 600)}
{fig(Z + "Z-06_pc1v_zeek_attack_files_weird_notice.png", "Z-06 – attack files.log has no executable; weird.log 8 TCP misorder/hole; no notice.log", 600)}
{fig(Z + "Z-04_pc1v_zeek_attack_dns.png", "Z-04 – attack dns.log: 18 queries, 6 NXDOMAIN, longest name 34 chars, no tunneling pattern", 600)}
{fig(Z + "Z-07_pc1v_zeek_clean_attackday_conn.png", "Z-07 – clean attack-day capture: same Microsoft/Splunk peers, 0 connections to 192.168.1.87", 600)}
{fig(Z + "Z-08_pc1v_zeek_clean_w1_conn.png", "Z-08 – clean W1 capture: 0 connections to 192.168.1.87", 600)}
{fig(Z + "Z-09_pc1v_zeek_clean_w1_files_weird_notice.png", "Z-09 – clean W1: 10 SSL::Invalid_Server_Cert notices (benign), weird.log only TCP/QUIC noise", 600)}
"""


def phases():
    return f"""
<h2>Phase A – Network only (W1–W3, Wireshark / IDS / Zeek)</h2>
{W1W3}
{zeek_section("h3")}
<h2>Phase B – Delivery</h2>
<p>MailHog web UI (GET / 10:41:53, message 10:42:07) → attachment download 10:42:14 → first execution 10:42:36 (22 s later). Server Date header 10:42:06 vs PCAP 10:42:14 (Kali clock behind the capture clock). {V['C']} Edge launched the file 4 times (8468 medium, 9132 high, 3812 medium, 9692 high); two elevated instances ran the full chain → <b>2 chains, not merged</b>. {V['C']}</p>
{fig(SS + "A-01_wireshark_annotated_key_frames_download.png", "A-01 – delivery frames in Wireshark: frame 50967 is the EXE download (UTC shown)", 600)}
{fig(SS + "W-E10_wireshark_c2_stream24_stage_MZARUH.png", "W-E10 – the Meterpreter stage (MZARUH) arriving on :4444 at 10:43:11 (T1105, T1620)", 600)}
<h2>Phase C – Host (PC1_V, read-only)</h2>
{vt(["Stage", "Evidence", "Source", "Verdict"], STAGES)}
<p>Every host stage below was investigated in Splunk (index <b>depi</b>, 3 Dec 10:30–11:00 PST) and is shown with its own search: what ran, when, by which process.</p>
{fig(SS + "S-05_splunk_defender_tamper_and_rtp_state.png", "S-05 – Stage 1: Defender Tamper Protection blocks and real-time protection state in Splunk", 600)}
{fig(SS + "D-30_splunk_B2_self_migration_delete.png", "D-30 – Stage 2: copy to %APPDATA%\\...\\WinRarUpdate.exe (Sysmon 11, 10:42:40) and cmd timeout /t 2 &amp; del of the original (10:42:41, 10:42:53)", 600)}
{fig(SS + "D-31_splunk_B3_ransom_note_created.png", "D-31 – Stage 3: README_Black_Eagle.txt created twice by WinRarUpdate.exe (the .locked renames are not file-create events)", 600)}
{fig(SS + "IR/IR-05_PC1_V_recovery_locked_files_restored.png", "IR-05 – Stage 3 proof: XOR 0x5A restores the six .locked files; PDF hash = original", 560)}
{fig(SS + "D-32_splunk_B4_decoy_installer.png", "D-32 – Stage 4: winrar-x64-701.exe written to Temp (10:42:53), started twice, then runs the WinRAR setup", 600)}
{fig(SS + "D-33_splunk_B5_netsh_firewall_rules.png", "D-33 – Stage 5: the 4 netsh add-rule commands at 10:42:41 and Firewall event 2097 for each new rule", 640)}
{fig(SS + "D-34_splunk_B6_run_key_task_getsystem.png", "D-34 – Stages 6 and 7c: Run key, logon task (HIGHEST) and the getsystem service rylubd with its named pipe", 640)}
{fig(SS + "D-35_splunk_B7_tcpclient_and_unbacked_calltrace.png", "D-35 – Stages 7b and 2b: PowerShell TCPClient loop to :4445; pid 9624 opened processes from unbacked memory (436 events, 10:46:16–17)", 600)}
{fig(SS + "A-02_wireshark_4445_beacon_syn_bursts.png", "A-02 – Stage 7b on the wire: 150 SYNs to 192.168.1.87:4445 in bursts of 10, about 32 s apart (UTC shown)", 600)}
<p class='small'>Payload SHA256 8166b83c…84e6 (4,255,744 B, unsigned). Sysmon's local log kept only events after 10:50:22 (EID 12 flood) – host Sysmon facts come from Splunk. Older firewall-rule copies date from 25 Nov–2 Dec runs.</p>
<h2>Phase D – SIEM / SOAR / threat intel</h2>
{splunk_section()}
<h2>Phase D – AI-assisted triage (W4)</h2>
{W4}
"""


# ------------------------------------------------------------------ final report
exec_sum = f"""
<h2>Executive summary</h2>
<p>On 3 December 2026 at 10:42 PST the lab workstation PC1_V ran a fake "WinRAR update" delivered as an email attachment from the lab mail server on the attacker host. Within five seconds it tried to switch off Microsoft Defender, opened the firewall, made itself start at every logon, encrypted 6 files and left a ransom note. It then opened two remote-control (Meterpreter) sessions to the attacker, gained SYSTEM rights, opened the credential store process (lsass) and sent <b>273.85 MB</b> to the attacker. A second backdoor (PowerShell) kept trying another port every 32 seconds.</p>
<table><tr><th>Result</th><th>Detail</th></tr>
<tr><td>Attack stages proven</td><td>7 of 7 lab stages {V['C']} (content of the upload {V['N']})</td></tr>
<tr><td>Time to first alert</td><td>58 s (threat-intel alert 10:43:34); 6 of 9 alerts fired, 3 missed (now fixed or explained)</td></tr>
<tr><td>Defender</td><td>Tamper Protection blocked 12 disable attempts; no malware detection</td></tr>
<tr><td>Network IDS</td><td>Live sensor blind (placement); offline replay with 3 new rules detects delivery, C2 and exfiltration, 0 false positives on 2 clean sets</td></tr>
<tr><td>SOAR</td><td>18 Shuffle runs FINISHED; 6 alerts lost to webhook timeouts (no retry)</td></tr>
<tr><td>Status</td><td><b>Not contained</b> at 11:31 – containment is the owner's decision</td></tr></table>
<p><b>Top actions:</b> (1) isolate PC1_V and remove the persistence; (2) give Suricata a mirror port so it sees workstation traffic; (3) add retry to the Splunk → Shuffle webhook and fix clocks.</p>
{fig(AS + "chart_attack_vs_alerts.png", "Figure – attack actions vs Splunk alerts (PST)")}
"""


# ------------------------------------------------------------------ final-report update (3-4 Dec: deep investigation, containment, detection pipeline)
STAGES_F = [list(r) for r in STAGES]
for r in STAGES_F:
    if r[0].startswith("2b"):
        r[0] = "2b Process access burst"; r[1] = "No CreateRemoteThread by the payload; at 10:46:16 pid 9624 opened 118 processes (masks 0x1000/0x1400/0x1410, incl. lsass ×4) from code in unbacked memory – the pattern of Meterpreter 'ps'"; r[2] = "Sysmon 8/10 (436 events)"; r[3] = "I"
    if r[0].startswith("4 "):
        r[1] += "; byte-identical to a PE stored in the dropper's .data section (not a resource)"
TIMELINE_F = TIMELINE + [
    ["20:24:42–20:34:30", "PC1_V (IR script)", "Containment: evidence, attacker blocked, 4 malicious processes stopped, persistence + 82 firewall rules removed, 6 files restored, verified clean", "C"],
    ["4 Dec 08:12:53", "Suricata (live)", "Rules 9100101–104 (rev 2) loaded on the live sensor, 0 failed", "C"],
    ["4 Dec 08:25:04–08:26:06", "Splunk → Shuffle", "Pipeline test of the new detections: 8 alerts, HTTP 200, 8 runs FINISHED", "C"],
]
MITRE_F = []
for r in MITRE:
    r = list(r)
    if r[1].startswith("T1003.001"):
        r[2] = "lsass opened ×4 at 10:46:16 with the same mask as 117 other processes; no dump file, no credential use seen"; r[4] = "N"
    MITRE_F.append(r)
MITRE_F += [
    ["Defense Evasion", "T1620 Reflective Code Loading", "Meterpreter DLL stage 'MZARUH' sent in clear on :4444 at 10:43:11", "PCAP, Suricata 9100101", "C"],
    ["Defense Evasion", "T1055 Process Injection (self)", "VirtualAlloc + CreateThread imported; 436 accesses from unbacked memory", "Static analysis, Sysmon 10", "I"],
    ["Discovery", "T1057 Process Discovery", "118 processes opened in 1 s at 10:46:16", "Sysmon 10", "I"],
]
GAPS_F = []
for g in GAPS:
    g = list(g)
    if g[0] == "Attack still active":
        g = ["Attack still active (3 Dec 11:31)", "Sessions were up at 11:31", "Contained 20:24–20:34: blocked, eradicated, files restored, verified clean (containment report)", "C"]
    if g[0] == "Delivery not alerted by IDS":
        g[2] += "; 4 Dec: + 9100101–104 for stage, gophish mail, 4445 loop, large upload (live)"
    GAPS_F.append(g)
GAPS_F.insert(2, ["B2, B4, B7 had no alert (3 Dec)", "Self-delete, decoy from Temp, TCPClient shell, unbacked-memory burst only visible by manual search", "4 alerts added 4 Dec: attack 1 row each, clean 0, delivered to Shuffle", "C"])
REMED_F = """<ol>
<li><b>Done – contained 3 Dec 20:24–20:34 PST:</b> attacker blocked (IR-* firewall rules), PIDs 9624, 4680, 11272, 9860 stopped, Run value, task and 82 firewall rules removed, decoy quarantined defanged, 6 files restored by XOR 0x5A, verified clean (containment report).</li>
<li><b>Done – detection 4 Dec:</b> 4 Suricata rules live and 4 Splunk alerts with the Shuffle webhook; every behaviour now has an alert (detection pipeline report).</li>
<li><b>Still to do:</b> move PC1_V off the bridged Wi-Fi (internal network) and re-image it before reuse, because SYSTEM was obtained and earlier runs date back to 21 Nov.</li>
<li><b>Credentials:</b> reset the Soso password – lsass was opened, a dump is not proven.</li>
<li><b>Visibility:</b> SPAN/mirror for Suricata (live sensor sees only its own host); Sysmon config with include rules; SACL on user folders; fix time sync; local SOAR or webhook retry (two more DNS failures 4 Dec 01:05/01:10); deploy TheHive.</li>
</ol>"""
UPDATE_F = f"""
<h2 class='pb'>8. Update 3–4 December: deep investigation, containment and detection pipeline</h2>
<p>Three later reports deepen and act on this investigation: the deep Wireshark and Splunk reports, the containment report and the detection pipeline report. Their main results are summarised here.</p>
{vt(["Item", "Result", "Report", "Verdict"], [
    ["7 designed behaviours", "Each checked in Splunk: 7 happened; Defender disable attempted 4 times but blocked by Tamper Protection", "Deep Splunk", "C"],
    ["Decoy installer", "Genuine signed WinRAR 7.01, byte-identical to a PE in the dropper's .data section", "Deep Splunk", "C"],
    ["lsass", "Opened with mask 0x1410 like 117 other processes in one second (process listing); no dump seen", "Deep Splunk", "N"],
    ["Phishing kit", "MailHog message carries X-Mailer: gophish; the campaign also targeted a second mailbox", "Deep Wireshark", "C"],
    ["Meterpreter stage", "DLL stage 'MZARUH' visible in clear at 10:43:11 on both :4444 sessions", "Deep Wireshark", "C"],
    ["4445 loop", "30 attempts × 5 SYN = 150, sent as 15 bursts every 32.2 s", "Deep Wireshark", "C"],
    ["Containment", "3 Dec 20:24–20:34: 2 live Meterpreter sessions cut, persistence and 82 rules removed, 6 files restored (PDF hash = original), all checks clean", "Containment", "C"],
    ["Defender during containment", "Quarantined WinRarUpdate.exe at 20:25 right after it was read (Trojan:Win32/Suloc.I!cl)", "Containment", "C"],
    ["New IDS rules", "9100101–104 fire only on the attack (clean ×2 = 0); 9100104 tuned from 5,552 alerts to 1; live on the sensor", "Pipeline", "C"],
    ["New Splunk alerts", "B2 self-delete, B4 exe in Temp, B7 TCPClient shell, B7b unbacked burst: attack 1 row each, clean 0", "Pipeline", "C"],
    ["Splunk → Shuffle", "8 test alerts, HTTP 200, 8 FINISHED runs with full incident records", "Pipeline", "C"],
])}
{fig(SS + "IR/IR-06_PC1_V_verification_clean.png", "IR-06 – PC1_V after containment: no malicious process, persistence or rules; 4444 unreachable", 560)}
{fig(SS + "P/P-03_suricata_replay_rev2_tuned_alerts_per_pcap.png", "P-03 – New Suricata rules: alerts on the attack capture, 0 on both clean captures", 560)}
{fig(SS + "P/P-17_shuffle_run_debugger_host_browser_8_runs.png", "P-17 – Shuffle: 8 FINISHED runs from the 4 Dec pipeline test (UTC)", 560)}
{fig(SS + "P/P-15_shuffle_run_B2_incident_record.png", "P-15 – Incident record built by Shuffle for the B2 alert", 560)}
"""
exec_sum_F = exec_sum.replace(
    "<tr><td>Status</td><td><b>Not contained</b> at 11:31 – containment is the owner's decision</td></tr></table>",
    "<tr><td>Status</td><td>Not contained at 11:31; <b>contained 3 Dec 20:24–20:34</b> and verified clean {C}</td></tr>"
    "<tr><td>Detection (4 Dec)</td><td>+4 Suricata rules live, +4 Splunk alerts; 8 test alerts reached Shuffle; all 7 behaviours now alert {C}</td></tr></table>".replace("{C}", V['C'])
).replace(
    "<p><b>Top actions:</b> (1) isolate PC1_V and remove the persistence; (2) give Suricata a mirror port so it sees workstation traffic; (3) add retry to the Splunk → Shuffle webhook and fix clocks.</p>",
    "<p><b>Top actions:</b> (1) move PC1_V to an internal network and re-image it; (2) give Suricata a mirror port so it sees workstation traffic; (3) add retry to the Splunk → Shuffle webhook and fix clocks.</p>")
assert exec_sum_F.count("contained 3 Dec") == 1 and "re-image it" in exec_sum_F

# ---- final report: every table row names the screenshot that proves it (figure IDs; all listed in the evidence index)
TL_FIG = ["Z-10", "A-01", "W2-02", "A-01, W-E07", "S-03", "S-05, D-21", "D-30, D-31, D-33", "D-34", "S-03", "D-32",
          "D-35", "Z-03, W-E04", "D-21", "A-02", "D-11, D-36", "D-34", "D-17", "D-11", "D-11", "D-35",
          "W2-02", "D-11", "D-11", "W3-02", "A-02", "D-10", "IR-01", "D-14", "D-21", "D-29",
          "IR-02…IR-06", "P-03", "P-17"]
ST_FIG = {"1 ": "S-05, D-21", "1b": "– (state only)", "2 ": "D-30", "2b": "D-35", "3 ": "D-31, IR-05", "4 ": "D-32",
          "5 ": "D-33", "6 ": "D-34", "7a": "Z-03, W-E04", "7b": "D-35, A-02", "7c": "D-34", "7d": "W-E04 (volume only)"}
MI_FIG = {"T1595": "W3-07, W3-08", "T1566": "W-E07, A-01", "T1204": "S-03", "T1059.001": "D-35", "T1059.003": "D-30",
          "T1547": "D-34", "T1053": "D-34", "T1134": "D-34", "T1543": "D-34", "T1562.001": "D-21, S-05", "T1562.004": "D-33",
          "T1036": "D-32, D-33", "T1070": "D-30", "T1564": "D-35", "T1057": "D-35", "T1003": "D-35", "T1571": "Z-03, A-02",
          "T1573": "W-E10", "T1105": "W-E10", "T1041": "W-E04, Z-03", "T1486": "D-31, IR-05", "T1620": "W-E10", "T1055": "D-35"}
IO_FIG = ["W3-01, Z-03", "Z-03, A-02", "W2-04, D-36", "W-E07, D-30", "D-30", "D-32", "D-31, IR-05", "D-34", "D-34", "D-34",
          "D-33", "W-E07", "A-02, Z-03", "– (text only)"]


def with_fig(rows, figs):
    out = []
    for r, f in zip(rows, figs):
        out.append(list(r[:-1]) + [f, r[-1]])
    return out


def stage_fig(r):
    for k, v in ST_FIG.items():
        if r[0].startswith(k):
            return v
    return "–"


def mitre_fig(r):
    for k, v in MI_FIG.items():
        if r[1].startswith(k):
            return v
    return "–"

assert len(TL_FIG) == len(TIMELINE_F) and len(IO_FIG) == len(IOCS)

final = cover("Final Cross-Tool Investigation Report", "Sample WinRAR_Update_v7.01.exe (4,255,744 B) – Wireshark, Suricata, Splunk, Shuffle, Ollama") + exec_sum_F + f"""
<h2 class='pb'>1. Scope, lab and method</h2>
{LAB}
<p>Rules followed: work only inside the lab VMs; sample kept defanged; victim inspected read-only; changes to Server_SPL only after team approval (backups in C:\\NTA\\backup_20261203_124001 and *.before_* files); runs never merged; secrets redacted. TheHive is <b>not deployed</b> in this lab.</p>
<h2>2. Cross-tool timeline (PST)</h2>
<p class='small'>The Evidence column names the screenshot that proves each row (figure IDs in this report, the deep reports or the evidence index).</p>
{vt(["Time", "Tool / source", "Event", "Evidence", "Verdict"], with_fig(TIMELINE_F, TL_FIG))}
<h2>3. Seven attack stages</h2>
{vt(["Stage", "Evidence", "Source", "Screenshot", "Verdict"], with_fig(STAGES_F, [stage_fig(r) for r in STAGES_F]))}
<h2>4. Findings by phase</h2>
{phases()}
<h2>5. MITRE ATT&amp;CK mapping</h2>
{vt(["Tactic", "Technique", "Evidence", "Source", "Screenshot", "Verdict"], with_fig(MITRE_F, [mitre_fig(r) for r in MITRE_F]))}
<h2>6. Indicators of compromise</h2>
{vt(["Type", "Value", "Context", "Screenshot", "Verdict"], with_fig(IOCS, IO_FIG))}
{fig(WK + "W2-04_console_static_pe_report.png", "W2-04 – static check of the defanged sample (never executed): SHA256, size and PE sections", 560)}
{fig(WK + "W3-01_wireshark_ioc_pivot_ip_addr_attacker.png", "W3-01 – Wireshark IOC pivot ip.addr==192.168.1.87: Displayed 54,977 frames", 560)}
<h2>7. Detection engineering (Phase E)</h2>
{detection_pack()}
{fig(SS + "D-13_splunk_new_detections_attack_vs_clean.png", "D-13 – Splunk: the new detections on the attack window vs the clean window", 600)}
{fig(SS + "P/P-12_splunk_all_nta_alerts_table.png", "P-12 – Splunk: all NTA alerts after the 4 Dec additions", 600)}
{UPDATE_F}
<h2>9. Gaps</h2>
{vt(["Gap", "Cause", "Fix", "Verdict"], GAPS_F)}
<h2>10. Remediation and recommendations</h2>
{REMED_F}
<h2>11. Evidence index</h2>
{table(["Evidence", "Location"], [
    ["Attack PCAP + SHA256", "pcap/"], ["Annotated PCAP, filter cheat sheet, protocol map, scan, beacon CSVs", "exports/w1_w3/"],
    ["tshark conversations, HTTP requests, streams", "exports/tshark/"], ["Suricata replays (fast.log, eve.json), server scripts output", "exports/suricata/"],
    ["Splunk exports S-03, S-04, D-11, D-12 + stage analysis", "exports/splunk/"], ["Victim read-only collection", "exports/victim/"],
    ["Screenshots S-01…S-08, D-10…D-29; containment IR-01…IR-06; pipeline P-01…P-19", "screenshots/, screenshots/IR/, screenshots/P/"], ["Containment evidence; pipeline logs and test rows", "exports/IR_containment/, exports/pipeline/"], ["SPL, Suricata, Sigma rules", "detections/"],
    ["Ollama prompts, raw outputs, validation", "W4/"], ["Investigation and decision log", "logs/investigation_log_2026-12-03.md"],
    ["Scripts (stdlib Python, PowerShell)", "scripts/"], ["Defanged samples", "evidence_payload/ (*.MALWARE-EVIDENCE-DO-NOT-RUN)"],
])}
"""
doc("final_report.html", "NTA Final Cross-Tool Report", final)

splunk = cover("Splunk SIEM Report", "index=depi (Windows / Sysmon) and index=network (Suricata) – nta_lab alerts, new detections, Shuffle SOAR") + f"""
<h2>Summary</h2>
<p>Splunk on Server_SPL received the victim's logs without gaps through the attack. Six of nine nta_lab alerts fired, the first one 58 s after the malware started. Three alerts missed: the Defender alert (EID 5013 not covered – fixed) and both Suricata-based alerts (live sensor blind to workstation traffic). Five new detections were tested (attack vs 6.5 clean hours) and applied; all 14 alerts now emit the same fields for Shuffle.</p>
{fig(AS + "chart_attack_vs_alerts.png", "Figure – attack actions vs Splunk alerts (PST)")}
{splunk_section()}
<h2>Detection engineering</h2>
{detection_pack()}
<h2>Splunk-related gaps</h2>
{vt(["Gap", "Cause", "Fix", "Verdict"], [g for g in GAPS if any(k in g[0] for k in ("Defender", "Webhook", "Shuffle", "Clock", "Sysmon", "Port scan", "TheHive", "Live Suricata"))])}
"""
doc("splunk_report.html", "NTA Splunk Report", splunk)

wire = cover("Wireshark / Network Traffic Analysis Report", "W1–W3: baseline, protocol analysis, scan / C2 / exfiltration detection") + f"""
<h2>Summary</h2>
<p>The attack PCAP shows the full network side: lure and EXE download from MailHog :8025, two Meterpreter sessions to :4444 carrying 273.85 MB out of the victim, and a PowerShell reverse shell retrying :4445 every 32.2 s with 0.6 % jitter. No port scan occurred; the existing scan rule 1000008 is a false positive on the W1 file. Live Suricata could not see this traffic; offline replay with new rules detects delivery, C2 and exfiltration with 0 hits on two clean captures.</p>
{wireshark_section()}
{zeek_section()}
<h2>MITRE techniques seen on the network</h2>
{vt(["Tactic", "Technique", "Evidence", "Source", "Verdict"], [m for m in MITRE if "PCAP" in m[3]])}
<h2>Network IOCs</h2>
{vt(["Type", "Value", "Context", "Verdict"], [i for i in IOCS if i[0] in ("IP", "Port", "URL path", "Network pattern", "SHA256")])}
<h2>Suricata detections</h2>
{detection_pack().split("<h3>Sigma")[0].split("<h3>Suricata")[1].join(["<h3>Suricata", ""]) if False else ""}
"""
# Suricata part of the pack only
pack = detection_pack()
sur = pack[pack.index("<h3>Suricata"):pack.index("<h3>Sigma")]
wire = wire.replace("<h2>Suricata detections</h2>\n", "<h2>Suricata detections</h2>\n" + sur)
doc("wireshark_report.html", "NTA Wireshark Report", wire)


# ------------------------------------------------------------------ W1-W4 weekly deliverables (readable versions of the CSV evidence)
import csv as _csv, hashlib, re as _re
def rcsv(path, n=None):
    rows = list(_csv.reader(open(os.path.join(P, path), encoding="utf-8")))
    return rows[0], rows[1:n + 1 if n else None]

h, r = rcsv("exports/w1_w3/W1_filter_cheatsheet_tested.csv")
FILT = table(["Purpose", "Display filter", "Used in", "Baseline frames", "Attack frames", "Attack bytes"], [[x[0], x[1], x[2], f"{int(x[3]):,}", f"{int(x[5]):,}", f"{int(x[6]):,}"] for x in r])
def top(path, n, head):
    _, rr = rcsv(path, n); return table(head, rr)

w1 = cover("Week 1 Deliverable – Traffic Baseline & Protocol Map", "Protocol map · tested filter cheat sheet · annotated PCAP · baseline summary") + f"""
<h2>1. What this document is</h2>
<p>Week 1 asks for a picture of <b>normal</b> traffic so that the attack can be compared with it. Everything here comes from Wireshark/tshark only. The numbers in the tables were counted by the script <code>scripts/w1_w3_analysis.py</code>; the CSV files in <code>exports/w1_w3/</code> are the raw output of that script (you do not need to open them – the tables below show their content).</p>
<h2>2. Baseline summary</h2>
<p>Baseline capture: 28 Nov 2026 03:48:34–04:17:43 PST, 1,749.7 s, 131,969 packets (W1 capture with the attacker's IP removed, because the original W1 file contains traffic of an earlier attack run). {V['C']}</p>
<ul><li>Most bytes: Windows Update downloads over HTTP (2.au.download.windowsupdate.com, 1,095 requests) and QUIC/UDP 443 (Edge, Bing).</li>
<li>DNS: 222 queries to the router resolver; 31 NXDOMAIN (mostly wpad.home – normal Windows proxy discovery).</li>
<li>Lab traffic: Splunk forwarder → 192.168.1.187:9997; 116 unanswered SYNs to 192.168.56.101:8089 (old deployment-server address – misconfiguration, not an attack).</li>
<li>No traffic to 4444, 4445, 8025 or 8080 and no port scan.</li></ul>
{fig(WK + "W1-01_wireshark_baseline_capture_file_properties.png", "W1-01 – Wireshark, Statistics → Capture File Properties: 131,969 packets, 1,749.740 s, capture filter none, SHA256 of the file", 600)}
{fig(WK + "W1-02_wireshark_baseline_protocol_hierarchy.png", "W1-02 – Wireshark, Statistics → Protocol Hierarchy of the baseline: HTTP 69.9 % of bytes (Windows Update), TLS, QUIC, DNS; SMB only as the NetBIOS Browser mailslot", 600)}
{fig(WK + "W1-06_wireshark_baseline_http_requests.png", "W1-06 – Wireshark, baseline, filter http.request: Displayed 1,166, nearly all Windows Update", 600)}
<h2>3. Protocol map – baseline vs attack</h2>
{W1W3.split('<h3>W1 – Tested display-filter')[0].split('</p>', 1)[1]}
<h3>Top destination ports (baseline)</h3>{top("exports/w1_w3/W1_protocol_map_ports_baseline_clean.csv", 10, ["Protocol", "Destination port", "Direction (victim)", "Flows / packets"])}
<h3>Top destination ports (attack)</h3>{top("exports/w1_w3/W1_protocol_map_ports_attack.csv", 10, ["Protocol", "Destination port", "Direction (victim)", "Flows / packets"])}
<h3>Top DNS names (baseline)</h3>{top("exports/w1_w3/W1_dns_queries_baseline_clean.csv", 10, ["Query", "Count"])}
{fig(WK + "W1-04_wireshark_baseline_dns_queries.png", "W1-04 – Wireshark, baseline, filter dns.flags.response==0: Displayed 222 queries", 600)}
<h3>Top TLS server names (baseline)</h3>{top("exports/w1_w3/W1_tls_sni_baseline_clean.csv", 10, ["SNI", "ClientHellos"])}
{fig(WK + "W1-05_wireshark_baseline_tls_sni.png", "W1-05 – Wireshark, baseline, filter tls.handshake.type==1: Displayed 98 ClientHellos with their SNI", 600)}
<h3>HTTP hosts (attack day)</h3>{top("exports/w1_w3/W1_http_hosts_attack.csv", 10, ["Host", "Server IP", "Requests"])}
<p>Attack-day DNS also shows SmartScreen look-ups (nav-/dl-/app-edge.smartscreen.microsoft.com, checkappexec.microsoft.com) around the download – Windows checked the file's reputation and still let it run. {V['I']}</p>
<h2>4. Filter cheat sheet (all 28 filters tested on both captures)</h2>
{FILT}
{fig(WK + "W1-10_wireshark_filter_syn_only_baseline.png", "W1-10 – the same SYN-only filter on the baseline: Displayed 641 (compare W1-09 on the attack: 219)", 600)}
<h2>5. Annotated PCAP</h2>
<p>File <code>exports/w1_w3/W1_annotated_attack_2026-12-03.pcapng</code> (made with <code>editcap -a</code>). Open it in Wireshark and type <code>frame.comment</code> in the filter bar to see the 10 key frames.</p>
{fig(SS + "A-01_wireshark_annotated_key_frames_download.png", "A-01 – the annotated frames in Wireshark (UTC shown = PST + 8 h)", 600)}
<h2>6. Week 1 syllabus checklist</h2>
{vt(["Syllabus item", "Where it is shown", "Verdict"], [
    ["OSI / TCP-IP layers", "Protocol Hierarchy (W1-02) is the layer stack: Ethernet → IPv4 → TCP/UDP → HTTP/TLS/QUIC/DNS", "C"],
    ["IP addressing and subnetting", "Endpoints limited to 192.168.0.0/16 (W1-07, W1-15): lab LAN 192.168.1.0/24 (mask 255.255.255.0, 254 hosts): router .1, victim .152, attacker .87, Splunk .187, broadcast .255; 192.168.56.0/24 is an old host-only network (.101 never answers)", "C"],
    ["HTTP, DNS", "W1-06 (1,166 HTTP requests), W1-04 (222 DNS queries)", "C"],
    ["SMTP, SMB, SSH, RDP", "Filter smb or smb2 or ssh or rdp or smtp or ftp: 2 frames on the baseline, 1 on the attack – all NetBIOS Browser Host Announcements; no SMTP/SMB file sharing/SSH/RDP/FTP (W1-16, W1-17). Mail was read over HTTP 8025", "C"],
    ["Capture filters vs display filters", "BPF capture filter accepted (W1-20); display syntax rejected as a capture filter (W1-21); 28 display filters tested (section 4)", "C"],
    ["TCP three-way handshake", "SYN → SYN/ACK → ACK of the first C2 session, frames 71175–71177 (W1-18)", "C"],
    ["Browsing and DNS traffic", "TLS ClientHello SNI (W1-05), DNS queries (W1-04)", "C"],
    ["File transfer traffic", "Windows Update downloads over HTTP (206 Partial Content, octet-stream) on the baseline (W1-19); the attack EXE download (W-E07)", "C"],
    ["Deliverables", "Protocol map (section 3), filter cheat sheet (section 4), annotated PCAP (section 5), baseline summary (section 2)", "C"],
])}
{fig(WK + "W1-07_wireshark_baseline_endpoints_lan_192_168.png", "W1-07 – Wireshark, Statistics → Endpoints (IPv4) limited to 192.168.0.0/16, baseline", 600)}
{fig(WK + "W1-15_wireshark_attack_endpoints_lan_192_168.png", "W1-15 – the same on the attack day: .87 (attacker), .152 (victim), .187 (Splunk), .255 (broadcast), 192.168.56.101", 600)}
{fig(WK + "W1-16_wireshark_baseline_smb_ssh_rdp_smtp_ftp.png", "W1-16 – baseline, filter smb or smb2 or ssh or rdp or smtp or ftp or ftp-data: Displayed 2 (Browser Host Announcements)", 600)}
{fig(WK + "W1-17_wireshark_attack_smb_ssh_rdp_smtp_ftp.png", "W1-17 – attack capture, same filter: Displayed 1 (Browser Host Announcement)", 600)}
{fig(WK + "W1-18_wireshark_attack_tcp_three_way_handshake.png", "W1-18 – TCP three-way handshake of the first C2 session (SYN, SYN/ACK, ACK)", 600)}
{fig(WK + "W1-19_wireshark_baseline_file_transfer_http.png", "W1-19 – file transfer on the baseline: Windows Update content over HTTP (Displayed 60)", 600)}
"""
doc("W1_baseline_protocol_map.html", "W1 Deliverable", w1)

w2 = cover("Week 2 Deliverable – Protocol Analysis, IDS Review & IOCs", "Delivery over HTTP · Suricata alert review · IOC list · PCAP evidence") + f"""
<h2>1. Protocol analysis of the delivery</h2>
<p>The victim opened the MailHog web mail (http://192.168.1.87:8025) at 10:41:53, read the message at 10:42:07 and downloaded the attachment at 10:42:14 (frame 50967). The server answered with <code>Content-Disposition: attachment; filename="WinRAR_Update_v7.01.exe"</code> and <code>Content-Type: application/x-msdos-program</code>; the body starts with <code>MZ</code> (a Windows program). {V['C']}</p>
<p>The MailHog JSON API had already sent the attachment base64-encoded (<code>TVqQAAMAAAAEAAAA</code> = "MZ" header) at 10:41:48 (frame 3949) – 26 s before the download. {V['C']}</p>
<p>No GoPhish traffic (no <code>rid=</code>, no :8080) in this run. {V['C']}</p>
{fig(SS + "W-E05_wireshark_gophish_email_frames.png", "W-E05 – Wireshark: the lure e-mail frames in MailHog", 600)}
{fig(SS + "W-E08_wireshark_all_http_requests.png", "W-E08 – Wireshark: every HTTP request of the attack day; the only one to the attacker is the MailHog download", 600)}
{fig(SS + "W-E09_wireshark_lure_link_host_never_contacted.png", "W-E09 – Wireshark: no traffic to the GoPhish link host or :8080", 600)}
<h2>2. Suricata alert review</h2>
<p><b>Live sensor:</b> 0 alerts for this attack – it only sees traffic to/from 192.168.1.187 (12,927 events, none between the victim and attacker). {V['C']}</p>
<p><b>Offline replay of the attack PCAP:</b></p>
{table(["SID", "Alert", "Count", "First (PST)", "Assessment"], [
    ["1000001", "Internal connection to TCP/4444", "2", "10:43:11", "True positive – Meterpreter"],
    ["1000006", "Repeated SYNs to uncommon port", "2", "10:43:53", "True positive – 4445 loop"],
    ["1000002", "Repeated refused connections 4445", "2", "10:43:54", "True positive – 4445 closed"],
    ["1000005", "Large outbound > 500 KB", "1", "10:46:51", "True positive – exfil on 4444"],
    ["ET Open", "(all rules)", "0", "–", "No signature for this lab malware"],
    ["1000003", "EXE download URI ends .exe", "0", "–", "Missed: URI ends /download"],
])}
<p>False-positive test: both clean captures (attack day and W1 without the attacker) gave <b>0 alerts</b>. The original W1 file gave 36 alerts because it is not clean; 8 of them are rule 1000008 'port scan' on a retry storm (false positive, see W3). {V['C']}</p>
{fig(WK + "W2-02_console_suricata_fast_log_attack.png", "W2-02 – Suricata's own fast.log from the offline replay of the attack PCAP: the 7 alerts", 640)}
{fig(WK + "W2-03_console_suricata_alert_counts_per_capture.png", "W2-03 – alert count in each fast.log: 7 on the attack, 0 on both clean captures, 36 on the original (not clean) W1 file", 600)}
<h2>3. IOC list</h2>
{vt(["Type", "Value", "Context", "Verdict"], IOCS)}
{fig(WK + "W2-04_console_static_pe_report.png", "W2-04 – static check of the defanged sample (never executed): SHA256, size and PE sections – source of the file IOCs", 600)}
{fig(WK + "W3-01_wireshark_ioc_pivot_ip_addr_attacker.png", "W3-01 – Wireshark IOC pivot ip.addr==192.168.1.87: Displayed 54,977 frames", 600)}
<h2>4. PCAP evidence</h2>
{wireshark_section().split('<h3>W1 – Protocol map')[0]}
<h2>5. Week 2 syllabus checklist</h2>
{vt(["Syllabus item", "Where it is shown", "Verdict"], [
    ["HTTP analysis", "Delivery over HTTP 8025 (W-E05, W-E07, W-E08)", "C"],
    ["DNS analysis", "18 queries on the attack day; NXDOMAIN only for reverse look-ups and wpad.home (W2-06)", "C"],
    ["SMB analysis", "No SMB sessions – only Browser announcements (W1-16, W1-17)", "C"],
    ["TLS metadata", "8 ClientHellos on the attack day, SNI = Bing, SmartScreen, WNS; no TLS to the attacker (W2-05)", "C"],
    ["TCP streams", "Follow TCP Stream of the C2 (W-E11), stream 24 stage (W-E10)", "C"],
    ["Unusual ports", "4444, 4445, 8025 only on the attack day (W1-08, W-E21)", "C"],
    ["High-frequency beaconing", "15 bursts, 32.2 s, 0.6 % jitter (A-02, W3 report)", "C"],
    ["Unexpected destinations", "192.168.1.87 is the only new internal peer (W1-15)", "C"],
    ["DNS tunneling", "Filter TXT/NULL or name > 40 chars: Displayed 0 (W2-07)", "C"],
    ["Large outbound transfers", "273.85 MB victim → attacker on 4444 (W-E04, W3-02)", "C"],
    ["Zeek logs", "Zeek 9.0.2 on PC1_V (WSL1): conn, dns, http, files, notice, weird for the 3 captures (section 6, Z-01…Z-10); C2 and exfil match Wireshark, the EXE delivery was not logged by Zeek", "C"],
    ["Suricata alert review", "fast.log 7 alerts on the attack, 0 on clean captures (W2-02, W2-03)", "C"],
])}
{fig(WK + "W2-05_wireshark_attack_tls_clienthello_sni.png", "W2-05 – Wireshark, attack capture, tls.handshake.type == 1: 8 ClientHellos with their SNI", 600)}
{fig(WK + "W2-06_wireshark_attack_dns_nxdomain.png", "W2-06 – dns.flags.rcode == 3: 6 NXDOMAIN answers (reverse look-ups and wpad.home)", 600)}
{fig(WK + "W2-07_wireshark_attack_dns_tunnel_check.png", "W2-07 – dns.qry.type == 16 or == 10 or name length > 40: Displayed 0 – no DNS tunneling", 600)}
{zeek_section().replace("<h2>Zeek analysis", "<h2>6. Zeek analysis", 1)}
"""
doc("W2_protocol_ids_iocs.html", "W2 Deliverable", w2)

w3 = cover("Week 3 Deliverable – Scan, C2 & Exfiltration Detection", "Scan detection · C2/exfiltration analysis · MITRE mapping · beaconing/exfil detection logic") + f"""
{W1W3[W1W3.index('<h3>W3 – Scan'):]}
<h3>Scan detection detail</h3>
{top("exports/w1_w3/W3_scan_detection_syn_fanout.csv", None, ["PCAP", "Source IP", "SYNs", "Distinct dst ports", "Distinct dst hosts", "Max ports in 10 s", "First PST", "Last PST", "Verdict"])}
<h3>Beacon bursts</h3>
{top("exports/w1_w3/W3_beacon_4445_bursts.csv", None, ["Burst", "Start PST", "SYNs", "Burst duration (s)", "Interval from previous (s)"])}
{fig(SS + "A-02_wireshark_4445_beacon_syn_bursts.png", "A-02 – the 4445 SYN bursts in Wireshark (UTC shown)", 600)}
<h2>MITRE ATT&amp;CK mapping (whole attack)</h2>
{vt(["Tactic", "Technique", "Evidence", "Source", "Verdict"], MITRE)}
<p class='small'>Each row names its evidence source. Network rows are shown in the figures above and in the Wireshark reports (W-E05–W-E21); host rows are shown in the Splunk reports (S-03, B1–B7). Two key ones:</p>
{fig(SS + "W-E10_wireshark_c2_stream24_stage_MZARUH.png", "W-E10 – T1571/T1105: the Meterpreter stage (MZARUH) arriving on port 4444", 600)}
{fig(SS + "W-E21b_wireshark_4445_syn_only_count.png", "W-E21b – T1059.001: 150 SYNs of the PowerShell reverse-shell loop to 4445", 600)}
<h2>Week 3 syllabus checklist</h2>
{vt(["Syllabus item", "Where it is shown", "Verdict"], [
    ["Nmap scanning", "No SYN fan-out (max 4 ports per source in 10 s) and no Nmap probe signatures (W3-07, W3-08)", "C"],
    ["OS fingerprinting", "No ICMP echo/timestamp probes, no NULL/XMAS/FIN packets (W3-07, W3-08)", "C"],
    ["Service enumeration", "No connections to many services; 4444/4445/8025 only (W1-08, W-E21)", "C"],
    ["C2 beaconing", "4445 loop 32.2 s / 0.6 % jitter; Meterpreter on 4444 (A-02, W-E10)", "C"],
    ["DGA", "Attack day: 11 distinct names, all Microsoft/Bing; NXDOMAIN only reverse look-ups and wpad (W2-06, W-E24)", "C"],
    ["Data exfiltration", "273.85 MB out on 4444 (W3-02, W-E04); content encrypted", "C"],
    ["Web shell traffic", "Every HTTP request is GET; no POST to script pages (W3-09)", "C"],
    ["MITRE: Reconnaissance, Discovery, C2, Exfiltration", "Mapping table above (Recon not observed; T1057 Inferred; T1571/T1573/T1105; T1041)", "C"],
    ["Detection logic for beaconing / exfiltration", "SPL above; Suricata 9100103/9100104 in the Detection Pipeline report", "C"],
])}
{fig(WK + "W3-09_wireshark_attack_web_shell_check_non_get.png", "W3-09 – http.request and http.request.method != GET: Displayed 0 – no POST/PUT, no web-shell commands", 600)}
{fig(SS + "W-E24_wireshark_dns_all.png", "W-E24 – every DNS packet of the attack day: no random-looking (DGA) names", 600)}
"""
doc("W3_scan_c2_exfil_mitre.html", "W3 Deliverable", w3)

w4 = cover("Week 4 Deliverable – AI-Assisted Triage, Findings & Recommendations", "Ollama triage · prompt library · human-validated findings · executive summary · recommendations") + f"""
<h2>1. AI triage with Ollama (local)</h2>{W4}
<h2>2. Prompt library</h2>
""" + table(["ID", "Purpose", "Output"], [[p_["id"], p_["purpose"], p_["format"] or "text"] for p_ in json.load(open(os.path.join(P, "W4", "prompt_library.json"), encoding="utf-8"))["prompts"]]) + f"""
<p>System prompt: <i>"You are a SOC Tier-1 analyst assistant. Use ONLY the evidence given. If something is not in the evidence, say 'not in evidence'. Times are PST. Be concise."</i> Full prompts and raw answers: W4/prompt_library.json, W4/ollama_outputs/.</p>
<h2>3. Human-validated findings</h2>
{fig(WK + "W4-03_console_ollama_P1_output.png", "W4-03 – raw Ollama answer to P1 as saved by scripts/ollama_triage.py: MITRE T1003/T1210 is wrong (correct T1571/T1573)", 560)}
{fig(WK + "W4-04_console_human_validation.png", "W4-04 – W4/human_validation.md: every model claim graded against the evidence", 640)}
{vt(["Stage", "Evidence", "Source", "Verdict"], STAGES)}
{fig(SS + "S-03_splunk_sysmon1_process_tree.png", "S-03 – the stages above as seen in Splunk (Sysmon EID 1 process tree)", 560)}
{exec_sum}
<h2>5. Recommendations</h2>{REMED}
<p>The full investigation is in the Final Cross-Tool Report.</p>
"""
w4 = w4.replace("<h2>Executive summary</h2>", "<h2>4. Executive summary</h2>")
doc("W4_ai_triage_findings.html", "W4 Deliverable", w4)

# ------------------------------------------------------------------ evidence index (every evidence file, what it proves, SHA256)
DESC = {"pcap": "Raw capture of the attack on PC1_V", "exports/w1_w3": "Wireshark/tshark analysis output (W1–W3)", "exports/tshark": "tshark statistics of the attack PCAP",
        "exports/suricata": "Suricata replay alerts (fast.log / eve.json) and Server_SPL script output", "exports/splunk": "Splunk exports (alert runs, definitions, attack-window events)",
        "exports/victim": "Read-only collection from the victim PC1_V", "screenshots": "Screenshot", "detections": "Detection rules (SPL / Suricata / Sigma)", "W4": "Ollama prompts, outputs, validation",
        "logs": "Investigation / decision log", "evidence_payload": "Defanged malware sample – DO NOT RUN"}
rows = []
for top_ in ("pcap", "screenshots", "exports", "detections", "W4", "logs", "evidence_payload"):
    for root, _, files in os.walk(os.path.join(P, top_)):
        for f in sorted(files):
            fp = os.path.join(root, f); rel = os.path.relpath(fp, P).replace("\\", "/")
            if rel.endswith(".sha256") or ".bak_" in f: continue   # working backups are not evidence
            d = next((v for k, v in sorted(DESC.items(), key=lambda kv: -len(kv[0])) if rel.startswith(k)), "")
            if top_ == "screenshots": d = "Screenshot: " + _re.sub(r"^[A-Z]-\d+b?_", "", f[:-4]).replace("_", " ")
            sz = os.path.getsize(fp)
            hsh = hashlib.sha256(open(fp, "rb").read()).hexdigest() if sz < 200_000_000 else "see pcap/*.sha256" if top_ == "pcap" else "(large file)"
            rows.append([rel, d, f"{sz:,}", hsh[:16] + "…" if len(hsh) == 64 else hsh])
open(os.path.join(P, "reports", "evidence_index_sha256.txt"), "w", encoding="utf-8").write("\n".join(f"{r[0]}\t{r[2]}" for r in rows))
ei = cover("Evidence Index", "Every evidence file, what it is, its size and SHA256 prefix") + f"""
<h2>How to read the folders</h2>
{table(["Folder", "What is inside"], [[k, v] for k, v in DESC.items()])}
<p>Screenshot names follow <code>&lt;phase&gt;-&lt;nn&gt;_&lt;tool&gt;_&lt;what&gt;.png</code>: A = network (Wireshark), S = Splunk host analysis, D = SIEM/SOAR detection work.</p>
<h2>All files ({len(rows)})</h2>
{table(["File", "Description", "Bytes", "SHA256 (first 16 hex)"], rows)}
"""
doc("evidence_index.html", "Evidence Index", ei)

# ------------------------------------------------------------------ command / decision log (markdown -> html)
def md2html(md):
    out, tbl, lst = [], [], False
    def inline(t):
        t = E(t); t = _re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t); t = _re.sub(r"`([^`]+)`", r"<code>\1</code>", t); return t
    def flush():
        nonlocal tbl
        if tbl:
            rr = [[c.strip() for c in l.strip().strip("|").split("|")] for l in tbl if not _re.match(r"^\|[\s:|-]+\|$", l.strip())]
            out.append("<table><tr>" + "".join(f"<th>{inline(c)}</th>" for c in rr[0]) + "</tr>" + "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r_) + "</tr>" for r_ in rr[1:]) + "</table>")
            tbl = []
    for line in md.splitlines():
        if line.startswith("|"): tbl.append(line); continue
        flush()
        if lst and not _re.match(r"^\s*(-|\d+\.) ", line): out.append("</ul>"); lst = False
        if line.startswith("# "): out.append(f"<h1>{inline(line[2:])}</h1>")
        elif line.startswith("## "): out.append(f"<h2>{inline(line[3:])}</h2>")
        elif line.startswith("### "): out.append(f"<h3>{inline(line[4:])}</h3>")
        elif _re.match(r"^\s*(-|\d+\.) ", line):
            if not lst: out.append("<ul>"); lst = True
            out.append(f"<li>{inline(_re.sub(r'^\s*(-|\d+\.) ', '', line))}</li>")
        elif line.strip(): out.append(f"<p>{inline(line)}</p>")
    flush()
    if lst: out.append("</ul>")
    return "\n".join(out)
log = cover("Command & Decision Log", "What was done, with which command, and why – in time order") + md2html(open(os.path.join(P, "logs", "investigation_log_2026-12-03.md"), encoding="utf-8").read()) + "<h2 class='pb'>Environment baseline before the attack</h2>" + md2html(open(os.path.join(P, "logs", "baseline_before_attack_2026-12-03.md"), encoding="utf-8").read())
doc("command_decision_log.html", "Command and Decision Log", log)
