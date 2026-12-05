"""W1-W3 network analysis (Wireshark/tshark only, no SIEM data).
Usage: python -I w1_w3_analysis.py <out_dir>
Inputs are fixed lab PCAPs (see PCAPS). Writes CSV/TXT evidence to out_dir and prints a summary.
All times PST (UTC-8). KB = 1000 bytes."""
import collections, csv, datetime as dt, os, re, statistics, subprocess, sys

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
SHARE = r"C:\Users\Fayez\Desktop\New folder\vmshare\pcap"
PCAPS = {
    "attack": r"C:\Users\Fayez\Desktop\prg DEPI\Project\pcap\PC1_V_attack_2026-12-03.pcapng",
    "baseline_clean": os.path.join(SHARE, "clean_W1_no_attacker.pcapng"),
    "baseline_original": os.path.join(SHARE, "baseline_W1.pcapng"),
}
VICTIM, ATTACKER, SIEM = "192.168.1.152", "192.168.1.87", "192.168.1.187"
PST = dt.timezone(dt.timedelta(hours=-8))
out = sys.argv[1]
os.makedirs(out, exist_ok=True)


def pst(epoch):
    return dt.datetime.fromtimestamp(float(epoch), PST).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def run(args):
    r = subprocess.run([TSHARK] + args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout


def fields(pcap, flt, flds):
    a = ["-r", pcap, "-n", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
    if flt:
        a += ["-Y", flt]
    for f in flds:
        a += ["-e", f]
    return [l.split("\t") for l in run(a).splitlines() if l.strip()]


def write(name, header, rows):
    p = os.path.join(out, name)
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(header); w.writerows(rows)
    print(f"  -> {p} ({len(rows)} rows)")


# ---------------------------------------------------------------- 1. filter cheat sheet (one io,stat pass per pcap)
FILTERS = [
    ("Connection attempts (SYN only)", "tcp.flags.syn==1 && tcp.flags.ack==0", "W1 baseline / W3 scan"),
    ("TCP resets", "tcp.flags.reset==1", "W3 scan / refused ports"),
    ("Meterpreter default port", "tcp.port==4444", "W3 C2"),
    ("Reverse-shell port 4445 (any)", "tcp.port==4445", "W3 C2 retry loop"),
    ("SYN to 4445", "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==4445", "W3 beaconing"),
    ("RST from 4445 (refused)", "tcp.srcport==4445 && tcp.flags.reset==1", "W3 beaconing"),
    ("Victim upload to attacker (payload)", "ip.src==192.168.1.152 && ip.dst==192.168.1.87 && tcp.len>0", "W3 exfiltration"),
    ("Any traffic with attacker", "ip.addr==192.168.1.87", "W2 IOC pivot"),
    ("HTTP requests", "http.request", "W1/W2 protocol"),
    ("HTTP download URI", "http.request.uri contains \"/download\"", "W2 delivery"),
    ("HTTP EXE content type", "http.content_type contains \"msdos-program\"", "W2 delivery"),
    ("Attachment header", "frame contains \"Content-Disposition: attachment\"", "W2 delivery"),
    ("Base64 PE header in payload", "frame contains \"TVqQAAMAAAAEAAAA\"", "W2 delivery (MailHog JSON)"),
    ("MailHog web/API", "tcp.port==8025", "W2 delivery"),
    ("GoPhish landing (rid=)", "http.request.uri contains \"rid=\"", "W2 phishing"),
    ("GoPhish/HTTP-alt 8080", "tcp.port==8080", "W2 phishing"),
    ("DNS queries", "dns.flags.response==0", "W1 baseline"),
    ("DNS NXDOMAIN", "dns.flags.rcode==3", "W1/W3 anomalies"),
    ("TLS ClientHello", "tls.handshake.type==1", "W1 baseline"),
    ("QUIC", "quic", "W1 baseline"),
    ("Splunk forwarding 9997", "tcp.port==9997", "W1 expected traffic"),
    ("UF deployment client 8089", "tcp.port==8089", "W1 expected / misconfig"),
    ("ARP", "arp", "W1 L2 baseline"),
    ("ICMP", "icmp", "W1 baseline"),
    ("Capture loss (lost segment)", "tcp.analysis.lost_segment", "Evidence quality"),
    ("Retransmissions", "tcp.analysis.retransmission", "Evidence quality"),
    ("Zero window", "tcp.analysis.zero_window", "Evidence quality"),
    ("Large segments victim->attacker", "ip.src==192.168.1.152 && ip.dst==192.168.1.87 && tcp.len>1000", "W3 exfiltration"),
]


def hexify(flt):
    # io,stat cannot take quoted strings: turn  "text"  into a byte literal 74:65:78:74 (same match semantics for contains)
    return re.sub(r'"([^"]*)"', lambda m: ":".join(f"{b:02x}" for b in m.group(1).encode()), flt)


def iostat(pcap):
    args = ["-r", pcap, "-q", "-z", "io,stat,0," + ",".join(hexify(f) for _, f, _ in FILTERS)]
    txt = run(args)
    row = [l for l in txt.splitlines() if re.match(r"^\|\s*[\d.]+\s*<>", l)]
    if not row:
        print(txt[:2000]); return None
    cells = [c.strip() for c in row[-1].strip("|").split("|")][1:]
    vals = []
    for i in range(0, len(cells) - 1, 2):
        vals.append((int(cells[i]), int(cells[i + 1])))
    return vals


print("[1] filter cheat sheet")
res = {k: iostat(PCAPS[k]) for k in ("baseline_clean", "attack")}
rows = []
for i, (name, flt, use) in enumerate(FILTERS):
    b = res["baseline_clean"][i] if res["baseline_clean"] else ("?", "?")
    a = res["attack"][i] if res["attack"] else ("?", "?")
    if '"' in flt and not flt.startswith("frame "):          # quoted string on a text field: hex literal does not match, count directly
        cnt = {}
        for k in ("baseline_clean", "attack"):
            fr = fields(PCAPS[k], flt, ["frame.len"])
            cnt[k] = (len(fr), sum(int(x[0]) for x in fr if x and x[0].isdigit()))
        b, a = cnt["baseline_clean"], cnt["attack"]
    rows.append([name, flt, use, b[0], b[1], a[0], a[1]])
write("W1_filter_cheatsheet_tested.csv", ["purpose", "display_filter", "used_in", "baseline_frames", "baseline_bytes", "attack_frames", "attack_bytes"], rows)
for r in rows:
    print(f"   {r[0][:38]:38} base={r[3]:>7} attack={r[5]:>7}")
if "--filters-only" in sys.argv:
    sys.exit(0)

# ---------------------------------------------------------------- 2. protocol map (baseline vs attack): ports, DNS, SNI, HTTP hosts
print("[2] protocol map")
for k in ("baseline_clean", "attack"):
    pm = collections.Counter()
    for f in fields(PCAPS[k], "tcp.flags.syn==1 && tcp.flags.ack==0", ["ip.src", "ip.dst", "tcp.dstport"]):
        if len(f) == 3: pm[("tcp", f[2], "out" if f[0] == VICTIM else "in")] += 1
    for f in fields(PCAPS[k], "udp && !icmp", ["udp.dstport", "ip.src"]):
        if len(f) == 2 and f[0]: pm[("udp", f[0], "out" if f[1] == VICTIM else "in")] += 1
    write(f"W1_protocol_map_ports_{k}.csv", ["proto", "dst_port", "direction(victim)", "flows_or_packets"], [[*k2, v] for k2, v in pm.most_common()])
    dns = collections.Counter(f[0].lower() for f in fields(PCAPS[k], "dns.flags.response==0", ["dns.qry.name"]) if f and f[0])
    write(f"W1_dns_queries_{k}.csv", ["query", "count"], dns.most_common())
    sni = collections.Counter(f[0].lower() for f in fields(PCAPS[k], "tls.handshake.type==1", ["tls.handshake.extensions_server_name"]) if f and f[0])
    write(f"W1_tls_sni_{k}.csv", ["sni", "client_hellos"], sni.most_common())
    hh = collections.Counter((f[0], f[1]) for f in fields(PCAPS[k], "http.request", ["http.host", "ip.dst"]) if len(f) == 2)
    write(f"W1_http_hosts_{k}.csv", ["http_host", "server_ip", "requests"], [[a, b, c] for (a, b), c in hh.most_common()])

# ---------------------------------------------------------------- 3. scan detection (SYN fan-out) in every pcap
print("[3] scan detection")
scan_rows = []
for k in ("baseline_original", "attack", "baseline_clean"):
    syn = fields(PCAPS[k], "tcp.flags.syn==1 && tcp.flags.ack==0", ["frame.time_epoch", "ip.src", "ip.dst", "tcp.dstport"])
    by = collections.defaultdict(list)
    for t, s, d, p in (x for x in syn if len(x) == 4):
        by[s].append((float(t), d, p))
    for s, ev in by.items():
        ev.sort()
        ports = {p for _, _, p in ev}; hosts = {d for _, d, _ in ev}
        best, j = 0, 0
        for i in range(len(ev)):                      # max distinct dst ports in any 10 s window
            while ev[i][0] - ev[j][0] > 10: j += 1
            best = max(best, len({p for _, _, p in ev[j:i + 1]}))
        scan_rows.append([k, s, len(ev), len(ports), len(hosts), best, pst(ev[0][0]), pst(ev[-1][0]),
                          "SCAN (>=100 ports/10 s)" if best >= 100 else ("fan-out" if len(ports) >= 20 else "normal")])
scan_rows.sort(key=lambda r: (r[0], -r[5]))
write("W3_scan_detection_syn_fanout.csv", ["pcap", "src_ip", "syn_count", "distinct_dst_ports", "distinct_dst_hosts", "max_ports_in_10s", "first_PST", "last_PST", "verdict"], scan_rows)
for r in scan_rows:
    if r[8] != "normal": print("  ", r)

# ---------------------------------------------------------------- 4. beaconing on 4445 (attack)
print("[4] beaconing 4445")
syn = fields(PCAPS["attack"], "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==4445", ["frame.time_epoch", "tcp.srcport"])
ts = sorted(float(x[0]) for x in syn if x and x[0])
bursts, cur = [], [ts[0]] if ts else []
for t in ts[1:]:
    if t - cur[-1] > 5: bursts.append(cur); cur = [t]
    else: cur.append(t)
if cur: bursts.append(cur)
starts = [b[0] for b in bursts]
iv = [b - a for a, b in zip(starts, starts[1:])]
brow = [[i + 1, pst(b[0]), len(b), round(b[-1] - b[0], 3), round(iv[i - 1], 3) if i else ""] for i, b in enumerate(bursts)]
write("W3_beacon_4445_bursts.csv", ["burst", "start_PST", "syns_in_burst", "burst_duration_s", "interval_from_previous_s"], brow)
if iv:
    m, sd = statistics.mean(iv), statistics.pstdev(iv)
    summ = f"SYNs={len(ts)} bursts={len(bursts)} interval mean={m:.2f}s sd={sd:.2f}s min={min(iv):.2f} max={max(iv):.2f} jitter(cv)={sd / m * 100:.1f}%"
    print("  ", summ)
    open(os.path.join(out, "W3_beacon_4445_summary.txt"), "w").write(summ + "\n")

# ---------------------------------------------------------------- 5. exfil / C2 volume per session (attack, from tshark conv)
print("[5] exfil")
conv = run(["-r", PCAPS["attack"], "-q", "-z", "conv,tcp,ip.addr==192.168.1.87"])
open(os.path.join(out, "W3_conv_tcp_attacker.txt"), "w", encoding="utf-8").write(conv)
print("done")
