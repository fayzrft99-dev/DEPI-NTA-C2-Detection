"""Bytes per TCP stream and per direction, from tcp.len (payload bytes only).
Usage: python -I bytes_per_stream.py <pcap> <out_csv>
Times are written in PST (UTC-8). KB = 1000 bytes.
"""
import csv, subprocess, sys
from collections import defaultdict
from datetime import datetime, timedelta, timezone

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
PST = timezone(timedelta(hours=-8))
VICTIM = "192.168.1.152"

pcap, out = sys.argv[1], sys.argv[2]
cmd = [TSHARK, "-n", "-r", pcap, "-Y", "tcp", "-T", "fields", "-E", "separator=,",
       "-e", "frame.number", "-e", "frame.time_epoch", "-e", "tcp.stream", "-e", "ip.src", "-e", "ip.dst",
       "-e", "tcp.srcport", "-e", "tcp.dstport", "-e", "tcp.len", "-e", "tcp.flags.syn", "-e", "tcp.flags.ack",
       "-e", "tcp.flags.reset"]
s = {}
p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)
for line in p.stdout:
    f = line.rstrip("\n").split(",")
    if len(f) < 11 or not f[2]:
        continue
    num, t, st, src, dst, sp, dp, ln, syn, ack, rst = f[:11]
    t = float(t); ln = int(ln or 0)
    r = s.get(st)
    if r is None:
        # orient: "client" = sender of first packet seen (SYN when present)
        r = s[st] = dict(stream=int(st), first_frame=int(num), first=t, last=t, a=src, ap=sp, b=dst, bp=dp,
                         a2b=0, b2a=0, pk_a2b=0, pk_b2a=0, syn=0, rst=0, synack=0)
    r["last"] = t
    if src == r["a"] and sp == r["ap"]:
        r["a2b"] += ln; r["pk_a2b"] += 1
    else:
        r["b2a"] += ln; r["pk_b2a"] += 1
    if syn in ("1", "True") and ack not in ("1", "True"):
        r["syn"] += 1
    if syn in ("1", "True") and ack in ("1", "True"):
        r["synack"] += 1
    if rst in ("1", "True"):
        r["rst"] += 1
p.wait()

def pst(t):
    return datetime.fromtimestamp(t, PST).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

rows = sorted(s.values(), key=lambda r: r["first"])
with open(out, "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["stream", "first_frame", "start_PST", "end_PST", "duration_s", "client", "client_port", "server", "server_port",
                "bytes_client_to_server", "bytes_server_to_client", "pkts_c2s", "pkts_s2c", "syn", "synack", "rst"])
    for r in rows:
        w.writerow([r["stream"], r["first_frame"], pst(r["first"]), pst(r["last"]), round(r["last"] - r["first"], 3),
                    r["a"], r["ap"], r["b"], r["bp"], r["a2b"], r["b2a"], r["pk_a2b"], r["pk_b2a"], r["syn"], r["synack"], r["rst"]])

# per remote port, direction relative to the victim
agg = defaultdict(lambda: [0, 0, 0])
for r in rows:
    if r["a"] == VICTIM:
        peer, port, out_b, in_b = r["b"], r["bp"], r["a2b"], r["b2a"]
    elif r["b"] == VICTIM:
        peer, port, out_b, in_b = r["a"], r["ap"], r["b2a"], r["a2b"]
    else:
        continue
    k = (peer, port)
    agg[k][0] += out_b; agg[k][1] += in_b; agg[k][2] += 1
print("peer,port,streams,victim_to_peer_bytes,peer_to_victim_bytes")
for (peer, port), (o, i, n) in sorted(agg.items(), key=lambda kv: -(kv[1][0] + kv[1][1])):
    print(f"{peer},{port},{n},{o},{i}")
