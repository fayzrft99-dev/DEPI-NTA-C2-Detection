"""Decode Meterpreter TLV packet headers (XOR-keyed, 32 bytes: key|session GUID|encrypt flags|length|type)
seen at the start of TCP segments on the 4444 sessions, and build the exfiltration timeline.
Only headers are decoded; the AES-encrypted bodies are not (no keys). Input: exports/tshark_deep/*.tsv"""
import csv, os, collections, datetime, json
D = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', 'exports', 'tshark_deep'))
PST = datetime.timezone(datetime.timedelta(hours=-8))
ts = lambda e: datetime.datetime.fromtimestamp(float(e), PST).strftime('%H:%M:%S.%f')[:-3]
out = {}
# 1) headers
rows = [l.rstrip('\n').split('\t') for l in open(os.path.join(D, 'E12_c2_first_payloads.tsv'))]
hdrs = []
for fr, ep, st, src, seq, ln, pl in rows:
    b = bytes.fromhex(pl)
    if len(b) < 32 or src == '192.168.1.87' and int(seq) <= 255680: continue
    key = b[:4]; x = bytes(b[i] ^ key[i % 4] for i in range(4, 32))
    guid, flags, length, typ = x[:16], int.from_bytes(x[16:20], 'big'), int.from_bytes(x[20:24], 'big'), int.from_bytes(x[24:28], 'big')
    if flags > 2 or length > 50_000_000: continue   # not a packet boundary
    hdrs.append(dict(frame=int(fr), time_pst=ts(ep), stream=int(st), direction='victim->attacker' if src == '192.168.1.152' else 'attacker->victim',
                     tcp_seq=int(seq), xor_key=key.hex(), session_guid=guid.hex(), encrypt_flag={0: 'none', 1: 'AES-256', 2: 'AES-128'}.get(flags, flags),
                     tlv_length=length, packet_type={0: 'request', 1: 'response'}.get(typ, typ)))
with open(os.path.join(D, 'E12b_meterpreter_tlv_headers.csv'), 'w', newline='') as f:
    w = csv.DictWriter(f, fieldnames=list(hdrs[0])); w.writeheader(); w.writerows(hdrs)
out['tlv_headers'] = len(hdrs)
out['by_stream_flag'] = collections.Counter(f"{h['stream']} {h['direction']} {h['encrypt_flag']}" for h in hdrs)
out['guids'] = sorted({(h['stream'], h['session_guid']) for h in hdrs if h['session_guid'] != '0' * 32})
out['first_headers'] = hdrs[:6]
# stage prefix
st = [r for r in rows if r[3] == '192.168.1.87' and r[4] == '1']
out['stage'] = [dict(stream=int(r[2]), frame=int(r[0]), time_pst=ts(r[1]), length_prefix_hex=r[6][:8], stage_bytes=int.from_bytes(bytes.fromhex(r[6][:8]), 'little')) for r in st]
nxt = {int(r[2]): r[6][:16] for r in rows if r[3] == '192.168.1.87' and r[4] == '5'}
out['stage_start_bytes'] = nxt
# 2) exfil timeline from all 4444 payload packets
pk = list(csv.DictReader(open(os.path.join(D, 'E13_c2_4444_payload_packets.tsv')), delimiter='\t'))
per = collections.defaultdict(lambda: collections.Counter())
tot = collections.Counter(); first = {}; last = {}
for p in pk:
    k = (p['tcp.stream'], 'out' if p['ip.src'] == '192.168.1.152' else 'in')
    n = int(p['tcp.len']); tot[k] += n
    e = float(p['frame.time_epoch']); first.setdefault(k, e); last[k] = e
    if k[1] == 'out': per[p['tcp.stream']][int(e // 10) * 10] += n
out['bytes'] = {f'{s} {d}': dict(bytes=v, first=ts(first[(s, d)]), last=ts(last[(s, d)])) for (s, d), v in tot.items()}
tl = []
for s, c in per.items():
    for b, n in sorted(c.items()): tl.append((s, ts(b)[:8], n))
with open(os.path.join(D, 'E15_exfil_per_10s.csv'), 'w', newline='') as f:
    w = csv.writer(f); w.writerow(['stream', 'bin_start_pst', 'bytes_victim_to_attacker']); w.writerows(tl)
big = [x for x in tl if x[2] > 1_000_000]
out['exfil_bins_over_1MB'] = len(big); out['exfil_peak'] = max(tl, key=lambda x: x[2])
out['exfil_active_window'] = (big[0][1], big[-1][1]) if big else None
json.dump(out, open(os.path.join(D, 'c2_decode_summary.json'), 'w'), indent=1, default=str)
print(json.dumps(out, indent=1, default=str)[:4000])
