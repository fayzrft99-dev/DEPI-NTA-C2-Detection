"""Read-only deep static checks on the defanged payload (never executed):
1) full KERNEL32 import list, 2) AES key blob (PLAINTEXTKEYBLOB with CALG_AES_128), 3) embedded PE files
(carved by Authenticode/section size and hashed, compared with the decoy hash from the victim),
4) high-entropy regions. Usage: python -I static_pe_deep.py <payload> <out_dir> <decoy_sha256>"""
import sys, json, struct, hashlib, math, collections, os
p, out, decoy = sys.argv[1], sys.argv[2], sys.argv[3].lower()
data = open(p, 'rb').read()
rep = json.load(open(os.path.join(out, 'static_pe_report.json')))
r = {}
r['kernel32_imports'] = rep['imports'].get('KERNEL32.dll')
r['memory_api_imported'] = {k: any(k == f for fs in rep['imports'].values() for f in fs) for k in ('VirtualAlloc', 'VirtualProtect', 'CreateThread', 'CreateFileA', 'GetProcAddress')}
# 2) CryptoAPI PLAINTEXTKEYBLOB: bType=8, bVersion=2, reserved=0, aiKeyAlg (LE), then key length
algs = {0x660E: 'CALG_AES_128', 0x660F: 'CALG_AES_192', 0x6610: 'CALG_AES_256', 0x6801: 'CALG_RC4'}
blobs = []
for alg, nm in algs.items():
    pat = bytes([8, 2, 0, 0]) + struct.pack('<I', alg)
    i = data.find(pat)
    while i != -1:
        blobs.append(dict(offset=i, alg=nm, keylen=struct.unpack_from('<I', data, i + 8)[0]))
        i = data.find(pat, i + 1)
r['keyblobs'] = blobs
# 3) embedded PEs
emb = []
i = data.find(b'MZ', 1)
while i != -1:
    try:
        pe = struct.unpack_from('<I', data, i + 0x3c)[0]
        if 0 < pe < 0x1000 and data[i + pe:i + pe + 4] == b'PE\0\0':
            opt = i + pe + 24; magic = struct.unpack_from('<H', data, opt)[0]
            dd = opt + (112 if magic == 0x20b else 96)
            cert_off, cert_sz = struct.unpack_from('<II', data, dd + 8 * 4)
            nsec = struct.unpack_from('<H', data, i + pe + 6)[0]; so = opt + struct.unpack_from('<H', data, i + pe + 20)[0]
            sec_end = max(struct.unpack_from('<I', data, so + 40 * k + 20)[0] + struct.unpack_from('<I', data, so + 40 * k + 16)[0] for k in range(nsec))
            length = cert_off + cert_sz if cert_off and cert_sz else sec_end
            blob = data[i:i + length]
            h = hashlib.sha256(blob).hexdigest()
            emb.append(dict(offset=i, pe32plus=magic == 0x20b, length=length, signed=bool(cert_sz), sha256=h, equals_decoy=h == decoy))
    except struct.error:
        pass
    i = data.find(b'MZ', i + 2)
r['embedded_pe'] = emb
# 4) entropy map of 64 KB blocks; report high-entropy runs not covered by embedded PEs
def ent(b):
    c = collections.Counter(b); n = len(b); return -sum(v / n * math.log2(v / n) for v in c.values())
blk = 65536; runs = []; cur = None
covered = [(e['offset'], e['offset'] + e['length']) for e in emb]
for o in range(0, len(data), blk):
    e = ent(data[o:o + blk]); inside = any(a <= o < b for a, b in covered)
    hi = e > 7.9 and not inside
    if hi and cur is None: cur = [o, o + blk]
    elif hi: cur[1] = o + blk
    elif cur: runs.append(cur); cur = None
if cur: runs.append(cur)
r['high_entropy_outside_embedded_pe'] = [dict(start=a, end=min(b, len(data)), bytes=min(b, len(data)) - a) for a, b in runs]
json.dump(r, open(os.path.join(out, 'static_pe_deep.json'), 'w'), indent=1)
print('kernel32:', ', '.join(r['kernel32_imports']))
print('memory APIs imported:', r['memory_api_imported'])
print('key blobs:', blobs)
for e in emb: print('embedded PE:', e)
print('high-entropy runs outside embedded PE:', r['high_entropy_outside_embedded_pe'])
