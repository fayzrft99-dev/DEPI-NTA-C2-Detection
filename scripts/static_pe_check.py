"""Static, read-only look at the defanged sample (never executed): PE header, imports, resources,
section entropy and selected strings. Stdlib only. Usage: python -I static_pe_check.py <file> <out_dir>"""
import sys, struct, math, os, re, json, hashlib, collections

path, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
data = open(path, 'rb').read()
res = {'file': os.path.basename(path), 'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()}

def u16(o): return struct.unpack_from('<H', data, o)[0]
def u32(o): return struct.unpack_from('<I', data, o)[0]
def entropy(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())

pe = u32(0x3c); assert data[pe:pe + 4] == b'PE\0\0'
machine = u16(pe + 4); nsec = u16(pe + 6); opt = pe + 24; magic = u16(opt)
res['machine'] = hex(machine); res['pe32plus'] = magic == 0x20b
res['timestamp_utc'] = u32(pe + 8)
dd = opt + (112 if magic == 0x20b else 96)
dirs = [(u32(dd + 8 * i), u32(dd + 8 * i + 4)) for i in range(16)]
sec_off = opt + u16(pe + 20)
secs = []
for i in range(nsec):
    o = sec_off + 40 * i
    name = data[o:o + 8].rstrip(b'\0').decode('latin1')
    vsize, va, rsize, raw = u32(o + 8), u32(o + 12), u32(o + 16), u32(o + 20)
    secs.append(dict(name=name, va=va, vsize=vsize, raw=raw, rsize=rsize, entropy=round(entropy(data[raw:raw + rsize]), 3)))
res['sections'] = secs

def rva2off(rva):
    for s in secs:
        if s['va'] <= rva < s['va'] + max(s['vsize'], s['rsize']): return rva - s['va'] + s['raw']
    return None

def cstr(o):
    e = data.index(b'\0', o); return data[o:e].decode('latin1')

imports = collections.OrderedDict()
irva = dirs[1][0]
if irva:
    o = rva2off(irva)
    while True:
        oft, _, _, name_rva, ft = struct.unpack_from('<IIIII', data, o)
        if name_rva == 0: break
        dll = cstr(rva2off(name_rva)); fns = []
        t = rva2off(oft or ft)
        while t is not None:
            if res['pe32plus']:
                v = struct.unpack_from('<Q', data, t)[0]; t += 8; ordflag = v >> 63
            else:
                v = u32(t); t += 4; ordflag = v >> 31
            if v == 0: break
            fns.append(f'#ord{v & 0xffff}' if ordflag else cstr(rva2off(v & 0x7fffffff) + 2))
        imports[dll] = fns; o += 20
res['imports'] = imports

# resources: walk the directory tree, report type/name/size/entropy of each leaf
RT = {1: 'CURSOR', 2: 'BITMAP', 3: 'ICON', 4: 'MENU', 5: 'DIALOG', 6: 'STRING', 10: 'RCDATA', 14: 'GROUP_ICON', 16: 'VERSION', 24: 'MANIFEST'}
leaves = []
rrva = dirs[2][0]
if rrva:
    base = rva2off(rrva)
    def walk(off, path_):
        n = u16(off + 12) + u16(off + 14)
        for i in range(n):
            e = off + 16 + 8 * i
            nid, ptr = u32(e), u32(e + 4)
            if nid & 0x80000000:
                so = base + (nid & 0x7fffffff); ln = u16(so); key = data[so + 2:so + 2 + 2 * ln].decode('utf-16le')
            else:
                key = nid
            if ptr & 0x80000000: walk(base + (ptr & 0x7fffffff), path_ + [key])
            else:
                drva, dsz = u32(base + ptr), u32(base + ptr + 4); do = rva2off(drva)
                blob = data[do:do + dsz] if do else b''
                leaves.append(dict(type=RT.get(path_[0], path_[0]) if path_ else '?', name=path_[1] if len(path_) > 1 else '?',
                                   size=dsz, entropy=round(entropy(blob), 3), starts_MZ=blob[:2] == b'MZ'))
    walk(base, [])
res['resources'] = leaves

# overlay (data appended after the last section)
end = max(s['raw'] + s['rsize'] for s in secs)
res['overlay_bytes'] = len(data) - end

# strings of interest (ASCII and UTF-16LE)
asc = set(m.decode() for m in re.findall(rb'[\x20-\x7e]{5,}', data))
uni = set(m.decode('utf-16le') for m in re.findall(rb'(?:[\x20-\x7e]\x00){5,}', data))
allstr = asc | uni
keys = ['MpPreference', 'Downloads', 'APPDATA', 'WinRarUpdate', 'timeout', 'del ', '.locked', 'README', 'Black_Eagle', 'netsh', 'schtasks',
        'CurrentVersion\\Run', 'HIGHEST', 'TCPClient', '192.168.', '4444', '4445', 'VirtualAlloc', 'VirtualProtect', 'CreateThread', 'CreateFileA',
        'MessageBox', 'AES', 'Crypt', 'BCrypt', 'winrar', 'Temp', 'powershell', 'iex', 'ShellExecute', 'CreateProcess', 'FindFirstFile']
hits = {k: sorted(s for s in allstr if k.lower() in s.lower())[:15] for k in keys}
res['string_hits'] = {k: v for k, v in hits.items() if v}
json.dump(res, open(os.path.join(out, 'static_pe_report.json'), 'w'), indent=1)

print(f"{res['file']}  {res['size']:,} B  sha256 {res['sha256']}  machine {res['machine']}  PE32+={res['pe32plus']}")
for s in secs: print(f"  section {s['name']:8} raw {s['rsize']:>9,}  entropy {s['entropy']}")
print(f"  overlay bytes: {res['overlay_bytes']:,}")
for d, f in imports.items(): print(f"  import {d}: {len(f)} -> {', '.join(f)[:400]}")
for l in leaves:
    if l['size'] > 4096: print(f"  resource {l['type']}/{l['name']} {l['size']:,} B entropy {l['entropy']} MZ={l['starts_MZ']}")
for k, v in res['string_hits'].items(): print(f"  str[{k}]: {v[:6]}")
