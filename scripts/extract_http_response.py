"""Rebuild one HTTP response body from a TCP stream (handles chunked encoding).
Usage: python -I extract_http_response.py <pcap> <stream> <uri-substring> <out_file> [header-marker]
Writes the body defanged as <out_file> and prints headers, size and SHA256. Never executes anything.
"""
import hashlib, subprocess, sys

TSHARK = r"C:\Program Files\Wireshark\tshark.exe"
pcap, stream, needle, out = sys.argv[1], sys.argv[2], sys.argv[3].encode(), sys.argv[4]
raw = subprocess.run([TSHARK, "-n", "-r", pcap, "-q", "-z", f"follow,tcp,raw,{stream}"],
                     capture_output=True, text=True).stdout.splitlines()
# lines: client data unindented hex, server data prefixed with a tab
c2s, s2c, order = bytearray(), bytearray(), []
started = False
for ln in raw:
    if ln.startswith("Node 1:"):
        started = True; continue
    if not started or ln.startswith("====") or not ln.strip():
        continue
    if ln.startswith("\t"):
        order.append(("s", len(s2c))); s2c += bytes.fromhex(ln.strip())
    else:
        order.append(("c", len(c2s))); c2s += bytes.fromhex(ln.strip())

# find the request containing the needle, then the server data that follows it
idx = c2s.find(needle)
if idx < 0:
    sys.exit("request not found")
# server offset at the moment that request was sent
srv_off = 0
for side, off in order:
    if side == "c" and off > idx:
        break
    if side == "s":
        srv_off = off
# the response starts at the first "HTTP/1." at or after the server offset recorded after the request
marker = sys.argv[5].encode() if len(sys.argv) > 5 else None
pos = s2c.rfind(b"HTTP/1.", 0, s2c.find(marker)) if marker else s2c.find(b"HTTP/1.", srv_off)
hdr_end = s2c.find(b"\r\n\r\n", pos)
headers = s2c[pos:hdr_end].decode("latin-1")
body = s2c[hdr_end + 4:]
h = {k.strip().lower(): v.strip() for k, v in (l.split(":", 1) for l in headers.split("\r\n")[1:] if ":" in l)}
if h.get("transfer-encoding", "").lower() == "chunked":
    outb, p = bytearray(), 0
    while True:
        e = body.find(b"\r\n", p)
        try:
            size = int(body[p:e].split(b";")[0], 16)
        except ValueError:
            print(f"WARNING: chunk framing broken at body offset {p} of {len(body)}; got {bytes(body[p:p+20])!r}. "
                  f"Decoded {len(outb)} bytes so far: stream incomplete (capture loss?)")
            break
        if size == 0: break
        outb += body[e + 2:e + 2 + size]; p = e + 2 + size + 2
    body = bytes(outb)
elif "content-length" in h:
    body = body[:int(h["content-length"])]
if h.get("content-transfer-encoding", "").lower() == "base64":
    import base64
    print(f"base64 body bytes: {len(body)} (decoded below)")
    body = base64.b64decode(b"".join(body.split()))
with open(out, "wb") as f:
    f.write(body)
print(headers)
print(f"body bytes: {len(body)}")
print(f"sha256: {hashlib.sha256(body).hexdigest()}")
print(f"first bytes: {body[:2]!r}")
