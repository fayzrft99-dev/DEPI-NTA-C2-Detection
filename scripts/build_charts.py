"""Build the report charts as standalone SVG (reused by the HTML presentation) from the project exports.
Usage: python -I build_charts.py <project_dir>   -> <project>/reports/assets/*.svg"""
import csv, os, sys
P = sys.argv[1]
A = os.path.join(P, "reports", "assets"); os.makedirs(A, exist_ok=True)
INK, INK2, GRID, BLUE, ORANGE, AQUA, VIOLET, GREEN, NAVY, GRAY = "#191919", "#666666", "#e6e6e6", "#257de0", "#f47230", "#00b894", "#6a4ce2", "#008a17", "#1e3a8a", "#9aa3ad"
FONT = "font-family='Segoe UI, Arial, sans-serif'"


def svg(name, w, h, body, title):
    s = f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {w} {h}' width='{w}' height='{h}' {FONT}><title>{title}</title><rect width='{w}' height='{h}' fill='#ffffff'/>{body}</svg>"
    open(os.path.join(A, name + ".svg"), "w", encoding="utf-8").write(s)
    return s


def t(x, y, s, size=13, fill=INK2, anchor="start", weight="normal"):
    return f"<text x='{x}' y='{y}' font-size='{size}' fill='{fill}' text-anchor='{anchor}' font-weight='{weight}'>{s}</text>"


# 1. beacon intervals (dot plot, non-zero axis is fine for dots)
rows = list(csv.DictReader(open(os.path.join(P, "exports", "w1_w3", "W3_beacon_4445_bursts.csv"), encoding="utf-8")))
iv = [(int(r["burst"]), float(r["interval_from_previous_s"])) for r in rows if r["interval_from_previous_s"]]
W, H, L, R, T, B = 900, 380, 70, 30, 50, 60
lo, hi = 31.8, 32.8
X = lambda b: L + (b - 2) / 13 * (W - L - R)
Y = lambda v: T + (hi - v) / (hi - lo) * (H - T - B)
body = t(L, 28, "PowerShell reverse shell: seconds between retry bursts to 192.168.1.87:4445", 16, INK, weight="600")
for v in (31.8, 32.0, 32.2, 32.4, 32.6, 32.8):
    body += f"<line x1='{L}' x2='{W - R}' y1='{Y(v)}' y2='{Y(v)}' stroke='{GRID}'/>" + t(L - 8, Y(v) + 4, f"{v:.1f}", 12, anchor="end")
mean = sum(v for _, v in iv) / len(iv)
body += f"<line x1='{L}' x2='{W - R}' y1='{Y(mean)}' y2='{Y(mean)}' stroke='{ORANGE}' stroke-width='2' stroke-dasharray='6 4'/>" + t(L + 10, Y(32.75), f"dashed line = mean {mean:.2f} s  (sd 0.20 s, jitter 0.6 %; script sleeps 30 s + ~2.2 s of retries)", 13, INK)
body += f"<polyline fill='none' stroke='{BLUE}' stroke-width='2' points='{' '.join(f'{X(b)},{Y(v)}' for b, v in iv)}'/>"
for b, v in iv:
    body += f"<circle cx='{X(b)}' cy='{Y(v)}' r='5' fill='{BLUE}' stroke='#fff' stroke-width='2'><title>burst {b}: {v:.3f} s</title></circle>"
    body += t(X(b), H - B + 20, str(b), 12, anchor="middle")
body += t((L + W - R) / 2, H - 14, "burst number (15 bursts of 10 SYNs, 10:43:19 to 10:50:50 PST)", 12, anchor="middle")
body += f"<text x='18' y='{(T + H - B) / 2}' font-size='12' fill='{INK2}' transform='rotate(-90 18 {(T + H - B) / 2})' text-anchor='middle'>interval (s)</text>"
svg("chart_beacon_4445", W, H, body, "Beacon intervals 4445")

# 2. bytes per peer (attack PCAP, tcp payload, MB = 10^6 B)
data = [("192.168.1.87:4444  victim → attacker (Meterpreter C2)", 273.851134, ORANGE),
        ("213.158.179.x:80  Windows Update → victim", 154.749083, GRAY),
        ("192.168.1.187:9997  victim → Splunk (UF logs)", 100.930219, GRAY),
        ("192.168.1.87:8025  MailHog → victim (lure + EXE)", 57.501343, ORANGE),
        ("192.168.1.87:4444  attacker → victim (stage)", 0.991526, ORANGE)]
W, H, L = 900, 350, 360
body = t(20, 28, "Attack PCAP: TCP payload per direction (MB, 1 MB = 1,000,000 B)", 16, INK, weight="600")
mx = 300
for i, (lab, v, c) in enumerate(data):
    y = 60 + i * 50
    w = max(3, v / mx * (W - L - 90))
    body += t(L - 10, y + 19, lab, 13, INK, "end")
    body += f"<rect x='{L}' y='{y + 4}' width='{w}' height='24' rx='4' fill='{c}'><title>{lab}: {v:.2f} MB</title></rect>" + t(L + w + 8, y + 21, f"{v:,.2f}", 13, INK)
body += f"<rect x='{L}' y='{H - 32}' width='14' height='14' rx='3' fill='{ORANGE}'/>" + t(L + 20, H - 20, "attacker 192.168.1.87", 12, INK)
body += f"<rect x='{L + 190}' y='{H - 32}' width='14' height='14' rx='3' fill='{GRAY}'/>" + t(L + 210, H - 20, "expected lab / Microsoft traffic", 12, INK)
svg("chart_bytes_per_peer", W, H, body, "Bytes per peer")

# 3. attack vs detection timeline (seconds since 10:41:00 PST)
def s(hms):
    h, m, x = hms.split(":"); return (int(h) - 10) * 3600 + (int(m) - 41) * 60 + float(x)
ev = [("10:42:14", "EXE downloaded (PCAP)"), ("10:42:36", "First run (Sysmon 1)"), ("10:42:40", "Defender disable attempt"),
      ("10:42:41", "Encrypt + netsh + task"), ("10:42:52", "Decoy installer"), ("10:43:04", "C2 :4444 (PCAP)"),
      ("10:43:19", "4445 retry loop"), ("10:44:29", "getsystem (7045)"), ("10:46:16", "lsass access")]
al = [("10:43:34", "Threat intel"), ("10:44:30", "Shuffle run #1"), ("10:44:58", "Persistence"), ("10:45:08", "C2 4444-4445"),
      ("10:47:18", "Suspicious process"), ("10:49:25", "Hidden PowerShell")]
W, H, L, R = 1000, 620, 40, 40
X = lambda v: L + (s(v) - 60) / (s("10:50:00") - 60) * (W - L - R)
AX = 340
body = t(20, 28, "Attack actions (top) vs nta_lab Splunk alerts (bottom), PST 3 Dec 2026", 16, INK, weight="600")
body += f"<line x1='{L}' x2='{W - R}' y1='{AX}' y2='{AX}' stroke='{INK2}' stroke-width='2'/>"
for m in range(42, 51):
    x = X(f"10:{m}:00"); body += f"<line x1='{x}' x2='{x}' y1='{AX - 5}' y2='{AX + 5}' stroke='{INK2}'/>" + t(x, AX + 22, f"10:{m}", 11, anchor="middle")
for i, (tm, lab) in enumerate(ev):
    x = X(tm); y = 64 + i * 30
    body += f"<line x1='{x}' x2='{x}' y1='{y + 6}' y2='{AX}' stroke='{ORANGE}' stroke-width='1' stroke-dasharray='2 3'/><circle cx='{x}' cy='{AX}' r='6' fill='{ORANGE}' stroke='#fff' stroke-width='2'/>"
    body += f"<circle cx='{x}' cy='{y - 4}' r='3' fill='{ORANGE}'/>" + t(x + 8, y, f"{tm[3:]}  {lab}", 12, INK)
for i, (tm, lab) in enumerate(al):
    x = X(tm); y = AX + 50 + i * 30
    body += f"<line x1='{x}' x2='{x}' y1='{AX}' y2='{y - 4}' stroke='{BLUE}' stroke-width='1' stroke-dasharray='2 3'/><rect x='{x - 6}' y='{AX - 6}' width='12' height='12' rx='3' fill='{BLUE}' stroke='#fff' stroke-width='2'/>"
    body += f"<circle cx='{x}' cy='{y - 4}' r='3' fill='{BLUE}'/>" + (t(x + 8, y, f"{tm[3:]}  {lab}", 12, INK) if x < W * 0.7 else t(x - 8, y, f"{tm[3:]}  {lab}", 12, INK, "end"))
body += f"<circle cx='{W - 300}' cy='{H - 18}' r='6' fill='{ORANGE}'/>" + t(W - 288, H - 14, "attack action", 12, INK)
body += f"<rect x='{W - 190}' y='{H - 24}' width='12' height='12' rx='3' fill='{BLUE}'/>" + t(W - 172, H - 14, "alert / SOAR run", 12, INK)
svg("chart_attack_vs_alerts", W, H, body, "Attack vs alerts timeline")

# 4. Ollama validation (single stacked bar, 3 categories)
parts = [("Correct", 6, GREEN), ("Partly correct", 5, AQUA), ("Wrong", 10, ORANGE)]
W, H, L = 900, 170, 30
body = t(20, 28, "Ollama llama3.2:3b answers checked by an analyst (21 claims, 7 prompts)", 16, INK, weight="600")
x = L
for lab, n, c in parts:
    w = n / 21 * (W - 2 * L) - 2
    body += f"<rect x='{x}' y='55' width='{w}' height='40' rx='4' fill='{c}'><title>{lab}: {n}</title></rect>" + t(x + 6, 120, f"{lab}: {n} ({n / 21 * 100:.0f} %)", 13, INK)
    x += w + 2
body += t(L, 155, "Wrong = MITRE IDs, kill-chain stage mapping, a changed time, an invented path, overclaim of 'sensitive data'.", 12)
svg("chart_ollama_validation", W, H, body, "Ollama validation")
print("charts:", sorted(os.listdir(A)))
