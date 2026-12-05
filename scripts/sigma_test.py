"""Minimal Sigma evaluator (stdlib only) for the NTA rules, run on the Splunk export S-04 (index=depi, PC1_V, 10:30-11:00 PST).
Supports the subset used in detections/sigma: field|contains / |endswith / |startswith / |contains|all, lists (OR), and
conditions 'a', 'a or b', 'a and not b'. Split: pre-attack 10:30:42-10:41:59 vs attack 10:42:00-11:00:00.
Usage: python -I sigma_test.py <sigma_dir> <S-04.csv> <out.csv>"""
import csv, glob, os, re, sys

csv.field_size_limit(10 ** 9)
LOGSRC = {"file_event": ("Sysmon", "11"), "process_creation": ("Sysmon", "1"), "process_access": ("Sysmon", "10"),
          "network_connection": ("Sysmon", "3"), "windefend": ("Defender", None)}


def scalar(v):
    v = v.strip()
    if v.startswith("[") and v.endswith("]"):
        return [scalar(x) for x in re.split(r",\s*(?=(?:[^']*'[^']*')*[^']*$)", v[1:-1])]
    if len(v) > 1 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    return v


def parse(path):
    rule = {"sel": {}, "file": os.path.basename(path)}
    cur, indet = None, False
    for line in open(path, encoding="utf-8"):
        if not line.strip(): continue
        ind = len(line) - len(line.lstrip())
        k, _, v = line.strip().partition(":")
        if ind == 0:
            indet = k == "detection"
            if k == "title": rule["title"] = v.strip()
            if k == "logsource": rule["logsource"] = v
            if k == "level": rule["level"] = v.strip()
            continue
        if not indet: continue
        if ind == 2 and k == "condition": rule["condition"] = v.strip()
        elif ind == 2: cur = k; rule["sel"][cur] = []
        elif ind == 4: rule["sel"][cur].append((k, scalar(v)))
    rule["src"] = next(LOGSRC[c] for c in LOGSRC if c in rule["logsource"])
    return rule


def field_ok(ev, key, val):
    f, *mods = key.split("|")
    f = {"EventID": "EventCode"}.get(f, f)
    x = (ev.get(f) or "").lower()
    vals = val if isinstance(val, list) else [val]
    def one(v):
        v = str(v).lower()
        if "contains" in mods: return v in x
        if "endswith" in mods: return x.endswith(v)
        if "startswith" in mods: return x.startswith(v)
        return x == v
    return all(one(v) for v in vals) if "all" in mods else any(one(v) for v in vals)


def match(rule, ev):
    src, code = rule["src"]
    if src not in ev["source"] or (code and ev["EventCode"] != code): return False
    s = {n: all(field_ok(ev, k, v) for k, v in conds) for n, conds in rule["sel"].items()}
    c = rule["condition"]
    m = re.fullmatch(r"(\w+) and not (\w+)", c)
    if m: return s[m.group(1)] and not s[m.group(2)]
    return any(s[p.strip()] for p in c.split(" or "))


rules = [parse(p) for p in sorted(glob.glob(os.path.join(sys.argv[1], "*.yml")))]
rows = list(csv.DictReader(open(sys.argv[2], encoding="utf-8")))
res = []
for r in rules:
    hits = [e for e in rows if match(r, e)]
    pre = [e for e in hits if e["_time"][11:19] < "10:42:00"]
    att = [e for e in hits if e["_time"][11:19] >= "10:42:00"]
    t = sorted(e["_time"][11:19] for e in att)
    imgs = sorted({os.path.basename(e.get("Image") or e.get("SourceImage") or "") for e in hits})
    res.append([r["file"], r["title"], r["level"], len(pre), len(att), t[0] if t else "", t[-1] if t else "", ";".join(imgs)[:200]])
    print(f"{r['file']:45} pre-attack={len(pre):3} attack={len(att):4} {t[0] if t else ''}-{t[-1] if t else ''} {';'.join(imgs)[:120]}")
with open(sys.argv[3], "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["rule", "title", "level", "pre_attack_10:30-10:42_hits", "attack_10:42-11:00_hits", "first_PST", "last_PST", "images"]); w.writerows(res)
print("events:", len(rows))
