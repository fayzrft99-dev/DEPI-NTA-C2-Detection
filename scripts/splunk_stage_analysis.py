"""Stage-by-stage analysis of the Splunk export S-04_attack_window_all_events.csv (index=depi, PC1_V, 10:30-11:00 PST).
Usage: python -I splunk_stage_analysis.py <export.csv> <out_dir>
Writes one CSV per stage to out_dir and prints summaries. Times are Splunk _time (PST)."""
import collections, csv, os, re, sys

csv.field_size_limit(10 ** 9)
src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
rows = list(csv.DictReader(open(src, encoding="utf-8")))
for r in rows:
    r["t"] = r["_time"][11:23]
    r["src"] = r["source"].split(":", 1)[-1]
rows.sort(key=lambda r: r["_time"])
MAL = re.compile(r"winrar_update|winrarupdate|vlvxun|winrar-x64-701", re.I)

def sy(r, *codes):
    return "Sysmon" in r["src"] and r["EventCode"] in codes

def dump(name, rs, cols, show=40, title=None):
    p = os.path.join(out, name + ".csv")
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(cols)
        for r in rs: w.writerow([r.get(c, "") for c in cols])
    print(f"\n### {title or name}: {len(rs)} rows -> {p}")
    for r in rs[:show]:
        print(" | ".join(str(r.get(c, "") or "").replace("\n", " ")[:160] for c in cols))

# 1. process tree (Sysmon 1): every process whose image, parent or command line matches the malware, plus children of those GUIDs
guids = set()
p1 = [r for r in rows if sy(r, "1")]
for r in p1:
    if MAL.search(r["Image"] + r["ParentImage"] + r["CommandLine"]):
        guids.add(r["ProcessGuid"])
changed = True
while changed:
    changed = False
    for r in p1:
        if r["ParentProcessGuid"] in guids and r["ProcessGuid"] not in guids:
            guids.add(r["ProcessGuid"]); changed = True
tree = [r for r in p1 if r["ProcessGuid"] in guids or "pipe" in r["CommandLine"].lower() or r["ParentImage"].lower().endswith("services.exe") and "cmd.exe" in r["Image"].lower()]
for r in tree:
    m = re.search(r"SHA256=([0-9A-F]{64})", r["Hashes"] or "", re.I); r["SHA256"] = m.group(1) if m else ""
dump("stage_process_tree_sysmon1", tree, ["t", "ProcessId", "ParentProcessId", "ParentImage", "Image", "IntegrityLevel", "User", "SHA256", "CommandLine", "ProcessGuid", "ParentProcessGuid"], show=60,
     title="Process tree (Sysmon 1)")

# 2. network (Sysmon 3) by process
net = [r for r in rows if sy(r, "3")]
agg = collections.OrderedDict()
for r in net:
    k = (os.path.basename(r["Image"]), r["ProcessId"], r["DestinationIp"], r["DestinationPort"])
    a = agg.setdefault(k, dict(first=r["t"], last=r["t"], n=0)); a["last"] = r["t"]; a["n"] += 1
na = [dict(image=k[0], pid=k[1], dst=k[2], dport=k[3], first=v["first"], last=v["last"], count=v["n"]) for k, v in agg.items()]
dump("stage_network_sysmon3_by_process", na, ["image", "pid", "dst", "dport", "first", "last", "count"], show=60, title="Network (Sysmon 3) per process/destination")

# 3. files (Sysmon 11) of interest
f11 = [r for r in rows if sy(r, "11") and (r["TargetFilename"].lower().endswith(".locked") or "readme_black_eagle" in r["TargetFilename"].lower()
       or MAL.search(r["TargetFilename"] + r["Image"]))]
dump("stage_files_sysmon11", f11, ["t", "Image", "ProcessId", "TargetFilename"], show=60, title="File creates (Sysmon 11) malware/encryption")
dels = [r for r in rows if sy(r, "23", "26")]
print(f"\nSysmon 23/26 (delete) events in window: {len(dels)}")

# 4. registry (12/13/14)
reg = [r for r in rows if sy(r, "12", "13", "14") and (MAL.search(r["Image"] + r["Details"] + r["TargetObject"]) or re.search(r"CurrentVersion\\Run|Windows Defender|\\Services\\rylubd|TaskCache", r["TargetObject"], re.I))]
dump("stage_registry_sysmon12_13", reg, ["t", "EventCode", "EventType", "Image", "TargetObject", "Details"], show=60, title="Registry (Sysmon 12/13) malware-related")

# 5. process access / remote thread / image loads by malware
acc = [r for r in rows if sy(r, "8", "10") and MAL.search(r["SourceImage"] + r["TargetImage"])]
dump("stage_process_access_8_10", acc, ["t", "EventCode", "SourceImage", "SourceProcessId", "TargetImage", "TargetProcessId", "GrantedAccess", "StartAddress", "CallTrace"], show=40,
     title="Process access / remote thread involving malware")
e8 = [r for r in rows if sy(r, "8")]
dump("stage_createremotethread_8_all", e8, ["t", "SourceImage", "SourceProcessId", "TargetImage", "TargetProcessId", "StartAddress", "StartFunction"], title="All Sysmon 8")
top10 = collections.Counter((os.path.basename(r["SourceImage"]), os.path.basename(r["TargetImage"])) for r in rows if sy(r, "10"))
print("\nTop Sysmon 10 source->target:"); [print(" ", v, k) for k, v in top10.most_common(12)]
il = [r for r in rows if sy(r, "7") and MAL.search(r["Image"])]
ilc = collections.Counter((os.path.basename(r["Image"]), os.path.basename(r["ImageLoaded"])) for r in il)
print(f"\nImage loads by malware (Sysmon 7): {len(il)}; notable:", [k for k in ilc if re.search(r"ws2_32|winhttp|wininet|crypt|bcrypt|amsi|clr|mscoree|System.Management|dbghelp|samlib|vaultcli", k[1], re.I)])
dump("stage_image_loads_7", il, ["t", "Image", "ProcessId", "ImageLoaded", "Signed"], show=0)

# 6. services / tasks / pipes
svc = [r for r in rows if (r["src"] == "System" and r["EventCode"] == "7045") or (r["src"] == "Security" and r["EventCode"] in ("4697", "4698")) or sy(r, "17", "18")]
dump("stage_services_tasks", svc, ["t", "src", "EventCode", "Service_Name", "Service_File_Name", "PipeName", "Image", "Message"], show=20, title="Services / tasks / pipes")

# 7. PowerShell
ps = [r for r in rows if r["src"].endswith("PowerShell/Operational") and r["EventCode"] == "4104"]
seen = collections.OrderedDict()
for r in ps:
    txt = r["ScriptBlockText"] or r["Message"]
    k = txt[:300]
    if k not in seen: seen[k] = dict(t=r["t"], n=0, text=txt)
    seen[k]["n"] += 1
psu = [dict(first=v["t"], count=v["n"], text=v["text"][:1500]) for v in seen.values()]
dump("stage_powershell_4104_unique", psu, ["first", "count", "text"], show=40, title="PowerShell 4104 unique script blocks")

# 8. Defender / firewall
dfw = [r for r in rows if "Defender" in r["src"] or "Firewall" in r["src"]]
for r in dfw: r["msg"] = re.sub(r"\s+", " ", r["Message"])[:400]
dump("stage_defender_firewall", dfw, ["t", "src", "EventCode", "msg"], show=30, title="Defender + Firewall")

# 9. DNS
dns = [r for r in rows if sy(r, "22")]
dc = collections.Counter((os.path.basename(r["Image"]), r["QueryName"]) for r in dns)
print("\nDNS (Sysmon 22):"); [print(" ", v, k) for k, v in dc.most_common(30)]
