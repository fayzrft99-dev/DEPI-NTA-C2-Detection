"""Summarise nta_lab alert fires and webhook delivery from the Splunk _internal export (URLs redacted)."""
import csv, re, sys
rows = list(csv.DictReader(open(sys.argv[1], encoding="utf-8")))
red = lambda s: re.sub(r"https?://\S+", "<URL-REDACTED>", s)
for r in rows:
    raw = r["raw"]
    if r["sourcetype"] == "scheduler":
        print(f'{r["t"]} FIRE  {r["savedsearch_name"]} results={r["result_count"]} suppressed={r["suppressed"]}')
    else:
        m = re.search(r'search="([^"]+)"', raw); s = m.group(1) if m else ""
        msg = re.sub(r"^.*?sendmodalert \[[^\]]+\] - ", "", raw)
        msg = re.sub(r'sid="[^"]+"', "", msg)
        print(f'{r["t"]} {r["log_level"]:5} {red(msg)[:220]}')
