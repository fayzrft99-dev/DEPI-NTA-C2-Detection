"""W4: run the prompt library against local Ollama (127.0.0.1 only) and save raw outputs.
Usage: python -I ollama_triage.py <prompt_library.json> <out_dir>"""
import json, os, sys, time, urllib.request

lib = json.load(open(sys.argv[1], encoding="utf-8"))
out = sys.argv[2]; os.makedirs(out, exist_ok=True)
assert lib["endpoint"].startswith("http://127.0.0.1:"), "Ollama must stay on 127.0.0.1"
runs = []
for p in lib["prompts"]:
    ev = p["evidence"] if isinstance(p["evidence"], str) else json.dumps(p["evidence"], indent=1)
    prompt = p["template"].replace("{{", "{").replace("}}", "}").replace("{evidence}", ev)
    body = {"model": lib["model"], "system": lib["system"], "prompt": prompt, "stream": False, "options": lib["options"]}
    if p["format"]: body["format"] = p["format"]
    t0 = time.time()
    req = urllib.request.Request(lib["endpoint"], json.dumps(body).encode(), {"Content-Type": "application/json"})
    r = json.load(urllib.request.urlopen(req, timeout=900))
    dt = time.time() - t0
    rec = {"id": p["id"], "purpose": p["purpose"], "prompt": prompt, "response": r["response"], "seconds": round(dt, 1),
           "eval_count": r.get("eval_count"), "prompt_eval_count": r.get("prompt_eval_count"), "model": r.get("model"),
           "created_at": r.get("created_at")}
    runs.append(rec)
    open(os.path.join(out, p["id"] + ".txt"), "w", encoding="utf-8").write(f"### PROMPT\n{prompt}\n\n### RESPONSE ({dt:.1f} s, {r.get('eval_count')} tokens)\n{r['response']}\n")
    print(f"== {p['id']} {dt:.1f}s\n{r['response']}\n", flush=True)
json.dump(runs, open(os.path.join(out, "ollama_runs.json"), "w", encoding="utf-8"), indent=1)
print("DONE")
