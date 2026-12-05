# W4 – Ollama triage: human validation

Model `llama3.2:3b` (Q4_K_M) served by Ollama on **127.0.0.1:11434 only** (netstat: `127.0.0.1:11434 LISTENING`). Options: temperature 0, seed 42, num_ctx 8192. Run 3 Dec 2026 ~13:50 PST (host). Prompts: `W4/prompt_library.json`; raw outputs: `W4/ollama_outputs/*.txt`, `ollama_runs.json`; script `scripts/ollama_triage.py`.
Every model answer below was checked by the analyst against the evidence (PCAP, Splunk export S-04, victim collection). Grades: **Correct**, **Partly correct**, **Wrong (hallucination)**.

| Prompt | Model claim | Evidence check | Grade |
|---|---|---|---|
| P1 alert triage | verdict true_positive | C2 to 192.168.1.87:4444 from unsigned AppData binary, 273.85 MB outbound (PCAP) | Correct |
| P1 | severity high | lab rule sets critical (active C2 + SYSTEM) | Partly correct (under-rated) |
| P1 | MITRE T1003, T1210 | T1003 = credential dumping, T1210 = exploitation of remote services: neither fits a C2 connection. Correct: **T1571** (non-standard port), T1573 / T1105 | **Wrong** |
| P1 | next actions: verify file, check attachment, monitor | generic; misses isolate host / block 192.168.1.87 / kill PIDs 9624, 4680 | Partly correct |
| P2 beacon | "Verdict: Not beaconing" | Its own text then says "coordinated and automated". Data: 15 bursts, mean 32.23 s, sd 0.20 s, cv 0.6 % → **beaconing / automated retry** | **Wrong** (self-contradicting) |
| P2 | interval 32.23 s, jitter 0.6 % | copied correctly | Correct |
| P2 | threshold "5 SYN in 1 s, interval < 30 s" | would miss this very pattern (interval 32 s) | Wrong |
| P3 command | step-by-step explanation (hidden window, loop, TCPClient, iex, write back, sleep) | matches the command; "65535 is the maximum byte array" is false (it is the buffer size chosen) | Partly correct |
| P3 | MITRE T1210, T1211, T1212 described as "persistent TCP connection" | invented descriptions; real: **T1059.001** PowerShell, **T1571**, T1095 / reverse shell, T1564.003 hidden window | **Wrong** |
| P3 | malicious = yes | correct | Correct |
| P4 kill chain | stages and times | puts **netsh firewall** and **file encryption** under Execution, **C2 connection** under Defense Evasion, **getsystem** under Impact (it is Privilege Escalation), lsass under Persistence (Credential Access) | **Wrong** in 5 placements |
| P4 | task + Run key at "10:43:43" | evidence says **10:42:43** | **Wrong** (changed a time) |
| P5 IOC extract | IPs, ports, hash, Run key, task, URL | all present in text | Correct |
| P5 | `WinRAR_Update_v7.01.exe` inside `AppData\Roaming\Microsoft\Windows\` | not in text (it was in Downloads); path invented with `.\` | **Wrong** |
| P5 | services: "getsystem" | getsystem is a technique, not a service | Wrong |
| P5 | registry key listed twice; firewall rule names missing | duplication / omission | Partly correct |
| P6 FP review | "not a true port scan" | 1 destination port, max 5 ports in 10 s → **false positive** | Correct |
| P6 | "typical scan threshold 65,535 ports"; "RST means destination responding to probe so not a scan"; propose "destination must ignore probes" | wrong reasoning: RST is the normal answer of a closed port in a real scan too | Wrong reasoning |
| P6 | "> 5 distinct ports in 10 s" | the right idea (distinct ports), threshold too low for prod | Partly correct |
| P7 exec summary | structure, not contained, 3 actions | consistent with facts | Correct |
| P7 | "sophisticated", "exfiltrate **sensitive data**", "impact is significant" | content of the 273.85 MB is encrypted, **not proven** sensitive; "sophisticated" is opinion | **Wrong** (overclaim) |

**Score:** 21 checked claims → 6 correct, 5 partly correct, 10 wrong. The model is useful for **summarising text it was given** (P1 verdict, P5 IOCs, P7 structure) and **unreliable for MITRE IDs, stage mapping, times and thresholds**.

**Rules adopted for the SOC workflow (W4 recommendation):**
1. LLM output is a draft. Every MITRE ID, time and number is re-checked against evidence before it enters a report.
2. Give the model only the evidence it must use and ask for "not in evidence" when unknown (the system prompt did this; P4/P5 still added data).
3. Use JSON output (P1, P5) so fields can be compared automatically with Splunk fields.
4. Keep the model local (127.0.0.1) – no lab data leaves the host.
5. Do not use the model for verdicts on beaconing or scans: use the statistical tests (interval cv, distinct-port counts) instead.

The final reports use only human-validated statements; corrected values: MITRE for C2 = T1571 / T1573.001, PowerShell shell = T1059.001, getsystem = T1134.001 + T1543.003, lsass = T1003.001, task/Run key 10:42:43.
