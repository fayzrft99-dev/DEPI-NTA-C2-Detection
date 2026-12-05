# Project Guide: how to find your way around this repository

This guide covers what each folder holds, the order to read things in, and how to trace any number in a report back to its screenshot, raw export and the script that produced it.

**Project:** DEPI Project 1: Network Traffic Analysis & C2/Exfiltration Detection for SOC · **Supervisor:** Eng. Amr Adel

---

## 1. The project in one paragraph

On 3 Dec 2026, between 10:41 and 10:51 PST, the lab victim **PC1_V (192.168.1.152)** opened a fake "WinRAR update" that arrived by e-mail from the attacker **Kali (192.168.1.87)**. The malware tried to switch off Defender, encrypted files and left a ransom note. It persisted, gained SYSTEM and sent **273.85 MB** out over a Meterpreter C2 channel on port **4444**. A second PowerShell reverse shell kept retrying port **4445**. The project investigates this attack week by week, as the DEPI syllabus asks: W1 baseline, W2 protocols/IDS/IOCs, W3 scan/C2/exfiltration and MITRE, W4 AI triage. A whole-system investigation follows, using Splunk, Sysmon and Shuffle. The project closes with containment and new detections tested all the way to the SOAR.

## 2. Where to start (reading order)

| Step | Open | Why |
|---|---|---|
| 1 | [`DELIVERABLES/00_START_HERE.pdf`](DELIVERABLES/00_START_HERE.pdf) | One page: reading order, folder list, team |
| 2 | [`DELIVERABLES/08_Presentation_Infographic/DEPI_NTA_infographics.pdf`](DELIVERABLES/08_Presentation_Infographic/DEPI_NTA_infographics.pdf) | The whole story in two pages (or open `NTA_infographic_interactive.html` in a browser for the clickable version) |
| 3 | [`DELIVERABLES/05_Final_Investigation/final_report.pdf`](DELIVERABLES/05_Final_Investigation/final_report.pdf) | The main report: every attack stage, verdicts, detections, recommendations |
| 4 | Weekly reports, folders `01` → `04` | How each syllabus week was done, with its own evidence |
| 5 | `06_Containment`, `07_Detection_Pipeline` | What was done after the attack |
| 6 | `09_Evidence_and_Decision_Log` | The list of every piece of evidence with its hash, and why each command was run |

> **Short on time?** Read steps 1–3 only. The final report links every claim to a screenshot ID.

## 3. `DELIVERABLES/`: the hand-in (start here)

Everything in this folder is a **copy** made by [`scripts/build_deliverables.ps1`](scripts/build_deliverables.ps1) from `reports/`, `detections/` and `exports/`. Each report comes as **PDF** (to read) and **DOCX** (to edit). The presentation and the interactive infographic are the only HTML files.

| Folder | Files | Answers the question |
|---|---|---|
| [`01_Week1_Baseline_Protocol_Map`](DELIVERABLES/01_Week1_Baseline_Protocol_Map) | `W1_baseline_protocol_map` | What does normal traffic look like? Protocol map, filter cheat sheet, annotated capture |
| [`02_Week2_Protocols_IDS_IOCs`](DELIVERABLES/02_Week2_Protocols_IDS_IOCs) | `W2_protocol_ids_iocs`, `deep_wireshark_report`, `wireshark_report`, `suricata_new_local.rules`, `zeek/` | How did the malware arrive? What did the IDS see? Which IOCs? |
| [`03_Week3_Scan_C2_Exfil_MITRE`](DELIVERABLES/03_Week3_Scan_C2_Exfil_MITRE) | `W3_scan_c2_exfil_mitre`, `sigma/` (8 rules) | Was there a scan? Is there beaconing? How much was exfiltrated? MITRE mapping |
| [`04_Week4_AI_Triage`](DELIVERABLES/04_Week4_AI_Triage) | `W4_ai_triage_findings` | How far can a local LLM (Ollama) help the analyst, and where does it go wrong? |
| [`05_Final_Investigation`](DELIVERABLES/05_Final_Investigation) | `final_report`, `deep_splunk_report`, `splunk_report`, `splunk_new_detections.spl` | What happened on the host itself (Sysmon, Defender, Security log)? Which alerts fired? |
| [`06_Containment`](DELIVERABLES/06_Containment) | `containment_report` | How the attack was stopped, cleaned and verified (3 Dec, 20:24–20:34) |
| [`07_Detection_Pipeline`](DELIVERABLES/07_Detection_Pipeline) | `detection_pipeline_report`, `suricata_deep_rules_rev2.rules`, `splunk_deep_alerts.spl` | New rules tested by PCAP replay, through Splunk to Shuffle |
| [`08_Presentation_Infographic`](DELIVERABLES/08_Presentation_Infographic) | `NTA_presentation.html`, `NTA_infographic_interactive.html`, `DEPI_NTA_infographics.pdf` | The 23-slide talk, the interactive one-page infographic and the 2-page printable summary |
| [`09_Evidence_and_Decision_Log`](DELIVERABLES/09_Evidence_and_Decision_Log) | `evidence_index`, `evidence_index_sha256.txt`, `command_decision_log` | Every screenshot and export with its SHA256, and the reason behind each command |

**Presentation:** GitHub shows the source code of `.html` files, not the page. Download `NTA_presentation.html` and open it in a browser. Keys: → / Space = next slide, ← = previous, O = overview, F = full screen, P = play the slide's animation (kill chain, timeline, alert race, containment replay), ? = all shortcuts. Most slides can be clicked: the lab machines, the attack stages, the Wireshark filters and packets, the MITRE grid, the AI "trust or reject" game and the list of gaps.

### Which report for which question

| If you want… | Read |
|---|---|
| The full story with every verdict | `final_report` |
| Packet-level proof (e-mail, download, C2, exfiltration, lost segments) | `deep_wireshark_report` |
| Host-level proof from Splunk (process tree, Defender, persistence, each behaviour B1–B7) | `deep_splunk_report` |
| The first-pass Wireshark and Splunk analysis | `wireshark_report`, `splunk_report` |
| The syllabus items for one week | `W1_…` to `W4_…` |

## 4. Full repository map

| Folder | What is inside | Main files |
|---|---|---|
| [`DELIVERABLES/`](DELIVERABLES) | The organised hand-in (section 3) | `00_START_HERE.pdf` |
| [`reports/`](reports) | Master copies of every report (PDF + DOCX), charts, infographics, presentation | `final_report.pdf`, `assets/chart_*.png`, `presentation/`, `infographic/` |
| [`screenshots/`](screenshots) | Evidence screenshots taken in the real tool GUIs, one folder per topic (section 5) | `01_W1_baseline/` … `11_containment/` |
| [`exports/`](exports) | Raw evidence exported from the tools; every number in the reports comes from here (section 6) | `tshark_deep/`, `splunk/`, `suricata/`, `zeek/`, `victim/` |
| [`detections/`](detections) | All detection content written in the project | Suricata `.rules`, Splunk `.spl`, `sigma/*.yml` |
| [`scripts/`](scripts) | PowerShell and shell scripts used for screenshots, the Suricata/Splunk server, containment and the hand-in (section 7) | `ir_contain.ps1`, `srv_apply.ps1`, `build_deliverables.ps1` |
| [`W4/`](W4) | Week 4 AI material | `prompt_library.json`, `ollama_outputs/`, `human_validation.md` |
| [`logs/`](logs) | Working notes written during the investigation | `investigation_log_2026-12-03.md`, `baseline_before_attack_2026-12-03.md` |
| [`pcap/`](pcap) | Only the **hash** of the attack capture (the capture itself is not published, see section 9) | `PC1_V_attack_2026-12-03.pcapng.sha256` |

## 5. Screenshots: what the ID prefixes mean

Every screenshot has an ID, and the reports quote that ID under each figure. The screenshots are sorted into one folder per topic, in the order of the project. To find a figure, search the repository for its ID.

| Folder | IDs | Tool | Used in |
|---|---|---|---|
| [`01_W1_baseline/`](screenshots/01_W1_baseline) | `W1-…` | Wireshark (baseline vs attack, filters) | W1 report |
| [`02_W2_protocols_ids/`](screenshots/02_W2_protocols_ids) | `W2-…` | Suricata console, static PE check, Wireshark (TLS, DNS) | W2 report |
| [`03_W3_scan_c2_exfil/`](screenshots/03_W3_scan_c2_exfil) | `W3-…` | Wireshark (IOC pivot, exfiltration, scan checks) | W3 report |
| [`04_W4_ai_triage/`](screenshots/04_W4_ai_triage) | `W4-…` | Ollama console | W4 report |
| [`05_wireshark_investigation/`](screenshots/05_wireshark_investigation) | `W-E…`, `A-…` | Wireshark / tshark (packet-level investigation, annotated key frames, 4445 beacon) | `deep_wireshark_report`, W1 / W3 |
| [`06_zeek/`](screenshots/06_zeek) | `Z-…` | Zeek 9.0.2 on PC1_V | W2 report |
| [`07_splunk_investigation/`](screenshots/07_splunk_investigation) | `S-…`, `D-20`, `D-21`, `D-30`–`D-36` | Splunk (coverage, process tree, Defender, behaviours B2–B7, threat intel) | `splunk_report`, `deep_splunk_report` |
| [`08_splunk_alerts/`](screenshots/08_splunk_alerts) | `D-10`–`D-16`, `D-22`, `D-25`–`D-28` | Splunk alerts, scheduler and webhook | `deep_splunk_report`, `final_report` |
| [`09_shuffle_soar/`](screenshots/09_shuffle_soar) | `D-17`–`D-19`, `D-23`, `D-24`, `D-29` | Shuffle workflow runs | `deep_splunk_report`, `final_report` |
| [`10_detection_pipeline/`](screenshots/10_detection_pipeline) | `P-…` | Suricata server, Splunk, Shuffle | `detection_pipeline_report` |
| [`11_containment/`](screenshots/11_containment) | `IR-…` | PowerShell on PC1_V | `containment_report` |

## 6. Raw evidence: `exports/`

| Subfolder | Source | Holds |
|---|---|---|
| [`tshark_deep/`](exports/tshark_deep) | tshark on the attack PCAP | `E01`–`E24`: capture info, conversations, e-mail bodies, HTTP, C2 handshakes, Meterpreter TLV headers, exfiltration per 10 s, 4445 retries, DNS, TLS SNI |
| [`tshark/`](exports/tshark) | tshark (first pass) | Bytes per peer and port, conversations, protocol hierarchy |
| [`w1_baseline/`](exports/w1_baseline), [`w1_w3/`](exports/w1_w3) | tshark on the clean and attack captures | Baseline vs attack-day comparisons: ports, DNS, HTTP hosts, tested filter cheat sheet, annotated frames |
| [`suricata/`](exports/suricata) | Suricata 8.0.8 | `eve.json` and `fast.log` for each capture (default, tuned and new rules), plus server transcripts `srv_*.txt` |
| [`zeek/`](exports/zeek) | Zeek 9.0.2 | Full log sets for the attack capture and the two clean captures |
| [`splunk/`](exports/splunk) | Splunk searches | Process tree, all events of the attack window (`.csv.gz`), per-stage analysis, behaviours `B1`–`B7`, alert definitions and fires (webhook URL redacted) |
| [`victim/`](exports/victim) | Collected from PC1_V | Event-log CSVs, process tree (4688), file hashes, the ransom note and safe copies of encrypted files |
| [`static_analysis/`](exports/static_analysis) | Python PE parser | Static report of the malware (headers, imports, hashes); the file itself was never run again |
| [`IR_containment/`](exports/IR_containment) | `ir_contain.ps1`, `ir_defcheck.ps1` | State before and after containment, Defender events, transcript |
| [`pipeline/`](exports/pipeline) | Splunk + Shuffle tests | Rule versions, test results per behaviour, scheduler runs, webhook deliveries |

## 7. Scripts: what each group does

The Python scripts (analysis, Ollama triage and report building) are not published in this repository. The reports still name the script that produced each number, and the exact commands are in `logs/investigation_log_2026-12-03.md` and `command_decision_log`. The scripts that are published:

| Group | Scripts |
|---|---|
| Network analysis | `ws_deep_extract.sh`, `chart_exfil.ps1` |
| Splunk | `splunk_vm_search.ps1`, `splunk_shots_deep_b2_b7.ps1` |
| Suricata / Splunk server | `srv_inspect.ps1`, `srv_check.ps1`, `srv_apply*.ps1`, `srv_replay*.ps1`, `srv_restart.ps1`, `srv_pipeline_toggle.ps1` |
| Host containment | `ir_contain.ps1`, `ir_defcheck.ps1` |
| Evidence screenshots | `ws_*.ps1` (Wireshark), `console_shot.ps1`, `text_to_png.ps1`, `zeek_pc1v_shot.ps1` (they were run before the screenshots were sorted into topic folders) |
| Report output | `html_to_docx_pdf.ps1`, `build_deliverables.ps1`, `pdf_contact_sheet.ps1`, `pdf_pages_to_png.ps1`, `render.sh` |

## 8. How to check any claim

Every number in the reports can be traced through these steps:

1. **Report:** the sentence gives a verdict and a screenshot ID. Example: the exfiltration section of `deep_wireshark_report` cites **W-E13, W-E14, W-E17** for the 273.85 MB sent to 192.168.1.87:4444.
2. **Screenshot:** open `screenshots/05_wireshark_investigation/W-E14_wireshark_capture_properties_exfil_filter.png` to see the traffic in the real Wireshark window.
3. **Raw export:** the exact byte count (273,851,134) is in `exports/tshark/bytes_per_peer_port.csv`. The timeline is in `exports/tshark_deep/E15_exfil_per_10s.csv`.
4. **Method:** the report names the script that computed it (`bytes_per_stream.py`); the exact command is in `logs/investigation_log_2026-12-03.md` and in `command_decision_log`.
5. **Integrity:** the SHA256 of each file is in `DELIVERABLES/09_Evidence_and_Decision_Log/evidence_index_sha256.txt`.

**Verdicts used everywhere**

| Verdict | Meaning |
|---|---|
| **Confirmed** | Seen directly in evidence (packet, event or screenshot) |
| **Inferred** | Follows from the evidence but is not directly visible |
| **Not proven** | Not supported by the evidence; reported as open |

Times are **PST (UTC-8)**, the lab clock. Wireshark shows UTC (PST + 8 h). 1 KB = 1,000 bytes.

## 9. Left out on purpose

- **The malware sample**, and any export that contains its bytes or the Meterpreter stage. GitHub does not host live malware. Its SHA256 is `8166b83c45ad29f3cf92a48298ed74b447f638981a86d8b1f869b855571f84e6`, so it can be looked up on threat-intel services.
- **The packet captures** (about 622 MB each). They contain the malware transfer and exceed GitHub's size limit. Their hash is in [`pcap/`](pcap), and every result taken from them is in `exports/`.
- **Credentials, webhook URLs and personal contact details.** Splunk alert exports have the webhook redacted.

> Lab training material. The attack was run only inside an isolated VirtualBox lab.
