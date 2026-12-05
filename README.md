# DEPI Project 1 – Network Traffic Analysis & C2/Exfiltration Detection for SOC

**DEPI – Digital Egypt Pioneers Initiative · Track: Cybersecurity – Incident Response**
**Supervisor:** Eng. Amr Adel

**Team:** Ibrahim Ahmed Ibrahim Abd al qader · Mahmoud Elkhateeb Gomaa Ismail · Mohamed Gamal Ismail Abd Elfattah · Youssef Ayed Youssef Ashyry · Mohamed Karem Ali Salama · Fayez Refaat Fayez Hamed

A full SOC investigation of a lab intrusion (3 Dec 2026). A fake “WinRAR update” was delivered by e-mail. It disabled defences, encrypted files, persisted, gained SYSTEM and exfiltrated 273.85 MB over a Meterpreter C2 channel. The project covers the four DEPI weeks (baseline, protocol and IDS analysis, scan/C2/exfiltration detection with a MITRE ATT&CK mapping, AI triage) and a whole-system investigation. It ends with containment and new detections tested all the way to the SOAR.

## Start here
- **[GUIDE.md](GUIDE.md)**: how to find your way around the repository. It covers what every folder and file is, which report answers which question, what the screenshot IDs mean, and how to trace any number back to its evidence. A PDF copy is at `DELIVERABLES/00_REPO_GUIDE.pdf`.
- **`DELIVERABLES/00_START_HERE.pdf`**: reading order and folder guide.
- `DELIVERABLES/01…09`: one folder per week, then the final investigation, containment, detection pipeline, presentation and evidence index (each report as PDF and DOCX). Everything is PDF except the interactive presentation `08_Presentation_Infographic/NTA_presentation.html` and the interactive infographic `08_Presentation_Infographic/NTA_infographic_interactive.html` (open it in a browser: arrows = next, O = overview, F = full screen, P = play the slide's animation, ? = all keys).

## Lab
| Host | Role | Tools |
|---|---|---|
| PC1_V 192.168.1.152 | Victim (Windows 10) | Sysmon, Splunk Universal Forwarder, Defender, dumpcap |
| Kali 192.168.1.87 | Attacker | MailHog :8025, Metasploit :4444, PowerShell shell :4445 |
| Server_SPL 192.168.1.187 | SIEM / IDS | Splunk Enterprise 10.2.1, Suricata 8.0.8 |
| shuffler.io | SOAR | Workflow “NTA – Splunk Alert Triage” |

Analysis tools: Wireshark/tshark, Zeek 9.0.2, Suricata, Splunk SPL, Sigma, Python, Ollama (local, 127.0.0.1 only).

## Repository layout
| Folder | Content |
|---|---|
| `DELIVERABLES/` | The organised hand-in (reports, rules, Zeek logs, presentation, infographics, evidence index) |
| `reports/` | Report sources: HTML, PDF and DOCX, charts, presentation |
| `screenshots/` | Evidence screenshots from the real tool GUIs (Wireshark, Splunk, Shuffle, consoles), one folder per topic (`01_W1_baseline/` … `11_containment/`); IDs match the reports |
| `exports/` | Raw evidence exported from tshark, Splunk, Suricata and Zeek (the 110 MB Splunk export is gzipped) |
| `detections/` | Suricata rules, Splunk SPL alerts, Sigma rules |
| `scripts/` | PowerShell/shell scripts for evidence collection, the Suricata/Splunk server, containment and the hand-in (the Python scripts are not published) |
| `W4/` | Ollama prompt library, raw model outputs and human validation |
| `logs/` | Investigation log and pre-attack baseline |

Verdicts in the reports: **Confirmed** (seen in evidence) · **Inferred** (follows from evidence) · **Not proven**. Times are PST (UTC-8); 1 KB = 1,000 bytes.

## Not included in this repository (on purpose)
- **The malware sample** and any file that holds its bytes. GitHub does not host live malware. SHA256 of the sample: `8166b83c45ad29f3cf92a48298ed74b447f638981a86d8b1f869b855571f84e6`.
- **The packet captures** (622 MB each). They contain the malware transfer and are above GitHub's file-size limit. Their SHA256 is in `pcap/*.sha256`, and every analysis result is in `exports/` and the reports.
- Credentials, webhook URLs and personal contact details.

> Lab training material. The attack was run only inside an isolated lab.
