# Environment baseline: state before the attack (3 Dec 2026, PST)

Everything installed was kept. Only old data was cleaned. Anything that appears after the attack start time belongs to the new run.

## Time marker
- Splunk indexes `depi`, `network`, `ir` were emptied at **03:51 PST** (last clean). Events after that are normal background activity.
- All VM clocks: Pacific Standard Time (UTC-8). Suricata offline EVE replays carry a -0900 offset (indexed 1 h late).
- Record the exact attack start time here: ____________ (PST)

## Victim PC1_V (192.168.1.152, user Soso)
- Downloads restored from XOR 0x5A encryption (PDF hash matched the Desktop original); no `.locked` files, no `README_Black_Eagle.txt`.
- No non-Microsoft scheduled tasks, no HKCU/HKLM Run entries except OneDrive, Edge, SecurityHealth, VBoxTray; no `getsystem`-style services; no malware firewall rules.
- Defender: real-time, IOAV, script scanning, behaviour monitoring all enabled; **Tamper Protection turned on 3 Dec 03:45**.
- Sysmon64 running, operational log 512 MB; Splunk Universal Forwarder running, sending to 192.168.1.187:9997.
- Logging enabled 3 Dec 03:44: audit Process Creation (with command line), Other Object Access (4698 tasks), File System, Registry; PowerShell script-block and module logging; firewall logging (allowed + blocked); Security log 256 MB, PowerShell log 128 MB, Firewall log 32 MB.
- Wireshark/tshark installed. Old evidence copies: `Archive_2026-12-03/vmshare/archive_victim_2026-12-03` (payload kept encrypted, `.MALWARE-EVIDENCE-DO-NOT-RUN`).

## Server_SPL (192.168.1.187)
- Splunk Enterprise 10.2.1 and Suricata 8.0.8 running; forwarder connected from 192.168.1.152.
- App `nta_lab`: 9 alerts enabled (staggered cron, webhook to Shuffle), lookup `nta_threat_intel` kept.
- Index storage moved to **D:\SplunkData** (depi 6,000 MB cap, network 2,000 MB, ir 500 MB); C: free about 3.1 GB, D: free about 9.1 GB. Config backups in `vmshare\conf_backup`.
- Splunk needs a manual sign-in after the restart (not done during this step).

## Shuffle
- Account fayzrft99 (new), workflow "NTA - Splunk Alert Triage" with Webhook trigger. All Splunk alerts point to it. Webhook URL is a secret: not stored in this file.

## Project folders
- Old work archived (moved, not deleted) to `Archive_2026-12-03` (2.2 GB). New empty folders: `Project\{pcap,screenshots,reports,exports,logs}`, `vmshare\{pcap,results,logs}`. Tools kept in `Tools` and `W4\tools` (Ollama).

## Not changed on purpose
- PC2-B (powered off), Kali (attacker), Ubuntu_SPL, vect_depi, VM disks, snapshots (none exist).
