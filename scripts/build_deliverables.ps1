# Copy the readable deliverables into DELIVERABLES\ (one folder per week, then the final investigation, containment and pipeline). Raw evidence stays where it is.
# DELIVERABLES\ holds only copies made by this script, so it is rebuilt from scratch each run; the sources stay in reports\.
param([string]$Project = 'C:\Users\Fayez\Desktop\prg DEPI\Project')
$ErrorActionPreference = 'Stop'
$D = "$Project\DELIVERABLES"; $R = "$Project\reports"
$map = [ordered]@{
  '01_Week1_Baseline_Protocol_Map'  = @("$R\W1_baseline_protocol_map.pdf", "$R\W1_baseline_protocol_map.docx")
  '02_Week2_Protocols_IDS_IOCs'     = @("$R\W2_protocol_ids_iocs.pdf", "$R\W2_protocol_ids_iocs.docx", "$R\deep_wireshark_report.pdf", "$R\deep_wireshark_report.docx", "$R\wireshark_report.pdf", "$R\wireshark_report.docx", "$Project\detections\suricata_new_local.rules", "$Project\exports\zeek")
  '03_Week3_Scan_C2_Exfil_MITRE'    = @("$R\W3_scan_c2_exfil_mitre.pdf", "$R\W3_scan_c2_exfil_mitre.docx", "$Project\detections\sigma")
  '04_Week4_AI_Triage'              = @("$R\W4_ai_triage_findings.pdf", "$R\W4_ai_triage_findings.docx")
  '05_Final_Investigation'          = @("$R\final_report.pdf", "$R\final_report.docx", "$R\deep_splunk_report.pdf", "$R\deep_splunk_report.docx", "$R\splunk_report.pdf", "$R\splunk_report.docx", "$Project\detections\splunk_new_detections.spl")
  '06_Containment'                  = @("$R\containment_report.pdf", "$R\containment_report.docx")
  '07_Detection_Pipeline'           = @("$R\detection_pipeline_report.pdf", "$R\detection_pipeline_report.docx", "$Project\detections\suricata_deep_rules_rev2.rules", "$Project\detections\splunk_deep_alerts.spl")
  '08_Presentation_Infographic'     = @("$R\presentation\NTA_presentation.html", "$R\infographic\DEPI_NTA_infographic_2560x1440.png", "$R\infographic\infographic.html", "$R\infographic\DEPI_NTA_infographic_part2_2560x1440.png", "$R\infographic\infographic_phase2.html")
  '09_Evidence_and_Decision_Log'    = @("$R\evidence_index.pdf", "$R\evidence_index.docx", "$R\evidence_index_sha256.txt", "$R\command_decision_log.pdf", "$R\command_decision_log.docx")
}
foreach ($k in $map.Keys) { foreach ($src in $map[$k]) { if (-not (Test-Path $src)) { throw "missing source: $src" } } }
if (Test-Path $D) { Get-ChildItem $D -Force | Remove-Item -Recurse -Force }
New-Item -ItemType Directory -Force $D | Out-Null
foreach ($k in $map.Keys) {
  New-Item -ItemType Directory -Force "$D\$k" | Out-Null
  foreach ($src in $map[$k]) { Copy-Item $src "$D\$k\" -Recurse -Force }
}
Copy-Item "$R\start_here\00_START_HERE.html" "$D\" -Force
Copy-Item "$R\start_here\00_START_HERE.pdf" "$D\" -Force
Get-ChildItem $D -Recurse -File | ForEach-Object { '{0,-75} {1,10:N0}' -f $_.FullName.Substring($D.Length + 1), $_.Length }

