# Read-only: what did Defender do on PC1_V since 3 Dec 2026 11:00 (victim clock)?
$Out = 'Z:\results\IR_containment\defender_check'; New-Item -ItemType Directory -Force $Out | Out-Null
Clear-Host
Write-Host ("=" * 78) -ForegroundColor Cyan; Write-Host " IR PC1_V | DEFENDER CHECK (read-only) | $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -ForegroundColor Cyan; Write-Host ("=" * 78) -ForegroundColor Cyan
$ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; StartTime = [datetime]'2026-12-03 11:00' } -ErrorAction SilentlyContinue |
      ? { $_.Id -in 1006,1007,1116,1117,1118,1119,5001,5004,5007,5013 }
$ev | Select TimeCreated, Id, @{n='Msg';e={($_.Message -split "`n" | Select -First 12) -join ' | '}} | Export-Csv "$Out\defender_events.csv" -NoType
$ev | Group-Object Id | Sort Name | % { Write-Host ("EID {0}: {1} events, first {2:HH:mm:ss}, last {3:HH:mm:ss}" -f $_.Name, $_.Count, ($_.Group.TimeCreated | Sort | Select -First 1), ($_.Group.TimeCreated | Sort | Select -Last 1)) }
Write-Host ''
$ev | ? { $_.Id -in 1116,1117 } | Sort TimeCreated | Select -First 12 | % {
  $m = $_.Message; $name = [regex]::Match($m, 'Name:\s*(.+)').Groups[1].Value.Trim(); $act = [regex]::Match($m, 'Action:\s*(.+)').Groups[1].Value.Trim()
  $path = [regex]::Match($m, 'Path:\s*(.+)').Groups[1].Value.Trim()
  Write-Host ("{0:HH:mm:ss} EID {1}  {2}  {3}" -f $_.TimeCreated, $_.Id, $name, $act) -ForegroundColor Yellow
  Write-Host ("          {0}" -f ($path.Substring(0, [Math]::Min(150, $path.Length))))
}
$det = Get-MpThreatDetection -ErrorAction SilentlyContinue | Sort InitialDetectionTime
$det | Select ThreatID, InitialDetectionTime, RemediationTime, ActionSuccess, @{n='Resources';e={$_.Resources -join ';'}} | Export-Csv "$Out\mp_threat_detection.csv" -NoType
Get-MpThreat -ErrorAction SilentlyContinue | Select ThreatID, ThreatName, SeverityID, IsActive, DidThreatExecute | Export-Csv "$Out\mp_threat.csv" -NoType
Write-Host ''; Get-MpThreat -ErrorAction SilentlyContinue | % { Write-Host ("Threat: {0}  active={1} executed={2}" -f $_.ThreatName, $_.IsActive, $_.DidThreatExecute) -ForegroundColor Yellow }
Write-Host ''; Write-Host "DEFENDER CHECK DONE - $Out" -ForegroundColor Cyan
