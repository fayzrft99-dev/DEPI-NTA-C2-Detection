# Incident response on PC1_V for the WinRAR_Update_v7.01.exe attack (3 Dec 2026).
# Run elevated:  powershell -ep bypass -f Z:\ir_contain.ps1 -Phase pre|contain|eradicate|recover|verify
# Every phase writes its evidence to Z:\results\IR_containment\<phase>\ ; nothing is deleted without a backup.
param([Parameter(Mandatory)][ValidateSet('pre','contain','eradicate','recover','verify')][string]$Phase)
$ErrorActionPreference = 'Continue'
$Attacker = '192.168.1.87'; $User = 'Soso'
$Root = 'Z:\results\IR_containment'; $Out = Join-Path $Root $Phase
New-Item -ItemType Directory -Force $Out | Out-Null
Start-Transcript -Path (Join-Path $Out 'transcript.txt') -Force | Out-Null
$Sid = (New-Object Security.Principal.NTAccount($User)).Translate([Security.Principal.SecurityIdentifier]).Value
$UHome = "C:\Users\$User"
$Payload = "$UHome\AppData\Roaming\Microsoft\Windows\WinRarUpdate.exe"
$Quar = 'C:\IR_Quarantine'
$BadRuleNames = 'Windows Telemetry','Windows Update Service','WinRAR Application'
function Say($m, $c = 'White') { Write-Host ('{0}  {1}' -f (Get-Date -Format 'HH:mm:ss'), $m) -ForegroundColor $c }
function Head($t) { Clear-Host; Write-Host ("=" * 78) -ForegroundColor Cyan; Write-Host " IR PC1_V  |  $t  |  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') (victim clock)" -ForegroundColor Cyan; Write-Host ("=" * 78) -ForegroundColor Cyan }

function Get-State {
  $c = Get-NetTCPConnection -ErrorAction SilentlyContinue | ? { $_.RemoteAddress -eq $Attacker }
  $procs = Get-CimInstance Win32_Process | ? { $_.Name -match 'WinRarUpdate|WinRAR_Update' -or ($_.Name -eq 'powershell.exe' -and $_.CommandLine -match [regex]::Escape($Attacker)) -or $_.ExecutablePath -like "$UHome\AppData\Roaming\Microsoft\Windows\*.exe" }
  $run = (Get-ItemProperty "Registry::HKEY_USERS\$Sid\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue).WindowsRarUpdate
  $task = Get-ScheduledTask -TaskName 'WindowsRarUpdate' -ErrorAction SilentlyContinue
  $svc = Get-Service rylubd -ErrorAction SilentlyContinue
  $rules = Get-NetFirewallRule -DisplayName $BadRuleNames -ErrorAction SilentlyContinue
  $mp = Get-MpComputerStatus
  [pscustomobject]@{
    Connections = $c; Processes = $procs; RunValue = $run; Task = $task; Service = $svc; BadRules = $rules
    PayloadPresent = Test-Path $Payload; RTP = $mp.RealTimeProtectionEnabled; IOAV = $mp.IoavProtectionEnabled
    BehaviorMon = $mp.BehaviorMonitorEnabled; Tamper = $mp.IsTamperProtected
    Locked = @(Get-ChildItem $UHome -Recurse -Filter *.locked -ErrorAction SilentlyContinue -Force)
    BlockRules = @(Get-NetFirewallRule -DisplayName 'IR-Block-*' -ErrorAction SilentlyContinue)
  }
}
function Show-State($s, $tag) {
  $s.Connections | Select LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Export-Csv "$Out\${tag}_connections.csv" -NoType
  $s.Processes | Select ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | Export-Csv "$Out\${tag}_processes.csv" -NoType
  $s.BadRules | Select Name, DisplayName, Direction, Action, Enabled | Export-Csv "$Out\${tag}_malicious_fw_rules.csv" -NoType
  $s.Locked | Select FullName, Length, LastWriteTime | Export-Csv "$Out\${tag}_locked_files.csv" -NoType
  $est = @($s.Connections | ? State -eq 'Established')
  $col = { param($bad) if ($bad) { 'Red' } else { 'Green' } }
  Say ("Connections to {0}: {1} total, {2} ESTABLISHED  {3}" -f $Attacker, @($s.Connections).Count, $est.Count, (($est | % { ":$($_.RemotePort) pid $($_.OwningProcess)" }) -join ', ')) (& $col ($est.Count -gt 0))
  Say ("Malicious processes: {0}  {1}" -f @($s.Processes).Count, (($s.Processes | % { "$($_.Name)[$($_.ProcessId)]" }) -join ' ')) (& $col (@($s.Processes).Count -gt 0))
  Say ("HKCU Run WindowsRarUpdate: {0}" -f ($(if ($s.RunValue) { $s.RunValue } else { 'absent' }))) (& $col ([bool]$s.RunValue))
  Say ("Task \WindowsRarUpdate: {0}" -f ($(if ($s.Task) { "$($s.Task.State)" } else { 'absent' }))) (& $col ([bool]$s.Task))
  Say ("Service rylubd: {0}" -f ($(if ($s.Service) { $s.Service.Status } else { 'absent' }))) (& $col ([bool]$s.Service))
  Say ("Malicious firewall rules (3 names): {0}" -f @($s.BadRules).Count) (& $col (@($s.BadRules).Count -gt 0))
  Say ("IR block rules for {0}: {1}" -f $Attacker, @($s.BlockRules).Count) (& $col (@($s.BlockRules).Count -eq 0))
  Say ("Payload WinRarUpdate.exe on disk: {0}" -f $s.PayloadPresent) (& $col $s.PayloadPresent)
  Say ("Defender RTP={0} IOAV={1} Behavior={2} Tamper={3}" -f $s.RTP, $s.IOAV, $s.BehaviorMon, $s.Tamper) (& $col (-not $s.RTP))
  Say (".locked files: {0}" -f $s.Locked.Count) 'Yellow'
}

switch ($Phase) {
'pre' {
  Head 'PHASE 1 - EVIDENCE BEFORE CONTAINMENT'
  $s = Get-State; Show-State $s 'before'
  # backups so every later change can be undone
  netsh advfirewall export "$Out\firewall_backup.wfw" | Out-Null
  reg export "HKU\$Sid\Software\Microsoft\Windows\CurrentVersion\Run" "$Out\run_key_backup.reg" /y | Out-Null
  if ($s.Task) { Export-ScheduledTask -TaskName 'WindowsRarUpdate' | Set-Content "$Out\task_WindowsRarUpdate.xml" -Encoding Unicode }
  Get-MpPreference | Out-File "$Out\mppreference_before.txt"
  if ($s.PayloadPresent) { Get-FileHash $Payload -Algorithm SHA256 | Out-File "$Out\payload_hash.txt" }
  Get-NetTCPConnection | Export-Csv "$Out\all_tcp_connections.csv" -NoType
  Say "Backups saved: firewall_backup.wfw, run_key_backup.reg, task xml, MpPreference" 'Cyan'
  Say "Evidence folder: $Out" 'Cyan'
}
'contain' {
  Head 'PHASE 2 - CONTAINMENT (block attacker, stop malware)'
  # block rules take priority over the malware's allow rules in Windows Firewall
  foreach ($d in 'Inbound','Outbound') {
    if (-not (Get-NetFirewallRule -DisplayName "IR-Block-Attacker-$d" -ErrorAction SilentlyContinue)) {
      New-NetFirewallRule -DisplayName "IR-Block-Attacker-$d" -Direction $d -RemoteAddress $Attacker -Action Block -Profile Any | Out-Null }
    Say "Firewall: blocked ALL $d traffic with $Attacker (rule IR-Block-Attacker-$d)" 'Green'
  }
  if (-not (Get-NetFirewallRule -DisplayName 'IR-Block-C2-Ports-Out' -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName 'IR-Block-C2-Ports-Out' -Direction Outbound -Protocol TCP -RemotePort 4444,4445 -Action Block -Profile Any | Out-Null }
  Say "Firewall: blocked outbound TCP 4444/4445 to any host (rule IR-Block-C2-Ports-Out)" 'Green'
  $s = Get-State
  # only C2-port owners are killed; other connections to the attacker (e.g. the browser on MailHog :8025) are cut by the firewall
  $pids = @($s.Processes.ProcessId) + @($s.Connections | ? { $_.RemotePort -in 4444, 4445 } | % OwningProcess) | ? { $_ -gt 4 } | Sort -Unique
  foreach ($c in @($s.Connections | ? { $_.RemotePort -notin 4444, 4445 })) { $n = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName; Say ("Not killed: {0}[{1}] on :{2} (not malware; cut by firewall)" -f $n, $c.OwningProcess, $c.RemotePort) 'Yellow' }
  $protect = 'lsass','csrss','wininit','services','smss','svchost','System','winlogon'
  foreach ($p in $pids) {
    $pr = Get-Process -Id $p -ErrorAction SilentlyContinue
    if (-not $pr) { continue }
    if ($protect -contains $pr.ProcessName) { Say "NOT killed (system process): $($pr.ProcessName)[$p]" 'Yellow'; continue }
    Stop-Process -Id $p -Force -ErrorAction SilentlyContinue
    Say ("Killed {0}[{1}]: {2}" -f $pr.ProcessName, $p, $(if (Get-Process -Id $p -ErrorAction SilentlyContinue) { 'STILL RUNNING' } else { 'stopped' })) 'Green'
  }
  Start-Sleep 3
  Write-Host ''; Say 'State after containment:' 'Cyan'
  $s = Get-State; Show-State $s 'after_contain'
}
'eradicate' {
  Head 'PHASE 3 - ERADICATION (persistence, payload, firewall rules)'
  $t = Get-ScheduledTask -TaskName 'WindowsRarUpdate' -ErrorAction SilentlyContinue
  if ($t) { Unregister-ScheduledTask -TaskName 'WindowsRarUpdate' -Confirm:$false; Say 'Removed scheduled task \WindowsRarUpdate (xml backup in pre\)' 'Green' } else { Say 'Task \WindowsRarUpdate: not present' }
  $rk = "Registry::HKEY_USERS\$Sid\Software\Microsoft\Windows\CurrentVersion\Run"
  if ((Get-ItemProperty $rk -ErrorAction SilentlyContinue).WindowsRarUpdate) { Remove-ItemProperty $rk -Name WindowsRarUpdate; Say 'Removed HKCU Run value WindowsRarUpdate (.reg backup in pre\)' 'Green' } else { Say 'Run value: not present' }
  if (Get-Service rylubd -ErrorAction SilentlyContinue) { sc.exe delete rylubd | Out-Null; Say 'Deleted service rylubd' 'Green' } else { Say 'Service rylubd: not present (getsystem removes it itself)' }
  $rules = @(Get-NetFirewallRule -DisplayName $BadRuleNames -ErrorAction SilentlyContinue)
  $rules | Select Name, DisplayName, Direction, Action, Enabled, @{n='Program';e={($_ | Get-NetFirewallApplicationFilter).Program}}, @{n='Ports';e={($_ | Get-NetFirewallPortFilter).LocalPort -join ','}} | Export-Csv "$Out\removed_fw_rules.csv" -NoType
  $rules | Remove-NetFirewallRule
  Say ("Removed {0} malicious firewall rules ('Windows Telemetry', 'Windows Update Service', 'WinRAR Application'); list in removed_fw_rules.csv, full backup firewall_backup.wfw" -f $rules.Count) 'Green'
  New-Item -ItemType Directory -Force $Quar | Out-Null
  foreach ($f in @($Payload, "$UHome\AppData\Local\Temp\winrar-x64-701.exe") + @(Get-ChildItem "$UHome\Downloads\WinRAR_Update*.exe" -ErrorAction SilentlyContinue | % FullName)) {
    if (Test-Path $f) {
      $h = (Get-FileHash $f -Algorithm SHA256).Hash
      $dest = Join-Path $Quar ((Split-Path $f -Leaf) + '.MALWARE-EVIDENCE-DO-NOT-RUN')
      Move-Item $f $dest -Force
      "$f -> $dest  SHA256 $h" | Add-Content "$Out\quarantined_files.txt"
      Say ("Quarantined {0} (SHA256 {1}...) -> {2}" -f (Split-Path $f -Leaf), $h.Substring(0, 16), $Quar) 'Green'
    }
  }
  Set-MpPreference -DisableRealtimeMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false -DisableBehaviorMonitoring $false
  Start-Sleep 3
  $mp = Get-MpComputerStatus
  Say ("Defender re-enabled: RTP={0} IOAV={1} Behavior={2}" -f $mp.RealTimeProtectionEnabled, $mp.IoavProtectionEnabled, $mp.BehaviorMonitorEnabled) $(if ($mp.RealTimeProtectionEnabled) { 'Green' } else { 'Red' })
}
'recover' {
  Head 'PHASE 4 - RECOVERY (decrypt .locked files, XOR 0x5A)'
  foreach ($l in @(Get-ChildItem $UHome -Recurse -Filter *.locked -ErrorAction SilentlyContinue -Force)) {
    $orig = $l.FullName.Substring(0, $l.FullName.Length - 7)
    if (Test-Path $orig) { Say "Skipped (original exists): $orig" 'Yellow'; continue }
    $b = [IO.File]::ReadAllBytes($l.FullName); for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = $b[$i] -bxor 0x5A }
    [IO.File]::WriteAllBytes($orig, $b)
    $h = (Get-FileHash $orig -Algorithm SHA256).Hash
    "$($l.FullName) -> $orig  SHA256 $h" | Add-Content "$Out\restored_files.txt"
    Say ("Restored {0} ({1:N0} B, SHA256 {2}...)" -f $orig.Replace($UHome, '~'), $b.Length, $h.Substring(0, 12)) 'Green'
  }
  Say 'The .locked copies and README_Black_Eagle.txt are kept as evidence.' 'Cyan'
}
'verify' {
  Head 'PHASE 5 - VERIFICATION'
  $s = Get-State; Show-State $s 'after_all'
  Say 'Defender custom scan of user folders (AppData, Downloads, Temp, Desktop)...' 'Cyan'
  foreach ($p in "$UHome\AppData", "$UHome\Downloads", "$UHome\Desktop") { Start-MpScan -ScanType CustomScan -ScanPath $p -ErrorAction SilentlyContinue }
  $det = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | ? { $_.InitialDetectionTime -gt (Get-Date).AddHours(-2) })
  $det | Select ThreatID, ActionSuccess, InitialDetectionTime, @{n='Resources';e={$_.Resources -join ';'}} | Export-Csv "$Out\defender_detections.csv" -NoType
  Say ("Defender detections in last 2 h: {0}" -f $det.Count) 'Yellow'
  $t = Test-NetConnection $Attacker -Port 4444 -WarningAction SilentlyContinue
  Say ("Test connect {0}:4444 -> {1} (expected False: blocked)" -f $Attacker, $t.TcpTestSucceeded) $(if ($t.TcpTestSucceeded) { 'Red' } else { 'Green' })
  $sp = Test-NetConnection 192.168.1.187 -Port 9997 -WarningAction SilentlyContinue
  Say ("Splunk forwarding 192.168.1.187:9997 still reachable: {0}" -f $sp.TcpTestSucceeded) 'Cyan'
}
}
Write-Host ''; Say "PHASE $Phase DONE - evidence in $Out" 'Cyan'
Stop-Transcript | Out-Null
