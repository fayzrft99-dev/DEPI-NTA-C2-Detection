# Apply tested detections to live Server_SPL (user approved 3 Dec 2026). Backs up first; never prints webhook URL.
$ErrorActionPreference = 'Stop'
$o = 'Z:\logs\srv_apply.txt'; "== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $o -Encoding utf8
function L($t) { $t | Out-File $o -Append -Encoding utf8 }
$ts = Get-Date -Format 'yyyyMMdd_HHmmss'; $bk = "C:\NTA\backup_$ts"; New-Item -ItemType Directory -Force $bk | Out-Null
$sdir = 'C:\Program Files\Suricata'; $yaml = "$sdir\suricata.yaml"; $lr = "$sdir\rules\local.rules"
$ss = 'C:\Program Files\Splunk\etc\apps\nta_lab\local\savedsearches.conf'
Copy-Item $yaml, $lr, $ss $bk; L "backup -> $bk"

# ---- Suricata rules
$new = Get-Content 'Z:\rules_test\new_local.rules'
$cur = Get-Content $lr -Raw
foreach ($r in $new) { if ($r -match 'sid:(\d+);') { if ($cur -notmatch "sid:$($matches[1]);") { Add-Content $lr $r -Encoding ascii; L "rule added sid $($matches[1])" } else { L "rule sid $($matches[1]) already present" } } }

# ---- Suricata yaml: stream.midstream, stream.reassembly.depth, libhtp default response-body-limit
$y = [System.Collections.ArrayList](Get-Content $yaml)
$si = ($y | Select-String -Pattern '^stream:' | Select -First 1).LineNumber - 1
for ($i = $si + 1; $i -lt $si + 60; $i++) {
  if ($y[$i] -match '^(\s+)midstream:\s*false') { L "yaml $($i+1): $($y[$i].Trim()) -> midstream: true"; $y[$i] = "$($matches[1])midstream: true" }
  if ($y[$i] -match '^(\s+)depth:\s*1\s*MiB(.*)$') { L "yaml $($i+1): $($y[$i].Trim()) -> depth: 16 MiB"; $y[$i] = "$($matches[1])depth: 16 MiB$($matches[2])" }
}
$di = ($y | Select-String -Pattern '^\s+default-config:' | Select -First 1).LineNumber - 1
for ($i = $di; $i -lt $di + 60; $i++) { if ($y[$i] -match '^(\s+)response-body-limit:\s*100\s*KiB') { L "yaml $($i+1): $($y[$i].Trim()) -> response-body-limit: 16 MiB"; $y[$i] = "$($matches[1])response-body-limit: 16 MiB"; break } }
$y | Set-Content $yaml -Encoding utf8
$t = & "$sdir\suricata.exe" -T -c $yaml 2>&1 | Out-String; L "-- suricata -T:"; L ($t -split "`n" | ? { $_ -match '^E:|Configuration provided was successfully loaded|error' })
if ($t -notmatch 'successfully loaded') { Copy-Item "$bk\suricata.yaml" $yaml -Force; Copy-Item "$bk\local.rules" $lr -Force; L "TEST FAILED -> restored Suricata backup" }
else { Restart-Service Suricata; Start-Sleep 5; L "Suricata service: $((Get-Service Suricata).Status)" }

# ---- Splunk saved searches
$txt = Get-Content $ss -Raw
# Defender alert: add 5013
$txt = $txt.Replace('EventCode IN (1116,1117,5001,5004,1013)', 'EventCode IN (1116,1117,5001,5004,1013,5013)')
$txt = $txt.Replace('EventCode=5007, "Defender setting changed (Disable*)",', 'EventCode=5007, "Defender setting changed (Disable*)", EventCode=5013, "Defender Tamper Protection blocked a change",')
L ("Defender alert has 5013: " + ($txt -match '1013,5013'))
# template = Persistence stanza minus its search / cron lines
$m = [regex]::Match($txt, '(?ms)^\[NTA - Persistence \(Run key or scheduled task\)\]\r?\n(.*?)(?=^\[|\z)')
$tmpl = ($m.Groups[1].Value -split "\r?\n" | ? { $_ -and $_ -notmatch '^(search|cron_schedule|description)\s*=' -and $_ -notmatch '^\s' }) -join "`r`n"
L ("template keys: " + (($tmpl -split "`r`n" | % { ($_ -split '=')[0].Trim() }) -join ', '))
$defs = [ordered]@{
 'NTA - Ransom note created (Sysmon EID 11)' = @('0-59/5 * * * *', 'index=depi source="*Sysmon*" EventCode=11 | eval r=lower(_raw) | where match(r,"targetfilename: [^\r\n]*(readme|how_to|decrypt|restore)[^\r\n]*\.(txt|hta|html?)") | rex "TargetFilename: (?<tf>[^\r\n]+)" | rex "\nImage: (?<img>[^\r\n]+)" | stats count min(_time) as first_seen max(_time) as last_seen values(tf) as dest_ip by host img | eval signature="Ransom note created by ".img, src_ip=host, dest_port="n/a", mitre="T1486", severity="critical" | convert ctime(first_seen) ctime(last_seen)')
 'NTA - Firewall rule added by netsh (Sysmon EID 1)' = @('1-59/5 * * * *', 'index=depi source="*Sysmon*" EventCode=1 "advfirewall" | eval r=lower(_raw) | where match(r,"advfirewall\s+firewall\s+add\s+rule") | rex "CommandLine: (?<cmd>[^\r\n]{1,200})" | rex "ParentImage: (?<parent>[^\r\n]+)" | stats count min(_time) as first_seen max(_time) as last_seen values(parent) as dest_ip by host cmd | eval signature="Firewall rule added: ".cmd, src_ip=host, dest_port="n/a", mitre="T1562.004", severity="high" | convert ctime(first_seen) ctime(last_seen)')
 'NTA - getsystem named-pipe service (7045 or EID 1)' = @('2-59/5 * * * *', 'index=depi (EventCode=7045) OR (source="*Sysmon*" EventCode=1 "pipe") | eval r=lower(_raw) | where like(r,"%echo%pipe%") | rex "(?i)(Service File Name|ImagePath|CommandLine):\s*(?<cmd>[^\r\n]{1,200})" | stats count min(_time) as first_seen max(_time) as last_seen by host cmd | eval signature="Privilege escalation via named-pipe service: ".cmd, src_ip=host, dest_ip="n/a", dest_port="n/a", mitre="T1134.001;T1543.003", severity="critical" | convert ctime(first_seen) ctime(last_seen)')
 'NTA - lsass access from user-writable path (Sysmon EID 10)' = @('3-59/5 * * * *', 'index=depi source="*Sysmon*" EventCode=10 "lsass.exe" | eval r=lower(_raw) | where like(r,"%targetimage: c:_windows_system32_lsass.exe%") AND (like(r,"%sourceimage: c:_users_%") OR like(r,"%sourceimage: c:_programdata_%")) | rex "SourceImage: (?<src>[^\r\n]+)" | rex "GrantedAccess: (?<acc>[^\r\n]+)" | stats count min(_time) as first_seen max(_time) as last_seen values(acc) as dest_port by host src | eval signature="lsass opened by ".src, src_ip=host, dest_ip="lsass.exe", mitre="T1003.001;T1057", severity="critical" | convert ctime(first_seen) ctime(last_seen)')
}
foreach ($k in $defs.Keys) {
  if ($txt -match [regex]::Escape("[$k]")) { L "stanza exists: $k"; continue }
  $txt += "`r`n[$k]`r`ncron_schedule = $($defs[$k][0])`r`nsearch = $($defs[$k][1])`r`n$tmpl`r`n"; L "stanza added: $k"
}
[IO.File]::WriteAllText($ss, $txt, (New-Object Text.UTF8Encoding $false))
L "DONE"
