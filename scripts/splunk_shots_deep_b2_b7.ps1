# Takes the Splunk GUI evidence D-30..D-35 (deep report B2..B7) in Splunk Web inside Server_SPL.
# Read-only searches; uses splunk_vm_search.ps1 (keys go to the VM only). Run one with -Only D-33.
param([string]$Only = '')
$P = 'C:\Users\Fayez\Desktop\prg DEPI\Project'
$win = 'index=depi earliest="12/03/2026:10:30:00" latest="12/03/2026:11:00:00" '
$x = ' | rex "(?m)^Image: (?<image>[^\r\n]+)" | rex "CommandLine: (?<cmd>[^\r\n]{1,150})" | rex "TargetFilename: (?<target>[^\r\n]+)" | rex "TargetObject: (?<regkey>[^\r\n]+)" | rex "Rule Name:\s*(?<rule>[^\r\n]+)" | rex "Service Name:\s*(?<svc>[^\r\n]+)" | eval object=coalesce(target, regkey, rule, svc), image=replace(image, "^.*\\\\", "") | sort _time'
$s = [ordered]@{
  'D-30_splunk_B2_self_migration_delete'           = $win + '((EventCode=1 "timeout" "del") OR (EventCode=11 "WinRarUpdate.exe"))' + $x + ' | where (EventCode=1 AND like(cmd, "%del %")) OR (EventCode=11 AND like(object, "%WinRarUpdate.exe")) | table _time EventCode image cmd object'
  'D-31_splunk_B3_ransom_note_created'             = $win + 'EventCode=11' + $x + ' | where like(object, "%README_Black_Eagle%") OR like(object, "%.locked") | table _time EventCode image object'
  'D-32_splunk_B4_decoy_installer'                 = $win + '(EventCode=1 OR EventCode=11) "winrar-x64-701"' + $x + ' | where EventCode=1 OR like(object, "%Temp%winrar-x64-701.exe") | table _time EventCode image cmd object'
  'D-33_splunk_B5_netsh_firewall_rules'            = $win + '((EventCode=1 "netsh" "advfirewall") OR EventCode=2097)' + $x + ' | where image="netsh.exe" OR EventCode=2097 | table _time EventCode image cmd object'
  'D-34_splunk_B6_run_key_task_getsystem'          = $win + '((EventCode=13 "WinRarUpdate") OR (EventCode=1 "schtasks" "HIGHEST") OR (EventCode=7045 "rylubd") OR (EventCode=1 "rylubd"))' + $x + ' | where (EventCode=13 AND like(object, "%CurrentVersion%Run%WindowsRarUpdate%")) OR image="schtasks.exe" OR EventCode=7045 OR (EventCode=1 AND like(cmd, "%rylubd%")) | table _time EventCode image cmd object'
  'D-35_splunk_B7_tcpclient_and_unbacked_calltrace'= $win + '((EventCode=1 "TCPClient") OR (EventCode=10 "UNKNOWN"))' + $x + ' | rex "SourceImage: (?<srcimg>[^\r\n]+)" | rex "TargetImage: (?<targetimage>[^\r\n]+)" | eval image=coalesce(image, replace(srcimg, "^.*\\\\", "")) | where EventCode=10 OR like(cmd, "%TCPClient%") | rex "SourceProcessId: (?<spid>\d+)" | eval detail=if(EventCode=10, "pid ".spid." opened other processes from unbacked code (CallTrace UNKNOWN)", cmd) | stats count dc(targetimage) as targets min(_time) as first max(_time) as last by EventCode image detail | where EventCode=1 OR targets>=20 | convert timeformat="%H:%M:%S" ctime(first) ctime(last)'
}
foreach ($k in $s.Keys) {
  if ($Only -and $k -notlike "$Only*") { continue }
  & "$P\scripts\splunk_vm_search.ps1" -Spl $s[$k] -Out "$P\screenshots\$k.png" -Wait 30
}



