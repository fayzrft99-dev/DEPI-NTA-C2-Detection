# Normalise every NTA alert's output fields for the Shuffle "Build incident record" node (src_ip, dest_ip, dest_port, mitre, severity).
$o='Z:\logs\srv_apply5.txt'; $ss='C:\Program Files\Splunk\etc\apps\nta_lab\local\savedsearches.conf'
Copy-Item $ss "C:\NTA\savedsearches.conf.before_field_norm_$(Get-Date -Format HHmmss)"
"== $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" | Out-File $o -Encoding utf8
$mitre = @{ 'NTA - C2 connection to 4444-4445 (Sysmon EID 3)'='T1571;T1573.001'; 'NTA - Suspicious process from user-writable path (Sysmon EID 1)'='T1204.002;T1036.005';
            'NTA - Suricata alert'='see signature'; 'NTA - Pipeline test (Splunk to Shuffle)'='test' }
$sev = @{ 'NTA - C2 connection to 4444-4445 (Sysmon EID 3)'='critical'; 'NTA - Suspicious process from user-writable path (Sysmon EID 1)'='high'; 'NTA - Suricata alert'='medium'; 'NTA - Pipeline test (Splunk to Shuffle)'='low' }
$lines = [System.Collections.ArrayList](Get-Content $ss -Encoding utf8)
$stanza = ''; $i = 0
while ($i -lt $lines.Count) {
  if ($lines[$i] -match '^\[(.+)\]\s*$') { $stanza = $matches[1] }
  if ($stanza -like 'NTA - *' -and $lines[$i] -match '^search\s*=') {
    $j = $i; while ($lines[$j] -match '\\s*$' -and $j + 1 -lt $lines.Count) { $j++ }   # last line of a continued value
    if ($lines[$j] -notmatch 'NORMALISED-FIELDS') {
      $add = ''
      if ($mitre.ContainsKey($stanza)) { $add += ' | eval mitre=coalesce(mitre,"' + $mitre[$stanza] + '"), severity=coalesce(severity,"' + $sev[$stanza] + '")' }
      $add += ' | fillnull value="n/a" host src_ip dest_ip dest_port mitre | eval severity=coalesce(severity,"high") | eval nta_note="NORMALISED-FIELDS"'
      $lines[$j] = $lines[$j].TrimEnd() + $add
      "normalised: $stanza (search lines $($i+1)-$($j+1))" | Out-File $o -Append -Encoding utf8
    }
    $i = $j
  }
  $i++
}
[IO.File]::WriteAllLines($ss, [string[]]$lines, (New-Object Text.UTF8Encoding $false))
"DONE" | Out-File $o -Append -Encoding utf8
