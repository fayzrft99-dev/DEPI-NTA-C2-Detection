param([string]$State)
$ss='C:\Program Files\Splunk\etc\apps\nta_lab\local\savedsearches.conf'; $o='Z:\logs\srv_pipeline_toggle.txt'
$lines=[System.Collections.ArrayList](Get-Content $ss -Encoding utf8); $in=$false; $out=New-Object System.Collections.ArrayList
foreach($l in $lines){
  if($l -match '^\['){ $in = ($l -eq '[NTA - Pipeline test (Splunk to Shuffle)]'); [void]$out.Add($l); continue }
  if($in -and $l -match '^enableSched\s*='){ continue }
  if($in -and $l -match '^disabled\s*='){ [void]$out.Add("disabled = $State"); if($State -eq '0'){ [void]$out.Add('enableSched = 1') }; continue }
  [void]$out.Add($l)
}
[IO.File]::WriteAllLines($ss,[string[]]$out,(New-Object Text.UTF8Encoding $false))
"$(Get-Date -Format HH:mm:ss) pipeline test disabled=$State enableSched=$(if($State -eq '0'){'1'}else{'removed'})" | Out-File $o -Append -Encoding utf8
