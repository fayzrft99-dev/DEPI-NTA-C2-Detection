# Step 1 (PC1_V, admin): read-only checks before enabling WSL1 for Zeek.
$o = '\\VBOXSVR\nta\zeek\pc1_check.txt'
& {
  $os = Get-CimInstance Win32_OperatingSystem
  "$($os.Caption) build $($os.BuildNumber)"
  Get-PSDrive C | Format-Table Used, Free
  Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Windows-Subsystem-Linux | Format-Table FeatureName, State
  Get-ChildItem \\VBOXSVR\nta\pcap | Format-Table Name, Length
  Test-NetConnection download.opensuse.org -Port 443 | Format-Table ComputerName, TcpTestSucceeded
  Test-NetConnection wslstorestorage.blob.core.windows.net -Port 443 | Format-Table ComputerName, TcpTestSucceeded
  wsl.exe --status
} *> $o
'written'
