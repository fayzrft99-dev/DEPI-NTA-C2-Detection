# Step 3 (PC1_V, user Soso): WSL1 Ubuntu 24.04 (Canonical rootfs, already imported as ZeekUbuntu), install Zeek, run it on the PCAPs.
# Everything is printed to this console window (screenshot evidence) and saved to \\VBOXSVR\nta\zeek\pc1_step3.txt.
$ErrorActionPreference = 'Continue'
Start-Transcript -Path '\\VBOXSVR\nta\zeek\pc1_step3.txt' -Force | Out-Null
if (-not (Test-Path Z:\zeek)) { net.exe use Z: \\VBOXSVR\nta }
wsl.exe -l -v
$mnt = 'mkdir -p /mnt/nta && (mountpoint -q /mnt/nta || mount -t drvfs Z: /mnt/nta)'
wsl.exe -d ZeekUbuntu -u root -- bash -c "$mnt && bash /mnt/nta/zeek/install_zeek.sh" | Tee-Object -Variable a
wsl.exe -d ZeekUbuntu -u root -- bash -c "$mnt && bash /mnt/nta/zeek/run_zeek.sh" | Tee-Object -Variable b
Get-PSDrive C | Format-Table Used, Free
Stop-Transcript | Out-Null
'STEP3_DONE'
