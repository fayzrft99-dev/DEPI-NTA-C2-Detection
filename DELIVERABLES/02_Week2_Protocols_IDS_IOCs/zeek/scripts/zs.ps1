# Shows one Zeek log section in this console (PC1_V). Usage: zs.ps1 <capture> <section>
param([string]$Cap, [string]$Sec)
wsl.exe -d ZeekUbuntu -u root -- bash -c "mkdir -p /mnt/nta; mountpoint -q /mnt/nta || mount -t drvfs Z: /mnt/nta; bash /mnt/nta/zeek/zeek_summary.sh $Cap $Sec"
