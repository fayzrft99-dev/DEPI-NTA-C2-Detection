# Step 2 (PC1_V, admin): enable the Windows Subsystem for Linux feature (WSL1 only, no Hyper-V), then restart.
$o = '\\VBOXSVR\nta\zeek\pc1_step2.txt'
& {
  dism.exe /online /enable-feature /featurename:Microsoft-Windows-Subsystem-Linux /all /norestart
  "exit=$LASTEXITCODE"
} *> $o
shutdown.exe /r /t 5 /c 'Restart to finish enabling WSL (Zeek lab task)'
