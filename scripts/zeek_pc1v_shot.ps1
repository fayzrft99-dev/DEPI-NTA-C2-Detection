# Runs one Zeek summary section in the real PowerShell console on PC1_V (WSL1 Zeek) and saves a screenshot of the VM screen.
# Keys go to PC1_V only (VBoxManage); read-only on the Zeek logs.
param([Parameter(Mandatory)][string]$Cap, [Parameter(Mandatory)][string]$Sec, [Parameter(Mandatory)][string]$Out, [int]$Wait = 12)
$VB = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
& $VB controlvm PC1_V keyboardputstring "cls; powershell -ep bypass -file \\VBOXSVR\nta\zeek\zs.ps1 $Cap $Sec" | Out-Null
& $VB controlvm PC1_V keyboardputscancode 1c 9c | Out-Null
Start-Sleep $Wait
& $VB controlvm PC1_V keyboardputscancode 2a aa | Out-Null; Start-Sleep 1
& $VB controlvm PC1_V screenshotpng $Out | Out-Null
$Out

