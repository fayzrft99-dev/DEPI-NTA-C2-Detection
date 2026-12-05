# Runs one SPL search in Splunk Web inside the Server_SPL VM (Edge, already signed in) and saves a screenshot of the VM screen.
# Keys go to the VM only (VBoxManage); the host desktop is not touched. Read-only searches.
param([Parameter(Mandatory)][string]$Spl, [Parameter(Mandatory)][string]$Out, [int]$Wait = 25)
$VB = 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe'
$q = [Uri]::EscapeDataString($Spl)
$url = "localhost:8000/en-US/app/search/search?q=$q&display.page.search.mode=verbose&display.page.search.tab=statistics"
& $VB controlvm Server_SPL keyboardputscancode 1d 26 a6 9d | Out-Null; Start-Sleep -Milliseconds 800   # Ctrl+L (address bar)
& $VB controlvm Server_SPL keyboardputstring $url | Out-Null; Start-Sleep -Milliseconds 800
& $VB controlvm Server_SPL keyboardputscancode 1c 9c | Out-Null                                          # Enter
Start-Sleep $Wait
& $VB controlvm Server_SPL screenshotpng $Out | Out-Null
"$Out"
