# Runs a read-only command in a real PowerShell console window and screenshots that window (PrintWindow),
# so the evidence is the tool's own console output, exactly as an analyst sees it.
param([Parameter(Mandatory)][string]$Command, [Parameter(Mandatory)][string]$Out, [int]$Wait = 6, [int]$Cols = 160, [int]$Rows = 42)
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System; using System.Runtime.InteropServices;
public class CS { [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f); }
"@
[CS]::SetProcessDPIAware() | Out-Null
$title = 'NTA evidence ' + [guid]::NewGuid().ToString('N').Substring(0, 6)
$cmd = "`$host.UI.RawUI.WindowTitle='$title'; `$host.UI.RawUI.BufferSize = New-Object Management.Automation.Host.Size($Cols, 3000); " +
       "`$host.UI.RawUI.WindowSize = New-Object Management.Automation.Host.Size($Cols, $Rows); Set-Location 'C:\Users\Fayez\Desktop\prg DEPI\Project'; " +
       "Write-Host ('PS ' + (Get-Location) + '> ' + @'`n$Command`n'@.Trim()) -ForegroundColor Yellow; $Command; Start-Sleep 600"
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
$p = Start-Process powershell -ArgumentList "-NoProfile -NoExit -EncodedCommand $enc" -PassThru
$h = [IntPtr]::Zero
for ($i = 0; $i -lt 40 -and $h -eq [IntPtr]::Zero; $i++) { Start-Sleep 1; $p.Refresh(); if ($p.MainWindowTitle -eq $title) { $h = $p.MainWindowHandle } }
if ($h -eq [IntPtr]::Zero) { Stop-Process -Id $p.Id -Force -EA 0; throw 'console window not found' }
Start-Sleep $Wait
$r = New-Object CS+RECT; [CS]::GetWindowRect($h, [ref]$r) | Out-Null
$bmp = New-Object Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T); $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
[CS]::PrintWindow($h, $hdc, 2) | Out-Null; $g.ReleaseHdc($hdc); $g.Dispose(); $bmp.Save($Out, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
Stop-Process -Id $p.Id -Force -EA 0
"$Out ($($r.R - $r.L)x$($r.B - $r.T))"
