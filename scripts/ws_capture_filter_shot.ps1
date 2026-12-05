# Types a BPF capture filter into Wireshark's start-page capture-filter field (green = valid) and screenshots it.
# No capture is started: Enter is never sent. Keys are sent only while Wireshark is the foreground window.
param([Parameter(Mandatory)][string]$Filter, [Parameter(Mandatory)][string]$Out)
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type @"
using System; using System.Runtime.InteropServices;
public class WC { [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f); }
"@
[WC]::SetProcessDPIAware() | Out-Null
Get-Process Wireshark -EA 0 | Stop-Process -Force; Start-Sleep 1
$p = Start-Process "C:\Program Files\Wireshark\Wireshark.exe" -PassThru
for ($i = 0; $i -lt 60; $i++) { Start-Sleep 2; $p.Refresh(); if ($p.MainWindowHandle -ne [IntPtr]::Zero -and $p.MainWindowTitle) { break } }
Start-Sleep 8; $h = $p.MainWindowHandle; [WC]::ShowWindow($h, 3) | Out-Null; [WC]::SetForegroundWindow($h) | Out-Null; Start-Sleep 1
$fp = 0; [WC]::GetWindowThreadProcessId([WC]::GetForegroundWindow(), [ref]$fp) | Out-Null
if ($fp -ne $p.Id) { Stop-Process -Id $p.Id -Force; throw 'Wireshark is not in front - no key sent' }
[System.Windows.Forms.SendKeys]::SendWait('+{TAB}'); Start-Sleep -Milliseconds 600; [System.Windows.Forms.SendKeys]::SendWait('+{TAB}'); Start-Sleep -Milliseconds 600
$old = Get-Clipboard -Raw -EA 0; Set-Clipboard -Value $Filter; [System.Windows.Forms.SendKeys]::SendWait('^v'); Start-Sleep 1; if ($old) { Set-Clipboard -Value $old } else { Set-Clipboard -Value $null }; Start-Sleep 3
$r = New-Object WC+RECT; [WC]::GetWindowRect($h, [ref]$r) | Out-Null
$bmp = New-Object Drawing.Bitmap ($r.R - $r.L), ($r.B - $r.T); $g = [Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
[WC]::PrintWindow($h, $hdc, 2) | Out-Null; $g.ReleaseHdc($hdc); $g.Dispose(); $bmp.Save($Out, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
Stop-Process -Id $p.Id -Force -EA 0
"$Out"



