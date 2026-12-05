param([Parameter(Mandatory)][string]$Pcap, [Parameter(Mandatory)][string]$Out, [string]$Filter = "", [int]$Goto = 0,
      [Parameter(Mandatory)][string[]]$Keys, [Parameter(Mandatory)][string]$Title, [int]$Settle = 6, [string[]]$DialogKeys = @(), [switch]$Keep)
# Opens Wireshark on $Pcap, sends keyboard shortcuts ONLY while Wireshark's own window is in the foreground
# (checked before every key; aborts otherwise), then captures the dialog whose title matches $Title with PrintWindow.
Add-Type -AssemblyName System.Drawing, System.Windows.Forms
Add-Type @"
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
public class WD {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  delegate bool EP(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EP p, IntPtr l);
  [DllImport("user32.dll")] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool r);
  [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint a, uint b, bool f);
  [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
  [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
  public static void Front(IntPtr h) { uint x; uint fgT = GetWindowThreadProcessId(GetForegroundWindow(), out x); uint me = GetCurrentThreadId();
    uint tgT = GetWindowThreadProcessId(h, out x);
    AttachThreadInput(me, fgT, true); AttachThreadInput(tgT, fgT, true);
    BringWindowToTop(h); SetForegroundWindow(h);
    AttachThreadInput(tgT, fgT, false); AttachThreadInput(me, fgT, false); }
  public static List<KeyValuePair<IntPtr,string>> List(uint pid) {
    var res = new List<KeyValuePair<IntPtr,string>>();
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == pid && IsWindowVisible(h)) { var sb = new StringBuilder(512); GetWindowText(h, sb, 512); if (sb.Length > 0) res.Add(new KeyValuePair<IntPtr,string>(h, sb.ToString())); }
      return true; }, IntPtr.Zero);
    return res; }
}
"@
[WD]::SetProcessDPIAware() | Out-Null
Get-Process Wireshark -EA 0 | Stop-Process -Force; Start-Sleep 1
$a = "-r `"$Pcap`" -t ud"; if ($Filter) { $a += ' -Y "' + $Filter.Replace('"', '\"') + '"' }; if ($Goto) { $a += " -g $Goto" }
$p = Start-Process "C:\Program Files\Wireshark\Wireshark.exe" -ArgumentList $a -PassThru
$main = [IntPtr]::Zero
for ($i = 0; $i -lt 120 -and $main -eq [IntPtr]::Zero; $i++) { Start-Sleep 2; $m = [WD]::List([uint32]$p.Id) | ? { $_.Value -like '*.pcap*' } | select -First 1; if ($m) { $main = $m.Key } }
if ($main -eq [IntPtr]::Zero) { throw 'Wireshark main window not found' }
Start-Sleep 6
[WD]::ShowWindow($main, 3) | Out-Null
function Send-Safe([string]$k, [uint32]$pid_) {
  [WD]::Front($main); Start-Sleep -Milliseconds 700
  $fg = [WD]::GetForegroundWindow(); $fp = 0; [WD]::GetWindowThreadProcessId($fg, [ref]$fp) | Out-Null
  if ($fp -ne $pid_) { Stop-Process -Id $pid_ -Force -EA 0; throw "foreground is not Wireshark (pid $fp) - aborted, no key sent" }
  [System.Windows.Forms.SendKeys]::SendWait($k); Start-Sleep -Milliseconds 900
}
foreach ($k in $Keys) { Send-Safe $k $p.Id }
$dlg = [IntPtr]::Zero
for ($i = 0; $i -lt 60 -and $dlg -eq [IntPtr]::Zero; $i++) { Start-Sleep 2; $m = [WD]::List([uint32]$p.Id) | ? { $_.Value -like $Title } | select -First 1; if ($m) { $dlg = $m.Key } }
if ($dlg -eq [IntPtr]::Zero) { "windows now:"; [WD]::List([uint32]$p.Id) | % { "  $($_.Value)" }; if (-not $Keep) { Stop-Process -Id $p.Id -Force -EA 0 }; throw "dialog '$Title' not found" }
[WD]::MoveWindow($dlg, 0, 0, 1600, 950, $true) | Out-Null
foreach ($k in $DialogKeys) {
  if ($k -match '^SLEEP(\d+)$') { Start-Sleep ([int]$Matches[1]); continue }   # wait (e.g. while the dialog loads), no key sent
  [WD]::Front($dlg); Start-Sleep -Milliseconds 700
  $fg = [WD]::GetForegroundWindow(); $fp = 0; [WD]::GetWindowThreadProcessId($fg, [ref]$fp) | Out-Null
  if ($fp -ne $p.Id) { throw 'foreground lost - aborted' }
  [System.Windows.Forms.SendKeys]::SendWait($k); Start-Sleep -Milliseconds 900
}
Start-Sleep $Settle
$r = New-Object WD+RECT; [WD]::GetWindowRect($dlg, [ref]$r) | Out-Null
$w = $r.R - $r.L; $hh = $r.B - $r.T
$bmp = New-Object System.Drawing.Bitmap $w, $hh
$g = [System.Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
[WD]::PrintWindow($dlg, $hdc, 2) | Out-Null; $g.ReleaseHdc($hdc); $g.Dispose()
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
if (-not $Keep) { Stop-Process -Id $p.Id -Force -EA 0 }
"$Out (${w}x$hh) '$((([WD]::List([uint32]$p.Id)) | ? Key -eq $dlg).Value)'"
