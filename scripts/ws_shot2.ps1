param([Parameter(Mandatory)][string]$Pcap, [Parameter(Mandatory)][string]$Out, [string]$Filter = "", [string]$Stat = "", [int]$Wait = 20, [string]$Title = "", [string]$TimeFmt = "ud", [int]$Goto = 0, [switch]$Keep)
# Opens Wireshark on $Pcap (optional display filter -Y and one -z statistic), screenshots the main window
# or the dialog whose title matches $Title, then closes Wireshark (unless -Keep).
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text;
public class WS2 {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
  delegate bool EP(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EP p, IntPtr l);
  [DllImport("user32.dll")] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint f);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  public static List<KeyValuePair<IntPtr,string>> List(uint pid) {
    var res = new List<KeyValuePair<IntPtr,string>>();
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p);
      if (p == pid && IsWindowVisible(h)) { var sb = new StringBuilder(512); GetWindowText(h, sb, 512); if (sb.Length > 0) res.Add(new KeyValuePair<IntPtr,string>(h, sb.ToString())); }
      return true; }, IntPtr.Zero);
    return res; }
}
"@
[WS2]::SetProcessDPIAware() | Out-Null
Get-Process Wireshark -EA 0 | Stop-Process -Force; Start-Sleep 1
$a = "-r `"$Pcap`""
if ($Filter) { $a += ' -Y "' + $Filter.Replace('"', '\"') + '"' }
if ($Stat) { $a += " -z $Stat" }
$a += " -t $TimeFmt"; if ($Goto) { $a += " -g $Goto" }
$p = Start-Process "C:\Program Files\Wireshark\Wireshark.exe" -ArgumentList $a -PassThru
# wait until the main window (and the wanted dialog, if any) is up, then let it settle for $Wait seconds
$want = $(if ($Title) { $Title } else { '*.pcap*' })
for ($i = 0; $i -lt 120; $i++) {
  Start-Sleep 2; $wins = [WS2]::List([uint32]$p.Id)
  if (($wins | Where-Object { $_.Value -like $want }) -and ($wins | Where-Object { $_.Value -like '*.pcap*' })) { break }
}
Start-Sleep $Wait
$wins = [WS2]::List([uint32]$p.Id)
$wins | ForEach-Object { "window: $($_.Value)" }
# no keystrokes are sent: everything is set from the command line (filter, -z dialog, -t time format, -g frame)
$h = [IntPtr]::Zero
if ($Title) { $m = $wins | Where-Object { $_.Value -like $Title } | Select-Object -First 1; if ($m) { $h = $m.Key } }
if ($h -eq [IntPtr]::Zero) { $m = $wins | Where-Object { $_.Value -like "*.pcap*" } | Select-Object -First 1; $h = $m.Key; [WS2]::ShowWindow($h, 3) | Out-Null; Start-Sleep 3 }
[WS2]::SetForegroundWindow($h) | Out-Null; Start-Sleep 2
$r = New-Object WS2+RECT; [WS2]::GetWindowRect($h, [ref]$r) | Out-Null
$w = $r.R - $r.L; $hh = $r.B - $r.T
$bmp = New-Object System.Drawing.Bitmap $w, $hh
$g = [System.Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
[WS2]::PrintWindow($h, $hdc, 2) | Out-Null; $g.ReleaseHdc($hdc); $g.Dispose()
$bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
if (-not $Keep) { Stop-Process -Id $p.Id -Force -EA 0 }
"$Out (${w}x$hh)"
