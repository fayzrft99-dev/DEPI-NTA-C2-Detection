# Draws reports/assets/chart_exfil_per_10s.png from exports/tshark_deep/E15_exfil_per_10s.csv
# (bytes victim -> attacker on C2 stream 24, per 10-second bin, PST). System.Drawing only.
param([string]$Project = 'C:\Users\Fayez\Desktop\prg DEPI\Project')
Add-Type -AssemblyName System.Drawing
$rows = Import-Csv "$Project\exports\tshark_deep\E15_exfil_per_10s.csv" | ? stream -eq '24'
# fill every 10 s bin from 10:43:10 to 10:50:50 so empty bins show as gaps
$map = @{}; $rows | % { $map[$_.bin_start_pst] = [double]$_.bytes_victim_to_attacker }
$bins = @(); $t = [datetime]'2026-12-03 10:43:10'
while ($t -le [datetime]'2026-12-03 10:50:50') { $k = $t.ToString('HH:mm:ss'); $bins += ,@($k, ($(if ($map[$k]) { $map[$k] } else { 0 }) / 1e6)); $t = $t.AddSeconds(10) }
$W = 1600; $H = 640; $L = 110; $R = 30; $T = 70; $B = 90
$bmp = New-Object Drawing.Bitmap $W, $H; $g = [Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'ClearTypeGridFit'; $g.Clear([Drawing.Color]::White)
$ink = [Drawing.Color]::FromArgb(25, 25, 25); $muted = [Drawing.Color]::FromArgb(102, 102, 102); $grid = [Drawing.Color]::FromArgb(225, 229, 235)
$fT = New-Object Drawing.Font 'Segoe UI', 20, ([Drawing.FontStyle]::Bold); $f = New-Object Drawing.Font 'Segoe UI', 13; $fs = New-Object Drawing.Font 'Segoe UI', 12
$g.DrawString('Data sent from victim 192.168.1.152 to attacker 192.168.1.87:4444 (C2 stream 24), MB per 10 s, PST', $fT, (New-Object Drawing.SolidBrush $ink), $L - 60, 18)
$max = 25; $pw = $W - $L - $R; $ph = $H - $T - $B
foreach ($v in 0, 5, 10, 15, 20, 25) {
  $y = $T + $ph - $ph * $v / $max
  $g.DrawLine((New-Object Drawing.Pen $grid, 1), $L, $y, $W - $R, $y)
  $s = "$v MB"; $sz = $g.MeasureString($s, $f); $g.DrawString($s, $f, (New-Object Drawing.SolidBrush $muted), $L - $sz.Width - 8, $y - $sz.Height / 2)
}
$n = $bins.Count; $slot = $pw / $n; $bw = [Math]::Max(4, $slot - 4)
$bar = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(37, 125, 224))
for ($i = 0; $i -lt $n; $i++) {
  $v = $bins[$i][1]; $x = $L + $i * $slot + 2
  if ($v -gt 0) {
    $hgt = [Math]::Max(2, $ph * $v / $max); $y = $T + $ph - $hgt
    $path = New-Object Drawing.Drawing2D.GraphicsPath; $r = [Math]::Min(4, $bw / 2)
    if ($hgt -gt 2 * $r) {
      $path.AddArc($x, $y, 2 * $r, 2 * $r, 180, 90); $path.AddArc($x + $bw - 2 * $r, $y, 2 * $r, 2 * $r, 270, 90)
      $path.AddLine($x + $bw, $y + $r, $x + $bw, $y + $hgt); $path.AddLine($x + $bw, $y + $hgt, $x, $y + $hgt); $path.CloseFigure()
      $g.FillPath($bar, $path)
    } else { $g.FillRectangle($bar, $x, $y, $bw, $hgt) }
  }
  if ($bins[$i][0].EndsWith(':00')) {
    $s = $bins[$i][0].Substring(0, 5); $sz = $g.MeasureString($s, $f)
    $g.DrawString($s, $f, (New-Object Drawing.SolidBrush $muted), $x + $bw / 2 - $sz.Width / 2, $T + $ph + 8)
  }
}
$g.DrawLine((New-Object Drawing.Pen $muted, 1), $L, $T + $ph, $W - $R, $T + $ph)
# annotations (text ink, not series colour)
$peak = ($bins | sort { $_[1] } -Descending | select -First 1)
$g.DrawString("bulk transfer 10:46:50 - 10:49:40 (about 270 MB); peak 21.0 MB in the 10:49:20 bin", $fs, (New-Object Drawing.SolidBrush $ink), $L + 8, $T + 6)
$g.DrawString('Bins before 10:46:50 hold under 0.03 MB each (session set-up and keep-alives). Source: E15_exfil_per_10s.csv (tshark, frame times converted to PST = UTC-8).', $fs, (New-Object Drawing.SolidBrush $muted), $L - 60, $H - 34)
$out = "$Project\reports\assets\chart_exfil_per_10s.png"; New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null
$bmp.Save($out, [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose(); $out
