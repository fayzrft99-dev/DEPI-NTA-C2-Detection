# Renders lines of a tool's text output (e.g. `tshark -x`) to a PNG so it can sit in a report as evidence.
# The image is labelled with the exact command, so it is never mistaken for a GUI screenshot.
param([Parameter(Mandatory)][string]$In, [Parameter(Mandatory)][string]$Out, [int]$From = 1, [int]$To = 0,
      [Parameter(Mandatory)][string]$Title, [string[]]$Highlight = @(), [int]$Width = 1300)
Add-Type -AssemblyName System.Drawing
$lines = Get-Content $In -Encoding UTF8; if ($To -le 0) { $To = $lines.Count }
$body = $lines[($From - 1)..($To - 1)]
$f = New-Object Drawing.Font 'Consolas', 15; $ft = New-Object Drawing.Font 'Segoe UI', 15, ([Drawing.FontStyle]::Bold)
$lh = 24; $W = $Width; $H = 70 + $lh * $body.Count + 20
$bmp = New-Object Drawing.Bitmap $W, $H; $g = [Drawing.Graphics]::FromImage($bmp); $g.TextRenderingHint = 'ClearTypeGridFit'
$g.Clear([Drawing.Color]::FromArgb(30, 30, 30))
$g.FillRectangle((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(45, 45, 48))), 0, 0, $W, 52)
$g.DrawString($Title, $ft, [Drawing.Brushes]::White, 14, 13)
$hl = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(90, 70, 20))
$y = 64
foreach ($l in $body) {
  if ($Highlight | Where-Object { $l -like "*$_*" }) { $g.FillRectangle($hl, 8, $y - 1, $W - 16, $lh) }
  $g.DrawString($l, $f, (New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(220, 220, 220))), 14, $y); $y += $lh
}
$bmp.Save($Out, [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose(); "$Out ${W}x$H"
