# Renders every page of a PDF and tiles them into one contact-sheet PNG for visual checking.
param([Parameter(Mandatory)][string]$Pdf, [Parameter(Mandatory)][string]$OutDir, [int]$Cols = 5)
New-Item -ItemType Directory -Force $OutDir | Out-Null
& "$PSScriptRoot\pdf_pages_to_png.ps1" -Pdf (Resolve-Path $Pdf).Path -OutDir $OutDir -Width 700 | Out-Null
Add-Type -AssemblyName System.Drawing
$f = @(Get-ChildItem $OutDir -Filter *.png | Where-Object Name -notlike 'sheet*' | Sort-Object { [int]($_.BaseName -replace '.*_p', '') })
$w = 420; $h = 594; $rows = [math]::Ceiling($f.Count / $Cols)
$b = New-Object System.Drawing.Bitmap ($w * $Cols), ($h * $rows); $g = [System.Drawing.Graphics]::FromImage($b); $g.Clear([System.Drawing.Color]::Gray)
$i = 0; foreach ($p in $f) { $im = [System.Drawing.Image]::FromFile($p.FullName); $g.DrawImage($im, [int](($i % $Cols) * $w), [int]([math]::Floor($i / $Cols) * $h), $w - 4, $h - 4); $im.Dispose(); $i++ }
$out = Join-Path $OutDir 'sheet.png'; $b.Save($out, [System.Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $b.Dispose()
"$($f.Count) pages -> $out"
