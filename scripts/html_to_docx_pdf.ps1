# Convert reports\html\*.html to DOCX + PDF with Word COM (installed Office, no downloads).
# Pictures are embedded (links broken), A4, footer with project title + page X of Y.
param([string]$Project = 'C:\Users\Fayez\Desktop\prg DEPI\Project', [string[]]$Only = @())   # -Only name1,name2 = convert just these
$ErrorActionPreference = 'Stop'
$team = Get-Content "$Project\team.json" -Raw -Encoding UTF8 | ConvertFrom-Json
$word = New-Object -ComObject Word.Application
$word.Visible = $false; $word.DisplayAlerts = 0
try {
  foreach ($name in ((Get-ChildItem "$Project\reports\html\*.html").BaseName | Where-Object { $Only.Count -eq 0 -or $Only -contains $_ })) {
    $src = "$Project\reports\html\$name.html"
    $doc = $word.Documents.Open($src, $false, $true)
    $doc.ActiveWindow.View.Type = 3   # print layout
    foreach ($s in @($doc.InlineShapes)) {
      if ($s.LinkFormat) { $s.LinkFormat.SavePictureWithDocument = $true; $s.LinkFormat.BreakLink() }
    }
    $ps = $doc.PageSetup
    $ps.PaperSize = 7   # A4
    $ps.TopMargin = 51; $ps.BottomMargin = 51; $ps.LeftMargin = 45; $ps.RightMargin = 45
    # scale pictures wider than the text column
    $maxw = $ps.PageWidth - $ps.LeftMargin - $ps.RightMargin
    foreach ($s in @($doc.InlineShapes)) { if ($s.Width -gt $maxw) { $r = $maxw / $s.Width; $s.Width = $maxw; $s.Height = $s.Height * $r } }
    foreach ($t in @($doc.Tables)) { $t.AutoFitBehavior(2); $t.Rows.AllowBreakAcrossPages = $true; $t.Range.ParagraphFormat.SpaceBefore = 0; $t.Range.ParagraphFormat.SpaceAfter = 0; $t.Range.ParagraphFormat.LineSpacingRule = 0; $t.Rows.HeightRule = 0 }   # fit to window
    $f = $doc.Sections(1).Footers(1).Range
    $f.Text = "DEPI - $($team.project) - Supervisor: $($team.supervisor) - Page "
    $f.Font.Size = 8; $f.Font.Name = 'Segoe UI'
    $f.Collapse(0); $f.Fields.Add($f, 33) | Out-Null   # PAGE
    $f = $doc.Sections(1).Footers(1).Range; $f.Collapse(0); $f.InsertAfter(' of '); $f.Collapse(0); $f.Fields.Add($f, 26) | Out-Null  # NUMPAGES
    $doc.SaveAs2("$Project\reports\$name.docx", 16)
    $doc.ExportAsFixedFormat("$Project\reports\$name.pdf", 17, $false, 0)
    "{0}: pages={1} pictures={2}" -f $name, $doc.ComputeStatistics(2), $doc.InlineShapes.Count
    $doc.Close(0)
  }
} finally { $word.Quit() }
