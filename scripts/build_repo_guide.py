# GUIDE.md -> reports/html/00_REPO_GUIDE.html (then html_to_docx_pdf.ps1 -Only 00_REPO_GUIDE makes the PDF).
# Handles only the Markdown that GUIDE.md uses: #/##/### headings, tables, - lists, 1. lists, > quotes, ---, **bold**, *italic*, `code`, [text](link).
# Relative links become absolute GitHub links so they still work inside the PDF.
import html, os, re, sys
proj = sys.argv[1]
REPO = 'https://github.com/fayzrft99-dev/DEPI-NTA-C2-Detection'
md = open(os.path.join(proj, 'GUIDE.md'), encoding='utf-8').read().splitlines()


def inline(t):
    t = html.escape(t, quote=False)
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    def link(m):
        text, href = m.group(1), m.group(2)
        if not href.startswith('http'):
            kind = 'tree' if os.path.isdir(os.path.join(proj, href)) else 'blob'
            href = f'{REPO}/{kind}/main/{href}'
        return f'<a href="{href}">{text}</a>'
    t = re.sub(r'\[([^\]]+)\]\(([^)]+)\)', link, t)
    t = re.sub(r'\*\*([^*]+)\*\*', r'<b>\1</b>', t)
    t = re.sub(r'(?<![*\w])\*([^*]+)\*(?!\*)', r'<i>\1</i>', t)
    return t


out, i = [], 0
while i < len(md):
    l = md[i]
    if l.startswith('|'):
        rows = []
        while i < len(md) and md[i].startswith('|'):
            rows.append([c.strip() for c in md[i].strip('|').split('|')]); i += 1
        hdr, body = rows[0], rows[2:]
        out.append('<table><tr>' + ''.join(f'<th>{inline(c)}</th>' for c in hdr) + '</tr>')
        out += ['<tr>' + ''.join(f'<td>{inline(c)}</td>' for c in r) + '</tr>' for r in body]
        out.append('</table>'); continue
    m = re.match(r'(#{1,3}) (.*)', l)
    if m:
        n = len(m.group(1)); out.append(f'<h{n}>{inline(m.group(2))}</h{n}>')
    elif l.startswith('- '):
        out.append('<ul>')
        while i < len(md) and md[i].startswith('- '):
            out.append(f'<li>{inline(md[i][2:])}</li>'); i += 1
        out.append('</ul>'); continue
    elif re.match(r'\d+\. ', l):
        out.append('<ol>')
        while i < len(md) and re.match(r'\d+\. ', md[i]):
            out.append(f'<li>{inline(re.sub(r"^\d+\. ", "", md[i]))}</li>'); i += 1
        out.append('</ol>'); continue
    elif l.startswith('> '):
        out.append(f'<div class="note">{inline(l[2:])}</div>')
    elif l.strip() == '---':
        out.append('<hr>')
    elif l.strip():
        out.append(f'<p>{inline(l)}</p>')
    i += 1

css = """@page { size:A4; margin:16mm 14mm }
body { font-family:'Segoe UI',Arial,sans-serif; color:#1b2340; font-size:10.5pt; line-height:1.45 }
h1 { color:#1e2a78; font-size:20pt; margin:0 0 6pt }
h2 { color:#1e2a78; font-size:14pt; border-bottom:2pt solid #0aa5c2; padding-bottom:2pt; margin:16pt 0 6pt }
h3 { color:#5b2a9e; font-size:12pt; margin:10pt 0 4pt }
table { width:100%; border-collapse:collapse; margin:4pt 0 8pt }
th { background:#1e2a78; color:#fff; padding:3pt 5pt; font-size:9.5pt; text-align:left }
td { border:1px solid #c9cfe3; padding:3pt 5pt; vertical-align:top; font-size:9.5pt }
code { font-family:Consolas,'Courier New',monospace; font-size:9pt; color:#1e2a78 }
a { color:#0a6fa8 }
.note { border-left:4pt solid #f08a24; background:#fff6ec; padding:5pt 9pt; margin:6pt 0 }
hr { border:0; border-top:1px solid #c9cfe3 }"""
doc = f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Repository Guide – DEPI NTA Project 1</title><style>{css}</style></head><body>\n'
doc += f'<p style="color:#5b2a9e;font-size:9pt;letter-spacing:1pt">DEPI · DIGITAL EGYPT PIONEERS INITIATIVE · Cybersecurity – Incident Response</p>\n'
doc += '\n'.join(out) + f'\n<p style="font-size:9pt;color:#667">Online version with clickable folders: <a href="{REPO}/blob/main/GUIDE.md">{REPO}/blob/main/GUIDE.md</a></p>\n</body></html>\n'
open(os.path.join(proj, 'reports', 'html', '00_REPO_GUIDE.html'), 'w', encoding='utf-8').write(doc)
print('tables:', doc.count('<table>'), 'links:', doc.count('<a href'))
