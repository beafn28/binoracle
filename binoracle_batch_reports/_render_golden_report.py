#!/usr/bin/env python3
"""Convierte GOLDEN_REPORT_TEMPLATE.md a HTML + PDF con estilo profesional.

No es parte del motor de binoracle -- script puntual de la auditoria de
informes (2026-12-04) para entregar el golden report en los formatos que
pidio el usuario. Convierte los bloques <!-- --> y "> NOTA DEL AUDITOR"
(invisibles o indistinguibles en markdown puro) en cajas visibles con estilo
propio, para que el documento sea legible como entregable real.
"""
import re
import sys
from pathlib import Path

import markdown as md

HERE = Path(__file__).parent
SRC = HERE / "GOLDEN_REPORT_TEMPLATE.md"
OUT_HTML = HERE / "GOLDEN_REPORT_TEMPLATE.html"
OUT_PDF = HERE / "GOLDEN_REPORT_TEMPLATE.pdf"

raw = SRC.read_text(encoding="utf-8")

# 1) Extrae los 2 bloques de comentario HTML <!-- ... --> (metadata al
#    principio, checklist de aprobacion al final) y los convierte en
#    secciones visibles propias, en vez de dejarlos como comentarios
#    invisibles en el render final.
comment_blocks = re.findall(r"<!--(.*?)-->", raw, flags=re.DOTALL)
body = re.sub(r"<!--.*?-->", "", raw, flags=re.DOTALL).strip()

meta_block = comment_blocks[0].strip() if len(comment_blocks) > 0 else ""
checklist_block = comment_blocks[1].strip() if len(comment_blocks) > 1 else ""


def _esc(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


# 2) Convierte cada blockquote "> NOTA DEL AUDITOR -- ..." en una caja
#    ambar distinta de una cita normal (las citas ">" normales, como el
#    veredicto "EXPLOIT VERIFICADO", se dejan intactas para que markdown
#    las procese como blockquote estandar).
def _convert_auditor_notes(text: str) -> str:
    lines = text.split("\n")
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("> NOTA DEL AUDITOR"):
            note_lines = []
            while i < len(lines) and lines[i].startswith(">"):
                note_lines.append(lines[i][1:].strip())
                i += 1
            note_text = " ".join(note_lines)
            note_text = note_text.replace("NOTA DEL AUDITOR -- ", "")
            note_html = md.markdown(note_text, extensions=["extra"])
            out.append(
                f'<div class="auditor-note"><div class="auditor-note-label">'
                f'NOTA DEL AUDITOR</div><div class="auditor-note-body">{note_html}</div></div>'
            )
            continue
        out.append(line)
        i += 1
    return "\n".join(out)


body_with_notes = _convert_auditor_notes(body)
body_html = md.markdown(
    body_with_notes, extensions=["extra", "sane_lists", "fenced_code", "tables"]
)

meta_html = md.markdown(meta_block, extensions=["extra"]) if meta_block else ""


def _render_checklist(text: str) -> str:
    """El bloque checklist no tiene saltos de parrafo entre items ('[ ] N. ...'
    todos seguidos, sin linea en blanco) -- markdown.markdown() los fusiona en
    un unico parrafo. Se parsea a mano: titulo + lista real de items, quitando
    los separadores '====' decorativos."""
    lines = [l for l in text.split("\n") if not re.match(r"^=+$", l.strip())]
    text = "\n".join(lines).strip()
    # separa el titulo (todo antes del primer "[ ]") de los items
    parts = re.split(r"(?=\[ \])", text, maxsplit=1)
    title = parts[0].strip()
    items_text = parts[1] if len(parts) > 1 else ""
    items = re.findall(r"\[ \]\s*(\d+\.\s*.+?)(?=\[ \]|\Z)", items_text, flags=re.DOTALL)
    title_html = md.markdown(title, extensions=["extra"]) if title else ""
    def _inline(s: str) -> str:
        return re.sub(r"`([^`]+)`", r"<code>\1</code>", _esc(s))

    li_html = "".join(
        f'<li class="chk"><span class="chk-box"></span><span>{_inline(it.strip())}</span></li>'
        for it in items
    )
    return f"{title_html}<ul>{li_html}</ul>"


checklist_html = _render_checklist(checklist_block) if checklist_block else ""

CSS = """
:root{
  --bg:#0a0d12; --surf:#10151f; --surf2:#161d2b; --line:#232b3d;
  --tx:#e8edf5; --mut:#8b96ab; --acc:#00c2e0; --amb:#ffb020; --pur:#8b7dff;
  --ok:#2ecc71; --danger:#ff5a68;
  font-family:'Inter',-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;
}
*{box-sizing:border-box}
body{background:var(--bg);color:var(--tx);line-height:1.65;margin:0;
  padding:48px 20px 80px;font-size:16px}
.page{max-width:860px;margin:0 auto}
.doc-badge{display:inline-flex;align-items:center;gap:8px;font-family:'IBM Plex Mono',monospace;
  font-size:11.5px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:var(--amb);
  background:rgba(255,176,32,.1);border:1px solid rgba(255,176,32,.3);padding:6px 14px;
  border-radius:999px;margin-bottom:18px}
h1{font-size:30px;margin:0 0 6px;letter-spacing:-0.01em}
h2{font-size:22px;margin:40px 0 14px;padding-bottom:8px;border-bottom:1px solid var(--line)}
h3{font-size:17px;margin:28px 0 10px;color:var(--acc)}
p{margin:0 0 14px}
a{color:var(--acc)}
ul,ol{padding-left:24px;margin:0 0 14px}
li{margin-bottom:4px}
code{background:var(--surf2);border:1px solid var(--line);border-radius:4px;
  padding:1px 6px;font-family:'IBM Plex Mono',monospace;font-size:13px}
pre{background:var(--surf);border:1px solid var(--line);border-radius:10px;
  padding:16px;overflow-x:auto}
pre code{background:none;border:none;padding:0}
table{width:100%;border-collapse:collapse;margin:0 0 18px;font-size:14.5px}
th,td{border:1px solid var(--line);padding:8px 12px;text-align:left}
th{background:var(--surf2);color:var(--mut);font-weight:600;font-size:12.5px;
  text-transform:uppercase;letter-spacing:.03em}
blockquote{border-left:3px solid var(--acc);margin:0 0 16px;padding:8px 16px;
  background:var(--surf);border-radius:0 8px 8px 0;color:var(--tx)}
.meta-card{background:linear-gradient(135deg,rgba(0,194,224,.08),rgba(139,125,255,.06));
  border:1px solid var(--line);border-radius:14px;padding:24px 28px;margin-bottom:36px}
.meta-card h2{border:none;margin-top:0;font-size:16px;text-transform:uppercase;
  letter-spacing:.05em;color:var(--mut)}
.meta-card p{margin-bottom:10px}
.auditor-note{background:rgba(255,176,32,.07);border:1px solid rgba(255,176,32,.28);
  border-radius:10px;padding:14px 18px;margin:0 0 20px}
.auditor-note-label{font-family:'IBM Plex Mono',monospace;font-size:11px;font-weight:700;
  letter-spacing:.08em;text-transform:uppercase;color:var(--amb);margin-bottom:6px}
.auditor-note-body{font-size:14.5px;color:var(--tx);opacity:.92}
.auditor-note-body p{margin:0 0 8px}
.auditor-note-body p:last-child{margin-bottom:0}
.checklist-card{background:var(--surf);border:1px solid var(--line);border-radius:14px;
  padding:24px 28px;margin-top:40px}
.checklist-card h2{border:none;margin-top:0;color:var(--acc)}
.checklist-card ul{list-style:none;padding-left:0}
li.chk{display:flex;align-items:flex-start;gap:10px;margin-bottom:10px;font-size:14.5px}
.chk-box{flex-shrink:0;width:17px;height:17px;border:2px solid var(--mut);border-radius:4px;
  margin-top:2px}
footer{margin-top:48px;padding-top:20px;border-top:1px solid var(--line);
  color:var(--mut);font-size:13px;font-style:italic}
@media print{
  body{background:#fff;color:#1a1f2b;padding:0}
  .page{max-width:100%}
  h1,h2,h3{color:#1a1f2b}
  h2{border-bottom-color:#d1d5db}
  h3{color:#0a7d94}
  a{color:#0a7d94}
  blockquote{color:#1a1f2b;background:#f3f6fb;border-left-color:#0a7d94}
  table{color:#1a1f2b}
  th,td{border-color:#d1d5db}
  th{background:#eef1f6;color:#4a5568}
  .meta-card{background:#f3f6fb;color:#1a1f2b;border-color:#d1d5db;
    -webkit-print-color-adjust:exact;print-color-adjust:exact}
  .meta-card p,.meta-card li{color:#1a1f2b}
  .auditor-note{background:#fff7e8;border-color:#e8c77a;
    -webkit-print-color-adjust:exact;print-color-adjust:exact}
  .auditor-note-body,.auditor-note-body p{color:#1a1f2b}
  .checklist-card{background:#f8f9fb;border-color:#d1d5db;color:#1a1f2b}
  .checklist-card h2{color:#0a7d94}
  li.chk span:last-child{color:#1a1f2b}
  .chk-box{border-color:#4a5568}
  pre{background:#f3f4f7;color:#1a1f2b}
  code{background:#f0f1f4;color:#9a3412}
  footer{color:#6b7280}
  h2{page-break-after:avoid}
  .auditor-note,table,pre{page-break-inside:avoid}
}
"""

html_doc = f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>GOLDEN REPORT -- binoracle</title>
<style>{CSS}</style>
</head>
<body>
<div class="page">
  <span class="doc-badge">PROPUESTO &middot; pendiente de aprobacion</span>
  <h1>GOLDEN REPORT -- binoracle</h1>
  <p style="color:var(--mut);margin-bottom:28px">Plantilla de referencia para estandarizar los informes de investigacion CVE. Generado por auditoria tecnica exhaustiva de 90 informes (2026-12-04).</p>
  <div class="meta-card">
    {meta_html}
  </div>
  {body_html}
  <div class="checklist-card">
    {checklist_html}
  </div>
  <footer>Documento generado por el proceso de auditoria de calidad de informes de binoracle. No sustituye ningun informe existente ni dispara ninguna reescritura automatica.</footer>
</div>
</body>
</html>
"""

OUT_HTML.write_text(html_doc, encoding="utf-8")
print(f"HTML escrito: {OUT_HTML} ({len(html_doc)} bytes)")

# 3) Exporta a PDF real con Playwright (mismo mecanismo que usa
#    binoracle/web_cve.py para los PDFs de informes individuales).
from playwright.sync_api import sync_playwright

with sync_playwright() as pw:
    browser = pw.chromium.launch(headless=True)
    page = browser.new_page(viewport={"width": 1100, "height": 1400})
    page.goto(f"file://{OUT_HTML.resolve()}", wait_until="load")
    page.wait_for_timeout(300)
    pdf_bytes = page.pdf(
        format="A4",
        print_background=True,
        margin={"top": "16mm", "bottom": "16mm", "left": "18mm", "right": "18mm"},
    )
    browser.close()

OUT_PDF.write_bytes(pdf_bytes)
print(f"PDF escrito: {OUT_PDF} ({len(pdf_bytes)} bytes)")
