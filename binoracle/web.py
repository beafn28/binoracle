"""Local web interface for binoracle (stdlib http.server only, no extra deps).

`binoracle serve` starts a localhost-only dashboard to drive every command and option from
the browser, with the interactive HTML report embedded. It calls the workflows in-process."""
from __future__ import annotations

import json
import threading
from urllib.parse import urlparse, parse_qs
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .config import load_config
from .llm import make_backend
from .oracles import build_registry
from .store.session import SessionStore
from .workflows.triage import run_triage
from .workflows.vulnhunt import run_hunt
from .workflows.primitives import run_primitives
from .workflows.verify import auto_verify
from .workflows.enrich import enrich_findings, executive_summary
from .workflows.rop import build_rop_chain
from .workflows.shellcode import gen_shellcode
from .workflows.fuzz import generate_fuzz
from .workflows.fmtstring import fmtstring_help
from .workflows.skeleton import generate_skeleton
from .workflows.verify import verify_address
from .report.html import render_html

_registries: dict = {}


def _reg(binary):
    if binary not in _registries:
        _registries[binary] = build_registry(binary, enable_dynamic=True)
    return _registries[binary]


def _tool_text(reg, name, **kw):
    t = reg.get(name)
    if not t:
        return f"(tool {name} unavailable)"
    r = t.run(**kw)
    return r.data if r.ok else f"[unavailable] {r.error}"


# Categorias para el indice navegable de la base de conocimiento (Conocimiento / RAG).
_KB_CATS = [
    ("Stack", ["ret2win", "rop", "ret2libc", "format-string", "canary-bypass", "advanced-rop"]),
    ("Heap", ["heap", "modern-heap", "heap-grooming", "heap-version-matrix", "uaf-typeconfusion", "io-file"]),
    ("Enlace y RCE al salir", ["got-plt", "exit-handlers"]),
    ("Bugs de entrada", ["integer-bugs"]),
    ("Syscalls y shellcode", ["syscalls-seccomp", "shellcoding", "syscall-table"]),
    ("Concurrencia", ["race-conditions"]),
    ("Kernel", ["kernel-pwn", "kernel-mitigations", "ebpf"]),
    ("Otras plataformas", ["browser-v8", "browser-v8-modern", "windows-exploit", "windows-mitigations", "pe-dll", "macos-macho", "arm-mips"]),
    ("Sistemas y embebido", ["android-native", "firmware-embedded", "vm-escape", "arm64-exploitation"]),
    ("Reversing", ["anti-debug", "go-rust-reversing", "ghidra-rpc", "compiler-patterns",
                   "obfuscation-deobfuscation"]),
    ("Metodologia y referencia", ["mitigations", "pie", "methodology", "tools", "references"]),
]


_LIB_TEMPLATE = """<!doctype html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Biblioteca</title>
<style>
:root{--bg:#f6f7f9;--panel:#fff;--line:#e5e7eb;--tx:#1c2024;--mut:#6b7280;--acc:#3757e0;--code:#f1f3f5;--codetx:#0b3d2e}
@media(prefers-color-scheme:dark){:root{--bg:#0e1116;--panel:#151a21;--line:#242b34;--tx:#e6e9ee;--mut:#8b97a6;--acc:#6f9bff;--code:#0b0f14;--codetx:#7ee2b8}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.6 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--tx);display:flex;height:100vh;overflow:hidden}
#nav{width:280px;flex-shrink:0;background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column;height:100vh}
#navhead{padding:16px 16px 10px}
#navhead h1{font-size:15px;margin:0 0 3px}
#navhead .sub{color:var(--mut);font-size:12px}
#search{width:100%;margin-top:10px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--tx);font-size:13px;outline:none}
#search:focus{border-color:var(--acc)}
#navlist{overflow-y:auto;padding:6px 8px 24px;flex:1}
.cat{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--mut);margin:14px 8px 4px;font-weight:600}
.doc{display:block;padding:6px 10px;border-radius:7px;color:var(--tx);text-decoration:none;cursor:pointer;font-size:13px}
.doc:hover{background:var(--bg)}
.doc.active{background:var(--acc);color:#fff}
#main{flex:1;overflow-y:auto;padding:34px 46px 80px;max-width:900px}
#main h2{font-size:24px;margin:0 0 18px;border-bottom:1px solid var(--line);padding-bottom:12px}
#main h3{font-size:17px;margin:26px 0 8px;color:var(--acc)}
#main h4{font-size:14px;margin:18px 0 6px}
#main p{margin:8px 0}
#main ul,#main ol{margin:8px 0;padding-left:24px}
#main li{margin:3px 0}
#main strong{font-weight:700;color:var(--tx)}
#main em{font-style:italic}
#main code{background:var(--code);color:var(--codetx);padding:1px 5px;border-radius:4px;font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
#main pre{background:var(--code);border:1px solid var(--line);border-radius:9px;padding:13px 15px;overflow-x:auto;margin:12px 0}
#main pre code{background:none;padding:0;color:var(--tx)}
.xref{color:var(--acc);cursor:pointer;text-decoration:none;border-bottom:1px dotted var(--acc)}
.tbl-wrap{overflow-x:auto;margin:14px 0}
#main table{border-collapse:collapse;width:100%;font-size:13px}
#main th,#main td{border:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top}
#main th{background:var(--code);font-weight:600;white-space:nowrap}
#main tr:nth-child(even) td{background:color-mix(in srgb, var(--panel) 96%, var(--tx) 4%)}
.empty{color:var(--mut);padding:40px 0}
mark{background:#ffe08a;color:#000;border-radius:2px}
</style></head><body>
<aside id="nav">
 <div id="navhead"><h1>Biblioteca de explotacion</h1><div class="sub">__NDOCS__ temas, __NSEC__ secciones</div>
  <input id="search" placeholder="Buscar (ej. tcache, ret2libc, seccomp)..."></div>
 <div id="navlist"></div>
</aside>
<main id="main"><div class="empty">Selecciona un tema del menu.</div></main>
<script>
const DOCS=__DATA__;
const nav=document.getElementById('navlist'),main=document.getElementById('main'),search=document.getElementById('search');
function buildNav(filter){
 nav.innerHTML='';const f=(filter||'').toLowerCase();let cat=null,shown=0;
 DOCS.forEach(d=>{
  if(f && d.title.toLowerCase().indexOf(f)<0 && d.text.indexOf(f)<0) return;
  if(d.cat!==cat){cat=d.cat;const h=document.createElement('div');h.className='cat';h.textContent=cat;nav.appendChild(h);}
  const a=document.createElement('a');a.className='doc';a.textContent=d.title;a.dataset.id=d.id;
  a.onclick=()=>show(d.id,f);nav.appendChild(a);shown++;});
 if(!shown){const e=document.createElement('div');e.className='cat';e.textContent='sin resultados';nav.appendChild(e);}
 return shown;
}
function show(id,hl){
 const d=DOCS.find(x=>x.id===id);if(!d)return;
 [...nav.querySelectorAll('.doc')].forEach(x=>x.classList.toggle('active',x.dataset.id===id));
 main.innerHTML=d.html;main.scrollTop=0;
 main.querySelectorAll('.xref').forEach(x=>x.onclick=()=>{const t=x.dataset.doc;buildNav(search.value.trim());show(t);});
 if(hl && hl.length>1) highlight(hl);
}
function highlight(term){
 const rx=new RegExp('('+term.replace(/[.*+?^${}()|[\\]\\\\]/g,'\\\\$&')+')','gi');
 const walk=n=>{if(n.nodeType===3){const m=n.nodeValue;if(rx.test(m)){const s=document.createElement('span');s.innerHTML=m.replace(rx,'<mark>$1</mark>');n.replaceWith(s);}}
  else if(n.nodeType===1 && n.tagName!=='MARK' && n.childNodes) [...n.childNodes].forEach(walk);};
 [...main.childNodes].forEach(walk);
}
let t=null;
search.oninput=()=>{clearTimeout(t);t=setTimeout(()=>{const n=buildNav(search.value.trim());
 const f=search.value.trim();if(f.length>1){const first=DOCS.find(d=>d.title.toLowerCase().indexOf(f.toLowerCase())>=0||d.text.indexOf(f.toLowerCase())>=0);if(first)show(first.id,f);}},180);};
buildNav('');
if(DOCS.length)show(DOCS[0].id);
</script></body></html>"""


def _md_inline(s: str) -> str:
    import re as _re
    s = (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    s = _re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = _re.sub(r"\[\[([a-z0-9-]+)\]\]", r'<a class="xref" data-doc="\1">\1</a>', s)
    # markdown estandar de enfasis: **negrita**, luego *cursiva*/_cursiva_ (tras negrita, para que
    # el primer/ultimo '*' de '**x**' no se consuma como cursiva de un solo asterisco).
    s = _re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = _re.sub(r"(?<!\*)\*([^*\s][^*]*?)\*(?!\*)", r"<em>\1</em>", s)
    s = _re.sub(r"(?<!\w)_([^_\s][^_]*?)_(?!\w)", r"<em>\1</em>", s)
    # [texto](url) -> enlace real (ninguna cheat sheet actual lo usa, pero por si acaso)
    s = _re.sub(r"\[([^\]]+)\]\((https?://[^\s)]+)\)", r'<a href="\2" target="_blank" rel="noopener">\1</a>', s)
    return s


_TABLE_SEP_RE = __import__("re").compile(r"^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)+\|?\s*$")
_OL_RE = __import__("re").compile(r"^(\d+)\.\s+(.*)$")
# `![alt](data:image/png;base64,...)` -- la misma sintaxis que cve_agent.render_investigation y
# auto_chain._run_report_stage ya usan para incrustar las capturas de evidencia (web y binario)
# como imagen. Bug real: sin este patron, _md_to_html trataba esa linea como texto plano de un
# parrafo normal -- _md_inline la escapaba entera (&/</>) y la mostraba como un bloque de texto
# base64 ilegible de decenas de KB en vez de pintar la imagen real.
_IMG_RE = __import__("re").compile(r"^!\[([^\]]*)\]\(([^)\s]+)\)$")


def _md_table_row(line: str) -> list:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [c.strip() for c in s.split("|")]


def _md_to_html(text: str) -> str:
    """Mini renderer markdown -> HTML (titulos, bloques de codigo, tablas, listas con y sin
    numeros, parrafos con **negrita**/*cursiva*/`codigo`)."""
    out = []
    lines = text.split("\n")
    i = 0
    in_list = None  # None | 'ul' | 'ol'
    para: list = []  # buffer de lineas planas consecutivas -> un solo parrafo fluido

    def flush_para():
        if para:
            out.append(f"<p>{_md_inline(' '.join(para))}</p>")
            para.clear()

    def close_list():
        nonlocal in_list
        if in_list:
            out.append(f"</{in_list}>"); in_list = None

    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            flush_para(); close_list()
            code = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                code.append(lines[i]); i += 1
            i += 1
            esc = "\n".join(code).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            out.append(f"<pre><code>{esc}</code></pre>")
            continue
        _img_m = _IMG_RE.match(line.strip())
        if _img_m:
            flush_para(); close_list()
            _alt, _src = _img_m.group(1), _img_m.group(2)
            _alt_esc = _alt.replace("&", "&amp;").replace('"', "&quot;")
            _src_esc = _src.replace("&", "&amp;").replace('"', "&quot;")
            out.append(f'<img src="{_src_esc}" alt="{_alt_esc}" loading="lazy" '
                       f'style="max-width:100%;border:1px solid #333;border-radius:4px">')
            i += 1
            continue
        # tabla: fila '| a | b |' seguida de la fila separadora '|---|---|'
        if (line.strip().startswith("|") and i + 1 < len(lines)
                and _TABLE_SEP_RE.match(lines[i + 1])):
            flush_para(); close_list()
            head = _md_table_row(line)
            i += 2   # salta cabecera + separador
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(_md_table_row(lines[i])); i += 1
            thead = "".join(f"<th>{_md_inline(c)}</th>" for c in head)
            tbody = "".join("<tr>" + "".join(f"<td>{_md_inline(c)}</td>" for c in r) + "</tr>"
                            for r in rows)
            out.append(f'<div class="tbl-wrap"><table><thead><tr>{thead}</tr></thead>'
                       f'<tbody>{tbody}</tbody></table></div>')
            continue
        if line.startswith("### "):
            flush_para(); close_list(); out.append(f"<h4>{_md_inline(line[4:])}</h4>")
        elif line.startswith("## "):
            flush_para(); close_list(); out.append(f"<h3>{_md_inline(line[3:])}</h3>")
        elif line.startswith("# "):
            flush_para(); close_list(); out.append(f"<h2>{_md_inline(line[2:])}</h2>")
        elif line.strip().startswith(("- ", "* ")):
            flush_para()
            if in_list != "ul":
                close_list(); out.append("<ul>"); in_list = "ul"
            out.append(f"<li>{_md_inline(line.strip()[2:])}</li>")
        elif _OL_RE.match(line.strip()):
            flush_para()
            if in_list != "ol":
                close_list(); out.append("<ol>"); in_list = "ol"
            out.append(f"<li>{_md_inline(_OL_RE.match(line.strip()).group(2))}</li>")
        elif line.strip() == "":
            flush_para(); close_list()
        else:
            close_list()
            para.append(line.strip())
        i += 1
    flush_para(); close_list()
    return "\n".join(out)


def _kb_library_html(kb) -> str:
    """Pagina 'biblioteca': menu por categoria + contenido de teoria + buscador. Self-contained."""
    from pathlib import Path
    kbdir = Path(__file__).parent / "kb"
    docs: dict = {}
    for c in kb.chunks:
        if "/" in c.doc:        # los skills importados (kb/skills/**) no van en la biblioteca navegable
            continue
        docs.setdefault(c.doc, True)
    # orden por categoria
    cat_of = {}
    order = []
    for cat, dl in _KB_CATS:
        for d in dl:
            if d in docs:
                cat_of[d] = cat; order.append(d)
    for d in sorted(docs):
        if d not in cat_of:
            cat_of[d] = "Otros"; order.append(d)
    items = []
    for d in order:
        raw = ""
        p = kbdir / f"{d}.md"
        try:
            raw = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        title = d
        for ln in raw.splitlines():
            if ln.startswith("# "):
                title = ln[2:].replace(" (cheat sheet)", "").strip(); break
        items.append({"id": d, "title": title, "cat": cat_of[d],
                      "html": _md_to_html(raw), "text": raw.lower()})
    data = json.dumps(items, ensure_ascii=False)
    total_sec = len(kb.chunks)
    return _LIB_TEMPLATE.replace("__DATA__", data).replace("__NDOCS__", str(len(items))).replace("__NSEC__", str(total_sec))


def _kb_index(kb) -> str:
    """Indice navegable de los cheat sheets, agrupado por categoria."""
    by_doc: dict = {}
    for c in kb.chunks:
        by_doc.setdefault(c.doc, []).append(c.title)
    listed = set()
    lines = [f"# Base de conocimiento  -  {len(by_doc)} cheat sheets, {len(kb.chunks)} secciones",
             "Escribe una consulta arriba (ej. \"double free tcache\", \"ret2libc leak\", "
             "\"seccomp orw\") para recuperar las secciones mas relevantes.", ""]
    for cat, docs in _KB_CATS:
        present = [d for d in docs if d in by_doc]
        if not present:
            continue
        lines.append(f"## {cat}")
        for d in present:
            listed.add(d)
            titles = [t for t in by_doc[d] if not t.endswith("(cheat sheet)")]
            sample = "; ".join(titles[:4])
            lines.append(f"- {d}  ({len(by_doc[d])} secciones){(' - ' + sample) if sample else ''}")
        lines.append("")
    extra = sorted(set(by_doc) - listed)
    if extra:
        lines.append("## Otros")
        for d in extra:
            lines.append(f"- {d}  ({len(by_doc[d])} secciones)")
    return "\n".join(lines)


def run_command(payload: dict) -> dict:
    cmd = payload.get("command", "")
    binary = (payload.get("binary") or "").strip()
    opts = payload.get("options", {}) or {}
    config = load_config()

    import os
    if cmd == "doctor":
        llm = make_backend(config)
        reg = _reg(binary) if binary and os.path.exists(binary) else build_registry(__file__)
        lines = [f"LLM backend: {llm.info()}", ""] + reg.status()
        try:
            from .rag import get_kb
            kb = get_kb()
            lines += ["", "RAG: " + kb.status(), "conocimiento: " + kb.sources_summary()]
        except Exception:
            pass
        try:
            from .toolcheck import check_tools, render
            lines += ["", render(check_tools(), lang=config.lang)]
        except Exception:
            pass
        return {"ok": True, "text": "\n".join(lines)}

    if cmd == "tools":
        from .toolcheck import check_tools, render
        return {"ok": True, "text": render(check_tools(), lang=config.lang)}

    if cmd == "kb":
        from .rag import get_kb
        return {"ok": True, "html": _kb_library_html(get_kb()), "kind": "library"}

    if cmd == "rag":
        from .rag import get_kb, configure
        if any(k in opts for k in ("embed", "expand", "rerank")):
            def _b(v):
                return None if v is None else (str(v).lower() in ("1", "true", "on", "yes"))
            status = configure(embed=_b(opts.get("embed")), expand=_b(opts.get("expand")),
                               rerank=_b(opts.get("rerank")))
        else:
            status = get_kb().status()
        kb = get_kb()
        # "embed" refleja CONFIGURADO/activo (kb._embed_requested), no "ya termino de cargar"
        # (kb.embeds is not None): mientras el hilo de fondo construye los embeddings, la casilla
        # debe verse marcada (esta activo, esta terminando), no desmarcada como si estuviera apagado.
        # embed_mode (el texto de estado) sigue mostrando la fase real: 'construyendo...' -> 'hybrid'.
        return {"ok": True, "rag": {
            "status": status,
            "embed": kb._embed_requested,
            "expand": kb._use_expand_llm,
            "rerank": kb._use_rerank,
            "embed_mode": kb.embed_mode,
        }}

    if cmd == "cyclic":
        reg = build_registry(__file__)
        if opts.get("find"):
            return {"ok": True, "text": reg.get("cyclic_offset").run(value=opts["find"]).data}
        return {"ok": True, "text": reg.get("cyclic").run(length=int(opts.get("length", 200))).data}

    if cmd == "shellcode":
        return {"ok": True, "text": gen_shellcode(arch=opts.get("arch", "amd64"),
                                                  kind=opts.get("kind", "sh"),
                                                  arg=opts.get("arg") or None)}
    if cmd == "history":
        from .store.session import list_all_binaries
        return {"ok": True, "history": list_all_binaries(config.db_path())}
    if cmd == "history_delete":
        from .store.session import delete_binary, list_all_binaries
        # acepta borrado de UNO (bin_id) o de VARIOS (bin_ids, seleccion multiple tipo papelera)
        ids = opts.get("bin_ids")
        if not ids:
            one = (opts.get("bin_id") or "").strip()
            ids = [one] if one else []
        ids = [str(x).strip() for x in ids if str(x).strip()]
        if not ids:
            return {"ok": False, "error": "sin binarios seleccionados",
                    "history": list_all_binaries(config.db_path())}
        results = [delete_binary(config.db_path(), b) for b in ids]
        deleted = sum(1 for r in results if r.get("ok"))
        return {"ok": deleted > 0, "deleted_count": deleted, "requested": len(ids),
                "results": results, "history": list_all_binaries(config.db_path())}
    if cmd == "runs_targets":
        from .store.runs import list_targets
        return {"ok": True, "targets": list_targets(config.db_path())}
    if cmd == "runs_diff":
        from .store.runs import diff_latest_two, render_run_diff
        target = (opts.get("target") or "").strip()
        if not target:
            return {"ok": False, "text": "indica el target (ruta usada en una auditoria previa)"}
        d = diff_latest_two(config.db_path(), target)
        return {"ok": True, "text": render_run_diff(d), "diff": d}
    if cmd == "regress":
        import os as _os
        old = (opts.get("old") or "").strip()
        if not old or not _os.path.exists(old) or not _os.path.exists(binary):
            return {"ok": False, "text": "indica el binario OLD (opcion) y el NEW (arriba); ambos deben existir"}
        from .workflows.regress import run_regress, render_regress
        rr = run_regress(old, binary, config)
        text = render_regress(rr)
        if opts.get("gen_test"):
            # mas lento (corre autopwn de verdad en OLD y re-intenta cada tecnica verificada
            # en NEW) -- opt-in, no en cada "regress" por defecto.
            from .workflows.regress import autoregress_test, render_regression_tests
            tests = autoregress_test(old, binary, config=config)
            text += "\n\n" + render_regression_tests(old, binary, tests)
        return {"ok": True, "text": text}
    if cmd == "funcid":
        import os as _os
        reference = (opts.get("reference") or "").strip()
        if not reference or not _os.path.exists(reference) or not _os.path.exists(binary):
            return {"ok": False, "text": "indica el binario stripped (arriba) y la REFERENCIA "
                                         "nombrada (opcion); ambos deben existir"}
        from .workflows.funcid import identify_stripped_functions, render_funcid
        min_sim = float(opts.get("min_similarity") or 0.6)
        r = identify_stripped_functions(binary, reference, min_similarity=min_sim)
        return {"ok": True, "text": render_funcid(r)}

    # everything else needs a real binary
    if not binary or not os.path.exists(binary):
        return {"ok": False, "text": f"error: binary not found: {binary!r}"}
    reg = _reg(binary)

    if cmd == "checksec":
        return {"ok": True, "text": _tool_text(reg, "r2_checksec") + "\n\n" + _tool_text(reg, "r2_hardening")
                           + "\n\n" + _tool_text(reg, "r2_hardening_bypass_hints")}
    if cmd == "dashboard":
        cs = reg.get("r2_checksec").run()
        m = cs.meta if cs.ok else {}
        def onoff(v):
            return str(v).lower() in ("true", "1")
        hard_txt = _tool_text(reg, "r2_hardening")
        def hd(name):
            for line in hard_txt.splitlines():
                if line.lower().startswith(name.lower()):
                    return "not detected" not in line.lower()
            return False
        relro = "unknown"
        elf_mit = reg.get("elf_mitigations")
        if elf_mit:
            r = elf_mit.run()
            if r.ok:
                mm = __import__("re").search(r"RELRO:\s*(\w+)", r.data)
                if mm:
                    relro = mm.group(1)
        info = reg.get("r2_info").run().data if reg.get("r2_info") else ""
        fmt = "?"
        for line in info.splitlines():
            if line.strip().startswith("bintype"):
                fmt = line.split()[-1]
        store = SessionStore(config.db_path(), binary)
        run_triage(reg, binary, store=store)
        hunt = run_hunt(reg, binary, llm=None, config=config, store=store, lang=config.lang)
        findings, _ = auto_verify(reg, hunt.findings, store=store)
        by_sev = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
        verified = 0
        for f in findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            if f.verdict == "verified":
                verified += 1
        sinks = []
        st = reg.get("r2_sinks").run()
        if st.ok:
            sinks = st.meta.get("sinks", [])
        funcs = 0
        fr = reg.get("r2_functions").run()
        if fr.ok:
            funcs = len([l for l in fr.data.splitlines() if l.strip() and l.strip()[0] == "0"])
        store.close()
        data = {
            "arch": m.get("arch", "?"), "bits": m.get("bits", "?"), "format": fmt,
            "mitigations": {
                "NX": onoff(m.get("nx")), "PIE": onoff(m.get("pic")),
                "Canary": onoff(m.get("canary")), "RELRO": relro,
                "FORTIFY": hd("FORTIFY"), "ASan": hd("AddressSanitizer"),
                "CFI": hd("CFI"), "SafeStack": hd("SafeStack"),
            },
            "findings": {"total": len(findings), "verified": verified, "by_sev": by_sev},
            "sinks": sinks, "functions": funcs,
        }
        return {"ok": True, "data": data}
    if cmd == "gadgets":
        return {"ok": True, "text": _tool_text(reg, "r2_rop", filter=opts.get("filter") or None)}
    if cmd == "vtables":
        return {"ok": True, "text": _tool_text(reg, "r2_vtables")}
    if cmd == "heap":
        return {"ok": True, "text": _tool_text(reg, "r2_heap")}
    if cmd == "disasm":
        return {"ok": True, "text": _tool_text(reg, "r2_disasm", target=opts.get("target", "main"))}
    if cmd == "rop":
        return {"ok": True, "text": build_rop_chain(binary, goal=opts.get("goal", "auto"),
                                                    libc_path=opts.get("libc") or None)}
    if cmd == "fmtstring":
        off = opts.get("offset")
        return {"ok": True, "text": fmtstring_help(offset=int(off) if off else None,
                                                   target_addr=opts.get("addr") or None,
                                                   value=opts.get("value") or None)}
    if cmd == "fuzz":
        return {"ok": True, "text": generate_fuzz(binary, target_func=opts.get("func") or None,
                                                  mode=opts.get("mode", "afl"))}
    if cmd == "skeleton":
        off = opts.get("offset")
        return {"ok": True, "text": generate_skeleton(reg, binary,
                                                      offset=int(off) if off else None)}
    if cmd == "audit":
        from .workflows.audit import run_audit, _is_apk
        llm = make_backend(config)
        # Mismo fix que cmd_audit en cli.py: una auditoria Android es grounded/estatica en su
        # nucleo y no REQUIERE el LLM (si hay uno arriba, run_android_audit lo usa igual para
        # narrar -- ver androidaudit.py), asi que el gate solo aplica al audit nativo.
        if not _is_apk(binary) and not llm.available():
            return {"ok": False, "text": "no hay modelo local disponible (arranca ollama)"}
        store = SessionStore(config.db_path(), binary)
        res = run_audit(binary, llm, config, store=store)
        html = render_html(binary, triage=getattr(res, "triage", None),
                           findings=res.findings, ledger=res.ledger,
                           answer=res.answer, lang=config.lang, embed=True,
                           decompiled=getattr(res, 'decompiled', None), cfg=getattr(res, 'cfg', None),
                           chains=getattr(res, 'chains', None),
                           mobile=(getattr(res, "stopped_reason", "") == "android-audit"))
        store.close()
        return {"ok": True, "html": html, "text": res.answer}
    if cmd == "autopwn":
        from .workflows.autopwn import autopwn, render_autopwn
        store = SessionStore(config.db_path(), binary)
        techs = [t for t in ("ret2win", "rop-chain", "ret2libc", "shellcode-stack", "format-string", "heap") if opts.get(t)]
        res = autopwn(binary, config=config, store=store, run=not opts.get("norun"),
                      llm=(make_backend(config) if opts.get("ai") else None),
                      techniques=techs or None)
        store.close()
        return {"ok": True, "text": render_autopwn(res, lang=config.lang)}
    if cmd == "autopoc":
        from .workflows.autopoc import autopoc, render_poc
        off = opts.get("offset")
        r = autopoc(binary, offset=int(off) if off else None, run=not opts.get("norun"))
        return {"ok": True, "text": render_poc(r, lang=config.lang)}
    if cmd == "verify":
        addr = opts.get("reach")
        if not addr:
            return {"ok": False, "text": "indica una direccion en 'reach' (0x...)"}
        reachable, _i, ev = verify_address(reg, addr)
        return {"ok": True, "text": ("REACHABLE\n" if reachable else "no probada\n") + ev}
    if cmd == "primitives":
        store = SessionStore(config.db_path(), binary)
        llm = make_backend(config) if opts.get("ai") else None
        res = run_primitives(reg, binary, llm=llm, config=config, store=store)
        store.close()
        return {"ok": True, "text": res.answer}

    if cmd in ("triage", "hunt", "report"):
        store = SessionStore(config.db_path(), binary)
        report = run_triage(reg, binary, store=store)
        findings = []
        answer = ""
        ledger = None
        if cmd in ("hunt", "report"):
            hunt = run_hunt(reg, binary, llm=None, config=config, store=store, lang=config.lang)
            findings, _ = auto_verify(reg, hunt.findings, store=store)
            ledger = hunt.ledger
            answer = hunt.answer
            if opts.get("ai"):
                llm = make_backend(config)
                if llm.available() and findings:
                    findings = enrich_findings(llm, findings, lang=config.lang)
                    mit = next((t for (ti, sr, t) in report.sections if "checksec" in (sr+ti).lower()), "")
                    cs = reg.get("r2_checksec").run()
                    arch = cs.meta.get("arch", "?") if cs.ok else "?"
                    bits = cs.meta.get("bits", "?") if cs.ok else "?"
                    sk = reg.get("r2_sinks").run()
                    sinks = sk.meta.get("sinks", []) if sk.ok else []
                    # feedback context = VERIFIED facts (this binary) + global KB (similar targets)
                    vfacts = [f"- {f.title} @ {f.location}" for f in findings if f.verdict == "verified"]
                    ghints = store.relevant_facts(arch, sinks)
                    ctx = ("Hechos verificados de este binario:\n" + "\n".join(vfacts)) if vfacts else ""
                    if ghints:
                        ctx += "\n\nTecnicas conocidas en targets similares:\n" + \
                               "\n".join("- " + g for g in ghints)
                    s = executive_summary(llm, binary, findings, mitigations=mit,
                                          lang=config.lang, prior=ctx)
                    if s:
                        answer = s
                    # curation: only VERIFIED findings become durable knowledge (per-binary + global)
                    store.save_verified_facts(findings, arch, bits, mit)
        # build a ledger from triage if none
        if ledger is None:
            from .agent.grounding import GroundingLedger
            ledger = GroundingLedger()
            for i, (ti, sr, tx) in enumerate(report.sections, 1):
                ledger.record(i, ti, sr, tx)
        html = render_html(binary, triage=report, findings=findings, ledger=ledger,
                           answer=answer, lang=config.lang, embed=True)
        store.close()
        return {"ok": True, "html": html, "text": f"{len(findings)} finding(s). Report rendered below."}

    # static readers: route by format (apk/elf/macho/pe/go/wasm/sqlite/evm/dotnet/js/plist/asar/
    # har/java/flutter/identify) through the unified identifier so the web UI can analyze any artifact.
    if cmd in ("identify", "apk", "elf", "macho", "pe", "go", "rust", "wasm", "sqlite", "evm", "dotnet",
               "js", "plist", "asar", "har", "java", "flutter", "firmware", "secrets"):
        if not binary or not os.path.exists(binary):
            return {"ok": False, "text": f"binary not found: {binary!r}"}
        try:
            from .workflows.identify import identify, render_identify
            return {"ok": True, "text": render_identify(identify(binary))}
        except Exception as e:
            return {"ok": False, "text": f"error: {e}"}

    if cmd == "rawshellcode":
        if not binary or not os.path.exists(binary):
            return {"ok": False, "text": f"archivo con el blob no encontrado: {binary!r}"}
        from .workflows.rawshellcode import analyze_raw_shellcode, render_raw_shellcode
        with open(binary, "rb") as f:
            data = f.read()
        return {"ok": True, "text": render_raw_shellcode(analyze_raw_shellcode(data))}

    return {"ok": False, "text": f"unknown command: {cmd}"}




def _finalize_upload(d: str, name: str, path: str, size: int) -> dict:
    """Comun a subida base64 y streaming: permisos + compila si es fuente C/C++."""
    import os
    try:
        os.chmod(path, 0o755)
    except OSError:
        pass
    ext = os.path.splitext(name)[1].lower()
    if ext in (".c", ".cc", ".cpp", ".cxx"):
        return _compile_source(d, name, path, ext)
    return {"ok": True, "path": path, "size": size}


def save_upload(payload: dict) -> dict:
    """Subida por base64-en-JSON (comoda para ficheros pequenos)."""
    import base64, os, tempfile
    name = os.path.basename(payload.get("filename", "upload.bin")) or "upload.bin"
    try:
        data = base64.b64decode(payload.get("b64", ""))
    except Exception as e:
        return {"ok": False, "text": f"bad upload: {e}"}
    d = tempfile.mkdtemp(prefix="binoracle_up_")
    path = os.path.join(d, name)
    with open(path, "wb") as f:
        f.write(data)
    return _finalize_upload(d, name, path, len(data))


def save_upload_raw(rfile, length: int, filename: str) -> dict:
    """Subida por STREAMING del cuerpo crudo (para binarios GRANDES reales: firmware, apps). No usa
    base64 ni carga el fichero entero en memoria; lo escribe a disco en trozos."""
    import os, tempfile
    name = os.path.basename(filename or "upload.bin") or "upload.bin"
    d = tempfile.mkdtemp(prefix="binoracle_up_")
    path = os.path.join(d, name)
    remaining = length
    written = 0
    try:
        with open(path, "wb") as f:
            while remaining > 0:
                chunk = rfile.read(min(1 << 20, remaining))   # 1 MiB por lectura
                if not chunk:
                    break
                f.write(chunk)
                written += len(chunk)
                remaining -= len(chunk)
    except Exception as e:
        return {"ok": False, "text": f"bad upload: {e}"}
    return _finalize_upload(d, name, path, written)


def _compile_source(d, name, path, ext):
    import os, shutil, subprocess
    is_cpp = ext != ".c"
    out_bin = os.path.join(d, os.path.splitext(name)[0])
    flags = ["-fno-stack-protector", "-no-pie", "-w", "-o", out_bin]
    # 1) local compiler (fast, matches host arch)
    comp = (shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")) if is_cpp \
           else (shutil.which("cc") or shutil.which("gcc") or shutil.which("clang"))
    local_err = ""
    if comp:
        try:
            r = subprocess.run([comp, *flags, path], capture_output=True, text=True, timeout=300)
        except subprocess.TimeoutExpired:
            r = None
            local_err = "local compile timed out after 300s"
        if r is not None:
            if r.returncode == 0 and os.path.exists(out_bin):
                return {"ok": True, "path": out_bin, "size": os.path.getsize(out_bin),
                        "compiled": True, "how": "local"}
            local_err = r.stderr
    # 2) Docker x86-64 fallback (for Linux/x86-64 sources, e.g. inline asm on an arm64 host)
    docker = shutil.which("docker")
    if docker:
        cc = "g++" if is_cpp else "gcc"
        try:
            up = subprocess.run(
                [docker, "run", "--rm", "--platform", "linux/amd64", "-v", d + ":/w", "-w", "/w",
                 "gcc:13", "bash", "-c",
                 f"{cc} -fno-stack-protector -no-pie -w -o /w/{os.path.basename(out_bin)} /w/{name}"],
                capture_output=True, text=True, timeout=180)
            if up.returncode == 0 and os.path.exists(out_bin):
                return {"ok": True, "path": out_bin, "size": os.path.getsize(out_bin),
                        "compiled": True, "how": "docker/linux-amd64"}
            docker_err = up.stderr or up.stdout
        except Exception as e:
            docker_err = str(e)
        return {"ok": False, "text": "compilation failed.\n\n[local]\n" + (local_err or "(no local compiler)") +
                "\n\n[docker x86-64]\n" + docker_err}
    return {"ok": False, "text": ("compilation failed and Docker is not available for an "
            "x86-64 fallback.\n\n[local]\n" + (local_err or "(no local compiler on PATH)"))}




def _fmt_step(step, action):
    act = action.get("action")
    if act == "tool":
        args = action.get("args", {}) or {}
        a = " ".join(f"{k}={v}" for k, v in args.items())
        return f"paso {step}: {action.get('tool')} {a}".rstrip()
    if act == "final":
        return f"paso {step}: la IA da su respuesta final"
    if act == "malformed":
        return f"paso {step}: (reajustando protocolo)"
    return f"paso {step}: {act}"


def _build_dashboard_data(reg, findings):
    """Construye el dict que espera renderDash() a partir de una lista de Finding ya conocida
    (recien verificada o cargada del historial) mas los hechos ESTATICOS y baratos del binario
    (checksec/sinks/funciones/formato via r2). No verifica ni ejecuta nada por si misma."""
    cs = reg.get("r2_checksec").run(); m = cs.meta if cs.ok else {}
    sk = reg.get("r2_sinks").run(); sinks = sk.meta.get("sinks", []) if sk.ok else []
    by = dict.fromkeys(("critical", "high", "medium", "low", "info"), 0)
    verified = 0
    for f in findings:
        by[f.severity] = by.get(f.severity, 0) + 1
        if f.verdict == "verified":
            verified += 1
    fr = reg.get("r2_functions").run()
    funcs = len([l for l in fr.data.splitlines() if l.strip() and l.strip()[0] == "0"]) if fr.ok else 0
    info = reg.get("r2_info").run().data if reg.get("r2_info") else ""
    fmt = next((l.split()[-1] for l in info.splitlines() if l.strip().startswith("bintype")), "?")
    def hd(name):
        t = reg.get("r2_hardening").run().data
        for line in t.splitlines():
            if line.lower().startswith(name.lower()):
                return "not detected" not in line.lower()
        return False
    relro = "unknown"
    em = reg.get("elf_mitigations")
    if em:
        r = em.run()
        if r.ok:
            import re as _re
            mm = _re.search(r"RELRO:\s*(\w+)", r.data)
            if mm: relro = mm.group(1)
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    items = sorted(
        [{"title": f.title, "severity": f.severity, "verdict": f.verdict,
          "location": (f.location or "")[:120],
          "rationale": (f.rationale or "").strip()[:400],
          "recommendation": (f.recommendation or "").strip()[:400]}
         for f in findings],
        key=lambda x: (sev_rank.get(x["severity"], 9), x["verdict"] != "verified"))
    sink_detail = reg.get("r2_sinks").run()
    return {"arch": m.get("arch", "?"), "bits": m.get("bits", "?"), "format": fmt,
            "mitigations": {"NX": str(m.get("nx")).lower() in ("true", "1"),
                "PIE": str(m.get("pic")).lower() in ("true", "1"),
                "Canary": str(m.get("canary")).lower() in ("true", "1"), "RELRO": relro,
                "FORTIFY": hd("FORTIFY"), "ASan": hd("AddressSanitizer"),
                "CFI": hd("CFI"), "SafeStack": hd("SafeStack")},
            "findings": {"total": len(findings), "verified": verified, "by_sev": by},
            "items": items, "sinks": sinks, "functions": funcs,
            "sink_detail": (sink_detail.data.strip()[:1500] if sink_detail.ok else "")}


def run_streaming(command, binary, ai, emit, text="", opts=None):
    opts = opts or {}
    config = load_config()
    import os
    # 'train' corre sobre el corpus del repo; 'exploit' puede derivar el esquema+plantilla solo con
    # la descripcion de la CVE. El resto de comandos si exigen un binario cargado.
    _needs_binary = command not in ("train", "exploit", "dataset", "fetch")
    if _needs_binary and (not binary or not os.path.exists(binary)):
        emit("step", f"error: binario no encontrado: {binary}")
        emit("done", "")
        return
    try:
        if command == "audit":
            from .workflows.audit import run_audit, _is_apk
            llm = make_backend(config)
            # Mismo fix que cmd_audit/el otro handler de audit arriba: APK no requiere LLM.
            if not _is_apk(binary) and not llm.available():
                emit("step", "no hay modelo local (arranca ollama)")
                emit("done", "")
                return
            emit("step", "arrancando auditoria autonoma: la IA va a conducir el analisis...")
            store = SessionStore(config.db_path(), binary)
            res = run_audit(binary, llm, config, store=store,
                            on_step=lambda step, action: emit("step", _fmt_step(step, action)))
            html = render_html(binary, triage=getattr(res, "triage", None),
                               findings=res.findings, ledger=res.ledger,
                               answer=res.answer, lang=config.lang, embed=True,
                           decompiled=getattr(res, 'decompiled', None), cfg=getattr(res, 'cfg', None),
                           chains=getattr(res, 'chains', None),
                           mobile=(getattr(res, "stopped_reason", "") == "android-audit"))
            store.close()
            emit("step", "auditoria terminada; generando informe...")
            emit("html", html)
        elif command in ("analizar", "scan"):
            # UNIVERSAL: detecta el tipo y hace lo apropiado y COMPLETO, con UN informe.
            import zipfile as _zip
            from .agent.grounding import GroundingLedger
            from .workflows.audit import _is_apk
            if _is_apk(binary):
                emit("step", "APK detectado -> auditoria Android (manifest + Java decompilado + patrones inseguros)")
                from .workflows.androidaudit import run_android_audit
                store = SessionStore(config.db_path(), binary)
                res = run_android_audit(binary, llm=None, config=config, store=store,
                                        on_step=lambda s, a: emit("step", _fmt_step(s, a)))
                html = render_html(binary, triage=None, findings=res.findings, ledger=res.ledger,
                                   answer=res.answer, lang=config.lang, embed=True)
                store.close()
                emit("html", html)
            elif os.path.isdir(binary) or _zip.is_zipfile(binary):
                emit("step", "bundle detectado -> identificando y auditando TODOS los artefactos de dentro")
                from .workflows.universal import analyze_bundle
                store = SessionStore(config.db_path(), binary)
                r = analyze_bundle(binary, config=config, store=store,
                                   on_step=lambda m: emit("step", m))
                html = render_html(binary, triage=None, findings=r.get("findings", []),
                                   ledger=GroundingLedger(), answer=r.get("report_md", ""),
                                   lang=config.lang, embed=True)
                store.close()
                emit("html", html)
            else:
                from .workflows.identify import detect_format, identify, render_identify
                fmt = detect_format(binary)
                if fmt in ("elf", "elf-core", "macho", "pe"):
                    emit("step", f"binario nativo ({fmt}) -> panel de analisis (triage + cadenas)")
                    run_streaming("dashboard", binary, ai, emit, text=text)
                    return
                emit("step", f"formato {fmt} -> lector fundamentado")
                html = render_html(binary, triage=None, findings=[], ledger=GroundingLedger(),
                                   answer=render_identify(identify(binary)), lang=config.lang, embed=True)
                emit("html", html)
        elif command == "autopwn":
            from .workflows.autopwn import autopwn, render_autopwn
            store = SessionStore(config.db_path(), binary)
            res = autopwn(binary, config=config, store=store, run=True,
                          llm=(make_backend(config) if ai else None),
                          on_step=lambda m: emit("step", m))
            store.close()
            emit("html", "<pre style='padding:16px;white-space:pre-wrap'>" +
                 render_autopwn(res, lang=config.lang).replace("<", "&lt;") + "</pre>")
        elif command == "cadenas":
            # Explorador de cadenas EN VIVO: construye las cadenas candidatas, las VERIFICA por
            # ejecucion en sandbox y devuelve el grafo interactivo con la prueba de cada una.
            from .workflows.chainanalyzer import analyze_chains
            from .report.html import render_chains_page
            emit("step", "analizando primitivas, gadgets reales y protecciones...")
            emit("step", "construyendo cadenas candidatas (ret2win / ret2libc / execve)...")
            emit("step", "verificando cada cadena factible por ejecucion en el sandbox...")
            an = analyze_chains(binary, None, verify=True, lang=config.lang)
            nver = sum(1 for c in an.chains if getattr(c, "verified", False))
            nfea = sum(1 for c in an.chains if getattr(c, "feasible", False))
            emit("step", f"cadenas: {len(an.chains)} candidatas, {nfea} factibles, "
                         f"{nver} VERIFICADAS por ejecucion. Gadgets: {len(an.gadgets)}.")
            emit("html", render_chains_page(an, config.lang))
        elif command == "exploit":
            # Apartado unico CVE -> exploit funcional: consulta la CVE (NVD+GitHub+Exploit-DB), el
            # LLM investiga (clase/objetivo/disparador/estrategia), auto-fuzzing descubre el trigger
            # y (con binario) VERIFICA el exploit en sandbox. Fusiona lo que antes eran dos apartados
            # separados (CVE->Exploit + Investigar-LLM): un solo cuadro de texto, un solo resultado.
            from .workflows.cve_agent import investigate_cve, render_investigation
            from .report.html import render_investigation_page
            cve_or_desc = (text or "").strip()
            if not cve_or_desc:
                emit("step", "escribe un id CVE (p.ej. CVE-2024-33599) o describe la vulnerabilidad "
                             "(p.ej. 'stack buffer overflow'); carga un binario arriba para verificar.")
                emit("html", render_investigation_page("", "", "target", config.lang))
                emit("done", "")
                return
            binp = binary if (binary and os.path.exists(binary)) else ""
            hints = {}
            if opts.get("vulnClass"): hints["vuln_class"] = opts["vulnClass"]
            if opts.get("source"): hints["source_url"] = opts["source"]
            if opts.get("cms"): hints["cms"] = opts["cms"]
            if opts.get("version"): hints["affected_version"] = opts["version"]
            if opts.get("endpoint"): hints["endpoint"] = opts["endpoint"]
            if opts.get("method"): hints["http_method"] = opts["method"]
            if opts.get("params"):
                hints["parameters"] = [p.strip() for p in str(opts["params"]).split(",") if p.strip()]
            if opts.get("functions"):
                hints["vulnerable_functions"] = [f.strip() for f in str(opts["functions"]).split(",") if f.strip()]
            if opts.get("tableName"): hints["table_name"] = opts["tableName"]
            if opts.get("columnName"): hints["column_name"] = opts["columnName"]
            if opts.get("idColumn"): hints["id_column"] = opts["idColumn"]
            if opts.get("burpMcpUrl"):
                from .workflows.burpmcp import BurpMCPError
                from .workflows.genericverify import configure_burp_mcp
                try:
                    configure_burp_mcp(opts["burpMcpUrl"])
                    emit("step", f"conectado al servidor MCP de Burp en "
                                f"{opts['burpMcpUrl']} -- las peticiones de los verificadores "
                                f"genericos pasaran por Burp")
                except BurpMCPError as e:
                    emit("step", f"no se pudo conectar a Burp ({e}) -- se sigue sin Burp")
            inv = investigate_cve(cve_or_desc, binary=binp, config=config,
                                  on_step=lambda m: emit("step", m), lang=config.lang,
                                  hints=hints or None)
            emit("html", render_investigation_page(render_investigation(inv, config.lang),
                                                   inv.developed_script, inv.cve_id, config.lang,
                                                   poc_kind=inv.poc_kind, inv=inv))
        elif command == "fetch":
            # Extrae el binario vulnerable real de una imagen Docker (docker create + cp, sin ejecutar
            # el entrypoint). Entrada de texto: "<imagen> <ruta_o_nombre>".
            import tempfile
            from .workflows.dockerfetch import fetch_from_image, render_fetch
            from .report.html import render_training_page
            parts = (text or "").strip().split(None, 1)
            if len(parts) < 2:
                emit("step", "formato: <imagen> <ruta_o_nombre>  (p.ej. debian:12 /usr/sbin/nscd)")
                emit("html", render_training_page(
                    "## Fetch de binario\n\nEscribe: `<imagen> <ruta_o_nombre>`\n\n"
                    "Ejemplos:\n- `debian:12 /usr/bin/whoami`\n- `ubuntu:16.04 nscd`", config.lang))
                emit("done", "")
                return
            image, path = parts[0], parts[1]
            dest = os.path.join(tempfile.gettempdir(), "binoracle_fetched")
            res = fetch_from_image(image, path, dest_dir=dest, on_step=lambda m: emit("step", m))
            emit("html", render_training_page(render_fetch(res, config.lang), config.lang))
        elif command == "train":
            # Agente entrenador: desarrolla+verifica exploits sobre el corpus y cura lo verificado,
            # subiendo la habilidad de forma medible. Streaming para ver el progreso en vivo.
            from .workflows.exploit_trainer import train as _train, render_training
            from .report.html import render_training_page
            bins = [binary] if (binary and os.path.exists(binary)) else None
            rep = _train(binaries=bins, config=config, verify=True,
                         on_step=lambda m: emit("step", m), lang=config.lang)
            emit("html", render_training_page(render_training(rep, config.lang), config.lang))
        elif command == "dataset":
            # Genera el dataset SFT (JSONL de chat) para fine-tunear un LLM que desarrolle exploits.
            # Streaming del progreso; al final, pagina con boton de descarga del .jsonl.
            import tempfile
            from .workflows.exploit_dataset import build_dataset, render_dataset
            from .report.html import render_dataset_page
            bins = [binary] if (binary and os.path.exists(binary)) else None
            out = os.path.join(tempfile.gettempdir(), "binoracle_exploit_sft.jsonl")
            rep = build_dataset(binaries=bins, out_path=out, include_templates=True,
                                config=config, on_step=lambda m: emit("step", m), lang=config.lang)
            jsonl_text = ""
            try:
                with open(out, "r", encoding="utf-8") as fh:
                    jsonl_text = fh.read()
            except OSError:
                pass
            emit("html", render_dataset_page(render_dataset(rep, config.lang), jsonl_text,
                                             "exploit_sft.jsonl", config.lang))
        elif command == "dashboard_stored":
            # Abrir un binario desde el HISTORIAL: mostrar el informe COMPLETO ya analizado tal
            # cual se guardo, sin volver a correr ninguna herramienta ni re-verificar nada. Solo
            # si nunca se genero un dashboard para este binario (historial "huerfano") se cae al
            # analisis en vivo, como unico fallback razonable.
            store = SessionStore(config.db_path(), binary)
            stored = store.load_report("dashboard")
            store.close()
            if stored is not None:
                emit("step", "cargando el informe ya analizado (sin re-escanear)...")
                emit("dashboard", stored)
                emit("done", "")
                return
            run_streaming("dashboard", binary, ai, emit, text=text)
            return
        elif command in ("report", "hunt", "dashboard"):
            from .agent.grounding import GroundingLedger
            reg = _reg(binary)
            store = SessionStore(config.db_path(), binary)
            emit("step", "recon del binario (radare2)...")
            report = run_triage(reg, binary, store=store, on_step=lambda m: emit("step", m))
            emit("step", "buscando sinks y vulnerabilidades...")
            hunt = run_hunt(reg, binary, llm=None, config=config, store=store, lang=config.lang)
            findings, _ = auto_verify(reg, hunt.findings, store=store,
                                      on_step=lambda m: emit("step", m))
            emit("step", "credenciales/secretos, permisos de fichero, comunicaciones y backdoors...")
            for _m, _fn in (("secrets", "scan_secrets"), ("fileperms", "scan_file_perms"),
                            ("commsec", "scan_comms"), ("backdoors", "scan_backdoors"),
                            ("dotnet", "scan_dotnet"), ("versions", "scan_versions"),
                            ("authcheck", "scan_auth"), ("logging_check", "scan_logging"),
                            ("hardening", "scan_hardening"), ("injection", "scan_injection"),
                            ("authz", "scan_authz")):
                try:
                    import importlib
                    extra = getattr(importlib.import_module(f".workflows.{_m}", "binoracle"),
                                    _fn)(reg, binary, lang=config.lang)
                    for xf in extra:
                        store.add_finding(xf)
                    findings = findings + extra
                except Exception:
                    pass
            # analisis dinamico real (LD_PRELOAD en sandbox): red/ficheros/exec en runtime
            try:
                emit("step", "analisis dinamico (ejecucion + interceptacion en sandbox)...")
                from .workflows.dynamictrace import dynamic_trace, dynamic_findings
                dt = dynamic_trace(binary, stdin=b"A" * 64, timeout=8)
                if dt.ok:
                    dynf = dynamic_findings(dt, lang=config.lang)
                    for xf in dynf:
                        store.add_finding(xf)
                    findings = findings + dynf
            except Exception:
                pass
            # bypass de credencial en sandbox: si authcheck.py CONFIRMO por xref que una credencial
            # candidata concreta se usa en la misma funcion que la comparacion, se intenta de verdad
            # contra el binario real (stdin) y se compara con un valor de control. Solo si el codigo
            # de salida DIFIERE se afirma evidencia (verdict=verified: probado por ejecucion real,
            # no una suposicion) -- solo command=="report" (mismo criterio que el intento de
            # ret2win: lento, solo para el informe completo, no el dashboard/hunt rapido).
            if command == "report":
                try:
                    from .workflows.authcheck import get_confirmed_credentials
                    from .workflows.authbypass import try_credential_bypass
                    from .store.session import Finding as _F2
                    confirmed_creds = get_confirmed_credentials(reg, binary)
                    if confirmed_creds:
                        cred_val, cred_fn, cred_cmp = confirmed_creds[0]
                        emit("step", f"probando la credencial candidata en sandbox contra {cred_fn}...")
                        ba = try_credential_bypass(binary, cred_val, timeout=8)
                        if ba.ran and ba.differs:
                            findings.insert(0, _F2(
                                title="Bypass de autenticacion VERIFICADO (credencial hardcodeada funciona)",
                                severity="critical", verdict="verified",
                                location=f"{cred_fn} ({cred_cmp})",
                                evidence=(f"[sandbox: stdin real]\ncredencial candidata (exit={ba.candidate_exit}): "
                                         f"{ba.candidate_out[:300]}\ncontrol (exit={ba.control_exit}): "
                                         f"{ba.control_out[:300]}"),
                                rationale=(f"Se ejecuto el binario real en sandbox aislado con la credencial "
                                          f"candidata '{cred_val}' por stdin (encontrada en {cred_fn}, que "
                                          f"llama a {cred_cmp}) y con un valor de control claramente "
                                          f"incorrecto. El codigo de salida DIFIRIO entre ambas ejecuciones "
                                          f"({ba.candidate_exit} vs {ba.control_exit}): evidencia real, no "
                                          f"una suposicion, de que esta entrada concreta cambia el camino de "
                                          f"ejecucion del programa."),
                                recommendation="Elimina la credencial hardcodeada; autentica con un hash "
                                              "con sal y compara en tiempo constante."))
                            store.add_finding(findings[0])
                except Exception:
                    pass
            answer = hunt.answer
            if command == "dashboard":
                data = _build_dashboard_data(reg, findings)
                # persistido para que abrirlo desde el HISTORIAL lo muestre tal cual, sin
                # re-analizar (ver comando "dashboard_stored").
                store.save_report("dashboard", data)
                store.close()
                emit("dashboard", data)
                emit("done", "")
                return
            # Informe completo: como el audit, construye y VERIFICA el exploit en sandbox y
            # decompila+anota la funcion vulnerable, para que el informe web sea profesional.
            decompiled = None
            if command == "report":
                try:
                    from .workflows.autopoc import autopoc, find_win
                    from .store.session import Finding as _F
                    if find_win(binary) is not None:
                        emit("step", "construyendo y verificando el exploit en sandbox...")
                        pr = autopoc(binary, run=True)
                        if pr.verified:
                            findings.insert(0, _F(
                                title="Exploit ret2win VERIFICADO (shell en sandbox)",
                                severity="critical", verdict="verified", location=f"win={hex(pr.win)}",
                                evidence=f"offset={pr.offset}\n[try_ret2win sandbox-verified]\n"
                                         f"{(pr.run_output or '').strip()}",
                                rationale="Overflow que controla RIP -> ret2win a win() -> shell.",
                                recommendation="Anadir stack canary y PIE; lectura acotada al buffer."))
                    emit("step", "decompilando y anotando la funcion vulnerable...")
                    from .workflows.audit import _decompile_vuln_funcs
                    decompiled = _decompile_vuln_funcs(reg, binary, make_backend(config) if ai else None)
                except Exception:
                    pass
            if ai:
                llm = make_backend(config)
                if llm.available() and findings:
                    emit("step", "IA: redactando analisis profesional de cada hallazgo...")
                    findings = enrich_findings(llm, findings, lang=config.lang)
                    mit = next((t for (ti, sr, t) in report.sections if "checksec" in (sr+ti).lower()), "")
                    # revision LLM completa ("sin fronteras", pedido explicito del usuario): a
                    # diferencia de enrich_findings (redacta cada hallazgo YA encontrado), este
                    # paso le da al modelo TODO el contexto grounded (mitigaciones, capacidades,
                    # hallazgos existentes, codigo decompilado) y busca patrones que los scanners
                    # ESTATICOS (regex/xref) no cubren -- solo command=="report" (informe completo).
                    if command == "report":
                        try:
                            emit("step", "IA: revision completa sin restricciones de alcance...")
                            from .workflows.llm_review import llm_deep_review
                            bintype_row = next((t for (ti, sr, t) in report.sections
                                                if ti.lower().startswith("file /") or "binary info" in (sr+ti).lower()), "")
                            is_elf_bin = "elf" in bintype_row.lower()
                            cap_map = {}
                            if "pe" in bintype_row.lower():
                                from .report.html import _pe_capability_map
                                cap_map = _pe_capability_map(report, binary)
                            elif is_elf_bin:
                                from .report.html import _elf_capability_map
                                cap_map = _elf_capability_map(report)
                            review_findings = llm_deep_review(
                                llm, binary, {}, cap_map, findings, decompiled, lang=config.lang)
                            # siguiente paso pedido explicitamente por el usuario: si la revision
                            # LLM sugirio una credencial CONCRETA (citada del contexto real, nunca
                            # inventada -- ver llm_review._parse_review) y es un binario ELF (mismo
                            # sandbox Docker que authbypass.py, Linux-only), se intenta de verdad
                            # contra el binario real; si el codigo de salida difiere del control,
                            # la hipotesis "unverified" del modelo sube a "verified" (probado por
                            # ejecucion real, no una suposicion del LLM).
                            if is_elf_bin:
                                from .workflows.authbypass import try_credential_bypass
                                for rf in review_findings:
                                    cred = getattr(rf, "credential_candidate", None)
                                    if not cred:
                                        continue
                                    emit("step", "IA sugirio una credencial verificable: probandola en sandbox...")
                                    ba = try_credential_bypass(binary, cred, timeout=8)
                                    if ba.ran and ba.differs:
                                        rf.verdict = "verified"
                                        rf.severity = "critical"
                                        rf.evidence += (
                                            f"\n\n[sandbox: stdin real, credencial sugerida por LLM]\n"
                                            f"candidata '{cred}' (exit={ba.candidate_exit}): {ba.candidate_out[:300]}\n"
                                            f"control (exit={ba.control_exit}): {ba.control_out[:300]}")
                                        rf.rationale += ((
                                            f" CONFIRMADO en sandbox: el codigo de salida DIFIRIO "
                                            f"({ba.candidate_exit} vs {ba.control_exit}) al probar esta "
                                            f"credencial de verdad contra el binario real -- ya no es "
                                            f"solo una hipotesis del modelo.") if config.lang == "es" else (
                                            f" CONFIRMED in sandbox: the exit code DIFFERED "
                                            f"({ba.candidate_exit} vs {ba.control_exit}) when trying this "
                                            f"credential for real against the real binary -- no longer "
                                            f"just a model hypothesis."))
                            for rf in review_findings:
                                store.add_finding(rf)
                            findings = findings + review_findings
                        except Exception:
                            pass
                    emit("step", "IA: resumen ejecutivo (con conocimiento previo)...")
                    cs = reg.get("r2_checksec").run()
                    arch = cs.meta.get("arch","?") if cs.ok else "?"; bits = cs.meta.get("bits","?") if cs.ok else "?"
                    vfacts = [f"- {f.title} @ {f.location}" for f in findings if f.verdict == "verified"]
                    sk = reg.get("r2_sinks").run(); sinks = sk.meta.get("sinks", []) if sk.ok else []
                    ctx = ("Hechos verificados:\n" + "\n".join(vfacts)) if vfacts else ""
                    ghints = store.relevant_facts(arch, sinks)
                    if ghints:
                        ctx += "\n\nTecnicas conocidas en targets similares:\n" + "\n".join("- "+g for g in ghints)
                    sm = executive_summary(llm, binary, findings, mitigations=mit, lang=config.lang, prior=ctx)
                    if sm: answer = sm
                    store.save_verified_facts(findings, arch, bits, mit)
            ledger = GroundingLedger()
            for i, (ti, sr, tx) in enumerate(report.sections, 1):
                ledger.record(i, ti, sr, tx)
            cfg = None
            chains = None
            if command == "report":
                try:
                    from .workflows.cfg import function_cfg
                    _fn = decompiled[0].func if decompiled else "main"
                    cfg = function_cfg(binary, _fn)
                except Exception:
                    cfg = None
                try:
                    from .workflows.chainanalyzer import analyze_chains
                    chains = analyze_chains(binary, reg, verify=False, lang=config.lang)
                except Exception:
                    chains = None
            html = render_html(binary, triage=(report if command == "report" else None),
                               findings=findings, ledger=ledger, answer=answer,
                               lang=config.lang, embed=True, decompiled=decompiled, cfg=cfg, chains=chains)
            store.close()
            emit("step", "informe listo.")
            emit("html", html)
        else:
            emit("step", f"streaming no soportado para {command}")
    except Exception as e:
        emit("step", f"error: {e}")
    emit("done", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.end_headers()
        self.wfile.write(data)

    def _docker_status(self) -> dict:
        import subprocess as _sp
        result = {"ok": True, "containers": [], "disk": [], "daemon": False}
        try:
            ping = _sp.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                           capture_output=True, text=True, timeout=5)
            result["daemon"] = ping.returncode == 0
            result["daemon_version"] = ping.stdout.strip()
        except Exception:
            result["daemon"] = False
        try:
            ps = _sp.run(["docker", "ps", "-a", "--format",
                          '{"id":"{{.ID}}","name":"{{.Names}}","image":"{{.Image}}",'
                          '"status":"{{.Status}}","ports":"{{.Ports}}","created":"{{.RunningFor}}"}'],
                         capture_output=True, text=True, timeout=10)
            for line in ps.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    c = json.loads(line)
                    n = c.get("name", "").lower()
                    img = c.get("image", "").lower()
                    if "binoracle" in n or "binoracle" in img:
                        result["containers"].append(c)
                except Exception:
                    pass
        except Exception as e:
            result["containers_error"] = str(e)
        try:
            df = _sp.run(["docker", "system", "df", "--format",
                          '{"type":"{{.Type}}","total":"{{.TotalCount}}","active":"{{.Active}}",'
                          '"size":"{{.Size}}","reclaimable":"{{.Reclaimable}}"}'],
                         capture_output=True, text=True, timeout=10)
            for line in df.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    result["disk"].append(json.loads(line))
                except Exception:
                    pass
        except Exception as e:
            result["disk_error"] = str(e)
        return result

    def _docker_action(self, body: dict) -> dict:
        import subprocess as _sp
        action = body.get("action", "")
        container = body.get("container", "").strip()
        if action == "stop":
            if not container:
                return {"ok": False, "text": "container name required"}
            r = _sp.run(["docker", "stop", container], capture_output=True, text=True, timeout=20)
            return {"ok": r.returncode == 0, "text": (r.stdout + r.stderr).strip()}
        elif action == "kill":
            if not container:
                return {"ok": False, "text": "container name required"}
            r = _sp.run(["docker", "kill", container], capture_output=True, text=True, timeout=10)
            return {"ok": r.returncode == 0, "text": (r.stdout + r.stderr).strip()}
        elif action == "logs":
            if not container:
                return {"ok": False, "text": "container name required"}
            r = _sp.run(["docker", "logs", "--tail", "200", "--timestamps", container],
                        capture_output=True, text=True, timeout=15)
            return {"ok": True, "text": (r.stdout + r.stderr).strip() or "(sin logs)"}
        elif action == "prune":
            r = _sp.run(["docker", "system", "prune", "-f", "--volumes"],
                        capture_output=True, text=True, timeout=120)
            return {"ok": r.returncode == 0, "text": (r.stdout + r.stderr).strip()}
        elif action == "prune_images":
            r = _sp.run(["docker", "image", "prune", "-a", "-f"],
                        capture_output=True, text=True, timeout=120)
            return {"ok": r.returncode == 0, "text": (r.stdout + r.stderr).strip()}
        elif action == "stop_all":
            ps = _sp.run(["docker", "ps", "-q", "--filter", "name=binoracle"],
                         capture_output=True, text=True, timeout=10)
            ids = ps.stdout.strip().split()
            if not ids:
                return {"ok": True, "text": "No hay contenedores binoracle activos"}
            r = _sp.run(["docker", "stop"] + ids, capture_output=True, text=True, timeout=60)
            return {"ok": r.returncode == 0, "text": f"Detenidos: {', '.join(ids)}"}
        return {"ok": False, "text": f"accion desconocida: {action!r}"}

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._send(200, INDEX_HTML)
        elif self.path == "/api/docker/status":
            result = self._docker_status()
            self._send(200, json.dumps(result), "application/json")
        elif self.path.startswith("/api/stream"):
            q = parse_qs(urlparse(self.path).query)
            command = q.get("command", [""])[0]
            binary = q.get("binary", [""])[0]
            ai = q.get("ai", ["0"])[0] == "1"
            text = q.get("text", [""])[0]
            try:
                extra_opts = json.loads(q.get("opts", ["{}"])[0]) or {}
            except Exception:
                extra_opts = {}
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            def emit(kind, text):
                try:
                    self.wfile.write(("event: " + kind + "\ndata: " + json.dumps(text) + "\n\n").encode("utf-8"))
                    self.wfile.flush()
                except Exception:
                    pass
            run_streaming(command, binary, ai, emit, text=text, opts=extra_opts)
        else:
            self._send(404, "not found", "text/plain")

    def do_POST(self):
        if self.path not in ("/api/run", "/api/upload", "/api/upload_raw", "/api/docker/action"):
            self._send(404, "not found", "text/plain")
            return
        length = int(self.headers.get("Content-Length", 0))
        try:
            if self.path == "/api/upload_raw":
                # binarios grandes: se hace streaming del cuerpo a disco (sin base64 ni JSON)
                fname = self.headers.get("X-Filename", "upload.bin")
                result = save_upload_raw(self.rfile, length, fname)
            elif self.path == "/api/docker/action":
                payload = json.loads(self.rfile.read(length) or b"{}")
                result = self._docker_action(payload)
            else:
                payload = json.loads(self.rfile.read(length) or b"{}")
                result = save_upload(payload) if self.path == "/api/upload" else run_command(payload)
        except Exception as e:
            result = {"ok": False, "text": f"error: {e}"}
        self._send(200, json.dumps(result), "application/json")


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True):
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}"
    print(f"binoracle web UI on {url}  (Ctrl-C to stop)")
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("WARNING: bound to a non-localhost address with NO authentication. This server "
              "compiles uploaded code, analyzes binaries and can execute them. Only expose it on "
              "a trusted network; never on the public internet.")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
        httpd.shutdown()


INDEX_HTML = r"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>binoracle</title>
<style>
:root{--bg:#0a0e14;--panel:#111722;--panel2:#0e131c;--fg:#e2e8f0;--mut:#7b8794;--line:#1e2632;--acc:#2ee6a6;--acc2:#4aa3ff;--code:#070a10;--codefg:#a9c7e8;--field:#0b0e12;--crit:#e5484d;--high:#f76808;--med:#f5b800;--low:#30a46c;--info:#5b8def}
:root[data-theme=light]{--bg:#f4f6f9;--panel:#fff;--panel2:#f0f2f5;--fg:#0f1720;--mut:#64707d;--line:#e4e8ee;--acc:#0d9f6e;--acc2:#2f6feb;--code:#0d1117;--codefg:#a9c7e8;--field:#ffffff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;height:100vh;display:flex;flex-direction:column;overflow:hidden}
header{display:flex;align-items:center;gap:14px;padding:11px 18px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,var(--panel),var(--panel2))}
.brand{font-weight:800;font-size:18px;letter-spacing:.3px;background:linear-gradient(90deg,var(--acc),var(--acc2));-webkit-background-clip:text;background-clip:text;color:transparent}
.brand .tag{font-weight:400;color:var(--mut);font:12px ui-monospace,monospace}
.dot{width:11px;height:11px;border-radius:50%;background:var(--acc);box-shadow:0 0 12px var(--acc),0 0 4px var(--acc)}
.prompt{flex:1;display:flex;align-items:center;gap:8px;background:var(--field);border:1px solid var(--line);border-radius:9px;padding:0 12px;min-width:180px}
.prompt span{color:var(--acc);font:13px ui-monospace,monospace}
#target{flex:1;background:none;border:none;color:var(--fg);padding:9px 0;font-family:ui-monospace,monospace;outline:none}
.go{background:linear-gradient(135deg,var(--acc),#1fbf8a);color:#04120c;border:none;border-radius:9px;padding:9px 16px;font-weight:700;cursor:pointer}
.go:hover{filter:brightness(1.08)}
.icon-btn{background:var(--field);border:1px solid var(--line);color:var(--fg);border-radius:9px;width:38px;height:36px;cursor:pointer;font-size:15px}
main{flex:1;display:flex;min-height:0}
.side{width:250px;border-right:1px solid var(--line);background:var(--panel2);overflow:auto;padding:8px 8px 20px}
.side.collapsed{width:54px}
.side.collapsed .lab,.side.collapsed .grp{display:none}
.side.collapsed button{justify-content:center;padding:9px 0}
.side.collapsed .ic{width:auto;font-size:11px}
.hrow{border:1px solid var(--line);border-radius:9px;padding:10px 12px;margin:8px 0;background:var(--panel2);display:flex;align-items:center;gap:12px}
.hrow:hover{border-color:var(--acc)}
.hrow .hinfo{flex:1;min-width:0}
.hrow .hn{font-weight:600}
.hrow .hp{color:var(--mut);font:11px ui-monospace,monospace;word-break:break-all;margin:2px 0}
.hrow .hm{color:var(--mut);font-size:12px}
.hrow .del{color:#e5484d}
.hdel{flex:none;background:transparent;border:1px solid var(--line);color:#e5484d;border-radius:7px;padding:5px 12px;font-size:12px;cursor:pointer}
.hdel:hover{background:#e5484d;color:#fff;border-color:#e5484d}
.hrow .hpick{flex:none;width:16px;height:16px;cursor:pointer;accent-color:#e5484d}
.hhead{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px}
.htools{display:flex;align-items:center;gap:12px;margin-left:auto}
.hselall{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--mut);cursor:pointer}
.hselall input{cursor:pointer;accent-color:#e5484d}
.hdelsel{background:#e5484d;color:#fff;border:1px solid #e5484d;border-radius:7px;padding:6px 14px;font-size:12px;cursor:pointer}
.hdelsel:hover:not(:disabled){background:#c93b40}
.hdelsel:disabled{opacity:.4;cursor:not-allowed}
.sidetb{display:flex;gap:6px;padding:4px 6px 8px;border-bottom:1px solid var(--line);margin-bottom:4px}
.stb{flex:1;background:var(--field);border:1px solid var(--line);color:var(--fg);border-radius:7px;padding:6px 0;cursor:pointer;font:13px ui-monospace,monospace}
.stb:hover{border-color:var(--acc)}
.side.collapsed .sidetb{flex-direction:column}
.side .grp{color:var(--mut);font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;padding:14px 12px 6px;margin-top:4px;border-top:1px solid var(--line)}
.side .grp:first-child{border-top:none;margin-top:0;padding-top:8px}
.side button{display:flex;align-items:flex-start;gap:9px;width:100%;text-align:left;background:none;border:none;color:var(--fg);padding:9px 11px 11px;border-radius:8px;cursor:pointer;border-left:2px solid transparent;margin-bottom:3px}
.side .lab{display:flex;flex-direction:column;gap:1px;min-width:0;flex:1}
.side .cn{font-size:13px;font-weight:600}
.side .cd{font-size:10.5px;color:var(--mut);line-height:1.3;margin-top:2px;display:block}
.side button .ic{width:22px;flex:none;text-align:center;color:var(--mut);font:700 10px ui-monospace,Menlo,monospace;letter-spacing:.02em;margin-top:2px}
.side button:hover{background:var(--panel)}
.side button.active{background:var(--panel);border-left-color:var(--acc);color:var(--acc)}
.side button.active .ic{color:var(--acc)}
.side button.active .cn{color:var(--acc)}
.work{flex:1;display:flex;flex-direction:column;min-width:0}
.opts{padding:11px 18px;border-bottom:1px solid var(--line);display:flex;gap:12px;flex-wrap:wrap;align-items:end;background:var(--panel2);min-height:0}
.opts:empty{display:none}
.rptbar{display:flex;justify-content:flex-end;padding:0 0 10px 0}
.fhdr{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:8px}
.fhdr h3{margin:0}
.find{border:1px solid var(--line);border-radius:9px;padding:10px 12px;margin:8px 0;background:var(--panel2)}
.frow{display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.sdot{width:9px;height:9px;border-radius:50%;flex-shrink:0}
.ftit{font-weight:600;font-size:13.5px}
.floc{color:var(--mut);font:12px ui-monospace,Menlo,monospace;margin-left:auto}
.vb{font-size:10.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;padding:2px 7px;border-radius:20px}
.vb.ok{background:rgba(48,163,108,.16);color:#30a46c}
.vb.gr{background:rgba(91,141,239,.16);color:#5b8def}
.vb.mut{background:var(--line);color:var(--mut)}
.frat{color:var(--tx);font-size:12.5px;margin-top:7px;white-space:pre-wrap;opacity:.9}
.frec{color:var(--mut);font-size:12.5px;margin-top:5px}
.sinkdetail{margin-top:12px;background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:10px;font:11.5px/1.5 ui-monospace,Menlo,monospace;white-space:pre-wrap;max-height:220px;overflow:auto;color:var(--mut)}
.libframe{width:100%;height:calc(100vh - 150px);min-height:520px;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
.f{display:flex;flex-direction:column;gap:3px}
.f label{font-size:10px;color:var(--mut);text-transform:uppercase;letter-spacing:.04em}
.f input,.f select{background:var(--field);border:1px solid var(--line);color:var(--fg);border-radius:7px;padding:7px 10px;min-width:120px;font-family:ui-monospace,monospace}
.f.big{gap:6px;margin:4px 0;flex:1 1 480px;max-width:980px}
.f.big label{font-size:11px}
.f textarea{background:var(--field);border:1.5px solid var(--line);color:var(--fg);border-radius:10px;padding:16px 18px;font:15px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;resize:vertical;min-height:110px;width:100%;box-sizing:border-box}
.f textarea:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 3px color-mix(in srgb, var(--acc) 20%, transparent)}
.f textarea::placeholder{color:var(--mut);opacity:.7}
.run{background:linear-gradient(135deg,var(--acc2),#3b8ee0);color:#fff;border:none;border-radius:8px;padding:9px 18px;cursor:pointer;font-weight:700}
.chk{display:flex;align-items:center;gap:6px}
.out{flex:1;overflow:auto;padding:20px}
iframe{width:100%;height:100%;border:0;background:#fff;border-radius:10px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px}
.grid{display:grid;gap:16px}
.kpis{grid-template-columns:repeat(4,1fr)}
.kpi{position:relative;overflow:hidden}
.kpi .v{font-size:34px;font-weight:800;line-height:1}
.kpi .l{color:var(--mut);font-size:11px;text-transform:uppercase;letter-spacing:.05em;margin-top:6px}
.kpi .bar{position:absolute;left:0;bottom:0;height:3px;width:100%;background:var(--acc)}
.row2{grid-template-columns:1fr 1fr}
.row3{grid-template-columns:1.1fr 1fr 1fr}
h3{margin:0 0 14px;font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.06em}
.mit-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:9px}
.mit{display:flex;justify-content:space-between;align-items:center;border:1px solid var(--line);border-radius:9px;padding:9px 12px;background:var(--panel2)}
.mit .k{font-size:12px;color:var(--mut)}
.mit .b{font-weight:800;font-size:12px;padding:2px 9px;border-radius:20px}
.b.ok{background:rgba(48,163,108,.16);color:#37d391}
.b.bad{background:rgba(229,72,77,.16);color:#ff6b70}
.b.warn{background:rgba(245,184,0,.16);color:#ffcb2e}
.b.mut{background:rgba(123,135,148,.16);color:var(--mut)}
.chips{display:flex;flex-wrap:wrap;gap:7px}
.chip{background:var(--code);border:1px solid var(--line);border-radius:7px;padding:5px 10px;font:12px ui-monospace,monospace;color:var(--codefg)}
.legend{display:flex;flex-direction:column;gap:7px;justify-content:center}
.legend div{display:flex;align-items:center;gap:8px;font-size:12px}
.legend i{width:10px;height:10px;border-radius:3px}
.qa{display:flex;flex-wrap:wrap;gap:10px;margin-top:2px}
.qa button{background:var(--panel2);border:1px solid var(--line);color:var(--fg);border-radius:9px;padding:9px 14px;cursor:pointer;font-weight:600;display:flex;gap:7px;align-items:center}
.qa button:hover{border-color:var(--acc)}
.console{background:var(--code);border:1px solid var(--line);border-radius:12px;overflow:hidden}
.console .bar{display:flex;align-items:center;gap:8px;padding:9px 14px;border-bottom:1px solid var(--line);color:var(--mut);font:12px ui-monospace,monospace}
.stopbtn{margin-left:auto;background:var(--field);border:1px solid var(--line);color:var(--crit);border-radius:6px;padding:3px 12px;cursor:pointer;font:11px ui-monospace,monospace}
.stopbtn:hover{border-color:var(--crit)}
.console .bar .d{width:9px;height:9px;border-radius:50%}
.console #livelog{max-height:48vh;overflow:auto}
.console pre{margin:0;padding:16px;font:12.5px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--codefg);white-space:pre-wrap;word-break:break-word}
.empty{height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--mut);gap:14px;text-align:center}
.empty .big{font:700 40px ui-monospace,monospace;color:var(--acc);letter-spacing:2px;opacity:.8}
.spin{color:var(--acc2)}
footer{border-top:1px solid var(--line);background:var(--panel2);padding:6px 18px;display:flex;gap:10px;align-items:center;font:11px ui-monospace,monospace;color:var(--mut);flex-wrap:wrap}
.pill{padding:2px 9px;border-radius:20px;border:1px solid var(--line)}
.pill.on{color:#37d391;border-color:rgba(48,163,108,.4)}
.pill.off{color:var(--mut)}
</style></head>
<body>
<header>
  <div class="brand">binoracle</div>
  <div class="prompt"><span>&#10095;</span><input id="target" placeholder="ruta al binario (cualquier tamano)  o  fuente.c  -  o pulsa + para adjuntar cualquier fichero" spellcheck="false"></div>
  <button class="go" onclick="dash()">Analizar</button>
  <input type="file" id="file" style="display:none"><button class="icon-btn" id="attach" title="adjuntar CUALQUIER fichero (binario, firmware, apk, .exe...) sin limite de tamano">+</button><button class="icon-btn" onclick="toggleTheme()" title="tema">&#9681;</button>
</header>
<main>
  <nav class="side" id="side"></nav>
  <section class="work">
    <div class="opts" id="opts"></div>
    <div class="out" id="out"></div>
  </section>
</main>
<footer id="footer"><span class="pill off">oracles: --</span></footer>
<script>
const SEVC={critical:'#e5484d',high:'#f76808',medium:'#f5b800',low:'#30a46c',info:'#5b8def'};
const CMDS=[
 {g:"Desarrollo de exploits"},
 {c:"exploit",n:"CVE → Exploit",ic:"CV",d:"Dale un id CVE o describe la vuln: consulta NVD/GitHub/Exploit-DB, el LLM investiga (clase, objetivo, disparador), auto-fuzzing busca el trigger y (con binario) VERIFICA el exploit en sandbox. Para una CVE web, los campos opcionales de abajo (slug/version/endpoint/parametros) dejan aportar lo que YA sabes del aviso oficial en vez de depender de que el LLM lo adivine, y permiten la VERIFICACION DINAMICA (WordPress real en Docker) cuando aplica. Informe honesto.",opts:[
   {k:"text",label:"CVE id o descripcion de la vulnerabilidad",t:"textarea",rows:6,placeholder:"CVE-2024-33599\n\no describe la vulnerabilidad con el detalle que tengas:\nstack buffer overflow en el parser de cabeceras, se dispara con un\nargumento largo tras el flag -s...\n\n(Cmd/Ctrl+Enter para ejecutar)"},
   {k:"vulnClass",label:"(opcional) clase de vulnerabilidad conocida, si el aviso ya la indica",t:"text",placeholder:"p.ej. missing-authorization, idor, sqli, rce..."},
   {k:"source",label:"(opcional, CVE web) slug de WordPress.org, machine name de Drupal.org, URL git o .zip/.tar.gz",t:"text",placeholder:"p.ej. divi-form-builder (WP) o webform (Drupal)"},
   {k:"cms",label:"(opcional) CMS si 'source' es ambiguo (una sola palabra sin guion/guion_bajo)",t:"sel",vals:["","wordpress","drupal"]},
   {k:"version",label:"(opcional) version afectada",t:"text",placeholder:"p.ej. 5.1.8"},
   {k:"endpoint",label:"(opcional) endpoint/ruta exacto",t:"text",placeholder:"p.ej. /wp-admin/admin-ajax.php?action=..."},
   {k:"method",label:"(opcional) metodo HTTP",t:"text",placeholder:"POST"},
   {k:"params",label:"(opcional) parametros, separados por coma",t:"text",placeholder:"user_id,email,pass"},
   {k:"functions",label:"(opcional) funciones vulnerables citadas, separadas por coma",t:"text",placeholder:"update_user,handle_register_submission"},
   {k:"tableName",label:"(opcional, WP deserialization en tabla propia) tabla del plugin ($wpdb->insert/update, no la API de Options)",t:"text",placeholder:"wp_myplugin_tokens"},
   {k:"columnName",label:"(opcional) columna de tableName con el valor serializado",t:"text",placeholder:"token_data"},
   {k:"idColumn",label:"(opcional) columna clave primaria de tableName (por defecto id)",t:"text",placeholder:"id"},
   {k:"burpMcpUrl",label:"(opcional) URL SSE del servidor MCP de la extension oficial de Burp -- las peticiones de los verificadores genericos pasaran por Burp",t:"text",placeholder:"http://127.0.0.1:9876"},
 ]},
 {c:"fetch",n:"Fetch binario",ic:"FE",d:"Extrae el binario vulnerable real de una imagen Docker (sin ejecutarla). Luego usalo en CVE -> Exploit.",nobin:true,opts:[{k:"text",label:"imagen y ruta/nombre, p.ej. debian:12 /usr/sbin/nscd",t:"text"}]},
 {c:"dataset",n:"Dataset LLM",ic:"DS",d:"Genera el dataset SFT (JSONL) para fine-tunear un LLM que desarrolle exploits: pares vuln+mitigaciones -> exploit verificado. Descargable.",nobin:true},
 {g:"Pentest / Reversing de binarios"},
 {c:"audit",n:"Auditar",ic:"AU",d:"Analiza el binario y LISTA sus vulnerabilidades (hallazgos con evidencia), construye y verifica el exploit"},
 {c:"report",n:"Informe",ic:"IN",d:"Genera un informe profesional del binario y lo exporta"},
 {g:"Herramientas"},
 {c:"kb",n:"Conocimiento",ic:"KB",d:"Biblioteca de teoria de explotacion",nobin:true},
 {c:"doctor",n:"Estado",ic:"ES",d:"Oracles, modelo LLM y herramientas disponibles",nobin:true},
 {c:"docker",n:"Docker",ic:"DK",d:"Gestiona contenedores binoracle activos — estado, logs, parar/matar, prunar disco",nobin:true},
];
const side=document.getElementById('side');
var _tb=document.createElement('div');_tb.className='sidetb';_tb.innerHTML='<button class="stb" id="collapse" title="colapsar menu">&laquo;</button><button class="stb" id="hist" title="historial de binarios">H</button>';side.appendChild(_tb);
CMDS.forEach(it=>{ if(it.g){const d=document.createElement('div');d.className='grp';d.textContent=it.g;side.appendChild(d);return;}
 const b=document.createElement('button');b.innerHTML='<span class="ic">'+it.ic+'</span><span class="lab"><span class="cn">'+it.n+'</span><span class="cd">'+(it.d||'')+'</span></span>';b.title=it.d||'';b.onclick=()=>select(it,b);side.appendChild(b);});
let current=null; var activeES=null;
function closeStream(){if(activeES){try{activeES.close();}catch(e){} activeES=null;}}
function select(it,btn){closeStream();if(_dockerTimer){clearInterval(_dockerTimer);_dockerTimer=null;}current=it;[...side.querySelectorAll('button')].forEach(x=>x.classList.remove('active'));btn.classList.add('active');
 const opts=document.getElementById('opts');opts.innerHTML='';
 const out=document.getElementById('out');out.innerHTML='';   // limpia el panel al instante (no arrastrar la opcion anterior)
 if(it.c==='kb'||it.c==='doctor'){exec(it.c,{});return;}   // opciones baratas: se cargan solas, sin barra
 if(it.c==='docker'){loadDocker();return;}
 // la descripcion ya se ve en la barra lateral (resaltada al seleccionar); repetirla aqui era
 // ruido duplicado -- el formulario va directo a lo que hay que rellenar.
 (it.opts||[]).forEach(o=>{const f=document.createElement('div');f.className='f';const lab=document.createElement('label');lab.textContent=o.label;let el;
  if(o.t==='sel'){el=document.createElement('select');o.vals.forEach(v=>{const op=document.createElement('option');op.value=v;op.textContent=v;el.appendChild(op);});}
  else if(o.t==='check'){f.className='f chk';el=document.createElement('input');el.type='checkbox';}
  else if(o.t==='textarea'){f.className='f big';el=document.createElement('textarea');el.rows=o.rows||4;
   if(o.placeholder)el.placeholder=o.placeholder;
   el.addEventListener('keydown',e=>{if(e.key==='Enter'&&(e.metaKey||e.ctrlKey)){e.preventDefault();exec(it.c,collect());}});}
  else{el=document.createElement('input');el.type='text';if(o.def)el.value=o.def;}
  el.id='opt_'+o.k; if(o.t==='check'){f.appendChild(el);f.appendChild(lab);}else{f.appendChild(lab);f.appendChild(el);} opts.appendChild(f);});
 const run=document.createElement('button');run.className='run';run.textContent='Ejecutar';run.onclick=()=>exec(it.c,collect());opts.appendChild(run);
 const bin=document.getElementById('target').value.trim();
 out.innerHTML='<div class="empty"><div>'+ (it.n) +': pulsa <b>Ejecutar</b>'+(it.nobin?'':(bin?' para '+bin.split('/').pop():' tras poner la ruta del binario arriba'))+'</div></div>';
}
var _dockerTimer=null;
function loadDocker(){
 clearInterval(_dockerTimer);
 const out=document.getElementById('out');
 out.innerHTML='<div class="empty"><div>Cargando estado Docker...</div></div>';
 function refresh(){
  fetch('/api/docker/status').then(r=>r.json()).then(d=>{
   var html='<div style="padding:12px 16px;font-family:monospace;font-size:13px;">';
   var daemon=d.daemon?'<span style="color:#4caf50">activo v'+d.daemon_version+'</span>':'<span style="color:#f44">no disponible</span>';
   html+='<div style="margin-bottom:14px"><b>Docker daemon:</b> '+daemon+'</div>';
   if(!d.daemon){out.innerHTML=html+'<div style="color:#888">Docker no esta disponible en este sistema.</div></div>';return;}
   // Global actions
   html+='<div style="margin-bottom:14px;display:flex;gap:8px;flex-wrap:wrap;">';
   html+='<button onclick="dkAction({action:\'stop_all\'});return false;" style="background:#e65100;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px">Parar todos binoracle</button>';
   html+='<button onclick="dkAction({action:\'prune\'});return false;" style="background:#424242;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px">Prunar sistema (containers+volumes)</button>';
   html+='<button onclick="dkAction({action:\'prune_images\'});return false;" style="background:#424242;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px">Prunar imagenes</button>';
   html+='<button onclick="loadDocker();return false;" style="background:#1565c0;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer;font-size:12px">Refrescar ahora</button>';
   html+='</div>';
   // Containers table
   var cs=d.containers||[];
   html+='<div style="margin-bottom:6px;color:#90caf9"><b>Contenedores binoracle ('+cs.length+')</b></div>';
   if(cs.length===0){html+='<div style="color:#666;margin-bottom:14px">No hay contenedores binoracle en este momento.</div>';}
   else{
    html+='<table style="width:100%;border-collapse:collapse;margin-bottom:14px;">';
    html+='<thead><tr style="border-bottom:1px solid #333;color:#90caf9;text-align:left">';
    html+='<th style="padding:4px 6px">Nombre</th><th style="padding:4px 6px">Imagen</th><th style="padding:4px 6px">Estado</th><th style="padding:4px 6px">Puertos</th><th style="padding:4px 6px">Creado</th><th style="padding:4px 6px">Acciones</th></tr></thead><tbody>';
    cs.forEach(function(c){
     var running=c.status&&c.status.startsWith('Up');
     var sc=running?'#4caf50':'#888';
     html+='<tr style="border-bottom:1px solid #2a2a2a;">';
     html+='<td style="padding:4px 6px;color:#fff;word-break:break-all">'+esc(c.name)+'</td>';
     html+='<td style="padding:4px 6px;color:#aaa;word-break:break-all">'+esc(c.image)+'</td>';
     html+='<td style="padding:4px 6px;color:'+sc+'">'+esc(c.status)+'</td>';
     html+='<td style="padding:4px 6px;color:#aaa;word-break:break-all">'+esc(c.ports||'-')+'</td>';
     html+='<td style="padding:4px 6px;color:#888">'+esc(c.created||'-')+'</td>';
     html+='<td style="padding:4px 6px;white-space:nowrap">';
     html+='<button onclick="dkAction({action:\'stop\',container:'+JSON.stringify(c.name)+'})" style="background:#e65100;color:#fff;border:none;padding:3px 8px;border-radius:3px;cursor:pointer;font-size:11px;margin-right:4px">Parar</button>';
     html+='<button onclick="dkAction({action:\'kill\',container:'+JSON.stringify(c.name)+'})" style="background:#b71c1c;color:#fff;border:none;padding:3px 8px;border-radius:3px;cursor:pointer;font-size:11px;margin-right:4px">Kill</button>';
     html+='<button onclick="dkLogs('+JSON.stringify(c.name)+')" style="background:#1565c0;color:#fff;border:none;padding:3px 8px;border-radius:3px;cursor:pointer;font-size:11px">Logs</button>';
     html+='</td></tr>';
    });
    html+='</tbody></table>';
   }
   // Disk usage
   var dk=d.disk||[];
   if(dk.length>0){
    html+='<div style="margin-bottom:6px;color:#90caf9"><b>Uso de disco Docker</b></div>';
    html+='<table style="width:100%;border-collapse:collapse;margin-bottom:8px;">';
    html+='<thead><tr style="border-bottom:1px solid #333;color:#90caf9;text-align:left">';
    html+='<th style="padding:4px 6px">Tipo</th><th style="padding:4px 6px">Total</th><th style="padding:4px 6px">Activo</th><th style="padding:4px 6px">Tama&ntilde;o</th><th style="padding:4px 6px">Recuperable</th></tr></thead><tbody>';
    dk.forEach(function(row){
     html+='<tr style="border-bottom:1px solid #2a2a2a;">';
     html+='<td style="padding:4px 6px;color:#fff">'+esc(row.type)+'</td>';
     html+='<td style="padding:4px 6px;color:#aaa">'+esc(row.total)+'</td>';
     html+='<td style="padding:4px 6px;color:#aaa">'+esc(row.active)+'</td>';
     html+='<td style="padding:4px 6px;color:#aaa">'+esc(row.size)+'</td>';
     html+='<td style="padding:4px 6px;color:#4caf50">'+esc(row.reclaimable)+'</td>';
     html+='</tr>';
    });
    html+='</tbody></table>';
   }
   if(d.disk_error)html+='<div style="color:#f44;margin-top:4px">Error disco: '+esc(d.disk_error)+'</div>';
   if(d.containers_error)html+='<div style="color:#f44;margin-top:4px">Error contenedores: '+esc(d.containers_error)+'</div>';
   html+='<div style="color:#555;margin-top:8px;font-size:11px">Auto-refresco cada 10s &mdash; <span id="dk_ts">'+new Date().toLocaleTimeString()+'</span></div>';
   html+='</div>';
   out.innerHTML=html;
  }).catch(function(e){out.innerHTML='<div class="empty"><div style="color:#f44">Error: '+esc(String(e))+'</div></div>';});
 }
 refresh();
 _dockerTimer=setInterval(refresh,10000);
}
function dkAction(payload){
 clearInterval(_dockerTimer);
 const out=document.getElementById('out');
 out.innerHTML='<div class="empty"><div>Ejecutando...</div></div>';
 fetch('/api/docker/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)})
  .then(r=>r.json()).then(function(res){
   var msg='<div style="padding:12px 16px;font-family:monospace;font-size:13px;">';
   msg+='<div style="color:'+(res.ok?'#4caf50':'#f44')+';margin-bottom:12px">'+(res.ok?'OK':'ERROR')+'</div>';
   msg+='<pre style="color:#ccc;white-space:pre-wrap;word-break:break-all">'+esc(res.text||'(sin salida)')+'</pre>';
   msg+='<button onclick="loadDocker()" style="margin-top:12px;background:#1565c0;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer">Volver</button>';
   msg+='</div>';
   out.innerHTML=msg;
  }).catch(function(e){out.innerHTML='<div class="empty"><div style="color:#f44">Error: '+esc(String(e))+'</div></div>';});
}
function dkLogs(name){
 clearInterval(_dockerTimer);
 const out=document.getElementById('out');
 out.innerHTML='<div class="empty"><div>Cargando logs...</div></div>';
 fetch('/api/docker/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'logs',container:name})})
  .then(r=>r.json()).then(function(res){
   var msg='<div style="padding:12px 16px;font-family:monospace;font-size:12px;">';
   msg+='<div style="color:#90caf9;margin-bottom:8px">Logs: '+esc(name)+'</div>';
   msg+='<pre style="color:#ccc;white-space:pre-wrap;word-break:break-all;max-height:65vh;overflow:auto;background:#111;padding:8px;border-radius:4px">'+esc(res.text||'(sin logs)')+'</pre>';
   msg+='<button onclick="loadDocker()" style="margin-top:12px;background:#1565c0;color:#fff;border:none;padding:5px 12px;border-radius:4px;cursor:pointer">Volver</button>';
   msg+='</div>';
   out.innerHTML=msg;
  }).catch(function(e){out.innerHTML='<div class="empty"><div style="color:#f44">Error: '+esc(String(e))+'</div></div>';});
}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function downloadReport(html){
 var name='informe_'+((document.getElementById('target').value.trim().split('/').pop())||'binario')+'.html';
 var blob=new Blob([html],{type:'text/html'});var url=URL.createObjectURL(blob);
 var a=document.createElement('a');a.href=url;a.download=name;document.body.appendChild(a);a.click();
 document.body.removeChild(a);setTimeout(function(){URL.revokeObjectURL(url);},1000);}
function reportView(container,html){
 var bar=document.createElement('div');bar.className='rptbar';
 var b=document.createElement('button');b.className='run';b.textContent='Descargar informe';
 b.onclick=function(){downloadReport(html);};bar.appendChild(b);container.appendChild(bar);
 var ifr=document.createElement('iframe');ifr.style.height='72vh';container.appendChild(ifr);ifr.srcdoc=html;}
function collect(){const o={};(current.opts||[]).forEach(x=>{const el=document.getElementById('opt_'+x.k);o[x.k]=x.t==='check'?el.checked:el.value;});return o;}
async function api(command,options){const binary=document.getElementById('target').value.trim();
 var ai=true;var opt=Object.assign({ai:ai},options||{});
 const r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command,binary,options:opt})});return r.json();}
function stream(command,options){var out=document.getElementById('out');var ai=1;var bin=encodeURIComponent(document.getElementById('target').value.trim());
 out.innerHTML='<div class="console"><div class="bar"><span class="d" style="background:#4aa3ff"></span>'+command+' - en vivo<button id="stopstream" class="stopbtn">parar</button></div><pre id="livelog"></pre></div><div id="streamresult" style="margin-top:14px"></div>';
 var log=document.getElementById('livelog');
 var extra=(options&&options.text)?('&text='+encodeURIComponent(options.text)):'';
 var rest=options?Object.fromEntries(Object.entries(options).filter(function(kv){return kv[0]!=='text'&&kv[1];})):{};
 if(Object.keys(rest).length)extra+='&opts='+encodeURIComponent(JSON.stringify(rest));
 closeStream(); var es=new EventSource('/api/stream?command='+command+'&binary='+bin+'&ai='+ai+extra); activeES=es;
 es.addEventListener('step',function(e){log.textContent+=JSON.parse(e.data)+'\n';log.scrollTop=log.scrollHeight;});
 es.addEventListener('html',function(e){var d=document.getElementById('streamresult');d.innerHTML='';reportView(d,JSON.parse(e.data));});
 es.addEventListener('dashboard',function(e){renderDash(JSON.parse(e.data));});
 es.addEventListener('done',function(e){es.close();log.textContent+='\n[completado]';});
 es.onerror=function(){es.close();};
 var sb=document.getElementById('stopstream'); if(sb) sb.onclick=function(){es.close();log.textContent+='\n[detenido]';};}
async function exec(command,options){closeStream();if(['analizar','scan','audit','autopwn','report','hunt','dashboard','cadenas','exploit','train','dataset','fetch'].indexOf(command)>=0){stream(command,options);return;}const out=document.getElementById('out');out.innerHTML='<div class="empty"><div class="spin">ejecutando '+command+'...</div></div>';
 const j=await api(command,options);
 if(j.data){renderDash(j.data);return;}
 if(j.html){out.innerHTML='';
  if(j.kind==='library'){const ifr=document.createElement('iframe');ifr.className='libframe';out.appendChild(ifr);ifr.srcdoc=j.html;}
  else{reportView(out,j.html);}
  return;}
 out.innerHTML='';const box=document.createElement('div');box.className='console';
 box.innerHTML='<div class="bar"><span class="d" style="background:'+(j.ok?'#30a46c':'#e5484d')+'"></span>'+command+'</div>';
 const pre=document.createElement('pre');pre.textContent=j.text||'(sin salida)';box.appendChild(pre);out.appendChild(box);
}
async function dash(){const out=document.getElementById('out');const bin=document.getElementById('target').value.trim();
 if(!bin){out.innerHTML='<div class="empty"><div class="big">&#10095;_</div><div>Pon la ruta de un binario arriba y pulsa Analizar</div></div>';return;}
 out.innerHTML='<div class="empty"><div class="spin">analizando '+bin.split('/').pop()+'...</div></div>';
 stream('analizar');
}
function donut(bySev,total){const r=52,c=2*Math.PI*r;let off=0;let segs='';
 ['critical','high','medium','low','info'].forEach(k=>{const v=bySev[k]||0;if(!v)return;const frac=v/total;const len=frac*c;
  segs+='<circle cx="70" cy="70" r="'+r+'" fill="none" stroke="'+SEVC[k]+'" stroke-width="16" stroke-dasharray="'+len+' '+(c-len)+'" stroke-dashoffset="'+(-off)+'" transform="rotate(-90 70 70)"/>';off+=len;});
 if(total===0)segs='<circle cx="70" cy="70" r="'+r+'" fill="none" stroke="var(--line)" stroke-width="16"/>';
 return '<svg width="140" height="140" viewBox="0 0 140 140">'+segs+'<text x="70" y="66" text-anchor="middle" font-size="30" font-weight="800" fill="var(--fg)">'+total+'</text><text x="70" y="86" text-anchor="middle" font-size="10" fill="var(--mut)">HALLAZGOS</text></svg>';
}
function gauge(score){const a=Math.PI*(score/100);const cx=90,cy=90,r=70;const x=cx-r*Math.cos(a),y=cy-r*Math.sin(a);
 const col=score<30?'#30a46c':score<60?'#f5b800':'#e5484d';const big=0;
 const bg='<path d="M20 90 A70 70 0 0 1 160 90" fill="none" stroke="var(--line)" stroke-width="14" stroke-linecap="round"/>';
 const fg='<path d="M20 90 A70 70 0 0 1 '+x.toFixed(1)+' '+y.toFixed(1)+'" fill="none" stroke="'+col+'" stroke-width="14" stroke-linecap="round"/>';
 return '<svg width="180" height="104" viewBox="0 0 180 104">'+bg+fg+'<text x="90" y="82" text-anchor="middle" font-size="30" font-weight="800" fill="'+col+'">'+score+'</text><text x="90" y="99" text-anchor="middle" font-size="10" fill="var(--mut)">EXPLOTABILIDAD</text></svg>';
}
function mitChip(k,v){var cls,txt;
 if(k==='RELRO'){txt=String(v).toUpperCase();cls=v==='Full'?'ok':(v==='Partial'?'warn':'bad');}
 else if(k==='ASan'||k==='UBSan'){txt=v?'ON':'OFF';cls=v?'ok':'mut';}
 else if(typeof v==='boolean'){txt=v?'ON':'OFF';cls=v?'ok':'bad';}
 else{txt=String(v);cls='mut';}
 return '<div class="mit"><span class="k">'+k+'</span><span class="b '+cls+'">'+txt+'</span></div>';}
function renderDash(d){const out=document.getElementById('out');const s=d.findings.by_sev;const m=d.mitigations;
 let score=Math.min(100,(d.sinks.length*8)+(m.NX?0:20)+(m.Canary?0:15)+(m.PIE?0:10)+(m.RELRO==='Full'?0:5)+(d.findings.verified*10));
 const leg=['critical','high','medium','low','info'].map(k=>'<div><i style="background:'+SEVC[k]+'"></i>'+k+' <b style="margin-left:auto">'+(s[k]||0)+'</b></div>').join('');
 out.innerHTML=
 '<div class="grid kpis" style="margin-bottom:16px">'
 +kpi(d.findings.total,'hallazgos','var(--acc2)')
 +kpi(d.findings.verified,'verificados','var(--acc)')
 +kpi((s.critical+s.high),'severidad alta','var(--high)')
 +kpi(d.sinks.length,'sinks peligrosos','var(--med)')
 +'</div>'
 +'<div class="grid row3" style="margin-bottom:16px">'
 +'<div class="card"><h3>Distribucion por severidad</h3><div style="display:flex;gap:18px;align-items:center">'+donut(s,d.findings.total)+'<div class="legend" style="flex:1">'+leg+'</div></div></div>'
 +'<div class="card"><h3>Explotabilidad</h3><div style="display:flex;justify-content:center;padding-top:6px">'+gauge(score)+'</div></div>'
 +'<div class="card"><h3>Binario</h3><div class="chips" style="flex-direction:column;gap:8px"><div class="chip">arch: '+d.arch+' '+d.bits+'-bit</div><div class="chip">formato: '+d.format+'</div><div class="chip">funciones: '+d.functions+'</div></div></div>'
 +'</div>'
 +'<div class="grid row2" style="margin-bottom:16px">'
 +'<div class="card"><h3>Mitigaciones</h3><div class="mit-grid">'+Object.keys(m).map(k=>mitChip(k,m[k])).join('')+'</div></div>'
 +'<div class="card"><h3>Sinks peligrosos</h3><div class="chips">'+(d.sinks.length?d.sinks.map(x=>'<div class="chip">'+x+'</div>').join(''):'<span style="color:var(--mut)">ninguno</span>')+'</div>'
 +(d.sink_detail?'<pre class="sinkdetail">'+esc(d.sink_detail)+'</pre>':'')
 +'</div>'
 +'</div>'
 +'<div class="card" style="margin-bottom:16px"><div class="fhdr"><h3>Hallazgos ('+d.findings.total+')</h3>'
 +'<button class="run" onclick="exec(\'audit\')">Auditar con la IA (exploit verificado)</button></div>'
 +(d.items&&d.items.length?d.items.map(findRow).join(''):'<div style="color:var(--mut);padding:8px 0">Sin hallazgos deterministas. Lanza <b>Auditar con la IA</b> para el analisis completo y la explotacion.</div>')
 +'</div>';
}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
function findRow(it){
 var col=SEVC[it.severity]||'#8b97a6';
 var vb=it.verdict==='verified'?'<span class="vb ok">verificado</span>':(it.verdict==='grounded'?'<span class="vb gr">grounded</span>':'<span class="vb mut">'+esc(it.verdict||'')+'</span>');
 var body='';
 if(it.rationale)body+='<div class="frat">'+esc(it.rationale)+'</div>';
 if(it.recommendation)body+='<div class="frec"><b>Recomendacion:</b> '+esc(it.recommendation)+'</div>';
 return '<div class="find"><div class="frow"><span class="sdot" style="background:'+col+'"></span>'
  +'<span class="ftit">'+esc(it.title)+'</span>'+vb
  +(it.location?'<span class="floc">'+esc(it.location)+'</span>':'')+'</div>'+body+'</div>';
}
function kpi(v,l,c){return '<div class="card kpi"><div class="v" style="color:'+c+'">'+v+'</div><div class="l">'+l+'</div><div class="bar" style="background:'+c+'"></div></div>';}
function b64enc(buf){var bytes=new Uint8Array(buf);var bin='';var chunk=0x8000;for(var i=0;i<bytes.length;i+=chunk){bin+=String.fromCharCode.apply(null,bytes.subarray(i,i+chunk));}return btoa(bin);}
async function upload(inp){var f=inp.files[0];if(!f)return;var out=document.getElementById('out');
 var mb=(f.size/1048576).toFixed(1);
 out.innerHTML='<div class="empty"><div class="spin">subiendo '+f.name+' ('+mb+' MB)...</div></div>';
 try{
  // streaming del fichero CRUDO (sin base64): aguanta binarios grandes reales (firmware, apps).
  var r=await fetch('/api/upload_raw',{method:'POST',headers:{'Content-Type':'application/octet-stream','X-Filename':f.name},body:f});
  var j=await r.json();
  if(j.ok){document.getElementById('target').value=j.path;dash();}
  else{out.innerHTML='<div class="console"><pre>'+(j.text||'error')+'</pre></div>';}
 }catch(e){out.innerHTML='<div class="console"><pre>error subiendo: '+e+'\\nPara binarios muy grandes, escribe la RUTA ABSOLUTA del binario en la caja de arriba (sin limite).</pre></div>';}}
async function loadHistory(){var out=document.getElementById('out');out.innerHTML='<div class="empty"><div class="spin">cargando historial...</div></div>';
 var r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command:'history',binary:'',options:{}})});var j=await r.json();
 var H=j.history||[];out.innerHTML='';
 var card=document.createElement('div');card.className='card';
 var head=document.createElement('div');head.className='hhead';
 head.innerHTML='<h3 style="margin:0">Historial de binarios analizados</h3>';
 var tools=document.createElement('div');tools.className='htools';
 var selall=document.createElement('label');selall.className='hselall';
 var selallInput=document.createElement('input');selallInput.type='checkbox';
 selall.appendChild(selallInput);selall.appendChild(document.createTextNode(' seleccionar todo'));
 var delSel=document.createElement('button');delSel.className='hdelsel';
 var countSpan=document.createElement('span');countSpan.textContent='0';
 delSel.appendChild(document.createTextNode('Borrar seleccionados ('));
 delSel.appendChild(countSpan);delSel.appendChild(document.createTextNode(')'));delSel.disabled=true;
 tools.appendChild(selall);tools.appendChild(delSel);head.appendChild(tools);card.appendChild(head);
 if(!H.length){var e=document.createElement('div');e.className='empty';e.style.height='auto';e.textContent='Sin binarios analizados todavia.';card.appendChild(e);}
 function refreshSel(){var boxes=card.querySelectorAll('.hpick');var n=card.querySelectorAll('.hpick:checked').length;
  countSpan.textContent=n;delSel.disabled=n===0;
  selallInput.checked=boxes.length>0&&n===boxes.length;selallInput.indeterminate=n>0&&n<boxes.length;}
 H.forEach(function(b){var row=document.createElement('div');row.className='hrow';
  var pick=document.createElement('input');pick.type='checkbox';pick.className='hpick';pick.value=b.bin_id;
  pick.setAttribute('data-name',b.name);
  pick.addEventListener('change',refreshSel);pick.addEventListener('click',function(ev){ev.stopPropagation();});
  row.appendChild(pick);
  var info=document.createElement('div');info.className='hinfo';
  info.innerHTML='<div class="hn">'+b.name+(b.exists?'':' <span class="del">(no disponible)</span>')+'</div><div class="hp">'+b.path+'</div><div class="hm">'+b.findings+' hallazgos, '+b.knowledge+' notas IA</div>';
  if(b.exists){info.style.cursor='pointer';info.addEventListener('click',function(){document.getElementById('target').value=b.path;stream('dashboard_stored');});}
  row.appendChild(info);
  var del=document.createElement('button');del.className='hdel';del.title='Borrar del historial';del.textContent='Borrar';
  del.addEventListener('click',function(ev){ev.stopPropagation();delHistory([b.bin_id],b.name);});
  row.appendChild(del);
  card.appendChild(row);});
 selallInput.addEventListener('change',function(){
  var on=selallInput.checked;card.querySelectorAll('.hpick').forEach(function(x){x.checked=on;});refreshSel();});
 delSel.addEventListener('click',function(){
  var picks=[...card.querySelectorAll('.hpick:checked')];
  delHistory(picks.map(function(x){return x.value;}),
             picks.length===1?picks[0].getAttribute('data-name'):(picks.length+' binarios'));});
 out.appendChild(card);}
async function delHistory(binIds,name){
 if(!binIds||!binIds.length)return;
 var msg=binIds.length>1?('Borrar '+binIds.length+' binarios del historial y todos sus hallazgos/notas?'):
   ('Borrar del historial "'+name+'" y todos sus hallazgos/notas?');
 if(!confirm(msg+' Esta accion no se puede deshacer.'))return;
 try{
  var r=await fetch('/api/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command:'history_delete',binary:'',options:{bin_ids:binIds}})});
  var j=await r.json();
  if(j.ok){loadHistory();}
  else{alert('No se pudo borrar: '+(j.error||'error'));}
 }catch(e){alert('error borrando: '+e);}}
function toggleTheme(){const r=document.documentElement;r.setAttribute('data-theme',r.getAttribute('data-theme')==='light'?'dark':'light');}
async function loadStatus(){try{const j=await api('doctor','');const f=document.getElementById('footer');const lines=(j.text||'').split('\n');
 const pills=lines.filter(l=>l.includes('[ok]')||l.includes('[--]')).map(l=>{const on=l.includes('[ok]');const name=l.replace(/\[..\]/,'').split(':')[0].trim();return '<span class="pill '+(on?'on':'off')+'">'+name+'</span>';});
 const llm=(lines.find(l=>l.startsWith('LLM'))||'').replace('LLM backend:','LLM:').trim();
 f.innerHTML='<span class="pill">'+llm+'</span>'+pills.join('');}catch(e){}}
(function(){const dark=!window.matchMedia||window.matchMedia('(prefers-color-scheme: dark)').matches;document.documentElement.setAttribute('data-theme',dark?'dark':'light');
 document.getElementById('out').innerHTML='<div class="empty"><div class="big">&#10095;_</div><div>Pon la ruta de un binario arriba y pulsa <b>Analizar</b></div></div>';
 loadStatus();document.getElementById('target').addEventListener('keydown',e=>{if(e.key==='Enter')dash();});
 document.getElementById('attach').onclick=function(){document.getElementById('file').click();};
 document.getElementById('file').onchange=function(){upload(this);};
 document.getElementById('hist').onclick=loadHistory;
 document.getElementById('collapse').onclick=function(){var sd=document.getElementById('side');sd.classList.toggle('collapsed');this.innerHTML=sd.classList.contains('collapsed')?'&raquo;':'&laquo;';};})();
</script>
</body></html>
"""
