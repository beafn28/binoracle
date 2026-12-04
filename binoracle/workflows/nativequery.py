"""First-class native static queries: functions, call graph, xrefs, address naming, call paths.

These are the function-level static tools REA exposes on its own engine (`analyze_function`,
`get_call_graph`, `find_xrefs_to_name`, `address_name`, `build_call_path`/`trace_call_path`). In
binoracle they are grounded on the shared radare2 session oracle: radare2 DISASSEMBLES the binary,
it never executes it, and the session caches one `aaa` per file. Everything degrades honestly when
radare2 / r2pipe is not installed (caller-supplied, like the Ghidra connector). Bounded output;
the binary's own symbol/function names are data, not trusted input."""
from __future__ import annotations

import json

from ..oracles import r2session
from ..oracles import deception_detector as decep


def _j(binary: str, cmd: str, timeout: float = 90.0):
    """Run an r2 JSON command through the shared session and parse it. None if no r2 or parse fails."""
    out = r2session.cmd_timeout(binary, cmd, timeout=timeout)
    if out is None:
        return None
    out = out.strip()
    if not out:
        return None
    try:
        return json.loads(out)
    except Exception:
        return None


def _no_r2() -> dict:
    return {"ok": False, "available": False, "tool": "native_query",
            "note": "radare2/r2pipe no disponible (instala radare2 y `pip install r2pipe`); "
                    "r2 desensambla, no ejecuta el binario"}


def _norm_fn(d):
    """radare2 6.1.0 (y versiones recientes) renombraron el campo de direccion de entrada de una
    funcion de 'offset' a 'addr' en `aflj`/`afij` -- confirmado en vivo contra binarios reales
    compilados (ELF y Mach-O) para este modulo, no supuesto. Todo el resto de este archivo sigue
    leyendo 'offset' (y asi lo esperan tambien los tests sinteticos de deception_detector), asi
    que normalizamos aqui, en el unico punto donde se parsean estos dicts, en vez de tocar cada
    consumidor. Mutacion in-place deliberada (barata, y el dict ya es nuestro, recien parseado de
    JSON)."""
    if isinstance(d, dict) and "offset" not in d and "addr" in d:
        d["offset"] = d["addr"]
    return d


def _functions(binary: str):
    """All analyzed functions: list of {offset,name,size,nbbs,callrefs}. None if r2 absent.

    Usa `afllj` (modo verbose) y NO `aflj`: en radare2 6.1.0 `aflj` deja de incluir `callrefs`
    por completo (confirmado en vivo; la ayuda de r2 describe `afllj` como "alias to aflj" pero
    en la practica es el unico de los dos que trae `callrefs`/`datarefs` por funcion, que es lo
    que `get_call_graph`/`call_path` y las señales de deception necesitan para las aristas del
    grafo de llamadas)."""
    fns = _j(binary, "afllj") or _j(binary, "aflj")
    if not isinstance(fns, list):
        return None
    return [_norm_fn(f) for f in fns if isinstance(f, dict)]


def _resolve(binary: str, name_or_addr: str):
    """Resolve a function name or address to its entry offset (int). None if unresolved."""
    s = str(name_or_addr).strip()
    if s.startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            pass
    elif s.isdigit():
        return int(s)
    info = _j(binary, f"afij @ {s}")
    if isinstance(info, list) and info and isinstance(info[0], dict):
        _norm_fn(info[0])
        if "offset" in info[0]:
            return info[0]["offset"]
    for f in _functions(binary) or []:
        if f.get("name") == s or f.get("name", "").endswith("." + s):
            return f.get("offset")
    return None


def analyze_function(binary: str, func: str) -> dict:
    """analyze_function: info + disassembly of one function (r2 afij + pdfj). Static."""
    if r2session.get(binary) is None:
        return _no_r2()
    addr = _resolve(binary, func)
    if addr is None:
        return {"ok": False, "available": True, "tool": "native_query",
                "note": f"funcion no encontrada: {func}"}
    info = _j(binary, f"afij @ {addr}") or []
    meta = _norm_fn(info[0]) if isinstance(info, list) and info and isinstance(info[0], dict) else {}
    dis = _j(binary, f"pdfj @ {addr}") or {}
    ops = []
    for op in (dis.get("ops") or [])[:400]:
        if op.get("disasm") is not None:
            # radare2 6.1.0's pdfj ops use 'addr', not 'offset', for an instruction's own address
            # (same rename as aflj/afij -- confirmed in vivo); fall back to it so this per-op
            # address is still populated instead of silently coming out as None.
            ops.append({"addr": op.get("offset", op.get("addr")), "disasm": op.get("disasm"),
                        "bytes": op.get("bytes"), "type": op.get("type")})
    # `afij` ya NO trae `callrefs` en radare2 6.1.0 (confirmado en vivo: el campo desaparecio
    # por completo de la info de una sola funcion, a diferencia de `afllj` que si lo mantiene
    # para el listado global -- ver `_functions()`). Se obtienen por separado con `afxj` (xrefs
    # DESDE esta funcion), que si sigue disponible y con la misma forma {type, from, to}.
    xrefs_from = _j(binary, f"afxj @ {addr}") or []
    callrefs = [c for c in xrefs_from if isinstance(c, dict) and c.get("type") in ("call", "CALL")]
    # Señal anti-analisis (BLA counter-REA, ver oracles/deception_detector.py): sobre el MISMO
    # desensamblado que acabamos de pedir, sin ningun I/O adicional -- barata y siempre presente
    # cuando aplica, para que el analista la vea junto a la evidencia normal de esta funcion.
    tarpit_signal = decep.detect_opaque_predicate_signal(
        meta.get("name", func), meta.get("offset", addr), meta.get("nbbs"), meta.get("cc"),
        meta.get("size"), ops)
    deception_signals = [tarpit_signal.to_dict()] if tarpit_signal else []
    return {"ok": True, "available": True, "tool": "native_query", "func": meta.get("name", func),
            "addr": meta.get("offset", addr), "size": meta.get("size"), "nbbs": meta.get("nbbs"),
            "calls": [c.get("to", c.get("addr")) for c in callrefs][:60], "disasm": ops,
            "deception_signals": deception_signals,
            "limitations": ["desensamblado estatico de radare2; no se ejecuta el binario"]}


def get_call_graph(binary: str, limit: int = 400) -> dict:
    """get_call_graph: nodes (functions) + edges (static call references) from r2's analysis."""
    if r2session.get(binary) is None:
        return _no_r2()
    fns = _functions(binary)
    if fns is None:
        return {"ok": False, "available": True, "tool": "native_query", "note": "sin funciones (¿aaa fallo?)"}
    byaddr = {f.get("offset"): f.get("name") for f in fns}
    nodes = [{"addr": f.get("offset"), "name": f.get("name"), "size": f.get("size")}
             for f in fns[:limit]]
    edges = []
    for f in fns[:limit]:
        src = f.get("offset")
        for c in (f.get("callrefs") or []):
            if c.get("type") in ("call", "CALL") and c.get("addr") in byaddr:
                edges.append({"from": src, "to": c.get("addr")})
            if len(edges) >= limit * 8:
                break
    edges = edges[:limit * 8]

    # Señales anti-analisis globales (BLA counter-REA, ver oracles/deception_detector.py). Se
    # calculan aqui (y no en analyze_function) porque las 3 necesitan el grafo COMPLETO, no una
    # funcion aislada: honeypot/shadow-logic necesita la adyacencia real; architecture mirage
    # necesita strings+imports del binario entero; chaff necesita el conjunto alcanzable desde el
    # entry point. El coste extra es acotado: una llamada a izzj/iij (ya baratas, usadas en otras
    # consultas de este mismo modulo) mas, como mucho, 15 xrefs puntuales (select_sensitive_strings
    # ya limita cuantas strings se resuelven) -- mismo orden de magnitud que trace_feature().
    deception_signals = []
    try:
        strings = _j(binary, "izzj") or []
        string_values = [s.get("string") or "" for s in strings if isinstance(s, dict)]
        imports = _j(binary, "iij") or []
        import_names = [i.get("name") or "" for i in imports if isinstance(i, dict)]

        sensitive_funcs = []
        for cand in decep.select_sensitive_strings(strings):
            xrefs = _j(binary, f"axtj @ {cand['vaddr']}") or []
            for x in xrefs if isinstance(xrefs, list) else []:
                if not isinstance(x, dict):
                    continue
                fcn_addr = x.get("fcn_addr")
                if fcn_addr is None and x.get("fcn_name"):
                    fcn_addr = next((o for o, n in byaddr.items() if n == x.get("fcn_name")), None)
                if fcn_addr is not None:
                    sensitive_funcs.append({"addr": fcn_addr, "keyword": cand["keyword"],
                                            "snippet": cand["text"]})

        # Bug real encontrado en vivo (binario x86-64 real, no mock): `next(... in ("main",
        # "entry0", "sym.main") ...)` NO prioriza "main" sobre "entry0" como el orden de la
        # tupla sugiere -- `next()` recorre `fns` en el orden en que r2 lo devuelve (orden de
        # direccion), asi que si `entry0` aparece antes que `main` en ese listado (normal: su
        # direccion es menor) se queda con `entry0`. Y `entry0`/`_start` NUNCA llama a `main`
        # por una arista ESTATICA directa (pasa por `__libc_start_main`, dinamico, fuera del
        # grafo): el BFS de `detect_chaff_clusters` entonces no alcanza NADA, ni siquiera las
        # funciones que SI llama `main` de verdad, y chaff genuinamente alcanzable se reportaba
        # como "unreachable". Prioriza `main`/`sym.main` explicitamente; `entry0` queda como
        # ultimo recurso solo si no hay ningun `main` en el binario (p.ej. una libreria).
        by_name = {f.get("name"): f.get("offset") for f in fns}
        entry_addr = by_name.get("main") or by_name.get("sym.main") or by_name.get("entry0")

        deception_signals += [s.to_dict() for s in
                              decep.detect_tarpit_candidates_from_metadata(fns)]
        deception_signals += [s.to_dict() for s in
                              decep.detect_semantic_honeypot_signals(fns, edges, sensitive_funcs)]
        deception_signals += [s.to_dict() for s in
                              decep.detect_architecture_mirage_signals(string_values, import_names)]
        deception_signals += [s.to_dict() for s in
                              decep.detect_chaff_clusters(fns, edges, entry_addr=entry_addr)]
    except Exception:
        # Degradacion honesta: si algo falla calculando las señales (p.ej. un r2 raro que no
        # soporta algun comando JSON), el grafo de llamadas normal se devuelve igual -- estas
        # señales son evidencia ADICIONAL, nunca deben poder romper la consulta principal.
        pass

    return {"ok": True, "available": True, "tool": "native_query",
            "function_count": len(fns), "nodes": nodes, "edges": edges,
            "deception_signals": deception_signals[:40],
            "limitations": ["grafo de llamadas estatico (radare2); llamadas indirectas pueden faltar"]}


def find_xrefs_to_name(binary: str, name: str) -> dict:
    """find_xrefs_to_name: all call/data xrefs that reach a symbol or function (r2 axtj)."""
    if r2session.get(binary) is None:
        return _no_r2()
    addr = _resolve(binary, name)
    target = addr if addr is not None else name
    refs = _j(binary, f"axtj @ {target}") or []
    out = []
    for r in refs if isinstance(refs, list) else []:
        out.append({"from": r.get("from"), "type": r.get("type"),
                    "fcn_name": r.get("fcn_name"), "opcode": r.get("opcode")})
    return {"ok": True, "available": True, "tool": "native_query", "name": name,
            "addr": addr, "xrefs": out[:200], "xref_count": len(out),
            "limitations": ["xrefs estaticas de radare2; referencias calculadas en runtime no se ven"]}


def address_name(binary: str, addr: str) -> dict:
    """address_name: resolve an address to its enclosing function + nearest flag/symbol (r2)."""
    if r2session.get(binary) is None:
        return _no_r2()
    a = _resolve(binary, addr if str(addr).startswith("0x") else str(addr))
    if a is None:
        try:
            a = int(str(addr), 0)
        except ValueError:
            return {"ok": False, "available": True, "tool": "native_query", "note": f"direccion invalida: {addr}"}
    info = _j(binary, f"afij @ {a}") or []
    meta = _norm_fn(info[0]) if isinstance(info, list) and info and isinstance(info[0], dict) else {}
    flag = (r2session.cmd_timeout(binary, f"fd @ {a}") or "").strip()
    return {"ok": True, "available": True, "tool": "native_query", "addr": a,
            "function": meta.get("name"), "function_addr": meta.get("offset"),
            "offset_in_func": (a - meta["offset"]) if meta.get("offset") is not None else None,
            "nearest_flag": flag or None,
            "limitations": ["resolucion estatica de radare2"]}


def call_path(binary: str, src: str, dst: str, max_depth: int = 12) -> dict:
    """build_call_path / trace_call_path: a static call path from src to dst over the call graph (BFS)."""
    if r2session.get(binary) is None:
        return _no_r2()
    fns = _functions(binary)
    if fns is None:
        return {"ok": False, "available": True, "tool": "native_query", "note": "sin funciones"}
    name = {f.get("offset"): f.get("name") for f in fns}
    adj = {}
    for f in fns:
        adj[f.get("offset")] = [c.get("addr") for c in (f.get("callrefs") or [])
                                if c.get("type") in ("call", "CALL") and c.get("addr") in name]
    s = _resolve(binary, src)
    d = _resolve(binary, dst)
    if s is None or d is None:
        return {"ok": False, "available": True, "tool": "native_query",
                "note": f"no se resolvio {'src ' + src if s is None else ''} {'dst ' + dst if d is None else ''}".strip()}
    # BFS
    from collections import deque
    prev = {s: None}
    q = deque([(s, 0)])
    found = s == d
    while q and not found:
        cur, depth = q.popleft()
        if depth >= max_depth:
            continue
        for nxt in adj.get(cur, []):
            if nxt not in prev:
                prev[nxt] = cur
                if nxt == d:
                    found = True
                    break
                q.append((nxt, depth + 1))
    if d not in prev:
        return {"ok": True, "available": True, "tool": "native_query", "reachable": False,
                "note": f"sin ruta estatica de {src} a {dst} en profundidad {max_depth}",
                "limitations": ["solo llamadas directas; indirectas/virtuales no se siguen"]}
    path = []
    cur = d
    while cur is not None:
        path.append({"addr": cur, "name": name.get(cur)})
        cur = prev[cur]
    path.reverse()
    return {"ok": True, "available": True, "tool": "native_query", "reachable": True,
            "path": path, "length": len(path),
            "limitations": ["ruta por llamadas directas estaticas; indirectas/virtuales no se siguen"]}


def inspect_native_api(binary: str) -> dict:
    """inspect_native_api: the binary's API surface -- imported functions (+ their library), exported
    symbols, and linked libraries (DT_NEEDED) -- via radare2 (ii/iE/il). Static; degrades if no r2."""
    if r2session.get(binary) is None:
        return _no_r2()
    imps = _j(binary, "iij") or []
    exps = _j(binary, "iEj") or []
    libs = _j(binary, "ilj") or []
    imports = [{"name": i.get("name"), "library": i.get("libname"), "type": i.get("type"),
                "plt": i.get("plt")} for i in imps if isinstance(i, dict)]
    exports = [{"name": e.get("name"), "type": e.get("type"), "vaddr": e.get("vaddr")}
               for e in exps if isinstance(e, dict)]
    return {"ok": True, "available": True, "tool": "native_query",
            "libraries": [str(x) for x in libs][:60],
            "import_count": len(imports), "export_count": len(exports),
            "imports": imports[:300], "exports": exports[:300],
            "limitations": ["superficie de API estatica (radare2); importaciones resueltas en runtime "
                            "(dlopen/dlsym) no se ven"]}


def binary_overview(binary: str) -> dict:
    """binary_overview / inspect_analysis_view: a one-shot static analysis view -- arch/bits/type/OS,
    entrypoint, counts of functions/imports/exports/sections, and the top sections, via radare2."""
    if r2session.get(binary) is None:
        return _no_r2()
    info = _j(binary, "ij") or {}
    bcatch = info.get("bin", {}) if isinstance(info, dict) else {}
    fns = _functions(binary) or []
    imps = _j(binary, "iij") or []
    exps = _j(binary, "iEj") or []
    secs = _j(binary, "iSj") or []
    sections = [{"name": s.get("name"), "size": s.get("size"), "perm": s.get("perm")}
                for s in secs if isinstance(s, dict)][:40]
    return {"ok": True, "available": True, "tool": "native_query",
            "arch": bcatch.get("arch"), "bits": bcatch.get("bits"), "type": bcatch.get("bintype"),
            "os": bcatch.get("os"), "class": bcatch.get("class"), "endian": bcatch.get("endian"),
            "pic": bcatch.get("pic"), "canary": bcatch.get("canary"), "nx": bcatch.get("nx"),
            "entrypoint": (info.get("core", {}) or {}).get("baddr") if isinstance(info, dict) else None,
            "function_count": len(fns), "import_count": len(imps), "export_count": len(exps),
            "section_count": len(secs), "sections": sections,
            "limitations": ["vista de analisis estatica de radare2; no se ejecuta el binario"]}


def trace_feature(binary: str, feature: str, limit: int = 80) -> dict:
    """trace_feature: tie the static surfaces together for a keyword -- functions whose name matches,
    strings that contain it (with the functions that reference them), and imports that match. A
    cross-cutting "where does this feature live" map over radare2's analysis. Static."""
    if r2session.get(binary) is None:
        return _no_r2()
    kw = (feature or "").lower()
    if not kw:
        return {"ok": False, "available": True, "tool": "native_query", "note": "feature vacio"}
    funcs = [{"name": f.get("name"), "addr": f.get("offset")}
             for f in (_functions(binary) or []) if kw in (f.get("name") or "").lower()][:limit]
    imps = [i.get("name") for i in (_j(binary, "iij") or [])
            if isinstance(i, dict) and kw in (i.get("name") or "").lower()][:limit]
    strings = []
    for s in (_j(binary, "izzj") or _j(binary, "izj") or []):
        if not isinstance(s, dict):
            continue
        val = s.get("string") or ""
        if kw in val.lower():
            vaddr = s.get("vaddr") or s.get("offset")
            referers = []
            if vaddr:
                for x in (_j(binary, f"axtj @ {vaddr}") or []):
                    if isinstance(x, dict) and x.get("fcn_name"):
                        referers.append(x["fcn_name"])
            strings.append({"addr": vaddr, "text": val[:120], "referenced_by": sorted(set(referers))[:10]})
            if len(strings) >= limit:
                break
    return {"ok": True, "available": True, "tool": "native_query", "feature": feature,
            "functions": funcs, "strings": strings, "imports": imps,
            "hit_count": len(funcs) + len(strings) + len(imps),
            "limitations": ["traza estatica (radare2): nombres de funcion, strings + sus referencias, "
                            "e imports que casan el termino; no sigue flujo de datos en runtime"]}


def render_native_query(kind: str, r: dict) -> str:
    out = [f"## Consulta nativa estatica: {kind}\n"]
    if not r.get("ok"):
        return "\n".join(out + [f"- No disponible: {r.get('note','')}"])
    if kind == "analyze_function":
        out.append(f"- `{r['func']}` @ {hex(r['addr']) if isinstance(r.get('addr'), int) else r.get('addr')} "
                   f"| size={r.get('size')} bbs={r.get('nbbs')} calls={len(r.get('calls') or [])}")
        for op in (r.get("disasm") or [])[:60]:
            a = op.get("addr")
            out.append(f"  {hex(a) if isinstance(a, int) else a}: {op.get('disasm')}")
    elif kind == "get_call_graph":
        out.append(f"- funciones: {r['function_count']} | nodos: {len(r['nodes'])} | aristas: {len(r['edges'])}")
        for e in r["edges"][:40]:
            out.append(f"  {hex(e['from'])} -> {hex(e['to'])}")
    elif kind == "find_xrefs_to_name":
        out.append(f"- `{r['name']}`"
                   + (f" @ {hex(r['addr'])}" if isinstance(r.get("addr"), int) else "")
                   + f": {r['xref_count']} xref(s)")
        for x in (r.get("xrefs") or [])[:40]:
            frm = x.get("from")
            out.append(f"  {hex(frm) if isinstance(frm, int) else frm} [{x.get('type')}] {x.get('fcn_name')}: {x.get('opcode')}")
    elif kind == "address_name":
        a = r.get("addr")
        out.append(f"- {hex(a) if isinstance(a, int) else a} -> funcion `{r.get('function')}`"
                   f" (+{r.get('offset_in_func')}) | flag: {r.get('nearest_flag')}")
    elif kind == "call_path":
        if not r.get("reachable"):
            out.append(f"- {r.get('note','sin ruta')}")
        else:
            out.append(f"- ruta ({r['length']}): "
                       + " -> ".join((p.get("name") or hex(p["addr"])) for p in r["path"]))
    elif kind == "native_api":
        out.append(f"- librerias: {', '.join(r.get('libraries') or []) or '-'}")
        out.append(f"- imports: {r.get('import_count')} | exports: {r.get('export_count')}")
        for i in (r.get("imports") or [])[:30]:
            out.append(f"  - import {i.get('name')} ({i.get('library') or '?'})")
        for e in (r.get("exports") or [])[:15]:
            out.append(f"  - export {e.get('name')}")
    elif kind == "feature":
        out.append(f"- `{r['feature']}`: {r['hit_count']} coincidencia(s) "
                   f"(funciones {len(r['functions'])}, strings {len(r['strings'])}, imports {len(r['imports'])})")
        for f in r["functions"][:15]:
            out.append(f"  - fn {f['name']} @ {hex(f['addr']) if isinstance(f.get('addr'), int) else f.get('addr')}")
        for s in r["strings"][:15]:
            ref = (" <- " + ", ".join(s["referenced_by"])) if s.get("referenced_by") else ""
            out.append(f"  - str \"{s['text']}\"{ref}")
        for i in r["imports"][:15]:
            out.append(f"  - import {i}")
    elif kind == "overview":
        out.append(f"- {r.get('arch')}/{r.get('bits')}-bit {r.get('type')} ({r.get('os')}, "
                   f"{r.get('class')}, {r.get('endian')})")
        out.append(f"- PIC={r.get('pic')} NX={r.get('nx')} canary={r.get('canary')} | "
                   f"funciones={r.get('function_count')} imports={r.get('import_count')} "
                   f"exports={r.get('export_count')} secciones={r.get('section_count')}")
        for s in (r.get("sections") or [])[:14]:
            out.append(f"  - {s.get('name')} ({s.get('size')} B, {s.get('perm')})")
    signals = r.get("deception_signals") or []
    if signals:
        out.append("\n## señales anti-analisis (BLA counter-REA; evidencia ADICIONAL, no un veredicto)")
        for ds in signals[:20]:
            out.append(f"- [{ds['kind']} | confianza: {ds['confidence']}] {ds['target']}")
            for ev in ds.get("evidence", []):
                out.append(f"    - {ev}")
            out.append(f"    -> {ds.get('recommendation')}")
    for lim in r.get("limitations", []):
        out.append(f"\n_limite: {lim}_")
    return "\n".join(out)
