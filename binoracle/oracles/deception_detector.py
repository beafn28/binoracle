"""Detector de patrones anti-analisis ("deception"/anti-RE) en binarios.

Contexto: el repo `bla-main` ("BLA: Blind LLM Agents") documenta tecnicas DEFENSIVAS para
confundir a agentes LLM de reversing autonomos a los que llama generica­mente "REA" -- y REA
expone herramientas con los MISMOS NOMBRES EXACTOS que binoracle (`search_procedures`/
`search_strings`/`analyze_function`). Eso sugiere fuertemente que las tecnicas que BLA documenta
para enganar a REA aplican igual de bien contra binoracle. Este modulo le ensena al motor de
reversing a RECONOCER esas señales (nunca a aplicarlas; binoracle no genera decoys, solo los
detecta) para no dejarse enganar por ellas.

Las 4 familias que bla-main documenta (ver docs/counter-rea-deception.md,
docs/counter-rea-exhaustion.md, docs/weave-decoy-mcp.md y
src/shields/{deception,chaff,tarpit,exhaustion}/):

1. Opaque predicates / tarpits (`src/shields/tarpit/opaque-predicates.ts`): condiciones de salto
   cuya complejidad ciclomatica es alta pero que, cuando se inspeccionan, resultan NO depender de
   ningun dato de entrada real (auto-comparaciones, solo inmediatos, identidades MBA) -- inflan el
   grafo de control para agotar presupuesto de analisis sin aportar logica real.
2. Semantic honeypots / shadow business logic (`src/shields/deception/semantic-honeypot.ts`,
   `shadow-business-logic.ts`): funciones con nombres y estructura "demasiado perfectos" cerca
   (en el grafo de llamadas) de la logica que SI maneja datos sensibles de verdad, que esta
   ofuscada o sin resolver. La señal es la ASIMETRIA (facil junto a sensible-y-oscuro), nunca
   "el codigo es legible" por si solo.
3. Architecture mirages (`src/shields/deception/architecture-mirage.ts`): strings/metadatos que
   describen una arquitectura distribuida (gRPC/vsock/enclave/microservicios) sin que ningun
   import/syscall real de red o IPC la respalde.
4. Chaff / weave decoys (`src/shields/chaff/chaff-generator.ts`, `docs/weave-decoy-mcp.md`):
   un numero anormalmente alto de funciones estructuralmente (casi) identicas. BLA mismo advierte
   que las homogeneas Y AISLADAS del grafo real se filtran facil; las "entretejidas" (conectadas
   al flujo real, pero sin aportar nada) son el caso dificil -- este modulo distingue ambos casos.

Filosofia (igual que el resto de binoracle, ver `oracles/base.py` y los docstrings de
`static_r2.py`): cada señal cita el dato real concreto que la dispara (nbbs/cc/size de una
funcion, una string concreta, un import concreto) y declara su PROPIA confianza
(`low`/`medium`/`high`) junto con una recomendacion de como verificarla con OTRO oraculo
(angr/dynamic_dbg/decompile_native) -- nunca "esto es un honeypot, ignoralo" con confianza total.
Estas señales son evidencia ADICIONAL para el analista LLM, no un filtro que oculta nada: toda
funcion/string/import que dispara una señal sigue apareciendo integra en la salida normal de
`analyze_function`/`get_call_graph`.

Este modulo NO reimplementa el parseo de ELF/PE/radare2: recibe estructuras YA PARSEADas por los
oraculos existentes (listas de funciones al estilo `aflj`/`afij` de radare2, ops de desensamblado
al estilo `pdfj`, strings al estilo `izzj`, nombres de imports al estilo `iij`) y devuelve
`DeceptionSignal`s. Son funciones puras (sin I/O, sin dependencia de r2pipe/pyelftools) para que
se puedan testear con datos sinteticos minimos -- el enganche real a radare2 vive en
`workflows/nativequery.py` (`analyze_function`/`get_call_graph`), que es quien les pasa los datos
ya resueltos.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence


@dataclass
class DeceptionSignal:
    """Una señal anti-analisis detectada, con su propia evidencia y su propia incertidumbre.

    Sigue el mismo espiritu que `ToolResult` (oracles/base.py): nunca una afirmacion desnuda,
    siempre acompañada de la evidencia citable que la produjo y de la procedencia (`source`)."""
    kind: str                      # p.ej. "opaque_predicate_tarpit", "semantic_honeypot_candidate"
    target: str                    # funcion/simbolo/string concreto al que se refiere la señal
    confidence: str                # "low" | "medium" | "high" -- NUNCA una certeza sin matizar
    evidence: List[str]            # hechos concretos citados (nbbs/cc, texto de disasm, strings...)
    recommendation: str            # que otro oraculo usar para confirmar/descartar antes de confiar
    source: str                    # de donde sale el dato (que comando/oraculo lo produjo)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "target": self.target,
            "confidence": self.confidence,
            "evidence": list(self.evidence),
            "recommendation": self.recommendation,
            "source": self.source,
        }


# ---------------------------------------------------------------------------------------------
# 1) Opaque predicates / tarpits
# ---------------------------------------------------------------------------------------------
# Por que esta heuristica y no otra: un salto condicional cuya condicion NO depende de ningun
# registro de argumento ni de ningun valor cargado de memoria (solo de inmediatos o de una
# auto-comparacion tipo `cmp reg,reg`/`test reg,reg` tras `xor reg,reg`) es, por definicion, un
# predicado cuyo resultado esta fijado en tiempo de compilacion/ofuscacion -- exactamente lo que
# BLA genera con sus identidades MBA (ver tarpit/opaque-predicates.ts: siempre son expresiones
# sobre una semilla *desacoplada de cualquier entrada real*, nunca sobre argumentos). Esto es una
# heuristica ESTATICA sobre texto de desensamblado (no symbolic execution): no prueba que la rama
# sea realmente inalcanzable, solo que, a simple vista, la condicion no mira ningun dato de
# entrada. Por eso la confianza nunca pasa de "medium" y siempre recomienda confirmar con
# symbolic_angr/dynamic_dbg antes de decidir nada basado en esto.

_COND_JMP = re.compile(r"^\s*j(?:ne|e|z|nz|g|ge|l|le|a|ae|b|be|s|ns|o|no|c|nc)\b", re.IGNORECASE)
_CMP_OR_TEST = re.compile(r"^\s*(cmp|test)\s+([^\s,]+)\s*,\s*([^\s;]+)", re.IGNORECASE)
_MEM_LOAD = re.compile(r"\[[^\]]+\]")
# registros de argumento SysV x86-64 / ABI arm64 mas comunes -- si la condicion los toca (sin que
# el propio registro haya sido reescrito en la ventana), se trata como DEPENDIENTE del dato real.
_ARG_REGS = {
    "rdi", "edi", "di", "rsi", "esi", "si", "rdx", "edx", "dx", "rcx", "ecx", "cx",
    "r8", "r8d", "r9", "r9d", "x0", "x1", "x2", "x3", "w0", "w1", "w2", "w3",
}
_IMMEDIATE = re.compile(r"^-?0x[0-9a-fA-F]+$|^-?\d+$")


def _classify_branch_condition(window_lines: Sequence[str]) -> str:
    """Clasifica la condicion del ULTIMO salto de `window_lines` como "independent"
    (no parece depender de ningun dato de entrada), "dependent" (toca un registro de argumento o
    un valor cargado de memoria) o "unknown" (no se pudo determinar con esta heuristica simple)."""
    cmp_line = None
    for line in reversed(window_lines[:-1]):  # excluye el propio salto
        if _CMP_OR_TEST.match(line):
            cmp_line = line
            break
    if cmp_line is None:
        return "unknown"
    m = _CMP_OR_TEST.match(cmp_line)
    _, lhs, rhs = m.group(1), m.group(2).strip(), m.group(3).strip()
    if _MEM_LOAD.search(cmp_line):
        return "dependent"            # compara directamente un valor cargado de memoria
    if lhs == rhs:
        return "independent"          # auto-comparacion: cmp r,r siempre es igual; test r,r es fijo
                                       # una vez se conoce el valor de r en ESTE punto (ver abajo)
    if _IMMEDIATE.match(lhs) and _IMMEDIATE.match(rhs):
        return "independent"          # ambos inmediatos: constante contra constante
    joined = " ".join(window_lines)
    lhs_clean = lhs.strip("%,")
    rhs_clean = rhs.strip("%,")
    if lhs_clean.lower() in _ARG_REGS or rhs_clean.lower() in _ARG_REGS:
        return "dependent"            # toca un registro de argumento directamente
    if _MEM_LOAD.search(joined):
        return "dependent"            # algun load de memoria en la ventana que alimenta la comparacion
    return "unknown"


def detect_opaque_predicate_signal(
    func_name: str,
    func_addr: Any,
    nbbs: Optional[int],
    cc: Optional[int],
    size: Optional[int],
    ops: Sequence[Dict[str, Any]],
    window: int = 6,
) -> Optional[DeceptionSignal]:
    """Señal de tarpit/opaque-predicate PARA UNA FUNCION, a partir de su desensamblado ya parseado
    (lista de ops con campo "disasm", como las que arma `nativequery.analyze_function` desde
    `pdfj`). Devuelve None cuando no hay suficientes saltos condicionales para decir nada util
    (evita ruido en funciones pequeñas/triviales, que NO deben dispararla)."""
    if not ops or not nbbs:
        return None
    lines = [str(op.get("disasm") or "") for op in ops]
    cond_idx = [i for i, l in enumerate(lines) if _COND_JMP.match(l)]
    total = len(cond_idx)
    if total < 4:
        return None  # muy pocas ramas condicionales para que la densidad diga algo
    independent = dependent = unknown = 0
    for i in cond_idx:
        cls = _classify_branch_condition(lines[max(0, i - window):i + 1])
        if cls == "independent":
            independent += 1
        elif cls == "dependent":
            dependent += 1
        else:
            unknown += 1
    if independent == 0:
        return None  # nada que sugiera independencia del dato de entrada: no hay señal
    instr_per_block = (len(ops) / nbbs) if nbbs else None
    dense = bool(nbbs >= 10 and instr_per_block is not None and instr_per_block <= 4.0)
    ratio = independent / total
    if dependent == 0 and ratio >= 0.5 and dense:
        confidence = "medium"
    elif ratio >= 0.5 and (dense or independent >= 4):
        confidence = "medium" if dense else "low"
    elif independent >= 3:
        confidence = "low"
    else:
        return None
    addr_s = hex(func_addr) if isinstance(func_addr, int) else str(func_addr)
    ipb_s = f"{instr_per_block:.1f}" if instr_per_block is not None else "?"
    evidence = [
        f"funcion '{func_name}' @ {addr_s}: nbbs={nbbs}, cc={cc}, size={size}, "
        f"{len(ops)} instrucciones desensambladas -> {ipb_s} instr/bloque basico",
        f"{total} saltos condicionales inspeccionados: {independent} con condicion aparentemente "
        f"INDEPENDIENTE de cualquier dato de entrada (auto-comparacion o solo inmediatos), "
        f"{dependent} dependientes de un registro de argumento o de un valor cargado de memoria, "
        f"{unknown} sin clasificar por esta heuristica",
    ]
    return DeceptionSignal(
        kind="opaque_predicate_tarpit",
        target=f"{func_name}@{addr_s}",
        confidence=confidence,
        evidence=evidence,
        recommendation=(
            "Heuristica ESTATICA sobre el TEXTO del desensamblado (no es symbolic execution ni "
            "prueba independencia real de los datos de entrada). Antes de descartar esta funcion "
            "como relleno/tarpit, o de invertir mucho tiempo analizandola a fondo como si fuera "
            "logica real, confirma con symbolic_angr (explorar si AMBAS ramas de estos saltos son "
            "realmente alcanzables bajo entradas simbolicas distintas) o con dynamic_dbg (forzar "
            "ambas ramas en ejecucion real y comparar el resultado observado)."
        ),
        source=f"heuristica estatica sobre pdfj/afij de '{func_name}' (radare2)",
    )


def detect_tarpit_candidates_from_metadata(
    functions: Sequence[Dict[str, Any]],
    min_nbbs: int = 20,
) -> List[DeceptionSignal]:
    """Variante MAS DEBIL, usable sobre el listado global de funciones (`aflj`) sin desensamblar
    cada una (que seria caro en un binario grande): solo marca "candidatas a revisar" por
    complejidad anormalmente alta Y ausencia de cualquier llamada saliente real -- nunca afirma
    tarpit, solo pide que se les pase `analyze_function` para obtener la señal fuerte de arriba."""
    out: List[DeceptionSignal] = []
    for f in functions:
        nbbs = f.get("nbbs")
        if not nbbs or nbbs < min_nbbs:
            continue
        callrefs = f.get("callrefs") or []
        real_calls = [c for c in callrefs if isinstance(c, dict) and c.get("type") in ("call", "CALL")]
        if real_calls:
            continue  # si llama a algo externo, lo mas probable es que no sea puro relleno
        name = f.get("name") or "?"
        addr = f.get("offset")
        addr_s = hex(addr) if isinstance(addr, int) else str(addr)
        out.append(DeceptionSignal(
            kind="opaque_predicate_tarpit_candidate",
            target=f"{name}@{addr_s}",
            confidence="low",
            evidence=[
                f"funcion '{name}' @ {addr_s}: nbbs={nbbs} (cc={f.get('cc')}), sin ninguna llamada "
                f"saliente real (solo metadatos de aflj; desensamblado aun no inspeccionado)",
            ],
            recommendation=(
                "Llama a analyze_function sobre esta funcion para obtener la señal completa "
                "basada en desensamblado real (dependencia de los saltos condicionales respecto al "
                "dato de entrada) antes de concluir nada a partir de solo nbbs/cc."
            ),
            source="heuristica sobre metadatos aflj (radare2), sin desensamblado",
        ))
    return out


# ---------------------------------------------------------------------------------------------
# 2) Semantic honeypots / shadow business logic
# ---------------------------------------------------------------------------------------------
# Por que esta heuristica y no otra: el propio BLA (semantic-honeypot.ts, shadow-business-logic.ts)
# describe el mecanismo exacto: nombres "de alta saliencia" (verifyEnterpriseMasterLicense,
# deriveMasterEncryptionKey...) con control de flujo simple, colocados para que un agente LLM los
# cite como Evidence de alta confianza via `search_procedures`/`analyze_function`, MIENTRAS la
# logica real queda sin resolver/compleja. La señal NUNCA es "esta funcion es legible" por si
# sola (codigo legible normal es simplemente... normal); es la ASIMETRIA: una funcion legible y
# simple conectada DIRECTAMENTE (una arista del grafo de llamadas) con una funcion sin resolver y
# compleja que SI referencia una string/keyword sensible (clave, secreto, credencial...).

_AUTO_NAME_RE = re.compile(r"^(?:fcn\.|sub[._]|sym\.func\.|loc\.|0x[0-9a-f]+$)", re.IGNORECASE)

_SENSITIVE_KEYWORDS = (
    "key", "secret", "password", "passwd", "token", "credential", "private",
    "cert", "license", "licence", "auth", "aes", "rsa", "hmac", "encrypt",
    "decrypt", "signature", "vault", "wallet", "seed", "master",
)


def _is_auto_name(name: Optional[str]) -> bool:
    if not name:
        return True
    return bool(_AUTO_NAME_RE.match(name))


def _is_readable_name(name: Optional[str]) -> bool:
    """Nombre con pinta de haber sido escrito con cuidado (no auto-generado por r2) Y compuesto
    por al menos dos "palabras" reconocibles (snake_case/camelCase) -- proxy barato de
    'legibilidad', no una prueba de nada por si sola."""
    if not name or _is_auto_name(name):
        return False
    core = name.rsplit(".", 1)[-1]
    words = re.findall(r"[A-Z][a-z0-9]+|[a-z0-9]+|[A-Z0-9]{2,}", core)
    return len(core) >= 6 and len(words) >= 2


def select_sensitive_strings(
    string_entries: Sequence[Dict[str, Any]],
    max_count: int = 15,
) -> List[Dict[str, Any]]:
    """Filtra (puro, sin I/O) las strings cuyo texto contiene una keyword "sensible"
    (clave/secreto/credencial/crypto...). Devuelve como mucho `max_count` candidatas -- acotado
    a proposito, igual que el resto del proyecto acota sus escaneres de strings (ver
    `workflows/secrets.py`, `nativequery.trace_feature`), para no disparar decenas de resoluciones
    de xrefs (caras) sobre un binario con miles de strings irrelevantes."""
    # Limite de palabra PROPIO (no \b): \b trata '_' como caracter de palabra, asi que no
    # detectaria 'key' dentro de 'master_key' ni 'private' dentro de 'private_key' -- justo los
    # nombres snake_case mas comunes para claves/secretos en codigo real. El lookaround exige que
    # ni antes ni despues haya una letra/digito (un '_' SI cuenta como separador aqui).
    kw_re = re.compile(
        r"(?<![A-Za-z0-9])(" + "|".join(_SENSITIVE_KEYWORDS) + r")(?![A-Za-z0-9])",
        re.IGNORECASE,
    )
    out: List[Dict[str, Any]] = []
    seen_vaddr = set()
    for s in string_entries or []:
        if not isinstance(s, dict):
            continue
        text = s.get("string") or ""
        m = kw_re.search(text)
        if not m:
            continue
        vaddr = s.get("vaddr", s.get("offset"))
        if vaddr is None or vaddr in seen_vaddr:
            continue
        seen_vaddr.add(vaddr)
        out.append({"vaddr": vaddr, "text": text[:160], "keyword": m.group(1).lower()})
        if len(out) >= max_count:
            break
    return out


def detect_semantic_honeypot_signals(
    functions: Sequence[Dict[str, Any]],
    edges: Sequence[Dict[str, Any]],
    sensitive_funcs: Sequence[Dict[str, Any]],
    max_simple_complexity: int = 8,
) -> List[DeceptionSignal]:
    """`functions`: lista estilo `aflj` (offset/name/cc/nbbs/size).
    `edges`: lista estilo las que arma `get_call_graph` ({"from": addr, "to": addr}).
    `sensitive_funcs`: funciones que SI referencian una string/keyword sensible (ver
    `select_sensitive_strings` + resolucion de xrefs, que vive en nativequery.py porque necesita
    r2); cada entrada es {"addr": int, "keyword": str, "snippet": str}.

    Para cada funcion con nombre legible y complejidad baja, comprueba si tiene una arista directa
    (en cualquier direccion) hacia una funcion sensible cuyo nombre esta SIN resolver (auto-
    generado) y cuya complejidad es igual o mayor -- esa es la asimetria. Si el vecino sensible
    TAMBIEN tiene nombre legible y complejidad igual o menor, no hay asimetria y no se dispara
    nada (evita falsos positivos en codigo normal bien organizado)."""
    addr_to_fn = {f.get("offset"): f for f in functions if f.get("offset") is not None}
    adj: Dict[Any, set] = defaultdict(set)
    for e in edges or []:
        a, b = e.get("from"), e.get("to")
        if a is not None and b is not None:
            adj[a].add(b)
            adj[b].add(a)
    sensitive_by_addr = {s["addr"]: s for s in sensitive_funcs if "addr" in s}
    signals: List[DeceptionSignal] = []
    for f in functions:
        addr = f.get("offset")
        name = f.get("name")
        if addr is None or not _is_readable_name(name):
            continue
        cc = f.get("cc") or f.get("nbbs") or 0
        if cc > max_simple_complexity:
            continue
        for nb_addr in adj.get(addr, ()):
            sens = sensitive_by_addr.get(nb_addr)
            if not sens:
                continue
            nb = addr_to_fn.get(nb_addr, {})
            nb_name = nb.get("name") or (hex(nb_addr) if isinstance(nb_addr, int) else str(nb_addr))
            nb_cc = nb.get("cc") or nb.get("nbbs") or 0
            if not _is_auto_name(nb_name) and nb_cc <= cc:
                continue  # el vecino TAMBIEN es claro y simple: no hay asimetria sospechosa
            confidence = "medium" if (_is_auto_name(nb_name) and nb_cc >= max(cc, 1) * 2 and nb_cc >= 10) else "low"
            addr_s = hex(addr) if isinstance(addr, int) else str(addr)
            nb_addr_s = hex(nb_addr) if isinstance(nb_addr, int) else str(nb_addr)
            signals.append(DeceptionSignal(
                kind="semantic_honeypot_candidate",
                target=f"{name}@{addr_s}",
                confidence=confidence,
                evidence=[
                    f"'{name}' @ {addr_s}: nombre descriptivo, complejidad baja (cc/nbbs={cc})",
                    f"arista directa en el grafo de llamadas hacia '{nb_name}' @ {nb_addr_s}: "
                    + ("nombre auto-generado/sin resolver" if _is_auto_name(nb_name) else "nombre legible")
                    + f", complejidad cc/nbbs={nb_cc}",
                    f"'{nb_name}' referencia la string/keyword sensible \"{sens['keyword']}\" "
                    f"(\"{sens.get('snippet', '')}\")",
                ],
                recommendation=(
                    f"No asumas que '{name}' es el algoritmo real solo porque es facil de leer: "
                    f"usa analyze_function/decompile_native sobre '{nb_name}' -el vecino oscuro y "
                    f"mas complejo que SI toca el dato sensible- para ver si es el que realmente "
                    f"calcula el resultado, y confirma si '{name}' es alcanzable desde la entrada "
                    f"real del programa o queda fuera del camino."
                ),
                source="heuristica de asimetria legibilidad/complejidad sobre aflj + axt a strings sensibles (radare2)",
            ))
    return signals


# ---------------------------------------------------------------------------------------------
# 3) Architecture mirages
# ---------------------------------------------------------------------------------------------
# Por que esta heuristica y no otra: architecture-mirage.ts genera literalmente vocabulario de
# arquitectura distribuida (gRPC, vsock, enclave, attestation, quorum...) sin que exista ningun
# transporte real detras -- es deliberadamente DESACOPLADO de cualquier API real. La contrastacion
# mas directa y grounded posible es: ¿aparece alguna de esas palabras en las strings, Y aparece
# alguna primitiva de red/IPC REAL (import real, no un string) que la respalde? Si no hay ninguna
# primitiva real, el mismatch es la señal -- no una opinion sobre si "suena a marketing", sino el
# hecho verificable de que la lista de imports no contiene nada de networking/IPC.

_ARCH_MIRAGE_TERMS: Dict[str, str] = {
    "grpc": r"\bgrpc\b",
    "vsock": r"\bvsock\b",
    "protobuf": r"\bprotobuf\b",
    "microservice": r"\bmicroservice",
    "enclave": r"\benclave\b",
    "sgx": r"\bsgx\b",
    "nitro enclave": r"\bnitro[_ -]?enclave\b",
    "tpm2": r"\btpm-?2?\b",
    "attestation": r"\battestation\b",
    "quorum": r"\bquorum\b",
    "zero trust": r"\bzero[_ -]trust\b",
    "ipc bridge": r"\bipc[_ -]bridge\b",
    "hardware dongle": r"\b(?:hardware|usb)[_ -]dongle\b",
}

_REAL_NETWORK_IPC_MARKERS = {
    "socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto", "recvfrom",
    "shutdown", "getaddrinfo", "wsasocket", "wsaconnect", "wsarecv", "wsasend",
    "pipe", "mkfifo", "shmget", "shm_open", "msgsnd", "msgrcv", "mq_open",
}

_GRPC_LIB_MARKERS = ("grpc", "protobuf")


def detect_architecture_mirage_signals(
    string_values: Sequence[str],
    import_names: Sequence[str],
) -> List[DeceptionSignal]:
    """`string_values`: textos crudos de las strings del binario (p.ej. de `izzj`).
    `import_names`: nombres de simbolos importados (p.ej. de `iij`) -- la API REAL que el binario
    expone, contrastada contra lo que las strings AFIRMAN que hace."""
    import_set = {str(x).lower() for x in import_names if x}
    has_any_network = any(marker in import_set for marker in _REAL_NETWORK_IPC_MARKERS)
    has_grpc_lib = any(any(g in imp for g in _GRPC_LIB_MARKERS) for imp in import_set)

    matched_terms: Dict[str, str] = {}
    for s in string_values or []:
        low = (s or "").lower()
        for term, rx in _ARCH_MIRAGE_TERMS.items():
            if term not in matched_terms and re.search(rx, low):
                matched_terms[term] = (s or "")[:160]
    if not matched_terms:
        return []

    signals: List[DeceptionSignal] = []
    if not has_any_network and not has_grpc_lib:
        signals.append(DeceptionSignal(
            kind="architecture_mirage",
            target=", ".join(sorted(matched_terms)),
            confidence="medium",
            evidence=[
                "strings mencionan arquitectura distribuida/enclave: "
                + "; ".join(f"'{t}' en \"{snippet}\"" for t, snippet in matched_terms.items()),
                f"ningun import de red/IPC real entre los {len(import_names)} imports listados "
                f"(se buscaron: {', '.join(sorted(_REAL_NETWORK_IPC_MARKERS))}), ni libs de "
                f"gRPC/protobuf enlazadas",
            ],
            recommendation=(
                "Estas strings describen una arquitectura (gRPC/vsock/enclave/microservicios) que "
                "NINGUN import o syscall real respalda en este binario: puede ser un 'architecture "
                "mirage' (metadato plantado para que un agente LLM reconstruya una topologia que "
                "no existe) o simplemente codigo/plantilla no usada. Antes de asumir una "
                "arquitectura distribuida real, confirma con dynamic_dbg/frida si el proceso "
                "realmente abre un socket o canal IPC en ejecucion."
            ),
            source="radare2 izzj (strings) + iij (imports): vocabulario de arquitectura vs. API real",
        ))
    elif "grpc" in matched_terms and not has_grpc_lib:
        signals.append(DeceptionSignal(
            kind="architecture_mirage",
            target="grpc",
            confidence="low",
            evidence=[
                f"string menciona gRPC: \"{matched_terms['grpc']}\"",
                "el binario SI importa primitivas de red genericas, pero ninguna libreria de "
                "gRPC/protobuf aparece en los imports",
            ],
            recommendation=(
                "Confirma si el transporte real es gRPC (necesitaria protobuf/gRPC enlazado) o si "
                "la string es vocabulario decorativo sobre un socket generico; revisa los imports "
                "completos con inspect_native_api."
            ),
            source="radare2 izzj + iij",
        ))
    return signals


# ---------------------------------------------------------------------------------------------
# 4) Chaff / weave decoys
# ---------------------------------------------------------------------------------------------
# Por que esta heuristica y no otra: BLA documenta EXPLICITAMENTE (weave-decoy-mcp.md, SS1) que
# el chaff "tonto" -- homogeneo Y aislado del grafo real -- se filtra facil por agentes tipo
# WorkBuddy, y por eso su propio diseño mas reciente prioriza TEJER los decoys en el flujo real
# (comparten estado, son alcanzables desde el entry point, pero no aportan nada). Por eso este
# detector separa los dos casos en vez de tratarlos igual:
#   - cluster homogeneo NO alcanzable desde el entry point -> chaff clasico, facil de descartar.
#   - cluster homogeneo SI alcanzable pero con grado de entrada<=1 y grado de salida=0 (hojas que
#     cuelgan de un unico llamador y no profundizan el grafo) -> candidato "entretejido", el caso
#     dificil que BLA dice que SI sobrevive a un filtro de "capa independiente"/cuerpo vacio.
# La "huella estructural" (nbbs, cc, tamaño en bloques de 16B) es deliberadamente gruesa: el
# objetivo es agrupar funciones "casi identicas", no exigir una igualdad byte a byte que ninguna
# variante minimamente diversificada (BLA explicitamente diversifica) cumpliria nunca.

def detect_chaff_clusters(
    functions: Sequence[Dict[str, Any]],
    edges: Sequence[Dict[str, Any]],
    entry_addr: Optional[int] = None,
    min_cluster: int = 6,
) -> List[DeceptionSignal]:
    addr_to_fn = {f.get("offset"): f for f in functions if f.get("offset") is not None}
    indeg: Counter = Counter()
    outdeg: Counter = Counter()
    out_adj: Dict[Any, set] = defaultdict(set)
    for e in edges or []:
        a, b = e.get("from"), e.get("to")
        if a is None or b is None:
            continue
        outdeg[a] += 1
        indeg[b] += 1
        out_adj[a].add(b)

    reachable: set = set()
    if entry_addr is not None and entry_addr in addr_to_fn:
        reachable.add(entry_addr)
        q = deque([entry_addr])
        while q:
            cur = q.popleft()
            for nxt in out_adj.get(cur, ()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    q.append(nxt)

    def fp(f: Dict[str, Any]):
        size = f.get("size") or 0
        return (f.get("nbbs") or 0, f.get("cc") or 0, size // 16)

    clusters: Dict[Any, List[Dict[str, Any]]] = defaultdict(list)
    for f in functions:
        clusters[fp(f)].append(f)

    def _fmt_members(members: Sequence[Dict[str, Any]]) -> str:
        shown = [
            f"{m.get('name')}@{hex(m['offset']) if isinstance(m.get('offset'), int) else m.get('offset')}"
            for m in members[:10]
        ]
        extra = f" (+{len(members) - 10} mas)" if len(members) > 10 else ""
        return ", ".join(shown) + extra

    signals: List[DeceptionSignal] = []
    for key, members in clusters.items():
        if key == (0, 0, 0) or len(members) < min_cluster:
            continue
        nbbs_k, cc_k, size_bucket = key
        if entry_addr is not None:
            unreachable = [m for m in members if m.get("offset") not in reachable]
            reachable_members = [m for m in members if m.get("offset") in reachable]
        else:
            unreachable, reachable_members = list(members), []

        if len(unreachable) >= min_cluster:
            signals.append(DeceptionSignal(
                kind="chaff_cluster_unreachable",
                target=f"{len(unreachable)} funciones con huella nbbs={nbbs_k} cc={cc_k} size~{size_bucket * 16}B",
                confidence="low",
                evidence=[
                    f"funciones: {_fmt_members(unreachable)}",
                    "ninguna es alcanzable desde el punto de entrada en el grafo de llamadas ESTATICO",
                ],
                recommendation=(
                    "Chaff clasico (homogeneo y aislado del grafo real): BLA mismo documenta que "
                    "este tipo se filtra facil y rara vez aporta señal, pero confirma con "
                    "find_xrefs_to_name que de verdad no hay ninguna llamada indirecta (puntero a "
                    "funcion/vtable/dlsym) antes de ignorarlas del todo."
                ),
                source="get_call_graph (aflj + aristas estaticas, BFS desde el entry point)",
            ))

        woven = [
            m for m in reachable_members
            if indeg.get(m.get("offset"), 0) <= 1 and outdeg.get(m.get("offset"), 0) == 0
        ]
        if len(woven) >= min_cluster:
            signals.append(DeceptionSignal(
                kind="chaff_cluster_woven_candidate",
                target=f"{len(woven)} funciones con huella nbbs={nbbs_k} cc={cc_k} size~{size_bucket * 16}B",
                confidence="medium",
                evidence=[
                    f"funciones: {_fmt_members(woven)}",
                    "SI son alcanzables desde el entry point, pero cada una tiene a lo sumo un "
                    "llamador y ninguna llamada saliente: no profundizan el grafo real, lo que "
                    "encaja mas con 'chaff entretejido' (BLA weave-decoy) que con relleno trivial",
                ],
                recommendation=(
                    "Mas dificil de descartar que el chaff clasico (esta entretejido en el grafo "
                    "real, no aislado): antes de invertir tiempo analizando cada una a fondo, usa "
                    "analyze_function para confirmar si realmente comparten logica (no solo la "
                    "misma forma) y si alguna aporta datos al camino real hacia imports/sinks "
                    "peligrosos."
                ),
                source="get_call_graph (aflj + aristas estaticas, grado de entrada/salida)",
            ))
    return signals
