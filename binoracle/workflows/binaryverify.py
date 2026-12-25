"""Verificacion dinamica de CVEs en BINARIOS NATIVOS usando Docker como entorno
de laboratorio reproducible y descartable.

Cubre vulnerabilidades de MEMORIA / CORRUPCION (heap-overflow, stack-overflow,
uaf, double-free, privilege-escalation...) en binarios del sistema (sudo, bash,
OpenSSL, curl, redis, glibc...) que NO tienen endpoint HTTP y por lo tanto no
entran en los verificadores web (wpverify/drupalverify/joomlaverify/genericverify).

La prueba es clara y directa:
  1. Se levanta un contenedor Docker efimero con el binario en su version vulnerable.
  2. Se ejecuta el PoC dentro del contenedor (un comando de shell o un script).
  3. Si el proceso termina con senal de crash (SIGSEGV/SIGABRT = codigo 139/134) o
     el stdout/stderr contiene un patron de corrupcion de memoria especifico -> VULNERABLE.
  4. Si el proceso termina limpio o muestra el mensaje de la version parcheada -> PATCHED.
  5. Para CVEs de tipo DoS/bucle-infinito (p.ej. CVE-2022-0778): timeout = VULNERABLE.

La diferencia respecto a genericverify.py:
  - genericverify.py verifica CVEs WEB en repositorios con Dockerfile propio o auto-generado.
  - binaryverify.py verifica CVEs en BINARIOS DEL SISTEMA (packages del OS). No hay endpoint
    HTTP: el PoC es un comando de shell que invoca directamente el binario vulnerable.

Dos modos de operacion:
  - verify_binary_crash_in_docker: imagen Docker ya disponible en el host (o en Docker Hub)
    con el binario vulnerable pre-instalado en esa version concreta.
  - verify_binary_crash_via_dockerfile: escribe un Dockerfile temporal que instala
    el paquete vulnerable a una version especifica (via apt/yum/pip pinning) y lo construye.
    Este es el modo para binarios del sistema donde la imagen base siempre tiene la version
    parcheada pero el archivo de paquetes hist. esta disponible (p.ej. Launchpad, pkg-archive).
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import time
from typing import Callable, List, Optional

from .wpverify import WpVerifyResult, _run, _docker_daemon_ok, _token

# Señales de crash universales: exit codes que el propio proceso genera al violar memoria
# (el kernel entrega la señal AL proceso en respuesta a algo que el proceso hizo mal), nunca
# una señal entregada DESDE FUERA (ver _EXCLUDED_NON_MEMORY_SIGNAL_CODES abajo). exit_code es
# 128 + numero de señal POSIX, confirmado contra la tabla real de signal(7) en Linux x86_64 --
# bug real encontrado validando CVE-2026-75466 (libjpeg-turbo, division-by-zero en
# alloc_sarray() -> SIGFPE): el 138 que estaba aqui antes NUNCA fue el exit code de SIGFPE
# (128+8=136, no 138 -- 138 es en realidad SIGUSR1); con el valor erroneo, CUALQUIER PoC real
# que de verdad dispare un SIGFPE (division por cero, overflow de entero con ciertos flags)
# habria degradado siempre a 'no confirmado' sin que nada en el codigo lo senalara. Corregido a
# 136, y anadidos SIGBUS (135, acceso desalineado o memoria mapeada mas alla del fichero --
# memoria corrupta tambien, mismo espiritu que SIGSEGV) y SIGILL (132, instruccion ilegal --
# puede surgir de saltar a memoria corrupta/no ejecutable).
_CRASH_EXIT_CODES: frozenset[int] = frozenset({
    132,   # SIGILL   — illegal instruction (often a corrupted/hijacked jump target)
    134,   # SIGABRT  — malloc() detected heap corruption, assert() failed
    135,   # SIGBUS   — misaligned/invalid memory access, often indistinguishable from SIGSEGV
    136,   # SIGFPE   — floating-point exception (integer division by zero, INT_MIN/-1, etc.)
    139,   # SIGSEGV  — segmentation fault
})

# Deliberadamente EXCLUIDOS de _CRASH_EXIT_CODES pese a ser "señales" en apariencia:
#   137 (SIGKILL) -- el kernel/cgroup lo entrega DESDE FUERA del proceso (OOM-killer, el
#     --pids-limit de este mismo contenedor cortando un fork-bomb benigno, un `docker kill`
#     externo) y no porque el binario haya corrompido memoria. Tratarlo como "crash confirmado"
#     marcaria verified=True con un PoC que simplemente agoto memoria/PIDs por una razon
#     cualquiera, sin relacion con la CVE bajo prueba -- exactamente el falso positivo que las
#     reglas de este proyecto prohiben. Los CVEs de agotamiento de recursos/bucle infinito ya
#     tienen su propia via explicita y mas estricta: timeout_means_vulnerable (caso 1 abajo).
#   131 (señal 3 = SIGQUIT) -- no es una señal de corrupcion de memoria en absoluto (es el
#     Ctrl+\ interactivo); nunca debio estar en esta lista.
_EXCLUDED_NON_MEMORY_SIGNAL_CODES: frozenset[int] = frozenset({137, 131})

# Nombre de señal legible para el mensaje de detalle -- mantenido en sincronia con
# _CRASH_EXIT_CODES de arriba (exit_code = 128 + numero de señal POSIX).
_CRASH_SIGNAL_NAMES: dict[int, str] = {
    132: "SIGILL", 134: "SIGABRT", 135: "SIGBUS", 136: "SIGFPE", 139: "SIGSEGV",
}

# Patrones en stdout/stderr que confirman corrupcion de memoria
_GENERIC_CRASH_PATTERNS: tuple[str, ...] = (
    "malloc(): corrupted",
    "corrupted top size",
    "corrupted size vs. prev_size",
    "free(): invalid",
    "double free or corruption",
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "use-after-free",
    "AddressSanitizer",
    "Segmentation fault",
    "Aborted (core dumped)",
    "SIGABRT",
    "SIGSEGV",
    "corrupted",
    "malloc: error for object",          # macOS malloc
    "malloc: *** error",                 # macOS
    "corrupted double-linked list",
    "invalid fastbin entry",
    "malloc(): invalid size",
    "corrupted unsorted chunks",
    "realloc(): invalid pointer",
    "realloc(): invalid next size",
)

# Confirmado en vivo (CVE-2014-0160/Heartbleed, investigacion real de hoy): un crash_pattern
# generado por el LLM puede venir como una palabra suelta y generica ('error', 'fail',
# 'failed', 'invalid', 'denied', 'refused'...) -- exactamente el tipo de palabra que CUALQUIER
# fallo de infraestructura ajeno a la vulnerabilidad (aqui, 'Connection refused' porque
# setup_cmds no arranco ningun servicio) tambien contiene. El PoC fallo por "nada escuchaba en
# el puerto", no por la vulnerabilidad, y aun asi el motor marco VERIFICADO con 100% de
# confianza en el patron 'error' dentro de 'error:8000006F:...BIO_connect:Connection
# refused'. poc_cmd/crash_pattern son deliberadamente INGROUNDABLES (ver el comentario en
# auto_chain.py sobre por que no hay "verdad de terreno" contra la que comprobarlos) -- pero
# "ingroundable" no es lo mismo que "aceptar cualquier cosa": esto no comprueba si el patron es
# REAL (no se puede), comprueba si es lo bastante ESPECIFICO como para significar algo por si
# solo. Cualquier palabra de esta lista, o un patron de menos de 6 caracteres tras strip(), se
# descarta de los crash_patterns SUMINISTRADOS POR EL CALLER (nunca de
# _GENERIC_CRASH_PATTERNS arriba, que ya estan curados a mano) antes de usarse como prueba.
_CRASH_PATTERN_TOO_GENERIC: frozenset[str] = frozenset({
    "error", "errors", "fail", "fails", "failed", "failure", "exception", "warning", "fatal",
    "cannot", "can't", "denied", "refused", "invalid", "unable", "no such file", "not found",
    "timeout", "timed out", "connection refused", "connection reset",
})


def _is_crash_pattern_too_generic(pattern: str, poc_cmd: str = "") -> bool:
    # Bug real GRAVE confirmado en vivo (CVE-2014-6271, Shellshock): poc_cmd='bash -c '"'"'()
    # { :; }; echo vulnerable'"'"'' (sintaxis incorrecta -- falta el 'env x=...' que inyecta
    # el payload como variable de entorno, asi que esto nunca ejercita el bug real, solo
    # falla con un error de sintaxis de bash CORRIENTE). bash, al fallar, cita el TEXTO
    # LITERAL de la linea que no pudo parsear en su propio mensaje de error ("bash: -c: line
    # 1: `() { :; }; echo vulnerable'") -- y ese texto citado contiene la palabra
    # "vulnerable" porque formaba parte del script que nunca llego a EJECUTARSE, no porque
    # el bug se disparase. crash_pattern='vulnerable' vino literalmente de ese mismo poc_cmd
    # (el LLM eligio el marcador clasico de Shellshock, razonable EN SI MISMO), asi que
    # CUALQUIER eco textual del comando fallido -- el comportamiento normal de bash/sh ante
    # un error de sintaxis, "command not found", etc., sin relacion alguna con la CVE --
    # confirmaba el patron trivialmente. Mismo principio ya aplicado a palabras sueltas
    # demasiado genericas ("error"/"fail"/...): un patron que sea literalmente una
    # subcadena del propio poc_cmd no puede distinguir "el bug se disparo" de "el shell esta
    # repitiendo lo que le pedimos que ejecutara", asi que se descarta igual.
    p = (pattern or "").strip().lower()
    if not p or p in _CRASH_PATTERN_TOO_GENERIC or len(p) < 6:
        return True
    return bool(poc_cmd) and p in poc_cmd.lower()


def is_image_not_found(res: "WpVerifyResult") -> bool:
    """True when `res` (the return of `verify_binary_crash_in_docker`) represents a genuine
    'the given docker_image name doesn't exist / couldn't be pulled' failure -- the case where
    cve_agent.py's auto-Dockerfile-from-ubuntu:focal fallback is worth its LLM call. Explicitly
    EXCLUDES `res.evidence["infra_error"]` (the daemon-died-mid-launch/OSError case, which looks
    identical by detail text alone but is a transient hiccup worth a plain retry, not a reason
    to rebuild the image from scratch) and the exit-127 case (image exists, binary missing in
    it -- a different fallback). Shared here so cve_agent.py and any test classify the exact
    same way instead of each re-deriving the evidence/detail checks independently -- this is
    exactly the kind of duplicated substring-matching that caused the 2026-12-11 regression."""
    return (not res.verified
            and not res.evidence.get("infra_error")
            and res.evidence.get("exit_code") is None
            and ("no se pudo arrancar" in res.detail
                 or "Unable to find image" in res.detail
                 or "pull access denied" in res.detail))


def verify_binary_crash_in_docker(
    docker_image: str,
    poc_cmd: str,
    crash_patterns: Optional[List[str]] = None,
    patched_patterns: Optional[List[str]] = None,
    setup_cmds: Optional[List[str]] = None,
    privileged: bool = False,
    timeout_seconds: int = 30,
    timeout_means_vulnerable: bool = False,
    on_step: Optional[Callable[[str], None]] = None,
    budget_s: float = 300.0,
) -> WpVerifyResult:
    """Verifica una CVE en un binario nativo ejecutando el PoC en un contenedor Docker.

    docker_image:  imagen Docker que tiene el binario vulnerable pre-instalado a la version
                   correcta (p.ej. 'ubuntu:focal-20210119', 'php:7.4.1', 'redis:6.0.15').
    poc_cmd:       comando de shell que ejecuta el PoC dentro del contenedor (cadena, se pasa a
                   sh -c). Se ejecuta como root a menos que el PoC incluya 'su' o 'runuser'.
    crash_patterns: patron(es) en la salida que, si aparecen, confirman que es VULNERABLE.
                   Si es None, se usan los patrones genericos de corrupcion de memoria.
    patched_patterns: patron(es) que, si aparecen, indican que el binario esta PARCHEADO (no
                   vulnerable). Se comprueban ANTES que crash_patterns.
    setup_cmds:    lista de comandos de shell a ejecutar ANTES del PoC (p.ej. instalar deps,
                   crear ficheros de entrada). Se ejecutan en el MISMO contenedor via docker exec.
    privileged:    si True, lanza el contenedor con --privileged (necesario para algunos exploits
                   de privilege escalation que tocan namespaces o /proc).
    timeout_seconds: segundos que se espera al PoC antes de matarlo. Si el proceso supera el
                   timeout Y timeout_means_vulnerable=True, se marca como VULNERABLE (p.ej.
                   para CVEs de tipo DoS/bucle-infinito como CVE-2022-0778).
    timeout_means_vulnerable: ver arriba.
    """
    step = on_step or (lambda _m: None)
    res = WpVerifyResult()
    t0 = time.time()

    if not _docker_daemon_ok():
        res.detail = "Docker no disponible o no arrancado"
        res.limitations.append("se necesita Docker para verificar CVEs de binarios nativos")
        return res

    _caller_pats = list(crash_patterns or [])
    _rejected_generic = [p for p in _caller_pats if _is_crash_pattern_too_generic(p, poc_cmd)]
    if _rejected_generic:
        step(f"crash_pattern descartado por demasiado generico (coincidiria con cualquier "
             f"fallo de infraestructura ajeno a la vulnerabilidad): {_rejected_generic!r}")
    _crash_pats = [p for p in _caller_pats if p not in _rejected_generic] + list(_GENERIC_CRASH_PATTERNS)
    _patched_pats = list(patched_patterns or [])

    # -- Arrancar contenedor en background para poder hacer exec de setup --
    container_id = f"binoracle-binaryverify-{_token()}"
    flags = ["--privileged"] if privileged else []
    launch_cmd = [
        "docker", "run", "--name", container_id, "--rm", "-d",
        "--network", "none",          # sin red: el PoC no deberia necesitarla
        "--ulimit", "core=0",         # no core dumps en disco del host
        "--pids-limit", "64",         # limitar explosion de procesos en privesc
    ] + flags + [docker_image, "sleep", str(int(budget_s + 60))]

    step(f"levantando contenedor efimero ({docker_image})...")
    try:
        r_launch = _run(launch_cmd, timeout=30)
    except (subprocess.SubprocessError, OSError) as e:
        # daemon Docker caido/colgado (TimeoutExpired) o binario docker ausente/exec fallido
        # entre _docker_daemon_ok() y esta llamada (TOCTOU) -- degradar a res.detail en vez de
        # propagar, igual que el resto de los call sites de docker ya arreglados en este modulo.
        #
        # res.evidence["infra_error"] marca esto como un hipo de infraestructura transitorio,
        # DISTINTO de "la imagen docker_image no existe" (mismo detail text "no se pudo
        # arrancar el contenedor" que el caso de abajo con r_launch.returncode != 0 -- un pull
        # fallido real). cve_agent.py's is_image_not_found() lo usa para no confundir un daemon
        # caido con una imagen inexistente y no disparar el costoso fallback de Dockerfile via
        # LLM por un problema que con reintentar alcanza (regresion real de la revision de
        # codigo del 2026-12-11: antes de este marcador, ambos casos eran indistinguibles por
        # el caller salvo por el texto exacto del detail).
        step(f"error arrancando contenedor: {type(e).__name__}: {e}")
        res.detail = f"no se pudo arrancar el contenedor ({docker_image}): {type(e).__name__}: {e}"
        res.evidence["infra_error"] = True
        return res
    if r_launch.returncode != 0:
        # El pull puede fallar si la imagen no existe o no hay red
        step(f"error arrancando contenedor: {(r_launch.stderr or '').strip()[:200]}")
        res.detail = f"no se pudo arrancar el contenedor ({docker_image})"
        res.evidence["launch_stderr"] = (r_launch.stderr or "")[:500]
        return res

    step(f"contenedor {container_id} listo")

    try:
        # -- Comandos de setup opcionales (instalar deps, crear ficheros de entrada) --
        for i, cmd in enumerate(setup_cmds or []):
            step(f"setup [{i+1}/{len(setup_cmds or [])}]: {cmd[:80]}")
            try:
                r_setup = _run(
                    ["docker", "exec", container_id, "sh", "-c", cmd],
                    timeout=min(60, budget_s - (time.time() - t0)))
            except (subprocess.SubprocessError, OSError) as e:
                # mismo TOCTOU que el lanzamiento del contenedor arriba: el daemon puede
                # morir/colgarse entre comandos de setup -- degradar en vez de propagar y
                # perder toda la verificacion (el finally de abajo sigue limpiando el contenedor).
                res.detail = f"comando de setup [{i+1}] no pudo ejecutarse: {type(e).__name__}: {e}"
                return res
            if r_setup.returncode != 0:
                res.detail = f"comando de setup [{i+1}] fallo (codigo {r_setup.returncode})"
                res.evidence["setup_stderr"] = (r_setup.stderr or "")[:500]
                return res

        # -- Ejecutar el PoC --
        step(f"ejecutando PoC: {poc_cmd[:120]}")
        elapsed_before_poc = time.time() - t0
        remaining = budget_s - elapsed_before_poc
        poc_timeout = min(timeout_seconds, int(remaining))
        poc_start = time.time()

        try:
            # errors="replace": bug real encontrado en vivo validando CVE-2026-9502 (LibreDWG) --
            # el PoC SI crasheo el binario, pero su salida (heap/stack sin formato) traia bytes
            # no-UTF8, y el "strict" por defecto de text=True lanzaba UnicodeDecodeError, TUMBANDO
            # esta misma funcion justo al confirmar el crash que se queria detectar. Ver el mismo
            # fix, con el detalle completo, en wpverify._run.
            r_poc = subprocess.run(
                ["docker", "exec", container_id, "sh", "-c", poc_cmd],
                capture_output=True, text=True, errors="replace",
                timeout=poc_timeout,
            )
            poc_elapsed = time.time() - poc_start
            timed_out = False
        except subprocess.TimeoutExpired:
            timed_out = True
            poc_elapsed = poc_timeout
            r_poc = None
            step(f"PoC supero el timeout de {poc_timeout}s")
        except OSError as e:
            # daemon Docker murio/colgo a mitad del PoC (o el binario docker desaparecio
            # entre llamadas) -- degradar a res.detail en vez de propagar sin capturar hasta
            # investigate_cve(), que no tiene ningun try/except alrededor de esta funcion.
            res.detail = f"docker exec fallo ejecutando el PoC: {type(e).__name__}: {e}"
            return res

        combined_out = ""
        if r_poc is not None:
            combined_out = (r_poc.stdout or "") + (r_poc.stderr or "")
            exit_code = r_poc.returncode
            step(f"PoC terminado: exit={exit_code}, {poc_elapsed:.1f}s, "
                 f"salida={combined_out[:80].replace(chr(10), ' ')!r}")
        else:
            exit_code = -1

        # crash_output_recorte: tail of combined output (where crash messages appear)
        _crash_tail = combined_out[-400:].strip() if combined_out else ("(timeout)" if timed_out else "")
        res.evidence.update({
            "docker_image": docker_image,
            "poc_cmd": poc_cmd,
            "exit_code": exit_code,
            "stdout": (r_poc.stdout or "")[:2000] if r_poc else "(timeout)",
            "stderr": (r_poc.stderr or "")[:2000] if r_poc else "(timeout)",
            "crash_output_recorte": _crash_tail,
            "elapsed_s": round(poc_elapsed, 2),
            "timed_out": timed_out,
        })

        # -- Evaluar resultado --
        # 1) Timeout en CVEs de tipo bucle-infinito = vulnerable
        if timed_out and timeout_means_vulnerable:
            res.verified = True
            res.detail = (f"el PoC supero el timeout de {poc_timeout}s sin terminar -- "
                         f"bucle infinito confirmado (CVE tipo DoS/bucle), binario VULNERABLE")
            step("*** VERIFICADO: timeout => bucle infinito confirmado ***")
            return res

        # 2) Patrones de parcheado tienen prioridad: si aparecen, el binario NO es vulnerable
        for pat in _patched_pats:
            if pat.lower() in combined_out.lower():
                res.detail = (f"el PoC mostro la respuesta del binario PARCHEADO "
                             f"(patron '{pat}' encontrado) -- no vulnerable en esta imagen")
                step(f"binario parcheado detectado (patron: {pat!r})")
                return res

        # 3) Exit code de crash = confirmacion primaria
        if exit_code in _CRASH_EXIT_CODES:
            res.verified = True
            crash_signal = _CRASH_SIGNAL_NAMES.get(exit_code, f"signal-{exit_code}")
            matched_pat = next((p for p in _crash_pats if p.lower() in combined_out.lower()), None)
            res.detail = (
                f"CRASH confirmado: exit_code={exit_code} ({crash_signal})"
                + (f", patron encontrado: {matched_pat!r}" if matched_pat else "")
            )
            step(f"*** VERIFICADO: crash {crash_signal} (exit {exit_code}) ***")
            return res

        # 4) Patron de crash en la salida aunque el exit code no sea de señal
        for pat in _crash_pats:
            if pat.lower() in combined_out.lower():
                res.verified = True
                res.detail = (f"patron de corrupcion de memoria encontrado en la salida: "
                             f"{pat!r} -- binario VULNERABLE")
                step(f"*** VERIFICADO: patron de crash {pat!r} en salida ***")
                return res

        # 5) Sin crash ni patron: no confirmado
        res.detail = (
            f"PoC ejecutado (exit={exit_code}) pero sin signal de crash ni patron reconocido"
            + (" -- posiblemente la imagen ya tiene el parche" if exit_code == 0 else
               " -- revisar poc_cmd o crash_patterns para esta arquitectura/version")
        )
        step("PoC no produjo crash reconocible")
        return res

    finally:
        # Matar y limpiar el contenedor siempre
        try:
            subprocess.run(["docker", "rm", "-f", container_id],
                           capture_output=True, timeout=15)
        except (subprocess.SubprocessError, OSError):
            pass
        step("contenedor efimero eliminado")


def verify_binary_crash_via_dockerfile(
    dockerfile_body: str,
    poc_cmd: str,
    crash_patterns: Optional[List[str]] = None,
    patched_patterns: Optional[List[str]] = None,
    setup_cmds: Optional[List[str]] = None,
    privileged: bool = False,
    timeout_seconds: int = 30,
    timeout_means_vulnerable: bool = False,
    on_step: Optional[Callable[[str], None]] = None,
    budget_s: float = 600.0,
    no_cache: bool = False,
) -> WpVerifyResult:
    """Como verify_binary_crash_in_docker, pero CONSTRUYE la imagen localmente a partir de un
    Dockerfile generado en tiempo de ejecucion. Permite instalar una version EXACTA de un
    paquete del sistema (p.ej. sudo 1.8.31p1-1ubuntu1 desde los archives de Ubuntu/Debian)
    cuando la imagen base siempre tiene la version parcheada.

    dockerfile_body: contenido COMPLETO del Dockerfile (sin las instrucciones FROM iniciales --
                     debe incluir FROM). Por ejemplo:
                     'FROM ubuntu:20.04\\nRUN apt-get update && apt-get install -y sudo=1.8.31p1-1ubuntu1'

    setup_cmds: ver verify_binary_crash_in_docker -- esta funcion lo delega tal cual a esa, pero
                     antes NO lo exponia en absoluto (bug real, confirmado en vivo investigando
                     CVE-2014-0160/Heartbleed): para una CVE con forma de SERVICIO de red (no un
                     parser/CLI que crashea con un fichero de entrada), poc_cmd necesita algo
                     YA escuchando a lo que conectarse -- sin setup_cmds no habia forma de
                     arrancar ese servicio en background ANTES del PoC, asi que
                     'openssl s_client -connect 127.0.0.1:443 ...' siempre fallaba con
                     Connection refused (nada escuchaba). Patron esperado en setup_cmds para
                     arrancar un servicio: `comando & sleep 1` (el '&' lo manda a background
                     DENTRO del mismo `docker exec`, que por lo demas es sincrono; el sleep da
                     tiempo a que el puerto este listo antes del siguiente comando/del PoC).

    no_cache: pasa '--no-cache' a 'docker build'. Por defecto False (reusar la cache de capas
                     de Docker es deseable para un Dockerfile de apt-install, rapido y
                     determinista). Bug real encontrado en vivo probando la autonomia completa
                     del pipeline contra CVE-2026-50811 (FreeType) varias veces seguidas: el
                     Dockerfile de build-desde-fuente (ver _build_from_source_dockerfile en
                     auto_chain.py) usa '|| true' genericamente en cada paso de configure/make/
                     install para tolerar proyectos sin ese target/herramienta -- si en una
                     ejecucion ANTERIOR alguno de esos pasos fallo de verdad (p.ej. un git
                     clone con un hipo de red transitorio), la capa resultante SIGUE
                     devolviendo exit 0 (gracias al '|| true') y Docker la cachea como exitosa
                     para siempre, mientras el Dockerfile no cambie -- cada ejecucion POSTERIOR
                     de la MISMA CVE reutiliza esa capa rota indefinidamente, un falso negativo
                     silencioso que nunca se autocorrige (confirmado: 'docker builder prune -af'
                     + una build limpia manual con el mismo Dockerfile si compilo freetype
                     correctamente). El caller de build-desde-fuente pasa no_cache=True por
                     esta misma razon -- el coste (una build completa en frio en vez de
                     reusar capas, ~1-3 min extra) es aceptable frente a una CVE que nunca mas
                     podria verificarse de otra forma."""
    step = on_step or (lambda _m: None)
    res = WpVerifyResult()

    if not _docker_daemon_ok():
        res.detail = "Docker no disponible"
        res.limitations.append("se necesita Docker para construir la imagen vulnerable")
        return res

    build_dir = tempfile.mkdtemp(prefix="binoracle_binaryverify_build_")
    image_tag = f"binoracle-binaryverify-{_token()}"
    try:
        dockerfile_path = os.path.join(build_dir, "Dockerfile")
        with open(dockerfile_path, "w") as fh:
            fh.write(textwrap.dedent(dockerfile_body).strip() + "\n")

        step(f"construyendo imagen Docker con el binario vulnerable ({image_tag})...")
        try:
            # Confirmado en vivo (CVE-2026-15520, LibreDWG, estrategia de build-desde-fuente
            # real de auto_chain.py): el techo fijo de 300s aqui era correcto para un
            # Dockerfile de apt-install (rapido), pero demasiado estrecho para clonar +
            # autoconf/automake + ./configure + make -j4 un proyecto C real bajo emulacion
            # linux/amd64 (QEMU en Apple Silicon) -- un build real que SI habria terminado
            # (confirmado a mano, ~200-250s) aborto aqui por TimeoutExpired. Subido a 900s de
            # techo: nunca reduce el comportamiento para un caller con budget_s pequeno (sigue
            # acotado por budget_s * 0.5 igual que antes), solo deja que un caller que
            # explicitamente pasa un budget_s mayor (como la estrategia de build-desde-fuente,
            # que SABE que un build real puede tardar varios minutos) aproveche mas tiempo.
            r_build = subprocess.run(
                ["docker", "build", "--platform", "linux/amd64"]
                + (["--no-cache"] if no_cache else [])
                + ["-t", image_tag, build_dir],
                capture_output=True, text=True, errors="replace",
                timeout=min(900, budget_s * 0.5),
            )
        except (subprocess.SubprocessError, OSError) as e:
            step(f"build abortado: {type(e).__name__}")
            res.detail = f"docker build no pudo completarse ({type(e).__name__})"
            return res
        if r_build.returncode != 0:
            step(f"build fallo (codigo {r_build.returncode})")
            res.detail = "docker build fallo -- Dockerfile invalido o paquete no disponible"
            res.evidence["build_stderr"] = (r_build.stderr or "")[-1000:]
            return res

        step(f"imagen {image_tag} construida -- ejecutando verificacion")
        return verify_binary_crash_in_docker(
            docker_image=image_tag,
            poc_cmd=poc_cmd,
            crash_patterns=crash_patterns,
            patched_patterns=patched_patterns,
            setup_cmds=setup_cmds,
            privileged=privileged,
            timeout_seconds=timeout_seconds,
            timeout_means_vulnerable=timeout_means_vulnerable,
            on_step=on_step,
            budget_s=budget_s * 0.5,
        )
    finally:
        # Limpiar imagen construida
        try:
            subprocess.run(["docker", "rmi", "-f", image_tag],
                           capture_output=True, timeout=15)
        except (subprocess.SubprocessError, OSError):
            pass
        import shutil
        shutil.rmtree(build_dir, ignore_errors=True)
        step("imagen temporal eliminada")
