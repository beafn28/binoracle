"""Tests para `_CRASH_EXIT_CODES`/`_CRASH_SIGNAL_NAMES` (binoracle/workflows/binaryverify.py).

Regresion real, encontrada buscando candidatos para CVE-2026-75466 (libjpeg-turbo,
division-by-zero en alloc_sarray -> SIGFPE): el exit code listado para SIGFPE era 138, que
nunca fue correcto -- el exit code de una señal es 128 + el numero de señal POSIX, y SIGFPE es
la señal 8 (128+8=136), no 10 (138 es en realidad SIGUSR1). Con el valor erroneo, un PoC real
que de verdad disparase un SIGFPE (division por cero, overflow de entero con ciertos flags)
habria degradado siempre a 'no confirmado' sin que nada en el codigo lo señalara -- un falso
negativo silencioso de la misma familia que los bugs de infraestructura ya documentados en
ROADMAP.md (make install, libpcre2-dev, git submodules), solo que aqui en el propio oraculo de
deteccion de crash en vez de en el Dockerfile de build.

Nota de fusion (2026-12-22): una sesion concurrente corrigio, en paralelo e independientemente,
que 137 (SIGKILL) y 131 (SIGQUIT) NUNCA debieron estar en este set -- ambas señales pueden
llegar DESDE FUERA del proceso (OOM-killer, --pids-limit, un `docker kill` externo), nunca
porque el binario corrompio memoria. Los dos arreglos (el de SIGFPE aqui, el de SIGKILL/SIGQUIT
en la otra sesion) se fusionaron sin conflicto semantico real: ambos tocaban el mismo
diccionario pero corregian problemas distintos y compatibles."""
from binoracle.workflows.binaryverify import (
    _CRASH_EXIT_CODES, _CRASH_SIGNAL_NAMES, _EXCLUDED_NON_MEMORY_SIGNAL_CODES,
)


def test_sigfpe_exit_code_is_136_not_138():
    assert 136 in _CRASH_EXIT_CODES, (
        "SIGFPE es la señal 8 (128+8=136) -- 138 (128+10) es SIGUSR1, nunca SIGFPE")
    assert 138 not in _CRASH_EXIT_CODES, (
        "138 es el exit code de SIGUSR1, no de SIGFPE -- no deberia tratarse como crash")


def test_common_crash_signals_are_all_present():
    # SIGILL(4)->132, SIGABRT(6)->134, SIGBUS(7)->135, SIGFPE(8)->136, SIGSEGV(11)->139 --
    # las cinco señales de corrupcion de memoria/aritmetica invalida ENTREGADAS AL PROPIO
    # PROCESO. SIGKILL(137)/SIGQUIT(131) se comprueban aparte: deliberadamente EXCLUIDAS.
    for code in (132, 134, 135, 136, 139):
        assert code in _CRASH_EXIT_CODES, f"exit code {code} deberia tratarse como crash"


def test_sigkill_and_sigquit_are_excluded_not_treated_as_crash():
    # 137 (SIGKILL) y 131 (SIGQUIT) pueden llegar desde FUERA del proceso (OOM-killer,
    # --pids-limit, un 'docker kill' externo) -- nunca porque el binario corrompio memoria.
    # Tratarlos como crash confirmaria falsos positivos por agotamiento de recursos.
    for code in (131, 137):
        assert code not in _CRASH_EXIT_CODES, (
            f"exit code {code} no deberia tratarse como crash de corrupcion de memoria")
        assert code in _EXCLUDED_NON_MEMORY_SIGNAL_CODES


def test_signal_names_cover_every_crash_exit_code():
    # Cada exit code en _CRASH_EXIT_CODES debe tener un nombre de señal legible correcto --
    # si alguno falta, el mensaje de detalle cae al generico 'signal-<N>' en vez del nombre
    # real, lo cual no rompe la verificacion pero empeora el reporte.
    for code in _CRASH_EXIT_CODES:
        assert code in _CRASH_SIGNAL_NAMES, f"falta el nombre de señal para exit code {code}"
    assert _CRASH_SIGNAL_NAMES[136] == "SIGFPE"
    assert _CRASH_SIGNAL_NAMES[134] == "SIGABRT"
    assert _CRASH_SIGNAL_NAMES[139] == "SIGSEGV"
