"""Regresión para el watchdog F27 (SIGALRM) en `run_full_chain()`
(binoracle/workflows/auto_chain.py), diagnosticado el 2026-12-11.

ROOT CAUSE (dos partes, confirmadas en vivo leyendo el codigo fuente antes de
este fix):

1. `result = ChainResult(cve_id=cve_id)` se crea ANTES de armar el watchdog
   `signal.alarm()`, y el unico cleanup/persistencia -- restaurar el handler
   SIGALRM anterior y llamar a `_save_chain_to_history(result)` -- vive al
   final de la funcion (~1700 lineas mas abajo), SIN que el cuerpo de la
   funcion este envuelto en try/finally. Si la alarma dispara, el
   `TimeoutError` que lanza `_f27_handler` se propaga directo fuera de
   `run_full_chain`, saltandose `_save_chain_to_history(result)` -- todo el
   progreso/evidencia acumulado en `result` hasta ese punto se pierde, nunca
   se persiste en `~/.binoracle/history/`.

2. Peor: `TimeoutError` es subclase de `Exception`, y esta funcion tiene
   muchos bloques `except Exception: pass`. Si la alarma dispara dentro de
   uno de esos bloques, la excepcion se traga en silencio -- la
   investigacion sigue corriendo sin alarma rearmada (el handler ya hizo
   `alarm(0)` al auto-desinstalarse), derrotando el presupuesto de tiempo
   sin dejar ningun rastro.

Una sesion anterior juzgo reindentar las ~1600 lineas del cuerpo en un unico
try/finally demasiado riesgoso para un fix quirurgico, y solo anadio la
mitigacion parcial de que el propio handler se auto-desinstala (alarm(0) +
restaurar el handler viejo) antes de lanzar -- eso evita el re-entrancy del
handler pero no arregla ninguno de los dos problemas de arriba.

FIX (minimo, sin reindentar nada): dentro de `_f27_handler`, justo antes de
lanzar `TimeoutError`, ahora:
  - marca `result.timed_out = True` (nuevo campo en `ChainResult`), y
  - llama a `_save_chain_to_history(result)` (best-effort, dentro de un
    try/except ya existente).

`result` es una closure variable visible dentro de `_f27_handler` (definido
despues de `result = ChainResult(...)` en el mismo scope de funcion), y
`_save_chain_to_history()` es overwrite-based / idempotente (keyed por
`cve_id`, escribe a `~/.binoracle/history/chain_{slug}.json`), asi que
llamarla aqui y otra vez al final (si se alcanza) es seguro: el guardado
final simplemente sobreescribe con datos mas completos. Esto resuelve el
problema 1 directamente, y resuelve el problema 2 de la unica forma segura
sin tocar los `except Exception: pass` existentes: aunque el TimeoutError se
trague mas abajo, el registro YA se persistio con `timed_out=True` en el
momento exacto en que la alarma disparo, asi que el historial nunca miente
sobre si el run respeto su presupuesto de tiempo.

Este test invoca `_f27_handler` directamente (como si la señal hubiera
disparado), sin esperar una alarma real de 25 minutos: monkeypatchea
`signal.signal` para capturar la referencia al handler que `run_full_chain`
instala, interrumpe la ejecucion justo despues (via una excepcion centinela
que no es AttributeError/OSError/ValueError, asi que no la traga el
`except` que envuelve esa instalacion), y luego llama al handler capturado
a mano con un `_save_chain_to_history` espia para comprobar que persiste
`result` con `timed_out=True` ANTES de lanzar `TimeoutError`.
"""
import signal

import pytest

from binoracle.workflows import auto_chain


class _StopAfterSignalInstall(Exception):
    """Excepcion centinela: no es AttributeError/OSError/ValueError, asi que
    atraviesa limpio el `except (AttributeError, OSError, ValueError): pass`
    que envuelve la instalacion del watchdog F27 y sale de run_full_chain
    sin ejecutar el resto de la cadena (que requeriria red/Docker/etc)."""


class _StubLLM:
    """Stub minimo: basta con que no sea None para que run_full_chain se
    salte el watchdog de disponibilidad de Ollama (F30) y el constructor
    real de backend/fast-backend."""

    model = "stub"


def _capture_f27_handler(monkeypatch):
    """Arranca run_full_chain() lo justo para que instale el watchdog F27,
    captura la referencia real a `_f27_handler`, y aborta antes de que la
    cadena intente hacer nada mas (red, Docker, LLM real, etc)."""
    captured = {}

    def _fake_signal(sig, handler):
        if sig == signal.SIGALRM:
            captured["handler"] = handler
        raise _StopAfterSignalInstall()

    monkeypatch.setattr(signal, "signal", _fake_signal)

    with pytest.raises(_StopAfterSignalInstall):
        auto_chain.run_full_chain(
            "CVE-2024-99999",
            config={},
            llm=_StubLLM(),
            fast_llm=_StubLLM(),
        )

    assert "handler" in captured, (
        "run_full_chain no llego a instalar el watchdog F27 "
        "(signal.signal nunca se llamo con SIGALRM) -- el test no puede "
        "seguir sin la referencia real al handler"
    )
    return captured["handler"]


def test_f27_handler_saves_history_and_marks_timed_out_before_raising(monkeypatch):
    """Post-fix: cuando la alarma F27 dispara, el handler debe persistir
    `result` (con `timed_out=True`) ANTES de lanzar TimeoutError -- no
    despues, no nunca."""
    handler = _capture_f27_handler(monkeypatch)

    # El propio handler, al auto-desinstalarse, vuelve a llamar a
    # signal.signal(SIGALRM, _old_handler) -- ya no nos interesa capturar
    # nada ahi, solo que no reviente (en ejecucion real tampoco revienta:
    # esa llamada esta dentro de su propio try/except Exception: pass).
    monkeypatch.setattr(signal, "signal", lambda *a, **kw: None)

    saved = {}

    def _fake_save(result):
        saved["cve_id"] = result.cve_id
        saved["timed_out"] = getattr(result, "timed_out", None)

    monkeypatch.setattr(auto_chain, "_save_chain_to_history", _fake_save)

    with pytest.raises(TimeoutError):
        handler(signal.SIGALRM, None)

    assert saved.get("cve_id") == "CVE-2024-99999", (
        "el handler no persistio el `result` real de la cadena en curso "
        "(closure variable) antes de lanzar TimeoutError"
    )
    assert saved.get("timed_out") is True, (
        "el handler no marco result.timed_out=True antes de persistir -- "
        "el registro de historial no reflejaria honestamente que la "
        "investigacion exceedio su presupuesto de tiempo"
    )


def test_f27_handler_save_is_best_effort_and_still_raises(monkeypatch):
    """Si _save_chain_to_history() explota (no deberia, es idempotente, pero
    el handler corre en contexto de señal -- cualquier excepcion ahi debe
    tragarse), el handler debe seguir lanzando TimeoutError igual."""
    handler = _capture_f27_handler(monkeypatch)
    monkeypatch.setattr(signal, "signal", lambda *a, **kw: None)

    def _boom(result):
        raise RuntimeError("disco lleno, red caida, lo que sea")

    monkeypatch.setattr(auto_chain, "_save_chain_to_history", _boom)

    with pytest.raises(TimeoutError):
        handler(signal.SIGALRM, None)


def test_chain_result_timed_out_defaults_to_false():
    """El nuevo campo no debe afectar corridas normales: por defecto False,
    y compatible con la forma de construccion existente (solo `cve_id=`)."""
    from binoracle.workflows.auto_chain import ChainResult

    result = ChainResult(cve_id="CVE-2024-00001")
    assert result.timed_out is False
