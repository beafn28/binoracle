"""Regresion: llamadas a subprocess que invocan la CLI de docker deben capturar OSError
(binario docker ausente/exec fallido, daemon caido a mitad) ademas de TimeoutExpired, y
degradar a un fallback tipado (segun el contrato de retorno de cada funcion) en vez de
propagar la excepcion sin capturar hasta el llamador.

Mismo patron ya arreglado en los commits 02c94c1c (fmtstring.py/controller.py) y 35f00e1e
(dockerfetch.py): un `docker info`/`docker inspect`/`docker cp`/`docker run` crudo cuyo
`except` solo cubria `subprocess.TimeoutExpired` dejaba pasar `OSError` sin capturar.

Esta auditoria (2026-12-11) encontro el MISMO hueco (TimeoutExpired capturado, OSError no) en
otros 8 sitios repartidos en 5 modulos -- todos con el mismo origen: un chequeo preliminar de
"esta docker disponible/la imagen existe" copiado entre modulos (_sandbox.py/authbypass.py/
dynamictrace.py comparten el comentario "Mismo patron que _docker_image_ok() en _sandbox.py")
que nunca incluyo OSError desde el principio, mas el propio "docker run" en _sandbox.py/
autoheap.py/poc_pipeline.py que copio el mismo except incompleto.

Cada test monkeypatchea subprocess.run para lanzar OSError (simulando un daemon Docker que
muere a mitad, o el binario que desaparece entre el shutil.which() y la llamada real -- TOCTOU)
y confirma que la funcion devuelve su fallback tipado en vez de dejar que la excepcion suba."""
from __future__ import annotations

import subprocess
import sys

import binoracle.workflows.autoheap  # noqa: F401 -- import for its side effect (populates
# sys.modules), see below for why the module is then fetched from there instead of aliased
# directly on this import line.
from binoracle.workflows import _sandbox, authbypass, binaryverify, cve_agent, dynamictrace, poc_pipeline

# `binoracle.workflows.__init__` does `from .autoheap import autoheap, render_heap`, which
# rebinds the PACKAGE ATTRIBUTE `binoracle.workflows.autoheap` to the FUNCTION, shadowing the
# submodule -- and `import a.b.c as x` resolves `x` via that same attribute (`a.b.c`), not via
# `sys.modules["a.b.c"]`, so even `import binoracle.workflows.autoheap as autoheap` ends up
# bound to the function, not the module (confirmed live: `type(autoheap)` was `function`).
# Fetching it from `sys.modules` by its dotted name sidesteps the shadowed attribute and gets
# the real module, so `autoheap.shutil`/`autoheap.subprocess` below can be monkeypatched.
autoheap = sys.modules["binoracle.workflows.autoheap"]


class _FakeDockerDeadError(OSError):
    pass


def _raise_docker_dead(*_args, **_kwargs):
    raise _FakeDockerDeadError("docker daemon crashed mid-call (mock)")


# ── _sandbox.py ────────────────────────────────────────────────────────────────

def test_docker_image_ok_oserror_degrades_to_false(monkeypatch):
    monkeypatch.setattr(_sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(_sandbox.subprocess, "run", _raise_docker_dead)
    assert _sandbox._docker_image_ok() is False


def test_run_bash_docker_oserror_returns_docker_error_marker(monkeypatch, tmp_path):
    binary = tmp_path / "target.bin"
    binary.write_bytes(b"\x7fELF")
    monkeypatch.setattr(_sandbox, "_docker_image_ok", lambda *a, **k: True)
    monkeypatch.setattr(_sandbox.subprocess, "run", _raise_docker_dead)
    engine, out = _sandbox.run_bash(str(binary), "echo hi")
    assert engine == "docker"
    assert "docker error" in out


def test_run_bash_generic_docker_oserror_returns_docker_error_marker(monkeypatch, tmp_path):
    monkeypatch.setattr(_sandbox, "_docker_image_ok", lambda *a, **k: True)
    monkeypatch.setattr(_sandbox.subprocess, "run", _raise_docker_dead)
    engine, out = _sandbox.run_bash_generic(str(tmp_path), "echo hi")
    assert engine == "docker"
    assert "docker error" in out


def test_run_driver_docker_oserror_sets_output_instead_of_raising(monkeypatch, tmp_path):
    binary = tmp_path / "target.bin"
    binary.write_bytes(b"\x7fELF")
    monkeypatch.setattr(_sandbox, "_docker_image_ok", lambda *a, **k: True)
    monkeypatch.setattr(_sandbox.subprocess, "run", _raise_docker_dead)
    result = _sandbox.run_driver(str(binary), "print('driver')", ".drv_test.py")
    assert result["ok"] is True
    assert result["engine"] == "docker"
    assert "docker error" in result["output"]


def test_run_driver_uses_a_unique_filename_per_call_not_a_fixed_shared_one(
        monkeypatch, tmp_path):
    """Candidato a arreglo (no confirmado localmente -- este host no tiene Linux/Docker
    nativo, asi que el escenario real solo se puede observar en CI) para el flake
    documentado de test_chainanalyzer_format_string_driver_handles_pie: dos llamadas
    consecutivas con el MISMO tmpname en el MISMO directorio (el patron real -- la variante
    no-PIE y la PIE de la misma clase de driver) deben escribir en rutas DISTINTAS, nunca
    reusar el mismo nombre de fichero fisico back-to-back, para descartar una posible cache
    de montaje de volumen de Docker por ruta de host bajo reescritura muy seguida."""
    binary = tmp_path / "target.bin"
    binary.write_bytes(b"\x7fELF")
    monkeypatch.setattr(_sandbox, "_docker_image_ok", lambda *a, **k: True)
    seen_paths = []

    def fake_run(cmd, **kwargs):
        # El comando bash dentro del contenedor referencia el fichero por su nombre dentro
        # de -v d:/w -- extraerlo de ahi para confirmar que es distinto cada vez.
        bash_script = cmd[-1]
        seen_paths.append(bash_script)
        class _R:
            stdout = "NOT_VERIFIED\n"
            stderr = ""
        return _R()
    monkeypatch.setattr(_sandbox.subprocess, "run", fake_run)

    _sandbox.run_driver(str(binary), "print('driver')", ".binoracle_fmt.py")
    _sandbox.run_driver(str(binary), "print('driver')", ".binoracle_fmt.py")
    assert len(seen_paths) == 2
    assert seen_paths[0] != seen_paths[1], (
        "dos llamadas seguidas con el mismo tmpname no deben reusar la misma ruta fisica "
        f"de fichero: {seen_paths}")
    # El fichero debe haberse borrado tras cada llamada (finally: os.unlink), no quedarse
    # acumulando ficheros .binoracle_fmt.py.* en el directorio de ejemplos reales.
    assert not list(tmp_path.glob(".binoracle_fmt.py*"))


# ── authbypass.py ─────────────────────────────────────────────────────────────

def test_try_credential_bypass_image_inspect_oserror_returns_note(monkeypatch):
    monkeypatch.setattr(authbypass.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(authbypass.subprocess, "run", _raise_docker_dead)
    attempt = authbypass.try_credential_bypass("/nonexistent/binary", "admin123")
    assert attempt.ran is False
    assert "docker image inspect fallo" in attempt.note


# ── dynamictrace.py ────────────────────────────────────────────────────────────

def test_dynamic_trace_image_inspect_oserror_returns_note(monkeypatch):
    monkeypatch.setattr(dynamictrace.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(dynamictrace.subprocess, "run", _raise_docker_dead)
    trace = dynamictrace.dynamic_trace("/nonexistent/binary")
    assert "docker image inspect fallo" in trace.note


# ── autoheap.py ────────────────────────────────────────────────────────────────

def test_autoheap_docker_run_oserror_does_not_crash(monkeypatch, tmp_path):
    binary = tmp_path / "target.bin"
    binary.write_bytes(b"\x7fELF")
    monkeypatch.setattr(autoheap.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(autoheap.subprocess, "run", _raise_docker_dead)
    result = autoheap.autoheap(str(binary))
    assert result["ok"] is True
    assert result["confirmed"] is False


# ── poc_pipeline.py ────────────────────────────────────────────────────────────

def _fake_subprocess_run_for_poc_pipeline(cmd, **_kwargs):
    if cmd[:2] == ["docker", "ps"]:
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    if cmd[:2] == ["docker", "run"]:
        raise _FakeDockerDeadError("docker daemon crashed mid-call (mock)")
    raise AssertionError(f"unexpected subprocess.run call in test: {cmd}")


def test_run_poc_in_sandbox_docker_run_oserror_does_not_crash(monkeypatch, tmp_path):
    staged = poc_pipeline.StagedPoc(ok=True, local_dir=str(tmp_path))
    monkeypatch.setattr(poc_pipeline.shutil, "which", lambda name: "/usr/bin/docker")
    # poc_pipeline.run_poc_in_sandbox() does `from . import _sandbox` as a LOCAL import inside
    # the function body, not a module-level attribute of poc_pipeline -- it re-fetches the
    # same cached module object from sys.modules on every call, so patching the module here
    # (imported directly above) reaches it too.
    monkeypatch.setattr(_sandbox, "_docker_image_ok", lambda *a, **k: True)
    monkeypatch.setattr(poc_pipeline.subprocess, "run", _fake_subprocess_run_for_poc_pipeline)

    result = poc_pipeline.run_poc_in_sandbox(
        staged, lab_target_container="fake_container_id",
        run_cmd_candidates=["python3 exploit.py"],
    )
    assert result.ok is False
    assert "docker error" in result.detail


# ── binaryverify.py ────────────────────────────────────────────────────────────
# verify_binary_crash_in_docker() had THREE unguarded docker subprocess call sites (launch,
# setup_cmds exec loop, PoC exec) -- confirmed via AST analysis that its only two callers
# (cve_agent.py's verify_binary_crash_via_dockerfile/_in_docker dispatch) have ZERO enclosing
# try/except, so an uncaught OSError here used to crash investigate_cve() entirely, same
# severity as the already-fixed fmtstring/controller/dockerfetch bugs.

def test_verify_binary_crash_in_docker_launch_oserror_returns_detail(monkeypatch):
    monkeypatch.setattr(binaryverify, "_docker_daemon_ok", lambda *a, **k: True)
    monkeypatch.setattr(binaryverify, "_run", _raise_docker_dead)
    res = binaryverify.verify_binary_crash_in_docker("ubuntu:20.04", "echo hi")
    assert res.verified is False
    assert "no se pudo arrancar el contenedor" in res.detail


def _fake_run_launch_ok(cmd, **_kwargs):
    if cmd[:2] == ["docker", "run"]:
        return subprocess.CompletedProcess(cmd, 0, stdout="fake_container_id\n", stderr="")
    raise AssertionError(f"unexpected _run() call in test: {cmd}")


def _fake_run_launch_ok_then_exec_dead(cmd, **_kwargs):
    if cmd[:2] == ["docker", "run"]:
        return subprocess.CompletedProcess(cmd, 0, stdout="fake_container_id\n", stderr="")
    if cmd[:2] == ["docker", "exec"]:
        raise _FakeDockerDeadError("docker daemon crashed mid-call (mock)")
    raise AssertionError(f"unexpected _run() call in test: {cmd}")


def test_verify_binary_crash_in_docker_setup_cmd_oserror_returns_detail(monkeypatch):
    monkeypatch.setattr(binaryverify, "_docker_daemon_ok", lambda *a, **k: True)
    monkeypatch.setattr(binaryverify, "_run", _fake_run_launch_ok_then_exec_dead)
    res = binaryverify.verify_binary_crash_in_docker(
        "ubuntu:20.04", "echo hi", setup_cmds=["apt-get install -y foo"])
    assert res.verified is False
    assert "comando de setup" in res.detail


def _fake_subprocess_run_for_binaryverify(cmd, **_kwargs):
    if cmd[:2] == ["docker", "rm"]:
        # cleanup in the `finally` block -- already guarded upstream, let it succeed quietly.
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
    raise _FakeDockerDeadError("docker daemon crashed mid-call (mock)")


def test_verify_binary_crash_in_docker_poc_exec_oserror_returns_detail(monkeypatch):
    monkeypatch.setattr(binaryverify, "_docker_daemon_ok", lambda *a, **k: True)
    monkeypatch.setattr(binaryverify, "_run", _fake_run_launch_ok)
    monkeypatch.setattr(binaryverify.subprocess, "run", _fake_subprocess_run_for_binaryverify)
    res = binaryverify.verify_binary_crash_in_docker("ubuntu:20.04", "echo hi")
    assert res.verified is False
    assert "docker exec fallo ejecutando el PoC" in res.detail


# ── cve_agent.py ───────────────────────────────────────────────────────────────
# _docker_self_repair() had SEVEN fully unguarded docker subprocess.run call sites (inspect,
# logs, port, start x4). Currently DEAD CODE (no callers anywhere in the codebase as of this
# audit), so no live crash risk today -- but it is the identical bug pattern, so it is
# hardened for consistency and so a future caller doesn't inherit the bug silently.

def test_docker_self_repair_oserror_does_not_crash(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _raise_docker_dead)
    result = cve_agent._docker_self_repair(
        "fake_container", step=lambda *a, **k: None, max_attempts=1)
    assert result is False
