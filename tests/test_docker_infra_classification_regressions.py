"""Regresion de un code-review de alto esfuerzo (2026-12-11) sobre los commits
2fd4881b/abc08a56/3fa0c25e (guards de OSError en subprocess de docker, "docker-subprocess-
OSError-guard"): esos commits anadieron captura de OSError/SubprocessError en varios call
sites de docker que antes dejaban propagar la excepcion -- correcto -- pero varios chequeos
AGUAS ABAJO que clasifican infraestructura-no-disponible fueron escritos ANTES de que esos
guards existieran, y solo reconocian la señal VIEJA de la era-crash (un substring concreto o
un returncode), no la forma NUEVA del fallback que esos guards ahora devuelven. Resultado: un
daemon Docker caido a mitad de ejecucion se clasificaba como "exito limpio" o como "intento
fallido ordinario" en vez de "infraestructura no disponible" -- exactamente la clase de bug
que este archivo reproduce y fija, uno por caso.

Los 3 casos (ver CAMPAIGN_2026-12-05.md, entrada 2026-12-11 posterior a esta):

  1. poc_pipeline.py:~350 (rama SIN lab_target_container de run_poc_in_sandbox): el chequeo
     heuristico de infraestructura solo miraba el texto viejo del daemon ("Cannot connect to
     the Docker daemon"), nunca el nuevo "[docker error: ...]" que _sandbox.run_bash_generic
     devuelve tras capturar OSError -> returncode=0/res.ok=True, un PoC que nunca corrio se
     reportaba como exito.

  2. binaryverify.py:~133 (verify_binary_crash_in_docker, catch de OSError al arrancar el
     contenedor) + cve_agent.py:~26204 (chequeo _image_not_found que lee ese resultado): el
     detail text del OSError era IDENTICO al de "la imagen docker_image no existe en Docker
     Hub", asi que un daemon muerto disparaba el mismo fallback costoso de reconstruir un
     Dockerfile via LLM que una imagen genuinamente inexistente.

  3. poc_pipeline.py:~315-332 (rama CON lab_target_container de run_poc_in_sandbox): el catch
     de OSError deja out="[docker error: ...]" pero el guard de infraestructura de la linea
     siguiente tampoco reconocia ese texto, asi que res.available se quedaba en su default
     True y el bucle de run_cmd_candidates seguia reintentando contra un daemon ya muerto.

Fix comun a los 3: un helper compartido `_sandbox.is_docker_infra_error()` que reconoce AMBAS
formas (el texto viejo del daemon y el nuevo "[docker error: ...]"), usado en los dos guards de
poc_pipeline.py; y un marcador explicito `evidence["infra_error"]` en binaryverify.py mas un
helper `binaryverify.is_image_not_found()` que lo excluye, usado por cve_agent.py en vez de
re-derivar el chequeo de substrings el mismo."""
from __future__ import annotations

import subprocess

from binoracle.workflows import _sandbox, binaryverify, poc_pipeline


class _FakeDockerDeadError(OSError):
    pass


def _raise_docker_dead(*_args, **_kwargs):
    raise _FakeDockerDeadError("docker daemon crashed mid-call (mock)")


# ── Caso 1: poc_pipeline.run_poc_in_sandbox, rama SIN lab_target_container ────────────────────

def test_nonlab_docker_oserror_is_not_reported_as_clean_success(monkeypatch, tmp_path):
    """Caller-visible: result.ok debe ser False cuando el daemon muere a mitad del "docker run"
    dentro de run_bash_generic -- antes de este fix, el heuristico de returncode solo
    reconocia el texto viejo del daemon y el "[docker error: ...]" nuevo colaba como
    returncode=0 (exito limpio de un PoC que nunca se ejecuto)."""
    staged = poc_pipeline.StagedPoc(ok=True, local_dir=str(tmp_path))
    monkeypatch.setattr(_sandbox, "_docker_image_ok", lambda *a, **k: True)
    monkeypatch.setattr(_sandbox.subprocess, "run", _raise_docker_dead)

    result = poc_pipeline.run_poc_in_sandbox(
        staged, lab_target_container="", run_cmd_candidates=["python3 exploit.py"],
    )

    assert result.ok is False, (
        "a docker-daemon crash mid-run must not be reported as a clean PoC success"
    )
    assert "docker error" in result.detail


# ── Caso 3: poc_pipeline.run_poc_in_sandbox, rama CON lab_target_container ────────────────────

def test_labcontainer_docker_oserror_marks_result_unavailable(monkeypatch, tmp_path):
    """Caller-visible: result.available debe ser False (no el default True) cuando el daemon
    muere a mitad del "docker run" compartiendo red con el lab -- antes de este fix, el guard
    de infraestructura de esa rama no reconocia "[docker error: ...]" y el fallo caia por el
    hueco, dejando available=True y al motor reintentando run_cmd_candidates contra un daemon
    ya muerto en vez de parar y clasificarlo como infraestructura no disponible."""
    staged = poc_pipeline.StagedPoc(ok=True, local_dir=str(tmp_path))
    monkeypatch.setattr(poc_pipeline.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(_sandbox, "_docker_image_ok", lambda *a, **k: True)
    monkeypatch.setattr(poc_pipeline.subprocess, "run", _raise_docker_dead)

    result = poc_pipeline.run_poc_in_sandbox(
        staged, lab_target_container="fake_container_id",
        run_cmd_candidates=["python3 exploit.py"],
    )

    assert result.available is False, (
        "a dead docker daemon must be classified as infra-unavailable, not a failed attempt "
        "the engine keeps retrying"
    )


# ── Caso 2: binaryverify.is_image_not_found() / cve_agent.py's _image_not_found ───────────────

def test_binaryverify_daemon_dead_is_not_classified_as_image_not_found(monkeypatch):
    """Caller-visible: is_image_not_found() (exactamente lo que cve_agent.py usa para decidir
    si vale la pena pedirle al LLM un Dockerfile de reemplazo) debe devolver False cuando el
    fallo fue el daemon muriendo a mitad del arranque del contenedor -- antes de este fix, el
    detail text de ese caso era identico al de una imagen genuinamente inexistente y disparaba
    el mismo fallback costoso por un hipo de infraestructura transitorio."""
    monkeypatch.setattr(binaryverify, "_docker_daemon_ok", lambda *a, **k: True)
    monkeypatch.setattr(binaryverify, "_run", _raise_docker_dead)

    bvr = binaryverify.verify_binary_crash_in_docker("ubuntu:20.04", "echo hi")

    assert bvr.evidence.get("infra_error") is True
    assert binaryverify.is_image_not_found(bvr) is False, (
        "a dead/unreachable docker daemon must not be classified the same as a genuinely "
        "missing docker image"
    )


def _fake_run_launch_pull_failed(cmd, **_kwargs):
    if cmd[:2] == ["docker", "run"]:
        return subprocess.CompletedProcess(
            cmd, 1, stdout="",
            stderr="Unable to find image 'binoracle/nonexistent:tag' locally")
    raise AssertionError(f"unexpected _run() call in test: {cmd}")


def test_binaryverify_genuine_missing_image_still_classified_as_image_not_found(monkeypatch):
    """Control: a genuinely missing docker_image (pull failure, non-zero launch returncode,
    no infra_error marker) must still be classified True -- the fix must not have swallowed
    the real case it exists to detect."""
    monkeypatch.setattr(binaryverify, "_docker_daemon_ok", lambda *a, **k: True)
    monkeypatch.setattr(binaryverify, "_run", _fake_run_launch_pull_failed)

    bvr = binaryverify.verify_binary_crash_in_docker("binoracle/nonexistent:tag", "echo hi")

    assert bvr.evidence.get("infra_error") is None
    assert binaryverify.is_image_not_found(bvr) is True


def test_build_error_means_image_missing_ignores_an_unrelated_copy_failure():
    # Bug real GRAVE confirmado en vivo, dos veces (CVE-2017-5638/Apache Struts con la
    # imagen base 'tomcat:9.0', y CVE-2016-10033/PHPMailer con 'php:7.4-cli' -- AMBAS
    # imagenes confirmadas reales y descargables a mano con 'docker pull'): la condicion
    # vieja buscaba "load metadata for" en CUALQUIER parte del log completo Y "not found"
    # en CUALQUIER OTRA parte, sin relacion entre ambas. buildkit SIEMPRE imprime una
    # linea '#N [internal] load metadata for <imagen>' para cualquier FROM, exista o no la
    # imagen -- y 'not found' puede venir de un fallo COMPLETAMENTE distinto mas adelante
    # en el MISMO build. Texto real, reproducido a mano contra un build real: un COPY a un
    # fichero que el LLM nunca escribio (generó 'index.php', el Dockerfile pedia
    # 'server.php').
    from binoracle.workflows.genericverify import _build_error_means_image_missing

    real_copy_failure = """
#2 [internal] load metadata for docker.io/library/php:7.4-cli
#2 DONE 0.6s
#6 [3/3] COPY server.php /var/www/html/server.php
#6 ERROR: failed to calculate checksum of ref xyz: "/server.php": not found
#7 [1/3] FROM docker.io/library/php:7.4-cli@sha256:620a6b9f...
#7 resolve docker.io/library/php:7.4-cli@sha256:620a6b9f... done
#7 CANCELED
""".lower()
    assert _build_error_means_image_missing(real_copy_failure) is False


def test_build_error_means_image_missing_still_detects_a_real_missing_image():
    # Control: el caso real que esta funcion SI debe detectar -- texto real, reproducido a
    # mano contra un 'docker build' con una imagen base que genuinamente no existe.
    from binoracle.workflows.genericverify import _build_error_means_image_missing

    real_missing_image = """
#2 [internal] load metadata for docker.io/library/this-image-definitely-does-not-exist:latest
#2 ERROR: pull access denied, repository does not exist or may require authorization: \
server message: insufficient_scope: authorization failed
""".lower()
    assert _build_error_means_image_missing(real_missing_image) is True


def test_build_error_means_image_missing_requires_same_line_co_occurrence():
    # El fix exige que 'not found' aparezca en la MISMA linea que 'load metadata for' --
    # confirma que lineas separadas, aunque ambas contengan su subcadena respectiva, no
    # disparan un falso positivo (el caso exacto arreglado arriba, aislado).
    from binoracle.workflows.genericverify import _build_error_means_image_missing

    assert _build_error_means_image_missing(
        "load metadata for some/image\nsomething unrelated not found later\n") is False
    assert _build_error_means_image_missing(
        "load metadata for some/image: manifest not found\n") is True


def test_fix_copy_filename_mismatch_rewrites_a_wrong_copy_source():
    # Bug real confirmado en vivo TRES veces la misma noche, cada vez con un nombre
    # distinto (CVE-2016-10033/PHPMailer: Dockerfile pedia 'server.php', el fichero real
    # escrito era 'index.php'; CVE-2021-3129/Laravel Ignition: 'server_code.php' vs
    # 'index.php'; CVE-2019-16759/vBulletin: 'app.js'): Qwen genera el texto del
    # Dockerfile y el contenido de extra_files como dos campos independientes, y no
    # siempre usa el mismo nombre en ambos -- 'docker build' fallaba con
    # 'failed to calculate checksum...: "/server.php": not found', desperdiciando un
    # ciclo entero de diagnostico/regeneracion por Qwen para un simple desajuste de
    # nombre. Texto real (recortado), reproducido a mano contra un build real.
    from binoracle.workflows.genericverify import _fix_copy_filename_mismatch

    dockerfile = (
        "FROM php:7.4-cli\n\n"
        "RUN apt-get update && apt-get install -y sqlite3\n\n"
        "COPY server.php /var/www/html/server.php\n\n"
        'CMD ["php", "/var/www/html/server.php"]\n'
        "EXPOSE 5000 8080 3000 80\n")
    extra_files = {"index.php": "<?php echo 'real content'; ?>"}
    steps = []
    fixed = _fix_copy_filename_mismatch(dockerfile, extra_files, steps.append)
    assert "COPY index.php /var/www/html/index.php" in fixed
    assert 'CMD ["php", "/var/www/html/index.php"]' in fixed
    assert "server.php" not in fixed
    assert any("server.php" in s and "index.php" in s for s in steps)


def test_fix_copy_filename_mismatch_leaves_a_correct_dockerfile_alone():
    # Pass-through: cuando el COPY ya coincide con el fichero real, no debe tocarse nada.
    from binoracle.workflows.genericverify import _fix_copy_filename_mismatch

    dockerfile = 'FROM node:18\nCOPY app.js .\nCMD ["node", "app.js"]\n'
    extra_files = {"app.js": "console.log(1)"}
    assert _fix_copy_filename_mismatch(dockerfile, extra_files, lambda m: None) == dockerfile


def test_fix_copy_filename_mismatch_skips_genuinely_ambiguous_cases():
    # Con mas de un COPY sin resolver y mas de un fichero real sin usar, no hay forma
    # fiable de saber cual va con cual -- no debe arriesgarse un emparejamiento
    # incorrecto que silenciosamente sirva el fichero equivocado.
    from binoracle.workflows.genericverify import _fix_copy_filename_mismatch

    dockerfile = "FROM node:18\nCOPY a.js .\nCOPY b.js .\n"
    extra_files = {"x.js": "1", "y.js": "2"}
    assert _fix_copy_filename_mismatch(dockerfile, extra_files, lambda m: None) == dockerfile


def test_fix_copy_filename_mismatch_noop_without_extra_files_or_copy():
    from binoracle.workflows.genericverify import _fix_copy_filename_mismatch

    df = 'FROM node:18\nCOPY app.js .\nCMD ["node", "app.js"]\n'
    assert _fix_copy_filename_mismatch(df, None, lambda m: None) == df
    assert _fix_copy_filename_mismatch("FROM node:18\n", {"a": "1"}, lambda m: None) == \
        "FROM node:18\n"


def test_add_exploit_evidence_reports_whether_a_screenshot_was_really_captured():
    # Bug real confirmado en vivo (CVE-2021-41773, Apache path traversal, VERIFICADO con
    # evidencia dura real -- el secreto plantado SI aparecio en la respuesta HTTP): el
    # caller logueaba "captura HTTP guardada en el informe" de forma INCONDICIONAL justo
    # despues de llamar a _add_exploit_evidence, sin comprobar si Playwright realmente
    # produjo una imagen -- el informe final guardado no tenia NINGUNA captura embebida
    # (0 'data:image' en el .md), solo el texto estructurado (http_captures), que SI se
    # guarda siempre con o sin Playwright. El mensaje de log afirmaba exito de imagen
    # cuando solo se garantizaba texto. _add_exploit_evidence ahora devuelve si de verdad
    # se añadio al menos una imagen real, para que el caller pueda ser honesto.
    import pytest
    try:
        import playwright  # noqa: F401
    except ImportError:
        pytest.skip("playwright no instalado en este entorno")
    from binoracle.workflows.genericverify import _add_exploit_evidence
    from binoracle.workflows.wpverify import WpVerifyResult

    res = WpVerifyResult()
    added = _add_exploit_evidence(
        res=res, method="GET", url="http://example.test/x",
        resp_or_body="hello secret world", highlight="secret",
        caption_es="test", caption_en="test",
        extra_terminal="some terminal evidence with secret",
    )
    # Contrato: el valor de retorno debe coincidir con la realidad de evidence['screenshots']
    assert added is bool(res.evidence.get("screenshots"))
    # http_captures (texto estructurado) SIEMPRE se guarda, con o sin Playwright -- el bug
    # real no estaba aqui, estaba en el mensaje de log que asumia que esto SIEMPRE incluia
    # una imagen.
    assert res.evidence.get("http_captures")


def test_add_exploit_evidence_screenshot_uses_a_bounded_timeout():
    # El camino binario (auto_chain.py::_capture_binary_verify_screenshot) ya envuelve su
    # llamada a Playwright en un ThreadPoolExecutor con timeout=15 -- Playwright/Chromium
    # puede COLGARSE (no solo lanzar una excepcion) con contencion de recursos, y un
    # try/except a secas no protege contra un hang. Confirma que el camino web
    # (_add_exploit_evidence) usa la MISMA red de seguridad, no una llamada directa sin
    # limite -- mismo motor, mismo formato de robustez en ambos caminos.
    import inspect
    from binoracle.workflows.genericverify import _add_exploit_evidence
    src = inspect.getsource(_add_exploit_evidence)
    assert "ThreadPoolExecutor" in src
    assert "timeout=15" in src
