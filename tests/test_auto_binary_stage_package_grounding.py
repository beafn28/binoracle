"""Tests para el guardarraíl MECANICO de grounding del campo `package` en la llamada LLM de
inferencia de paquete/version de `_auto_binary_stage` (binoracle/workflows/auto_chain.py).

Contexto (ver binoracle_batch_reports/CAMPAIGN_2026-12-05.md, 2026-12-11): esta funcion hace
UNA llamada .chat() que mezcla un campo genuinamente EXTRACTIVO ("package", el nombre
apt/apk del paquete vulnerable, que el propio texto del CVE suele nombrar literalmente) con
campos GENERATIVOS ("poc_cmd"/"crash_pattern", un comando de shell y un string de crash
esperado que casi nunca estan en el texto del CVE -- no hay "verdad de terreno" contra la que
comprobarlos). Se evaluo un split a nivel de campo (mismo patron que el guardarraíl de
_llm_generic en _hueco_code_analysis): ground-check SOLO "package" contra el texto real que
se le dio al LLM (str(cve_info)[:2000]), dejando poc_cmd/crash_pattern sin tocar.

Estos tests son deterministas/sin red (mockean llm.chat() y verify_binary_crash_via_dockerfile)
y prueban:
  1. Catch case: el LLM propone un paquete que NO aparece en el texto del CVE dado -- debe
     descartarse y la funcion debe caer en la rama "sin paquete determinado" (skip), SIN
     construir ningun Dockerfile para el paquete inventado.
  2. Pass-through (cero regresion): el LLM propone un paquete que SI aparece en el texto del
     CVE -- debe aceptarse y seguir el flujo normal hasta el lab Docker (mockeado)."""
from binoracle.workflows.auto_chain import (
    ChainResult, _auto_binary_stage, _ensure_compile_step_for_written_c_source,
    _move_pkg_installs_from_setup_to_dockerfile)
from binoracle.workflows.wpverify import WpVerifyResult


class _FakePackageInferLLM:
    """Stub determinista: .chat() devuelve siempre la misma respuesta JSON fija para la
    llamada de inferencia de paquete/version/poc_cmd/crash_pattern."""

    def __init__(self, response: dict):
        self._response = response

    def chat(self, messages, json_mode=True, **kw):
        import json as _j
        return _j.dumps(self._response)


def test_hallucinated_package_name_discarded_skips_lab(monkeypatch):
    """Catch case: el texto del CVE describe una vulnerabilidad en 'curl' pero el LLM
    propone 'some-made-up-pkg-xyz' (no aparece en absoluto en el texto dado) -- debe
    descartarse el nombre, y la funcion debe saltar el lab de binario en vez de construir un
    Dockerfile para un paquete inventado."""
    from binoracle.workflows import binaryverify

    called = {"verify": False}

    def fake_verify(*a, **kw):
        called["verify"] = True
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no deberia llamarse")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("Heap buffer overflow in curl's URL parser when handling a crafted "
                "redirect, allowing remote attackers to crash the client.")
    llm = _FakePackageInferLLM({
        "package": "some-made-up-pkg-xyz",
        "version": "1.0",
        "os": "ubuntu",
        "poc_cmd": "curl --url http://evil/",
        "crash_pattern": "Segmentation fault",
    })
    steps_logged = []
    result = ChainResult(cve_id="CVE-2026-TEST1", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2026-TEST1", cve_info=cve_info, llm_notes={},
        result=result, step=steps_logged.append, llm=llm,
    )
    assert out == ""
    assert not called["verify"], "no deberia haberse intentado un lab Docker para un paquete alucinado"
    assert any("alucinaci" in s.lower() or "NO aparece" in s for s in steps_logged), (
        f"deberia haberse registrado el descarte del paquete alucinado: {steps_logged}")
    assert result.steps and result.steps[-1].status == "skip"


def test_pkg_name_looks_like_a_file_path_rejects_source_paths():
    # Regresion real (CVE-2026-15520, GNU LibreDWG, driver generado desde el diff real del
    # parche): el LLM propuso pkg_name='src/decode.c' -- literalmente una ruta de fichero
    # del propio diff dado como contexto, no un nombre de paquete apt/apk. "aparece en el
    # texto dado" y "es un nombre de paquete valido" son chequeos DISTINTOS -- la propia
    # descripcion de la CVE SI menciona ese fichero por su nombre, asi que el grounding por
    # si solo nunca lo habria rechazado.
    from binoracle.workflows.auto_chain import _pkg_name_looks_like_a_file_path
    assert _pkg_name_looks_like_a_file_path("src/decode.c")
    assert _pkg_name_looks_like_a_file_path("decompress_R2004_section.py")
    assert not _pkg_name_looks_like_a_file_path("libredwg")
    assert not _pkg_name_looks_like_a_file_path("libpcre2-8-0")


def test_file_path_package_name_discarded_skips_lab(monkeypatch):
    """Catch case real (CVE-2026-15520, GNU LibreDWG): el texto del CVE SI menciona
    'src/decode.c' literalmente (el chequeo de grounding por si solo lo aceptaria), pero una
    ruta de fichero nunca es un nombre de paquete apt/apk valido -- debe descartarse igual
    que un nombre alucinado, saltando el lab de binario en vez de construir un Dockerfile
    para instalar 'src/decode.c' como si fuera un paquete."""
    from binoracle.workflows import binaryverify

    called = {"verify": False}

    def fake_verify(*a, **kw):
        called["verify"] = True
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no deberia llamarse")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("Heap buffer overflow in GNU LibreDWG decompress_R2004_section, "
                "src/decode.c, allowing remote attackers to crash the client.")
    llm = _FakePackageInferLLM({
        "package": "src/decode.c",
        "version": "1.0",
        "os": "ubuntu",
        "poc_cmd": "dwgread /tmp/poc.dwg",
        "crash_pattern": "Segmentation fault",
    })
    steps_logged = []
    result = ChainResult(cve_id="CVE-2026-TESTFILEPATH", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2026-TESTFILEPATH", cve_info=cve_info, llm_notes={},
        result=result, step=steps_logged.append, llm=llm,
    )
    assert out == ""
    assert not called["verify"], "no deberia haberse intentado un lab Docker para 'src/decode.c'"
    assert any("ruta de" in s.lower() for s in steps_logged), (
        f"deberia haberse registrado el descarte de la ruta de fichero: {steps_logged}")


def test_grounded_package_name_accepted_proceeds_to_lab(monkeypatch):
    """Pass-through (cero regresion): el texto del CVE SI menciona 'curl' literalmente y el
    LLM propone 'curl' -- debe aceptarse sin degradacion y seguir hasta el lab Docker
    (mockeado para no lanzar Docker real)."""
    from binoracle.workflows import binaryverify

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        assert "curl" in dockerfile_body
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="crash confirmado", evidence={"run_returncode": 139})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("Heap buffer overflow in curl's URL parser when handling a crafted "
                "redirect, allowing remote attackers to crash the client.")
    llm = _FakePackageInferLLM({
        "package": "curl",
        "version": "7.68.0",
        "os": "ubuntu",
        "poc_cmd": "curl --url http://evil/",
        "crash_pattern": "Segmentation fault",
    })
    steps_logged = []
    result = ChainResult(cve_id="CVE-2026-TEST2", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2026-TEST2", cve_info=cve_info, llm_notes={},
        result=result, step=steps_logged.append, llm=llm,
    )
    assert "VERIFICADO" in out
    assert result.verified is True
    assert not any("alucinaci" in s.lower() for s in steps_logged)


class _TruncatedJsonLLM:
    """Stub determinista: simula el bug real confirmado en vivo corriendo el pipeline 100%
    autonomo end-to-end (`binoracle cve CVE-2026-23865`, sin cache): con `json_mode=True`,
    Ollama no SIEMPRE devuelve JSON valido -- un modelo local pequeno puede cortarse a mitad
    de un string si la respuesta se acerca al tope de max_tokens, dando exactamente
    "Unterminated string starting at...". Devuelve texto que contiene el campo "package" de
    forma literal pero NO es JSON parseable (la cadena de "poc_cmd" nunca se cierra)."""

    def chat(self, messages, json_mode=True, **kw):
        return ('{\n  "package": "libjpeg-turbo",\n  "version": "3.2.0",\n  "os": "ubuntu",'
                '\n  "poc_cmd": "opj_decompress -i /tmp/poc.j2k -o /tmp/out.pnm -r 2')  # sin cerrar


def test_malformed_llm_json_recovers_package_via_regex_fallback_instead_of_aborting(monkeypatch):
    """Regresion real (ver _TruncatedJsonLLM arriba): antes de este fix, CUALQUIER fallo de
    json.loads() en la extraccion de paquete tiraba TODA la etapa binary_auto_lab entera
    (return "" inmediato), pese a que el texto crudo SI contenia "package" de forma literal y
    recuperable con una regex simple. Con el fix, debe recuperar 'libjpeg-turbo' (aparece
    literalmente en el texto del CVE dado) y seguir hasta el lab Docker en vez de rendirse."""
    from binoracle.workflows import binaryverify

    called = {"verify": False}

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        called["verify"] = True
        assert "libjpeg-turbo" in dockerfile_body
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("Integer division-by-zero vulnerability in libjpeg-turbo's PNG loader "
                "causes a SIGFPE when processing an indexed-color PNG.")
    steps_logged = []
    result = ChainResult(cve_id="CVE-2026-TEST3", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-TEST3", cve_info=cve_info, llm_notes={},
        result=result, step=steps_logged.append, llm=_TruncatedJsonLLM(),
    )
    assert called["verify"], (
        f"deberia haber recuperado 'package' y seguido hasta el lab Docker: {steps_logged}")
    assert any("recuperado" in s.lower() for s in steps_logged), (
        f"deberia haberse registrado la recuperacion por regex de respaldo: {steps_logged}")
    assert not any(s.strip().startswith("LLM error extrayendo paquete:") and "recuperado" not in s
                   for s in steps_logged), (
        "no deberia haber abandonado la etapa tras el fallo de json.loads")


def test_ensure_compile_step_adds_one_when_llm_forgot_to_compile_the_driver():
    """Regresion real, confirmada en vivo corriendo el pipeline 100% autonomo de principio a
    fin seis veces seguidas (CVE-2026-23865, FreeType): tras darle al LLM el driver .c real,
    SI lo escribio correctamente (includes reales de FreeType) pero se olvido el paso 'gcc -o
    /tmp/poc /tmp/poc.c ...' en su plan -- poc_cmd corria igual ('/tmp/poc') y fallaba con
    'not found' (exit 127), pese a que el driver escrito era correcto. Debe anadir un paso de
    compilacion generico cuando se escribe un .c via heredoc y nada lo compila."""
    setup_cmds = [
        "rm -f /tmp/poc.ttf",
        "echo RkFLRQ== | base64 -d >> /tmp/poc.ttf",
        "cat > /tmp/poc.c <<'EOF'\n#include <ft2build.h>\nint main(){return 0;}\nEOF",
    ]
    result = _ensure_compile_step_for_written_c_source(setup_cmds, "/tmp/poc", "freetype")
    assert len(result) == len(setup_cmds) + 1
    new_cmd = result[-1]
    assert "/tmp/poc.c" in new_cmd
    assert "-o /tmp/poc" in new_cmd
    assert "freetype" in new_cmd  # pkg-config/-l con el nombre real del paquete, no generico


def test_ensure_compile_step_tries_pkg_name_plus_2_as_fallback():
    """Regresion real, confirmada en vivo corriendo el pipeline 100% autonomo de principio a
    fin ocho veces seguidas (CVE-2026-23865, FreeType): el primer intento de compilar
    (pkg-config --cflags --libs freetype) fallaba en silencio porque FreeType instala su
    fichero .pc como 'freetype2', no 'freetype' -- el nombre de paquete que la extraccion del
    CVE da (el nombre apt/distro real) no siempre coincide con el nombre de su modulo
    pkg-config. El comando generado debe intentar tambien '<pkg>2' antes de caer al enlace
    -l desnudo como ultimo recurso."""
    setup_cmds = ["cat > /tmp/poc.c <<'EOF'\nint main(){return 0;}\nEOF"]
    result = _ensure_compile_step_for_written_c_source(setup_cmds, "/tmp/poc", "freetype")
    new_cmd = result[-1]
    assert "pkg-config --cflags --libs freetype " in new_cmd or \
        "pkg-config --cflags --libs freetype 2" in new_cmd
    assert "pkg-config --cflags --libs freetype2" in new_cmd
    assert "-lfreetype" in new_cmd  # ultimo recurso, enlace desnudo


def test_ensure_compile_step_protects_llms_own_compile_attempt_and_adds_a_fallback():
    """Regresion real, confirmada en vivo corriendo el pipeline 100% autonomo de principio a
    fin (CVE-2026-50811, FreeType): el LLM SI escribio un intento de compilacion propio
    ('gcc -o /tmp/poc /tmp/poc.c -lz'), pero enlazando con la libreria EQUIVOCADA (zlib, no
    FreeType) -- fallaba con exit 1, y `verify_binary_crash_via_dockerfile` aborta TODA la
    fase de setup en el primer comando que falla, asi que ningun comando de respaldo
    POSTERIOR llegaba a correr nunca. Ya no basta con "no tocar nada si el LLM SI lo
    recordo": su propio intento debe volverse no-fatal (protegido con 'test -f <bin> ||'
    sin reescribir su contenido) y SIEMPRE debe anadirse un intento de respaldo en cascada
    detras, tambien protegido para no recompilar si el del LLM SI funciono."""
    setup_cmds = [
        "cat > /tmp/poc.c <<'EOF'\nint main(){return 0;}\nEOF",
        "gcc -o /tmp/poc /tmp/poc.c -lfreetype",
    ]
    result = _ensure_compile_step_for_written_c_source(setup_cmds, "/tmp/poc", "freetype")
    assert result[0] == setup_cmds[0]  # el heredoc nunca se toca
    assert result[1] == "test -f /tmp/poc || (gcc -o /tmp/poc /tmp/poc.c -lfreetype) || true", (
        "el intento del LLM se protege tal cual, nunca se reescribe su contenido")
    assert len(result) == 3, "debe anadirse un intento de respaldo en cascada detras"
    assert result[2].startswith("test -f /tmp/poc || cc")
    assert "pkg-config --cflags --libs freetype" in result[2]


def test_ensure_compile_step_wrapped_llm_attempt_never_aborts_even_if_everything_fails():
    """Prueba de shell REAL (no mockeada): confirma que el bug exacto encontrado en vivo
    (CVE-2026-50811, segunda pasada) esta de verdad arreglado -- 'test -f X || (Y)' SIN un
    '|| true' final devuelve el exit code de Y si Y tambien falla, abortando la fase de
    setup igual que antes, solo un paso mas tarde. Ejecuta el comando protegido real en un
    shell de verdad (sh -c) con un comando Y que garantizado falla (gcc contra un .c
    inexistente) y comprueba que el exit code del propio comando protegido es SIEMPRE 0."""
    import subprocess
    setup_cmds = [
        "cat > /tmp/__does_not_exist__.c <<'EOF'\nint main(){return 0;}\nEOF",
        # El "intento del LLM": referencia un .c que no se escribira donde cc lo busca
        # (garantiza que este tambien falle), igual que el -lz equivocado del caso real.
        "gcc -o /tmp/__does_not_exist__ /tmp/__does_not_exist__.c -lno-such-lib-xyz",
    ]
    # pkg_name deliberadamente sin sentido para que las tres cascadas del respaldo TAMBIEN
    # fallen -- el escenario mas adverso posible.
    result = _ensure_compile_step_for_written_c_source(
        setup_cmds, "/tmp/__does_not_exist__", "no-such-package-xyz")
    for cmd in result:
        if cmd == setup_cmds[0]:
            continue  # el heredoc no es el comando bajo prueba aqui
        r = subprocess.run(["sh", "-c", cmd], capture_output=True, timeout=10)
        assert r.returncode == 0, (
            f"el comando protegido NUNCA debe devolver distinto de 0, incluso si todos los "
            f"intentos de compilacion internos fallan: {cmd!r} -> exit {r.returncode}")


def test_ensure_compile_step_is_a_noop_when_no_c_source_was_written():
    setup_cmds = ["echo hola", "/tmp/poc"]
    result = _ensure_compile_step_for_written_c_source(setup_cmds, "/tmp/poc", "freetype")
    assert result == setup_cmds


def test_generated_apt_dockerfile_has_unversioned_wildcard_fallback(monkeypatch):
    """Regresion real, confirmada en vivo con un `docker build` real contra `ubuntu:22.04`
    investigando CVE-2022-37434 (zlib, heap-based buffer overflow real en inflate.c): el
    Dockerfile generado solo probaba el nombre de producto LITERAL ('zlib', correcto y
    grounded en el texto del CVE) como paquete apt -- `apt-get install zlib` falla siempre
    con 'E: Unable to locate package zlib' porque el paquete real de Debian/Ubuntu es
    'zlib1g'/'zlib1g-dev'. Confirmado tambien en vivo que `apt-get install 'zlib*'` (glob sin
    version, que apt SI soporta) instala zlib1g/zlib1g-dev correctamente. Este test fija que
    el Dockerfile generado SIEMPRE incluye ese ultimo fallback de wildcard sin version para
    cualquier paquete apt (no solo zlib) -- sin acoplarse al build real de Docker, que
    `fake_verify` sigue mockeando."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        captured["dockerfile_body"] = dockerfile_body
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="crash confirmado", evidence={"run_returncode": 139})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow "
                "in inflate in inflate.c via a large gzip header extra field.")
    llm = _FakePackageInferLLM({
        "package": "zlib",
        "version": "1.2.12",
        "os": "ubuntu",
        "poc_cmd": "make test",
        "crash_pattern": "Segmentation fault",
    })
    result = ChainResult(cve_id="CVE-2022-37434", cve_class="native")
    _auto_binary_stage(
        "CVE-2022-37434", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    body = captured.get("dockerfile_body", "")
    assert "zlib=1.2.12" in body, "debe seguir intentando la version exacta primero"
    assert "'zlib*'" in body, "debe caer a un wildcard SIN version si todo lo demas falla"


def test_move_pkg_installs_from_setup_to_dockerfile_unit():
    """Regresion real, confirmada en vivo investigando CVE-2022-37434 (zlib): el contenedor que
    `verify_binary_crash_in_docker` lanza usa `--network none` (deliberado) -- cualquier
    `apt-get install` que el LLM ponga en setup_cmds (que corre via 'docker exec' DENTRO de ese
    contenedor ya arrancado) esta condenado a fallar sin red, sea cual sea el paquete. El
    Dockerfile SI tiene red durante `docker build`, asi que la instalacion de paquete debe
    moverse ahi. Prueba unitaria, sin Docker real: solo la transformacion de texto."""
    setup_cmds = [
        "apt-get install -y build-essential",
        "cat > /tmp/poc.c <<'EOF'\nint main(){return 0;}\nEOF",
        "gcc -o /tmp/poc /tmp/poc.c -lz",
    ]
    dockerfile_body = "FROM ubuntu:22.04\nRUN apt-get install -y --no-install-recommends zlib*\n"
    remaining, new_body, moved = _move_pkg_installs_from_setup_to_dockerfile(
        setup_cmds, dockerfile_body)
    assert moved == ["apt-get install -y build-essential"]
    assert remaining == setup_cmds[1:], "solo el comando de instalacion sale de setup_cmds"
    assert "RUN apt-get install -y build-essential" in new_body
    assert new_body.startswith(dockerfile_body.rstrip("\n")), (
        "el Dockerfile original no debe alterarse, solo se le anade una linea RUN mas")


def test_move_pkg_installs_from_setup_to_dockerfile_noop_when_nothing_to_move():
    """Pass-through: sin ningun comando de instalacion de paquete en setup_cmds, ni el
    Dockerfile ni la lista de setup_cmds cambian."""
    setup_cmds = ["echo hola", "/tmp/poc"]
    dockerfile_body = "FROM ubuntu:22.04\nRUN apt-get install -y zlib*\n"
    remaining, new_body, moved = _move_pkg_installs_from_setup_to_dockerfile(
        setup_cmds, dockerfile_body)
    assert moved == []
    assert remaining == setup_cmds
    assert new_body == dockerfile_body


def test_move_pkg_installs_from_setup_to_dockerfile_splits_a_chained_unrelated_step():
    """Bug real encontrado por /code-review: si el LLM encadena la instalacion con un paso
    NO relacionado via '&&' (p.ej. arrancar un listener que de verdad necesita correr en
    tiempo de ejecucion contra el contenedor ya lanzado, no durante 'docker build'), mover la
    linea ENTERA al Dockerfile cambiaria silenciosamente CUANDO corre esa parte -- solo el
    trozo de instalacion debe moverse, el resto se queda en setup_cmds."""
    setup_cmds = ["apt-get install -y netcat && nc -lvp 4444 &"]
    dockerfile_body = "FROM ubuntu:22.04\n"
    remaining, new_body, moved = _move_pkg_installs_from_setup_to_dockerfile(
        setup_cmds, dockerfile_body)
    assert moved == ["apt-get install -y netcat"]
    assert remaining == ["nc -lvp 4444 &"], (
        "el paso NO relacionado con la instalacion debe seguir en setup_cmds, no en el "
        "Dockerfile, para seguir corriendo en tiempo de ejecucion contra el contenedor")
    assert "RUN apt-get install -y netcat" in new_body


def test_move_pkg_installs_from_setup_to_dockerfile_also_moves_git_clone_and_pip_install():
    """Bug real confirmado en vivo (CVE-2017-7494, SambaCry): el LLM anadio
    'git clone https://github.com/omri9741/impacket.git' a setup_cmds para traer una
    dependencia Python que su propio exploit.py necesita. setup_cmds corre sin red (el mismo
    motivo exacto ya cubierto para apt-get/apk install) -- el clone esta condenado a fallar
    igual (confirmado: exit=128, abortando toda la fase de setup). 'pip/pip3/npm install'
    sufren el mismo problema por el mismo motivo."""
    setup_cmds = [
        "rm -f exploit.py",
        "echo BASE64DATA | base64 -d >> exploit.py",
        "git clone https://github.com/omri9741/impacket.git",
        "pip3 install requests",
    ]
    dockerfile_body = "FROM ubuntu:22.04\nRUN apt-get install -y --no-install-recommends samba\n"
    remaining, new_body, moved = _move_pkg_installs_from_setup_to_dockerfile(
        setup_cmds, dockerfile_body, also_move_network_fetches=True)
    assert moved == [
        "git clone https://github.com/omri9741/impacket.git", "pip3 install requests"]
    assert remaining == setup_cmds[:2]
    assert "RUN git clone https://github.com/omri9741/impacket.git" in new_body
    assert "RUN pip3 install requests" in new_body


def test_move_pkg_installs_from_setup_to_dockerfile_leaves_git_clone_by_default():
    # Por defecto (also_move_network_fetches=False, usado por la preparacion de
    # _try_build_from_source_strategy) el 'git clone' debe quedarse intacto en setup_cmds --
    # esa estrategia necesita verlo tal cual para que _discard_redundant_project_build_steps
    # (mas especifico: tambien limpia un 'cd <dir>' huerfano) decida que hacer con el, no
    # esta funcion. Cero regresion para la llamada existente que no pasa el flag.
    setup_cmds = ["git clone https://github.com/WebAssembly/binaryen.git"]
    remaining, new_body, moved = _move_pkg_installs_from_setup_to_dockerfile(setup_cmds, "")
    assert moved == []
    assert remaining == setup_cmds


def test_auto_binary_stage_moves_build_essential_install_into_dockerfile(monkeypatch):
    """Integracion end-to-end (sin Docker real): el LLM propone, siguiendo la nueva
    instruccion del system prompt para CVEs que necesitan compilar un harness, setup_cmds =
    ['apt-get install -y build-essential', '<escribe poc.c>', '<compila>'] y poc_cmd =
    '/tmp/poc'. `_auto_binary_stage` debe pasarle a `verify_binary_crash_via_dockerfile` un
    dockerfile_body que YA incluya 'RUN apt-get install -y build-essential', y un setup_cmds
    SIN ese comando (para que no se reintente sin red en el `docker exec`)."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["dockerfile_body"] = dockerfile_body
        captured["setup_cmds"] = setup_cmds or []
        captured["poc_cmd"] = poc_cmd
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="crash confirmado", evidence={"run_returncode": 139})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow "
                "in inflate in inflate.c via a large gzip header extra field.")
    llm = _FakePackageInferLLM({
        "package": "zlib",
        "version": "1.2.12",
        "os": "ubuntu",
        "setup_cmds": [
            "apt-get install -y build-essential",
            "cat > /tmp/poc.c <<'EOF'\nint main(){return 0;}\nEOF",
            "gcc -o /tmp/poc /tmp/poc.c -lz",
        ],
        "poc_cmd": "/tmp/poc",
        "crash_pattern": "Segmentation fault",
    })
    result = ChainResult(cve_id="CVE-2022-37434", cve_class="native")
    _auto_binary_stage(
        "CVE-2022-37434", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert "RUN apt-get install -y build-essential" in captured["dockerfile_body"]
    assert "apt-get install -y build-essential" not in captured["setup_cmds"]
    # Los otros dos setup_cmds (no de instalacion) se quedan -- el de escritura del .c tal
    # cual, el de compilacion protegido con 'test -f ... ||' (ver _ensure_compile_step_for_
    # written_c_source: ya no se deja tal cual sin proteger, pero su CONTENIDO original se
    # conserva integro) -- mas un intento de respaldo en cascada anadido detras.
    assert any(c.startswith("cat >") for c in captured["setup_cmds"])
    assert any("gcc -o /tmp/poc /tmp/poc.c -lz" in c for c in captured["setup_cmds"])
    assert len(captured["setup_cmds"]) == 3
    assert captured["poc_cmd"] == "/tmp/poc"


def test_auto_binary_stage_never_trusts_bare_crash_from_self_compiled_harness(monkeypatch):
    """Regresion REAL CRITICA, encontrada en vivo investigando CVE-2022-37434 (zlib) tras los
    dos fixes anteriores: el lab por fin compilo y corrio un harness C escrito por el LLM, que
    crasheo con SIGSEGV -- el motor lo marco VERIFICADO al 98%. Investigacion posterior:
    FALSO POSITIVO confirmado. El paquete real que `apt-get install 'zlib*'` instala en
    ubuntu:22.04 (zlib1g 1:1.2.11.dfsg-2ubuntu9.2) YA tiene el backport de ESTA MISMA CVE
    (confirmado contra el security tracker de Ubuntu, USN-5570-2) -- y un harness C minimo y
    CORRECTO no crashea contra ese mismo paquete (probado en vivo, exit=0). El SIGSEGV real
    solo puede venir de un bug en el propio C improvisado por un modelo de 7B, no de la CVE.

    `_CRASH_EXIT_CODES` (binaryverify.py) es un oraculo solido para un binario REAL y conocido
    (sudo, curl...) donde un crash no tiene otra explicacion razonable -- pero NO para un
    harness recien escrito por el LLM, donde un SIGSEGV no distingue "la CVE real" de "el
    harness tiene su propio bug". Fix: cuando el lab necesito compilar un harness propio (señal
    mecanica: `_move_pkg_installs_from_setup_to_dockerfile` movio algo, es decir, hubo que
    instalar un toolchain), un crash NUNCA basta por si solo para marcar `result.verified =
    True` -- se degrada a 'no confirmado' con una advertencia explicita, sin perder la
    evidencia del crash en si (sigue descrita en el reporte)."""
    from binoracle.workflows import binaryverify

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="CRASH confirmado: exit_code=139 (SIGSEGV)",
                              evidence={"run_returncode": 139})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow "
                "in inflate in inflate.c via a large gzip header extra field.")
    llm = _FakePackageInferLLM({
        "package": "zlib",
        "version": "1.2.12",
        "os": "ubuntu",
        "setup_cmds": [
            "apt-get install -y build-essential",
            "cat > /tmp/poc.c <<'EOF'\nint main(){return 0;}\nEOF",
            "gcc -o /tmp/poc /tmp/poc.c -lz",
        ],
        "poc_cmd": "/tmp/poc",
        "crash_pattern": "Segmentation fault",
    })
    result = ChainResult(cve_id="CVE-2022-37434", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2022-37434", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert result.verified is False, (
        "un crash en un harness AUTO-COMPILADO nunca debe marcar result.verified=True por si "
        "solo -- es exactamente el falso positivo real encontrado en vivo con CVE-2022-37434")
    assert "NO CONFIRMADO" in out
    assert "bug del propio harness" in out or "harness" in out.lower()


def test_auto_binary_stage_known_binary_crash_still_trusted_without_compile(monkeypatch):
    """Cero regresion: un crash contra un binario REAL y conocido (sin ningun paso de
    compilacion -- setup_cmds vacio o sin ningun comando de instalacion de paquete) sigue
    marcandose VERIFICADO como siempre. El downgrade de arriba es especifico del caso
    'harness auto-compilado', no un cambio general de que un crash ya no es prueba suficiente."""
    from binoracle.workflows import binaryverify

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="CRASH confirmado: exit_code=139 (SIGSEGV)",
                              evidence={"run_returncode": 139})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("Heap buffer overflow in curl's URL parser when handling a crafted "
                "redirect, allowing remote attackers to crash the client.")
    llm = _FakePackageInferLLM({
        "package": "curl",
        "version": "7.68.0",
        "os": "ubuntu",
        "setup_cmds": [],
        "poc_cmd": "curl --url http://evil/",
        "crash_pattern": "Segmentation fault",
    })
    result = ChainResult(cve_id="CVE-2026-TESTKNOWN", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2026-TESTKNOWN", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert result.verified is True
    assert "VERIFICADO" in out


class _InfoWithPublicExploit:
    """cve_info minimo con has_public_exploit/exploit_refs, lo que dispara el intento de leer
    el PoC publico real (texto Y binario) antes de pedirle nada al LLM."""

    def __init__(self, description, exploit_refs):
        self.description = description
        self.has_public_exploit = True
        self.exploit_refs = exploit_refs

    def __str__(self):
        return self.description


def test_auto_binary_stage_injects_real_binary_poc_payload_before_llm_setup_cmds(monkeypatch):
    """Regresion real (CVE-2026-9501/9502 LibreDWG, CVE-2026-84383 libheif, ver ROADMAP.md):
    cuando el PoC publico de un CVE de memoria es un fichero BINARIO real (.dwg/.heic/.png...),
    el motor no tenia forma de traer esos bytes al pipeline -- fetch_public_poc_source solo lee
    texto, y pedirle al LLM que reconstruya bytes binarios arbitrarios en un heredoc nunca
    produce el payload real. _auto_binary_stage debe: (1) encontrar el payload binario real via
    fetch_public_poc_binary_files, (2) decirle al LLM la ruta fija donde se escribira (para que
    poc_cmd la referencie), y (3) anteponer los comandos _chunked_base64_write_cmds reales a
    setup_cmds -- ANTES de cualquier setup_cmd que el LLM haya propuesto -- sin pedirle nunca al
    LLM que reconstruya el contenido del fichero el mismo."""
    from binoracle.workflows import binaryverify, cve_agent
    from binoracle.workflows.cvelookup import ExploitRef

    real_payload = b"\x41\x43\x31\x30\x31\x35" + bytes(range(256)) * 5  # bytes binarios reales

    def fake_fetch_binary_files(exploit_refs, on_step=None, timeout=60.0):
        return [("poc.dwg", real_payload)]

    monkeypatch.setattr(cve_agent, "fetch_public_poc_binary_files", fake_fetch_binary_files)
    monkeypatch.setattr(cve_agent, "fetch_public_poc_source", lambda *a, **kw: None)

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["poc_cmd"] = poc_cmd
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="CRASH confirmado: exit_code=134 (SIGABRT)",
                              evidence={"run_returncode": 134})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = _InfoWithPublicExploit(
        "LibreDWG before 0.14 has a heap-based buffer overflow in decompress_R2004_section "
        "when parsing a crafted DWG file.",
        exploit_refs=[ExploitRef(url="https://github.com/someone/CVE-2026-9502", source="github")])
    llm = _FakePackageInferLLM({
        "package": "libredwg",
        "version": "0.13",
        "os": "ubuntu",
        "setup_cmds": ["echo not the real payload > /tmp/poc.dwg"],
        "poc_cmd": "dwgread /tmp/poc.dwg",
        "crash_pattern": "malloc",
    })
    result = ChainResult(cve_id="CVE-2026-9502", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2026-9502", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )

    assert result.verified is True
    assert "VERIFICADO" in out
    # El payload real base64 debe estar entre los setup_cmds que de verdad se pasaron al lab,
    # ANTES del setup_cmd inventado por el LLM, y debe decodificar byte a byte al original.
    import base64 as _b64
    setup_cmds = captured["setup_cmds"]
    assert setup_cmds[0] == "rm -f /tmp/poc.dwg"
    b64_cmds = [c for c in setup_cmds if c.startswith("echo ") and "base64 -d >>" in c]
    assert b64_cmds, f"no se encontraron comandos de escritura base64: {setup_cmds}"
    decoded = b"".join(
        _b64.b64decode(c.split("echo ", 1)[1].split(" | base64 -d >>", 1)[0])
        for c in b64_cmds)
    assert decoded == real_payload
    llm_fake_cmd_idx = setup_cmds.index("echo not the real payload > /tmp/poc.dwg")
    assert llm_fake_cmd_idx > setup_cmds.index(b64_cmds[-1]), (
        "el setup_cmd inventado por el LLM debe ir DESPUES de la escritura del payload real")


def test_auto_binary_stage_captures_visual_evidence_screenshot_on_verified(monkeypatch):
    """Gap real: una CVE web verificada produce capturas de pantalla paso a paso
    (wpverify._screenshot_terminal_step -> inv.verified_evidence['screenshots'], rendered por
    cve_agent.render_investigation) -- pero _auto_binary_stage nunca crea un objeto
    Investigation (result.inv se queda en None), asi que _run_report_stage ni siquiera
    intenta ese camino para una CVE de memoria/binario: CERO capturas, pese a verificarse el
    crash exactamente igual que una CVE web. Este test fija que un crash VERIFICADO en el
    lab binario SI anade una captura (via _capture_binary_verify_screenshot, mismo
    _screenshot_terminal_step probado en el camino web, aqui mockeado para no lanzar
    Playwright/Chromium real) a result.evidence['screenshots'], en el mismo formato
    (png_b64/caption_es/caption_en) que ya consume render_investigation."""
    from binoracle.workflows import binaryverify, wpverify

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="CRASH confirmado: exit_code=139 (SIGSEGV)",
                              evidence={"run_returncode": 139})
    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    _FAKE_PNG_B64 = "ZmFrZS1wbmctYnl0ZXM="  # "fake-png-bytes" en base64, solo para el test

    def fake_screenshot(title, content, highlight="", lang="es"):
        assert "CVE-2026-TEST3" in title
        assert "curl" in content
        return _FAKE_PNG_B64
    monkeypatch.setattr(wpverify, "_screenshot_terminal_step", fake_screenshot)

    cve_info = ("Heap buffer overflow in curl's URL parser when handling a crafted "
                "redirect, allowing remote attackers to crash the client.")
    llm = _FakePackageInferLLM({
        "package": "curl",
        "version": "7.68.0",
        "os": "ubuntu",
        "poc_cmd": "curl --url http://evil/",
        "crash_pattern": "Segmentation fault",
    })
    result = ChainResult(cve_id="CVE-2026-TEST3", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2026-TEST3", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert "VERIFICADO" in out
    assert result.verified is True
    shots = result.evidence.get("screenshots")
    assert shots and len(shots) == 1
    assert shots[0]["png_b64"] == _FAKE_PNG_B64
    assert "CVE-2026-TEST3" in shots[0]["caption_es"]


def test_run_report_stage_embeds_binary_screenshots_as_markdown_images():
    """El consumidor de result.evidence['screenshots'] -- el informe final tiene que
    incrustar la captura como imagen (mismo `![...](data:image/png;base64,...)` que ya usa
    cve_agent.render_investigation para el camino web), no solo dejarla sin usar en
    evidence. result.inv se queda en None para el camino binario (ver el test de arriba), asi
    que generate_report/render_investigation nunca corren -- esta es la seccion equivalente
    que SI corre para este camino."""
    from binoracle.workflows.auto_chain import _run_report_stage

    result = ChainResult(cve_id="CVE-2026-TEST4", cve_class="native")
    result.evidence["screenshots"] = [{
        "png_b64": "ZmFrZS1wbmctYnl0ZXM=",
        "caption_es": "CVE-2026-TEST4: VERIFICADO (lab Docker)",
        "caption_en": "CVE-2026-TEST4: VERIFIED (Docker lab)",
    }]
    md = _run_report_stage(result, step=lambda m: None, lang="es", save=False)
    assert "data:image/png;base64,ZmFrZS1wbmctYnl0ZXM=" in md
    assert "CVE-2026-TEST4: VERIFICADO (lab Docker)" in md


class _InfoWithPatchCommitOnly:
    """cve_info minimo con solo .references (commit del parche real) -- dispara la
    estrategia _try_build_from_source_strategy, sin exploit_refs/has_public_exploit."""

    def __init__(self, description, references):
        self.description = description
        self.has_public_exploit = False
        self.exploit_refs = []
        self.references = references

    def __str__(self):
        return self.description


def test_source_build_strategy_gets_sanitized_setup_cmds_not_the_raw_llm_ones(monkeypatch):
    """Regresion real, confirmada en vivo corriendo el pipeline 100% autonomo de principio a
    fin siete veces seguidas (CVE-2026-23865, FreeType): _move_pkg_installs_from_setup_to_
    dockerfile y _ensure_compile_step_for_written_c_source solo se llamaban DESPUES de
    _try_build_from_source_strategy -- nunca a tiempo para ella. El LLM anadio 'apt-get
    install -y libfreetype6-dev' a setup_cmds (redundante: _try_build_from_source_strategy
    ya corre 'make install' con red durante el propio docker build) y la build-desde-fuente
    fallo con 'comando de setup fallo (codigo 100)' -- apt-get sin red dentro del 'docker
    exec' ya lanzado. _try_build_from_source_strategy debe recibir setup_cmds YA sin ese
    comando (nunca movido a ningun Dockerfile -- esta estrategia construye el suyo propio)."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "freetype",
        "version": "2.14.1",
        "os": "ubuntu",
        "setup_cmds": ["apt-get install -y libfreetype6-dev",
                      "cat > /tmp/poc.c <<'EOF'\nint main(){return 0;}\nEOF"],
        "poc_cmd": "gcc -o /tmp/poc /tmp/poc.c -lfreetype && /tmp/poc",
        "crash_pattern": "",
    })
    cve_info = _InfoWithPatchCommitOnly(
        "Integer overflow in FreeType tt_var_load_item_variation_store",
        references=[{"url": "https://gitlab.freedesktop.org/freetype/freetype/-/commit/"
                            "fc85a255849229c024c8e65f536fe1875d84841c"}],
    )
    steps_logged = []
    result = ChainResult(cve_id="CVE-2026-TESTORDER", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-TESTORDER", cve_info=cve_info, llm_notes={},
        result=result, step=steps_logged.append, llm=llm,
    )
    setup_cmds = captured.get("setup_cmds", [])
    assert not any("apt-get install" in c for c in setup_cmds), (
        f"el apt-get redundante no deberia llegar al build-desde-fuente: {setup_cmds}")
    assert any("gcc" in c or "cc " in c or " cc" in c for c in setup_cmds), (
        f"debe conservar (o anadir) un paso de compilacion real: {setup_cmds}")
    assert any("descartando instalacion" in s for s in steps_logged), steps_logged


def test_source_build_strategy_discards_a_redundant_git_clone_from_the_llm(monkeypatch):
    """Regresion real (CVE-2025-14957, WebAssembly Binaryen, pipeline 100% autonomo): el LLM
    anadio su PROPIO 'git clone https://github.com/WebAssembly/binaryen.git /tmp/binaryen' a
    setup_cmds, pese a que _try_build_from_source_strategy YA clona y construye el proyecto
    real (con red) dentro de su propio Dockerfile generado. Ese clone redundante corre via
    'docker exec' SIN RED (el contenedor ya esta lanzado), asi que siempre falla (exit 128) y
    aborta TODA la fase de setup -- igual que el 'apt-get install' redundante arreglado antes
    para CVE-2026-23865, solo que con 'git clone' en vez de un instalador de paquetes."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "binaryen", "version": "125", "os": "generic",
        "setup_cmds": ["git clone https://github.com/WebAssembly/binaryen.git /tmp/binaryen"],
        "poc_cmd": "./wasm-opt repro -o /dev/null",
        "crash_pattern": "",
    })
    cve_info = _InfoWithPatchCommitOnly(
        "WebAssembly Binaryen IRBuilder::makeLocalGet null pointer dereference",
        references=[{"url": "https://github.com/WebAssembly/binaryen/commit/"
                            "6fb2b917a79578ab44cf3b900a6da4c27251e0d4"}],
    )
    steps_logged = []
    result = ChainResult(cve_id="CVE-2025-TESTCLONE", cve_class="native")
    _auto_binary_stage(
        "CVE-2025-TESTCLONE", cve_info=cve_info, llm_notes={},
        result=result, step=steps_logged.append, llm=llm,
    )
    setup_cmds = captured.get("setup_cmds", [])
    assert not any("git clone" in c for c in setup_cmds), (
        f"el 'git clone' redundante no deberia llegar al build-desde-fuente: {setup_cmds}")
    assert any("descartando paso(s) de build de PROYECTO redundante" in s for s in steps_logged), steps_logged


def test_git_clone_target_dir_from_implicit_and_explicit_destination():
    from binoracle.workflows.auto_chain import _git_clone_target_dir
    assert _git_clone_target_dir(
        "git clone https://github.com/WebAssembly/binaryen.git") == "binaryen"
    assert _git_clone_target_dir(
        "git clone https://github.com/WebAssembly/binaryen.git /tmp/custom") == "/tmp/custom"
    assert _git_clone_target_dir("echo not a clone") == ""


def test_source_build_strategy_discards_an_orphaned_cd_after_discarding_the_clone(
        monkeypatch):
    """Regresion real (CVE-2025-14957, WebAssembly Binaryen, un paso mas alla del 'git clone'
    redundante ya arreglado): el LLM tambien anadio 'cd binaryen' -- el mismo nombre de
    directorio que el 'git clone' (ya descartado) habria creado. Sin ese clone, 'cd binaryen'
    siempre falla (exit 2, el WORKDIR real del Dockerfile es '/src', el proyecto se clona
    AHI directamente) y aborta la fase de setup igual que el clone original."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "binaryen", "version": "125", "os": "generic",
        "setup_cmds": [
            "git clone https://github.com/WebAssembly/binaryen.git",
            "cd binaryen",
        ],
        "poc_cmd": "./wasm-opt repro -o /dev/null",
        "crash_pattern": "",
    })
    cve_info = _InfoWithPatchCommitOnly(
        "WebAssembly Binaryen IRBuilder::makeLocalGet null pointer dereference",
        references=[{"url": "https://github.com/WebAssembly/binaryen/commit/"
                            "6fb2b917a79578ab44cf3b900a6da4c27251e0d4"}],
    )
    result = ChainResult(cve_id="CVE-2025-TESTCD", cve_class="native")
    _auto_binary_stage(
        "CVE-2025-TESTCD", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    setup_cmds = captured.get("setup_cmds", [])
    assert not any("git clone" in c for c in setup_cmds), setup_cmds
    assert not any(c.strip() == "cd binaryen" for c in setup_cmds), (
        f"el 'cd' huerfano hacia el directorio del clone descartado deberia descartarse "
        f"tambien: {setup_cmds}")


def test_source_build_strategy_discards_a_redundant_git_checkout_from_the_llm(monkeypatch):
    """Regresion real (CVE-2025-14957, WebAssembly Binaryen, mismo run que el 'git clone'
    arriba, un comando mas adelante): el LLM TAMBIEN anadio su propio 'git checkout <hash>'
    a setup_cmds -- pero el Dockerfile generado YA deja el arbol en el commit VULNERABLE
    exacto que decide _try_build_from_source_strategy (puede ser '<parche>~1'). El LLM no
    sabe nada de ese '~1' y usa el hash literal que la CVE menciona, que suele ser el del
    PARCHE -- de tener exito, habria cambiado SILENCIOSAMENTE el codigo a compilar al ya
    arreglado, sin ningun error visible. Debe descartarse siempre, igual que el clone."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "binaryen", "version": "125", "os": "generic",
        "setup_cmds": ["git checkout 6fb2b917a79578ab44cf3b900a6da4c27251e0d4"],
        "poc_cmd": "./wasm-opt repro -o /dev/null",
        "crash_pattern": "",
    })
    cve_info = _InfoWithPatchCommitOnly(
        "WebAssembly Binaryen IRBuilder::makeLocalGet null pointer dereference",
        references=[{"url": "https://github.com/WebAssembly/binaryen/commit/"
                            "6fb2b917a79578ab44cf3b900a6da4c27251e0d4"}],
    )
    result = ChainResult(cve_id="CVE-2025-TESTCHECKOUT", cve_class="native")
    _auto_binary_stage(
        "CVE-2025-TESTCHECKOUT", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    setup_cmds = captured.get("setup_cmds", [])
    assert not any("git checkout" in c for c in setup_cmds), (
        f"el 'git checkout' redundante no deberia llegar al build-desde-fuente: {setup_cmds}")


def test_source_build_strategy_discards_a_redundant_mkdir_build_from_the_llm(monkeypatch):
    """Regresion real (CVE-2025-14957, WebAssembly Binaryen, mismo run, un paso mas
    adelante): el LLM TAMBIEN anadio 'mkdir build' a setup_cmds -- pero el Dockerfile
    generado ya ejecuta 'cmake -B build .' (Binaryen tiene CMakeLists.txt), que YA crea ese
    directorio. 'mkdir build' sin '-p' posterior falla (exit 1, 'File exists')."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "binaryen", "version": "125", "os": "generic",
        "setup_cmds": ["mkdir build"],
        "poc_cmd": "./wasm-opt repro -o /dev/null",
        "crash_pattern": "",
    })
    cve_info = _InfoWithPatchCommitOnly(
        "WebAssembly Binaryen IRBuilder::makeLocalGet null pointer dereference",
        references=[{"url": "https://github.com/WebAssembly/binaryen/commit/"
                            "6fb2b917a79578ab44cf3b900a6da4c27251e0d4"}],
    )
    result = ChainResult(cve_id="CVE-2025-TESTMKDIR", cve_class="native")
    _auto_binary_stage(
        "CVE-2025-TESTMKDIR", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    setup_cmds = captured.get("setup_cmds", [])
    assert not any(c.strip() == "mkdir build" for c in setup_cmds), (
        f"el 'mkdir build' redundante no deberia llegar al build-desde-fuente: {setup_cmds}")


def test_source_build_strategy_discards_a_redundant_cd_build_and_cmake_from_the_llm(
        monkeypatch):
    """Regresion real (CVE-2025-14957, WebAssembly Binaryen, un paso mas alla de 'mkdir
    build'): el LLM anadio 'cd build' + 'cmake .. -DCMAKE_BUILD_TYPE=Release ...' (sus
    PROPIOS flags, distintos de los que el Dockerfile ya uso) -- cmake rechaza reconfigurar
    un build dir YA configurado con flags distintos sin borrar antes la cache (exit 1).
    Ambos deben descartarse via _discard_redundant_project_build_steps."""
    from binoracle.workflows import binaryverify
    from binoracle.workflows.auto_chain import _discard_redundant_project_build_steps

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "binaryen", "version": "125", "os": "generic",
        "setup_cmds": ["cd build", "cmake .. -DCMAKE_BUILD_TYPE=Release -DENABLE_WERROR=OFF"],
        "poc_cmd": "./wasm-opt repro -o /dev/null",
        "crash_pattern": "",
    })
    cve_info = _InfoWithPatchCommitOnly(
        "WebAssembly Binaryen IRBuilder::makeLocalGet null pointer dereference",
        references=[{"url": "https://github.com/WebAssembly/binaryen/commit/"
                            "6fb2b917a79578ab44cf3b900a6da4c27251e0d4"}],
    )
    result = ChainResult(cve_id="CVE-2025-TESTCMAKE", cve_class="native")
    _auto_binary_stage(
        "CVE-2025-TESTCMAKE", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    setup_cmds = captured.get("setup_cmds", [])
    assert not any(c.strip() == "cd build" for c in setup_cmds), setup_cmds
    assert not any(c.strip().startswith("cmake ") for c in setup_cmds), setup_cmds
    # Pass-through directo de la funcion: un 'make check' con target explicito NO debe
    # descartarse (podria ser un paso legitimo y especifico), solo un 'make' a secas.
    assert _discard_redundant_project_build_steps(["make check"], lambda m: None) == [
        "make check"]
    assert _discard_redundant_project_build_steps(["make", "make -j4"], lambda m: None) == []
    # Regresion real (CVE-2025-14957, WebAssembly Binaryen): 'make -j$(nproc)' (sustitucion de
    # comando para el numero real de nucleos) debia descartarse igual que 'make -j4' -- el
    # regex original solo cubria '-j' seguido de digitos literales.
    assert _discard_redundant_project_build_steps(
        ["make -j$(nproc)"], lambda m: None) == []
    # Regresion real distinta, misma CVE: 'AFL_USE_ASAN=1 make -j$(nproc)' (una variable de
    # entorno inline antepuesta a 'make', copiada literalmente de los "Build Commands" que la
    # propia issue documenta para fuzzing) debe descartarse igual.
    assert _discard_redundant_project_build_steps(
        ["AFL_USE_ASAN=1 make -j$(nproc)"], lambda m: None) == []


def test_strip_relative_dot_slash_from_poc_cmd_strips_the_executable_prefix():
    # Regresion real (CVE-2025-14957, WebAssembly Binaryen): make SI compilo wasm-opt
    # correctamente, pero poc_cmd='./wasm-opt repro -o /dev/null' fallo con
    # './wasm-opt: not found' -- 'make install' deja el binario en el PATH estandar
    # (p.ej. /usr/local/bin), nunca en el directorio de trabajo actual.
    from binoracle.workflows.auto_chain import _strip_relative_dot_slash_from_poc_cmd
    assert _strip_relative_dot_slash_from_poc_cmd(
        "./wasm-opt repro -o /dev/null") == "wasm-opt repro -o /dev/null"


def test_strip_relative_dot_slash_from_poc_cmd_is_a_noop_without_the_prefix():
    from binoracle.workflows.auto_chain import _strip_relative_dot_slash_from_poc_cmd
    cmd = "/tmp/poc /tmp/poc.ttf"
    assert _strip_relative_dot_slash_from_poc_cmd(cmd) == cmd
    assert _strip_relative_dot_slash_from_poc_cmd("") == ""


def test_ensure_poc_cmd_passes_real_poc_path_appends_when_missing():
    # Regresion real (CVE-2026-23865, FreeType, 9na pasada por el pipeline 100% autonomo):
    # el driver compilado acepta la ruta del PoC por argv[1] y cae a su propio valor por
    # defecto (una ruta relativa al repo del investigador, inexistente en el contenedor)
    # cuando se invoca sin argumentos -- el LLM genero poc_cmd='/tmp/poc' sin el argumento.
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_passes_real_poc_path
    assert _ensure_poc_cmd_passes_real_poc_path("/tmp/poc", "/tmp/poc.ttf") == (
        "/tmp/poc /tmp/poc.ttf")


def test_ensure_poc_cmd_passes_real_poc_path_is_a_noop_when_already_present():
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_passes_real_poc_path
    cmd = "/tmp/poc /tmp/poc.ttf 64"
    assert _ensure_poc_cmd_passes_real_poc_path(cmd, "/tmp/poc.ttf") == cmd


def test_ensure_poc_cmd_passes_real_poc_path_is_a_noop_without_a_known_path():
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_passes_real_poc_path
    assert _ensure_poc_cmd_passes_real_poc_path("/tmp/poc", "") == "/tmp/poc"
    assert _ensure_poc_cmd_passes_real_poc_path("", "/tmp/poc.ttf") == ""


def test_ensure_poc_cmd_passes_real_poc_path_replaces_an_exact_extensionless_basename():
    # Regresion real (CVE-2025-14957, WebAssembly Binaryen): el PoC real publicado no tiene
    # NINGUNA extension ('repro', no 'poc.wasm'). poc_cmd='./wasm-opt repro -o /dev/null' ya
    # referenciaba 'repro' EXACTAMENTE (correctamente derivado del texto real de la issue),
    # pero real_poc_path es '/tmp/repro' -- ni 'ya presente' (la ruta completa nunca aparece
    # literal) ni el chequeo por extension (ambos sin extension) lo detectaban antes.
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_passes_real_poc_path
    assert _ensure_poc_cmd_passes_real_poc_path(
        "wasm-opt repro -o /dev/null", "/tmp/repro"
    ) == "wasm-opt /tmp/repro -o /dev/null"


def test_fetch_poc_blob_link_from_text_downloads_a_markdown_linked_github_blob(monkeypatch):
    # Regresion real (CVE-2025-14957, WebAssembly Binaryen): el cuerpo de la issue de GitHub
    # (ya dado como _real_poc_text via fetch_public_poc_source) enlaza el PoC real desde un
    # repo de scratch DISTINTO y sin relacion aparente con el proyecto -- 'Download Link:
    # [repro](https://github.com/oneafter/1204/blob/main/af1)'. '/blob/' es la vista
    # renderizada de GitHub (HTML, nunca los bytes reales) -- debe reescribirse a
    # 'raw.githubusercontent.com' para traer el contenido real.
    from binoracle.workflows import auto_chain

    captured_urls = []

    def fake_download_bytes(url, timeout=20, max_bytes=20_000_000):
        captured_urls.append(url)
        return b"FAKE_WASM_BYTES"

    monkeypatch.setattr(auto_chain, "_download_bytes", fake_download_bytes)
    text = ("### Reproduce\n```\n./wasm-opt repro -o /dev/null\n```\n"
           "Download Link: [repro](https://github.com/oneafter/1204/blob/main/af1)\n")
    result = auto_chain._fetch_poc_blob_link_from_text(text)
    assert result == ("repro", b"FAKE_WASM_BYTES")
    assert captured_urls == ["https://raw.githubusercontent.com/oneafter/1204/main/af1"]


def test_fetch_poc_blob_link_from_text_returns_none_without_a_blob_link():
    from binoracle.workflows.auto_chain import _fetch_poc_blob_link_from_text
    assert _fetch_poc_blob_link_from_text("no link here at all") is None
    assert _fetch_poc_blob_link_from_text("") is None


def test_auto_binary_stage_strips_markdown_fence_from_generated_poc_cmd(monkeypatch):
    """Regresion real (CVE-2026-50811, FreeType, pipeline 100% autonomo): cuando el primer
    LLM call no da poc_cmd, _auto_binary_stage hace una SEGUNDA llamada .chat(json_mode=False)
    solo para generar el comando de shell -- pese a pedir explicitamente 'ONLY the shell
    command, no explanation', el modelo local a veces envuelve la respuesta en un fence de
    markdown ('```sh\\n<comando>\\n```'). El codigo tomaba sin mas 'resp2.strip().split(\"\\n\")
    [0]', quedandose literalmente con '```sh' -- un comando inexistente que siempre falla con
    'not found' (exit 127), un falso negativo de FORMATO, no una propiedad real de la CVE."""
    from binoracle.workflows import binaryverify

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            if json_mode:
                return _j.dumps({
                    "package": "freetype", "version": "2.14.3", "os": "ubuntu",
                    "poc_cmd": "", "crash_pattern": "",
                })
            # La llamada secundaria SOLO para generar poc_cmd (json_mode=False) -- el modelo
            # envuelve su respuesta en un fence de markdown pese a la instruccion explicita.
            return "```sh\n/tmp/ft_leak_standalone /tmp/poc.font 20\n```"

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["poc_cmd"] = poc_cmd
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("FreeType FT_Get_Var_Design_Coordinates OOB read heap info leak, freetype "
                "through 2.14.2")
    result = ChainResult(cve_id="CVE-2026-50811", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-50811", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=_FakeLLM(),
    )
    assert captured.get("poc_cmd"), "verify_binary_crash_via_dockerfile nunca se llego a invocar"
    assert "```" not in captured["poc_cmd"], (
        f"el fence de markdown no se limpio del poc_cmd generado: {captured['poc_cmd']!r}")
    assert captured["poc_cmd"].startswith("/tmp/ft_leak_standalone"), captured["poc_cmd"]


def test_ensure_poc_cmd_passes_real_poc_path_replaces_a_placeholder_looking_argument():
    # Regresion real (CVE-2026-50811, FreeType, 6ta-7ma pasada por el pipeline 100%
    # autonomo): el driver real documenta su propio uso en un comentario ("usage: %s
    # <poc_font.ttf> [runs]\n  poc_font : crash_reproducer_rep01.font") y el LLM copio
    # LITERALMENTE el nombre de ejemplo como si fuera la ruta real -- poc_cmd=
    # '/tmp/ft_leak_standalone poc_font.font 20'. Como YA habia un argumento con la misma
    # extension, el chequeo viejo (solo apendice si la ruta real esta AUSENTE del todo)
    # nunca lo arreglaba -- el driver hacia fopen('poc_font.font'), un fichero inexistente,
    # ANTES de llegar al real inyectado en /tmp/poc.font. Debe REEMPLAZAR el argumento
    # equivocado en su sitio, no anadir uno nuevo al final.
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_passes_real_poc_path
    assert _ensure_poc_cmd_passes_real_poc_path(
        "/tmp/ft_leak_standalone poc_font.font 20", "/tmp/poc.font"
    ) == "/tmp/ft_leak_standalone /tmp/poc.font 20"


def test_ensure_poc_cmd_passes_real_poc_path_still_appends_when_no_placeholder_exists():
    # Pass-through del comportamiento original (cero regresion): si poc_cmd no menciona
    # NINGUN fichero con la misma extension, se sigue apendiendo al final como antes.
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_passes_real_poc_path
    assert _ensure_poc_cmd_passes_real_poc_path(
        "/tmp/poc --verbose", "/tmp/poc.font"
    ) == "/tmp/poc --verbose /tmp/poc.font"


def test_auto_binary_stage_discards_only_the_placeholder_compile_line_not_the_whole_stage(
        monkeypatch):
    """Regresion real (CVE-2026-50811, FreeType, 9na pasada del pipeline 100% autonomo): el
    LLM copio LITERALMENTE la notacion de placeholder del comentario de documentacion del
    driver real ('gcc -O2 -o ft_leak_standalone ft_leak_standalone.c -I<ft-include>
    -L<ft-lib> -lfreetype') como si fuera un comando real. La red de seguridad de
    placeholders (_sanitize_poc_cmd_placeholders) lo detecto bien, pero abortaba la fase
    ENTERA ('return \"\"') -- tirando tambien el heredoc que SI escribio bien el .c, e
    impidiendo que _ensure_compile_step_for_written_c_source (que corre mas abajo, SIN
    depender del intento roto del LLM) llegara siquiera a aplicarse. Debe descartar SOLO esa
    linea de compilacion con el placeholder, nunca la fase completa -- el lab Docker debe
    seguir adelante."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        captured["poc_cmd"] = poc_cmd
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "freetype", "version": "2.14.3", "os": "ubuntu",
        "setup_cmds": [
            "cat > /tmp/ft_leak_standalone.c <<'EOF'\nint main(){return 0;}\nEOF",
            "gcc -O2 -o /tmp/ft_leak_standalone /tmp/ft_leak_standalone.c -I<ft-include> "
            "-L<ft-lib> -lfreetype",
        ],
        "poc_cmd": "/tmp/ft_leak_standalone /tmp/poc.font 20",
        "crash_pattern": "",
    })
    cve_info = "FreeType FT_Get_Var_Design_Coordinates OOB read heap info leak"
    result = ChainResult(cve_id="CVE-2026-50811", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-50811", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert "setup_cmds" in captured, (
        "el lab Docker nunca se llego a invocar -- la fase entera se aborto en vez de "
        "descartar solo la linea de compilacion rota")
    assert not any("<ft-include>" in c or "<ft-lib>" in c for c in captured["setup_cmds"]), (
        "el placeholder sin resolver no debe sobrevivir en los setup_cmds finales")
    assert any("cat >" in c for c in captured["setup_cmds"]), (
        "el heredoc que SI escribio bien el .c debe seguir presente"
    )


def test_ensure_poc_cmd_uses_real_driver_binary_replaces_the_wrong_executable():
    # Regresion real (CVE-2026-50811, FreeType): el driver real se escribe VERBATIM en una
    # ruta FIJA ('/tmp/driver.c' -> compilado a '/tmp/driver'), pero el LLM genera poc_cmd a
    # partir del comentario de USO del propio driver ('usage: %s <poc_font.ttf> [runs]',
    # donde %s es el nombre de ejemplo del fichero original, 'ft_leak_standalone') -- debe
    # reemplazar el PRIMER token (el ejecutable) por la ruta real que de verdad se compila.
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_uses_real_driver_binary
    assert _ensure_poc_cmd_uses_real_driver_binary(
        "/tmp/ft_leak_standalone /tmp/poc.font 20", "/tmp/driver"
    ) == "/tmp/driver /tmp/poc.font 20"


def test_ensure_poc_cmd_uses_real_driver_binary_is_a_noop_when_already_correct():
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_uses_real_driver_binary
    cmd = "/tmp/driver /tmp/poc.font 20"
    assert _ensure_poc_cmd_uses_real_driver_binary(cmd, "/tmp/driver") == cmd


def test_ensure_poc_cmd_uses_real_driver_binary_is_a_noop_without_a_known_path():
    from binoracle.workflows.auto_chain import _ensure_poc_cmd_uses_real_driver_binary
    assert _ensure_poc_cmd_uses_real_driver_binary("/tmp/poc", "") == "/tmp/poc"
    assert _ensure_poc_cmd_uses_real_driver_binary("", "/tmp/driver") == ""


def test_auto_binary_stage_strips_inline_backticks_from_generated_poc_cmd(monkeypatch):
    """Regresion real (CVE-2026-15520, LibreDWG, sin PoC publico alcanzable por ningun canal
    automatico conocido): el modelo a veces envuelve el comando ENTERO en un unico par de
    backticks de 'codigo inline' de markdown, una sola linea, nunca un fence de bloque de
    triple backtick ('`./libredwg -d /path/to/vulnerable/file.dwg`') -- el guardarrail del
    fence de bloque (que exige '```' + salto de linea) no lo detectaba, dejando el backtick
    inicial pegado al nombre del binario ('`./libredwg'), rompiendo la invocacion del shell."""
    from binoracle.workflows import binaryverify

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            if json_mode:
                return _j.dumps({
                    "package": "libredwg", "version": "", "os": "ubuntu",
                    "poc_cmd": "", "crash_pattern": "",
                })
            return "`./libredwg -d /tmp/poc.dwg`"

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["poc_cmd"] = poc_cmd
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = "LibreDWG decompress_R2004_section assertion failure, heap corruption"
    result = ChainResult(cve_id="CVE-2026-15520", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-15520", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=_FakeLLM(),
    )
    assert captured.get("poc_cmd"), "verify_binary_crash_via_dockerfile nunca se llego a invocar"
    assert "`" not in captured["poc_cmd"], (
        f"las comillas invertidas no se limpiaron del poc_cmd generado: {captured['poc_cmd']!r}")
    assert captured["poc_cmd"].startswith("./libredwg"), captured["poc_cmd"]


def test_hallucinated_proprietary_docker_image_falls_back_to_apt_dockerfile(monkeypatch):
    # Bug real encontrado en vivo probando CVE-2021-3449 (OpenSSL): el LLM afirmo
    # docker_image='openssl:1.1.1j' pese a que el prompt pide esto SOLO para software
    # propietario sin paquete apt/apk -- OpenSSL es justo lo contrario (instalable con un
    # simple 'apt-get install openssl'). La imagen inventada nunca existio en Docker Hub
    # ("Unable to find image... pull access denied"), y sin este fallback el lab entero se
    # rendia ahi mismo pese a que la via apt normal (el Dockerfile ya construido, solo sin
    # usar en esta rama) habria funcionado.
    from binoracle.workflows import binaryverify

    calls = {"known_image": None, "dockerfile": None}

    def fake_verify_in_docker(docker_image, poc_cmd, **kw):
        calls["known_image"] = docker_image
        return WpVerifyResult(
            ok=False, available=True, verified=False,
            detail=f"no se pudo arrancar el contenedor ({docker_image})",
            evidence={"launch_stderr": "Unable to find image 'openssl:1.1.1j' locally\n"
                                        "pull access denied for openssl"})

    def fake_verify_via_dockerfile(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        calls["dockerfile"] = dockerfile_body
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="crash confirmado via apt")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_in_docker", fake_verify_in_docker)
    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile",
                        fake_verify_via_dockerfile)

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            return _j.dumps({
                "package": "openssl", "version": "1.1.1j", "os": "ubuntu",
                "docker_image": "openssl:1.1.1j",
                "poc_cmd": "/tmp/openssl-exploit", "crash_pattern": "Segmentation fault",
            })

    cve_info = "NULL pointer dereference in OpenSSL's renegotiation handling (openssl)"
    result = ChainResult(cve_id="CVE-2021-3449", cve_class="native")
    steps = []
    _auto_binary_stage(
        "CVE-2021-3449", cve_info=cve_info, llm_notes={},
        result=result, step=steps.append, llm=_FakeLLM(),
    )
    assert calls["known_image"] == "openssl:1.1.1j", "deberia haber intentado la imagen conocida primero"
    assert calls["dockerfile"], "deberia haber reintentado con el Dockerfile normal basado en apt"
    assert result.verified, "el fallback deberia haber marcado el resultado como verificado"
    assert any("no existe de verdad" in s or "reintentando" in s for s in steps)


def test_auto_binary_stage_installs_python_when_poc_cmd_needs_it(monkeypatch):
    # Bug real confirmado en vivo (CVE-2022-24834, Redis/Lua cjson heap overflow): el
    # paquete vulnerable ('redis-server') y un PoC publico real en Python se identificaron
    # correctamente los dos, pero el Dockerfile generico solo instala el paquete vulnerable
    # -- nunca un interprete. 'python exploit.py ...' fallaba con "python: not found"
    # (exit 127), pese a que todo lo demas se identifico bien. Ver
    # _interpreter_apt_packages_for_poc_cmd.
    from binoracle.workflows import binaryverify

    captured = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        captured.append(dockerfile_body)
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = ("Heap buffer overflow in Redis's Lua cjson module, exploitable via a "
                "crafted EVAL script, redis-server affected versions before 6.2.7.")
    llm = _FakePackageInferLLM({
        "package": "redis-server",
        "version": "6.0",
        "os": "ubuntu",
        "poc_cmd": "python exploit.py 127.0.0.1 6379 127.0.0.1 4444 evil_script.lua",
        "crash_pattern": "Segmentation fault",
    })
    result = ChainResult(cve_id="CVE-2022-24834", cve_class="native")
    _auto_binary_stage(
        "CVE-2022-24834", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert captured, "verify_binary_crash_via_dockerfile nunca se llamo"
    assert any("python3" in df and "python-is-python3" in df for df in captured), (
        f"el Dockerfile nunca instalo el interprete que poc_cmd necesita: {captured}")


def test_auto_binary_stage_does_not_touch_dockerfile_without_an_interpreter(monkeypatch):
    # Cero regresion: un poc_cmd que invoca el binario vulnerable directamente (el caso
    # normal, sin interprete de scripting) no debe anadir ningun apt-get de mas.
    from binoracle.workflows import binaryverify

    captured = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        captured.append(dockerfile_body)
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = "Heap buffer overflow in curl's URL parser, curl affected versions before 8.0."
    llm = _FakePackageInferLLM({
        "package": "curl",
        "version": "7.80",
        "os": "ubuntu",
        "poc_cmd": "curl --url http://127.0.0.1/evil",
        "crash_pattern": "Segmentation fault",
    })
    result = ChainResult(cve_id="CVE-2026-TEST2", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-TEST2", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert captured
    assert all("python" not in df and "perl" not in df for df in captured)


def test_auto_binary_stage_dockerfile_sets_noninteractive_frontend(monkeypatch):
    # Bug real confirmado en vivo (CVE-2024-4577, PHP-CGI RCE), reproducido con un
    # 'docker build' real: sin 'ENV DEBIAN_FRONTEND=noninteractive', cualquier paquete apt
    # que arrastre 'tzdata' (php lo hace) deja a dpkg colgado para siempre en el prompt
    # interactivo de configuracion de zona horaria -- confirmado vivo en el proceso real
    # ('tzdata.config configure') pasados 7 minutos, nunca un apt-get genuinamente lento.
    from binoracle.workflows import binaryverify

    captured = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        captured.append(dockerfile_body)
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "php",
        "version": "8.1.* before 8.1.29, 8.2.* before 8.2.20, 8.3.* before 8.3.8",
        "os": "ubuntu",
        "poc_cmd": "curl http://127.0.0.1/",
        "crash_pattern": "",
    })
    result = ChainResult(cve_id="CVE-2024-4577", cve_class="native")
    _auto_binary_stage(
        "CVE-2024-4577", cve_info="PHP-CGI RCE", llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    assert captured
    for df in captured:
        assert "ENV DEBIAN_FRONTEND=noninteractive" in df
        # La version-rango basura nunca debe llegar al Dockerfile como '=version'.
        assert "before" not in df


def test_auto_binary_stage_attempts_to_start_the_service_before_the_poc(monkeypatch):
    # Bug real confirmado en vivo TRES VECES esta sesion (Redis, ProFTPD, Zephyr RTOS):
    # 'apt-get install' instala el paquete vulnerable pero nunca lo arranca como demonio
    # -- poc_cmd conecta a 127.0.0.1:<puerto> y falla con 'Connection refused', nunca
    # con un crash reconocible.
    from binoracle.workflows import binaryverify

    captured = []

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured.append(setup_cmds or [])
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    llm = _FakePackageInferLLM({
        "package": "proftpd",
        "version": "1.3.5",
        "os": "ubuntu",
        "poc_cmd": "python3 /tmp/exploit.py --host 127.0.0.1 --port 21",
        "crash_pattern": "",
    })
    result = ChainResult(cve_id="CVE-2015-3306", cve_class="native")
    _auto_binary_stage(
        "CVE-2015-3306", cve_info="ProFTPD mod_copy arbitrary file read/write",
        llm_notes={}, result=result, step=lambda m: None, llm=llm,
    )
    assert captured
    assert any("service proftpd start" in sc for sc in captured[0])
