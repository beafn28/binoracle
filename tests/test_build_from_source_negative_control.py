"""Tests para la estrategia de lab 'build desde codigo fuente real + control negativo'
(`_try_build_from_source_strategy` y sus helpers puros, `binoracle/workflows/auto_chain.py`).

Contexto (ver ROADMAP.md, sesion 2026-12-17/18): verificada A MANO primero (CVE-2026-15520,
GNU LibreDWG) -- construir el `dwgread` real sin modificar en el commit vulnerable EXACTO que
nombra la NVD ("GNU LibreDWG 0.13.4-154-g0b573035" -> commit 0b573035), correr el PoC publico
real contra el, y exigir un control negativo: el MISMO PoC contra el commit del parche real NO
debe crashear. Esta funcion automatiza exactamente esos pasos, genericamente -- ningun nombre
de proyecto ni bandera de build especifica de LibreDWG en el codigo.

La motivacion del control negativo es un hallazgo real de la MISMA sesion (CVE-2022-37434,
zlib): sin el, el motor marco VERIFICADO un crash que resulto ser un falso positivo (un bug en
un harness C improvisado por el LLM, no la CVE real). Esta estrategia evita ESE modo de fallo
por diseno: nunca compila un harness inventado, siempre el codigo real del proyecto; y nunca
confia en un crash sin probar primero que el commit parcheado NO crashea con el mismo PoC.

Todos los tests son deterministas/sin red (mockean verify_binary_crash_via_dockerfile)."""
import base64
import os

from binoracle.workflows.auto_chain import (
    _extract_vulnerable_commit_hash,
    _find_patch_urls,
    _repo_and_patch_commit_from_patch_urls,
    _build_from_source_dockerfile,
    _build_from_source_dockerfile_asan,
    _try_build_from_source_strategy,
    _chunked_base64_write_cmds,
    _format_real_run_evidence,
    ChainResult,
    _auto_binary_stage,
)
from binoracle.workflows.wpverify import WpVerifyResult


class _Info:
    def __init__(self, description="", references=None):
        self.description = description
        self.references = references or []

    def __str__(self):
        # La _CVEInfo_ real (cvelookup.py) es un @dataclass, cuyo __repr__ auto-generado
        # (usado por str() al no tener __str__ propio) incluye description='...' entre otros
        # campos -- _auto_binary_stage pasa str(cve_info)[:2000] al chequeo de grounding del
        # paquete propuesto por el LLM, asi que este doble de prueba debe imitar eso o la
        # grounding fallaria SIEMPRE por un artefacto del test, no del codigo real.
        return f"CVEInfo(description={self.description!r})"


def test_extract_vulnerable_commit_hash_git_describe_style():
    # Caso real: CVE-2026-15520 (LibreDWG), la NVD nombra la version EXACTA con el formato
    # 'git describe' (tag-N-g<hash corto>).
    info = _Info(description=(
        "A vulnerability was determined in GNU LibreDWG 0.13.4-154-g0b573035. This impacts "
        "the function decompress_R2004_section of the file src/decode.c."))
    assert _extract_vulnerable_commit_hash(info) == "0b573035"


def test_extract_vulnerable_commit_hash_bare_mention():
    info = _Info(description="A bug was introduced in commit abc1234def and never fixed.")
    assert _extract_vulnerable_commit_hash(info) == "abc1234def"


def test_extract_vulnerable_commit_hash_absent_returns_empty():
    info = _Info(description=(
        "zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow in "
        "inflate in inflate.c via a large gzip header extra field."))
    assert _extract_vulnerable_commit_hash(info) == ""


def test_extract_vulnerable_commit_hash_rejects_a_before_qualified_fix_commit():
    # Regresion real (CVE-2026-50811, FreeType, pipeline 100% autonomo): la descripcion dice
    # literalmente "versions before commit 5a280ecde6f3..." -- ese hash es el commit del
    # PARCHE (confirmado: es el MISMO que _find_patch_urls/NVD ya dan como fix commit), NO
    # el vulnerable -- el texto dice justo lo contrario, "antes de" ese commit. Sin esto,
    # _try_build_from_source_strategy construia y probaba el PoC contra el codigo YA
    # ARREGLADO: el heap-spray del PoC nunca podia filtrar nada (0/20, no un fallo de
    # infraestructura), un falso negativo silencioso e indistinguible de un PoC que de
    # verdad no funciona. Debe devolver '' -- deja que el fallback existente
    # ('patch_commit~1') calcule el padre correctamente.
    info = _Info(description=(
        "An out-of-bounds read vulnerability exists in FreeType 2.14.3 and versions before "
        "commit 5a280ecde6f324de0d226261036e736e0cb49a71 in src/truetype/ttgxvar.c, in the "
        "TT_Get_Var_Design implementation used by FT_Get_Var_Design_Coordinates"))
    assert _extract_vulnerable_commit_hash(info) == ""


def test_extract_vulnerable_commit_hash_still_accepts_an_unqualified_commit_mention():
    # Pass-through (cero regresion): sin un calificador "before"/"prior to" delante, una
    # mencion directa de commit se sigue aceptando tal cual como antes.
    info = _Info(description=(
        "A vulnerability was introduced in commit abc1234def and fixed later."))
    assert _extract_vulnerable_commit_hash(info) == "abc1234def"


def test_repo_and_patch_commit_from_patch_urls_real_shape():
    urls = ["https://github.com/LibreDWG/libredwg/commit/"
            "3d0f9fc2eddbd6579c99af3111c37c98f03475d0.diff"]
    repo, commit = _repo_and_patch_commit_from_patch_urls(urls)
    assert repo == "https://github.com/LibreDWG/libredwg"
    assert commit == "3d0f9fc2eddbd6579c99af3111c37c98f03475d0"


def test_repo_and_patch_commit_from_patch_urls_none_matching():
    # Un parche de Drupal/GHSA sin forma de commit de GitHub reconocible -> ('', '')
    assert _repo_and_patch_commit_from_patch_urls(["https://www.drupal.org/sa-core-2026-004"]) \
        == ("", "")
    assert _repo_and_patch_commit_from_patch_urls([]) == ("", "")


def test_find_patch_urls_recognizes_gitlab_commit_links():
    # Regresion real: CVE-2026-23865 (FreeType) -- corriendo el pipeline 100% autonomo
    # (`binoracle cve CVE-2026-23865`, solo el ID, nada mas) este fallaba en la etapa
    # "[4/8] PATCH DIFF" con "sin URL de parche en referencias NVD" y degradaba todo el
    # resto a un fallback de investigacion WEB equivocado (clasifico la CVE como "sqli"),
    # pese a que NVD SI trae el commit del parche -- solo que como URL de GitLab
    # (gitlab.com/freetype/freetype/-/commit/<hash>), nunca de GitHub. _find_patch_urls solo
    # reconocia github.com antes de este fix.
    class FakeCveInfo:
        references = [
            {"url": "https://gitlab.com/freetype/freetype/-/commit/"
                    "fc85a255849229c024c8e65f536fe1875d84841c"},
        ]
    urls = _find_patch_urls(FakeCveInfo())
    assert urls == ["https://gitlab.com/freetype/freetype/-/commit/"
                     "fc85a255849229c024c8e65f536fe1875d84841c.diff"]


def test_repo_and_patch_commit_from_patch_urls_gitlab_shape():
    urls = ["https://gitlab.com/freetype/freetype/-/commit/"
            "fc85a255849229c024c8e65f536fe1875d84841c.diff"]
    repo, commit = _repo_and_patch_commit_from_patch_urls(urls)
    assert repo == "https://gitlab.com/freetype/freetype"
    assert commit == "fc85a255849229c024c8e65f536fe1875d84841c"


def test_repo_and_patch_commit_from_patch_urls_gitlab_freedesktop_shape():
    # Cualquier instancia de GitLab, no solo gitlab.com -- confirmado contra el mismo CVE
    # resuelto a mano esta sesion con gitlab.freedesktop.org (LibreDWG/FreeType upstream).
    urls = ["https://gitlab.freedesktop.org/freetype/freetype/-/commit/"
            "5c79d6cd1ac73d70a55f3d963fb568aa32f6d794.diff"]
    repo, commit = _repo_and_patch_commit_from_patch_urls(urls)
    assert repo == "https://gitlab.freedesktop.org/freetype/freetype"
    assert commit == "5c79d6cd1ac73d70a55f3d963fb568aa32f6d794"


def test_build_from_source_dockerfile_has_no_project_specific_flags():
    # Regresion real: `--disable-dxf` parecia inofensivo para LibreDWG pero rompia el link
    # ('undefined reference to find_numfield') -- confirmado a mano. El Dockerfile generico
    # nunca debe llevar NINGUNA bandera de ./configure especifica de un proyecto.
    body = _build_from_source_dockerfile("https://github.com/LibreDWG/libredwg", "0b573035")
    assert "git clone https://github.com/LibreDWG/libredwg" in body
    assert "git checkout 0b573035" in body
    assert "./configure\n" in body or "./configure)" in body
    assert "--disable" not in body
    assert "build-essential" in body and "cmake" in body


def test_build_from_source_dockerfile_includes_common_optional_codec_libs():
    # Regresion real: validando CVE-2026-84383 (libheif) a mano, el Dockerfile generico sin
    # libde265-dev/libx265-dev construia bien pero SIN el plugin de decodificacion HEVC -- el
    # PoC real fallaba con "No decoding plugin installed" en vez de llegar a la ruta vulnerable
    # y crashear. Confirmado a mano: anadiendo estas librerias opcionales (genericas, ningun
    # proyecto concreto las exige via bandera), el mismo PoC SI crashea en el commit vulnerable
    # y no crashea (rechazo limpio) en el commit parcheado.
    body = _build_from_source_dockerfile("https://github.com/strukturag/libheif", "abc1234")
    for pkg in ("libde265-dev", "libx265-dev", "libjpeg-dev", "libpng-dev",
                "zlib1g-dev", "libxml2-dev", "libssl-dev"):
        assert pkg in body


def test_build_from_source_dockerfile_includes_libpcre2_dev():
    # Regresion real: validando CVE-2026-9504 (LibreDWG, bit_convert_TU) a mano, dwggrep
    # compilaba bien sin libpcre2-dev pero SIN motor de patrones (todo el bloque
    # #ifdef HAVE_PCRE2_H queda fuera) -- cualquier "dwggrep PATTERN FILE" terminaba con
    # exit=1 sin salida, antes de abrir el DWG. Mismo patron que el gap de codecs de libheif.
    body = _build_from_source_dockerfile("https://github.com/LibreDWG/libredwg", "abc1234")
    assert "libpcre2-dev" in body


def test_build_from_source_dockerfile_initializes_git_submodules_and_skips_cmake_tests():
    # Regresion real, encontrada intentando validar CVE-2025-14957 (WebAssembly Binaryen,
    # IRBuilder::makeLocalGet, null deref): el build con cmake nunca fallaba (sin "docker
    # build fallo" en el detail), pero poc_cmd fallaba con "wasm-opt: not found" (exit 127) --
    # el binario nunca se producia. Causa real: CMakeLists.txt de Binaryen tiene
    # option(BUILD_TESTS "..." ON) por defecto, que hace add_subdirectory(third_party/
    # googletest) -- sin el submodulo git inicializado esa carpeta esta vacia y la
    # configuracion de cmake aborta ENTERA, asi que nada se construye, ni siquiera wasm-opt
    # (que no depende de los tests). `git submodule update --init --recursive` en un repo sin
    # submodulos (el caso comun) no hace nada y nunca falla -- seguro para cualquier proyecto.
    # `-DBUILD_TESTS=OFF` evita depender de submodulos solo-para-tests desde el principio (mas
    # rapido tambien); una `-D` que el proyecto no define es ignorada silenciosamente por
    # cmake, nunca un error.
    body = _build_from_source_dockerfile("https://github.com/WebAssembly/binaryen", "abc1234")
    assert "git submodule update --init --recursive" in body
    assert "-DBUILD_TESTS=OFF" in body
    assert "-DBUILD_FUZZTEST=OFF" in body
    assert "-DENABLE_WERROR=OFF" in body
    # El submodule update debe correr DESPUES del checkout del commit exacto -- un submodulo
    # inicializado contra el commit equivocado (p.ej. el de HEAD de main en vez del commit
    # vulnerable) seria tan malo como no inicializarlo.
    assert body.index("git checkout abc1234") < body.index("git submodule update")


def test_build_from_source_dockerfile_asan_also_initializes_submodules_and_skips_tests():
    # Mismo fix que arriba, aplicado tambien a la variante ASan -- ambas rutas comparten la
    # misma estructura de Dockerfile generica, asi que un gap de infraestructura real en una
    # (Binaryen necesita ambas: el build normal para confirmar que compila y la variante ASan
    # para bugs de memoria que no crashean sin instrumentacion) tiene que estar arreglado en
    # las dos o la que falte seguira produciendo el mismo "wasm-opt: not found".
    body = _build_from_source_dockerfile_asan("https://github.com/WebAssembly/binaryen", "abc1234")
    assert "git submodule update --init --recursive" in body
    assert "-DBUILD_TESTS=OFF" in body
    assert "-DENABLE_WERROR=OFF" in body


def test_build_from_source_dockerfile_runs_make_install():
    # Regresion real, confirmada en vivo validando CVE-2026-9501 (LibreDWG,
    # decompress_R2004_section, reachable assertion): sin `make install`, el binario
    # compilado se queda dentro del arbol de build (p.ej. /src/programs/dwgread) y NUNCA en el
    # PATH -- un poc_cmd razonable como "dwgread /tmp/poc.dwg" (la forma que el LLM genera
    # normalmente, el nombre del programa tal cual) falla con "dwgread: not found" (exit 127)
    # ANTES de ejecutar el binario, un falso negativo silencioso de infraestructura. Confirmado
    # a mano: el mismo binario invocado por su ruta real de build SI dispara la assertion
    # exacta que nombra la CVE; con este fix, `_try_build_from_source_strategy` llega a
    # verified=True con el poc_cmd simple, sin necesitar ninguna ruta manual.
    body = _build_from_source_dockerfile("https://github.com/LibreDWG/libredwg", "0b573035")
    assert "make install" in body
    assert "ldconfig" in body


def test_strategy_not_applicable_without_vulnerable_commit_nor_patch_commit():
    # Sin ningun commit (ni vulnerable exacto en la descripcion, ni de parche resoluble --
    # la inmensa mayoria de CVEs reales), la estrategia ni siquiera se intenta.
    info = _Info(description="zlib heap buffer overflow in inflate.c")
    assert _try_build_from_source_strategy(info, "poc_cmd", "", [], lambda m: None) is None


def test_strategy_not_applicable_without_patch_commit():
    # Commit vulnerable SI presente, pero sin ningun commit de parche conocido (p.ej. CVE sin
    # referencias de GitHub resolubles) -- tampoco aplica (el control negativo es obligatorio,
    # sin commit de parche no hay forma de ejecutarlo).
    info = _Info(description="GNU LibreDWG 0.13.4-154-g0b573035 heap overflow", references=[])
    assert _try_build_from_source_strategy(info, "poc_cmd", "", [], lambda m: None) is None


def test_strategy_falls_back_to_patch_commit_parent_when_no_explicit_vulnerable_commit(
        monkeypatch):
    # Caso real: CVE-2026-9501/CVE-2026-9502 (LibreDWG, la MISMA funcion
    # decompress_R2004_section que CVE-2026-15520) solo dicen "up to 0.14" -- sin version
    # 'git describe' -- pero SI traen un commit de parche real resuelto por _find_patch_urls.
    # Sin un commit vulnerable explicito, debe usar el PADRE del commit del parche
    # ('<hash>~1', sintaxis de git) como commit vulnerable, en vez de rendirse.
    from binoracle.workflows import binaryverify

    calls = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        calls.append(dockerfile_body)
        if "checkout e501cb9926c1e9a07a0d1cc997f3e69e9be801c9~1" in dockerfile_body:
            return WpVerifyResult(ok=True, available=True, verified=True,
                                  detail="CRASH confirmado: exit_code=134 (SIGABRT)")
        assert "checkout e501cb9926c1e9a07a0d1cc997f3e69e9be801c9\n" in dockerfile_body, (
            "el control negativo debe usar el commit del parche TAL CUAL, sin '~1'")
        return WpVerifyResult(ok=True, available=True, verified=False,
                              detail="PoC ejecutado (exit=1) pero sin signal de crash")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    info = _Info(
        description=("A vulnerability was identified in GNU LibreDWG up to 0.14. This "
                     "affects the function decompress_R2004_section of the file "
                     "src/decode.c. The manipulation leads to heap-based buffer overflow."),
        references=[{"url": "https://github.com/LibreDWG/libredwg/commit/"
                            "e501cb9926c1e9a07a0d1cc997f3e69e9be801c9"}])
    wr = _try_build_from_source_strategy(info, "/tmp/poc.dwg", "", [], lambda m: None)
    assert wr is not None
    assert wr.verified is True
    assert len(calls) == 2


def test_strategy_not_applicable_without_poc_cmd():
    info = _Info(
        description="GNU LibreDWG 0.13.4-154-g0b573035 heap overflow",
        references=[{"url": "https://github.com/LibreDWG/libredwg/commit/"
                            "3d0f9fc2eddbd6579c99af3111c37c98f03475d0"}])
    assert _try_build_from_source_strategy(info, "", "", [], lambda m: None) is None


def _info_with_patch():
    return _Info(
        description="GNU LibreDWG 0.13.4-154-g0b573035 heap overflow in decompress_R2004_section",
        references=[{"url": "https://github.com/LibreDWG/libredwg/commit/"
                            "3d0f9fc2eddbd6579c99af3111c37c98f03475d0"}])


def test_strategy_verified_when_vulnerable_crashes_and_patched_does_not(monkeypatch):
    # El caso de exito real: vulnerable crashea, parcheado no -- exactamente lo que se
    # confirmo a mano con CVE-2026-15520/LibreDWG.
    from binoracle.workflows import binaryverify
    calls = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        calls.append(dockerfile_body)
        if "checkout 0b573035" in dockerfile_body:
            return WpVerifyResult(ok=True, available=True, verified=True,
                                  detail="CRASH confirmado: exit_code=134 (SIGABRT)")
        assert "checkout 3d0f9fc2eddbd6579c99af3111c37c98f03475d0" in dockerfile_body
        return WpVerifyResult(ok=True, available=True, verified=False,
                              detail="PoC ejecutado (exit=1) pero sin signal de crash")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)
    wr = _try_build_from_source_strategy(
        _info_with_patch(), "/tmp/poc.dwg", "", [], lambda m: None)
    assert wr is not None
    assert wr.verified is True
    assert len(calls) == 2, "debe compilar y correr AMBOS commits, nunca solo el vulnerable"


def test_strategy_not_verified_when_patched_also_crashes(monkeypatch):
    # El PoC no distingue version -- ambos commits crashean igual -- nunca se confirma.
    from binoracle.workflows import binaryverify

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="CRASH confirmado: exit_code=134 (SIGABRT)")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)
    wr = _try_build_from_source_strategy(
        _info_with_patch(), "/tmp/poc.dwg", "", [], lambda m: None)
    assert wr is not None
    assert wr.verified is False
    assert "TAMBIEN crashea" in wr.detail or "tambien crashea" in wr.detail.lower()


def test_strategy_not_verified_when_negative_control_build_fails(monkeypatch):
    # El commit vulnerable crashea de verdad, pero el control negativo no se pudo siquiera
    # construir (p.ej. el repo cambio de build system entre commits) -- sin el control
    # negativo, nunca se marca verificado, por fuerte que sea el crash del lado vulnerable.
    from binoracle.workflows import binaryverify

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        if "checkout 0b573035" in dockerfile_body:
            return WpVerifyResult(ok=True, available=True, verified=True,
                                  detail="CRASH confirmado: exit_code=134 (SIGABRT)")
        return WpVerifyResult(ok=True, available=True, verified=False,
                              detail="docker build fallo -- Dockerfile invalido o paquete no disponible")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)
    wr = _try_build_from_source_strategy(
        _info_with_patch(), "/tmp/poc.dwg", "", [], lambda m: None)
    assert wr is not None
    assert wr.verified is False
    assert "no pudo construirse" in wr.detail


def test_strategy_returns_unconfirmed_when_vulnerable_commit_does_not_even_crash(monkeypatch):
    # El commit "vulnerable" no crashea ni siquiera con ASan (ver el fallback de ASan abajo) --
    # nunca se intenta el control negativo (no hay nada que confirmar), se devuelve no
    # verificado.
    from binoracle.workflows import binaryverify
    calls = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        calls.append(dockerfile_body)
        return WpVerifyResult(ok=True, available=True, verified=False,
                              detail="PoC ejecutado (exit=1) pero sin signal de crash")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)
    wr = _try_build_from_source_strategy(
        _info_with_patch(), "/tmp/poc.dwg", "", [], lambda m: None)
    assert wr is not None
    assert wr.verified is False
    assert len(calls) == 2, (
        "sin crash en el build normal (que SI compilo y corrio), debe reintentar UNA vez con "
        "ASan antes de rendirse; sin crash tampoco con ASan, nunca se intenta el control "
        "negativo")


def test_strategy_retries_with_asan_when_normal_build_runs_but_finds_no_crash(monkeypatch):
    # Caso real: CVE-2026-9504 (LibreDWG, bit_convert_TU, heap-OOB-read de 1-2 bytes) -- el
    # build normal SI compila y corre el PoC real, pero no crashea (un OOB read de pocos bytes
    # casi nunca pisa pagina no mapeada sin instrumentacion). El fallback con ASan SI confirma
    # el crash, y el control negativo (commit parcheado) tambien debe usar la variante ASan.
    from binoracle.workflows import binaryverify
    calls = []

    def fake_verify(dockerfile_body, poc_cmd, crash_patterns=None, **kw):
        calls.append((dockerfile_body, tuple(crash_patterns or [])))
        asan = "fsanitize=address" in dockerfile_body
        if "checkout 0b573035" in dockerfile_body:
            if not asan:
                return WpVerifyResult(ok=True, available=True, verified=False,
                                      detail="PoC ejecutado (exit=0) pero sin signal de crash")
            return WpVerifyResult(ok=True, available=True, verified=True,
                                  detail="patron de crash encontrado: 'AddressSanitizer'")
        # commit parcheado: nunca crashea, con o sin ASan
        return WpVerifyResult(ok=True, available=True, verified=False,
                              detail="PoC ejecutado (exit=0) pero sin signal de crash")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)
    wr = _try_build_from_source_strategy(
        _info_with_patch(), "/tmp/poc.dwg", "", [], lambda m: None)
    assert wr is not None
    assert wr.verified is True
    # vulnerable sin ASan, vulnerable con ASan, parcheado con ASan (la misma variante que
    # confirmo el crash del lado vulnerable, nunca la variante sin ASan para el control)
    assert len(calls) == 3
    assert "fsanitize=address" not in calls[0][0]
    assert "fsanitize=address" in calls[1][0]
    assert "AddressSanitizer" in calls[1][1]
    assert "fsanitize=address" in calls[2][0], (
        "el control negativo debe usar la MISMA variante (ASan) que confirmo el crash, no la "
        "variante normal")


def test_auto_binary_stage_prefers_source_build_strategy_over_apt(monkeypatch):
    """Integracion end-to-end (sin Docker real): cuando la descripcion de la CVE trae el
    commit vulnerable exacto Y hay un commit de parche resoluble, `_auto_binary_stage` usa la
    estrategia de build-desde-fuente en vez de construir un Dockerfile apt-install -- y
    `result.verified` refleja el resultado CON el control negativo ya aplicado."""
    from binoracle.workflows import binaryverify
    from binoracle.workflows.auto_chain import ChainResult, _auto_binary_stage

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            return _j.dumps({
                "package": "libredwg",
                "version": "0.13.4",
                "os": "ubuntu",
                "setup_cmds": [],
                "poc_cmd": "/tmp/poc.dwg",
                "crash_pattern": "",
            })

    calls = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        calls.append(dockerfile_body)
        if "checkout 0b573035" in dockerfile_body:
            return WpVerifyResult(ok=True, available=True, verified=True,
                                  detail="CRASH confirmado: exit_code=134 (SIGABRT)")
        return WpVerifyResult(ok=True, available=True, verified=False,
                              detail="PoC ejecutado (exit=1) pero sin signal de crash")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = _Info(
        description=("A vulnerability was determined in GNU LibreDWG 0.13.4-154-g0b573035. "
                     "This impacts the function decompress_R2004_section of the file "
                     "src/decode.c. Executing a manipulation can lead to heap-based buffer "
                     "overflow."),
        references=[{"url": "https://github.com/LibreDWG/libredwg/commit/"
                            "3d0f9fc2eddbd6579c99af3111c37c98f03475d0"}])
    result = ChainResult(cve_id="CVE-2026-15520", cve_class="native")
    out = _auto_binary_stage(
        "CVE-2026-15520", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=_FakeLLM())
    assert result.verified is True
    assert "VERIFICADO" in out
    assert "código fuente real" in out
    assert len(calls) == 2, "debe haber compilado y corrido AMBOS commits, nunca un apt install"
    assert all("git clone" in c for c in calls), "nunca debe caer al Dockerfile apt-install"


def test_chunked_base64_write_cmds_round_trips_arbitrary_binary_data():
    # Bug real encontrado validando CVE-2026-9502 (LibreDWG) con un PoC .dwg real de ~188KB:
    # un unico 'echo <base64 completo> | base64 -d > fichero' falla con "argument list too
    # long" via docker exec. El helper trocea en comandos cortos; aqui se confirma el
    # round-trip completo EJECUTANDO los comandos de verdad en un shell real (no solo
    # inspeccionando el texto generado).
    #
    # Bug real DEL PROPIO TEST, encontrado en vivo en CI (GitHub Actions, no reproducia en
    # este Mac): la version original unia los ~3130 comandos generados (chunk_size=64,
    # deliberadamente pequeno para forzar muchos fragmentos) en UN SOLO string de script y lo
    # pasaba como UN SOLO argumento de 'sh -c <script>' -- exactamente el mismo "argument list
    # too long" (OSError errno 7) que esta funcion existe para evitar, solo que aqui lo
    # disparaba el propio metodo de prueba, no el codigo bajo prueba: en produccion
    # (binaryverify.py) cada comando de setup_cmds se pasa a un 'docker exec' SEPARADO, nunca
    # unidos en un solo argv -- el limite real de ARG_MAX varia por maquina (mas bajo en el
    # runner de GitHub Actions que en este Mac, que no lo disparaba). Arreglado para invocar
    # cada comando por separado (un 'sh -c <cmd>' por elemento), igual que hace produccion --
    # cada fragmento individual es corto (chunk_size=64 base64 == unas pocas decenas de bytes)
    # y nunca se acerca a ningun limite de ARG_MAX real.
    import subprocess as _sp
    import os as _os

    data = _os.urandom(200003)  # tamano deliberadamente no multiplo de nada "bonito"
    cmds = _chunked_base64_write_cmds("/tmp/_binoracle_test_chunked.bin", data, chunk_size=64)
    assert len(cmds) > 100, "con chunk_size pequeno debe generar muchos comandos cortos"
    try:
        for cmd in cmds:
            r = _sp.run(["sh", "-c", cmd], capture_output=True, timeout=10)
            assert r.returncode == 0, f"comando fallo: {cmd!r}: {r.stderr!r}"
        with open("/tmp/_binoracle_test_chunked.bin", "rb") as fh:
            assert fh.read() == data
    finally:
        try:
            _os.remove("/tmp/_binoracle_test_chunked.bin")
        except OSError:
            pass


def test_chunked_base64_write_cmds_rejects_chunk_size_not_multiple_of_four():
    # chunk_size debe ser multiplo de 4 (bloque base64) o el troceado produciria fragmentos
    # que no decodifican de forma independiente -- ver docstring de la funcion.
    try:
        _chunked_base64_write_cmds("/tmp/x", b"abc", chunk_size=65)
        assert False, "deberia fallar el assert interno"
    except AssertionError:
        pass


def test_chunked_base64_write_cmds_first_command_truncates_existing_file():
    cmds = _chunked_base64_write_cmds("/dest/path.bin", b"hola", chunk_size=64)
    assert cmds[0] == "rm -f /dest/path.bin"


def test_run_helper_does_not_crash_on_invalid_utf8_subprocess_output():
    # Bug real encontrado en vivo validando CVE-2026-9502 (LibreDWG): el PoC SI crasheo el
    # binario real, pero su salida (contenido de heap/stack sin formato) traia bytes no-UTF8.
    # wpverify._run usaba text=True con el modo "strict" por defecto -- decodificar esa salida
    # lanzaba UnicodeDecodeError sin capturar, tumbando el verificador justo al confirmar el
    # crash que se queria detectar. errors="replace" debe absorber esto sin excepcion.
    from binoracle.workflows.wpverify import _run

    # printf con un byte invalido en UTF-8 (0x9b no es un byte de inicio valido en ninguna
    # secuencia UTF-8) -- reproduce exactamente la forma del fallo real sin Docker.
    r = _run(["printf", "antes\\233despues"], timeout=5)
    assert r.returncode == 0
    assert "antes" in r.stdout and "despues" in r.stdout


def test_build_from_source_dockerfile_asan_sets_sanitizer_flags():
    # Regresion real: CVE-2026-9504 (LibreDWG, bit_convert_TU) -- un heap-buffer-overflow READ
    # de 1-2 bytes no crashea bajo un build normal (confirmado en vivo: exit=0, salida con
    # texto corrupto en vez de SIGSEGV). CFLAGS/CXXFLAGS/LDFLAGS via ENV son leidos por
    # autoconf directamente y por cmake como valor inicial de sus propias flags -- generico,
    # ningun proyecto concreto necesita una bandera especial para esto.
    body = _build_from_source_dockerfile_asan("https://github.com/LibreDWG/libredwg", "abc1234")
    assert "fsanitize=address" in body
    assert "CMAKE_C_FLAGS" in body
    assert "ASAN_OPTIONS" in body
    assert "abort_on_error=1" in body, (
        "sin esto, ASan por defecto termina con exit=1 (no una signal de crash reconocida) en "
        "vez de abortar con SIGABRT")


def test_strategy_always_passes_no_cache_true_to_verify_binary_crash_via_dockerfile(
        monkeypatch):
    """Regresion real (CVE-2026-50811, FreeType, pipeline 100% autonomo, 5ta-6ta pasada):
    el Dockerfile de build-desde-fuente (_build_from_source_dockerfile) usa '|| true'
    genericamente en cada paso de configure/make/install para tolerar proyectos sin ese
    target -- si en una ejecucion ANTERIOR ese paso fallo de verdad (p.ej. un git clone con
    un hipo de red transitorio), la capa sigue devolviendo exit 0 y Docker la cachea como
    exitosa PARA SIEMPRE mientras el Dockerfile no cambie: cada verificacion POSTERIOR de la
    MISMA CVE reutiliza la capa rota indefinidamente, un falso negativo silencioso que nunca
    se autocorrige. Confirmado en vivo: 'docker builder prune -af' + una build manual con el
    mismo Dockerfile compilo freetype correctamente -- la build en si no estaba mal, la capa
    CACHEADA de una ejecucion previa si. Esta estrategia debe pasar siempre no_cache=True,
    nunca reusar la cache de capas de Docker para este Dockerfile en particular."""
    from binoracle.workflows import binaryverify
    calls = []

    def fake_verify(dockerfile_body, poc_cmd, no_cache=False, **kw):
        calls.append(no_cache)
        return WpVerifyResult(ok=True, available=True, verified=False,
                              detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)
    _try_build_from_source_strategy(_info_with_patch(), "/tmp/poc.dwg", "", [], lambda m: None)
    assert calls, "verify_binary_crash_via_dockerfile nunca se llego a invocar"
    assert all(no_cache is True for no_cache in calls), (
        f"todas las llamadas deben pasar no_cache=True, se vio: {calls}")


def test_strategy_preserves_patched_commit_evidence_for_step_by_step_screenshots(monkeypatch):
    """Pedido directamente: capturas de evidencia PASO A PASO reales, no solo un resumen de
    una linea. Antes, en cuanto se comprobaba wr_patched.verified, la evidencia REAL del
    control negativo (stdout/stderr/exit_code reales del commit PARCHEADO) se descartaba por
    completo -- el informe y las capturas solo podian mostrar el lado vulnerable. Ahora debe
    preservarse en wr.evidence['patched_control_evidence'], para que
    _capture_binary_verify_steps_screenshots pueda generar una captura real distinta para
    cada paso (vulnerable vs. parcheado)."""
    from binoracle.workflows import binaryverify

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        if "checkout 0b573035" in dockerfile_body:
            return WpVerifyResult(
                ok=True, available=True, verified=True,
                detail="CRASH confirmado: exit_code=134 (SIGABRT)",
                evidence={"poc_cmd": poc_cmd, "exit_code": 134,
                         "stdout": "", "stderr": "malloc(): invalid size (unsorted)"})
        return WpVerifyResult(
            ok=True, available=True, verified=False,
            detail="PoC ejecutado (exit=0) pero sin signal de crash",
            evidence={"poc_cmd": poc_cmd, "exit_code": 0,
                     "stdout": "clean run, no crash", "stderr": ""})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)
    wr = _try_build_from_source_strategy(
        _info_with_patch(), "/tmp/poc.dwg", "", [], lambda m: None)
    assert wr is not None and wr.verified
    patched_ev = wr.evidence.get("patched_control_evidence")
    assert patched_ev is not None, "la evidencia del control negativo debe preservarse"
    assert patched_ev["exit_code"] == 0
    assert patched_ev["stdout"] == "clean run, no crash"
    # La evidencia del lado VULNERABLE tambien debe seguir intacta en wr.evidence (no
    # sobreescrita por la del parcheado).
    assert wr.evidence["exit_code"] == 134
    assert "malloc" in wr.evidence["stderr"]


def test_format_real_run_evidence_includes_cmd_exit_code_and_output():
    ev = {"poc_cmd": "/tmp/poc.dwg", "exit_code": 134,
         "stdout": "", "stderr": "malloc(): invalid size (unsorted)"}
    formatted = _format_real_run_evidence(ev)
    assert "/tmp/poc.dwg" in formatted
    assert "134" in formatted
    assert "SIGABRT" in formatted
    assert "malloc(): invalid size (unsorted)" in formatted


def test_format_real_run_evidence_handles_empty_evidence():
    assert _format_real_run_evidence({}) == "(sin evidencia)"
    assert _format_real_run_evidence(None) == "(sin evidencia)"


# ── Feature: generate a PoC driver from the real patch diff, as a last resort ──

def test_generate_poc_driver_from_patch_diff_is_grounded_in_the_real_diff(monkeypatch):
    """Pedido explicitamente por el usuario tras confirmar que varias CVEs reales de esta
    sesion (GNU LibreDWG CVE-2026-15520, OpenJPEG CVE-2024-56827) no tienen NINGUN PoC
    publico alcanzable por ningun canal conocido. En vez de dejar que el LLM derive poc_cmd
    solo de la descripcion en prosa (mucho menos fiable), se genera un driver C anclado al
    DIFF REAL del parche -- nunca inventado sin ninguna base real. Sin diff real
    (patch_diff_analysis vacio), debe negarse a generar nada."""
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            # Confirma que el prompt real incluye el diff real, nunca solo la descripcion.
            user_msg = str(messages[1].content)
            assert "removed_vulnerable_call(user_input)" in user_msg
            return ("#include <stdio.h>\n#include <string.h>\n"
                   "int main(){ char buf[8]; strcpy(buf, \"AAAAAAAAAAAAAAAA\"); return 0; }")

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    removed_vulnerable_call(user_input);\n"
                            "+    if (len > MAX) return -1;\n+    safe_call(user_input, len);",
    }}
    src, desc = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "Buffer overflow in example_lib", llm_notes, _FakeLLM(), lambda m: None)
    assert "#include" in src
    assert "strcpy" in src
    assert "CVE-2099-00000" in desc


def test_generate_poc_driver_from_patch_diff_refuses_without_a_real_diff():
    """Sin un diff REAL del que partir, no se genera nada -- inventar un driver sin NINGUNA
    base real seria exactamente el 'harness C inventado por el LLM' que el resto del pipeline
    ya evita deliberadamente en todos los demas caminos."""
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            raise AssertionError("no deberia llamarse al LLM sin un diff real")

    src, desc = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE", {}, _FakeLLM(), lambda m: None)
    assert src == "" and desc == ""

    src2, desc2 = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE",
        {"patch_diff_analysis": {"raw_diff_snippet": "x"}}, _FakeLLM(), lambda m: None)
    assert src2 == "" and desc2 == ""


def test_generate_poc_driver_from_patch_diff_logs_the_refusal_reason(monkeypatch):
    """Hueco real de transparencia encontrado verificando en vivo CVE-2024-56827 (OpenJPEG):
    el camino sin diff real devolvia ("", "") totalmente en silencio -- en el pipeline real,
    el caller solo comprueba 'if _gen_src:' y, si esta vacio, sigue sin loguear NADA, dejando
    un intento de generacion rechazado indistinguible de uno que nunca se intento siquiera."""
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            raise AssertionError("no deberia llamarse al LLM sin un diff real")

    messages = []
    _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE", {}, _FakeLLM(), messages.append)
    assert any("sin un diff real del parche" in m for m in messages)


def test_generate_poc_driver_from_patch_diff_strips_markdown_fence():
    # Mismo bug real ya arreglado para poc_cmd (CVE-2026-15520/50811): el modelo a veces
    # envuelve la respuesta en un fence de markdown pese a la instruccion explicita.
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            return ("```c\n#include <stdio.h>\n#include <string.h>\n"
                   "int main(){ char buf[4]; strcpy(buf, \"AAAAAAAA\"); return 0; }\n```")

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    bad_call();\n+    if (ok) good_call();",
    }}
    src, _ = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE", llm_notes, _FakeLLM(), lambda m: None)
    assert "```" not in src
    assert src.startswith("#include")


def test_generate_poc_driver_from_patch_diff_rejects_non_c_output():
    """Si lo que el LLM devuelve no parece C valido (sin '#include', demasiado corto), se
    descarta -- nunca se inyecta como si fuera un driver real solo porque el LLM respondio
    algo."""
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            return "I cannot determine a valid reproduction for this."

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    bad_call();\n+    if (ok) good_call();",
    }}
    src, desc = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE", llm_notes, _FakeLLM(), lambda m: None)
    assert src == "" and desc == ""


def test_generate_poc_driver_from_patch_diff_honors_a_none_refusal():
    """Si el LLM no puede determinar la API publica real de la biblioteca desde el diff
    (la instruccion explicita del prompt le pide responder 'NONE' en vez de inventar una),
    debe tratarse como un rechazo honesto -- nunca como un driver real."""
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            return "NONE"

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    bad_call();\n+    if (ok) good_call();",
    }}
    src, desc = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE", llm_notes, _FakeLLM(), lambda m: None)
    assert src == "" and desc == ""


def test_generate_poc_driver_from_patch_diff_rejects_a_simulated_driver():
    """Regresion real (CVE-2026-15520, GNU LibreDWG): pese a la instruccion explicita de
    llamar a la API PUBLICA REAL de la biblioteca, el LLM a veces genera un driver que
    REDEFINE sus propias structs/funciones locales (fingiendo imitar la libreria) y nunca
    llega a llamar a codigo real -- solo imprime un mensaje de "vulnerabilidad disparada"
    basado en su propia logica inventada. Esto nunca produciria un falso positivo (el
    control negativo fallaria igual en ambos commits), pero tampoco podria encontrar nunca
    un bug real -- se rechaza mecanicamente."""
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            return ("#include <stdio.h>\n"
                   "// Simulated function to mimic the vulnerable behavior\n"
                   "void decompress_R2004_section() { printf(\"Vulnerability triggered\\n\"); }\n"
                   "int main(){ decompress_R2004_section(); return 0; }")

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    bad_call();\n+    if (ok) good_call();",
    }}
    src, desc = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE", llm_notes, _FakeLLM(), lambda m: None)
    assert src == "" and desc == ""


def test_auto_binary_stage_marks_poc_provenance_when_generated_from_patch_diff(monkeypatch):
    """Integracion: cuando NINGUN PoC publico real es alcanzable (ni NVD, ni adjunto de
    issue), _auto_binary_stage debe caer en _generate_poc_driver_from_patch_diff y marcar
    result.evidence['poc_provenance']='generated_by_engine' -- el informe final SIEMPRE debe
    poder distinguir un PoC real de uno generado por el motor, nunca mezclarlos."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=True,
                              detail="CRASH confirmado: exit_code=134 (SIGABRT)",
                              evidence={"exit_code": 134})

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            if json_mode:
                return _j.dumps({
                    "package": "examplelib", "version": "1.0", "os": "ubuntu",
                    "poc_cmd": "", "crash_pattern": "",
                })
            if any("REAL PATCH DIFF" in str(getattr(m, "content", "")) for m in messages):
                return "#include <string.h>\nint main(){char b[4];strcpy(b,\"AAAAAAAA\");return 0;}"
            return "/tmp/driver"

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    unchecked_copy(dst, src);\n+    if (len > sizeof(dst)) return -1;",
    }}
    cve_info = _Info(
        description="Buffer overflow in examplelib unchecked_copy",
        references=[{"url": "https://github.com/example/examplelib/commit/"
                            "abc1234567890abc1234567890abc1234567890"}],
    )
    result = ChainResult(cve_id="CVE-2099-TESTGEN", cve_class="native")
    _auto_binary_stage(
        "CVE-2099-TESTGEN", cve_info=cve_info, llm_notes=llm_notes,
        result=result, step=lambda m: None, llm=_FakeLLM(),
    )
    assert result.evidence.get("poc_provenance") == "generated_by_engine"


def test_auto_binary_stage_still_generates_when_public_poc_text_is_just_boilerplate(
        monkeypatch):
    """Regresion real (CVE-2024-56827, OpenJPEG): fetch_public_poc_source ya devuelve
    SIEMPRE "algo" no vacio como ultimo recurso (su propio arreglo de weak/strong, para esta
    misma CVE), aunque sea boilerplate generico de un repo de tooling sin relacion real con
    la CVE -- 'not _real_poc_text' como UNICA condicion para generar desde el diff real
    nunca se cumplia, pese a que generar desde el diff es estrictamente mejor que derivar
    poc_cmd de boilerplate irrelevante. Debe generar de todos modos cuando el texto publico
    encontrado no tiene ninguna señal de relevancia real."""
    from binoracle.workflows import binaryverify, cve_agent

    def fake_fetch_poc_source(exploit_refs, on_step=None, timeout=60.0):
        # Simula lo que fetch_public_poc_source YA devuelve para esta CVE real: boilerplate
        # generico de un repo de tooling, sin ninguna señal de relevancia en sus cabeceras.
        return "# requirements.txt\nnumpy==1.0\n\n# README.md\ngeneric framework docs"

    monkeypatch.setattr(cve_agent, "fetch_public_poc_source", fake_fetch_poc_source)

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            if json_mode:
                return _j.dumps({
                    "package": "examplelib", "version": "1.0", "os": "ubuntu",
                    "poc_cmd": "", "crash_pattern": "",
                })
            if any("REAL PATCH DIFF" in str(getattr(m, "content", "")) for m in messages):
                return "#include <string.h>\nint main(){char b[4];strcpy(b,\"AAAAAAAA\");return 0;}"
            return "/tmp/driver"

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    unchecked_copy(dst, src);\n+    if (len > sizeof(dst)) return -1;",
    }}
    cve_info = _Info(
        description="Buffer overflow in examplelib unchecked_copy",
        references=[{"url": "https://github.com/example/examplelib/commit/"
                            "abc1234567890abc1234567890abc1234567890"}],
    )
    cve_info.has_public_exploit = True
    cve_info.exploit_refs = [{"url": "https://github.com/someone/generic-benchmark"}]
    result = ChainResult(cve_id="CVE-2099-TESTWEAK", cve_class="native")
    _auto_binary_stage(
        "CVE-2099-TESTWEAK", cve_info=cve_info, llm_notes=llm_notes,
        result=result, step=lambda m: None, llm=_FakeLLM(),
    )
    assert result.evidence.get("poc_provenance") == "generated_by_engine", (
        "debia haber generado desde el diff real pese a que fetch_public_poc_source ya "
        "habia devuelto boilerplate no vacio")


def test_auto_binary_stage_fixes_poc_cmd_to_match_a_heredoc_written_driver_name(monkeypatch):
    """Regresion real (CVE-2026-15520, GNU LibreDWG, usando el driver generado desde el
    diff real del parche cuando no hay PoC publico): el LLM escribio un driver real via
    heredoc en setup_cmds ('cat > /tmp/poc.c <<EOF...'), pero la llamada SEPARADA que genera
    poc_cmd invento un nombre generico sin relacion ('vulnerable_program') -- exit 127 'not
    found' pese a que el driver SI se compilo correctamente, solo que con otro nombre. Debe
    corregirse al nombre real que de verdad se compila, generalizando el mismo arreglo ya
    hecho para el driver VERBATIM (_real_driver_path) al caso de un heredoc normal."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["poc_cmd"] = poc_cmd
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            if json_mode:
                return _j.dumps({
                    "package": "libredwg", "version": "", "os": "ubuntu",
                    "setup_cmds": ["cat > /tmp/poc.c <<'EOF'\nint main(){return 0;}\nEOF"],
                    "poc_cmd": "vulnerable_program", "crash_pattern": "",
                })
            return "vulnerable_program"

    cve_info = _Info(
        description="GNU LibreDWG heap overflow in decompress_R2004_section",
        references=[{"url": "https://github.com/LibreDWG/libredwg/commit/"
                            "3d0f9fc2eddbd6579c99af3111c37c98f03475d0"}])
    result = ChainResult(cve_id="CVE-2099-TESTDRIVERNAME", cve_class="native")
    _auto_binary_stage(
        "CVE-2099-TESTDRIVERNAME", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=_FakeLLM(),
    )
    assert captured.get("poc_cmd") == "/tmp/poc", (
        f"poc_cmd debia corregirse al nombre real del binario compilado: {captured.get('poc_cmd')!r}")


def test_auto_binary_stage_writes_the_generated_driver_verbatim_not_via_llm_heredoc(
        monkeypatch):
    """Regresion real (CVE-2026-15520, GNU LibreDWG, driver generado desde el diff real del
    parche): el package-inference LLM, con el driver generado dado como CONTEXTO, no
    incluyo NINGUN heredoc en su propio plan de setup_cmds -- solo un paso de compilacion
    que referenciaba un fichero ('/tmp/poc.c') que nunca llegaba a escribirse en ningun
    sitio (exit 1, 'No such file or directory'). Un modelo local pequeno no siempre
    encadena de forma fiable un plan de varios pasos (escribir + compilar). El driver
    generado ahora se escribe el mismo VERBATIM (mismo mecanismo ya usado para un driver
    REAL descargado), eliminando esta clase de fallo tambien para el caso generado."""
    from binoracle.workflows import binaryverify

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["poc_cmd"] = poc_cmd
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            # La llamada de generacion (_generate_poc_driver_from_patch_diff) usa
            # json_mode=False, igual que la de poc_cmd -- hay que distinguirlas por
            # CONTENIDO, nunca por json_mode, que es el mismo para ambas.
            if any("REAL PATCH DIFF" in str(getattr(m, "content", "")) for m in messages):
                return ("#include <string.h>\nint main(){char b[4];"
                       "strcpy(b,\"AAAAAAAA\");return 0;}")
            if json_mode:
                # El LLM NUNCA incluye el heredoc de escritura -- solo el paso de
                # compilacion, el bug real exacto encontrado en vivo.
                return _j.dumps({
                    "package": "libredwg", "version": "", "os": "ubuntu",
                    "setup_cmds": ["gcc -o /tmp/poc /tmp/poc.c -lz"],
                    "poc_cmd": "vulnerable_program", "crash_pattern": "",
                })
            return "vulnerable_program"

    cve_info = _Info(
        description="GNU LibreDWG heap overflow in decompress_R2004_section",
        references=[{"url": "https://github.com/LibreDWG/libredwg/commit/"
                            "3d0f9fc2eddbd6579c99af3111c37c98f03475d0"}])
    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    bad_call(dst, src);\n+    if (len > sizeof(dst)) return -1;",
    }}
    result = ChainResult(cve_id="CVE-2099-TESTVERBATIMGEN", cve_class="native")
    _auto_binary_stage(
        "CVE-2099-TESTVERBATIMGEN", cve_info=cve_info, llm_notes=llm_notes,
        result=result, step=lambda m: None, llm=_FakeLLM(),
    )
    setup_cmds = captured.get("setup_cmds", [])
    import base64 as _b64
    b64_cmds = [c for c in setup_cmds if c.startswith("echo ") and "base64 -d >>" in c
               and "/tmp/generated_driver.c" in c]
    assert b64_cmds, f"el driver generado debia escribirse verbatim via base64: {setup_cmds}"
    decoded = b"".join(
        _b64.b64decode(c.split("echo ", 1)[1].split(" | base64 -d >>", 1)[0])
        for c in b64_cmds)
    assert b"strcpy" in decoded
    assert captured.get("poc_cmd") == "/tmp/generated_driver", (
        f"poc_cmd debia corregirse al nombre real del binario compilado: "
        f"{captured.get('poc_cmd')!r}")


def test_generate_poc_driver_from_patch_diff_strips_trailing_fence_and_prose():
    """Regresion real (CVE-2026-15520, GNU LibreDWG): sin fence de APERTURA (el regex
    balanceado de arriba no aplica aqui), el LLM a veces anade de todos modos un '```'
    SUELTO al final del codigo, seguido de un parrafo de explicacion en prosa -- pese a la
    instruccion explicita de responder solo con el codigo. Ninguna linea de C real consiste
    SOLO en tres backticks -- todo lo que venga despues de esa linea (el propio fence y la
    prosa) debe descartarse, quedandose solo con el codigo real que precede."""
    from binoracle.workflows.auto_chain import _generate_poc_driver_from_patch_diff

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            return ("#include <stdio.h>\nint main(){ char buf[8]; "
                   "strcpy(buf, \"AAAAAAAAAAAAAAAA\"); return 0; }\n```\n\n"
                   "This driver triggers the overflow by calling the real API with crafted "
                   "input, as described in the CVE diff.")

    llm_notes = {"patch_diff_analysis": {
        "raw_diff_snippet": "-    bad_call(dst, src);\n+    if (len > sizeof(dst)) return -1;",
    }}
    src, _ = _generate_poc_driver_from_patch_diff(
        "CVE-2099-00000", "some CVE", llm_notes, _FakeLLM(), lambda m: None)
    assert "```" not in src
    assert "This driver triggers" not in src
    assert src.rstrip().endswith("}")


# ── Feature: reject a hallucinated or non-exported function name ────────────────

def test_symbol_is_only_static_detects_a_real_but_internal_function(tmp_path):
    """Regresion real (CVE-2026-15520, GNU LibreDWG): 'read_2004_compressed_section' SI es
    un nombre real del proyecto (no esta alucinado), pero es 'static' (interna a su fichero
    .c) -- el mismo estilo K&R real que LibreDWG usa ('static int\\nnombre (...)'). Un
    driver externo nunca puede enlazarla -- 'existe en el codigo fuente' y 'es llamable
    desde fuera' son chequeos distintos."""
    from binoracle.workflows.auto_chain import _symbol_is_only_static

    (tmp_path / "decode.c").write_text(
        "static int\nread_2004_compressed_section (int *dat, int *dwg)\n{\n  return 0;\n}\n")
    assert _symbol_is_only_static("read_2004_compressed_section", str(tmp_path))


def test_symbol_is_only_static_is_false_for_an_exported_function(tmp_path):
    from binoracle.workflows.auto_chain import _symbol_is_only_static
    (tmp_path / "decode.c").write_text(
        "int\ndwg_read_file (const char *filename, void *dwg)\n{\n  return 0;\n}\n")
    assert not _symbol_is_only_static("dwg_read_file", str(tmp_path))


def test_symbol_is_only_static_is_false_without_any_definition_found(tmp_path):
    # Solo llamadas/declaraciones, nunca una definicion propia -- lo normal para una funcion
    # SI exportada (su definicion real vive en otro .c del proyecto, no en este fichero).
    # No debe rechazarse por AUSENCIA de evidencia, solo por evidencia POSITIVA de 'static'.
    from binoracle.workflows.auto_chain import _symbol_is_only_static
    (tmp_path / "caller.c").write_text(
        "int main() { return dwg_read_file(\"x\", 0); }\n")
    assert not _symbol_is_only_static("dwg_read_file", str(tmp_path))


def test_driver_calls_undefined_library_symbol_rejects_a_static_internal_function(
        monkeypatch, tmp_path):
    """Integracion end-to-end (sin red real): el driver llama a una funcion REAL del
    proyecto pero 'static' -- debe rechazarse exactamente igual que un nombre totalmente
    alucinado, y por el mismo motivo de fondo (nunca se puede enlazar desde fuera)."""
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "decode.c").write_text(
        "static int\nread_2004_compressed_section (int *dat)\n{\n  return 0;\n}\n"
        "int\ndwg_read_file (const char *f)\n{\n  return read_2004_compressed_section(0);\n}\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url,
                                           local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    driver = ("#include <stdio.h>\n"
             "int main(){ dwg_read_file(\"x\"); read_2004_compressed_section(0); return 0; }")
    bad, reason = auto_chain._driver_calls_undefined_library_symbol(
        driver, "https://github.com/LibreDWG/libredwg")
    assert bad == "read_2004_compressed_section"
    assert "static" in reason


def test_driver_calls_undefined_library_symbol_accepts_a_real_exported_call(
        monkeypatch, tmp_path):
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "decode.c").write_text(
        "int\ndwg_read_file (const char *f, void *dwg)\n{\n  return 0;\n}\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url,
                                           local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    driver = "#include <stdio.h>\nint main(){ dwg_read_file(\"x\", 0); return 0; }"
    bad, reason = auto_chain._driver_calls_undefined_library_symbol(
        driver, "https://github.com/LibreDWG/libredwg")
    assert bad == ""
    assert reason == ""


def test_driver_calls_undefined_library_symbol_ignores_the_drivers_own_helper(
        monkeypatch, tmp_path):
    """Bug real de seguridad/correccion encontrado por /code-review: la regex de candidatos
    capturaba CUALQUIER 'nombre(' del driver generado, incluidas las funciones que el propio
    driver se define a si mismo (p.ej. un helper 'dump_hex' local) -- esas nunca van a
    aparecer en el repo REAL de la biblioteca (solo existen en el driver), asi que un driver
    por lo demas correcto que SI llama a la API real pero ademas define su propio helper se
    rechazaria como si ese helper fuera un nombre alucinado."""
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "decode.c").write_text(
        "int\ndwg_read_file (const char *f, void *dwg)\n{\n  return 0;\n}\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url,
                                           local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    driver = ("#include <stdio.h>\n"
             "static void dump_hex(unsigned char *buf, int n) { }\n"
             "int main(){ dwg_read_file(\"x\", 0); dump_hex(0, 0); return 0; }")
    bad, reason = auto_chain._driver_calls_undefined_library_symbol(
        driver, "https://github.com/LibreDWG/libredwg")
    assert bad == ""
    assert reason == ""


# ── Feature: ground generation in the real public API, not just detect hallucinations after ──

def test_real_public_api_candidates_finds_a_multiline_declaration(monkeypatch, tmp_path):
    """Bug real confirmado en vivo contra LibreDWG: su propia cabecera publica declara
    'dwg_read_file' partida en dos lineas ('EXPORT int dwg_read_file (const char *f,\\n
    Dwg_Data *dwg);'), un estilo de continuacion de parametros largos nada raro en C real --
    un grep linea-a-linea nunca ve el ';' de cierre en la misma linea que el nombre, asi que
    justo la funcion publica mas obvia de la libreria se perdia de la lista de candidatos."""
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "dwg.h").write_text(
        "EXPORT int dwg_read_file (const char *restrict filename,\n"
        "                          Dwg_Data *restrict dwg);\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url,
                                           local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_public_api_candidates("https://github.com/LibreDWG/libredwg")
    assert "dwg_read_file" in names


def test_real_public_api_candidates_skips_thirdparty_vendor_headers(monkeypatch, tmp_path):
    """Bug real confirmado en vivo contra OpenJPEG: empaqueta LCMS entero bajo 'thirdparty/'
    -- esas cabeceras del vendor se recorrian ANTES que la cabecera publica real por puro
    orden de os.walk, llenando el limite de candidatos con simbolos internos de LCMS antes
    de llegar siquiera a 'opj_decode'/'opj_image_destroy'."""
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "thirdparty").mkdir()
    (tmp_path / "thirdparty" / "lcms.h").write_text(
        "void _cmsDestroyMutex(void *m);\n")
    (tmp_path / "openjpeg.h").write_text(
        "OPJ_API void OPJ_CALLCONV opj_image_destroy(opj_image_t *image);\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url,
                                           local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_public_api_candidates(
        "https://github.com/uclouvain/openjpeg", max_candidates=1)
    assert names == ["opj_image_destroy"], (
        "la cabecera vendor no debia colar su simbolo antes que la API publica real")


def test_real_public_api_candidates_prioritizes_the_header_matching_the_repo_name(
        monkeypatch, tmp_path):
    """Bug real, mismo caso OpenJPEG: 'src/bin/' (herramientas de CLI: 'imagetotga',
    'color_sycc_to_rgb'...) se recorria ANTES que 'openjpeg.h' por puro orden de os.walk --
    la cabecera cuyo nombre coincide con el del propio repo debe explorarse primero."""
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "imagetools.h").write_text("void imagetotga(int x);\n")
    (tmp_path / "openjpeg.h").write_text(
        "OPJ_API OPJ_BOOL OPJ_CALLCONV opj_decode(void *p);\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url,
                                           local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_public_api_candidates(
        "https://github.com/uclouvain/openjpeg", max_candidates=1)
    assert names == ["opj_decode"]


def test_real_public_api_candidates_rejects_macros_and_type_keywords(monkeypatch, tmp_path):
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "lib.h").write_text(
        "#define ATTRIBUTE_FORMAT(a, b) __attribute__((format(printf, a, b)))\n"
        "ATTRIBUTE_FORMAT(1, 2) void real_func(const char *fmt, ...);\n"
        "void real_func(const char *fmt, ...);\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url,
                                           local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_public_api_candidates("https://github.com/someone/lib")
    assert "ATTRIBUTE_FORMAT" not in names
    assert "void" not in names
    assert "real_func" in names


def test_real_public_api_candidates_empty_without_repo_url():
    from binoracle.workflows.auto_chain import _real_public_api_candidates
    assert _real_public_api_candidates("") == []


def test_missing_poc_script_from_real_text_finds_and_extracts_the_real_script():
    # Bug real encontrado en vivo probando CVE-2024-32002 (Git RCE via submodulos
    # maliciosos): el LLM referencio correctamente 'bash create_poc.sh' en poc_cmd --
    # create_poc.sh es el nombre REAL del script en el repo de PoC publico
    # (amalmurali47/git_rce) que ya se habia leido via fetch_public_poc_source -- pero
    # ningun setup_cmds generado por el mismo LLM escribia ese fichero en ningun sitio
    # (solo extrajo los 'git config' sueltos del propio script): exit=127 'No such file or
    # directory'. Texto real (verbatim) del script, confirmado en vivo.
    from binoracle.workflows.auto_chain import _missing_poc_script_from_real_text

    real_script = (
        "#!/bin/bash\n\n"
        "# Set Git configuration options\n"
        "git config --global protocol.file.allow always\n"
        "git config --global core.symlinks true\n\n"
        "git clone --recursive captain hooked\n")
    real_poc_text = (
        "# README.md\nHow to reproduce the bug.\n\n"
        f"# create_poc.sh\n{real_script}")

    found = _missing_poc_script_from_real_text(
        "bash create_poc.sh", real_poc_text,
        ["git config --global protocol.file.allow always"])
    assert found is not None
    name, content = found
    assert name == "create_poc.sh"
    assert content.decode() == real_script


def test_missing_poc_script_from_real_text_preserves_an_absolute_path():
    # Bug real confirmado en vivo (CVE-2015-3306, ProFTPD mod_copy): poc_cmd referenciaba
    # 'python3 /tmp/exploit.py ...' (ruta ABSOLUTA), pero esta funcion devolvia solo el
    # basename ('exploit.py') -- _chunked_base64_write_cmds lo escribia relativo al cwd
    # del contenedor, nunca en /tmp, asi que poc_cmd fallaba con "can't open file
    # '/tmp/exploit.py'" pese a que el script real SI se escribio (en el sitio
    # equivocado). Debe devolver la ruta TAL CUAL aparece en poc_cmd, no su basename.
    from binoracle.workflows.auto_chain import _missing_poc_script_from_real_text

    real_poc_text = "# exploit.py\nimport requests\nprint('poc')\n"
    found = _missing_poc_script_from_real_text(
        "python3 /tmp/exploit.py --host 127.0.0.1 --port 21", real_poc_text, [])
    assert found is not None
    name, content = found
    assert name == "/tmp/exploit.py"
    assert content.decode() == "import requests\nprint('poc')\n"


def test_missing_poc_script_from_real_text_none_when_already_written():
    from binoracle.workflows.auto_chain import _missing_poc_script_from_real_text

    real_poc_text = "# exploit.sh\necho hi\n"
    assert _missing_poc_script_from_real_text(
        "bash exploit.sh", real_poc_text,
        ["cat > exploit.sh <<'EOF'\necho hi\nEOF"]) is None


def test_missing_poc_script_from_real_text_none_without_script_invocation():
    from binoracle.workflows.auto_chain import _missing_poc_script_from_real_text

    real_poc_text = "# exploit.sh\necho hi\n"
    assert _missing_poc_script_from_real_text(
        "curl -v http://127.0.0.1:8080/", real_poc_text, []) is None


def test_missing_poc_script_from_real_text_none_when_block_not_found():
    from binoracle.workflows.auto_chain import _missing_poc_script_from_real_text

    real_poc_text = "# unrelated_file.py\nprint('hi')\n"
    assert _missing_poc_script_from_real_text(
        "bash exploit.sh", real_poc_text, []) is None


def test_missing_poc_script_from_real_text_handles_dot_slash_invocation():
    from binoracle.workflows.auto_chain import _missing_poc_script_from_real_text

    real_poc_text = "# poc.sh\n#!/bin/sh\necho triggered\n"
    found = _missing_poc_script_from_real_text("./poc.sh", real_poc_text, [])
    assert found is not None
    assert found[0] == "poc.sh"
    assert b"triggered" in found[1]


def test_bare_command_path_rewrites_system_bin_prefix_at_command_position():
    # Bug real encontrado en vivo probando CVE-2023-4863 (libwebp heap-buffer-overflow): el
    # LLM genero poc_cmd='cat /tmp/poc.webp | /usr/bin/dwebp -o /dev/null' -- pero el build
    # real desde fuente (autotools/cmake + make install) deja el binario en
    # /usr/local/bin/dwebp (en el PATH), nunca en /usr/bin (reservado para paquetes apt, que
    # libwebp nunca es aqui). Confirmado reproduciendo el build exacto: /usr/bin/dwebp nunca
    # existio, exit=127 'not found', dos veces (sin y con ASan), pese a que el binario real
    # SI estaba disponible con solo usar su nombre a secas (resuelto por el PATH).
    from binoracle.workflows.auto_chain import _bare_command_path_for_build_from_source as f

    assert f("cat /tmp/poc.webp | /usr/bin/dwebp -o /dev/null") == \
        "cat /tmp/poc.webp | dwebp -o /dev/null"
    assert f("/usr/bin/dwgread /tmp/poc.dwg") == "dwgread /tmp/poc.dwg"
    assert f("foo; /bin/bar baz") == "foo; bar baz"
    assert f("foo && /sbin/baz") == "foo && baz"


def test_bare_command_path_leaves_non_command_position_paths_alone():
    from binoracle.workflows.auto_chain import _bare_command_path_for_build_from_source as f

    # Ya es el nombre a secas -- nada que reescribir.
    assert f("dwebp -o /dev/null /tmp/poc.webp") == "dwebp -o /dev/null /tmp/poc.webp"
    # La ruta de sistema aparece como ARGUMENTO, no en posicion de comando -- no tocar.
    assert f("tool /usr/bin/config.json") == "tool /usr/bin/config.json"
    assert f("") == ""
    assert f(None) == ""


def test_real_cli_tool_candidates_finds_automake_bin_programs(monkeypatch, tmp_path):
    # Bug real encontrado en vivo probando CVE-2023-4863 (libwebp heap-buffer-overflow): sin
    # esto, el LLM adivino poc_cmd='webp-decode /tmp/poc.webp' -- un nombre plausible pero
    # INVENTADO; el binario CLI real es 'dwebp', declarado como 'bin_PROGRAMS += dwebp cwebp'
    # en el examples/Makefile.am real de libwebp.
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "Makefile.am").write_text(
        "bin_PROGRAMS =\n"
        "if BUILD_DEMUX\n"
        "  bin_PROGRAMS += dwebp cwebp\n"
        "endif\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url, local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_cli_tool_candidates("https://github.com/webmproject/libwebp")
    assert "dwebp" in names
    assert "cwebp" in names


def test_real_cli_tool_candidates_ignores_empty_programs_line_bleeding_into_next(
        monkeypatch, tmp_path):
    # Bug real encontrado escribiendo el fix de arriba: 'noinst_PROGRAMS =' con valor VACIO
    # en su propia linea (el patron real cuando la lista se rellena despues con '+=', visto
    # en el extras/Makefile.am REAL de libwebp) dejaba que un '\s*' demasiado laxo tras el '='
    # se comiera el salto de linea y capturase la linea SIGUIENTE entera como si fuera su
    # propio valor -- "noinst_PROGRAMS += webp_quality" colandose literal como "nombre de
    # programa".
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "extras").mkdir()
    (tmp_path / "extras" / "Makefile.am").write_text(
        "noinst_PROGRAMS =\n"
        "noinst_PROGRAMS += webp_quality\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url, local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_cli_tool_candidates("https://github.com/someone/lib")
    assert names == ["webp_quality"]


def test_real_cli_tool_candidates_finds_cmake_add_executable(monkeypatch, tmp_path):
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "CMakeLists.txt").write_text(
        "add_executable(dwebp examples/dwebp.c)\n"
        "add_executable(cwebp examples/cwebp.c)\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url, local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_cli_tool_candidates("https://github.com/someone/lib")
    assert names == ["dwebp", "cwebp"]


def test_real_cli_tool_candidates_skips_test_and_vendor_dirs(monkeypatch, tmp_path):
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "CMakeLists.txt").write_text("add_executable(unit_test_runner t.c)\n")
    (tmp_path / "thirdparty").mkdir()
    (tmp_path / "thirdparty" / "CMakeLists.txt").write_text("add_executable(vendor_tool v.c)\n")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url, local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    names = auto_chain._real_cli_tool_candidates("https://github.com/someone/lib")
    assert names == []


def test_real_cli_tool_candidates_empty_without_repo_url():
    from binoracle.workflows.auto_chain import _real_cli_tool_candidates
    assert _real_cli_tool_candidates("") == []


def test_repo_is_nodejs_project_detects_package_json(monkeypatch, tmp_path):
    # Bug real confirmado en vivo (CVE-2023-29017, vm2 -- sandbox escape de Node.js, codigo
    # 100% JavaScript, sin binding.gyp ni dependencias nativas): _try_build_from_source_
    # strategy encontro un commit vulnerable + parche reales y eligio correctamente esta
    # estrategia -- pero el Dockerfile generico asume SIEMPRE un toolchain C/C++
    # (autoreconf/cmake/make contra 'FROM ubuntu:22.04'), que nunca instala Node.js.
    # poc_cmd='node /tmp/exploit.js' fallo con 'node: not found' (exit 127), dos veces (sin
    # y con ASan, que tampoco aplica a JS puro), pese a que el proyecto y el commit exacto
    # SI se identificaron correctamente. Confirmado reproduciendo el build real: el
    # Dockerfile 'FROM node:20-bullseye' + 'npm install' SI instala y carga vm2 en el
    # commit vulnerable exacto.
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "package.json").write_text('{"name": "vm2"}')

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url, local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    assert auto_chain._repo_is_nodejs_project("https://github.com/patriksimek/vm2") is True


def test_repo_is_nodejs_project_false_for_a_c_project(monkeypatch, tmp_path):
    from binoracle.workflows import auto_chain, websource

    (tmp_path / "configure.ac").write_text("AC_INIT([libwebp])")

    def fake_fetch_git_source(url, ref="", dest_dir="", on_step=None, timeout=90.0):
        return websource.SourceFetchResult(ok=True, kind="git", source=url, local_path=str(tmp_path))
    monkeypatch.setattr(websource, "fetch_git_source", fake_fetch_git_source)

    assert auto_chain._repo_is_nodejs_project("https://github.com/webmproject/libwebp") is False


def test_repo_is_nodejs_project_empty_without_repo_url():
    from binoracle.workflows.auto_chain import _repo_is_nodejs_project
    assert _repo_is_nodejs_project("") is False


def test_build_from_source_dockerfile_node_uses_npm_not_autotools():
    from binoracle.workflows.auto_chain import _build_from_source_dockerfile_node
    df = _build_from_source_dockerfile_node("https://github.com/patriksimek/vm2", "abc123")
    assert df.startswith("FROM node:20")
    assert "npm" in df
    assert "autoreconf" not in df and "cmake" not in df
    assert "abc123" in df


def test_build_from_source_dockerfile_node_self_links_the_package_for_require_by_name():
    # Segundo bug real (CVE-2023-29017, vm2), encontrado DESPUES de arreglar el primero
    # (node ausente): con Node instalado y 'npm install' corriendo, el PoC real seguia
    # fallando con "Error: Cannot find module" -- `require('vm2')` es resolucion de modulo
    # POR NOMBRE DE PAQUETE (como lo usaria cualquier consumidor real de la libreria), pero
    # estamos clonando el codigo FUENTE de vm2 en /src, no instalandolo como dependencia --
    # node_modules/ nunca tiene una entrada 'vm2' que apunte a si misma. Confirmado en vivo
    # (docker build + docker run reales) que un symlink self-referencial
    # node_modules/<nombre-real> -> /src, leido de package.json, arregla esto genericamente.
    from binoracle.workflows.auto_chain import _build_from_source_dockerfile_node
    df = _build_from_source_dockerfile_node("https://github.com/patriksimek/vm2", "abc123")
    assert "require('./package.json').name" in df, (
        "debe leer el nombre real del paquete de package.json, nunca hardcodear 'vm2'")
    assert "symlinkSync" in df and "node_modules" in df


def test_source_build_strategy_uses_node_dockerfile_for_a_nodejs_project(monkeypatch):
    # Integracion: cuando el repo real es un proyecto Node.js, _try_build_from_source_
    # strategy debe construir el Dockerfile 'FROM node:...', nunca el generico de
    # autotools/cmake que nunca instala Node.
    from binoracle.workflows import auto_chain, binaryverify

    monkeypatch.setattr(auto_chain, "_repo_is_nodejs_project", lambda repo_url, timeout=45.0: True)

    captured = []

    def fake_verify(dockerfile_body, poc_cmd, **kw):
        captured.append(dockerfile_body)
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    cve_info = _Info(
        description="vm2 sandbox escape via Promise handling",
        references=[{"url": "https://github.com/patriksimek/vm2/commit/"
                            "d534e5785f38307b70d3aac1945260a261a94d50"}])
    out = auto_chain._try_build_from_source_strategy(
        cve_info, "node /tmp/exploit.js", "", [], lambda m: None)
    assert out is not None
    assert captured, "verify_binary_crash_via_dockerfile nunca se llamo"
    for df in captured:
        assert df.startswith("FROM node:20"), df[:60]


def test_interpreter_apt_packages_for_poc_cmd_detects_python():
    from binoracle.workflows.auto_chain import _interpreter_apt_packages_for_poc_cmd
    pkgs = _interpreter_apt_packages_for_poc_cmd(
        "python exploit.py 127.0.0.1 6379 127.0.0.1 4444 evil_script.lua")
    assert "python3" in pkgs and "python-is-python3" in pkgs


def test_interpreter_apt_packages_for_poc_cmd_detects_python3_perl_ruby_php():
    from binoracle.workflows.auto_chain import _interpreter_apt_packages_for_poc_cmd
    assert _interpreter_apt_packages_for_poc_cmd("python3 exploit.py") == ["python3"]
    assert _interpreter_apt_packages_for_poc_cmd("perl exploit.pl") == ["perl"]
    assert _interpreter_apt_packages_for_poc_cmd("ruby exploit.rb") == ["ruby"]
    assert _interpreter_apt_packages_for_poc_cmd("php exploit.php") == ["php-cli"]


def test_interpreter_apt_packages_for_poc_cmd_empty_for_a_direct_binary():
    from binoracle.workflows.auto_chain import _interpreter_apt_packages_for_poc_cmd
    assert _interpreter_apt_packages_for_poc_cmd("./vulnerable_binary --flag input.dat") == []
    assert _interpreter_apt_packages_for_poc_cmd("curl --url http://127.0.0.1/") == []


def test_interpreter_apt_packages_for_poc_cmd_handles_a_leading_timeout():
    from binoracle.workflows.auto_chain import _interpreter_apt_packages_for_poc_cmd
    assert _interpreter_apt_packages_for_poc_cmd("timeout 5 python exploit.py") == (
        ["python3", "python-is-python3"])


def test_python_pip_packages_for_script_maps_pwn_to_pwntools():
    # Bug real confirmado en vivo (CVE-2022-24834, Redis/Lua cjson): tras arreglar
    # 'python: not found', el PoC real escrito verbatim seguia fallando -- 'import pwn'
    # (pwntools) es una libreria de terceros, no la estandar. 'pip install pwn' instalaria
    # el paquete EQUIVOCADO (existe un paquete real en PyPI llamado literalmente 'pwn'),
    # de ahi la traduccion explicita.
    from binoracle.workflows.auto_chain import _python_pip_packages_for_script
    script = "# redis_cve-2022-24834.py\nimport pwn\nimport threading\nimport sys\n"
    assert _python_pip_packages_for_script(script) == ["pwntools"]


def test_python_pip_packages_for_script_ignores_stdlib_only():
    from binoracle.workflows.auto_chain import _python_pip_packages_for_script
    assert _python_pip_packages_for_script("import os\nimport json\nimport sys\n") == []


def test_python_pip_packages_for_script_handles_dotted_from_imports():
    from binoracle.workflows.auto_chain import _python_pip_packages_for_script
    pkgs = _python_pip_packages_for_script(
        "import yaml\nfrom Crypto.Cipher import AES\nimport os\n")
    assert set(pkgs) == {"PyYAML", "pycryptodome"}


def test_python_pip_packages_for_script_empty_without_content():
    from binoracle.workflows.auto_chain import _python_pip_packages_for_script
    assert _python_pip_packages_for_script("") == []


def test_pkg_version_looks_like_a_version_range_detects_a_full_cve_range():
    # Bug real confirmado en vivo (CVE-2024-4577, PHP-CGI RCE): pkg_version salio
    # literalmente como el rango completo de 3 clausulas de la NVD, nunca una unica
    # version instalable con apt/apk.
    from binoracle.workflows.auto_chain import _pkg_version_looks_like_a_version_range
    assert _pkg_version_looks_like_a_version_range(
        "8.1.* before 8.1.29, 8.2.* before 8.2.20, 8.3.* before 8.3.8") is True
    assert _pkg_version_looks_like_a_version_range("before 1.9.5p2") is True


def test_pkg_version_looks_like_a_version_range_false_for_real_versions():
    from binoracle.workflows.auto_chain import _pkg_version_looks_like_a_version_range
    assert _pkg_version_looks_like_a_version_range("1.9.5p2") is False
    assert _pkg_version_looks_like_a_version_range("6.0.16-1ubuntu1") is False
    assert _pkg_version_looks_like_a_version_range("2.6") is False
    assert _pkg_version_looks_like_a_version_range("") is False


def test_maybe_prepend_service_start_adds_a_generic_start_attempt():
    # Bug real confirmado en vivo TRES VECES esta sesion (CVE-2022-24834/Redis,
    # CVE-2015-3306/ProFTPD, y el caso de Zephyr RTOS): 'apt-get install' deja el
    # paquete vulnerable INSTALADO pero nunca lo arranca como demonio -- no hay systemd
    # en un contenedor efimero de 'docker run ... sleep N'. poc_cmd conecta a
    # 127.0.0.1:<puerto> y falla con 'Connection refused', nunca con un crash
    # reconocible. Confirmado con un docker real (bajo --network none, igual que
    # verify_binary_crash_in_docker en produccion) que esta secuencia completa hace que
    # proftpd arranque limpio y responda en el puerto 21 -- incluyendo la entrada de
    # /etc/hosts, sin la cual 'service proftpd start' fallaba con 'unable to determine
    # IP address of <hostname>' / 'no valid servers configured' (ningun demonio que
    # resuelva su propio hostname arranca sin red en absoluto, ver el docstring).
    from binoracle.workflows.auto_chain import _maybe_prepend_service_start
    r = _maybe_prepend_service_start(
        "python3 /tmp/exploit.py --host 127.0.0.1 --port 21", [], "proftpd")
    assert len(r) == 1
    assert "echo \"127.0.0.1 $(hostname)\" >> /etc/hosts" in r[0]
    assert "service proftpd start" in r[0]
    assert "proftpd & sleep 1" in r[0]


def test_maybe_prepend_service_start_skips_when_already_backgrounded():
    from binoracle.workflows.auto_chain import _maybe_prepend_service_start
    r = _maybe_prepend_service_start(
        "curl http://127.0.0.1:8080/", ["redis-server &"], "redis-server")
    assert r == ["redis-server &"]


def test_maybe_prepend_service_start_skips_without_a_localhost_target():
    from binoracle.workflows.auto_chain import _maybe_prepend_service_start
    r = _maybe_prepend_service_start("./vulnerable_binary --flag input.dat", [], "libwebp")
    assert r == []
