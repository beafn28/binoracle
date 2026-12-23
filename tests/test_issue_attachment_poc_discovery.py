"""Tests para el descubrimiento de PoCs reales dentro de ADJUNTOS de issues de GitHub/GitLab
(binoracle/workflows/auto_chain.py: _find_issue_number_from_commit_message,
_fetch_issue_attachment_urls, _extract_poc_members_from_archive,
fetch_poc_members_via_issue_attachment).

Contexto (ver ROADMAP.md, "Honest test of full autonomy ... CVE-2026-23865"): corriendo el
pipeline 100% autonomo real (`binoracle cve <ID>`, sin ninguna pista manual) de principio a
fin, el motor concluyo "PoC=0, gap=True" para una CVE que SI tiene un PoC real y completo --
solo que NVD no lo enlaza en absoluto. La unica forma de encontrarlo es: commit del parche ->
su propio mensaje de commit ("Fixes issue #1382") -> esa issue -> su adjunto (un .tar.gz/.zip
que trae el PoC real junto a mucho ruido, p.ej. el repo entero del proyecto). Estas funciones
son los bloques reutilizables de esa cadena; los tests mockean toda red (deterministas)."""
import io
import tarfile
import zipfile

from binoracle.workflows.auto_chain import (
    ChainResult,
    _FIXES_ISSUE_RE,
    _auto_binary_stage,
    _extract_poc_members_from_archive,
    _find_issue_number_from_commit_message,
    _fetch_issue_attachment_urls,
    _resolve_canonical_repo_url,
    fetch_poc_members_via_issue_attachment,
)
from binoracle.workflows.wpverify import WpVerifyResult


def test_fixes_issue_regex_recognizes_common_phrasings():
    for text, expected in [
        ("Fixes #1382", "1382"),
        ("Fixes issue #1382", "1382"),
        ("Closes #42.", "42"),
        ("This resolves #7 for good", "7"),
        ("fixes issue 1382 without a hash", None),  # sin '#', no deberia matchear
    ]:
        m = _FIXES_ISSUE_RE.search(text)
        assert (m.group(1) if m else None) == expected, text


def test_extract_poc_members_from_zip_finds_payload_and_driver_skips_noise():
    # Mismo shape real que el PoC.zip de CVE-2026-50811 (FreeType): una fuente de payload
    # (.font, extension no estandar a proposito), un driver .c, y ruido (.md, .log, un
    # binario prebuilt sin extension reconocida) que debe descartarse.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("font/crash_reproducer_rep01.font", b"FAKEFONTBYTES" * 10)
        zf.writestr("poc_heap_face_leak/ft_get_design_dump.c", b"int main(){return 0;}")
        zf.writestr("poc_heap_face_leak/README.md", b"# docs, deberia descartarse")
        zf.writestr("poc_heap_face_leak/ft_get_design_dump.prebuilt-linux-x86_64",
                    b"\x7fELF" + b"A" * 100)
        zf.writestr("poc_heap_face_leak/asan_excerpt.log", b"log, deberia descartarse")

    members = _extract_poc_members_from_archive(buf.getvalue())
    names = {n for n, _ in members}
    assert names == {"crash_reproducer_rep01.font", "ft_get_design_dump.c"}


def test_extract_poc_members_from_tar_gz_prioritizes_poc_paths_over_project_noise():
    # Mismo shape real que el freetype.tar.gz de CVE-2026-23865: el repo ENTERO del proyecto
    # (aqui, mas ficheros .c del arbol del proyecto que max_files, para forzar el caso real
    # donde la priorizacion importa) junto al PoC real en tests/poc_itemvar_store/. Sin
    # priorizar rutas con 'poc', max_files se llenaria con los primeros .c del arbol del
    # proyecto (que suelen aparecer antes en el archivo) en vez de con el PoC real.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        def add(name, content):
            data = content.encode()
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

        # Mas ficheros .c "del proyecto" (sin 'poc' en la ruta) que max_files (6 por defecto)
        # -- si no hubiera priorizacion, estos llenarian el cupo entero.
        for i in range(8):
            add(f"freetype/src/truetype/module_{i}.c", f"// fichero {i} del proyecto real")
        add("freetype/README", "# proyecto, no es un PoC")
        add("freetype/tests/poc_itemvar_store/poc_itemvar.ttf", "FAKEBINARYFONTDATA")
        add("freetype/tests/poc_itemvar_store/runner.c", "int main(){return 0;}")
        add("freetype/tests/poc_itemvar_store/build_poc.py", "# genera el ttf de arriba")
        add("freetype/tests/poc_itemvar_store/Makefile", "all:\n\tgcc runner.c -o runner")

    members = _extract_poc_members_from_archive(buf.getvalue(), max_files=3)
    names = {n for n, _ in members}
    # Los 3 miembros con 'poc' en la ruta deben ganarle a los 8 ficheros .c del proyecto que
    # no lo tienen, pese a que estos ultimos aparecen primero en el archivo.
    assert names == {"poc_itemvar.ttf", "runner.c", "build_poc.py"}
    assert "Makefile" not in names  # sin extension reconocida -- no es ni payload ni driver


def test_extract_poc_members_returns_empty_for_non_archive_bytes():
    assert _extract_poc_members_from_archive(b"not an archive, just some bytes") == []
    assert _extract_poc_members_from_archive(b"") == []


def test_extract_poc_members_default_cap_allows_a_real_sized_poc_font():
    # Regresion real: el PoC real de CVE-2026-23865 (poc_itemvar.ttf) pesa 4.4MB -- un primer
    # tope de max_bytes_per_file=3_000_000 lo descartaba en silencio (ni aparecia como
    # candidato) pese a matchear 'poc' en el nombre correctamente. El tope por defecto debe
    # cubrir un fichero de ese tamano real.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("poc_itemvar.ttf", b"F" * 4_408_698)
        zf.writestr("runner.c", b"int main(){return 0;}")

    members = _extract_poc_members_from_archive(buf.getvalue())
    names = {n for n, data in members}
    assert "poc_itemvar.ttf" in names
    assert "runner.c" in names


def test_extract_poc_members_prioritizes_filename_or_immediate_parent_poc_match_not_ancestors():
    # Regresion real, encontrada probando el .tar.gz REAL de CVE-2026-23865 dos veces: una
    # primera version que matcheaba 'poc' en la ruta COMPLETA se llenaba de ficheros .ttf de
    # un tema de pruebas totalmente distinto ("roboto-flex-fonts"), anidado varios niveles
    # dentro de tests/poc_itemvar_store/ -- esa ruta completa SI contiene 'poc' heredado de un
    # ANCESTRO lejano, pero esos ficheros no son el PoC. Restringir a nombre propio o carpeta
    # PADRE INMEDIATA evita exactamente este falso positivo.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("tests/poc_itemvar_store/poc_itemvar.ttf", b"REAL POC BYTES" * 10)
        zf.writestr("tests/poc_itemvar_store/runner.c", b"int main(){return 0;}")
        # Ruido anidado MUY por debajo de un directorio con 'poc' en su nombre, pero cuyo
        # PADRE INMEDIATO ('proof') no lo tiene -- no debe colarse por delante del PoC real
        # cuando max_files es mas estrecho que el total de candidatos.
        for i in range(8):
            zf.writestr(
                f"tests/poc_itemvar_store/roboto-flex-fonts/out/proof/variant_{i}/Sample.ttf",
                b"NOISE FONT BYTES NOT PART OF THE REAL POC" * 5)

    members = _extract_poc_members_from_archive(buf.getvalue(), max_files=2)
    names = {n for n, _ in members}
    assert names == {"poc_itemvar.ttf", "runner.c"}


def test_find_issue_number_from_commit_message_github(monkeypatch):
    from binoracle.workflows import auto_chain

    def fake_download(url, timeout=15):
        assert "api.github.com/repos/owner/repo/commits/abc123" in url
        return '{"commit": {"message": "Fix the bug.\\n\\nFixes #42."}}'

    monkeypatch.setattr(auto_chain, "_download", fake_download)
    assert _find_issue_number_from_commit_message(
        "https://github.com/owner/repo", "abc123") == "42"


def test_find_issue_number_from_commit_message_gitlab(monkeypatch):
    from binoracle.workflows import auto_chain

    def fake_download(url, timeout=15):
        assert "gitlab.freedesktop.org/api/v4/projects/freetype%2Ffreetype" in url
        assert "/repository/commits/abc123" in url
        return '{"message": "Fix a bug.\\n\\nFixes issue #1382."}'

    monkeypatch.setattr(auto_chain, "_download", fake_download)
    assert _find_issue_number_from_commit_message(
        "https://gitlab.freedesktop.org/freetype/freetype", "abc123") == "1382"


def test_find_issue_number_from_commit_message_no_match_or_network_failure(monkeypatch):
    from binoracle.workflows import auto_chain
    monkeypatch.setattr(auto_chain, "_download", lambda *a, **kw: None)
    assert _find_issue_number_from_commit_message(
        "https://github.com/owner/repo", "abc123") == ""
    monkeypatch.setattr(auto_chain, "_download",
                       lambda *a, **kw: '{"commit": {"message": "no issue ref here"}}')
    assert _find_issue_number_from_commit_message(
        "https://github.com/owner/repo", "abc123") == ""
    # Host no reconocido (ni github.com ni gitlab.*) -> "" sin intentar red
    assert _find_issue_number_from_commit_message(
        "https://bitbucket.org/owner/repo", "abc123") == ""


def test_fetch_issue_attachment_urls_gitlab_relative_href(monkeypatch):
    from binoracle.workflows import auto_chain
    # Confirmado a mano esta sesion (CVE-2026-50811/CVE-2026-23865): el href real en el HTML
    # renderizado de una issue de GitLab es una ruta RELATIVA, nunca una URL absoluta -- hay
    # que anteponer el host para que sea descargable.
    fake_html = ('<a href="/-/project/7950/uploads/2bfeb1a9b196e822e8af091d33bfe77a/'
                'freetype.tar.gz">freetype.tar.gz</a>')
    monkeypatch.setattr(auto_chain, "_download", lambda url, timeout=15: fake_html)
    urls = _fetch_issue_attachment_urls(
        "https://gitlab.com/freetype/freetype", "1382")
    assert urls == ["https://gitlab.com/-/project/7950/uploads/"
                    "2bfeb1a9b196e822e8af091d33bfe77a/freetype.tar.gz"]


def test_fetch_issue_attachment_urls_github_absolute_href(monkeypatch):
    from binoracle.workflows import auto_chain
    fake_html = ('<a href="https://github.com/user-attachments/files/12345/repro.zip">'
                'repro.zip</a>')
    monkeypatch.setattr(auto_chain, "_download", lambda url, timeout=15: fake_html)
    urls = _fetch_issue_attachment_urls("https://github.com/owner/repo", "99")
    assert urls == ["https://github.com/user-attachments/files/12345/repro.zip"]


def test_fetch_issue_attachment_urls_no_issue_number_short_circuits():
    assert _fetch_issue_attachment_urls("https://github.com/owner/repo", "") == []


def test_fetch_poc_members_via_issue_attachment_full_chain(monkeypatch):
    """Integracion de la cadena completa, todo mockeado: commit -> issue -> adjunto .zip ->
    miembros extraidos. Confirma que las piezas se conectan correctamente de punta a punta."""
    from binoracle.workflows import auto_chain

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("poc.dwg", b"FAKEDWGBYTES" * 5)
        zf.writestr("driver.c", b"int main(){return 0;}")
    zip_bytes = buf.getvalue()

    def fake_download(url, timeout=15):
        if "commits/abc123" in url:
            return '{"commit": {"message": "Fix it.\\n\\nFixes #7."}}'
        if "/issues/7" in url:
            return ('<a href="https://github.com/user-attachments/files/1/repro.zip">'
                    'repro.zip</a>')
        return None

    def fake_download_bytes(url, timeout=20, max_bytes=70_000_000):
        assert "repro.zip" in url
        return zip_bytes

    monkeypatch.setattr(auto_chain, "_download", fake_download)
    monkeypatch.setattr(auto_chain, "_download_bytes", fake_download_bytes)

    members = fetch_poc_members_via_issue_attachment(
        "https://github.com/owner/repo", "abc123")
    names = {n for n, _ in members}
    assert names == {"poc.dwg", "driver.c"}


def test_resolve_canonical_repo_url_finds_official_mirror_link(monkeypatch):
    # Patron real confirmado a mano (gitlab.com/freetype/freetype): el README del espejo
    # incluye un enlace "Official Mirror of:" al proyecto canonico.
    from binoracle.workflows import auto_chain
    fake_html = ('<p data-sourcepos="1:1-1:1" dir="auto">Official Mirror of: '
                '<a data-sourcepos="1:21-1:68" '
                'href="https://gitlab.freedesktop.org/freetype/freetype" '
                'rel="nofollow noreferrer noopener" target="_blank">https://gitlab.'
                'freedesktop.org/freetype/freetype</a></p>')
    monkeypatch.setattr(auto_chain, "_download", lambda url, timeout=15: fake_html)
    assert _resolve_canonical_repo_url("https://gitlab.com/freetype/freetype") == (
        "https://gitlab.freedesktop.org/freetype/freetype")


def test_resolve_canonical_repo_url_returns_empty_for_a_non_mirror_repo(monkeypatch):
    from binoracle.workflows import auto_chain
    monkeypatch.setattr(auto_chain, "_download",
                       lambda url, timeout=15: "<p>A normal project README, no mirror.</p>")
    assert _resolve_canonical_repo_url("https://github.com/owner/repo") == ""


def test_fetch_poc_members_via_issue_attachment_falls_back_to_canonical_mirror(monkeypatch):
    """Regresion real (CVE-2026-23865): NVD solo enlaza el commit del parche en el espejo de
    solo lectura gitlab.com/freetype/freetype, cuyo rastreador de issues no existe (404) --
    la issue real con el adjunto del PoC solo vive en el proyecto canonico,
    gitlab.freedesktop.org/freetype/freetype. Sin este fallback, la cadena fallaba en
    silencio contra el espejo sin intentar nunca el host correcto."""
    from binoracle.workflows import auto_chain

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("poc_itemvar.ttf", b"FAKEFONTBYTES" * 10)
        zf.writestr("runner.c", b"int main(){return 0;}")
    zip_bytes = buf.getvalue()

    calls = {"mirror_issue_attempts": 0, "canonical_issue_attempts": 0}

    def fake_download(url, timeout=15):
        if url == "https://gitlab.com/freetype/freetype":
            # El propio README del espejo apunta al proyecto canonico.
            return ('Official Mirror of: <a href="https://gitlab.freedesktop.org/freetype/'
                    'freetype">https://gitlab.freedesktop.org/freetype/freetype</a>')
        if "gitlab.com/api/v4/projects/freetype%2Ffreetype/repository/commits/" in url:
            calls["mirror_issue_attempts"] += 1
            return None  # el espejo de solo lectura no sirve ni la API de commits
        if "gitlab.freedesktop.org/api/v4/projects/freetype%2Ffreetype/repository/commits/" in url:
            calls["canonical_issue_attempts"] += 1
            return '{"message": "Fix it.\\n\\nFixes issue #1382."}'
        if "gitlab.freedesktop.org/freetype/freetype/-/issues/1382" in url:
            return ('[freetype.tar.gz](/uploads/2bfeb1a9b196e822e8af091d33bfe77a/'
                    'freetype.tar.gz) avatar/7950/FT.png')
        return None

    def fake_download_bytes(url, timeout=20, max_bytes=70_000_000):
        assert "freetype.tar.gz" in url
        return zip_bytes

    monkeypatch.setattr(auto_chain, "_download", fake_download)
    monkeypatch.setattr(auto_chain, "_download_bytes", fake_download_bytes)

    members = fetch_poc_members_via_issue_attachment(
        "https://gitlab.com/freetype/freetype",
        "fc85a255849229c024c8e65f536fe1875d84841c")
    names = {n for n, _ in members}
    assert names == {"poc_itemvar.ttf", "runner.c"}
    assert calls["mirror_issue_attempts"] == 1, "deberia intentar el espejo original primero"
    assert calls["canonical_issue_attempts"] == 1, (
        "deberia reintentar contra el proyecto canonico tras fallar en el espejo")


def test_fetch_poc_members_via_issue_attachment_no_issue_number_returns_empty(monkeypatch):
    from binoracle.workflows import auto_chain
    monkeypatch.setattr(auto_chain, "_download", lambda *a, **kw: None)
    assert fetch_poc_members_via_issue_attachment(
        "https://github.com/owner/repo", "abc123") == []


class _InfoWithPatchNoPublicExploit:
    """cve_info real para este gap: NVD NO marca has_public_exploit (ningun reference tiene
    la etiqueta 'Exploit'), pero SI trae el commit del parche en .references -- exactamente
    la forma real de CVE-2026-23865."""

    def __init__(self, description, references):
        self.description = description
        self.has_public_exploit = False
        self.exploit_refs = []
        self.references = references

    def __str__(self):
        return self.description


def test_auto_binary_stage_falls_back_to_issue_attachment_when_nvd_has_no_public_exploit(
        monkeypatch):
    """Regresion real: corriendo el pipeline 100% autonomo de principio a fin
    (`binoracle cve CVE-2026-23865`, sin pistas manuales), NVD nunca marca esta CVE como
    has_public_exploit (ninguna referencia lleva la etiqueta 'Exploit'), asi que el bloque de
    fetch_public_poc_source/fetch_public_poc_binary_files existente ni se intentaba -- pese a
    que un PoC real y completo SI es alcanzable siguiendo el commit del parche hasta la issue
    que cierra. _auto_binary_stage debe intentar fetch_poc_members_via_issue_attachment como
    ultimo recurso quando NADA mas encontro un PoC, eligiendo el miembro de PAYLOAD real (no
    el driver .c) como el fichero a inyectar."""
    from binoracle.workflows import auto_chain, binaryverify

    def fake_fetch_via_issue(repo_url, patch_commit, timeout=20):
        assert repo_url == "https://gitlab.freedesktop.org/freetype/freetype"
        assert patch_commit == "fc85a255849229c024c8e65f536fe1875d84841c"
        # Mismo orden real observado (CVE-2026-50811): el driver .c aparece ANTES que el
        # payload real en la lista -- _auto_binary_stage debe elegir igualmente el payload.
        return [("ft_get_design_dump.c", b"int main(){return 0;}"),
                ("poc_itemvar.ttf", b"FAKEFONTBYTES" * 100)]

    monkeypatch.setattr(auto_chain, "fetch_poc_members_via_issue_attachment", fake_fetch_via_issue)

    captured = {}

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        captured["poc_cmd"] = poc_cmd
        captured["setup_cmds"] = setup_cmds or []
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            return _j.dumps({
                "package": "freetype",
                "version": "2.14.1",
                "os": "ubuntu",
                "poc_cmd": "freetype-config --version",
                "crash_pattern": "",
            })

    llm = _FakeLLM()
    cve_info = _InfoWithPatchNoPublicExploit(
        "Integer overflow in FreeType tt_var_load_item_variation_store",
        references=[{"url": "https://gitlab.freedesktop.org/freetype/freetype/-/commit/"
                            "fc85a255849229c024c8e65f536fe1875d84841c"}],
    )
    steps_logged = []
    result = ChainResult(cve_id="CVE-2026-TESTISSUE", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-TESTISSUE", cve_info=cve_info, llm_notes={},
        result=result, step=steps_logged.append, llm=llm,
    )
    assert any("PoC real encontrado via adjunto de issue" in s for s in steps_logged), steps_logged
    # El payload real (.ttf) y el driver real (.c) deben inyectarse AMBOS, cada uno VERBATIM
    # via base64 -- confirmado revisando los setup_cmds generados realmente (no solo el
    # mensaje de log, y no poc_cmd -- el fake LLM de este test es estatico y no "ve" la
    # instruccion del prompt real de usar _real_poc_binary_path, asi que su poc_cmd no es
    # representativo aqui). Ya NO es cierto que "el driver .c nunca se inyecta" -- ver el
    # test de generalizacion mas abajo: escribirlo verbatim (en vez de dejar que el LLM lo
    # reescriba via heredoc) es precisamente el arreglo a un bug real de transcripcion
    # (CVE-2026-50811).
    import base64 as _b64

    def _decode_writes(setup_cmds, dest_path):
        b64_cmds = [c for c in setup_cmds if c.startswith("echo ") and "base64 -d >>" in c
                   and dest_path in c]
        return b"".join(
            _b64.b64decode(c.split("echo ", 1)[1].split(" | base64 -d >>", 1)[0])
            for c in b64_cmds)

    setup_cmds = captured.get("setup_cmds", [])
    assert _decode_writes(setup_cmds, "/tmp/poc.ttf") == b"FAKEFONTBYTES" * 100
    assert _decode_writes(setup_cmds, "/tmp/driver.c") == b"int main(){return 0;}"


def test_auto_binary_stage_prefers_the_poc_named_driver_over_a_generic_utility(monkeypatch):
    """Regresion real (CVE-2026-50811, FreeType): el mismo adjunto de issue trae DOS .c --
    'ft_get_design_dump.c' (una utilidad de inspeccion generica que nunca dispara el bug
    real) y 'ft_info_leak_poc.c' (el disparador REAL de la CVE: heap spray + llamada con
    num_coords fuera de rango). Tomar sin mas el primero de la lista elegia el utilitario
    por casualidad -- el LLM, viendo solo ese codigo inofensivo como contexto, nunca podia
    generar un poc_cmd/setup_cmds que de verdad disparara el bug. Cuando hay varios
    candidatos .c, debe preferirse el que tenga 'poc'/'crash'/'exploit'/'trigger'/'repro' en
    el nombre, confirmado inspeccionando el contenido del prompt real que recibe la LLM."""
    from binoracle.workflows import auto_chain, binaryverify

    def fake_fetch_via_issue(repo_url, patch_commit, timeout=20):
        # Mismo orden real observado en vivo: la utilidad generica aparece ANTES que el
        # driver real con 'poc' en el nombre.
        return [("ft_get_design_dump.c", b"/* generic dump utility, never crashes */"),
                ("ft_info_leak_poc.c", b"/* REAL exploit driver: heap spray + OOB read */"),
                ("crash_reproducer_rep01.font", b"FAKEFONTBYTES" * 100)]

    monkeypatch.setattr(auto_chain, "fetch_poc_members_via_issue_attachment", fake_fetch_via_issue)

    def fake_verify(dockerfile_body, poc_cmd, setup_cmds=None, **kw):
        return WpVerifyResult(ok=True, available=True, verified=False, detail="no confirmado")

    monkeypatch.setattr(binaryverify, "verify_binary_crash_via_dockerfile", fake_verify)

    captured_prompts = []

    class _FakeLLM:
        def chat(self, messages, json_mode=True, **kw):
            import json as _j
            captured_prompts.append(messages)
            return _j.dumps({
                "package": "freetype", "version": "2.14.3", "os": "ubuntu",
                "poc_cmd": "/tmp/poc /tmp/poc.font", "crash_pattern": "",
            })

    llm = _FakeLLM()
    cve_info = _InfoWithPatchNoPublicExploit(
        "FreeType FT_Get_Var_Design_Coordinates OOB read heap info leak",
        references=[{"url": "https://gitlab.freedesktop.org/freetype/freetype/-/commit/"
                            "5a280ecde6f324de0d226261036e736e0cb49a71"}],
    )
    result = ChainResult(cve_id="CVE-2026-TESTDRIVER", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-TESTDRIVER", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=llm,
    )
    all_prompt_text = " ".join(
        str(getattr(m, "content", m)) for msgs in captured_prompts for m in msgs)
    assert "REAL exploit driver" in all_prompt_text, (
        "la LLM debe recibir el driver con 'poc' en el nombre, no la utilidad generica")
    assert "generic dump utility" not in all_prompt_text


def test_auto_binary_stage_writes_the_driver_verbatim_and_discards_the_llms_own_heredoc(
        monkeypatch):
    """Regresion real (CVE-2026-50811, FreeType, 10ma-11ma pasada del pipeline 100%
    autonomo): dar el driver real como TEXTO DE CONTEXTO para que el LLM lo "reescriba" via
    heredoc en setup_cmds no es fiable -- confirmado a mano: el .c escrito dentro del
    contenedor por el LLM tenia una cadena sin cerrar en una linea que el fichero original
    NUNCA tiene, un error de transcripcion real del modelo (7B local), no del fichero. El
    driver ahora se escribe VERBATIM el mismo (mismo mecanismo que el payload binario), y
    si el LLM TAMBIEN escribio su propio heredoc para la MISMA ruta (pese a la instruccion
    del prompt de no hacerlo), ese heredoc del LLM se descarta -- la version verbatim gana
    siempre."""
    from binoracle.workflows import auto_chain, binaryverify

    def fake_fetch_via_issue(repo_url, patch_commit, timeout=20):
        return [("ft_info_leak_poc.c", b"/* REAL VERBATIM BYTES, never retyped */"),
                ("crash_reproducer_rep01.font", b"FAKEFONTBYTES" * 100)]

    monkeypatch.setattr(auto_chain, "fetch_poc_members_via_issue_attachment", fake_fetch_via_issue)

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
                    "package": "freetype", "version": "2.14.3", "os": "ubuntu",
                    # El LLM TAMBIEN escribe su propio heredoc (incorrecto/retranscrito) para
                    # la MISMA ruta verbatim -- debe descartarse, no duplicarse ni usarse.
                    "setup_cmds": [
                        "cat > /tmp/driver.c <<'EOF'\n/* LLM retyped this WRONG */\nEOF",
                    ],
                    "poc_cmd": "/tmp/driver", "crash_pattern": "",
                })
            return "/tmp/driver /tmp/poc.font 20"

    cve_info = _InfoWithPatchNoPublicExploit(
        "FreeType FT_Get_Var_Design_Coordinates OOB read heap info leak",
        references=[{"url": "https://gitlab.freedesktop.org/freetype/freetype/-/commit/"
                            "5a280ecde6f324de0d226261036e736e0cb49a71"}],
    )
    result = ChainResult(cve_id="CVE-2026-TESTVERBATIM", cve_class="native")
    _auto_binary_stage(
        "CVE-2026-TESTVERBATIM", cve_info=cve_info, llm_notes={},
        result=result, step=lambda m: None, llm=_FakeLLM(),
    )
    setup_cmds = captured.get("setup_cmds", [])
    assert setup_cmds, "verify_binary_crash_via_dockerfile nunca se llego a invocar"
    assert not any("LLM retyped this WRONG" in c for c in setup_cmds), (
        "el heredoc (potencialmente corrupto) del LLM para la misma ruta debe descartarse")
    import base64 as _b64
    b64_cmds = [c for c in setup_cmds if c.startswith("echo ") and "base64 -d >>" in c
               and "/tmp/driver.c" in c]
    assert b64_cmds, f"el driver no se escribio verbatim via base64: {setup_cmds}"
    decoded = b"".join(
        _b64.b64decode(c.split("echo ", 1)[1].split(" | base64 -d >>", 1)[0])
        for c in b64_cmds)
    assert decoded == b"/* REAL VERBATIM BYTES, never retyped */"
    # El guardarrail de compilacion debe seguir anadiendo su propio intento de respaldo para
    # esta ruta, aunque no haya un heredoc detectable (se escribio via base64, no heredoc).
    assert any("pkg-config --cflags --libs freetype" in c for c in setup_cmds), (
        f"falta el intento de compilacion de respaldo para la ruta verbatim: {setup_cmds}")
