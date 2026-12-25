"""Tests para 2 gaps reales del motor encontrados en vivo durante la campaña
de 2026-12-07 (4 CVEs nuevos de ecosistemas no explotados antes: FastAPI/marker,
Fastify/@fastify-static, Grafana, actix-web).

1. `auto_chain._patch_diff_confident_enough_to_override_vuln_class`: el override de
   `vuln_class` a partir de `patchdiff.analyze_patch_diff()` no comprobaba la
   confianza de la clasificación en absoluto. Confirmado en vivo con
   CVE-2026-128242 (actix-web, DoS por descompresión sin límite, CWE-409): el
   fallback más débil de `_classify_fix()` en patchdiff.py (0.65 — dispara solo con
   que una palabra genérica como "encode" aparezca en las líneas añadidas del
   diff, sin relación real con sanitización de input; en ese CVE "encode" venía de
   un test que llama a `utils::zstd::encode()`) etiquetó el fix como "injection" y
   secuestró `vuln_class` a 'sqli' con confianza total — el resto de la
   investigación persiguió SQLi en lugar del DoS real.

2. `auto_chain._escape_compose_literal_dollars`: el docker-compose.yml que genera
   el LLM para labs "CVE de proxy" (nginx + app) se escribía a disco tal cual.
   `docker compose` aplica su propia sustitución de variables ($VAR/${VAR}) a TODO
   el YAML antes de parsearlo; cuando el LLM escribe directivas nginx inline que
   usan las variables reservadas de nginx ($host, $remote_addr,
   $proxy_add_x_forwarded_for...), Compose las confunde con las suyas y las
   sustituye por cadena vacía. Confirmado en vivo con CVE-2025-3454 (Grafana,
   bypass de autorización en datasource proxy vía slash extra): "The 'host'
   variable is not set" / "The 'remote_addr' variable is not set" en el log real
   de `docker compose up`, lab roto, fallback a "lab simple" sin lab de proxy.
"""
from types import SimpleNamespace

from binoracle.workflows import auto_chain
from binoracle.workflows import patchdiff as patchdiff_mod
from binoracle.workflows.auto_chain import (
    PATCH_DIFF_VC_OVERRIDE_MIN_CONF,
    _escape_compose_literal_dollars,
    _patch_diff_confident_enough_to_override_vuln_class,
)
from binoracle.workflows.patchdiff import PatchDiffAnalysis, _classify_fix


# ── Gap 1: patch-diff vuln_class override confidence gate ──────────────────────

def test_generic_sanitize_fallback_confidence_is_below_override_threshold():
    """Reproduce exactamente el bug real de CVE-2026-128242: un hunk de diff cuyas
    líneas añadidas contienen una palabra 'genérica' (encode) sin relación con
    sanitización real de input de usuario. `_classify_fix` debe seguir
    clasificándolo como 'injection' (comportamiento preexistente, no se toca el
    clasificador) pero con la confianza débil del fallback genérico (0.65) —
    y esa confianza NO debe bastar para secuestrar vuln_class."""
    removed = ["    srv.stop().await;", "}"]
    added = [
        "async fn zstd_decoding_over_limit_is_early_rejected() {",
        "    let compressed = utils::zstd::encode(&data);",
        "    assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE);",
    ]
    fix_class, _vp, _pp, conf = _classify_fix(removed, added)
    assert fix_class == "injection"
    assert conf == 0.65
    assert not _patch_diff_confident_enough_to_override_vuln_class(conf)


def test_specific_fix_rule_confidence_is_above_override_threshold():
    """Un patrón específico y real (par removed+added de una regla concreta de
    _FIX_RULES, no el fallback genérico) debe seguir pudiendo anular vuln_class —
    el gate no debe volverse tan estricto que bloquee clasificaciones reales."""
    removed = ['query = "SELECT * FROM users WHERE id=" + user_id + ""']
    added = ["cursor.execute(query, (user_id,))"]
    fix_class, _vp, _pp, conf = _classify_fix(removed, added)
    assert fix_class == "sqli"
    assert conf >= PATCH_DIFF_VC_OVERRIDE_MIN_CONF
    assert _patch_diff_confident_enough_to_override_vuln_class(conf)


def test_override_threshold_boundary():
    assert _patch_diff_confident_enough_to_override_vuln_class(0.70)
    assert not _patch_diff_confident_enough_to_override_vuln_class(0.6999)
    assert not _patch_diff_confident_enough_to_override_vuln_class(0.65)  # generic fallback
    assert not _patch_diff_confident_enough_to_override_vuln_class(0.60)  # auth_bypass fallback


class _StopAfterPatchDiff(Exception):
    """Sentinel raised from the stubbed Stage 5 to abort run_full_chain() right
    after the patch-diff vuln_class override block (Stage 4b) has executed, so
    the test never touches real network/Docker/LLM work."""


def _run_chain_up_to_patch_diff(monkeypatch, tmp_path, override_threshold, pdiff_confidence):
    """Drives the REAL `run_full_chain()` for a synthetic CVE, stubbing every stage
    before and after the patch-diff vuln_class override so only that gate's actual
    production code executes, then returns the captured `on_step()` log lines.

    This exercises the real call site inside run_full_chain() end-to-end — not the
    module-level helper in isolation — so it can only pass if that call site reads
    the *current* value of `PATCH_DIFF_VC_OVERRIDE_MIN_CONF` (directly or via the
    helper), not a local, independently-declared copy of the threshold.
    """
    monkeypatch.setattr(auto_chain, "PATCH_DIFF_VC_OVERRIDE_MIN_CONF", override_threshold)

    fake_cve_info = SimpleNamespace(description="", cpe_matches=[], references=[], cwe="")
    monkeypatch.setattr(auto_chain, "_gather_intelligence",
                         lambda cve_id, result, step: fake_cve_info)

    def _fake_patch_stage(cve_id, cve_info, result, step, tmpdir):
        result.evidence["raw_patch_text"] = "diff --git a/x b/x\n" + ("x" * 150)
        return ""
    monkeypatch.setattr(auto_chain, "_run_patch_stage", _fake_patch_stage)

    fake_analysis = PatchDiffAnalysis(confidence=pdiff_confidence, fix_class="sqli")
    monkeypatch.setattr(patchdiff_mod, "analyze_patch_diff",
                         lambda patch_text: fake_analysis)

    def _stop(*a, **kw):
        raise _StopAfterPatchDiff()
    monkeypatch.setattr(auto_chain, "_run_web_stage", _stop)
    monkeypatch.setattr(auto_chain, "_checkpoint_path",
                         lambda cve_id: str(tmp_path / f"{cve_id}.json"))

    steps = []
    try:
        auto_chain.run_full_chain(
            "CVE-2099-00001", llm=object(), budget_s=60.0,
            on_step=steps.append, save_report=False, no_cache=True,
        )
    except _StopAfterPatchDiff:
        pass
    return steps


def test_run_full_chain_does_not_override_when_confidence_below_threshold(monkeypatch, tmp_path):
    """Same confidence (0.65, the real generic-sanitize-fallback value) as the live
    bug — with the module threshold at its real default (0.70), the real call site
    inside run_full_chain() must NOT hijack vuln_class."""
    steps = _run_chain_up_to_patch_diff(
        monkeypatch, tmp_path, override_threshold=0.70, pdiff_confidence=0.65)
    assert not any("vuln_class actualizado" in s for s in steps)


def test_run_full_chain_override_tracks_module_level_threshold(monkeypatch, tmp_path):
    """THE regression test for the duplicated-threshold bug: lowering the
    module-level `PATCH_DIFF_VC_OVERRIDE_MIN_CONF` must change the REAL call
    site's behavior inside run_full_chain(), proving it reads the same constant
    the tests above already cover instead of an independent, hardcoded copy.

    Before the fix, run_full_chain() re-declared its own local
    `_PATCH_DIFF_VC_OVERRIDE_MIN_CONF = 0.70` and compared `_pdiff.confidence`
    against THAT, ignoring the module-level constant entirely — this test would
    FAIL on that code: confidence=0.65 would never clear the stale inline 0.70
    no matter what the module-level constant was patched to."""
    steps = _run_chain_up_to_patch_diff(
        monkeypatch, tmp_path, override_threshold=0.60, pdiff_confidence=0.65)
    assert any("vuln_class actualizado a 'sqli'" in s for s in steps)


# ── Gap 2: docker-compose.yml literal '$' escaping ──────────────────────────────

def test_escapes_nginx_reserved_variables_in_compose_yaml():
    """Reproduce el YAML real que rompía el lab de CVE-2025-3454: directivas nginx
    inline dentro del docker-compose.yml generado por el LLM, usando las variables
    propias de nginx ($host, $remote_addr, $proxy_add_x_forwarded_for)."""
    raw = (
        "services:\n"
        "  nginx:\n"
        "    image: nginx:alpine\n"
        "    command: >\n"
        "      sh -c \"echo 'server { listen 80; location / { proxy_pass "
        "http://app:3000; proxy_set_header Host $host; "
        "proxy_set_header X-Real-IP $remote_addr; "
        "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; } }' "
        "> /etc/nginx/conf.d/default.conf && nginx -g 'daemon off;'\"\n"
        "  app:\n"
        "    build: .\n"
    )
    escaped = _escape_compose_literal_dollars(raw)
    # Every literal '$' must have been doubled — verified structurally (not via naive
    # substring checks, since "$host" is itself a substring of the correctly-escaped
    # "$$host").
    assert escaped == raw.replace("$", "$$")
    assert "$$host" in escaped
    assert "$$remote_addr" in escaped
    assert "$$proxy_add_x_forwarded_for" in escaped
    # No single, un-doubled '$' should remain (every '$' is immediately followed by
    # another '$').
    import re as _re
    assert not _re.search(r"(?<!\$)\$(?!\$)", escaped)
    # Nothing else in the YAML structure should be touched.
    assert "services:" in escaped
    assert "image: nginx:alpine" in escaped


def test_escaping_is_idempotent_safe_for_yaml_without_dollars():
    raw = "services:\n  app:\n    build: .\n    ports:\n      - '8080:8080'\n"
    assert _escape_compose_literal_dollars(raw) == raw


# ── Gap 3: engine_confidence computed AFTER the report was already saved ────────

def test_engine_confidence_is_computed_before_the_report_is_generated():
    """Regresion real (CVE-2025-14957, WebAssembly Binaryen, descubierta leyendo el
    informe final de un CVE ya verificado por el motor 100% autonomo): el informe
    guardado en disco mostraba 'Confianza del motor: 0% (BAJO)' pese a que la CLI,
    segundos despues, imprimia el 98% correcto para la MISMA ejecucion. Causa real:
    run_full_chain() calculaba result.engine_confidence (una formula que solo
    depende de senales ya conocidas -- verified/patch_summary/cvss_score/evidence
    de varios analisis -- ninguna de las cuales se fija DESPUES del informe)
    DESPUES de llamar a _run_report_stage(), que ya habia guardado el informe con
    el valor por defecto de ChainResult (0.0). Cualquier lector del .md guardado
    (el caso normal para un triager de bug bounty, que nunca ve la salida de la
    CLI) veia un numero sistematicamente erroneo para TODA CVE binaria/nativa
    verificada por este camino -- no un caso aislado de una sola CVE.

    Esta prueba es deliberadamente estructural (orden de aparicion en el codigo
    fuente, no un mock del chain completo -- mockear run_full_chain_impl entero
    exigiria simular NVD/LLM/Docker/informe, demasiado para una regresion de
    ORDEN) -- confirma que el bloque '# ── Engine confidence score' aparece ANTES
    que la llamada real a _run_report_stage(result, ...) dentro de
    _run_full_chain_impl, nunca despues."""
    import inspect
    from binoracle.workflows import auto_chain
    src = inspect.getsource(auto_chain._run_full_chain_impl)
    conf_idx = src.index("# ── Engine confidence score")
    report_call_idx = src.index("result.report_md = _run_report_stage(")
    assert conf_idx < report_call_idx, (
        "el calculo de engine_confidence debe aparecer ANTES de la llamada a "
        "_run_report_stage, para que el informe guardado en disco refleje el "
        "valor real de confianza en vez del 0.0 por defecto de ChainResult")


# ── Gap 4: 'verified' step status rendered with the FAILURE icon in reports ────

def test_render_chain_log_shows_a_success_icon_for_a_verified_step():
    """Regresion real (CVE-2025-14957, WebAssembly Binaryen): el informe guardado de un CVE
    verificado al 98% de confianza, con un crash real confirmado y un control negativo real,
    mostraba 'X binary_auto_lab — binaryen crash via build-from-source + negative control'
    -- el icono de FALLO justo al lado del propio texto que describe un EXITO. Causa real:
    add_step("binary_auto_lab", "verified", ...) usa el estado 'verified' para un exito, pero
    el icono solo reconocia 'ok' como exito -- cualquier otro estado (incluido 'verified')
    caia por defecto en la rama de fallo ('X'), sin relacion con si el paso realmente tuvo
    exito o no."""
    from binoracle.workflows.auto_chain import ChainResult, _render_chain_log

    result = ChainResult(cve_id="CVE-2025-14957", cve_class="native", verified=True)
    result.add_step("binary_auto_lab", "verified",
                    "binaryen crash via build-from-source + negative control")
    rendered = _render_chain_log(result, lang="es")
    assert "✓ `binary_auto_lab`" in rendered, (
        f"un paso con estado 'verified' debe mostrarse con el icono de exito: {rendered!r}")
    assert "✗ `binary_auto_lab`" not in rendered


def test_render_timeline_also_shows_a_success_icon_for_a_verified_step():
    from binoracle.workflows.auto_chain import ChainResult, _render_timeline

    result = ChainResult(cve_id="CVE-2025-14957", cve_class="native", verified=True)
    result.add_step("binary_auto_lab", "verified", "crash confirmado")
    rendered = _render_timeline(result, lang="es")
    assert "✓" in rendered and "binary_auto_lab" in rendered
