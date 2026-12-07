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
from binoracle.workflows.auto_chain import (
    PATCH_DIFF_VC_OVERRIDE_MIN_CONF,
    _escape_compose_literal_dollars,
    _patch_diff_confident_enough_to_override_vuln_class,
)
from binoracle.workflows.patchdiff import _classify_fix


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
