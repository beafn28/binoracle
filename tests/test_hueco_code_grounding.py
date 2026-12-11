"""Tests para el guardarraíl MECANICO de extraccion de endpoint/parametro desde CODIGO FUENTE
real (patch diff / plugin fuente descargado) en los 3 call sites LLM de
_hueco_code_analysis (binoracle/workflows/cve_agent.py):

  1. SQLi PHP (taint scanner -> LLM con _HUECO_SQLI_SYS)
  2. missing-authorization/IDOR PHP (find_missing_auth_handlers -> LLM con
     _HUECO_MISSING_AUTH_SYS)
  3. helper generico compartido _llm_generic (usado por ~17 clases de vuln no especificas de
     PHP: XSS/LFI/SSRF/RCE/deserializacion/XXE/open-redirect/SSTI/prototype-pollution/nosql/
     mass-assignment/CRLF/LDAP/JWT/GraphQL/ReDoS/smuggling)

Contexto / root cause: una auditoria adversarial A/B en vivo (2026-12-11, ver
binoracle_batch_reports/CAMPAIGN_2026-12-05.md) encontro que _llm_suggest_retry_from_evidence
(extraccion desde EVIDENCIA HTTP) alucina endpoints/parametros que no estan en el texto dado,
tanto con el modelo principal como con el modelo rapido, violando su propia instruccion de
"decir honestamente cuando no hay pista real". Esta es la MISMA familia de bug (confirmada
independientemente para _extract_payload_value_from_prose, ver
tests/test_payload_value_extraction.py y su guardarraíl _value_grounded_in_text) aplicada a
una TERCERA superficie de extraccion: codigo fuente/patch diff en vez de prosa o evidencia
HTTP. _hueco_code_analysis es justamente la funcion que lee codigo real para fundamentar
CVEs "HUECO" (sin PoC publico) -- si el LLM alucina aqui, el motor termina atacando un
endpoint que nunca existio en el codigo que supuestamente leyo.

Estos tests no llaman a un LLM real (son deterministas, sin red): mockean `llm.chat()` con la
respuesta que un modelo local HALUCINANDO o EXTRAYENDO CORRECTAMENTE produciria, y verifican
que _endpoint_grounded_in_source / el chequeo mecanico en cada call site hace lo correcto --
tanto rechazando la alucinacion (catch case) como dejando pasar la extraccion correcta sin
degradacion (pass-through case, cero regresion)."""
import json as _json
import os as _os
import tempfile as _tempfile

from binoracle.workflows.cve_agent import (
    Investigation,
    _endpoint_grounded_in_source,
    _hueco_code_analysis,
)


def _noop_step(msg):
    pass


class _FetchResultStub:
    def __init__(self, local_path: str):
        self.ok = True
        self.local_path = local_path


class _FakeLLM:
    """Stub de LLM determinista: devuelve siempre la misma respuesta JSON fija, igual que el
    resto de fakes del proyecto (ver tests/test_payload_value_extraction.py)."""

    def __init__(self, response: dict):
        self._response = response

    def available(self):
        return True

    def chat(self, messages, json_mode=True, temperature=0.0, **kw):
        return _json.dumps(self._response)


# ---------------------------------------------------------------------------
# 1) Unit tests directos de _endpoint_grounded_in_source con snippets de codigo REALES
#    (construidos a mano, estilo del codigo que _read_snippet realmente pasa al LLM).
# ---------------------------------------------------------------------------

def test_endpoint_grounded_when_route_literally_present():
    """Caso correcto: el endpoint que el LLM dice haber leido SI esta en el codigo dado."""
    source = (
        "app.post('/api/diagnostics/run', (req, res) => {\n"
        "  exec(req.body.cmd);\n"
        "});\n"
    )
    assert _endpoint_grounded_in_source("/api/diagnostics/run", source)


def test_endpoint_grounded_tolerates_http_method_prefix():
    """El LLM a veces antepone el metodo HTTP ('POST /foo') aunque el codigo solo tenga '/foo'
    -- debe seguir aceptandose (reformato cosmetico, no alucinacion)."""
    source = "router.get('/users/:id/export', exportHandler);\n"
    assert _endpoint_grounded_in_source("GET /users/:id/export", source)


def test_endpoint_rejects_wholesale_hallucination():
    """Caso adversarial (catch): el LLM devuelve un endpoint 'tipico' de WordPress que no
    tiene relacion alguna con el codigo Node.js real que se le dio -- ningun segmento de ruta
    aparece en el texto fuente, debe rechazarse."""
    source = (
        "app.post('/api/diagnostics/run', (req, res) => {\n"
        "  exec(req.body.cmd);\n"
        "});\n"
    )
    assert not _endpoint_grounded_in_source(
        "/wp-admin/admin-ajax.php?action=steal_secrets", source)


def test_endpoint_rejects_when_source_empty():
    assert not _endpoint_grounded_in_source("/api/foo", "")
    assert not _endpoint_grounded_in_source("", "some source text")


# ---------------------------------------------------------------------------
# 2) Integracion de punta a punta a traves de _hueco_code_analysis para el call site 3
#    (_llm_generic, compartido por las ramas no-PHP) -- clase RCE/Node.js.
# ---------------------------------------------------------------------------

_NODE_RCE_SOURCE = (
    "const { exec } = require('child_process');\n"
    "app.post('/api/diagnostics/run', (req, res) => {\n"
    "  exec(req.body.cmd);\n"
    "});\n"
)


def _build_node_rce_fixture(tmpdir: str) -> None:
    # package.json basta para que detect_tech_stack() clasifique esto como 'nodejs'.
    with open(_os.path.join(tmpdir, "package.json"), "w") as fh:
        fh.write('{"name": "fixture"}\n')
    with open(_os.path.join(tmpdir, "handler.js"), "w") as fh:
        fh.write(_NODE_RCE_SOURCE)


def test_llm_generic_rejects_hallucinated_endpoint_through_hueco_code_analysis():
    """Prueba de integracion REAL (catch case, LLM mockeado/determinista -- NO requiere un
    backend real): corre _hueco_code_analysis de punta a punta
    sobre un fixture Node.js con un sink RCE real (exec() sobre req.body.cmd), mockeando el LLM
    para que devuelva un endpoint COMPLETAMENTE AJENO al codigo (estilo WordPress admin-ajax,
    nada que ver con el fixture Express) -- confirma que el guardarraíl en _llm_generic lo
    descarta y inv.llm_notes['endpoint'] NUNCA queda con el valor alucinado."""
    with _tempfile.TemporaryDirectory() as tmp:
        _build_node_rce_fixture(tmp)
        inv = Investigation(cve_id="CVE-2026-90001")
        inv.is_gap = True
        inv.vuln_class = "rce"
        inv.description = ""  # evita que el pre-paso de extraccion desde descripcion interfiera
        fr = _FetchResultStub(tmp)
        llm = _FakeLLM({
            "endpoint": "/wp-admin/admin-ajax.php?action=steal_secrets",
            "cmd_param": "cmd",
            "payload": "; id",
            "http_method": "POST",
            "reasoning": "alucinado: no tiene relacion con el fixture Node.js",
        })
        _hueco_code_analysis(inv, fr, llm, _noop_step, False)
        assert inv.llm_notes.get("endpoint") != "/wp-admin/admin-ajax.php?action=steal_secrets", (
            "el endpoint alucinado por el LLM se aplico sin chequeo de grounding")


def test_llm_generic_accepts_grounded_endpoint_through_hueco_code_analysis():
    """Prueba de integracion REAL (pass-through case, cero regresion, LLM mockeado): mismo fixture, pero el
    LLM devuelve el endpoint REAL que SI esta en el codigo leido -- debe aplicarse sin cambios,
    confirmando que el guardarraíl no rompe la extraccion correcta."""
    with _tempfile.TemporaryDirectory() as tmp:
        _build_node_rce_fixture(tmp)
        inv = Investigation(cve_id="CVE-2026-90002")
        inv.is_gap = True
        inv.vuln_class = "rce"
        inv.description = ""
        fr = _FetchResultStub(tmp)
        llm = _FakeLLM({
            "endpoint": "/api/diagnostics/run",
            "cmd_param": "cmd",
            "payload": "; id",
            "http_method": "POST",
            "reasoning": "extraido correctamente del codigo real",
        })
        _hueco_code_analysis(inv, fr, llm, _noop_step, False)
        assert inv.llm_notes.get("endpoint") == "/api/diagnostics/run", (
            f"la extraccion correcta y fundamentada no se aplico: {inv.llm_notes.get('endpoint')!r}")
        assert inv.llm_notes.get("cmd_param") == "cmd"
