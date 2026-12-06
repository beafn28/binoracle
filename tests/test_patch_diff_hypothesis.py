"""Tests para la mejora: cuando hay un DIFF REAL del parche disponible
(inv.llm_notes["patch_diff_analysis"]["raw_diff_snippet"], poblado por
websource.fetch_wp_plugin_patch_diff / fetch_github_patch_diff / fetch_github_commit_diff
o por cve_intel.py via diff_analyzer), la hipotesis de endpoint/parametro NO debe
derivarse solo adivinando desde la prosa de la descripcion NVD -- el diff real debe
inyectarse en el prompt y el LLM debe ser instruido explicitamente a leerlo para
identificar la ruta/endpoint/parametro que el diff modifica.

Gap observado en vivo 2026-12-05/06 (Drupal CVE-2026-9082, Node-RED, web.py, Craft CMS
CVE-2026-25495): cve_intel.py ya descargaba el diff real (patch_diff_analysis) pero
_reason_poc_from_description (la funcion HUECO que corre cuando no hay PoC publico NI
codigo fuente descargable) nunca lo miraba -- siempre reusaba el mismo prompt
"adivina desde la descripcion NVD", desperdiciando evidencia mas fuerte que ya estaba
en memoria.

Dos puntos cubiertos:
  1. cve_agent._reason_poc_from_description: el diff real se inyecta en el prompt
     enviado al LLM (y NO se inyecta cuando no hay diff -- no se cambia el
     comportamiento existente para CVEs sin diff).
  2. auto_chain._llm_rehypothesis: el diff real tambien se pasa al modelo de
     re-hipotesis (potencialmente el modelo de escalada mas grande), para que la
     segunda oportunidad tampoco adivine a ciegas si ya hay evidencia concreta.

Estos tests no llaman a un LLM real (no deterministas / con red): mockean
`llm.chat()` igual que tests/test_payload_value_extraction.py y verifican el
CONTENIDO del prompt enviado, no la respuesta.
"""
import json as _json

from binoracle.workflows.cve_agent import Investigation, _reason_poc_from_description
from binoracle.workflows.auto_chain import _llm_rehypothesis


class _FakeLLM:
    """Stub de LLM: devuelve una respuesta JSON fija y recuerda los mensajes enviados
    para que el test pueda inspeccionar el prompt real."""

    def __init__(self, response: dict):
        self._response = response
        self.last_messages = None

    def available(self):
        return True

    def chat(self, messages, temperature=0.1, max_tokens=1200, json_mode=False, timeout=None):
        self.last_messages = messages
        return _json.dumps(self._response)


def _noop_step(_msg):
    pass


_REAL_DIFF = (
    "--- a/includes/class-rest-controller.php\n"
    "+++ b/includes/class-rest-controller.php\n"
    "@@ -40,7 +40,7 @@ public function get_items( $request ) {\n"
    "-        $id = $request->get_param( 'report_id' );\n"
    "-        return $this->db->query( \"SELECT * FROM reports WHERE id = \" . $id );\n"
    "+        $id = absint( $request->get_param( 'report_id' ) );\n"
    "+        return $this->db->prepare( \"SELECT * FROM reports WHERE id = %d\", $id );\n"
)


def _make_gap_investigation(description: str) -> Investigation:
    return Investigation(
        cve_id="CVE-2026-99999",
        description=description,
        is_gap=True,
        cvss_score=8.1,
        cvss_severity="HIGH",
        vuln_class="sqli",
    )


# ---------------------------------------------------------------------------
# 1. cve_agent._reason_poc_from_description
# ---------------------------------------------------------------------------

def test_real_patch_diff_is_injected_into_hypothesis_prompt():
    """Cuando inv.llm_notes['patch_diff_analysis']['raw_diff_snippet'] trae un diff real,
    ese diff debe aparecer LITERALMENTE en el prompt enviado al LLM, y el prompt debe
    instruir explicitamente a leer el diff para el endpoint/parametro (no solo la
    descripcion NVD)."""
    inv = _make_gap_investigation(
        "A SQL injection vulnerability exists in the reporting module of Example Plugin "
        "allowing attackers to execute arbitrary SQL via a crafted request."
    )
    inv.llm_notes["patch_diff_analysis"] = {
        "ok": True,
        "diff_url": "https://plugins.trac.wordpress.org/changeset?...",
        "fix_type": "prepare",
        "changed_files": ["includes/class-rest-controller.php"],
        "vuln_functions": ["get_items"],
        "raw_diff_snippet": _REAL_DIFF,
    }
    llm = _FakeLLM({
        "sink_description": "unprepared SQL query built from report_id",
        "input_path": "report_id",
        "sanitization_bypass": "none after fix",
        "auth_required": "none",
        "payload_hint": "report_id=1 OR 1=1",
        "endpoint": "/wp-json/plugin/v1/reports",
        "http_method": "GET",
        "confidence": 0.85,
        "reasoning_steps": ["a", "b", "c", "d", "e"],
        "limitations": [],
    })

    _reason_poc_from_description(inv, llm, _noop_step, es=True)

    assert llm.last_messages is not None, "el LLM deberia haber sido llamado"
    full_prompt = "\n".join(m.content for m in llm.last_messages)

    # El diff real debe estar literalmente en el prompt.
    assert "class-rest-controller.php" in full_prompt
    assert "report_id" in full_prompt
    assert "$this->db->prepare" in full_prompt

    # El prompt debe instruir a leer el diff como evidencia primaria, no solo adivinar
    # desde la descripcion.
    assert "DIFF REAL" in full_prompt
    assert "diff" in full_prompt.lower()

    # El resultado se marca como diff-grounded, no como pura descripcion.
    assert inv.llm_notes["hueco_source"] == "patch_diff_grounded"
    assert inv.llm_notes["endpoint"] == "/wp-json/plugin/v1/reports"


def test_no_patch_diff_falls_back_to_description_only_prompt():
    """Comportamiento existente preservado: sin patch_diff_analysis disponible, el prompt
    NO menciona ningun diff y el resultado se marca 'description_only' como antes."""
    inv = _make_gap_investigation(
        "A SQL injection vulnerability exists in the reporting module allowing attackers "
        "to execute arbitrary SQL via the report_id parameter."
    )
    # Sin patch_diff_analysis en absoluto.
    llm = _FakeLLM({
        "sink_description": "unprepared SQL query",
        "input_path": "report_id",
        "sanitization_bypass": "none visible",
        "auth_required": "none",
        "payload_hint": "report_id=1 OR 1=1",
        "endpoint": "",
        "http_method": "",
        "confidence": 0.3,
        "reasoning_steps": ["a", "b", "c", "d", "e"],
        "limitations": ["no source code available"],
    })

    _reason_poc_from_description(inv, llm, _noop_step, es=True)

    assert llm.last_messages is not None
    full_prompt = "\n".join(m.content for m in llm.last_messages)
    assert "DIFF REAL" not in full_prompt
    assert "```diff" not in full_prompt
    assert inv.llm_notes["hueco_source"] == "description_only"


def test_empty_patch_diff_dict_does_not_trigger_diff_path():
    """Un patch_diff_analysis presente pero sin raw_diff_snippet (ok=False, fetch fallido)
    no debe activar la rama diff-grounded -- evita falsos positivos de 'tenemos diff'
    cuando en realidad la descarga del diff fallo."""
    inv = _make_gap_investigation("Some vulnerability description without further detail.")
    inv.llm_notes["patch_diff_analysis"] = {
        "ok": False,
        "diff_url": "",
        "changed_files": [],
        "vuln_functions": [],
        "fix_type": "unknown",
        "raw_diff_snippet": "",
    }
    llm = _FakeLLM({
        "sink_description": "", "input_path": "", "sanitization_bypass": "",
        "auth_required": "none", "payload_hint": "", "endpoint": "", "http_method": "",
        "confidence": 0.1, "reasoning_steps": [], "limitations": ["no evidence"],
    })

    _reason_poc_from_description(inv, llm, _noop_step, es=True)

    full_prompt = "\n".join(m.content for m in llm.last_messages)
    assert "DIFF REAL" not in full_prompt
    assert inv.llm_notes["hueco_source"] == "description_only"


# ---------------------------------------------------------------------------
# 2. auto_chain._llm_rehypothesis (escalation re-hypothesis call)
# ---------------------------------------------------------------------------

def test_rehypothesis_injects_real_patch_diff_when_provided():
    """Cuando Stage 5b re-hipotetiza tras un fallo, si hay un patch_diff real disponible
    (llm_notes['patch_diff_analysis']) debe inyectarse tambien en ESE prompt -- la
    escalada a un modelo mas grande no debe tirar la evidencia del diff y adivinar de
    cero otra vez."""
    llm = _FakeLLM({
        "endpoint": "/wp-json/plugin/v1/reports",
        "http_method": "GET",
        "parameters": ["report_id"],
        "payload": "report_id=1 OR 1=1",
        "vuln_class": "sqli",
        "auth_required": "none",
    })
    patch_diff = {
        "ok": True,
        "diff_url": "https://github.com/example/plugin/commit/abc123.diff",
        "fix_type": "prepare",
        "changed_files": ["includes/class-rest-controller.php"],
        "vuln_functions": ["get_items"],
        "raw_diff_snippet": _REAL_DIFF,
    }

    result = _llm_rehypothesis(
        cve_id="CVE-2026-99999",
        description="A SQL injection vulnerability in the reporting module.",
        failure_ctx={
            "tried_endpoint": "/api/reports",
            "tried_method": "GET",
            "tried_payload": "",
            "response_status": 200,
            "response_snippet": "no error",
            "failure_reason": "wrong_body",
        },
        original_notes={"vuln_class": "sqli", "endpoint": "/api/reports", "auth_required": "none"},
        llm=llm,
        step=_noop_step,
        patch_diff=patch_diff,
    )

    assert result is not None
    assert llm.last_messages is not None
    full_prompt = "\n".join(m.content for m in llm.last_messages)
    assert "class-rest-controller.php" in full_prompt
    assert "DIFF REAL" in full_prompt


def test_rehypothesis_without_patch_diff_keeps_prior_prompt_shape():
    """Sin patch_diff (parametro omitido / None), el prompt de re-hipotesis no debe
    mencionar ningun diff -- comportamiento previo intacto."""
    llm = _FakeLLM({
        "endpoint": "/other/endpoint",
        "http_method": "POST",
        "parameters": ["id"],
        "payload": "1",
        "vuln_class": "sqli",
        "auth_required": "none",
    })

    result = _llm_rehypothesis(
        cve_id="CVE-2026-99999",
        description="A SQL injection vulnerability.",
        failure_ctx={
            "tried_endpoint": "/api/reports",
            "tried_method": "GET",
            "tried_payload": "",
            "response_status": 200,
            "response_snippet": "no error",
            "failure_reason": "wrong_body",
        },
        original_notes={"vuln_class": "sqli", "endpoint": "/api/reports", "auth_required": "none"},
        llm=llm,
        step=_noop_step,
    )

    assert result is not None
    full_prompt = "\n".join(m.content for m in llm.last_messages)
    assert "DIFF REAL" not in full_prompt
    assert "```diff" not in full_prompt
