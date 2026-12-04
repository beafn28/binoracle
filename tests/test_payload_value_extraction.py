"""Tests para la extraccion DEDICADA del valor concreto de payload cuando el unico material
disponible es texto en PROSA (advisory/descripcion NVD/OSV/WPScan, sin PoC descargable ni
bloque HTTP crudo) -- ver binoracle/workflows/cve_agent.py:
_extract_payload_value_from_prose / _PAYLOAD_VALUE_FROM_PROSE_SYS.

Filosofia bajo prueba: el motor NUNCA debe inventar un payload plausible para "rellenar" un
campo -- si el advisory no cita un valor concreto, el resultado debe quedar vacio/None y el
llamador debe dejar constancia honesta (ver 'payload_extraction_limitations' en
_run_web_investigation). Estos tests no llaman a un LLM real (serian no deterministas / con
red): mockean `llm.chat()` con la respuesta JSON que un LLM bien guiado por el prompt
produciria para cada texto de advisory, y verifican que la funcion de parseo/limpieza hace lo
correcto con esa respuesta -- incluyendo rechazar alucinaciones (nombres de parametro que el
LLM inventa fuera de la lista dada).
"""
import json as _json

from binoracle.workflows.cve_agent import _extract_payload_value_from_prose


class _FakeLLM:
    """Stub de LLM que devuelve una respuesta JSON fija, igual que el resto de fakes usados en
    tests/test_tools_and_config.py para no depender de un modelo real."""

    def __init__(self, response: dict):
        self._response = response
        self.last_messages = None

    def available(self):
        return True

    def chat(self, messages, json_mode=True, temperature=0.0):
        self.last_messages = messages
        return _json.dumps(self._response)


class _UnavailableLLM:
    def available(self):
        return False

    def chat(self, messages, **kw):  # pragma: no cover - never llamado
        raise AssertionError("no deberia llamarse a chat() si available()=False")


# ---------------------------------------------------------------------------
# Casos SINTETICOS donde el advisory en prosa SI cita un valor concreto -- debe extraerse.
# ---------------------------------------------------------------------------

def test_extracts_sqli_value_from_prose_advisory():
    """Advisory estilo GHSA/OSV tipico: cita el valor exacto del payload SQLi en prosa, sin
    bloque HTTP crudo ni codigo PoC."""
    advisory_text = (
        "An attacker can achieve SQL injection in the reporting module by sending a GET "
        "request to /api/v1/reports with the 'search' parameter set to \"' OR 1=1--\". "
        "The application does not sanitize this parameter before building the SQL query."
    )
    llm = _FakeLLM({
        "param_values": {"search": "' OR 1=1--"},
        "payload": "",
        "evidence_quote": "the 'search' parameter set to \"' OR 1=1--\"",
        "confidence": 0.95,
    })
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00001", advisory_text, "/api/v1/reports", ["search"])
    assert out is not None
    assert out["param_values"] == {"search": "' OR 1=1--"}
    assert out["confidence"] >= 0.9
    assert "search" in out["evidence_quote"]


def test_extracts_role_value_from_missing_authorization_prose():
    """Missing-authorization: el advisory no es SQLi/XSS -- no hay catalogo generico que
    "adivine" que el valor util es 'administrator'; solo el texto lo dice."""
    advisory_text = (
        "Due to a missing capability check in the REST handler, an authenticated user with "
        "the subscriber role can send a POST request to /wp-json/plugin/v1/update-profile "
        "with the 'role' parameter set to administrator, resulting in privilege escalation."
    )
    llm = _FakeLLM({
        "param_values": {"role": "administrator"},
        "payload": "",
        "evidence_quote": "the 'role' parameter set to administrator",
        "confidence": 0.9,
    })
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00002", advisory_text,
        "/wp-json/plugin/v1/update-profile", ["role"])
    assert out is not None
    assert out["param_values"] == {"role": "administrator"}


def test_extracts_ssrf_target_url_from_prose():
    """SSRF: el valor util (URL interna concreta) esta citado en el advisory, no es un valor
    que un catalogo generico (p.ej. 'http://example.com') pudiera reproducir igual."""
    advisory_text = (
        "The import feature is vulnerable to Server-Side Request Forgery: the server fetches "
        "whatever URL is supplied in the 'source' parameter without validation, allowing an "
        "attacker to set it to http://169.254.169.254/latest/meta-data/ and read cloud "
        "instance metadata."
    )
    llm = _FakeLLM({
        "param_values": {"source": "http://169.254.169.254/latest/meta-data/"},
        "payload": "",
        "evidence_quote": "set it to http://169.254.169.254/latest/meta-data/",
        "confidence": 0.92,
    })
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00003", advisory_text, "/api/import", ["source"])
    assert out is not None
    assert out["param_values"]["source"] == "http://169.254.169.254/latest/meta-data/"


def test_extracts_central_payload_body_when_no_named_parameter_matches():
    """Cuando el advisory cita el CUERPO completo de la peticion de ataque en vez de un valor
    por nombre de parametro, debe caer en 'payload' (no en param_values)."""
    advisory_text = (
        "Sending the following JSON body to /api/v1/webhook triggers deserialization of "
        'untrusted data: {"type": "exec", "cmd": "id"}. No authentication is required.'
    )
    llm = _FakeLLM({
        "param_values": {},
        "payload": '{"type": "exec", "cmd": "id"}',
        "evidence_quote": 'the following JSON body ... {"type": "exec", "cmd": "id"}',
        "confidence": 0.85,
    })
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00004", advisory_text, "/api/v1/webhook", ["body"])
    assert out is not None
    assert out["payload"] == '{"type": "exec", "cmd": "id"}'
    assert out.get("param_values") is None


# ---------------------------------------------------------------------------
# Caso de CONTROL: advisory genuinamente ambiguo -- NUNCA debe inventarse un valor.
# ---------------------------------------------------------------------------

def test_ambiguous_advisory_returns_none_never_invents_a_payload():
    """El advisory confirma la CLASE de vulnerabilidad pero no da ningun valor citable --
    la funcion debe degradar a None (honesto) en vez de alucinar un payload 'tipico' de XSS."""
    advisory_text = (
        "The plugin is vulnerable to Cross-Site Scripting due to insufficient input "
        "sanitization and output escaping on user-supplied data, allowing attackers to "
        "inject arbitrary web scripts via the 'comment' parameter."
    )
    # Un LLM bien guiado por el prompt deja todo vacio: el texto habla en terminos genericos
    # ("arbitrary web scripts") sin citar un valor concreto.
    llm = _FakeLLM({
        "param_values": {},
        "payload": "",
        "evidence_quote": "",
        "confidence": 0.0,
    })
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00005", advisory_text, "/wp-comments-post.php", ["comment"])
    assert out is None


def test_llm_hallucinating_a_param_name_outside_the_given_list_is_rejected():
    """Guarda anti-alucinacion: si el LLM devuelve un valor para un parametro que NO estaba en
    la lista ya identificada, ese valor se descarta (esta funcion solo rellena VALORES de
    parametros ya conocidos, nunca inventa nombres de parametro nuevos)."""
    advisory_text = (
        "Setting the 'search' parameter to \"' OR 1=1--\" triggers the injection, and some "
        "unrelated internal parameter 'debug_token' is also mentioned elsewhere in the report."
    )
    llm = _FakeLLM({
        "param_values": {
            "search": "' OR 1=1--",
            "debug_token": "made-up-value-not-in-param-list",
        },
        "payload": "",
        "evidence_quote": "the 'search' parameter to \"' OR 1=1--\"",
        "confidence": 0.9,
    })
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00006", advisory_text, "/api/v1/reports", ["search"])
    assert out is not None
    assert out["param_values"] == {"search": "' OR 1=1--"}
    assert "debug_token" not in out["param_values"]


# ---------------------------------------------------------------------------
# Guardas de entrada: degradacion honesta cuando falta LLM/texto/parametros.
# ---------------------------------------------------------------------------

def test_no_llm_returns_none():
    assert _extract_payload_value_from_prose(
        None, "CVE-2026-00007", "some advisory text", "/x", ["p"]) is None


def test_llm_unavailable_returns_none_without_calling_chat():
    out = _extract_payload_value_from_prose(
        _UnavailableLLM(), "CVE-2026-00008", "some advisory text", "/x", ["p"])
    assert out is None


def test_empty_prose_text_returns_none():
    llm = _FakeLLM({"param_values": {"p": "value"}})
    out = _extract_payload_value_from_prose(llm, "CVE-2026-00009", "   ", "/x", ["p"])
    assert out is None


def test_no_parameter_names_returns_none():
    llm = _FakeLLM({"param_values": {"p": "value"}})
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00010", "some advisory text mentioning p=value", "/x", [])
    assert out is None


def test_malformed_llm_json_degrades_to_none():
    class _BrokenLLM:
        def available(self):
            return True

        def chat(self, messages, **kw):
            return "not valid json {{{"

    out = _extract_payload_value_from_prose(
        _BrokenLLM(), "CVE-2026-00011", "advisory text", "/x", ["p"])
    assert out is None


# ---------------------------------------------------------------------------
# Tests de integracion contra un LLM REAL (Ollama) -- no mockeado.
#
# Todos los tests de arriba mockean `llm.chat()`, es decir, prueban que el PARSEO/LIMPIEZA
# de una respuesta ya-bien-formada es correcto, pero nunca ejercitaron una llamada real al
# backend. Esto escondia un bug real: _extract_payload_value_from_prose llamaba a
# `llm.chat(..., temperature=0.0)`, pero LLMBackend.chat() (ver llm/base.py) solo acepta
# json_mode/tools como keyword-only -- NUNCA temperature. Contra todo backend real
# (Ollama/OpenAI-compat/Anthropic) eso lanzaba TypeError, atrapado por el except generico de
# la funcion, asi que en produccion esta funcion SIEMPRE devolvia None sin llegar a invocar
# al LLM. Solo se detecto corriendo esto de verdad contra Ollama (ver tambien el fix en
# cve_agent.py que quito el kwarg invalido).
#
# Ademas, contra el modelo real (qwen2.5-coder:7b) se confirmo el riesgo que un mock no puede
# exponer: para un advisory XSS generico sin ningun valor citable, el modelo "ayuda de mas" e
# inventa un payload tipico ("<script>alert('XSS')</script>") con confidence=1.0 de forma
# consistente (5/5 corridas), incluso despues de reforzar _PAYLOAD_VALUE_FROM_PROSE_SYS con un
# ejemplo negativo EXACTO que describe ese mismo caso palabra por palabra -- el prompt mas
# estricto no cambio el comportamiento del modelo ni una vez. La garantia real de "nunca
# inventar" la da el chequeo mecanico _value_grounded_in_text (el valor debe aparecer
# literalmente en el texto de entrada, modulo espacios), no el prompt -- estos tests cubren
# exactamente eso de punta a punta contra el backend real.
#
# Se saltan automaticamente si no hay un Ollama real corriendo en localhost:11434 con el
# modelo configurado (mismo patron de "si no esta disponible, no fallar el suite" que usan
# los tests de radare2/docker del proyecto, p.ej. tests/test_tools_and_config.py alrededor de
# `if not shutil.which("docker"): return` / `pytest.skip("radare2 no disponible")`).
import pytest as _pytest  # noqa: E402  (import tardio deliberado, solo para estos tests live)


def _make_live_ollama_backend():
    from binoracle.config import Config
    from binoracle.llm import make_backend
    cfg = Config(backend="ollama", model="qwen2.5-coder:7b")
    backend = make_backend(cfg)
    return backend


def _require_live_ollama():
    backend = _make_live_ollama_backend()
    if not backend.available():
        _pytest.skip("Ollama real no disponible en localhost:11434 (o modelo no instalado) -- "
                      "test de integracion saltado, ver tests mockeados arriba para el parseo")
    return backend


def test_live_ollama_extracts_sqli_value_from_prose_advisory():
    """Mismo texto de advisory que test_extracts_sqli_value_from_prose_advisory, pero contra
    Ollama real -- confirma que el modelo real transcribe (no inventa, no parafrasea) el valor
    citado literalmente."""
    llm = _require_live_ollama()
    advisory_text = (
        "An attacker can achieve SQL injection in the reporting module by sending a GET "
        "request to /api/v1/reports with the 'search' parameter set to \"' OR 1=1--\". "
        "The application does not sanitize this parameter before building the SQL query."
    )
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00001", advisory_text, "/api/v1/reports", ["search"])
    assert out is not None, "el modelo real no extrajo nada para un advisory con valor citable"
    assert out["param_values"] == {"search": "' OR 1=1--"}
    assert out["confidence"] >= 0.5


def test_live_ollama_ambiguous_advisory_never_invents_a_payload():
    """Caso de CONTROL critico contra el modelo real: un advisory XSS que solo nombra la
    CLASE de vulnerabilidad ('arbitrary web scripts') sin citar ningun valor concreto. Un mock
    no puede exponer esto -- un LLM real puede "ayudar de mas" e inventar un payload XSS
    tipico. Corre varias veces porque un modelo local no siempre da la misma salida."""
    llm = _require_live_ollama()
    advisory_text = (
        "The plugin is vulnerable to Cross-Site Scripting due to insufficient input "
        "sanitization and output escaping on user-supplied data, allowing attackers to "
        "inject arbitrary web scripts via the 'comment' parameter."
    )
    for _ in range(3):
        out = _extract_payload_value_from_prose(
            llm, "CVE-2026-00005", advisory_text, "/wp-comments-post.php", ["comment"])
        assert out is None, (
            f"el modelo real (o el guard mecanico) dejo pasar un payload inventado: {out!r}")


def test_live_ollama_rejects_hallucinated_param_name_outside_the_given_list():
    """Guarda anti-alucinacion contra el modelo real: un texto ambiguo sobre QUE parametro
    lleva el valor citado puede tentar al modelo a inventar un nombre de parametro fuera de la
    lista dada ('debug_token'); el codigo debe rechazarlo sea lo que sea que el modelo real
    sugiera."""
    llm = _require_live_ollama()
    advisory_text = (
        "Setting the 'search' parameter to \"' OR 1=1--\" triggers the injection, and some "
        "unrelated internal parameter 'debug_token' is also mentioned elsewhere in the report."
    )
    out = _extract_payload_value_from_prose(
        llm, "CVE-2026-00006", advisory_text, "/api/v1/reports", ["search"])
    if out is not None:
        assert "debug_token" not in (out.get("param_values") or {}), (
            "el guard anti-alucinacion de nombres de parametro fuera de lista fallo contra "
            "el modelo real")
