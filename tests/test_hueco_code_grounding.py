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

import binoracle.workflows.websource as _websource
from binoracle.workflows.cve_agent import (
    Investigation,
    _endpoint_grounded_in_source,
    _hueco_code_analysis,
    _value_grounded_in_text,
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


# ---------------------------------------------------------------------------
# 3) code-review 2026-12-11, item 1: regex de exclusion de placeholders en
#    _endpoint_grounded_in_source no reconocia placeholders colon-style (':userId') sin
#    caracter de cierre -- solo '<...>'/'{...}' (con cierre). Confirmado en vivo en ambas
#    direcciones; aqui se prueban las dos pedidas explicitamente por el code-review:
#    (a) un endpoint ALUCINADO que solo reutiliza el TOKEN placeholder ':userId' de una
#        ruta real no relacionada debe seguir rechazandose (no colar por azar), y
#    (b) un endpoint colon-style CORRECTAMENTE derivado, fundamentado en un segmento real
#        del codigo, debe seguir aceptandose (cero regresion).
# ---------------------------------------------------------------------------

def test_endpoint_rejects_hallucinated_colon_placeholder_endpoint():
    """Caso adversarial (code-review item 1): el LLM alucina un endpoint que no tiene
    relacion alguna con el codigo real, pero el TOKEN placeholder ':userId' que usa
    aparece literalmente en una ruta real NO relacionada en otra parte del codigo. Con la
    regex vieja (solo reconocia '<...>'/'{...}' como placeholder, nunca ':word' sin cierre),
    ':userId' colaba como si fuera un segmento 'real' que SI aparece en el codigo -- aceptando
    el endpoint alucinado completo como 'grounded' solo por ese token reciclado. Con el fix,
    ':userId' se reconoce como placeholder colon-style y se EXCLUYE de los segmentos que
    deben matchear literalmente; sin ningun segmento real restante que respalde el resto del
    endpoint alucinado ('admin', 'users', 'delete-account', ninguno presente en el codigo),
    se rechaza."""
    source = "router.get('/profile/:userId', getProfile);\n"
    hallucinated_endpoint = "/admin/users/:userId/delete-account"
    assert not _endpoint_grounded_in_source(hallucinated_endpoint, source), (
        "el endpoint alucinado se acepto solo porque reutiliza el placeholder colon-style "
        "':userId' de una ruta real no relacionada -- la regex vieja no lo reconocia como "
        "placeholder y lo trataba como contenido literal real")


def test_endpoint_accepts_correctly_derived_colon_placeholder_endpoint():
    """Caso correcto (pass-through, code-review item 1, cero regresion): un endpoint
    colon-style genuinamente derivado del codigo real, donde los segmentos literales
    ('api', 'reports') SI aparecen tal cual en el codigo -- debe seguir aceptandose aunque
    el nombre especifico del placeholder (':id' vs ':reportId' en el codigo real) no calce
    exacto, porque ':id'/':reportId' se reconocen y excluyen como placeholders en ambos
    lados, dejando que el resto de la ruta (literal, no-placeholder) sea lo que se
    verifica."""
    source = "router.get('/api/reports/:reportId', getReport);\n"
    endpoint = "/api/reports/:id"
    assert _endpoint_grounded_in_source(endpoint, source), (
        "un endpoint colon-style correctamente derivado, fundamentado en segmentos "
        "literales reales del codigo, se rechazo incorrectamente")


def test_endpoint_accepts_bracket_style_source_for_colon_style_endpoint():
    """Simetria entre estilos de placeholder (code-review item 1): si el codigo real usa
    placeholders bracket-style ('<id>'/'{id}', ya reconocidos antes del fix) y el LLM deriva
    el endpoint en colon-style (':id', convencion Express/Sinatra/Rails), el segmento literal
    comun ('users', 'export') sigue siendo lo que fundamenta la aceptacion -- cero regresion
    para el caso ya soportado de mezcla de estilos."""
    source = "@app.route('/users/<id>/export')\ndef export_handler(id):\n    pass\n"
    endpoint = "/users/:id/export"
    assert _endpoint_grounded_in_source(endpoint, source)


# ---------------------------------------------------------------------------
# 4) code-review 2026-12-11, item 4: _value_grounded_in_text._norm() solo colapsaba
#    espacios, nunca normalizaba case -- un valor semantica/literalmente correcto que solo
#    difiere en mayus/minus del texto fuente se rechazaba como alucinacion.
# ---------------------------------------------------------------------------

def test_value_grounded_accepts_case_insensitive_match():
    """Caso correcto (fix): el LLM transcribe 'Administrator' (capitalizado) donde el texto
    fuente dice 'administrator' (minusculas) -- antes del fix se rechazaba como alucinacion
    pese a ser el MISMO valor, solo con case distinto."""
    text = "current_user_can('administrator') // required role check\n"
    assert _value_grounded_in_text("Administrator", text)


def test_value_grounded_still_rejects_unrelated_value_after_case_fix():
    """Caso adversarial (sin regresion): lowercasing la comparacion SOLO debe volverla mas
    permisiva para valores genuinamente relacionados -- un valor sin relacion alguna con el
    texto (ni siquiera por case) debe seguir rechazandose."""
    text = "current_user_can('administrator') // required role check\n"
    assert not _value_grounded_in_text("superadmin_backdoor_token", text)


def test_value_grounded_returns_original_case_unaffected_by_internal_lowering():
    """El chequeo interno es case-insensitive, pero esta funcion solo devuelve bool -- el
    VALOR que de verdad usan los callers (p.ej. inv.llm_notes['sqli_param'] = _sp.strip())
    es siempre el string original que ellos mismos conservan, nunca algo devuelto por
    _norm(). Este test documenta ese contrato: confirmamos que un valor con case mixto
    sigue siendo aceptado (grounding True) sin que la funcion intente 'corregir' o
    devolver un valor distinto -- no hay canal de retorno de valor en absoluto."""
    text = "SELECT * FROM wp_users WHERE user_login = 'AdminUser'\n"
    value = "AdminUser"
    assert _value_grounded_in_text(value, text) is True
    # La funcion no tiene valor de retorno mas alla de bool -- nada que verificar sobre
    # "preservacion de case" salvo que el booleano sea correcto para ambos cases.
    assert _value_grounded_in_text(value.lower(), text) is True
    assert _value_grounded_in_text(value.upper(), text) is True


# ---------------------------------------------------------------------------
# 5) code-review 2026-12-11, item 3: el guardarraíl de endpoint en _llm_generic solo
#    comparaba contra `_snip` (el snippet de codigo), nunca contra `sink_label`/`extra_ctx`
#    -- AMBOS se le dan al LLM en el MISMO prompt (ver _llm_generic) y legitimamente pueden
#    contener texto de ruta detectado por un escaner (p.ej. 'route=...' en el branch de
#    auth-bypass generico no-PHP). Probado de punta a punta via _hueco_code_analysis con la
#    rama auth-bypass generica (tech=nodejs), que es el call site real que arma sink_label
#    con 'route=<ruta real>'.
# ---------------------------------------------------------------------------

def _build_node_auth_bypass_fixture(tmpdir: str) -> None:
    """Construye un fixture Node.js/Express donde la ruta real (detectada por el escaner
    find_auth_bypass_generic) queda deliberadamente FUERA de la ventana de 3000 caracteres
    que _llm_generic realmente pasa al LLM (`_snip`) -- un preambulo largo ANTES de la
    definicion de la ruta empuja esta ultima mas alla del corte de `_snip`, simulando el
    caso real descrito en el fix (registro de rutas lejos de donde aparece el sink, o
    simplemente un archivo largo). _read_snippet retrocede hasta la funcion enclosing mas
    cercana (hasta 80 lineas atras) para dar contexto, asi que un ancla de funcion AL INICIO
    del archivo fuerza que TODO el preambulo se incluya en el snippet antes del corte."""
    with open(_os.path.join(tmpdir, "package.json"), "w") as fh:
        fh.write('{"name": "fixture"}\n')
    lines = [
        "const express = require('express');",
        "const app = express();",
        "function longPreambleWrapperForSnippetTruncationTest() {",
    ]
    for _n in range(70):
        lines.append(
            f"  const paddingLine{_n} = 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx';")
    lines.append("}")
    lines.append("app.delete('/admin/users/:userId', (req, res) => {")
    lines.append("  db.collection('users').delete(req.params.userId);")
    lines.append("  res.sendStatus(204);")
    lines.append("});")
    with open(_os.path.join(tmpdir, "handler.js"), "w") as fh:
        fh.write("\n".join(lines) + "\n")


def test_llm_generic_accepts_endpoint_grounded_in_sink_label_not_in_snippet(monkeypatch):
    """Caso correcto (fix item 3): el escaner estatico de auth generico (no-PHP) detecto la
    ruta real '/admin/users/:userId' (texto que termina en `sink_label`, ver
    find_auth_bypass_generic -> f"route={_hit.get('route')}, issues=..." en cve_agent.py), y
    el LLM simplemente la repite en 'endpoint' -- un pass-through LEGITIMO de dato YA
    confiable del escaner, NO una alucinacion -- pero esa ruta NO aparece textualmente
    dentro de `_snip` (el snippet de codigo recortado a 3000 caracteres que _llm_generic
    realmente pasa al LLM: ver _build_node_auth_bypass_fixture, que empuja la ruta real mas
    alla del corte via un preambulo largo). Antes del fix esto se descartaba erroneamente
    porque el guardarraíl solo comparaba contra `_snip`, nunca contra `sink_label`.

    Nota: find_missing_auth_handlers (el escaner PHP-especifico de la rama ANTERIOR en el
    mismo if/elif de _hueco_code_analysis) devuelve [] para este fixture 100% Node.js, lo
    que dispara un `return` temprano que saltaria por completo la rama generica no-PHP bajo
    prueba -- se mockea para devolver un hit FALSO cuyo 'action' no existe en ningun .php
    (no hay ninguno en el fixture), asi find_ajax_handler_function (sin mockear) no
    encuentra nada, ese for-loop simplemente no hace nada (sin el `return` temprano), y la
    ejecucion SI llega a la rama generica no-PHP que realmente se esta probando."""
    monkeypatch.setattr(_websource, "find_missing_auth_handlers", lambda lpath: [
        {"action": "fake_action_not_in_any_php_file", "nopriv": True,
         "has_nonce_check": False, "has_capability_check": False,
         "has_unsanitized_sensitive": True, "issues": ["fake"], "n_issues": 1},
    ])
    with _tempfile.TemporaryDirectory() as tmp:
        _build_node_auth_bypass_fixture(tmp)
        inv = Investigation(cve_id="CVE-2026-90010")
        inv.is_gap = True
        inv.vuln_class = "auth-bypass"
        inv.description = ""
        fr = _FetchResultStub(tmp)
        llm = _FakeLLM({
            "endpoint": "/admin/users/:userId",
            "idor_id_param": "userId",
            "http_method": "DELETE",
            "reasoning": "pass-through del route ya detectado por el escaner estatico",
        })
        _hueco_code_analysis(inv, fr, llm, _noop_step, False)
        assert inv.llm_notes.get("endpoint") == "/admin/users/:userId", (
            "un endpoint pass-through legitimo desde sink_label (no una alucinacion) se "
            f"descarto: {inv.llm_notes.get('endpoint')!r}")
        assert inv.llm_notes.get("idor_id_param") == "userId"


# ---------------------------------------------------------------------------
# 6) code-review 2026-12-11, item 5: _llm_generic solo validaba 'endpoint', pese a que las
#    ~17 ramas genericas tambien confian ciegamente en otros campos de nombre-de-parametro
#    extractivos de la MISMA respuesta LLM sin restricciones (sqli_param, inject_param,
#    idor_id_param, etc. -- ver _HUECO_PARAM_NAME_KEYS). Se generalizo el MISMO guardarraíl
#    mecanico a esos campos. Probado via la rama RCE no-PHP (cmd_param) y SSRF no-PHP
#    (url_param), que llaman a _llm_generic.
# ---------------------------------------------------------------------------

def test_llm_generic_discards_hallucinated_cmd_param_but_keeps_grounded_endpoint():
    """Caso adversarial (item 5): el LLM devuelve un endpoint correcto (grounded) pero un
    cmd_param completamente inventado que no aparece en el codigo -- debe descartarse SOLO
    esa clave dentro de _llm_generic (degradacion honesta, no todo-o-nada), dejando el
    endpoint intacto. Nota: el escaner estatico find_rce_sinks() YA habia puesto
    cmd_param='cmd' (el valor CORRECTO) en inv.llm_notes ANTES de esta llamada LLM -- el
    guardarraíl evita que el valor alucinado del LLM lo SOBRESCRIBA (si `hint` ya no trae
    'cmd_param' porque se descarto dentro de _llm_generic, el `if hint.get('cmd_param')`
    del call site nunca se ejecuta y el valor correcto del escaner queda intacto)."""
    with _tempfile.TemporaryDirectory() as tmp:
        _build_node_rce_fixture(tmp)
        inv = Investigation(cve_id="CVE-2026-90011")
        inv.is_gap = True
        inv.vuln_class = "rce"
        inv.description = ""
        fr = _FetchResultStub(tmp)
        llm = _FakeLLM({
            "endpoint": "/api/diagnostics/run",
            "cmd_param": "totally_invented_param_name_xyz",
            "payload": "; id",
            "http_method": "POST",
            "reasoning": "endpoint correcto, cmd_param alucinado",
        })
        _hueco_code_analysis(inv, fr, llm, _noop_step, False)
        assert inv.llm_notes.get("endpoint") == "/api/diagnostics/run"
        assert inv.llm_notes.get("cmd_param") != "totally_invented_param_name_xyz", (
            f"un cmd_param alucinado se aplico sin chequeo de grounding: "
            f"{inv.llm_notes.get('cmd_param')!r}")


def test_llm_generic_accepts_grounded_url_param_for_ssrf():
    """Caso correcto (pass-through, item 5, cero regresion): url_param SI aparece en el
    codigo real -- debe aplicarse sin cambios (la rama SSRF lo guarda bajo la clave
    'ssrf_param' en inv.llm_notes, ver cve_agent.py: inv.llm_notes['ssrf_param'] =
    hint['url_param'] -- el chequeo de grounding dentro de _llm_generic opera sobre la
    clave ORIGINAL 'url_param' tal como la devuelve el LLM, antes de ese renombrado)."""
    source = (
        "const fetch = require('node-fetch');\n"
        "app.post('/api/webhook/test', (req, res) => {\n"
        "  const target = req.body.callback_url;\n"
        "  fetch(target);\n"
        "});\n"
    )
    with _tempfile.TemporaryDirectory() as tmp:
        with open(_os.path.join(tmp, "package.json"), "w") as fh:
            fh.write('{"name": "fixture"}\n')
        with open(_os.path.join(tmp, "handler.js"), "w") as fh:
            fh.write(source)
        inv = Investigation(cve_id="CVE-2026-90012")
        inv.is_gap = True
        inv.vuln_class = "ssrf"
        inv.description = ""
        fr = _FetchResultStub(tmp)
        llm = _FakeLLM({
            "endpoint": "/api/webhook/test",
            "url_param": "callback_url",
            "payload": "http://169.254.169.254/latest/meta-data/",
            "reasoning": "extraido correctamente del codigo real",
        })
        _hueco_code_analysis(inv, fr, llm, _noop_step, False)
        assert inv.llm_notes.get("endpoint") == "/api/webhook/test"
        assert inv.llm_notes.get("ssrf_param") == "callback_url", (
            f"un url_param genuinamente fundamentado se descarto: "
            f"{inv.llm_notes.get('ssrf_param')!r}")


# ---------------------------------------------------------------------------
# 7) code-review 2026-12-11, item 6: el chequeo de idor_id_param en la rama missing-auth
#    PHP descartaba un valor no fundamentado EN SILENCIO, a diferencia de TODOS los demas
#    guardarraíles hermanos en la misma funcion (_action/_route arriba en el branch SQLi,
#    _a2_raw justo arriba del propio idor_id_param) que siempre loguean un mensaje
#    "descartado" via step().
# ---------------------------------------------------------------------------

_PHP_MISSING_AUTH_SOURCE = (
    "<?php\n"
    "add_action('wp_ajax_nopriv_delete_account', 'handle_delete_account');\n"
    "function handle_delete_account() {\n"
    "    $user_id = $_POST['user_id'];\n"
    "    delete_user($user_id);\n"
    "}\n"
)


def _build_php_missing_auth_fixture(tmpdir: str) -> str:
    path = _os.path.join(tmpdir, "plugin.php")
    with open(path, "w") as fh:
        fh.write(_PHP_MISSING_AUTH_SOURCE)
    return path


def test_idor_id_param_hallucination_is_discarded_with_log_message():
    """Caso adversarial (item 6): el escaner estatico encuentra el handler PHP real sin
    nonce/capability check (`handle_delete_account`), y el LLM propone un idor_id_param que
    NO aparece en el codigo del handler leido -- debe descartarse (comportamiento ya
    correcto antes de este fix) Y DEBE QUEDAR UN MENSAJE LOGUEADO via step() confirmando el
    descarte (el bug: antes de este fix, el descarte ocurria en completo silencio, sin
    ningun log, a diferencia de todos los guardarraíles hermanos en la misma funcion)."""
    with _tempfile.TemporaryDirectory() as tmp:
        _build_php_missing_auth_fixture(tmp)
        inv = Investigation(cve_id="CVE-2026-90013")
        inv.is_gap = True
        inv.vuln_class = "idor"
        inv.description = ""
        fr = _FetchResultStub(tmp)
        llm = _FakeLLM({
            "ajax_action": "delete_account",
            "http_method": "POST",
            "idor_id_param": "totally_unrelated_hallucinated_param",
            "attack_goal": "delete another user's account",
            "reasoning": "idor_id_param alucinado, no aparece en el codigo del handler",
        })
        _messages: list = []
        _hueco_code_analysis(inv, fr, llm, _messages.append, False)
        assert "idor_id_param" not in inv.llm_notes, (
            f"un idor_id_param alucinado se aplico: {inv.llm_notes.get('idor_id_param')!r}")
        assert any("idor_id_param" in m and "discarded" in m for m in _messages), (
            f"el descarte de idor_id_param no quedo logueado via step(): {_messages}")


def test_idor_id_param_grounded_value_is_applied():
    """Caso correcto (pass-through, item 6, cero regresion): el LLM propone un
    idor_id_param que SI aparece literalmente en el codigo del handler ('user_id') -- debe
    aplicarse sin cambios y sin ningun mensaje de descarte."""
    with _tempfile.TemporaryDirectory() as tmp:
        _build_php_missing_auth_fixture(tmp)
        inv = Investigation(cve_id="CVE-2026-90014")
        inv.is_gap = True
        inv.vuln_class = "idor"
        inv.description = ""
        fr = _FetchResultStub(tmp)
        llm = _FakeLLM({
            "ajax_action": "delete_account",
            "http_method": "POST",
            "idor_id_param": "user_id",
            "attack_goal": "delete another user's account",
            "reasoning": "idor_id_param extraido correctamente del codigo real",
        })
        _messages: list = []
        _hueco_code_analysis(inv, fr, llm, _messages.append, False)
        assert inv.llm_notes.get("idor_id_param") == "user_id", (
            f"un idor_id_param genuinamente fundamentado no se aplico: "
            f"{inv.llm_notes.get('idor_id_param')!r}")
        assert not any("idor_id_param" in m and "discarded" in m for m in _messages)
