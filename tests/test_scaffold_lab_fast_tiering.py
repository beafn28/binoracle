"""Tests para el tiering opcional a fast_llm del Paso 1 (_CODE_TRACE_SYS) de
_scaffold_llm_lab (binoracle/workflows/cve_agent.py).

Contexto (ver binoracle_batch_reports/CAMPAIGN_2026-12-05.md, entrada 2026-12-11): la
auditoria de tiering de esta sesion habia dejado el paso de code-trace de _scaffold_llm_lab
como "ambiguo, necesita A/B en vivo antes de convertir". Tras revisar el call site completo
se determino que, a diferencia de los 3 call sites de _hueco_code_analysis (donde el
endpoint/parametro extraido se usa para atacar el target REAL o se escribe como un hecho
sobre el CVE), aqui el resultado del Paso 1 es solo un HINT para el prompt del Paso 2 --
cuyo propio LLM genera un server+Dockerfile NUEVO Y AUTOCONSISTENTE que declara su propio
endpoint/sqli_param (ver _LAB_SCAFFOLD_SYS) -- asi que no hay guardarraíl de grounding que
aplicar (no hay "verdad de terreno" real contra la que comparar: el lab que se verifica es
sintetico). En su lugar se resolvio la pregunta de tiering pendiente con un A/B en vivo
contra Ollama real (documentado en CAMPAIGN), con resultado: CONVERTIR, con `fast_llm`
opcional y fallback a `llm` (cero cambio de comportamiento sin BINORACLE_FAST_MODEL).

Estos tests son deterministas/sin red (mockean .chat() de ambos backends con firmas
DISTINTAS para poder distinguir cual backend recibio cada llamada) y comprueban:
  1. Sin fast_llm: el Paso 1 Y el Paso 2 usan `llm` (comportamiento identico a antes del
     parametro nuevo -- cero regresion).
  2. Con fast_llm disponible y REALMENTE distinto: el Paso 1 usa `fast_llm`, pero el Paso 2
     (generacion real del server+Dockerfile) sigue usando SIEMPRE `llm`, nunca fast_llm.
  3. Con fast_llm pasado pero no disponible (available() == False): se cae en `llm` para
     el Paso 1 tambien -- mismo criterio de "realmente disponible" que el resto del motor.
"""
import json as _json
import os as _os
import tempfile as _tempfile

from binoracle.workflows.cve_agent import _scaffold_llm_lab


_SQLI_SNIPPET = (
    "app.get('/api/products', (req, res) => {\n"
    "  const category = req.query.category;\n"
    "  const sql = \"SELECT * FROM products WHERE category = '\" + category + \"'\";\n"
    "  const rows = db.prepare(sql).all();\n"
    "  res.json({ docs: rows, totalDocs: rows.length });\n"
    "});\n"
)


class _TaggedLLM:
    """Stub determinista que etiqueta sus propias respuestas con `tag`, para poder probar
    cual de los dos backends (`llm` vs `fast_llm`) realmente recibio cada llamada -- sin esto
    un mock generico no distinguiria "se llamo al backend correcto" de "se llamo a cualquiera".

    `model` (fix 2026-12-11, code-review item 2): _is_independent_fast_backend compara
    `backend.config.model` entre `llm` y `fast_llm` -- este stub necesita exponer ese mismo
    atributo (`.config.model`) para poder simular tanto el caso de un modelo rapido
    REALMENTE distinto como el caso (el bug real encontrado) de BINORACLE_FAST_MODEL sin
    configurar, donde make_fast_backend() devuelve una instancia nueva que de todos modos
    apunta al MISMO modelo que el principal."""

    def __init__(self, tag: str, trace_response: dict, scaffold_response: dict,
                 available: bool = True, model: str = "qwen2.5-coder:7b"):
        self._tag = tag
        self._trace_response = trace_response
        self._scaffold_response = scaffold_response
        self._available = available
        self.calls: list = []
        import types as _types
        self.config = _types.SimpleNamespace(model=model)

    def available(self):
        return self._available

    def chat(self, messages, json_mode=True, **kw):
        # Paso 1 (_CODE_TRACE_SYS) pide {"endpoint":..., "sqli_param":...}; Paso 2
        # (_LAB_SCAFFOLD_SYS) pide {"server_code":..., "dockerfile":...} -- se distingue por
        # el system prompt (primer mensaje) para decidir que mock-respuesta devolver.
        sys_prompt = messages[0].content if messages else ""
        self.calls.append(self._tag)
        if "server MINIMO" in sys_prompt or "server_code" in sys_prompt:
            return _json.dumps(self._scaffold_response)
        return _json.dumps(self._trace_response)


def _build_node_sqli_fixture(tmpdir: str) -> str:
    vuln_path = _os.path.join(tmpdir, "handler.js")
    with open(vuln_path, "w") as fh:
        fh.write(_SQLI_SNIPPET)
    return vuln_path


_SCAFFOLD_OK_RESPONSE = {
    "server_code": "const express=require('express'); "
                    "const app=express(); app.listen(3000,'0.0.0.0');",
    "dockerfile": "FROM node:18\nEXPOSE 3000\nCMD [\"node\", \"server.js\"]\n",
    "endpoint": "/api/products",
    "sqli_param": "category",
    "confirm_string": "binoracle-sqli-secret-CVE-2026-TEST",
    "server_port": 3000,
    "parameters": {"category": "public"},
    "reasoning": "scaffold generado",
}


def test_no_fast_llm_uses_main_for_both_steps():
    """Sin fast_llm (comportamiento por defecto, cero cambio respecto a antes de este
    parametro): el Paso 1 Y el Paso 2 deben llegar al mismo backend `llm`."""
    with _tempfile.TemporaryDirectory() as tmp:
        vuln_path = _build_node_sqli_fixture(tmp)
        notes = {"vuln_file": vuln_path, "endpoint": "/api/products",
                 "sqli_param": "category"}
        main = _TaggedLLM("main", {"endpoint": "/api/products", "sqli_param": "category"},
                           _SCAFFOLD_OK_RESPONSE)
        result = _scaffold_llm_lab(main, tmp, notes, "CVE-2026-TEST",
                                    lambda m: None, False)
        assert result is not None
        assert main.calls == ["main", "main"], (
            f"se esperaban 2 llamadas al backend principal (Paso 1 + Paso 2), hubo: {main.calls}")


def test_fast_llm_used_only_for_trace_step_not_for_scaffold_generation():
    """Con fast_llm disponible y distinto: el Paso 1 (code-trace) debe usar `fast_llm`, pero
    el Paso 2 (generacion real del server+Dockerfile que termina siendo lo que se verifica)
    debe seguir usando SIEMPRE `llm` -- el tiering es deliberadamente de UN solo paso, no de
    la funcion entera."""
    with _tempfile.TemporaryDirectory() as tmp:
        vuln_path = _build_node_sqli_fixture(tmp)
        notes = {"vuln_file": vuln_path, "endpoint": "/api/products",
                 "sqli_param": "category"}
        main = _TaggedLLM("main", {"endpoint": "WRONG_SHOULD_NOT_BE_USED",
                                    "sqli_param": "WRONG_SHOULD_NOT_BE_USED"},
                           _SCAFFOLD_OK_RESPONSE, model="qwen2.5-coder:7b")
        fast = _TaggedLLM("fast", {"endpoint": "/api/products", "sqli_param": "category"},
                           {}, model="qwen2.5:3b")  # modelo REALMENTE distinto del principal
                                                      # -- el fast nunca deberia recibir el
                                                      # prompt del Paso 2
        result = _scaffold_llm_lab(main, tmp, notes, "CVE-2026-TEST",
                                    lambda m: None, False, fast_llm=fast)
        assert result is not None
        assert fast.calls == ["fast"], f"Paso 1 deberia haber ido a fast_llm: {fast.calls}"
        assert main.calls == ["main"], f"Paso 2 deberia haber ido a llm (principal): {main.calls}"
        # El endpoint/sqli_param final vienen del Paso 2 (siempre `llm`/_SCAFFOLD_OK_RESPONSE),
        # asi que el valor erroneo que pusimos adrede en el mock de `main` para el Paso 1 nunca
        # debio usarse -- confirma que main.chat() NO se llamo para el trace.
        assert result["endpoint"] == "/api/products"
        assert result["sqli_param"] == "category"


def test_fast_llm_unavailable_falls_back_to_main_for_trace_step():
    """Si fast_llm se pasa pero reporta available()==False (mismo criterio que el resto del
    motor, ver _is_independent_fast_backend/_backend en _extract_payload_value_from_prose),
    el Paso 1 debe caer en `llm` -- nunca intentar llamar a un backend no disponible."""
    with _tempfile.TemporaryDirectory() as tmp:
        vuln_path = _build_node_sqli_fixture(tmp)
        notes = {"vuln_file": vuln_path, "endpoint": "/api/products",
                 "sqli_param": "category"}
        main = _TaggedLLM("main", {"endpoint": "/api/products", "sqli_param": "category"},
                           _SCAFFOLD_OK_RESPONSE)
        fast_unavailable = _TaggedLLM("fast", {}, {}, available=False, model="qwen2.5:3b")
        result = _scaffold_llm_lab(main, tmp, notes, "CVE-2026-TEST",
                                    lambda m: None, False, fast_llm=fast_unavailable)
        assert result is not None
        assert fast_unavailable.calls == [], "no deberia llamarse a un fast_llm no disponible"
        assert main.calls == ["main", "main"]


def test_fast_llm_same_model_as_main_falls_back_to_main_for_trace_step():
    """Caso adversarial (code-review item 2, bug real confirmado): cuando BINORACLE_FAST_MODEL
    NO esta configurado, make_fast_backend() (binoracle/llm/__init__.py) devuelve de todos
    modos una instancia NUEVA que simplemente reutiliza el modelo principal -- `available()`
    en ese caso SIEMPRE da True (el modelo esta disponible, es el mismo que el principal), asi
    que el chequeo viejo (`fast_llm is not None and fast_llm.available()`) enrutaba el Paso 1 a
    esta instancia redundante en vez de a `llm`, violando la promesa de "cero cambio de
    comportamiento" del docstring de _scaffold_llm_lab para quien no configuro un modelo
    rapido. _is_independent_fast_backend (ya usada en todo el resto del archivo) compara el
    modelo configurado de cada backend y rechaza este caso -- el Paso 1 debe caer en `llm`."""
    with _tempfile.TemporaryDirectory() as tmp:
        vuln_path = _build_node_sqli_fixture(tmp)
        notes = {"vuln_file": vuln_path, "endpoint": "/api/products",
                 "sqli_param": "category"}
        main = _TaggedLLM("main", {"endpoint": "/api/products", "sqli_param": "category"},
                           _SCAFFOLD_OK_RESPONSE, model="qwen2.5-coder:7b")
        # Mismo modelo que `main` -- simula make_fast_backend() sin BINORACLE_FAST_MODEL.
        fast_same_model = _TaggedLLM("fast", {"endpoint": "WRONG_SHOULD_NOT_BE_USED",
                                               "sqli_param": "WRONG_SHOULD_NOT_BE_USED"},
                                      {}, model="qwen2.5-coder:7b")
        result = _scaffold_llm_lab(main, tmp, notes, "CVE-2026-TEST",
                                    lambda m: None, False, fast_llm=fast_same_model)
        assert result is not None
        assert fast_same_model.calls == [], (
            f"un fast_llm que apunta al MISMO modelo que main nunca deberia recibir "
            f"llamadas: {fast_same_model.calls}")
        assert main.calls == ["main", "main"], (
            f"ambos pasos deberian haber ido a `llm` (principal): {main.calls}")
