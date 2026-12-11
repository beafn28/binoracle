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
from binoracle.workflows.auto_chain import ChainResult, _auto_binary_stage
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
