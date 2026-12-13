"""Regresion estructural para una variante mas profunda del patron de bug corregido 15+ veces
en commits anteriores (ver tests/test_scaffold_class_coverage.py para la version de scaffold).

test_scaffold_class_coverage.py ya garantiza que TODA clase de cveplan.WEB_CLASSES resuelve un
sys_key de scaffold (via _SCAFFOLD_SYS_FOR_CLASS o el fallback semantico de
_resolve_scaffold_sys_key) o esta explicitamente exenta. Pero resolver un sys_key de scaffold
NO basta: el scaffold generado por Qwen solo se USA si, ademas, la clase aparece en el elif de
despacho real de verificacion dinamica dentro de cve_agent._run_web_investigation (la funcion
gigante que, para cada clase, decide que verify_generic_*/verify_wordpress_*/... invocar). Un
alias que pasa el gate WEB_CLASSES y resuelve scaffold pero no aparece en NINGUNA tupla/constante
de despacho de _run_web_investigation cae igual al veredicto del LLM sin verificar -- es el mismo
bug, una capa mas abajo. Se encontraron y corrigieron asi 6 aliases en una sola pasada
(horizontal-privilege-escalation, improper-access-control, insufficient-authorization,
unauthorized-modification, unauthorized-file-access, arbitrary-file-deletion,
arbitrary-file-move, file-delete, file-write, proto-pollution, proto-pollute, info-leak,
information-leak, password-reset).

Este test parsea el CODIGO FUENTE de _run_web_investigation (no reimplementa su logica) para
extraer, de cada `inv.vuln_class in (...)` / `vuln_class in (...)` y de cada tupla constante
referenciada ahi (p.ej. _SSRF_ALL_CLASSES, _XXE_CLASSES), el conjunto de aliases que SI tienen
algun dispatch real. Luego compara ese conjunto contra cveplan.WEB_CLASSES menos
cve_agent.SCAFFOLD_NOT_NEEDED_CLASSES. Cualquier alias nuevo sin cobertura rompe este test en vez
de quedar en silencio hasta que un scan real lo descubra.
"""
import ast
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from binoracle.workflows import cveplan
from binoracle.workflows import cve_agent

_CVE_AGENT_PATH = Path(cve_agent.__file__)


def _extract_run_web_investigation_source() -> str:
    """Localiza el cuerpo de _run_web_investigation por AST (robusto a lineas que se
    desplacen con futuros commits, a diferencia de un rango de lineas hardcodeado)."""
    source = _CVE_AGENT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source)
    lines = source.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "_run_web_investigation":
            start = node.lineno - 1
            end = node.end_lineno
            return "\n".join(lines[start:end])
    raise AssertionError("_run_web_investigation no encontrada via AST en cve_agent.py")


def _literals_in_matching_parens(body: str, pattern: str) -> set:
    out = set()
    for m in re.finditer(pattern, body):
        i = m.end() - 1
        depth = 0
        j = i
        while j < len(body):
            if body[j] == "(":
                depth += 1
            elif body[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        chunk = body[i:j + 1]
        out |= {s.lower() for s in re.findall(r'"([a-zA-Z0-9_\- ]+)"', chunk)}
        out |= {s.lower() for s in re.findall(r"'([a-zA-Z0-9_\- ]+)'", chunk)}
    return out


def _dispatched_classes() -> set:
    body = _extract_run_web_investigation_source()
    classes = _literals_in_matching_parens(body, r"vuln_class\s+in\s+\(")
    # Tuplas/constantes de modulo referenciadas como `vuln_class in _NOMBRE` (p.ej.
    # _SSRF_ALL_CLASSES, _XXE_CLASSES, _COMMAND_INJECTION_CLASSES...): resolverlas via el
    # propio modulo en vez de volver a listarlas a mano aqui.
    for name in set(re.findall(r"vuln_class\s+in\s+(_[A-Za-z_]+)", body)):
        value = getattr(cve_agent, name, None)
        if value is None:
            continue
        for item in value:
            if isinstance(item, str):
                classes.add(item.lower())
    return classes


def test_every_web_class_has_real_dispatch_in_run_web_investigation():
    dispatched = _dispatched_classes()
    uncovered = sorted(
        c for c in cveplan.WEB_CLASSES
        if c not in dispatched and c not in cve_agent.SCAFFOLD_NOT_NEEDED_CLASSES
    )
    assert not uncovered, (
        "Clases de WEB_CLASSES sin dispatch de verificacion DINAMICA real dentro de "
        "_run_web_investigation (resuelven scaffold pero nunca invocan un verify_generic_*/"
        "verify_wordpress_*, cayendo al LLM sin verificar): " + ", ".join(uncovered) + ". "
        "Anadir el alias a la tupla/constante de despacho correspondiente, o si de verdad no "
        "tiene verificador dinamico, documentarlo y anadirlo a "
        "cve_agent.SCAFFOLD_NOT_NEEDED_CLASSES."
    )
