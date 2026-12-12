"""Regresion estructural para el patron de bug corregido 10+ veces en commits anteriores:
un alias de clase de vulnerabilidad que pasa el gate cveplan.WEB_CLASSES/is_web_class() (se
investiga como web) pero no tiene dispatch dinamico -- ni en _SCAFFOLD_SYS_FOR_CLASS, ni en el
fallback semantico por substring de cve_agent._resolve_scaffold_sys_key -- cae directo al
veredicto del LLM sin verificar ninguna vulnerabilidad, violando la regla "verified=True SOLO
tras dynamic_verify.verified=True de un lab Docker real".

Cada uno de esos bugs (BOLA, mass-assignment, CORS, http-smuggling, zip-slip, graphql-*,
jwt-none-algorithm, 2fa/otp/totp-bypass, redirect-uri-bypass, el-injection/thymeleaf/
freemarker/velocity, reflected-xss/dom-xss, java/php/object-deserialization, jndi-injection)
se encontro y se corrigio UNO POR UNO, cada vez con un grep manual contra cveplan.WEB_CLASSES.
Este test automatiza ese grep: recorre TODAS las clases de WEB_CLASSES (no solo la que motivo
el ultimo commit) y falla si alguna no resuelve un sys_key de scaffold Y no esta en la lista
explicita de clases que se verifican por otro camino dinamico
(cve_agent.SCAFFOLD_NOT_NEEDED_CLASSES). Un alias nuevo sin cubrir rompe este test en vez de
quedar en silencio hasta que un scan real lo descubra.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from binoracle.workflows import cveplan
from binoracle.workflows import cve_agent


def test_every_web_class_resolves_a_scaffold_or_is_explicitly_exempt():
    uncovered = []
    for vuln_class in sorted(cveplan.WEB_CLASSES):
        if vuln_class in cve_agent.SCAFFOLD_NOT_NEEDED_CLASSES:
            continue
        sys_key = cve_agent._resolve_scaffold_sys_key(vuln_class)
        if sys_key is None:
            uncovered.append(vuln_class)
    assert not uncovered, (
        "Clases de WEB_CLASSES sin dispatch de scaffold dinamico (caerian al LLM sin "
        "verificar): " + ", ".join(uncovered) + ". Anadir un entry a "
        "_SCAFFOLD_SYS_FOR_CLASS, ampliar el fallback semantico de "
        "_resolve_scaffold_sys_key, o si de verdad se verifican por otro camino dinamico "
        "(no via _scaffold_llm_lab_for_class), anadirlas a "
        "cve_agent.SCAFFOLD_NOT_NEEDED_CLASSES con un comentario que diga por que."
    )


def test_scaffold_not_needed_classes_are_still_real_web_classes():
    # Si una clase sale de WEB_CLASSES (cveplan.py) pero sigue en la lista de exencion de
    # cve_agent.py, la exencion queda huerfana y oculta que ya no hace falta mantenerla.
    stale = sorted(cve_agent.SCAFFOLD_NOT_NEEDED_CLASSES - cveplan.WEB_CLASSES)
    assert not stale, (
        "Entries de SCAFFOLD_NOT_NEEDED_CLASSES que ya no estan en cveplan.WEB_CLASSES "
        "(huerfanas, limpiar): " + ", ".join(stale)
    )


def test_cl_te_te_cl_te_te_resolve_http_smuggling_scaffold():
    # Regresion puntual del bug de punto-vs-guion: "cl.te"/"te.cl" en el fallback no
    # matcheaba el slug real "cl-te"/"te-cl"/"te-te" (con guion) que WEB_CLASSES reconoce.
    for slug in ("cl-te", "te-cl", "te-te"):
        assert cve_agent._resolve_scaffold_sys_key(slug) == "_LAB_SCAFFOLD_HTTP_SMUGGLING_SYS"
