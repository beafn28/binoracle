"""payloadverify.py — Payload CMS web CVE verifier.

Payload CMS (payloadcms/payload) uses Node.js + MongoDB or PostgreSQL.
Admin authentication uses JWT: POST /api/users/login → {"token": "..."}.
This verifier spins up a Payload container for PoC verification.

Supported vuln classes: xss, sqli, ssrf, missing-authorization,
path-traversal, rce, idor, auth-bypass.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Callable, Optional

from .wpverify import WpVerifyResult, _docker_daemon_ok, _http_request

_PAYLOAD_PORT = 3000
_PAYLOAD_ADMIN_EMAIL = "binoracle@test.local"
_PAYLOAD_ADMIN_PASSWORD = "Binoracle123!Test"


def detect_payload(source_dir: str) -> bool:
    """Return True if source looks like a Payload CMS project."""
    pkg = os.path.join(source_dir, "package.json")
    if os.path.isfile(pkg):
        try:
            data = json.loads(open(pkg).read())
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
            if "payload" in deps or "@payloadcms/richtext-lexical" in deps:
                return True
        except Exception:
            pass
    # payload.config.ts / payload.config.js
    for marker in ("payload.config.ts", "payload.config.js", "src/payload.config.ts"):
        if os.path.isfile(os.path.join(source_dir, marker)):
            return True
    return False


def _get_payload_token(base_url: str, step: Callable) -> Optional[str]:
    """Get Payload CMS admin JWT via /api/users/login.

    Tries:
    1. POST /api/users/login  (Payload 2.x)
    2. POST /api/users/first-register (create first admin if none exists)
    3. POST /api/users/login again after registration

    Returns "JWT <token>" or None.
    """
    login_url = base_url.rstrip("/") + "/api/users/login"
    register_url = base_url.rstrip("/") + "/api/users/first-register"
    creds = {"email": _PAYLOAD_ADMIN_EMAIL, "password": _PAYLOAD_ADMIN_PASSWORD}
    body = json.dumps(creds)
    headers = {"Content-Type": "application/json"}

    # Try direct login first
    try:
        r = _http_request("POST", login_url, data=body, headers=headers, timeout=10)
        if r.status_code in (200, 201):
            data = json.loads(r.text or "{}")
            token = data.get("token") or (data.get("user") or {}).get("token") or ""
            if token:
                step("  payloadverify: JWT obtenido via /api/users/login")
                return f"JWT {token}"
    except Exception:
        pass

    # Try first-register (Payload requires this if no users exist)
    try:
        r2 = _http_request("POST", register_url,
                           data=json.dumps({**creds, "confirm-password": _PAYLOAD_ADMIN_PASSWORD}),
                           headers=headers, timeout=10)
        if r2.status_code in (200, 201):
            step("  payloadverify: primer admin creado, intentando login")
            # Now login
            r3 = _http_request("POST", login_url, data=body, headers=headers, timeout=10)
            if r3.status_code in (200, 201):
                data = json.loads(r3.text or "{}")
                token = data.get("token") or ""
                if token:
                    step("  payloadverify: JWT obtenido tras registro")
                    return f"JWT {token}"
    except Exception as e:
        step(f"  payloadverify: auth error — {e}")
    return None


def verify_payload_web_cve(
    source_path: str,
    endpoint: str,
    vuln_class: str = "missing-authorization",
    http_method: str = "GET",
    parameters: Optional[list] = None,
    payload: str = "",
    confirm_string: str = "",
    auth_required: bool = False,
    pkg_version: str = "",
    injectable_param: str = "",
    on_step: Optional[Callable] = None,
    budget_s: float = 240.0,
) -> WpVerifyResult:
    """Verify a Payload CMS CVE dynamically.

    Uses _bootstrap_generic_lab (Node.js auto-Dockerfile) for the lab,
    then authenticates via /api/users/login JWT flow.
    """
    step = on_step or print
    res = WpVerifyResult()

    if not _docker_daemon_ok():
        res.detail = "Docker no disponible"
        return res

    try:
        from .genericverify import _bootstrap_generic_lab
        boot = _bootstrap_generic_lab(source_path, step, res, budget_s)
        if not boot or not boot[0]:
            res.detail = "generic lab no arrancó"
            return res

        _lab, base_url, container = boot
        step("  payloadverify: lab Node.js arrancado para Payload CMS")

        # Auth
        bearer = None
        if auth_required:
            bearer = _get_payload_token(base_url, step)

        target_url = base_url + endpoint
        headers = {}
        if bearer:
            headers["Authorization"] = bearer

        # Payload's REST where-queries use its own query DSL (where[field][equals]=value,
        # a qs-style bracket syntax), same root cause and fix shape as Ghost's NQL and
        # Strapi/Directus' bracket filters (see _check_dsl_filter_sqli in genericverify.py):
        # a generic SQLi payload stuffed into a bare param name never reaches Payload's
        # where-query engine, so test the DSL's own literal syntax directly.
        if (vuln_class or "").lower() in ("sqli", "sql-injection"):
            from .genericverify import _check_dsl_filter_sqli
            _payload_field = "id"
            for _hint in (injectable_param, confirm_string, payload):
                if _hint and "where[" in str(_hint):
                    _m_fld = re.search(r"where\[(\w+)\]", str(_hint))
                    if _m_fld:
                        _payload_field = _m_fld.group(1)
                        break

            def _payload_filter(field: str, value: str) -> str:
                return f"where[{field}][equals]={value}"

            _payload_ev = _check_dsl_filter_sqli(
                target_url, "", _payload_field, _payload_filter,
                http_method=http_method, headers=headers, on_step=step)
            if _payload_ev:
                res.evidence.update({f"dsl_{k}": v for k, v in _payload_ev.items()})
                if _payload_ev["verified"]:
                    res.verified = True
                    res.ok = True
                    res.confidence = "confirmed"
                    res.detail = (f"VERIFICADO: where[{_payload_field}][equals]='...' produce un "
                                  f"error de base de datos crudo mientras que el mismo valor sin "
                                  f"comillas (where[{_payload_field}][equals]=...) responde 200 OK")
                    return res

        from .genericverify import _build_json_params
        body_data, target_url, headers = _build_json_params(
            parameters, payload, http_method, target_url, headers,
            injectable_param=injectable_param)

        step(f"  payloadverify: {http_method} {target_url}")
        r = _http_request(http_method.upper(), target_url,
                          data=body_data, headers=headers, timeout=15)
        res.evidence["status"] = r.status_code
        res.evidence["body_snippet"] = (r.text or "")[:300]
        res.evidence["endpoint"] = target_url

        # Eco de peticion: si la respuesta solo refleja la URL/params/payload enviados, el
        # confirm_string no es evidencia de explotacion (mismo guard que genericverify).
        from .genericverify import _strip_payload_echo as _sp_echo
        _rtext = _sp_echo(r.text or "", confirm_string, target_url, body_data, payload) if confirm_string else (r.text or "")
        # Negative-control baseline guard: confirm_string also present on the same endpoint with no
        # payload applied is generic page text, not exploit evidence.
        _static_hit = None
        if r.status_code in (200, 201) and confirm_string in _rtext and confirm_string:
            from .genericverify import _confirm_string_in_baseline
            _static_hit = _confirm_string_in_baseline(
                confirm_string, base_url, endpoint, method=http_method.upper(), target_url=target_url)
            if _static_hit:
                res.evidence["not_verified_reason"] = (
                    "confirm_string tambien aparece en la respuesta sin payload (baseline) -- "
                    "contenido generico, no prueba de explotacion")
        if r.status_code in (200, 201):
            if confirm_string and not _static_hit and confirm_string in _rtext:
                res.verified = True
                res.ok = True
                res.confidence = "confirmed"
                res.detail = f"VERIFICADO: '{confirm_string}' en respuesta Payload"
                step("  payloadverify: VERIFICADO")
            elif not confirm_string and payload and payload in (r.text or ""):
                res.ok = True
                res.confidence = "probable"
                res.evidence["not_verified_reason"] = (
                    "payload reflejado en la respuesta no es prueba de ejecucion ni de explotacion -- muchos endpoints benignos reflejan el input del atacante (mensajes de error, formularios re-renderizados, busquedas, logs) sin que eso implique que el payload se ejecuto o que la vulnerabilidad es real")
                res.detail = "LEAD (no confirmado): payload reflejado en respuesta"
            else:
                res.ok = True
                res.detail = "HTTP 200 — confirm_string no encontrado"
        else:
            res.detail = f"HTTP {r.status_code}"

    except Exception as e:
        res.detail = f"Error: {e}"
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", container],
                           capture_output=True, timeout=10)
        except Exception:
            pass

    return res
