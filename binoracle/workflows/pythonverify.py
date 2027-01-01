"""Verificador especializado para CVEs de apps Python: Django, FastAPI, Flask, Starlette.

Extiende genericverify.py con:
  - Auto-Dockerfile generado con la version vulnerable exacta del framework
  - Setup de superuser/admin para CVEs que requieren autenticacion Django
  - Deteccion automatica del patron de autenticacion (session cookie vs JWT vs API key)
  - Payloads especificos para cada clase de vulnerabilidad en el ecosistema Python web
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from typing import Callable, Optional

from .wpverify import WpVerifyResult, _docker_daemon_ok, _http_request, _run, _lab_host
from .genericverify import _build_http_params


# ── Framework detection ───────────────────────────────────────────────────────

_DJANGO_SIGNALS = ["django", "wsgi", "asgi", "settings.py", "manage.py",
                   "models.py", "views.py", "urls.py", "INSTALLED_APPS"]
_FASTAPI_SIGNALS = ["fastapi", "uvicorn", "starlette", "pydantic", "@app.get",
                    "@router.get", "APIRouter", "FastAPI("]
_FLASK_SIGNALS = ["flask", "Flask(", "@app.route", "from flask", "Blueprint"]


def detect_python_framework(source_dir: str) -> str:
    """Return 'django' | 'fastapi' | 'flask' | 'generic' from source tree."""
    if not source_dir or not os.path.isdir(source_dir):
        return "generic"
    # Walk a few key files only — no need to scan everything
    for root, _dirs, fnames in os.walk(source_dir):
        _dirs[:] = [d for d in _dirs if d not in
                    (".git", "node_modules", "__pycache__", "vendor", "migrations")]
        for fn in fnames:
            if not fn.endswith((".py", ".txt", ".cfg", ".toml")):
                continue
            fpath = os.path.join(root, fn)
            try:
                content = open(fpath, encoding="utf-8", errors="replace").read(8000)
            except OSError:
                continue
            if any(s in content for s in _DJANGO_SIGNALS):
                return "django"
            if any(s in content for s in _FASTAPI_SIGNALS):
                return "fastapi"
            if any(s in content for s in _FLASK_SIGNALS):
                return "flask"
    return "generic"


# ── Dockerfile generators ─────────────────────────────────────────────────────

def _django_dockerfile(pkg_name: str, pkg_version: str = "",
                        port: int = 8000) -> str:
    ver = f"=={pkg_version}" if pkg_version else ""
    return f"""\
FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir django{ver} gunicorn
COPY . .
RUN python manage.py migrate --run-syncdb 2>/dev/null || true
RUN python manage.py collectstatic --noinput 2>/dev/null || true
EXPOSE {port}
CMD ["python", "manage.py", "runserver", "0.0.0.0:{port}"]
"""


def _fastapi_dockerfile(pkg_name: str, pkg_version: str = "", port: int = 8000) -> str:
    ver = f"=={pkg_version}" if pkg_version else ""
    return f"""\
FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir fastapi{ver} uvicorn[standard]
COPY . .
EXPOSE {port}
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "{port}"]
"""


def _flask_dockerfile(pkg_name: str, pkg_version: str = "", port: int = 5000) -> str:
    ver = f"=={pkg_version}" if pkg_version else ""
    return f"""\
FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask{ver}
COPY . .
ENV FLASK_ENV=development
EXPOSE {port}
CMD ["python", "app.py"]
"""


FRAMEWORK_DOCKERFILES = {
    "django": _django_dockerfile,
    "fastapi": _fastapi_dockerfile,
    "flask": _flask_dockerfile,
}


# ── Auth setup helpers ────────────────────────────────────────────────────────

def _django_create_superuser(container: str, step: Callable) -> Optional[str]:
    """Create a Django superuser in the running container.

    Returns the session cookie string on success, None on failure.
    """
    try:
        cmd = [
            "docker", "exec", container,
            "python", "manage.py", "shell", "-c",
            ("from django.contrib.auth import get_user_model; "
             "U=get_user_model(); "
             "U.objects.filter(username='binoracle_test').delete(); "
             "U.objects.create_superuser('binoracle_test','test@test.com','Binoracle123!')")
        ]
        subprocess.run(cmd, capture_output=True, timeout=30, check=True)
        step("  django: superuser creado (binoracle_test / Binoracle123!)")
        return "binoracle_test:Binoracle123!"
    except subprocess.CalledProcessError as e:
        step(f"  django: error creando superuser — {e.stderr.decode()[:200] if e.stderr else e}")
        return None
    except (subprocess.SubprocessError, OSError) as e:
        step(f"  django: no se pudo crear superuser — {type(e).__name__}")
        return None


def _get_fastapi_token(base_url: str, username: str, password: str,
                       step: Callable) -> Optional[str]:
    """Get FastAPI OAuth2 Bearer token via password flow.

    Tries common FastAPI auth endpoints:
    - POST /token (OAuth2PasswordRequestForm — form-encoded)
    - POST /api/token
    - POST /auth/token
    - POST /api/auth/token
    - POST /login (JSON body)
    """
    _endpoints = ["/token", "/api/token", "/auth/token", "/api/auth/token",
                  "/api/v1/token", "/api/v1/auth/token"]
    for ep in _endpoints:
        url = base_url.rstrip("/") + ep
        try:
            # OAuth2PasswordRequestForm — form-encoded (FastAPI standard)
            r = _http_request("POST", url,
                              data=f"username={username}&password={password}&grant_type=password",
                              headers={"Content-Type": "application/x-www-form-urlencoded"},
                              timeout=8)
            if r.status_code in (200, 201):
                import json as _j
                body = _j.loads(r.text or "{}")
                token = (body.get("access_token") or body.get("token") or
                         body.get("jwt") or "")
                if token:
                    step(f"  fastapi: Bearer token obtenido vía {ep}")
                    return f"Bearer {token}"
        except Exception:
            continue
    # Fallback: JSON body login
    for ep in ["/login", "/api/login", "/auth/login", "/api/auth/login"]:
        url = base_url.rstrip("/") + ep
        try:
            import json as _j
            body_str = _j.dumps({"username": username, "password": password,
                                  "email": f"{username}@binoracle.dev"})
            r = _http_request("POST", url, data=body_str,
                              headers={"Content-Type": "application/json"}, timeout=8)
            if r.status_code in (200, 201):
                body = _j.loads(r.text or "{}")
                token = (body.get("access_token") or body.get("token") or
                         (body.get("data") or {}).get("token") or "")
                if token:
                    step(f"  fastapi: Bearer token obtenido vía {ep} (JSON)")
                    return f"Bearer {token}"
        except Exception:
            continue
    return None


def _get_django_session(base_url: str, username: str, password: str,
                        step: Callable) -> Optional[str]:
    """Login to Django admin and return sessionid cookie."""
    # Get CSRF token from login page
    login_url = base_url.rstrip("/") + "/admin/login/"
    try:
        r = _http_request("GET", login_url, timeout=10)
        csrf = ""
        m = re.search(r'csrfmiddlewaretoken.*?value=["\']([^"\']+)', r.text or "")
        if m:
            csrf = m.group(1)
        cookies = r.headers.get("set-cookie", "")
        csrf_cookie = ""
        cm = re.search(r"csrftoken=([^;]+)", cookies)
        if cm:
            csrf_cookie = cm.group(1)

        r2 = _http_request("POST", login_url,
                           data=f"username={username}&password={password}&csrfmiddlewaretoken={csrf}",
                           headers={"Content-Type": "application/x-www-form-urlencoded",
                                    "Cookie": f"csrftoken={csrf_cookie}",
                                    "Referer": login_url},
                           timeout=10)
        sm = re.search(r"sessionid=([^;]+)", r2.headers.get("set-cookie", ""))
        if sm:
            step("  django: login OK, sessionid obtenido")
            return f"sessionid={sm.group(1)}"
    except Exception as e:
        step(f"  django: login error — {e}")
    return None


def _has_drf(source_dir: str) -> bool:
    """Return True if the project declares djangorestframework in its deps."""
    if not source_dir or not os.path.isdir(source_dir):
        return False
    _markers = ["djangorestframework", "rest_framework", "django-rest-framework"]
    _dep_files = ["requirements.txt", "requirements-dev.txt", "pyproject.toml",
                  "setup.cfg", "setup.py", "Pipfile"]
    for root, _dirs, fnames in os.walk(source_dir):
        _dirs[:] = [d for d in _dirs if d not in
                    (".git", "node_modules", "__pycache__", "vendor")]
        for fn in fnames:
            if fn not in _dep_files:
                continue
            try:
                content = open(os.path.join(root, fn),
                               encoding="utf-8", errors="replace").read(16000)
                if any(m in content for m in _markers):
                    return True
            except OSError:
                continue
    return False


def _get_drf_token(base_url: str, username: str, password: str,
                   step: Callable) -> Optional[str]:
    """Get Django REST Framework Token auth from /api-token-auth/ or similar.

    Returns "Token <value>" or None.
    Tries (JSON body, {username, password}):
    1. POST /api-token-auth/
    2. POST /api/auth/login/
    3. POST /api/token/
    4. POST /api/v1/auth/token/
    """
    import json as _j
    _endpoints = ["/api-token-auth/", "/api/auth/login/",
                  "/api/token/", "/api/v1/auth/token/"]
    payload_body = _j.dumps({"username": username, "password": password})
    hdrs = {"Content-Type": "application/json"}
    for ep in _endpoints:
        url = base_url.rstrip("/") + ep
        try:
            r = _http_request("POST", url, data=payload_body, headers=hdrs, timeout=8)
            if r.status_code in (200, 201):
                body = _j.loads(r.text or "{}")
                token = (body.get("token") or body.get("key") or
                         body.get("access_token") or "")
                if token:
                    step(f"  django: DRF Token obtenido vía {ep}")
                    return f"Token {token}"
        except Exception:
            continue
    return None


# ── Main verifier ─────────────────────────────────────────────────────────────

def verify_python_web_cve(source_path: str, endpoint: str,
                          vuln_class: str = "xss",
                          http_method: str = "GET",
                          parameters: Optional[list] = None,
                          payload: str = "",
                          confirm_string: str = "",
                          auth_required: bool = False,
                          pkg_version: str = "",
                          on_step: Optional[Callable] = None,
                          budget_s: float = 180.0,
                          notes: Optional[dict] = None) -> WpVerifyResult:
    """Generic verifier for Django/FastAPI/Flask CVEs.

    Auto-detects framework, builds Docker container with the vulnerable version,
    optionally sets up Django auth, fires the PoC and checks for confirmation.
    """
    step = on_step or print
    res = WpVerifyResult()
    t0 = time.time()

    if not _docker_daemon_ok():
        res.detail = "Docker no disponible"
        return res

    framework = detect_python_framework(source_path)
    step(f"  pythonverify: framework={framework}, vuln_class={vuln_class}")

    # Prefer notes-provided Dockerfile over source or generated one:
    # analyst has provided a custom lab (dockerfile_body + extra_files).
    _notes_df = (notes or {}).get("dockerfile_body") or ""
    _notes_ef = (notes or {}).get("extra_files") or {}
    _notes_scmds = (notes or {}).get("setup_cmds") or []

    if _notes_df and source_path and os.path.isdir(source_path):
        df_path_n = os.path.join(source_path, "Dockerfile")
        with open(df_path_n, "w") as fh:
            fh.write(_notes_df)
        for _ef_name, _ef_body in (_notes_ef or {}).items():
            _ef_full = os.path.join(source_path, _ef_name)
            os.makedirs(os.path.dirname(_ef_full), exist_ok=True) if "/" in _ef_name else None
            with open(_ef_full, "w") as efh:
                efh.write(_ef_body)
        step(f"  pythonverify: usando Dockerfile del analista ({len(_notes_ef)} extra files)")

    # Write Dockerfile if none exists
    dockerfile_path = os.path.join(source_path, "Dockerfile")
    _wrote_dockerfile = False
    if not os.path.exists(dockerfile_path):
        df_fn = FRAMEWORK_DOCKERFILES.get(framework)
        if df_fn:
            pkg = "django" if framework == "django" else ("fastapi" if framework == "fastapi" else "flask")
            dockerfile = df_fn(pkg, pkg_version)
            with open(dockerfile_path, "w") as fh:
                fh.write(dockerfile)
            _wrote_dockerfile = True
            step(f"  pythonverify: Dockerfile generado para {framework}")

    _container_port = 8000 if framework in ("django", "fastapi") else 5000
    # Docker tag names cannot end with _ . - or contain uppercase; sanitize basename.
    _raw_base = os.path.basename(source_path.rstrip('/'))
    import re as _re_pt
    _safe_base = _re_pt.sub(r'[^a-z0-9]+', '_', _raw_base.lower()).strip('_') or "lab"
    container = f"bo_pyverify_{_safe_base}"

    # Pick a free dynamic host port to avoid conflicts with the binoracle web server
    # (which runs on 8000) and other lab containers.
    import socket as _sock
    def _free_port() -> int:
        with _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM) as s:
            s.bind(("", 0))
            return s.getsockname()[1]
    port = _free_port()

    # Stop any previous container with the same name before starting a new one.
    _run(["docker", "rm", "-f", container], timeout=10)

    try:
        # Build + start container
        step(f"  pythonverify: construyendo imagen {container}…")
        _build_r = _run(["docker", "build", "-t", container, source_path], timeout=180)
        if _build_r.returncode != 0:
            raise RuntimeError(
                f"docker build failed (rc={_build_r.returncode}): "
                f"{(_build_r.stderr or '')[-400:]}"
            )
        _run_r = _run(["docker", "run", "-d", "--rm", "--name", container,
              "-p", f"{port}:{_container_port}", container], timeout=30)
        if _run_r.returncode != 0:
            raise RuntimeError(
                f"docker run failed (rc={_run_r.returncode}): "
                f"{(_run_r.stderr or '')[-300:]}"
            )
        # Poll until port is open (up to 30s) instead of blind sleep
        host = _lab_host()
        for _i in range(30):
            if time.time() - t0 >= budget_s:
                step("  pythonverify: presupuesto agotado esperando el puerto")
                break
            try:
                with _sock.create_connection((host, port), timeout=1):
                    break
            except OSError:
                time.sleep(1)
        else:
            step(f"  pythonverify: timeout esperando puerto {port}")

        base_url = f"http://{host}:{port}"

        # Setup auth if needed
        cookie = None
        bearer = None
        token_header = None
        _user = "binoracle_test"
        _pwd = "Binoracle123!"
        _use_drf = framework == "django" and _has_drf(source_path)
        if auth_required:
            if framework == "django":
                if _use_drf:
                    # DRF is lighter — no superuser creation needed
                    token_header = _get_drf_token(base_url, _user, _pwd, step)
                if not token_header:
                    # Fall back to full session cookie via superuser
                    creds = _django_create_superuser(container, step)
                    if creds:
                        user, pwd = creds.split(":", 1)
                        cookie = _get_django_session(base_url, user, pwd, step)
                        if not cookie:
                            # Session failed — try DRF as final fallback
                            token_header = _get_drf_token(base_url, user, pwd, step)
            elif framework == "fastapi":
                bearer = _get_fastapi_token(base_url, _user, _pwd, step)
            elif framework == "flask":
                # Flask: try JSON login endpoints first
                bearer = _get_fastapi_token(base_url, _user, _pwd, step)
                if not bearer:
                    # Fall back to form-based login (pgAdmin, Flask-Login, etc.)
                    from .genericverify import _try_acquire_app_token
                    _auth_res = _try_acquire_app_token(base_url, step)
                    if _auth_res and _auth_res.startswith("cookie:"):
                        cookie = _auth_res[7:]
                    elif _auth_res:
                        bearer = f"Bearer {_auth_res}"

        # Fire the PoC
        target_url = base_url + endpoint
        headers = {}
        if cookie:
            headers["Cookie"] = cookie
        if bearer:
            headers["Authorization"] = bearer
        if token_header:
            headers["Authorization"] = token_header

        # SSRF: nunca se prueba por reflejo de confirm_string/payload en la respuesta --
        # eso solo demuestra que el parametro se ecoa, no que el SERVIDOR hizo una peticion
        # saliente real. Se levanta un listener en la MISMA red Docker del contenedor
        # (misma tecnica que directusverify.py/ghostverify.py) y se sustituye el parametro
        # URL/recurso por la URL de ese listener con un token aleatorio; solo se marca
        # verified=True si el listener recibe el callback. Aplica a CUALQUIER CVE SSRF en
        # Django/FastAPI/Flask detectado, sin hardcodear ningun caso particular.
        #
        # Fix real: este check comparaba con `vuln_class == "ssrf"` exacto, pero
        # classify_cve()/_vc_normalized (cve_agent.py) puede devolver "server-side-request-
        # forgery", "k8s-ssrf", "kubernetes-ssrf", "imds-ssrf" o "cloud-ssrf" para el mismo
        # mecanismo (_SSRF_ALL_CLASSES, cve_agent.py) -- un CVE clasificado con cualquiera de
        # esos alias se saltaba el listener real y caia al fallback HTTP generico de
        # confirm_string mas abajo en esta misma funcion (sin OOB real), pese a ser el mismo
        # verificador SSRF con callback que ya maneja el caso "ssrf" bare. Import local (no al
        # tope del modulo) para evitar un ciclo con cve_agent.py, que ya importa esta funcion
        # de forma diferida dentro de una funcion, nunca a nivel de modulo.
        from .cve_agent import _SSRF_ALL_CLASSES
        if vuln_class in _SSRF_ALL_CLASSES:
            import secrets as _ssrf_sec
            from .genericverify import _pick_param
            from .wpverify import _URL_HINTS
            _ssrf_token = _ssrf_sec.token_hex(10)
            _ssrf_port = 9977
            _listener_name = f"bo_pyssrf_{os.urandom(4).hex()}"
            _listener_cmd = (
                "python3 -c \""
                "import http.server,socketserver;"
                "class H(http.server.BaseHTTPRequestHandler):"
                "  def do_GET(self):"
                "    self.send_response(200);"
                "    self.send_header('Content-Type','text/html');"
                "    self.end_headers();"
                "    self.wfile.write(b'<html><body>ok</body></html>');"
                "    print('CALLBACK:'+self.path,flush=True);"
                "  def do_HEAD(self):"
                "    self.send_response(200);self.end_headers();"
                "    print('HEAD:'+self.path,flush=True);"
                "  def log_message(self,*a):pass;"
                f"socketserver.TCPServer(('0.0.0.0',{_ssrf_port}),H).serve_forever()\""
            )
            try:
                _net_out = _run(["docker", "inspect", "-f",
                                 "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}{{end}}",
                                 container], timeout=5)
                _py_network = (_net_out.stdout or "").strip() or "bridge"
            except Exception:
                _py_network = "bridge"
            _run(["docker", "run", "-d", "--name", _listener_name,
                  "--network", _py_network, "python:3.11-slim", "sh", "-c", _listener_cmd],
                 timeout=20)
            time.sleep(1)
            callback_url = f"http://{_listener_name}:{_ssrf_port}/?token={_ssrf_token}"
            _url_p = _pick_param(parameters or [], _URL_HINTS) or "url"
            _ssrf_params = dict(parameters) if isinstance(parameters, dict) else {}
            if isinstance(parameters, list):
                _ssrf_params = dict.fromkeys(parameters, "")
            _ssrf_params[_url_p] = callback_url
            _ssrf_body, _ssrf_url, _ssrf_hdrs = _build_http_params(
                _ssrf_params, "", http_method, target_url, dict(headers))
            step(f"  pythonverify/ssrf: {http_method} {_ssrf_url} url_param={_url_p!r} "
                 f"→ listener {_listener_name}")
            try:
                _r_ssrf = _http_request(http_method.upper(), _ssrf_url,
                                        data=_ssrf_body, headers=_ssrf_hdrs, timeout=25)
                res.evidence["ssrf_status"] = _r_ssrf.status_code
                res.evidence["ssrf_body"] = (_r_ssrf.text or "")[:300]
            except Exception as _e:
                res.evidence["ssrf_error"] = str(_e)[:100]
            _got_callback = False
            # budget_s se acepta como parametro pero no se consultaba en ninguna parte de
            # esta funcion (docker build fijo a 180s, poll de puerto fijo a 30s, y esta espera
            # fija a 45s) -- mismo patron de bucle de espera ya corregido para los timing-pairs
            # de SQLi en wpverify/drupalverify/joomlaverify/genericverify (budget_s ignorado).
            _ssrf_deadline = t0 + budget_s
            for _w in range(45):
                if time.time() >= _ssrf_deadline:
                    step("pythonverify/ssrf: presupuesto de tiempo agotado esperando "
                         "callback -- se deja de esperar.")
                    break
                time.sleep(1)
                try:
                    _logs = subprocess.run(["docker", "logs", _listener_name],
                                           capture_output=True, text=True, timeout=5)
                    _log_out = (_logs.stdout or "") + (_logs.stderr or "")
                    if "CALLBACK:" in _log_out or _ssrf_token in _log_out:
                        _got_callback = True
                        res.evidence["ssrf_callback_log"] = _log_out.strip()[:200]
                        break
                except Exception:
                    pass
            subprocess.run(["docker", "rm", "-f", _listener_name],
                           capture_output=True, timeout=10)
            if _got_callback:
                res.verified = True
                res.ok = True
                res.confidence = "confirmed"
                res.detail = f"SSRF VERIFICADO: callback recibido (token={_ssrf_token[:8]}…)"
                step("  pythonverify/ssrf: VERIFICADO — callback recibido")
            else:
                res.ok = True
                _ssrf_st = res.evidence.get("ssrf_status", "?")
                res.detail = (f"SSRF no confirmado: no callback en 45s (HTTP {_ssrf_st}) — "
                              f"listener en red Docker era alcanzable; filtrado activo o "
                              f"parametro incorrecto")
                step("  pythonverify/ssrf: no callback recibido en 45s")
            res.evidence["endpoint"] = _ssrf_url
            return res

        body, target_url, headers = _build_http_params(
            parameters, payload, http_method, target_url, headers)

        step(f"  pythonverify: {http_method} {target_url}")
        r = _http_request(http_method.upper(), target_url,
                          data=body, headers=headers, timeout=15)
        res.evidence["status"] = r.status_code
        res.evidence["body_snippet"] = (r.text or "")[:300]

        # Eco de peticion: si la respuesta solo refleja la URL/params/payload enviados, el
        # confirm_string no es evidencia de explotacion (mismo guard que genericverify).
        from .genericverify import _strip_payload_echo as _sp_echo
        _rtext = _sp_echo(r.text or "", confirm_string, target_url, body, payload) if confirm_string else (r.text or "")
        # Negative-control baseline guard: confirm_string also present on the same endpoint with no
        # payload applied is generic page text, not exploit evidence.
        _static_hit = None
        if confirm_string and r.status_code == 200 and confirm_string in _rtext:
            from .genericverify import _confirm_string_in_baseline
            _static_hit = _confirm_string_in_baseline(
                confirm_string, base_url, endpoint, method=http_method.upper(), target_url=target_url)
            if _static_hit:
                res.evidence["not_verified_reason"] = (
                    "confirm_string tambien aparece en la respuesta sin payload (baseline) -- "
                    "contenido generico, no prueba de explotacion")
        if r.status_code == 200:
            if confirm_string and not _static_hit and confirm_string in _rtext:
                res.verified = True
                res.ok = True
                res.confidence = "confirmed"
                res.detail = f"VERIFICADO: confirm_string '{confirm_string}' en respuesta"
                step("  pythonverify: VERIFICADO")
            elif not confirm_string and payload and payload in (r.text or ""):
                res.ok = True
                res.confidence = "probable"
                res.evidence["not_verified_reason"] = (
                    "payload reflejado en la respuesta no es prueba de ejecucion ni de explotacion -- muchos endpoints benignos reflejan el input del atacante (mensajes de error, formularios re-renderizados, busquedas, logs) sin que eso implique que el payload se ejecuto o que la vulnerabilidad es real")
                res.detail = "LEAD (no confirmado): payload reflejado en respuesta"
                step("  pythonverify: payload reflejado (lead, no confirmado)")
            else:
                res.ok = True
                res.detail = "Endpoint accesible (200) — confirm_string no encontrado"
        else:
            res.detail = f"HTTP {r.status_code} — endpoint no accesible"
        res.evidence["endpoint"] = target_url

    except subprocess.CalledProcessError as e:
        res.detail = f"Docker error: {e}"
        step(f"  pythonverify error: {e}")
    except Exception as e:
        res.detail = f"Error: {e}"
        step(f"  pythonverify error: {e}")
    finally:
        try:
            subprocess.run(["docker", "rm", "-f", container],
                           capture_output=True, timeout=10)
        except Exception:
            pass
        if _wrote_dockerfile:
            try:
                os.unlink(dockerfile_path)
            except Exception:
                pass

    return res
