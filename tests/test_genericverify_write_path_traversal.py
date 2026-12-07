"""Test EN VIVO (requiere Docker con daemon arriba; se salta si no esta) para el gap
real encontrado investigando CVE-2026-85684 (marker — FastAPI, path traversal en el
handler de subida `/marker/upload` vía `file.filename` sin sanear, CVSS 8.8) durante la
campaña de 2026-12-07.

`verify_generic_path_traversal` (genericverify.py) SOLO sabía comprobar el primitivo de
LECTURA: planta un canario con un secreto ANTES de atacar, luego manda peticiones GET con
'../' esperando leerlo de vuelta. Confirmado en el log real de la investigación en vivo:
el motor plantó el canario, mandó GETs contra /static/, /uploads/, etc. y nunca intentó
un POST multipart — exactamente lo que la vulnerabilidad real necesita, porque
CVE-2026-85684 es una escritura de fichero arbitraria (el servidor usa el nombre de
fichero suministrado por el atacante para decidir DÓNDE escribir en disco), no una
lectura. Ningún GET puede confirmar eso sin importar qué endpoint/parámetro adivine el
LLM.

Este test construye dos apps Flask reales mínimas (no simuladas) dentro de Docker:
  - `vuln`: el endpoint /upload usa `file.filename` del atacante tal cual para decidir
    la ruta de escritura (patrón vulnerable real, igual de forma al bug de marker).
  - `fixed`: el mismo endpoint pero saneando el nombre con
    `werkzeug.utils.secure_filename()` (el fix estándar para este patrón) — control
    negativo: no debe dar falso positivo.

Verifica fail-before/pass-after de forma indirecta: antes del fix, `verify_generic_path_
traversal` nunca intentaba ningún POST multipart para ninguna de las dos apps (siempre
caía al primitivo de lectura, que no tiene ningún canario que leer en un endpoint de
subida que no sirve ficheros estáticos) — así que NINGUNA de las dos aplicaciones daba
`verified=True`, ni siquiera la vulnerable. Después del fix, la app vulnerable sí lo
confirma y la parcheada sigue sin falso positivo.
"""
import pytest

from binoracle.workflows.genericverify import (
    _docker_daemon_ok,
    verify_generic_path_traversal,
)

_APP_PY_VULN = """\
import os
from flask import Flask, request

app = Flask(__name__)
UPLOAD_DIR = "/app/uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f:
        return "no file", 400
    # VULNERABLE: el nombre de fichero del atacante se usa tal cual para decidir
    # DONDE escribir, sin sanear -- igual de forma a CVE-2026-85684 (marker).
    dest = os.path.join(UPLOAD_DIR, f.filename)
    f.save(dest)
    return "ok", 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
"""

_APP_PY_FIXED = """\
import os
from flask import Flask, request
from werkzeug.utils import secure_filename

app = Flask(__name__)
UPLOAD_DIR = "/app/uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if not f:
        return "no file", 400
    # FIX: secure_filename() quita cualquier '../' y componentes de ruta.
    dest = os.path.join(UPLOAD_DIR, secure_filename(f.filename))
    f.save(dest)
    return "ok", 200

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
"""

_DOCKERFILE = """\
FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir flask
COPY app.py .
EXPOSE 5000
CMD ["python", "app.py"]
"""


def test_write_path_traversal_upload_live_confirms_and_negative_control():
    if not _docker_daemon_ok(timeout=5.0):
        pytest.skip("Docker daemon no disponible en este entorno")

    common_kwargs = dict(
        endpoint="/upload", http_method="POST", parameters={"file": ""},
        dockerfile_body=_DOCKERFILE, budget_s=180.0,
    )

    r_vuln = verify_generic_path_traversal(
        "", extra_files={"app.py": _APP_PY_VULN}, **common_kwargs)
    assert r_vuln.verified is True, r_vuln.detail
    assert r_vuln.evidence.get("bypass_type") == "write-path-traversal-upload"
    # El payload ganador puede ser la ruta absoluta directa (os.path.join con un
    # segundo argumento absoluto descarta el primero en Python -- un bypass real y
    # válido) o una variante con './..' -- cualquiera de las dos confirma la escritura
    # fuera del directorio de subida esperado, que es lo que importa aquí.
    assert r_vuln.evidence.get("target_abs_path") in r_vuln.evidence.get("filename_payload", "")

    r_fixed = verify_generic_path_traversal(
        "", extra_files={"app.py": _APP_PY_FIXED}, **common_kwargs)
    assert r_fixed.verified is False, (
        "falso positivo: la version con secure_filename() no deberia verificar")
