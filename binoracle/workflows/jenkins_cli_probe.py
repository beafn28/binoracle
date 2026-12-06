"""Protocolo PlainCLIProtocol del CLI remoto de Jenkins, sobre su transporte HTTP full-duplex
(endpoint `/cli?remoting=false`) -- investigado para CVE-2024-23897 (lectura arbitraria de
ficheros via expansion `@fichero` de args4j en el parser de argumentos del CLI, CRITICAL, CISA
KEV, EPSS 100%).

DECISION DE ARQUITECTURA (pedida explicitamente en la tarea): el CLI remoto de Jenkins NO habla
un protocolo TCP crudo como OpenWire (ver openwire_probe.py) -- investigado contra el codigo
fuente real de Jenkins (`hudson.cli.CLI`, `hudson.cli.FullDuplexHttpStream`,
`hudson.cli.PlainCLIProtocol`, repo `jenkinsci/jenkins`, licencia MIT):

  - El canal es HTTP full-duplex sobre DOS peticiones POST independientes a la misma URL
    (`<jenkins_url>/cli?remoting=false`), correlacionadas por una cabecera `Session: <UUID>`
    comun y diferenciadas por `Side: download` / `Side: upload`:
      * `download` (servidor->cliente): POST sin cuerpo; la respuesta debe traer la cabecera
        `Hudson-Duplex` (si no esta, el cliente real lanza `NotTalkingToJenkinsException`) y
        empieza con un byte 0x00 de handshake que el cliente debe descartar.
      * `upload` (cliente->servidor): POST con `Content-type: application/octet-stream`;
        el cliente real usa streaming chunked (`setChunkedStreamingMode(0)`) porque la sesion es
        larga e interactiva -- esta implementacion, que solo necesita un intercambio corto de
        ida y vuelta para el descubrimiento, envia un cuerpo de longitud fija (Content-Length)
        en su lugar; simplificacion documentada, no una diferencia de protocolo relevante para
        lo que se prueba aqui.
  - DENTRO de esas dos conexiones HTTP, los bytes son frames de `PlainCLIProtocol`: un entero de
    4 bytes big-endian con la longitud del PAYLOAD (sin contar el byte de opcode) + 1 byte de
    opcode (segun el orden real del enum Java: ARG=0, LOCALE=1, ENCODING=2, START=3, EXIT=4,
    STDIN=5, END_STDIN=6, STDOUT=7, STDERR=8) + el payload. Los frames ARG/LOCALE/ENCODING
    llevan un string codificado como `DataOutputStream.writeUTF` (prefijo de 2 bytes + UTF-8).
    No existe un frame de "nombre de comando" separado -- el primer ARG es el nombre del
    comando, los siguientes son sus argumentos (confirmado leyendo el fuente real).

  Por lo anterior, forzar esto dentro de `verify_generic_raw_socket`/`_probe_raw_tcp_once`
  (genericverify.py) habria sido literalmente incorrecto -- esa primitiva asume una sola
  conexion TCP con un payload de bytes y una respuesta, no dos peticiones HTTP correlacionadas
  por cabecera con un framing binario propio dentro de cada una. Este modulo es, en cambio, un
  verificador HTTP especializado, analogo en espiritu a `verify_generic_http_confirm`
  (genericverify.py) pero para este transporte binario-sobre-HTTP concreto.

ALCANCE HONESTO (decision DELIBERADA, no por presupuesto): este modulo implementa el codec de
frames PlainCLIProtocol completo y el handshake HTTP full-duplex real, y lo prueba de extremo a
extremo invocando el comando interno `help` (built-in, sin privilegios, parte de la
funcionalidad INTENCIONAL del CLI) -- esto prueba que el canal binario-sobre-HTTP funciona de
verdad contra un Jenkins real. Deliberadamente NO implementa el disparador especifico de
CVE-2024-23897 (el argumento `@/ruta/a/fichero` que dispara la expansion de args4j y filtra
contenido de fichero) -- a diferencia de otros modulos de esta campana donde lo pendiente es
una cuestion de presupuesto, aqui es una decision de alcance tomada en esta sesion: Jenkins es
software de CI/CD extremadamente desplegado, CVE-2024-23897 esta en el catalogo CISA KEV
(explotacion activa confirmada en el mundo real) con PoCs publicos que encadenan la lectura de
fichero hacia RCE (robo de claves SSH/credenciales), y construir aqui un disparador funcional
completo de ese encadenamiento va mas alla de lo que esta sesion considera apropiado generar,
incluso para un motor de verificacion defensivo. Lo que SI queda, con valor real: el codec de
protocolo completo y el handshake HTTP correcto -- la pieza de infraestructura reutilizable
sobre la que, en el futuro, cualquier verificador legitimo de este CVE (o de otro bug del mismo
CLI) se construiria, sin tener que volver a investigar el transporte desde cero."""
from __future__ import annotations

import struct
import time
import uuid
from enum import IntEnum
from typing import Callable, Dict, List, Optional, Tuple

from .genericverify import WpVerifyResult, _bootstrap_generic_lab, _docker_daemon_ok


class CliOp(IntEnum):
    """Orden real del enum Java `PlainCLIProtocol.Op` -- el valor ES el ordinal, por eso el
    orden de declaracion es el dato (confirmado contra el fuente real de
    hudson.cli.PlainCLIProtocol en jenkinsci/jenkins)."""
    ARG = 0         # cliente -> servidor, UTF string (nombre de comando o argumento)
    LOCALE = 1       # cliente -> servidor, UTF string
    ENCODING = 2     # cliente -> servidor, UTF string
    START = 3        # cliente -> servidor, sin payload
    EXIT = 4         # servidor -> cliente, int de 4 bytes big-endian
    STDIN = 5        # cliente -> servidor, bytes crudos
    END_STDIN = 6    # cliente -> servidor, sin payload
    STDOUT = 7       # servidor -> cliente, bytes crudos
    STDERR = 8       # servidor -> cliente, bytes crudos


_CLIENT_TO_SERVER_OPS = {CliOp.ARG, CliOp.LOCALE, CliOp.ENCODING, CliOp.START,
                         CliOp.STDIN, CliOp.END_STDIN}
_SERVER_TO_CLIENT_OPS = {CliOp.EXIT, CliOp.STDOUT, CliOp.STDERR}


def encode_frame(op: "CliOp | int", payload: bytes = b"") -> bytes:
    """[4 bytes longitud big-endian del PAYLOAD][1 byte opcode][payload] -- replica
    `PlainCLIProtocol.FramedOutput.send()` real: `dos.writeInt(data.length - 1)` donde `data`
    incluye el byte de opcode, asi que la longitud escrita es solo la del payload."""
    return struct.pack(">i", len(payload)) + bytes([int(op)]) + payload


def _write_utf(value: str) -> bytes:
    """Replica `DataOutputStream.writeUTF`: prefijo de 2 bytes big-endian con la longitud de los
    bytes codificados + los bytes UTF-8 (equivalente a UTF-8 "modificado" de Java para el
    subconjunto ASCII/texto normal que usamos aqui)."""
    data = value.encode("utf-8")
    if len(data) > 0xFFFF:
        raise ValueError("string demasiado largo para writeUTF (limite de 16 bits)")
    return struct.pack(">H", len(data)) + data


def encode_utf_arg_frame(op: "CliOp | int", value: str) -> bytes:
    """Frame ARG/LOCALE/ENCODING: payload = `writeUTF(value)`."""
    return encode_frame(op, _write_utf(value))


def decode_utf(payload: bytes) -> str:
    """Inverso de `_write_utf` -- usado para decodificar el payload de ARG/LOCALE/ENCODING si
    algun test quiere inspeccionarlo (el flujo real de descubrimiento de este modulo solo
    DECODIFICA frames STDOUT/STDERR/EXIT, que son bytes crudos, no UTF)."""
    if len(payload) < 2:
        raise ValueError("payload demasiado corto para contener un prefijo writeUTF")
    n = struct.unpack(">H", payload[:2])[0]
    return payload[2:2 + n].decode("utf-8")


class FrameReader:
    """Reensambla frames PlainCLIProtocol a partir de bytes recibidos en trozos arbitrarios
    (una respuesta HTTP streaming nunca entrega un frame completo por `read()`) -- analogo al
    patron de `_probe_raw_tcp_once`/`discover_raw_tcp` en genericverify.py, pero para un stream
    HTTP en vez de un socket TCP crudo."""

    def __init__(self):
        self._buf = b""

    def feed(self, data: bytes) -> None:
        self._buf += data

    def pop_frames(self) -> List[Tuple[int, bytes]]:
        """Devuelve todos los frames COMPLETOS ya disponibles en el buffer interno (opcode:int,
        payload:bytes), consumiendolos. Frames parciales se quedan en el buffer para la
        siguiente llamada tras mas `feed()`."""
        frames: List[Tuple[int, bytes]] = []
        buf = self._buf
        while len(buf) >= 5:
            plen = struct.unpack(">i", buf[:4])[0]
            if plen < 0:
                raise ValueError("stream corrupto: longitud de frame negativa")
            total = 4 + 1 + plen
            if len(buf) < total:
                break
            op = buf[4]
            payload = buf[5:total]
            frames.append((op, payload))
            buf = buf[total:]
        self._buf = buf
        return frames


def build_help_invocation_body(*, locale: str = "en", encoding: str = "UTF-8") -> bytes:
    """Construye el cuerpo de la peticion `upload` para invocar el comando interno `help` -- un
    comando NO privilegiado, de solo lectura, parte de la funcionalidad INTENCIONAL del CLI
    (lista los comandos disponibles). Se usa unicamente para probar que el canal binario-sobre-
    HTTP funciona de extremo a extremo; no lleva ningun argumento `@fichero` ni intenta
    disparar CVE-2024-23897 (ver docstring del modulo -- decision deliberada de alcance)."""
    body = encode_utf_arg_frame(CliOp.ENCODING, encoding)
    body += encode_utf_arg_frame(CliOp.LOCALE, locale)
    body += encode_utf_arg_frame(CliOp.ARG, "help")
    body += encode_frame(CliOp.START)
    body += encode_frame(CliOp.END_STDIN)
    return body


def perform_cli_duplex_handshake(
    base_url: str, upload_body: bytes, *,
    connect_timeout: float = 8.0, read_timeout: float = 10.0,
    session_id: Optional[str] = None,
) -> Optional[Dict]:
    """Abre el canal full-duplex real del CLI de Jenkins (dos peticiones POST a
    `<base_url>/cli?remoting=false`, correlacionadas por la cabecera `Session`) y envia
    `upload_body` (ya construido con encode_frame/encode_utf_arg_frame) por el lado `upload`,
    leyendo los frames de respuesta (STDOUT/STDERR/EXIT) del lado `download`.

    Devuelve None si el objetivo no habla este protocolo (sin cabecera `Hudson-Duplex`, conexion
    rechazada, timeout) -- nunca lanza una excepcion sin capturar. Si el handshake tiene exito,
    devuelve {'frames': [(op:int, payload:bytes), ...], 'upload_status': int}."""
    import requests

    sid = session_id or str(uuid.uuid4())
    cli_url = base_url.rstrip("/") + "/cli?remoting=false"

    try:
        download_resp = requests.post(
            cli_url, headers={"Session": sid, "Side": "download"},
            stream=True, timeout=(connect_timeout, read_timeout))
    except requests.RequestException:
        return None

    if "Hudson-Duplex" not in download_resp.headers:
        download_resp.close()
        return None

    try:
        raw = download_resp.raw
        raw.read(1)  # byte 0x00 de handshake (ver Javadoc de FullDuplexHttpStream.getInputStream)

        try:
            up = requests.post(
                cli_url, headers={"Session": sid, "Side": "upload",
                                  "Content-type": "application/octet-stream"},
                data=upload_body, timeout=(connect_timeout, read_timeout))
        except requests.RequestException:
            return None

        reader = FrameReader()
        frames: List[Tuple[int, bytes]] = []
        deadline = time.time() + read_timeout
        while time.time() < deadline:
            try:
                chunk = raw.read(4096)
            except Exception:
                break
            if not chunk:
                break
            reader.feed(chunk)
            new_frames = reader.pop_frames()
            frames.extend(new_frames)
            if any(op == int(CliOp.EXIT) for op, _ in new_frames):
                break
        return {"frames": frames, "upload_status": up.status_code}
    finally:
        try:
            download_resp.close()
        except Exception:
            pass


def verify_jenkins_cli_duplex_handshake(
    source_dir: str, *,
    dockerfile_body: str = "", extra_files: Optional[dict] = None,
    docker_image: str = "",
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 600.0,
) -> WpVerifyResult:
    """Confirma que un lab Docker expone de verdad el CLI remoto de Jenkins sobre su transporte
    HTTP full-duplex real (`/cli?remoting=false`, framing PlainCLIProtocol) -- invocando el
    comando interno `help` y comprobando que llegan frames STDOUT/EXIT reales decodificables.

    Deja res.confidence='inconclusive' SIEMPRE (nunca 'confirmed' para CVE-2024-23897): esto
    SOLO prueba que el protocolo/transporte correcto esta expuesto, una condicion NECESARIA pero
    no suficiente para la vulnerabilidad -- la vulnerabilidad en si (expansion `@fichero` de
    args4j) no se intenta aqui, por decision deliberada de alcance (ver docstring del modulo)."""
    step = on_step or (lambda _m: None)
    res = WpVerifyResult()
    if not _docker_daemon_ok():
        res.available = False
        res.detail = "sin daemon Docker alcanzable"
        res.limitations.append("verificacion dinamica NO intentada: sin daemon Docker")
        return res

    boot = _bootstrap_generic_lab(
        source_dir, step, res, budget_s,
        dockerfile_body=dockerfile_body, extra_files=extra_files, docker_image=docker_image)
    if boot is None:
        return res
    lab, base_url, container = boot
    try:
        step(f"probando el handshake HTTP full-duplex del CLI de Jenkins contra {base_url} "
             f"(comando interno 'help', sin disparar CVE-2024-23897 -- ver limitations)...")
        result = perform_cli_duplex_handshake(base_url, build_help_invocation_body())
        res.evidence.update({"base_url": base_url, "contenedor": container})
        res.limitations.append(
            "verify_jenkins_cli_duplex_handshake SOLO confirma el transporte/protocolo del CLI "
            "remoto de Jenkins (HTTP full-duplex + framing PlainCLIProtocol) -- NO intenta el "
            "disparador real de CVE-2024-23897 (argumento '@fichero'), por decision deliberada "
            "de esta sesion (ver docstring de jenkins_cli_probe.py); nunca puede devolver "
            "confidence='confirmed' para esta CVE.")
        if result is None:
            res.detail = (f"{base_url}/cli?remoting=false no respondio con el handshake "
                          f"'Hudson-Duplex' esperado -- no es un CLI remoto de Jenkins "
                          f"alcanzable con este transporte, o el endpoint esta deshabilitado")
            return res
        frames = result["frames"]
        res.evidence["frames_recibidos"] = [(op, payload[:120].hex()) for op, payload in frames]
        stdout_frames = [p for op, p in frames if op == int(CliOp.STDOUT)]
        exit_frames = [p for op, p in frames if op == int(CliOp.EXIT)]
        if stdout_frames or exit_frames:
            res.confidence = "inconclusive"
            res.detail = (f"handshake PlainCLIProtocol real confirmado contra {base_url}: "
                          f"{len(stdout_frames)} frame(s) STDOUT, {len(exit_frames)} frame(s) "
                          f"EXIT -- el transporte/protocolo vulnerable esta expuesto, pero esto "
                          f"NO confirma CVE-2024-23897 en si (ver limitations)")
            step(f"handshake confirmado: {len(frames)} frame(s) totales recibidos del CLI real")
        else:
            res.detail = ("el canal full-duplex se abrio (cabecera Hudson-Duplex presente) pero "
                          "no se recibio ningun frame STDOUT/EXIT decodificable -- protocolo "
                          "distinto al esperado, o version del CLI incompatible con este codec")
        return res
    finally:
        try:
            lab.teardown()
        except Exception:
            pass
