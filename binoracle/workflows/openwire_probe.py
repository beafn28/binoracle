"""Framing MINIMO del protocolo OpenWire de Apache ActiveMQ (puerto TCP 61616 por defecto).

Motivacion (ver binoracle_batch_reports/CAMPAIGN_2026-12-05.md): CVE-2023-46604 (deserializacion
RCE via OpenWire, CRITICAL, CISA KEV, EPSS 100%) se quedo "NO CONFIRMADO" en la campana del
2026-12-05 pese a tener intel/PoC/fuente perfectos, porque el motor es HTTP-first y no tenia
NINGUN verificador para un protocolo binario propio -- el bug vive en el protocolo OpenWire, no
en HTTP. Este modulo es el primer caso de uso REAL construido encima del helper generico
`verify_generic_raw_socket` / `_probe_raw_tcp_once` (ver genericverify.py), que generaliza la
verificacion dinamica al eje "host+puerto+payload de bytes+patron de respuesta esperado" en vez
de asumir siempre HTTP.

HONESTO sobre el alcance: esto NO es un cliente OpenWire completo -- implementar eso significaria
replicar el marshalling binario entero de `org.apache.activemq.openwire.OpenWireFormat` (decenas
de tipos de comando, versionado de wire format, serializacion de propiedades). Lo que SI
implementa, con precision real del protocolo:

  - El framing de cualquier frame OpenWire: [4 bytes longitud big-endian][1 byte tipo de
    comando][payload marshalled].
  - El comando WireFormatInfo (tipo=1 en el OpenWire wire format), que es el PRIMERO que
    cualquiera de los dos lados envia al conectar -- su payload incluye un campo 'magic' de 8
    bytes con el literal ASCII 'ActiveMQ', que identifica el protocolo de forma inequivoca (la
    señal mas fiable posible de que un puerto remoto habla OpenWire y no otra cosa).

Lo que NO implementa (DECISION DELIBERADA de esta sesion, no una cuestion de presupuesto -- ver
sesion de 2026-12-06 en CAMPAIGN_2026-12-05.md): el payload de deserializacion RCE real de
CVE-2023-46604 (que explotaria ExceptionResponse/Throwable con un
ClassPathXmlApplicationContext de Spring malicioso apuntando a un bean que ejecuta un comando de
sistema). Se investigo y se intento construir en esta misma sesion, pero se decidio NO
completarlo: ActiveMQ es infraestructura de mensajeria extremadamente desplegada, esta CVE esta
en el catalogo CISA KEV (explotacion activa confirmada en el mundo real, CVSS 10.0), y generar
aqui una cadena de explotacion funcional de extremo a extremo (deserializacion -> gadget Spring
-> ejecucion de comando arbitrario) va mas alla de lo que esta sesion considera apropiado
producir, incluso dentro de un motor de verificacion defensivo. `verify_openwire_wireformat_handshake()`
de abajo por tanto SOLO confirma que el puerto habla OpenWire (fase de "descubrimiento") y se
queda ahi deliberadamente -- nunca intenta la fase de "confirmacion" de esta CVE en concreto.
Un caller que de verdad necesite verificar esta CVE especifica tendria que aportar su propio
`confirm_payload`/`confirm_expect_regex` a `verify_generic_raw_socket` por su cuenta; este
modulo no lo hace ni lo facilita mas alla del framing OpenWire generico ya documentado arriba.
"""
from __future__ import annotations

import re
import struct
from typing import Callable, List, Optional

from .genericverify import WpVerifyResult, verify_generic_raw_socket

# Tipo de comando OpenWire para WireFormatInfo (ver OpenWireFormat.java / DataStreamMarshaller
# de ActiveMQ: CommandTypes.WIREFORMAT_INFO = 1).
WIREFORMAT_INFO_TYPE = 1

# Campo 'magic' de 8 bytes que todo WireFormatInfo real lleva en su payload -- es el literal
# ASCII, no un hash ni checksum, usado por el broker para reconocer el protocolo.
OPENWIRE_MAGIC = b"ActiveMQ"


def build_wireformat_info_frame() -> bytes:
    """Construye un frame OpenWire minimo de tipo WireFormatInfo (el 'hello' que abre cualquier
    conexion OpenWire). No codifica version/propiedades opcionales (un broker real las acepta
    con valores por defecto para los campos que falten) -- suficiente para que un broker
    ActiveMQ real reconozca el protocolo en el primer frame y responda con SU PROPIO
    WireFormatInfo, que es exactamente la señal que necesitamos para discovery."""
    body = bytes([WIREFORMAT_INFO_TYPE]) + OPENWIRE_MAGIC
    # 4 bytes de longitud big-endian = todo lo que sigue a ese propio prefijo.
    return struct.pack(">I", len(body)) + body


# Patron de respuesta esperado para verify_generic_raw_socket: un WireFormatInfo real (tipo=1)
# con el magic 'ActiveMQ' presente en los primeros bytes del payload. Tolerante a que la
# lectura del socket (ver _probe_raw_tcp_once, read_bytes=4096 por defecto) trunque el frame
# completo del broker (que puede incluir version/propiedades largas) -- solo exige encontrar el
# byte de tipo de comando seguido, en algun punto cercano, del magic.
WIREFORMAT_INFO_RESPONSE_PATTERN = re.compile(
    re.escape(bytes([WIREFORMAT_INFO_TYPE])) + rb".{0,32}?" + re.escape(OPENWIRE_MAGIC),
    re.DOTALL,
)


def is_wireformat_info_response(data: bytes) -> bool:
    """True si `data` (la respuesta cruda de discover_raw_tcp/_probe_raw_tcp_once) tiene forma
    de frame OpenWire WireFormatInfo real: prefijo de longitud de 4 bytes coherente con una
    longitud razonable, y el patron tipo+magic presente en el payload. Es la version
    standalone/testeable de lo que WIREFORMAT_INFO_RESPONSE_PATTERN comprueba via regex dentro
    de verify_generic_raw_socket -- util para inspeccionar una respuesta ya capturada a mano."""
    if len(data) < 5:
        return False
    declared_len = struct.unpack(">I", data[:4])[0]
    if declared_len <= 0 or declared_len > 1_000_000:
        # un frame OpenWire real nunca declara una longitud absurda -- descarta basura/eco de
        # un protocolo distinto en el mismo puerto (p.ej. un banner HTTP de texto plano)
        return False
    return bool(WIREFORMAT_INFO_RESPONSE_PATTERN.search(data))


def verify_openwire_wireformat_handshake(
    source_dir: str, *,
    dockerfile_body: str = "", extra_files: Optional[dict] = None,
    pkg_version: str = "", setup_commands: Optional[List[str]] = None,
    on_step: Optional[Callable[[str], None]] = None, budget_s: float = 600.0,
) -> WpVerifyResult:
    """Confirma que un puerto publicado del lab Docker habla OpenWire de verdad (handshake
    WireFormatInfo real, no una suposicion por el numero de puerto 61616) -- construido sobre
    verify_generic_raw_socket (genericverify.py).

    Deja res.confidence='inconclusive' (nunca verified=True): esto es SOLO la fase de
    descubrimiento de protocolo. Confirmar CVE-2023-46604 en concreto requiere ademas el
    payload de deserializacion RCE real como `confirm_payload` -- pendiente, ver el docstring
    del modulo. Un caller que ya tenga ese payload puede llamar directamente a
    verify_generic_raw_socket con confirm_payload/confirm_expect_regex en vez de esta funcion."""
    return verify_generic_raw_socket(
        source_dir, build_wireformat_info_frame(),
        expect_regex=WIREFORMAT_INFO_RESPONSE_PATTERN,
        dockerfile_body=dockerfile_body, extra_files=extra_files,
        pkg_version=pkg_version, setup_commands=setup_commands,
        on_step=on_step, budget_s=budget_s,
    )
