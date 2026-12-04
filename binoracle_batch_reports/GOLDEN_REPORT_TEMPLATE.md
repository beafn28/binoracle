<!--
================================================================================
GOLDEN REPORT TEMPLATE -- binoracle
================================================================================
Estado: PROPUESTO para aprobacion del usuario. NO ha sido aprobado todavia.
Generado por: auditoria tecnica exhaustiva de los 90 informes CVE existentes en
este directorio (2026-12-04).
Base real: binoracle_batch_reports/CVE-2021-41773.md, el unico informe que, tras
revisar los 90, cumple TODOS los requisitos sin ninguna excepcion (hipotesis del
LLM separada de la verificacion real; evidencia real con canario plantado y
comprobado contra un laboratorio efimero en vivo; PoC marcado explicitamente
como plantilla NO ejecutada; ausencia de captura de pantalla explicada con
honestidad en vez de omitida en silencio; recomendaciones especificas a la
clase de vulnerabilidad, no genericas).

COMO USAR ESTE FICHERO:
Cada seccion del informe de abajo va seguida de un bloque
  > NOTA DEL AUDITOR: ...
explicando POR QUE esa seccion existe, que debe contener como minimo, y que
la hace fallar si se usa como vara de medir contra la que comparar los demas
informes. Al usar este fichero como plantilla real para regenerar un informe,
los bloques "NOTA DEL AUDITOR" se eliminan -- son documentacion del patron,
no parte del informe final.

Este fichero NO sustituye ningun informe existente ni dispara ninguna
reescritura masiva. Es la referencia que debe aprobarse ANTES de iniciar la
Fase 7 (estandarizacion masiva) descrita en la auditoria completa.
================================================================================
-->

## Investigacion de explotacion: CVE-2021-41773

> NOTA DEL AUDITOR -- Titulo: siempre "Investigacion de explotacion: <CVE-ID>"
> (o "Exploitation investigation" en EN). Ni mas ni menos. No usar el nombre
> del producto en el titulo (eso va en la descripcion de abajo) para que el
> encabezado sea grepeable de forma uniforme en los 90+ informes.

### Resumen ejecutivo
| Campo | Valor |
|---|---|
| Severidad | CVSS 9.8 (CRITICAL) |
| Clase de vulnerabilidad | path-traversal |
| Estado | VERIFICADO en sandbox |
| Publicada (NVD) | 2021-10-05 |
| Vector CVSS | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` |
| Impacto | Lectura (y a veces escritura) de ficheros arbitrarios fuera del directorio previsto, incluyendo configuracion con credenciales. |

A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49. [...]

- Estado exploit publico: existe
- PoC publico leido: [https://github.com/Vulnmachines/cve-2021-41773](https://github.com/Vulnmachines/cve-2021-41773) -- los datos de abajo vienen del exploit YA publicado, no solo de una hipotesis del LLM a partir del resumen de la CVE
- Clase: path-traversal

> NOTA DEL AUDITOR -- Resumen ejecutivo: es la UNICA seccion que debe poder
> leerse sola, fuera de contexto (pegada en un ticket o un email), y seguir
> siendo correcta. Reglas obligatorias:
> 1. El campo **Estado** es el campo mas importante de todo el informe y DEBE
>    ser uno de exactamente estos cinco valores (o su traduccion EN):
>    - `VERIFICADO en sandbox` -- SOLO si `verified=true` en el JSON y existe
>      evidencia real (ver seccion "Evidencia real de la ejecucion").
>    - `intentado, no confirmado` -- hubo intento de verificacion dinamica
>      pero no produjo una confirmacion (equivale a PARTIALLY VERIFIED/FAILED
>      segun el caso).
>    - `no verificado dinamicamente` -- no se llego siquiera a intentar
>      (equivale a NOT VERIFIED/BLOCKED).
>    Auditoria 2026-12-04: se encontraron 3 informes (CVE-2024-9933,
>    CVE-2026-129502, CVE-2026-130647) donde este campo en el .md dice
>    "no verificado dinamicamente" mientras el .json de la MISMA CVE dice
>    `verified: true` -- el .md habia quedado desincronizado tras un parche
>    posterior al JSON. Antes de aprobar CUALQUIER informe, se debe comprobar
>    que Estado (.md) y `verified` (.json) sean consistentes.
> 2. **Estado exploit publico** debe decir explicitamente si el LLM tenia un
>    PoC publico real para leer o si trabajo solo con el resumen de la CVE --
>    esto cambia radicalmente cuanto hay que confiar en la hipotesis de abajo.

### Impacto

> **[ALTO]** Lectura (y a veces escritura) de ficheros arbitrarios fuera del directorio previsto, incluyendo configuracion con credenciales.

> NOTA DEL AUDITOR -- Impacto: una frase, en lenguaje de negocio (que puede
> hacer un atacante, no que CWE es), con la etiqueta de severidad
> ([CRITICO]/[ALTO]/[MEDIO]/[BAJO]) coherente con el CVSS del resumen.

### Investigacion del LLM (hipotesis)
- **strategy**: La vulnerabilidad CVE-2021-41773 permite a un atacante realizar un ataque de subida de ruta [...]
- **affected_version**: 2.4.49
- **http_method**: GET
- **endpoint**: /uploads/
- **parameters**: URL_PATH
- pasos:
  1. Identificar los directorios configurados por Alias-like directives [...]
  2. [...]

> NOTA DEL AUDITOR -- Investigacion del LLM: esta seccion es, por diseno,
> una HIPOTESIS, nunca un hecho comprobado. Debe quedar textualmente separada
> de la seccion de verificacion real (ver mas abajo) para que nadie confunda
> "el modelo propuso esto" con "esto se comprobo". Regla innegociable del
> proceso de auditoria: no confundir codigo/estrategia ESCRITA por el LLM con
> algo PROBADO. Esta seccion puede y debe sobrevivir intacta incluso cuando
> `verified=false` -- es legitimo documentar la hipotesis aunque no se haya
> podido confirmar.

### Codigo fuente
- obtenido (local-dir, version ?): `/tmp/apache_httpd_lab_2_4_49`

> NOTA DEL AUDITOR -- Codigo fuente: declara de donde vino el codigo que se
> uso para montar el laboratorio de verificacion (git/local-dir/zip/no
> obtenido). Si dice "no obtenido", la seccion de blockers DEBE explicar por
> que (fallo de red, tag/branch inexistente, etc.) con el mensaje de error
> real de la herramienta, nunca una frase generica como "no disponible".

> **EXPLOIT VERIFICADO** (sandbox): PATH TRAVERSAL confirmado: la peticion con URL_PATH='%2e%2e/%2e%2e/%2e%2e/%2e%2e/tmp/binoracle_canary_b4db99ff.txt' devolvio el secreto exacto plantado en /tmp/binoracle_canary_b4db99ff.txt (dentro del contenedor del objetivo)

> NOTA DEL AUDITOR -- Esta linea es la frase de veredicto. DEBE:
> 1. Nombrar la tecnica de verificacion exacta (canario plantado, confirm_string,
>    segundo login que confirma password, etc.) -- nunca una frase vacia.
> 2. Citar el valor REAL observado (el canario concreto, el string encontrado,
>    el codigo de estado), no una descripcion abstracta.
> Auditoria 2026-12-04: en CVE-2024-34069, CVE-2026-130082 y CVE-2026-134694
> esta linea viene vacia (`inv.verified_detail == ""`) pese a `verified=true`
> -- es exactamente lo que la regla fundamental del proceso de auditoria
> prohibe ("nunca se puede declarar VERIFIED sin evidencia real Y VISIBLE").
> La evidencia puede existir en el JSON (en `dynamic_verify.detail` o en
> `attempt_evidence`) y aun asi el informe fallar esta regla, si esa evidencia
> nunca llega al texto que lee el humano.

### Evidencia real de la ejecucion
_Datos reales de la ejecucion que SE CONFIRMO de verdad -- no una plantilla. Si fue un laboratorio efimero (Docker), ya esta destruido: estas credenciales/rutas no abren nada, se muestran como prueba de que el flujo corrio de verdad, no que se simulo._
- **Peticion enviada**: `GET /uploads/`
- **Codigo de respuesta**: 200
- **Parametro/payload que confirmo la vulnerabilidad**: `?` = `%2e%2e/%2e%2e/%2e%2e/%2e%2e/tmp/binoracle_canary_b4db99ff.txt`
- **Canario (fichero/secreto)**: `/tmp/binoracle_canary_b4db99ff.txt` -- `d32f3000d32f3000d32f3000d32f3000`

_(sin captura de pantalla: Playwright no esta disponible en este contenedor -- la evidencia textual de arriba, el payload/password/status code reales, es igualmente valida sin ella)_

> NOTA DEL AUDITOR -- Evidencia real: es el corazon del informe y la seccion
> que la regla "no inventar evidencias/ejecuciones/resultados" protege mas
> directamente. Reglas:
> 1. Debe mostrar datos CONCRETOS y especificos de la clase de vulnerabilidad
>    (canario, confirm_string, password confirmada por segundo login, etc.),
>    no una tabla vacia con solo el disclaimer.
>    Auditoria 2026-12-04: la funcion que construye esta tabla
>    (`cve_agent.py`, bloque ~L24863-24914) solo reconoce un conjunto cerrado
>    de formas de `evidence` (las de wpverify.py principalmente). Cuando un
>    verificador usa nombres de campo distintos (p.ej. `debugger_endpoint`/
>    `code_executed`/`canary` en vez de `run_cmd`/`canary_name`), la tabla
>    queda vacia aunque el JSON SI tenga evidencia real -- visto en vivo en
>    CVE-2024-34069. Se recomienda anadir un fallback generico que vuelque
>    cualquier par clave:valor no reconocido en vez de omitirlo en silencio.
> 2. Si no hay captura de pantalla, la ausencia se explica siempre con la
>    razon tecnica real (en este proyecto: Playwright no disponible en el
>    contenedor), nunca se omite en silencio. Esto NO es una violacion de la
>    regla de evidencia -- es exactamente lo que la regla exige: declarar
>    honestamente la limitacion.
> 3. Si el laboratorio fue efimero y ya no existe, decirlo explicitamente
>    (como aqui) para que nadie intente reutilizar la ruta/credencial como si
>    fuera un objetivo real y vivo.
> 4. Esta seccion NUNCA debe coexistir con un `blockers` que diga que la
>    verificacion fallo. Auditoria 2026-12-04: CVE-2026-130082 tiene
>    `verified: true` + esta seccion + un `blockers` que dice literalmente
>    "verificacion dinamica intentada pero no confirmada: el objetivo arranco
>    pero ningun puerto publicado respondio HTTP a tiempo" -- las dos cosas
>    juntas en el mismo informe son una contradiccion que invalida el informe
>    completo (REJECTED), no una limitacion aceptable.

### PoC desarrollado (HTTP / curl)
```bash
#!/usr/bin/env bash
# =============================================================================
# binoracle PoC  |  Clase: PATH-TRAVERSAL
# CVE-ID : CVE-2021-41773
# AVISO  : SOLO para objetivos AUTORIZADOS (laboratorio propio, engagement con
#          alcance firmado, o CTF). Nunca contra sistemas de terceros.
# ESTADO : Plantilla generada por LLM -- NO ejecutada por binoracle.
#          Rellena BASE_URL y los TODO antes de lanzarlo.
# =============================================================================
set -euo pipefail
# [... script completo, ver CVE-2021-41773.md para el contenido integro ...]
```

> NOTA DEL AUDITOR -- PoC desarrollado: SIEMPRE debe llevar la etiqueta
> literal `ESTADO : Plantilla generada por LLM -- NO ejecutada por binoracle.`
> Esta es la linea que, en los 90 informes auditados, nunca se encontro
> violada: ningun informe presenta este script como "ejecutado" cuando no lo
> fue. Mantener esta disciplina es no negociable -- confundir "codigo escrito"
> con "codigo probado" es una de las reglas explicitamente prohibidas del
> proceso de auditoria, y este proyecto la cumple de forma consistente en
> la muestra revisada. El PoC real-y-ejecutado vive SOLO en la seccion
> "Evidencia real de la ejecucion" de arriba, contra el laboratorio efimero
> interno -- nunca en este script bash.

### Recomendaciones
1. Actualizar Apache a la version mas reciente disponible (version afectada identificada: 2.4.49), comprobando en el changelog/advisory del proveedor que corrige esta CVE concreta -- es la mitigacion mas directa cuando la vulnerabilidad esta en un componente de terceros.
2. Resolver la ruta final y verificar que sigue dentro del directorio base permitido (comparacion de ruta canonica, no solo filtrar '../'); usar un identificador indirecto (ID de base de datos) en vez del nombre de fichero real cuando sea posible.
3. Si actualizar no es viable de inmediato, valorar una regla de WAF/mitigacion temporal especifica para el patron de ataque mientras se despliega el parche, y restringir el acceso al endpoint afectado a quien realmente lo necesite.

> NOTA DEL AUDITOR -- Recomendaciones: siempre 3, siempre en este orden
> (parche especifico -> fix estructural de la causa raiz -> mitigacion
> temporal/WAF) y siempre especificas a la clase de vulnerabilidad real
> (path-traversal aqui), nunca genericas tipo "siga buenas practicas de
> seguridad". Esta es otra regla que se cumple de forma consistente en toda
> la muestra revisada.

_El LLM propone e investiga; el sandbox decide lo VERIFICADO. Solo objetivos autorizados / CTF / research._

> NOTA DEL AUDITOR -- Pie de pagina: aparece, textualmente igual, en todos
> los informes. Resume en una frase la disciplina completa del proyecto:
> el LLM nunca decide por si solo que algo esta verificado.

<!--
================================================================================
CHECKLIST DE APROBACION DE UN INFORME CONTRA ESTA PLANTILLA
(usar esta lista durante la Fase 7 -- estandarizacion masiva, y durante
cualquier auditoria futura; NO ejecutar la Fase 7 sin aprobacion explicita
del GOLDEN REPORT por parte del usuario)
================================================================================
[ ] 1. El campo "Estado" del .md es uno de los 3 valores canonicos y es
       CONSISTENTE con el campo `verified` del .json de la misma CVE.
[ ] 2. Si Estado = "VERIFICADO en sandbox": la linea "EXPLOIT VERIFICADO"
       tiene contenido real y especifico (no vacia).
[ ] 3. Si Estado = "VERIFICADO en sandbox": la seccion "Evidencia real de la
       ejecucion" tiene al menos una fila con un dato concreto (canario,
       confirm_string, codigo de respuesta, payload ganador) -- no solo el
       disclaimer.
[ ] 4. Ninguna seccion de evidencia-real coexiste con un `blockers` que
       describa un fallo de la MISMA verificacion dinamica.
[ ] 5. Si no hay captura de pantalla, se explica honestamente el motivo
       tecnico (no se omite en silencio).
[ ] 6. El bloque de PoC esta etiquetado "Plantilla generada por LLM -- NO
       ejecutada por binoracle" si y solo si no se ejecuto de verdad.
[ ] 7. La hipotesis del LLM esta separada textualmente de la verificacion
       real (secciones distintas, nunca mezcladas).
[ ] 8. Las recomendaciones son especificas a la clase de vulnerabilidad real,
       no genericas.
[ ] 9. El .json y el .md de la misma CVE existen ambos (no hay pares rotos).
[ ] 10. El campo `confidence` de nivel superior del .json esta poblado
        cuando `verified: true` (no solo dentro de `dynamic_verify`).
================================================================================
-->
