<div align="center">

<img src="assets/logo.svg" alt="binoracle" width="120" height="120">

# binoracle

**Investigación de exploits CVE y reversing binario &mdash; generación de hipótesis autónoma, 100 % local, ningún dato sale de tu máquina**

[![Python](https://img.shields.io/badge/python-%3E%3D3.10-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Licencia: MIT](https://img.shields.io/badge/licencia-MIT-22C55E?style=for-the-badge)](../LICENSE)
[![Docs](https://img.shields.io/badge/docs-gh--pages-7C3AED?style=for-the-badge&logo=github&logoColor=white)](https://beafn28.github.io/binoracle/)
[![Ollama](https://img.shields.io/badge/LLM-Ollama%20local-F97316?style=for-the-badge)](https://ollama.com)
[![Docker](https://img.shields.io/badge/labs-Docker%20efimero-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com)

[English](../README.md) &middot; [Español](README.es.md) &middot; [Documentación](https://beafn28.github.io/binoracle/) &middot; [Arquitectura](assets/architecture.svg)

</div>

---

> **Aviso legal** &mdash; binoracle es una herramienta de investigación y educación.
> Todos los laboratorios CVE se ejecutan contra contenedores Docker que tu mismo aprovisionas localmente.
> No la uses contra sistemas que no sean tuyos o para los que no tengas autorización escrita explícita.

---

## Instalación

binoracle no está publicado en PyPI; se instala desde el repositorio clonado:

```bash
git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt           # openai, requests, docker, Pillow, markdown, bs4
curl -fsSL https://ollama.com/install.sh | sh && ollama pull qwen2.5-coder:7b

export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b
```

> **Pillow** (`pip install Pillow`) es necesario para generar las capturas de terminal y HTTP en los informes HTML (`scripts/gen_screenshots.py`). Ya está incluido en `requirements.txt`.

---

## Dos motores, una herramienta

<table>
<tr>
<th width="50%">Motor CVE</th>
<th width="50%">Motor RE Binario</th>
</tr>
<tr>
<td valign="top">

Dale a binoracle un identificador de CVE. Obtiene el descriptor de NVD, se lo pasa a **Qwen 2.5 Coder 7B local** (via Ollama), que genera hipótesis de exploit de forma autónoma &mdash; por defecto, a partir solo de la descripción de NVD, sin pistas del analista. Luego levanta un laboratorio Docker Compose efímero, lanza el PoC contra él, captura capturas de pantalla con Playwright en cada paso y escribe un informe HTML estructurado en disco.

```bash
binoracle cve CVE-2025-27516
binoracle cve CVE-2025-27516 --lang es --html ./informe.html
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334
```

</td>
<td valign="top">

Dale a binoracle un binario. Ejecuta análisis estático y dinámico (ELF, PE, Mach-O, APK, WASM, Go, Rust, .NET, JS, EVM, SQLite), selecciona la técnica de exploit adecuada, genera un script pwntools funcional e informa de las mitigaciones y estrategias de bypass.

```bash
binoracle triage           ./binario
binoracle autopwn          ./binario
binoracle rop              ./binario
binoracle exploit-skeleton ./binario
binoracle view             ./binario
```

</td>
</tr>
</table>

---

## Motor CVE

![Flujo del motor CVE](assets/cve-flow.svg)

```
NVD  -->  LLM local  -->  hipótesis  -->  lab Docker  -->  PoC  -->  informe HTML
          Qwen 2.5      sin pistas     entorno efímero  Playwright   solo en disco
```

Por defecto, el LLM recibe únicamente la descripción cruda de NVD y genera la hipótesis de exploit a partir de eso solo. Flags opcionales (`--source`, `--endpoint`, `--vuln-class`, `--params`, `--sqli-param`, ...) permiten aportar detalles conocidos cuando la hipótesis autónoma necesita un empujón, y el modo HUECO (más abajo) va más allá todavía, leyendo el código fuente vulnerable real cuando no existe exploit público.

### Modo HUECO (CVEs 0-day sin PoC)

Cuando un CVE **no tiene exploit público**, binoracle entra en modo HUECO:

1. **Extracción de parámetros desde la descripción de NVD** — patrones como `via the 'source' parameter` fijan automáticamente `sqli_param`/`path_param`/`url_param` antes de cualquier análisis estático
2. **Análisis de taint extendido** — ventana de retroceso de 50 líneas (frente a 15 anteriormente); backtrack de variables PHP (`$var = $_GET['x']` → sink que usa `$var` → parámetro detectado)
3. **Análisis de código por el LLM** — lee el código fuente vulnerable real, pide `endpoint`, `sqli_param`, `payload_hint` con `max_tokens=1800`
4. **PoC desarrollado** — incluso sin verificación dinámica, genera un script completo listo para shell a partir de la hipótesis del LLM

Nuevos candidatos HUECO se descubren a diario via `scripts/daily_scout.py` (feeds de NVD + OSV, CVSS ≥ 7.5).

### Cobertura de vulnerabilidades

| Clase | Ecosistemas | Auto PoC |
|-------|------------|----------|
| SSTI | Jinja2, Twig, Smarty | si |
| SQLi (GET / POST / JSON / cabecera) | Python, Ruby, PHP, Java | si |
| Path traversal / LFI | Python, Ruby, Node, httpd | si |
| RCE / inyección de comandos | Python, Ruby, Node | si |
| XSS (reflejado / almacenado) | Python, Node | si |
| SSRF | Python, Node | si |
| XXE | Java / Maven | si |
| Deserialización | Java, Ruby (Marshal) | si |
| Bypass de autenticación / IDOR | Python, Ruby, Node | si |
| Subida de ficheros / webshell | Python | si |
| Redirección abierta | Python, Ruby, Node | si |
| CSRF | Python, Ruby | si |
| Plugins WordPress (100+) | WP Docker | si |
| Extensiones Joomla | Joomla Docker | si |
| Módulos Drupal | Drupal Docker | si |
| Apache httpd | httpd Docker | si |
| Spring / Struts / Log4j | Maven | si |
| Paquetes PHP Composer | PHP Docker | si |
| npm / Node.js / Next.js | Node Docker | si |
| Gems Ruby (Rails, Rack, Sinatra) | Ruby Docker | si |

---

## Motor RE Binario

### Técnicas de exploit

| Categoría | Técnicas |
|-----------|----------|
| Stack | ret2win, ret2libc, ret2plt, ret2csu, SROP (x86-64 / x86-32 / aarch64), stack pivot |
| Heap | tcache dup, fastbin dup, UAF, double-free, House-of-Force, House-of-Spirit, House-of-Orange, House-of-Mind, large-bin attack, unsafe-unlink, Botcake |
| Format string | escritura arbitraria con %n, sobrescritura GOT, fuga de canary, fuga de PIE |
| Bajo nivel | shellcode (NX off), limpieza de bad-chars, IO_FILE, DL-resolve, secuestro GOT |
| Bypass de canary | fuga + reutilización, fuerza bruta en fork |
| Bypass de PIE | sobrescritura parcial, cadena de fugas |

### Formatos soportados

| Formato | Backends |
|---------|----------|
| ELF (x86-64 / x86 / ARM / MIPS / RISC-V) | radare2, pyelftools, pwntools, angr, pwndbg |
| PE / PE+ (Windows) | pefile, LIEF, radare2 |
| Mach-O (macOS / iOS) | LIEF, radare2 |
| APK / DEX (Android) | apktool, jadx, androguard |
| Ensamblados .NET | dnlib, ILSpy |
| Binarios Go | go-dis, recuperación de símbolos |
| Binarios Rust | LIEF + demangling de símbolos |
| Módulos WASM | wabt, binaryen |
| Bytecode EVM | pyevmasm |
| SQLite | volcado de esquema + datos |

---

## Informes

Cada investigación CVE y cada análisis binario genera un informe HTML autocontenido:

| Sección | Contenido |
|---------|-----------|
| Resumen ejecutivo | Puntuación CVSS, severidad, componente afectado |
| Hipótesis | Cadena de razonamiento completa del LLM |
| Laboratorio | Especificación Docker Compose, versiones de servicios |
| 05 — Capturas de evidencia | Capturas de pantalla PNG de terminal + HTTP en cada paso (generadas automáticamente via Pillow cuando no hay capturas en vivo) |
| 06 — Capturas HTTP | Bloques de petición/respuesta estilo Burp para cada paso de explotación |
| 07 — Análisis técnico | Análisis específico por clase: SSTI (cadena de escape del sandbox Jinja2), SSRF (loopback + pivote a metadata de nube), DoS (crash/ECONNRESET), inyección de comandos (bypass de salto de línea + `id`), SQLi (error/boolean/union/time-based) |
| Logs | Timeline completo de eventos del laboratorio Docker, payloads y pasos de verificación |
| PoC | Código completo curl / Python |
| Remediación | Guía de corrección específica con ejemplos de código |

Los informes se guardan en `binoracle_batch_reports/` como un par `.json` + `.md` por CVE, escritos automáticamente por `binoracle investigate` / `investigate-batch` — no hace falta un paso de generación aparte. El índice ordenable/filtrable de CVEs vive en la interfaz web local (`binoracle web`), no como fichero estático.

```bash
binoracle cve CVE-2025-27516
binoracle cve CVE-2025-27516 --html ./informes/CVE-2025-27516.html
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334 --html-dir ./informes/
```

---

## Integración MCP

binoracle funciona como servidor MCP, exponiendo el kit completo (120+ herramientas) a cualquier cliente compatible.

```bash
binoracle mcp
```

```json
{
  "mcpServers": {
    "binoracle": {
      "command": "binoracle",
      "args": ["mcp"]
    }
  }
}
```

<details>
<summary>Todas las herramientas MCP</summary>

`triage` `hunt` `investigate_cve` `cve_chain` `primitives` `rop_arsenal` `one_gadget` `autopoc` `autopwn` `autofastbindup` `autoheap` `autohof` `autohos` `autohoe` `autohomind` `autobotcake` `autoiofile` `autounsafeunlink` `autolargebin` `autocanary` `autocsu` `autodlresolve` `autosrop` `autopivot` `kernel_exploit_chain` `firmware_analyze` `libfuzzer_corpus` `finetune_dataset` `regression_diff` `inspect_elf_layout` `inspect_pe` `inspect_macho` `inspect_apk` `inspect_dotnet_assembly` `inspect_wasm_artifact` `inspect_sqlite_database` `inspect_evm_bytecode` `inspect_java` `inspect_javascript` `inspect_go_binary` `inspect_rust_binary` `scan_iocs` `scan` `dynamic_adb` `dynamic_frida` `dynamic_browser` `jeb_connect` `ida_connect` `hopper_connect` `kb_search` `verify_reconstruction` y mas

</details>

---

## Referencia de comandos

Cada fila es un subcomando real `binoracle <comando>`, verificado contra `binoracle/cli.py`. Ejecuta `binoracle help` para la vista de conjunto completa y organizada de todos los comandos.

| Comando | Descripción |
|---------|-------------|
| `doctor` | Muestra la disponibilidad de oráculos + LLM |
| `triage` | Hechos verificados + mitigaciones, símbolos, importaciones, secciones (sin necesitar modelo) |
| `analyze` | Todo en uno: da una fuente `.c` o un binario, obtén el informe completo |
| `audit` | El LLM local audita Y explota el binario de forma autónoma |
| `hunt` | Encuentra + verifica vulnerabilidades |
| `primitives` | Razona sobre la primitiva de explotación más probable |
| `gadgets` | Busca gadgets ROP |
| `arsenal` | Arsenal ROP: mejor gadget por registro de argumento, syscall, pivot, write, ret2csu, one_gadget |
| `rop` | Construye una cadena ROP (ret2libc / execve) con pwntools |
| `exploit-skeleton` | Genera un esqueleto pwntools para un objetivo autorizado |
| `autopoc` | Genera + verifica automáticamente un exploit ret2win en sandbox |
| `autopwn` | Prueba combinaciones de explotación de forma autónoma y verifica |
| `fmtstring` | Ayudante de fuga/escritura por format string (infoleak) |
| `shellcode` | Genera shellcode (execve /bin/sh, cat) con pwntools |
| `fuzz` | Genera un harness de fuzzing (libFuzzer), o lanza AFL con `--run` |
| `dynamic` | Análisis en tiempo de ejecución: dispositivo adb / frida / navegador en vivo (solo objetivos autorizados) |
| `diff` | Patch-diff entre dos binarios (análisis N-day) |
| `verify` | Verifica alcanzabilidad de forma determinista con angr |
| `view` | Construye un informe HTML interactivo y lo abre en el navegador |
| `cve` | Shortcut: investigación CVE autónoma completa, un CVE a la vez |
| `investigate` | Agente de investigación de explotación guiado por LLM: razona + desarrolla + verifica |
| `investigate-batch` | Ejecuta varios `investigate` en paralelo (concurrencia acotada) |
| `scan` | Escaneo de seguridad estático + auditoría de dependencias + estrategias de prueba CVE |
| `kernel-exploit` | Genera un esqueleto de exploit de kernel (ret2usr, UAF, dirty-pipe, ...) |
| `firmware` | Analiza imágenes de firmware (UEFI, SquashFS, JFFS2, uImage, flash en crudo) |
| `cve-chain` | Ejecuta una cadena multi-CVE (RCE web -> escalada de privilegios local) |
| `finetune` | Exporta un dataset de fine-tuning LoRA (JSONL) + script de entrenamiento |
| `secrets` | Escanea cualquier artefacto en busca de IOCs/secretos embebidos |
| `apk` / `dotnet` / `wasm` / `sqlite` / `evm` / `elf` / `pe` / `macho` / `js` / `go` / `rust` | Inspección estática por formato |
| `mcp` | Inicia el servidor MCP (stdio) |
| `web` | Inicia la interfaz web de verificación de CVEs |
| `serve` | Inicia el dashboard de análisis local |

---

## Arquitectura

![Arquitectura binoracle](assets/architecture.svg)

---

## Corpus de práctica

40+ binarios vulnerables para practicar explotación local:

```bash
samples/build.sh                                # compilar con Docker o gcc
binoracle autopwn samples/bin/ret2libc
binoracle autopwn samples/bin/tcache_dup
binoracle autopwn samples/bin/house_of_orange
binoracle autopwn samples/bin/format_string
```

Cobertura: ret2win, ret2libc, SROP, tcache dup, fastbin dup, UAF, sobrescritura GOT por format string, fuga de canary, fuga de PIE, cadena CSU, DL-resolve, heap botcake, house-of-orange, unsafe-unlink, stack pivot, IO_FILE, callhijack, dlresolve32.

---

## Configuración

```bash
# LLM local via Ollama (recomendado, 100 % offline)
export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b

# Backend en la nube compatible con OpenAI (opcional)
export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=https://api.openai.com/v1
export BINORACLE_API_KEY=sk-...
export BINORACLE_MODEL=gpt-4o-mini

# Idioma del informe
export BINORACLE_LANG=es    # por defecto: es
```

**Dependencias**

```bash
pip install -r requirements.txt    # instala todos los paquetes requeridos

# requirements.txt incluye:
# openai>=1.0.0       — backend del LLM
# requests>=2.31.0    — consultas a NVD y verificación HTTP
# docker>=7.0.0       — gestión de laboratorios efímeros
# Pillow>=10.0.0      — generación de capturas PNG de terminal/HTTP
# markdown>=3.5       — renderizado de informes markdown
# beautifulsoup4      — web scraping
# lxml                — parsing HTML/XML
```

Los oráculos de análisis del pipeline de RE binaria (pwntools, angr, capstone, Playwright, pyelftools...) se instalan desde el repositorio clonado, como extras opcionales declarados en `pyproject.toml`:

```bash
pip install -e ".[elf]"         # pyelftools
pip install -e ".[pwn]"         # pwntools + capstone (ROP / shellcode / SROP)
pip install -e ".[symbolic]"    # angr
pip install -e ".[screenshots]" # Playwright
pip install -e ".[all]"         # todo
```

**Requisitos del sistema**

| | Mínimo | Recomendado |
|-|--------|-------------|
| Python | 3.10 | 3.12 |
| RAM | 8 GB | 16 GB |
| Docker | 20.x | 25.x |
| Ollama | 0.3 | latest |
| GPU | &mdash; | 8 GB VRAM |

---

## Capacidades de un vistazo

- Pipeline CVE autónomo: descripción de NVD -> hipótesis del LLM local -> laboratorio Docker efímero -> PoC -> informe HTML
- Funciona sobre un LLM local via Ollama (Qwen 2.5 Coder 7B por defecto); un backend en la nube compatible con OpenAI está soportado como alternativa opcional
- Laboratorios Docker Compose efímeros, aprovisionados por CVE y destruidos después
- Evidencia en PNG de terminal + HTTP en cada informe (generada automáticamente via Pillow cuando no hay captura en vivo)
- Scaffolding de laboratorio WordPress / Joomla / Drupal / Apache httpd cubriendo 100+ plugins/módulos conocidos
- Servidor MCP que expone 120+ herramientas a cualquier cliente compatible
- Análisis estático de ELF, PE, Mach-O, APK, .NET, WASM, EVM, SQLite, Go, Rust y JS/Electron
- Operación 100 % offline cuando se configura contra un backend Ollama local (sin backend en la nube configurado)
- Generación de cadenas de exploit stack / heap / format string / SROP y síntesis de cadenas ROP
- Decompilación multi-backend (radare2, angr, pwndbg) con explicaciones de funciones ancladas al LLM
- Corpus de práctica de 40+ binarios intencionalmente vulnerables incluido localmente

---

## Hoja de ruta

- [x] Generador de esqueletos de exploit de kernel (ret2usr, UAF en drivers, dirty-pipe, modprobe_path, msg_msg, seq_operations, io_uring) — `binoracle kernel-exploit <CVE-ID>` produce una plantilla de exploit a partir de la primitiva detectada, no una cadena completa pre-verificada
- [x] Análisis estático de firmware (UEFI, SquashFS, JFFS2, uImage, flash en crudo) — `binoracle firmware <imagen>`
- [x] Corpus LibFuzzer sembrado desde el PoC + descripción NVD de un CVE — `binoracle cve-corpus <CVE-ID>`
- [x] Cadenas multi-CVE (RCE web -> escalada de privilegios local) — `binoracle cve-chain <CVE-A> <CVE-B>`; cada etapa es una investigación CVE ejecutada y verificada de forma independiente, secuenciada por heurísticas de rol
- [x] Puntuación por vector CVSS v4.0, integrada en todos los informes HTML
- [x] Puente Burp Suite MCP — flag `--burp-mcp-url` en `investigate` / `investigate-batch` / `investigate-watch`
- [x] Puente al decompilador JEB (Android nativo) — `binoracle jeb` se conecta a un servidor JEB MCP externo que el usuario arranca, via `BINORACLE_JEB_MCP_URL`; no incluye JEB en sí
- [ ] Distribución de checkpoints de modelo fine-tuneado — `binoracle finetune` hoy exporta un dataset de fine-tuning LoRA (JSONL) y un script de entrenamiento; todavía no produce ni distribuye un checkpoint ya entrenado

---

## Contribuir

```bash
git clone https://github.com/beafn28/binoracle
cd binoracle && pip install -e ".[all]" && pre-commit install
```

Consulta [CONTRIBUTING.md](../CONTRIBUTING.md) para las directrices de contribución.

---

## Licencia

MIT &copy; 2026 Beatriz Fresno Naumova

---

<div align="center">

[Documentación](https://beafn28.github.io/binoracle/) &middot; [Issues](https://github.com/beafn28/binoracle/issues) &middot; [English](../README.md)

</div>
