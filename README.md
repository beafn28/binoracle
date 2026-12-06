<div align="center">

<img src="docs/assets/logo.svg" alt="binoracle" width="140" height="154">

# binoracle

**Local CVE exploit research and binary reverse engineering — autonomous hypothesis generation, no data leaves your host**

[![Python](https://img.shields.io/badge/python-%3E%3D3.10-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-22C55E?style=for-the-badge)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-gh--pages-7C3AED?style=for-the-badge&logo=github&logoColor=white)](https://beafn28.github.io/binoracle/)
[![Ollama](https://img.shields.io/badge/LLM-Ollama%20local-F97316?style=for-the-badge)](https://ollama.com)
[![Docker](https://img.shields.io/badge/labs-Docker%20ephemeral-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com)

</div>

---

> **Legal notice** &mdash; binoracle is a research and educational tool.
> All CVE labs run exclusively against Docker containers you provision locally.
> Do not use this tool against systems you do not own or lack explicit written authorization to test.

---

## Install

```bash
git clone https://github.com/beafn28/binoracle
cd binoracle
pip install -r requirements.txt           # openai, requests, docker, Pillow, markdown, bs4
curl -fsSL https://ollama.com/install.sh | sh && ollama pull qwen2.5-coder:7b

export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b
```

> **Pillow** (`pip install Pillow`) is required for terminal and HTTP screenshot generation in HTML reports (`scripts/gen_screenshots.py`). It is included in `requirements.txt`.

---

## Two pipelines, one tool

<table>
<tr>
<th width="50%">CVE pipeline</th>
<th width="50%">Binary RE pipeline</th>
</tr>
<tr>
<td valign="top">

Give binoracle a CVE identifier. It fetches the descriptor from NVD, feeds it to a **local Qwen 2.5 Coder 7B** (via Ollama), which produces an exploit hypothesis autonomously &mdash; by default, from the NVD description alone, no analyst hints required. It then provisions an ephemeral Docker Compose lab, fires the PoC against it, captures Playwright screenshots at every step, and writes a structured HTML report to disk.

```bash
binoracle cve CVE-2025-27516
binoracle cve CVE-2025-27516 --lang en --html ./report.html
binoracle investigate-batch CVE-2025-27516 CVE-2024-23334
```

</td>
<td valign="top">

Give binoracle a binary. It runs static and dynamic analysis (ELF, PE, Mach-O, APK, WASM, Go, Rust, .NET, JS, EVM, SQLite), selects the appropriate exploit technique, generates a working pwntools script, and reports mitigations and bypass strategies.

```bash
binoracle triage           ./binary
binoracle autopwn          ./binary
binoracle rop              ./binary
binoracle exploit-skeleton ./binary
binoracle view             ./binary
```

</td>
</tr>
</table>

---

## CVE Engine

![CVE engine pipeline](docs/assets/cve-flow.svg)

```
NVD  -->  local LLM  -->  hypothesis  -->  Docker lab  -->  PoC  -->  HTML report
           Qwen 2.5       zero hints     ephemeral env   Playwright    disk only
```

By default, the LLM receives only the raw NVD description and generates the exploit hypothesis from that alone. Optional flags (`--source`, `--endpoint`, `--vuln-class`, `--params`, `--sqli-param`, ...) let you supply known details when the autonomous guess needs a nudge, and HUECO mode (below) goes further still, reading the real vulnerable source when no public exploit exists.

### HUECO mode (0-day GAP CVEs)

When a CVE has **no public exploit**, binoracle enters HUECO mode:

1. **NVD description param extraction** — patterns like `via the 'source' parameter` automatically set `sqli_param`/`path_param`/`url_param` before any static analysis
2. **Extended taint analysis** — lookback window of 50 lines (vs. 15 previously); PHP variable backtrack (`$var = $_GET['x']` → sink using `$var` → param detected)
3. **LLM code analysis** — reads the real vulnerable source, asks for `endpoint`, `sqli_param`, `payload_hint` with `max_tokens=1800`
4. **Developed PoC** — even without dynamic verification, generates a full shell-ready script from the LLM hypothesis

New HUECO candidates are discovered daily via `scripts/daily_scout.py` (NVD + OSV feeds, CVSS ≥ 7.5).

### Vulnerability coverage

| Class | Ecosystems | Auto PoC |
|-------|-----------|----------|
| SSTI | Jinja2, Twig, Smarty | yes |
| SQLi (GET / POST / JSON / header) | Python, Ruby, PHP, Java | yes |
| Path traversal / LFI | Python, Ruby, Node, httpd | yes |
| RCE / command injection | Python, Ruby, Node | yes |
| XSS (reflected / stored) | Python, Node | yes |
| SSRF | Python, Node | yes |
| XXE | Java / Maven | yes |
| Deserialization | Java, Ruby (Marshal) | yes |
| Auth bypass / IDOR | Python, Ruby, Node | yes |
| File upload / webshell | Python | yes |
| Open redirect | Python, Ruby, Node | yes |
| CSRF | Python, Ruby | yes |
| WordPress plugins (100+) | WP Docker | yes |
| Joomla extensions | Joomla Docker | yes |
| Drupal modules | Drupal Docker | yes |
| Apache httpd | httpd Docker | yes |
| Spring / Struts / Log4j | Maven | yes |
| PHP Composer packages | PHP Docker | yes |
| npm / Node.js / Next.js | Node Docker | yes |
| Ruby gems (Rails, Rack, Sinatra) | Ruby Docker | yes |

---

## Binary RE Engine

### Exploit techniques

| Category | Techniques |
|----------|------------|
| Stack | ret2win, ret2libc, ret2plt, ret2csu, SROP (x86-64 / x86-32 / aarch64), stack pivot |
| Heap | tcache dup, fastbin dup, UAF, double-free, House-of-Force, House-of-Spirit, House-of-Orange, House-of-Mind, large-bin attack, unsafe-unlink, Botcake |
| Format string | %n arbitrary write, GOT overwrite, canary leak, PIE leak |
| Low-level | shellcode (NX off), bad-char scrubbing, IO_FILE, DL-resolve, GOT hijack |
| Canary bypass | leak + reuse, fork brute-force |
| PIE bypass | partial overwrite, leak chain |

### Supported file formats

| Format | Backends |
|--------|---------|
| ELF (x86-64 / x86 / ARM / MIPS / RISC-V) | radare2, pyelftools, pwntools, angr, pwndbg |
| PE / PE+ (Windows) | pefile, LIEF, radare2 |
| Mach-O (macOS / iOS) | LIEF, radare2 |
| APK / DEX (Android) | apktool, jadx, androguard |
| .NET assemblies | dnlib, ILSpy |
| Go binaries | go-dis, symbol recovery |
| Rust binaries | LIEF + symbol demangling |
| WASM modules | wabt, binaryen |
| EVM bytecode | pyevmasm |
| SQLite | sqlite3 schema + data dump |

---

## Reports

Every CVE investigation and binary analysis writes a self-contained HTML report:

| Section | Contents |
|---------|----------|
| Executive summary | CVSS score, severity, affected component |
| Hypothesis | Full LLM reasoning chain |
| Lab | Docker Compose spec, service versions |
| 05 — Evidence captures | Terminal + HTTP PNG screenshots at each step (auto-generated via Pillow when no live captures exist) |
| 06 — HTTP captures | Burp-style request/response blocks for every exploitation step |
| 07 — Technical analysis | Class-specific analysis: SSTI (Jinja2 sandbox escape chain), SSRF (loopback + cloud metadata pivot), DoS (crash/ECONNRESET), command injection (newline bypass + `id`), SQLi (error/boolean/union/time-based) |
| Logs | Full timeline of Docker lab events, payloads, and verification steps |
| PoC | Complete curl / Python code |
| Remediation | Specific fix guidance with code examples |

Reports land in `binoracle_batch_reports/` as a `.json` + `.md` pair per CVE, written automatically by `binoracle investigate` / `investigate-batch` — no separate generation step needed. The sortable/filterable CVE index lives in the local web UI (`binoracle web`), not as a static file.

---

## MCP Integration

binoracle runs as an MCP server, exposing the full toolkit (120+ tools) to any MCP-compatible client.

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
<summary>All MCP tools</summary>

`triage` `hunt` `investigate_cve` `cve_chain` `primitives` `rop_arsenal` `one_gadget` `autopoc` `autopwn` `autofastbindup` `autoheap` `autohof` `autohos` `autohoe` `autohomind` `autobotcake` `autoiofile` `autounsafeunlink` `autolargebin` `autocanary` `autocsu` `autodlresolve` `autosrop` `autopivot` `kernel_exploit_chain` `firmware_analyze` `libfuzzer_corpus` `finetune_dataset` `regression_diff` `inspect_elf_layout` `inspect_pe` `inspect_macho` `inspect_apk` `inspect_dotnet_assembly` `inspect_wasm_artifact` `inspect_sqlite_database` `inspect_evm_bytecode` `inspect_java` `inspect_javascript` `inspect_go_binary` `inspect_rust_binary` `scan_iocs` `scan` `dynamic_adb` `dynamic_frida` `dynamic_browser` `jeb_connect` `ida_connect` `hopper_connect` `kb_search` `verify_reconstruction` and more

</details>

---

## CLI Reference

Every row below is a real `binoracle <command>` subcommand, verified against `binoracle/cli.py`. Run `binoracle help` for the full, organized overview of every command.

| Command | Description |
|---------|-------------|
| `doctor` | Show oracle + LLM availability |
| `triage` | Grounded facts + mitigations, symbols, imports, sections (no model needed) |
| `analyze` | One-shot: give a `.c` source or a binary, get the full report |
| `audit` | Let the local LLM autonomously audit AND exploit the binary |
| `hunt` | Find + verify vulnerabilities |
| `primitives` | Reason about the likely exploitation primitive |
| `gadgets` | Search ROP gadgets |
| `arsenal` | ROP arsenal: best gadget per arg register, syscall, pivot, write, ret2csu, one_gadget |
| `rop` | Build a ROP chain (ret2libc / execve) with pwntools |
| `exploit-skeleton` | Generate a pwntools skeleton for an authorized target |
| `autopoc` | Auto-generate + verify a ret2win exploit in a sandbox |
| `autopwn` | Autonomously try exploitation combinations and verify |
| `fmtstring` | Format-string leak/write helper (infoleak) |
| `shellcode` | Generate shellcode (execve /bin/sh, cat) with pwntools |
| `fuzz` | Generate a fuzzing harness (libFuzzer), or drive AFL with `--run` |
| `dynamic` | Runtime analysis: adb device / frida / live browser (authorized targets only) |
| `diff` | Patch-diff two binaries (N-day analysis) |
| `verify` | Deterministically verify reachability with angr |
| `view` | Build an interactive HTML report and open it in the browser |
| `cve` | Shortcut: full autonomous CVE investigation, one CVE at a time |
| `investigate` | LLM-driven exploitation research agent: reason + develop + verify |
| `investigate-batch` | Run several `investigate`s in parallel (bounded concurrency) |
| `scan` | Static security scan + dependency audit + CVE test strategies |
| `kernel-exploit` | Generate a kernel exploit skeleton (ret2usr, UAF, dirty-pipe, ...) |
| `firmware` | Analyze firmware images (UEFI, SquashFS, JFFS2, uImage, raw flash) |
| `cve-chain` | Run a multi-CVE exploit chain (web RCE -> local privesc) |
| `finetune` | Export a LoRA fine-tuning dataset (JSONL) + training script |
| `secrets` | Scan any artifact for embedded IOCs/secrets |
| `apk` / `dotnet` / `wasm` / `sqlite` / `evm` / `elf` / `pe` / `macho` / `js` / `go` / `rust` | Per-format static inspection |
| `mcp` | Start the MCP server (stdio) |
| `web` | Start the CVE verification web UI |
| `serve` | Start the local analysis dashboard |

---

## Architecture

![binoracle architecture](docs/assets/architecture.svg)

---

## Practice Corpus

40+ intentionally vulnerable binaries for local exploitation practice:

```bash
samples/build.sh                              # compile with Docker or gcc
binoracle autopwn samples/bin/ret2libc
binoracle autopwn samples/bin/tcache_dup
binoracle autopwn samples/bin/house_of_orange
binoracle autopwn samples/bin/format_string
```

Coverage: ret2win, ret2libc, SROP, tcache dup, fastbin dup, UAF, format string GOT overwrite, canary leak, PIE leak, CSU chain, DL-resolve, heap botcake, house-of-orange, unsafe-unlink, stack pivot, IO_FILE, callhijack, dlresolve32.

---

## Configuration

```bash
# Local LLM via Ollama (recommended, fully offline)
export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=http://127.0.0.1:11434/v1
export BINORACLE_MODEL=qwen2.5-coder:7b

# OpenAI-compatible cloud backend (optional)
export BINORACLE_BACKEND=openai
export BINORACLE_BASE_URL=https://api.openai.com/v1
export BINORACLE_API_KEY=sk-...
export BINORACLE_MODEL=gpt-4o-mini

# Report language
export BINORACLE_LANG=en    # default: es
```

**Dependencies**

```bash
pip install -r requirements.txt    # installs all required packages

# requirements.txt includes:
# openai>=1.0.0       — LLM backend
# requests>=2.31.0    — NVD queries and HTTP verification
# docker>=7.0.0       — ephemeral lab management
# Pillow>=10.0.0      — terminal/HTTP PNG screenshot generation
# markdown>=3.5       — markdown report rendering
# beautifulsoup4      — web scraping
# lxml                — HTML/XML parsing
```

The Binary RE pipeline's analysis oracles (pwntools, angr, capstone, Playwright, pyelftools...) are installed from a local clone, as optional extras declared in `pyproject.toml`:

```bash
pip install -e ".[elf]"         # pyelftools
pip install -e ".[pwn]"         # pwntools + capstone (ROP / shellcode / SROP)
pip install -e ".[symbolic]"    # angr
pip install -e ".[screenshots]" # Playwright
pip install -e ".[all]"         # everything
```

**System requirements**

| | Minimum | Recommended |
|-|---------|-------------|
| Python | 3.10 | 3.12 |
| RAM | 8 GB | 16 GB |
| Docker | 20.x | 25.x |
| Ollama | 0.3 | latest |
| GPU | &mdash; | 8 GB VRAM |

---

## Capabilities at a glance

- Autonomous CVE pipeline: NVD description -> local LLM hypothesis -> ephemeral Docker lab -> PoC -> HTML report
- Runs on a local LLM via Ollama (Qwen 2.5 Coder 7B by default); an OpenAI-compatible cloud backend is supported as an opt-in alternative
- Ephemeral Docker Compose labs provisioned per CVE and torn down afterwards
- Terminal + HTTP PNG screenshot evidence in every report (auto-generated via Pillow when no live capture exists)
- WordPress / Joomla / Drupal / Apache httpd lab scaffolding covering 100+ known plugins/modules
- MCP server exposing 120+ tools to any MCP-compatible client
- Static analysis across ELF, PE, Mach-O, APK, .NET, WASM, EVM, SQLite, Go, Rust, and JS/Electron
- Fully offline operation when configured against a local Ollama backend (no cloud backend set)
- Stack / heap / format-string / SROP exploit chain generation and ROP synthesis
- Multi-backend decompilation (radare2, angr, pwndbg) with LLM-grounded function explanations
- 40+ intentionally vulnerable binaries bundled as a local practice corpus

---

## Roadmap

- [x] Kernel exploit skeleton generator (ret2usr, UAF in drivers, dirty-pipe, modprobe_path, msg_msg, seq_operations, io_uring) — `binoracle kernel-exploit <CVE-ID>` produces a template exploit from the detected primitive, not a pre-verified end-to-end chain
- [x] Firmware static analysis (UEFI, SquashFS, JFFS2, uImage, raw flash) — `binoracle firmware <image>`
- [x] LibFuzzer corpus seeded from a CVE's PoC + NVD description — `binoracle cve-corpus <CVE-ID>`
- [x] Multi-CVE chains (web RCE → local privilege escalation) — `binoracle cve-chain <CVE-A> <CVE-B>`; each stage is an independently run and verified CVE investigation, sequenced by role heuristics
- [x] CVSS v4.0 vector scoring, integrated into every HTML report
- [x] Burp Suite MCP bridge — `--burp-mcp-url` on `investigate` / `investigate-batch` / `investigate-watch`
- [x] JEB decompiler bridge (Android native) — `binoracle jeb` connects to a caller-started external JEB MCP server via `BINORACLE_JEB_MCP_URL`; it does not bundle JEB itself
- [ ] Fine-tuned model checkpoint distribution — `binoracle finetune` currently exports a LoRA fine-tuning dataset (JSONL) and a training script; it does not yet produce or distribute a trained checkpoint

---

## Contributing

```bash
git clone https://github.com/beafn28/binoracle
cd binoracle && pip install -e ".[all]" && pre-commit install
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

---

## License

MIT &copy; 2026 Beatriz Fresno Naumova

---

<div align="center">

[Documentation](https://beafn28.github.io/binoracle/) &middot; [Issues](https://github.com/beafn28/binoracle/issues) &middot; [Espanol](docs/README.es.md)

</div>
