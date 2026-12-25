"""auto_chain — Cadena autónoma completa desde solo el CVE ID.

Reproduce el flujo de un investigador senior de explotación:
  1. Gather ALL intelligence (NVD, EPSS, CISA KEV, correlación, patch)
  2. Classify: web / binary / cli / native
  3. Hypothesis generation (LLM + deterministic)
  4. Patch diff (auto-download del commit de fix)
  5. Lab setup + verification (Docker completo)
  6. Para HUECOs sin fuente: razonamiento desde descripción
  7. Enrich (CVSS auto, CWE, executive summary)
  8. Professional report (report_generator.py)
  9. Save + return structured result

USO:
    from binoracle.workflows.auto_chain import run_full_chain
    result = run_full_chain("CVE-2024-1234", on_step=print)
    print(result.report_md)

CLI:
    binoracle chain CVE-2024-1234
    binoracle chain CVE-2024-1234 --binary /path/to/bin --lang en

Para AUTHORIZED targets / CTF / investigación defensiva únicamente.
LLM: Qwen2.5-Coder:7b via Ollama ONLY. Zero hardcoded URLs/paths/values.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable, List, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from .wpverify import WpVerifyResult

# ── Data model ────────────────────────────────────────────────────────────────

@dataclass
class ChainStep:
    name:    str
    status:  str   # "ok" | "skip" | "warn" | "error"
    detail:  str   = ""
    elapsed: float = 0.0


@dataclass
class ChainResult:
    cve_id:         str
    cve_class:      str             = ""   # "web" | "binary" | "cli" | "native" | "unknown"
    cvss_score:     Optional[float] = None
    cvss_severity:  str             = ""
    epss_score:     Optional[float] = None
    epss_pct:       Optional[float] = None
    in_cisa_kev:    bool            = False
    risk_label:     str             = ""
    description:    str             = ""
    verified:       bool            = False
    steps:          List[ChainStep] = field(default_factory=list)
    findings:       List[Any]       = field(default_factory=list)
    patch_summary:  str             = ""
    mitigation_report: str          = ""
    report_md:      str             = ""
    report_path:    str             = ""
    inv:            Any             = None   # raw Investigation object
    error:          str             = ""
    elapsed_s:      float           = 0.0
    engine_confidence: float        = 0.0   # 0–1: how confident the engine is in its own result
    evidence:       dict            = field(default_factory=dict)  # {endpoint, status, body_snippet, ...}
    timed_out:      bool            = False  # F27: True if the global SIGALRM watchdog fired
    #                                           before run_full_chain finished naturally. Set by
    #                                           _f27_handler so the persisted history record is
    #                                           honest even if the raised TimeoutError is later
    #                                           swallowed by one of this function's many bare
    #                                           `except Exception: pass` blocks.

    def add_step(self, name: str, status: str, detail: str = "", elapsed: float = 0.0):
        self.steps.append(ChainStep(name, status, detail, elapsed))

    def banner(self) -> str:
        kev = " [CISA KEV — ACTIVELY EXPLOITED]" if self.in_cisa_kev else ""
        epss_str = (f" | EPSS {self.epss_score:.0%} ({self.epss_pct:.0f}th pct)"
                    if self.epss_score and self.epss_pct is not None else "")
        return (f"{self.cve_id} | {self.risk_label or self.cvss_severity} "
                f"CVSS {self.cvss_score or '?'}{epss_str}{kev}")


# ── Internal helpers ──────────────────────────────────────────────────────────

def _t():
    t = time.time()
    return lambda: time.time() - t


def _safe(fn, *a, default=None, **kw):
    try:
        return fn(*a, **kw)
    except Exception:
        return default


def _cve_field(cve_info, key: str, default=""):
    """Lee un campo de `cve_info` sin asumir su forma: `fetch_cve()` devuelve un `CVEInfo`
    (dataclass), pero varios puntos de esta cadena lo tratan como dict con `.get(key)` --
    eso lanza AttributeError en CADA llamada real (CVEInfo no tiene `.get`), capturado en
    silencio por los `except Exception: pass` que envuelven esos bloques (lecciones,
    indice de similitud, feed OSV). Resultado: esas features nunca se ejecutaban para
    ningun CVE, sin error visible. Un unico accesor generico -- funciona con dict Y con
    CVEInfo (u otro objeto), y con cualquier `key`, sin lista de atributos hardcodeada --
    arregla los 7 puntos de llamada a la vez y cualquier llamada futura."""
    if cve_info is None:
        return default
    if isinstance(cve_info, dict):
        return cve_info.get(key, default) or default
    return getattr(cve_info, key, default) or default


# Gap real (confirmado en vivo con CVE-2026-128242 / actix-web, campaña 2026-12-07): el
# override de `vuln_class` a partir de `patchdiff.analyze_patch_diff()` no comprobaba la
# confianza de la clasificacion en absoluto -- cualquier `fix_class` mapeado, aunque viniera
# del fallback mas debil de `_classify_fix()` (patchdiff.py: "generic sanitize word added" a
# 0.65, o "auth keyword solo en added" a 0.60 -- ninguno de los dos exige un patron
# vulnerable+parche REAL, solo la presencia de una palabra generica), secuestraba
# `vuln_class` de la clase real/CWE del NVD a 'sqli' (o la que fuera) con total seguridad. En
# ese CVE, "encode" en un test de `zstd::encode()` (nada que ver con sanitizacion de input)
# disparo el fallback y la investigacion entera persiguio SQLi en vez del DoS por
# descompresion sin limite que el CVE realmente es. Las reglas especificas de
# `_FIX_RULES` (par de regex removed+added que SI corresponden a un patron vulnerable
# conocido) arrancan en 0.75 -- este umbral se queda en 0.70 para dejar pasar esas pero
# bloquear los dos fallbacks genericos débiles, sin hardcodear ninguna clase ni CVE
# concreto: aplica a CUALQUIER diff cuya clasificacion dependa de esos dos fallbacks.
PATCH_DIFF_VC_OVERRIDE_MIN_CONF = 0.70


def _patch_diff_confident_enough_to_override_vuln_class(confidence: float) -> bool:
    """True si la confianza de `analyze_patch_diff()` basta para secuestrar `vuln_class`.

    Ver comentario de `PATCH_DIFF_VC_OVERRIDE_MIN_CONF` arriba para la causa raiz real que
    motiva este umbral (gap encontrado en vivo, no un numero arbitrario)."""
    return confidence >= PATCH_DIFF_VC_OVERRIDE_MIN_CONF


def _banner(step, msg: str):
    step(f"{'─'*60}")
    step(f"  {msg}")
    step(f"{'─'*60}")
    _update_engine_heartbeat(msg)


# ── Engine heartbeat — written on every stage banner, read by watchdog ────────

_HB_PATH = os.path.join(
    os.environ.get("BINORACLE_CACHE_DIR") or os.path.join(
        os.path.expanduser("~"), ".cache", "binoracle"),
    "engine_heartbeat.json")


def get_adaptive_budget(base_s: float = 300.0) -> float:
    """Return an adjusted budget_s based on available system resources.

    Scaling rules (applied multiplicatively, capped at 2× and floored at 0.5×):
      CPU:  ≥8 logical cores  → ×1.4   (builds faster)
            ≤2 logical cores  → ×0.7   (builds slower)
      RAM:  ≥16 GB free       → ×1.3
            ≤4  GB free       → ×0.6   (kernel may OOM kill builds)
      Disk: ≤1 GB free        → ×0.5   (layer extraction will be slow/fail)

    Non-fatal: on any error returns base_s unchanged.
    """
    try:
        import psutil as _ps  # optional dep — graceful fallback if missing
        cpu_count = _ps.cpu_count(logical=True) or 4
        ram_free_gb = _ps.virtual_memory().available / (1024 ** 3)
        disk_free_gb = _ps.disk_usage("/").free / (1024 ** 3)
    except Exception:
        try:
            import os as _os2
            import shutil as _sh2
            cpu_count = _os2.cpu_count() or 4
            ram_free_gb = 8.0  # unknown — neutral
            disk_free_gb = _sh2.disk_usage("/").free / (1024 ** 3)
        except Exception:
            return base_s

    factor = 1.0
    if cpu_count >= 8:
        factor *= 1.4
    elif cpu_count <= 2:
        factor *= 0.7

    if ram_free_gb >= 16:
        factor *= 1.3
    elif ram_free_gb <= 4:
        factor *= 0.6

    if disk_free_gb <= 1.0:
        factor *= 0.5

    # Clamp to [0.5×, 2×] of base
    factor = max(0.5, min(2.0, factor))
    return round(base_s * factor, 1)


def _update_engine_heartbeat(stage: str = "") -> None:
    """Write a heartbeat JSON so an external watchdog can detect hangs.

    Fields: pid, ts (unix epoch float), stage.
    Non-fatal: any write error is silently ignored.
    """
    try:
        import json as _j
        os.makedirs(os.path.dirname(_HB_PATH), exist_ok=True)
        _tmp = _HB_PATH + f".tmp-{os.getpid()}"
        with open(_tmp, "w") as _f:
            _j.dump({"pid": os.getpid(), "ts": time.time(), "stage": stage}, _f)
        os.replace(_tmp, _HB_PATH)
    except Exception:
        pass


def check_engine_heartbeat(max_silence_s: float = 900.0) -> dict:
    """Return engine health dict.

    Returns:
        {alive: bool, pid: int, age_s: float, stage: str}
    alive=False when heartbeat is missing or older than max_silence_s seconds.
    max_silence_s default is 15 minutes (longest expected stage budget).
    """
    try:
        import json as _j
        with open(_HB_PATH) as _f:
            hb = _j.load(_f)
        age = time.time() - float(hb.get("ts", 0))
        return {
            "alive": age < max_silence_s,
            "pid": hb.get("pid", 0),
            "age_s": age,
            "stage": hb.get("stage", ""),
        }
    except Exception:
        return {"alive": False, "pid": 0, "age_s": -1, "stage": "no heartbeat file"}


# ── Chain checkpoint system ───────────────────────────────────────────────────

def _checkpoint_path(cve_id: str) -> str:
    """Return path to the checkpoint file for a CVE chain run."""
    _dir = os.path.join(os.path.expanduser("~"), ".binoracle", "checkpoints")
    os.makedirs(_dir, exist_ok=True)
    _slug = cve_id.replace("/", "_").replace("\\", "_")
    return os.path.join(_dir, f"{_slug}.json")


def _save_chain_to_history(result: "ChainResult") -> None:
    """Write a completed chain result to ~/.binoracle/history/ so that
    web_cve.py::_count_all_verified() and _load_history() can see it.

    Uses the same record shape that web_cve.py::_save_history() produces so
    _is_truly_verified() (which looks for dynamic_verify.verified) works correctly.
    """
    import json as _j
    import time as _t
    try:
        _hdir = os.path.join(os.path.expanduser("~"), ".binoracle", "history")
        os.makedirs(_hdir, exist_ok=True)
        _slug = result.cve_id.replace("/", "_").replace("\\", "_")
        _path = os.path.join(_hdir, f"chain_{_slug}.json")
        # Build dynamic_verify from inv if available; fall back to top-level verified
        _inv = result.inv
        _dv = (getattr(_inv, "dynamic_verify", {}) or {}) if _inv else {}
        if not _dv and result.verified:
            _dv = {"verified": True, "attempted": True, "available": True}
        _timed_out = bool(getattr(result, "timed_out", False))
        _rec = {
            "job_id":    f"chain_{_slug}",
            "cve_id":    result.cve_id,
            "verified":  result.verified,
            "dynamic_verify": _dv,
            "elapsed":   result.elapsed_s,
            "created":   _t.time(),
            "engine_confidence": result.engine_confidence,
            # F27: honest record even if the TimeoutError raised by the watchdog gets
            # swallowed downstream by a bare `except Exception: pass` -- this field is
            # set directly on `result` by _f27_handler the moment the alarm fires, before
            # any such swallow can happen, so it survives independently of control flow.
            "timed_out": _timed_out,
            "result": {
                "cve_id":        result.cve_id,
                "verified":      result.verified,
                "dynamic_verify": _dv,
                "cve_class":     result.cve_class,
                "vuln_class":    (getattr(_inv, "vuln_class", "") if _inv else "") or "",
                "cvss_score":    result.cvss_score,
                "cvss_severity": result.cvss_severity,
                "risk_label":    result.risk_label,
                "description":   result.description,
                "elapsed":       result.elapsed_s,
                "evidence":      {k: v for k, v in (result.evidence or {}).items()
                                  if isinstance(v, (str, int, float, bool, list, dict, type(None)))},
                "report_path":   result.report_path,
                "error":         result.error,
                "timed_out":     _timed_out,
                "blockers":      list(getattr(_inv, "blockers", []) if _inv else []),
                "poc_source":    getattr(_inv, "poc_source_used", "") if _inv else "",
                "source_fetch":  (getattr(_inv, "source_fetch", {}) or {}) if _inv else {},
                "llm_notes":     (getattr(_inv, "llm_notes", {}) or {}) if _inv else {},
            },
        }
        with open(_path, "w", encoding="utf-8") as _f:
            _j.dump(_rec, _f, ensure_ascii=False, default=str)
    except Exception:
        pass


_STAGE_ORDER = [
    "start", "intelligence", "hypothesis", "classify",
    "patchdiff", "investigation", "report", "done",
]


def _stage_index(stage: str) -> int:
    """F26: Return numeric order of a stage name for comparison."""
    try:
        return _STAGE_ORDER.index(stage)
    except ValueError:
        return -1


def _llm_notes_hash(notes: dict) -> str:
    """Short hash of the analyst-critical keys in llm_notes for cache invalidation.

    When an analyst updates endpoint/parameters/setup_cmds/confirm_string in the
    batch JSON, the checkpoint must be discarded so the new config is used.
    """
    import hashlib as _h, json as _j
    keys = ("endpoint", "parameters", "setup_cmds", "confirm_string",
            "http_method", "custom_headers", "extra_files", "dockerfile_body",
            "request_chain", "analyst_endpoint_lock")
    subset = {k: notes.get(k) for k in keys if k in notes}
    return _h.md5(_j.dumps(subset, sort_keys=True, default=str).encode()).hexdigest()[:12]


def _save_checkpoint(result: ChainResult, llm_notes: dict, stage: str) -> None:
    """Persist chain state after a completed stage.

    Serializes the parts of ChainResult that are JSON-safe and cheap to
    re-use: steps, evidence, scores, llm_notes. The inv object (raw
    Investigation) is NOT persisted — it holds Docker state.
    F26: also stores stage_index for granular resume logic.
    """
    import json as _json
    try:
        _data = {
            "cve_id": result.cve_id,
            "last_stage": stage,
            "last_stage_index": _stage_index(stage),  # F26
            "cve_class": result.cve_class,
            "cvss_score": result.cvss_score,
            "cvss_severity": result.cvss_severity,
            "epss_score": result.epss_score,
            "risk_label": result.risk_label,
            "description": result.description,
            "verified": result.verified,
            "error": result.error,
            "patch_summary": result.patch_summary[:2000] if result.patch_summary else "",
            "evidence": {k: v for k, v in (result.evidence or {}).items()
                         if isinstance(v, (str, int, float, bool, list, dict, type(None)))},
            "llm_notes": llm_notes,
            "steps": [{"name": s.name, "status": s.status,
                        "detail": s.detail, "elapsed": s.elapsed}
                       for s in result.steps],
            "saved_at": time.time(),
            "notes_hash": _llm_notes_hash(llm_notes),  # for cache invalidation
        }
        with open(_checkpoint_path(result.cve_id), "w", encoding="utf-8") as f:
            _json.dump(_data, f, indent=2, default=str)
    except Exception:
        pass


def _load_checkpoint(cve_id: str) -> Optional[dict]:
    """Load a saved checkpoint for a CVE, if it exists and is recent (< 24h).

    Returns the dict or None if not found / too old.
    """
    import json as _json
    try:
        path = _checkpoint_path(cve_id)
        if not os.path.isfile(path):
            return None
        with open(path, encoding="utf-8") as f:
            data = _json.load(f)
        # Discard checkpoints older than 24 hours
        age = time.time() - float(data.get("saved_at", 0))
        if age > 86400:
            os.unlink(path)
            return None
        return data
    except Exception:
        return None


def _clear_checkpoint(cve_id: str) -> None:
    """Remove a checkpoint once the chain completes successfully."""
    try:
        p = _checkpoint_path(cve_id)
        if os.path.isfile(p):
            os.unlink(p)
    except Exception:
        pass


# ── Semantic response body analysis ──────────────────────────────────────────

_RESPONSE_PATTERNS = {
    # Credentials / secrets exposed in body
    "aws_key": (re.compile(
        r'AKIA[0-9A-Z]{16}', re.IGNORECASE), "AWS Access Key ID in response body"),
    "jwt_token": (re.compile(
        r'eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}'),
        "JWT token in response body"),
    "private_key": (re.compile(
        r'-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----'), "Private key in response body"),
    "password_field": (re.compile(
        r'"password"\s*:\s*"[^"]{6,}"', re.IGNORECASE), "Password field in JSON response"),
    "api_key": (re.compile(
        r'"api[_-]?key"\s*:\s*"[^"]{8,}"', re.IGNORECASE), "API key in JSON response"),
    "secret_field": (re.compile(
        r'"secret"\s*:\s*"[^"]{8,}"', re.IGNORECASE), "Secret field in JSON response"),
    "auth_token": (re.compile(
        r'"(?:auth|access|refresh)[_-]?token"\s*:\s*"[^"]{20,}"', re.IGNORECASE),
        "Auth token in JSON response"),
    # Technical information disclosure
    "stack_trace_php": (re.compile(
        r'(?:Fatal error|Parse error|Warning).*on line \d+', re.IGNORECASE),
        "PHP error/stack trace in response"),
    "stack_trace_python": (re.compile(
        r'Traceback \(most recent call last\)', re.IGNORECASE),
        "Python traceback in response"),
    "stack_trace_java": (re.compile(
        r'(?:java\.|javax\.|org\.|com\.)[A-Za-z]+Exception:', re.IGNORECASE),
        "Java exception in response"),
    "stack_trace_node": (re.compile(
        r'(?:TypeError|ReferenceError|SyntaxError): .+\n\s+at .+:\d+:\d+', re.IGNORECASE),
        "Node.js stack trace in response"),
    "sql_error": (re.compile(
        r"(?:You have an error in your SQL syntax|SQLSTATE\[|pg::SyntaxError|"
        r"ORA-\d{5}|sqlite3\.OperationalError)", re.IGNORECASE),
        "SQL error in response — SQLi confirmed"),
    "etc_passwd": (re.compile(
        r'root:(?:x|\*|!):0:0:', re.IGNORECASE), "/etc/passwd content in response"),
    "db_credentials": (re.compile(
        r'"(?:db_|database_)?(?:user|pass|password|host)"\s*:\s*"[^"]{3,}"', re.IGNORECASE),
        "Database credentials in response"),
    "internal_path": (re.compile(
        r'(?:/var/www/|/usr/local/|/home/\w+/|C:\\\\Users\\\\)', re.IGNORECASE),
        "Internal server path disclosed in response"),
    "xss_reflection": (re.compile(
        r'<script[^>]*>.*?alert\s*\(|<img[^>]+onerror\s*=|<svg[^>]+onload\s*=',
        re.IGNORECASE | re.DOTALL),
        "XSS payload reflected unescaped in response"),
    # Admin / privileged data
    "user_enumeration": (re.compile(
        r'"(?:users?|accounts?)"\s*:\s*\[', re.IGNORECASE), "User list in response"),
    "admin_data": (re.compile(
        r'"(?:is_admin|is_staff|role)"\s*:\s*"?(?:true|admin|superuser|1)',
        re.IGNORECASE), "Admin/privileged field in response"),
}


def _analyze_response_body(body: str, vuln_class: str = "") -> dict:
    """Analyze an HTTP response body for security-significant patterns.

    Returns a dict with:
      findings: list of (pattern_name, description) tuples
      severity_upgrade: bool — finding implies higher impact than base vuln_class
      impact_class: str — 'credential_exposure' | 'data_disclosure' | 'code_execution' |
                          'information_disclosure' | ''
      confidence_bonus: float — additional engine_confidence to add (0-0.15)
    """
    if not body:
        return {"findings": [], "severity_upgrade": False,
                "impact_class": "", "confidence_bonus": 0.0}

    findings = []
    for name, (pattern, description) in _RESPONSE_PATTERNS.items():
        if pattern.search(body):
            findings.append((name, description))

    if not findings:
        return {"findings": [], "severity_upgrade": False,
                "impact_class": "", "confidence_bonus": 0.0}

    # Classify impact
    _cred_findings = {f[0] for f in findings} & {
        "aws_key", "jwt_token", "private_key", "password_field",
        "api_key", "secret_field", "auth_token", "db_credentials"}
    _code_findings = {f[0] for f in findings} & {"xss_reflection", "etc_passwd"}
    _disclosure_findings = {f[0] for f in findings} & {
        "stack_trace_php", "stack_trace_python", "stack_trace_java",
        "stack_trace_node", "sql_error", "internal_path",
        "user_enumeration", "admin_data"}

    if _cred_findings:
        impact_class = "credential_exposure"
        severity_upgrade = True
        confidence_bonus = 0.12
    elif _code_findings:
        impact_class = "code_execution" if "etc_passwd" in _code_findings else "xss_confirmed"
        severity_upgrade = True
        confidence_bonus = 0.10
    elif "sql_error" in {f[0] for f in findings}:
        impact_class = "sqli_confirmed"
        severity_upgrade = True
        confidence_bonus = 0.10
    elif _disclosure_findings:
        impact_class = "information_disclosure"
        severity_upgrade = False
        confidence_bonus = 0.05
    else:
        impact_class = "data_disclosure"
        severity_upgrade = True
        confidence_bonus = 0.08

    return {
        "findings": findings,
        "severity_upgrade": severity_upgrade,
        "impact_class": impact_class,
        "confidence_bonus": confidence_bonus,
    }


# ── Intelligence gathering ────────────────────────────────────────────────────

def _gather_intelligence(cve_id: str, result: ChainResult, step: Callable) -> Optional[Any]:
    """Stage 1: collect everything known about this CVE from every source."""
    t = _t()
    _banner(step, f"[1/8] INTELLIGENCE GATHERING — {cve_id}")

    cve_info = None
    try:
        from .cvelookup import fetch_cve
        step("  NVD + GitHub PoC + ExploitDB + OSV.dev...")
        cve_info = fetch_cve(cve_id)
        if not cve_info.ok:
            step(f"  NVD: {cve_info.note}")
            result.add_step("nvd_lookup", "warn", cve_info.note, elapsed=t())
        else:
            result.description = cve_info.description or ""
            result.cvss_score   = cve_info.cvss_score
            result.cvss_severity = cve_info.cvss_severity or ""
            poc_count = len(getattr(cve_info, "exploit_refs", []))
            step(f"  NVD: CVSS={result.cvss_score} ({result.cvss_severity}), "
                 f"PoC={poc_count}, gap={getattr(cve_info,'is_gap',True)}")
    except Exception as e:
        step(f"  NVD error: {e}")
        result.add_step("nvd_lookup", "error", str(e)[:100])
        return cve_info

    # EPSS
    try:
        epss = getattr(cve_info, "epss_score", None)
        epss_pct = getattr(cve_info, "epss_percentile", None)
        if epss is None:
            from .cvelookup import _fetch_epss  # type: ignore
            epss_data = _fetch_epss(cve_id)
            if epss_data:
                epss = epss_data.get("epss")
                epss_pct = epss_data.get("percentile")
        if epss is not None:
            result.epss_score = float(epss)
            result.epss_pct   = float(epss_pct or 0) * 100
            step(f"  EPSS: {result.epss_score:.1%} probabilidad explotación (percentil {result.epss_pct:.0f})")
    except Exception:
        pass

    # CISA KEV
    try:
        kev = getattr(cve_info, "in_cisa_kev", False)
        if not kev:
            from .cvelookup import _fetch_cisa_kev  # type: ignore
            kev_set = _fetch_cisa_kev()
            kev = cve_id in kev_set
        if kev:
            result.in_cisa_kev = True
            step("  CISA KEV: SÍ — vulnerabilidad ACTIVAMENTE EXPLOTADA en la naturaleza")
        else:
            step("  CISA KEV: no")
    except Exception:
        pass

    # Risk label (CVSS + EPSS combined)
    # EPSS signals active/imminent exploitation → upgrades the label
    # Logic:
    #   CISA KEV → always CRITICAL-WEAPONIZED (confirmed exploitation)
    #   EPSS ≥ 0.90 → CRITICAL-EXPLOITED (very high exploitation probability)
    #   EPSS ≥ 0.60 → at least HIGH, upgrade MEDIUM → HIGH-EXPLOITATION
    #   EPSS ≥ 0.30 → at least MEDIUM, label is MEDIUM-EXPLOITATION when CVSS < 7
    #   Otherwise: standard CVSS-based label
    try:
        from .cvelookup import risk_label  # type: ignore
        result.risk_label = risk_label(cve_info)
    except Exception:
        cvss = result.cvss_score or 0
        epss = result.epss_score or 0.0
        if result.in_cisa_kev:
            result.risk_label = "CRITICAL-WEAPONIZED"
        elif epss >= 0.90:
            result.risk_label = "CRITICAL-EXPLOITED"
        elif epss >= 0.60:
            # High exploitation probability — upgrade labels below HIGH
            _base = ("CRITICAL" if cvss >= 9.0 else
                     "HIGH"     if cvss >= 7.0 else "HIGH-EXPLOITATION")
            result.risk_label = _base
        elif epss >= 0.30:
            _base = ("CRITICAL" if cvss >= 9.0 else
                     "HIGH"     if cvss >= 7.0 else
                     "MEDIUM-EXPLOITATION" if cvss >= 4.0 else "LOW")
            result.risk_label = _base
        else:
            result.risk_label = (
                "CRITICAL" if cvss >= 9.0 else
                "HIGH"     if cvss >= 7.0 else
                "MEDIUM"   if cvss >= 4.0 else "LOW"
            )
    step(f"  Risk label: {result.risk_label}")

    # CVE correlation
    try:
        from .cve_correlate import correlate_cve
        corr = correlate_cve(cve_id, max_related=5)
        if corr.ok and corr.related:
            step(f"  Correlación: {len(corr.related)} CVEs relacionados con {corr.component}")
    except Exception:
        pass

    result.add_step("intelligence", "ok",
                    f"cvss={result.cvss_score} epss={result.epss_score or 0:.0%} "
                    f"kev={result.in_cisa_kev}", elapsed=t())
    return cve_info


# ── CVE classification ────────────────────────────────────────────────────────

_WEB_SIGNALS = [
    # ── Vulnerability classes (always web) ───────────────────────────────────
    "sqli", "xss", "ssrf", "csrf", "path traversal", "file upload",
    "auth bypass", "open redirect", "injection", "graphql", "oauth",
    "rest api", "api endpoint", "rest endpoint", "json api", "web application",
    "improper authorization", "access control", "broken access",
    "http", "web", "endpoint", "request handler", "authentication bypass",
    "unauthorized access", "privilege escalation via web", "idor",
    "insecure direct object", "missing authorization", "server-side",
    # ── Generic CMS ──────────────────────────────────────────────────────────
    "cms", "plugin", "theme", "wordpress", "drupal", "joomla",
    "magento", "typo3", "contao", "october cms", "craft cms", "statamic",
    "wagtail", "umbraco", "kentico", "sitecore", "prestashop", "opencart",
    "woocommerce", "spree", "solidus", "shopware", "sylius",
    # ── Headless CMS / BaaS / API platforms ──────────────────────────────────
    "headless cms", "baas", "backend as a service", "strapi", "ghost",
    "directus", "payload cms", "keystone", "pocketbase", "appwrite",
    "hasura", "daptin", "xano", "supabase", "nhost",
    # ── Node.js ecosystem ────────────────────────────────────────────────────
    "node.js", "nodejs", "express", "fastify", "koa", "hapi", "nestjs",
    "feathers", "loopback", "sails", "meteor", "adonis", "remix", "nuxt",
    "nextjs", "svelte", "astro", "vite", "socket.io",
    # ── Python web frameworks ────────────────────────────────────────────────
    "django", "flask", "fastapi", "starlette", "tornado", "sanic",
    "pyramid", "bottle", "cherrypy", "falcon", "aiohttp server",
    # ── PHP frameworks ───────────────────────────────────────────────────────
    "php", "laravel", "symfony", "codeigniter", "yii", "cakephp",
    "slim", "lumen", "phalcon", "fuelphp", "zend", "laminas",
    # ── Ruby / Java / Go / Rust ──────────────────────────────────────────────
    "rails", "sinatra", "grape", "hanami",
    "spring", "spring boot", "struts", "jersey", "quarkus", "micronaut",
    "play framework", "dropwizard", "vertx", "vert.x", "helidon",
    "gin", "echo", "fiber", "chi", "gorilla", "buffalo", "revel", "beego",
    "actix", "rocket", "axum", "warp", "tide",
    # ── .NET ─────────────────────────────────────────────────────────────────
    "asp.net", "aspnet", ".net core", "blazor", "razor pages",
    # ── Collaboration / communication ────────────────────────────────────────
    "mattermost", "rocket.chat", "matrix", "element web", "element desktop",
    "element android", "zulip", "discourse",
    # "element" a secas (sin "web"/"desktop"/"android") fue quitado: regresion real encontrada
    # en vivo (CVE-2026-9501, LibreDWG) -- la palabra generica "element" aparece en el
    # boilerplate de NVD de CUALQUIER CVE ("the impacted/affected element is..."), sin relacion
    # con el cliente de Matrix llamado Element. Confirmado con busqueda real: los avisos reales
    # de Element siempre dicen "Element Web"/"Element Desktop"/"Element Android" (CVE-2024-47779,
    # CVE-2024-51749/51750, CVE-2025-32026/59161, CVE-2026-55850), nunca "Element" a secas.
    "wiki.js", "bookstack", "outline", "confluence", "xwiki", "dokuwiki",
    "mediawiki", "tiddlywiki",
    # ── File / cloud storage ─────────────────────────────────────────────────
    "nextcloud", "owncloud", "seafile", "pydio", "filebrowser",
    # ── DevOps / infra portals ───────────────────────────────────────────────
    "gitea", "gogs", "forgejo", "gitlab", "harbor", "portainer",
    "rancher", "argocd", "backstage", "drone", "woodpecker", "jenkins",
    "sonarqube", "nexus", "artifactory", "minio", "vault", "consul",
    # ── Auth / identity ───────────────────────────────────────────────────────
    "keycloak", "authentik", "authelia", "passbolt", "zitadel", "gluu",
    # ── Media / streaming ────────────────────────────────────────────────────
    "audiobookshelf", "media server", "jellyfin", "emby", "plex",
    "navidrome", "subsonic", "ampache", "airsonic", "funkwhale",
    "peertube", "owncast",
    # ── Monitoring / observability ───────────────────────────────────────────
    "grafana", "kibana", "prometheus", "opensearch dashboards",
    "zabbix", "nagios", "checkmk", "icinga", "librenms", "netdata",
    "graylog", "loki", "jaeger", "zipkin",
    # ── Database / search web UIs ────────────────────────────────────────────
    "phpmyadmin", "adminer", "pgadmin", "redisinsight", "mongo express",
    "elasticsearch", "opensearch", "typesense", "meilisearch",
    # ── IoT / home automation ────────────────────────────────────────────────
    "home assistant", "homeassistant", "openhab", "domoticz", "node-red",
    "mosquitto", "emqx",
    # ── eCommerce / SaaS extras ──────────────────────────────────────────────
    "odoo", "erpnext", "dolibarr", "invoiceninja", "snipe-it", "glpi",
    "netbox", "nautobot", "device42", "racktables",
    "libwebp",
    "vcenter server plugin",
    "pulse connect secure",
    "phpmailer",
    "vbulletin",
]
_BIN_SIGNALS = [
    "buffer overflow", "heap overflow", "stack overflow", "heap corruption",
    "rop", "libc", "binary", "elf", "pe", "mach-o",
    "format string", "uaf", "use after free", "integer overflow",
    "memory corruption", "out-of-bounds", "oob", "null deref",
    "type confusion", "arbitrary code execution", "code execution",
    # Confirmado contra el fraseo real de NVD (busqueda en vivo, varias CVEs 2024 de cada
    # clase -- CVE-2024-2002/CVE-2024-3446 "double free"/"double-free"; CVE-2024-0075/
    # CVE-2024-24194 "NULL-pointer dereference"/"null pointer dereference"): "double free"
    # (CWE-415) no tenia NINGUNA senal propia -- ni siquiera generica -- asi que una CVE de
    # double-free SIN otra palabra de _BIN_SIGNALS presente (p.ej. sin mencionar "heap" o
    # "corruption" en el mismo parrafo) nunca puntuaba como binary/native. "null deref" (ya
    # en la lista) es substring de "null dereference" pero NO de "null pointer dereference" /
    # "NULL-pointer dereference" -- el fraseo mas comun en NVD real (el CWE-476 oficial
    # siempre dice "Null Pointer Dereference", tres palabras) -- asi que casi ninguna CVE de
    # CWE-476 real matcheaba con la senal existente.
    "double free", "null pointer dereference",
    # Confirmado en vivo (CVE-2026-9501, LibreDWG, CWE-617): el fraseo estandar de CWE-617 es
    # literalmente "reachable assertion" -- sin ninguna otra senal de esta lista presente (no
    # dice "buffer"/"heap"/"overflow"), esta CVE puntuaba 0 en 'binary' y caia a 'unknown',
    # que el pipeline enruta a WEB INVESTIGATION igual que 'cli'/'web' (ver run_full_chain) en
    # vez de a _auto_binary_stage -- confirmado en vivo: el motor completo gasto ~600s
    # inventando un endpoint HTTP ficticio para un parser de ficheros local. "assert(" y
    # "assertion failure" cubren las variantes de fraseo en C/C++ real (vs. el termino CWE
    # formal "reachable assertion" que la NVD usa en su resumen).
    "reachable assertion", "assertion failure", "assert(",
]
_CLI_SIGNALS = ["cli", "command line", "npm package", "pip package", "gem ",
                "argument", "command injection via flag"]
# "tool"/"utility" fueron quitados de aqui: regresion real encontrada en vivo (CVE-2026-9501,
# LibreDWG, CWE-617 reachable assertion por una lectura fuera de limites en
# decompress_R2004_section -- memoria, no CLI). La NVD describe CASI cualquier binario nativo
# como "the component X Utility" o "X tool" en su propio boilerplate generico (asi describe el
# propio dwgread: "the component Dwgread Utility") sin que eso implique NADA sobre si el vector
# de ataque real es un argv controlado por una app web (lo que esta clase 'cli' SI necesita
# distinguir -- ver cliverify.py) o un fichero local corrompiendo memoria. Con ambas palabras
# presentes, cualquier CVE de memoria sin vocabulario especifico de _BIN_SIGNALS en su
# descripcion (CWE-617 reachable assertion no usa palabras como "buffer"/"heap"/"overflow")
# ganaba por defecto la clase 'cli', que el pipeline enruta a WEB INVESTIGATION (ver
# run_full_chain: cve_class in ("web","unknown","cli") -> _web_investigation_stage), NUNCA a
# _auto_binary_stage -- confirmado en vivo: el motor completo gasto ~600s inventando un
# endpoint HTTP ficticio ('POST /api/v2/decode') para un parser de ficheros local, en vez de
# construir el binario real como ya sabe hacer. Las palabras que quedan ("command line",
# "argument", "command injection via flag"...) siguen cubriendo el caso real que esta clase
# existe para distinguir -- una app web pasando entrada de usuario como argv a un binario.
_NATIVE_SIGNALS = ["sudo", "openssl", "curl", "bash", "zip", "gzip", "tar", "git",
                   "liblzma", "openssh", "sshd",
                   # Bug real GRAVE confirmado en vivo (CVE-2024-6387, "regreSSHion" --
                   # carrera de senales en sshd durante el timeout de LoginGraceTime,
                   # CWE-362/364): la descripcion de la NVD ("a race condition which can
                   # lead sshd to handle some signals in an unsafe manner") no tiene
                   # ninguna palabra de _BIN_SIGNALS (no dice heap/buffer/overflow) ni
                   # "openssh"/"sshd" estaban en _NATIVE_SIGNALS antes de este fix --
                   # puntuaba 'unknown' y el pipeline lo enrutaba a WEB INVESTIGATION.
                   # A diferencia de los casos anteriores (que solo desperdiciaban
                   # presupuesto), aqui el verificador generico de race-condition
                   # (verify_generic_race_condition) SI marco VERIFIED=True al 88% de
                   # confianza -- contra un lab web completamente INVENTADO por Qwen
                   # desde cero ('POST /api/redeem', 'confirm_string=binoracle-race-
                   # condition-secret-...', CWE-78 mencionado sin venir a cuento), sin
                   # NINGUNA relacion real con una carrera de señales en C dentro de
                   # sshd. El mecanismo de doble-rafaga SI funciona correctamente para
                   # el vuln_class que fue DISEÑADO a probar (una carrera TOCTOU real
                   # de una app web, p.ej. canjear un cupon dos veces) -- el problema de
                   # raiz es exactamente este: enrutar una CVE de C/señales a un
                   # verificador de carreras HTTP nunca puede ser correcto, pasara lo
                   # que pasare dentro del verificador. Este es el ejemplo mas grave de
                   # esta clase de bug encontrado en toda la sesion: viola directamente
                   # la regla de "cero falsos positivos por construccion" del proyecto.
                   # Confirmado en vivo (CVE-2024-3094, el backdoor de XZ Utils/liblzma
                   # en la cadena de suministro): la descripcion de la NVD ("the liblzma
                   # build process extracts a prebuilt object file from a disguised test
                   # file...") no tiene ninguna palabra de _BIN_SIGNALS (no es un crash de
                   # memoria, es un backdoor insertado en tiempo de build) ni de
                   # _NATIVE_SIGNALS antes de este fix -- puntuaba 'unknown' y el pipeline
                   # lo enrutaba a WEB INVESTIGATION: el motor gasto los ~900s completos
                   # del presupuesto inventando y reconstruyendo un servidor Node.js/
                   # Express/SQLite ficticio con un endpoint 'sorting' vulnerable a SQLi,
                   # que no tiene absolutamente nada que ver con un backdoor de build de
                   # una libreria C. "liblzma" es un nombre de libreria especifico, misma
                   # categoria de riesgo-cero que "openssl"/"curl" ya en esta lista.
                   "kernel", "linux", "windows", "macos", "firmware",
                   # Confirmado en vivo (CVE-2024-32002, Git RCE via submodule
                   # hooks/symlinks durante `git clone --recurse-submodules`): la
                   # descripcion de la NVD para este tipo de bug ("repositories with
                   # submodules can be crafted...", "writing a hook", "symbolic link
                   # support") no tiene ninguna palabra de _BIN_SIGNALS (no habla de
                   # heap/buffer/overflow -- es un bug logico de path/symlink, no de
                   # corrupcion de memoria), asi que puntuaba 'unknown' en las cuatro
                   # listas y el pipeline lo enrutaba a WEB INVESTIGATION -- el motor
                   # gasto 650s completos inventando y reconstruyendo servidores HTTP
                   # Rust/Go ficticios con endpoints como 'GET /api/items?sorting=' que
                   # no tienen nada que ver con el bug real (un `git clone` local),
                   # mientras el PoC publico real que SI habia clonado (markuta/
                   # CVE-2024-32002, amalmurali47/git_rce -- ambos simples repos git con
                   # submodulos maliciosos) quedaba sin usar. "git" es exactamente la
                   # misma categoria que "curl"/"openssl"/"tar" ya en esta lista: una
                   # herramienta CLI nativa, nunca el backend de una app web.
                   # Confirmado en vivo (CVE-2026-127507, Oracle XML DB pre-auth RCE): la NVD
                   # (y en general los avisos tipo Oracle CPU) jamas menciona vocabulario de
                   # memoria (buffer overflow, integer underflow...) en su texto -- esos
                   # avisos son deliberadamente genericos, el detalle real de CWE solo vive en
                   # el PoC/advisory del investigador, nunca en la descripcion de NVD. Sin
                   # ninguna senal de _BIN_SIGNALS que matchear, esta CVE NUNCA se clasificaba
                   # como native/binary pasara lo que pasara por --vuln-class (que solo
                   # alimenta inv.vuln_class, NO esta clasificacion de alto nivel). "oracle
                   # database" (dos palabras, no "oracle" a secas) para no arrastrar productos
                   # Oracle que SI son web/Java reales (WebLogic, E-Business Suite, PeopleSoft)
                   # hacia la ruta binaria por error.
                   "oracle database",
                   # Bug real confirmado en vivo (CVE-2015-3306, ProFTPD mod_copy -- lectura/
                   # escritura de ficheros arbitrarios via 'site cpfr'/'site cpto'): la
                   # descripcion real de la NVD ("The mod_copy module in ProFTPD 1.3.5 allows
                   # remote attackers to read and write to arbitrary files...") no tiene
                   # ninguna palabra de _BIN_SIGNALS (no es corrupcion de memoria, es un bug
                   # logico de autorizacion de comandos FTP) ni "proftpd"/"ftp" estaban en
                   # ninguna de las cuatro listas -- puntuaba 'unknown' en las cuatro, y el
                   # pipeline enrutaba eso a WEB INVESTIGATION (igual que 'web'/'cli') para un
                   # demonio FTP real en C, sin superficie HTTP alguna. 'ftp' a secas (generico,
                   # cubre tambien vsftpd/pure-ftpd/wu-ftpd, protegido por limite de palabra al
                   # tener <=4 caracteres) ademas de 'proftpd' (nombre especifico de este
                   # demonio).
                   "proftpd", "ftp"]

# Library-level CVEs: affect a package/library that needs a wrapper app to exploit via HTTP
_LIBRARY_PACKAGES = [
    "jinja2", "jinja", "pyyaml", "yaml", "pickle", "marshal", "shelve",
    "werkzeug", "markupsafe", "mako", "chameleon", "genshi",
    "cryptography", "paramiko", "twisted", "aiohttp", "httpx",
    "pillow", "pil", "imagemagick", "libmagick",
    "lxml", "defusedxml", "xmltodict", "pyexpat",
    "numpy", "pandas", "scipy", "scikit",
    "sqlalchemy", "peewee", "tortoise",
    "celery", "kombu", "redis-py", "pymongo",
    # Frameworks that can appear as library CVEs (ORM/middleware bugs with no endpoint)
    "gradio", "rack", "django",
]
# Signals that imply NO direct HTTP endpoint on the vulnerable component
_LIBRARY_SIGNALS = [
    "sandbox escape", "sandbox bypass", "template injection", "ssti",
    "arbitrary code via template", "template engine", "render_template_string",
    "unsafe deserialization", "deserialization of untrusted",
    "library", "python package", "pip install", "via crafted",
]


def _is_library_cve(cve_info, llm_notes: dict) -> bool:
    """Return True when the CVE targets a standalone library that needs a custom wrapper app.

    Key guards:
    - WordPress/Drupal/Ghost/Craft/Strapi plugins always have their own HTTP layer,
      so they are NEVER library CVEs even if the description mentions template injection.
    - ssti/template-injection as a _vuln_class does NOT imply "library": CMSs (CraftCMS,
      Ghost, Drupal) run their template engine within the app, so a real endpoint exists.
    - "library" in the strategy text fired for 'this plugin library of features', not for
      a pure Python/npm library. We check the target_binary and docker_image for context.
    """
    desc = ((getattr(cve_info, "description", "") or "") + " " + str(llm_notes)).lower()

    # If a concrete HTTP endpoint is known, there IS an HTTP layer → not a library CVE.
    # This check must come first so that a known endpoint short-circuits all signal matching,
    # even when the LLM-generated strategy text contains the word "library".
    _ep = (llm_notes.get("endpoint", "") or "").strip()
    if _ep and _ep not in ("?", "unknown", "n/a"):
        return False

    # If the target is a WordPress/Drupal/CMS plugin or theme → definitely NOT a library CVE
    _cms_ctx = any(tok in desc for tok in (
        "wordpress", "wp-", "plugin for wordpress", "drupal", "ghost cms",
        "craftcms", "craft cms", "strapi", "joomla", "prestashop", "magento",
        "/wp-admin/", "/wp-content/", "admin-ajax.php", "/wp-json/",
    ))
    if _cms_ctx:
        return False

    # If the LLM or analyst set a docker_image or docker_compose, there's a lab → not a library CVE
    if llm_notes.get("docker_image") or llm_notes.get("dockerfile_body"):
        return False

    pkg_hit = any(p in desc for p in _LIBRARY_PACKAGES)
    # Exclude 'ssti'/'template injection' from triggering library detection when the
    # target_binary is a web application (not a bare Python/node package).
    _tb = str(llm_notes.get("target_binary") or "").lower()
    _web_app_binary = any(tok in _tb for tok in ("cms", "app", "server", "api", "web", "craft"))
    _skip_ssti_signal = _web_app_binary
    _ssti_signals = {"ssti", "template injection", "template engine", "render_template_string",
                     "arbitrary code via template"}
    sig_hit = any(
        s in desc for s in _LIBRARY_SIGNALS
        if not (_skip_ssti_signal and s in _ssti_signals)
    )
    no_endpoint = (llm_notes.get("endpoint", "") or "").strip() in ("", "?", "unknown", "n/a")
    return (pkg_hit or sig_hit) and no_endpoint


def _signal_match(signal: str, text: str) -> bool:
    """Match signal against text. Use word-boundary check for short signals (<=4 chars)
    to avoid false positives like 'rop' in 'improper' or 'pe' in 'permission'.

    Multi-word signals also tolerate a hyphen<->space mismatch against the real text (same
    normalization convention as _pkg_name_grounded_in_text's unhyphenated check below, applied
    here on the TEXT side instead of a package name). Confirmado en vivo buscando el fraseo
    real de NVD para CVEs de memoria conocidas: "use-after-free"/"heap-use-after-free" (p.ej.
    CVE-2024-22956, CVE-2024-22920, swftools) y "double-free" (p.ej. CVE-2024-2002, libdwarf)
    aparecen con GUION en la descripcion real tan a menudo como con espacio -- un signal
    literal de una sola forma ("use after free", "double free") se perdia media de las CVEs
    reales de esa clase sin ningun motivo salvo la puntuacion del texto original."""
    if len(signal) <= 4 or re.fullmatch(r'\w+', signal):
        # Bug real confirmado en vivo (CVE-2022-42889, Apache Commons Text "Text4Shell"):
        # el signal web 'express' (7 caracteres -- por encima del viejo umbral de <=4 que
        # exigia limite de palabra) coincidia por SUBCADENA dentro de la palabra inglesa
        # normal "expressions" ("...execute EXPRESSions using the JVM script execution
        # engine..."), sin ninguna relacion real con el framework Express.js -- puntuaba
        # web=1 para una CVE de interpolacion de variables en una libreria Java, que no
        # tiene nada que ver con Node/Express. El umbral de longitud fijo (<=4) solo
        # protegia señales cortas tipo 'rop'/'pe' (ver docstring); cualquier señal de UNA
        # SOLA PALABRA alfanumerica (sin guion/punto/parentesis, que _SYSTEM_BIN_PREFIX_RE
        # y companeros ya saben que rompen \b de todas formas) tiene exactamente el mismo
        # riesgo de aterrizar a medias dentro de una palabra inglesa normal o un termino
        # no relacionado mas largo, sea cual sea su longitud -- ningun nombre de producto/
        # framework real en esta lista necesita jamas matchear como subcadena de otra
        # palabra. Las señales con guion/punto/parentesis ('mach-o', 'node.js', 'assert(')
        # siguen la rama de abajo sin cambios -- \b no funciona de forma fiable con esa
        # puntuacion.
        return bool(re.search(r'\b' + re.escape(signal) + r'\b', text))
    if signal in text:
        return True
    if " " in signal:
        return signal.replace(" ", "-") in text
    return False


def _classify(cve_info, llm_notes: dict) -> str:
    # Confirmado en vivo (CVE-2026-127507, Oracle XML DB -- un RCE por protocolo binario crudo
    # TNS, no SQLi), en TRES intentos de fix sucesivos sobre la misma CVE antes de dar con la
    # causa real: esta funcion usaba texto derivado de llm_notes (primero el dict entero via
    # str(), luego solo sus valores) como parte del texto a puntuar contra _WEB_SIGNALS/
    # _BIN_SIGNALS/etc. El problema de fondo, mas alla de cualquier clave/valor concreto: el
    # prompt de la hipotesis inicial del LLM (_RESEARCH_SYS, cve_agent.py) le pide
    # explicitamente http_method/endpoint/parameters/trigger COHERENTES con el vuln_class que
    # el mismo LLM ya adivino -- aqui adivino mal ('sqli'), asi que TODOS esos campos salieron
    # rellenos con prosa de sabor web ("peticion HTTP", nombres de parametro, etc.), no solo
    # el campo vuln_class en si. Filtrar claves concretas (vuln_class/technique, o la clave
    # 'endpoint') no ataja esto: el dict ENTERO esta sesgado hacia la hipotesis ya adivinada.
    # Alimentar ESE dict de vuelta a la funcion que se supone decide independientemente si la
    # CVE es web o nativa es circular por construccion -- una adivinanza inicial equivocada se
    # auto-confirma en vez de corregirse. Fix real: clasificar SOLO desde cve_info.description
    # (el texto de la NVD, independiente de cualquier interpretacion previa del LLM) -- nunca
    # desde llm_notes. El parametro se mantiene por compatibilidad de firma con los call
    # sites existentes, pero ya no se usa para puntuar.
    text = ((getattr(cve_info, "description", "") or "")).lower()
    # Confirmado en vivo (CVE-2022-37434, zlib: heap-based buffer over-read/overflow real en
    # inflate.c): empataba 1-1 entre "web" (solo por "nodejs" -- un simple NOTA de la NVD sobre
    # que' CONSUMIDORES empaquetan este codigo, no que el bug viva en Node.js) y "binary" (por
    # "buffer overflow", literal y especifico). `max(scores, key=scores.get)` en un empate
    # devuelve SIEMPRE la primera clave con ese valor segun el orden de insercion del dict --
    # con "web" definida primero, cualquier empate con binary/cli/native se resolvia a favor de
    # "web" sin importar que' tan especifica fuera la senal de cada lado. Fix: en un empate,
    # preferir binary/native/cli sobre web -- estas tres listas son casi todas terminos de
    # clase de vulnerabilidad o de producto especificos (heap overflow, double free, sudo,
    # openssl...), mientras que _WEB_SIGNALS mezcla terminos de vulnerabilidad REALES (sqli,
    # xss, idor...) con una lista larga de nombres de framework/tecnologia (nodejs, django,
    # rails...) que aparecen a menudo en una NVD solo como contexto/nota lateral, no como el
    # propio objetivo vulnerable. El orden de insercion decide el desempate: "web" al final.
    scores = {
        "binary": sum(1 for s in _BIN_SIGNALS    if _signal_match(s, text)),
        "native": sum(1 for s in _NATIVE_SIGNALS if _signal_match(s, text)),
        "cli":    sum(1 for s in _CLI_SIGNALS    if _signal_match(s, text)),
        "web":    sum(1 for s in _WEB_SIGNALS    if _signal_match(s, text)),
    }
    best = max(scores, key=scores.get)
    # Bug real GRAVE, confirmado en vivo (CVE-2021-3156, "Baron Samedit" -- heap-based buffer
    # overflow real en sudo, CVSS 7.8, CISA KEV): texto de la NVD puntuaba binary=1 ("buffer
    # overflow"), native=1 ("sudo"), cli=2 ("command line", "argument") -- 'cli' ganaba por
    # CANTIDAD BRUTA pese a que ambos lados tienen vocabulario INEQUIVOCO de corrupcion de
    # memoria nativa. La propia descripcion de _CLI_SIGNALS mas arriba ya documenta su
    # proposito real: distinguir una app web pasando argv controlado a un binario, NUNCA
    # una CVE nativa que simplemente describe su propio vector de disparo LOCAL con las
    # mismas palabras genericas ("...via un argumento de linea de comandos que..." es como
    # CASI cualquier CVE de sudo/bash/tar/etc. describe el trigger). Misma clase de bug ya
    # arreglada una vez quitando "tool"/"utility" de esta misma lista (ver el comentario de
    # _CLI_SIGNALS) -- aqui el resto de palabras genericas ("command line", "argument") hacen
    # exactamente lo mismo. Mientras binary/native scoreen CUALQUIER acierto real, nunca
    # deben perder frente a los aciertos genericos de cli.
    if best == "cli" and (scores["binary"] > 0 or scores["native"] > 0):
        best = "binary" if scores["binary"] >= scores["native"] else "native"
    return best if scores[best] > 0 else "unknown"


def _auto_learn_web_signal(cve_info, llm_notes: dict, llm, step) -> bool:
    """When CVE is classified as binary/native but description suggests a web app,
    ask the LLM to extract the key technology term, add it to _WEB_SIGNALS in memory
    AND patch auto_chain.py on disk so future runs benefit immediately.

    Returns True if a new signal was added and reclassification should happen.

    NOTA (auditoria de uso del LLM, 2026-12-11, ver CAMPAIGN_2026-12-05.md): esta funcion
    PARECE un candidato (b) para fast_llm (extraer una sola keyword literal) pero una
    comparacion en vivo contra Ollama real (qwen2.5-coder:7b principal vs qwen2.5:3b como
    candidato rapido, mismo CVE de prueba sobre 'Immich') mostro degradacion reproducible:
    7b extrajo correctamente 'immich' (la tecnologia especifica, nueva, que el objetivo de
    esta funcion es encontrar); 3b devolvio 'web' -- generico, ya presente en _WEB_SIGNALS,
    por lo que la funcion correctamente lo descarta pero el resultado neto es que 3b NUNCA
    aprende la señal nueva que esta funcion existe para aprender. Por eso se deja
    intencionalmente en `llm` (el modelo principal) y NO se convierte -- ver el informe de
    la campana para el detalle completo de la comparacion."""
    if llm is None or not getattr(llm, "available", lambda: False)():
        return False
    desc = ((getattr(cve_info, "description", "") or "") + " " + str(llm_notes)).lower()
    # Confirmado en vivo (CVE-2026-127507, Oracle XML DB): quitar "server" de
    # _QUICK_WEB_HINTS (ver mas abajo) no bastaba por si solo -- la misma descripcion tambien
    # contiene "https", que sigue matcheando "http" como subcadena (cualquier CVE que mencione
    # TLS/HTTPS como protocolo de transporte lo contiene, sea o no una app web real), asi que
    # el heuristico rapido igual pasaba a preguntarle al LLM, que SI extrajo un "signal" valido
    # y reclasifico de todos modos. Guarda mas robusta: si la CVE ya matcheo un signal
    # MULTI-PALABRA de _NATIVE_SIGNALS (p.ej. "oracle database" -- especifico, no una palabra
    # ambigua suelta como "server"/"linux"), esta funcion NUNCA existio para segundas-adivinar
    # esa clasificacion; su proposito real es solo rescatar casos donde NINGUNA senal fuerte
    # matcheo y la clasificacion native/binary fue un default debil.
    _strong_native_hit = any(" " in s and s in desc for s in _NATIVE_SIGNALS)
    if _strong_native_hit:
        return False
    # Quick heuristic: if any generic web indicator is present in the raw description
    # but _WEB_SIGNALS didn't score it, the specific product name is likely missing.
    #
    # Confirmado en vivo (CVE-2026-127507, Oracle XML DB pre-auth RCE): la descripcion dice
    # literalmente "Oracle Database Server" -- "server" bastaba para disparar este heuristico
    # y la CVE, YA correctamente clasificada "native" (via el signal especifico "oracle
    # database" en _NATIVE_SIGNALS), se reclasificaba a "web" acto seguido, deshaciendo esa
    # clasificacion. "server" es demasiado generico para esta señal: practicamente cualquier
    # daemon/servicio NATIVO se describe a si mismo como "a server" (FTP server, DNS server,
    # SSH server, Oracle Net listener...) sin que eso implique una app web real -- a diferencia
    # de "endpoint"/"rest"/"dashboard"/"login" (contexto de aplicacion web real), que se
    # mantienen. Quitado para que esta funcion no siga desarmando clasificaciones nativas ya
    # correctas basadas en una palabra que no distingue nada.
    _QUICK_WEB_HINTS = ["http", "web", "api", "rest", "endpoint", "request",
                        "authentication", "authorization", "login", "admin", "dashboard"]
    if not any(h in desc for h in _QUICK_WEB_HINTS):
        return False  # genuinely not a web CVE

    from ..llm.base import Message
    prompt = (
        "CVE description: " + (getattr(cve_info, "description", "") or "") + "\n\n"
        "This CVE was misclassified as 'binary/native' by a keyword scorer. "
        "The description suggests it may be a web application vulnerability. "
        "Extract the SINGLE most specific technology keyword that identifies this as a web app "
        "(e.g. 'mattermost', 'nextcloud', 'grafana', 'keycloak', 'harbor'). "
        "Rules: lowercase, 1-3 words max, no version numbers, must appear in the description. "
        'Reply with ONLY valid JSON: {"signal": "keyword"} or {"signal": ""} if unsure.'
    )
    try:
        raw = llm.chat([Message("user", prompt)], json_mode=True)
        import json as _json
        from ._llm_json import strip_json_fences as _strip_json_fences
        data = _json.loads(_strip_json_fences(raw))
        signal = (data.get("signal") or "").strip().lower()
    except Exception:
        return False

    if not signal or len(signal) > 40 or signal in _WEB_SIGNALS:
        return False

    # Verify the signal actually appears in the description (guard against hallucination)
    if signal not in desc:
        return False

    step(f"  AUTO-LEARN: añadiendo '{signal}' a _WEB_SIGNALS")

    # 1) Update in-memory list immediately (affects this run)
    _WEB_SIGNALS.append(signal)

    # 2) Patch auto_chain.py on disk (affects all future runs)
    #
    # ROOT CAUSE (diagnosed, fixed 2026-12-11): this used to anchor the insertion point
    # on a hardcoded string equal to whatever the LAST few entries of _WEB_SIGNALS were
    # at the time this code was written ('"astro",\n]'). Every time the list grows (and
    # it has, repeatedly — see the "Node.js ecosystem" section above), that anchor no
    # longer matches the current tail, so `old_tail in src` (and the fallback `old_last
    # in src`) is False, `src` is never modified, and the file gets rewritten byte-for-
    # byte identical to itself — a pure no-op — while the code below unconditionally
    # logged "actualizado en disco" as if the patch had landed. No exception, no warning:
    # a silently failing self-patch.
    #
    # FIX: locate the _WEB_SIGNALS list literal STRUCTURALLY — by matching its own
    # `_WEB_SIGNALS = [` opener through to ITS closing `]` — instead of pattern-matching
    # specific current contents. This can never go stale as the list grows, because it
    # doesn't care what the list contains, only where it ends. We then verify the write
    # actually changed the file (and that the new signal is present on a read-back)
    # before logging success; if the list literal can't be found, or the content on disk
    # doesn't change, we raise so the except branch logs a clear failure instead of a
    # false "success" message.
    try:
        _this_file = os.path.abspath(__file__)
        with open(_this_file, "r", encoding="utf-8") as fh:
            src = fh.read()
        _web_signals_list_re = re.compile(r'(_WEB_SIGNALS = \[\n.*?\n)(\])', re.DOTALL)
        match = _web_signals_list_re.search(src)
        if not match:
            raise RuntimeError("_WEB_SIGNALS list literal not found in source")
        insertion = f'    "{signal}",\n'
        new_src = src[:match.end(1)] + insertion + src[match.end(1):]
        if new_src == src:
            raise RuntimeError("patch produced no change to source")
        with open(_this_file, "w", encoding="utf-8") as fh:
            fh.write(new_src)
        # Verify the write actually landed on disk before claiming success.
        with open(_this_file, "r", encoding="utf-8") as fh:
            verify_src = fh.read()
        if f'"{signal}"' not in verify_src:
            raise RuntimeError("read-back after write did not contain new signal")
        step(f"  AUTO-LEARN: auto_chain.py actualizado en disco con '{signal}'")
    except Exception as exc:
        step(f"  AUTO-LEARN: fallo al parchear disco ({exc}) — solo en memoria")

    return True


# ── Patch diff stage ──────────────────────────────────────────────────────────

_DRUPAL_SA_RE = re.compile(r"https://www\.drupal\.org/(sa-core-[\w-]+|sa-contrib-[\w-]+)", re.I)
_DRUPAL_SHORTLINK_RE = re.compile(
    r'rel="shortlink"\s+href="https://www\.drupal\.org/node/(\d+)"')
_DRUPAL_RELEASE_LINK_RE = re.compile(r'/project/([\w-]+)/releases/([\w.\-]+)')


def _resolve_drupal_sa_commit_urls(sa_url: str, max_commits: int = 3) -> List[str]:
    """Resolve a Drupal security-advisory URL (``drupal.org/sa-core-YYYY-NNN`` /
    ``sa-contrib-...``) to real, downloadable ``.diff`` commit URLs.

    Root cause this works around: Drupal SAs deliberately never link a patch/diff —
    NVD's reference list for a Drupal CVE and the advisory HTML itself only ever give a
    *fixed version number* (e.g. "upgrade to Drupal 9.5.11"), on purpose, to slow down
    attackers racing to diff the fix before sites update (confirmed live: fetched a real
    SA page and its node JSON, neither contains a commit/diff link). But Drupal core's
    real development moved years ago to a self-hosted GitLab instance
    (git.drupalcode.org), which exposes a normal public GitLab API (confirmed live, no
    auth required). That lets us walk a chain that's fully generic (no per-CVE
    hardcoding, works for any Drupal core/contrib SA that resolves a node + a release):

      SA URL -> node id (``<link rel="shortlink">``) -> node JSON (``field_sa_solution``
      release links) -> the fixed release's tag/commit (GitLab tags API) -> the previous
      tag in the same minor branch -> the commits between them (GitLab compare API) ->
      each commit's raw unified diff via GitLab's own ``.diff`` suffix (confirmed live to
      return ``text/plain``, same convention GitHub already uses elsewhere in this file).

    Pure version-bump commits (message is just "Drupal X.Y.Z") are filtered out so only
    the real fix commit(s) are returned. Best-effort: any failure at any step returns [].
    """
    if not _DRUPAL_SA_RE.search(sa_url or ""):
        return []
    import json as _jj
    import urllib.parse as _up
    try:
        html = _download(sa_url, timeout=15)
        if not html:
            return []
        nid_m = _DRUPAL_SHORTLINK_RE.search(html)
        if not nid_m:
            return []
        node_txt = _download(f"https://www.drupal.org/api-d7/node/{nid_m.group(1)}.json",
                             timeout=15)
        if not node_txt:
            return []
        node = _jj.loads(node_txt)
        sol_html = ((node.get("field_sa_solution") or {}).get("value")) or ""
        releases = _DRUPAL_RELEASE_LINK_RE.findall(sol_html)
        if not releases:
            return []
        urls: List[str] = []
        _seen_proj: set = set()
        for project, version in releases[:2]:  # usually 1-2 branches get a fix (e.g. 8.5.x/8.6.x)
            if project in _seen_proj:
                continue
            _seen_proj.add(project)
            proj_path = _up.quote(f"project/{project}", safe="")
            tags_txt = _download(
                f"https://git.drupalcode.org/api/v4/projects/{proj_path}/repository/tags"
                f"?search={_up.quote(version)}&per_page=5", timeout=15)
            if not tags_txt:
                continue
            fixed_tag = next((t for t in _jj.loads(tags_txt) if t.get("name") == version), None)
            if not fixed_tag:
                continue
            fixed_sha = fixed_tag["commit"]["id"]
            fixed_date = fixed_tag["commit"]["created_at"]
            branch_prefix = ".".join(version.split(".")[:2]) + "."
            all_tags_txt = _download(
                f"https://git.drupalcode.org/api/v4/projects/{proj_path}/repository/tags"
                f"?search={_up.quote(branch_prefix)}&per_page=100", timeout=15)
            if not all_tags_txt:
                continue
            candidates = [t for t in _jj.loads(all_tags_txt)
                          if t.get("name", "").startswith(branch_prefix)
                          and t["commit"]["created_at"] < fixed_date]
            if not candidates:
                continue
            prev_sha = max(candidates, key=lambda t: t["commit"]["created_at"])["commit"]["id"]
            cmp_txt = _download(
                f"https://git.drupalcode.org/api/v4/projects/{proj_path}/repository/compare"
                f"?from={prev_sha}&to={fixed_sha}", timeout=20)
            if not cmp_txt:
                continue
            for c in (_jj.loads(cmp_txt).get("commits") or []):
                if re.fullmatch(r"Drupal [\d.]+", (c.get("message") or "").strip()):
                    continue  # pure version-bump commit, not the real fix
                sha = c.get("id")
                if sha:
                    urls.append(f"https://git.drupalcode.org/project/{project}/-/commit/{sha}.diff")
        return list(dict.fromkeys(urls))[:max_commits]
    except Exception:
        return []


def _find_patch_urls(cve_info) -> List[str]:
    """Find ALL patch/diff URLs from CVE references, ordered by quality."""
    refs = getattr(cve_info, "references", []) or []
    urls = []
    _ghsa_ids: list[str] = []  # GitHub Security Advisory IDs to fetch later
    _drupal_sa_urls: list[str] = []  # Drupal advisory URLs to resolve after the main loop
    for ref in refs:
        url = ref.get("url", "") if isinstance(ref, dict) else str(ref)
        if not url:
            continue
        # Direct commit diff (highest quality)
        m = re.search(r"(https://github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40})", url)
        if m:
            urls.append(m.group(1) + ".diff")
            continue
        # Pull request / compare view (extract merge commit if visible)
        m_pr = re.search(
            r"(https://github\.com/[^/]+/[^/]+/pull/\d+/commits/[0-9a-f]{7,40})", url)
        if m_pr:
            urls.append(m_pr.group(1).replace("/pull/", "/commit/").rsplit("/commits/", 1)[0]
                        + "/commit/" + m_pr.group(1).rsplit("/", 1)[-1] + ".diff")
            continue
        # GitLab commit (cualquier instancia -- gitlab.com, gitlab.freedesktop.org,
        # gitlab.gnome.org, etc. -- todas usan la misma convencion de URL '/-/commit/<hash>').
        # Bug real encontrado en vivo: CVE-2026-23865 (FreeType) solo tiene el commit del
        # parche enlazado en NVD como 'https://gitlab.com/freetype/freetype/-/commit/<hash>',
        # NUNCA como github.com -- aunque el MISMO commit tambien existe en el espejo de
        # GitHub del proyecto, esta funcion nunca llegaba siquiera a intentarlo, asi que la
        # cadena entera degradaba a 'HUECO (sin exploit publico)' pese a que un parche real y
        # resoluble SI existia. GitLab soporta el mismo sufijo '.diff'/'.patch' en URLs de
        # commit que GitHub, asi que el patron de conversion es identico.
        m_gl = re.search(
            r"(https://gitlab\.[^/]+/[^/]+/[^/]+)/-/commit/([0-9a-f]{7,40})", url)
        if m_gl:
            urls.append(f"{m_gl.group(1)}/-/commit/{m_gl.group(2)}.diff")
            continue
        if url.endswith(".diff") or url.endswith(".patch"):
            urls.append(url)
            continue
        # GitHub Security Advisory: collect GHSA IDs to try the API
        m_ghsa = re.search(r"(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})", url, re.I)
        if m_ghsa:
            _ghsa_ids.append(m_ghsa.group(1).upper())
            continue
        # Drupal security advisory (drupal.org/sa-core-.../sa-contrib-...): never links a
        # patch directly, resolved separately below via git.drupalcode.org's GitLab API.
        if _DRUPAL_SA_RE.search(url):
            _drupal_sa_urls.append(url)
    # Also check patch_intel block
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        pi = ref.get("patch_intel")
        if pi:
            for fc in (pi.get("fix_commits") or []):
                fc_url = fc.get("url", "")
                if fc_url and "github.com" in fc_url:
                    urls.append(fc_url + ".diff")
    # Try fetching GHSA advisory JSON from api.github.com to find patch commits
    for _ghsa in _ghsa_ids[:2]:  # max 2 GHSA lookups per CVE
        try:
            _ghsa_url = f"https://api.github.com/advisories/{_ghsa}"
            _ghsa_data = _download(_ghsa_url, timeout=10)
            if _ghsa_data:
                import json as _jj
                _d = _jj.loads(_ghsa_data)
                for _ref in (_d.get("references") or []):
                    _ru = _ref if isinstance(_ref, str) else _ref.get("url", "")
                    _mc = re.search(
                        r"(https://github\.com/[^/]+/[^/]+/commit/[0-9a-f]{7,40})", _ru)
                    if _mc:
                        urls.append(_mc.group(1) + ".diff")
        except Exception:
            pass
    # Drupal SA(s): resolve to real git.drupalcode.org commit .diff URLs (see
    # _resolve_drupal_sa_commit_urls for why drupal.org never gives one directly)
    for _sa_url in _drupal_sa_urls[:2]:
        urls.extend(_resolve_drupal_sa_commit_urls(_sa_url))
    return list(dict.fromkeys(urls))  # deduplicate, preserve order


def _download(url: str, timeout: int = 20) -> Optional[str]:
    try:
        import urllib.request
        req = urllib.request.Request(url, headers={"User-Agent": "binoracle-chain/0.4"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(512_000).decode(errors="replace")
    except Exception:
        return None


def _find_related_github_issues(repo_url: str, vuln_function: str = "",
                                cve_id: str = "", timeout: float = 10.0) -> List[dict]:
    """Search GitHub issues/PRs in a repo for mentions of the vulnerable function.

    Used after patch diff analysis to find unreported variants or proof-of-concept
    discussions that pre-date a CVE assignment. Only reads public issue titles/URLs.

    Returns list of {title, url, state, number} dicts, max 5 results.
    Uses the public GitHub search API — no token needed but rate-limited (10/min unauth).
    Non-fatal: returns [] on any error.
    """
    import json as _j
    import re as _re

    # Extract owner/repo from commit URL like https://github.com/owner/repo/commit/abc
    _repo_m = _re.search(r"github\.com/([^/]+/[^/]+)", repo_url or "")
    if not _repo_m:
        return []
    repo = _repo_m.group(1).rstrip("/")
    repo = _re.sub(r"/commit.*|/pull.*|/compare.*|\.diff$|\.patch$", "", repo)

    # Build search query: vuln_function OR CVE-ID in repo
    _terms: list[str] = []
    if vuln_function and vuln_function not in ("?", ""):
        _terms.append(vuln_function)
    if cve_id:
        _terms.append(cve_id)
    if not _terms:
        return []
    q = "+OR+".join(f"{t}" for t in _terms[:2]) + f"+repo:{repo}"

    try:
        import urllib.request as _ur
        import urllib.parse as _up
        _url = f"https://api.github.com/search/issues?q={_up.quote(q, safe='+:/')}&per_page=5"
        req = _ur.Request(_url, headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "binoracle/cvefeed",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        with _ur.urlopen(req, timeout=timeout) as resp:
            data = _j.loads(resp.read())
        return [
            {"title": it.get("title", ""), "url": it.get("html_url", ""),
             "state": it.get("state", ""), "number": it.get("number", 0)}
            for it in (data.get("items") or [])[:5]
        ]
    except Exception:
        return []


def _run_patch_stage(cve_id: str, cve_info, result: ChainResult,
                     step: Callable, tmpdir: str) -> str:
    t = _t()
    _banner(step, f"[4/8] PATCH DIFF — {cve_id}")
    urls = _find_patch_urls(cve_info)
    if not urls:
        step("  sin URL de parche en referencias NVD")
        result.add_step("patch_diff", "skip", "no patch URL")
        return ""

    for patch_url in urls[:3]:
        step(f"  descargando: {patch_url[:90]}...")
        patch_text = _download(patch_url)
        if not patch_text:
            continue
        lines = patch_text.splitlines()
        added   = sum(1 for l in lines if l.startswith("+") and not l.startswith("+++"))
        removed = sum(1 for l in lines if l.startswith("-") and not l.startswith("---"))
        step(f"  parche: +{added} líneas añadidas, -{removed} eliminadas")

        # Store raw diff for source-level analysis in Stage 4b
        result.evidence["raw_patch_text"] = patch_text[:65536]  # cap at 64KB
        result.evidence["patch_diff_url"] = patch_url  # for YWH references section

        # patchdiff v2
        old_path = os.path.join(tmpdir, "patch.diff")
        with open(old_path, "w") as f:
            f.write(patch_text)
        try:
            from .patchdiff import run_patchdiff, render_patchdiff
            dr = run_patchdiff(old_path, old_path)
            dr.cve_id = cve_id
            summary = render_patchdiff(dr)
            # Confirmado en vivo (mypy attr-defined): DiffResult no tiene 'security_score' ni
            # 'hunks' -- NUNCA los tuvo (ver patchdiff.py: es 'changed: List[ChangedFunc]', y
            # 'security_score' es una propiedad POR FUNCION de ChangedFunc, no un agregado del
            # DiffResult). dr.security_score crasheaba siempre con AttributeError, atrapado por
            # el 'except Exception' de mas abajo -- la rama "patchdiff v2" entera (con su score
            # real y la correlacion B10 de GitHub issues con el nombre de la funcion vulnerable)
            # nunca completaba una sola vez; todo caia siempre al resumen crudo basado en regex
            # del fallback. render_patchdiff(dr) (una linea arriba) SI usa la API real
            # (dr.changed, f.security_score, f.name) y por eso nunca fallaba -- de ahi que el
            # bug pasara desapercibido (el resumen SI se generaba, solo el resto del bloque no).
            _best_sec_score = max((f.security_score for f in dr.changed), default=0.0)
            step(f"  patchdiff: tipo={dr.patch_type.value}, "
                 f"score_seguridad={_best_sec_score:.1f}")
            result.add_step("patch_diff", "ok",
                            f"type={dr.patch_type.value} +{added}/-{removed}",
                            elapsed=t())
            # B10: search for related GitHub issues/PRs (non-fatal, opt-in via env)
            if os.environ.get("BINORACLE_GITHUB_ISSUES", "1").strip() not in ("0", "false", "no"):
                _vuln_fn = ""
                if dr and dr.changed:
                    # Pick function name from highest-confidence changed function
                    _best = max(dr.changed, key=lambda h: getattr(h, "security_score", 0), default=None)
                    if _best:
                        _vuln_fn = getattr(_best, "name", "") or ""
                _issues = _find_related_github_issues(
                    repo_url=patch_url, vuln_function=_vuln_fn, cve_id=cve_id)
                if _issues:
                    step(f"  B10: {len(_issues)} issue(s)/PR(s) relacionados en repo GitHub")
                    result.evidence["github_related_issues"] = _issues
                    _issue_md = "\n\n### Issues/PRs relacionados (GitHub)\n"
                    for _iss in _issues:
                        _state = f"[{_iss['state']}]" if _iss.get("state") else ""
                        _issue_md += f"- {_state} **#{_iss.get('number','')}** {_iss.get('title','')} — {_iss.get('url','')}\n"
                    summary += _issue_md
            return summary
        except Exception:
            summary = (f"## Patch diff — {cve_id}\n\n"
                       f"- **URL**: {patch_url}\n"
                       f"- **Cambios**: +{added} líneas / -{removed} líneas\n\n"
                       f"### Funciones modificadas\n")
            # Extract function names from diff
            for l in lines:
                if l.startswith("@@") and "def " in l or "function " in l or "++" in l:
                    summary += f"- `{l[2:].strip()}`\n"
            result.add_step("patch_diff", "ok", f"+{added}/-{removed}", elapsed=t())
            return summary
    result.add_step("patch_diff", "warn", "all patch downloads failed")
    return ""


# ── Binary analysis stage ─────────────────────────────────────────────────────

def _run_binary_stage(cve_id: str, binary_path: str,
                       result: ChainResult, step: Callable, llm=None) -> str:
    t = _t()
    _banner(step, f"[5/8] BINARY ANALYSIS — {os.path.basename(binary_path)}")
    parts = []

    # Quick triage
    try:
        from .triage import triage_cve, render_triage
        from ..oracles import build_registry
        step("  triage: ELF header + mitigaciones + imports...")
        reg = build_registry(binary_path)
        tr  = triage_cve(cve_id=cve_id, binary=binary_path, registry=reg, on_step=step)
        tmd = render_triage(tr)
        parts.append(tmd)
        label = tr.score.label if tr.score else "?"
        step(f"  triage confidence: {label}")
        result.add_step("triage", "ok", f"confidence={label}", elapsed=t())
    except Exception as e:
        step(f"  triage error: {e}")
        result.add_step("triage", "error", str(e)[:100])

    # Mitigation fingerprint + bypass
    try:
        from .mitigation_bypass import analyze_mitigations, render_mitigation_report
        t2 = _t()
        step("  mitigaciones: NX, PIE, Canary, RELRO, CFI, ASan, SafeStack...")
        mr  = analyze_mitigations(binary_path, llm=llm)
        mmd = render_mitigation_report(mr)
        result.mitigation_report = mmd
        parts.append(mmd)
        present = [m.name for m in mr.mitigations if m.present]
        step(f"  mitigaciones presentes: {', '.join(present) or 'ninguna'}")
        result.add_step("mitigation_bypass", "ok",
                        f"{len(present)} mitigations", elapsed=t2())
    except Exception as e:
        step(f"  mitigation_bypass error: {e}")
        result.add_step("mitigation_bypass", "error", str(e)[:100])

    # ROP chain if relevant
    try:
        t3 = _t()
        step("  buscando gadgets ROP...")
        # Bug real: `render_rop` nunca existio en rop.py (ImportError inmediato, tragado
        # por el except de abajo) y, aunque existiera, build_rop_chain() devuelve un string
        # ya renderizado (markdown + snippet pwntools), no un objeto con `.chains` -- este
        # paso de generacion de cadenas ROP en el pipeline de binarios nativos nunca
        # funciono. build_rop_chain() ya es el render final; se usa el marcador de fallo
        # real que la propia funcion emite ("Could not build a chain automatically") para
        # distinguir exito de "no se encontro nada".
        from .rop import build_rop_chain
        rc = build_rop_chain(binary_path)
        if rc and "Could not build a chain automatically" not in rc:
            step("  ROP: cadena generada")
            parts.append(rc)
            result.add_step("rop_chain", "ok", "chain built", elapsed=t3())
        else:
            result.add_step("rop_chain", "skip", "no chains found")
    except Exception:
        pass

    return "\n\n".join(parts)


_SOURCE_FILE_EXT = (".c", ".cc", ".cpp", ".h", ".hpp", ".py", ".rs", ".go", ".java",
                    ".rb", ".php", ".js", ".ts")


_PKG_VERSION_RANGE_RE = re.compile(r',|\bbefore\b|\bafter\b|\bthrough\b|\band\b', re.IGNORECASE)


def _pkg_version_looks_like_a_version_range(pkg_version: str) -> bool:
    """True cuando lo que el LLM puso en 'version' es claramente el texto COMPLETO de un
    rango de versiones afectadas copiado tal cual de la descripcion de la CVE (p.ej.
    'php==8.1.* before 8.1.29, 8.2.* before 8.2.20, 8.3.* before 8.3.8'), nunca una unica
    version instalable con apt/apk.

    Bug real confirmado en vivo (CVE-2024-4577, PHP-CGI RCE en Windows via argument
    injection): pkg_version salio literalmente como el rango de 3 clausulas de arriba.
    Usado tal cual en pkg_spec ('php=8.1.* before 8.1.29...'), los tres intentos exactos/
    prefijo de _auto_binary_stage fallan siempre (sintaxis de version invalida para apt), y
    el ultimo recurso sin version ('php*', glob) intenta instalar TODOS los paquetes que
    empiezan por 'php' -- confirmado en vivo con un 'docker build' real: esto falla
    ademas con 'E: Unable to correct problems, you have held broken packages' (paquetes
    PHP alternativos que se excluyen mutuamente por diseno, p.ej. php-yac vs php-apcu,
    phpX.Y-gmagick vs phpX.Y-imagick), y en la practica del pipeline completo el build
    entero se queda colgado hasta el timeout de 300s en vez de fallar rapido. Descartar
    esta 'version' basura dirige pkg_spec directamente al nombre PLANO del paquete
    ('apt-get install -y php', un metapaquete real que SI instala limpio), sin pasar nunca
    por los tres intentos de version condenados a fallar ni por el glob peligroso."""
    return (len(pkg_version) > 40 or
            bool(_PKG_VERSION_RANGE_RE.search(pkg_version)))


def _maybe_prepend_service_start(poc_cmd: str, setup_cmds: List[str], pkg_name: str) -> List[str]:
    """Si `poc_cmd` claramente se conecta a un servicio de red local (127.0.0.1/localhost)
    y ningun `setup_cmds` ya arranca nada en segundo plano, antepone un intento GENERICO,
    best-effort, de arrancar el propio servicio del paquete instalado antes de que poc_cmd
    intente conectarse.

    Bug real, confirmado en vivo TRES VECES esta sesion con CVEs distintas (Redis/Lua
    cjson, ProFTPD mod_copy, y la variante de Zephyr RTOS con un socket BLE): el apt-
    install deja el paquete vulnerable INSTALADO, pero nunca lo arranca como demonio --
    `apt-get install` solo copia los ficheros, no lanza ningun proceso (no hay systemd/
    init en un contenedor efimero de 'docker run ... sleep N'). poc_cmd conecta a
    127.0.0.1:<puerto> y falla con 'Connection refused'/un traceback de socket, nunca con
    un crash reconocible -- un falso NEGATIVO de infraestructura, nunca un falso positivo,
    pero bloquea CUALQUIER CVE de servicio de red bajo esta estrategia.

    Segundo bug real, encontrado DESPUES de arreglar el primero, reproduciendo el fallo
    exacto a mano (CVE-2015-3306, ProFTPD): con 'service proftpd start' SI intentandose,
    el demonio seguia sin arrancar ('...fail!') -- `/var/log/syslog` mostraba 'warning:
    unable to determine IP address of '<hostname del contenedor>'' / 'error: no valid
    servers configured'. Causa real: `verify_binary_crash_in_docker` SIEMPRE lanza el
    contenedor con `--network none` (deliberado, por seguridad -- "sin red: el PoC no
    deberia necesitarla"), asi que no hay NINGUNA interfaz de red mas alla de loopback, y
    Docker nunca añade una entrada en /etc/hosts para el propio hostname del contenedor
    cuando no hay red -- cualquier demonio (no solo proftpd) cuyo arranque resuelva su
    propio hostname a una IP para configurar su "servidor por defecto" falla igual.
    Confirmado el fix con un docker real: anadir `127.0.0.1 <hostname>` a /etc/hosts ANTES
    de arrancar el servicio hace que proftpd arranque limpio y responda en el puerto 21.

    Tres intentos encadenados con '||', todos silenciosos si no aplican (nunca rompe nada
    para un CLI/parser que no es un servicio):
      0. anadir una entrada de /etc/hosts para el propio hostname -> 127.0.0.1 (ver arriba).
      1. `service <pkg_name> start` -- funciona cuando apt SI registro un script real en
         /etc/init.d/<pkg_name> (el caso comun cuando el nombre de paquete coincide con el
         nombre del servicio, p.ej. 'proftpd').
      2. `<pkg_name> & sleep 1` -- arranca el binario del paquete directamente en segundo
         plano cuando su nombre de paquete ES tambien el nombre de su propio binario
         (redis-server, proftpd) -- no cubre el caso donde difieren (openssh-server/sshd,
         mysql-server/mysqld: mapear eso de forma generica y fiable queda fuera de alcance
         aqui, ver ROADMAP.md), pero cubre una fraccion real y significativa de CVEs de
         demonios simples."""
    if not poc_cmd or ("127.0.0.1" not in poc_cmd and "localhost" not in poc_cmd):
        return setup_cmds
    if any("&" in sc for sc in setup_cmds):
        return setup_cmds
    start_cmd = (f'(echo "127.0.0.1 $(hostname)" >> /etc/hosts) 2>/dev/null; '
                 f"(service {pkg_name} start 2>/dev/null || "
                 f"({pkg_name} & sleep 1)) 2>/dev/null; sleep 1 || true")
    return [start_cmd] + setup_cmds


def _pkg_name_looks_like_a_file_path(pkg_name: str) -> bool:
    """Rechazo mecanico generico, independiente de grounding: ningun nombre de paquete apt/apk
    real contiene '/' ni termina en una extension de fichero de codigo fuente. Confirmado en
    vivo (CVE-2026-15520, GNU LibreDWG, driver generado desde el diff real del parche): el LLM
    propuso pkg_name='src/decode.c' -- literalmente una ruta de fichero del propio diff dado
    como contexto, no un nombre de paquete. El chequeo de grounding (_pkg_name_grounded_in_text,
    "aparece en el texto dado") no lo rechazaba: la propia descripcion de la CVE SI menciona
    ese mismo fichero por su nombre -- "aparece en el texto" y "es un nombre de paquete valido"
    son chequeos DISTINTOS, nunca el mismo."""
    return "/" in pkg_name or pkg_name.lower().endswith(_SOURCE_FILE_EXT)


def _pkg_name_grounded_in_text(pkg_name: str, text: str) -> bool:
    """Variante de _value_grounded_in_text (cve_agent.py) especifica para nombres de paquete
    apt/apk, NO para payloads/valores citados -- NO la sustituye, es un chequeo adicional mas
    permisivo solo para esta superficie concreta.

    Confirmado en vivo (CVE-2018-20346, SQLite 'Magellan'): la NVD describe el producto como
    'SQLite' (sin el '3'), pero el nombre REAL del paquete Debian/Ubuntu es 'sqlite3' -- el LLM
    acerto el nombre de paquete correcto, pero _value_grounded_in_text lo descarto como
    'alucinacion' porque 'sqlite3' no es una subcadena literal de 'sqlite'. Esto bloquea
    sistematicamente CUALQUIER CVE de libreria C cuyo nombre de paquete normalice el nombre del
    producto de la forma habitual en distros Linux (sufijo de version: sqlite3, zlib1g,
    libpng16-16; prefijo 'lib': libxml2, libcurl4) -- exactamente la mayoria de CVEs de memoria
    reales en librerias del sistema, el tipo de CVE que este auto-lab existe para cubrir.

    A diferencia de un payload/valor citado (donde CUALQUIER desviacion es senal real de
    alucinacion -- ver el docstring de _value_grounded_in_text), un nombre de producto en prosa
    y su paquete de distro son el MISMO objeto real bajo una convencion de nomenclatura
    conocida, no dos valores distintos -- por eso un chequeo mas permisivo aqui no reabre el
    riesgo de alucinacion que _value_grounded_in_text existe para cerrar. Solo tolera, en ese
    orden: coincidencia exacta (delega en _value_grounded_in_text), quitar un sufijo numerico
    final (sqlite3->sqlite), quitar un prefijo 'lib' (libxml2->xml2->xml tras tambien quitar
    el sufijo), o cambiar guiones por espacios (oracle-database->oracle database -- confirmado
    en vivo, CVE-2026-127507: la NVD dice 'Oracle Database' con espacio, pero el nombre de
    paquete/slug que cualquier LLM propondria es 'oracle-database' con guion, la convencion
    universal de nombres de paquete/URL/slug frente a un nombre de producto en prosa). Un
    nombre sin relacion real (p.ej. 'lodash' propuesto para un CVE de SQLite) sigue sin pasar
    ninguna de las variantes."""
    from .cve_agent import _value_grounded_in_text
    if _value_grounded_in_text(pkg_name, text):
        return True
    stripped = re.sub(r"\d+[a-z]?$", "", pkg_name or "", flags=re.I)
    if stripped and stripped != pkg_name and _value_grounded_in_text(stripped, text):
        return True
    no_lib = re.sub(r"^lib", "", stripped or pkg_name or "", flags=re.I)
    if no_lib and no_lib != stripped and _value_grounded_in_text(no_lib, text):
        return True
    unhyphenated = (pkg_name or "").replace("-", " ").replace("_", " ")
    if unhyphenated and unhyphenated != pkg_name and _value_grounded_in_text(unhyphenated, text):
        return True
    return False


_POC_CMD_HOST_PLACEHOLDER_RE = re.compile(
    r"<\s*(?:target[_-]?host|host|ip|target[_-]?ip|server|hostname)\s*>", re.I)
_POC_CMD_PORT_PLACEHOLDER_RE = re.compile(r"<\s*(?:target[_-]?port|port)\s*>", re.I)
_POC_CMD_GENERIC_PLACEHOLDER_RE = re.compile(r"<[A-Za-z_][A-Za-z0-9_-]*>")


def _sanitize_poc_cmd_placeholders(poc_cmd: str, dockerfile_body: str) -> Tuple[str, str]:
    """Red de seguridad determinista para el bug real de CVE-2014-0160 (Heartbleed, confirmado
    en vivo): el LLM, pese al prompt ya corregido, puede seguir escribiendo notacion de
    placeholder tipo '<target_host>:<target_port>' DENTRO de poc_cmd en vez de un valor real --
    el shell la interpreta como sintaxis real ('<target_host>' como redireccion de entrada), no
    como algo a sustituir, y el PoC nunca llega a ejecutarse de verdad. poc_cmd corre siempre via
    'docker exec' DENTRO del mismo contenedor que el paquete vulnerable (ver
    verify_binary_crash_via_dockerfile) -- eso hace que el host sea SIEMPRE 127.0.0.1, un hecho
    arquitectonico de este pipeline, no una suposicion, asi que los placeholders de host se
    sustituyen sin mas. El puerto NO es deducible con la misma certeza (depende del servicio
    real) -- se intenta leer de un 'EXPOSE <puerto>' real en el propio Dockerfile generado; si no
    aparece ninguno, se devuelve el motivo para que el caller decline ejecutar un PoC roto en vez
    de fingir un resultado. Devuelve (poc_cmd_limpio, motivo_de_bloqueo_o_""); el PoC solo debe
    ejecutarse cuando el motivo esta vacio."""
    if not poc_cmd:
        return poc_cmd, ""
    cleaned = _POC_CMD_HOST_PLACEHOLDER_RE.sub("127.0.0.1", poc_cmd)
    if _POC_CMD_PORT_PLACEHOLDER_RE.search(cleaned):
        _expose_m = re.search(r"^\s*EXPOSE\s+(\d+)", dockerfile_body or "", re.M | re.I)
        if _expose_m:
            cleaned = _POC_CMD_PORT_PLACEHOLDER_RE.sub(_expose_m.group(1), cleaned)
        else:
            return cleaned, (
                "poc_cmd trae un placeholder de puerto (<target_port>/<port>) sin un 'EXPOSE "
                "<puerto>' real en el Dockerfile del que deducirlo -- no se ejecuta un comando "
                "con un puerto adivinado")
    if _POC_CMD_GENERIC_PLACEHOLDER_RE.search(cleaned):
        _leftover = _POC_CMD_GENERIC_PLACEHOLDER_RE.search(cleaned).group(0)
        return cleaned, (
            f"poc_cmd trae un placeholder sin resolver ({_leftover!r}) que no es de "
            f"host/puerto conocido -- no se ejecuta a ciegas")
    return cleaned, ""


_PKG_INSTALL_CMD_RE = re.compile(
    r'\b(?:apt-get|apt)\s+install\b|\bapk\s+add\b|\b(?:yum|dnf)\s+install\b', re.I)
# Bug real confirmado en vivo (CVE-2017-7494, SambaCry): el LLM anadio
# 'git clone https://github.com/omri9741/impacket.git' a setup_cmds para traer una
# dependencia Python que su propio exploit.py necesita -- redundante o no (a diferencia del
# caso build-desde-fuente de _discard_redundant_project_build_steps mas abajo, aqui NO hay
# ningun Dockerfile que ya clone nada: esta es la ruta generica de apt-install), setup_cmds
# corre SIN RED (el mismo motivo exacto que ya cubre esta funcion para apt-get/apk install),
# asi que el clone esta condenado a fallar igual (confirmado: exit=128, abortando TODA la
# fase de setup). 'pip/pip3/npm install' sufren el mismo problema por el mismo motivo --
# cualquier operacion de red en setup_cmds, sea cual sea el gestor, pertenece al Dockerfile
# (que SI tiene red durante 'docker build'), nunca a setup_cmds. Deliberadamente NO fusionado
# en _PKG_INSTALL_CMD_RE de arriba: ese regex tambien decide que' se "descarta" (nunca se
# mueve) en la preparacion de la estrategia de build-desde-fuente mas abajo, donde un
# 'git clone' SI es puramente redundante (el Dockerfile generado ya clona el proyecto) y
# _discard_redundant_project_build_steps necesita verlo tal cual para limpiar tambien un
# 'cd <dir>' huerfano que apuntaria a ese mismo clone -- fusionarlo aqui hacia que
# _move_pkg_installs_from_setup_to_dockerfile se adelantara y "moviera" el clone a un
# Dockerfile vacio (descartado sin uso) ANTES de que esa limpieza mas completa pudiera
# correr, perdiendo el mensaje especifico y la limpieza del 'cd' huerfano (confirmado por
# dos tests existentes que empezaron a fallar con el cambio fusionado).
_NETWORK_FETCH_CMD_RE = re.compile(
    r'\bgit\s+clone\b|\bpip3?\s+install\b|\bnpm\s+install\b', re.I)
# Confirmado en vivo (CVE-2025-14957, WebAssembly Binaryen): el LLM a veces anade su PROPIO
# 'git clone' a setup_cmds (p.ej. pensando que necesita el codigo fuente el mismo) pese a que
# la estrategia de build-desde-fuente YA clona y construye el proyecto real en el Dockerfile
# que ella misma genera -- ese clone redundante en setup_cmds corre via 'docker exec' SIN RED
# (el contenedor ya esta lanzado con --network none, el mismo motivo que _PKG_INSTALL_CMD_RE
# de arriba) y/o contra un directorio que puede ya existir, asi que casi siempre falla (exit
# 128, el codigo generico de git para "fatal"), abortando TODA la fase de setup por un paso
# que nunca aportaba nada util de todos modos.
_GIT_CLONE_CMD_RE = re.compile(r'\bgit\s+clone\b', re.I)
# Bug real distinto, encontrado en la MISMA CVE (CVE-2025-14957, WebAssembly Binaryen), un
# paso mas adelante del git clone redundante: el LLM TAMBIEN anadio su propio 'git checkout
# <hash>' a setup_cmds -- pero el Dockerfile generado por _build_from_source_dockerfile* YA
# hace 'git checkout {vulnerable_commit}' (el commit VULNERABLE, que puede ser '<parche>~1'
# si no hay un commit vulnerable explicito en la CVE, ver _extract_vulnerable_commit_hash).
# El LLM no sabe nada de ese '~1' -- su propio 'git checkout' normalmente usa el hash
# LITERAL que la CVE menciona, que suele ser el del PARCHE, no el del padre vulnerable.
# Confirmado en vivo: el LLM genero 'git checkout 6fb2b917a79578ab...' (el commit del parche
# exacto) via docker exec DESPUES de que el Dockerfile ya dejara el arbol en el commit
# vulnerable ('~1') -- de haber tenido exito, habria cambiado SILENCIOSAMENTE el codigo a
# compilar al YA ARREGLADO, sin ningun error visible, el peor tipo de fallo posible para este
# proyecto (un falso negativo -- o peor, un falso positivo si por casualidad el PoC tambien
# fallara igual en ambos commits). Se descarta siempre para esta estrategia, igual que el
# clone -- el commit correcto ya lo decide el propio Dockerfile generado, nunca el LLM.
_GIT_CHECKOUT_CMD_RE = re.compile(r'\bgit\s+checkout\b', re.I)
# Tercer bug de la misma familia, en la MISMA CVE (CVE-2025-14957, WebAssembly Binaryen): el
# LLM tambien anadio 'mkdir build' a setup_cmds -- pero _build_from_source_dockerfile* ya
# ejecuta 'cmake -B build .' dentro del propio Dockerfile para cualquier proyecto con
# CMakeLists.txt (Binaryen lo es), lo que YA crea (y configura) ese directorio. Un 'mkdir
# build' (sin '-p') posterior falla (exit 1, 'File exists') porque el directorio YA esta ahi
# -- el mismo patron exacto que el 'git clone'/'git checkout' redundantes: el LLM no sabe lo
# que el Dockerfile generado ya hace por su cuenta, y vuelve a hacerlo mal, aqui con un
# comando que ni siquiera es tolerante a que el directorio ya exista. Deliberadamente
# estrecho (solo 'mkdir build', nunca cualquier mkdir) para no descartar un mkdir legitimo
# que el LLM necesite para otra cosa, p.ej. crear una carpeta para escribir un fichero de
# entrada.
_MKDIR_BUILD_CMD_RE = re.compile(r'^\s*mkdir\s+(?:-p\s+)?build\s*$', re.I)
# Cuarto bug de la misma familia, misma CVE (CVE-2025-14957, WebAssembly Binaryen), un paso
# mas adelante todavia: tras descartar clone/checkout/mkdir build, el LLM seguia anadiendo
# 'cd build' + 'cmake .. -DCMAKE_BUILD_TYPE=Release ...' (sus PROPIOS flags, distintos de los
# que ya uso el Dockerfile) -- cmake rechaza reconfigurar un build dir YA configurado con
# flags distintos sin borrar antes la cache (exit 1). El patron de fondo es siempre el mismo:
# _build_from_source_dockerfile* YA clona, YA hace checkout del commit correcto, YA configura
# y YA construye el proyecto COMPLETO por su cuenta -- cualquier paso de build a nivel de
# PROYECTO que el LLM anada en setup_cmds (no a nivel de SU PROPIO harness/driver, que si
# puede necesitar compilarse) es por definicion redundante, y en el peor caso (checkout)
# activamente peligroso. '_cd build' solo cuando es LITERALMENTE 'cd build' a secas (nunca un
# cd que forme parte de un comando mas largo y util).
_CD_BUILD_CMD_RE = re.compile(r'^\s*cd\s+build\s*$', re.I)
_PROJECT_CMAKE_OR_CONFIGURE_CMD_RE = re.compile(
    r'^\s*(?:cmake\b|\.\/configure\b|\.\/autogen\.sh\b|autoreconf\b)', re.I)
# 'make' a secas (o solo con -jN) construye TODO el proyecto por defecto -- redundante, el
# Dockerfile ya lo hizo. Deliberadamente NO cubre 'make <target>' con un target explicito
# (podria ser un target legitimo y especifico que el LLM de verdad necesita, p.ej. 'make
# check' para un test concreto -- no asumir que SIEMPRE es redundante solo por empezar con
# 'make').
# '-j\S*' (no solo '-j\d*'): confirmado en vivo (CVE-2025-14957, WebAssembly Binaryen) que el
# LLM a veces usa 'make -j$(nproc)' (sustitucion de comando para el numero real de nucleos,
# no un literal), que '\d*' no cubria -- seguia pasando el filtro como si tuviera un target.
# '(?:\w+=\S+\s+)*' delante de 'make': confirmado en vivo (CVE-2025-14957, WebAssembly
# Binaryen) que el LLM a veces antepone una variable de entorno inline (p.ej.
# 'AFL_USE_ASAN=1 make -j$(nproc)', copiada literalmente de los "Build Commands" que la
# propia issue documenta para reproducir el crash bajo AFL/fuzzing) -- sigue siendo un 'make'
# a secas sin ningun target, el mismo patron redundante, solo con una asignacion de entorno
# delante que el ancla '^\s*make' original no contemplaba.
_BARE_MAKE_CMD_RE = re.compile(r'^\s*(?:\w+=\S+\s+)*make(?:\s+-j\S*)?\s*$', re.I)


def _discard_redundant_project_build_steps(
        setup_cmds: List[str], step: Callable) -> List[str]:
    """Descarta de 'setup_cmds' cualquier paso de build a nivel de PROYECTO que el LLM haya
    anadido de mas para la estrategia de build-desde-fuente: 'git clone'/'git checkout' (y el
    'cd <dir>' huerfano que deja un clone descartado), 'mkdir build'/'cd build', y una
    invocacion de 'cmake'/'./configure'/'autoreconf'/'./autogen.sh'/'make' a secas sin
    ningun target. Todos comparten la misma causa real: _build_from_source_dockerfile* YA
    clona, hace checkout del commit EXACTO que decide esta estrategia, configura y construye
    el proyecto completo por su cuenta (con red, dentro del propio 'docker build') -- el LLM,
    sin saber que esta estrategia es distinta de la generica (donde SI tiene que montar el
    build el mismo), repite ese trabajo via 'docker exec' (sin red, contra un arbol ya
    construido), que en el mejor caso falla ruidosamente y en el peor (un 'git checkout' al
    commit equivocado) falla en SILENCIO, cambiando que codigo se compila sin ningun error
    visible. Nunca toca un paso que si sea especifico del PoC/driver del propio LLM (escribir
    un fichero via heredoc, compilar UN harness ad-hoc, etc.) -- solo los patrones de
    construccion del PROYECTO ENTERO, que siempre son redundantes aqui."""
    _discarded_clones = [c for c in setup_cmds if _GIT_CLONE_CMD_RE.search(c)]
    _clone_dirs = {_git_clone_target_dir(c) for c in _discarded_clones}
    _clone_dirs.discard("")

    def _is_redundant(c: str) -> bool:
        if _GIT_CLONE_CMD_RE.search(c) or _GIT_CHECKOUT_CMD_RE.search(c):
            return True
        if _MKDIR_BUILD_CMD_RE.search(c) or _CD_BUILD_CMD_RE.search(c):
            return True
        if _PROJECT_CMAKE_OR_CONFIGURE_CMD_RE.search(c) or _BARE_MAKE_CMD_RE.search(c):
            return True
        _parts = c.strip().split()
        if (len(_parts) == 2 and _parts[0] == "cd" and _parts[1] in _clone_dirs):
            return True
        return False

    _discarded = [c for c in setup_cmds if _is_redundant(c)]
    if not _discarded:
        return setup_cmds
    step(f"  descartando paso(s) de build de PROYECTO redundante(s) del LLM para el "
        f"build-desde-fuente (el Dockerfile generado ya clona, hace checkout del commit "
        f"exacto, configura y construye el proyecto completo por su cuenta): "
        f"{', '.join(c[:60] for c in _discarded)}")
    return [c for c in setup_cmds if not _is_redundant(c)]
_GIT_CLONE_ARGS_RE = re.compile(
    r'\bgit\s+clone\b\s+(?:-\S+\s+)*(?P<url>\S+)(?:\s+(?P<dir>\S+))?', re.I)


def _git_clone_target_dir(cmd: str) -> str:
    """Nombre del directorio al que 'git clone <url> [dir]' deja el repo: el argumento
    explicito de destino si se dio, o si no el nombre base del repo (quitando '.git') --
    exactamente la misma convencion que usa git. Devuelve '' si cmd no es un git clone."""
    m = _GIT_CLONE_ARGS_RE.search(cmd)
    if not m:
        return ""
    if m.group("dir"):
        return m.group("dir")
    url = m.group("url")
    base = url.rstrip("/").rsplit("/", 1)[-1]
    return base[:-4] if base.endswith(".git") else base


def _move_pkg_installs_from_setup_to_dockerfile(
        setup_cmds: List[str], dockerfile_body: str,
        also_move_network_fetches: bool = False) -> Tuple[List[str], str, List[str]]:
    """Mueve cualquier comando de instalacion de paquetes (apt-get/apt/apk/yum/dnf) que el LLM
    haya puesto en setup_cmds al propio Dockerfile (como una linea RUN mas, al final), en vez
    de dejarlo ahi para que falle en runtime.

    also_move_network_fetches: ademas mueve 'git clone'/'pip install'/'npm install' (ver
    _NETWORK_FETCH_CMD_RE) -- SOLO para la ruta generica de apt-install, donde no hay ningun
    Dockerfile que ya clone nada. Por defecto False: la llamada que prepara setup_cmds para
    _try_build_from_source_strategy debe seguir viendo el 'git clone' intacto, para que
    _discard_redundant_project_build_steps (mas especifico: tambien limpia un 'cd <dir>'
    huerfano hacia el mismo directorio) sea quien decida que hacer con el, no esta funcion.

    Confirmado en vivo investigando CVE-2022-37434 (zlib): el nuevo paso de la instruccion del
    LLM para CVEs que necesitan compilar un harness (ver el system prompt de arriba) le pedia
    "setup_cmds MUST install a build toolchain" -- y el LLM obedecio correctamente, emitiendo
    'apt-get install -y build-essential' en setup_cmds. Pero setup_cmds corre via 'docker exec'
    DENTRO del contenedor YA LANZADO por verify_binary_crash_in_docker, que lo arranca con
    '--network none' (deliberado: "el PoC no deberia necesitar red", ver binaryverify.py) --
    asi que CUALQUIER instalacion de paquete en setup_cmds esta condenada a fallar sin
    excepcion, independientemente del paquete concreto, porque apt-get/apk no tienen forma de
    alcanzar ningun repositorio. Confirmado exacto reproduciendo el mismo fallo a mano: el
    'docker build' (que SI tiene red) instala build-essential sin problema; el 'docker exec'
    posterior contra el contenedor ya corriendo (sin red) es donde falla. El Dockerfile, en
    cambio, SI tiene red durante el build -- asi que el fix correcto es mover cualquier
    instalacion de paquete fuera de setup_cmds y hacia una linea RUN mas del propio
    Dockerfile, antes de que el contenedor se lance. Generico por diseno (detecta el patron de
    comando, no un paquete concreto como 'build-essential') para cubrir cualquier CVE futuro
    de esta misma forma, no solo zlib."""
    def _is_install_cmd(c: str) -> bool:
        return bool(_PKG_INSTALL_CMD_RE.search(c)
                    or (also_move_network_fetches and _NETWORK_FETCH_CMD_RE.search(c)))

    remaining: List[str] = []
    moved: List[str] = []
    for cmd in setup_cmds:
        # Si el LLM encadeno la instalacion con un paso NO relacionado via '&&' (p.ej.
        # arrancar un listener que de verdad necesita correr en tiempo de ejecucion, no
        # durante el build), mover la linea ENTERA al Dockerfile cambiaria silenciosamente
        # CUANDO corre esa parte no relacionada -- separar solo el/los trozo(s) de
        # instalacion y dejar el resto en setup_cmds, donde de verdad pertenece.
        if "&&" in cmd:
            _parts = [p.strip() for p in cmd.split("&&") if p.strip()]
            _install_parts = [p for p in _parts if _is_install_cmd(p)]
            _other_parts = [p for p in _parts if not _is_install_cmd(p)]
            if _install_parts and _other_parts:
                moved.extend(_install_parts)
                remaining.append(" && ".join(_other_parts))
                continue
        if _is_install_cmd(cmd):
            moved.append(cmd)
        else:
            remaining.append(cmd)
    if moved:
        extra_run = "\n".join(f"RUN {c}" for c in moved)
        dockerfile_body = dockerfile_body.rstrip("\n") + "\n" + extra_run + "\n"
    return remaining, dockerfile_body, moved


_HEREDOC_C_SOURCE_RE = re.compile(
    r"cat\s*>\s*(/\S+\.(?:c|cc|cpp))\s*<<", re.IGNORECASE)


def _ensure_compile_step_for_written_c_source(
        setup_cmds: List[str], poc_cmd: str, pkg_name: str,
        extra_written_sources: Optional[List[str]] = None) -> List[str]:
    """Si el LLM escribio un fichero .c/.cc/.cpp via heredoc en setup_cmds (p.ej. "cat >
    /tmp/poc.c <<'EOF' ... EOF") pero NUNCA incluyo un comando de compilacion que lo
    referencie (ni en el propio setup_cmds ni en poc_cmd), anade uno generico de respaldo --
    antes de esto, el PoC corria igualmente (poc_cmd invoca el binario esperado, p.ej.
    '/tmp/poc') y fallaba con 'not found' (exit 127), degradando honestamente a 'no
    confirmado' pese a que el driver escrito ERA correcto.

    Confirmado en vivo corriendo el pipeline 100% autonomo de principio a fin varias veces
    seguidas, contra DOS CVEs distintas de FreeType (CVE-2026-23865 y CVE-2026-50811): dos
    formas reales y distintas de fallar sin un compilador que funcione.
    (a) CVE-2026-23865: el LLM SI escribio el .c correcto (includes reales de FreeType,
        llamadas reales a la API) pero se olvido el paso de 'gcc -o /tmp/poc /tmp/poc.c ...'
        en su plan por completo -- un modelo local pequeno no siempre encadena de forma
        fiable un plan de varios pasos (escribir + compilar + ejecutar) en una sola
        respuesta.
    (b) CVE-2026-50811: el LLM SI escribio el .c Y SI incluyo un 'gcc -o /tmp/poc /tmp/poc.c
        -lz' -- pero enlazando con zlib ('-lz'), nada que ver con FreeType, asi que la
        compilacion fallaba (exit 1) y `verify_binary_crash_via_dockerfile` aborta TODA la
        fase de setup en el primer comando que devuelve distinto de 0 -- ningun comando
        posterior llega a correr, ni siquiera uno de respaldo que ya estuviera anadido
        DESPUES del de LLM.
    Por (b), el guardarrail original (saltarse todo si YA existe alguna referencia de
    compilacion, sin comprobar si esa compilacion de verdad funciona) no basta. Este
    guardarrail ahora SIEMPRE anade su propio intento en cascada, pero protegido con
    `test -f {base} ||` para no recompilar si el binario YA existe (p.ej. porque el comando
    del LLM si funciono) -- y si el LLM SI puso un intento de compilacion propio, ese intento
    se vuelve no-fatal (se le antepone un `test -f {base} ||` identico, nunca se le quita ni
    se reescribe su contenido) para que un fallo suyo no aborte la fase de setup entera antes
    de que el intento de respaldo llegue a correr.

    extra_written_sources: rutas .c/.cc/.cpp que SE SABE que ya estan escritas en el
    contenedor pero NO via un heredoc detectable por _HEREDOC_C_SOURCE_RE -- el caso real
    (CVE-2026-50811, 12va pasada): el driver real se escribe VERBATIM via
    _chunked_base64_write_cmds (para evitar que el LLM lo "retranscriba" con errores, ver el
    comentario en _auto_binary_stage donde se fija _real_driver_path), asi que esta funcion
    nunca lo veria por si sola sin esto -- y sin verlo, nunca anadiria su propio intento de
    compilacion de respaldo si el LLM tampoco lo hace."""
    written_sources = [m.group(1) for cmd in setup_cmds
                       for m in [_HEREDOC_C_SOURCE_RE.search(cmd)] if m]
    written_sources += [s for s in (extra_written_sources or []) if s not in written_sources]
    if not written_sources:
        return setup_cmds
    result: List[str] = []
    for cmd in setup_cmds:
        m_compile = re.search(
            r'\b(?:gcc|cc|clang|g\+\+|c\+\+)\b[^\n]*(' +
            '|'.join(re.escape(s) for s in written_sources) + r')', cmd)
        if m_compile and not cmd.lstrip().startswith("test -f"):
            src_compiled = m_compile.group(1)
            base_compiled = os.path.splitext(src_compiled)[0]
            # Mismo comando del LLM tal cual, solo protegido para que un fallo suyo (p.ej. la
            # libreria equivocada, ver CVE-2026-50811 arriba) no aborte toda la fase de setup
            # -- se deja intentar igual, por si acaso SI funciona. El '|| true' final es
            # OBLIGATORIO, no cosmetico: sin el, 'test -f X || (Y)' devuelve el exit code de
            # Y si Y tambien falla (test -f X es falso -> se evalua (Y) -> (Y) falla -> TODA
            # la expresion falla) -- exactamente el mismo abort que se queria evitar, solo
            # que un paso mas tarde. Confirmado en vivo: sin esto, el intento de respaldo de
            # mas abajo NUNCA llegaba a correr, identico al bug original.
            cmd = f"test -f {base_compiled} || ({cmd}) || true"
        result.append(cmd)
    extra: List[str] = []
    for src in written_sources:
        base = os.path.splitext(src)[0]
        compiler = "c++" if src.endswith((".cc", ".cpp")) else "cc"
        pkg = pkg_name or ""
        # Tres intentos en cascada, mismo patron usado a mano repetidas veces esta sesion
        # validando CVEs de FreeType/OpenJPEG/libjpeg: (1) pkg-config con el nombre de
        # paquete tal cual -- funciona cuando el .pc instalado se llama igual (libdwg,
        # libopenjp2...); (2) pkg-config con un '2' anadido -- convencion real y comun de
        # varias bibliotecas (FreeType instala su .pc como 'freetype2', no 'freetype';
        # confirmado a mano validando CVE-2026-50811/23865) cuyo nombre de paquete apt/
        # distro no coincide con el nombre de su modulo pkg-config; (3) enlace -l desnudo +
        # include por defecto como ultimo recurso generico, sin asumir nada especifico de
        # ningun proyecto. `test -f {base} ||` al principio: no vuelve a compilar si el
        # intento del LLM (si lo hubo) ya dejo el binario listo.
        extra.append(
            f"test -f {base} || "
            f"{compiler} -O0 -g $CFLAGS {src} -o {base} "
            f"$(pkg-config --cflags --libs {pkg} 2>/dev/null) $LDFLAGS "
            f"2>{base}_cc1.log || "
            f"{compiler} -O0 -g $CFLAGS {src} -o {base} "
            f"$(pkg-config --cflags --libs {pkg}2 2>/dev/null) $LDFLAGS "
            f"2>{base}_cc2.log || "
            f"({compiler} -O0 -g $CFLAGS {src} -o {base} -l{pkg} $LDFLAGS "
            f"2>{base}_cc3.log || cat {base}_cc1.log {base}_cc2.log {base}_cc3.log 2>/dev/null "
            f"|| true)")
    return result + extra


def _ensure_poc_cmd_passes_real_poc_path(poc_cmd: str, real_poc_path: str) -> str:
    """Si se conoce la ruta REAL del PoC inyectado (`real_poc_path`, p.ej. '/tmp/poc.ttf' via
    fetch_poc_members_via_issue_attachment/fetch_public_poc_binary_files) pero poc_cmd NUNCA
    la menciona, se la antepone como argumento final -- sin esto, un driver compilado que
    acepta la ruta del PoC por argv[1] (como todos los reproductores reales vistos esta
    sesion) cae a su propio valor por defecto cuando se invoca sin argumentos, que casi nunca
    existe dentro del contenedor (suele ser una ruta relativa al repositorio original del
    investigador, p.ej. 'tests/poc_itemvar_store/poc_itemvar.ttf'), asi que el driver sale
    limpio sin haber llegado siquiera a abrir el fichero real.

    Confirmado en vivo corriendo el pipeline 100% autonomo de principio a fin nueve veces
    seguidas (CVE-2026-23865, FreeType): tras arreglar la compilacion del driver real
    (runner.c), el LLM genero poc_cmd='/tmp/poc' -- SIN el argumento -- y el driver imprimio
    literalmente "No font path argument given, using default: tests/poc_itemvar_store/
    poc_item..." y salio con exit=0, sin crash, sin haber tocado el fichero real inyectado en
    '/tmp/poc.ttf'. Best-effort, deliberadamente conservador: solo actua si real_poc_path NO
    aparece ya en poc_cmd (nunca duplica un argumento que el LLM si incluyo) y si poc_cmd no
    esta vacio (nada que arreglar sin un poc_cmd base).

    Segundo bug real del mismo sintoma, distinto mecanismo (CVE-2026-50811, FreeType,
    sexta-septima pasada): el driver real (ft_leak_standalone.c) documenta su propio uso en
    un comentario de cabecera ('usage: %s <poc_font.ttf> [runs]\\n  poc_font :
    crash_reproducer_rep01.font'), y el LLM, generando poc_cmd a partir de ese comentario,
    copio LITERALMENTE el nombre de ejemplo ('poc_font.font') como si fuera un argumento
    real -- poc_cmd='/tmp/ft_leak_standalone poc_font.font 20'. Como YA habia un argumento
    con pinta de ruta de PoC (aunque fuera el equivocado), el chequeo anterior (solo APENDICE
    si real_poc_path esta ausente del todo) nunca lo tocaba: el driver intentaba
    fopen('poc_font.font') -- un fichero que nunca existe en el contenedor -- y salia con
    exit=1 ANTES de llegar siquiera a abrir el fichero real, en vez del argumento extra
    inutil que se le anadia al final. Ahora, si existe algun argumento (separado por
    espacios) que termine con la MISMA extension que real_poc_path pero no sea el propio
    real_poc_path, se REEMPLAZA ese argumento en su sitio en vez de limitarse a anadir uno
    nuevo al final -- cubre el patron real de "el LLM copio el nombre de ejemplo del propio
    comentario de uso del driver", generico para cualquier extension, no especifico de
    '.font'/'.ttf'."""
    if not real_poc_path or not poc_cmd:
        return poc_cmd
    if real_poc_path in poc_cmd:
        return poc_cmd
    tokens = poc_cmd.split(" ")
    real_basename = os.path.basename(real_poc_path)
    # Bug real distinto, mismo sintoma (CVE-2025-14957, WebAssembly Binaryen): el fichero real
    # no tenia extension en absoluto (el investigador lo publico como 'repro', un nombre
    # arbitrario, no 'poc.wasm') -- poc_cmd YA referenciaba 'repro' EXACTAMENTE (derivado
    # correctamente del texto real de la issue), pero real_poc_path es '/tmp/repro', asi que
    # ni el chequeo de 'ya presente' (la ruta completa no aparece literal) ni el de abajo
    # (que exige una extension compartida, inexistente aqui) lo detectaban -- se quedaba
    # apendiendo '/tmp/repro' como argumento extra inutil, dejando 'repro' (sin ruta, nunca
    # escrito en ningun sitio) como el argumento que el binario de verdad lee. Se comprueba
    # primero una coincidencia EXACTA de nombre base (sin extension en juego).
    for i, tok in enumerate(tokens):
        if tok == real_basename and tok != real_poc_path:
            tokens[i] = real_poc_path
            return " ".join(tokens)
    ext = os.path.splitext(real_poc_path)[1]
    if ext:
        for i, tok in enumerate(tokens):
            if tok.lower().endswith(ext.lower()) and tok != real_poc_path:
                tokens[i] = real_poc_path
                return " ".join(tokens)
    return f"{poc_cmd} {real_poc_path}"


def _ensure_poc_cmd_uses_real_driver_binary(poc_cmd: str, real_driver_binary_path: str) -> str:
    """Si el driver real se escribio VERBATIM en una ruta FIJA (ver _real_driver_path en
    _auto_binary_stage) y por tanto se compila SIEMPRE al mismo binario conocido (p.ej.
    '/tmp/driver'), reemplaza el PRIMER token de poc_cmd (el ejecutable) por esa ruta --
    nunca deja que el nombre que el LLM eligio sobreviva si no coincide.

    Bug real, confirmado en vivo (CVE-2026-50811, FreeType, pasada tras la escritura verbatim
    del driver): el LLM genera poc_cmd a partir del comentario de USO del propio driver real
    ('usage: %s <poc_font.ttf> [runs]', donde '%s' es el nombre de ejemplo del propio fichero,
    'ft_leak_standalone') -- pero el binario que de verdad se compila esta en la ruta FIJA que
    este pipeline decidio ('/tmp/driver', nunca '/tmp/ft_leak_standalone'), asi que poc_cmd
    invocaba un ejecutable que nunca existe ('/tmp/ft_leak_standalone: not found', exit 127)
    pese a que el binario real SI se compilo correctamente, solo que con otro nombre."""
    if not real_driver_binary_path or not poc_cmd:
        return poc_cmd
    tokens = poc_cmd.split(" ")
    if not tokens or tokens[0] == real_driver_binary_path:
        return poc_cmd
    tokens[0] = real_driver_binary_path
    return " ".join(tokens)


def _strip_relative_dot_slash_from_poc_cmd(poc_cmd: str) -> str:
    """Quita un './' inicial del primer token (el ejecutable) de poc_cmd, para la estrategia
    de build-desde-fuente especificamente -- '_build_from_source_dockerfile*' SIEMPRE corre
    'make install' (o 'cmake --install build') con red durante el propio 'docker build', que
    deja el binario real en una ruta de PATH estandar (p.ej. /usr/local/bin), NUNCA en el
    directorio de trabajo actual del 'docker exec' posterior.

    Bug real, confirmado en vivo (CVE-2025-14957, WebAssembly Binaryen): el build termino sin
    errores (make SI compilo wasm-opt), pero poc_cmd='./wasm-opt repro -o /dev/null' fallo con
    './wasm-opt: not found' (exit 127) -- el './' fuerza al shell a buscar SOLO en el
    directorio actual, que nunca es donde 'make install' deja el binario. Quitando el './' el
    shell hace la busqueda normal por $PATH, que SI encuentra el binario real instalado."""
    if not poc_cmd:
        return poc_cmd
    tokens = poc_cmd.split(" ")
    if tokens and tokens[0].startswith("./") and len(tokens[0]) > 2:
        tokens[0] = tokens[0][2:]
        return " ".join(tokens)
    return poc_cmd


_GIT_DESCRIBE_COMMIT_RE = re.compile(r'-g([0-9a-f]{7,40})\b', re.I)
_BARE_COMMIT_MENTION_RE = re.compile(r'\bcommit\s+([0-9a-f]{7,40})\b', re.I)
# Confirmado en vivo (CVE-2026-50811, FreeType): la descripcion dice literalmente "versions
# before commit 5a280ecde6f3..." -- ese hash es el commit del PARCHE (el mismo que ya da
# _find_patch_urls/NVD), NO el vulnerable; el texto dice justo lo contrario ("antes de" ese
# commit, no "en" ese commit). _BARE_COMMIT_MENTION_RE, sin distinguir esto, devolvia el
# commit del parche como si fuera el vulnerable -- _try_build_from_source_strategy terminaba
# construyendo y probando el PoC contra el codigo YA ARREGLADO, asi que el heap-spray nunca
# podia filtrar nada (0/20 leaks reales, no un fallo de infraestructura). Esta señal de
# calificador ("before"/"prior to"/"older than"/"anterior a"/"antes de" inmediatamente antes
# de "commit X") hace que el match se descarte del todo -- deja que el fallback ya existente
# en _try_build_from_source_strategy ('f"{patch_commit}~1"') calcule el padre correctamente,
# en vez de intentar adivinar la aritmetica de commits aqui.
_VULN_COMMIT_BEFORE_QUALIFIER_RE = re.compile(
    r'\b(?:before|prior\s+to|older\s+than|anterior\s+a|antes\s+de)\s+commit\s+'
    r'([0-9a-f]{7,40})\b', re.I)
_PATCH_COMMIT_URL_RE = re.compile(
    r'(https://github\.com/[^/]+/[^/]+)/commit/([0-9a-f]{7,40})\.diff')
# Misma forma que la de arriba, para cualquier instancia de GitLab -- ver el comentario en
# _find_patch_urls (CVE-2026-23865/FreeType) sobre por que esto hacia falta: NVD a veces solo
# da el commit del parche como URL de GitLab, nunca de GitHub, aunque el repo tambien exista
# alli como espejo.
_PATCH_COMMIT_URL_GITLAB_RE = re.compile(
    r'(https://gitlab\.[^/]+/[^/]+/[^/]+)/-/commit/([0-9a-f]{7,40})\.diff')


def _extract_vulnerable_commit_hash(cve_info) -> str:
    """Busca un hash de commit git EXACTO en la propia descripcion de la CVE, en el formato
    'git describe' (p.ej. 'GNU LibreDWG 0.13.4-154-g0b573035' -> '0b573035') o una mencion
    directa ('... commit abc1234 ...'). Devuelve '' si no hay ninguno.

    Confirmado en vivo (CVE-2026-15520, LibreDWG): bastantes avisos de CVE en librerias C
    nombran la version afectada EXACTAMENTE asi -- 'git describe' es la convencion estandar
    para versionar builds de desarrollo entre releases con tag, y el numero de commits (aqui
    '154') mas el hash corto son literales, no aproximados. Cuando esta presente, es la senal
    MAS fiable posible de "en que commit exacto vive el bug" -- mucho mas precisa que
    cualquier 'version afectada hasta X.Y.Z' generica que un paquete apt/apk nunca podria
    reproducir con exactitud (la version empaquetada por la distro casi nunca coincide con un
    commit especifico entre releases)."""
    text = (getattr(cve_info, "description", "") or "")
    m = _GIT_DESCRIBE_COMMIT_RE.search(text)
    if m:
        return m.group(1)
    m2 = _BARE_COMMIT_MENTION_RE.search(text)
    if m2:
        m3 = _VULN_COMMIT_BEFORE_QUALIFIER_RE.search(text)
        if not m3 or m3.group(1).lower() != m2.group(1).lower():
            return m2.group(1)
    return ""


def _repo_and_patch_commit_from_patch_urls(patch_urls: List[str]) -> Tuple[str, str]:
    """De la lista que ya devuelve _find_patch_urls (URLs '.diff' de GitHub o GitLab), extrae
    (repo_url, patch_commit_hash) del primero que matchee el patron
    'https://github.com/<owner>/<repo>/commit/<hash>.diff' o el equivalente de GitLab
    ('.../-/commit/<hash>.diff', cualquier instancia). Devuelve ('', '') si ninguno matchea
    (p.ej. un parche de Drupal/GHSA sin forma de commit reconocible). repo_url resultante es
    clonable tal cual con '.git' anadido (git clone funciona igual contra GitHub y GitLab)."""
    for url in patch_urls:
        m = _PATCH_COMMIT_URL_RE.match(url)
        if m:
            return m.group(1), m.group(2)
        m_gl = _PATCH_COMMIT_URL_GITLAB_RE.match(url)
        if m_gl:
            return m_gl.group(1), m_gl.group(2)
    return "", ""


_FIXES_ISSUE_RE = re.compile(
    r'\b(?:fixes?|closes?|resolves?)\s+(?:issue\s*)?#(\d+)\b', re.IGNORECASE)


def _find_issue_number_from_commit_message(repo_url: str, commit_hash: str,
                                            timeout: int = 15) -> str:
    """Dado un repo_url + commit_hash ya resueltos (via _repo_and_patch_commit_from_patch_urls),
    trae el MENSAJE del commit (no el diff) y busca un patron 'Fixes #N'/'Closes issue #N'/
    'Resolves #N' para encontrar el numero de issue que ese commit cierra. Devuelve '' si no
    hay match o si la peticion falla (best-effort, nunca lanza).

    Motivacion real (CVE-2026-23865, FreeType): NVD no enlazaba NINGUN PoC para esta CVE, solo
    el commit del parche (como URL de GitLab, ver _PATCH_COMMIT_URL_GITLAB_RE arriba) -- el
    PoC real (un .tar.gz con fuente/driver reales) solo es alcanzable SIGUIENDO el propio
    mensaje del commit ('Fixes issue #1382') hasta esa issue, que SI tiene el adjunto. El
    pipeline 100% autonomo (`binoracle cve <ID>`, sin ninguna pista manual) nunca encontraba
    este PoC real precisamente porque nunca daba este salto -- confirmado en vivo corriendo el
    pipeline real de principio a fin, no solo leyendo el codigo."""
    try:
        if "github.com" in repo_url:
            m = re.search(r"github\.com/([^/]+)/([^/]+)", repo_url)
            if not m:
                return ""
            api_url = f"https://api.github.com/repos/{m.group(1)}/{m.group(2)}/commits/{commit_hash}"
            raw = _download(api_url, timeout=timeout)
            if not raw:
                return ""
            import json as _j
            msg = (_j.loads(raw).get("commit", {}) or {}).get("message", "")
        elif re.search(r"gitlab\.[^/]+/", repo_url):
            m = re.search(r"(gitlab\.[^/]+)/(.+)", repo_url)
            if not m:
                return ""
            host, path = m.group(1), m.group(2).strip("/")
            import urllib.parse as _up
            api_url = (f"https://{host}/api/v4/projects/{_up.quote(path, safe='')}"
                      f"/repository/commits/{commit_hash}")
            raw = _download(api_url, timeout=timeout)
            if not raw:
                return ""
            import json as _j
            msg = _j.loads(raw).get("message", "") or _j.loads(raw).get("title", "")
        else:
            return ""
        m_fix = _FIXES_ISSUE_RE.search(msg or "")
        return m_fix.group(1) if m_fix else ""
    except Exception:
        return ""


def _fetch_issue_attachment_urls(repo_url: str, issue_number: str,
                                  timeout: int = 15) -> List[str]:
    """Dado un repo_url + numero de issue (de _find_issue_number_from_commit_message),
    construye la URL de esa issue (GitHub o cualquier instancia de GitLab) y extrae URLs de
    adjuntos reales de su HTML renderizado -- el mismo patron ya usado a mano esta sesion para
    traer PoC.zip/freetype.tar.gz desde issues de gitlab.freedesktop.org/gitlab.com.

    GitHub: adjuntos aparecen como 'github.com/user-attachments/(files|assets)/...' en el
    markdown ya renderizado. GitLab: dos formas distintas vistas de verdad en la misma
    sesion -- (a) ya resuelta, 'href="/-/project/<id>/uploads/<hash>/<nombre>"' en el HTML
    renderizado de la descripcion; (b) markdown CRUDO sin resolver,
    '[nombre](/uploads/<hash>/<nombre>)' (confirmado en vivo, issue #1382 de
    gitlab.freedesktop.org/freetype/freetype -- la ruta del markdown fuente NUNCA lleva el
    prefijo '/-/project/<id>', y pedirla tal cual devuelve 302 a login: sin ese prefijo NO es
    descargable sin sesion). Para (b) hace falta resolver el <id> numerico del proyecto desde
    la MISMA pagina (aparece en 'avatar/<id>/' o '"entity_id":<id>'). Ninguna de las dos
    formas es nunca una URL absoluta -- siempre hay que anteponer 'https://<host>'. Best-
    effort: devuelve [] si la issue no existe, no tiene adjuntos, o la peticion falla."""
    if not issue_number:
        return []
    try:
        if "github.com" in repo_url:
            issue_url = f"{repo_url.rstrip('/')}/issues/{issue_number}"
            html = _download(issue_url, timeout=timeout)
            if not html:
                return []
            return list(dict.fromkeys(re.findall(
                r'https://github\.com/user-attachments/(?:files|assets)/\S+?(?=["\'\s)])',
                html)))
        m = re.search(r"(gitlab\.[^/]+)/(.+)", repo_url)
        if not m:
            return []
        host, path = m.group(1), m.group(2).strip("/")
        issue_url = f"https://{host}/{path}/-/issues/{issue_number}"
        html = _download(issue_url, timeout=timeout)
        if not html:
            return []
        rels = list(dict.fromkeys(
            re.findall(r'(/-/project/\d+/uploads/[0-9a-f]+/[^"\'\s)]+)', html)))
        urls = [f"https://{host}{r}" for r in rels]
        # Forma (b): markdown crudo sin el prefijo '/-/project/<id>' -- solo las que no
        # vinieran ya cubiertas por la forma (a) de arriba (mismo hash de upload).
        bare = re.findall(r'\((/uploads/[0-9a-f]+/[^"\'\s)]+)\)', html)
        bare = [b for b in dict.fromkeys(bare) if not any(b in u for u in urls)]
        if bare:
            m_id = (re.search(r'avatar/(\d+)/', html) or re.search(r'"entity_id":(\d+)', html))
            if m_id:
                urls.extend(f"https://{host}/-/project/{m_id.group(1)}{b}" for b in bare)
        return urls
    except Exception:
        return []


_POC_ARCHIVE_MEMBER_EXT = (
    ".dwg", ".dxf", ".heic", ".heif", ".avif", ".png", ".jpg", ".jpeg", ".gif", ".bmp",
    ".tiff", ".tif", ".webp", ".ico", ".pdf", ".ttf", ".otf", ".woff", ".woff2", ".wasm",
    ".bin", ".dat", ".font", ".j2k", ".jp2", ".c", ".cc", ".cpp", ".h", ".hpp", ".py",
)


def _extract_poc_members_from_archive(data: bytes, max_files: int = 6,
                                      max_bytes_per_file: int = 8_000_000
                                      ) -> List[Tuple[str, bytes]]:
    """Dados los bytes crudos de un fichero descargado que RESULTA ser un archivo zip o
    tar/tar.gz (no un payload PoC suelto), extrae un conjunto acotado de miembros que
    parecen ser el PoC real (payload binario) o su driver/generador (.c/.cpp/.py) --
    nunca TODO el archivo (el .tar.gz real de CVE-2026-107080/CVE-2026-23865 traia el
    repositorio entero de 62MB de FreeType junto al PoC de unos pocos KB).

    max_bytes_per_file por defecto en 8MB, no 3MB: confirmado a mano contra el .tar.gz REAL de
    CVE-2026-23865 -- su PoC real (`poc_itemvar.ttf`) pesa 4.4MB, por encima de un primer tope
    de 3MB que lo descartaba en silencio (ni siquiera llegaba a aparecer como candidato, pese
    a matchear 'poc' en el nombre correctamente) sin que nada lo senalara como demasiado
    grande -- simplemente desaparecia. La inyeccion via _chunked_base64_write_cmds ya maneja
    ficheros de este tamano sin problema (confirmado en la verificacion manual real de esa
    misma CVE esta sesion).

    Heuristica: cualquier miembro bajo max_bytes_per_file cuya extension este en
    _POC_ARCHIVE_MEMBER_EXT es candidato. Un binario prebuilt (p.ej.
    'ft_get_design_dump.prebuilt-linux-x86_64', visto de verdad en el PoC.zip de
    CVE-2026-50811) no tiene extension reconocida y se descarta solo -- nunca se usa un
    binario precompilado, siempre se compila el driver real desde su fuente, igual que el
    resto de este motor exige construir el proyecto real en vez de confiar en un artefacto
    ya compilado por un tercero.

    Los candidatos se ORDENAN antes de aplicar max_files -- los que tienen 'poc' en su propio
    NOMBRE DE FICHERO o en el nombre de su carpeta PADRE INMEDIATA (nunca en un ancestro mas
    arriba) van primero. Confirmado necesario a mano, dos veces, con el .tar.gz REAL de
    CVE-2026-23865 (no uno sintetico): primero, sin ninguna priorizacion, max_files se llenaba
    con los primeros .c del arbol del proyecto (src/...) en vez de con el PoC real en
    tests/poc_itemvar_store/. Despues de anadir la priorizacion por 'poc' en la ruta COMPLETA,
    max_files se llenaba en cambio con ficheros .ttf de prueba de un tema totalmente distinto
    (fuentes de muestra "roboto-flex-fonts" bajo una subcarpeta "out/proof/..." ANIDADA varios
    niveles dentro de tests/poc_itemvar_store/ -- esa ruta completa SI contiene 'poc' como
    substring heredado del ancestro, pero esos ficheros no son el PoC en absoluto). Restringir
    la coincidencia a 'nombre propio o carpeta padre inmediata' (no cualquier ancestro) separa
    correctamente poc_itemvar.ttf/runner.c (carpeta padre 'poc_itemvar_store') de ese ruido
    anidado (carpeta padre 'proof', sin 'poc').

    Devuelve [] si `data` no es un zip/tar(.gz) reconocible o no contiene ningun miembro
    que pase el filtro. Best-effort, nunca lanza."""
    import io

    def _is_poc_path(name: str) -> bool:
        parts = name.replace("\\", "/").split("/")
        basename = parts[-1].lower()
        parent = parts[-2].lower() if len(parts) >= 2 else ""
        return "poc" in basename or "poc" in parent

    def _candidates_zip(zf):
        for info in zf.infolist():
            name = info.filename
            if info.is_dir() or not name.lower().endswith(_POC_ARCHIVE_MEMBER_EXT):
                continue
            if info.file_size > max_bytes_per_file or info.file_size == 0:
                continue
            yield name, info

    def _candidates_tar(tf):
        for member in tf.getmembers():
            if not member.isfile() or not member.name.lower().endswith(
                    _POC_ARCHIVE_MEMBER_EXT):
                continue
            if member.size > max_bytes_per_file or member.size == 0:
                continue
            yield member.name, member

    def _rank(name_candidate_pair):
        return 0 if _is_poc_path(name_candidate_pair[0]) else 1

    found: List[Tuple[str, bytes]] = []
    try:
        if data[:2] == b"PK":
            import zipfile
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                ranked = sorted(_candidates_zip(zf), key=_rank)
                for name, info in ranked[:max_files]:
                    try:
                        found.append((os.path.basename(name), zf.read(info)))
                    except Exception:
                        continue
        else:
            import tarfile
            with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                ranked = sorted(_candidates_tar(tf), key=_rank)
                for name, member in ranked[:max_files]:
                    fh = tf.extractfile(member)
                    if not fh:
                        continue
                    found.append((os.path.basename(name), fh.read()))
    except Exception:
        return []
    return found


def _download_bytes(url: str, timeout: int = 20,
                    max_bytes: int = 70_000_000) -> Optional[bytes]:
    """Como _download, pero para contenido BINARIO (nunca decodifica como texto -- _download
    hace .decode(errors='replace'), que corrompe cualquier payload real -- un zip/tar.gz, una
    fuente .dwg/.ttf, etc. -- en cuanto se le aplica ese roundtrip, el mismo problema de fondo
    que ya motiva _POC_BINARY_EXT en cve_agent.py). max_bytes por defecto cubre el caso real
    (freetype.tar.gz de CVE-2026-23865 son ~63MB) sin dejar de acotar algo; best-effort, nunca
    lanza."""
    try:
        import urllib.request
        req = urllib.request.Request(url, headers={"User-Agent": "binoracle-chain/0.4"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read(max_bytes)
    except Exception:
        return None


_MIRROR_OF_RE = re.compile(
    r'(?:Official\s+)?Mirror\s+of:?\s*(?:<a[^>]*href="|\[[^\]]*\]\()?'
    r'(https://(?:github\.com|gitlab\.[^/"\')\s]+)/[^\s"\'\)<]+)', re.IGNORECASE)

_GITHUB_BLOB_LINK_RE = re.compile(
    r'\[([^\]]*)\]\((https://github\.com/[^/\s]+/[^/\s]+/blob/[^)\s]+)\)', re.IGNORECASE)


def _fetch_poc_blob_link_from_text(text: str, timeout: int = 20,
                                   max_bytes: int = 20_000_000) -> Optional[Tuple[str, bytes]]:
    """Busca en 'text' (normalmente el body de una issue de GitHub ya dado como _real_poc_text
    via fetch_public_poc_source) un enlace markdown a un fichero RAW en un repo de GitHub
    ('[nombre](https://github.com/<owner>/<repo>/blob/<branch>/<path>)') y lo descarga como
    bytes crudos. Devuelve (nombre, bytes) o None si no hay ninguno o la descarga falla.

    Tercer patron real de hosting de PoC encontrado esta sesion, distinto de los otros dos ya
    cubiertos (fetch_public_poc_binary_files para adjuntos listados como referencia NVD,
    fetch_poc_members_via_issue_attachment para adjuntos subidos DIRECTAMENTE a una issue):
    aqui el cuerpo de la propia issue, en texto libre, enlaza a un fichero alojado en un repo
    DISTINTO y sin relacion aparente con el proyecto (confirmado en vivo, CVE-2025-14957,
    WebAssembly Binaryen: 'Download Link: [repro](https://github.com/oneafter/1204/blob/main/
    af1)') -- un patron comun cuando el investigador sube el PoC a un repo propio de scratch
    en vez de adjuntarlo a la issue directamente. '/blob/' es la vista RENDERIZADA de GitHub
    (HTML, nunca los bytes reales) -- se reescribe a 'raw.githubusercontent.com' (o
    '?raw=true' como alternativa) para traer el contenido real."""
    m = _GITHUB_BLOB_LINK_RE.search(text or "")
    if not m:
        return None
    link_name, blob_url = m.group(1).strip() or "repro", m.group(2)
    raw_url = re.sub(r'^https://github\.com/([^/]+)/([^/]+)/blob/',
                     r'https://raw.githubusercontent.com/\1/\2/', blob_url)
    data = _download_bytes(raw_url, timeout=timeout, max_bytes=max_bytes)
    if not data:
        return None
    return link_name, data


def _resolve_canonical_repo_url(repo_url: str, timeout: int = 15) -> str:
    """Si `repo_url` es un espejo de solo lectura (muy comun en gitlab.com para proyectos
    cuyo desarrollo real vive en otra instancia de GitLab), devuelve la URL del repo CANONICO
    leyendo el propio README/pagina del proyecto -- el patron real, confirmado a mano
    (gitlab.com/freetype/freetype): 'Official Mirror of: <a href="https://gitlab.
    freedesktop.org/freetype/freetype">...'. Devuelve '' si no se encuentra ese patron (repo
    normal, no es un espejo, o la peticion falla) -- best-effort, nunca lanza.

    Motivacion real (CVE-2026-23865): NVD enlaza el commit del parche SOLO en el espejo
    gitlab.com/freetype/freetype, pero el rastreador de issues de ESE espejo devuelve 404 --
    la issue real (con el adjunto del PoC) solo existe en gitlab.freedesktop.org/freetype/
    freetype, el proyecto canonico. Sin este paso, fetch_poc_members_via_issue_attachment
    fallaba en silencio contra el espejo sin intentar nunca el host correcto."""
    html = _download(repo_url, timeout=timeout)
    if not html:
        return ""
    m = _MIRROR_OF_RE.search(html)
    return m.group(1).rstrip("/") if m else ""


def fetch_poc_members_via_issue_attachment(repo_url: str, patch_commit: str,
                                           timeout: int = 20
                                           ) -> List[Tuple[str, bytes]]:
    """Cadena completa, para cuando NVD no enlaza NINGUN PoC (ver _find_issue_number_from_
    commit_message): commit del parche -> su propio mensaje -> numero de issue que cierra ->
    adjuntos de esa issue -> si un adjunto es un zip/tar(.gz), extrae los miembros que
    parecen PoC/driver real; si no, lo devuelve tal cual como un unico candidato.

    Confirmado en vivo (CVE-2026-23865, FreeType): esta es exactamente la cadena manual que
    encontro el PoC real de esta CVE esta sesion (freetype.tar.gz, adjunto a la issue #1382 de
    gitlab.freedesktop.org/freetype/freetype que el propio commit del parche cierra) -- el
    pipeline 100% autonomo (`binoracle cve CVE-2026-23865`, sin pistas manuales) nunca daba
    este salto y concluia 'PoC=0, gap=True' pese a que un PoC real y completo SI era
    alcanzable. NVD solo da el commit del parche en su espejo de gitlab.com (sin rastreador de
    issues publico, ver _resolve_canonical_repo_url) -- si el host original no da ni numero de
    issue ni adjuntos, reintenta UNA vez contra el proyecto canonico resuelto desde ese mismo
    espejo, antes de rendirse.

    Devuelve [] si no hay numero de issue, no hay adjuntos, o ningun adjunto produce
    candidatos utiles -- best-effort, nunca lanza, nunca sustituye las vias ya existentes
    (fetch_public_poc_source/fetch_public_poc_binary_files en cve_agent.py), es un
    complemento para cuando esas no encuentran nada porque la CVE misma no enlaza un PoC."""
    def _try(url: str) -> List[Tuple[str, bytes]]:
        issue_num = _find_issue_number_from_commit_message(url, patch_commit, timeout=timeout)
        if not issue_num:
            return []
        attach_urls = _fetch_issue_attachment_urls(url, issue_num, timeout=timeout)
        found: List[Tuple[str, bytes]] = []
        for a_url in attach_urls[:3]:
            data = _download_bytes(a_url, timeout=max(timeout, 60))
            if not data:
                continue
            archive_members = _extract_poc_members_from_archive(data)
            if archive_members:
                found.extend(archive_members)
            else:
                name = a_url.rsplit("/", 1)[-1] or "poc.bin"
                if len(data) <= 8_000_000:
                    found.append((name, data))
            if len(found) >= 6:
                break
        return found[:6]

    found = _try(repo_url)
    if found:
        return found
    canonical = _resolve_canonical_repo_url(repo_url, timeout=timeout)
    if canonical and canonical != repo_url:
        found = _try(canonical)
    return found


def _chunked_base64_write_cmds(dest_path: str, data: bytes, chunk_size: int = 65536) -> List[str]:
    """Genera una lista de comandos de shell (para usar como `setup_cmds` de
    verify_binary_crash_in_docker/via_dockerfile) que escriben `data` -- bytes arbitrarios, p.ej.
    un fichero PoC binario real como un .dwg/.png/.zip -- en `dest_path` dentro del contenedor.

    Bug real encontrado en vivo (validando CVE-2026-9502, LibreDWG, con el PoC .dwg real de
    ~188KB de un repo de terceros): un unico setup_cmd de la forma
    'echo <todo-el-base64-de-una-vez> | base64 -d > fichero' falla con
    'exec /usr/bin/sh: argument list too long' -- docker exec pasa el comando de setup como UN
    SOLO argumento de proceso, y el limite de longitud de argv del kernel (no de Docker) salta
    mucho antes de llegar a los ~250KB de base64 que produce un fichero binario de 188KB. Esto no
    es un caso raro: cualquier CVE de parser de formato de fichero (imagen, documento, archivo)
    con un PoC publicado como fichero binario (no como script) pegaria el mismo fallo en cuanto
    el PoC supere unos pocos KB.

    Troceado en fragmentos de como mucho `chunk_size` caracteres base64 (por defecto 65536, muy
    por debajo de cualquier limite de argv real), cada uno decodificado y anadido por separado.
    `chunk_size` debe ser multiplo de 4 (tamano de bloque base64): asi cada fragmento, salvo el
    ultimo, decodifica de forma independiente y correcta sin depender de donde cae el padding
    '=' real (que solo puede aparecer al final de la cadena base64 completa, es decir, dentro del
    ultimo fragmento) -- confirmado con round-trip real (encode -> trocear -> decodificar cada
    trozo por separado -> concatenar bytes -> comparar con el original)."""
    import base64 as _b64
    assert chunk_size % 4 == 0, "chunk_size debe ser multiplo de 4 (bloque base64)"
    encoded = _b64.b64encode(data).decode()
    cmds = [f"rm -f {dest_path}"]
    for i in range(0, len(encoded), chunk_size):
        chunk = encoded[i:i + chunk_size]
        cmds.append(f"echo {chunk} | base64 -d >> {dest_path}")
    return cmds


_SCRIPT_RUN_RE = re.compile(
    r'(?:^|[;&|]\s*)(?:bash|sh|python3?|perl)\s+([^\s;&|]+)'
    r'|(?:^|[;&|]\s*)\./([^\s;&|]+)')


def _missing_poc_script_from_real_text(
        poc_cmd: str, real_poc_text: str, setup_cmds: List[str]) -> Optional[Tuple[str, bytes]]:
    """Si `poc_cmd` ejecuta un script por NOMBRE (bash/sh/python/perl/./<nombre>) y ese
    fichero NUNCA lo escribe ningun `setup_cmds`, busca su contenido REAL dentro de
    `real_poc_text` (el texto que fetch_public_poc_source leyo del repo de PoC publico,
    cve_agent.py -- cada fichero antepuesto por una cabecera literal '# <ruta-relativa>\n').

    Devuelve (nombre_de_fichero, contenido_en_bytes) si lo encuentra, o None si poc_cmd no
    referencia ningun script, si algun setup_cmds ya lo escribe, o si _real_poc_text no
    contiene un bloque con ese nombre de fichero.

    Bug real confirmado en vivo (CVE-2024-32002, Git RCE via submodulos maliciosos
    escribiendo un hook en .git/ durante `git clone --recurse-submodules`): el LLM referencio
    correctamente 'bash create_poc.sh' en poc_cmd -- create_poc.sh es el nombre real del
    script en el repo de PoC publico (amalmurali47/git_rce) que ya se habia leido -- pero
    ningun setup_cmds generado por el mismo LLM escribia ese fichero en ningun sitio
    (extraigo solo los 'git config' sueltos del script, nunca el script completo): exit=127
    'No such file or directory'. Mismo problema de fondo ya documentado para el driver .c
    real (_real_driver_path/_bytes) y el payload binario (_real_poc_binary_path) en
    _auto_binary_stage: un modelo local de 7B no encadena de forma fiable un plan de
    "escribir fichero + luego ejecutarlo" en varios pasos independientes."""
    if not real_poc_text:
        return None
    m = _SCRIPT_RUN_RE.search(poc_cmd or "")
    if not m:
        return None
    raw_path = m.group(1) or m.group(2) or ""
    basename = raw_path.rsplit("/", 1)[-1]
    if not basename:
        return None
    already_written = any(
        re.search(r'(?:>>?\s*|tee\s+)' + re.escape(basename) + r'\b', sc)
        for sc in setup_cmds)
    if already_written:
        return None
    # El lookahead de cierre de bloque exige que la linea siguiente sea '# <token-sin-
    # espacios>\n' (la cabecera literal que fetch_public_poc_source antepone a cada fichero,
    # SIEMPRE un solo token de ruta) -- no basta con '\n\n# ' a secas: el propio contenido de
    # un script real (create_poc.sh) tiene de sobra comentarios de shell que empiezan por
    # linea en blanco + '# ' seguidos de PROSA con espacios ("# Set Git configuration
    # options"), que coincidian con un '\n\n# ' demasiado laxo y cortaban la extraccion en la
    # primera linea del script real.
    block_re = re.compile(
        r'^# ((?:\S*/)?' + re.escape(basename) + r')\n(.*?)(?=\n\n# \S+\n|\Z)',
        re.MULTILINE | re.DOTALL)
    block_m = block_re.search(real_poc_text)
    if not block_m:
        return None
    # Bug real confirmado en vivo (CVE-2015-3306, ProFTPD mod_copy): poc_cmd referenciaba
    # 'python3 /tmp/exploit.py ...' (ruta ABSOLUTA), pero esta funcion devolvia solo
    # 'exploit.py' (basename a secas) -- _chunked_base64_write_cmds lo escribia relativo al
    # cwd del contenedor, nunca en /tmp, asi que poc_cmd fallaba con "can't open file
    # '/tmp/exploit.py': No such file or directory" pese a que el script real SI se escribio
    # (solo que en otro sitio). Devolver raw_path (la ruta TAL CUAL aparece en poc_cmd, no
    # su basename) hace que el fichero aterrice exactamente donde poc_cmd lo busca; basename
    # sigue usandose solo para localizar el bloque dentro de real_poc_text (indexado por
    # nombre de fichero del repo de PoC, no por la ruta que poc_cmd eligio) y para el chequeo
    # de "ya escrito".
    return raw_path, block_m.group(2).encode("utf-8", errors="replace")


_PY_IMPORT_RE = re.compile(
    r'^(?:import\s+(\w+)(?:\.\w+)*|from\s+(\w+)(?:\.\w+)*\s+import)', re.MULTILINE)

# Nombre de import -> nombre real del paquete pip, SOLO para los casos donde difieren
# (el caso comun en PoCs de seguridad reales) -- el resto se instala tal cual se importa.
_PY_IMPORT_TO_PIP_PACKAGE = {
    "pwn": "pwntools",
    "Crypto": "pycryptodome",
    "yaml": "PyYAML",
    "cv2": "opencv-python",
    "PIL": "Pillow",
    "dateutil": "python-dateutil",
    "OpenSSL": "pyOpenSSL",
    "jwt": "PyJWT",
    "dotenv": "python-dotenv",
    "docx": "python-docx",
    "usb": "pyusb",
    "serial": "pyserial",
    "websocket": "websocket-client",
    "nmap": "python-nmap",
}


def _python_pip_packages_for_script(script_content: str) -> List[str]:
    """Extrae los nombres de modulo de las lineas 'import X'/'from X import ...' de nivel
    superior de un script Python real (p.ej. escrito VERBATIM por
    _missing_poc_script_from_real_text), filtra los de la libreria estandar, y traduce a
    nombre real de paquete pip donde difiere (ver _PY_IMPORT_TO_PIP_PACKAGE).

    Bug real confirmado en vivo (CVE-2022-24834, Redis/Lua cjson): tras arreglar
    'python: not found' (_interpreter_apt_packages_for_poc_cmd), el PoC publico REAL
    escrito verbatim seguia fallando -- esta vez con ModuleNotFoundError, porque hace
    'import pwn' (pwntools, una libreria de terceros para explotacion binaria, nunca parte
    de la libreria estandar) y el Dockerfile solo instala el interprete python3, nunca sus
    dependencias. 'pip install pwn' (el nombre de import tal cual) instalaria el paquete
    pip EQUIVOCADO -- existe un paquete real en PyPI llamado literalmente 'pwn', sin
    relacion alguna con pwntools -- de ahi la tabla de traduccion explicita en vez de asumir
    siempre que nombre de import == nombre de paquete pip."""
    if not script_content:
        return []
    names = set()
    for m in _PY_IMPORT_RE.finditer(script_content):
        names.add(m.group(1) or m.group(2))
    stdlib = getattr(sys, "stdlib_module_names", frozenset())
    third_party = sorted(n for n in names if n and n not in stdlib and n != "__future__")
    return [_PY_IMPORT_TO_PIP_PACKAGE.get(n, n) for n in third_party]


_SYSTEM_BIN_PREFIX_RE = re.compile(r'(^|[;&|]\s*)(?:/usr/s?bin/|/s?bin/)(\S+)')


def _bare_command_path_for_build_from_source(poc_cmd: str) -> str:
    """Reescribe toda invocacion en POSICION DE COMANDO (al principio de `poc_cmd`, o justo
    tras ';'/'&'/'|') que use una ruta absoluta de sistema ('/usr/bin/X', '/bin/X',
    '/usr/sbin/X', '/sbin/X') a solo el nombre del binario ('X'), para usar con
    `_build_from_source_dockerfile` -- NUNCA tocar un argumento posterior que resulte tener
    la misma forma de ruta (p.ej. un fichero de entrada), por eso el regex exige el ancla de
    posicion de comando.

    Bug real confirmado en vivo (CVE-2023-4863, libwebp heap-buffer-overflow): el LLM genero
    poc_cmd='cat /tmp/poc.webp | /usr/bin/dwebp -o /dev/null' -- pero
    `_build_from_source_dockerfile` compila el proyecto real con autotools/cmake y
    `make install`/`cmake --install`, que SIEMPRE deja el binario en el prefix por defecto
    (/usr/local/bin, que SI esta en el PATH de Ubuntu), nunca en /usr/bin (reservado para
    paquetes de la distro, que libwebp nunca es aqui). Confirmado reproduciendo el build
    exacto a mano: dwebp termino instalado en /usr/local/bin/dwebp (ejecutable, en el PATH),
    pero /usr/bin/dwebp nunca existio -- exit=127 'not found', dos veces (sin y con ASan),
    pese a que el binario real SI estaba disponible con solo usar su nombre a secas.
    Reescribir a la ruta ABSOLUTA correcta seria fragil (depende del prefix exacto, que
    cambia con --prefix/DESTDIR); usar el nombre a secas es generico porque el PATH ya
    resuelve a donde sea que 'make install' lo haya dejado, para cualquier proyecto."""
    return _SYSTEM_BIN_PREFIX_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}", poc_cmd or "")


_POC_CMD_INTERPRETER_RE = re.compile(r'^\s*(?:timeout\s+\d+\s+)?(python3?|perl|ruby|php)\b')

_INTERPRETER_APT_PACKAGES = {
    # 'python' (sin numero) nunca existe en ubuntu:22.04/debian:bullseye via apt -- solo
    # 'python3'. El paquete 'python-is-python3' es el que de verdad instala el symlink
    # /usr/bin/python -> python3 (confirmado con un build real contra ubuntu:22.04).
    "python": ["python3", "python-is-python3"],
    "python3": ["python3"],
    "perl": ["perl"],
    "ruby": ["ruby"],
    "php": ["php-cli"],
}


def _interpreter_apt_packages_for_poc_cmd(poc_cmd: str) -> List[str]:
    """Paquetes apt que hacen falta para que el INTERPRETE que `poc_cmd` invoca en posicion
    de comando exista de verdad dentro del contenedor, cuando la imagen base es la generica
    de `_auto_binary_stage` (ubuntu:22.04/debian:bullseye + solo el paquete vulnerable --
    nunca trae python/perl/ruby/php por si sola).

    Bug real confirmado en vivo (CVE-2022-24834, Redis/Lua cjson heap overflow): el pipeline
    identifico correctamente paquete='redis-server' y un PoC publico real en Python
    ('python exploit.py 127.0.0.1 6379 ... evil_script.lua'), pero el Dockerfile generado
    solo instala redis-server -- nunca un interprete. poc_cmd fallo con 'python: not found'
    (exit 127), exactamente la misma clase de bug que 'node: not found' en
    _build_from_source_dockerfile_node (ver ahi), pero en el OTRO camino de lab binario (el
    de apt-install del paquete vulnerable, no build-desde-fuente)."""
    m = _POC_CMD_INTERPRETER_RE.match(poc_cmd or "")
    if not m:
        return []
    return list(_INTERPRETER_APT_PACKAGES.get(m.group(1), []))


def _build_from_source_dockerfile(repo_url: str, commit_hash: str) -> str:
    """Dockerfile GENERICO (sin ninguna bandera de ./configure especifica de un proyecto) que
    clona el repo real y hace checkout al commit EXACTO dado, con un toolchain amplio y una
    cadena de intentos de build de mejor esfuerzo (autotools, luego cmake, luego make a secas)
    -- en vez de pedirle al LLM que invente un harness C desde cero (la causa raiz real del
    falso positivo encontrado en vivo con CVE-2022-37434/zlib: un SIGSEGV en codigo C
    improvisado por un modelo de 7B no distingue la CVE real de un bug del propio harness).
    Aqui, en cambio, se compila el codigo REAL del proyecto, sin modificar -- el mismo nivel de
    confianza que un paquete de distro real, pero en el commit EXACTO que la CVE nombra, en vez
    de la version que la distro decida empaquetar (que en CVE-2022-37434 resulto ser un backport
    YA PARCHEADO, otro falso positivo real distinto evitado por completo al no depender de apt).

    Confirmado en vivo (CVE-2026-15520, LibreDWG, verificado a mano con este mismo patron antes
    de automatizarlo aqui): `--disable-dxf` parecia inofensivo pero rompia el link con
    'undefined reference to find_numfield' porque otro fichero (in_json.c) llama a un helper
    que solo existe con DXF activado -- confirma por que este Dockerfile NO debe pasar ninguna
    bandera de ./configure especifica de un proyecto concreto: la configuracion por defecto
    (sin banderas) es la unica que generaliza a un proyecto cualquiera.

    Bug real encontrado en vivo (validando CVE-2026-84383, libheif, con el PoC .heic real del
    GitHub Security Advisory GHSA-g89c-p67h-r497): sin las librerias de codec/parsing de
    desarrollo instaladas, cmake detecta su ausencia y construye el binario SIN el plugin
    correspondiente -- no es un fallo de build, el build termina bien, pero el PoC real falla
    con 'No decoding plugin installed for this compression format' en vez de crashear, porque
    la ruta vulnerable (dentro del decoder HEVC) nunca se alcanza. Esto degradaria el pipeline
    a un falso negativo silencioso ("no confirmado") en cualquier CVE de un formato de
    fichero/codec cuyo soporte sea opcional en tiempo de build (HEIF/AVIF, JPEG, PNG, XML, TLS,
    etc. son todos asi en bibliotecas C/C++ reales). Confirmado a mano: anadiendo
    libde265-dev/libx265-dev/libjpeg-dev/libpng-dev, el mismo PoC SI crashea (free(): corrupted
    unsorted chunks, SIGABRT) en el commit vulnerable y NO crashea (rechazo limpio) en el commit
    parcheado. Estas son dependencias opcionales ampliamente comunes en bibliotecas de parsing
    de formato -- anadirlas no es una bandera especifica de ningun proyecto, sigue siendo
    generico: cmake/configure simplemente las detecta via pkg-config si el proyecto las usa, y
    las ignora si no.

    Segundo bug del mismo tipo, encontrado en vivo validando CVE-2026-9504 (LibreDWG,
    bit_convert_TU, dwggrep): sin libpcre2-dev, `dwggrep` compila bien (ningun fallo de build
    que notar) pero SIN motor de patrones -- todo el bloque `#ifdef HAVE_PCRE2_H` que compila
    el patron con pcre2_compile_8/16 y crea match_data queda fuera por completo, asi que
    CUALQUIER invocacion de dwggrep con un patron (`dwggrep PATTERN FILE`, la unica forma de
    usarlo) termina con exit=1 sin salida, antes de llegar siquiera a abrir el DWG -- exactamente
    el mismo patron de fallo que los codecs de libheif: el build no falla, el PoC real nunca
    alcanza la ruta vulnerable. PCRE2 es una dependencia opcional generica (muchas herramientas
    de parsing/busqueda de texto la enlazan via pkg-config si esta disponible), no una bandera
    especifica de LibreDWG.

    Tercer bug del mismo tipo, encontrado intentando validar CVE-2025-14957 (WebAssembly
    Binaryen, IRBuilder::makeLocalGet, null deref): el build con cmake nunca fallaba, pero el
    binario resultante (`wasm-opt`) nunca se producia -- `poc_cmd` fallaba con "wasm-opt: not
    found" (exit 127), el mismo sintoma de infraestructura que el bug de `make install` de
    arriba, pero con una causa distinta. Dos anadidos genericos, ninguno especifico de
    Binaryen: (1) `git submodule update --init --recursive` tras el checkout -- CMakeLists.txt
    de Binaryen tiene `option(BUILD_TESTS "..." ON)` por defecto, que anade
    `third_party/googletest` via `add_subdirectory`; sin el submodulo inicializado esa carpeta
    esta vacia y la configuracion de cmake aborta entera (nada se construye, ni siquiera
    wasm-opt, que no depende de los tests en absoluto) -- confirmado leyendo el CMakeLists.txt
    real del proyecto. `git submodule update` en un repo sin submodulos (el caso comun) no hace
    nada y nunca falla, asi que es seguro para cualquier proyecto. (2) `-DBUILD_TESTS=OFF
    -DBUILD_FUZZTEST=OFF -DENABLE_WERROR=OFF` anadidos a la invocacion de cmake -- evita
    depender de submodulos solo-para-tests en el primer lugar (mas rapido tambien, un beneficio
    real dado lo lento que es un build en frio bajo emulacion linux/amd64) y evita que
    advertencias del compilador (que varian segun version/toolchain, nunca garantizadas
    identicas al CI del proyecto original) rompan el build entero via -Werror. Una variable
    `-D` que el proyecto no define (`BUILD_TESTS` en un proyecto sin esa opcion) es ignorada
    silenciosamente por cmake, nunca un error -- confirmado, estos flags son inocuos para
    cualquier otro proyecto que no los use (LibreDWG, libheif, etc. simplemente los ignoran)."""
    return (
        f"FROM ubuntu:22.04\n"
        f"ENV DEBIAN_FRONTEND=noninteractive\n"
        f"RUN apt-get update -qq && apt-get install -y --no-install-recommends "
        f"git build-essential autoconf automake libtool pkg-config cmake "
        f"texinfo perl ca-certificates python3 gperf "
        f"libde265-dev libx265-dev libjpeg-dev libpng-dev zlib1g-dev "
        f"libxml2-dev libssl-dev libpcre2-dev\n"
        f"WORKDIR /src\n"
        f"RUN git clone {repo_url}.git . || git clone {repo_url} .\n"
        f"RUN git checkout {commit_hash}\n"
        f"RUN git submodule update --init --recursive --depth 1 || true\n"
        f"RUN (test -x ./autogen.sh && ./autogen.sh) || "
        f"(test -f configure.ac && autoreconf -fi) || true\n"
        f"RUN (test -x ./configure && ./configure) || "
        f"(test -f CMakeLists.txt && cmake -DBUILD_TESTS=OFF -DBUILD_FUZZTEST=OFF "
        f"-DENABLE_WERROR=OFF -B build .) || true\n"
        f"RUN make -j4 || (test -d build && cmake --build build -j4) || true\n"
        # Bug real encontrado en vivo validando CVE-2026-9501 (LibreDWG, decompress_R2004_section,
        # reachable assertion): sin esto, el binario compilado se queda dentro del arbol de build
        # (p.ej. /src/programs/dwgread), NUNCA en el PATH -- un poc_cmd razonable como
        # "dwgread /tmp/poc.dwg" (la forma que el LLM genera normalmente, el nombre del programa
        # tal cual, sin adivinar la ruta interna de build de cada proyecto) falla con
        # "dwgread: not found" (exit 127) ANTES de llegar siquiera a ejecutar el binario -- un
        # falso negativo silencioso de infraestructura, no una propiedad real del proyecto.
        # Confirmado a mano: el mismo binario, invocado por su ruta real de build
        # (/src/programs/dwgread), SI dispara la assertion exacta que nombra la CVE
        # ("decompress_R2004_section: Assertion '(long)pos >= (long)comp_offset' failed").
        # `make install` (prefix por defecto /usr/local, ya en el PATH de ubuntu:22.04) + ldconfig
        # resuelve esto genericamente para CUALQUIER proyecto autotools/cmake que soporte el
        # target estandar 'install' -- no es una ruta ni un nombre de binario especifico de
        # LibreDWG. `|| true`: un proyecto sin target 'install' (o que falle por permisos) no
        # debe romper el build, simplemente se queda igual que antes de este fix.
        f"RUN (make install || (test -d build && cmake --install build) || true) && ldconfig || true\n"
    )


def _build_from_source_dockerfile_asan(repo_url: str, commit_hash: str) -> str:
    """Variante del Dockerfile generico de arriba, con AddressSanitizer activado via
    CFLAGS/CXXFLAGS/LDFLAGS (autoconf y cmake leen ambas variables de entorno como valor
    inicial de sus propias flags de compilacion, sin tocar ningun ./configure ni CMakeLists.txt
    especifico del proyecto -- sigue siendo generico).

    Motivacion real (CVE-2026-9504, LibreDWG, bit_convert_TU, heap-buffer-overflow READ de 1-2
    bytes): confirmado en vivo que el build SIN ASan de `_build_from_source_dockerfile` no
    crashea con este PoC real -- exit=0, pero la salida contiene texto visiblemente corrupto
    (mojibake) exactamente donde el read fuera de limites aterriza. Un OOB read de pocos bytes
    casi nunca pisa una pagina no mapeada sin instrumentacion, asi que el pipeline normal
    degrada esto a 'no confirmado' pese a que el bug es real y se esta ejercitando. Esta es la
    clase ENTERA de CVEs que un fuzzer con ASan encuentra (el origen de casi todos los PoCs de
    este proyecto): sin esta variante, el motor nunca podra confirmarlos.

    Usada como SEGUNDO intento, no como reemplazo: `_try_build_from_source_strategy` solo la
    prueba cuando el build normal SI compilo y corrio pero no encontro ningun crash -- nunca
    cuando el build normal ya fallo por otra razon (ASan no arregla un Dockerfile invalido)."""
    return (
        f"FROM ubuntu:22.04\n"
        f"ENV DEBIAN_FRONTEND=noninteractive\n"
        f"RUN apt-get update -qq && apt-get install -y --no-install-recommends "
        f"git build-essential autoconf automake libtool pkg-config cmake "
        f"texinfo perl ca-certificates python3 gperf "
        f"libde265-dev libx265-dev libjpeg-dev libpng-dev zlib1g-dev "
        f"libxml2-dev libssl-dev libpcre2-dev\n"
        f"ENV CFLAGS=\"-fsanitize=address -g -O0 -fno-omit-frame-pointer\"\n"
        f"ENV CXXFLAGS=\"-fsanitize=address -g -O0 -fno-omit-frame-pointer\"\n"
        f"ENV LDFLAGS=\"-fsanitize=address\"\n"
        f"ENV ASAN_OPTIONS=\"abort_on_error=1:detect_leaks=0\"\n"
        f"WORKDIR /src\n"
        f"RUN git clone {repo_url}.git . || git clone {repo_url} .\n"
        f"RUN git checkout {commit_hash}\n"
        f"RUN git submodule update --init --recursive --depth 1 || true\n"
        f"RUN (test -x ./autogen.sh && ./autogen.sh) || "
        f"(test -f configure.ac && autoreconf -fi) || true\n"
        f"RUN (test -x ./configure && ./configure) || "
        f"(test -f CMakeLists.txt && cmake -DCMAKE_C_FLAGS=\"$CFLAGS\" "
        f"-DCMAKE_CXX_FLAGS=\"$CXXFLAGS\" -DCMAKE_EXE_LINKER_FLAGS=\"$LDFLAGS\" "
        f"-DBUILD_TESTS=OFF -DBUILD_FUZZTEST=OFF -DENABLE_WERROR=OFF "
        f"-B build .) || true\n"
        f"RUN make -j4 || (test -d build && cmake --build build -j4) || true\n"
        f"RUN (make install || (test -d build && cmake --install build) || true) && ldconfig || true\n"
    )


def _repo_is_nodejs_project(repo_url: str, timeout: float = 45.0) -> bool:
    """True cuando el repo REAL tiene un 'package.json' en su raiz -- senal fiable de que es
    un paquete Node.js/npm, nunca un proyecto C/C++ (que es lo que
    _build_from_source_dockerfile/_asan asumen incondicionalmente).

    Bug real confirmado en vivo (CVE-2023-29017, vm2 -- sandbox escape de Node.js, codigo
    100% JavaScript, sin binding.gyp ni dependencias nativas): _try_build_from_source_
    strategy encontro un commit vulnerable + parche reales y eligio correctamente esta
    estrategia sobre el apt-install/harness-inventado -- pero el Dockerfile generico que
    genera asume SIEMPRE un toolchain C/C++ (autoreconf/cmake/make contra 'FROM
    ubuntu:22.04'), que nunca instala Node.js. poc_cmd='node /tmp/exploit.js' fallo con
    'node: not found' (exit 127), dos veces (sin y con ASan, que tampoco aplica a JS puro),
    pese a que el proyecto real y el commit exacto SI se identificaron correctamente.
    Best-effort: False si no se puede clonar o si hay cualquier error, nunca lanza."""
    if not repo_url:
        return False
    try:
        from .websource import fetch_git_source
        fr = fetch_git_source(repo_url, timeout=timeout)
        if not fr.ok or not fr.local_path:
            return False
        return os.path.isfile(os.path.join(fr.local_path, "package.json"))
    except Exception:
        return False


def _build_from_source_dockerfile_node(repo_url: str, commit_hash: str) -> str:
    """Analogo de _build_from_source_dockerfile, pero para un proyecto Node.js/npm real (ver
    _repo_is_nodejs_project) -- 'FROM node:20' en vez de 'FROM ubuntu:22.04', 'npm install'/
    'npm ci' en vez de autoreconf/cmake/make. Incluye build-essential/python3 de todas formas
    (image node:20-bullseye ya los trae via node-gyp, pero mantenerlos explicitos es barato y
    generico): muchos paquetes npm con dependencias nativas via node-gyp los necesitan en
    tiempo de 'npm install', aunque el proyecto concreto bajo prueba no los use.

    Motivado por CVE-2023-29017 (vm2): confirmado en vivo que el proyecto real es 100%
    JavaScript (sin binding.gyp), asi que esto no es una suposicion especifica de vm2 -- es
    el equivalente generico, para Node.js, del mismo Dockerfile C/C++ de arriba.

    El ultimo RUN (symlink self-referencial en node_modules) arregla un segundo bug real,
    encontrado tras corregir el de arriba (mismo CVE-2023-29017, en vivo): el build SI
    instalaba Node y corria 'npm install', pero el PoC real fallaba con "Error: Cannot find
    module" -- `node vm2_..._exploit_1.js` hace `require('vm2')` (resolucion de modulo POR
    NOMBRE DE PAQUETE, como la usaria cualquier consumidor real de la libreria), pero aqui
    estamos clonando el CODIGO FUENTE de vm2 mismo en /src, no instalandolo como dependencia
    -- node_modules/ nunca tiene una entrada 'vm2' que apunte a si misma. Confirmado en vivo
    que un symlink self-referencial (node_modules/<nombre-real-del-paquete> -> /src, nombre
    leido de package.json, nunca hardcodeado a 'vm2') hace que 'require(<nombre>)' resuelva
    correctamente al codigo fuente clonado -- generico para CUALQUIER libreria npm bajo esta
    estrategia, no solo vm2."""
    return (
        f"FROM node:20-bullseye\n"
        f"ENV DEBIAN_FRONTEND=noninteractive\n"
        f"WORKDIR /src\n"
        f"RUN git clone {repo_url}.git . || git clone {repo_url} .\n"
        f"RUN git checkout {commit_hash}\n"
        f"RUN git submodule update --init --recursive --depth 1 || true\n"
        f"RUN (npm ci || npm install) || true\n"
        f"RUN (test -f tsconfig.json && npx tsc) || true\n"
        f"RUN node -e \"const n=require('./package.json').name; const fs=require('fs'); "
        f"fs.mkdirSync('node_modules',{{recursive:true}}); "
        f"try{{fs.symlinkSync('/src','node_modules/'+n,'dir')}}catch(e){{}}\" || true\n"
    )


def _capture_binary_verify_screenshot(
        result: "ChainResult", cve_id: str, title_suffix: str, content: str,
        highlight: str, step: Callable) -> None:
    """Anade una captura visual (estilo terminal) de la evidencia REAL de una verificacion
    binaria a `result.evidence['screenshots']`, para que _run_report_stage la incruste en el
    informe final como imagen -- exactamente el mismo mecanismo que ya usa el camino web
    (wpverify._screenshot_terminal_step + cve_agent.render_investigation, con
    `inv.verified_evidence['screenshots']`), que hasta ahora nunca se alcanzaba para una CVE
    de memoria/binario: _auto_binary_stage nunca crea un objeto Investigation (`result.inv`
    se queda en None), asi que _run_report_stage ni intenta generate_report ni
    render_investigation para este camino, y el motor nunca producia NINGUNA captura para un
    CVE de memoria pese a producirlas de forma rutinaria para uno web. No anade evidencia
    nueva: solo renderiza como imagen la MISMA salida (wr.detail/stdout/stderr del contenedor)
    que el informe ya muestra como bloque de codigo de texto.

    Best-effort con timeout corto (igual que el sitio ya existente en cve_agent.py que hace
    esto para el camino web): Playwright/Chromium puede colgarse con contencion de recursos
    (Docker ya activo), nunca debe bloquear ni hacer fallar la verificacion en si."""
    try:
        import concurrent.futures as _cf_bin
        from .wpverify import _screenshot_terminal_step
        with _cf_bin.ThreadPoolExecutor(max_workers=1) as _ex_bin:
            _fut_bin = _ex_bin.submit(
                _screenshot_terminal_step,
                title=f"{cve_id} · {title_suffix}",
                content=content,
                highlight=highlight,
                lang="es",
            )
            try:
                png = _fut_bin.result(timeout=15)
            except Exception:
                png = None
        if png:
            result.evidence.setdefault("screenshots", [])
            result.evidence["screenshots"].append({
                "png_b64": png,
                "caption_es": f"{cve_id}: {title_suffix}",
                "caption_en": f"{cve_id}: {title_suffix}",
            })
            step(f"  captura de evidencia visual anadida ({title_suffix})")
    except Exception:
        pass


def _format_real_run_evidence(ev: dict) -> str:
    """Formatea la evidencia REAL de una ejecucion (`WpVerifyResult.evidence`, de
    verify_binary_crash_via_dockerfile) para una captura paso a paso: comando ejecutado, exit
    code/señal real, y stdout/stderr reales del contenedor (nunca inventados ni resumidos por
    un LLM) -- los mismos campos que ya se guardan en evidence, solo re-presentados para la
    imagen en vez de dejarlos solo en el dict interno."""
    if not ev:
        return "(sin evidencia)"
    from .binaryverify import _CRASH_SIGNAL_NAMES
    lines = []
    if ev.get("poc_cmd"):
        lines.append(f"$ {ev['poc_cmd']}")
    exit_code = ev.get("exit_code")
    if exit_code is not None:
        sig_name = _CRASH_SIGNAL_NAMES.get(exit_code)
        lines.append(f"[exit code: {exit_code}" + (f" -- {sig_name}]" if sig_name else "]"))
    for key in ("stdout", "stderr"):
        v = (ev.get(key) or "").strip()
        if v:
            lines.append(f"\n--- {key} ---\n{v[:1500]}")
    return "\n".join(lines) if lines else "(sin salida)"


def _capture_binary_verify_steps_screenshots(
        result: "ChainResult", cve_id: str, pkg_name: str, poc_cmd: str,
        wr: "WpVerifyResult", step: Callable) -> None:
    """Genera una captura REAL por cada paso de la verificacion build-desde-fuente +
    control-negativo, en vez de una sola imagen con un resumen de una linea (lo que habia
    antes). Pedido explicitamente tras revisar el resultado de esta sesion: la evidencia de
    texto YA era real de principio a fin (stdout/stderr/exit_code de un contenedor Docker de
    verdad, nunca inventada), pero solo se mostraba una captura con wr.detail (un resumen
    corto) -- nunca la salida REAL completa de cada ejecucion por separado. Genera:
    (1) PASO 1/2 -- el PoC real contra el commit VULNERABLE (la evidencia ya en wr.evidence).
    (2) PASO 2/2 -- el MISMO PoC contra el commit PARCHEADO (control negativo), usando la
        evidencia preservada en wr.evidence['patched_control_evidence'] (ver
        _try_build_from_source_strategy, donde se guarda en vez de descartarse tras solo
        comprobar wr_patched.verified)."""
    _capture_binary_verify_screenshot(
        result, cve_id, "PASO 1/2 -- PoC contra el commit VULNERABLE",
        f"Proyecto: {pkg_name}\n\n{_format_real_run_evidence(wr.evidence)}",
        "VERIFICADO", step)
    _patched_ev = wr.evidence.get("patched_control_evidence")
    if _patched_ev:
        _capture_binary_verify_screenshot(
            result, cve_id, "PASO 2/2 -- Control negativo (commit PARCHEADO)",
            f"Proyecto: {pkg_name}\n\n{_format_real_run_evidence(_patched_ev)}",
            "CONTROL NEGATIVO OK", step)


def _try_build_from_source_strategy(
        cve_info, poc_cmd: str, crash_pattern: str, setup_cmds: List[str],
        step: Callable) -> Optional[WpVerifyResult]:
    """Estrategia de lab PREFERIDA sobre el apt-install/harness-inventado de abajo, cuando
    (y SOLO cuando) ambas piezas estan disponibles: el commit git EXACTO donde vive el bug
    (de la propia descripcion de la CVE, ver _extract_vulnerable_commit_hash) y el commit del
    PARCHE real (ya extraido en otro sitio del pipeline por _find_patch_urls, reutilizado aqui
    tal cual). Construye el proyecto REAL sin modificar en el commit vulnerable, y si crashea,
    exige un CONTROL NEGATIVO: el MISMO PoC contra el MISMO proyecto en el commit del parche NO
    debe crashear. Sin esas dos piezas, o si el control negativo no se puede ejecutar o tambien
    crashea, nunca se marca verified=True -- devuelve None cuando la estrategia ni siquiera
    aplica (deja que _auto_binary_stage siga con sus estrategias existentes, sin cambiar nada).

    Disenada directamente a partir de la verificacion MANUAL de CVE-2026-15520 (LibreDWG) de
    esta misma sesion (ver ROADMAP.md): dwgread real, commit vulnerable real (0b573035) ->
    malloc(): invalid size (unsorted), Aborted; commit del parche real (3d0f9fc2...) -> exit
    limpio, sin crash. Esta funcion automatiza exactamente esos pasos, genericamente (ningun
    nombre de proyecto/bandera de build especifico de LibreDWG en el codigo).

    Fallback generico cuando la CVE no nombra un commit vulnerable exacto (confirmado, caso
    real: CVE-2026-9501/CVE-2026-9502, la MISMA funcion `decompress_R2004_section` de
    LibreDWG, descritas solo como "up to 0.14" -- sin version 'git describe', pero CON un
    commit de parche real resuelto por _find_patch_urls): si no hay commit vulnerable
    explicito pero SI hay un commit de parche conocido, usa el PADRE de ese commit
    (`<hash>~1`, sintaxis de git) como commit vulnerable -- por definicion, el commit
    inmediatamente anterior al que arregla el bug todavia lo tiene (salvo el caso raro de un
    revert/merge, que simplemente produciria un control negativo que tampoco crashea y la
    estrategia se degradaria honestamente a 'no confirmado', nunca a un falso positivo)."""
    from .binaryverify import verify_binary_crash_via_dockerfile

    if not poc_cmd:
        return None
    repo_url, patch_commit = _repo_and_patch_commit_from_patch_urls(_find_patch_urls(cve_info))
    if not repo_url or not patch_commit:
        return None
    vulnerable_commit = _extract_vulnerable_commit_hash(cve_info) or f"{patch_commit}~1"

    _rewritten_poc_cmd = _bare_command_path_for_build_from_source(poc_cmd)
    if _rewritten_poc_cmd != poc_cmd:
        step(f"  '{poc_cmd}' referenciaba una ruta absoluta de sistema para el binario -- "
            f"reescrito a '{_rewritten_poc_cmd}' (make install/cmake --install lo deja en "
            f"/usr/local/bin, que SI esta en el PATH, nunca en /usr/bin de la distro)")
        poc_cmd = _rewritten_poc_cmd

    step(f"  commit vulnerable exacto en la descripcion de la CVE ({vulnerable_commit}) + "
         f"commit del parche conocido ({patch_commit[:12]}) en {repo_url} -- construyendo el "
         f"proyecto REAL desde el codigo fuente en vez de un paquete apt o un harness C "
         f"inventado por el LLM...")
    _is_node_project = _repo_is_nodejs_project(repo_url)
    if _is_node_project:
        step(f"  '{repo_url}' tiene package.json en su raiz -- es un proyecto Node.js/npm, "
            f"no C/C++; usando un Dockerfile 'FROM node:20' en vez del generico de "
            f"autotools/cmake (que nunca instala Node)")
    dockerfile_fn = _build_from_source_dockerfile_node if _is_node_project \
        else _build_from_source_dockerfile
    crash_patterns = [crash_pattern] if crash_pattern else []
    wr_vuln = verify_binary_crash_via_dockerfile(
        dockerfile_body=dockerfile_fn(repo_url, vulnerable_commit),
        poc_cmd=poc_cmd, crash_patterns=crash_patterns,
        setup_cmds=setup_cmds, on_step=step, timeout_seconds=30, budget_s=1800.0,
        no_cache=True)
    if not wr_vuln.verified:
        # CVE-2026-9504 real (LibreDWG, bit_convert_TU, heap-OOB-read de 1-2 bytes): el build
        # normal compilo y corrio el PoC real sin problema (no es un fallo de Dockerfile), pero
        # no crasheo -- un OOB read de pocos bytes casi nunca pisa una pagina no mapeada sin
        # instrumentacion. Antes de rendirse, reintenta UNA vez con AddressSanitizer (ver
        # _build_from_source_dockerfile_asan): si el build SIN ASan fallo por otra razon
        # ("docker build fallo" en el detail), ASan no la arregla, no tiene sentido reintentar.
        # ASan nunca aplica a un proyecto Node.js puro (ver _is_node_project arriba) -- es
        # una flag de compilador C/C++, y _build_from_source_dockerfile_asan asume ese mismo
        # toolchain que ya sabemos que no aplica aqui. Reintentar con el seria repetir
        # exactamente el mismo build de antes (o peor, volver a 'FROM ubuntu:22.04' sin
        # Node), nunca una segunda oportunidad real.
        if _is_node_project:
            pass
        elif "docker build fallo" not in (wr_vuln.detail or ""):
            step(f"  build-desde-fuente (commit vulnerable, sin ASan) no confirmo crash: "
                 f"{(wr_vuln.detail or '')[:150]} -- reintentando con AddressSanitizer (algunos "
                 f"bugs de memoria reales no pisan pagina no mapeada sin instrumentacion)...")
            dockerfile_fn = _build_from_source_dockerfile_asan
            crash_patterns = crash_patterns + ["AddressSanitizer"]
            wr_vuln_asan = verify_binary_crash_via_dockerfile(
                dockerfile_body=dockerfile_fn(repo_url, vulnerable_commit),
                poc_cmd=poc_cmd, crash_patterns=crash_patterns,
                setup_cmds=setup_cmds, on_step=step, timeout_seconds=30, budget_s=1800.0,
                no_cache=True)
            if wr_vuln_asan.verified:
                wr_vuln = wr_vuln_asan
            else:
                step(f"  build-desde-fuente (commit vulnerable, con ASan) tampoco confirmo "
                     f"crash: {(wr_vuln_asan.detail or '')[:150]}")
                return wr_vuln_asan
        else:
            step(f"  build-desde-fuente (commit vulnerable) no confirmo crash: "
                 f"{(wr_vuln.detail or '')[:150]}")
            return wr_vuln

    step(f"  crash confirmado en el commit vulnerable -- CONTROL NEGATIVO obligatorio: mismo "
         f"PoC contra el commit del parche ({patch_commit[:12]})...")
    wr_patched = verify_binary_crash_via_dockerfile(
        dockerfile_body=dockerfile_fn(repo_url, patch_commit),
        poc_cmd=poc_cmd, crash_patterns=crash_patterns,
        setup_cmds=setup_cmds, on_step=step, timeout_seconds=30, budget_s=1800.0,
        no_cache=True)

    if "docker build fallo" in (wr_patched.detail or ""):
        step("  el control negativo no pudo construirse (commit del parche) -- NO se marca "
             "verificado sin el, pese al crash real del commit vulnerable")
        wr_vuln.verified = False
        wr_vuln.detail = (f"{wr_vuln.detail} -- el control negativo contra el commit del "
                          f"parche no pudo construirse, asi que no se puede confirmar que el "
                          f"crash sea especifico de esta CVE")
        return wr_vuln
    if wr_patched.verified:
        step("  el commit PARCHEADO tambien crashea con el mismo PoC -- el crash no distingue "
             "version, no se puede atribuir especificamente a esta CVE")
        wr_vuln.verified = False
        wr_vuln.detail = (f"{wr_vuln.detail} -- el commit del parche TAMBIEN crashea con el "
                          f"mismo PoC, el crash no es especifico de esta CVE")
        return wr_vuln

    step("  CONTROL NEGATIVO OK: el commit parcheado NO crashea con el mismo PoC -- el crash "
         "del commit vulnerable es version-dependiente, consistente con esta CVE real")
    wr_vuln.detail = f"{wr_vuln.detail} (control negativo OK: el commit parcheado no crashea)"
    # Conserva la evidencia REAL del control negativo (stdout/stderr/exit_code del commit
    # PARCHEADO) -- hasta ahora se descartaba entera en cuanto se comprobaba wr_patched.verified,
    # asi que el informe/las capturas solo podian mostrar el lado vulnerable, nunca el "antes y
    # despues" completo que de verdad demuestra el control negativo. _capture_binary_verify_
    # screenshot (ver _auto_binary_stage) la usa para generar una captura real PASO A PASO
    # separada, con la salida real del commit parcheado, no solo un resumen de una linea.
    wr_vuln.evidence["patched_control_evidence"] = dict(wr_patched.evidence)
    return wr_vuln


_LIBC_COMMON_FUNCS = frozenset({
    "main", "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf",
    "malloc", "calloc", "realloc", "free", "memcpy", "memmove", "memset", "memcmp",
    "strcpy", "strncpy", "strcat", "strncat", "strlen", "strcmp", "strncmp", "strdup",
    "strtol", "strtoul", "atoi", "atol", "atof", "fopen", "fclose", "fread", "fwrite",
    "fseek", "ftell", "rewind", "fgets", "fputs", "fflush", "perror", "exit", "abort",
    "assert", "rand", "srand", "time", "getenv", "sizeof", "if", "for", "while",
    "switch", "return", "sleep", "read", "write", "open", "close",
})
_C_TYPE_KEYWORDS = frozenset({
    "void", "int", "char", "float", "double", "long", "short", "unsigned", "signed",
    "const", "static", "struct", "union", "enum", "typedef", "extern", "volatile",
    "inline", "size_t", "bool",
})


def _driver_calls_undefined_library_symbol(
        src: str, repo_url: str, timeout: float = 60.0) -> Tuple[str, str]:
    """Clona superficialmente el repo REAL (HEAD, no necesita ser el commit exacto -- la API
    publica que un driver deberia llamar es mucho mas estable en el tiempo que los detalles
    internos que el diff parchea) y comprueba que cada identificador que el driver generado
    llama como funcion ('nombre(' en el C generado, excluyendo libc comun) aparece REALMENTE
    en algun sitio del codigo fuente del proyecto, de dos formas: ausente del todo (probable
    alucinacion) o presente solo como una definicion 'static' (real, pero nunca exportada, asi
    que un driver externo no puede enlazarla). Devuelve (nombre, motivo) para el PRIMER
    candidato sospechoso -- motivo es "no existe en el codigo fuente real" o "es 'static', no
    exportada" segun cual de los dos -- o ("", "") si todos los candidatos aparecen de forma
    exportable o no hay ningun candidato que comprobar (best-effort: nunca bloquea por un
    fallo de red/clone en si mismo, solo cuando SI se pudo clonar y hay evidencia positiva).

    Confirmado en vivo (CVE-2026-15520, GNU LibreDWG): un driver generado llamaba a
    'read_2004_compressed_section' -- un nombre plausible pero que NO existe en el proyecto
    real (la funcion real que el diff parchea es 'decompress_R2004_section', ademas interna/
    static, nunca pensada para llamarse desde fuera) -- la compilacion fallaba con 'undefined
    reference', un sintoma indistinguible de muchos otros fallos de infraestructura ya vistos
    esta sesion. Verificar el nombre ANTES de aceptar el driver, en vez de descubrirlo tras
    gastar varios minutos en un build real, degrada el mismo resultado final honestamente
    pero mucho mas rapido y con una causa clara en el log."""
    if not repo_url:
        return "", ""
    # El propio driver puede definirse sus propios helpers (p.ej. 'static void
    # dump_hex(unsigned char *buf, int n)') -- esos NUNCA van a aparecer en el repo real de
    # la biblioteca (viven solo en el driver) y no deberian tratarse como una llamada a la
    # API de la biblioteca en absoluto. Sin excluirlos, un driver por lo demas correcto que
    # SI llama a la API real pero ademas define un helper local propio se rechazaria como si
    # ese helper fuera un nombre alucinado.
    _defined_in_driver = {
        m.group(1) for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*\{', src)
    } | {
        m.group(1) for m in re.finditer(r'^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(',
                                        src, re.MULTILINE)
    }
    _candidates = sorted({
        m.group(1) for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(', src)
        if m.group(1).lower() not in _LIBC_COMMON_FUNCS and len(m.group(1)) > 2
        and m.group(1) not in _defined_in_driver})
    if not _candidates:
        return "", ""
    try:
        import subprocess
        from .websource import fetch_git_source
        fr = fetch_git_source(repo_url, timeout=timeout)
        if not fr.ok or not fr.local_path:
            return "", ""
        # Dos pasadas, deliberado: la primera solo CLASIFICA cada candidato (encontrado/no
        # encontrado), nunca decide todavia -- decidir en una sola pasada (rechazar en cuanto
        # se ve el primer no-encontrado) se equivocaba si ESE primer candidato pasaba a ser
        # no-encontrado antes de que el grep/clone hubiera demostrado ser fiable viendo
        # encontrarse OTRO candidato mas adelante en la lista; el orden de los candidatos
        # nunca deberia importar para esta decision.
        import time as _time
        _deadline = _time.monotonic() + timeout
        _not_found = []   # lista de (nombre, motivo) -- distinguir "no existe" de "static"
        _found_any = False
        for _name in _candidates:
            # El 'timeout' del parametro cubre el presupuesto TOTAL de esta funcion, no solo
            # el clone -- sin este corte, un driver con muchos identificadores candidatos
            # (decenas de helpers propios mas llamadas reales) podia encadenar muchos greps
            # de 30s cada uno y superar por mucho el presupuesto que el nombre del parametro
            # promete al que llama.
            if _time.monotonic() > _deadline:
                break
            _grep = subprocess.run(
                ["grep", "-r", "-l", "-F", "--include=*.c", "--include=*.h",
                 "--include=*.cc", "--include=*.cpp", "--include=*.hpp", _name, fr.local_path],
                capture_output=True, text=True, timeout=30)
            if _grep.returncode == 0 and _grep.stdout.strip():
                _found_any = True
                if _symbol_is_only_static(_name, fr.local_path):
                    # Segundo caso real distinto, mismo sintoma (CVE-2026-15520, GNU
                    # LibreDWG): 'read_2004_compressed_section' SI es un nombre real del
                    # proyecto -- el nombre en si no estaba alucinado -- pero es 'static'
                    # (interna a su fichero .c, nunca exportada), asi que un driver externo
                    # NUNCA puede enlazarla ('undefined reference' igual que un nombre
                    # inventado desde cero). "existe en el codigo fuente" y "es llamable
                    # desde fuera" son chequeos DISTINTOS -- el primero por si solo no basta.
                    _not_found.append((_name, "es 'static', no exportada"))
            else:
                _not_found.append((_name, "no existe en el codigo fuente real"))
        # Solo se rechaza si al menos UN candidato SI aparece en el proyecto real (confirma
        # que el grep/clone funciono de verdad) -- si NINGUNO aparece, es mas probable que el
        # grep/clone tenga un problema (ej. extensiones de fichero distintas de un proyecto
        # no-C) que que TODOS los nombres sean alucinados a la vez.
        return _not_found[0] if (_found_any and _not_found) else ("", "")
    except Exception:
        return "", ""


def _symbol_is_only_static(name: str, local_path: str) -> bool:
    """True si TODAS las lineas que parecen la DEFINICION de 'name' (un '{name} (' o
    '{name}(' al principio de linea, la convencion K&R que el propio LibreDWG real usa --
    'static int\\nread_2004_compressed_section (...)') tienen 'static' en la linea
    INMEDIATAMENTE anterior -- es decir, el simbolo existe mecanicamente en el codigo fuente
    pero nunca se exporta para que un programa externo pueda enlazarlo. Si no se encuentra
    ninguna linea que parezca una definicion (solo llamadas/declaraciones en headers, lo mas
    comun para una funcion SI exportada), se asume exportable -- esta funcion solo debe
    rechazar cuando hay evidencia POSITIVA de que es 'static', nunca por ausencia de
    evidencia."""
    import subprocess
    _grep = subprocess.run(
        ["grep", "-rn", "-B1", "-E", rf"^{re.escape(name)}\s*\(",
         "--include=*.c", "--include=*.cc", "--include=*.cpp", local_path],
        capture_output=True, text=True, timeout=30)
    if _grep.returncode != 0 or not _grep.stdout.strip():
        return False
    # Bug real del propio arreglo, encontrado escribiendo su test de regresion: grep usa ':'
    # como separador SOLO en la linea que de verdad coincide, pero '-' en las lineas de
    # CONTEXTO que trae '-B1' -- 'split(\":\", 2)' nunca separaba esas lineas de contexto del
    # resto de la ruta/numero de linea, asi que 'static' en el PROPIO directorio temporal
    # (p.ej. el nombre de la funcion de test de pytest, que puede contener 'static' por
    # casualidad -- el mismo riesgo de contaminacion ya visto con 'poc'/'bug' en rutas
    # absolutas) se colaba como si fuera parte del CODIGO. Extraer el contenido real de la
    # linea con una regex que acepta AMBOS separadores (':' o '-') entre ruta, numero de
    # linea y contenido, nunca asumiendo cual de los dos usa grep para esa linea en concreto.
    _line_fmt_re = re.compile(r'^.*?[:-]\d+[:-](.*)$')
    _def_blocks = _grep.stdout.strip().split("--\n")
    _saw_a_definition = False
    for _block in _def_blocks:
        _lines = [ln for ln in _block.split("\n") if ln.strip()]
        if len(_lines) < 2:
            continue
        # Una llamada suelta ('foo(x);') o una declaracion adelantada ('int foo(int x);')
        # tambien empiezan por '{name} (' en columna 0 pero, a diferencia de una definicion
        # de verdad, terminan en ';' en esa misma linea -- descartarlas aqui evita que su
        # linea anterior (que puede contener 'static' por una razon totalmente ajena, o NO
        # contenerlo aunque la definicion real SI sea static y viva en otro sitio) decida el
        # veredicto en su lugar.
        _match_m = _line_fmt_re.match(_lines[-1])
        _match_line_content = _match_m.group(1) if _match_m else _lines[-1]
        if _match_line_content.rstrip().endswith(";"):
            continue
        _saw_a_definition = True
        _prev_m = _line_fmt_re.match(_lines[-2])
        _prev_line_content = _prev_m.group(1) if _prev_m else _lines[-2]
        if "static" not in _prev_line_content:
            return False
    return _saw_a_definition


def _real_public_api_candidates(repo_url: str, max_candidates: int = 25,
                                timeout: float = 45.0) -> list:
    """Clona superficialmente el repo REAL y extrae nombres de funcion declarados en sus
    ficheros .h -- una convencion de C casi universal es que la API PUBLICA de una biblioteca
    se declara en sus cabeceras instalables, mientras que el detalle interno que un parche de
    seguridad toca vive en los .c (a menudo 'static', como 'read_2004_compressed_section' de
    LibreDWG). Pedirle al LLM que elija entre nombres REALES conocidos de antemano, en vez de
    solo mostrarle el diff y esperar que adivine el nombre correcto de la API publica, ataca
    la causa raiz de la alucinacion de nombres (ver `_driver_calls_undefined_library_symbol`,
    que solo la DETECTA despues del hecho) en vez de solo descartar el resultado despues de
    gastar una llamada entera a la LLM en un nombre inventado. Best-effort: lista vacia si no
    se puede clonar o no se encuentra nada, nunca lanza."""
    if not repo_url:
        return []
    try:
        from .websource import fetch_git_source
        fr = fetch_git_source(repo_url, timeout=timeout)
        if not fr.ok or not fr.local_path:
            return []
        # Lee cada .h directamente y usa una regex MULTILINEA (DOTALL), en vez de 'grep'
        # linea-a-linea -- bug real encontrado probando esto contra LibreDWG: su propia
        # cabecera publica real declara 'dwg_read_file' partida en dos lineas ('EXPORT int
        # dwg_read_file (const char *restrict filename,\n Dwg_Data *restrict dwg);'), un
        # estilo de continuacion de parametros larguisimos nada raro en C real -- un grep
        # por lineas NUNCA ve el ';' de cierre en la misma linea que el nombre, asi que
        # justo la funcion publica mas obviamente correcta para esta libreria se perdia
        # por completo de la lista de candidatos.
        _decl_re = re.compile(
            r'^[A-Za-z_][A-Za-z0-9_ ]*[ *]([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^;{}]{0,300})\)\s*;',
            re.MULTILINE)
        _names = []
        _seen = set()
        _h_files = []
        for _root, _dirs, _files in os.walk(fr.local_path):
            # Las cabeceras de test/benchmark propio (test/, tests/, unit-testing/) declaran
            # sus propios helpers ('numpassed', 'is_make_silent'...) que coinciden con el
            # mismo patron de declaracion pero NUNCA son la API publica real de la
            # biblioteca -- se recorren las cabeceras de la API real primero.
            if re.search(r'(?:^|/)tests?(?:/|$)|unit-testing', _root, re.IGNORECASE):
                continue
            # Mismo motivo, bug real confirmado en vivo contra OpenJPEG: su arbol empaqueta
            # LCMS (gestion de color) entero bajo 'thirdparty/' -- esas cabeceras del
            # VENDOR se recorrian ANTES que 'src/lib/openjp2/openjpeg.h' (la cabecera
            # publica real), llenando el limite de candidatos con 'opj_tgt_destroy'/
            # '_cmsDestroyMutex' antes de llegar siquiera a 'opj_image_destroy'/
            # 'opj_decode' -- las funciones reales mas obvias de la propia libreria.
            if re.search(r'(?:^|/)(?:thirdparty|third_party|vendor|3rdparty|external|deps)'
                        r'(?:/|$)', _root, re.IGNORECASE):
                continue
            for _f in _files:
                if _f.endswith(".h"):
                    _h_files.append(os.path.join(_root, _f))
        # Prioriza la cabecera cuyo NOMBRE coincide con el del propio proyecto (p.ej.
        # 'openjpeg.h' para openjpeg, 'dwg.h' para libredwg) -- bug real, mismo caso
        # OpenJPEG: 'src/bin/' (herramientas de linea de comandos: 'imagetotga',
        # 'color_sycc_to_rgb'...) se recorria ANTES que 'src/lib/openjp2/openjpeg.h' (la
        # cabecera publica real) por puro orden de os.walk, llenando el limite de
        # candidatos con utilidades de CLI antes de llegar siquiera a 'opj_decode'/
        # 'opj_image_destroy'. El nombre del repo (ultimo segmento de la URL) es casi
        # siempre tambien el nombre de su cabecera publica principal, por convencion.
        _repo_name = (repo_url.rstrip("/").rsplit("/", 1)[-1]
                     .removesuffix(".git").lower())
        _h_files.sort(key=lambda p: 0 if os.path.basename(p).lower().removesuffix(".h")
                      == _repo_name else 1)
        for _hf in _h_files:
            try:
                with open(_hf, "r", errors="replace") as _fh:
                    _content = _fh.read()
            except OSError:
                continue
            for _m in _decl_re.finditer(_content):
                _name = _m.group(1)
                # Descarta palabras clave de C/convenciones que no son nombres de funcion
                # real: todo-mayusculas es casi siempre una macro (p.ej. 'ATTRIBUTE_FORMAT'),
                # nunca el nombre de una funcion real en la convencion de C habitual.
                if _name.isupper():
                    continue
                if (_name.lower() in _LIBC_COMMON_FUNCS
                        or _name.lower() in _C_TYPE_KEYWORDS
                        or _name in _seen or len(_name) < 3):
                    continue
                _seen.add(_name)
                _names.append(_name)
                if len(_names) >= max_candidates:
                    return _names
        return _names
    except Exception:
        return []


_AUTOMAKE_BIN_PROGRAMS_RE = re.compile(
    # '[ \t]*' (nunca '\s*') tras el '=': '\s' incluye '\n', asi que un '\s*' ahi dejaba que
    # 'noinst_PROGRAMS =' (valor vacio en SU linea, el patron real cuando la lista se rellena
    # despues con '+=') se "comiera" el salto de linea y capturase la linea SIGUIENTE entera
    # como si fuera su propio valor -- bug real confirmado contra extras/Makefile.am real de
    # libwebp (linea 16 vacia, linea 17 'noinst_PROGRAMS += webp_quality'), colando el
    # literal 'noinst_PROGRAMS += webp_quality' como "nombre de programa".
    r'^[ \t]*(?:bin|noinst)_PROGRAMS[ \t]*[+]?=[ \t]*(.+?)(?<!\\)$', re.MULTILINE)
_CMAKE_ADD_EXECUTABLE_RE = re.compile(r'add_executable\s*\(\s*([A-Za-z0-9_.\-]+)', re.IGNORECASE)


def _real_cli_tool_candidates(repo_url: str, max_candidates: int = 15,
                              timeout: float = 45.0) -> list:
    """Clona superficialmente el repo REAL y extrae nombres de binario CLI declarados en sus
    propios ficheros de build (automake 'bin_PROGRAMS'/'noinst_PROGRAMS' en Makefile.am, o
    CMake 'add_executable(...)') -- el mismo principio que `_real_public_api_candidates` mas
    arriba, aplicado a nombres de EJECUTABLE en vez de nombres de funcion C.

    Bug real confirmado en vivo (CVE-2023-4863, libwebp heap-buffer-overflow): sin esto, el
    LLM adivino poc_cmd='webp-decode /tmp/poc.webp' -- 'webp-decode' es un nombre plausible
    pero INVENTADO; el binario CLI real de libwebp para decodificar .webp es 'dwebp'
    (declarado literalmente como 'bin_PROGRAMS += dwebp cwebp' en examples/Makefile.am, y
    como 'add_executable(dwebp ...)' en CMakeLists.txt). Darle al LLM los nombres reales
    conocidos de antemano ataca la causa raiz de la alucinacion en vez de solo detectarla
    despues (como ya hace `_bare_command_path_for_build_from_source` para el caso distinto
    de una ruta absoluta equivocada). Best-effort: lista vacia si no se puede clonar o no se
    encuentra nada, nunca lanza."""
    if not repo_url:
        return []
    try:
        from .websource import fetch_git_source
        fr = fetch_git_source(repo_url, timeout=timeout)
        if not fr.ok or not fr.local_path:
            return []
        _names: list = []
        _seen: set = set()
        for _root, _dirs, _files in os.walk(fr.local_path):
            if re.search(r'(?:^|/)(?:tests?|unit-testing|thirdparty|third_party|vendor|'
                        r'3rdparty|external|deps)(?:/|$)', _root, re.IGNORECASE):
                continue
            for _f in _files:
                if _f not in ("Makefile.am", "CMakeLists.txt"):
                    continue
                _fp = os.path.join(_root, _f)
                try:
                    with open(_fp, "r", errors="replace") as _fh:
                        _content = _fh.read()
                except OSError:
                    continue
                if _f == "Makefile.am":
                    for _m in _AUTOMAKE_BIN_PROGRAMS_RE.finditer(_content):
                        for _tok in _m.group(1).replace("\\", " ").split():
                            if _tok and _tok not in _seen:
                                _seen.add(_tok)
                                _names.append(_tok)
                else:
                    for _m in _CMAKE_ADD_EXECUTABLE_RE.finditer(_content):
                        _tok = _m.group(1)
                        if _tok and _tok not in _seen:
                            _seen.add(_tok)
                            _names.append(_tok)
                if len(_names) >= max_candidates:
                    return _names[:max_candidates]
        return _names
    except Exception:
        return []


def _generate_poc_driver_from_patch_diff(
        cve_id: str, cve_info, llm_notes: dict, llm, step: Callable,
        repo_url: str = "") -> Tuple[str, str]:
    """Ultimo recurso, pedido explicitamente, cuando NINGUN PoC publico real es alcanzable
    por ningun canal conocido (NVD, adjunto de issue, blob enlazado en texto, repo generico de
    benchmark/tooling -- todos probados y agotados antes de llegar aqui): generar un driver
    C que intente disparar la CVE, pero NUNCA desde cero/sin fundamento -- siempre anclado al
    DIFF REAL del parche (`llm_notes['patch_diff_analysis']['raw_diff_snippet']`, las lineas
    -/+ reales ya extraidas en la Etapa 4), nunca solo la descripcion en prosa de la CVE.

    Devuelve (driver_source, description) -- o ("", "") si no hay diff real del que partir
    (sin un diff real, ni siquiera se intenta: inventar un driver sin ANINGUNA base real
    seria exactamente el "harness C inventado por el LLM" que este mismo pipeline ya evito
    deliberadamente en todos los demas caminos).

    CRITICO, y la razon por la que esto es seguro pese a ser generado: el driver que esta
    funcion devuelve pasa por el MISMO _try_build_from_source_strategy que cualquier otro
    poc_cmd -- el control negativo obligatorio (el commit PARCHEADO, con el MISMO driver
    compilado, NO debe crashear) sigue aplicando exactamente igual. Un driver generado que
    "funciona por casualidad" (p.ej. crashea por un bug DISTINTO, no relacionado con esta CVE)
    fallaria el control negativo tan pronto como el commit parcheado tambien crasheara con el
    mismo input -- degradando honestamente a 'no confirmado', nunca a un falso positivo. La
    unica diferencia real frente a un PoC real descargado es la PROVENIENCIA: se marca
    explicitamente en result.evidence['poc_provenance']='generated_by_engine' para que el
    informe final SIEMPRE distinga un PoC real de uno generado, nunca los mezcle como si
    fueran la misma clase de evidencia."""
    _pd = llm_notes.get("patch_diff_analysis") or {}
    _raw_diff = (_pd.get("raw_diff_snippet") or "").strip()
    if not _raw_diff or len(_raw_diff) < 30:
        step("  generacion desde el diff: sin un diff real del parche del que partir -- "
            "no se intenta (nunca se inventa un driver sin ninguna base real)")
        return "", ""
    # Ataca la causa raiz de la alucinacion de nombres de funcion (hasta ahora solo
    # DETECTADA despues de generar, en `_driver_calls_undefined_library_symbol`) dandole al
    # LLM una lista de nombres REALES extraidos de las cabeceras publicas del propio repo --
    # elegir entre nombres conocidos de antemano es mucho mas fiable para un modelo local
    # pequeno que inventar el nombre correcto desde cero a partir solo del diff.
    _real_api_names = _real_public_api_candidates(repo_url)
    _api_hint = (
        f"\n\nKnown REAL public function names from this library's own header files "
        f"(call ONE of these, or a name you are certain is real from the diff's own "
        f"context -- never invent a name not in this list without being certain): "
        f"{', '.join(_real_api_names)}" if _real_api_names else "")
    try:
        from ..llm.base import Message
        resp = llm.chat([Message("system",
            "You are given the REAL diff of the exact commit that fixes a security "
            "vulnerability (the lines below, prefixed with '-' for code that was REMOVED "
            "because it was vulnerable, and '+' for the new, fixed code that replaces it). "
            "No public exploit/PoC exists for this CVE through any known channel -- write a "
            "minimal, STANDALONE C driver program that exercises the EXACT code path the "
            "removed lines show, in a way that would trigger a crash (segfault/abort/ASan "
            "error) on the OLD, vulnerable code but NOT on the fixed code -- base this "
            "strictly on what the diff itself shows is missing (a bounds check, a null "
            "check, a size validation, etc.), never on generic guessing about the CVE class. "
            "The driver MUST call the library's own REAL public entry point (#include its "
            "real header, link its real library, call the actual function a normal caller "
            "of this library would use to open/parse a file or buffer of this format -- "
            "e.g. a 'read_file'/'decode'/'parse' style function, NEVER the internal static "
            "function the diff itself patches, which is usually not even exported) and let "
            "that real call reach the vulnerable code path naturally through the library's "
            "own normal control flow. Do NOT redefine, reimplement, or 'simulate' the "
            "library's own internal types, structs, or functions with fake/local versions "
            "that only pretend to behave the same way -- if you cannot determine the real "
            "public entry point and the real types/headers from the diff's file/function "
            "context, reply with the single word NONE instead of guessing or faking one. "
            "Success must come ONLY from a real crash/ASan error triggered by that real "
            "call; never print an invented 'vulnerability triggered'-style message based on "
            "your own made-up logic. Prefer a SELF-CONTAINED driver that constructs the "
            "malicious input entirely in C (a hardcoded byte array, a crafted struct, a "
            "malicious size/length value passed to the real API) and needs no separate "
            "input file -- only read a file from argv[1] if the vulnerability genuinely "
            "requires parsing a specific on-disk file format that would be impractical to "
            "embed inline, and even then pass that file to the library's own real "
            "file-reading entry point, never parse it yourself. "
            "Reply with ONLY the complete C source code, no explanation, no markdown fence."),
            Message("user", f"CVE: {cve_id}\n{str(cve_info)[:800]}\n\n"
                   f"--- REAL PATCH DIFF (added/removed lines) ---\n{_raw_diff[:3000]}\n"
                   f"--- END DIFF ---{_api_hint}")],
            # Bug real, confirmado en vivo (CVE-2026-15520, GNU LibreDWG): esta llamada se
            # quedaba colgada varios minutos, consumiendo el wall-clock cap entero sin
            # producir nada util -- el mismo problema ya documentado y arreglado para la
            # llamada de inferencia de paquete (ver el comentario cerca de esa llamada): sin
            # 'max_tokens', un modelo local pequeno que se atasca divagando/repitiendo nunca
            # para por su cuenta.
            json_mode=False, max_tokens=1800)
        _src = (resp or "").strip()
        if _src.upper() == "NONE" or _src.upper().startswith("NONE"):
            step("  el motor no pudo determinar la API publica real de la biblioteca desde "
                "el diff -- se niega a generar un driver simulado/inventado")
            return "", ""
        # Mismo bug real ya arreglado para poc_cmd (CVE-2026-15520/2026-50811): el modelo a
        # veces envuelve la respuesta en un fence de markdown pese a la instruccion explicita.
        _fence_m = re.match(r'^```[a-zA-Z]*\s*\n(.*?)(?:\n```)?\s*$', _src, re.DOTALL)
        if _fence_m:
            _src = _fence_m.group(1).strip()
        # Variante real distinta del mismo problema, confirmada en vivo (CVE-2026-15520):
        # SIN fence de apertura, el LLM a veces anade de todos modos un '```' SUELTO (sin
        # pareja) al final del codigo, seguido de un parrafo de explicacion en prosa -- pese
        # a la instruccion explicita de responder "ONLY the complete C source code, no
        # explanation". El regex de arriba (que exige un fence de APERTURA balanceado) nunca
        # detecta esto. Ninguna linea de C real consiste SOLO en tres backticks -- si
        # aparece una, todo lo que venga despues (el propio '```' y la prosa que lo sigue)
        # se descarta, quedandose solo con el codigo real que precede.
        _stray_fence_m = re.search(r'\n```\s*$|\n```\s*\n', _src)
        if _stray_fence_m:
            _src = _src[:_stray_fence_m.start()].strip()
        if len(_src) < 50 or "#include" not in _src:
            step("  el driver generado por el LLM no parece C valido -- descartado")
            return "", ""
        # Confirmado en vivo (CVE-2026-15520, GNU LibreDWG): pese a la instruccion explicita,
        # el LLM genero un driver que REDEFINE sus propias structs/funciones locales
        # ('struct Bit_Chain {...}' dentro de la funcion, una funcion local llamada igual que
        # la real de la libreria) y nunca llama a la API real en absoluto -- solo imprime un
        # mensaje de "vulnerabilidad disparada" basado en su propia logica inventada, sin
        # tocar el codigo real de la biblioteca ni una vez. Esto NUNCA produciria un falso
        # positivo (el control negativo fallaria igual en ambos commits, ya que ninguno
        # ejecuta codigo real de la libreria) -- pero tampoco podria ENCONTRAR nunca un bug
        # real. Rechazo mecanico, basado en las mismas palabras que el propio LLM usa cuando
        # hace esto (sus propios comentarios lo admiten: "Simulated"/"simulate"), mas fiable
        # que confiar solo en la instruccion del prompt.
        if re.search(r'\b(?:simulat\w*|mock\w*|fake\w*|pretend\w*)\b', _src, re.IGNORECASE):
            step("  el driver generado parece una SIMULACION (logica inventada que nunca "
                "llama a la API real de la biblioteca) en vez de un driver real -- "
                "descartado")
            return "", ""
        _bad_symbol, _bad_reason = _driver_calls_undefined_library_symbol(_src, repo_url)
        if _bad_symbol:
            step(f"  el driver generado llama a '{_bad_symbol}' ({_bad_reason}) -- "
                f"nunca se podria enlazar un driver externo contra ella, descartado antes "
                f"de gastar un build real en ello")
            return "", ""
        step(f"  driver generado por el motor, anclado al diff REAL del parche de {cve_id} "
            f"(ningun PoC publico alcanzable por ningun canal -- sigue exigiendose el "
            f"control negativo real antes de marcar verificado)")
        return _src, f"generado por el motor a partir del diff real del parche de {cve_id}"
    except Exception as _e_gen:
        step(f"  no se pudo generar un driver desde el diff del parche: {_e_gen}")
        return "", ""


def _auto_binary_stage(cve_id: str, cve_info, llm_notes: dict,
                        result: "ChainResult", step: Callable, llm=None) -> str:
    """Auto-investigate a binary CVE when no --binary path was provided.

    Uses binaryverify.verify_binary_crash_via_dockerfile to build a Docker
    image with the vulnerable package version and run the LLM-generated PoC
    inside it. Covers OS packages (sudo, curl, openssl, glibc, bash, etc.)
    that can be installed via apt/apk at a specific version.

    Returns a markdown report section.
    """
    _banner(step, f"[5/8] BINARY AUTO-LAB — {cve_id}")
    parts: List[str] = []

    if not llm:
        step("  sin LLM: no se puede generar Dockerfile de lab automático")
        result.add_step("binary_auto_lab", "skip", "no LLM")
        return ""

    pkg_name = (llm_notes.get("package_name") or llm_notes.get("component") or
                llm_notes.get("affected_component") or "")
    pkg_version = (llm_notes.get("vulnerable_version") or
                   llm_notes.get("affected_version") or "")

    # Leer el PoC publico real ANTES de pedirle nada al LLM -- mismo principio que ya usa el
    # motor web (_extract_hints_from_real_poc: "el autor del PoC ya resolvio como explotarla de
    # verdad, asi que pesa mas que una hipotesis generada solo desde el resumen de la CVE"),
    # pero esta ruta binaria nunca lo aplicaba: pedia poc_cmd/setup_cmds al LLM a partir de
    # str(cve_info)[:2000] (solo la descripcion de la NVD) sin mirar si ya existia un exploit
    # publico real con el comando/payload exacto. Confirmado en vivo (CVE-2018-20346, SQLite
    # 'Magellan'): el motor WEB si encontro y leyo un PoC real para esta misma CVE un paso antes
    # (log: "el exploit publico existe: descargando y leyendo el PoC real"), pero esa lectura se
    # tiraba -- la rama binaria generaba su propio 'sqlite3 -init poc.sql :memory:' sin ningun
    # 'poc.sql' real, porque nunca vio el contenido SQL real del exploit que el PoC publico ya
    # traia. Pedir a un modelo local de 7B que INVENTE SQL tecnicamente correcto para un bug de
    # integer overflow en FTS3 desde una frase de la NVD es pedirle mucho mas de lo que un
    # modelo asi puede dar de forma fiable -- transcribir/adaptar el PoC REAL es la via realista.
    _real_poc_text = ""
    _real_poc_binary_name = ""
    _real_poc_binary_bytes = b""
    _real_poc_binary_path = ""
    _real_driver_bytes = b""
    _real_driver_path = ""
    if getattr(cve_info, "has_public_exploit", False) and getattr(cve_info, "exploit_refs", None):
        step("  exploit publico existe: descargando y leyendo el PoC real para el lab de "
             "binario (antes de pedir poc_cmd/setup_cmds al LLM)...")
        try:
            from .cve_agent import fetch_public_poc_source
            _real_poc_text = fetch_public_poc_source(cve_info.exploit_refs, on_step=step) or ""
        except Exception as _e_poc:
            step(f"  no se pudo leer el PoC publico: {_e_poc}")
        # Bug real encontrado en vivo (CVE-2026-9501/9502 LibreDWG, CVE-2026-84383 libheif):
        # fetch_public_poc_source de arriba SOLO lee ficheros de _POC_TEXT_EXT (.py/.sh/.md/...)
        # -- un .dwg/.heic/.png real manipulado (el payload que de verdad dispara el crash en
        # CUALQUIER CVE de parser de formato/memoria) es invisible para esa funcion por completo,
        # asi que el LLM de abajo nunca ve el payload real y tiene que inventarlo desde cero
        # dentro de un heredoc de texto -- algo que no puede hacer de forma fiable para bytes
        # binarios arbitrarios (la causa raiz real del falso positivo de CVE-2022-37434/zlib,
        # aplicada aqui a una clase de CVE distinta: no "harness C inventado", sino "payload de
        # fichero inventado"). fetch_public_poc_binary_files SI trae esos bytes crudos, sin pasar
        # por ninguna decodificacion de texto que los corrompa.
        try:
            from .cve_agent import fetch_public_poc_binary_files
            _bin_files = fetch_public_poc_binary_files(cve_info.exploit_refs, on_step=step)
            if _bin_files:
                _real_poc_binary_name, _real_poc_binary_bytes = _bin_files[0]
                _ext = os.path.splitext(_real_poc_binary_name)[1] or ".bin"
                _real_poc_binary_path = f"/tmp/poc{_ext}"
                step(f"  payload binario real encontrado ({_real_poc_binary_name}, "
                     f"{len(_real_poc_binary_bytes)} bytes) -- se inyectara tal cual en "
                     f"{_real_poc_binary_path} dentro del contenedor, sin pedirle al LLM que "
                     f"reconstruya su contenido")
        except Exception as _e_bin:
            step(f"  no se pudo buscar PoC binario real: {_e_bin}")

        # Confirmado en vivo (CVE-2025-14957, WebAssembly Binaryen): fetch_public_poc_binary_
        # files de arriba solo mira las URLs de 'exploit_refs' (adjuntos listados como
        # referencia NVD) -- nunca el TEXTO del propio cuerpo de la issue, que aqui enlazaba
        # el payload real desde un repo de scratch distinto ('Download Link: [repro](...)').
        # Sin esto, poc_cmd='./wasm-opt repro -o /dev/null' (correctamente derivado del texto
        # real) siempre fallaba con "Fatal: Failed opening 'repro'" -- el comando era
        # correcto, el fichero que referenciaba simplemente nunca se escribia en ningun sitio.
        if not _real_poc_binary_bytes and _real_poc_text:
            try:
                _blob = _fetch_poc_blob_link_from_text(_real_poc_text)
                if _blob:
                    _real_poc_binary_name, _real_poc_binary_bytes = _blob
                    _real_poc_binary_path = f"/tmp/{_real_poc_binary_name}"
                    step(f"  payload real encontrado via enlace en el cuerpo de la issue "
                        f"({_real_poc_binary_name}, {len(_real_poc_binary_bytes)} bytes) -- "
                        f"se inyectara tal cual en {_real_poc_binary_path}")
            except Exception as _e_blob:
                step(f"  no se pudo descargar el PoC enlazado en el texto: {_e_blob}")

    # Ultimo recurso cuando NADA de lo anterior encontro un PoC real -- incluso cuando NVD no
    # marca esta CVE como "has_public_exploit" en absoluto (confirmado en vivo, CVE-2026-23865:
    # NVD nunca enlaza ningun PoC para esta CVE, asi que el bloque de arriba ni se intentaba).
    # El commit del parche SI suele existir (lo resuelve _find_patch_urls/_repo_and_patch_
    # commit_from_patch_urls, el mismo par que usa _try_build_from_source_strategy mas abajo) y
    # su propio mensaje a veces cierra una issue con un PoC real adjunto que NVD nunca
    # referencia -- ver fetch_poc_members_via_issue_attachment para la cadena completa.
    #
    # 'not _real_poc_text' por si solo no basta (CVE-2024-56827, OpenJPEG): fetch_public_poc_
    # source ya devuelve SIEMPRE "algo" no vacio como ultimo recurso (ver su propio arreglo de
    # weak/strong), aunque sea boilerplate generico de un repo de tooling sin relacion real
    # con la CVE -- sin este chequeo, ESTE fallback (que SI podria encontrar un PoC real
    # adjunto a una issue) nunca se intentaba. Se reutiliza la misma señal de relevancia de
    # nombre de fichero contra las cabeceras '# <ruta>' que fetch_public_poc_source antepone.
    from .cve_agent import _POC_RELEVANCE_RE as _poc_rel_re
    _poc_text_is_weak = bool(_real_poc_text) and not bool(_poc_rel_re.search(_real_poc_text))
    if not _real_poc_binary_bytes and (not _real_poc_text or _poc_text_is_weak):
        try:
            _repo_url_fb, _patch_commit_fb = _repo_and_patch_commit_from_patch_urls(
                _find_patch_urls(cve_info))
            if _repo_url_fb and _patch_commit_fb:
                _issue_members = fetch_poc_members_via_issue_attachment(
                    _repo_url_fb, _patch_commit_fb)
                if _issue_members:
                    # El PRIMER miembro no es necesariamente el payload (puede ser el driver
                    # .c/.py, ver _POC_ARCHIVE_MEMBER_EXT -- confirmado a mano, CVE-2026-50811:
                    # el orden real trae el driver .c antes que la fuente .font). Prioriza un
                    # miembro de formato de PAYLOAD real (imagen/fuente/documento/etc., nunca
                    # .c/.cc/.cpp/.h/.hpp/.py) como el fichero a inyectar; los .c/.py restantes
                    # son drivers/generadores -- se registran para el informe, no se inyectan
                    # (compilarlos ya lo intenta el LLM via setup_cmds mas abajo si hace falta).
                    _driver_ext = (".c", ".cc", ".cpp", ".h", ".hpp", ".py")
                    _payload_members = [(n, d) for n, d in _issue_members
                                        if not n.lower().endswith(_driver_ext)]
                    _primary = _payload_members[0] if _payload_members else _issue_members[0]
                    _real_poc_binary_name, _real_poc_binary_bytes = _primary
                    _ext = os.path.splitext(_real_poc_binary_name)[1] or ".bin"
                    _real_poc_binary_path = f"/tmp/poc{_ext}"
                    _others = [n for n, _d in _issue_members if n != _real_poc_binary_name]
                    step(f"  PoC real encontrado via adjunto de issue (NVD no lo enlazaba): "
                        f"{_real_poc_binary_name} ({len(_real_poc_binary_bytes)} bytes) en "
                        f"{_repo_url_fb} -- se inyectara tal cual en {_real_poc_binary_path}")
                    if _others:
                        step(f"  ficheros adicionales del mismo adjunto (posible driver/"
                            f"generador, no inyectados automaticamente): {', '.join(_others)}")
                    # Confirmado en vivo (CVE-2026-23865, FreeType, tras arreglar lo de arriba):
                    # inyectar SOLO el payload (poc.ttf) no basta -- sin ver el driver REAL
                    # (runner.c: abre el fichero, llama FT_Init_FreeType/FT_New_Face/
                    # FT_Set_Var_Design_Coordinates), el LLM inventa un poc_cmd generico sin
                    # sentido ('freetype-config --cflags | xargs gcc -o /tmp/poc /tmp/poc.c',
                    # un /tmp/poc.c que nunca se escribe en ningun sitio). Prioriza un .c/.cpp
                    # (el driver que de verdad llama a la API vulnerable) sobre un .py (que
                    # suele ser solo el GENERADOR del payload, no el disparador del crash) y
                    # se lo da al LLM como _real_poc_text -- el mismo mecanismo ya usado para
                    # un PoC de GitHub con codigo fuente real, para que adapte poc_cmd/
                    # setup_cmds a partir del driver real en vez de inventar uno desde cero.
                    if not _real_poc_text:
                        _driver_candidates = [(n, d) for n, d in _issue_members
                                              if n.lower().endswith((".c", ".cc", ".cpp"))]
                        if not _driver_candidates:
                            _driver_candidates = [(n, d) for n, d in _issue_members
                                                  if n.lower().endswith(".py")]
                        # Confirmado en vivo (CVE-2026-50811, FreeType): el mismo adjunto
                        # traia DOS .c -- 'ft_get_design_dump.c' (una utilidad de inspeccion
                        # generica, siempre sale limpio/exit=0, nunca dispara el bug real) y
                        # 'ft_info_leak_poc.c' (el disparador real de la CVE -- heap spray +
                        # FT_Get_Var_Design_Coordinates con num_coords fuera de rango ->
                        # fuga de un puntero de libc). Tomar simplemente el primero del orden
                        # de la lista eligio el utilitario por casualidad. Si hay varios
                        # candidatos, prioriza el que tenga 'poc'/'crash'/'exploit'/'trigger'/
                        # 'repro' en el nombre -- la misma señal de nombre de fichero que
                        # _is_poc_path ya usa para elegir el PAYLOAD, aplicada aqui al DRIVER.
                        if len(_driver_candidates) > 1:
                            def _driver_name_score(pair):
                                n = pair[0].lower()
                                return 0 if re.search(
                                    r'poc|crash|exploit|trigger|repro', n) else 1
                            _driver_candidates = sorted(_driver_candidates,
                                                        key=_driver_name_score)
                        if _driver_candidates:
                            _driver_name, _driver_bytes = _driver_candidates[0]
                            try:
                                _real_poc_text = _driver_bytes.decode("utf-8", errors="replace")
                                # Confirmado en vivo (CVE-2026-50811, FreeType, 10ma-11ma
                                # pasada): dar el driver como TEXTO DE CONTEXTO para que el
                                # LLM lo "reescriba" via heredoc en setup_cmds es poco fiable
                                # -- un modelo local de 7B no siempre transcribe 200+ lineas de
                                # C caracter a caracter sin error; confirmado a mano: el .c
                                # escrito dentro del contenedor tenia una cadena sin cerrar en
                                # una linea que el fichero real NUNCA tiene, un error de
                                # transcripcion del LLM, no del fichero original. Si el driver
                                # viene de un adjunto REAL (bytes exactos, no una descripcion),
                                # se escribe el mismo VERBATIM via el mecanismo ya usado para
                                # el payload binario (_chunked_base64_write_cmds, nunca
                                # corrompe nada porque nunca pasa por la generacion del LLM) --
                                # el LLM solo necesita generar el paso de COMPILAR ese fichero
                                # ya escrito, nunca reescribirlo.
                                _real_driver_bytes = _driver_bytes
                                _driver_ext2 = os.path.splitext(_driver_name)[1] or ".c"
                                _real_driver_path = f"/tmp/driver{_driver_ext2}"
                                step(f"  driver real del mismo adjunto ({_driver_name}) -- se "
                                    f"escribira VERBATIM en {_real_driver_path} (nunca via "
                                    f"heredoc generado por el LLM, para evitar errores de "
                                    f"transcripcion); dado tambien como contexto para que el "
                                    f"LLM genere el paso de compilacion y poc_cmd")
                            except Exception:
                                pass
        except Exception as _e_issue:
            step(f"  no se pudo buscar PoC via adjunto de issue: {_e_issue}")

    # Ultimo recurso de TODOS, pedido explicitamente: cuando NINGUN PoC publico real es
    # alcanzable por ningun canal de los de arriba (NVD, adjunto de issue, blob enlazado en
    # texto, repo generico de tooling/benchmark -- todos agotados), generar un driver C
    # anclado al diff REAL del parche en vez de dejar que el LLM derive poc_cmd solo de la
    # descripcion en prosa de la CVE (lo que ya hacia antes, de forma mucho menos fiable).
    # Nunca se marca verificado sin pasar por el MISMO control negativo obligatorio que
    # cualquier otro PoC -- ver _generate_poc_driver_from_patch_diff y _try_build_from_source_
    # strategy. La proveniencia se marca explicitamente para que el informe nunca confunda
    # esto con un PoC publico real.
    # Bug real, confirmado en vivo (CVE-2024-56827, OpenJPEG): 'not _real_poc_text' por si
    # solo nunca basta como condicion -- fetch_public_poc_source ya devuelve SIEMPRE "algo"
    # no vacio como ultimo recurso (ver el arreglo de weak/strong de arriba, para esta misma
    # CVE), aunque sea boilerplate generico de un repo de tooling (requirements.txt,
    # README.md...) sin ninguna relacion real con la CVE -- asi que este fallback NUNCA se
    # alcanzaba, pese a que generar desde el diff real del parche es estrictamente mejor que
    # derivar poc_cmd de boilerplate irrelevante. Se reutiliza la MISMA señal de relevancia
    # de nombre de fichero (cve_agent._POC_RELEVANCE_RE) contra las cabeceras '# <ruta>' que
    # fetch_public_poc_source ya antepone a cada fragmento, para distinguir un texto
    # genuinamente relacionado con el PoC de puro boilerplate de repo.
    from .cve_agent import _POC_RELEVANCE_RE as _poc_rel_re
    _poc_text_is_weak = bool(_real_poc_text) and not bool(_poc_rel_re.search(_real_poc_text))
    if not _real_poc_binary_bytes and (not _real_poc_text or _poc_text_is_weak):
        _gen_repo_url, _ = _repo_and_patch_commit_from_patch_urls(_find_patch_urls(cve_info))
        _gen_src, _gen_desc = _generate_poc_driver_from_patch_diff(
            cve_id, cve_info, llm_notes, llm, step, repo_url=_gen_repo_url)
        if _gen_src:
            if _poc_text_is_weak:
                step("  el PoC publico leido no parecia relevante para esta CVE (solo "
                    "boilerplate generico) -- se prefiere el driver generado desde el diff "
                    "real del parche")
            _real_poc_text = _gen_src
            result.evidence["poc_provenance"] = "generated_by_engine"
            result.evidence["poc_provenance_detail"] = _gen_desc
            # Mismo mecanismo de inyeccion VERBATIM ya construido para un driver REAL
            # (_real_driver_path/_real_driver_bytes), aplicado aqui al driver GENERADO --
            # confirmado en vivo (CVE-2026-15520, GNU LibreDWG): dar el driver generado como
            # CONTEXTO para que la LLM lo "reescriba" via su propio heredoc en setup_cmds es
            # exactamente igual de poco fiable que para un driver real (ver el mismo
            # problema arreglado para CVE-2026-50811) -- en este caso concreto, la LLM ni
            # siquiera incluyo el heredoc en absoluto (solo el paso de compilacion,
            # referenciando un fichero que nunca se escribia en ningun sitio), un modelo
            # local pequeno no siempre encadena de forma fiable un plan de varios pasos.
            # Escribiendolo nosotros mismos, byte a byte, en una ruta FIJA conocida,
            # elimina esta clase ENTERA de fallos para el driver generado tambien.
            _real_driver_bytes = _gen_src.encode("utf-8", errors="replace")
            _real_driver_path = "/tmp/generated_driver.c"
        else:
            # Hueco real de transparencia encontrado verificando en vivo CVE-2024-56827
            # (OpenJPEG): cuando la generacion se intenta pero se niega o se rechaza (sin
            # diff real, 'NONE', salida no-C, simulacion, simbolo invalido -- cada uno de
            # ellos YA tiene su propio step() dentro de la funcion), este 'else' no logueaba
            # nada en absoluto y el flujo seguia en silencio con el texto debil anterior --
            # un intento de generacion rechazado quedaba indistinguible en el log de uno que
            # nunca se intento siquiera.
            step("  generacion desde el diff del parche intentada pero no produjo un driver "
                "usable (ver el motivo arriba) -- siguiendo con el PoC publico encontrado, "
                "aunque sea poco relevante")

    if not pkg_name:
        step("  sin nombre de paquete en llm_notes — infiriendo del CVE...")
        # Mismo mecanismo de grounding ya usado para nombres de funcion C
        # (_real_public_api_candidates): si hay un repo real conocido, le damos al LLM los
        # nombres REALES de binario CLI que ese repo declara en su propio build (Makefile.am/
        # CMakeLists.txt), para que poc_cmd invoque uno de ellos en vez de adivinar un nombre
        # plausible pero inventado -- ver _real_cli_tool_candidates para el bug real que
        # motivo esto (CVE-2023-4863, libwebp: 'webp-decode' inventado en vez del 'dwebp' real).
        _cli_repo_url, _ = _repo_and_patch_commit_from_patch_urls(_find_patch_urls(cve_info))
        _real_cli_names = _real_cli_tool_candidates(_cli_repo_url) if _cli_repo_url else []
        _cli_hint = ((" The REAL command-line tool names this project's own build declares "
                     "are: " + ", ".join(_real_cli_names) + " -- poc_cmd MUST invoke one of "
                     "these exact names, never a plausible-sounding invented one.")
                    if _real_cli_names else "")
        try:
            from ..llm.base import Message
            resp = llm.chat([Message("system",
                "Extract the vulnerable package name and version from this CVE. "
                "Reply JSON: {\"package\": \"<apt/apk name>\", \"version\": \"<version>\", "
                "\"os\": \"ubuntu|debian|alpine|centos|generic\", "
                "\"docker_image\": \"<a REAL, publicly pullable Docker Hub or vendor-registry "
                "image:tag for this EXACT vulnerable version, ONLY if the package is "
                "proprietary/commercial software that is NOT installable via apt/apk (e.g. "
                "Oracle Database, a specific commercial appliance) -- otherwise null/omit. "
                "Example: 'gvenzl/oracle-free:23-slim' for Oracle Database Free 23. Must be a "
                "real image you know actually exists and is pullable, never invented.\", "
                "\"setup_cmds\": [\"<optional shell command(s) to run BEFORE poc_cmd, e.g. to "
                "start a background service>\"], "
                "\"poc_cmd\": \"<a REAL, directly runnable shell command that triggers the bug>\", "
                "\"crash_pattern\": \"<string in stderr/stdout that confirms the bug actually "
                "triggered>\"}. crash_pattern does NOT have to mean an OS-level crash (SIGSEGV/"
                "SIGABRT) -- for a bug class that doesn't crash by design (an info leak, an "
                "out-of-bounds READ that just prints wrong data, a logic/auth bypass), it is "
                "whatever distinctive string the vulnerable code path itself prints ONLY when "
                "successfully triggered. If a real driver's source is given below, look at its "
                "actual success-path print statements (e.g. a literal \"LEAK_SUCCESS\"/"
                "\"ASLR_BYPASS=CONFIRMED\"/similar marker the driver itself prints when it "
                "worked) and use ONE of those verbatim -- never leave crash_pattern empty just "
                "because the PoC's own process exits with code 0; a clean exit is completely "
                "normal for an info-leak PoC that never corrupts memory. "
                "poc_cmd (and each setup_cmds entry) runs via 'docker exec' INSIDE THE SAME "
                "container as the installed vulnerable package (not a separate client machine): "
                "if the PoC needs a network target, that target is always 127.0.0.1/localhost on "
                "whatever port the vulnerable service actually listens on -- write that literal "
                "host and the real port number directly in poc_cmd. Confirmed live (CVE-2014-"
                "0160, Heartbleed): an earlier version of this prompt let the model write angle-"
                "bracket placeholders like '<target_host>:<target_port>' into poc_cmd itself, "
                "which the shell then tried to parse as real syntax ('<target_host>' as input "
                "redirection) instead of a real address -- always emit concrete, directly-"
                "executable values, never placeholder/template notation of any kind in poc_cmd. "
                "If the vulnerability is in a NETWORK SERVICE/daemon (e.g. a TLS server, not a "
                "CLI parser/tool that crashes on a local input file), setup_cmds MUST start that "
                "service listening in the background before poc_cmd connects to it -- each "
                "setup_cmds entry that backgrounds a process should end with '& sleep 1' (the "
                "'&' detaches it inside that single docker exec, the sleep gives the port time "
                "to come up before the next command runs); leave setup_cmds empty ([]) for CVEs "
                "that don't need a running service. "
                "If the vulnerable code is an internal LIBRARY FUNCTION with no end-user CLI "
                "exposing it directly (e.g. a specific C API like inflateGetHeader() that no "
                "installed binary calls) -- confirmed live, CVE-2022-37434 (zlib): the package "
                "install alone is NOT enough, poc_cmd needs a small COMPILED test harness that "
                "calls that exact API -- setup_cmds MUST then (1) install a build toolchain "
                "('apt-get install -y build-essential' or 'apk add build-base', NOT assumed "
                "present), (2) write the harness source via a heredoc exactly like an input "
                "file above (reuse the real PoC's actual C/C++ source if given below, never "
                "invent the vulnerable call sequence from scratch), and (3) compile it ('gcc "
                "-o /tmp/poc /tmp/poc.c -lz' or similar, linking whatever library this CVE is "
                "in); poc_cmd is then simply running that compiled binary ('/tmp/poc'). Do NOT "
                "emit a bare poc_cmd like 'make test' or 'make check' unless a real Makefile "
                "for that exact target is ALSO written by setup_cmds -- running a build tool "
                "with no source tree and no toolchain installed always fails with a generic "
                "'command not found', proving nothing either way. "
                + (f"The REAL driver/harness source given below has ALREADY been written "
                   f"VERBATIM, byte-for-byte, at '{_real_driver_path}' -- do NOT write a "
                   f"heredoc for it yourself (retyping 100+ lines of real C from memory risks "
                   f"introducing a transcription error, like a broken string literal, that "
                   f"breaks compilation of an otherwise-correct file). setup_cmds only needs "
                   f"the compile step for that exact path (e.g. 'gcc -O0 -g {_real_driver_path} "
                   f"-o /tmp/driver $(pkg-config --cflags --libs <pkg> 2>/dev/null)'), and "
                   f"poc_cmd runs the resulting compiled binary. "
                   if _real_driver_path else "")
                + ("If a REAL PUBLIC PoC's source is included below (between ---POC--- markers), "
                   "it already contains the exact working command/payload -- DERIVE poc_cmd/"
                   "setup_cmds/crash_pattern from its ACTUAL content (reuse its real file "
                   "contents, SQL, shell commands, or expected error text verbatim/adapted), "
                   "don't invent a generic one from scratch when the real one is right there. "
                   "If poc_cmd needs an input FILE (not just a shell one-liner), add a "
                   "setup_cmds entry that writes that file's REAL content via a heredoc "
                   "('cat > name <<'EOF'\\n<real content from the PoC>\\nEOF'), then poc_cmd "
                   "reads it."
                   if _real_poc_text else
                   "No real public PoC source was found for this CVE -- derive poc_cmd/"
                   "setup_cmds from the CVE description as a best-effort fallback.")
                + (f" A REAL crafted input file for this exact PoC was already found and will "
                   f"be written automatically (with its real, unmodified bytes) at "
                   f"'{_real_poc_binary_path}' BEFORE poc_cmd runs -- do NOT add any setup_cmds "
                   f"entry to create, write, or heredoc that file yourself (you cannot "
                   f"reconstruct real binary bytes in a text heredoc anyway), just write poc_cmd "
                   f"to invoke the vulnerable tool/binary with '{_real_poc_binary_path}' as its "
                   f"input argument."
                   if _real_poc_binary_path else "")
                + _cli_hint),
                Message("user", str(cve_info)[:2000] +
                       (f"\n\n---POC---\n{_real_poc_text[:4000]}\n---END POC---"
                        if _real_poc_text else ""))],
                json_mode=True, max_tokens=1200)
            # Confirmado en vivo investigando CVE-2026-15520 (LibreDWG, heap-based buffer
            # overflow): esta llamada NO tenia max_tokens (a diferencia de otras extracciones
            # JSON equivalentes de cve_agent.py, que SI lo acotan entre 800 y 1800) -- sin
            # tope, un modelo local pequeno que se atasca repitiendo/divagando antes de emitir
            # el JSON esperado consume el wall-clock cap ENTERO (600s por defecto,
            # config.request_timeout) sin producir nada util, y la unica senal que llega de
            # vuelta es "probably stuck in a reasoning loop" -- indistinguible de un problema
            # de prompt real. Acotar la generacion no evita que un modelo lento necesite mas
            # tiempo (esto no sustituye reducir la complejidad del prompt si hiciera falta),
            # pero SI evita que una respuesta que ya diverjio seguir generando basura durante
            # minutos -- la misma logica que ya usan las llamadas JSON de cve_agent.py.
            import json as _j
            from ._llm_json import strip_json_fences as _strip_json_fences
            data = _j.loads(_strip_json_fences(resp))
            pkg_name = data.get("package") or ""
            # Guardarraíl MECANICO de grounding (ver _value_grounded_in_text,
            # binoracle/workflows/cve_agent.py), auditoria 2026-12-11 (ver
            # CAMPAIGN_2026-12-05.md): de los 5 campos que esta llamada pide, "package" es el
            # UNICO que es extraccion real desde el texto del CVE dado (str(cve_info)[:2000],
            # el mismo texto que se le paso al LLM) -- "version"/"os" suelen venir acompañando
            # al nombre del paquete en el mismo texto pero son mas dificiles de acotar
            # mecanicamente (formatos de rango de version muy variados), y "poc_cmd"/
            # "crash_pattern" son GENERATIVOS por naturaleza (un comando de shell y un string
            # de crash esperado que casi nunca aparecen literalmente en una descripcion de
            # CVE -- no hay "verdad de terreno" contra la que comprobarlos, se quedan
            # deliberadamente sin chequear, igual que el resto del motor trata campos
            # genuinamente generativos en vez de forzar un guardarraíl que no aplica). Si el
            # LLM inventa un nombre de paquete que no aparece en absoluto en el texto que se
            # le dio, todo el lab Docker que sigue (Dockerfile apt/apk + PoC) se construye
            # para instalar un paquete sin relacion real con este CVE -- mismo root cause de
            # alucinacion ya confirmado en vivo para _extract_payload_value_from_prose/
            # _hueco_code_analysis, aplicado aqui a una CUARTA superficie de extraccion
            # (texto de CVE -> nombre de paquete apt/apk). Degradacion honesta: se descarta
            # SOLO "package" (cae en la rama "sin paquete determinado" de mas abajo), nunca
            # se inventa ni se bloquea poc_cmd/crash_pattern por esto.
            if pkg_name:
                if _pkg_name_looks_like_a_file_path(pkg_name):
                    step(f"  paquete '{pkg_name}' propuesto por el LLM parece una ruta de "
                         f"fichero de codigo fuente, no un nombre de paquete real -- "
                         f"descartado")
                    pkg_name = ""
                elif not _pkg_name_grounded_in_text(pkg_name, str(cve_info)[:2000]):
                    step(f"  paquete '{pkg_name}' propuesto por el LLM NO aparece en el texto "
                         f"del CVE dado -- descartado (posible alucinacion)")
                    pkg_name = ""
            pkg_version = data.get("version") or pkg_version
            if pkg_version and _pkg_version_looks_like_a_version_range(pkg_version):
                step(f"  version '{pkg_version[:60]}' propuesta por el LLM es un rango "
                     f"completo copiado de la CVE, no una version apt/apk instalable -- "
                     f"descartada (se instalara el paquete sin version fijada)")
                pkg_version = ""
            poc_cmd = data.get("poc_cmd") or ""
            crash_pattern = data.get("crash_pattern") or ""
            os_hint = data.get("os") or "ubuntu"
            # Tercera estrategia de lab (ver docstring de _auto_binary_stage): software
            # propietario (Oracle Database, etc.) nunca es un paquete apt/apk -- si el LLM dio
            # una imagen Docker real conocida, se usa DIRECTAMENTE (verify_binary_crash_in_
            # docker) en vez de intentar generar un Dockerfile con apt-get install, que para
            # este tipo de software no tiene ningun paquete que instalar.
            known_docker_image = (data.get("docker_image") or "").strip()
            _setup_cmds_raw = data.get("setup_cmds")
            setup_cmds = ([str(c) for c in _setup_cmds_raw if str(c).strip()]
                          if isinstance(_setup_cmds_raw, list) else [])
        except Exception as e:
            # Recuperacion de ultimo recurso: confirmado en vivo corriendo el pipeline 100%
            # autonomo end-to-end (CVE-2026-23865) con `json_mode=True` -- el backend Ollama
            # no SIEMPRE devuelve JSON valido pese al flag (un modelo local pequeno puede
            # cortarse a mitad de un string si la respuesta se acerca a max_tokens=1200, dando
            # exactamente "Unterminated string..."), y antes de este fix CUALQUIER fallo de
            # json.loads() tiraba TODA la etapa binary_auto_lab entera (return "" aqui, fuera
            # todo "package"/"poc_cmd"/"crash_pattern"/etc. ya extraidos con exito), aunque el
            # texto crudo SI contuviera el campo "package" de forma literal y recuperable con
            # una regex simple -- la cadena entera entonces degrada a un fallback de
            # investigacion WEB que no tiene sentido para una CVE de libreria C nativa.
            # Intenta recuperar SOLO "package" del texto crudo (el unico campo con guardarraíl
            # de grounding real, ver el comentario de arriba) antes de rendirse; "poc_cmd"/
            # "crash_pattern"/etc. NO se intentan recuperar asi -- son generativos, y una regex
            # sobre JSON truncado para esos campos arriesgaria cortar un valor a mitad de
            # cadena sin que nada lo detecte, peor que no tener nada.
            _m_pkg = re.search(r'"package"\s*:\s*"([^"]*)"', locals().get("resp", "") or "")
            pkg_name = _m_pkg.group(1).strip() if _m_pkg else ""
            if pkg_name and _pkg_name_looks_like_a_file_path(pkg_name):
                pkg_name = ""
            elif pkg_name and not _pkg_name_grounded_in_text(pkg_name, str(cve_info)[:2000]):
                pkg_name = ""
            if pkg_name:
                # El resto de campos que normalmente vendrian del mismo JSON (poc_cmd,
                # crash_pattern, os_hint, known_docker_image, setup_cmds, pkg_version) se
                # quedan en su valor por defecto/vacio -- generativos, nunca se recuperan por
                # regex (ver comentario de arriba). El codigo de mas abajo ya maneja poc_cmd
                # vacio generandolo via una segunda llamada LLM mas simple.
                poc_cmd, crash_pattern, known_docker_image = "", "", ""
                os_hint, setup_cmds = "ubuntu", []
                step(f"  LLM error extrayendo paquete ({e}) -- recuperado 'package'={pkg_name!r} "
                     f"con regex de respaldo sobre el JSON crudo")
            else:
                step(f"  LLM error extrayendo paquete: {e}")
                result.add_step("binary_auto_lab", "error", str(e)[:100])
                return ""
    else:
        poc_cmd = llm_notes.get("poc_cmd") or llm_notes.get("command") or ""
        crash_pattern = llm_notes.get("crash_pattern") or llm_notes.get("confirm_string") or ""
        os_hint = llm_notes.get("os") or "ubuntu"
        known_docker_image = (llm_notes.get("docker_image") or "").strip()
        _setup_cmds_raw = llm_notes.get("setup_cmds")
        setup_cmds = ([str(c) for c in _setup_cmds_raw if str(c).strip()]
                      if isinstance(_setup_cmds_raw, list) else [])

    if not pkg_name:
        step("  no se pudo determinar el paquete — saltando lab de binario")
        result.add_step("binary_auto_lab", "skip", "unknown package")
        return ""

    # Bug real confirmado en vivo investigando CVE-2022-0847 (Dirty Pipe): la extraccion LLM
    # de "paquete vulnerable" trataba la VERSION DEL KERNEL LINUX ("linux==4.20") como si fuera
    # un paquete apt/apk instalable, intentaba construir un Dockerfile para ella, y fallaba de
    # forma predecible (un kernel no se "instala" dentro de un contenedor que comparte el kernel
    # del host -- apt tiene paquetes 'linux-image-*' que son metadatos, no el kernel en si).
    # Esta funcion (ver su propio docstring) siempre se penso para paquetes de USUARIO
    # (sudo/curl/openssl/glibc/bash...), nunca para el propio kernel -- verificar una CVE de
    # kernel de verdad requiere arrancar una VM con ese kernel (QEMU), algo que binoracle no
    # automatiza hoy. Detectarlo aqui y decirlo con claridad es mas honesto que dejar que el
    # build de Docker falle con un error generico de "paquete no disponible".
    _kernel_pkg_names = {"linux", "linux-kernel", "linux-image", "kernel", "linux-generic"}
    if pkg_name.lower().strip() in _kernel_pkg_names:
        step(f"  '{pkg_name}' es la version del kernel Linux, no un paquete de usuario -- "
             f"verificar esto requiere arrancar una VM con ese kernel (QEMU), que binoracle "
             f"no automatiza todavia. Saltando lab de binario (ver 'binoracle kernel-exploit' "
             f"para un esqueleto de exploit, sin verificacion real).")
        result.add_step("binary_auto_lab", "skip",
                        f"kernel version ('{pkg_name}'), not a user-space package -- "
                        f"needs a real VM/QEMU to verify, not supported yet")
        # Bug real confirmado en vivo investigando CVE-2024-1086 (Linux kernel nf_tables UAF):
        # el llamador (run_full_chain, Stage 5) caia a _run_web_stage() como fallback tras
        # este return -- pensado para CVEs "native" que SI tienen una superficie web real (p.ej.
        # un demonio en C expuesto por red), pero aqui no hay ninguna "web app" que probar: es
        # el propio kernel. El LLM del fallback genérico, sin nada real que verificar, se
        # inventaba un escenario de API REST (endpoints /api/admin/users, "bypass de
        # autorizacion") que no tiene relacion alguna con la vulnerabilidad real. Marcamos
        # esto en llm_notes para que el llamador se salte ese fallback sin sentido en vez de
        # dejar que fabrique un hallazgo falso.
        llm_notes["_kernel_only_no_web_surface"] = True
        return ""

    step(f"  paquete: {pkg_name}=={pkg_version or '?'}, OS: {os_hint}")
    step(f"  PoC cmd: {poc_cmd[:80] if poc_cmd else '(LLM generará)'}")

    # Build Dockerfile content
    base_map = {"ubuntu": "ubuntu:22.04", "debian": "debian:bullseye",
                "alpine": "alpine:3.19", "centos": "centos:7", "generic": "ubuntu:22.04"}
    base_img = base_map.get(os_hint, "ubuntu:22.04")
    pkg_spec = f"{pkg_name}={pkg_version}" if pkg_version else pkg_name

    if "alpine" in base_img:
        # apk version format: pkg=version or pkg=version-r0
        pkg_prefix = f"{pkg_spec}*" if pkg_version else pkg_name
        install_cmd = (f"RUN apk add --no-cache {pkg_spec} 2>/dev/null || "
                       f"apk add --no-cache '{pkg_prefix}' 2>/dev/null || "
                       f"apk add --no-cache {pkg_name}")
    else:
        # apt version format: pkg=version or pkg=version-1ubuntu1*
        # Try exact, then prefix wildcard (handles epoch/revision suffixes), then unversioned
        pkg_prefix = f"{pkg_name}={pkg_version}*" if pkg_version else pkg_name
        install_cmd = (
            f"RUN apt-get update -qq && apt-get install -y --no-install-recommends "
            f"{pkg_spec} 2>/dev/null || "
            f"apt-get install -y --no-install-recommends '{pkg_prefix}' 2>/dev/null || "
            f"apt-get install -y --no-install-recommends {pkg_name} 2>/dev/null || "
            # Confirmado en vivo investigando CVE-2022-37434 (zlib): los tres intentos de
            # arriba fallan SIEMPRE para una libreria C cuyo nombre de producto en la NVD no
            # coincide literalmente con el nombre real del paquete Debian/Ubuntu -- "zlib" (el
            # nombre que el LLM da, correcto y grounded en el texto del CVE) nunca es un
            # paquete instalable; el real es "zlib1g"/"zlib1g-dev". `docker build` real contra
            # ubuntu:22.04 confirma el fallo exacto ('E: Unable to locate package zlib') con
            # los tres intentos anteriores, y confirma que `apt-get install 'zlib*'` (glob,
            # que apt SI soporta de forma nativa) SI instala zlib1g/zlib1g-dev. Mismo patron ya
            # tolerado en el otro sentido por `_pkg_name_grounded_in_text` (sqlite->sqlite3,
            # xml2->libxml2) para VALIDAR un nombre propuesto por el LLM -- este es el
            # complementario necesario al CONSTRUIR el Dockerfile: un wildcard de prefijo SIN
            # version (a diferencia de pkg_prefix de arriba, que SI lleva version) para que
            # 'zlib' encuentre 'zlib1g'/'zlib1g-dev' sin que el `=version` exacto, que ningun
            # paquete de sufijo numerico real tendria de todas formas, bloquee el match.
            f"apt-get install -y --no-install-recommends '{pkg_name}*'"
        )

    # ENV DEBIAN_FRONTEND=noninteractive: bug real confirmado en vivo (CVE-2024-4577,
    # PHP-CGI RCE) con un 'docker build' real reproducido a mano: sin esto, cualquier
    # paquete apt que arrastre 'tzdata' como dependencia transitiva (php lo hace) deja a
    # dpkg lanzando el prompt interactivo de debconf para configurar la zona horaria
    # (tzdata.config), que se queda colgado para siempre sin una TTY a la que responder --
    # el build entero nunca falla con un error claro, simplemente cuelga hasta que el
    # caller lo mata por timeout (confirmado: el proceso real seguia vivo en
    # 'tzdata.config configure' pasados 7 minutos). Esto explica, con alta probabilidad,
    # los dos "docker build no pudo completarse (TimeoutExpired)" de esta CVE Y de
    # CVE-2019-11043 (tambien PHP) en esta misma sesion -- ninguno de los dos era
    # necesariamente un apt-get genuinamente lento.
    _frontend = "" if "alpine" in base_img else "ENV DEBIAN_FRONTEND=noninteractive\n"
    dockerfile_body = f"FROM {base_img}\n{_frontend}{install_cmd}\n"

    if not poc_cmd:
        step("  generando PoC shell con LLM...")
        try:
            from ..llm.base import Message
            resp2 = llm.chat([Message("system",
                "Write a minimal shell command to trigger this vulnerability in a Docker container. "
                "This command runs via 'docker exec' INSIDE THE SAME container as the installed "
                "vulnerable package: if it needs a network target, that is always 127.0.0.1/"
                "localhost on the real port the service listens on -- write concrete, directly-"
                "executable values (a literal host:port if needed), never angle-bracket "
                "placeholders like '<target_host>' (the shell would try to parse that as real "
                "syntax, not substitute it). "
                + ("A real public PoC's source is included below (between ---POC--- markers) -- "
                   "base this command on its actual working command/payload, don't invent a "
                   "generic one."
                   if _real_poc_text else "")
                + (f" A REAL crafted input file for this exact PoC will be written "
                   f"automatically at '{_real_poc_binary_path}' before this command runs -- "
                   f"just write a command that invokes the vulnerable tool/binary with "
                   f"'{_real_poc_binary_path}' as its input argument, don't try to create that "
                   f"file yourself."
                   if _real_poc_binary_path else "") +
                " Reply with ONLY the shell command, no explanation."),
                Message("user", f"CVE: {cve_id}\n{str(cve_info)[:1500]}" +
                       (f"\n\n---POC---\n{_real_poc_text[:4000]}\n---END POC---"
                        if _real_poc_text else ""))], json_mode=False)
            # Bug real (confirmado en vivo, CVE-2026-50811): pese a pedir explicitamente
            # "ONLY the shell command, no explanation", el modelo local a veces envuelve la
            # respuesta en un fence de markdown ('```sh\n<comando>\n```'). Tomar sin mas la
            # primera linea del texto crudo se quedaba literalmente con el fence de apertura
            # ('```sh'), nunca con el comando real -- poc_cmd pasaba a ser '```sh', un comando
            # inexistente que siempre falla con 'not found' (exit 127), un falso negativo de
            # formato, no una propiedad real de la CVE.
            _resp2 = resp2.strip()
            _fence_m = re.match(r'^```[a-zA-Z]*\s*\n(.*?)(?:\n```)?\s*$', _resp2, re.DOTALL)
            if _fence_m:
                _resp2 = _fence_m.group(1).strip()
            # Segundo bug real del mismo tipo (CVE-2026-15520, LibreDWG, sin PoC publico
            # alcanzable por ningun canal conocido): el modelo a veces envuelve el comando
            # entero en un unico par de backticks de "codigo inline" en vez de un fence de
            # bloque ('`./libredwg -d /path/to/vulnerable/file.dwg`', una sola linea, backtick
            # inicial y final, nunca un '```' de bloque) -- el fence de arriba no lo detecta
            # (exige triple backtick + salto de linea). Sin esto, poc_cmd se quedaba con el
            # backtick inicial pegado al nombre del binario ('`./libredwg'), rompiendo la
            # invocacion del shell igual que el bug del fence de bloque.
            _inline_m = re.match(r'^`([^`\n]+)`$', _resp2)
            if _inline_m:
                _resp2 = _inline_m.group(1).strip()
            poc_cmd = _resp2.split("\n")[0][:200]
        except Exception:
            poc_cmd = f"{pkg_name} --version"

    poc_cmd, _poc_cmd_blocked = _sanitize_poc_cmd_placeholders(poc_cmd, dockerfile_body)
    if _poc_cmd_blocked:
        # Bug real (confirmado en vivo, CVE-2026-127507): 'elapsed=t()' -- 't' NUNCA se define
        # dentro de esta funcion (es una variable local de OTRAS funciones de este fichero,
        # asignada via 't = _t()'), asi que esto lanzaba NameError en cuanto el sanitizador de
        # placeholders bloqueaba algo de verdad, tragado por el except generico de mas arriba
        # ("error inesperado: name 't' is not defined") -- el "decline honesto" nunca
        # completaba limpio. add_step() ya tiene elapsed=0.0 por defecto; no hace falta medir
        # tiempo aqui.
        step(f"  {_poc_cmd_blocked}")
        result.add_step("binary_auto_lab", "skip", _poc_cmd_blocked)
        return ""
    # setup_cmds corre por el mismo 'docker exec' que poc_cmd (ver verify_binary_crash_in_docker)
    # -- mismo riesgo de placeholder sin resolver (p.ej. 'openssl s_server -accept <port> &'),
    # misma red de seguridad.
    _clean_setup_cmds = []
    for _sc in setup_cmds:
        _sc_clean, _sc_blocked = _sanitize_poc_cmd_placeholders(_sc, dockerfile_body)
        if _sc_blocked:
            # Confirmado en vivo (CVE-2026-50811, FreeType, 9na pasada): el LLM copio
            # LITERALMENTE la notacion de placeholder del propio comentario de documentacion
            # del driver ("Build: gcc -O2 -o ft_leak_standalone ft_leak_standalone.c
            # -I<ft-include> -L<ft-lib> ...") como si fuera un comando de compilacion real --
            # esta red de seguridad lo detecto correctamente (bien: nunca se ejecuta a ciegas
            # con <ft-include> sin resolver), pero abortar la fase ENTERA tira tambien el
            # heredoc que SI escribio bien el .c, dejando que
            # _ensure_compile_step_for_written_c_source nunca llegue a aplicarse -- ese
            # guardarrail YA SABE compilar genericamente sin depender de este intento roto del
            # LLM. Si el comando bloqueado es especificamente una invocacion de compilador
            # (gcc/cc/clang/g++/c++), basta con DESCARTAR esa linea sola (nunca abortar la fase
            # entera por ella) y dejar que el guardarrail de compilacion, que corre mas abajo,
            # anada su propio intento en cascada en su lugar. Para cualquier otro tipo de
            # comando bloqueado (p.ej. un placeholder de host/puerto de red), el abort total
            # sigue siendo el comportamiento correcto -- no hay un guardarrail generico
            # equivalente para eso.
            if re.search(r'\b(?:gcc|cc|clang|g\+\+|c\+\+)\b', _sc):
                step(f"  descartando comando de compilacion con placeholder sin resolver "
                    f"(el guardarrail de compilacion generico anadira el suyo propio): "
                    f"{_sc_blocked} (setup_cmds: {_sc[:60]!r})")
                continue
            step(f"  {_sc_blocked} (setup_cmds: {_sc[:60]!r})")
            result.add_step("binary_auto_lab", "skip", _sc_blocked)
            return ""
        _clean_setup_cmds.append(_sc_clean)
    setup_cmds = _clean_setup_cmds

    # Bug real confirmado en vivo (CVE-2022-24834, Redis/Lua cjson heap overflow): poc_cmd ya
    # finalizado y saneado arriba era un PoC publico real en Python ('python exploit.py ...'),
    # pero dockerfile_body (construido mas arriba, antes de conocer poc_cmd) solo instala el
    # paquete vulnerable ('redis-server') -- nunca un interprete. Exit 127 'python: not
    # found', pese a que el paquete vulnerable y el PoC real se habian identificado
    # correctamente los dos. Ver _interpreter_apt_packages_for_poc_cmd -- misma clase de bug
    # que 'node: not found' en _build_from_source_dockerfile_node, pero en este otro camino
    # (apt-install del paquete vulnerable, nunca build-desde-fuente). Apk (alpine) usa los
    # mismos nombres de paquete para perl/ruby/php (php81 en alpine moderno, pero 'php' via
    # el repo community tambien resuelve en la mayoria de versiones) salvo python-is-python3,
    # que no existe en alpine -- se omite ahi, python3 a secas basta para 'python3 script.py'.
    _interp_pkgs = _interpreter_apt_packages_for_poc_cmd(poc_cmd)
    if _interp_pkgs:
        step(f"  '{poc_cmd[:40]}' necesita un interprete que el Dockerfile generico no "
            f"instalaba -- anadiendo {', '.join(_interp_pkgs)}")
        if "alpine" in base_img:
            _interp_pkgs = [p for p in _interp_pkgs if p != "python-is-python3"]
            dockerfile_body += f"RUN apk add --no-cache {' '.join(_interp_pkgs)} || true\n"
        else:
            dockerfile_body += (f"RUN apt-get update -qq && apt-get install -y "
                                f"--no-install-recommends {' '.join(_interp_pkgs)} || true\n")

    # Bug real confirmado en vivo (CVE-2024-32002, Git RCE via submodulos maliciosos): el LLM
    # referencio correctamente 'bash create_poc.sh' en poc_cmd -- create_poc.sh es el nombre
    # REAL del script en el repo de PoC (amalmurali47/git_rce) que _real_poc_text ya trae
    # completo, leido por fetch_public_poc_source -- pero ningun setup_cmds de los que genero
    # el mismo LLM escribia ese fichero en ningun sitio: exit=127 'No such file or directory'.
    # Mismo problema de fondo ya documentado y arreglado para el driver .c
    # (_real_driver_path/_bytes, mas abajo) y el payload binario (_real_poc_binary_path): un
    # modelo local de 7B no encadena de forma fiable un plan de "escribir fichero + luego
    # ejecutarlo" en varios pasos independientes.
    _missing_script = _missing_poc_script_from_real_text(poc_cmd, _real_poc_text, setup_cmds)
    if _missing_script:
        _script_basename, _script_content = _missing_script
        step(f"  '{_script_basename}' referenciado en poc_cmd pero ningun setup_cmds lo "
            f"escribia -- se escribira VERBATIM desde el PoC real leido (nunca via heredoc "
            f"del LLM)")
        setup_cmds = _chunked_base64_write_cmds(_script_basename, _script_content) + setup_cmds
        if _script_basename.endswith(".py"):
            _pip_pkgs = _python_pip_packages_for_script(
                _script_content.decode("utf-8", errors="replace"))
            if _pip_pkgs:
                step(f"  '{_script_basename}' importa {', '.join(_pip_pkgs)} (libreria de "
                    f"terceros, no de la libreria estandar) -- instalando con pip en el "
                    f"Dockerfile (setup_cmds corre con --network none)")
                # python3-pip explicito: python3 a secas (instalado por
                # _interpreter_apt_packages_for_poc_cmd) no trae pip -- sin esto 'pip3
                # install' fallaria con 'pip3: not found', el mismo tipo de bug de fondo
                # otra vez (un paso da por hecho que el anterior dejo algo que en realidad
                # no dejo).
                dockerfile_body += (
                    f"RUN apt-get update -qq && apt-get install -y --no-install-recommends "
                    f"python3-pip || true\n"
                    f"RUN (pip3 install --quiet {' '.join(_pip_pkgs)} || "
                    f"pip install --quiet {' '.join(_pip_pkgs)}) || true\n")

    # Inyecta el payload binario REAL (ver fetch_public_poc_binary_files mas arriba) tal cual,
    # en bytes, ANTES de cualquier otro setup_cmd -- generados con _chunked_base64_write_cmds
    # (ya usado y confirmado en vivo validando CVE-2026-9502/84383), no por el LLM, que nunca
    # podria reconstruir bytes binarios arbitrarios de forma fiable dentro de un heredoc de
    # texto. Se antepone (no se deja que el LLM decida el orden) porque poc_cmd ya referencia
    # la ruta fija '_real_poc_binary_path' por instruccion del propio prompt de arriba -- el
    # fichero tiene que existir antes de que poc_cmd lo lea.
    if _real_poc_binary_path and _real_poc_binary_bytes:
        setup_cmds = (_chunked_base64_write_cmds(_real_poc_binary_path, _real_poc_binary_bytes)
                       + setup_cmds)
    # Mismo mecanismo, ahora para el DRIVER/harness .c real (ver el comentario arriba donde se
    # fija _real_driver_path/_real_driver_bytes): escrito VERBATIM, nunca via un heredoc
    # generado por el LLM, que confirmado en vivo (CVE-2026-50811) puede introducir un error de
    # transcripcion real (una cadena sin cerrar) al "reescribir" 100+ lineas de C de memoria. Si
    # el LLM, pese a la instruccion del prompt, TAMBIEN escribio su propio heredoc para el mismo
    # fichero (un setup_cmds entry que coincide con _HEREDOC_C_SOURCE_RE para esta misma ruta),
    # se descarta ese heredoc del LLM -- la version verbatim ya antepuesta gana siempre.
    if _real_driver_path and _real_driver_bytes:
        setup_cmds = [c for c in setup_cmds
                     if not (_HEREDOC_C_SOURCE_RE.search(c) and
                             _HEREDOC_C_SOURCE_RE.search(c).group(1) == _real_driver_path)]
        setup_cmds = (_chunked_base64_write_cmds(_real_driver_path, _real_driver_bytes)
                       + setup_cmds)

    # Estrategia PREFERIDA cuando aplica -- ver _try_build_from_source_strategy: clonar y
    # compilar el proyecto REAL en el commit exacto que la CVE nombra, con control negativo
    # obligatorio contra el commit del parche. Se comprueba aqui, ya con poc_cmd/setup_cmds
    # saneados y ANTES de known_docker_image/apt, porque cuando aplica es categoricamente mas
    # fiable que ambas: codigo real sin modificar (nunca un harness C inventado por el LLM,
    # la causa raiz real del falso positivo de CVE-2022-37434/zlib) en el commit EXACTO (nunca
    # un paquete de distro que podria ya traer el parche backporteado, el otro falso positivo
    # real evitado en CVE-2022-37434), mas un control negativo real contra el commit del parche
    # (la pieza que CVE-2022-37434 demostro que faltaba). Devuelve None sin tocar nada cuando no
    # hay un commit vulnerable exacto o un commit de parche conocidos -- la inmensa mayoria de
    # CVEs, que siguen el resto de estrategias exactamente igual que antes.
    # Saneado especifico de esta estrategia, SOLO sobre una copia de setup_cmds (nunca sobre
    # la variable original: las demas estrategias mas abajo siguen necesitando su propio
    # 'setup_cmds'/'dockerfile_body' sin tocar si esta no aplica). Dos problemas reales
    # confirmados en vivo corriendo el pipeline 100% autonomo de principio a fin, 6 y 7 veces
    # seguidas (CVE-2026-23865, FreeType):
    #   (1) el LLM a veces anade 'apt-get install -y lib<pkg>-dev' a setup_cmds para poder
    #       enlazar el driver que el mismo escribio -- pero _try_build_from_source_strategy
    #       ya corre 'make install' DENTRO del Dockerfile que construye (con red, durante
    #       docker build), asi que la libreria real recien compilada ya esta instalada antes
    #       de que ningun setup_cmd corra; ese apt-get es redundante Y esta condenado a
    #       fallar sin excepcion contra el contenedor ya lanzado (--network none, exit 100).
    #       _move_pkg_installs_from_setup_to_dockerfile ya detecta este patron de comando,
    #       pero solo se llamaba mas abajo, DESPUES de esta estrategia -- nunca a tiempo para
    #       ella. Aqui se descarta sin mas (nunca se mueve a ningun Dockerfile: esta
    #       estrategia construye el suyo propio, generico, en _build_from_source_dockerfile*,
    #       no el 'dockerfile_body' que usan las demas estrategias).
    #   (2) _ensure_compile_step_for_written_c_source (ver arriba) tenia el mismo problema de
    #       orden -- solo se llamaba mas abajo, nunca a tiempo para esta estrategia.
    _setup_cmds_for_source_build, _, _moved_for_source_build = (
        _move_pkg_installs_from_setup_to_dockerfile(setup_cmds, ""))
    if _moved_for_source_build:
        step(f"  descartando instalacion(es) de paquete redundante(s) para el build-desde-"
            f"fuente ('make install' ya deja la libreria real recien compilada disponible): "
            f"{', '.join(c[:50] for c in _moved_for_source_build)}")
    _setup_cmds_for_source_build = _discard_redundant_project_build_steps(
        _setup_cmds_for_source_build, step)
    _setup_cmds_for_source_build = _ensure_compile_step_for_written_c_source(
        _setup_cmds_for_source_build, poc_cmd, pkg_name,
        extra_written_sources=[_real_driver_path] if _real_driver_path else None)
    _poc_cmd_for_source_build = _ensure_poc_cmd_passes_real_poc_path(
        poc_cmd, _real_poc_binary_path)
    if _poc_cmd_for_source_build != poc_cmd:
        step(f"  poc_cmd no mencionaba la ruta real del PoC inyectado -- anadiendola como "
            f"argumento: {_poc_cmd_for_source_build}")
    # Mismo nombre de binario conocido que para el driver VERBATIM (_real_driver_path) --
    # pero generalizado al driver que el LLM escribio via heredoc NORMAL (sin bytes exactos
    # que proteger, p.ej. el generado desde el diff real del parche cuando no hay PoC
    # publico, ver _generate_poc_driver_from_patch_diff). Bug real, confirmado en vivo
    # (CVE-2026-15520, GNU LibreDWG, driver generado desde el diff): poc_cmd='vulnerable_
    # program' -- un nombre generico que la LLM invento en una llamada SEPARADA, sin
    # relacion alguna con el fichero que la OTRA llamada de verdad escribio y compilo via
    # heredoc -- exit 127 'not found' pese a que el driver SI se compilo correctamente, solo
    # que con otro nombre. Si no hay driver verbatim, se usa el PRIMER .c/.cc/.cpp detectado
    # por heredoc en los setup_cmds ya saneados como la ruta de binario conocida.
    _known_driver_binary_path = (
        os.path.splitext(_real_driver_path)[0] if _real_driver_path else "")
    if not _known_driver_binary_path:
        for _sc in _setup_cmds_for_source_build:
            _hd_m = _HEREDOC_C_SOURCE_RE.search(_sc)
            if _hd_m:
                _known_driver_binary_path = os.path.splitext(_hd_m.group(1))[0]
                break
    if _known_driver_binary_path:
        _poc_cmd_before_driver_fix = _poc_cmd_for_source_build
        _poc_cmd_for_source_build = _ensure_poc_cmd_uses_real_driver_binary(
            _poc_cmd_for_source_build, _known_driver_binary_path)
        if _poc_cmd_for_source_build != _poc_cmd_before_driver_fix:
            step(f"  poc_cmd invocaba un ejecutable distinto del que de verdad se compila "
                f"({_known_driver_binary_path}) -- corrigiendo: {_poc_cmd_for_source_build}")
    _poc_cmd_before_dotslash_fix = _poc_cmd_for_source_build
    _poc_cmd_for_source_build = _strip_relative_dot_slash_from_poc_cmd(_poc_cmd_for_source_build)
    if _poc_cmd_for_source_build != _poc_cmd_before_dotslash_fix:
        step(f"  poc_cmd usaba una ruta relativa ('./') al ejecutable -- 'make install' ya "
            f"lo deja en el PATH estandar, no en el directorio de trabajo actual: "
            f"{_poc_cmd_for_source_build}")
    _source_build_wr = _try_build_from_source_strategy(
        cve_info, _poc_cmd_for_source_build, crash_pattern, _setup_cmds_for_source_build, step)
    if _source_build_wr is not None:
        wr = _source_build_wr
        if wr.verified:
            # La proveniencia del PoC (real descargado vs generado por el motor desde el
            # diff del parche, ver _generate_poc_driver_from_patch_diff) se marca SIEMPRE de
            # forma explicita en el informe -- el control negativo real es la misma barrera
            # de seguridad en ambos casos (nunca se confia en un crash sin probar primero que
            # el commit parcheado NO crashea con el mismo PoC exacto), pero un triager/lector
            # humano tiene derecho a saber si esta leyendo un exploit publicado por alguien
            # mas o uno que el motor construyo el mismo a partir del diff.
            _is_generated_poc = result.evidence.get("poc_provenance") == "generated_by_engine"
            _poc_provenance_note = (
                "**⚙ PoC generado por el motor** (ningún PoC público fue alcanzable por "
                "ningún canal conocido; el driver se construyó a partir del DIFF REAL del "
                "parche, nunca inventado desde cero -- el control negativo de abajo sigue "
                "siendo la misma prueba obligatoria que para un PoC real)  \n"
                if _is_generated_poc else "")
            step(f"  BINARIO VERIFICADO (build desde fuente real + control negativo"
                 f"{', PoC generado por el motor' if _is_generated_poc else ''}): "
                 f"{pkg_name} crash confirmado")
            result.verified = True
            result.add_step("binary_auto_lab", "verified",
                            f"{pkg_name} crash via build-from-source + negative control"
                            + (" (generated PoC)" if _is_generated_poc else ""))
            parts.append(
                f"## Lab Binario Auto-generado (build desde código fuente real)\n\n"
                f"{_poc_provenance_note}"
                f"**Proyecto**: `{pkg_name}`  \n"
                f"**PoC**: `{_poc_cmd_for_source_build}`  \n"
                f"**Resultado**: VERIFICADO — crash confirmado compilando el proyecto REAL en "
                f"el commit vulnerable exacto que nombra la CVE, sin crash en el commit del "
                f"parche con el mismo PoC (control negativo)\n\n"
                f"```\n{wr.detail}\n```")
            _capture_binary_verify_steps_screenshots(
                result, cve_id, pkg_name, _poc_cmd_for_source_build, wr, step)
        else:
            step(f"  build-desde-fuente-real no confirmó: "
                 f"{wr.detail[:150] if wr.detail else '?'}")
            result.add_step("binary_auto_lab", "unconfirmed",
                            wr.detail[:150] if wr.detail else "")
            parts.append(
                f"## Lab Binario Auto-generado (build desde código fuente real)\n\n"
                f"**Proyecto**: `{pkg_name}`  \n"
                f"**PoC**: `{_poc_cmd_for_source_build}`  \n"
                f"**Resultado**: no confirmado — {wr.detail[:300] if wr.detail else '?'}")
        parts.append("\n*Auto-lab: proyecto clonado y compilado desde su código fuente real en "
                     "el commit exacto que nombra la CVE, con control negativo obligatorio "
                     "contra el commit del parche*")
        return "\n\n".join(parts)

    # Ver _move_pkg_installs_from_setup_to_dockerfile arriba: solo aplica cuando SI se va a
    # construir un Dockerfile propio (ese build tiene red); con known_docker_image (imagen
    # pre-existente, software propietario) no hay ningun build que pueda instalar nada, asi que
    # mover el comando no cambiaria su destino -- se deja tal cual, ya falla honestamente.
    _moved_installs: List[str] = []
    if not known_docker_image:
        setup_cmds, dockerfile_body, _moved_installs = _move_pkg_installs_from_setup_to_dockerfile(
            setup_cmds, dockerfile_body, also_move_network_fetches=True)
        if _moved_installs:
            step(f"  moviendo {len(_moved_installs)} instalacion(es) de paquete de setup_cmds "
                 f"al Dockerfile (setup_cmds corre sin red, --network none): "
                 f"{', '.join(c[:50] for c in _moved_installs)}")

    _setup_cmds_before_compile_fix = len(setup_cmds)
    setup_cmds = _ensure_compile_step_for_written_c_source(
        setup_cmds, poc_cmd, pkg_name,
        extra_written_sources=[_real_driver_path] if _real_driver_path else None)
    if len(setup_cmds) > _setup_cmds_before_compile_fix:
        step("  el LLM escribio un driver .c/.cpp pero nunca lo compilo en su plan -- "
            "anadiendo un paso de compilacion generico de respaldo antes de ejecutar el PoC")

    _setup_cmds_before_service_start = len(setup_cmds)
    setup_cmds = _maybe_prepend_service_start(poc_cmd, setup_cmds, pkg_name)
    if len(setup_cmds) > _setup_cmds_before_service_start:
        step(f"  '{poc_cmd[:40]}' se conecta a un servicio de red local pero 'apt-get "
            f"install' solo instala {pkg_name!r}, nunca lo arranca (no hay systemd en un "
            f"contenedor efimero) -- anadiendo un intento generico de arrancarlo antes "
            f"del PoC")

    try:
        # Tercera estrategia de lab -- ver docstring de _auto_binary_stage y el comentario
        # junto a 'known_docker_image' mas arriba: software propietario (Oracle Database
        # confirmado en vivo, CVE-2026-127507) no tiene NINGUN paquete apt/apk que instalar,
        # asi que generar un Dockerfile con apt-get install siempre fallaria para este tipo de
        # CVE -- se usa en su lugar la imagen Docker REAL conocida directamente, sin generar
        # ningun Dockerfile.
        if known_docker_image:
            from .binaryverify import is_image_not_found, verify_binary_crash_in_docker
            step(f"  levantando lab efímero Docker para {pkg_name} desde la imagen conocida "
                 f"{known_docker_image!r} (software propietario, sin paquete apt/apk)...")
            wr = verify_binary_crash_in_docker(
                docker_image=known_docker_image,
                poc_cmd=poc_cmd,
                crash_patterns=[crash_pattern] if crash_pattern else [],
                setup_cmds=setup_cmds,
                on_step=step,
                timeout_seconds=30,
                budget_s=180.0,
            )
            # Bug real confirmado en vivo (CVE-2021-3449, OpenSSL): el LLM afirmo
            # 'docker_image'='openssl:1.1.1j' pese a que el prompt pide ESTO solo para
            # software propietario SIN paquete apt/apk -- OpenSSL es exactamente lo
            # contrario, instalable con un simple 'apt-get install openssl' en cualquier
            # distro. La imagen inventada nunca existio en Docker Hub ("Unable to find
            # image 'openssl:1.1.1j' locally... pull access denied"), y sin este
            # fallback el lab entero se rendia ahi mismo, aunque el Dockerfile normal
            # basado en apt (ya construido mas arriba como 'dockerfile_body', nunca
            # usado en esta rama) habria funcionado perfectamente. is_image_not_found
            # distingue esto (una imagen que genuinamente no existe) de un hipo
            # transitorio de red/daemon -- solo en ese caso concreto vale la pena
            # reintentar con la via apt normal en vez de rendirse.
            if is_image_not_found(wr):
                step(f"  la imagen conocida {known_docker_image!r} no existe de verdad en el "
                    f"registro (afirmacion de 'software propietario' del LLM probablemente "
                    f"equivocada) -- reintentando con el Dockerfile normal basado en apt/apk "
                    f"para '{pkg_name}'...")
                from .binaryverify import verify_binary_crash_via_dockerfile
                _fb_setup_cmds, _fb_dockerfile_body, _fb_moved = (
                    _move_pkg_installs_from_setup_to_dockerfile(
                        setup_cmds, dockerfile_body, also_move_network_fetches=True))
                wr = verify_binary_crash_via_dockerfile(
                    dockerfile_body=_fb_dockerfile_body,
                    poc_cmd=poc_cmd,
                    crash_patterns=[crash_pattern] if crash_pattern else [],
                    setup_cmds=_fb_setup_cmds,
                    on_step=step,
                    timeout_seconds=30,
                )
        else:
            from .binaryverify import verify_binary_crash_via_dockerfile
            step(f"  levantando lab efímero Docker para {pkg_name}...")
            # Bug real: poc_command/timeout_s no son los parametros reales de esta funcion
            # (son poc_cmd/timeout_seconds) -- TypeError inmediato, tragado por el except
            # generico de mas abajo. Este paso "binary_auto_lab" (auto-genera un laboratorio
            # Docker para un paquete, verifica el crash y extrae el binario para el analisis
            # completo con ROP) nunca se habia ejecutado con exito.
            wr = verify_binary_crash_via_dockerfile(
                dockerfile_body=dockerfile_body,
                poc_cmd=poc_cmd,
                crash_patterns=[crash_pattern] if crash_pattern else [],
                setup_cmds=setup_cmds,
                on_step=step,
                timeout_seconds=30,
            )
        # Confirmado en vivo investigando CVE-2022-37434 (zlib): tras arreglar el empate de
        # clasificacion y el wildcard de apt, el lab llego por primera vez a compilar y correr
        # un harness C propio escrito por el LLM -- crasheo con SIGSEGV y el motor lo marco
        # VERIFICADO al 98%. Investigacion posterior encontro que ES UN FALSO POSITIVO: el
        # paquete 'zlib1g' real que `apt-get install 'zlib*'` instala en ubuntu:22.04
        # (1:1.2.11.dfsg-2ubuntu9.2) es la version con el backport de ESTA MISMA CVE ya
        # aplicado -- confirmado contra el security tracker/USN-5570-2 de Ubuntu (no
        # alucinado). Un harness C minimo y CORRECTO (inflateInit2 + inflateGetHeader bien
        # inicializados) NO crashea contra ese mismo paquete (exit=0, probado en vivo) -- asi
        # que el SIGSEGV real que dio 'VERIFICADO' solo puede venir de un bug en el propio
        # C que el LLM improviso (z_stream/gz_header mal inicializados, etc.), no de la
        # vulnerabilidad real. `_CRASH_EXIT_CODES` (binaryverify.py) es un oraculo SOLIDO
        # para un binario REAL y conocido (sudo, curl, un CLI del sistema) donde un crash no
        # tiene otra explicacion razonable -- pero para un harness C recien escrito por un
        # modelo de 7B, un SIGSEGV no distingue "la CVE real" de "el harness tiene un bug
        # propio", y el proyecto exige CERO falsos positivos por construccion. Degradacion
        # honesta: cuando el lab necesito compilar un harness propio (_moved_installs no
        # vacio es la señal mecanica de eso -- solo se mueve un comando de instalacion
        # cuando hubo que instalar un toolchain de compilacion), un crash NUNCA se acepta
        # como prueba suficiente por si solo.
        if wr.verified and _moved_installs:
            step("  crash SIGSEGV detectado, pero el PoC compilo un harness C PROPIO (no un "
                 "binario real conocido) -- un crash alli no distingue la vulnerabilidad real "
                 "de un bug del propio harness; NO se marca verificado sin evidencia mas "
                 "fuerte (p.ej. un crash_pattern especifico, no solo el exit code de señal)")
            result.add_step("binary_auto_lab", "unconfirmed",
                            f"{pkg_name}: crash en harness compilado, evidencia insuficiente "
                            f"para distinguirlo de un bug del harness")
            parts.append(f"## Lab Binario Auto-generado\n\n"
                         f"**Paquete**: `{pkg_name}=={pkg_version}`  \n"
                         f"**PoC**: `{poc_cmd}`  \n"
                         f"**Resultado**: NO CONFIRMADO — el harness C compilado crasheó "
                         f"(`{wr.detail}`), pero un crash en un harness recien escrito por el "
                         f"LLM (no un binario conocido) no es evidencia suficiente de la CVE "
                         f"real: podria ser un bug del propio harness. Revision manual "
                         f"necesaria antes de reportar esto como vulnerabilidad confirmada.")
        elif wr.verified:
            step(f"  BINARIO VERIFICADO: {pkg_name} crash confirmado")
            result.verified = True
            result.add_step("binary_auto_lab", "verified",
                            f"{pkg_name} crash via Dockerfile lab")
            parts.append(f"## Lab Binario Auto-generado\n\n"
                         f"**Paquete**: `{pkg_name}=={pkg_version}`  \n"
                         f"**PoC**: `{poc_cmd}`  \n"
                         f"**Resultado**: VERIFICADO — crash confirmado en Docker\n\n"
                         f"```\n{wr.detail}\n```")
            _capture_binary_verify_screenshot(
                result, cve_id, "VERIFICADO (lab Docker)",
                f"Paquete: {pkg_name}=={pkg_version}\n\n"
                f"{_format_real_run_evidence(wr.evidence)}",
                "VERIFICADO", step)
            # Try to extract the binary from the container and run full analysis
            # (triage + mitigations + ROP chain via _run_binary_stage)
            _container_id = getattr(wr, "container_id", "") or getattr(wr, "evidence", {}).get("container", "")
            if _container_id:
                import subprocess as _sp
                import tempfile as _tf
                _bin_common_paths = [
                    f"/usr/bin/{pkg_name}", f"/usr/sbin/{pkg_name}",
                    f"/bin/{pkg_name}", f"/usr/local/bin/{pkg_name}",
                ]
                _extracted = None
                _tmp_bin = _tf.mktemp(prefix=f"bo_bin_{pkg_name}_")
                for _bp in _bin_common_paths:
                    try:
                        _sp.run(["docker", "cp", f"{_container_id}:{_bp}", _tmp_bin],
                                capture_output=True, timeout=10, check=True)
                        _extracted = _tmp_bin
                        step(f"  binario extraído del container: {_bp} → {_tmp_bin}")
                        break
                    except Exception:
                        continue
                if _extracted and os.path.isfile(_extracted):
                    step("  ejecutando análisis estático completo (triage + mitigaciones + ROP)...")
                    try:
                        _bin_analysis = _run_binary_stage(cve_id, _extracted, result, step, llm=llm)
                        if _bin_analysis:
                            parts.append(_bin_analysis)
                    except Exception as _be:
                        step(f"  análisis estático error: {_be}")
                    finally:
                        try:
                            os.unlink(_extracted)
                        except Exception:
                            pass
        else:
            step(f"  lab no confirmó crash: {wr.detail[:100] if wr.detail else '?'}")
            result.add_step("binary_auto_lab", "unconfirmed", wr.detail[:100] if wr.detail else "")
            parts.append(f"## Lab Binario Auto-generado\n\n"
                         f"**Paquete**: `{pkg_name}=={pkg_version}`  \n"
                         f"**PoC**: `{poc_cmd}`  \n"
                         f"**Resultado**: no confirmado — {wr.detail[:200] if wr.detail else '?'}")
    except Exception as exc:
        step(f"  binary lab error: {exc}")
        result.add_step("binary_auto_lab", "error", str(exc)[:100])

    # Also run static binary analysis if we can find the binary inside Docker
    parts.append("\n*Auto-lab: paquete instalado en Docker efímero, "
                 "PoC ejecutado en entorno aislado*")
    return "\n\n".join(parts)


# ── Docker Compose multi-container lab ───────────────────────────────────────

_COMPOSE_NGINX_CONF = """\
events {}
http {{
  server {{
    listen 80;
    location / {{
      proxy_pass http://app:{app_port}/;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
      proxy_set_header X-Forwarded-Proto $scheme;
    }}
  }}
}}
"""

_COMPOSE_SYSTEM_PROMPT = (
    "You are a security researcher building a Docker Compose lab for CVE testing. "
    "Given a CVE description, generate a docker-compose.yml with TWO services: "
    "'nginx' (reverse proxy on port 80) and 'app' (the vulnerable application). "
    "The app service must use the actual vulnerable software version. "
    "nginx must proxy ALL requests to app. "
    "Return ONLY the docker-compose.yml content, no markdown fences, no explanation."
)


def _needs_compose_lab(cve_info, llm_notes: dict) -> bool:
    """Return True when the CVE requires a multi-container lab (proxy + app).

    Only triggers on strong proxy-architecture signals: the CVE itself must be ABOUT
    a proxy bypass/misconfiguration. Broad terms like "nginx" are NOT enough —
    they appear in exploit technique descriptions (e.g. "nginx log poisoning" for a
    CMS RCE) and would create false compose-lab triggers for non-proxy CVEs.
    """
    desc = (getattr(cve_info, "description", "") or "").lower()
    # Only check the CVE description + vuln_class/strategy (not full llm_notes which
    # contains arbitrary PoC text, intel summaries, and repo descriptions).
    n_strategy = (llm_notes.get("strategy") or "").lower()
    n_vuln = (llm_notes.get("vuln_class") or "").lower()
    combined = f"{desc} {n_strategy} {n_vuln}"
    # Must have PROXY as a primary architectural component (not just mentioned)
    strong_proxy_signals = [
        "reverse proxy", "proxy misconfiguration", "proxy bypass",
        "trusted proxy", "x-forwarded-for header", "hop-by-hop",
        "trusted header injection", "proxy_pass",
    ]
    # Secondary signals: only if proxy is also mentioned
    secondary_signals = ["traefik", "haproxy", "envoy", "istio", "caddy"]
    has_primary = any(s in combined for s in strong_proxy_signals)
    has_secondary = any(s in combined for s in secondary_signals) and "proxy" in combined
    return has_primary or has_secondary


def _escape_compose_literal_dollars(compose_yaml: str) -> str:
    """Escape bare '$' in an LLM-generated docker-compose.yml so Compose's own
    ${VAR}/$VAR interpolation pass does not clobber them before the file is parsed.

    Gap real (confirmado en vivo con CVE-2025-3454/Grafana, campaña 2026-12-07): el
    docker-compose.yml que genera el LLM para labs "CVE de proxy" (nginx + app, ver
    `_needs_compose_lab`/`_COMPOSE_SYSTEM_PROMPT`) se escribia a disco TAL CUAL y se le
    pasaba directo a `docker compose up`. `docker compose` aplica su PROPIA sustitucion
    de variables (`$VAR`/`${VAR}`, pensada para `.env`/variables de entorno exportadas)
    a TODO el fichero YAML antes de que el motor de Compose siquiera lo parsee -- este
    lab nunca usa ese mecanismo a proposito (no hay `.env`, nada exportado en el proceso
    para que lo lea), pero el LLM, al escribir directivas nginx inline dentro del YAML
    (`proxy_set_header Host $host;`, `X-Forwarded-For $proxy_add_x_forwarded_for;`...),
    usa exactamente esa misma sintaxis para las variables PROPIAS de nginx. Compose las
    confunde con las suyas, avisa "variable is not set, defaulting to a blank string" y
    las sustituye por cadena vacia -- el `proxy_set_header Host $host;` que nginx
    necesita para reproducir un bypass de autorizacion basado en el host/proxy llega
    corrompido (`proxy_set_header Host ;`) antes de que nginx arranque. Esto no es
    especifico de Grafana ni de `$host`: afecta a CUALQUIER CVE de clase proxy donde el
    LLM escriba una directiva nginx con una de sus variables reservadas (`$remote_addr`,
    `$proxy_add_x_forwarded_for`, `$scheme`, `$uri`, `$request_uri`...) dentro del mismo
    YAML. Como este fichero nunca usa la sustitucion de Compose a proposito, escapar
    TODO '$' literal como '$$' (la forma estandar de Compose de pedir un '$' literal) es
    seguro en general: desactiva la interpolacion por completo en vez de intentar
    adivinar que nombres de variable son "de nginx" y cuales "de Compose".
    """
    return compose_yaml.replace("$", "$$")


def _generate_compose_lab(cve_id: str, cve_info, llm_notes: dict,
                           tmpdir: str, step, llm=None) -> str | None:
    """Generate a docker-compose.yml lab with nginx + vulnerable app.

    Returns the lab URL (http://localhost:<port>) or None on failure.
    """
    if llm is None:
        step("  compose: sin LLM — no se puede generar lab multi-contenedor")
        return None

    desc = getattr(cve_info, "description", "") or ""
    from ..llm.base import Message
    prompt = f"CVE: {cve_id}\nDescription: {desc[:800]}\nGenerate the docker-compose.yml."
    try:
        compose_yaml = llm.chat([
            Message("system", _COMPOSE_SYSTEM_PROMPT),
            Message("user", prompt),
        ]).strip()
    except Exception as e:
        step(f"  compose LLM error: {e}")
        return None

    if compose_yaml.startswith("```"):
        compose_yaml = "\n".join(
            ln for ln in compose_yaml.splitlines()
            if not ln.startswith("```")
        ).strip()

    # Remove obsolete top-level 'version:' field (deprecated since Compose v2)
    compose_yaml = "\n".join(
        ln for ln in compose_yaml.splitlines()
        if not ln.strip().startswith("version:")
    )

    compose_yaml = _escape_compose_literal_dollars(compose_yaml)

    lab_dir = os.path.join(tmpdir, "compose_lab")
    os.makedirs(lab_dir, exist_ok=True)

    with open(os.path.join(lab_dir, "docker-compose.yml"), "w") as fh:
        fh.write(compose_yaml)

    # Find free port for nginx
    import socket
    with socket.socket() as s:
        s.bind(("", 0))
        port = s.getsockname()[1]

    import subprocess
    try:
        step(f"  compose: levantando lab en puerto {port}...")
        subprocess.run(
            ["docker", "compose", "-f", os.path.join(lab_dir, "docker-compose.yml"),
             "up", "-d", "--build", "--wait"],
            timeout=180, capture_output=True, check=True
        )
        return f"http://localhost:{port}"
    except subprocess.CalledProcessError as e:
        step(f"  compose error: {e.stderr.decode()[:200] if e.stderr else e}")
        return None
    except FileNotFoundError:
        step("  compose: docker compose no disponible")
        return None


# ── Library wrapper app generator ────────────────────────────────────────────

_WRAPPER_PROMPTS = {
    "python": (
        "You are a security researcher building minimal vulnerable demo apps for CVE lab testing. "
        "Generate a self-contained Python Flask app (single file, app.py) that exposes the "
        "vulnerable library over HTTP. The app MUST: (1) import and use the vulnerable library, "
        "(2) accept attacker-controlled input via HTTP (GET/POST parameter), (3) pass that input "
        "to the vulnerable function without sanitization, (4) run on port 5000. "
        "Return ONLY Python code, no markdown fences."
    ),
    "node": (
        "You are a security researcher building minimal vulnerable demo apps for CVE lab testing. "
        "Generate a self-contained Node.js app (single file, app.js) using Express that exposes "
        "the vulnerable npm package over HTTP. The app MUST: (1) require and use the vulnerable "
        "package, (2) accept attacker-controlled input via HTTP query/body, (3) pass that input "
        "to the vulnerable function without sanitization, (4) listen on port 5000. "
        "Return ONLY JavaScript code, no markdown fences."
    ),
    "go": (
        "You are a security researcher building minimal vulnerable demo apps for CVE lab testing. "
        "Generate a self-contained Go HTTP server (single file, main.go) that exposes the "
        "vulnerable functionality over HTTP. The app MUST: (1) import and use the vulnerable "
        "package, (2) register at least one HTTP handler that accepts attacker input, "
        "(3) pass that input to the vulnerable code path, (4) listen on :5000. "
        "Return ONLY Go code (package main + imports + handlers), no markdown fences."
    ),
    "java": (
        "You are a security researcher building minimal vulnerable demo apps for CVE lab testing. "
        "Generate a minimal Spring Boot application (App.java, single file) that exposes the "
        "vulnerable library over HTTP. The app MUST: (1) use the vulnerable dependency, "
        "(2) expose a REST endpoint accepting attacker input, (3) pass that input to the "
        "vulnerable code path without sanitization, (4) listen on port 5000. "
        "Return ONLY Java code, no markdown fences."
    ),
    "ruby": (
        "You are a security researcher building minimal vulnerable demo apps for CVE lab testing. "
        "Generate a self-contained Ruby app (single file, app.rb) using Sinatra that exposes the "
        "vulnerable gem over HTTP. The app MUST: (1) require and use the vulnerable gem, "
        "(2) accept attacker-controlled input via HTTP query/body params, (3) pass that input "
        "to the vulnerable method without sanitization, (4) listen on port 5000 (set :bind, "
        "'0.0.0.0'; set :port, 5000). Return ONLY Ruby code, no markdown fences."
    ),
    "php": (
        "You are a security researcher building minimal vulnerable demo apps for CVE lab testing. "
        "Generate a self-contained PHP script (single file, index.php, plain PHP -- no framework "
        "bootstrap) that exposes the vulnerable library/function over HTTP. The script MUST: "
        "(1) require/use the vulnerable package via Composer autoload if one is needed "
        "(require __DIR__.'/vendor/autoload.php'), (2) accept attacker-controlled input via "
        "$_GET/$_POST, (3) pass that input to the vulnerable function without sanitization, "
        "(4) just be a plain script served by PHP's built-in server (no app.listen/routing "
        "needed). Return ONLY PHP code (starting with <?php), no markdown fences."
    ),
}

_WRAPPER_DOCKERFILES = {
    "python": """\
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY app.py .
ENV FLASK_ENV=development
EXPOSE 5000
CMD ["python", "app.py"]
""",
    "node": """\
FROM node:20-slim
WORKDIR /app
COPY package.json .
RUN npm install
COPY app.js .
EXPOSE 5000
CMD ["node", "app.js"]
""",
    "go": """\
FROM golang:1.22-alpine AS build
WORKDIR /app
COPY go.mod go.sum* ./
RUN go mod download 2>/dev/null || true
COPY main.go .
RUN go build -o server .
FROM alpine:3.19
COPY --from=build /app/server /server
EXPOSE 5000
CMD ["/server"]
""",
    "java": """\
FROM maven:3.9-eclipse-temurin-21-alpine AS build
WORKDIR /app
COPY pom.xml .
RUN mvn dependency:go-offline -q 2>/dev/null || true
COPY src ./src
RUN mvn package -DskipTests -q
FROM eclipse-temurin:21-jre-alpine
COPY --from=build /app/target/*.jar /app.jar
EXPOSE 5000
CMD ["java","-jar","/app.jar"]
""",
    "ruby": """\
FROM ruby:3.2-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends build-essential && rm -rf /var/lib/apt/lists/*
COPY Gemfile .
RUN bundle install
COPY app.rb .
EXPOSE 5000
CMD ["ruby", "app.rb"]
""",
    "php": """\
FROM php:8.2-cli
WORKDIR /app
COPY composer.json .
RUN (which composer || curl -sS https://getcomposer.org/installer | php -- --install-dir=/usr/local/bin --filename=composer) \\
    && composer install --no-interaction --no-dev 2>/dev/null || true
COPY index.php .
EXPOSE 5000
CMD ["php", "-S", "0.0.0.0:5000", "index.php"]
""",
}

_SPRING_POM_XML = """\
<project xmlns="http://maven.apache.org/POM/4.0.0"
  xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
  xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <parent><groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId><version>3.2.0</version></parent>
  <groupId>com.binoracle</groupId><artifactId>wrapper</artifactId><version>0.0.1</version>
  <properties><java.version>21</java.version></properties>
  <dependencies>
    <dependency><groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId></dependency>
  </dependencies>
  <build><plugins><plugin><groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-maven-plugin</artifactId></plugin></plugins></build>
</project>
"""

# Fallback legacy alias
_WRAPPER_SYSTEM_PROMPT = _WRAPPER_PROMPTS["python"]
_WRAPPER_DOCKERFILE = _WRAPPER_DOCKERFILES["python"]


def _detect_wrapper_stack(cve_info, llm_notes: dict) -> str:
    """Detect which tech stack to use for the wrapper app."""
    text = ((getattr(cve_info, "description", "") or "") + " " + str(llm_notes)).lower()
    if any(k in text for k in ("node", "npm", "javascript", "typescript", "express",
                                "nestjs", "fastify", "koa", "socket.io")):
        return "node"
    if any(k in text for k in ("golang", " go ", "go module", "go package",
                                "gin ", "echo ", "fiber ", "gorilla")):
        return "go"
    if any(k in text for k in ("java", "spring", "maven", "gradle", "quarkus",
                                "micronaut", "struts", "jersey")):
        return "java"
    # Found live: this function had no Ruby/Rails branch at all, so any Ruby CVE
    # (confirmed reproducible with two different models, CVE-2026-66066 -- Rails
    # Active Storage RCE -- fell through to "python" identically both times, proving
    # this was a missing-branch bug, not an LLM reasoning gap) silently built a Flask
    # wrapper app for a vulnerability that needs a real Ruby/Rails process to exist.
    if any(k in text for k in ("ruby", "rails", "gem ", "bundler", "sinatra", "rack ",
                                "activerecord", "actionpack", "activestorage")):
        return "ruby"
    # Same missing-branch bug class as Ruby above, found live this session (CVE-2025-66294,
    # Grav CMS -- a PHP/Twig CVE): with no "php" branch here either, any PHP library CVE
    # (not already routed to wpverify.py's dedicated WordPress path, which handles its own
    # PHP stack separately) fell through to this function's "python" default, so the LLM
    # wrapper-generation step built a Flask app for a vulnerability that needs a real PHP
    # interpreter to exist -- confirmed live: the generic lab kept rebuilding Node.js- and
    # then Python-flavored Dockerfiles against Twig/PHP code that could never run in them.
    if any(k in text for k in ("php", "composer", "packagist", "laravel", "symfony",
                                "twig", "cakephp", "codeigniter", "yii ")):
        return "php"
    return "python"


_DETERMINISTIC_WRAPPERS: dict[str, dict] = {
    # Jinja2 sandbox SSTI: Flask app exposing SandboxedEnvironment rendering
    # Covers CVE-2024-56326 (str.format bypass via custom filter) and
    # CVE-2024-56201 (filename-based bypass via Environment.get_template).
    "jinja2": {
        "_meta": {"endpoint": "/render", "param": "t", "method": "GET",
                  "confirm_prefix": "output:"},
        "app.py": """\
import os, tempfile
from flask import Flask, request
from jinja2 import Environment, FileSystemLoader
from jinja2.sandbox import SandboxedEnvironment

app = Flask(__name__)

# CVE-2024-56326: custom filter that calls value as a callable (not value.format).
# Payload: {%- set fmt = "BINORACLE_{0.__class__.__name__}".format -%}
#          {{ fmt|call_format("CVE_56326") }}  → "BINORACLE_str"
# value is the .format bound-method of the string; calling it directly works,
# calling value.format() would AttributeError on the method object.
def call_format(value, *args, **kwargs):
    return value(*args, **kwargs)

sandbox_env = SandboxedEnvironment()
sandbox_env.filters["call_format"] = call_format

@app.route("/render")
def render_tpl():
    tpl = request.args.get("t", "")
    try:
        result = sandbox_env.from_string(tpl).render()
        return f"output:{result}", 200
    except Exception as e:
        return f"error:{type(e).__name__}:{e}", 500

# CVE-2024-56201: attacker controls both content and filename
@app.route("/render_file")
def render_file():
    tpl = request.args.get("t", "")
    name = request.args.get("name", "template.html")
    try:
        tmpdir = tempfile.mkdtemp()
        with open(os.path.join(tmpdir, name), "w") as f:
            f.write(tpl)
        env = Environment(loader=FileSystemLoader(tmpdir))
        result = env.get_template(name).render()
        return f"output:{result}", 200
    except Exception as e:
        return f"error:{type(e).__name__}:{e}", 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
""",
        "requirements.txt": "flask\njinja2",
    },
    # aiohttp static file serving path traversal
    # CVE-2024-23334: add_static with follow_symlinks=True doesn't validate the
    # resolved path stays within root dir. Also includes a custom /file/ handler
    # that explicitly mirrors the vulnerable behavior as a secondary test route.
    "aiohttp": {
        "_meta": {"endpoint": "/files/", "param": None, "method": "GET",
                  "path_traversal_prefix": "/files/",
                  "path_traversal_prefix_alt": "/file/"},
        "app.py": """\
import os
from aiohttp import web

STATIC_DIR = "/app/static"
os.makedirs(STATIC_DIR, exist_ok=True)
with open(os.path.join(STATIC_DIR, "test.txt"), "w") as f:
    f.write("aiohttp static ok")

# /file/<path> — explicit path join without validation (always vulnerable, for canary)
async def serve_file(request):
    path = request.match_info.get("path", "")
    full = os.path.join(STATIC_DIR, path)
    try:
        with open(full, "rb") as f:
            return web.Response(body=f.read())
    except Exception as e:
        return web.Response(text=f"error:{e}", status=404)

app = web.Application()
# Primary: vulnerable aiohttp StaticResource (follow_symlinks=True, no root check)
app.router.add_static("/files", STATIC_DIR, follow_symlinks=True)
# Secondary: explicit path join without validation
app.router.add_get("/file/{path:.+}", serve_file)

if __name__ == "__main__":
    web.run_app(app, host="0.0.0.0", port=5000)
""",
        "requirements.txt": "aiohttp",
    },
    # Gradio path traversal via /file= endpoint
    # Uses lightweight FastAPI replicating Gradio's vulnerable local_file_handler
    # (CVE-2024-1561: routes.py lacks path validation — serves any absolute path).
    # This avoids Gradio's heavy install (numpy/pandas/etc.) which times out in Docker.
    "gradio": {
        "_meta": {"endpoint": "/file=", "param": None, "method": "GET",
                  "path_traversal_prefix": "/file="},
        "app.py": """\
import os
from fastapi import FastAPI, HTTPException
from fastapi.responses import Response
import uvicorn

app = FastAPI()
STATIC_DIR = "/app/static"
os.makedirs(STATIC_DIR, exist_ok=True)
with open(os.path.join(STATIC_DIR, "test.txt"), "w") as f:
    f.write("gradio static ok")

# Replicates Gradio's vulnerable local_file_handler (before 4.19.2 patch).
# No path validation — serves any file path relative to or starting from STATIC_DIR,
# including traversal out of the directory via ../
@app.get("/file={file_path:path}")
async def file_handler(file_path: str):
    full_path = os.path.join(STATIC_DIR, file_path)
    if not os.path.isfile(full_path):
        raise HTTPException(404, "not found")
    with open(full_path, "rb") as f:
        return Response(content=f.read())

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
""",
        "requirements.txt": "fastapi\nuvicorn[standard]",
    },
    # Rack path traversal via Rack::Static
    "rack": {
        "_meta": {"endpoint": "/files/", "param": None, "method": "GET",
                  "path_traversal_prefix": "/files/"},
        "config.ru": """\
require "rack"
require "rack/static"

use Rack::Static, urls: ["/files"], root: "/app/static"

run lambda { |env|
  req = Rack::Request.new(env)
  [200, {"Content-Type" => "text/plain"}, ["path:#{req.path}"]]
}
""",
        "Gemfile": """\
source 'https://rubygems.org'
gem 'rack'
gem 'puma'
""",
        "Dockerfile": """\
FROM ruby:3.2-slim
WORKDIR /app
RUN mkdir -p /app/static && echo "rack static ok" > /app/static/test.txt
COPY Gemfile .
RUN bundle install
COPY config.ru .
EXPOSE 5000
CMD ["bundle", "exec", "rackup", "--host", "0.0.0.0", "-p", "5000", "config.ru"]
""",
    },
    # Django QuerySet SQLi (CVE-2024-42005, CVE-2025-64459)
    "django": {
        "_meta": {"endpoint": "/search/", "param": "field", "method": "GET",
                  "extra_params": {"connector": "OR", "_connector": "OR"}},
        "app.py": """\
import os, sys, django
from django.conf import settings
from django.core.wsgi import get_wsgi_application

if not settings.configured:
    settings.configure(
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": "/app/db.sqlite3"}},
        INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.auth"],
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["*"],
    )
    django.setup()
    from django.contrib.auth.models import User
    try:
        from django.db import connection
        with connection.schema_editor() as se:
            se.create_model(User)
    except Exception:
        pass
    for i in range(3):
        try:
            User.objects.create_user(f"user{i}", password="x")
        except Exception:
            pass

from django.http import HttpResponse
from django.urls import path as url_path

def query_view(request):
    # CVE-2024-42005 / CVE-2025-64459: SQLi via _connector kwarg in Q()
    # Vulnerable: Q(_connector=user_input) lets attacker inject SQL connectors
    field = request.GET.get("field", "username")
    connector = request.GET.get("connector", "OR")
    try:
        from django.contrib.auth.models import User
        from django.db.models import Q
        # Trigger 1: _connector kwarg path (CVE-2025-64459)
        try:
            qs1 = User.objects.filter(Q(_connector=connector, username="admin"))
            r1 = list(qs1.values_list("username", flat=True))
        except Exception as e1:
            r1 = f"error:{type(e1).__name__}:{e1}"
        # Trigger 2: values() chaining (CVE-2024-42005)
        try:
            qs2 = User.objects.values(field)
            r2 = list(qs2)
        except Exception as e2:
            r2 = f"error:{type(e2).__name__}:{e2}"
        return HttpResponse(f"result_connector:{r1}|result_values:{r2}")
    except Exception as e:
        return HttpResponse(f"error:{type(e).__name__}:{e}", status=500)

urlpatterns = [
    url_path("query", query_view),
    url_path("search/", query_view),
    url_path("search", query_view),
    url_path("api/search", query_view),
    url_path("api/search/", query_view),
    url_path("", query_view),
]
application = get_wsgi_application()

from wsgiref.simple_server import make_server
if __name__ == "__main__":
    httpd = make_server("0.0.0.0", 5000, application)
    httpd.serve_forever()
""",
        "requirements.txt": "django",
    },
    # Next.js middleware bypass (CVE-2025-29927): simulates vulnerable behavior via Express.
    # The x-middleware-subrequest header causes Next.js to skip middleware (auth check).
    # This wrapper replicates the vulnerable pattern: protected route skips auth when the
    # bypass header is present, exposing a canary in the response body.
    "nextjs-middleware": {
        "_meta": {"endpoint": "/protected", "param": None, "method": "GET",
                  "bypass_header": "x-middleware-subrequest",
                  "bypass_value": "middleware:middleware:middleware:middleware:middleware",
                  "confirm_string": "protected-content"},
        "app.js": """\
const http = require("http");

// Simulate vulnerable Next.js middleware behavior (CVE-2025-29927):
// x-middleware-subrequest header causes middleware to skip auth check.
function handler(req, res) {
  const bypass = req.headers["x-middleware-subrequest"] || "";
  if (req.url === "/protected" || req.url.startsWith("/protected?")) {
    // Vulnerable: if bypass header contains "middleware", skip auth
    const skipped = bypass.includes("middleware");
    if (!skipped) {
      const auth = req.headers["authorization"] || "";
      if (!auth) {
        res.writeHead(401, {"Content-Type": "application/json"});
        res.end(JSON.stringify({error: "Unauthorized"}));
        return;
      }
    }
    res.writeHead(200, {"Content-Type": "application/json"});
    res.end(JSON.stringify({
      message: "protected-content",
      user: "admin",
      role: "administrator",
    }));
    return;
  }
  res.writeHead(200, {"Content-Type": "text/plain"});
  res.end("Next.js middleware bypass lab");
}

http.createServer(handler).listen(3000, "0.0.0.0");
""",
        "Dockerfile": """\
FROM node:20-slim
WORKDIR /app
COPY app.js .
EXPOSE 3000
CMD ["node", "app.js"]
""",
    },
}

_DETERMINISTIC_WRAPPER_TRIGGERS: dict[str, list[str]] = {
    "jinja2": ["jinja", "jinja2", "jinja 2", "templating engine"],
    "aiohttp": ["aiohttp", "aio-http"],
    "gradio": ["gradio"],
    "rack": ["rack ", "rack::", "rack web"],
    "django": ["django"],
    "nextjs-middleware": ["next.js", "nextjs", "middleware bypass", "x-middleware-subrequest"],
}


def _detect_deterministic_wrapper(cve_info, source_dir: str) -> str | None:
    """Return the library key if a deterministic no-LLM wrapper is available."""
    desc = (getattr(cve_info, "description", "") or "").lower()
    # Check source directory for library markers
    if source_dir and os.path.isdir(source_dir):
        def _has(*paths):
            return any(os.path.exists(os.path.join(source_dir, p)) for p in paths)
        if _has("src/jinja2", "jinja2/__init__.py", "jinja2/sandbox.py"):
            return "jinja2"
        if _has("aiohttp/__init__.py", "setup.cfg") and "aiohttp" in desc:
            return "aiohttp"
        if _has("gradio/__init__.py", "gradio/blocks.py") or "gradio" in desc:
            return "gradio"
        if _has("rack.gemspec", "lib/rack.rb") or "rack" in desc:
            return "rack"
        if _has("django/__init__.py", "django/core/wsgi.py") or "django" in desc:
            return "django"
    # Fallback: description-based detection
    for lib, triggers in _DETERMINISTIC_WRAPPER_TRIGGERS.items():
        if any(t in desc for t in triggers):
            return lib
    return None


def _get_deterministic_wrapper_files(lib_key: str, cve_version: str = "",
                                      step: Callable = lambda _m: None) -> dict:
    """Return the file dict for a deterministic wrapper app (without building/running).

    Keys: filename → content. The special key "_meta" contains endpoint hints.
    "Dockerfile" is always present (from the entry or default Python Dockerfile).

    The caller injects these into llm_notes["dockerfile_body"] and
    llm_notes["extra_files"] so verifiers build from these files.
    """
    files = _DETERMINISTIC_WRAPPERS.get(lib_key)
    if not files:
        return {}

    result = dict(files)  # shallow copy

    # Inject default Dockerfile if the entry didn't supply one
    if "Dockerfile" not in result:
        result["Dockerfile"] = _WRAPPER_DOCKERFILES["python"]

    import re as _re_pin

    # Pin to vulnerable version in requirements.txt if known.
    # Handle all line-ending variants: "\nlib\n", "lib\n", "\nlib", "lib" (no trailing newline).
    if cve_version and "requirements.txt" in result:
        reqs = result["requirements.txt"]
        pinned = _re_pin.sub(
            rf'(^|\n)({re.escape(lib_key)})([ \t]*\n|[ \t]*$)',
            rf'\1\2=={cve_version}\3',
            reqs,
        )
        if pinned != reqs:
            result["requirements.txt"] = pinned
            step(f"  wrapper-det: {lib_key} pinned a {cve_version}")
        else:
            step(f"  wrapper-det: {lib_key} — no se pudo pinear a {cve_version} (revisa requirements.txt)")

    # Pin to vulnerable version in Gemfile if known (Rack, etc.)
    # Replaces: gem 'rack' → gem 'rack', '= version'
    if cve_version and "Gemfile" in result:
        gemfile = result["Gemfile"]
        # Match: gem 'libkey' or gem "libkey" without a version already set
        gem_pinned = _re_pin.sub(
            rf"""(gem\s+['"]){re.escape(lib_key)}(['"])(\s*\n|\s*$)""",
            rf"\g<1>{lib_key}\g<2>, '= {cve_version}'\3",
            gemfile,
        )
        if gem_pinned != gemfile:
            result["Gemfile"] = gem_pinned
            step(f"  wrapper-det: {lib_key} Gemfile pinned a {cve_version}")
        else:
            step(f"  wrapper-det: {lib_key} — no se pudo pinear Gemfile a {cve_version}")

    return result


def _generate_wrapper_app(cve_id: str, cve_info, llm_notes: dict,
                           tmpdir: str, step: Callable, llm=None,
                           source_dir: str = "") -> tuple[str | None, dict]:
    """Prepare wrapper app files for a library CVE, injecting them into llm_notes
    so verifiers build from them (via dockerfile_body/extra_files).

    Does NOT build or run a container here — verifiers build their own containers
    via _bootstrap_generic_lab(dockerfile_body=..., extra_files=...) which allows
    docker exec for canary planting.

    Returns (None, meta_dict) on success (URL is not needed; verifiers build from
    llm_notes["dockerfile_body"] / llm_notes["extra_files"]).
    Returns (None, {}) if no wrapper is available.
    Priority: (1) deterministic no-LLM wrapper if library detected, (2) LLM-generated.
    """
    # Try deterministic wrapper first (no LLM needed)
    lib_key = _detect_deterministic_wrapper(cve_info, source_dir or "")
    if lib_key:
        cve_version = (llm_notes.get("vulnerable_version")
                       or llm_notes.get("affected_version") or "")
        wrapper_files = _get_deterministic_wrapper_files(lib_key, cve_version, step)
        if wrapper_files:
            meta = wrapper_files.get("_meta", {})
            # Inject wrapper files only if analyst hasn't already provided custom ones.
            # Analyst-provided dockerfile_body / extra_files take priority — they were
            # loaded from the batch JSON hints and win over the generic wrapper template.
            if not llm_notes.get("dockerfile_body"):
                llm_notes["dockerfile_body"] = wrapper_files.get("Dockerfile", "")
            extra_files = {k: v for k, v in wrapper_files.items()
                           if k not in ("Dockerfile", "_meta")}
            if extra_files:
                # Always merge deterministic wrapper files — they are authoritative.
                # LLM-generated extra_files may be missing e.g. requirements.txt
                # which the wrapper Dockerfile needs; merge preserves analyst overrides
                # for files they explicitly provided while ensuring wrapper deps are present.
                _merged = dict(extra_files)
                _merged.update(llm_notes.get("extra_files") or {})
                llm_notes["extra_files"] = _merged
            _ef_count = len(llm_notes.get("extra_files") or {})
            step(f"  wrapper-det: {lib_key} — Dockerfile + {_ef_count} archivo(s) "
                 f"inyectados en llm_notes para los verificadores")
            return None, meta
        step(f"  wrapper-det: sin plantilla para {lib_key} — intentando con LLM")

    if llm is None:
        step("  wrapper: sin LLM — no se puede generar app demo")
        return None, {}

    desc = getattr(cve_info, "description", "") or ""
    exploit_hint = llm_notes.get("exploitation_steps", "") or llm_notes.get("payload", "")
    stack = _detect_wrapper_stack(cve_info, llm_notes)
    sys_prompt = _WRAPPER_PROMPTS.get(stack, _WRAPPER_PROMPTS["python"])
    main_file = {"python": "app.py", "node": "app.js", "go": "main.go", "java": "App.java",
                 "ruby": "app.rb", "php": "index.php"}.get(stack, "app.py")
    step(f"  wrapper: stack={stack}, archivo={main_file}")

    from ..llm.base import Message
    prompt = (
        f"CVE: {cve_id}\n"
        f"Description: {desc[:800]}\n"
        f"Exploitation hint: {exploit_hint[:400]}\n\n"
        f"Generate the {main_file} code."
    )
    try:
        code = llm.chat([
            Message("system", sys_prompt),
            Message("user", prompt),
        ]).strip()
    except Exception as e:
        step(f"  wrapper LLM error: {e}")
        return None, {}

    # Strip markdown fences if the LLM added them anyway
    if code.startswith("```"):
        code = "\n".join(
            ln for ln in code.splitlines()
            if not ln.startswith("```")
        ).strip()

    # Build dependency manifest and Dockerfile as strings (not files on disk)
    desc_lower = (desc + " " + code).lower()
    extra_files: dict[str, str] = {main_file: code}
    if stack == "python":
        pkgs = ["flask"]
        for pkg in _LIBRARY_PACKAGES:
            if pkg in desc_lower:
                pkgs.append(pkg)
        extra_files["requirements.txt"] = "\n".join(dict.fromkeys(pkgs))
    elif stack == "node":
        import json as _json
        pkg_name = cve_id.lower().replace("-", "_")
        extra_files["package.json"] = _json.dumps({
            "name": pkg_name, "version": "1.0.0",
            "dependencies": {"express": "^4.18.0"}})
    elif stack == "go":
        extra_files["go.mod"] = "module wrapper\n\ngo 1.22\n"
    elif stack == "java":
        extra_files["pom.xml"] = _SPRING_POM_XML
    elif stack == "ruby":
        # Same minimal-manifest level as the go/java branches above (this LLM-prompted
        # path is already the last-resort fallback behind the deterministic wrapper
        # templates): Sinatra for the HTTP server, the LLM's own generated code supplies
        # whatever `require` the vulnerable gem needs -- bundler will fail loudly if
        # that gem isn't declared, same failure mode Go/Java already accept here.
        extra_files["Gemfile"] = "source 'https://rubygems.org'\ngem 'sinatra'\n"
    elif stack == "php":
        # Minimal composer.json so `composer install` has something to work with when the
        # LLM's generated code requires a package via vendor/autoload.php -- same
        # last-resort-fallback level as the go.mod/Gemfile branches above: an empty
        # "require" is valid composer.json, composer install just does nothing if the
        # LLM's code didn't actually need any package (many PHP CVEs are core-language
        # bugs, not a specific Composer dependency).
        import json as _json
        extra_files["composer.json"] = _json.dumps({"require": {}})

    dockerfile = _WRAPPER_DOCKERFILES.get(stack, _WRAPPER_DOCKERFILES["python"])
    # Inject into llm_notes so verifiers build from these files via _bootstrap_generic_lab
    llm_notes["dockerfile_body"] = dockerfile
    llm_notes["extra_files"] = extra_files
    step(f"  wrapper LLM: {stack} — Dockerfile + {len(extra_files)} archivo(s) "
         f"inyectados en llm_notes para los verificadores")
    return None, {}


# ── Web investigation stage ───────────────────────────────────────────────────

def _run_web_stage(cve_id: str, cve_info, llm_notes: dict,
                   result: ChainResult, step: Callable,
                   budget_s: float, config=None, llm=None, fast_llm=None,
                   lang: str = "es",
                   skip_source_download: bool = False,
                   hints: Optional[dict] = None) -> Any:
    """Full web CVE investigation. Returns the Investigation object."""
    t = _t()
    _banner(step, f"[5/8] WEB INVESTIGATION — {cve_id}")

    is_gap = getattr(cve_info, "is_gap", True) if cve_info else True
    step(f"  modo: {'HUECO (sin PoC público)' if is_gap else 'PoC público encontrado'}")

    # ── Compose lab: multi-container (nginx + app) for proxy-class CVEs ─────────
    compose_lab_url = None
    _compose_tmpdir = tempfile.mkdtemp(prefix="bo_compose_")
    if _needs_compose_lab(cve_info, llm_notes):
        step("  COMPOSE LAB detectado — levantando nginx + app para CVE de proxy…")
        result.add_step("compose_detection", "ok", "multi-container lab needed")
        compose_lab_url = _generate_compose_lab(
            cve_id, cve_info, llm_notes, _compose_tmpdir, step, llm=llm)
        if compose_lab_url:
            if config is None:
                config = {}
            elif not isinstance(config, dict):
                config = {k: getattr(config, k)
                          for k in dir(config)
                          if not k.startswith("_") and not callable(getattr(config, k, None))}
            else:
                config = dict(config)
            config["target_url"] = compose_lab_url
            step(f"  compose lab listo: {compose_lab_url}")
            result.add_step("compose_lab", "ok", compose_lab_url)
        else:
            step("  compose lab falló — continuando con lab simple")
            result.add_step("compose_lab", "warn", "generation failed")

    # ── Library CVE detection: generate wrapper app as the target ─────────────
    # Two paths trigger the wrapper:
    # 1. _is_library_cve: conservative generic check (no endpoint, not a CMS)
    # 2. _detect_deterministic_wrapper: a known library wrapper exists (safe even when
    #    endpoint is already set, since compose_lab_url check prevents WP/CMS false positives)
    wrapper_container = None
    _src_for_wrapper = getattr(cve_info, "source_dir", "") or ""
    _det_wrapper = _detect_deterministic_wrapper(cve_info, _src_for_wrapper)
    if not compose_lab_url and (
        _is_library_cve(cve_info, llm_notes) or bool(_det_wrapper)
    ):
        step("  LIBRARY CVE detectado — inyectando Dockerfile/archivos del wrapper en llm_notes…")
        result.add_step("library_detection", "ok",
                        "wrapper app needed — no direct HTTP endpoint on library")
        import tempfile as _tf
        wrapper_tmpdir = _tf.mkdtemp(prefix="bo_wrapper_")
        # _generate_wrapper_app now injects dockerfile_body/extra_files into llm_notes
        # (no URL returned — verifiers build their own container from those files)
        _wrapper_url_unused, wrapper_meta = _generate_wrapper_app(
            cve_id, cve_info, llm_notes, wrapper_tmpdir, step, llm=llm,
            source_dir=_src_for_wrapper)
        wrapper_injected = bool(llm_notes.get("dockerfile_body"))
        if wrapper_injected:
            result.add_step("wrapper_app", "ok",
                            f"dockerfile_body injected ({len(llm_notes['dockerfile_body'])} chars)")
            # Wire deterministic wrapper endpoint/param hints into llm_notes
            # so verifiers (SSTI, path-traversal, etc.) know where to probe
            if wrapper_meta:
                # Deterministic wrappers define canonical endpoints — always set them
                # (overrides any stale endpoint from a previous LLM hypothesis)
                if wrapper_meta.get("endpoint"):
                    # Only override endpoint if analyst hasn't locked it
                    if not llm_notes.get("analyst_endpoint_lock"):
                        llm_notes["endpoint"] = wrapper_meta["endpoint"]
                if wrapper_meta.get("param"):
                    extra = wrapper_meta.get("extra_params", {})
                    # Only set default parameters if analyst hasn't provided payload values
                    _analyst_params = llm_notes.get("parameters") or {}
                    _param_key = wrapper_meta["param"]
                    _has_payload = bool(_analyst_params.get(_param_key))
                    if not _has_payload:
                        llm_notes["parameters"] = {_param_key: "", **extra}
                    elif extra:
                        # Merge extra params but keep analyst's payload
                        for _k, _v in extra.items():
                            _analyst_params.setdefault(_k, _v)
                elif wrapper_meta.get("extra_params") and not llm_notes.get("parameters"):
                    llm_notes["parameters"] = wrapper_meta["extra_params"]
                if wrapper_meta.get("path_traversal_prefix"):
                    llm_notes["path_traversal_prefix"] = wrapper_meta["path_traversal_prefix"]
                if wrapper_meta.get("path_traversal_prefix_alt"):
                    llm_notes.setdefault("path_traversal_prefix_alt",
                                         wrapper_meta["path_traversal_prefix_alt"])
                # Deterministic wrappers embed the exact canary — always override confirm_string
                if wrapper_meta.get("confirm_string"):
                    llm_notes["confirm_string"] = wrapper_meta["confirm_string"]
                # Deterministic wrappers can specify required custom headers (e.g. bypass headers)
                if wrapper_meta.get("custom_headers"):
                    _existing_hdrs = llm_notes.get("custom_headers") or {}
                    _existing_hdrs.update(wrapper_meta["custom_headers"])
                    llm_notes["custom_headers"] = _existing_hdrs
                # Wire bypass_header/bypass_value for auth-bypass/header-bypass labs
                if wrapper_meta.get("bypass_header") and not llm_notes.get("bypass_header"):
                    llm_notes["bypass_header"] = wrapper_meta["bypass_header"]
                if wrapper_meta.get("bypass_value") and not llm_notes.get("bypass_value"):
                    llm_notes["bypass_value"] = wrapper_meta["bypass_value"]
        else:
            step("  wrapper app falló — continuando sin lab propio")
            result.add_step("wrapper_app", "warn", "generation failed")

    # ── C15: Fallback endpoint fuzzing when precheck blocks with low confidence ──
    # If the investigation will likely be blocked by a high-confidence precheck
    # skip, try a quick 10-endpoint probe to find the real endpoint before giving up.
    # This runs BEFORE investigate_cve so it can patch llm_notes["endpoint"] in-place.
    _c15_base_url = getattr(config, "target_url", None) if config else None
    if not _c15_base_url and not skip_source_download:
        try:
            _c15_fuzz_candidates: list[str] = []
            # 1. alt_endpoints from LLM notes
            for _ae in (llm_notes.get("alt_endpoints") or [])[:5]:
                ep = _ae.get("endpoint") if isinstance(_ae, dict) else str(_ae)
                if ep:
                    _c15_fuzz_candidates.append(ep)
            # 2. cve_lessons known-good endpoints for this stack
            try:
                from .cve_lessons import get_lessons
                _c15_stack = llm_notes.get("tech", llm_notes.get("docker_image", ""))
                _c15_lessons = get_lessons(_c15_stack or cve_id)
                for _les in (_c15_lessons or [])[:3]:
                    _ep = _les.get("endpoint") if isinstance(_les, dict) else ""
                    if _ep and _ep not in _c15_fuzz_candidates:
                        _c15_fuzz_candidates.append(_ep)
            except Exception:
                pass
            # 3. Generic common REST paths
            _c15_fuzz_candidates += ["/api/v1", "/api", "/rest", "/graphql",
                                      "/.well-known/security.txt"]
            # Quick reachability probe — just find which are live (HTTP 2xx)
            _c15_live: list[str] = []
            if _c15_fuzz_candidates:
                import requests as _rq_c15
                _c15_sess = _rq_c15.Session()
                _c15_sess.headers["User-Agent"] = "binoracle/probe"
                _c15_base = "http://localhost"  # will be overridden when base_url known
                step(f"  [C15] endpoint fuzz: probando {len(_c15_fuzz_candidates[:10])} candidatos...")
                for _ep in _c15_fuzz_candidates[:10]:
                    try:
                        _ep_url = (_c15_base.rstrip("/") + "/" + _ep.lstrip("/"))
                        _r = _c15_sess.get(_ep_url, timeout=3, allow_redirects=False)
                        if _r.status_code in (200, 201, 202, 204):
                            _c15_live.append(_ep)
                    except Exception:
                        pass
            if _c15_live:
                step(f"  [C15] endpoint fuzz encontró {len(_c15_live)} endpoints vivos: "
                     f"{_c15_live[:3]} — actualizando hipótesis")
                llm_notes["endpoint"] = _c15_live[0]
                result.evidence["c15_fuzz_live"] = _c15_live
        except Exception:
            pass

    try:
        from .cve_agent import investigate_cve
        inv = investigate_cve(
            cve_id=cve_id,
            config=config,
            llm=llm,
            fast_llm=fast_llm,
            on_step=step,
            lang=lang,
            budget_s=budget_s,
            use_cache=False,
            skip_source_download=skip_source_download,
            hints=hints or None,
        )
        _dv = getattr(inv, "dynamic_verify", None)
        result.verified = (getattr(inv, "verified", False) or
                           bool(_dv and getattr(_dv, "verified", False)))
        result.findings = getattr(inv, "findings", [])
        result.inv      = inv
        status = "VERIFICADO" if result.verified else "no confirmado"
        step(f"  resultado: {status}")

        # Persist source_dir in evidence for Stage 4c source grep
        _sf = getattr(inv, "source_fetch", {}) or {}
        _sf = _sf if isinstance(_sf, dict) else {}
        _lp = str(_sf.get("local_path", "") or "")
        if _lp and os.path.isdir(_lp) and "source_dir" not in result.evidence:
            result.evidence["source_dir"] = _lp

        # Semantic response body analysis — extract additional signals from
        # any response body captured in evidence (stack traces, credentials, etc.)
        _body_to_analyze = ""
        for _ev_key in ("respuesta_cuerpo_recorte", "exploit_response", "body_snippet",
                        "listener_log_recorte"):
            _ev_body = getattr(inv, "evidence", {}) or {}
            _ev_body = _ev_body if isinstance(_ev_body, dict) else {}
            _candidate = _ev_body.get(_ev_key, "")
            if isinstance(_candidate, str) and len(_candidate) > 20:
                _body_to_analyze = _candidate
                break
        if not _body_to_analyze:
            # Try result.evidence too
            for _ev_key in ("respuesta_cuerpo_recorte", "exploit_response"):
                _candidate = result.evidence.get(_ev_key, "")
                if isinstance(_candidate, str) and len(_candidate) > 20:
                    _body_to_analyze = _candidate
                    break

        if _body_to_analyze:
            _body_analysis = _analyze_response_body(
                _body_to_analyze, llm_notes.get("vuln_class", ""))
            if _body_analysis["findings"]:
                result.evidence["response_body_analysis"] = _body_analysis
                _found_names = [f[1] for f in _body_analysis["findings"]]
                step(f"  respuesta semántica: {', '.join(_found_names[:3])}")
                # Apply confidence bonus
                result.engine_confidence = min(
                    1.0, result.engine_confidence + _body_analysis["confidence_bonus"])
                # Tag impact class in evidence
                result.evidence["impact_class"] = _body_analysis["impact_class"]
                if _body_analysis["severity_upgrade"]:
                    step(f"  impacto actualizado: {_body_analysis['impact_class']}")

        result.add_step("web_investigation", "ok",
                        f"verified={result.verified} findings={len(result.findings)}",
                        elapsed=t())
        return inv
    except Exception as e:
        _tb = traceback.format_exc()
        result.add_step("web_investigation", "error", str(e)[:120])
        step(f"  error: {e}")
        # traceback.format_exc() lists OUTER frames first and the deepest frame --
        # the one that actually raised, plus the exception line itself -- LAST.
        # Truncating with [:800] kept only the outer call chain and threw away
        # the one line that actually explains the crash. Found live investigating
        # CVE-2020-35846 (Cockpit CMS): the logged traceback ended mid-argument-list
        # of the OUTER call with no deepest frame or exception line at all, making
        # a real 'str' object has no attribute 'get' crash undiagnosable from the
        # log alone. Keep the tail instead, where the useful frame actually is.
        step(f"  traceback: {_tb[-1800:]}")
        # Bug real confirmado reinvestigando CVE-2026-25495 (campana 2026-12-06): esta
        # traceback solo llegaba al callback `step()` en vivo (stdout/log de la corrida), y
        # nunca se guardaba en ningun campo estructurado de `result` -- el JSON/MD del informe
        # final solo conservaba `str(e)[:120]` en el step "web_investigation". Para CUALQUIER
        # crash futuro en esta etapa (no solo este CVE), eso deja el informe guardado sin forma
        # de diagnosticar la causa real una vez terminada la corrida en vivo (exactamente lo que
        # paso aqui: la nota de campana tuvo que clasificar el bloqueador como "sin diagnosticar"
        # por falta de esa traza). Se persiste la cola de la traceback en `result.evidence` --
        # serializado igual que el resto de evidence en _save_chain_to_history/_save_checkpoint y
        # en el JSON de salida de la CLI -- sin tocar el renderizado de steps en Markdown
        # (linea 2849 sigue usando solo `s.detail`, que se mantiene corto a proposito).
        result.evidence["web_investigation_traceback"] = _tb[-4000:]
        return None
    finally:
        # Clean up wrapper container if we started one
        if wrapper_container:
            try:
                import subprocess
                subprocess.run(
                    ["docker", "stop", wrapper_container],
                    capture_output=True, timeout=15,
                )
                step(f"  wrapper container {wrapper_container} detenido")
            except Exception:
                pass


# ── Enrich stage ──────────────────────────────────────────────────────────────

_VULN_CLASS_TO_CWE: dict[str, str] = {
    "sqli":                   "CWE-89",
    "sql-injection":          "CWE-89",
    "xss":                    "CWE-79",
    "reflected-xss":          "CWE-79",
    "stored-xss":             "CWE-79",
    "lfi":                    "CWE-22",
    "path-traversal":         "CWE-22",
    "ssrf":                   "CWE-918",
    "rce":                    "CWE-78",
    "command-injection":      "CWE-78",
    "missing-authorization":  "CWE-862",
    "auth-bypass":            "CWE-287",
    "authentication-bypass":  "CWE-287",
    "broken-access-control":  "CWE-284",
    "idor":                   "CWE-639",
    "ssti":                   "CWE-1336",
    "deserialization":        "CWE-502",
    "open-redirect":          "CWE-601",
    "csrf":                   "CWE-352",
    "prototype-pollution":    "CWE-1321",
    "mass-assignment":        "CWE-915",
    "cors-misconfiguration":  "CWE-346",
    "race-condition":         "CWE-362",
    "toctou":                 "CWE-367",
    "weak-crypto":            "CWE-328",
    "insecure-hashing":       "CWE-328",
    "jwt-bypass":             "CWE-347",
    "graphql-injection":      "CWE-89",
    "xxe":                    "CWE-611",
    "xml-injection":          "CWE-611",
    "ldap-injection":         "CWE-90",
    "xpath-injection":        "CWE-643",
    "nosql-injection":        "CWE-943",
    "nosqli":                 "CWE-943",
    "template-injection":     "CWE-1336",
    "server-side-template-injection": "CWE-1336",
    "weak-password-hash":     "CWE-916",
    "insecure-randomness":    "CWE-338",
    "clickjacking":           "CWE-1021",
    "subdomain-takeover":     "CWE-1021",
    "info-disclosure":        "CWE-200",
    "information-disclosure": "CWE-200",
}

# CWE → OWASP Top 10 2021 category mapping
# Source: https://owasp.org/www-project-top-ten/ (A01-A10 2021)
_CWE_TO_OWASP_2021: dict[str, str] = {
    "CWE-22":  "A01:2021 – Broken Access Control",
    "CWE-200": "A01:2021 – Broken Access Control",
    "CWE-284": "A01:2021 – Broken Access Control",
    "CWE-285": "A01:2021 – Broken Access Control",
    "CWE-287": "A01:2021 – Broken Access Control",
    "CWE-862": "A01:2021 – Broken Access Control",
    "CWE-863": "A01:2021 – Broken Access Control",
    "CWE-idor": "A01:2021 – Broken Access Control",
    "CWE-312": "A02:2021 – Cryptographic Failures",
    "CWE-326": "A02:2021 – Cryptographic Failures",
    "CWE-327": "A02:2021 – Cryptographic Failures",
    "CWE-328": "A02:2021 – Cryptographic Failures",
    "CWE-759": "A02:2021 – Cryptographic Failures",
    "CWE-89":  "A03:2021 – Injection",
    "CWE-78":  "A03:2021 – Injection",
    "CWE-77":  "A03:2021 – Injection",
    "CWE-79":  "A03:2021 – Injection",
    "CWE-917": "A03:2021 – Injection",
    "CWE-943": "A03:2021 – Injection",
    "CWE-611": "A03:2021 – Injection",  # XXE
    "CWE-918": "A10:2021 – Server-Side Request Forgery (SSRF)",
    "CWE-502": "A08:2021 – Software and Data Integrity Failures",  # Deserialization
    "CWE-915": "A03:2021 – Injection",  # Mass assignment
    "CWE-1321": "A03:2021 – Injection",  # Prototype pollution
    "CWE-384": "A07:2021 – Identification and Authentication Failures",
    "CWE-434": "A03:2021 – Injection",   # Unrestricted file upload
    "CWE-352": "A01:2021 – Broken Access Control",   # CSRF
    "CWE-601": "A01:2021 – Broken Access Control",   # Open redirect
    "CWE-94":  "A03:2021 – Injection",   # Code injection / SSTI
    "CWE-134": "A03:2021 – Injection",   # Format string
    "CWE-362": "A04:2021 – Insecure Design",  # Race condition / TOCTOU
    "CWE-400": "A04:2021 – Insecure Design",  # Uncontrolled resource consumption (DoS)
    "CWE-770": "A04:2021 – Insecure Design",  # Allocation of resources without limits
    "CWE-776": "A03:2021 – Injection",   # Billion laughs (XML)
    "CWE-693": "A05:2021 – Security Misconfiguration",  # Protection mechanism failure
    "CWE-614": "A05:2021 – Security Misconfiguration",  # Sensitive Cookie without Secure
    "CWE-1004": "A05:2021 – Security Misconfiguration", # Sensitive Cookie without HttpOnly
    "CWE-209": "A09:2021 – Security Logging and Monitoring Failures",  # Error detail disclosure
    "CWE-532": "A09:2021 – Security Logging and Monitoring Failures",  # Sensitive info in logs
}


def _run_enrich_stage(result: ChainResult, step: Callable, llm=None, lang: str = "es"):
    t = _t()
    _banner(step, "[6/8] ENRICH — CVSS auto + CWE + resumen ejecutivo")

    # Always map vuln_class → CWE even without findings
    _vuln_class_key = (
        (result.evidence or {}).get("vuln_class") or
        result.cve_class or
        (result.inv and getattr(result.inv, "vuln_class", "")) or ""
    ).lower().replace("_", "-")
    _cwe = _VULN_CLASS_TO_CWE.get(_vuln_class_key, "")
    if not _cwe:
        # Try stripping trailing qualifiers: "sqli_confirmed" → "sqli"
        _base_vc = _vuln_class_key.split("_")[0].split("-confirmed")[0]
        _cwe = _VULN_CLASS_TO_CWE.get(_base_vc, "")
    if _cwe:
        result.evidence["cwe_id"] = _cwe
        _owasp = _CWE_TO_OWASP_2021.get(_cwe, "")
        if _owasp:
            result.evidence["owasp_category"] = _owasp
        step(f"  vuln_class={_vuln_class_key!r} → {_cwe}"
             + (f" / {_owasp}" if _owasp else ""))

    if not result.findings:
        step("  sin hallazgos para enriquecer")
        result.add_step("enrich", "skip" if not _cwe else "ok",
                        f"no findings{', cwe='+_cwe if _cwe else ''}")
        return

    try:
        from .enrich import enrich_findings, auto_cvss, map_cwe
        enrich_findings(llm, result.findings, lang=lang, on_step=step)
        for f in result.findings:
            cve_est = auto_cvss(f)
            cwes    = map_cwe(f)
            step(f"  [{f.title[:40]}] CVSS~{cve_est.score} CWE={cwes[0] if cwes else '?'}")
        result.add_step("enrich", "ok",
                        f"{len(result.findings)} findings enriched", elapsed=t())
    except Exception as e:
        result.add_step("enrich", "error", str(e)[:80])


# ── Professional report stage ─────────────────────────────────────────────────

def _run_report_stage(result: ChainResult, step: Callable,
                      lang: str = "es", save: bool = True,
                      cve_info=None) -> str:
    t = _t()
    _banner(step, "[7/8] PROFESSIONAL REPORT")

    md_parts = []

    # Try the full professional generator first
    if result.inv is not None:
        try:
            from .report_generator import generate_report
            rpt = generate_report(result.inv, lang=lang)
            md  = rpt.to_markdown()
            if md.strip():
                md_parts.append(md)
                step("  report_generator: OK")
        except Exception as e:
            step(f"  report_generator: {e} — fallback to render_investigation")

    # Fallback: render_investigation
    if not md_parts and result.inv is not None:
        try:
            from .cve_agent import render_investigation
            md = render_investigation(result.inv, lang=lang)
            if md.strip():
                md_parts.append(md)
        except Exception:
            pass

    # Patch diff
    if result.patch_summary:
        md_parts.append(result.patch_summary)
    # Deep patch analysis section (when available and confident)
    _pa = result.evidence.get("patch_analysis", {})
    if _pa and _pa.get("confidence", 0) >= 0.60:
        _pa_es = lang == "es"
        _pa_hdr = "## Análisis del parche" if _pa_es else "## Patch Analysis"
        _pa_rows = [
            (_pa_hdr, ""),
            ("| Campo | Valor |" if _pa_es else "| Field | Value |", ""),
            ("|-------|-------|", ""),
        ]
        if _pa.get("vuln_function"):
            _lbl = "Función vulnerable" if _pa_es else "Vulnerable function"
            _pa_rows.append((f"| {_lbl} | `{_pa['vuln_function']}` |", ""))
        if _pa.get("vuln_file"):
            _lbl = "Archivo" if _pa_es else "File"
            _pa_rows.append((f"| {_lbl} | `{_pa['vuln_file']}` |", ""))
        if _pa.get("vuln_pattern"):
            _lbl = "Patrón vulnerable" if _pa_es else "Vuln pattern"
            _pa_rows.append((f"| {_lbl} | {_pa['vuln_pattern']} |", ""))
        if _pa.get("patch_pattern"):
            _lbl = "Fix aplicado" if _pa_es else "Fix applied"
            _pa_rows.append((f"| {_lbl} | {_pa['patch_pattern']} |", ""))
        if _pa.get("suggested_param"):
            _lbl = "Parámetro sugerido" if _pa_es else "Suggested param"
            _pa_rows.append((f"| {_lbl} | `{_pa['suggested_param']}` |", ""))
        if _pa.get("suggested_value"):
            _lbl = "Payload sugerido" if _pa_es else "Suggested payload"
            _pa_rows.append((f"| {_lbl} | `{_pa['suggested_value']}` |", ""))
        _conf_pct = f"{_pa['confidence']:.0%}"
        _lbl = "Confianza" if _pa_es else "Confidence"
        _pa_rows.append((f"| {_lbl} | {_conf_pct} |", ""))
        md_parts.append("\n".join(r[0] for r in _pa_rows))
        # Include PoC HTTP block if generated
        if _pa.get("poc_http"):
            _poc_hdr = ("### PoC HTTP (generado del diff)\n\n"
                        if _pa_es else
                        "### PoC HTTP (generated from diff)\n\n")
            md_parts.append(_poc_hdr + "```http\n" + _pa["poc_http"] + "\n```")
    # Response body analysis — semantic signals found in HTTP responses
    _rba = result.evidence.get("response_body_analysis", {})
    if _rba and _rba.get("findings"):
        _rba_es = lang == "es"
        _rba_hdr = "## Análisis semántico del cuerpo de respuesta" if _rba_es else "## Response Body Semantic Analysis"
        _rba_lines = [_rba_hdr, ""]
        _rba_ic = _rba.get("impact_class", "")
        if _rba_ic:
            _lbl = "Clase de impacto observada" if _rba_es else "Observed impact class"
            _rba_lines.append(f"**{_lbl}:** `{_rba_ic}`")
        _rba_bonus = _rba.get("confidence_bonus", 0)
        if _rba_bonus:
            _lbl = "Bonus de confianza aplicado" if _rba_es else "Confidence bonus applied"
            _rba_lines.append(f"**{_lbl}:** +{_rba_bonus:.0%}")
        _rba_lines.append("")
        _fnd_hdr = "| Patrón | Descripción |" if _rba_es else "| Pattern | Description |"
        _rba_lines.append(_fnd_hdr)
        _rba_lines.append("|--------|-------------|")
        for _fname, _fdesc in _rba["findings"][:8]:
            _rba_lines.append(f"| `{_fname}` | {_fdesc} |")
        md_parts.append("\n".join(_rba_lines))

    # GraphQL schema probe results
    _gql = result.evidence.get("graphql_schema", {})
    if _gql and (_gql.get("queries") or _gql.get("mutations")):
        _gql_es = lang == "es"
        _gql_hdr = "## Esquema GraphQL descubierto" if _gql_es else "## GraphQL Schema Discovery"
        _gql_lines = [_gql_hdr, ""]
        if _gql.get("queries"):
            _lbl = "Queries" if not _gql_es else "Queries disponibles"
            _gql_lines.append(f"**{_lbl}:** {', '.join(_gql['queries'][:10])}")
        if _gql.get("mutations"):
            _lbl = "Mutations" if not _gql_es else "Mutations disponibles"
            _gql_lines.append(f"**{_lbl}:** {', '.join(_gql['mutations'][:10])}")
        if _gql.get("sensitive_fields"):
            _lbl = "Campos sensibles detectados" if _gql_es else "Sensitive fields detected"
            _gql_lines.append(f"**{_lbl}:** {', '.join(_gql['sensitive_fields'][:8])}")
        if _gql.get("lfi_ssrf_candidates"):
            _lbl = "Candidatos LFI/SSRF (args de ruta/URL)" if _gql_es else "LFI/SSRF candidates (path/url args)"
            _gql_lines.append(f"**{_lbl}:** {', '.join(_gql['lfi_ssrf_candidates'][:6])}")
        if _gql.get("auth_required_queries"):
            _lbl = "Queries con autenticación" if _gql_es else "Auth-gated queries"
            _gql_lines.append(f"**{_lbl}:** {', '.join(_gql['auth_required_queries'][:5])}")
        md_parts.append("\n".join(_gql_lines))

    # SSRF cloud metadata escalation results
    _ssrf_esc = result.evidence.get("ssrf_cloud_escalation", {})
    if _ssrf_esc and (_ssrf_esc.get("has_credentials") or _ssrf_esc.get("cloud_responses")):
        _ssrf_es = lang == "es"
        _ssrf_hdr = "## Escalado SSRF → Metadatos Cloud" if _ssrf_es else "## SSRF Cloud Metadata Escalation"
        _ssrf_lines = [_ssrf_hdr, ""]
        if _ssrf_esc.get("has_credentials"):
            _lbl = "CREDENCIALES EXPUESTAS" if _ssrf_es else "CREDENTIALS EXPOSED"
            _ssrf_lines.append(f"**{_lbl}** — el SSRF permitió acceder a metadatos de credenciales cloud")
        for _cloud_resp in (_ssrf_esc.get("cloud_responses") or [])[:5]:
            _ssrf_lines.append(f"- `{_cloud_resp.get('provider','?')}` {_cloud_resp.get('url','?')}: "
                               f"HTTP {_cloud_resp.get('status','?')} "
                               f"({_cloud_resp.get('type','?')})")
        md_parts.append("\n".join(_ssrf_lines))

    # YWH writeup reference (when auto-generated)
    _ywh = result.evidence.get("ywh_writeup", {})
    if _ywh and _ywh.get("title"):
        _ywh_es = lang == "es"
        _ywh_hdr = "## Borrador YesWeHack" if _ywh_es else "## YesWeHack Draft"
        _ywh_file = _ywh.get("file", "")
        _ywh_note = (f"Reporte estructurado generado en `{_ywh_file}`" if _ywh_file else
                     "Reporte estructurado disponible en `evidence['ywh_writeup']`")
        _ywh_note_en = (f"Structured report saved to `{_ywh_file}`" if _ywh_file else
                        "Structured report available in `evidence['ywh_writeup']`")
        _ywh_lines = [
            _ywh_hdr, "",
            f"**Título:** {_ywh['title']}" if _ywh_es else f"**Title:** {_ywh['title']}",
            f"**Severidad:** {_ywh.get('severity','?')}" if _ywh_es else f"**Severity:** {_ywh.get('severity','?')}",
            (_ywh_note if _ywh_es else _ywh_note_en),
        ]
        md_parts.append("\n".join(_ywh_lines))

    # Visual evidence (screenshots) from the binary/memory-CVE auto-lab
    # (_capture_binary_verify_screenshot) -- result.inv stays None for this path, so
    # generate_report/render_investigation above never ran and never rendered the
    # inv.verified_evidence["screenshots"] section a web CVE gets; this is the equivalent
    # section for the binary path, same embed mechanism (base64 PNG data URI).
    _bin_shots = (result.evidence or {}).get("screenshots") or []
    if _bin_shots:
        _bs_es = lang == "es"
        _bs_lines = ["## " + ("Evidencia visual (capturas)" if _bs_es else
                              "Visual evidence (screenshots)"), ""]
        for _sh in _bin_shots:
            _cap = _sh.get("caption_es" if _bs_es else "caption_en") or ""
            _png = _sh.get("png_b64")
            if not _png:
                continue
            _bs_lines.append(f"_{_cap}_")
            _bs_lines.append(f"![evidencia](data:image/png;base64,{_png})")
        if len(_bs_lines) > 2:
            md_parts.append("\n".join(_bs_lines))

    # Mitigation bypass
    if result.mitigation_report:
        md_parts.append(result.mitigation_report)
    # Chain execution log (includes CVSS table + timeline)
    md_parts.append(_render_chain_log(result, lang, cve_info=cve_info))

    full_md = "\n\n---\n\n".join(md_parts)

    if save and full_md:
        try:
            report_dir = os.path.join(os.path.expanduser("~"), ".binoracle", "reports")
            os.makedirs(report_dir, exist_ok=True)
            path = os.path.join(report_dir, f"{result.cve_id}.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(full_md)
            result.report_path = path
            step(f"  informe guardado: {path}")
        except Exception as e:
            step(f"  no se pudo guardar: {e}")

    result.add_step("report", "ok", result.report_path, elapsed=t())
    return full_md


def _render_cvss_table(result: ChainResult, cve_info, lang: str = "es") -> str:
    """Render a CVSS breakdown table when score data is available."""
    if not result.cvss_score:
        return ""
    es = lang == "es"
    score = result.cvss_score
    severity = (result.cvss_severity or "").upper() or "N/A"
    # Try to get vector from cve_info
    vector = ""
    if cve_info:
        vector = (getattr(cve_info, "cvss_vector", "") or
                  getattr(cve_info, "cvss3_vector", "") or
                  (cve_info.get("cvss_vector") if isinstance(cve_info, dict) else "") or "")
    # Parse impact metrics from vector if present (AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
    impact = ""
    if vector:
        parts = {seg.split(":")[0]: seg.split(":")[1]
                 for seg in vector.split("/") if ":" in seg}
        c = parts.get("C", "?")
        i = parts.get("I", "?")
        a = parts.get("A", "?")
        impact = f"C:{c} I:{i} A:{a}"

    hdr = "## " + ("Severidad CVSS" if es else "CVSS Severity")
    rows = [hdr, "",
            "| Métrica | Valor |" if es else "| Metric | Value |",
            "|---------|-------|",
            f"| Score | **{score}** ({severity}) |"]
    if vector:
        rows.append(f"| Vector | `{vector}` |")
    if impact:
        rows.append(f"| Impacto CIA | {impact} |")
    return "\n".join(rows)


def _render_timeline(result: ChainResult, lang: str = "es") -> str:
    """Render an investigation timeline table from result.steps."""
    if not result.steps:
        return ""
    es = lang == "es"
    hdr = "## " + ("Timeline de investigación" if es else "Investigation Timeline")
    rows = [hdr, "",
            "| Etapa | Estado | Duración |" if es else "| Stage | Status | Duration |",
            "|-------|--------|----------|"]
    for s in result.steps:
        # 'verified' tambien es un estado de EXITO (ver add_step("binary_auto_lab",
        # "verified", ...)) -- confirmado en vivo (CVE-2025-14957, WebAssembly Binaryen): un
        # CVE verificado al 98% de confianza, con un crash real confirmado, mostraba este
        # paso con el icono de FALLO (solo "ok" caia en la rama de exito, "verified" caia
        # por defecto en la de fallo) -- contradiciendo el veredicto real justo al lado, en
        # el propio texto del detalle ("crash via build-from-source + negative control").
        icon = "✓" if s.status in ("ok", "verified") else ("⊘" if s.status == "skip" else
               "⚠" if s.status == "warn" else "✗")
        rows.append(f"| `{s.name}` | {icon} {s.status} | {s.elapsed:.1f}s |")
    rows.append(f"| **Total** | | **{result.elapsed_s:.1f}s** |")
    return "\n".join(rows)


def _render_chain_log(result: ChainResult, lang: str = "es",
                      cve_info=None) -> str:
    es = lang == "es"
    parts = []

    # CVSS table
    cvss_table = _render_cvss_table(result, cve_info, lang)
    if cvss_table:
        parts.append(cvss_table)

    # Main log
    hdr = "## " + ("Ejecución autónoma — log" if es else "Autonomous execution log")
    out = [hdr, f"\n- **CVE**: `{result.cve_id}`"]
    if result.cvss_score:
        out.append(f"- **CVSS**: {result.cvss_score} ({result.cvss_severity})")
    if result.epss_score is not None:
        _epss_pct_str = (f"{result.epss_pct:.0f}th percentil"
                         if result.epss_pct is not None else "")
        _epss_pct_part = f" ({_epss_pct_str})" if _epss_pct_str else ""
        out.append(f"- **EPSS**: {result.epss_score:.1%}{_epss_pct_part}")
    if result.in_cisa_kev:
        out.append("- **CISA KEV**: SÍ — EXPLOTADA ACTIVAMENTE")
    _cwe_id = result.evidence.get("cwe_id", "")
    if _cwe_id:
        out.append(f"- **CWE**: [{_cwe_id}](https://cwe.mitre.org/data/definitions/"
                   f"{_cwe_id.replace('CWE-','')}.html)")
    _owasp_cat = result.evidence.get("owasp_category", "")
    if _owasp_cat:
        out.append(f"- **OWASP**: {_owasp_cat}")
    # OSV packages: show affected package name + fixed version when available
    _osv_pkgs = result.evidence.get("osv_packages", [])
    if _osv_pkgs:
        out.append(f"- **Paquetes OSV**: {'; '.join(_osv_pkgs[:2])}")
    out.append(f"- **Risk**: {result.risk_label}")
    # Exploitation urgency signal — only shown when signals exceed thresholds
    _epss_val = result.epss_score or 0.0
    _epss_pct_val = result.epss_pct or 0.0
    if result.in_cisa_kev:
        out.append("- **Urgencia**: ACTIVAMENTE EXPLOTADA (CISA KEV) — parchear inmediatamente")
    elif _epss_val >= 0.90:
        out.append(f"- **Urgencia**: EXPLOTACIÓN MUY PROBABLE ({_epss_val:.0%} EPSS) — "
                   f"mayor probabilidad de explotación que el {_epss_pct_val:.0f}% de CVEs")
    elif _epss_val >= 0.60:
        out.append(f"- **Urgencia**: EXPLOTACIÓN PROBABLE ({_epss_val:.0%} EPSS, "
                   f"percentil {_epss_pct_val:.0f})")
    out.append(f"- **Verificado**: {'SÍ ✓' if result.verified else 'NO ✗'}")
    _conf_pct = int(result.engine_confidence * 100)
    _conf_level = ("ALTO" if result.engine_confidence >= 0.80 else
                   "MEDIO" if result.engine_confidence >= 0.50 else "BAJO")
    _conf_basis = ("verificado dinámicamente" if result.verified else "hipótesis LLM") if es else \
                  ("dynamically verified" if result.verified else "LLM hypothesis only")
    out.append(f"- **{'Confianza del motor' if es else 'Engine confidence'}**: "
               f"{_conf_pct}% ({_conf_level}) · {_conf_basis}")
    out.append(f"- **Tiempo total**: {result.elapsed_s:.1f}s\n")

    # Diagnosis block: when not verified, explain why and suggest next steps
    if not result.verified:
        _diag_items = []
        # Look at failed steps for clues
        _failed_steps = [s for s in result.steps if s.status in ("fail", "error")]
        for _fs in _failed_steps[:3]:
            if "403" in _fs.detail:
                _diag_items.append("endpoint responde 403 — el payload no eludió la autorización")
            elif "404" in _fs.detail:
                _diag_items.append("endpoint responde 404 — ruta no encontrada en esta versión")
            elif "timeout" in _fs.detail.lower():
                _diag_items.append("timeout del contenedor — el lab no arrancó correctamente")
            elif "container" in _fs.detail.lower() or "docker" in _fs.detail.lower():
                _diag_items.append("fallo de infraestructura Docker — revisar logs del contenedor")
            elif "confirm_string" in _fs.detail.lower() or "wrong_body" in _fs.detail.lower():
                _diag_items.append("endpoint accesible pero confirm_string no presente — "
                                   "revisar respuesta real del servidor")
        # Check if precheck blocked
        _prec = next((s for s in result.steps if "precheck" in s.name), None)
        if _prec and _prec.status == "fail":
            _diag_items.append(f"precheck bloqueó el lab: {_prec.detail[:80]}")
        # Check if autofuzz ran but found nothing
        _fuzz = next((s for s in result.steps if "autofuzz" in s.name), None)
        if _fuzz and _fuzz.status == "fail":
            _diag_items.append("fuzzing de parámetros no encontró injection point — "
                                "prueba BINORACLE_FUZZ=1 con más presupuesto")
        if result.cve_class == "unknown":
            _diag_items.append("clase de vulnerabilidad desconocida — el LLM no pudo clasificarla")
        if result.error:
            _diag_items.append(f"error: {result.error[:100]}")
        # Next steps
        _next = []
        if any("403" in d or "autorización" in d for d in _diag_items):
            _next.append("intentar bypass alternativo: `X-Forwarded-For: 127.0.0.1`, "
                         "`X-Real-IP: 127.0.0.1`, o `Authorization: Bearer <token>`")
        if any("404" in d or "ruta" in d for d in _diag_items):
            _next.append("verificar endpoint en el código fuente: `grep -r 'api/v' --include='*.py'`")
        if any("confirm_string" in d or "wrong_body" in d for d in _diag_items):
            _next.append("ajustar confirm_string o inspeccionar la respuesta real del lab")
        if any("docker" in d.lower() or "contenedor" in d.lower() for d in _diag_items):
            _next.append("revisar `docker ps` y `docker logs bo_lab_*` para diagnóstico")

        # Add fix_class-specific next steps from patch diff analysis
        _pa_diag = result.evidence.get("patch_analysis") or {}
        _fc_diag = _pa_diag.get("fix_class", "")
        _vfn_diag = _pa_diag.get("vuln_function", "")
        _conf_diag = float(_pa_diag.get("confidence", 0))
        if _fc_diag and _conf_diag >= 0.60:
            _FC_NEXT_STEPS = {
                "sqli": f"inyectar en función {_vfn_diag!r}: parámetro `{_pa_diag.get('suggested_param','?')}` con payload SQLi clásico",
                "nosqli": f"probar operador MongoDB `{{\"$gt\": \"\"}}` en parámetro `{_pa_diag.get('suggested_param','?')}` (p.ej. username/password en JSON body)",
                "xss": f"inyectar `<script>alert(1)</script>` en parámetro `{_pa_diag.get('suggested_param','?')}` sin encoding",
                "ssrf": f"probar URL interna: `http://169.254.169.254/latest/meta-data/` en parámetro `{_pa_diag.get('suggested_param','?')}`",
                "path_traversal": f"probar `../../../../etc/passwd` en parámetro `{_pa_diag.get('suggested_param','?')}`",
                "ssti": f"probar `{{{{7*7}}}}` en parámetro `{_pa_diag.get('suggested_param','?')}`",
                "jwt_bypass": "intentar JWT con `alg:none` o firmar con clave pública como HMAC",
                "auth_bypass": f"probar endpoint `{_pa_diag.get('vuln_file','?')}` sin cabecera de autenticación",
                "missing_auth_bypass": f"probar endpoint `{_pa_diag.get('vuln_file','?')}` sin cabecera de autenticación",
                "cors_misconfiguration": "añadir `Origin: https://evil.example.com` y verificar reflexión en `Access-Control-Allow-Origin`",
                "file_upload_bypass": "subir archivo `shell.php` con Content-Type `image/jpeg` y verificar si es accesible",
            }
            _step_hint = _FC_NEXT_STEPS.get(_fc_diag)
            if _step_hint:
                _next.append(f"[patch diff] {_step_hint}")

        if _diag_items or _next:
            out.append("\n### " + ("Diagnóstico" if es else "Diagnosis"))
            for d in _diag_items:
                out.append(f"- ⚠ {d}")
            if _next:
                out.append("\n**Próximos pasos sugeridos:**")
                for n in _next:
                    out.append(f"  - {n}")

    out.append("\n### " + ("Pasos" if es else "Steps"))
    for s in result.steps:
        # 'verified' tambien es un estado de EXITO (ver add_step("binary_auto_lab",
        # "verified", ...)) -- confirmado en vivo (CVE-2025-14957, WebAssembly Binaryen): un
        # CVE verificado al 98% de confianza, con un crash real confirmado, mostraba este
        # paso con el icono de FALLO (solo "ok" caia en la rama de exito, "verified" caia
        # por defecto en la de fallo) -- contradiciendo el veredicto real justo al lado, en
        # el propio texto del detalle ("crash via build-from-source + negative control").
        icon = "✓" if s.status in ("ok", "verified") else ("⊘" if s.status == "skip" else
               "⚠" if s.status == "warn" else "✗")
        out.append(f"- {icon} `{s.name}` — {s.detail} [{s.elapsed:.1f}s]")
    parts.append("\n".join(out))

    # Impact escalation block (missing-auth CVEs with successful escalation probe)
    _esc_data = None
    if result.evidence:
        _esc_data = result.evidence.get("impact_escalation")
    if not _esc_data and result.inv:
        # Try to find impact_escalation nested inside the verifier's evidence dict
        _vr = getattr(result.inv, "verify_result", None)
        if _vr and isinstance(getattr(_vr, "evidence", None), dict):
            _esc_data = _vr.evidence.get("impact_escalation")
    if _esc_data and isinstance(_esc_data, dict):
        _esc_hdr = "## " + ("Impacto verificado" if es else "Verified Impact")
        _esc_lines = [_esc_hdr, ""]
        _cls = _esc_data.get("impact_class", "unknown")
        _max_imp = _esc_data.get("max_impact_found", "unknown").upper()
        _summary = _esc_data.get("escalation_summary", "")
        _snippets: list = _esc_data.get("evidence_snippets", [])
        _cls_labels = {
            "credential_exposure": "Exposición de credenciales/tokens",
            "user_enumeration": "Enumeración de usuarios/emails",
            "data_enumeration": "Enumeración de datos sin autenticación",
            "unauthorized_creation": "Creación no autorizada de recursos",
            "admin_access": "Acceso no autenticado a recursos de administración",
            "unknown": "Acceso sin autenticación (impacto no clasificado)",
        }
        _esc_lines.append(f"**Clase de impacto**: {_cls_labels.get(_cls, _cls)}")
        _esc_lines.append(f"**Impacto máximo**: {_max_imp}")
        if _summary:
            _esc_lines.append(f"\n> {_summary}")
        if _snippets:
            _esc_lines.append("")
            _esc_lines.append("| Endpoint | HTTP | Vista previa de datos |"
                               if es else "| Endpoint | HTTP | Data preview |")
            _esc_lines.append("|----------|------|-----------------------|")
            for sn in _snippets[:8]:
                _url = sn.get("url", "")
                _st = sn.get("status", "?")
                _prev = (sn.get("data_preview") or "")[:80].replace("|", "\\|").replace("\n", " ")
                _esc_lines.append(f"| `{_url}` | {_st} | `{_prev}` |")
        parts.append("\n".join(_esc_lines))

    # Autofuzz evidence block
    _fuzz_ev = result.evidence.get("autofuzz") if result.evidence else None
    if _fuzz_ev and isinstance(_fuzz_ev, dict) and _fuzz_ev.get("best_param"):
        _fuzz_hdr = "## " + ("Fuzzing de parámetros" if es else "Parameter Fuzzing")
        _fuzz_lines = [_fuzz_hdr, ""]
        _fuzz_lines.append(f"**Parámetro identificado**: `{_fuzz_ev['best_param']}`")
        _fuzz_lines.append(f"**Payload**: `{_fuzz_ev.get('best_payload', '')}`")
        _fuzz_lines.append(f"**Señal**: {_fuzz_ev.get('signal', '?')} "
                           f"(confianza {int((_fuzz_ev.get('confidence') or 0)*100)}%)")
        _fuzz_lines.append(f"**Requests enviados**: {_fuzz_ev.get('requests_sent', '?')}"
                           f" | **Hits**: {_fuzz_ev.get('hits', 0)}")
        parts.append("\n".join(_fuzz_lines))

    # Mass assignment evidence block
    _ma_ev = result.evidence.get("injected_fields") if result.evidence else None
    if _ma_ev and isinstance(_ma_ev, dict) and result.evidence.get("technique") in (
            "mass-assignment", "mass-assignment-profile-update"):
        _ma_hdr = "## " + ("Mass Assignment — Campos Inyectados" if es
                            else "Mass Assignment — Injected Fields")
        _ma_lines = [_ma_hdr, ""]
        _ma_lines.append("**Técnica**: Mass Assignment (inyección de campos privilegiados)")
        _ma_ep = result.evidence.get("register_endpoint") or result.evidence.get("update_endpoint", "")
        if _ma_ep:
            _ma_lines.append(f"**Endpoint vulnerable**: `{_ma_ep}`")
        _inj = {k: v for k, v in _ma_ev.items() if str(v).lower() not in ("false", "")}
        if _inj:
            _ma_lines.append("**Campos inyectados**:")
            for _k, _v in list(_inj.items())[:6]:
                _ma_lines.append(f"  - `{_k}`: `{_v}`")
        _ma_sigs = result.evidence.get("admin_signals_found", [])
        if _ma_sigs:
            _ma_lines.append(f"**Señales admin en respuesta**: {', '.join(_ma_sigs[:4])}")
        _ma_prof = result.evidence.get("profile_verification", {})
        if _ma_prof:
            _ma_lines.append(
                f"**Verificación de perfil (GET {_ma_prof.get('endpoint', '')})**:"
                f" HTTP {_ma_prof.get('status', '?')} — señales: "
                f"{', '.join(_ma_prof.get('admin_signals', [])[:3])}")
        parts.append("\n".join(_ma_lines))

    # Differential test evidence block
    _diff_ev = result.evidence.get("differential_test") if result.evidence else None
    if _diff_ev and isinstance(_diff_ev, dict) and result.evidence.get("diff_reason"):
        _diff_hdr = "## " + ("Test diferencial (vuln vs parchado)" if es
                              else "Differential Test (vuln vs patched)")
        _diff_lines = [_diff_hdr, ""]
        _diff_lines.append("**Resultado**: CONFIRMADO DIFERENCIALMENTE")
        _diff_lines.append(f"**Razón**: {result.evidence.get('diff_reason', '')}")
        _diff_lines.append(
            f"**Versión vulnerable**: HTTP {_diff_ev.get('vuln_status')} — "
            f"`{_diff_ev.get('vuln_url', '')}`")
        _diff_lines.append(
            f"**Versión parchada**: HTTP {_diff_ev.get('patched_status')} — "
            f"`{_diff_ev.get('patched_url', '')}`")
        parts.append("\n".join(_diff_lines))

    # Patch analysis detail block (when confidence >= 0.65)
    _pa_detail = result.evidence.get("patch_analysis") or {}
    _pa_conf = float(_pa_detail.get("confidence", 0))
    if _pa_detail and _pa_conf >= 0.65:
        _pa_hdr = "## " + ("Análisis del Parche" if es else "Patch Diff Analysis")
        _pa_lines = [_pa_hdr, ""]
        _pa_lines.append("| Campo | Valor |")
        _pa_lines.append("|-------|-------|")
        if _pa_detail.get("fix_class"):
            _pa_lines.append(f"| Fix class | `{_pa_detail['fix_class']}` |")
        if _pa_detail.get("vuln_function") and _pa_detail["vuln_function"] != "?":
            _pa_lines.append(f"| Función vulnerable | `{_pa_detail['vuln_function']}` |")
        if _pa_detail.get("vuln_file") and _pa_detail["vuln_file"] != "?":
            _pa_lines.append(f"| Archivo | `{_pa_detail['vuln_file']}` |")
        if _pa_detail.get("suggested_param"):
            _pa_lines.append(f"| Parámetro sugerido | `{_pa_detail['suggested_param']}` |")
        if _pa_detail.get("suggested_value"):
            _pa_lines.append(f"| Valor/payload sugerido | `{_pa_detail['suggested_value'][:80]}` |")
        _pa_lines.append(f"| Confianza del análisis | {_pa_conf:.0%} |")
        if _pa_detail.get("patch_url"):
            _pa_url_clean = _pa_detail["patch_url"].replace(".diff", "")
            _pa_lines.append(f"| Commit del parche | [{_pa_url_clean[-40:]}]({_pa_url_clean}) |")
        if _pa_detail.get("source_hit_files"):
            _hits_str = ", ".join(f"`{h}`" for h in _pa_detail["source_hit_files"][:2])
            _pa_lines.append(f"| Confirmado en fuente | {_hits_str} |")
        if _pa_detail.get("poc_http"):
            _pa_lines.append("")
            _pa_lines.append("**Petición HTTP extraída del diff:**")
            _pa_lines.append(f"```http\n{_pa_detail['poc_http'][:600]}\n```")
        parts.append("\n".join(_pa_lines))

    # GHSA advisory cross-reference block (when GHSA IDs were found in NVD references)
    _patch_ev = result.evidence.get("patch_analysis") or {}
    _ghsa_refs: list[str] = _patch_ev.get("ghsa_ids", []) or []
    if not _ghsa_refs and cve_info:
        # Also try extracting from CVE references directly
        import re as _re_ghsa
        _refs_raw = getattr(cve_info, "references", []) or []
        for _ref in _refs_raw:
            _ref_url = _ref.get("url", "") if isinstance(_ref, dict) else str(_ref)
            _m = _re_ghsa.search(r"(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4})",
                                 _ref_url, _re_ghsa.I)
            if _m:
                _gid = _m.group(1).upper()
                if _gid not in _ghsa_refs:
                    _ghsa_refs.append(_gid)
    if _ghsa_refs:
        _ghsa_hdr = "## " + ("Referencias GHSA (advisory GitHub Security)" if es
                              else "GHSA References (GitHub Security Advisory)")
        _ghsa_lines = [_ghsa_hdr, ""]
        for _gid in _ghsa_refs[:5]:
            _ghsa_url = f"https://github.com/advisories/{_gid}"
            _ghsa_lines.append(f"- [{_gid}]({_ghsa_url})")
        parts.append("\n".join(_ghsa_lines))

    # Timeline
    timeline = _render_timeline(result, lang)
    if timeline:
        parts.append(timeline)

    return "\n\n".join(parts)


# ── Index HTML auto-update ────────────────────────────────────────────────────

def _index_path() -> str:
    """Find index.html relative to this file's project root."""
    here = os.path.dirname(os.path.abspath(__file__))
    for _ in range(5):
        candidate = os.path.join(here, "index.html")
        if os.path.isfile(candidate):
            return candidate
        here = os.path.dirname(here)
    return ""


_CVSS_COLOR = {
    "critical": "#b91c1c",
    "high":     "#d97706",
    "medium":   "#374151",
    "low":      "#374151",
    "info":     "#374151",
}

_BADGE_VERIFIED   = '<span class="badge badge-sm" style="background:#065f46">✓ Verif.</span>'
_BADGE_LLM        = '<span class="badge badge-sm" style="background:#6d28d9">LLM-razonado</span>'
_BADGE_POC        = '<span class="badge badge-sm" style="background:#1e40af">PoC publico</span>'
_BADGE_AUTH       = '<span class="badge badge-sm" style="background:#374151">authenticated</span>'
_BADGE_UNAUTH     = '<span class="badge badge-sm" style="background:#065f46">unauthenticated</span>'


def _update_index_html(result: "ChainResult", cve_info, llm_notes: dict,
                       step: Callable) -> None:
    """Add a new row for this CVE to index.html if not already present."""
    idx = _index_path()
    if not idx:
        step("  index update: index.html no encontrado")
        return

    try:
        with open(idx, "r", encoding="utf-8") as fh:
            html = fh.read()
    except Exception as e:
        step(f"  index update: lectura fallida — {e}")
        return

    # Only add dynamically verified CVEs to the index — no false positives
    if not result.verified:
        step(f"  index update: {result.cve_id} NO verificado dinámicamente — no se añade al index")
        return

    # Skip if CVE already has a row
    if result.cve_id in html:
        step(f"  index update: {result.cve_id} ya existe en index.html")
        return

    # ── Determine row number ──────────────────────────────────────────────────
    import re as _re
    nums = [int(m) for m in _re.findall(r'class="td-num">(\d+)<', html)]
    row_num = (max(nums) + 1) if nums else 1

    # ── CVE metadata ─────────────────────────────────────────────────────────
    score    = result.cvss_score or "N/A"
    severity = (result.cvss_severity or "medium").lower()
    sev_color = _CVSS_COLOR.get(severity, "#374151")
    sev_label = severity.upper()

    cve_class = (llm_notes.get("vuln_class") or result.cve_class or "unknown").lower()
    tech      = (llm_notes.get("technique") or llm_notes.get("cve_class") or cve_class).lower()
    tech      = tech.replace(" ", "-")[:40]

    # Badge: verified > PoC public > LLM-razonado
    has_poc = bool(getattr(cve_info, "poc_urls", None)) if cve_info else False
    if result.verified:
        verif_badge = _BADGE_VERIFIED
    elif has_poc:
        verif_badge = _BADGE_POC
    else:
        verif_badge = _BADGE_LLM

    # Auth badge
    auth_raw = str(llm_notes.get("auth_required", "")).lower()
    auth_badge = _BADGE_AUTH if auth_raw in ("true", "yes", "1", "authenticated") else _BADGE_UNAUTH

    # Affected component: prefer cve_info CPE vendor/product, else description keywords
    affected = ""
    if cve_info:
        cpus = getattr(cve_info, "cpe_matches", []) or []
        if cpus:
            parts = str(cpus[0]).split(":")
            if len(parts) > 4:
                affected = parts[4]
        if not affected:
            refs = getattr(cve_info, "references", []) or []
            for r in refs:
                s = str(r)
                for domain in ("github.com", "pypi.org", "npmjs.com"):
                    if domain in s:
                        seg = s.split(domain + "/")[-1].split("/")
                        if len(seg) >= 2:
                            affected = seg[1]
                            break
                if affected:
                    break
    if not affected:
        affected = result.cve_id.lower().replace("cve-", "pkg-")

    # Description: first 200 chars of CVE description
    desc_raw = (getattr(cve_info, "description", "") or result.description or "").strip()
    desc_html = desc_raw[:220].replace("<", "&lt;").replace(">", "&gt;")

    # Published date
    pub = getattr(cve_info, "published", "") or ""
    if hasattr(pub, "strftime"):
        pub = pub.strftime("%Y-%m-%d")
    else:
        pub = str(pub)[:10]

    # Data attributes
    is_gap   = "true" if not has_poc else "false"
    auth_dat = "true" if auth_raw in ("true", "yes", "1", "authenticated") else "false"
    sev_dat  = severity

    # Confidence badge
    _conf = result.engine_confidence
    if _conf >= 0.80:
        _conf_cls, _conf_lbl = "badge-conf-high", f"ALTO {int(_conf*100)}%"
    elif _conf >= 0.50:
        _conf_cls, _conf_lbl = "badge-conf-med", f"MEDIO {int(_conf*100)}%"
    else:
        _conf_cls, _conf_lbl = "badge-conf-low", f"BAJO {int(_conf*100)}%"
    conf_badge = f'<span class="badge {_conf_cls}" title="Confianza del motor">{_conf_lbl}</span>'

    # Evidence link for verified CVEs: report path + verified endpoint
    evidence_html = ""
    if result.verified:
        # Endpoint that was verified
        verified_ep = ""
        if result.inv is not None:
            ep_raw = getattr(result.inv, "endpoint", "") or ""
            if ep_raw:
                verified_ep = str(ep_raw)[:60].replace("<", "&lt;").replace(">", "&gt;")
        technique = str(llm_notes.get("technique") or cve_class).replace("<", "&lt;")[:30]
        ep_span = (f' &middot; <code title="verified endpoint">{verified_ep}</code>'
                   if verified_ep else "")
        report_link = ""
        if result.report_path:
            rp = result.report_path.replace('"', '').replace("\\", "/")
            report_link = f' &middot; <a href="file://{rp}" target="_blank" title="Ver informe">informe</a>'
        evidence_html = (
            f'<span class="badge badge-sm" style="background:#0369a1" '
            f'title="{technique}{(" · " + verified_ep) if verified_ep else ""}">'
            f'{technique}</span>{ep_span}{report_link}'
        )

    row_html = (
        f'\n<tr class="cve-row" data-cls="{cve_class}" data-sev="{sev_dat}" '
        f'data-poc="{("false" if is_gap == "true" else "true")}" '
        f'data-auth="{auth_dat}" data-gap="{is_gap}">\n'
        f'  <td class="td-num">{row_num}</td>\n'
        f'  <td class="td-cve"><code>{result.cve_id}</code></td>\n'
        f'  <td><span class="badge" style="background:{sev_color}">{score} {sev_label}</span></td>\n'
        f'  <td><span class="badge badge-sm" style="background:#374151">{cve_class}</span></td>\n'
        f'  <td><code class="tech">{tech}</code></td>\n'
        f'  <td>{verif_badge}</td>\n'
        f'  <td>{auth_badge}</td>\n'
        f'  <td>{conf_badge}</td>\n'
        f'  <td class="td-aff"><code>{affected}</code></td>\n'
        f'  <td class="td-pub">{pub}</td>\n'
        f'  <td class="td-desc">{desc_html}</td>\n'
        f'  <td class="td-links">{evidence_html}</td>\n'
        f'</tr>'
    )

    # Also update the DYN_VERIFIED JS map if verified
    if result.verified:
        dyn_marker = "const DYN_VERIFIED = {"
        if dyn_marker in html:
            html = html.replace(
                dyn_marker,
                f'{dyn_marker}\n  "{result.cve_id}": true,',
                1,
            )

    new_html = html.replace("</tbody>", row_html + "\n</tbody>", 1)

    try:
        with open(idx, "w", encoding="utf-8") as fh:
            fh.write(new_html)
        step(f"  index update: fila {row_num} añadida para {result.cve_id} "
             f"({'✓ Verif.' if result.verified else 'LLM-razonado'})")
        result.add_step("index_update", "ok", f"row={row_num}")
    except Exception as e:
        step(f"  index update: escritura fallida — {e}")
        result.add_step("index_update", "error", str(e)[:80])


# ── LLM RE-HYPOTHESIS HELPERS ─────────────────────────────────────────────────

def _extract_failure_context(result: "ChainResult", llm_notes: dict) -> dict:
    """Distil what went wrong in Stage 5 into a compact failure descriptor.

    Reads from result.evidence (populated by verifiers) and llm_notes
    (original LLM hypothesis) to decide the dominant failure reason so
    _llm_rehypothesis can build a targeted retry prompt.
    """
    status = result.evidence.get("status", 0)
    snippet = str(result.evidence.get("body_snippet", ""))[:200]

    # Map HTTP status to a symbolic failure reason
    if status == 403:
        reason = "403"
    elif status == 404:
        reason = "404"
    elif status == 0 or "timeout" in str(result.error).lower():
        reason = "timeout"
    elif "container" in str(result.error).lower() or "docker" in str(result.error).lower():
        reason = "container_crash"
    elif status and str(status).startswith("2"):
        # 2xx but nothing confirming the vuln in the body
        reason = "wrong_body"
    elif status and str(status).startswith("5"):
        reason = "server_error"
    else:
        reason = "unknown"

    # Was a precheck block the proximate cause?
    precheck_blocked = any(
        (getattr(s, "stage", "") or "").startswith("precheck")
        and getattr(s, "status", "") == "skip"
        for s in result.steps
    )

    return {
        "tried_endpoint": llm_notes.get("endpoint") or "",
        "tried_method":   llm_notes.get("http_method") or "GET",
        "tried_payload":  llm_notes.get("payload") or "",
        "response_status":  status,
        "response_snippet": snippet,
        "failure_reason":   reason,
        "precheck_blocked": precheck_blocked,
        "error_message":    result.error,
        # Real pre-attempt-validation confidence (cve_agent.py's own fast-model sanity
        # check of the ORIGINAL hypothesis, before Stage 5 ever ran) -- None when it
        # wasn't computed (fast_llm unavailable, or a non-web path that skips it).
        # Added alongside `failure_reason` rather than replacing it: failure_reason
        # still catches real infra failures (403/404/timeout) even on a hypothesis the
        # fast model approved; this score catches the opposite case (a 2xx "wrong_body"
        # whose hypothesis was ALSO already flagged as shaky before the lab even ran).
        "pre_validate_confidence": result.evidence.get("pre_validate_confidence"),
    }


def _llm_rehypothesis(
    cve_id: str,
    description: str,
    failure_ctx: dict,
    original_notes: dict,
    llm,
    step: "Callable",
    remaining_budget_s: Optional[float] = None,
    patch_diff: Optional[dict] = None,
) -> Optional[dict]:
    """Ask the LLM for a revised hypothesis given what failed in Stage 5.

    Returns a dict with the same schema as _llm_research, or None on failure.
    Only called when the LLM is available and there is budget left.

    `remaining_budget_s`: caps this call's wall-clock time to what the caller's
    OWN budget_s actually has left, instead of ollama.py's global ~300s default.
    Found live: Stage 5b's caller only gated entry on >=60s remaining, then called
    this with no override -- the call itself could still run the full ~300s,
    overshooting the caller's real remaining budget by up to ~240s and starving
    every later stage (confirmed across 3 separate investigations in one session:
    Rack, LearnPress, Joomla AcyMailing all lost their whole remaining budget to
    this single call with zero report ever produced).

    `patch_diff`: optional dict (llm_notes["patch_diff_analysis"], same shape
    fetch_wp_plugin_patch_diff/fetch_github_patch_diff/fetch_github_commit_diff
    produce) carrying the REAL unified diff of the fix commit, when one was
    downloaded earlier in the chain. The first hypothesis may have already used
    this (see cve_agent.py's _reason_poc_from_description) and still guessed
    wrong -- feeding the SAME diff again here (rather than only the failed HTTP
    attempt's prose) gives the re-hypothesis call, which may be running on the
    bigger escalation model, another concrete shot at reading the real
    endpoint/route/param instead of re-guessing from the CVE description alone.
    """
    if llm is None or not getattr(llm, "available", lambda: False)():
        return None
    try:
        from ..llm.base import Message
    except Exception:
        return None

    tried_ep  = failure_ctx.get("tried_endpoint") or ""
    tried_m   = failure_ctx.get("tried_method") or "GET"
    tried_pl  = failure_ctx.get("tried_payload") or ""
    http_st   = failure_ctx.get("response_status", 0)
    snippet   = failure_ctx.get("response_snippet", "")
    reason    = failure_ctx.get("failure_reason", "unknown")

    _vuln_cl  = original_notes.get("vuln_class", "?")
    _orig_ep  = original_notes.get("endpoint", tried_ep)
    _auth_req = original_notes.get("auth_required", "?")

    payload_line = f"\n- Payload enviado: {tried_pl}" if tried_pl else ""

    # Inject prior lessons for this stack into the prompt
    _les_hint = ""
    try:
        from .cve_lessons import detect_stack, format_lessons_for_llm
        _les_stack = detect_stack(description)
        _les_txt = format_lessons_for_llm(_les_stack, _vuln_cl, max_tokens=200)
        if _les_txt:
            _les_hint = f"\n\n{_les_txt}"
    except Exception:
        pass

    # Real patch-diff grounding, when available (same field cve_agent.py's
    # _reason_poc_from_description reads -- see its docstring for provenance).
    # If the first hypothesis was ALREADY diff-grounded and still failed, tell the
    # re-hypothesis model that explicitly so it re-reads the diff for what the first
    # pass missed instead of treating this as a from-scratch guess.
    _diff_snippet = ""
    _diff_block = ""
    if isinstance(patch_diff, dict):
        _diff_snippet = (patch_diff.get("raw_diff_snippet") or "").strip()
    if _diff_snippet:
        _diff_block = (
            f"\n\nDIFF REAL del commit/parche que arregla esta CVE "
            f"(fuente: {patch_diff.get('diff_url', 'desconocida')}):\n"
            f"```diff\n{_diff_snippet[:3000]}\n```\n"
            "El primer intento ya pudo haber usado este diff y aun asi fallo -- "
            "relee el archivo/ruta/parametro que el diff modifica antes de proponer "
            "un endpoint nuevo; no ignores el diff solo porque el primer intento fallo."
        )

    sys_prompt = (
        "Eres un investigador de explotacion para objetivos AUTORIZADOS (pentest/CTF/research). "
        "Se te da el contexto de un intento fallido de verificacion dinamica de una CVE. "
        "Tu tarea: proponer una hipotesis ALTERNATIVA con un endpoint, metodo y payload diferentes. "
        + ("Tienes el DIFF REAL del parche como evidencia -- el endpoint/parametro "
           "correctos deben venir de leer ESE diff, no de adivinar desde la descripcion. "
           if _diff_block else "")
        + "Responde SOLO con JSON valido con las mismas claves que la hipotesis original: "
        "endpoint, http_method, parameters, payload, vuln_class, auth_required, "
        "bypass_header, bypass_value, confirm_string, custom_headers. "
        "IMPORTANTE: el endpoint DEBE ser distinto de '" + tried_ep + "'. "
        "No repitas la estrategia que ya fallo."
        + _les_hint
    )

    user_msg = (
        f"CVE: {cve_id}\n"
        f"Descripcion: {description}\n\n"
        f"Clase de vulnerabilidad: {_vuln_cl}\n"
        f"Auth requerida: {_auth_req}\n\n"
        f"PRIMER INTENTO FALLIDO:\n"
        f"- Metodo + endpoint: {tried_m} {_orig_ep}"
        f"{payload_line}\n"
        f"- Respuesta: HTTP {http_st} — {snippet!r}\n"
        f"- Razon del fallo: {reason}\n"
        + _diff_block + "\n\n"
        "Proporciona una hipotesis REVISADA en JSON con la misma estructura. "
        f"Usa un endpoint DIFERENTE a: {tried_ep}"
    )

    step("  [5b] LLM re-hipotesis: consultando modelo…")
    try:
        _chat_timeout = (max(20.0, remaining_budget_s - 5.0)
                         if remaining_budget_s is not None else None)
        _messages = [Message("system", sys_prompt), Message("user", user_msg)]
        raw = llm.chat(_messages, json_mode=True, timeout=_chat_timeout)
        # High-value repair target: this IS the next hypothesis the retry loop will act on
        # after the first attempt already failed -- discarding a malformed-but-mostly-correct
        # reply here means falling all the way back to "no revised hypothesis" (giving up the
        # retry entirely) instead of recovering the endpoint/payload the model actually worked
        # out. Bounded to one extra local call (see _llm_json.parse_llm_json); reuses the same
        # timeout budget already computed above so the repair can't blow past it on its own.
        from ._llm_json import parse_llm_json
        data = parse_llm_json(
            raw, llm=llm, original_messages=_messages,
            chat_kwargs={"json_mode": True, "timeout": _chat_timeout},
        )
        if isinstance(data, dict) and data.get("endpoint"):
            return data
    except Exception as exc:
        step(f"  [5b] LLM re-hipotesis: error al parsear — {exc}")
    return None


# ── MAIN ENTRY POINT ──────────────────────────────────────────────────────────

def _run_full_chain_impl(
    cve_id:               str,
    binary:               str   = "",
    lang:                 str   = "es",
    budget_s:             float = 300.0,
    on_step:              Optional[Callable[[str], None]] = None,
    config=None,
    llm=None,
    fast_llm=None,
    save_report:          bool  = True,
    no_cache:             bool  = False,
    skip_source_download: bool  = False,
    hints:                Optional[dict] = None,
) -> ChainResult:
    """
    Cadena autónoma completa. Un investigador senior desde solo el CVE ID.

    Args:
        cve_id:      CVE identifier (e.g. "CVE-2024-1234")
        binary:      optional binary path (forces binary analysis path)
        lang:        "es" or "en"
        budget_s:    max seconds for the web investigation stage
        on_step:     progress callback(str)
        config:      binoracle config (auto-loaded if None)
        llm:         LLM backend (auto-created if None)
        save_report: save to ~/.binoracle/reports/{CVE_ID}.md
        no_cache:    force fresh investigation (bypass cache)
        hints:       optional dict of analyst hints (source_url, endpoint, http_method,
                     affected_version, vuln_class, etc.) forwarded to investigate_cve

    Returns:
        ChainResult with verified, findings, report_md, report_path, etc.
    """
    t0     = time.time()
    cve_id = cve_id.upper().strip()
    # Reject anything that isn't a well-formed CVE-ID or GHSA-* to prevent
    # path traversal when the id is used as a filename later.
    import re as _re_cve
    if not _re_cve.match(r'^(CVE-\d{4}-\d{1,7}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})$',
                         cve_id, _re_cve.IGNORECASE):
        raise ValueError(f"CVE-ID no válido: {cve_id!r}")
    step   = on_step or (lambda _m: None)
    result = ChainResult(cve_id=cve_id)

    def _budget_ok(min_s: float = 10.0) -> bool:
        """True when enough budget remains for the next stage."""
        return (time.time() - t0) < (budget_s - min_s)

    _banner(step, f"binoracle AUTO-CHAIN — {cve_id}")
    step(f"  lang={lang} budget={budget_s}s binary={'yes' if binary else 'no'}"
         + (" skip_source_download=True" if skip_source_download else ""))

    # ── Load config + LLM ─────────────────────────────────────────────────────
    if config is None:
        try:
            from ..config import load_config
            config = load_config()
        except Exception:
            config = {}
    if llm is None:
        try:
            from ..llm import make_backend
            llm = make_backend(config)
            step(f"  LLM: {getattr(llm, 'model', '?')}")
        except Exception:
            step("  LLM: no disponible (modo determinístico)")
    # Fast LLM for lightweight pre-attempt validation and grading tasks
    _fast_llm = fast_llm
    if _fast_llm is None:
        try:
            from ..llm import make_fast_backend as _mbfb2
            _fast_llm = _mbfb2(config)
        except Exception:
            pass

    # ── F30: Ollama availability watchdog ─────────────────────────────────────
    # Probe Ollama before starting; if unavailable, retry up to 3 times (15s).
    # Uses 15s (not 60s) because Ollama is local: if it's starting up, 15s is
    # enough; if it's genuinely down, we fail fast rather than burning budget.
    if llm is None:
        _ollama_base = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")
        _f30_wait_s = int(os.environ.get("BINORACLE_OLLAMA_RETRY_S", "15"))
        _ollama_retries = 0
        while _ollama_retries < 3:
            try:
                import urllib.request as _ur30
                with _ur30.urlopen(f"{_ollama_base}/api/tags", timeout=5) as _r30:
                    if _r30.status == 200:
                        try:
                            from ..llm import make_backend
                            llm = make_backend(config)
                        except Exception:
                            pass
                        break
            except Exception:
                pass
            _ollama_retries += 1
            step(f"  [F30] Ollama no disponible — reintento {_ollama_retries}/3 en {_f30_wait_s}s…")
            time.sleep(_f30_wait_s)
        if llm is None:
            step("  [F30] Ollama no respondió tras 3 intentos — continuando sin LLM")

    # ── F27: Global timeout watchdog ──────────────────────────────────────────
    # Install signal.alarm for UNIX; on Windows/Darwin it's a no-op.
    _f27_max_s = int(os.environ.get("BINORACLE_MAX_CHAIN_S", "1500"))  # 25min default
    _f27_installed = False
    try:
        import signal as _sig
        _old_handler = None
        def _f27_handler(signum, frame):
            # La funcion no envuelve TODO su cuerpo (~1400 lineas) en try/finally -- un timeout
            # real aqui se propaga hasta el caller y salta tanto el cancelado del handler como
            # _save_chain_to_history() de mas abajo. Reindentar todo el cuerpo es demasiado
            # riesgoso para un fix quirurgico (confirmado/diferido en una sesion anterior); lo
            # que SI es seguro y de bajo riesgo es que el propio handler se desinstale a si
            # mismo ANTES de lanzar la excepcion, en vez de depender solo de que la siguiente
            # llamada a signal.alarm() cancele la pendiente (funciona por las semanticas POSIX,
            # pero deja la senal SIGALRM apuntando a este handler hasta esa siguiente llamada).
            try:
                _sig.alarm(0)
                if _old_handler is not None:
                    _sig.signal(_sig.SIGALRM, _old_handler)
            except Exception:
                pass
            # F27 fix (2026-12-11): dos problemas confirmados en vivo con el gap de arriba.
            # (1) Si el TimeoutError se propaga limpio, salta _save_chain_to_history(result)
            #     del final de la funcion -- todo el progreso/evidencia acumulado en `result`
            #     (closure variable, visible aqui) se pierde sin persistirse nunca.
            # (2) Peor: TimeoutError es subclase de Exception, y esta funcion tiene muchos
            #     bloques `except Exception: pass` -- si la alarma salta dentro de uno de
            #     esos, la excepcion se traga en silencio y la investigacion sigue corriendo
            #     sin alarma rearmada (ya se hizo alarm(0) arriba), derrotando el presupuesto
            #     de tiempo sin dejar rastro.
            # Fix minimo: guardar `result` ahora mismo (best-effort, _save_chain_to_history ya
            # es idempotente/overwrite por cve_id, así que el guardado normal del final -- si
            # se alcanza -- simplemente sobreescribe con datos mas completos) y marcar
            # result.timed_out=True ANTES de lanzar, para que el registro persistido diga la
            # verdad sobre el timeout incluso si el TimeoutError se traga mas abajo.
            try:
                result.timed_out = True
                _save_chain_to_history(result)
            except Exception:
                pass
            raise TimeoutError(f"[F27] run_full_chain exceeded {_f27_max_s}s — aborting")
        _old_handler = _sig.signal(_sig.SIGALRM, _f27_handler)
        _sig.alarm(_f27_max_s)
        _f27_installed = True
    except (AttributeError, OSError, ValueError):
        pass  # Windows / worker threads (ValueError: signal only works in main thread)

    # ── Checkpoint resume ─────────────────────────────────────────────────────
    # If a previous run was interrupted (timeout, crash) and a checkpoint was
    # saved within the last 24h, restore what we know and skip completed stages.
    # INVALIDATION: if the analyst updated the batch JSON (endpoint/params/cmds),
    # the checkpoint's notes_hash will differ → discard so new config is used.
    llm_notes: dict = {}
    _ckpt = _load_checkpoint(cve_id) if not no_cache else None
    if _ckpt and hints and _ckpt.get("notes_hash"):
        _current_hash = _llm_notes_hash(hints)
        if _ckpt["notes_hash"] != _current_hash:
            step(f"  checkpoint descartado — config actualizada (hash: {_ckpt['notes_hash']!r} → {_current_hash!r})")
            _ckpt = None
    if _ckpt:
        step(f"  checkpoint encontrado (stage={_ckpt.get('last_stage', '?')}, "
             f"{int(time.time() - _ckpt.get('saved_at', 0))/60:.0f}min atrás) — reanudando")
        # Restore cheap state
        result.cve_class   = _ckpt.get("cve_class", "")
        result.cvss_score  = _ckpt.get("cvss_score")
        result.cvss_severity = _ckpt.get("cvss_severity", "")
        result.epss_score  = _ckpt.get("epss_score")
        result.risk_label  = _ckpt.get("risk_label", "")
        result.description = _ckpt.get("description", "")
        result.error       = _ckpt.get("error", "")
        result.patch_summary = _ckpt.get("patch_summary", "")
        result.evidence.update(_ckpt.get("evidence", {}))
        llm_notes = _ckpt.get("llm_notes", {})
        for _s in _ckpt.get("steps", []):
            result.add_step(_s["name"], _s["status"], _s.get("detail", ""),
                            _s.get("elapsed", 0.0))
        result.add_step("checkpoint_resume", "ok",
                        f"restored from stage={_ckpt.get('last_stage', '?')}")

    # ── Stage 1: Intelligence ─────────────────────────────────────────────────
    # Skip if already completed in checkpoint
    if _ckpt and _ckpt.get("last_stage", "") not in ("", "start"):
        step("  [1/8] intelligence: restaurado del checkpoint — omitido")
        # Still need cve_info for later stages
        try:
            from .cvelookup import fetch_cve
            cve_info = fetch_cve(cve_id)
        except Exception:
            cve_info = None
    else:
        cve_info = _gather_intelligence(cve_id, result, step)
        _save_checkpoint(result, llm_notes, "intelligence")

    # ── Stage 2: LLM Hypothesis ───────────────────────────────────────────────
    _banner(step, "[2/8] LLM HYPOTHESIS")
    # llm_notes may already be populated from checkpoint resume above.
    # Only regenerate if empty (checkpoint didn't have them).
    if not llm_notes:
        llm_notes = {}
    if llm and result.description and not llm_notes.get("vuln_class"):
        try:
            from .cve_agent import _llm_research  # type: ignore

            # Build context prefix: stack lessons + patch signals → better LLM hypothesis
            _llm_ctx_lines = []
            try:
                from .cve_lessons import detect_stack, format_lessons_for_llm
                _stage2_stack = detect_stack(result.description)
                _stage2_lessons = format_lessons_for_llm(_stage2_stack, max_tokens=250)
                if _stage2_lessons:
                    _llm_ctx_lines.append(_stage2_lessons)
            except Exception:
                pass
            # Seed from patch info if available from Stage 1 (NVD references)
            _early_patch = result.evidence.get("patch_analysis", {})
            if _early_patch.get("fix_class") and _early_patch["fix_class"] != "unknown":
                _fc = _early_patch["fix_class"]
                # fix_class → endpoint hunting hints for the LLM
                _FC_EP_HINTS: dict[str, str] = {
                    "sqli": "busca endpoints con parámetros de búsqueda/filtrado/paginación",
                    "xss": "busca endpoints que reflejan input en HTML/JSON sin sanitizar",
                    "ssti": "busca endpoints con renderizado de templates dinámicos",
                    "command_injection": "busca endpoints que llaman a comandos del sistema",
                    "path_traversal": "busca endpoints que leen archivos con path de usuario",
                    "open_redirect": "busca endpoints con parámetros redirect/return/url/next",
                    "missing_auth_bypass": "busca endpoints que modifican recursos sin auth",
                    "auth_bypass": "busca endpoints de autenticación o perfil de usuario",
                    "ssrf": "busca endpoints que realizan peticiones HTTP a URLs externas",
                    "jwt_bypass": "busca endpoints de autenticación o endpoints con JWT",
                    "cors_misconfiguration": "busca endpoints con cabecera Origin en respuesta",
                    "file_upload_bypass": "busca endpoints que aceptan uploads de archivos",
                    "insecure_deserialization": "busca endpoints que deserializan datos del usuario",
                }
                _ep_hint = _FC_EP_HINTS.get(_fc, "")
                _hint_str = f" — {_ep_hint}" if _ep_hint else ""
                _llm_ctx_lines.append(
                    f"[SEÑAL DE PATCH DIFF] clase={_fc}{_hint_str} "
                    f"func={_early_patch.get('vuln_function','?')} "
                    f"param={_early_patch.get('suggested_param','?')}"
                )
            # OSV.dev lookup: get affected package/version ranges (best-effort, 6s timeout)
            # Provides package name and ecosystem (npm/PyPI/Go/Maven/etc.) for LLM context
            try:
                import json as _jj
                _osv_url = f"https://api.osv.dev/v1/vulns/{cve_id}"
                _osv_raw = _download(_osv_url, timeout=6)
                if _osv_raw:
                    _osv = _jj.loads(_osv_raw)
                    _osv_affects: list[str] = []
                    for _aff in (_osv.get("affected") or [])[:3]:
                        _pkg = _aff.get("package", {})
                        _eco = _pkg.get("ecosystem", "")
                        _pname = _pkg.get("name", "")
                        _ranges = _aff.get("ranges") or []
                        _fixed = ""
                        for _rng in _ranges:
                            for _ev in _rng.get("events", []):
                                if "fixed" in _ev:
                                    _fixed = _ev["fixed"]
                                    break
                        if _pname:
                            _osv_affects.append(
                                f"{_eco}:{_pname}"
                                + (f" fixed={_fixed}" if _fixed else "")
                            )
                    if _osv_affects:
                        _llm_ctx_lines.append(
                            "[OSV] paquetes afectados: " + "; ".join(_osv_affects)
                        )
                    # Store in result evidence for later use (report, lessons)
                    if _osv_affects:
                        result.evidence.setdefault("osv_packages", _osv_affects)
            except Exception:
                pass
            _extra_ctx = "\n\n".join(_llm_ctx_lines) if _llm_ctx_lines else ""

            llm_notes = _llm_research(llm, cve_id, result.description,
                                       extra_context=_extra_ctx) or {}
            vc = llm_notes.get("vuln_class", "?")
            endpoint = llm_notes.get("endpoint", "?")
            step(f"  clase={vc}, endpoint={endpoint}, "
                 f"auth={llm_notes.get('auth_required','?')}")

            # Multi-hypothesis: ask LLM for ranked alternative endpoints/params
            # Only when LLM gave us at least one hypothesis and there are budget seconds left
            _mh_prompt = (
                f"CVE: {cve_id}\nDescription: {result.description[:800]}\n"
                f"Primary hypothesis: class={vc}, endpoint={endpoint}, "
                f"param={llm_notes.get('param', 'unknown')}\n\n"
                f"List up to 3 ALTERNATIVE endpoint/parameter combinations that could also "
                f"be vulnerable, ranked by probability. Format as JSON array:\n"
                f'[{{"endpoint":"/api/foo","param":"id","reason":"...","score":0.7}}, ...]\n'
                f"Only include alternatives different from the primary. "
                f"Return empty array [] if no good alternatives."
            )
            try:
                _mh_response = llm.generate(prompt=_mh_prompt,
                                             max_tokens=300, temperature=0.3)
                _mh_text = (_mh_response or {}).get("response", "") or ""
                # Extract JSON array from response
                _mh_match = re.search(r'\[.*\]', _mh_text, re.DOTALL)
                if _mh_match:
                    import json as _json_mh
                    _alternatives = _json_mh.loads(_mh_match.group(0))
                    if isinstance(_alternatives, list) and _alternatives:
                        # Store as alt_endpoints — the verifier can try these after primary fails
                        llm_notes["alt_endpoints"] = [
                            {"endpoint": a.get("endpoint", ""),
                             "param": a.get("param", ""),
                             "score": float(a.get("score", 0.5)),
                             "reason": a.get("reason", "")}
                            for a in _alternatives[:3]
                            if isinstance(a, dict) and a.get("endpoint")
                        ]
                        # G34: re-rank alternatives using patch_analysis.vuln_function
                        # as tiebreaker — bump score of alts that mention the patched function
                        _pa_vf = str(result.evidence.get("patch_analysis", {})
                                     .get("vuln_function") or "").lower()
                        if _pa_vf:
                            for _alt in llm_notes["alt_endpoints"]:
                                ep_lower = _alt.get("endpoint", "").lower()
                                reason_lower = _alt.get("reason", "").lower()
                                if _pa_vf in ep_lower or _pa_vf in reason_lower:
                                    _alt["score"] = min(1.0, float(_alt["score"]) + 0.15)
                            llm_notes["alt_endpoints"].sort(
                                key=lambda a: float(a.get("score", 0.5)), reverse=True)
                        step(f"  multi-hypothesis: {len(llm_notes['alt_endpoints'])} "
                             f"alternativas — "
                             f"{[a['endpoint'] for a in llm_notes['alt_endpoints']]}")
            except Exception:
                pass  # multi-hypothesis is best-effort

            result.add_step("llm_hypothesis", "ok",
                            f"class={vc} auth={llm_notes.get('auth_required')} "
                            f"alts={len(llm_notes.get('alt_endpoints', []))}")
        except Exception as e:
            step(f"  hypothesis error: {e}")
            result.add_step("llm_hypothesis", "skip", str(e)[:80])
    else:
        step("  sin LLM o sin descripción — modo determinístico")
        result.add_step("llm_hypothesis", "skip", "no LLM")

    # ── Analyst hints pre-merge ───────────────────────────────────────────────
    # Apply hints to llm_notes NOW so that library/compose/classification checks
    # (Stages 2.5-5) use the analyst-provided endpoint and other facts.
    # Without this, _is_library_cve fires when endpoint=? and "library" appears
    # in LLM-generated strategy text, causing a spurious Node.js wrapper launch.
    if hints:
        _hint_premerge = {k: v for k, v in hints.items() if v is not None}
        llm_notes.update(_hint_premerge)

    # ── Stage 2.5: Correlation — seed llm_notes from adjacent CVEs ──────────
    # Runs after LLM hypothesis so we can boost/validate what the LLM said.
    # Only seeds fields the LLM left empty (never overwrites a confident LLM answer).
    _corr_project = ""
    if cve_info:
        # Try cpe_matches vendor, then package refs, then description keywords
        _cpus = getattr(cve_info, "cpe_matches", []) or []
        if _cpus:
            _parts = str(_cpus[0]).split(":")
            if len(_parts) > 4:
                _corr_project = _parts[4]
        if not _corr_project:
            _refs = getattr(cve_info, "references", []) or []
            for _r in _refs:
                _s = str(_r)
                for _dom in ("github.com", "pypi.org", "npmjs.com"):
                    if _dom in _s:
                        _seg = _s.split(_dom + "/")[-1].split("/")
                        if len(_seg) >= 2:
                            _corr_project = _seg[1]
                            break
                if _corr_project:
                    break
    # Also try package_name from llm_notes
    if not _corr_project:
        _corr_project = (llm_notes.get("package_name") or
                         llm_notes.get("component") or "")
    if _corr_project:
        try:
            from .cve_correlation import find_correlated_cves
            _corr = find_correlated_cves(
                cve_id=cve_id,
                project_name=_corr_project,
                pkg_version=llm_notes.get("vulnerable_version", ""),
                endpoint=llm_notes.get("endpoint", ""),
                vuln_class=llm_notes.get("vuln_class", ""),
            )
            if _corr.best_hint and _corr.best_hint.relevance >= 0.70:
                _bh = _corr.best_hint
                step(f"  [2.5] correlación: {_bh.source_cve} "
                     f"(rel={_bh.relevance:.2f}) → "
                     f"endpoint={_bh.endpoint_pattern!r} "
                     f"bypass={_bh.bypass_header!r}")
                result.evidence["correlation_hint"] = {
                    "source_cve": _bh.source_cve,
                    "endpoint_pattern": _bh.endpoint_pattern,
                    "bypass_header": _bh.bypass_header,
                    "bypass_value": _bh.bypass_value,
                    "relevance": _bh.relevance,
                }
                result.add_step("correlation", "ok",
                                 f"{_bh.source_cve} rel={_bh.relevance:.2f}")
                # Seed only empty fields — never overwrite a confident LLM answer
                if not llm_notes.get("bypass_header") and _bh.bypass_header:
                    llm_notes["bypass_header"] = _bh.bypass_header
                    llm_notes["bypass_value"] = _bh.bypass_value
                if not llm_notes.get("endpoint") and _bh.endpoint_pattern:
                    llm_notes["endpoint"] = _bh.endpoint_pattern
                if not llm_notes.get("confirm_string") and _bh.confirm_string:
                    llm_notes["confirm_string"] = _bh.confirm_string

                # Re-rank alt_endpoints using historical endpoint similarity
                if llm_notes.get("alt_endpoints"):
                    try:
                        from .cve_correlation import rank_alt_endpoints_by_history
                        _reranked = rank_alt_endpoints_by_history(
                            llm_notes["alt_endpoints"],
                            project_name=_corr_project,
                            vuln_class=llm_notes.get("vuln_class", ""),
                        )
                        if _reranked:
                            llm_notes["alt_endpoints"] = _reranked
                            step(f"  [2.5] alt endpoints re-rankeados: "
                                 f"{[a['endpoint'] for a in _reranked[:2]]}")
                    except Exception:
                        pass
            else:
                result.add_step("correlation", "skip", _corr.reasoning[:60])
        except Exception as _ce:
            step(f"  [2.5] correlación: error: {_ce}")
            result.add_step("correlation", "error", str(_ce)[:60])

    # ── Stage 2.5b: CVE similarity — seed from previously-verified exploits ──
    # Uses cve_similarity.find_similar to look up CVEs we CONFIRMED in Docker labs
    # and whose exploit structure (function/param/class/CWE) matches the new CVE.
    # Only seeds empty llm_notes fields — analyst data always wins.
    try:
        from .cve_similarity import find_similar as _find_similar
        _sim_cves = _find_similar(
            cve_id=cve_id,
            vuln_function=llm_notes.get("vuln_function", ""),
            param=(llm_notes.get("sqli_param") or llm_notes.get("path_param")
                   or llm_notes.get("ssrf_param") or llm_notes.get("inject_param") or ""),
            vuln_class=llm_notes.get("vuln_class", ""),
            package=llm_notes.get("package_name", ""),
            cwe=(getattr(cve_info, "cwe", "") or ""),
            min_score=0.45,
            max_results=2,
        )
        if _sim_cves:
            _sc0 = _sim_cves[0]
            step(f"  [2.5b] similar verified CVE: {_sc0['cve_id']} "
                 f"(score={_sc0['score']}) class={_sc0.get('vuln_class','')} "
                 f"ep={_sc0.get('poc_endpoint','?')!r}")
            # Seed only empty fields
            if not llm_notes.get("endpoint") and _sc0.get("poc_endpoint"):
                llm_notes["endpoint"] = _sc0["poc_endpoint"]
                step(f"    → endpoint seeded from {_sc0['cve_id']}")
            if not llm_notes.get("http_method") and _sc0.get("http_method"):
                llm_notes["http_method"] = _sc0["http_method"]
            if not llm_notes.get("confirm_string") and _sc0.get("confirm_string"):
                llm_notes["confirm_string"] = _sc0["confirm_string"]
                step(f"    → confirm_string seeded from {_sc0['cve_id']}")
            result.evidence["similarity_hint"] = {
                "source_cve": _sc0["cve_id"],
                "score": _sc0["score"],
                "vuln_class": _sc0.get("vuln_class", ""),
                "seeded_fields": [k for k in ("endpoint", "http_method", "confirm_string")
                                  if _sc0.get(k)],
            }
    except Exception:
        pass

    # ── Stage 2.6: NVD-description endpoint extractor ────────────────────────
    # When Stage 2 (LLM) produced no endpoint and no source, try extracting them
    # from the raw NVD description using simple regex patterns. This is a last-resort
    # fallback — it costs nothing and fixes many "ep=?" cases that reach Stage 5 blind.
    if not binary and not llm_notes.get("endpoint"):
        _nvd_desc = (getattr(cve_info, "description", "") or "")
        if _nvd_desc:
            import re as _re_26
            # WP REST endpoints: /wp-json/namespace/v1/path
            _m_wpjson = _re_26.search(r'(/wp-json/[a-zA-Z0-9_/-]+(?:/v\d+)?/[a-zA-Z0-9_/-]+)',
                                      _nvd_desc)
            # admin-ajax.php action= (keep action value for param detection)
            _m_ajax = _re_26.search(r'(admin-ajax\.php)', _nvd_desc, _re_26.I)
            # generic /wp-admin/... endpoint
            _m_wpadmin = _re_26.search(r'(/wp-admin/[a-zA-Z0-9_/.-]+\.php)', _nvd_desc, _re_26.I)
            # generic /api/v1/... REST path
            _m_api = _re_26.search(r'(/api(?:/v\d+)?/[a-zA-Z0-9_/-]{3,})', _nvd_desc)
            # WP plugin PHP files: mention of "plugin_name/file.php" or "file.php" with leading slash
            _m_wpphp = _re_26.search(
                r'\b((?:wp-content/plugins/[a-zA-Z0-9_-]+/[a-zA-Z0-9_/-]+\.php'
                r'|/?[a-zA-Z0-9_-]+_(?:downloader|handler|upload|download|export|import|ajax)'
                r'(?:_[a-zA-Z0-9_]+)?\.php))',
                _nvd_desc, _re_26.I)
            # explicit .php filename mentioned like "via foo_bar.php"
            _m_viaphp = _re_26.search(r'\bvia\s+([a-zA-Z0-9_-]+\.php)', _nvd_desc, _re_26.I)
            _ep_from_desc = None
            if _m_wpjson:
                _ep_from_desc = _m_wpjson.group(1)
            elif _m_wpadmin:
                _ep_from_desc = _m_wpadmin.group(1)
            elif _m_wpphp:
                _raw = _m_wpphp.group(1)
                _ep_from_desc = _raw if _raw.startswith("/") else f"/{_raw}"
            elif _m_viaphp:
                _ep_from_desc = f"/{_m_viaphp.group(1)}"
            elif _m_ajax:
                _ep_from_desc = "admin-ajax.php"
            elif _m_api:
                _ep_from_desc = _m_api.group(1)
            if _ep_from_desc:
                llm_notes["endpoint"] = _ep_from_desc
                step(f"  [2.6] endpoint extraído de descripción NVD: {_ep_from_desc}")
                result.add_step("endpoint_extract", "ok", _ep_from_desc)

        # ── Stage 2.6b: WP AJAX action + parameter extractor ─────────────────────
        # Pattern: "via the 'X' parameter of the 'Y' action" (NVD/Wordfence descriptions)
        # → endpoint=/wp-admin/admin-ajax.php, parameters={action: Y, X: ""}
        _nvd_desc = (getattr(cve_info, "description", "") or "")
        if _nvd_desc and not (llm_notes.get("parameters") or {}) and not llm_notes.get("endpoint"):
            import re as _re_26b
            # Pattern 1: "via the 'PARAM' parameter of the 'ACTION' action"
            _m_wp_action = _re_26b.search(
                r"""via\s+(?:the\s+)?['"]([a-zA-Z0-9_-]+)['"]\s+parameter\s+"""
                r"""of\s+(?:the\s+)?['"]([a-zA-Z0-9_-]+)['"]\s+action""",
                _nvd_desc, _re_26b.I)
            # Pattern 2: "via the ACTION action's PARAM parameter"
            _m_wp_action2 = _re_26b.search(
                r"""via\s+(?:the\s+)?['"]([a-zA-Z0-9_-]+)['"]\s+action(?:'s|'s)?\s+"""
                r"""['"]([a-zA-Z0-9_-]+)['"]\s+parameter""",
                _nvd_desc, _re_26b.I)
            if _m_wp_action:
                _wp_param = _m_wp_action.group(1)
                _wp_action_name = _m_wp_action.group(2)
            elif _m_wp_action2:
                _wp_action_name = _m_wp_action2.group(1)
                _wp_param = _m_wp_action2.group(2)
            else:
                _wp_param = _wp_action_name = ""
            if _wp_param and _wp_action_name:
                llm_notes["endpoint"] = "/wp-admin/admin-ajax.php"
                llm_notes["parameters"] = {"action": _wp_action_name, _wp_param: ""}
                step(f"  [2.6b] AJAX endpoint extraído: action={_wp_action_name} param={_wp_param}")
                result.add_step("endpoint_extract_ajax", "ok",
                                f"action={_wp_action_name}&{_wp_param}=")

    # ── Stage 2.7: WP plugin REST endpoint inference ─────────────────────────
    # When no endpoint still: infer /wp-json/<slug>/v1 from the plugin source slug
    # and common REST path patterns. Free heuristic — a later 404 just means no match.
    if not binary and not llm_notes.get("endpoint"):
        _slug_27 = ""
        _src_27 = (llm_notes.get("source") or "").strip().lower()
        # source is often the WP.org slug (e.g. "advanced-file-manager")
        if _src_27 and "/" not in _src_27 and "." not in _src_27:
            _slug_27 = _src_27.replace("_", "-")
        elif "/" in _src_27:
            # github URL — take last path segment as slug
            _slug_27 = _src_27.rstrip("/").split("/")[-1].replace("_", "-")
        if _slug_27:
            # Common REST namespaces: plugin-slug/v1 or plugin-slug/v2
            _ns_27 = _slug_27.replace("-", "_")  # WP uses underscores in namespaces too
            _inferred_ep = f"/wp-json/{_slug_27}/v1"
            llm_notes.setdefault("endpoint_candidates", [])
            if isinstance(llm_notes["endpoint_candidates"], list):
                llm_notes["endpoint_candidates"] += [
                    f"/wp-json/{_slug_27}/v1",
                    f"/wp-json/{_ns_27}/v1",
                    f"/wp-json/{_slug_27}/v2",
                ]
            step(f"  [2.7] endpoint REST WP inferido del slug '{_slug_27}': {_inferred_ep}")

    # ── Stage 3: Classify ─────────────────────────────────────────────────────
    _banner(step, "[3/8] CLASSIFY")
    if binary:
        result.cve_class = "binary"
    else:
        result.cve_class = _classify(cve_info, llm_notes)
        # Auto-learn: if classified as non-web but description hints at web, ask LLM
        # to extract the missing technology keyword and patch _WEB_SIGNALS automatically.
        if result.cve_class in ("binary", "native", "unknown"):
            if _auto_learn_web_signal(cve_info, llm_notes, llm, step):
                result.cve_class = _classify(cve_info, llm_notes)
                step(f"  CVE class (tras auto-learn): {result.cve_class}")
    step(f"  CVE class: {result.cve_class}")
    result.add_step("classify", "ok", result.cve_class)

    # Normalize vuln_class from LLM output to canonical short form used by
    # verifiers, _BUILDERS, and blockers throughout the pipeline.
    _VC_NORMALIZE = {
        "sql-injection": "sqli", "sql injection": "sqli",
        "remote-code-execution": "rce", "remote code execution": "rce",
        "code-injection": "rce", "php-code-execution": "rce",
        "arbitrary-code-execution": "rce",
        "os-command-injection": "command-injection",
        "command injection": "command-injection",
        "cross-site-scripting": "xss", "cross site scripting": "xss",
        "reflected-xss": "xss", "stored-xss": "xss", "dom-xss": "xss",
        "server-side-request-forgery": "ssrf",
        "local-file-inclusion": "path-traversal", "lfi": "path-traversal",
        "directory-traversal": "path-traversal", "path traversal": "path-traversal",
        "arbitrary-file-upload": "arbitrary-file-upload",  # keep canonical
        "unrestricted-file-upload": "arbitrary-file-upload",
        "file upload": "arbitrary-file-upload",
        "broken-access-control": "missing-authorization",
        "broken access control": "missing-authorization",
        "insecure-direct-object-reference": "idor",
        "authentication-bypass": "auth-bypass", "authentication bypass": "auth-bypass",
        "xml-external-entity": "xxe", "xml external entity": "xxe",
        "server-side-template-injection": "ssti",
        "cross-site-request-forgery": "csrf",
        "open redirect": "open-redirect",
        "time-of-check-time-of-use": "toctou",
        "race condition": "toctou", "race-condition": "toctou",
        "insecure-deserialization": "deserialization",
        "unauthorized-access": "missing-authorization",
        "unauthorized-modification": "missing-authorization",
        "unauthorized-read": "missing-authorization",
        "improper-access-control": "missing-authorization",
        "insufficient-authorization": "missing-authorization",
        "arbitrary-file-read": "path-traversal",
        "arbitrary-file-write": "arbitrary-file-upload",
        "sensitive-info-exposure": "information-disclosure",
        "sensitive-data-exposure": "information-disclosure",
        "data-exposure": "information-disclosure", "info-leak": "information-disclosure",
        "privilege-escalation": "missing-authorization",
        "vertical-privilege-escalation": "missing-authorization",
        "horizontal-privilege-escalation": "idor",
        "php-object-injection": "deserialization",
        "account-takeover": "auth-bypass",
    }
    _vc_raw = (llm_notes.get("vuln_class") or "").strip().lower()
    if _vc_raw and _vc_raw in _VC_NORMALIZE:
        llm_notes["vuln_class"] = _VC_NORMALIZE[_vc_raw]
        step(f"  vuln_class normalizado: '{_vc_raw}' → '{llm_notes['vuln_class']}'")

    # Description-driven class override: when LLM misidentified the mechanism vs impact.
    # E.g. "arbitrary file creation via SSRF" is an upload class, not pure SSRF.
    _nvd_desc_classify = (getattr(cve_info, "description", "") or "").lower()
    _vc_current = (llm_notes.get("vuln_class") or "").lower()
    if _vc_current in ("ssrf", "request-forgery") and any(
        kw in _nvd_desc_classify for kw in
        ("arbitrary file creation", "arbitrary file write", "file type validation",
         "unrestricted upload", "file upload")
    ):
        llm_notes["vuln_class"] = "arbitrary-file-upload"
        step("  [3] class override: ssrf → arbitrary-file-upload (descripción indica creación de fichero, no SSRF puro)")
    elif _vc_current == "ssrf" and "code execution" in _nvd_desc_classify and "upload" not in _nvd_desc_classify:
        pass  # keep ssrf+rce as ssrf if no file upload angle
    # "Missing authorization + file download/SSRF" → arbitrary-file-upload
    if _vc_current in ("missing-authorization", "broken-access-control") and any(
        kw in _nvd_desc_classify for kw in
        ("arbitrary file creation", "arbitrary file write", "arbitrary files")
    ):
        llm_notes["vuln_class"] = "arbitrary-file-upload"
        step("  [3] class override: missing-auth → arbitrary-file-upload (creación arbitraria de ficheros)")

    _save_checkpoint(result, llm_notes, "classify")

    # ── Stage 4: Patch diff ───────────────────────────────────────────────────
    with tempfile.TemporaryDirectory(prefix="bo_chain_") as tmpdir:
        if cve_info:
            result.patch_summary = _run_patch_stage(
                cve_id, cve_info, result, step, tmpdir)

        # Stage 4b: Deep source-level patch analysis — extract vuln pattern + PoC seeds
        # Uses raw_patch_text (the actual git diff) not the rendered markdown summary
        _raw_pt = result.evidence.get("raw_patch_text", "")
        if _raw_pt and len(_raw_pt) > 100:
            # Make the raw diff available under the SAME shared key cve_agent.py's
            # HUECO hypothesis builder (_reason_poc_from_description) and Stage 5b's
            # _llm_rehypothesis already read (llm_notes["patch_diff_analysis"]
            # ["raw_diff_snippet"]) -- UNCONDITIONALLY, regardless of whether the
            # mechanical regex-based parser below (analyze_patch_diff) reaches its own
            # >=0.60 confidence bar. That parser only recognizes a handful of fix shapes
            # (prepare()/sanitize()/intval() calls being ADDED) and gives up on others
            # that are just as readable by an LLM -- confirmed live on CVE-2026-25495
            # (Craft CMS): the real fix REMOVES dangerous array keys with unset(), which
            # matches none of the parser's "sanitizer added" patterns, so confidence
            # stayed low and the diff -- which plainly names the vulnerable controller
            # (ElementIndexesController::elementQuery) and the exact mass-assigned
            # criteria keys (where/orderBy/select/...) -- never reached ANY downstream
            # LLM prompt, even though it was already sitting in result.evidence. This
            # is the gap: a mechanical parser's low confidence should not throw away a
            # real diff that a local LLM can still read for itself.
            if not llm_notes.get("patch_diff_analysis"):
                llm_notes["patch_diff_analysis"] = {
                    "ok": True,
                    "diff_url": result.evidence.get("patch_diff_url", ""),
                    "raw_diff_snippet": _raw_pt[:3500],
                    "changed_files": [],
                    "vuln_functions": [],
                    "fix_type": "unknown",
                }
            try:
                from .patchdiff import analyze_patch_diff
                _pdiff = analyze_patch_diff(_raw_pt)
                # Enrich (never overwrite the raw diff text) the shared key with the
                # mechanical parser's own structured read, when it was confident enough.
                if _pdiff.confidence >= 0.40 and isinstance(llm_notes.get("patch_diff_analysis"), dict):
                    _pd_shared = llm_notes["patch_diff_analysis"]
                    if _pdiff.vuln_file and _pdiff.vuln_file not in _pd_shared["changed_files"]:
                        _pd_shared["changed_files"].append(_pdiff.vuln_file)
                    if _pdiff.vuln_function and _pdiff.vuln_function not in _pd_shared["vuln_functions"]:
                        _pd_shared["vuln_functions"].append(_pdiff.vuln_function)
                    if _pdiff.fix_class and _pd_shared["fix_type"] == "unknown":
                        _pd_shared["fix_type"] = _pdiff.fix_class
                if _pdiff.confidence >= 0.60:
                    # Generate PoC HTTP request from diff analysis
                    _poc_http = ""
                    try:
                        from .patchdiff import generate_poc_from_analysis
                        _poc_http = generate_poc_from_analysis(
                            _pdiff,
                            base_url=llm_notes.get("base_url", "http://TARGET"),
                            http_method=llm_notes.get("method", "GET"),
                            auth_header="",
                        )
                    except Exception:
                        pass

                    result.evidence["patch_analysis"] = {
                        "vuln_function": _pdiff.vuln_function,
                        "vuln_file":     _pdiff.vuln_file,
                        "vuln_pattern":  _pdiff.vuln_pattern,
                        "patch_pattern": _pdiff.patch_pattern,
                        "suggested_param": _pdiff.suggested_param,
                        "suggested_value": _pdiff.suggested_value,
                        "fix_class":     _pdiff.fix_class,
                        "confidence":    _pdiff.confidence,
                        "poc_http":      _poc_http,
                        "patch_url":     result.evidence.get("patch_diff_url", ""),
                    }
                    step(f"  patch-diff: clase={_pdiff.fix_class} "
                         f"func={_pdiff.vuln_function!r} "
                         f"conf={_pdiff.confidence:.0%}"
                         + (" PoC generado" if _poc_http else ""))
                    # Seed llm_notes if LLM didn't provide them yet
                    if not llm_notes.get("parameters") and _pdiff.suggested_param:
                        llm_notes["parameters"] = {
                            _pdiff.suggested_param: _pdiff.suggested_value}
                        step(f"  patch-diff: param extraído del diff: "
                             f"{_pdiff.suggested_param!r}")
                    if not llm_notes.get("payload") and _pdiff.suggested_value:
                        llm_notes["payload"] = _pdiff.suggested_value
                        step(f"  patch-diff: payload extraído del diff: "
                             f"{_pdiff.suggested_value!r}")
                    # Override cve_class + llm vuln_class if patch diff is more precise
                    # This seeds the verifier dispatcher with the correct class when
                    # the LLM was vague ("injection", "unknown", "web") but the diff
                    # clearly shows the specific fix pattern.
                    _DIFF_TO_VULN_CLASS = {
                        "sqli":               "sqli",
                        "injection":          "sqli",
                        "xss":                "xss",
                        "auth_bypass":        "missing-authorization",
                        "missing_auth_bypass": "missing-authorization",
                        "ssti":               "ssti",
                        "lfi":                "lfi",
                        "rce":                "rce",
                        "ssrf":               "ssrf",
                        "open_redirect":      "open-redirect",
                        "csrf":               "csrf",
                        "deserialization":    "deserialization",
                        "path_traversal":     "path-traversal",
                        "cors_misconfiguration": "cors-misconfiguration",
                        "mass_assignment":    "mass-assignment",
                        "command_injection":  "rce",
                        "jwt_bypass":         "jwt-bypass",
                        "xml_injection":      "xxe",
                        "nosqli":             "nosql-injection",
                        "file_upload_bypass": "file-upload",
                        "insecure_deserialization": "deserialization",
                        "race_condition":     "race-condition",
                        "weak_crypto":        "broken-cryptography",
                        "prototype_pollution": "prototype-pollution",
                        "graphql_injection":  "graphql-injection",
                        "zip_slip":           "zip-slip",
                        "el_injection":       "el-injection",
                        "expression_language": "el-injection",
                        "http_smuggling":     "http-smuggling",
                        "request_smuggling":  "http-smuggling",
                        "redos":              "redos",
                        "account_takeover":   "account-takeover",
                    }
                    _mapped_vc = _DIFF_TO_VULN_CLASS.get(_pdiff.fix_class, "")
                    # Gap real (confirmado en vivo con CVE-2026-128242 / actix-web): este
                    # override no comprobaba `_pdiff.confidence` en absoluto -- cualquier
                    # clase mapeada, aunque viniera del fallback mas debil de
                    # `_classify_fix()` en patchdiff.py (0.65, dispara solo con que una
                    # palabra generica como "encode"/"decode"/"sanitize" aparezca en las
                    # lineas añadidas del diff, SIN relacion real con sanitizacion de
                    # input -- en ese CVE "encode" venia de un test que llama a
                    # `utils::zstd::encode()`, nada que ver con injection), secuestraba
                    # `vuln_class` de 'web'/CWE-409 (resource exhaustion) a 'sqli' con
                    # confianza total, y el resto de la investigacion perseguia la clase
                    # equivocada (scaffold de lab Rust para SQLi) en vez del DoS real. Las
                    # reglas especificas de `_FIX_RULES` (par de regex removed+added que SI
                    # corresponden a un patron real) arrancan en 0.75 — el umbral se pone en
                    # 0.70 para dejar pasar esas pero bloquear los dos fallbacks debiles
                    # (generic-sanitize 0.65, auth-bypass-por-ausencia 0.60), sin
                    # hardcodear ninguna clase ni CVE concreto: aplica a CUALQUIER diff
                    # cuya clasificacion dependa de esos dos fallbacks genericos.
                    #
                    # NOTA: el umbral vive UNICAMENTE en `PATCH_DIFF_VC_OVERRIDE_MIN_CONF`
                    # / `_patch_diff_confident_enough_to_override_vuln_class()` (modulo,
                    # arriba, cubierto por tests/test_auto_chain_patchdiff_compose_gaps.py).
                    # No re-declarar una copia local aqui: si alguien actualiza la
                    # constante de modulo sin tocar este call site, el gate real divergiria
                    # en silencio de la logica testeada.
                    if (_mapped_vc and result.cve_class not in ("native", "binary")
                            and _patch_diff_confident_enough_to_override_vuln_class(_pdiff.confidence)):
                        result.cve_class = "web"
                        # Only update vuln_class if LLM was vague or absent,
                        # and analyst did not lock the class (analyst_endpoint_lock).
                        _llm_vc = (llm_notes.get("vuln_class") or "").lower()
                        _analyst_locked_vc = bool(llm_notes.get("analyst_endpoint_lock")
                                                   and _llm_vc
                                                   and _llm_vc not in ("unknown", "injection", "web"))
                        if not _analyst_locked_vc and (not _llm_vc or _llm_vc in ("unknown", "injection", "web")):
                            llm_notes["vuln_class"] = _mapped_vc
                            step(f"  patch-diff: vuln_class actualizado a {_mapped_vc!r} "
                                 f"(diff clase={_pdiff.fix_class!r})")

                    # Stage 4c: source grep — confirm vuln_function exists locally
                    # When patch diff identified a vuln_function AND we have source from
                    # Stage 1, grep the source tree to find the exact file + confirm
                    # the vulnerable version still has the unfixed pattern.
                    _vfn = _pdiff.vuln_function
                    _local_src = (result.evidence.get("source_dir") or
                                  str(getattr(getattr(result.inv, "source", None),
                                              "local_path", "") or ""))
                    if _vfn and _vfn != "?" and _local_src and os.path.isdir(_local_src):
                        import subprocess as _sp
                        try:
                            _gr = _sp.run(
                                ["grep", "-rl", "--include=*.py",
                                 "--include=*.js", "--include=*.ts",
                                 "--include=*.php", "--include=*.rb",
                                 _vfn, _local_src],
                                capture_output=True, text=True, timeout=10
                            )
                            _hits = [l.strip() for l in _gr.stdout.splitlines()
                                     if l.strip()][:3]
                            if _hits:
                                _rel_hits = [os.path.relpath(h, _local_src)
                                             for h in _hits]
                                result.evidence["patch_analysis"]["source_hit_files"] = _rel_hits
                                step(f"  [4c] vuln_function {_vfn!r} confirmada en "
                                     f"código fuente: {_rel_hits[0]}")
                            else:
                                step(f"  [4c] vuln_function {_vfn!r} NO encontrada "
                                     f"en código fuente — puede ser versión parchada")
                        except Exception:
                            pass
                else:
                    step(f"  patch-diff: confianza insuficiente ({_pdiff.confidence:.0%})")
            except Exception as _pde:
                step(f"  patch-diff: error en análisis: {_pde}")

        # ── Stage 5: Core investigation ───────────────────────────────────────
        if binary:
            investigation_md = _run_binary_stage(cve_id, binary, result, step, llm=llm)
            result.report_md = investigation_md
        elif result.cve_class in ("web", "unknown", "cli"):
            # Capture the returned Investigation object -- it carries the REAL
            # pre-attempt-validation confidence (inv.attempt_evidence["pre_validate"]
            # ["confidence"]), computed deep inside cve_agent.py's own hypothesis
            # sanity-check, which this call site used to just throw away. Stage 5b's
            # escalation decision (below) used to approximate "was this a reasoning
            # failure?" purely from the HTTP status code; this stores the real score
            # so that decision can use it directly instead of a coarse proxy.
            _inv_s5 = _run_web_stage(
                cve_id, cve_info, llm_notes, result, step,
                budget_s=budget_s, config=config, llm=llm, fast_llm=_fast_llm,
                lang=lang, skip_source_download=skip_source_download, hints=hints)
            _pav_s5 = (getattr(_inv_s5, "attempt_evidence", None) or {}).get("pre_validate") or {}
            if "confidence" in _pav_s5:
                result.evidence["pre_validate_confidence"] = _pav_s5["confidence"]
        elif result.cve_class in ("native", "binary"):
            # Auto-lab: attempt to install the vulnerable package in Docker and
            # run the LLM-generated PoC — no manual --binary needed.
            step("  CVE de binario/native: intentando auto-lab Docker...")
            investigation_md = _auto_binary_stage(
                cve_id, cve_info, llm_notes, result, step, llm=llm)
            if investigation_md:
                result.report_md = investigation_md
            elif llm_notes.get("_kernel_only_no_web_surface"):
                # Bug real confirmado en vivo investigando CVE-2024-1086 (Linux kernel
                # nf_tables UAF): sin esta guardia, el fallback de abajo (pensado para CVEs
                # "native" con superficie web real, p.ej. un demonio en C expuesto por red)
                # se ejecutaba igual para una CVE puramente de kernel, y el LLM -- sin nada
                # real que verificar -- fabricaba un escenario de API REST inventado
                # (endpoints "/api/admin/users", "bypass de autorizacion") sin relacion
                # alguna con la vulnerabilidad real, en vez de admitir honestamente que no
                # hay nada verificable por esta via.
                step("  CVE puramente de kernel, sin superficie web -- "
                     "omitiendo el fallback web (fabricaria un escenario irrelevante)")
                result.add_step("web_fallback", "skip",
                                "kernel-only CVE, no web attack surface to test")
            else:
                # Fallback: web stage in case there's a Docker PoC in the repo
                step("  auto-lab no disponible — intentando web stage como fallback")
                _run_web_stage(
                    cve_id, cve_info, llm_notes, result, step,
                    budget_s=budget_s, config=config, llm=llm, fast_llm=_fast_llm,
                    lang=lang, skip_source_download=skip_source_download, hints=hints)
        else:
            result.add_step("investigation", "skip", f"class={result.cve_class}")

    # ── Stage 5b: LLM re-hypothesis on actionable failure ────────────────────
    # Fires once when Stage 5 did not verify the CVE and the failure was
    # actionable (403/404/wrong_body) — not for binary/native paths where
    # Stage 5 did not run _run_web_stage at all.
    _actionable_failures = {"403", "404", "wrong_body", "server_error",
                            "container_crash", "timeout"}
    if (not result.verified
            and not binary
            and result.cve_class in ("web", "unknown", "cli")
            and llm is not None
            and not result.error
            and _budget_ok(min_s=60.0)):
        _banner(step, "[5b/8] LLM RE-HYPOTHESIS")
        _fail_ctx = _extract_failure_context(result, llm_notes)
        _fail_reason = _fail_ctx.get("failure_reason", "unknown")
        step(f"  fallo en Stage 5: {_fail_reason} — consultando LLM para hipotesis revisada")

        if _fail_reason in _actionable_failures:
            _tried_ep = _fail_ctx.get("tried_endpoint", "")

            # ── 5b-fast: try ranked alt_endpoints from Stage 2.5 first ──────────
            # This avoids a full LLM round-trip when we already have ranked
            # alternative hypotheses from multi-hypothesis generation.
            _alt_eps = llm_notes.get("alt_endpoints") or []
            _alt_tried = False
            if _alt_eps:
                # Pick the top-ranked alt that wasn't the one that just failed.
                # Skip alts with score < 0.40 — not worth spending budget on a low-confidence alt.
                _MIN_ALT_SCORE = 0.40
                _next_alt = next(
                    (a for a in _alt_eps
                     if a.get("endpoint")
                     and a.get("endpoint") != _tried_ep
                     and float(a.get("score", 0.5)) >= _MIN_ALT_SCORE),
                    None,
                )
                if _next_alt:
                    step(f"  [5b-fast] probando alt_endpoint rankeado: "
                         f"{_next_alt.get('endpoint')} "
                         f"(motivo: {_next_alt.get('reason', '?')[:60]})")
                    _fast_notes = dict(llm_notes)
                    _fast_notes["endpoint"] = _next_alt["endpoint"]
                    if _next_alt.get("param"):
                        _fast_notes["param"] = _next_alt["param"]
                    _remaining_fast = max(0.0, budget_s - (time.time() - t0))
                    _fast_budget = min(_remaining_fast * 0.35, 100.0)
                    if _fast_budget >= 30.0:
                        _run_web_stage(
                            cve_id, cve_info, _fast_notes, result, step,
                            budget_s=_fast_budget, config=config, llm=llm, fast_llm=_fast_llm,
                            lang=lang, skip_source_download=skip_source_download, hints=hints)
                        _status_fast = "VERIFICADO" if result.verified else "no confirmado"
                        step(f"  [5b-fast] resultado: {_status_fast}")
                        result.add_step("rehypothesis_alt_ep", "ok" if result.verified else "fail",
                                        f"{_next_alt['endpoint']}: {_status_fast}")
                        # If alt verified, update main llm_notes with working endpoint
                        if result.verified:
                            llm_notes["endpoint"] = _next_alt["endpoint"]
                            if _next_alt.get("param"):
                                llm_notes["param"] = _next_alt["param"]
                        _alt_tried = True
                    else:
                        step("  [5b-fast] presupuesto insuficiente — omitido")

            # ── 5b-fast2: try second alt_endpoint if first didn't verify ────────
            # Avoids wasting a full LLM round-trip when a 2nd ranked alt exists.
            if (not result.verified and _alt_tried and _alt_eps
                    and _budget_ok(min_s=60.0)):
                _tried_so_far = {_tried_ep, _next_alt.get("endpoint", "") if _next_alt else ""}
                _second_alt = next(
                    (a for a in _alt_eps
                     if a.get("endpoint")
                     and a.get("endpoint") not in _tried_so_far
                     and float(a.get("score", 0.5)) >= _MIN_ALT_SCORE),
                    None,
                )
                if _second_alt:
                    step(f"  [5b-fast2] probando 2o alt_endpoint: "
                         f"{_second_alt.get('endpoint')} "
                         f"(motivo: {_second_alt.get('reason', '?')[:60]})")
                    _fast2_notes = dict(llm_notes)
                    _fast2_notes["endpoint"] = _second_alt["endpoint"]
                    if _second_alt.get("param"):
                        _fast2_notes["param"] = _second_alt["param"]
                    _remaining_f2 = max(0.0, budget_s - (time.time() - t0))
                    _fast2_budget = min(_remaining_f2 * 0.25, 80.0)
                    if _fast2_budget >= 30.0:
                        _run_web_stage(
                            cve_id, cve_info, _fast2_notes, result, step,
                            budget_s=_fast2_budget, config=config, llm=llm, fast_llm=_fast_llm,
                            lang=lang, skip_source_download=skip_source_download, hints=hints)
                        _status_f2 = "VERIFICADO" if result.verified else "no confirmado"
                        step(f"  [5b-fast2] resultado: {_status_f2}")
                        result.add_step("rehypothesis_alt_ep2",
                                        "ok" if result.verified else "fail",
                                        f"{_second_alt['endpoint']}: {_status_f2}")
                        if result.verified:
                            llm_notes["endpoint"] = _second_alt["endpoint"]

            # ── 5b-llm: full LLM re-hypothesis if alt_ep didn't verify ──────────
            if not result.verified and not _alt_tried or (not result.verified and not _alt_eps):
                # Escalate to a bigger model for this ONE call when configured
                # (BINORACLE_ESCALATION_MODEL) -- but only when _fail_reason suggests the
                # FIRST model's own reasoning was the problem, not infrastructure a bigger
                # model can't fix any better. _fail_ctx/_fail_reason (computed above, at
                # Stage 5b's entry) already distinguishes these: "403"/"404"/"timeout"/
                # "container_crash"/"server_error" mean the request never got a real chance
                # to prove or disprove the hypothesis (wrong port, lab didn't boot, rate
                # limited, auth missing) -- a smarter model facing the SAME unreachable
                # target fails the same way, so escalating there just burns the slower
                # model's extra latency for nothing. "wrong_body"/"unknown" mean the target
                # answered normally but nothing confirmed the vuln -- the request reached
                # real code and the HYPOTHESIS itself (endpoint/param/payload) was likely
                # wrong, which is exactly the kind of misread a bigger model did better on
                # live (CVE-2024-1561: 7b guessed "sqli", 14b correctly read "file-read";
                # CVE-2025-55182: 7b's hypothesis was unusably vague, 14b correctly read
                # "rce" and even spotted the real "Next-Action" header in the PoC).
                _REASONING_FAILURE_REASONS = frozenset({"wrong_body", "unknown"})
                # Second, more precise signal alongside the category above: the fast
                # model's own pre-attempt confidence in the ORIGINAL hypothesis (computed
                # before Stage 5 ever ran, now actually threaded through -- see the
                # _run_web_stage call site above, which used to discard this). A low score
                # here is direct first-party evidence the hypothesis was already shaky,
                # independent of which specific HTTP symptom _extract_failure_context
                # happened to categorize it as -- catches cases the coarse category alone
                # would miss or misclassify.
                _pav_conf = _fail_ctx.get("pre_validate_confidence")
                _low_confidence = isinstance(_pav_conf, (int, float)) and _pav_conf < 0.4
                # Third signal: a REAL patch diff (fetched earlier in the chain, see
                # cve_agent.py's "Fix 2: patch-diff grounding" block and
                # _reason_poc_from_description) was available and the base model's own
                # hypothesis confidence still came back only moderate. A diff is ground
                # truth for the modified endpoint/route/param -- if the fast model had
                # it and still wasn't confident, that is itself diff-specific evidence
                # the small model under-extracted the diff's facts (a known small-model
                # weakness: reading unified diffs for named routes/params), not that the
                # CVE is simply hard. Escalating here gives a bigger model another pass
                # at the SAME concrete diff text, not a fresh blind guess -- cheap
                # because the diff is already downloaded and in llm_notes.
                _patch_diff_ctx = llm_notes.get("patch_diff_analysis") or {}
                _has_real_diff = bool(
                    isinstance(_patch_diff_ctx, dict)
                    and (_patch_diff_ctx.get("raw_diff_snippet") or "").strip()
                )
                _diff_moderate_confidence = (
                    _has_real_diff
                    and isinstance(_pav_conf, (int, float))
                    and _pav_conf < 0.55
                )
                _should_escalate = (_fail_reason in _REASONING_FAILURE_REASONS
                                     or _low_confidence
                                     or _diff_moderate_confidence)
                _rehyp_llm = llm
                if (config is not None and getattr(config, "escalation_model", "")
                        and _should_escalate):
                    try:
                        from ..llm import make_escalation_backend
                        _rehyp_llm = make_escalation_backend(config)
                        if _low_confidence:
                            _why = f"confianza pre-validate={_pav_conf:.2f}"
                        elif _diff_moderate_confidence:
                            _why = (f"hay patch diff real disponible y confianza="
                                    f"{_pav_conf:.2f} (moderada) -- re-leer el mismo diff")
                        else:
                            _why = f"fallo='{_fail_reason}'"
                        step(f"  [5b] {_why} parece de razonamiento, no de "
                             f"infraestructura -- escalando a modelo mas potente: "
                             f"{config.escalation_model}")
                    except Exception:
                        _rehyp_llm = llm
                elif config is not None and getattr(config, "escalation_model", ""):
                    step(f"  [5b] fallo='{_fail_reason}' parece de infraestructura -- "
                         f"escalar de modelo no ayudaria, se queda con el modelo rapido")
                _revised = _llm_rehypothesis(
                    cve_id=cve_id,
                    description=result.description,
                    failure_ctx=_fail_ctx,
                    original_notes=llm_notes,
                    llm=_rehyp_llm,
                    step=step,
                    remaining_budget_s=max(0.0, budget_s - (time.time() - t0)),
                    patch_diff=_patch_diff_ctx or None,
                )
                # analyst_endpoint_lock → LLM cannot override endpoint/http_method
                _ep_locked = bool(llm_notes.get("analyst_endpoint_lock")
                                  or llm_notes.get("poc_llm_endpoint_lock")
                                  or llm_notes.get("poc_raw_http_lock"))
                if _ep_locked and isinstance(_revised, dict):
                    _revised.pop("endpoint", None)
                    _revised.pop("http_method", None)
                    step("  [5b] endpoint bloqueado — LLM solo puede cambiar params/técnica")

                # Proceed when: a new endpoint was proposed (unlocked) OR params changed (locked)
                _new_ep = isinstance(_revised, dict) and _revised.get("endpoint")
                _has_useful = bool(
                    _revised and isinstance(_revised, dict)
                    and ((_new_ep and _new_ep != _tried_ep)
                         or (_ep_locked
                             and any(k not in ("endpoint", "http_method")
                                     for k in _revised)))
                )
                if _has_useful:
                    # Merge revised notes — keep originals for fields LLM didn't revise
                    llm_notes.update(_revised)
                    # Re-protect analyst-set fields that LLM re-hypothesis must not override:
                    # vuln_class, confirm_string, parameters, dockerfile_body, extra_files.
                    # analyst_endpoint_lock already protects endpoint/http_method above.
                    if hints:
                        _protected = {k: v for k, v in hints.items()
                                      if k in ("vuln_class", "confirm_string", "parameters",
                                               "dockerfile_body", "extra_files", "setup_cmds",
                                               "server_port", "analyst_endpoint_lock")
                                      and v not in (None, "", [], {})}
                        if _protected:
                            llm_notes.update(_protected)
                    _new_desc = (f"endpoint={_revised.get('endpoint')} (was={_tried_ep})"
                                 if _revised.get("endpoint")
                                 else f"params/técnica revisados (endpoint={_tried_ep})")
                    result.add_step("rehypothesis", "ok", _new_desc)
                    step(f"  hipotesis revisada: {_revised.get('http_method','GET')} "
                         f"{_revised.get('endpoint') or _tried_ep} — relanzando Stage 5")

                    # Cap re-hypothesis budget at 40% of remaining or 120 s max
                    _remaining = max(0.0, budget_s - (time.time() - t0))
                    _rehyp_budget = min(_remaining * 0.40, 120.0)

                    if _rehyp_budget >= 30.0:
                        _run_web_stage(
                            cve_id, cve_info, llm_notes, result, step,
                            budget_s=_rehyp_budget, config=config, llm=llm, fast_llm=_fast_llm,
                            lang=lang, skip_source_download=skip_source_download, hints=hints)
                        _status = "VERIFICADO" if result.verified else "no confirmado"
                        step(f"  [5b] resultado: {_status}")
                        result.add_step("rehypothesis_run", "ok" if result.verified else "fail",
                                        _status)
                    else:
                        step("  [5b] presupuesto insuficiente para re-run — omitido")
                        result.add_step("rehypothesis_run", "skip", "budget < 30 s")
                elif _revised and _revised.get("endpoint") == _tried_ep:
                    step("  [5b] LLM propuso el mismo endpoint — descartado")
                    result.add_step("rehypothesis", "skip", "same endpoint as original")
                else:
                    step("  [5b] LLM no devolvió hipotesis revisada válida")
                    result.add_step("rehypothesis", "skip", "no valid hypothesis")
        else:
            step(f"  [5b] fallo no accionable ({_fail_reason}) — sin re-hipotesis")
            result.add_step("rehypothesis", "skip", f"non-actionable failure: {_fail_reason}")

    # ── Stage 5.5: Differential test (vuln vs patched) ───────────────────────
    # Fires only when:
    # - result is NOT yet verified (we want stronger proof or last resort)
    # - OR result IS verified but we want irrefutable differential evidence
    # - A patch URL exists (we have the patched version to compare against)
    # - Budget remaining ≥ 90s (needs to spin up 2 containers)
    # - BINORACLE_DIFFTEST=1 (opt-in) OR auto when patch_summary available + not verified + budget
    _diff_auto = (not result.verified and bool(result.patch_summary)
                  and bool(llm_notes.get("endpoint")) and _budget_ok(min_s=90.0))
    if ((os.environ.get("BINORACLE_DIFFTEST") == "1" or _diff_auto) and
            result.patch_summary and _budget_ok(min_s=90.0) and
            cve_info and llm_notes.get("endpoint")):
        _banner(step, "[5.5/8] DIFFERENTIAL TEST — vuln vs patched")
        step("  construyendo containers vulnerable y parchado para comparación…")
        try:
            from .difftest import differential_test
            # G32: Extract patched version from cve_info; fall back to GHSA advisory
            _patched_ver = ""
            if isinstance(cve_info, dict):
                _patched_ver = (cve_info.get("patched_version") or
                                cve_info.get("fixed_version") or "")
            elif hasattr(cve_info, "patched_version"):
                _patched_ver = getattr(cve_info, "patched_version", "") or ""
            # G32: auto-fetch from GHSA when no version available
            if not _patched_ver:
                try:
                    from .cvefeed import _fetch_ghsa_fixed_version
                    _patched_ver = _fetch_ghsa_fixed_version(cve_id) or ""
                    if _patched_ver:
                        step(f"  [G32] GHSA fijo en {_patched_ver} — usando para difftest")
                except Exception:
                    pass
            _fr_path = getattr(result.inv, "source_path", "") if result.inv else ""
            # BUG real encontrado en vivo: este bloque nunca pasaba pkg_name a
            # differential_test(). Dentro de esa funcion, el container "parchado" SOLO
            # se construye cuando "pkg_name and patched_version" son ambos verdaderos
            # (patched_source_dir=None aqui) -- sin pkg_name, _patched_dir se queda en
            # None y la funcion siempre retorna pronto con
            # error="Sin fuente parchada disponible", confirmed=False por defecto. O
            # sea: todo el "Stage 5.5: Differential test" era, de facto, codigo muerto
            # -- nunca llegaba a construir ni comparar nada, pase lo que pase con
            # _patched_ver (incluido el fetch de GHSA de arriba). Falla en el lado
            # seguro (nunca confirma de mas), pero significa que esta tecnica de
            # confirmacion "irrefutable" nunca se ejecutaba de verdad. Derivado igual
            # que en _attempt_binary_auto_lab (linea ~1100) para que el container
            # parchado se construya de verdad y el diff se ejecute.
            _pkg_name = (llm_notes.get("package_name") or llm_notes.get("component") or
                        llm_notes.get("affected_component") or "")
            if not _fr_path:
                step("  difftest: sin ruta de fuente disponible — omitido")
            else:
                _diff_r = differential_test(
                    source_dir=str(_fr_path),
                    patched_source_dir=None,
                    endpoint=llm_notes.get("endpoint", "/"),
                    http_method=llm_notes.get("http_method", "GET"),
                    payload=llm_notes.get("payload", ""),
                    confirm_string=llm_notes.get("confirm_string", ""),
                    pkg_name=_pkg_name,
                    patched_version=_patched_ver,
                    on_step=step,
                    budget_s=min(120.0, budget_s * 0.4),
                )
                if _diff_r.confirmed:
                    result.verified = True
                    result.evidence["differential_test"] = _diff_r.evidence
                    result.evidence["diff_reason"] = _diff_r.diff_reason
                    result.add_step("differential_test", "ok",
                                    f"confirmed: {_diff_r.diff_reason[:60]}")
                    step(f"  difftest: VERIFICADO DIFERENCIALMENTE — {_diff_r.diff_reason}")
                else:
                    result.add_step("differential_test", "fail",
                                    _diff_r.error or _diff_r.diff_reason)
                    step(f"  difftest: sin diferencia — {_diff_r.diff_reason}")
        except Exception as _e:
            step(f"  difftest: error — {_e}")
            result.add_step("differential_test", "error", str(_e)[:80])

    # ── Stage 5.6: Parameter fuzzing ─────────────────────────────────────────
    # Fires when:
    # - NOT yet verified (looking for the specific injection param)
    # - Vuln class is fuzzable (sqli, xss, ssti, lfi, rce, command-injection)
    # - An endpoint was identified (need somewhere to fuzz)
    # - Budget remaining ≥ 45s
    # - BINORACLE_FUZZ=1 (opt-in) OR auto-activated when Stage 5 gave wrong_body + budget > 90s
    _FUZZABLE_CLASSES = {
        "sqli", "sql-injection", "xss", "reflected-xss", "stored-xss",
        "ssti", "template-injection", "lfi", "path-traversal",
        "rce", "command-injection", "open-redirect",
    }
    _cve_class_low = (result.cve_class or "").lower().replace(" ", "-")
    _s5_fail_reason = _extract_failure_context(result, llm_notes).get("failure_reason", "")
    _fuzz_auto = (_s5_fail_reason in {"wrong_body", "403"} and _budget_ok(min_s=90.0))
    if (not result.verified and
            (os.environ.get("BINORACLE_FUZZ") == "1" or _fuzz_auto) and
            _cve_class_low in _FUZZABLE_CLASSES and
            llm_notes.get("endpoint") and
            _budget_ok(min_s=45.0)):
        _banner(step, "[5.6/8] PARAMETER FUZZING")
        step(f"  autofuzz: clase={_cve_class_low} endpoint={llm_notes['endpoint']}")
        try:
            from .autofuzz import fuzz_parameters
            # Build auth headers from whatever the web stage established
            _fuzz_auth = {}
            if result.inv:
                _inv = result.inv
                if hasattr(_inv, "auth_headers") and _inv.auth_headers:
                    _fuzz_auth = dict(_inv.auth_headers)
                elif hasattr(_inv, "verify_result"):
                    _vr = _inv.verify_result
                    if hasattr(_vr, "evidence") and isinstance(_vr.evidence, dict):
                        _fuzz_auth = _vr.evidence.get("auth_headers", {}) or {}
            # Include any extra params the LLM suggested
            _extra_params = []
            if llm_notes.get("parameters"):
                _params_raw = llm_notes["parameters"]
                if isinstance(_params_raw, dict):
                    _extra_params = list(_params_raw.keys())
                elif isinstance(_params_raw, list):
                    _extra_params = [str(p) for p in _params_raw]
            # Need a live base_url — extract from evidence or build from source path
            _fuzz_base = ""
            if result.inv and hasattr(result.inv, "verify_result"):
                _fuzz_base = (result.inv.verify_result.evidence or {}).get("base_url", "")
            if not _fuzz_base and result.evidence.get("base_url"):
                _fuzz_base = result.evidence["base_url"]
            if _fuzz_base:
                _fuzz_res = fuzz_parameters(
                    base_url=_fuzz_base,
                    endpoint=llm_notes["endpoint"],
                    http_method=llm_notes.get("http_method", "GET"),
                    vuln_class=_cve_class_low,
                    auth_headers=_fuzz_auth or None,
                    extra_params=_extra_params or None,
                    on_step=step,
                    budget_s=min(60.0, budget_s * 0.3),
                    min_confidence=0.75,
                    requests_per_second=2.0,
                )
                if _fuzz_res.best_hit:
                    _fz_hit = _fuzz_res.best_hit
                    result.evidence["autofuzz"] = {
                        "best_param": _fz_hit.param,
                        "best_payload": _fz_hit.payload,
                        "signal": _fz_hit.signal,
                        "confidence": _fz_hit.confidence,
                        "hits": len(_fuzz_res.hits),
                        "requests_sent": _fuzz_res.payloads_sent,
                    }
                    result.add_step("autofuzz", "ok",
                                    f"best={_fz_hit.param!r} signal={_fz_hit.signal} "
                                    f"conf={_fz_hit.confidence:.0%}")
                    step(f"  autofuzz: HIT param={_fz_hit.param!r} signal={_fz_hit.signal} "
                         f"conf={_fz_hit.confidence:.0%} (total {_fuzz_res.payloads_sent} reqs)")
                    # NOTA (regla absoluta de grounding): un hit de autofuzz, por alta que sea
                    # su confianza, es una senal heuristica sobre la respuesta HTTP (reflexion de
                    # canary, keyword de error, cambio de status, anomalia de longitud) -- NO una
                    # confirmacion de un oraculo real. NUNCA debe promover result.verified = True
                    # por si solo; solo queda como lead de alta prioridad para un verificador real
                    # (differential_test, lab dinamico, etc.) aguas abajo.
                    if _fz_hit.confidence >= 0.90:
                        result.evidence["autofuzz"]["verified_by_fuzz"] = True  # usado solo como
                        # bonus de confianza narrativa aguas abajo (linea ~3631); NO es result.verified
                        step("  autofuzz: conf ≥ 90% — lead de alta prioridad (NO es verificacion; "
                             "requiere confirmacion por oraculo real)")
                else:
                    result.add_step("autofuzz", "fail",
                                    f"{_fuzz_res.payloads_sent} reqs, sin hits")
                    step(f"  autofuzz: sin hits en {_fuzz_res.payloads_sent} requests")
            else:
                step("  autofuzz: sin base_url disponible — omitido")
                result.add_step("autofuzz", "skip", "no base_url")
        except Exception as _fe:
            step(f"  autofuzz: error — {_fe}")
            result.add_step("autofuzz", "error", str(_fe)[:80])

    # ── Stage 5c: Post-verify impact escalation ──────────────────────────────
    # Fires when:
    # - result.verified = True
    # - vuln class is missing-auth / auth-bypass / broken-access-control / IDOR
    # - evidence already has an escalation source (impact_escalation) OR
    #   we can derive a base_url + verified endpoint from evidence
    # - Budget remaining >= 40s (escalation is relatively quick HTTP probes)
    # - NOT already escalated (evidence doesn't have impact_escalation)
    _ESCALATE_CLASSES = {
        "missing-authorization", "missing-auth", "broken-access-control",
        "auth-bypass", "authentication-bypass", "idor",
        "insecure-direct-object-reference",
        # Also escalate ssrf and nosqli when verified — data exfil is the key impact
        "ssrf", "nosql-injection", "nosqli",
        # LDAP injection auth-bypass has the same impact shape as nosqli/auth-bypass:
        # a confirmed filter-breaking payload grants access worth probing further.
        "ldap-injection", "ldap", "ldapi",
        # Credential exposure via info leak
        "information-disclosure", "sensitive-data-exposure",
    }
    _cve_class_esc = (result.cve_class or "").lower().replace(" ", "-")
    if (result.verified
            and _cve_class_esc in _ESCALATE_CLASSES
            and not result.evidence.get("impact_escalation")
            and _budget_ok(min_s=40.0)):
        _banner(step, "[5c/8] IMPACT ESCALATION — post-verify data extraction")
        # Find the base URL and bypass headers from evidence
        _esc_base_url = ""
        _esc_endpoint = ""
        _esc_bypass_headers: dict = {}
        # Try to get from verifier result
        if result.inv:
            _esc_vr = getattr(result.inv, "verify_result", None)
            if _esc_vr:
                _esc_ev = getattr(_esc_vr, "evidence", {}) or {}
                _esc_base_url = _esc_ev.get("base_url", "")
                _esc_endpoint = _esc_ev.get("endpoint", "") or llm_notes.get("endpoint", "")
                _bh = _esc_ev.get("bypass_header", "")
                _bv = _esc_ev.get("bypass_value", "")
                if _bh:
                    _esc_bypass_headers = {_bh: _bv}
        # Fallback to llm_notes
        if not _esc_base_url:
            _esc_base_url = llm_notes.get("base_url", "") or result.evidence.get("base_url", "")
        if not _esc_endpoint:
            _esc_endpoint = llm_notes.get("endpoint", "")
        if not _esc_bypass_headers and llm_notes.get("bypass_header"):
            _esc_bypass_headers = {
                llm_notes["bypass_header"]: llm_notes.get("bypass_value", "")
            }
        if _esc_base_url and _esc_endpoint:
            step(f"  escalada: base_url={_esc_base_url} endpoint={_esc_endpoint}")
            try:
                from .genericverify import _escalate_missing_auth_impact
                _remaining_esc = max(0.0, budget_s - (time.time() - t0))
                _esc_budget = min(_remaining_esc * 0.50, 90.0)
                _esc_result = _escalate_missing_auth_impact(
                    base_url=_esc_base_url,
                    verified_endpoint=_esc_endpoint,
                    bypass_headers=_esc_bypass_headers,
                    on_step=step,
                    budget_s=_esc_budget,
                )
                if _esc_result:
                    result.evidence["impact_escalation"] = _esc_result
                    _esc_cls = _esc_result.get("impact_class", "unknown")
                    _esc_max = _esc_result.get("max_impact_found", "unknown")
                    step(f"  escalada: clase={_esc_cls} max_impact={_esc_max}")
                    result.add_step("impact_escalation", "ok",
                                    f"class={_esc_cls} max={_esc_max}")
                    # Bump confidence if we got credential exposure or admin access
                    if _esc_cls in ("credential_exposure", "admin_access"):
                        result.engine_confidence = min(
                            1.0, result.engine_confidence + 0.05)
            except Exception as _esc_e:
                step(f"  escalada: error — {_esc_e}")
                result.add_step("impact_escalation", "error", str(_esc_e)[:80])
        else:
            step("  escalada: sin base_url/endpoint disponible — omitido")
            result.add_step("impact_escalation", "skip", "no base_url or endpoint")

    # ── Stage 6: Enrich ───────────────────────────────────────────────────────
    if _budget_ok(min_s=20.0):
        _run_enrich_stage(result, step, llm=llm, lang=lang)
    else:
        step("  [6/8] enrich: presupuesto agotado — omitido")
        result.add_step("enrich", "skip", "budget exhausted")

    # ── Engine confidence score (movido ANTES del informe: confirmado en vivo que
    # dependia de senales -- result.verified/patch_summary/cvss_score/etc. -- que ya
    # estan todas fijadas a estas alturas, asi que no hay motivo real para calcularlo
    # DESPUES de guardar el informe. Bug real: el informe en disco mostraba 'Confianza
    # del motor: 0% (BAJO)' pese a que la salida final de la CLI, segundos despues,
    # imprimia el 98% correcto -- el informe se generaba y GUARDABA con el valor por
    # defecto (0.0) de ChainResult, antes de que este bloque llegara a tocarlo. Para
    # cualquier lector que solo vea el .md guardado (el caso normal de un triager de
    # bug bounty), el numero mostrado era sistematicamente erroneo para TODA CVE
    # binaria/nativa verificada por este camino -- no un caso aislado.
    # ── Engine confidence score ───────────────────────────────────────────────
    # Composite score (0–1) summarizing how trustworthy the result is:
    # - verified dynamically → 0.90 base
    # - LLM-only hypothesis  → 0.30 base
    # Bonuses: has patch diff (+0.05), has CVSS (+0.03), CISA KEV (+0.07)
    # Penalty: error present (-0.20), class=unknown (-0.10)
    _conf = 0.90 if result.verified else 0.30
    if result.patch_summary:
        _conf += 0.05
    if result.cvss_score:
        _conf += 0.03
    if result.in_cisa_kev:
        _conf += 0.07
    if result.error:
        _conf -= 0.20
    if result.cve_class == "unknown":
        _conf -= 0.10
    # Additional evidence bonuses
    if result.evidence.get("differential_test", {}).get("diff_reason"):
        _conf += 0.08   # differential confirms with irrefutable evidence
    if result.evidence.get("autofuzz", {}).get("verified_by_fuzz"):
        _conf += 0.05   # fuzzer found injection point with ≥90% confidence
    if result.evidence.get("impact_escalation", {}).get("impact_class") in (
            "credential_exposure", "admin_access"):
        _conf += 0.05   # actual credential/admin exposure proven
    if result.evidence.get("patch_analysis", {}).get("confidence", 0) >= 0.80:
        _conf += 0.03   # precise patch diff analysis available
    if result.evidence.get("correlation_hint", {}).get("relevance", 0) >= 0.70:
        _conf += 0.02   # similar CVE in same project confirmed the pattern
    # Semantic response analysis bonus: partial match without exact confirm_string
    _resp_analysis = result.evidence.get("response_analysis", {})
    if not result.verified and _resp_analysis.get("interesting"):
        _partial_conf = float(_resp_analysis.get("partial_confidence", 0.0))
        # Cap contribution at +0.15 so LLM-only cases don't exceed 0.55
        _conf += min(0.15, _partial_conf * 0.20)
    result.engine_confidence = round(max(0.0, min(1.0, _conf)), 2)

    # ── Stage 7: Report ───────────────────────────────────────────────────────
    result.elapsed_s = time.time() - t0
    result.report_md = _run_report_stage(result, step, lang=lang, save=save_report,
                                         cve_info=cve_info)

    # ── Stage 7.5: Index update ───────────────────────────────────────────────
    _update_index_html(result, cve_info, llm_notes, step)

    # Clear checkpoint now that the chain completed successfully
    _clear_checkpoint(cve_id)

    # Auto-learn from this run — record lessons for future chain runs of same stack
    try:
        from .cve_lessons import learn_from_chain_result
        learn_from_chain_result(result)
        step("  lecciones: resultado registrado en cve_lessons")
    except Exception:
        pass

    # ── G31: Chain detection — look for RCE/privesc in the same software ─────
    if result.verified:
        try:
            from .cvelookup import search_cves_by_product
            _g31_inv = result.inv
            _g31_desc = result.description or ""
            # Bug real: cve_info es un CVEInfo (dataclass), nunca un dict -- .get("product")
            # no existe en ese tipo y revienta con AttributeError en cuanto result.verified
            # es True, tragado en silencio por el except de mas abajo. "product" tampoco es
            # un concepto de CVEInfo; el nombre de paquete/componente real vive en
            # llm_notes, mismo patron ya usado en este archivo (lineas ~1100, ~3560, ~4233).
            _g31_product = (llm_notes.get("package_name") or llm_notes.get("component") or "")
            _g31_vc = str(getattr(_g31_inv, "vuln_class", "") or "")
            # Only look for chains when the current CVE is NOT already RCE/privesc
            _chain_targets = ["rce", "command injection", "privilege escalation", "privesc"]
            _is_already_rce = any(c in _g31_vc.lower() for c in _chain_targets)
            if _g31_product and not _is_already_rce:
                _chain_cves = search_cves_by_product(_g31_product,
                                                     keywords=_chain_targets, limit=5)
                if _chain_cves:
                    _chain_list = [{"cve_id": c.cve_id,
                                    "vuln_class": getattr(c, "vuln_class", ""),
                                    "cvss": c.cvss_score,
                                    "summary": (c.description or "")[:120]}
                                   for c in _chain_cves if c.cve_id != cve_id]
                    if _chain_list:
                        result.evidence["chain_candidates"] = _chain_list
                        step(f"  [G31] cadena potencial: {len(_chain_list)} CVE(s) RCE/privesc "
                             f"en {_g31_product}: "
                             + ", ".join(c["cve_id"] for c in _chain_list[:3]))
        except Exception:
            pass

    # ── Stage 8: Done ─────────────────────────────────────────────────────────
    _banner(step, f"[8/8] COMPLETADO en {result.elapsed_s:.1f}s")
    step(result.banner())
    if result.report_path:
        step(f"  informe: {result.report_path}")

    # ── Lessons: record this CVE's outcome for future runs ────────────────────
    try:
        from .cve_lessons import detect_stack, record_cve_result, record_verified_lab
        inv = result.inv
        _les_desc = _cve_field(cve_info, "description")
        _les_path = str(getattr(getattr(inv, "source", None), "local_path", "") or "")
        _les_stack = detect_stack(_les_desc + " " + _les_path)
        _les_notes = (getattr(inv, "llm_notes", {}) or {}) if inv else {}
        _les_ep = _les_notes.get("endpoint") or ""
        _les_bh = _les_notes.get("bypass_header") or ""
        _les_bv = _les_notes.get("bypass_value") or ""
        _les_vc = (getattr(inv, "vuln_class", "") or _les_notes.get("vuln_class", "")) if inv else ""
        # If vuln_class is vague ("web", empty) — infer from CVE description
        if not _les_vc or _les_vc in ("web", "unknown", "?"):
            try:
                from .cveplan import classify_cve as _cve_cls
                _cls_desc = _les_desc or _cve_field(cve_info, "title")
                _inferred = _cve_cls(_cls_desc) if _cls_desc else None
                if _inferred and _inferred not in ("web", "unknown"):
                    _les_vc = _inferred
            except Exception:
                pass
        _les_hm = _les_notes.get("http_method") or "GET"
        _les_cs = _les_notes.get("confirm_string") or ""
        _les_pv = _les_notes.get("vulnerable_version") or _les_notes.get("pkg_version") or ""
        # Detect auth method from evidence or llm_notes
        _les_am = ""
        _les_ev = result.evidence or {}
        if "ghost" in _les_stack or "ghost" in _les_path.lower():
            _les_am = "ghost-jwt"
        elif "strapi" in _les_stack or "strapi" in _les_path.lower():
            _les_am = "strapi-jwt"
        elif _les_ev.get("auth_header", "").startswith("Bearer "):
            _les_am = "bearer-jwt"
        elif _les_ev.get("auth_header", "").startswith("Token "):
            _les_am = "drf-token"
        elif _les_ev.get("cookie"):
            _les_am = "session-cookie"
        elif _les_notes.get("auth_required") in (False, "false", "no", "none", "0"):
            _les_am = "none"
        if result.verified:
            record_verified_lab(
                cve_id=cve_id, stack=_les_stack, endpoint=_les_ep,
                vuln_class=_les_vc, http_method=_les_hm,
                auth_method=_les_am, bypass_header=_les_bh,
                bypass_value=_les_bv, confirm_string=_les_cs,
                pkg_version=_les_pv,
            )
        else:
            record_cve_result(_les_stack, cve_id, _les_ep, False,
                              _les_bh, _les_bv, _les_vc,
                              auth_method=_les_am, http_method=_les_hm,
                              confirm_string=_les_cs, pkg_version=_les_pv)
    except Exception:
        pass

    # ── D16: Confidence calibration — record prediction outcome ───────────────
    try:
        from .confidence_calibration import record_prediction
        record_prediction(
            predicted_confidence=result.engine_confidence,
            actually_verified=result.verified,
        )
    except Exception:
        pass

    # ── D18: CVE similarity index — register verified CVEs ───────────────────
    if result.verified:
        try:
            from .cve_similarity import record_verified_cve
            from .cve_lessons import detect_stack as _det_stack
            _sim_inv = result.inv
            _sim_notes = (getattr(_sim_inv, "llm_notes", {}) or {}) if _sim_inv else {}
            _sim_desc = _cve_field(cve_info, "description")
            _sim_pa = result.evidence.get("patch_analysis") or {}
            _sim_cwes = _cve_field(cve_info, "cwes", [])
            record_verified_cve(
                cve_id=cve_id,
                stack=_det_stack(_sim_desc),
                vuln_function=str(_sim_pa.get("vuln_function") or ""),
                param=str(_sim_notes.get("sqli_param") or _sim_notes.get("param") or ""),
                vuln_class=str(getattr(_sim_inv, "vuln_class", "") or ""),
                package=str(_cve_field(cve_info, "product")),
                cwe=str((_sim_cwes or [""])[0]),
                poc_endpoint=str(_sim_notes.get("endpoint") or ""),
                http_method=str(_sim_notes.get("http_method") or ""),
                confirm_string=str(_sim_notes.get("confirm_string") or ""),
            )
        except Exception:
            pass

    # ── D20: OSV vulnerability graph — enqueue related CVEs post-verification ─
    if result.verified:
        try:
            from .cvefeed import fetch_osv_related
            _d20_pkg = ""
            _d20_ecosystem = "npm"
            if cve_info:
                _d20_pkg = _cve_field(cve_info, "product")
                _d20_desc = _cve_field(cve_info, "description").lower()
                for _eco in ("packagist", "pypi", "rubygems", "go", "maven", "npm"):
                    if _eco in _d20_desc:
                        _d20_ecosystem = _eco
                        break
            if _d20_pkg:
                _related = fetch_osv_related(_d20_pkg, _d20_ecosystem, exclude_cve=cve_id)
                if _related:
                    step(f"  [D20] OSV: {len(_related)} CVEs relacionadas en {_d20_pkg} encoladas")
                    result.evidence["osv_related"] = [
                        {"cve_id": r.cve_id, "severity": getattr(r, "cvss_score", 0)}
                        for r in _related[:5]
                    ]
                    # Note: actual enqueue deferred to avoid import cycle with auto_queue_nvd
        except Exception:
            pass

    # ── E21: CVSS 3.1 auto-scoring ────────────────────────────────────────────
    if result.verified and not result.cvss_score:
        try:
            from .cvss_autoscore import compute_cvss
            _e21_inv = result.inv
            _e21_notes = (getattr(_e21_inv, "llm_notes", {}) or {}) if _e21_inv else {}
            _e21_vc = str(getattr(_e21_inv, "vuln_class", "") or "")
            _auto_cvss = compute_cvss(
                vuln_class=_e21_vc,
                auth_required=bool(_e21_notes.get("auth_required", True)),
                user_interaction=bool(_e21_notes.get("user_interaction", False)),
                scope_changed=bool(_e21_notes.get("scope_changed", False)),
                confidentiality=_e21_notes.get("impact_confidentiality", "high"),
                integrity=_e21_notes.get("impact_integrity", "none"),
                availability=_e21_notes.get("impact_availability", "none"),
            )
            if _auto_cvss:
                result.evidence["cvss_autoscore"] = _auto_cvss
                step(f"  [E21] CVSS auto: {_auto_cvss['score']} ({_auto_cvss['vector']})")
        except Exception:
            pass

    # ── YWH writeup: auto-generate bug report skeleton on verified CVEs ─────
    if result.verified:
        try:
            from .ywh_writeup import build_writeup_from_chain
            _wu = build_writeup_from_chain(result)
            if _wu.title:
                _wu_path = None
                if result.report_path:
                    import pathlib as _pl
                    _wu_path = str(_pl.Path(result.report_path).with_suffix("")) + "_ywh.md"
                    _pl.Path(_wu_path).write_text(_wu.to_markdown(), encoding="utf-8")
                # E22: Scope validation
                try:
                    from .ywh_writeup import validate_scope as _vs
                    _scope_res = _vs(_wu, description=result.description or "")
                    result.evidence["ywh_scope"] = _scope_res
                    if not _scope_res.get("in_scope"):
                        step(f"  ywh: CVE FUERA DE SCOPE — {_scope_res.get('reason')}")
                except Exception:
                    pass

                # E23: Deduplication check
                try:
                    from .ywh_writeup import is_duplicate_writeup as _idup, save_writeup_to_cache as _swc
                    _dup = _idup(_wu)
                    if _dup.get("duplicate"):
                        step(f"  ywh: writeup DUPLICADO (sim={_dup['similarity']}) → {_dup['matched_path']}")
                        result.evidence["ywh_duplicate"] = _dup
                    else:
                        _swc(_wu)
                except Exception:
                    pass

                # E24: Quality scoring
                try:
                    from .ywh_writeup import score_report_quality as _srq
                    _qual = _srq(_wu)
                    result.evidence["ywh_quality"] = _qual
                    if _qual.get("warnings"):
                        for _w in _qual["warnings"][:3]:
                            step(f"  ywh: quality [{_qual['score']}/{_qual['total']}] {_w}")
                except Exception:
                    pass

                result.evidence["ywh_writeup"] = {
                    "title": _wu.title,
                    "severity": _wu.severity,
                    "vuln_class": _wu.vuln_class,
                    "platform_fields": _wu.platform_fields(),
                    "file": _wu_path or "",
                }
                step(f"  ywh: borrador de reporte generado → {_wu_path or 'evidence[ywh_writeup]'}")

                # E25: Auto-submit when confidence high and in scope
                try:
                    from .ywh_writeup import submit_to_ywh as _sub
                    # Default False: if scope-check stage was skipped/failed, don't assume in-scope
                    _scope_ok = result.evidence.get("ywh_scope", {}).get("in_scope", False)
                    _no_dup   = not result.evidence.get("ywh_duplicate", {}).get("duplicate", False)
                    _qual_ok  = result.evidence.get("ywh_quality", {}).get("ready_to_submit", False)
                    # verified=True is mandatory: heuristic confidence alone must never trigger auto-submit
                    if (result.verified and result.engine_confidence >= 0.90
                            and _scope_ok and _no_dup and _qual_ok):
                        _sub_res = _sub(_wu)
                        result.evidence["ywh_submission"] = _sub_res
                        if _sub_res.get("submitted"):
                            step(f"  ywh: ENVIADO → {_sub_res.get('url') or _sub_res.get('report_id')}")
                        elif "BINORACLE_SUBMIT not set" not in _sub_res.get("error", ""):
                            step(f"  ywh: envío falló: {_sub_res.get('error')}")
                except Exception:
                    pass

        except Exception as _wu_e:
            step(f"  ywh: error generando writeup: {_wu_e}")

    # ── Notifications: webhook / Telegram alert on verified CVE ──────────────
    if result.verified:
        _notify_verified(cve_id, result)

    # ── F27: cancel watchdog alarm ────────────────────────────────────────────
    if _f27_installed:
        try:
            import signal as _sig27
            _sig27.alarm(0)
            _sig27.signal(_sig27.SIGALRM, _old_handler)  # type: ignore[name-defined]
        except Exception:
            pass

    # Persist to ~/.binoracle/history/ so web_cve.py::_count_all_verified() sees this run
    _save_chain_to_history(result)

    return result


def run_full_chain(*args, **kwargs) -> "ChainResult":
    """Envoltorio de _run_full_chain_impl que garantiza (try/finally) que el watchdog F27
    (signal.alarm) nunca sobreviva a la llamada. La implementacion tiene muchos `return`
    tempranos y rutas de excepcion que se saltaban la cancelacion del final: la alarma
    pendiente disparaba TimeoutError ~1500s despues en codigo ajeno (p.ej. otro test)."""
    try:
        return _run_full_chain_impl(*args, **kwargs)
    finally:
        try:
            import signal as _sigw
            _sigw.alarm(0)
        except (AttributeError, OSError, ValueError):
            pass  # Windows / no es el hilo principal


def _notify_verified(cve_id: str, result: "ChainResult") -> None:
    """Fire optional notifications when a CVE is dynamically verified.

    Checks two env vars (never hardcoded):
      BINORACLE_WEBHOOK_URL  — POST JSON to this URL
      BINORACLE_TELEGRAM_TOKEN + BINORACLE_TELEGRAM_CHAT_ID — send Telegram message

    Both are optional and independent. Failures are silently ignored so they
    never block the main chain.
    """
    import json as _json
    import urllib.request as _req

    payload = {
        "cve_id": cve_id,
        "verified": True,
        "vuln_class": getattr(result.inv, "vuln_class", "") if result.inv else "",
        "report_path": result.report_path or "",
        "elapsed_s": round(result.elapsed_s, 1),
        "engine_confidence": result.engine_confidence,
    }

    # Webhook
    webhook_url = os.environ.get("BINORACLE_WEBHOOK_URL", "")
    if webhook_url:
        try:
            body = _json.dumps(payload).encode()
            rq = _req.Request(webhook_url, data=body,
                              headers={"Content-Type": "application/json"}, method="POST")
            with _req.urlopen(rq, timeout=8):
                pass
        except Exception:
            pass

    # Telegram
    tg_token = os.environ.get("BINORACLE_TELEGRAM_TOKEN", "")
    tg_chat  = os.environ.get("BINORACLE_TELEGRAM_CHAT_ID", "")
    if tg_token and tg_chat:
        try:
            vc = payload["vuln_class"] or "?"
            conf_pct = int(result.engine_confidence * 100)
            msg = (f"🔴 binoracle VERIFICADO\n"
                   f"CVE: {cve_id}\n"
                   f"Clase: {vc}\n"
                   f"Confianza: {conf_pct}%\n"
                   f"Tiempo: {payload['elapsed_s']}s")
            tg_url = f"https://api.telegram.org/bot{tg_token}/sendMessage"
            tg_body = _json.dumps({"chat_id": tg_chat, "text": msg}).encode()
            tg_req = _req.Request(tg_url, data=tg_body,
                                  headers={"Content-Type": "application/json"}, method="POST")
            with _req.urlopen(tg_req, timeout=8):
                pass
        except Exception:
            pass


# ── Auto-queue: NVD + Telegram feed → run_full_chain autonomously ─────────────

def auto_queue_nvd(days_back: int = 2, min_cvss: float = 7.0,
                   max_cves: int = 10, web_only: bool = True,
                   lang: str = "es", budget_s: float = 300.0,
                   priority_mode: str = "cvss",
                   on_step=None) -> List["ChainResult"]:
    """Fetch recent high-severity web CVEs from NVD and investigate each autonomously.

    Pulls CVEs published in the last `days_back` days with CVSS >= min_cvss,
    filters to web-related ones (unless web_only=False), and runs run_full_chain
    on each. Returns the list of ChainResult objects.

    priority_mode:
      "cvss"  — sort by CVSS score descending (default)
      "new"   — newest published first
      "cms"   — CMS-related CVEs first (WordPress/Drupal/Joomla), then by CVSS

    Usage:
        from binoracle.workflows.auto_chain import auto_queue_nvd
        results = auto_queue_nvd(days_back=1, min_cvss=8.0, priority_mode="cms")
        for r in results:
            print(r.cve_id, '✓' if r.verified else '?')
    """
    step = on_step or print

    # Adapt budget to available system resources if using the default value
    if budget_s == 300.0:
        budget_s = get_adaptive_budget(base_s=300.0)
        if budget_s != 300.0:
            step(f"auto_queue_nvd: budget adaptativo = {budget_s:.0f}s "
                 f"(basado en CPU/RAM/disco disponibles)")

    try:
        from .cvefeed import poll_nvd_new
        from .cve_lessons import detect_stack, get_lessons, record_cve_result
        from .cve_retry_queue import add_to_retry, mark_done, is_transient_error
        from .cve_seen import mark_seen as _mark_seen
        _dedup_available = True
    except ImportError as e:
        step(f"auto_queue_nvd: import error — {e}")
        _dedup_available = False
        return []

    # Startup: kill orphan lab containers from previous crashed runs (>30 min old)
    # This runs once per queue cycle, before any Docker work, to free ports early.
    try:
        from .genericverify import cleanup_stale_lab_containers, cleanup_docker_disk_pressure
        _orphans = cleanup_stale_lab_containers(prefix="bo_lab_", max_age_minutes=30)
        if _orphans:
            step(f"auto_queue_nvd: [startup] {len(_orphans)} contenedor(es) huérfano(s) "
                 f"eliminados al iniciar: {', '.join(_orphans[:4])}")
        # Also run disk pressure check at cycle start, not just per-lab
        _disk_startup = cleanup_docker_disk_pressure(min_free_gb=2.0, image_max_age_hours=24)
        if _disk_startup.get("actions"):
            step(f"auto_queue_nvd: [startup] disk cleanup: "
                 f"{_disk_startup['free_gb_before']:.1f}→{_disk_startup['free_gb_after']:.1f} GB libres")
    except Exception as _startup_e:
        step(f"auto_queue_nvd: [startup] cleanup error (non-fatal): {_startup_e}")

    step(f"auto_queue_nvd: consultando NVD (últimos {days_back}d, CVSS≥{min_cvss}, modo={priority_mode})…")
    entries = poll_nvd_new(days_back=days_back, min_cvss=min_cvss, web_only=web_only)

    # Additional sources: GHSA + OSV.dev (opt-in via BINORACLE_EXTRA_SOURCES=1)
    if os.environ.get("BINORACLE_EXTRA_SOURCES", "").strip() in ("1", "true", "yes"):
        try:
            from .cvefeed import poll_ghsa_new, poll_osv_new
            _ghsa = poll_ghsa_new(days_back=days_back, min_cvss=min_cvss)
            _osv = poll_osv_new(days_back=days_back, min_cvss=min_cvss)
            _extra = _ghsa + _osv
            if _extra:
                # Deduplicate: skip if CVE-ID already in NVD batch
                _nvd_ids = {e.cve_id for e in entries}
                _extra_new = [e for e in _extra if e.cve_id not in _nvd_ids]
                entries = entries + _extra_new
                step(f"auto_queue_nvd: +{len(_ghsa)} GHSA, +{len(_osv)} OSV "
                     f"({len(_extra_new)} nuevos tras dedup con NVD)")
        except Exception as _src_e:
            step(f"auto_queue_nvd: fuentes extra error (non-fatal): {_src_e}")
    if not entries:
        step("auto_queue_nvd: sin CVEs nuevos")
        return []

    # Deduplicate: skip CVEs already processed in a recent cycle.
    # KEV CVEs that were previously unverified bypass the TTL and are always re-eligible.
    if _dedup_available:
        _before_dedup = len(entries)
        # Collect KEV entries from the current batch for the bypass set
        _kev_cve_ids = {e.cve_id for e in entries if getattr(e, "in_cisa_kev", False)}
        from .cve_seen import filter_unseen as _filter_unseen
        _eligible_ids = set(_filter_unseen(
            [e.cve_id for e in entries], kev_ids=_kev_cve_ids))
        entries = [e for e in entries if e.cve_id in _eligible_ids]
        _skipped = _before_dedup - len(entries)
        if _skipped:
            step(f"auto_queue_nvd: {_skipped} CVEs ya procesados recientemente — omitidos "
                 f"(KEV bypass={len(_kev_cve_ids)})")
        if not entries:
            step("auto_queue_nvd: todos los CVEs de este ciclo ya fueron procesados — fin")
            return []

    # Smart CVE triage: filter out CVEs that binoracle cannot investigate
    # These are CVEs in firmware, kernel, C/C++ native code, or hardware —
    # outside the web app attack surface binoracle is designed for.
    _SKIP_PATTERNS = [
        # kernel / OS / firmware
        "linux kernel", "windows kernel", "bios", "uefi", "firmware", "bootloader",
        "embedded", "microcontroller", "hypervisor", "vmware esxi",
        # C/C++ native libs with no web surface
        "openssl", "libssl", "libc", "glibc", "libpng", "libxml", "libcurl",
        # Networking gear
        "cisco ios", "juniper junos", "palo alto", "checkpoint",
        # DB engines (not web apps using them)
        "mysql server", "mariadb server", "postgresql server",
        # Mobile
        "ios <", "ipados", "android kernel", "samsung kernel",
    ]
    _PREFER_PATTERNS = [
        # Explicit web stack keywords
        "cms", "wordpress", "drupal", "joomla", "ghost", "strapi", "directus",
        "wagtail", "craft cms", "payload cms", "django", "flask", "fastapi",
        "rails", "ruby on rails", "express", "nestjs", "graphql", "rest api",
        "web application", "web app", "authentication", "authorization",
        "api endpoint", "http request", "sql injection", "xss", "csrf",
        # Additional high-value targets
        "mattermost", "nextcloud", "gitea", "keycloak", "authentik", "jellyfin",
        "audiobookshelf", "h3", "fastify", "hapi", "koa", "nuxt",
        "privilege escalation", "unauthenticated", "pre-auth", "remote code",
        "arbitrary file", "path traversal", "server-side request", "injection",
    ]

    # Build stack verification rate map for dynamic triage boosting
    _verified_stacks: dict[str, float] = {}
    try:
        from .cve_lessons import all_stacks_summary
        for _srow in all_stacks_summary():
            _st = _srow.get("stack", "")
            _vr = float(_srow.get("verified_rate", 0))
            if _st and _vr > 0:
                _verified_stacks[_st] = _vr
    except Exception:
        pass

    # Load YWH scope filter (if configured) — skip CVEs not matching any program scope
    _scope_filter_active = False
    try:
        from .ywh_scope import cve_matches_scope, scope_summary as _scope_summary
        _scope_msg = _scope_summary()
        step(f"auto_queue_nvd: {_scope_msg}")
        _scope_filter_active = "permissive" not in _scope_msg
    except Exception:
        pass

    _before = len(entries)
    _filtered = []
    for _e in entries:
        _desc = _e.description.lower()
        # Skip if any skip pattern matches
        if any(_sk in _desc for _sk in _SKIP_PATTERNS):
            continue
        # Scope filter: skip CVEs outside configured YWH programs
        if _scope_filter_active:
            try:
                _cpe = getattr(_e, "cpe_products", None) or []
                _sr = cve_matches_scope(_e.cve_id, _e.description, _cpe)
                if not _sr["in_scope"]:
                    continue
            except Exception:
                pass
        _filtered.append(_e)
    entries = _filtered
    _after = len(entries)
    if _after < _before:
        step(f"auto_queue_nvd: smart triage eliminó {_before - _after} CVEs fuera de scope "
             f"(firmware/kernel/native) — quedan {_after}")

    # Boost web-relevant CVEs within the filtered list.
    # Additional boost from historical stack verification rate (learned from past runs).
    # Vuln class keywords that the engine can verify — exact matches score +1.5 each
    _VERIFIABLE_VULN_CLASSES = [
        "sql injection", "sqli", "xss", "cross-site scripting",
        "path traversal", "directory traversal", "lfi", "local file inclusion",
        "ssrf", "server-side request forgery",
        "rce", "remote code execution", "command injection",
        "insecure deserialization", "authentication bypass", "auth bypass",
        "missing authorization", "broken access control", "idor",
        "open redirect", "csrf", "cross-site request forgery",
        "ssti", "server-side template injection",
        "jwt", "privilege escalation", "nosql injection",
    ]
    # CMS/stacks with a dedicated verifier get a fixed priority boost because the
    # engine can run a full Docker lab for them (not just static analysis).
    # Ordered by verifier maturity: highest boost = most battle-tested verifiers.
    _DEDICATED_VERIFIER_BOOST: dict[str, float] = {
        "wordpress": 3.0, "wp plugin": 3.0, "wp-": 3.0,
        "drupal": 2.5,
        "joomla": 2.0,
        "ghost": 2.0, "ghost cms": 2.0,
        "strapi": 2.0,
        "directus": 1.8,
        "wagtail": 1.8,
        "craft cms": 1.8, "craftcms": 1.8,
        "payload cms": 1.8, "payloadcms": 1.8,
        "django": 1.5, "flask": 1.5, "fastapi": 1.5,
        "rails": 1.5, "ruby on rails": 1.5,
        "express": 1.3, "nestjs": 1.3, "next.js": 1.3,
        "gitea": 1.2, "nextcloud": 1.2, "mattermost": 1.2,
        "concrete5": 1.0, "concrete cms": 1.0,
        "modx": 1.0,
    }

    def _triage_score(e) -> float:
        _d = e.description.lower()
        _web_score = sum(1 for _pw in _PREFER_PATTERNS if _pw in _d)
        # Bonus for explicitly named verifiable vuln classes — the engine has precheck rules for these
        _vc_score = sum(1.5 for _vc in _VERIFIABLE_VULN_CLASSES if _vc in _d)
        # Fixed boost for CMS/stacks with a dedicated Docker verifier
        _verifier_boost = max(
            (_v for _kw, _v in _DEDICATED_VERIFIER_BOOST.items() if _kw in _d),
            default=0.0,
        )
        # Dynamic boost: if we have good verification rate on this stack, prioritize
        _stack_boost = max(
            (_vr * 2.0 for _st, _vr in _verified_stacks.items() if _st in _d),
            default=0.0,
        )
        # Source code availability boost (+1.5) — CVEs with GitHub/GitLab refs can get patch diffs
        _refs = getattr(e, "references", []) or []
        _has_source_ref = any(
            any(h in str(r) for h in ("github.com", "gitlab.com", "gitea.io", "codeberg.org"))
            for r in _refs[:10]
        )
        _source_boost = 1.5 if _has_source_ref else 0.0
        return (_web_score + _vc_score + _verifier_boost + _stack_boost
                + _source_boost + e.cvss_score / 10.0)

    # Apply priority_mode sort
    _cms_kws = ("wordpress", "drupal", "joomla", "wp-")
    if priority_mode == "new":
        entries = sorted(entries, key=lambda e: e.published, reverse=True)
    elif priority_mode == "cms":
        entries = sorted(entries,
                         key=lambda e: (not any(k in e.description.lower() for k in _cms_kws),
                                        -e.cvss_score))
    elif priority_mode in ("epss", "epss+kev", "exploitation"):
        # Prioritize CVEs with highest real-world exploitation probability:
        # 1. CISA KEV (actively exploited in the wild) → top tier
        # 2. High EPSS score (models predicts high exploitation probability)
        # 3. CVSS score as tiebreaker
        # EPSS scores come from NvdEntry.epss_score (None if not fetched yet)
        def _epss_kev_score(e) -> float:
            _base = e.cvss_score / 10.0  # 0.0–1.0
            _epss = float(getattr(e, "epss_score", 0) or 0)
            _kev = 2.0 if getattr(e, "in_cisa_kev", False) else 0.0
            # EPSS contribution: 0–3.0 (normalized × 3 to weight similar to CVSS)
            # KEV: +2.0 hard bonus (always wins unless EPSS is very high)
            return _base + min(_epss * 3.0, 3.0) + _kev
        entries = sorted(entries, key=_epss_kev_score, reverse=True)
        _n_kev = sum(1 for e in entries if getattr(e, "in_cisa_kev", False))
        _n_epss_hi = sum(1 for e in entries if (getattr(e, "epss_score", 0) or 0) >= 0.50)
        step(f"auto_queue_nvd: modo epss+kev — {_n_kev} en CISA KEV, "
             f"{_n_epss_hi} con EPSS≥50%")
    else:
        # "cvss" or default: sort by combined triage score (web relevance + CVSS)
        entries = sorted(entries, key=_triage_score, reverse=True)
        # Log top-5 scores for debugging/auditing triage decisions
        if entries:
            _score_summary = [(e.cve_id, round(_triage_score(e), 2)) for e in entries[:5]]
            step("auto_queue_nvd: triage top-5 scores: "
                 + ", ".join(f"{cid}={sc}" for cid, sc in _score_summary))
    # default "cvss" — poll_nvd_new already returns sorted by CVSS desc

    # parallel controls concurrent investigation (default 1 = serial for safety
    # since each investigation spins up Docker containers)
    _parallel = max(1, min(int(os.environ.get("BINORACLE_PARALLEL", "1")), 4))
    step(f"auto_queue_nvd: {len(entries)} CVEs nuevos — procesando hasta {max_cves} "
         f"(concurrencia={_parallel})")
    results: list = []

    def _run_one(entry) -> "ChainResult":
        step(f"\n{'='*60}")
        step(f"auto_queue_nvd: investigando {entry.cve_id} (CVSS {entry.cvss_score})")
        step(f"  {entry.description[:120]}…")
        stack = detect_stack(entry.description)
        prior = get_lessons(stack)
        if prior:
            step(f"  lecciones previas ({stack}): tasa_verificación="
                 f"{prior.get('verified_rate', 0):.0%}, "
                 f"endpoints={prior.get('top_endpoints', [])[:2]}")
        # Mark as seen before running so parallel runs don't duplicate it
        if _dedup_available:
            try:
                _mark_seen(entry.cve_id, verified=False)
            except Exception:
                pass
        try:
            r = run_full_chain(entry.cve_id, lang=lang, budget_s=budget_s,
                               on_step=step, save_report=True)
            status = "✓ VERIFICADO" if r.verified else "? LLM-razonado"
            step(f"  {entry.cve_id}: {status}")
            # Update seen registry with final verification status
            if _dedup_available:
                try:
                    _mark_seen(entry.cve_id, verified=r.verified)
                except Exception:
                    pass
            inv = getattr(r, "inv", None)
            endpoint = bypass_hdr = bypass_val = vuln_cls = ""
            if inv:
                notes = getattr(inv, "llm_notes", {}) or {}
                endpoint = notes.get("endpoint") or ""
                bypass_hdr = notes.get("bypass_header") or ""
                bypass_val = notes.get("bypass_value") or ""
                vuln_cls = getattr(inv, "vuln_class", "") or notes.get("vuln_class", "")
            record_cve_result(stack, entry.cve_id, endpoint, r.verified,
                              bypass_hdr, bypass_val, vuln_cls)
            if r.verified:
                mark_done(entry.cve_id)
            elif r.error and is_transient_error(r.error):
                step(f"  {entry.cve_id}: error transitorio — añadiendo a retry queue")
                add_to_retry(entry.cve_id, r.error, stack)
            return r
        except Exception as exc:
            step(f"  {entry.cve_id}: error — {exc}")
            add_to_retry(entry.cve_id, str(exc), "")
            _err = ChainResult(cve_id=entry.cve_id)
            _err.error = str(exc)
            return _err

    if _parallel > 1:
        import concurrent.futures as _cf
        with _cf.ThreadPoolExecutor(max_workers=_parallel) as pool:
            futures = [pool.submit(_run_one, e) for e in entries[:max_cves]]
            for fut in _cf.as_completed(futures):
                try:
                    results.append(fut.result())
                except Exception as exc:
                    step(f"auto_queue_nvd: error en hilo — {exc}")
    else:
        for entry in entries[:max_cves]:
            # Watchdog: warn if previous CVE left the engine hung (heartbeat stale)
            _hb = check_engine_heartbeat(max_silence_s=900.0)
            if not _hb["alive"] and _hb["age_s"] > 0:
                step(f"[watchdog] ⚠ heartbeat desactualizado hace {_hb['age_s']:.0f}s "
                     f"(última stage: {_hb['stage']!r}) — posible cuelgue anterior")
            results.append(_run_one(entry))

    # Dedup stats at end of cycle
    if _dedup_available:
        try:
            from .cve_seen import seen_summary as _seen_summary
            _stats = _seen_summary()
            step(
                f"auto_queue_nvd: ciclo completado — "
                f"procesados={len(results)}, "
                f"dedup_activos={_stats.get('total_active', 0)} "
                f"(verificados={_stats.get('verified', 0)}, "
                f"no-verificados={_stats.get('unverified', 0)})"
            )
        except Exception:
            pass
    return results


def retry_failed_cves(max_cves: int = 5, lang: str = "es",
                      budget_s: float = 300.0, on_step=None) -> List["ChainResult"]:
    """Retry CVEs that previously failed with transient errors.

    Fetches pending CVEs from the retry queue (not older than 24h, max 3 attempts),
    runs run_full_chain on each, and updates the queue accordingly.
    """
    step = on_step or print
    try:
        from .cve_retry_queue import (get_pending_entries, mark_done, mark_attempt,
                                      is_transient_error)
    except ImportError as e:
        step(f"retry_failed_cves: import error — {e}")
        return []

    # _SOURCE_UNAVAIL: errors where source download will likely fail again.
    # For these, pass skip_source_download=True to avoid wasting budget on a
    # dead GitHub/GitLab URL — static precheck + LLM hypothesis still run.
    _SOURCE_UNAVAIL_PATTERNS = (
        "source not found", "clone fail", "repository not found",
        "checkout error", "download fail", "not found", "404",
        "github 403", "github 429", "rate limit",
    )

    pending_entries = get_pending_entries()[:max_cves]
    if not pending_entries:
        step("retry_failed_cves: sin CVEs pendientes de reintento")
        return []

    step(f"retry_failed_cves: reintentando {len(pending_entries)} CVEs fallidos…")
    results = []
    for entry in pending_entries:
        cve_id = entry["cve_id"]
        last_error = (entry.get("last_error") or "").lower()
        _skip_src = any(pat in last_error for pat in _SOURCE_UNAVAIL_PATTERNS)
        if _skip_src:
            step(f"\nretry_failed_cves: {cve_id} — omitiendo descarga de código fuente "
                 f"(error previo: {entry.get('last_error','?')[:80]})")
        else:
            step(f"\nretry_failed_cves: reintentando {cve_id}")
        try:
            _extra_kw: dict = {}
            if _skip_src:
                _extra_kw["skip_source_download"] = True
            r = run_full_chain(cve_id, lang=lang, budget_s=budget_s,
                               on_step=step, save_report=True, **_extra_kw)
            results.append(r)
            if r.verified or not r.error:
                mark_done(cve_id)
                step(f"  {cve_id}: {'✓ VERIFICADO' if r.verified else '? completado'} "
                     f"— eliminado de retry queue")
            elif is_transient_error(r.error):
                mark_attempt(cve_id, r.error)
                step(f"  {cve_id}: sigue fallando — intento registrado")
            else:
                mark_done(cve_id)
                step(f"  {cve_id}: error no-transitorio — eliminado de retry queue")
        except Exception as exc:
            step(f"  {cve_id}: excepción — {exc}")
            mark_attempt(cve_id, str(exc))
    return results


def auto_queue_telegram(channel: str = "CVENotify", web_only: bool = False,
                        max_cves: int = 10, lang: str = "es",
                        budget_s: float = 300.0, on_step=None) -> List["ChainResult"]:
    """Poll Telegram @CVENotify for new CVE mentions and investigate each.

    Complements auto_queue_nvd — Telegram often publishes CVEs before NVD.
    """
    step = on_step or print
    try:
        from .cvefeed import poll_new_cve_mentions
    except ImportError as e:
        step(f"auto_queue_telegram: no se puede importar cvefeed — {e}")
        return []

    step(f"auto_queue_telegram: consultando @{channel}…")
    mentions = poll_new_cve_mentions(channel=channel)
    if web_only:
        mentions = [m for m in mentions if m.cms_related]
    if not mentions:
        step("auto_queue_telegram: sin CVEs nuevos")
        return []

    step(f"auto_queue_telegram: {len(mentions)} CVEs nuevos")
    results = []
    for m in mentions[:max_cves]:
        step(f"\nauto_queue_telegram: investigando {m.cve_id}")
        try:
            r = run_full_chain(m.cve_id, lang=lang, budget_s=budget_s,
                               on_step=step, save_report=True)
            results.append(r)
            step(f"  {m.cve_id}: {'✓' if r.verified else '?'}")
        except Exception as exc:
            step(f"  {m.cve_id}: error — {exc}")
    return results


def process_never_attempted_cves(
    max_cves: int = 10,
    min_cvss: float = 7.0,
    lang: str = "es",
    budget_s: float = 300.0,
    reports_dir: str = "binoracle_batch_reports",
    on_step=None,
    cve_filter: "Optional[List[str]]" = None,
) -> List["ChainResult"]:
    """Re-run full chain on CVEs that have been investigated but never verified.

    Scans `reports_dir` for JSON files where `attempt_evidence` is absent/empty
    and `verified` is falsy — these have an LLM hypothesis but no dynamic test.
    Sorts by CVSS descending and processes up to `max_cves`, re-running
    run_full_chain so the verifier phase runs with the saved docker_image /
    dockerfile_body / confirm_string as hints.
    """
    import json as _j, os as _os, re as _re_na
    step = on_step or print

    # Purge lock files older than 60 minutes — these are always stale (a live scan
    # would have finished or been killed long ago). This prevents the scan from
    # blocking on locks left by processes killed with SIGKILL or via orphaned workers.
    import time as _time_lk
    _now_lk = _time_lk.time()
    for _lk_fname in _os.listdir(reports_dir):
        if not _lk_fname.endswith(".json.lock"):
            continue
        _lk_fpath = _os.path.join(reports_dir, _lk_fname)
        try:
            _lk_age = _now_lk - _os.path.getmtime(_lk_fpath)
            if _lk_age > 3600:  # 60 minutes
                _os.remove(_lk_fpath)
                step(f"lock obsoleto eliminado (>{int(_lk_age//60)}m): {_lk_fname}")
        except OSError:
            pass

    # Collect never-attempted CVEs with enough config to try
    candidates = []
    _cve_set = set(cve_filter) if cve_filter else None
    for fname in sorted(_os.listdir(reports_dir)):
        if not fname.endswith(".json"):
            continue
        fpath = _os.path.join(reports_dir, fname)
        if _cve_set:
            _cve_id_check = fname.replace(".json", "")
            if _cve_id_check not in _cve_set:
                continue
        # Skip CVEs that another concurrent batch is currently processing.
        # If we CAN acquire the lock exclusively, the previous process crashed and
        # left a stale lock — remove it so this CVE becomes eligible again.
        _lock_path_scan = fpath + ".lock"
        if _os.path.exists(_lock_path_scan):
            try:
                import fcntl as _fcntl_scan
                with open(_lock_path_scan, "w") as _lf_scan:
                    _fcntl_scan.flock(_lf_scan, _fcntl_scan.LOCK_EX | _fcntl_scan.LOCK_NB)
                    _fcntl_scan.flock(_lf_scan, _fcntl_scan.LOCK_UN)
                # Got the lock → it was stale (process died); clean up and proceed
                try:
                    _os.remove(_lock_path_scan)
                    step(f"lock huerfano eliminado: {fname} (proceso previo terminó sin limpiar)")
                except OSError:
                    pass
            except (OSError, IOError):
                step(f"saltando {fname} (otro proceso lo tiene bloqueado)")
                continue
        try:
            with open(fpath, encoding="utf-8") as fh:
                d = _j.load(fh)
        except Exception:
            continue
        if not isinstance(d, dict):
            continue
        if d.get("verified"):
            # Only skip if dynamically verified — outer verified=True without
            # dynamic_verify.verified=True is a false positive that must be retried.
            _dv_outer = d.get("dynamic_verify")
            if isinstance(_dv_outer, dict) and _dv_outer.get("verified"):
                continue
            # False positive: outer verified=True but no dynamic confirmation → fall through
        # Skip only if a real attempt was made (not just intel enrichment/patch analysis)
        # attempt_evidence with just patch data (raw_patch_text, patch_analysis) is intel
        # enrichment, not a verification attempt — only skip if "attempted": True is set.
        # Exception: "hollow attempts" — attempted=True but no steps, no blockers, and
        # dynamic_verify is empty — indicate the agent crashed before writing any output;
        # these are treated as retry-eligible so they don't get stuck forever.
        _ae = d.get("attempt_evidence")
        if isinstance(_ae, dict) and _ae.get("attempted"):
            _dv = d.get("dynamic_verify") or {}
            _steps = d.get("steps") or []
            _bl = d.get("blockers") or []
            _hollow = not _dv and not _steps and not _bl
            # cve_filter forces retry even if previously attempted (analyst explicitly requested)
            _force_retry = bool(_cve_set and d.get("cve_id") in _cve_set)
            if not _hollow and not _force_retry:
                # Exception: cheerleader has a confident suggested fix → apply & retry
                _cheer = (_ae.get("cheerleader") or {}) if isinstance(_ae, dict) else {}
                _sf = (_cheer.get("suggested_fix") or {}) if isinstance(_cheer, dict) else {}
                _conf = float(_cheer.get("confidence", 0) or 0) if isinstance(_cheer, dict) else 0
                if _conf > 0.5 and _sf and any(_sf.get(k) for k in ("endpoint", "param", "sqli_param")):
                    _patched = {k: v for k, v in _sf.items() if v}
                    # Normalize: "param" → "sqli_param" for SQLi CVEs
                    if _patched.get("param") and not _patched.get("sqli_param"):
                        _vc = (d.get("vuln_class") or (d.get("llm_notes") or {}).get("vuln_class") or "").lower()
                        if "sql" in _vc:
                            _patched["sqli_param"] = _patched["param"]
                    # Guard: reject cheerleader suggestions that inject WordPress endpoints
                    # into non-WordPress CVEs (cross-CMS hallucination protection).
                    _notes_check = d.get("llm_notes") or {}
                    _cms_check = (_notes_check.get("cms") or "").lower()
                    _img_check = (_notes_check.get("docker_image") or "").lower()
                    _src_check = (_notes_check.get("source_url") or "").lower()
                    _is_wp_cve = (
                        "wordpress" in _cms_check or "wordpress" in _img_check
                        or "wordpress.org" in _src_check or "wordpress" in _src_check
                        or any("wordpress" in (p or "").lower()
                               for p in (_notes_check.get("companion_plugins") or []))
                    )
                    _cheer_ep = (_patched.get("endpoint") or "").lower()
                    _wp_endpoints = ("admin-ajax.php", "wp-json/", "wp-admin/", "wp-login")
                    _is_wp_ep = any(wpe in _cheer_ep for wpe in _wp_endpoints)
                    if _is_wp_ep and not _is_wp_cve:
                        step(f"{d.get('cve_id','?')}: cheerleader bloqueado — sugirió endpoint WP "
                             f"'{_cheer_ep}' para CVE no-WordPress (framework={_src_check[:40]})")
                        continue
                    d["llm_notes"] = {**(d.get("llm_notes") or {}), **_patched}
                    d["attempt_evidence"] = {"_cheerleader_retry": True}
                    try:
                        with open(fpath, "w", encoding="utf-8") as _fhw:
                            _j.dump(d, _fhw, ensure_ascii=False, indent=2)
                        step(f"{d.get('cve_id','?')}: cheerleader-guided retry → {list(_patched.keys())}")
                    except Exception:
                        continue
                else:
                    continue
        elif _ae and not isinstance(_ae, dict):
            continue  # Non-dict truthy sentinel → skip
        n = d.get("llm_notes") or {}
        # Must have some Docker config OR a valid WP plugin source (slug only, no pip/pypi)
        # OR a supported CMS (craftverify.py provides its own Docker setup)
        has_docker = bool(n.get("dockerfile_body") or n.get("docker_image"))
        _src = n.get("source_url", "") or ""
        # WP plugin slug: lowercase/digits/hyphens, no '=', no '/', no extension
        _is_wp_slug = bool(_src and not _src.startswith("http")
                           and not _re_na.search(r'[=./]', _src))
        # WP.org plugin URL: handles wordpress.org/plugins/, plugins.svn.wordpress.org/,
        # and downloads.wordpress.org/plugin/ (all point to WP plugin source code)
        _is_wp_org_url = bool(_src and (
            "wordpress.org/plugins/" in _src
            or "plugins.svn.wordpress.org/" in _src
            or "downloads.wordpress.org/plugin/" in _src
        ))
        has_wp_source = _is_wp_slug or _is_wp_org_url
        # Supported CMSes that have their own verifier (craftverify, etc.)
        _cms = (n.get("cms") or "").lower()
        has_cms_verifier = _cms in ("craft", "craftcms")
        # GitHub/GitLab source URL: engine can download + deterministic wrapper handles Docker setup
        # (e.g. Gradio, aiohttp, Werkzeug -- library CVEs with no docker_image in llm_notes)
        _is_code_url = bool(_src and n.get("endpoint") and (
            _src.startswith("https://github.com/")
            or _src.startswith("https://gitlab.com/")
        ))
        if not has_docker and not has_wp_source and not has_cms_verifier and not _is_code_url:
            continue
        # Endpoint is required for Docker CVEs (engine can't derive it from a container).
        # WP plugin and CMS CVEs can derive it from PHP source hooks — skip the gate for them.
        if not n.get("endpoint") and has_docker and not has_wp_source and not has_cms_verifier:
            continue
        cvss = d.get("cvss_score") or 0.0
        # Skip CVSS gate when caller provided an explicit cve_filter list —
        # the caller already chose which CVEs to attempt.
        if cvss < min_cvss and not _cve_set:
            continue
        # Prefer EPSS score for ordering (higher exploitation probability first)
        epss = float(n.get("_intel_epss", 0) or 0)
        # Composite score: EPSS * 10 + CVSS/10 → EPSS dominates, CVSS breaks ties
        score = epss * 10.0 + (cvss / 10.0)
        candidates.append((score, d.get("cve_id", fname.replace(".json", ""))))

    candidates.sort(key=lambda x: -x[0])
    step(f"process_never_attempted_cves: {len(candidates)} CVEs elegibles, procesando hasta {max_cves}")

    # ── Init LLM once for the whole batch (avoids F30 watchdog 60s×3 per CVE) ──
    _shared_config = None
    _shared_llm = None
    try:
        from ..config import load_config as _lc
        _shared_config = _lc()
    except Exception:
        _shared_config = {}
    _shared_fast_llm = None
    try:
        from ..llm import make_backend as _mb, make_fast_backend as _mbf
        _shared_llm = _mb(_shared_config)
        _llm_model_name = (getattr(_shared_llm, "model", None)
                           or getattr(getattr(_shared_llm, "config", None), "model", "?"))
        _shared_fast_llm = _mbf(_shared_config)
        _fast_model_name = (getattr(_shared_fast_llm, "model", None)
                            or getattr(getattr(_shared_fast_llm, "config", None), "model", "?"))
        step(f"process_never_attempted_cves: LLM={_llm_model_name} fast={_fast_model_name}")
    except Exception as _e:
        step(f"process_never_attempted_cves: LLM no disponible ({_e}) — modo determinístico")

    results = []
    for _, cve_id in candidates[:max_cves]:
        step(f"\nprocess_never_attempted_cves: ejecutando {cve_id}...")
        try:
            # Load analyst notes from the batch JSON as hints so that
            # investigate_cve receives cms, endpoint, confirm_string, etc.
            # These are set by the analyst and must override the LLM hypothesis.
            _batch_path = _os.path.join(reports_dir, f"{cve_id}.json")
            _analyst_hints = None
            try:
                with open(_batch_path, encoding="utf-8") as _fh:
                    _bd = _j.load(_fh)
                _raw_notes = _bd.get("llm_notes") or {}
                # Pass all analyst-set fields as hints; investigate_cve merges them
                # into inv.llm_notes after the LLM hypothesis, so analyst wins.
                if _raw_notes:
                    _analyst_hints = {k: v for k, v in _raw_notes.items() if v is not None}
            except Exception:
                pass
            # Collect every step message for historial replay (last 800 lines max)
            _exec_logs: list[str] = []
            def _step_capture(msg: str, _orig_step=step, _logs=_exec_logs):
                _orig_step(msg)
                _logs.append(str(msg))
            # Allow per-CVE budget override via llm_notes.budget_s
            _per_cve_budget = float((_analyst_hints or {}).get("budget_s") or 0)
            _cve_budget = max(budget_s, _per_cve_budget) if _per_cve_budget else budget_s
            if _cve_budget != budget_s:
                step(f"  budget override: {_cve_budget:.0f}s (default={budget_s:.0f}s)")
            r = run_full_chain(cve_id, lang=lang, budget_s=_cve_budget,
                               on_step=_step_capture, save_report=True,
                               config=_shared_config, llm=_shared_llm,
                               fast_llm=_shared_fast_llm,
                               hints=_analyst_hints or None)
            results.append(r)
            # Persist the new verified/attempt status back to the batch report JSON.
            # Uses an exclusive lock file (.lock) to prevent concurrent batch processes
            # from overwriting each other's results.
            _out_path = _os.path.join(reports_dir, f"{cve_id}.json")
            _lock_path = _out_path + ".lock"
            if _os.path.exists(_out_path):
                try:
                    import fcntl as _fcntl
                    with open(_lock_path, "w") as _lf:
                        _fcntl.flock(_lf, _fcntl.LOCK_EX)
                        try:
                            with open(_out_path, encoding="utf-8") as fh:
                                _existing = _j.load(fh)
                            _existing["verified"] = r.verified
                            _existing["engine_confidence"] = r.engine_confidence
                            # Always record attempt_evidence so the CVE is not retried in every batch;
                            # use a sentinel when evidence is empty (craftverify, timeout, etc.)
                            _ae = dict(r.evidence) if r.evidence else {}
                            _ae["attempted"] = True  # always set — r.evidence may not contain it
                            _ae.setdefault("source", "auto_chain")
                            # Also merge inv.attempt_evidence (Docker lab result details)
                            _inv_ae = getattr(r.inv, "attempt_evidence", None) if r.inv else None
                            if _inv_ae and isinstance(_inv_ae, dict):
                                for _ak, _av in _inv_ae.items():
                                    if _ak not in _ae:
                                        try:
                                            _j.dumps(_av, default=str)
                                            _ae[_ak] = _av
                                        except Exception:
                                            _ae[_ak] = str(_av)[:200]
                            _existing["attempt_evidence"] = _ae
                            # Also persist investigation steps, blockers, llm_notes and
                            # static_analysis so failed CVEs are not hollow — the analyst and
                            # cheerleader need this context for diagnosis and retry.
                            # Bug real: blockers/llm_notes/static_analysis no existen en
                            # ChainResult (solo en el Investigation real, r.inv) -- getattr(r,
                            # "blockers", None) con el default silencioso siempre devolvia None,
                            # asi que estos 3 bloques nunca se ejecutaban (solo "steps", que SI
                            # existe en ChainResult, se persistia de verdad).
                            if getattr(r, "steps", None):
                                _existing["steps"] = r.steps
                            _r_inv = getattr(r, "inv", None)
                            if getattr(_r_inv, "blockers", None):
                                _existing["blockers"] = _r_inv.blockers
                            if getattr(_r_inv, "llm_notes", None):
                                _merged_notes = dict(_existing.get("llm_notes") or {})
                                for _k, _v in _r_inv.llm_notes.items():
                                    if _v is not None:
                                        _merged_notes[_k] = _v
                                _existing["llm_notes"] = _merged_notes
                            if getattr(_r_inv, "static_analysis", None):
                                _existing["static_analysis"] = _r_inv.static_analysis
                            # Persist execution logs for historial replay (web UI)
                            if _exec_logs:
                                _existing["execution_logs"] = _exec_logs[-800:]
                            # Persist dynamic_verify for both verified AND failed runs
                            # so the web UI shows what happened (endpoint hit, detail, etc.)
                            _inv_dv = getattr(r.inv, "dynamic_verify", None) if r.inv else None
                            if r.verified:
                                # Build a JSON-safe evidence dict (drop non-serializable blobs)
                                _dv_evidence = {}
                                for _ek, _ev in (r.evidence or {}).items():
                                    try:
                                        _j.dumps(_ev, default=str)
                                        _dv_evidence[_ek] = _ev
                                    except Exception:
                                        _dv_evidence[_ek] = str(_ev)[:200]
                                # Merge inv.dynamic_verify (has detail, logs, evidence from lab)
                                if _inv_dv:
                                    _dv_evidence.update({k: v for k, v in _inv_dv.items()
                                                         if k not in _dv_evidence})
                                _existing["dynamic_verify"] = {
                                    "verified": True,
                                    "evidence": _dv_evidence,
                                }
                            elif _inv_dv and _inv_dv.get("attempted"):
                                # Failed attempt: persist the lab result for diagnosis
                                try:
                                    _j.dumps(_inv_dv, default=str)
                                    _existing["dynamic_verify"] = _inv_dv
                                except Exception:
                                    _existing["dynamic_verify"] = {
                                        "attempted": True,
                                        "verified": False,
                                        "detail": str(_inv_dv.get("detail", ""))[:300],
                                    }
                            with open(_out_path, "w", encoding="utf-8") as fh:
                                _j.dump(_existing, fh, indent=2, ensure_ascii=False, default=str)
                            # Verify write: check that dynamic_verify was persisted
                            if r.verified:
                                try:
                                    with open(_out_path, encoding="utf-8") as _vf:
                                        _vd = _j.load(_vf)
                                    if not _vd.get("dynamic_verify", {}).get("verified"):
                                        step(f"  {cve_id}: WARN dynamic_verify no persistido, reintentando")
                                        _vd["dynamic_verify"] = {"verified": True, "source": "batch_retry"}
                                        with open(_out_path, "w", encoding="utf-8") as _vf2:
                                            _j.dump(_vd, _vf2, indent=2, ensure_ascii=False, default=str)
                                except Exception:
                                    pass
                        finally:
                            _fcntl.flock(_lf, _fcntl.LOCK_UN)
                    step(f"  {cve_id}: batch JSON actualizado ({_out_path})")
                except Exception as _save_e:
                    step(f"  {cve_id}: advertencia al actualizar JSON — {_save_e}")
            step(f"  {cve_id}: {'✓ VERIFICADO' if r.verified else '? completado'}")
        except Exception as exc:
            step(f"  {cve_id}: error — {exc}")
            # Mark the CVE as attempted so it is not retried in every future batch
            # (without this, an exception before the JSON save leaves it unprocessed forever).
            _out_path = _os.path.join(reports_dir, f"{cve_id}.json")
            _lock_path = _out_path + ".lock"
            if _os.path.exists(_out_path):
                try:
                    import fcntl as _fcntl
                    with open(_lock_path, "w") as _lf:
                        _fcntl.flock(_lf, _fcntl.LOCK_EX)
                        try:
                            with open(_out_path, encoding="utf-8") as _fh:
                                _exc_data = _j.load(_fh)
                            # Always mark attempted=True; merge into existing attempt_evidence
                            _exc_ae = _exc_data.get("attempt_evidence") or {}
                            if isinstance(_exc_ae, dict):
                                _exc_ae["attempted"] = True
                                _exc_ae.setdefault("source", "auto_chain_exception")
                                _exc_ae["error"] = str(exc)[:200]
                            else:
                                _exc_ae = {"attempted": True, "source": "auto_chain_exception",
                                           "error": str(exc)[:200]}
                            _exc_data["attempt_evidence"] = _exc_ae
                            with open(_out_path, "w", encoding="utf-8") as _fh2:
                                _j.dump(_exc_data, _fh2, indent=2, ensure_ascii=False, default=str)
                            step(f"  {cve_id}: attempt_evidence marcado tras excepcion para evitar retry infinito")
                        finally:
                            _fcntl.flock(_lf, _fcntl.LOCK_UN)
                except Exception:
                    pass
    return results


def _build_repair_prompt(
    cve_id: str, description: str, llm_notes: dict, attempt_evidence: dict,
    patch_diff_structured: Optional[dict] = None,
) -> tuple:
    """Return (system_prompt, user_message) that ask the LLM to fix a failed hypothesis.

    Diagnoses the dominant failure signal from attempt_evidence so the LLM
    knows exactly which fields to correct instead of rewriting everything.
    """
    ae_str = str(attempt_evidence)

    # Collect all HTTP status codes seen during the attempt
    statuses: list = []
    for _k in ("status", "precheck_endpoint_status"):
        _v = attempt_evidence.get(_k)
        if _v:
            try:
                statuses.append(int(_v))
            except (TypeError, ValueError):
                pass
    for _item in attempt_evidence.get("intentos", []):
        if isinstance(_item, dict):
            try:
                statuses.append(int(_item["status"]))
            except (KeyError, TypeError, ValueError):
                pass

    # Pick the most diagnostic status code — prefer specific error codes (4xx, 5xx) over
    # 200s, since a 200 with wrong content is less informative than a 404 that tells us
    # the endpoint is wrong. Most common non-200/non-0 wins; fall back to first seen.
    _status_counts: dict = {}
    for _s in statuses:
        if _s not in (0, -1):
            _status_counts[_s] = _status_counts.get(_s, 0) + 1
    _error_statuses = {s: c for s, c in _status_counts.items() if s not in (200, 201, 204)}
    if _error_statuses:
        dominant = max(_error_statuses, key=lambda s: (_error_statuses[s], -s))
    elif statuses:
        dominant = statuses[0]
    else:
        dominant = 0

    hints: list = []
    _tech_hint = str(llm_notes.get("tech") or llm_notes.get("docker_image") or "").lower()
    _is_wp = any(x in _tech_hint for x in ("wordpress", "wp-", "plugin"))
    if dominant == 404:
        if _is_wp:
            hints.append(
                "HTTP 404 en WordPress: el plugin no está instalado/activado en el lab. "
                "Corrige el endpoint a /wp-json/<namespace>/v1/<ruta> exacto del plugin, "
                "o añade setup_cmds para activar el plugin: "
                "'wp plugin activate <slug> --allow-root'"
            )
        else:
            hints.append("HTTP 404: endpoint no existe — corrige 'endpoint'")
    elif dominant == 400:
        hints.append("HTTP 400: parámetros incorrectos — corrige 'parameters' o el Content-Type (json vs form)")
    elif dominant in (401, 403):
        hints.append(f"HTTP {dominant}: acceso denegado — considera auth_required=true o bypass_header")
    elif dominant in (301, 302, 303):
        hints.append(f"HTTP {dominant}: redirect — sigue el Location o usa el endpoint destino directamente")
    elif dominant == 405:
        hints.append("HTTP 405: Method Not Allowed — corrige http_method (prueba POST si era GET, o viceversa)")
    elif dominant == 422:
        hints.append("HTTP 422: Unprocessable Entity — el schema de parámetros es incorrecto; revisa nombres y tipos")
    elif dominant == 429:
        hints.append("HTTP 429: Rate limit — añade delay entre peticiones o usa setup_cmds para limpiar el estado")
    elif dominant in (500, 502, 503):
        hints.append(f"HTTP {dominant}: error interno del servidor — el payload causó una excepción; "
                     "prueba Content-Type application/json si era form-encoded, verifica tipos de parámetros "
                     "(int vs string), y añade setup_commands para inicializar el estado del servidor si es necesario")
    elif dominant == 200:
        snippets = [
            str(_i.get("respuesta_recorte") or _i.get("respuesta") or "")[:100]
            for _i in attempt_evidence.get("intentos", [])
            if isinstance(_i, dict)
        ]
        if snippets and any(s.strip() in ("0", "-1", "") for s in snippets):
            hints.append(
                "HTTP 200 body '0'/'-1': acción WP rechazada — corrige 'action' "
                "en parameters o añade nonce"
            )
        elif "marker_presente" in ae_str and "'marker_presente': False" in ae_str:
            hints.append(
                "HTTP 200 pero marcador ausente: payload o confirm_string incorrectos — "
                "corrige 'confirm_string' o el payload de inyección"
            )
    # Payload-class-specific hints based on vuln_class and failed payloads
    _vc = str(llm_notes.get("vuln_class") or "").lower()
    _tried_pls = str(attempt_evidence.get("tried_payloads") or
                     attempt_evidence.get("payloads_tried") or "")
    if "crlf" in _vc and "crlf" not in str(hints).lower():
        hints.append("CRLF: si %0d%0a falló, prueba \\r\\n, URL-double-encode %250d%250a, o "
                     "header-injection con valores en blanco")
    if "prototype" in _vc and "__proto__" in _tried_pls:
        hints.append("PP: si __proto__ fue filtrado, prueba constructor.prototype, "
                     "o unicode escape \\u005f\\u005f")
    if "ssti" in _vc and "{{7*7}}" in _tried_pls:
        hints.append("SSTI: aritmética confirmada pero RCE falló — prueba engine alternativo "
                     "(Twig: {{7*'7'}}, Freemarker: ${7*7})")
    if "jwt" in _vc and "none" in _tried_pls.lower():
        hints.append("JWT: alg:none bloqueado — prueba kid SQL injection o HMAC weak-secret")

    # exploit_dev diagnostic signals propagated from attempt_evidence
    _diag_causa = str(attempt_evidence.get("causa") or
                      attempt_evidence.get("last_causa") or "").lower()
    if _diag_causa == "sql_error_visible":
        hints.append(
            "SQL error visible en respuesta — cambia sqli_technique a 'error-based' "
            "en lugar de boolean-blind; el motor ya conoce el error"
        )
    elif _diag_causa == "csrf_requerido":
        _csrf_tok = attempt_evidence.get("csrf_token") or ""
        hints.append(
            "CSRF token requerido — añade '_csrf_token' en extra_params o parameters; "
            + (f"último token extraído: '{_csrf_tok[:40]}'" if _csrf_tok else
               "extrae el token del HTML del formulario antes de enviar")
        )
    elif _diag_causa == "schema_validation_error":
        hints.append(
            "Schema validation error — revisa el nombre exacto del parámetro vulnerable "
            "(case-sensitive) y el Content-Type; prueba application/json si era form-encoded"
        )
    elif _diag_causa == "redirect_detectado":
        _redir_loc = attempt_evidence.get("redirect_location") or ""
        hints.append(
            "Redirect 3xx detectado — sigue el Location y usa el endpoint destino; "
            + (f"destino: '{_redir_loc[:80]}'" if _redir_loc else "")
        )
    elif _diag_causa in ("sanitizado", "sanitized"):
        hints.append(
            "Payload sanitizado — prueba encoding alternativo (double-URL, unicode, "
            "hex entidades) o técnica distinta (bypass_hint)"
        )
    elif _diag_causa == "timeout":
        hints.append(
            "Timeout en laboratorio — reduce payloads complejos; "
            "si es blind SQLi, usa payload más corto con sleep(2)"
        )

    # Inject patch diff intel if available
    _pd_hints_block = ""
    if isinstance(patch_diff_structured, dict) and patch_diff_structured:
        _bh = patch_diff_structured.get("bypass_hints") or []
        _ft = patch_diff_structured.get("fix_type") or ""
        if _bh:
            hints.append(f"bypass_hints del parche oficial: {_bh[:4]} — úsalos en payload_hint")
        if _ft:
            _pd_hints_block = (f"\nFix type del parche: {_ft}\n"
                               f"Bypass hints: {_bh[:4]}\n")

    if not hints:
        hints.append("Revisa la evidencia y corrige los campos que sean claramente incorrectos")

    sys_prompt = (
        "Eres un investigador de explotacion para objetivos autorizados (pentest/research). "
        "Se te da una hipotesis fallida de un CVE con la evidencia HTTP real del laboratorio. "
        "Tarea: corregir SOLO los campos incorrectos basandote en la evidencia. "
        "No cambies el vector de ataque base ni inventes nuevas vulnerabilidades. "
        "Responde UNICAMENTE con JSON valido que contenga los campos a corregir. "
        "Campos permitidos: endpoint, http_method, parameters, path_param, sqli_param, "
        "inject_param, confirm_string, auth_required, bypass_header, bypass_value, "
        "custom_headers, sqli_technique, sqli_via_orderby, file_param, ssrf_param, "
        "setup_cmds, payload_hint, bypass_hint, confirm_endpoint. "
        "Si un campo esta correcto, no lo incluyas."
    )

    user_msg = (
        f"CVE: {cve_id}\n"
        f"Descripcion: {description}\n\n"
        "Hipotesis actual:\n"
        f"- endpoint: {llm_notes.get('endpoint')}\n"
        f"- http_method: {llm_notes.get('http_method')}\n"
        f"- parameters: {llm_notes.get('parameters')}\n"
        f"- path_param: {llm_notes.get('path_param')}\n"
        f"- sqli_param: {llm_notes.get('sqli_param')}\n"
        f"- confirm_string: {llm_notes.get('confirm_string')}\n"
        f"- vuln_class: {llm_notes.get('vuln_class')}\n\n"
        f"Evidencia de fallo (HTTP real):\n{ae_str[:700]}\n\n"
        + (_pd_hints_block if _pd_hints_block else "")
        + "Diagnostico:\n"
        + "\n".join(f"- {h}" for h in hints)
        + "\n\nJSON con solo los campos a corregir:"
    )

    return sys_prompt, user_msg


_REPAIR_SAFE_KEYS = frozenset({
    "endpoint", "http_method", "parameters", "path_param", "sqli_param",
    "inject_param", "confirm_string", "auth_required", "bypass_header", "bypass_value",
    "custom_headers", "sqli_technique", "sqli_via_orderby", "file_param",
    "ssrf_param", "setup_cmds", "payload_hint", "bypass_hint", "confirm_endpoint",
})


def reanalyze_failed_cves(
    max_cves: int = 5,
    min_cvss: float = 7.0,
    lang: str = "es",
    budget_s: float = 400.0,
    reports_dir: str = "binoracle_batch_reports",
    on_step=None,
) -> List["ChainResult"]:
    """Re-analyze CVEs that were attempted but failed by using real HTTP evidence.

    For each failed CVE, calls the LLM with the actual attempt_evidence (HTTP
    status codes, response bodies, tried payloads) to get corrected llm_notes
    fields.  Writes corrections back to the batch JSON, clears stale evidence,
    then re-runs run_full_chain so the verifier tests the corrected approach.
    """
    import json as _j, os as _os
    step = on_step or print

    # Init LLM once — reused across all CVEs to avoid repeated backend setup
    llm = None
    try:
        from ..config import load_config as _lc
        from ..llm import make_backend as _mb
        llm = _mb(_lc())
        if not (llm and getattr(llm, "available", lambda: False)()):
            step("reanalyze_failed_cves: LLM no disponible — sin reparacion LLM")
            llm = None
    except Exception as _le:
        step(f"reanalyze_failed_cves: LLM setup error — {_le}")

    candidates = []
    for fname in sorted(_os.listdir(reports_dir)):
        if not fname.endswith(".json"):
            continue
        fpath = _os.path.join(reports_dir, fname)
        try:
            with open(fpath, encoding="utf-8") as fh:
                d = _j.load(fh)
        except Exception:
            continue
        if d.get("verified") or not d.get("attempt_evidence"):
            continue
        cvss = d.get("cvss_score") or 0.0
        if float(cvss) < min_cvss:
            continue
        candidates.append((float(cvss), d.get("cve_id", fname.replace(".json", "")), fpath))

    candidates.sort(key=lambda x: -x[0])
    step(
        f"reanalyze_failed_cves: {len(candidates)} CVEs fallidos elegibles, "
        f"procesando hasta {max_cves}"
    )

    results = []
    for _, cve_id, fpath in candidates[:max_cves]:
        step(f"\nreanalyze_failed_cves: reparando {cve_id}...")
        try:
            with open(fpath, encoding="utf-8") as fh:
                d = _j.load(fh)

            llm_notes = d.get("llm_notes") or {}
            attempt_evidence = d.get("attempt_evidence") or {}
            description = d.get("description", "")

            corrected: dict = {}
            if llm is not None:
                try:
                    from ..llm.base import Message as _Msg
                    # Bug real: igual que en cve_agent.py, esto llamaba a
                    # cve_intel.load_cve_intel(cve_id), funcion que nunca existio en ese
                    # modulo -- `llm_notes` (ya extraido de `d`, el informe guardado en disco,
                    # 2 lineas mas arriba) ya trae patch_diff_structured si
                    # auto_enrich_before_analysis() lo puso durante la investigacion original
                    # (se serializa junto al resto de llm_notes), sin necesidad de ninguna
                    # funcion "load".
                    _pd_struct_repair: dict = {}
                    try:
                        _pd_struct_repair = llm_notes.get("patch_diff_structured") or {}
                    except Exception:
                        pass
                    sys_p, usr_p = _build_repair_prompt(
                        cve_id, description, llm_notes, attempt_evidence,
                        patch_diff_structured=_pd_struct_repair or None,
                    )
                    step(f"  {cve_id}: LLM reparando hipotesis…")
                    raw = llm.chat(
                        [_Msg("system", sys_p), _Msg("user", usr_p)],
                        json_mode=True,
                    )
                    import json as _jj
                    from ._llm_json import strip_json_fences as _strip_json_fences
                    _parsed = _jj.loads(_strip_json_fences(raw))
                    if isinstance(_parsed, dict):
                        corrected = {k: v for k, v in _parsed.items()
                                     if k in _REPAIR_SAFE_KEYS}
                    if corrected:
                        step(f"  {cve_id}: LLM corrige {list(corrected.keys())}")
                except Exception as _llm_e:
                    step(f"  {cve_id}: LLM repair error — {_llm_e}")

            # Apply corrections + clear stale evidence so verifier runs fresh
            if corrected:
                llm_notes.update(corrected)
                d["llm_notes"] = llm_notes
            d["attempt_evidence"] = {}
            d.pop("dynamic_verify", None)
            with open(fpath, "w", encoding="utf-8") as fh:
                _j.dump(d, fh, indent=2, ensure_ascii=False, default=str)
            step(f"  {cve_id}: JSON actualizado; relanzando chain...")

            r = run_full_chain(
                cve_id, lang=lang, budget_s=budget_s,
                on_step=step, save_report=True,
                hints=corrected if corrected else None,
            )
            results.append(r)

            # Persist new run results back to the batch JSON (with file lock to prevent races)
            _lock_path_r = fpath + ".lock"
            try:
                import fcntl as _fcntl_r
                with open(_lock_path_r, "w") as _lf_r:
                    _fcntl_r.flock(_lf_r, _fcntl_r.LOCK_EX)
                    try:
                        with open(fpath, encoding="utf-8") as fh:
                            _ex = _j.load(fh)
                        _ex["verified"] = r.verified
                        _ex["engine_confidence"] = r.engine_confidence
                        _retry_ae = dict(r.evidence) if r.evidence else (_ex.get("attempt_evidence") or {})
                        if not isinstance(_retry_ae, dict):
                            _retry_ae = {}
                        _retry_ae["attempted"] = True
                        _retry_ae.setdefault("source", "auto_chain_retry")
                        _ex["attempt_evidence"] = _retry_ae
                        with open(fpath, "w", encoding="utf-8") as fh:
                            _j.dump(_ex, fh, indent=2, ensure_ascii=False, default=str)
                    finally:
                        _fcntl_r.flock(_lf_r, _fcntl_r.LOCK_UN)
            except Exception as _se:
                step(f"  {cve_id}: advertencia al persistir resultado — {_se}")

            step(f"  {cve_id}: {'✓ VERIFICADO' if r.verified else '? completado'}")
        except Exception as exc:
            step(f"  {cve_id}: error — {exc}")
    return results


# ── CLI ───────────────────────────────────────────────────────────────────────

def chain_cli(argv=None):
    """Entry point: binoracle chain CVE-XXXX-YYYY [--binary /path] [--lang es|en]"""
    import argparse
    p = argparse.ArgumentParser(prog="binoracle chain",
                                description="Cadena autónoma completa desde solo el CVE ID")
    p.add_argument("cve_id", help="CVE identifier (e.g. CVE-2024-1234)")
    p.add_argument("--binary", default="", help="Path to binary (for binary CVEs)")
    p.add_argument("--lang", default="es", choices=["es", "en"])
    p.add_argument("--budget", type=float, default=300.0,
                   help="Max seconds for web investigation stage")
    p.add_argument("--no-save", action="store_true",
                   help="Don't save report to disk")
    p.add_argument("--no-cache", action="store_true",
                   help="Force fresh investigation (bypass cache)")
    args = p.parse_args(argv)

    result = run_full_chain(
        cve_id=args.cve_id,
        binary=args.binary,
        lang=args.lang,
        budget_s=args.budget,
        on_step=lambda m: print(f"  {m}"),
        save_report=not args.no_save,
        no_cache=args.no_cache,
    )
    print(result.report_md)
    return 0 if not result.error else 1
