"""CVE verification web UI for bin0racle.

`binoracle web` starts a localhost-only server on port 8000 that lets you
run CVE investigations from the browser and export reports as PDF.

No external deps — uses only Python stdlib + what binoracle already requires.
"""
from __future__ import annotations

import base64
import json
import os
import queue
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlparse

# ── History persistence ───────────────────────────────────────────────────────

_HISTORY_DIR = os.path.expanduser("~/.binoracle/history")


def _extract_patch_intel(refs: list) -> dict:
    """Extract patch intelligence data embedded in NVD references by cvelookup.py."""
    for ref in (refs or []):
        if isinstance(ref, dict) and ref.get("url") == "patch_intel":
            pi = ref.get("patch_intel") or {}
            return {
                "fix_commits":      pi.get("fix_commits", [])[:10],
                "patched_versions": pi.get("patched_versions", [])[:8],
                "affected_ranges":  pi.get("affected_ranges", [])[:8],
                "timeline":         pi.get("timeline", [])[:8],
                "sources":          pi.get("sources", []),
            }
    return {}
os.makedirs(_HISTORY_DIR, exist_ok=True)


def _save_history(job: "_Job"):
    if not job.result:
        return
    try:
        path = os.path.join(_HISTORY_DIR, f"{job.id}.json")
        record = {
            "job_id": job.id,
            "cve_id": job.cve_id,
            "verified": job.result.get("verified", False),
            "elapsed": job.result.get("elapsed", 0),
            "is_gap": job.result.get("is_gap"),
            "created": job.created,
            "result": job.result,
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(record, fh, ensure_ascii=False)
    except Exception:
        pass


_BATCH_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "binoracle_batch_reports")

import re as _re_chainstep
_CHAINSTEP_RE = _re_chainstep.compile(
    r"ChainStep\(name='([^']+)',\s*status='([^']+)',\s*detail='([^']*)',\s*elapsed=([0-9.]+)"
)
_STATUS_TAG = {"ok": "ok", "skip": "skip", "fail": "err", "error": "err"}
_PHASE_HEADERS = {
    "intelligence": "── INTEL ─────────────────────────────────────────────",
    "llm_hypothesis": "── HYPOTHESIS ────────────────────────────────────────",
    "classify": "── CLASSIFY ──────────────────────────────────────────",
    "patch_diff": "── PATCH DIFF ────────────────────────────────────────",
    "web_investigation": "── WEB INVESTIGATION ─────────────────────────────────",
    "rehypothesis": "── REHYPOTHESIS ──────────────────────────────────────",
    "rehypothesis_run": "── REHYPOTHESIS RUN ──────────────────────────────────",
    "binary_investigation": "── BINARY INVESTIGATION ──────────────────────────────",
    "enrich": "── ENRICHMENT ────────────────────────────────────────",
    "report": "── REPORT ────────────────────────────────────────────",
    "index_update": "── INDEX UPDATE ──────────────────────────────────────",
    "correlation": "── CORRELATION ───────────────────────────────────────",
}

def _build_rich_logs_from_batch_json(batch: dict) -> list:
    """Reconstruct detailed step-by-step logs from a batch report JSON."""
    logs = []
    cve_id = batch.get("cve_id", "?")
    t = 0.0

    def add(msg, dt=0.3):
        nonlocal t
        logs.append({"t": round(t, 2), "msg": msg})
        t += dt

    add(f"[HIST] {cve_id} — cargado del historial", 0.5)

    # Header info
    cvss = batch.get("cvss_score") or (batch.get("llm_notes") or {}).get("_intel_cvss_score", "")
    epss_raw = (batch.get("llm_notes") or {}).get("_intel_epss", "")
    epss_pct = f"{float(epss_raw)*100:.1f}%" if epss_raw else "?"
    kev = bool((batch.get("llm_notes") or {}).get("_intel_kev"))
    add(f"[INFO] CVSS={cvss}  EPSS={epss_pct}  KEV={'YES' if kev else 'no'}  vuln_class={batch.get('vuln_class','?')}", 0.3)

    desc = (batch.get("description") or "").strip()
    if desc:
        for chunk in [desc[i:i+120] for i in range(0, min(len(desc), 360), 120)]:
            add(f"[INFO] {chunk}", 0.1)

    # Execution logs (detailed per-step replay if available)
    exec_logs = batch.get("execution_logs") or []
    if exec_logs:
        add("── LOGS DE EJECUCIÓN ─────────────────────────────────", 0.1)
        for _log_line in exec_logs:
            _msg = str(_log_line).strip()
            if not _msg or _msg.startswith("process_never_attempted_cves:"):
                continue
            # Classify tag by message keywords
            _llow = _msg.lower()
            if any(w in _llow for w in ("verificado", "confirmed", "✓ verif")):
                _tag = "conf"
            elif any(w in _llow for w in ("docker", "contenedor", "container", "construyendo", "building")):
                _tag = "docker"
            elif any(w in _llow for w in ("clonando", "descargando", "downloading", "fetching", "net")):
                _tag = "net"
            elif any(w in _llow for w in ("el llm", "llm analiza", "hipotesis", "hypothesis", "classify")):
                _tag = "llm"
            elif any(w in _llow for w in ("error", "warn", "fallo", "failed", "exception")):
                _tag = "warn"
            elif any(w in _llow for w in ("exploit", "poc", "payload", "probando", "probing", "sqli")):
                _tag = "expl"
            else:
                _tag = "info"
            add(f"[{_tag}] {_msg[:200]}", 0.03)
    else:
        # Fall back to ChainStep entries summary
        steps = batch.get("steps") or []
        for step_str in steps:
            m = _CHAINSTEP_RE.search(step_str)
            if not m:
                continue
            name, status, detail, elapsed_s = m.groups()
            # Phase header separator
            if name in _PHASE_HEADERS:
                add(_PHASE_HEADERS[name], 0.1)
            tag = _STATUS_TAG.get(status, status)
            elapsed_f = float(elapsed_s)
            time_label = f"  [{elapsed_f:.1f}s]" if elapsed_f >= 0.5 else ""
            # Clean up internal metadata from user-facing display
            display_detail = detail
            if name == "report" and "/" in detail:
                display_detail = "Informe generado"
            elif name == "index_update":
                import re as _re_row
                _row_m = _re_row.search(r'row=(\d+)', detail)
                display_detail = f"Índice actualizado (fila {_row_m.group(1)})" if _row_m else "Índice actualizado"
            add(f"[{tag}] {display_detail}{time_label}", 0.2)

    # Dynamic verify evidence
    dv = batch.get("dynamic_verify") or {}
    ev = dv.get("evidence") or {}

    if ev:
        add("── EVIDENCE ──────────────────────────────────────────", 0.1)
        for log_line in (ev.get("logs") or []):
            add(f"[docker] {str(log_line)[:200]}", 0.05)
        if ev.get("endpoint"):
            add(f"[TARGET] {ev.get('base_url','')}{ev['endpoint']}", 0.1)
        if ev.get("metodo"):
            add(f"[HTTP] {ev['metodo']} {ev.get('endpoint', '')}", 0.1)
        if ev.get("payload_ganador"):
            param = ev.get("sqli_param") or ev.get("path_param") or ev.get("ssti_param") or "param"
            add(f"[PAYLOAD] {param}={ev['payload_ganador'][:300]}", 0.1)
        if ev.get("sleep3_s"):
            add(f"[TIMING] SLEEP(3)={ev['sleep3_s']:.2f}s  SLEEP(0)={ev.get('sleep0_s',0):.2f}s  Δ={ev.get('diferencial_s',0):.2f}s", 0.1)
        if ev.get("canary_secret"):
            add(f"[CANARY] token plantado y leído: {ev['canary_secret'][:60]}", 0.1)
        if ev.get("cookie"):
            add(f"[COOKIE] {ev['cookie'][:150]}", 0.1)
        if ev.get("respuesta_cuerpo_recorte"):
            resp = ev["respuesta_cuerpo_recorte"]
            for chunk in [resp[i:i+120] for i in range(0, min(len(resp), 480), 120)]:
                add(f"[RESP] {chunk}", 0.05)
        if ev.get("status_code_respuesta"):
            add(f"[HTTP] status={ev['status_code_respuesta']}", 0.1)
        for ss in (ev.get("screenshots") or []):
            caption = ss.get("caption_en") or ss.get("caption_es") or "screenshot"
            add(f"[screenshot] {caption}", 0.1)

    # Weaponization impact (post-verification data extraction)
    _wep = dv.get("weaponization") or (ev.get("weaponization") if ev else None)
    if _wep and _wep.get("impact"):
        add(f"[WEAPON] {_wep['impact']}", 0.15)
        _wd = _wep.get("data") or {}
        for _wk, _wv in list(_wd.items())[:4]:
            add(f"[WEAPON:{_wk}] {str(_wv)[:120]}", 0.1)

    # Verdict
    if batch.get("verified"):
        add(f"[OK] {cve_id} VERIFICADO — vulnerabilidad confirmada en lab aislado", 0.1)
    else:
        ae = batch.get("attempt_evidence") or {}
        if ae.get("attempted"):
            add(f"[WARN] {cve_id} intentado — verificación dinámica no confirmada", 0.1)
        else:
            add(f"[INFO] {cve_id} — aún sin intentar verificación dinámica", 0.1)

    return logs


def _is_truly_verified(rec: dict) -> bool:
    """
    A CVE is TRULY VERIFIED only when dynamic_verify.verified=True.
    outer verified=True alone is NOT enough — it may be set by static/LLM analysis.
    This prevents false positives from LLM-reasoned hypotheses.

    FIX (2026-11-24): la rama "legacy records" de abajo era codigo muerto. El
    `dv = rec.get("dynamic_verify") or {}` original normaliza TANTO "la clave no existe"
    como "existe pero es falsy/vacia" al mismo {}, y isinstance({}, dict) es True, asi
    que la funcion siempre devolvia via dv.get("verified", False) (False para un dict
    vacio) y NUNCA llegaba a la linea `return bool(rec.get("verified", False))` --
    sin importar si dynamic_verify faltaba de verdad (record antiguo, o un productor
    como las rutas binary-crash/differential_test de auto_chain.py que verifican con
    un oraculo real pero no rellenan un dynamic_verify con forma de Investigation) o si
    estaba presente-pero-vacio (un intento que de verdad no se confirmo). Hay que
    distinguir esos dos casos: solo el primero debe caer al fallback de confiar en el
    verified externo.
    """
    if "dynamic_verify" in rec:
        dv = rec.get("dynamic_verify")
        if isinstance(dv, dict):
            return bool(dv.get("verified", False))
        return False  # presente pero mal formado -- no confiar
    # Productores legacy/no-Investigation: la clave dynamic_verify falta de verdad ->
    # confiar en el verified externo (cada productor es responsable de solo ponerlo a
    # True desde un oraculo real, por la regla de grounding de todo el proyecto).
    return bool(rec.get("verified", False))


_verified_count_cache: tuple[float, int] | None = None
_VERIFIED_COUNT_TTL = 60.0  # seconds


def _count_all_verified() -> int:
    """Count unique DYNAMICALLY VERIFIED CVEs across history and batch reports.
    Only counts CVEs where dynamic_verify.verified=True to prevent false positives
    from LLM-reasoned hypotheses or static analysis.
    Result is cached for 60 s to avoid re-reading all files on every page load."""
    global _verified_count_cache
    import time as _time
    if _verified_count_cache is not None:
        _ts, _cnt = _verified_count_cache
        if _time.monotonic() - _ts < _VERIFIED_COUNT_TTL:
            return _cnt
    seen: set[str] = set()
    # From history
    try:
        for fname in os.listdir(_HISTORY_DIR):
            if not fname.endswith(".json"):
                continue
            try:
                with open(os.path.join(_HISTORY_DIR, fname), encoding="utf-8") as fh:
                    rec = json.load(fh)
                if _is_truly_verified(rec):
                    cve = rec.get("cve_id", "")
                    if cve:
                        seen.add(cve)
            except Exception:
                pass
    except Exception:
        pass
    # Also check batch
    try:
        for fname in os.listdir(_BATCH_DIR):
            if not fname.endswith(".json"):
                continue
            try:
                with open(os.path.join(_BATCH_DIR, fname), encoding="utf-8") as fh:
                    rec = json.load(fh)
                if _is_truly_verified(rec):
                    seen.add(fname[:-5])
            except Exception:
                pass
    except Exception:
        pass
    _result = len(seen)
    _verified_count_cache = (_time.monotonic(), _result)
    return _result


def _load_history(limit: int = 20, offset: int = 0, verified_only: bool = False) -> tuple:
    """Returns (records_page, total_count).

    Two-pass load: first pass computes (mtime, path, truly-verified) WITHOUT keeping the
    full record around afterwards; second pass loads only the page slice. This avoids
    holding hundreds of full records in RAM simultaneously just to paginate 20.

    FIX (2026-11-24): the first pass used to do a raw-text substring check on the first
    512 bytes ('"verified": true' in head.lower()) instead of calling _is_truly_verified().
    Both _save_history() and auto_chain.py's _save_chain_to_history() put the OUTER
    "verified" key before "dynamic_verify" in the JSON they write, so that substring
    check matched the outer flag -- which per this file's own _is_truly_verified() is NOT
    enough on its own (it may come from an LLM hypothesis / unconfirmed attempt) -- while
    completely ignoring whether dynamic_verify.verified was actually true. Reproduced:
    a record with verified=true but dynamic_verify={"verified": false} passed the quick
    scan as "verified" even though _is_truly_verified() correctly says False. This
    reopened, in the "show only verified" dashboard filter specifically, the exact
    hallucinated-verdict class of bug fixed elsewhere in this file (_is_truly_verified
    itself). Fixed by calling the real check -- still parses the file once in this pass,
    but immediately discards the full dict, keeping only the boolean, so the RAM-saving
    intent of the two-pass design is preserved.
    """
    entries = []  # (mtime, path, verified_flag)
    try:
        for fname in os.listdir(_HISTORY_DIR):
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(_HISTORY_DIR, fname)
            try:
                mtime = os.path.getmtime(fpath)
                with open(fpath, encoding="utf-8") as fh:
                    _rec = json.load(fh)
                _verified = _is_truly_verified(_rec)
                del _rec
                entries.append((mtime, fpath, _verified))
            except Exception:
                pass
    except Exception:
        pass

    entries.sort(key=lambda e: e[0], reverse=True)
    if verified_only:
        entries = [e for e in entries if e[2]]
    total = len(entries)

    page_entries = entries[offset:offset + limit]
    records = []
    for _, fpath, _ in page_entries:
        try:
            with open(fpath, encoding="utf-8") as fh:
                records.append(json.load(fh))
        except Exception:
            pass
    return records, total

# ── Binary lab job store ──────────────────────────────────────────────────────

import subprocess as _subprocess

_BIN_UPLOAD_DIR = os.path.expanduser("~/.binoracle/uploads")
os.makedirs(_BIN_UPLOAD_DIR, exist_ok=True)

_bin_files: dict[str, str] = {}   # file_id → absolute path
_bin_files_lock = threading.Lock()

_bin_jobs: dict[str, "_BinJob"] = {}
_bin_jobs_lock = threading.Lock()

_JOB_TTL_S = 3600 * 4  # keep completed jobs for 4 hours; running jobs are never evicted


def _evict_stale_jobs() -> None:
    """Remove completed CVE-investigate jobs and binary jobs older than _JOB_TTL_S.
    Called at the start of each new job to keep both dicts bounded.
    Running jobs are never evicted regardless of age.
    """
    cutoff = time.time() - _JOB_TTL_S
    with _jobs_lock:
        stale = [jid for jid, j in _jobs.items()
                 if j.status != "running" and j.created < cutoff]
        for jid in stale:
            del _jobs[jid]
    with _bin_jobs_lock:
        stale = [jid for jid, j in _bin_jobs.items()
                 if j.status != "running" and j.t0 < cutoff]
        for jid in stale:
            del _bin_jobs[jid]


class _BinJob:
    __slots__ = ("id", "file_id", "cmd_label", "status", "lines", "_q", "t0")

    def __init__(self, file_id: str, cmd_label: str):
        self.id: str = uuid.uuid4().hex[:8]
        self.file_id = file_id
        self.cmd_label = cmd_label
        self.status = "running"
        self.lines: list[str] = []
        self._q: queue.Queue = queue.Queue()
        self.t0 = time.time()


def _start_bin_job(file_id: str, cmd_args: list[str], label: str) -> "_BinJob":
    _evict_stale_jobs()
    job = _BinJob(file_id, label)
    with _bin_jobs_lock:
        _bin_jobs[job.id] = job

    def _run():
        try:
            proc = _subprocess.Popen(
                ["python", "-m", "binoracle"] + cmd_args,
                stdout=_subprocess.PIPE,
                stderr=_subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            for line in proc.stdout:
                line = line.rstrip()
                job.lines.append(line)
                job._q.put(("line", line))
            proc.wait()
        except Exception as exc:
            job.lines.append(f"[ERR] {exc}")
            job._q.put(("line", f"[ERR] {exc}"))
        job.status = "done"
        job._q.put(("done", {"lines": job.lines}))

    threading.Thread(target=_run, daemon=True, name=f"bin-{job.id}").start()
    return job


# ── Job store ─────────────────────────────────────────────────────────────────

class _Job:
    __slots__ = ("id", "cve_id", "status", "logs", "result", "inv",
                 "_q", "created", "t0", "_sem_acquired")

    def __init__(self, cve_id: str):
        self.id: str = uuid.uuid4().hex[:8]
        self.cve_id: str = cve_id.upper()
        self.status: str = "running"
        self.logs: list[dict] = []
        self.result: Optional[dict] = None
        self.inv = None
        self._q: queue.Queue = queue.Queue()
        self.created: float = time.time()
        self.t0: float = time.time()
        self._sem_acquired: threading.Event = threading.Event()


_jobs: dict[str, _Job] = {}
_jobs_lock = threading.Lock()
# Limit concurrent Docker labs to avoid MySQL/container resource contention
_lab_semaphore = threading.Semaphore(2)


def _start_job(cve_id: str, config) -> _Job:
    _evict_stale_jobs()
    job = _Job(cve_id)
    with _jobs_lock:
        _jobs[job.id] = job

    def _run():
        from .workflows.cve_agent import investigate_cve
        job.t0 = time.time()

        def on_step(msg: str):
            entry = {"t": round(time.time() - job.t0, 1), "msg": msg}
            job.logs.append(entry)
            job._q.put(("step", entry))

        try:
            on_step("[queue] esperando slot de lab (máx 2 simultáneos)...")
            with _lab_semaphore:
                job._sem_acquired.set()
                on_step("[queue] slot adquirido — arrancando lab")
                inv = investigate_cve(
                    job.cve_id,
                    config=config,
                    on_step=on_step,
                    budget_s=600,
                    use_cache=False,  # web UI always runs fresh (user clicked Run)
                )
            job.inv = inv
            job.status = "done"
            # Collect evidence for the UI
            ve = getattr(inv, "verified_evidence", None) or {}
            wp_res = getattr(inv, "wp_result", None)
            evidence = {}
            if wp_res and hasattr(wp_res, "evidence"):
                evidence = dict(wp_res.evidence or {})
            # Merge attempt_evidence into evidence when not yet confirmed:
            # screenshots/HTTP for the UI, plus diagnostic fields for debugging failures
            attempt_ev = getattr(inv, "attempt_evidence", None) or {}
            _MERGE_KEYS = (
                "screenshots", "http_requests", "http_log", "http_captures",
                # diagnostic fields from SQLi/LFI/path-traversal verifiers
                "respuesta_control_recorte", "path_param", "sqli_param",
                "tecnica", "endpoint_probado", "parametro_probado",
                "metodo", "canary_path", "lfi_lectura_intentos",
            )
            for _k in _MERGE_KEYS:
                if _k in attempt_ev and _k not in evidence:
                    evidence[_k] = attempt_ev[_k]
            sf = getattr(inv, "source_fetch", None) or {}
            _dv = getattr(inv, "dynamic_verify", None) or {}
            job.result = {
                "verified": inv.verified,
                "is_gap": getattr(inv, "is_gap", None),
                "cve_id": job.cve_id,
                "detail": _dv.get("detail", "") or getattr(inv, "detail", ""),
                "elapsed": round(time.time() - job.t0, 1),
                "verified_evidence": ve,
                "evidence": evidence,
                "logs": job.logs,
                # CVE metadata
                "description": getattr(inv, "description", ""),
                "cvss_score": getattr(inv, "cvss_score", None),
                "cvss_severity": getattr(inv, "cvss_severity", ""),
                "cvss_vector": getattr(inv, "cvss_vector", ""),
                "published": getattr(inv, "published", ""),
                "vuln_class": getattr(inv, "vuln_class", ""),
                "poc_source": getattr(inv, "poc_source_used", ""),
                "affected_version": sf.get("resolved_version", ""),
                "exploit_poc": _dv.get("exploit_poc", {}),
                "poc_script": (getattr(inv, "standalone_poc", "")
                               or getattr(inv, "exploit_script", "")
                               or getattr(inv, "poc_script", "") or ""),
                "poc_script_filename": getattr(inv, "standalone_poc_filename", "") or "",
                "poc_kind": getattr(inv, "poc_kind", "http") or "http",
                "blockers": list(getattr(inv, "blockers", []) or []),
                "confidence": getattr(inv, "confidence", "none") or "none",
                "reproduce_sh": getattr(inv, "reproduce_sh", "") or "",
                "markdown_report": getattr(inv, "markdown_report", "") or "",
                "llm_notes": {
                    **(dict(inv.llm_notes) if isinstance(inv.llm_notes, dict) else {}),
                    # Ensure affected_version is always in llm_notes for the HTML export
                    "affected_version": sf.get("resolved_version", "") or (
                        inv.llm_notes.get("affected_version", "") if isinstance(inv.llm_notes, dict) else ""),
                },
                "cve_intel": {
                    "sources": inv.llm_notes.get("cve_intel", {}).get("sources", {}),
                    "cvss": inv.llm_notes.get("cve_intel", {}).get("cvss_score"),
                    "cwes": inv.llm_notes.get("cve_intel", {}).get("cwes", []),
                    "advisory_notes": (
                        inv.llm_notes.get("cve_intel", {})
                        .get("advisory_notes", "")[:500]),
                    "synthesized_exploit": inv.llm_notes.get("synthesized_exploit", {}),
                },
                # Patch intelligence (populated by patch_intel.py via cvelookup enrich)
                "patch_intel": _extract_patch_intel(getattr(inv, "_cve_info_refs", [])),
                # CVE correlation
                "correlation": getattr(inv, "_correlation", {}),
                # Version range discovered after verification
                "version_matrix": getattr(inv, "version_matrix", None) or {},
            }
            _save_history(job)
            # Post-lab cleanup: remove stopped containers and orphan lab images immediately
            try:
                import sys as _sys, os as _os
                _scripts = _os.path.join(_os.path.dirname(_os.path.dirname(
                    _os.path.abspath(__file__))), "scripts")
                if _scripts not in _sys.path:
                    _sys.path.insert(0, _scripts)
                from docker_cleanup import prune_binoracle_containers, prune_binoracle_images
                prune_binoracle_containers()
                prune_binoracle_images()
            except Exception:
                pass
            job._q.put(("done", job.result))
        except Exception as exc:
            # Autonomous repair: classify the exception and attempt a fix before marking done
            try:
                from .workflows.controller import auto_repair_on_exc
                _rep_ok, _rep_msg = auto_repair_on_exc(
                    exc, cve_id=job.cve_id, stage="web_job",
                    log=on_step,
                    context={"cve_id": job.cve_id},
                )
                if _rep_ok:
                    on_step(f"[auto_repair] fixed ({_rep_msg}) — but investigation already aborted; "
                            f"result will be incomplete")
            except Exception:
                pass
            job.status = "done"
            job.result = {"verified": False, "cve_id": job.cve_id,
                          "error": str(exc), "logs": job.logs,
                          "auto_repair_attempted": True}
            _save_history(job)
            job._q.put(("done", job.result))

    t = threading.Thread(target=_run, daemon=True, name=f"cve-{job.id}")
    t.start()

    def _watchdog():
        # Wait up to 4h for semaphore acquisition (queue time for 34 CVEs @ 2 slots)
        _QUEUE_WAIT_S = 4 * 3600
        acquired = job._sem_acquired.wait(timeout=_QUEUE_WAIT_S)
        if not acquired:
            if job.status != "done":
                job.status = "done"
                job.result = {
                    "verified": False,
                    "cve_id": job.cve_id,
                    "error": "timeout: job waited >4h in queue without acquiring a lab slot",
                    "logs": job.logs,
                }
                _save_history(job)
                job._q.put(("done", job.result))
            return
        # Semaphore was acquired: now give the investigation its full budget
        t.join(timeout=_INVESTIGATION_TIMEOUT_S)
        if t.is_alive() and job.status != "done":
            job.status = "done"
            job.result = {
                "verified": False,
                "cve_id": job.cve_id,
                "error": (f"timeout: investigacion supero "
                          f"{_INVESTIGATION_TIMEOUT_S // 60} minutos sin completar"),
                "logs": job.logs,
            }
            _save_history(job)
            job._q.put(("done", job.result))
        # Limpiar contenedores/redes huérfanas de ESTE job (suffix = job.id[:8])
        # para no acumular docker garbage entre jobs de una misma sesión.
        try:
            import subprocess as _sp
            _suffix = job.id[:8]
            _r = _sp.run(
                ["docker", "ps", "-aq", "--filter", f"name=binoracle-wpverify-{_suffix}"],
                capture_output=True, text=True, timeout=10)
            _ids = [i for i in _r.stdout.strip().split() if i]
            if _ids:
                _sp.run(["docker", "rm", "-f"] + _ids,
                        capture_output=True, timeout=30)
            _rn = _sp.run(
                ["docker", "network", "ls", "--format", "{{.Name}}",
                 "--filter", f"name=binoracle-wpverify-{_suffix}"],
                capture_output=True, text=True, timeout=10)
            for _net in [n for n in _rn.stdout.strip().split() if n]:
                _sp.run(["docker", "network", "rm", _net],
                        capture_output=True, timeout=10)
        except Exception:
            pass

    threading.Thread(target=_watchdog, daemon=True, name=f"watchdog-{job.id}").start()
    return job


# ── HTTP handler ──────────────────────────────────────────────────────────────

_STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")


class _Handler(BaseHTTPRequestHandler):
    config = None  # set by serve()

    def log_message(self, fmt, *args):  # silence stdlib access log
        pass

    def do_GET(self):
        p = urlparse(self.path)
        path = p.path.rstrip("/") or "/"

        if path == "/":
            self._serve_html()
        elif path == "/static/logo.png":
            self._serve_logo()
        elif path.startswith("/api/stream/"):
            job_id = path.split("/")[-1]
            self._sse(job_id)
        elif path == "/api/history":
            self._json_history()
        elif path.startswith("/api/result/"):
            job_id = path.split("/")[-1]
            self._json_result(job_id)
        elif path.startswith("/api/export-html/"):
            job_id = path.split("/")[-1]
            self._export_html(job_id)
        elif path.startswith("/api/export-pdf/"):
            job_id = path.split("/")[-1]
            self._export_pdf(job_id)
        elif path == "/api/scout-hueco":
            self._scout_hueco()
        elif path == "/api/verified-count":
            cnt = _count_all_verified()
            body = json.dumps({"count": cnt}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        elif path == "/api/repair-stats":
            self._repair_stats()
        elif path == "/api/delete-failed":
            self._delete_failed_history()
        elif path.startswith("/api/delete-history/"):
            job_id = path.split("/")[-1]
            self._delete_history(job_id)
        elif path.startswith("/api/screenshot/"):
            b64 = path.split("/")[-1]
            self._serve_screenshot(b64)
        elif path.startswith("/api/binary/stream/"):
            self._bin_sse(path.split("/")[-1])
        elif path.startswith("/api/binary/result/"):
            self._bin_result(path.split("/")[-1])
        elif path == "/api/docker/status":
            self._docker_status_api()
        elif path == "/api/batch/status":
            self._batch_status_api()
        elif path == "/api/batch/live":
            self._batch_live_api()
        elif path == "/api/dashboard":
            self._dashboard_api()
        elif path == "/api/cve/detail":
            self._cve_detail_api()
        elif path == "/api/reports/list":
            self._reports_list_api()
        elif path.startswith("/api/reports/raw"):
            self._reports_raw_api()
        elif path == "/api/search":
            self._search_api()
        elif path == "/api/export/verified":
            self._export_verified_api()
        elif path == "/api/ollama/status":
            self._ollama_status_api()
        elif path.startswith("/reports/"):
            self._serve_report_file(path[len("/reports/"):])
        else:
            self._404()

    def do_POST(self):
        p = urlparse(self.path)
        if p.path == "/api/run":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            try:
                data = json.loads(body)
            except Exception:
                data = {}
            cve_id = str(data.get("cve_id", "")).strip().upper()
            if not cve_id:
                self._send_json(400, {"error": "cve_id required"})
                return
            import re as _re_cid
            if not _re_cid.match(r'^(CVE-\d{4}-\d{1,7}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})$',
                                  cve_id, _re_cid.IGNORECASE):
                self._send_json(400, {"error": f"CVE-ID inválido: {cve_id!r}"})
                return
            job = _start_job(cve_id, self.__class__.config)
            self._send_json(200, {"job_id": job.id, "cve_id": job.cve_id})
        elif p.path == "/api/binary/upload":
            self._bin_upload()
        elif p.path == "/api/binary/run":
            self._bin_run()
        elif p.path == "/api/export-pdf":
            self._export_pdf()
        elif p.path == "/api/docker/action":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            self._docker_action_api(body)
        elif p.path == "/api/cve/update":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            self._cve_update_api(body)
        elif p.path == "/api/batch/launch":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            self._batch_launch_api(body)
        elif p.path == "/api/reports/delete":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            self._reports_delete_api(body)
        elif p.path == "/api/reports/regenerate":
            length = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(length) or b"{}")
            self._reports_regenerate_api(body)
        else:
            self._404()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    # ── routes ────────────────────────────────────────────────────────────────

    def _serve_logo(self):
        logo_path = os.path.join(_STATIC_DIR, "logo.png")
        if os.path.isfile(logo_path):
            with open(logo_path, "rb") as fh:
                data = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            # SVG placeholder crystal ball
            svg = _LOGO_SVG.encode()
            self.send_response(200)
            self.send_header("Content-Type", "image/svg+xml")
            self.send_header("Content-Length", str(len(svg)))
            self.end_headers()
            self.wfile.write(svg)

    def _serve_screenshot(self, b64_path: str):
        try:
            path = base64.urlsafe_b64decode(b64_path + "==").decode()
            if not os.path.isabs(path) or not os.path.isfile(path):
                raise ValueError("not absolute or not a file")
            # Whitelist: only serve files under known binoracle directories
            _real = os.path.realpath(path)
            _allowed = (
                os.path.realpath(os.path.expanduser("~/.binoracle")),
                os.path.realpath("/tmp"),
            )
            if not any(_real.startswith(d + os.sep) or _real == d for d in _allowed):
                raise ValueError(f"screenshot path outside allowed dirs: {_real}")
            with open(path, "rb") as fh:
                data = fh.read()
            import mimetypes as _mt
            ct, _ = _mt.guess_type(path)
            self.send_response(200)
            self.send_header("Content-Type", ct or "image/png")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except Exception:
            self._404()

    def _sse(self, job_id: str):
        with _jobs_lock:
            job = _jobs.get(job_id)

        # Fall back to persisted history when job is not in memory (server restart
        # or old history entry): replay stored logs and emit done event.
        if not job:
            hist_path = os.path.join(_HISTORY_DIR, f"{job_id}.json")
            if not os.path.exists(hist_path):
                self._404()
                return
            try:
                with open(hist_path, encoding="utf-8") as fh:
                    rec = json.load(fh)
            except Exception:
                self._404()
                return

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()

            # Replay stored logs; if none (batch runs store 0 logs), rebuild from batch JSON
            stored_logs = rec.get("logs") or (rec.get("result") or {}).get("logs") or []
            if not stored_logs:
                cve_id_hist = rec.get("cve_id", "?")
                # Try to load from batch JSON for rich step-by-step reconstruction
                _batch_path = os.path.join(_BATCH_DIR, f"{cve_id_hist}.json")
                _batch_src = None
                if os.path.exists(_batch_path):
                    try:
                        with open(_batch_path, encoding="utf-8") as _bf:
                            _batch_src = json.load(_bf)
                    except Exception:
                        pass
                if _batch_src:
                    stored_logs = _build_rich_logs_from_batch_json(_batch_src)
                else:
                    # Fallback: minimal synthesis from history record
                    result = rec.get("result") or {}
                    ve = result.get("verified_evidence") or {}
                    detail = (result.get("verified_detail") or result.get("detail") or "").strip()
                    vuln_class = result.get("vuln_class", "")
                    stored_logs = [{"t": 0.0, "msg": f"[HIST] {cve_id_hist} — resultado recuperado del disco"}]
                    if vuln_class:
                        stored_logs.append({"t": 0.5, "msg": f"[INFO] clase={vuln_class}"})
                    if detail:
                        for line in detail.split("\n"):
                            if line.strip():
                                stored_logs.append({"t": 1.0, "msg": f"[RESULTADO] {line.strip()}"})
                    if ve.get("payload_ganador"):
                        stored_logs.append({"t": 1.5, "msg": f"[PAYLOAD] {ve['payload_ganador'][:200]}"})
                    if ve.get("sleep3_s"):
                        stored_logs.append({"t": 2.0, "msg": f"[TIMING] SLEEP(3)={ve['sleep3_s']:.2f}s  SLEEP(0)={ve.get('sleep0_s',0):.2f}s  dif={ve.get('diferencial_s',0):.2f}s"})
                    if ve.get("cookie"):
                        stored_logs.append({"t": 2.0, "msg": f"[COOKIE] {ve['cookie'][:100]}"})
                    if ve.get("canary_secret"):
                        stored_logs.append({"t": 2.0, "msg": f"[CANARY] secreto leido: {ve['canary_secret']}"})
                    if ve.get("respuesta_cuerpo_recorte"):
                        stored_logs.append({"t": 2.5, "msg": f"[RESP] {ve['respuesta_cuerpo_recorte'][:200]}"})

            for entry in stored_logs:
                self._write_sse("step", entry)
            result_to_emit = dict(rec.get("result") or rec)
            # Normalise CLI-format JSON (uses attempt_evidence/verified_detail) to web UI format
            if "attempt_evidence" in result_to_emit and "evidence" not in result_to_emit:
                result_to_emit["evidence"] = result_to_emit["attempt_evidence"]
            if "verified_detail" in result_to_emit and not result_to_emit.get("detail"):
                result_to_emit["detail"] = result_to_emit["verified_detail"]
            if "poc_source_used" in result_to_emit and not result_to_emit.get("poc_source"):
                result_to_emit["poc_source"] = result_to_emit["poc_source_used"]
            self._write_sse("done", result_to_emit)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        # Replay already-logged steps first
        for entry in list(job.logs):
            self._write_sse("step", entry)

        if job.status == "done" and job.result:
            self._write_sse("done", job.result)
            return

        # Stream new events
        while True:
            try:
                kind, payload = job._q.get(timeout=25)
                self._write_sse(kind, payload)
                if kind == "done":
                    break
            except queue.Empty:
                # heartbeat
                try:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                except Exception:
                    break
            except Exception:
                break

    def _write_sse(self, event: str, data):
        try:
            payload = json.dumps(data, ensure_ascii=False)
            msg = f"event: {event}\ndata: {payload}\n\n".encode()
            self.wfile.write(msg)
            self.wfile.flush()
        except Exception:
            pass

    def _json_history(self):
        from urllib.parse import urlparse as _up
        qs = parse_qs(_up(self.path).query)
        try:
            page = max(1, int(qs.get("page", ["1"])[0]))
        except ValueError:
            page = 1
        try:
            per = max(5, min(50, int(qs.get("limit", ["20"])[0])))
        except ValueError:
            per = 20
        offset = (page - 1) * per
        verified_only = qs.get("verified", ["0"])[0] == "1"
        records, total = _load_history(per, offset, verified_only)
        summary = [
            {
                "job_id": r["job_id"],
                "cve_id": r["cve_id"],
                "verified": r.get("verified", False),
                "elapsed": r.get("elapsed", 0),
                "created": r.get("created", 0),
            }
            for r in records
        ]
        import math
        self._send_json(200, {
            "items": summary,
            "total": total,
            "page": page,
            "pages": max(1, math.ceil(total / per)),
            "per": per,
        })

    def _delete_history(self, job_id: str):
        import re
        if not re.match(r'^[a-f0-9]{8}$', job_id):
            self._send_json(400, {"error": "invalid job_id"})
            return
        path = os.path.join(_HISTORY_DIR, f"{job_id}.json")
        if os.path.exists(path):
            os.remove(path)
            self._send_json(200, {"deleted": job_id})
        else:
            self._send_json(404, {"error": "not found"})

    def _scout_hueco(self):
        from urllib.parse import urlparse as _up
        qs = parse_qs(_up(self.path).query)
        days_back  = int(qs.get("days", ["45"])[0])
        min_cvss   = float(qs.get("min_cvss", ["5.0"])[0])
        max_results = int(qs.get("limit", ["20"])[0])
        try:
            from binoracle.workflows.cvelookup import scout_hueco_cves
            items = scout_hueco_cves(
                max_results=max_results,
                days_back=days_back,
                min_cvss=min_cvss,
            )
            payload = [
                {
                    "cve_id":        c.cve_id,
                    "plugin_name":   c.plugin_name,
                    "description":   c.description,
                    "published":     c.published,
                    "cvss_score":    c.cvss_score,
                    "cvss_severity": c.cvss_severity,
                    "source":        c.source,
                    "advisory_url":  c.advisory_url,
                }
                for c in items
            ]
            self._send_json(200, {"items": payload, "total": len(payload)})
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})

    def _repair_stats(self):
        """Return autonomous repair memory statistics as JSON, merging SQLite memory with batch-report LLM retries."""
        import glob as _glob, re as _re
        try:
            from .workflows.repair_memory import RepairMemory
            mem = RepairMemory()
            stats = mem.stats()
            try:
                import sqlite3
                db_path = mem._db_path
                with sqlite3.connect(db_path) as conn:
                    rows = conn.execute(
                        "SELECT error_id, category, fix_applied, outcome, times_tried, "
                        "times_succeeded, last_seen FROM repair_cases "
                        "ORDER BY last_seen DESC LIMIT 20"
                    ).fetchall()
                recent = [
                    {"error_id": r[0], "category": r[1], "fix": (r[2] or "")[:80],
                     "outcome": r[3], "tried": r[4], "succeeded": r[5], "when": r[6]}
                    for r in rows
                ]
            except Exception:
                recent = []

            # --- Augment with batch-report verification stats ---
            # RepairMemory only records infrastructure crashes. The main CVE pipeline's
            # self-healing (LLM-driven probe retries, fallback strategies, nonce retry,
            # WP-CLI cookie fallback) happens inside the verifiers and is NOT persisted
            # to RepairMemory. We surface those results from the batch JSON files.
            batch_attempted = 0
            batch_succ = 0
            batch_cats: dict = {}
            batch_recent: list = []
            _candidate_dirs = [_BATCH_DIR, os.path.join(os.getcwd(), "binoracle_batch_reports")]
            _batch_search_dir = next((d for d in _candidate_dirs if os.path.isdir(d)), None)
            if _batch_search_dir:
                for _f in sorted(_glob.glob(os.path.join(_batch_search_dir, "*.json")),
                                 key=os.path.getmtime, reverse=True):
                    try:
                        _data = json.loads(open(_f).read())
                        _dv = _data.get("dynamic_verify") or {}
                        # Only count CVEs that actually ran the verifier
                        if not _dv.get("attempted", False):
                            continue
                        batch_attempted += 1
                        _ver = bool(_data.get("verified"))
                        if _ver:
                            batch_succ += 1
                        _cat = (_data.get("vuln_class")
                                or (_data.get("llm_notes") or {}).get("vuln_class")
                                or "unknown")
                        batch_cats[_cat] = batch_cats.get(_cat, 0) + 1
                        _cve = _data.get("cve_id", os.path.basename(_f).replace(".json", ""))
                        _detail = (_dv.get("detail") or "")[:80]
                        batch_recent.append({
                            "error_id": _cve,
                            "category": _cat,
                            "fix": _detail,
                            "outcome": "success" if _ver else "failure",
                            "tried": 1,
                            "succeeded": 1 if _ver else 0,
                            "when": os.path.getmtime(_f),
                        })
                    except Exception:
                        continue

            # Merge: SQLite infrastructure repairs + batch verification run stats
            # JS expects: total_cases, total_succeeded, by_category[cat]={tried,succeeded}
            combined_total = stats.get("total", 0) + batch_attempted
            combined_succ  = stats.get("succeeded", 0) + batch_succ

            # Build by_category as {cat: {tried, succeeded}} for the JS renderer
            by_cat: dict = {}
            # From RepairMemory (by_category is a list of [cat, n] from mem.stats())
            for entry in (stats.get("by_category") or []):
                cat_name = entry[0] if isinstance(entry, (list, tuple)) else entry
                n = entry[1] if isinstance(entry, (list, tuple)) else 1
                by_cat.setdefault(cat_name, {"tried": 0, "succeeded": 0})
                by_cat[cat_name]["tried"] += n
            # From batch JSON files (batch_cats already has total tried per vuln_class)
            for k, v_tried in batch_cats.items():
                by_cat.setdefault(k, {"tried": 0, "succeeded": 0})
                by_cat[k]["tried"] += v_tried
            # Add succeeded per category from batch_recent
            for item in batch_recent:
                cat_k = item["category"]
                if cat_k in by_cat and item["outcome"] == "success":
                    by_cat[cat_k]["succeeded"] += 1

            combined_recent = (batch_recent[:15] + recent)[:20]

            self._send_json(200, {
                "total_cases":     combined_total,
                "total_succeeded": combined_succ,
                "by_category":     by_cat,
                "recent":          combined_recent,
                "_sources":        {"repair_memory": stats.get("total", 0), "batch_runs": batch_attempted},
            })
        except Exception as e:
            self._send_json(500, {"error": str(e)})

    def _docker_status_api(self):
        import subprocess as _sp
        from urllib.parse import urlparse, parse_qs
        try:
            ping = _sp.run(["docker", "info", "--format", "{{.ServerVersion}}"],
                           capture_output=True, text=True, timeout=5)
            daemon_ok = ping.returncode == 0
            version = ping.stdout.strip() if daemon_ok else ""
        except Exception:
            daemon_ok = False
            version = ""
        # support ?filter= query param
        qs = parse_qs(urlparse(self.path).query)
        name_filter = qs.get("filter", ["binoracle"])[0] or "binoracle"
        containers = []
        if daemon_ok:
            try:
                ps = _sp.run(["docker", "ps", "-a", "--format",
                               "{{.Names}}\t{{.Status}}\t{{.Image}}\t{{.ID}}",
                               "--filter", f"name={name_filter}"],
                              capture_output=True, text=True, timeout=10)
                for line in ps.stdout.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 4:
                        containers.append({"name": parts[0], "status": parts[1],
                                           "image": parts[2], "id": parts[3][:12]})
            except Exception:
                pass
        disk = ""
        if daemon_ok:
            try:
                df = _sp.run(["docker", "system", "df", "--format",
                               "{{.Type}}\t{{.Size}}\t{{.Reclaimable}}"],
                              capture_output=True, text=True, timeout=10)
                disk = df.stdout.strip()
            except Exception:
                pass
        result = {"daemon": daemon_ok, "version": version,
                  "containers": containers, "disk": disk}
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _docker_action_api(self, body: dict):
        import subprocess as _sp
        action = body.get("action", "")
        container = body.get("container", "")
        out = ""
        try:
            if action == "stop" and container:
                r = _sp.run(["docker", "stop", container], capture_output=True, text=True, timeout=20)
                out = r.stdout + r.stderr
            elif action == "kill" and container:
                r = _sp.run(["docker", "kill", container], capture_output=True, text=True, timeout=10)
                out = r.stdout + r.stderr
            elif action == "logs" and container:
                tail = str(int(body.get("lines", 100)))
                r = _sp.run(["docker", "logs", "--tail", tail, "--timestamps", container],
                             capture_output=True, text=True, timeout=15)
                out = (r.stderr + r.stdout).strip()
            elif action == "prune":
                r = _sp.run(["docker", "system", "prune", "-f", "--volumes"],
                             capture_output=True, text=True, timeout=60)
                out = r.stdout + r.stderr
            elif action == "prune_images":
                r = _sp.run(["docker", "image", "prune", "-a", "-f"],
                             capture_output=True, text=True, timeout=60)
                out = r.stdout + r.stderr
            elif action == "stop_all":
                ps = _sp.run(["docker", "ps", "-q", "--filter", "name=binoracle"],
                              capture_output=True, text=True, timeout=10)
                ids = ps.stdout.split()
                if ids:
                    r = _sp.run(["docker", "stop"] + ids, capture_output=True, text=True, timeout=60)
                    out = r.stdout + r.stderr
                else:
                    out = "No running binoracle containers."
            else:
                out = f"Unknown action: {action}"
        except Exception as e:
            out = str(e)
        result = {"ok": True, "output": out.strip()}
        body_b = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body_b)))
        self.end_headers()
        self.wfile.write(body_b)

    def _batch_status_api(self):
        import glob as _glob, time as _time
        reports_dir = os.path.join(os.getcwd(), "binoracle_batch_reports")
        cves = []
        for fpath in sorted(_glob.glob(os.path.join(reports_dir, "*.json")),
                             key=lambda f: os.path.getmtime(f), reverse=True):
            try:
                with open(fpath, encoding="utf-8") as fh:
                    rec = json.load(fh)
                cve_id = rec.get("cve_id") or os.path.basename(fpath).replace(".json", "")
                lln = rec.get("llm_notes") or {}
                raw_verified = rec.get("verified")
                if raw_verified is True:
                    verdict = "VERIFIED"
                elif raw_verified is False:
                    verdict = "NOT_VERIFIED"
                else:
                    verdict = rec.get("verdict") or lln.get("verdict") or None
                vuln_class = lln.get("vuln_class") or rec.get("vuln_class") or ""
                cms = lln.get("cms") or rec.get("cms") or ""
                error = rec.get("error_message") or lln.get("error") or ""
                ts = os.path.getmtime(fpath)
                cvss = lln.get("cvss_score") or rec.get("cvss_score")
                try: cvss = float(cvss) if cvss else None
                except Exception: cvss = None
                cves.append({"cve_id": cve_id, "verdict": verdict,
                             "vuln_class": vuln_class, "cms": cms,
                             "cvss_score": cvss,
                             "error": error[:200], "ts": ts})
            except Exception:
                pass
        total = len(cves)
        verified = sum(1 for c in cves if c["verdict"] == "VERIFIED")
        not_verified = sum(1 for c in cves if c["verdict"] == "NOT_VERIFIED")
        pending = sum(1 for c in cves if not c["verdict"])
        rate = round(verified / total * 100, 1) if total else 0.0
        # vuln_class breakdown
        vc_map = {}
        for c in cves:
            vc = c["vuln_class"] or "unknown"
            if vc not in vc_map: vc_map[vc] = {"total":0,"verified":0,"failed":0}
            vc_map[vc]["total"] += 1
            if c["verdict"] == "VERIFIED": vc_map[vc]["verified"] += 1
            elif c["verdict"] == "NOT_VERIFIED": vc_map[vc]["failed"] += 1
        result = {"total": total, "verified": verified, "not_verified": not_verified,
                  "pending": pending, "rate": rate, "cves": cves, "vuln_classes": {k:v["total"] for k,v in vc_map.items()},
                  "vc_breakdown": vc_map}
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _batch_live_api(self):
        import glob as _glob, subprocess as _sp2, time as _t2
        running = False
        pids: list = []
        try:
            ps = _sp2.run(["pgrep", "-f", "investigate-batch"],
                          capture_output=True, text=True, timeout=3)
            if ps.returncode == 0 and ps.stdout.strip():
                pids = [int(p) for p in ps.stdout.strip().splitlines() if p.strip().isdigit()]
                running = bool(pids)
        except Exception:
            pass
        reports_dir = os.path.join(os.getcwd(), "binoracle_batch_reports")
        cutoff = _t2.time() - 600  # 10 min window
        files = _glob.glob(os.path.join(reports_dir, "*.json"))
        recent_updated = sum(1 for f in files if os.path.getmtime(f) > cutoff)
        total_verified = sum(
            1 for f in files
            if (lambda d: d.get("verified"))(json.load(open(f))) is True
        ) if files else 0
        self._send_json(200, {
            "running": running,
            "pids": pids,
            "recent_10min": recent_updated,
            "total_verified": total_verified,
            "total_cves": len(files),
        })

    def _cve_detail_api(self):
        from urllib.parse import urlparse as _up, parse_qs as _pqs
        qs = _pqs(_up(self.path).query)
        cve_id = qs.get("id", [""])[0].strip()
        if not cve_id:
            self._send_json(400, {"error": "id required"}); return
        import re as _re
        if not _re.match(r'^(CVE-\d{4}-\d+|GHSA-[A-Z0-9-]+)$', cve_id, _re.IGNORECASE):
            self._send_json(400, {"error": "invalid id"}); return
        fpath = os.path.join(os.getcwd(), "binoracle_batch_reports", f"{cve_id}.json")
        if not os.path.exists(fpath):
            self._send_json(404, {"error": "not found"}); return
        try:
            with open(fpath, encoding="utf-8") as fh:
                rec = json.load(fh)
            lln = rec.get("llm_notes") or {}
            raw_v = rec.get("verified")
            if raw_v is True:
                verdict = "VERIFIED"
            elif raw_v is False:
                verdict = "NOT_VERIFIED"
            else:
                verdict = rec.get("verdict") or lln.get("verdict") or None
            vuln_class = lln.get("vuln_class") or rec.get("vuln_class") or ""
            cms = lln.get("cms") or rec.get("cms") or ""
            endpoint = lln.get("endpoint") or rec.get("endpoint") or ""
            docker_image = lln.get("docker_image") or rec.get("docker_image") or ""
            startup_delay = lln.get("startup_delay") or rec.get("startup_delay") or 0
            budget_s = lln.get("budget_s") or rec.get("budget_s") or 300
            analyst_endpoint_lock = rec.get("analyst_endpoint_lock", False)
            analyst_request_chain = rec.get("analyst_request_chain", False)
            error_message = rec.get("error_message") or lln.get("error") or ""
            lln_str = json.dumps(lln, ensure_ascii=False)
            llm_notes_summary = lln_str[:2000] if len(lln_str) > 2000 else lln_str
            self._send_json(200, {
                "cve_id": cve_id, "verdict": verdict, "vuln_class": vuln_class,
                "cms": cms, "endpoint": endpoint, "docker_image": docker_image,
                "startup_delay": startup_delay, "budget_s": budget_s,
                "analyst_endpoint_lock": analyst_endpoint_lock,
                "analyst_request_chain": analyst_request_chain,
                "error_message": error_message[:500],
                "llm_notes_summary": llm_notes_summary,
            })
        except Exception as e:
            self._send_json(500, {"error": str(e)})

    def _cve_update_api(self, body: dict):
        import re as _re
        cve_id = str(body.get("cve_id", "")).strip()
        fields = body.get("fields") or {}
        if not cve_id:
            self._send_json(400, {"error": "cve_id required"}); return
        if not _re.match(r'^(CVE-\d{4}-\d+|GHSA-[A-Z0-9-]+)$', cve_id, _re.IGNORECASE):
            self._send_json(400, {"error": "invalid cve_id"}); return
        fpath = os.path.join(os.getcwd(), "binoracle_batch_reports", f"{cve_id}.json")
        if not os.path.exists(fpath):
            self._send_json(404, {"error": "not found"}); return
        try:
            with open(fpath, encoding="utf-8") as fh:
                rec = json.load(fh)
            # root-level analyst fields
            root_fields = {"analyst_endpoint_lock", "analyst_request_chain"}
            # llm_notes fields
            lln_fields = {"vuln_class", "endpoint", "docker_image", "startup_delay", "budget_s"}
            lln = rec.get("llm_notes") or {}
            for k, v in fields.items():
                if v is None:
                    continue
                if k in root_fields:
                    rec[k] = v
                elif k in lln_fields:
                    if "llm_notes" not in rec:
                        rec["llm_notes"] = {}
                    rec["llm_notes"][k] = v
                    lln[k] = v
                else:
                    rec[k] = v
            with open(fpath, "w", encoding="utf-8") as fh:
                json.dump(rec, fh, ensure_ascii=False, indent=2)
            self._send_json(200, {"ok": True})
        except Exception as e:
            self._send_json(500, {"ok": False, "error": str(e)})

    def _batch_launch_api(self, body: dict):
        import subprocess as _sp, sys as _sys, shlex as _shlex
        cves = [str(c).strip() for c in body.get("cves", []) if str(c).strip()]
        if not cves:
            self._send_json(400, {"ok": False, "error": "no CVEs provided"}); return
        parallel = max(1, min(5, int(body.get("parallel", 3))))
        budget = max(100, min(2000, int(body.get("budget", 500))))
        no_cache = bool(body.get("no_cache", True))
        log_path = "/tmp/binoracle_batch_ui.log"
        cmd = [_sys.executable, "-m", "binoracle", "investigate-batch"] + cves + [
            "--parallel", str(parallel), "--budget", str(budget),
            "--out-dir", "binoracle_batch_reports"
        ]
        if no_cache:
            cmd.append("--no-cache")
        try:
            with open(log_path, "w") as lf:
                proc = _sp.Popen(cmd, stdout=lf, stderr=lf,
                                 cwd=os.getcwd(), start_new_session=True)
            self._send_json(200, {"ok": True, "pid": proc.pid, "log": log_path,
                                  "cves": len(cves)})
        except Exception as e:
            self._send_json(500, {"ok": False, "error": str(e)})

    def _reports_list_api(self):
        import glob as _glob
        cwd = os.getcwd()
        reports_dir = os.path.join(cwd, "reports")
        batch_dir = os.path.join(cwd, "binoracle_batch_reports")
        # collect all CVE IDs from both dirs
        html_files = {}
        for f in _glob.glob(os.path.join(reports_dir, "*.html")):
            fname = os.path.basename(f)
            # strip _evidence suffix
            cve_id = fname.replace(".html", "").replace("_evidence", "")
            if cve_id not in html_files or os.path.getmtime(f) > os.path.getmtime(html_files[cve_id]):
                html_files[cve_id] = f
        json_files = {}
        for f in _glob.glob(os.path.join(batch_dir, "*.json")):
            cve_id = os.path.basename(f).replace(".json", "")
            json_files[cve_id] = f
        all_cves = set(html_files) | set(json_files)
        reports = []
        for cve_id in all_cves:
            has_html = cve_id in html_files
            has_json = cve_id in json_files
            verdict = None
            vuln_class = None
            cvss_score = None
            cms = None
            mtime = 0
            if has_json:
                try:
                    with open(json_files[cve_id], encoding="utf-8") as fh:
                        d = json.load(fh)
                    if d.get("verified") is True:
                        verdict = "VERIFIED"
                    elif d.get("verified") is False:
                        verdict = "NOT_VERIFIED"
                    elif isinstance(d.get("verdict"), str):
                        verdict = d["verdict"]
                    ln = d.get("llm_notes") or {}
                    vuln_class = ln.get("vuln_class") or d.get("vuln_class")
                    cvss_score = ln.get("cvss_score") or d.get("cvss_score")
                    cms = ln.get("cms") or d.get("cms")
                    mtime = os.path.getmtime(json_files[cve_id])
                except Exception:
                    pass
            if has_html:
                mtime = max(mtime, os.path.getmtime(html_files[cve_id]))
            import datetime as _dt
            date_str = _dt.datetime.fromtimestamp(mtime).strftime("%Y-%m-%d") if mtime else ""
            html_size = os.path.getsize(html_files[cve_id]) if has_html else 0
            reports.append({"cve_id": cve_id, "has_html": has_html, "has_json": has_json,
                             "verdict": verdict, "vuln_class": vuln_class,
                             "cvss_score": float(cvss_score) if cvss_score else None,
                             "cms": cms, "date": date_str, "html_size": html_size,
                             "_mtime": mtime})
        reports.sort(key=lambda x: x["_mtime"], reverse=True)
        for r in reports:
            del r["_mtime"]
        result = {"reports": reports, "total_html": len(html_files), "total_json": len(json_files)}
        body = json.dumps(result).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reports_delete_api(self, body: dict):
        cve_id = body.get("cve_id", "").strip()
        del_type = body.get("type", "both")
        if not cve_id or ".." in cve_id or "/" in cve_id:
            self._send_json(400, {"ok": False, "error": "invalid cve_id"}); return
        cwd = os.getcwd()
        deleted = []
        if del_type in ("html", "both"):
            import glob as _glob
            for f in _glob.glob(os.path.join(cwd, "reports", f"{cve_id}*.html")):
                try: os.remove(f); deleted.append(os.path.basename(f))
                except Exception: pass
        if del_type in ("json", "both"):
            f = os.path.join(cwd, "binoracle_batch_reports", f"{cve_id}.json")
            if os.path.exists(f):
                try: os.remove(f); deleted.append(os.path.basename(f))
                except Exception: pass
        self._send_json(200, {"ok": True, "deleted": deleted})

    def _reports_raw_api(self):
        from urllib.parse import urlparse as _up, parse_qs as _pqs
        qs = _pqs(_up(self.path).query)
        cve_id = (qs.get("id", [""])[0] or "").strip()
        if not cve_id or ".." in cve_id or "/" in cve_id:
            self._send_json(400, {"error": "invalid id"}); return
        fpath = os.path.join(os.getcwd(), "binoracle_batch_reports", f"{cve_id}.json")
        if not os.path.exists(fpath):
            self._send_json(404, {"error": "not found"}); return
        with open(fpath, encoding="utf-8") as fh:
            data = fh.read()
        body = data.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reports_regenerate_api(self, body: dict):
        import subprocess as _sp, re as _re
        cve_id = body.get("cve_id", "").strip()
        if not cve_id or not _re.match(r'^(CVE-\d{4}-\d+|GHSA-[A-Z0-9-]+)$', cve_id, _re.IGNORECASE):
            self._send_json(400, {"ok": False, "error": "invalid cve_id"}); return
        html_path = os.path.join(os.getcwd(), "reports", f"{cve_id}.html")
        cmd = ["python3", "-m", "binoracle", "investigate", cve_id,
               "--html", html_path, "--no-cache"]
        try:
            proc = _sp.Popen(cmd, stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
            self._send_json(200, {"ok": True, "pid": proc.pid, "cve_id": cve_id})
        except Exception as e:
            self._send_json(500, {"ok": False, "error": str(e)})

    def _search_api(self):
        from urllib.parse import urlparse as _up, parse_qs as _pqs
        import glob as _glob
        qs = _pqs(_up(self.path).query)
        q = (qs.get("q", [""])[0] or "").strip().lower()
        vc_filter = set(v.strip() for v in (qs.get("vuln_class", [""])[0] or "").split(",") if v.strip())
        if len(q) < 2 and not vc_filter:
            body = json.dumps([]).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        batch_dir = os.path.join(os.getcwd(), "binoracle_batch_reports")
        reports_dir = os.path.join(os.getcwd(), "reports")
        html_set = {os.path.basename(f).replace(".html","").replace("_evidence","")
                    for f in _glob.glob(os.path.join(reports_dir, "*.html"))}
        results = []
        for f in _glob.glob(os.path.join(batch_dir, "*.json")):
            cve_id = os.path.basename(f).replace(".json", "")
            try:
                with open(f, encoding="utf-8") as fh:
                    d = json.load(fh)
                ln = d.get("llm_notes") or {}
                actual_vc = ln.get("vuln_class") or d.get("vuln_class") or ""
                if vc_filter and actual_vc not in vc_filter:
                    continue
                haystack = " ".join(filter(None, [
                    cve_id, d.get("description",""), d.get("vuln_class",""),
                    d.get("cms",""), ln.get("vuln_class",""), ln.get("cms",""),
                    ln.get("affected_component",""), d.get("cvss_severity","")
                ])).lower()
                if q and q not in haystack:
                    continue
                verdict = None
                if d.get("verified") is True: verdict = "VERIFIED"
                elif d.get("verified") is False: verdict = "NOT_VERIFIED"
                results.append({"cve_id": cve_id, "has_html": cve_id in html_set,
                                "has_json": True, "verdict": verdict,
                                "vuln_class": actual_vc,
                                "cvss_score": float(ln.get("cvss_score") or d.get("cvss_score") or 0) or None,
                                "cms": ln.get("cms") or d.get("cms"),
                                "description": (d.get("description") or "")[:120]})
            except Exception:
                pass
            if len(results) >= 50:
                break
        body = json.dumps(results).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ollama_status_api(self):
        import urllib.request as _ur
        try:
            _url = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
            req = _ur.urlopen(f"{_url}/api/tags", timeout=3)
            data = json.loads(req.read())
            models = [m["name"] for m in data.get("models", [])]
            model = os.environ.get("OLLAMA_MODEL", models[0] if models else "")
            self._send_json(200, {"ok": True, "model": model, "models": models})
        except Exception as e:
            self._send_json(200, {"ok": False, "error": str(e)})

    def _export_verified_api(self):
        import glob as _glob, csv as _csv, io as _io
        batch_dir = os.path.join(os.getcwd(), "binoracle_batch_reports")
        rows = []
        for f in sorted(_glob.glob(os.path.join(batch_dir, "*.json"))):
            try:
                with open(f, encoding="utf-8") as fh:
                    d = json.load(fh)
                if d.get("verified") is not True:
                    continue
                ln = d.get("llm_notes") or {}
                rows.append({
                    "cve_id": d.get("cve_id",""),
                    "cvss_score": ln.get("cvss_score") or d.get("cvss_score",""),
                    "cvss_severity": d.get("cvss_severity",""),
                    "vuln_class": ln.get("vuln_class") or d.get("vuln_class",""),
                    "cms": ln.get("cms") or d.get("cms",""),
                    "endpoint": ln.get("endpoint") or d.get("endpoint",""),
                    "published": d.get("published",""),
                })
            except Exception:
                pass
        buf = _io.StringIO()
        w = _csv.DictWriter(buf, fieldnames=["cve_id","cvss_score","cvss_severity","vuln_class","cms","endpoint","published"])
        w.writeheader(); w.writerows(rows)
        data = buf.getvalue().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", "attachment; filename=verified_cves.csv")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _serve_report_file(self, filename: str):
        import mimetypes as _mt
        safe = os.path.basename(filename)
        fpath = os.path.join(os.getcwd(), "reports", safe)
        if not os.path.exists(fpath):
            self._404(); return
        ctype, _ = _mt.guess_type(fpath)
        with open(fpath, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _dashboard_api(self):
        import glob as _glob, subprocess as _sp
        reports_dir = os.path.join(os.getcwd(), "binoracle_batch_reports")
        html_dir = os.path.join(os.getcwd(), "reports")
        html_set = set()
        for f in _glob.glob(os.path.join(html_dir, "*.html")):
            base = os.path.basename(f).replace(".html", "").replace("_evidence", "")
            html_set.add(base)
        cves = []
        vc_map = {}; cms_map = {}
        verified = failed = pending = 0
        cvss_buckets = {"critical": {"total": 0, "verified": 0}, "high": {"total": 0, "verified": 0},
                        "medium": {"total": 0, "verified": 0}, "low": {"total": 0, "verified": 0}}
        for f in sorted(_glob.glob(os.path.join(reports_dir, "*.json")), key=os.path.getmtime, reverse=True):
            try:
                d = json.load(open(f))
            except Exception:
                continue
            ln = d.get("llm_notes") or {}
            cve_id = d.get("cve_id", "")
            is_verified = d.get("verified")
            verdict = "VERIFIED" if is_verified is True else ("NOT_VERIFIED" if is_verified is False else "PENDING")
            if is_verified is True: verified += 1
            elif is_verified is False: failed += 1
            else: pending += 1
            vc = ln.get("vuln_class") or d.get("vuln_class", "unknown") or "unknown"
            cms = ln.get("cms") or d.get("cms", "") or ""
            score = 0
            try: score = float(ln.get("cvss_score") or d.get("cvss_score") or 0)
            except Exception: pass
            ts = int(os.path.getmtime(f))
            has_html = cve_id in html_set
            if vc not in vc_map: vc_map[vc] = {"total": 0, "verified": 0, "failed": 0}
            vc_map[vc]["total"] += 1
            if is_verified is True: vc_map[vc]["verified"] += 1
            elif is_verified is False: vc_map[vc]["failed"] += 1
            if cms:
                if cms not in cms_map: cms_map[cms] = {"total": 0, "verified": 0}
                cms_map[cms]["total"] += 1
                if is_verified is True: cms_map[cms]["verified"] += 1
            if score > 0:
                bkt = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"
                cvss_buckets[bkt]["total"] += 1
                if is_verified is True: cvss_buckets[bkt]["verified"] += 1
            cves.append({"cve_id": cve_id, "verdict": verdict, "vuln_class": vc, "cms": cms,
                         "cvss_score": score, "ts": ts, "has_html": has_html})
        total = verified + failed + pending
        rate = round(verified * 100 / total, 1) if total else 0
        # Investigation quality metrics
        q_verified_no_blockers = q_verified_had_blockers = 0
        q_failed_had_blockers = q_failed_no_blockers = 0
        q_poc_github = q_poc_nuclei = q_poc_llm_only = 0
        q_ep_llm = q_ep_analyst = q_ep_raw_http = q_ep_unknown = 0
        for f in _glob.glob(os.path.join(reports_dir, "*.json")):
            try:
                d2 = json.load(open(f))
            except Exception:
                continue
            is_v = d2.get("verified")
            has_b = bool(d2.get("blockers"))
            if is_v is True:
                if has_b: q_verified_had_blockers += 1
                else: q_verified_no_blockers += 1
            elif is_v is False:
                if has_b: q_failed_had_blockers += 1
                else: q_failed_no_blockers += 1
            ln2 = d2.get("llm_notes") or {}
            has_gh = bool(ln2.get("_intel_poc_repos"))
            has_nu = bool(ln2.get("_intel_nuclei_nuclei_name"))
            if has_gh: q_poc_github += 1
            if has_nu: q_poc_nuclei += 1
            if not has_gh and not has_nu: q_poc_llm_only += 1
            ep_src = ln2.get("_ep_source") or d2.get("_ep_source", "")
            if ep_src == "poc_llm_extract": q_ep_llm += 1
            elif ep_src == "analyst_lock": q_ep_analyst += 1
            elif ep_src == "poc_raw_http": q_ep_raw_http += 1
            else: q_ep_unknown += 1
        docker_ok = False; docker_running = 0; docker_total = 0
        try:
            ps = _sp.run(["docker", "ps", "-a", "--filter", "name=binoracle", "--format", "{{.Status}}"],
                         capture_output=True, text=True, timeout=5)
            lines = [l for l in ps.stdout.splitlines() if l]
            docker_ok = ps.returncode == 0
            docker_total = len(lines)
            docker_running = sum(1 for l in lines if l.startswith("Up"))
        except Exception: pass
        ollama_ok = False; ollama_model = ""
        try:
            import urllib.request as _ur
            _url = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
            req = _ur.urlopen(f"{_url}/api/tags", timeout=3)
            data = json.loads(req.read())
            models = [m["name"] for m in data.get("models", [])]
            ollama_ok = True
            ollama_model = os.environ.get("OLLAMA_MODEL", models[0] if models else "")
        except Exception: pass
        self._send_json(200, {
            "verified": verified, "failed": failed, "pending": pending,
            "total": total, "rate": rate,
            "vc_breakdown": vc_map, "cms_breakdown": cms_map,
            "cvss_buckets": cvss_buckets, "cves": cves,
            "system": {"docker_ok": docker_ok, "docker_running": docker_running,
                       "docker_total": docker_total, "ollama_ok": ollama_ok,
                       "ollama_model": ollama_model},
            "quality": {
                "verified_first_try": q_verified_no_blockers,
                "verified_needed_fixes": q_verified_had_blockers,
                "failed_blocked": q_failed_had_blockers,
                "failed_no_blockers": q_failed_no_blockers,
                "poc_github": q_poc_github,
                "poc_nuclei": q_poc_nuclei,
                "poc_llm_only": q_poc_llm_only,
                "ep_llm": q_ep_llm,
                "ep_analyst": q_ep_analyst,
                "ep_raw_http": q_ep_raw_http,
                "ep_unknown": q_ep_unknown,
            }
        })

    def _delete_failed_history(self):
        deleted = []
        for fname in os.listdir(_HISTORY_DIR):
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(_HISTORY_DIR, fname)
            try:
                with open(fpath, encoding="utf-8") as fh:
                    rec = json.load(fh)
                if rec.get("verified") is False:
                    os.remove(fpath)
                    deleted.append(fname.replace(".json", ""))
            except Exception:
                pass
        self._send_json(200, {"deleted": deleted, "count": len(deleted)})

    def _json_result(self, job_id: str):
        with _jobs_lock:
            job = _jobs.get(job_id)
        if job:
            if job.status != "done" or not job.result:
                self._send_json(202, {"status": "running"})
                return
            self._send_json(200, job.result)
            return
        # Fall back to persisted history
        try:
            path = os.path.join(_HISTORY_DIR, f"{job_id}.json")
            with open(path, encoding="utf-8") as fh:
                rec = json.load(fh)
            result = dict(rec.get("result") or rec)
            # Normalise CLI-format JSON (attempt_evidence/verified_detail) to web UI field names
            if "attempt_evidence" in result and "evidence" not in result:
                result["evidence"] = result["attempt_evidence"]
            if "verified_detail" in result and not result.get("detail"):
                result["detail"] = result["verified_detail"]
            if "poc_source_used" in result and not result.get("poc_source"):
                result["poc_source"] = result["poc_source_used"]
            # Inject logs if not already stored
            if not result.get("logs"):
                stored_logs = rec.get("logs") or []
                cve_id_hist = rec.get("cve_id", "?")
                if not stored_logs:
                    # Try batch JSON for rich reconstruction
                    _bp = os.path.join(_BATCH_DIR, f"{cve_id_hist}.json")
                    if os.path.exists(_bp):
                        try:
                            with open(_bp, encoding="utf-8") as _bf:
                                _bd = json.load(_bf)
                            stored_logs = _build_rich_logs_from_batch_json(_bd)
                        except Exception:
                            pass
                if not stored_logs:
                    # Fallback: minimal synthesis
                    ve = result.get("verified_evidence") or {}
                    vuln_class = result.get("vuln_class", "")
                    stored_logs = [{"t": 0.0, "msg": f"[HIST] {cve_id_hist} — resultado recuperado del disco"}]
                    if vuln_class:
                        stored_logs.append({"t": 0.5, "msg": f"[INFO] clase={vuln_class}"})
                    if ve.get("payload_ganador"):
                        param = ve.get("sqli_param") or ve.get("path_param") or ve.get("ssti_param") or "param"
                        stored_logs.append({"t": 1.2, "msg": f"[PAYLOAD] {param}={ve['payload_ganador'][:200]}"})
                    if ve.get("canary_secret"):
                        stored_logs.append({"t": 1.5, "msg": f"[CANARY] secreto leido: {ve['canary_secret']}"})
                    if ve.get("respuesta_cuerpo_recorte"):
                        stored_logs.append({"t": 2.0, "msg": f"[RESP] {ve['respuesta_cuerpo_recorte'][:300]}"})
                    if result.get("verified"):
                        stored_logs.append({"t": 3.0, "msg": f"[OK] {cve_id_hist} VERIFICADO — vulnerabilidad confirmada en lab aislado"})
                result = dict(result)
                result["logs"] = stored_logs
            self._send_json(200, result)
        except Exception:
            self._send_json(404, {"error": "not found"})

    def _bin_upload(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            data = json.loads(body)
            filename = os.path.basename(str(data.get("filename", "binary")))[:120]
            b64 = data.get("data", "")
            file_bytes = base64.b64decode(b64)
            file_id = uuid.uuid4().hex[:8]
            safe_name = "".join(c for c in filename if c.isalnum() or c in "._-") or "binary"
            path = os.path.join(_BIN_UPLOAD_DIR, f"{file_id}_{safe_name}")
            with open(path, "wb") as fh:
                fh.write(file_bytes)
            with _bin_files_lock:
                _bin_files[file_id] = path
            self._send_json(200, {"file_id": file_id, "filename": filename,
                                  "size": len(file_bytes)})
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})

    def _bin_run(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            data = json.loads(body)
            file_id = str(data.get("file_id", ""))
            cmd = str(data.get("cmd", "identify"))
            extra = data.get("extra", [])
        except Exception:
            self._send_json(400, {"error": "bad json"}); return
        # Special: commands that don't need a file path
        _NO_FILE_CMDS = {
            "ask", "chat", "doctor", "tools",
            "cveplan", "autodiscover",
            "phpestate", "scan",
            "cyclic", "shellcode", "kernel-exploit",
            "investigate-batch", "cve-chain",
        }
        if cmd in _NO_FILE_CMDS:
            # Broader validation for these: allow URLs, CVE IDs, paths, keywords
            safe_extra = []
            for a in (extra or []):
                if isinstance(a, str) and len(a) < 1000:
                    safe_extra.append(a)
            args = [cmd] + safe_extra
            job = _start_bin_job("__nofile__", args, f"{cmd} {safe_extra[0] if safe_extra else ''}".strip())
            self._send_json(200, {"job_id": job.id}); return

        with _bin_files_lock:
            path = _bin_files.get(file_id)
        if not path or not os.path.isfile(path):
            self._send_json(404, {"error": "file not found"}); return
        # Allowed commands that take a file path as first positional arg
        _ALLOWED = {"identify", "elf", "pe", "macho", "apk", "java", "wasm",
                    "evm", "har", "asar", "plist", "dotnet", "firmware",
                    "go", "rust", "core", "js", "sqlite", "jeb", "secrets",
                    "gadgets", "arsenal", "rop", "shellcode", "fmtstring",
                    "rawshellcode", "analyze", "autopoc", "autopwn", "funcid",
                    "heap", "primitives", "explain", "diff", "audit", "verify",
                    "triage", "hunt", "fuzz", "exploit-skeleton", "cve-corpus"}
        if cmd not in _ALLOWED:
            self._send_json(400, {"error": f"cmd '{cmd}' not allowed"}); return
        # extra args whitelist: only safe strings
        safe_extra = [a for a in (extra or []) if isinstance(a, str)
                      and len(a) < 80 and a.replace("-","").replace("_","").isalnum()]
        job = _start_bin_job(file_id, [cmd] + safe_extra + [path], f"{cmd} {os.path.basename(path)}")
        self._send_json(200, {"job_id": job.id})

    def _bin_sse(self, job_id: str):
        with _bin_jobs_lock:
            job = _bin_jobs.get(job_id)
        if not job:
            self._404(); return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        for line in list(job.lines):
            self._write_sse("line", line)
        if job.status == "done":
            self._write_sse("done", {"lines": job.lines}); return
        while True:
            try:
                kind, payload = job._q.get(timeout=25)
                self._write_sse(kind, payload)
                if kind == "done": break
            except queue.Empty:
                try:
                    self.wfile.write(b": ping\n\n"); self.wfile.flush()
                except Exception: break
            except Exception: break

    def _bin_result(self, job_id: str):
        with _bin_jobs_lock:
            job = _bin_jobs.get(job_id)
        if not job:
            self._send_json(404, {"error": "not found"}); return
        if job.status != "done":
            self._send_json(202, {"status": "running"}); return
        self._send_json(200, {"lines": job.lines, "cmd": job.cmd_label})

    def _export_pdf(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        try:
            data = json.loads(body)
            html = str(data.get("html", ""))
            cve_id = str(data.get("cve_id", "report")).strip() or "report"
        except Exception:
            self._send_json(400, {"error": "bad json"})
            return

        if not html:
            self._send_json(400, {"error": "html required"})
            return

        try:
            from playwright.sync_api import sync_playwright
            with sync_playwright() as pw:
                browser = pw.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1100, "height": 1400})
                page.set_content(html, wait_until="domcontentloaded")
                # Wait for Google Fonts (IBM Plex) to load
                page.wait_for_timeout(1800)
                # Show report tab, hide navigation chrome
                page.evaluate("""() => {
                    document.querySelectorAll('.tab-pane')
                        .forEach(p => p.classList.remove('active'));
                    const rp = document.getElementById('tab-report');
                    if (rp) rp.classList.add('active');
                    ['header', '.run-panel', '.tab-bar', '#verdict',
                     '#status-badge', '#hist-panel', '#hist-overlay',
                     '#cve-info-panel', '#phase-tracker'].forEach(sel => {
                        const el = document.querySelector(sel);
                        if (el) el.style.display = 'none';
                    });
                    document.body.style.background = '#0d0f14';
                }""")
                pdf_bytes = page.pdf(
                    format="A4",
                    print_background=True,
                    margin={"top": "14mm", "bottom": "14mm",
                            "left": "16mm", "right": "16mm"},
                )
                browser.close()

            import re as _re_safe
            safe_id = _re_safe.sub(r'[^\w.\-]', '_', cve_id)
            filename = f"{safe_id}_report.pdf"
            self.send_response(200)
            self.send_header("Content-Type", "application/pdf")
            self.send_header("Content-Disposition",
                             f'attachment; filename="{filename}"')
            self.send_header("Content-Length", str(len(pdf_bytes)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(pdf_bytes)
        except Exception as exc:
            self._send_json(500, {"error": f"PDF generation failed: {exc}"})

    def _export_html(self, job_id: str):
        """Generate a standalone HTML report for the given job and serve as download."""
        try:
            from binoracle.report.html import render_investigation_page
        except ImportError:
            self._send_json(500, {"error": "report module unavailable"}); return

        # Try live job first
        with _jobs_lock:
            job = _jobs.get(job_id)

        inv = None
        result = None
        if job and job.status == "done":
            inv  = getattr(job, "inv", None)
            result = job.result or {}
        else:
            try:
                path = os.path.join(_HISTORY_DIR, f"{job_id}.json")
                with open(path, encoding="utf-8") as fh:
                    rec = json.load(fh)
                result = rec.get("result", rec)
            except Exception:
                self._send_json(404, {"error": "job not found"}); return

        cve_id = (result or {}).get("cve_id", job_id)

        # If no live inv, build a minimal proxy from result dict
        if inv is None and result:
            class _Inv:
                pass
            inv = _Inv()
            inv.cvss_score        = result.get("cvss_score")
            inv.cvss_severity     = result.get("cvss_severity", "")
            inv.cvss_vector       = result.get("cvss_vector", "")
            inv.description       = result.get("description", "")
            inv.published         = result.get("published", "")
            inv.vuln_class        = result.get("vuln_class", "")
            inv.verified          = result.get("verified", False)
            inv.verified_detail   = result.get("verified_detail", "") or result.get("detail", "")
            inv.verified_evidence = result.get("verified_evidence") or {}
            inv.attempt_evidence  = result.get("attempt_evidence") or result.get("evidence") or {}
            inv.dynamic_verify    = {"attempted": bool(result.get("verified_evidence") or result.get("dynamic_verify", {}))}
            inv.poc_source_used   = result.get("poc_source_used", "") or result.get("poc_source", "")
            inv.affected_version  = result.get("affected_version", "")
            inv.blockers          = result.get("blockers") or []
            inv.logs = result.get("logs") or []
            # Reconstruct llm_notes: prefer full stored copy (new history), fall back from cve_intel
            _stored_notes = result.get("llm_notes") or {}
            _cve_intel = result.get("cve_intel") or {}
            inv.llm_notes = _stored_notes if _stored_notes else {
                "affected_version": result.get("affected_version", ""),
                "cve_intel": _cve_intel,
                "synthesized_exploit": _cve_intel.get("synthesized_exploit") or {},
            }

        # Get PoC script if available
        script = ""
        poc_kind = "http"
        if inv is not None:
            script   = str(getattr(inv, "standalone_poc", "") or
                           getattr(inv, "exploit_script", "") or
                           getattr(inv, "poc_script", "") or
                           (result or {}).get("poc_script", "") or "")
            poc_kind = str(getattr(inv, "poc_kind", None) or
                           (result or {}).get("poc_kind", "http") or "http")

        # Get markdown from logs or detail
        markdown = str(getattr(inv, "markdown_report", "") or
                       (result or {}).get("markdown_report", "") or
                       (result or {}).get("detail", "") or "")

        try:
            html = render_investigation_page(
                markdown=markdown,
                script=script,
                cve=cve_id,
                lang="es",
                poc_kind=poc_kind,
                inv=inv,
            )
        except Exception as exc:
            self._send_json(500, {"error": f"report generation failed: {exc}"}); return

        import re as _re_safe_html
        safe_id = _re_safe_html.sub(r'[^\w.\-]', '_', cve_id)
        filename = f"{safe_id}_report.html"
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _export_pdf(self, job_id: str):
        """Generate a PDF report using Playwright (headless Chromium print-to-PDF)."""
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            self._send_json(503, {"error": "playwright not installed — run: pip install playwright && python -m playwright install chromium"}); return

        try:
            from binoracle.report.html import render_investigation_page
        except ImportError:
            self._send_json(500, {"error": "report module unavailable"}); return

        with _jobs_lock:
            job = _jobs.get(job_id)

        inv = None
        result = None
        if job and job.status == "done":
            inv    = getattr(job, "inv", None)
            result = job.result or {}
        else:
            try:
                path = os.path.join(_HISTORY_DIR, f"{job_id}.json")
                with open(path, encoding="utf-8") as fh:
                    rec = json.load(fh)
                result = rec.get("result", rec)
            except Exception:
                self._send_json(404, {"error": "job not found"}); return

        cve_id = (result or {}).get("cve_id", job_id)

        if inv is None and result:
            class _Inv:
                pass
            inv = _Inv()
            inv.cvss_score        = result.get("cvss_score")
            inv.cvss_severity     = result.get("cvss_severity", "")
            inv.cvss_vector       = result.get("cvss_vector", "")
            inv.description       = result.get("description", "")
            inv.published         = result.get("published", "")
            inv.vuln_class        = result.get("vuln_class", "")
            inv.verified          = result.get("verified", False)
            inv.verified_detail   = result.get("verified_detail", "") or result.get("detail", "")
            inv.verified_evidence = result.get("verified_evidence") or {}
            inv.attempt_evidence  = result.get("attempt_evidence") or result.get("evidence") or {}
            inv.dynamic_verify    = {"attempted": bool(result.get("verified_evidence") or result.get("dynamic_verify", {}))}
            inv.poc_source_used   = result.get("poc_source_used", "") or result.get("poc_source", "")
            inv.affected_version  = result.get("affected_version", "")
            inv.blockers          = result.get("blockers") or []
            inv.logs              = result.get("logs") or []
            # Reconstruct llm_notes: prefer full stored copy (new history), fall back from cve_intel
            _stored_notes = result.get("llm_notes") or {}
            _cve_intel    = result.get("cve_intel") or {}
            inv.llm_notes = _stored_notes if _stored_notes else {
                "affected_version": result.get("affected_version", ""),
                "cve_intel": _cve_intel,
                "synthesized_exploit": _cve_intel.get("synthesized_exploit") or {},
            }

        script   = str(getattr(inv, "standalone_poc", "") or getattr(inv, "exploit_script", "") or getattr(inv, "poc_script", "") or (result or {}).get("poc_script", "") or "")
        poc_kind = str(getattr(inv, "poc_kind", "http") or "http")
        markdown = str(getattr(inv, "markdown_report", "") or (result or {}).get("markdown_report", "") or (result or {}).get("detail", "") or "")

        try:
            html_content = render_investigation_page(
                markdown=markdown,
                script=script,
                cve=cve_id,
                lang="es",
                poc_kind=poc_kind,
                inv=inv,
            )
        except Exception as exc:
            self._send_json(500, {"error": f"report generation failed: {exc}"}); return

        import tempfile
        try:
            with tempfile.NamedTemporaryFile(suffix=".html", delete=False, mode="w", encoding="utf-8") as tf:
                # Force light theme for PDF readability
                tf.write(html_content.replace(
                    "color-scheme:dark}", "color-scheme:light}"
                ).replace(
                    'localStorage.getItem(\'inv-theme\')', '"light"'
                ))
                tmp_path = tf.name

            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page()
                page.goto(f"file://{tmp_path}", wait_until="networkidle", timeout=30000)
                # Apply light theme before printing
                page.evaluate("document.documentElement.setAttribute('data-theme','light')")
                page.wait_for_timeout(500)
                pdf_bytes = page.pdf(
                    format="A4",
                    print_background=True,
                    margin={"top": "20mm", "bottom": "20mm", "left": "16mm", "right": "16mm"},
                )
                browser.close()
        except Exception as exc:
            self._send_json(500, {"error": f"PDF generation failed: {exc}"}); return
        finally:
            try:
                os.unlink(tmp_path)
            except Exception:
                pass

        import re as _re_safe_pdf
        safe_id  = _re_safe_pdf.sub(r'[^\w.\-]', '_', cve_id)
        filename = f"{safe_id}_report.pdf"
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(pdf_bytes)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(pdf_bytes)

    def _send_json(self, code: int, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _404(self):
        self.send_response(404)
        self.end_headers()

    def _serve_html(self):
        # Return cached count instantly; JS polls /api/verified-count so the
        # badge updates soon after. This avoids blocking the page load while
        # _count_all_verified() reads hundreds of JSON files.
        global _verified_count_cache
        hist_total = _verified_count_cache[1] if _verified_count_cache else 0
        page = _HTML_PAGE.replace(
            'id="hist-count">0<',
            f'id="hist-count">{hist_total}<'
        )
        body = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        # Kick off background count refresh if cache is stale
        import threading as _thr, time as _t
        if _verified_count_cache is None or _t.monotonic() - _verified_count_cache[0] >= _VERIFIED_COUNT_TTL:
            _thr.Thread(target=_count_all_verified, daemon=True).start()


# ── Entry point ───────────────────────────────────────────────────────────────

_INVESTIGATION_TIMEOUT_S = 40 * 60  # 40 min watchdog — SVN download de plugins grandes puede tomar >20 min


def _cleanup_stale_docker_labs():
    """Remove stale binoracle-wpverify containers/networks left by prior server runs."""
    try:
        import subprocess
        r = subprocess.run(
            ["docker", "ps", "-q", "--filter", "name=binoracle-wpverify"],
            capture_output=True, text=True, timeout=10)
        ids = r.stdout.strip().split()
        if ids:
            subprocess.run(["docker", "rm", "-f"] + ids,
                           capture_output=True, timeout=30)
        subprocess.run(
            ["docker", "network", "ls", "-q", "--filter", "name=binoracle-wpverify"],
            capture_output=True, timeout=10)
        rn = subprocess.run(
            ["docker", "network", "ls", "--format", "{{.Name}}",
             "--filter", "name=binoracle-wpverify"],
            capture_output=True, text=True, timeout=10)
        nets = rn.stdout.strip().split()
        for net in nets:
            subprocess.run(["docker", "network", "rm", net],
                           capture_output=True, timeout=10)
    except Exception:
        pass


def serve(host: str = "127.0.0.1", port: int = 8000, open_browser: bool = True,
          config=None):
    _cleanup_stale_docker_labs()
    _Handler.config = config
    server = ThreadingHTTPServer((host, port), _Handler)
    url = f"http://{host}:{port}"
    print(f"\n  bin\033[1;33m0\033[0mracle Exploit Dev → \033[1;96m{url}\033[0m")
    print("  Ctrl+C to stop.\n")
    if open_browser:
        import webbrowser
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Stopped.")


# ── SVG placeholder logo ──────────────────────────────────────────────────────

_LOGO_SVG = """\
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 220" width="200" height="220">
  <rect width="200" height="220" fill="#0a0b10"/>
  <!-- base -->
  <ellipse cx="100" cy="192" rx="52" ry="10" fill="none" stroke="#00d4ff" stroke-width="1.5"/>
  <rect x="80" y="182" width="40" height="12" rx="4" fill="none" stroke="#00d4ff" stroke-width="1.5"/>
  <!-- glow circle -->
  <circle cx="100" cy="95" r="72" fill="none" stroke="#00d4ff" stroke-width="1.2" opacity="0.3"/>
  <!-- main circle -->
  <circle cx="100" cy="95" r="68" fill="#0d1520" stroke="#00d4ff" stroke-width="2.2"/>
  <!-- inner shine -->
  <ellipse cx="84" cy="62" rx="22" ry="12" fill="white" opacity="0.06"/>
  <!-- binary / hex values -->
  <text x="42"  y="78"  font-family="monospace" font-size="13" fill="#00d4ff">1001</text>
  <text x="110" y="78"  font-family="monospace" font-size="13" fill="#ff9e2c">0xE9</text>
  <text x="48"  y="98"  font-family="monospace" font-size="13" fill="#00d4ff">0110</text>
  <text x="108" y="98"  font-family="monospace" font-size="13" fill="#00d4ff">1011</text>
  <text x="44"  y="118" font-family="monospace" font-size="13" fill="#ff9e2c" font-weight="bold">RCE</text>
  <text x="108" y="118" font-family="monospace" font-size="13" fill="#00d4ff">0101</text>
  <text x="48"  y="138" font-family="monospace" font-size="13" fill="#00d4ff">1100</text>
  <text x="108" y="138" font-family="monospace" font-size="13" fill="#ff9e2c">0x90</text>
  <!-- dot -->
  <circle cx="100" cy="52" r="4" fill="white" opacity="0.7"/>
  <!-- label -->
  <text x="100" y="212" font-family="monospace" font-size="14" fill="white"
        text-anchor="middle" font-weight="bold"
  >bin<tspan fill="#ff9e2c">0</tspan>racle</text>
</svg>"""


# ── HTML page ─────────────────────────────────────────────────────────────────

_HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>bin0racle Exploit Dev</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="stylesheet"
  href="https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;500;600&family=Inter:wght@300;400;500;600;700&display=swap">
<style>
:root {
  --bg:     #0a0b10;
  --bg2:    #111420;
  --bg3:    #181c2a;
  --border: #1e2538;
  --cyan:   #00d4ff;
  --orange: #ff9e2c;
  --green:  #00e676;
  --red:    #ff5252;
  --yellow: #ffd740;
  --text:   #d0d8f0;
  --dim:    #6070a0;
  --mono:   'Fira Code', monospace;
  --sans:   'Inter', system-ui, sans-serif;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; }

/* scrollbar */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: var(--bg2); }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }

/* ── layout ── */
#app { display: flex; flex-direction: row; height: 100vh; overflow: hidden; }

/* ── sidebar ── */
#sidebar {
  width: 52px; flex-shrink: 0;
  background: var(--bg2); border-right: 1px solid var(--border);
  display: flex; flex-direction: column;
  transition: width .2s ease; overflow: hidden; z-index: 10;
}
#sidebar.expanded { width: 164px; }
.sb-logo {
  display: flex; align-items: center; gap: 10px;
  padding: 12px 12px 6px; flex-shrink: 0; min-width: 164px;
}
.sb-logo img { width: 28px; height: 28px; flex-shrink: 0; }
.sb-logo-text { font-family: var(--mono); font-size: 13px; font-weight: 700; white-space: nowrap; }
.sb-logo-text .o { color: var(--orange); }
#sb-toggle {
  background: none; border: none; color: var(--dim); cursor: pointer;
  padding: 6px 15px 8px; width: 52px; transition: color .15s; flex-shrink: 0;
  font-size: 16px; line-height: 1; display: flex; align-items: center;
}
#sb-toggle:hover { color: var(--text); }
.sb-sep { height: 1px; background: var(--border); margin: 2px 0; flex-shrink: 0; }
.sb-btn {
  display: flex; align-items: center; gap: 10px;
  padding: 11px 14px; background: none; border: none;
  color: var(--dim); cursor: pointer; font-size: 12px; font-family: var(--sans);
  font-weight: 500; white-space: nowrap; width: 100%; min-width: 164px;
  transition: color .15s, background .15s; text-align: left; flex-shrink: 0;
}
.sb-btn:hover { color: var(--text); background: rgba(255,255,255,.04); }
.sb-btn.active { color: #60a5fa; background: rgba(96,165,250,.08); }
.sb-btn svg { flex-shrink: 0; width: 18px; height: 18px; }
.sb-label { transition: opacity .15s; flex: 1; opacity: 0; pointer-events: none; }
#sidebar.expanded .sb-label { opacity: 1; }
.sb-badge {
  font-size: 9px; font-weight: 700; border-radius: 10px;
  padding: 1px 6px; display: none; flex-shrink: 0;
  background: rgba(96,165,250,.18); color: #60a5fa;
}
#sidebar.expanded .sb-badge { display: inline; }
.sb-badge.show { display: inline !important; }
.sb-spacer { flex: 1; }
.sb-bottom {
  padding: 10px 10px 12px; border-top: 1px solid var(--border); flex-shrink: 0;
  display: flex; flex-direction: column; gap: 6px; min-width: 164px;
}
#status-badge {
  font-family: var(--mono); font-size: 10px; padding: 3px 8px;
  border-radius: 4px; display: none; white-space: nowrap;
  overflow: hidden; text-overflow: ellipsis; max-width: 0; opacity: 0;
  transition: opacity .15s;
}
#sidebar.expanded #status-badge { max-width: 140px; opacity: 1; }

/* ── sidebar panel ── */
#sidebar-panel {
  width: 0; flex-shrink: 0; overflow: hidden;
  background: var(--bg2); border-right: 1px solid var(--border);
  display: flex; flex-direction: column;
  transition: width .2s ease;
}
#sidebar-panel.open { flex: 1; min-width: 0; }
.sp-head {
  display: flex; align-items: center; justify-content: space-between;
  padding: 12px 16px 10px; border-bottom: 1px solid var(--border);
  flex-shrink: 0; gap: 10px;
}
.sp-logo-area { display: flex; align-items: center; gap: 8px; }
.sp-logo-area img { width: 28px; height: 28px; }
.h-title { font-family: var(--mono); font-size: 15px; font-weight: 700; letter-spacing: .04em; }
.h-title .o { color: var(--orange); }
.h-sub { font-size: 9px; color: var(--dim); margin-top: 1px; letter-spacing: .06em; }
.sp-head-right { display: flex; align-items: center; gap: 6px; }
#sp-close { background: none; border: none; color: var(--dim); cursor: pointer;
  font-size: 18px; line-height: 1; padding: 2px 6px; }
#sp-close:hover { color: var(--text); }
.sp-section-label {
  padding: 6px 16px 5px; font-size: 10px; font-weight: 700; letter-spacing: .08em;
  text-transform: uppercase; color: #60a5fa; border-bottom: 1px solid var(--border);
  flex-shrink: 0; background: rgba(96,165,250,.05);
}
.sp-body { flex: 1; overflow: hidden; display: flex; flex-direction: column; }
.sp-section { flex-direction: column; height: 100%; overflow: hidden; display: none; }
.sp-section.active { display: flex; }

/* ── vuln_class chips ── */
.vc-chips { display: flex; gap: 6px; padding: 8px 14px; overflow-x: auto; flex-wrap: wrap; border-bottom: 1px solid var(--border); flex-shrink: 0; }
.vc-chip { display: inline-flex; align-items: center; padding: 3px 10px; border-radius: 12px;
  font-size: 10px; font-weight: 600; border: 1px solid var(--border); color: var(--dim);
  background: none; cursor: pointer; white-space: nowrap; transition: all .15s; }
.vc-chip:hover { border-color: var(--text); color: var(--text); }
.vc-chip.active { background: rgba(96,165,250,.15); border-color: #60a5fa; color: #60a5fa; }
/* ── report cards ── */
.rp-toolbar { display: flex; align-items: center; gap: 8px; padding: 10px 14px; border-bottom: 1px solid var(--border); flex-shrink: 0; flex-wrap: wrap; }
.rp-search { flex: 1; min-width: 120px; background: var(--bg); border: 1px solid var(--border); border-radius: 5px; color: var(--text); font-size: 12px; padding: 5px 9px; }
.rp-filter-btns { display: flex; gap: 4px; }
.rp-fbtn { background: none; border: 1px solid var(--border); border-radius: 4px; color: var(--dim); font-size: 10px; padding: 3px 8px; cursor: pointer; white-space: nowrap; transition: all .15s; }
.rp-fbtn.active { border-color: #60a5fa; color: #60a5fa; background: rgba(96,165,250,.1); }
.rp-list { flex: 1; overflow-y: auto; }
.rp-card { padding: 10px 14px; border-bottom: 1px solid var(--border); }
.rp-card-top { display: flex; align-items: center; gap: 8px; }
.rp-cve { font-family: monospace; font-size: 12px; font-weight: 700; color: var(--text); flex: 1; }
.rp-verdict { font-size: 10px; padding: 2px 7px; border-radius: 3px; white-space: nowrap; flex-shrink: 0; }
.rp-verdict.v { background: rgba(52,211,153,.15); color: #34d399; }
.rp-verdict.nv { background: rgba(248,113,113,.15); color: #f87171; }
.rp-verdict.pend { background: rgba(107,114,128,.15); color: #6b7280; }
.rp-cvss { font-size: 10px; color: var(--dim); flex-shrink: 0; }
.rp-meta { font-size: 10px; color: var(--dim); margin-top: 3px; }
.rp-actions { display: flex; gap: 6px; margin-top: 7px; align-items: center; }
.rp-btn { background: none; border: 1px solid var(--border); border-radius: 3px; color: var(--dim); font-size: 10px; padding: 3px 9px; cursor: pointer; transition: all .12s; }
.rp-btn:hover { color: var(--text); border-color: var(--text); }
.rp-btn.del:hover { color: #f87171; border-color: #f87171; }
.rp-sort-select { background: var(--bg); border: 1px solid var(--border); border-radius: 4px; color: var(--dim); font-size: 10px; padding: 4px 6px; cursor: pointer; }
.rp-confirm { font-size: 10px; color: #f87171; display: flex; align-items: center; gap: 6px; }
.rp-confirm-btn { background: none; border: 1px solid #f87171; border-radius: 3px; color: #f87171; font-size: 10px; padding: 2px 8px; cursor: pointer; }
.rp-confirm-btn.cancel { border-color: var(--border); color: var(--dim); }
.rp-btn.edit:hover { color: #60a5fa; border-color: #60a5fa; }
.rp-btn.regen:hover { color: #a78bfa; border-color: #a78bfa; }
.rp-btn.del-html:hover { color: #fb923c; border-color: #fb923c; }
.rp-btn.del-json:hover { color: #f87171; border-color: #f87171; }
.rp-regen-pid { font-size: 9px; color: #a78bfa; margin-left: 4px; }
/* ── dashboard ── */
.dash-stat-row { display: flex; gap: 10px; padding: 14px 14px 0; }
.dash-stat { flex: 1; background: rgba(96,165,250,.07); border: 1px solid rgba(96,165,250,.2); border-radius: 8px; padding: 12px; text-align: center; }
.dash-link-btn {
  display: inline-flex; align-items: center; gap: 5px;
  padding: 4px 10px; border-radius: 5px; border: 1px solid var(--border);
  background: transparent; appearance: none; cursor: pointer;
  color: var(--dim); font-size: 11px; font-family: var(--sans); text-decoration: none;
  transition: color .15s, border-color .15s, background .15s;
}
.dash-link-btn:hover { color: #60a5fa; border-color: #60a5fa; background: rgba(96,165,250,.08); }
.dash-link-btn svg { stroke: currentColor; }
.dash-stat-val { font-size: 24px; font-weight: 700; color: #60a5fa; line-height: 1; }
.dash-stat-lbl { font-size: 10px; color: var(--dim); margin-top: 4px; }
.dash-section { padding: 14px 14px 0; }
.dash-sh { font-size: 10px; font-weight: 700; text-transform: uppercase; letter-spacing: .07em; color: var(--dim); margin-bottom: 8px; }
.dash-bar-row { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; cursor: pointer; }
.dash-bar-row:hover .dash-bar-fill { filter: brightness(1.3); }
.dash-bar-label { font-size: 10px; color: var(--dim); width: 130px; flex-shrink: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dash-bar-track { flex: 1; height: 8px; background: rgba(255,255,255,.06); border-radius: 4px; overflow: hidden; }
.dash-bar-fill { height: 100%; background: #60a5fa; border-radius: 4px; transition: width .3s ease; }
.dash-bar-count { font-size: 10px; color: var(--dim); width: 28px; text-align: right; flex-shrink: 0; }
.dash-top-row { display: flex; align-items: center; gap: 8px; padding: 5px 0; border-bottom: 1px solid rgba(255,255,255,.04); font-size: 11px; cursor: pointer; }
.dash-top-row:hover .dash-top-cve { color: #60a5fa; }
.dash-top-cve { font-family: monospace; font-weight: 600; flex: 1; color: var(--text); }
.dash-top-score { color: #f87171; font-weight: 700; flex-shrink: 0; }
.dash-top-vc { color: var(--dim); font-size: 10px; }
.dash-sysbar { display:flex;align-items:center;gap:0;padding:8px 14px;border-bottom:1px solid var(--border);flex-wrap:wrap; }
.dash-syspill { display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:12px;font-size:10px;font-weight:500;border:1px solid var(--border);color:var(--dim); }
.dash-syspill.ok { color:#34d399;border-color:rgba(52,211,153,.3); }
.dash-syspill.err { color:#f87171;border-color:rgba(248,113,113,.3); }
@keyframes blink { 0%,100%{opacity:1} 50%{opacity:0.2} }
.dash-kpi-row { display:grid;grid-template-columns:repeat(4,1fr);border-bottom:1px solid var(--border); }
.dash-kpi { padding:14px 10px;text-align:center;border-right:1px solid var(--border); }
.dash-kpi:last-child { border-right:none; }
.dash-kpi-val { font-size:28px;font-weight:700;line-height:1.1; }
.dash-kpi-lbl { font-size:10px;color:var(--dim);font-weight:600;letter-spacing:.06em;text-transform:uppercase;margin-top:2px; }
.dash-kpi-sub { font-size:10px;color:var(--dim);margin-top:3px; }
.dash-action-btn { background:none;border:1px solid var(--border);border-radius:5px;color:var(--dim);font-size:11px;padding:5px 11px;cursor:pointer;transition:all .15s; }
.dash-action-btn:hover { color:var(--text);border-color:var(--text); }
.dash-action-btn.primary:hover { color:#60a5fa;border-color:#60a5fa; }
.dash-action-btn.danger:hover { color:#f87171;border-color:#f87171; }
.dash-cov-pill { font-size:11px;padding:4px 10px;border-radius:5px;border:1px solid var(--border); }
.dash-cov-pill.ok { color:#34d399;border-color:rgba(52,211,153,.3); }
.dash-cov-pill.warn { color:#60a5fa;border-color:rgba(96,165,250,.3); }
.dash-cov-pill.err { color:#f87171;border-color:rgba(248,113,113,.3); }
.dash-table { font-size:11px;width:100%; }
.dash-table-head { display:grid;grid-template-columns:1fr 1fr 50px 30px;padding:4px 0;color:var(--dim);font-size:10px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;border-bottom:1px solid var(--border); }
.dash-table-row { display:grid;grid-template-columns:1fr 1fr 50px 30px;padding:5px 0;border-bottom:1px solid rgba(255,255,255,.04);align-items:center; }
.dash-table-row.clickable { cursor:pointer; }
.dash-table-row.clickable:hover { background:rgba(255,255,255,.03); }
.dash-mono { font-family:monospace;font-size:10px;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap; }
.dash-vc-tag { font-size:10px;color:var(--dim);overflow:hidden;text-overflow:ellipsis;white-space:nowrap; }
.dash-score { font-weight:700;font-size:12px; }
.dash-bar-row.clickable:hover { background:rgba(255,255,255,.03);border-radius:3px; }
.dash-cve-grid { display:flex;flex-wrap:wrap;gap:4px;padding:8px 0; }
.dash-cve-cell { display:flex;align-items:center;gap:4px;padding:4px 8px;border-radius:5px;border:1px solid var(--border);cursor:pointer;font-size:10px;font-family:monospace;transition:border-color .12s,background .12s; }
.dash-cve-cell:hover { background:rgba(255,255,255,.05); }
.dash-cve-cell.v { border-color:rgba(52,211,153,.25); }
.dash-cve-cell.v:hover { border-color:#34d399; }
.dash-cve-cell.nv { border-color:rgba(248,113,113,.2); }
.dash-cve-cell.nv:hover { border-color:#f87171; }
.dash-cve-cell.pend { opacity:.5; }
.dcc-icon { font-size:9px;font-weight:700; }
.dash-cve-cell.v .dcc-icon { color:#34d399; }
.dash-cve-cell.nv .dcc-icon { color:#f87171; }
.dcc-id { color:var(--text);font-size:10px;white-space:nowrap; }
.dcc-score { font-size:9px;font-weight:600; }
.dash-filter-btn { background:none;border:1px solid var(--border);border-radius:4px;color:var(--dim);font-size:10px;padding:2px 7px;cursor:pointer; }
.dash-filter-btn.active { color:#60a5fa;border-color:#60a5fa; }
/* ── search section ── */
.srch-box-wrap { padding: 14px 14px 10px; border-bottom: 1px solid var(--border); flex-shrink: 0; }
.srch-box { width: 100%; box-sizing: border-box; background: var(--bg); border: 1px solid var(--border); border-radius: 6px; color: var(--text); font-size: 13px; padding: 8px 12px; }
.srch-box:focus { outline: none; border-color: #60a5fa; }
.srch-hint { font-size: 10px; color: var(--dim); margin-top: 5px; }
.srch-results { flex: 1; overflow-y: auto; }
/* ── docs section ── */
.docs-toc { padding: 12px 16px 8px; display: flex; flex-direction: column; gap: 2px; flex-shrink: 0; border-bottom: 1px solid var(--border); }
.docs-toc-item { display: flex; align-items: center; gap: 8px; padding: 5px 8px; border-radius: 5px; color: var(--dim); font-size: 11px; cursor: pointer; transition: color .12s, background .12s; border: none; background: none; width: 100%; text-align: left; font-family: var(--sans); }
.docs-toc-item:hover { color: var(--text); background: rgba(255,255,255,.04); }
.docs-toc-item.active { color: #60a5fa; background: rgba(96,165,250,.08); }
.docs-toc-item svg { flex-shrink: 0; }
.docs-body { flex: 1; overflow-y: auto; padding: 0 16px 24px; }
.docs-article { display: none; }
.docs-article.active { display: block; }
.docs-h1 { font-size: 14px; font-weight: 700; color: var(--text); margin: 18px 0 6px; letter-spacing: .01em; }
.docs-h2 { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .07em; color: #60a5fa; margin: 16px 0 6px; }
.docs-p { font-size: 11px; color: var(--dim); line-height: 1.6; margin-bottom: 8px; }
.docs-code { font-family: var(--mono); font-size: 10px; background: var(--bg3); border: 1px solid var(--border); border-radius: 4px; padding: 8px 10px; margin: 6px 0 10px; white-space: pre-wrap; word-break: break-all; color: var(--text); display: block; }
.docs-kv { display: flex; gap: 8px; padding: 5px 0; border-bottom: 1px solid rgba(255,255,255,.04); font-size: 11px; }
.docs-kv-key { font-family: var(--mono); color: var(--cyan); min-width: 140px; flex-shrink: 0; }
.docs-kv-val { color: var(--dim); }
.docs-pill { display: inline-flex; align-items: center; gap: 4px; padding: 1px 7px; border-radius: 10px; font-size: 10px; border: 1px solid var(--border); color: var(--dim); margin-right: 4px; margin-bottom: 4px; }
.docs-pill.ok { color: #34d399; border-color: rgba(52,211,153,.3); }
.docs-pill.warn { color: #fbbf24; border-color: rgba(251,191,36,.3); }
.docs-links { display: flex; flex-direction: column; gap: 6px; margin-top: 8px; }
.docs-link { display: flex; align-items: center; gap: 8px; padding: 7px 10px; border-radius: 6px; border: 1px solid var(--border); color: var(--dim); font-size: 11px; text-decoration: none; transition: color .12s, border-color .12s; }
.docs-link:hover { color: #60a5fa; border-color: #60a5fa; }
.docs-phase { display: flex; align-items: flex-start; gap: 10px; padding: 7px 0; border-bottom: 1px solid rgba(255,255,255,.04); }
.docs-phase-num { font-family: var(--mono); font-size: 10px; font-weight: 700; color: #60a5fa; min-width: 20px; flex-shrink: 0; }
.docs-phase-body { flex: 1; }
.docs-phase-name { font-size: 11px; font-weight: 600; color: var(--text); }
.docs-phase-desc { font-size: 10px; color: var(--dim); margin-top: 2px; }
.docs-lang-bar { display:flex; gap:4px; padding:8px 12px 0; }
.docs-lang-btn { background:none; border:1px solid var(--border); border-radius:4px; color:var(--dim); cursor:pointer; font-size:10px; font-weight:600; letter-spacing:.06em; padding:3px 8px; }
.docs-lang-btn.active { background:#60a5fa; border-color:#60a5fa; color:#fff; }
.docs-lang-block { display:none; }
.docs-lang-block.lang-en { display:block; }

main {
  flex: 1; overflow: hidden; display: flex; flex-direction: column;
  padding: 16px;
  gap: 12px;
}

/* ── run panel ── */
.run-panel {
  display: flex; gap: 8px; align-items: center; flex-shrink: 0;
}
#cve-input {
  flex: 1; max-width: 340px;
  background: var(--bg3); border: 1px solid var(--border);
  border-radius: 6px; color: var(--text);
  font-family: var(--mono); font-size: 14px; padding: 8px 12px;
  outline: none; transition: border .15s;
}
#cve-input:focus { border-color: var(--cyan); }
#cve-input::placeholder { color: var(--dim); }
#run-btn {
  background: var(--cyan); color: #000; border: none; border-radius: 6px;
  font-family: var(--sans); font-weight: 600; font-size: 13px;
  padding: 8px 18px; cursor: pointer; transition: opacity .15s, transform .1s;
  white-space: nowrap;
}
#run-btn:hover { opacity: .88; }
#run-btn:active { transform: scale(.97); }
#run-btn:disabled { opacity: .4; cursor: not-allowed; }
#status-badge {
  font-family: var(--mono); font-size: 12px; padding: 4px 10px;
  border-radius: 4px; display: none;
}
.badge-running { background: rgba(0,212,255,.12); color: var(--cyan); border: 1px solid rgba(0,212,255,.3); }
.badge-done-ok { background: rgba(0,230,118,.12); color: var(--green); border: 1px solid rgba(0,230,118,.3); }
.badge-done-fail { background: rgba(255,210,0,.1); color: var(--yellow); border: 1px solid rgba(255,210,0,.2); }

/* ── verdict ── */
#verdict {
  display: none; border-radius: 6px; padding: 10px 16px;
  font-family: var(--mono); font-size: 15px; font-weight: 600;
  letter-spacing: .06em; flex-shrink: 0;
}
.verdict-ok   { background: rgba(0,230,118,.12); color: var(--green); border: 1px solid rgba(0,230,118,.3); }
.verdict-fail { background: rgba(255,210,0,.08); color: var(--yellow); border: 1px solid rgba(255,210,0,.18); }

/* ── log section (tabs removed) ── */
.tabs-wrap { flex: 1; display: flex; flex-direction: column; overflow: hidden; min-height: 0; }
.tab-pane { display: none; }
.tab-pane.active { display: flex; flex: 1; flex-direction: column; overflow: hidden; min-height: 0; }

/* ── done panel ── */
#done-panel {
  flex-shrink: 0; display: none; flex-direction: column; gap: 10px;
  padding-top: 10px; border-top: 1px solid var(--border); margin-top: 8px;
}
#done-panel.visible { display: flex; }
.done-banner {
  display: flex; align-items: center; gap: 10px; flex-wrap: wrap;
  padding: 11px 16px; border-radius: 7px; font-family: var(--mono);
  font-size: 13px; font-weight: 700; letter-spacing: .05em;
}
.done-banner-ok   { background: rgba(0,230,118,.1); color: var(--green); border: 1px solid rgba(0,230,118,.28); }
.done-banner-fail { background: rgba(255,210,0,.07); color: var(--yellow); border: 1px solid rgba(255,210,0,.18); }
.done-banner-msg  { flex: 1; min-width: 0; }

/* ── exploit PoC panel ── */
#exploit-poc-panel {
  margin-top: 12px; border: 1px solid rgba(0,230,118,.3);
  border-radius: 7px; overflow: hidden; background: var(--bg3);
}
.poc-header {
  padding: 10px 16px 6px; border-bottom: 1px solid var(--border);
  display: flex; flex-direction: column; gap: 2px;
}
.poc-title { font-family: var(--mono); font-size: 12px; font-weight: 700;
  color: var(--green); letter-spacing: .05em; text-transform: uppercase; }
.poc-desc  { font-size: 11.5px; color: var(--text2); }
.poc-tabs  { display: flex; gap: 0; border-bottom: 1px solid var(--border); }
.poc-tab   { background: none; border: none; border-right: 1px solid var(--border);
  padding: 7px 14px; font-family: var(--mono); font-size: 11px; color: var(--text2);
  cursor: pointer; letter-spacing: .04em; }
.poc-tab:hover      { color: var(--text1); background: var(--bg2); }
.poc-tab-active     { color: var(--green) !important; background: rgba(0,230,118,.06) !important; }
.poc-code  { margin: 0; padding: 12px 16px; font-family: var(--mono); font-size: 11.5px;
  line-height: 1.6; white-space: pre-wrap; word-break: break-all;
  color: var(--text1); background: transparent; overflow-x: auto; }

/* ── log terminal ── */
#log-terminal {
  flex: 1; overflow-y: auto; overflow-x: hidden;
  font-family: var(--mono); font-size: 12.5px; line-height: 1.65;
  background: var(--bg3); border: 1px solid var(--border); border-radius: 6px;
  padding: 10px 14px;
}
.log-line { display: flex; gap: 8px; align-items: baseline; }
.log-t    { color: var(--dim); min-width: 54px; flex-shrink: 0; font-size: 11px; }
.log-icon {
  min-width: 60px; flex-shrink: 0; font-size: 10px;
  font-weight: 700; letter-spacing: .04em; opacity: .85;
  font-family: var(--mono); white-space: nowrap;
}
.log-ok       { color: var(--green); }
.log-warn     { color: var(--yellow); }
.log-err      { color: var(--red); }
.log-info     { color: var(--text); }
.log-sep      { color: var(--cyan); opacity: .6; letter-spacing: .2em; }
.log-docker   { color: #60a5fa; }          /* blue — Docker/container ops */
.log-llm      { color: #a78bfa; }          /* violet — LLM/Qwen calls */
.log-network  { color: var(--cyan); }      /* cyan — network/clone/fetch */
.log-lab      { color: #fb923c; }          /* orange — lab scaffold */
.log-exploit  { color: #f87171; }          /* red — exploit/attack */
.log-dim-msg  { color: var(--dim); }       /* dim — cleanup/teardown */
.log-verified {
  color: #4ade80; font-weight: 700;
  background: rgba(74,222,128,.08);
  border-left: 3px solid #4ade80;
  padding: 2px 6px; margin-left: -6px; border-radius: 3px;
  display: block;
}
.log-phase-header {
  display: flex; align-items: center; gap: 8px; margin: 12px 0 5px;
  font-size: 10.5px; font-weight: 700; letter-spacing: .12em; color: var(--cyan);
  text-transform: uppercase;
}
.log-phase-header::before {
  content: ''; width: 3px; height: 11px; background: var(--cyan);
  border-radius: 2px; flex-shrink: 0;
}
.log-phase-header::after {
  content: ''; flex: 1; height: 1px; background: var(--border);
}
.log-phase-time {
  font-family: var(--mono); font-size: 10px; color: var(--dim);
  font-weight: 400; letter-spacing: 0; white-space: nowrap;
}

/* ── report tab ── */
.report-wrap { display: flex; flex-direction: column; gap: 20px; padding-bottom: 20px; }
.report-header {
  display: flex; align-items: flex-start; gap: 16px;
  padding: 20px; background: var(--bg3); border: 1px solid var(--border); border-radius: 8px;
}
.report-header img { width: 56px; height: 56px; object-fit: contain; flex-shrink: 0; }
.report-header-text h1 { font-family: var(--mono); font-size: 20px; font-weight: 600; }
.report-header-text .rh-meta { font-size: 12px; color: var(--dim); margin-top: 4px; }
.report-verdict-ok  { color: var(--green); }
.report-verdict-fail { color: var(--yellow); }

.report-section { background: var(--bg3); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
.report-section-title {
  padding: 10px 16px; font-size: 11px; font-weight: 700; letter-spacing: .1em;
  text-transform: uppercase; color: var(--cyan); background: rgba(0,212,255,.05);
  border-bottom: 1px solid var(--border);
}
.report-section-body { padding: 14px 16px; }

.report-step {
  display: flex; gap: 14px; align-items: flex-start; padding: 10px 0;
  border-bottom: 1px solid var(--border);
}
.report-step:last-child { border-bottom: none; }
.report-step-num {
  min-width: 28px; height: 28px; border-radius: 50%;
  background: rgba(0,212,255,.12); color: var(--cyan); border: 1px solid rgba(0,212,255,.3);
  display: flex; align-items: center; justify-content: center;
  font-size: 11px; font-weight: 700; flex-shrink: 0; margin-top: 1px;
}
.report-step-content h4 { font-size: 13px; font-weight: 600; margin-bottom: 4px; }
.report-step-content p  { font-size: 12px; color: var(--dim); line-height: 1.6; margin: 0; }
.report-step-content code {
  font-family: var(--mono); font-size: 11px; background: rgba(255,255,255,.06);
  padding: 2px 6px; border-radius: 3px; color: var(--orange); word-break: break-all;
}

.report-evidence-grid { display: grid; grid-template-columns: repeat(auto-fill,minmax(260px,1fr)); gap: 10px; }
.report-ev-card { background: rgba(255,255,255,.03); border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; }
.report-ev-label { font-size: 10px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--dim); margin-bottom: 4px; }
.report-ev-val   { font-family: var(--mono); font-size: 12px; color: var(--cyan); word-break: break-all; }

.report-shots { display: flex; flex-direction: column; gap: 12px; }
.report-shot  { border: 1px solid var(--border); border-radius: 6px; overflow: hidden; }
.report-shot-label { padding: 6px 12px; font-size: 10px; font-weight: 700; letter-spacing: .07em; text-transform: uppercase; color: var(--dim); background: rgba(255,255,255,.03); border-bottom: 1px solid var(--border); }
.report-shot img { width: 100%; display: block; }

/* ── binary analysis tab ── */
.binary-wrap { display: flex; flex-direction: column; gap: 12px; }
.binary-finding {
  background: var(--bg3); border: 1px solid var(--border); border-radius: 6px; overflow: hidden;
}
.binary-finding-head {
  padding: 8px 12px; background: rgba(255,158,44,.06); border-bottom: 1px solid var(--border);
  font-size: 11px; font-weight: 700; letter-spacing: .07em; text-transform: uppercase; color: var(--orange);
}
.binary-finding-body {
  padding: 10px 12px; font-family: var(--mono); font-size: 12px; line-height: 1.65; white-space: pre-wrap; color: var(--text);
}

/* ── evidence cards ── */
.evidence-grid { display: flex; flex-direction: column; gap: 8px; }
.ev-card {
  background: var(--bg3); border: 1px solid var(--border); border-radius: 6px;
  overflow: hidden;
}
.ev-card-head {
  padding: 8px 12px; background: rgba(255,255,255,.03);
  font-size: 11px; font-weight: 600; letter-spacing: .08em; color: var(--dim);
  text-transform: uppercase;
}
.ev-card-body { padding: 10px 12px; font-family: var(--mono); font-size: 12px; }
.ev-val { color: var(--cyan); word-break: break-all; }

/* ── http requests ── */
.http-entry { margin-bottom: 10px; }
.http-line {
  font-family: var(--mono); font-size: 12px; padding: 4px 10px;
  background: var(--bg3); border: 1px solid var(--border); border-radius: 4px;
  color: var(--text); white-space: pre-wrap; word-break: break-all;
}
.http-method { color: var(--orange); font-weight: 600; }
.http-status-2 { color: var(--green); }
.http-status-4, .http-status-5 { color: var(--red); }

/* ── screenshots ── */
.shots-grid { display: flex; flex-direction: column; gap: 12px; }
.shot-wrap {
  border: 1px solid var(--border); border-radius: 6px; overflow: hidden;
}
.shot-label {
  padding: 6px 12px; background: rgba(255,255,255,.03);
  font-size: 11px; color: var(--dim); letter-spacing: .06em; text-transform: uppercase;
}
.shot-wrap img { width: 100%; display: block; }

/* ── html download btn ── */
#html-btn {
  background: rgba(63,185,80,.08); border: 1px solid rgba(63,185,80,.4); border-radius: 6px;
  color: #3fb950; font-family: var(--sans); font-size: 13px; font-weight: 600;
  padding: 7px 16px; cursor: pointer; display: flex; align-items: center;
  transition: background .15s, border-color .15s; white-space: nowrap; flex-shrink: 0;
}
#html-btn:hover { background: rgba(63,185,80,.18); border-color: #3fb950; }
#html-btn:disabled { opacity: .35; cursor: not-allowed; }

#pdf-btn {
  background: rgba(188,140,255,.08); border: 1px solid rgba(188,140,255,.4); border-radius: 6px;
  color: #bc8cff; font-family: var(--sans); font-size: 13px; font-weight: 600;
  padding: 7px 16px; cursor: pointer; display: flex; align-items: center;
  transition: background .15s, border-color .15s; white-space: nowrap; flex-shrink: 0;
}
#pdf-btn:hover { background: rgba(188,140,255,.18); border-color: #bc8cff; }
#pdf-btn:disabled { opacity: .35; cursor: not-allowed; }

/* ── history panel ── */
/* batch monitor inner styles */
.bt-tabs { display: flex; border-bottom: 1px solid var(--border); flex-shrink: 0; }
.bt-tab { flex: 1; background: none; border: none; border-bottom: 2px solid transparent;
  color: var(--dim); font-size: 12px; font-weight: 500; padding: 8px 4px;
  cursor: pointer; transition: color .15s; margin-bottom: -1px; }
.bt-tab:hover { color: var(--text); }
.bt-tab.active { color: #34d399; border-bottom-color: #34d399; }
.bt-tabpane { display: none; flex-direction: column; overflow: hidden; flex: 1; }
.bt-tabpane.active { display: flex; }
.bt-summary {
  display: flex; align-items: baseline; gap: 10px;
  padding: 14px 16px 10px; border-bottom: 1px solid var(--border); flex-shrink: 0;
}
.bt-rate { font-size: 28px; font-weight: 700; color: #34d399; font-family: var(--mono); }
.bt-counts { font-size: 11px; color: var(--dim); display: flex; flex-direction: column; gap: 2px; }
.bt-count-ok { color: #34d399; }
.bt-count-fail { color: #f87171; }
.bt-count-pend { color: var(--dim); }
.bt-filter-bar { display: flex; gap: 4px; padding: 8px 14px;
  border-bottom: 1px solid var(--border); flex-shrink: 0; }
.bt-filter { background: none; border: 1px solid var(--border); border-radius: 4px;
  color: var(--dim); font-size: 10px; padding: 3px 8px; cursor: pointer;
  transition: color .12s, border-color .12s; }
.bt-filter:hover, .bt-filter.active { color: #34d399; border-color: #34d399; }
.bt-refresh-ind { font-size: 10px; color: var(--dim); margin-left: auto; align-self: center; }
.bt-list { flex: 1; overflow-y: auto; }
.bt-row { display: flex; align-items: center; gap: 8px; padding: 7px 14px;
  border-bottom: 1px solid var(--border); cursor: pointer; transition: background .12s; }
.bt-row:hover { background: rgba(255,255,255,.03); }
.bt-cve { flex: 1; font-family: var(--mono); font-size: 12px; color: var(--text); }
.bt-vc { font-size: 10px; color: var(--dim); font-family: var(--mono); max-width: 90px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.bt-verdict { font-size: 10px; padding: 2px 7px; border-radius: 3px; white-space: nowrap; flex-shrink: 0; }
.bt-verdict.ok { background: rgba(52,211,153,.15); color: #34d399; }
.bt-verdict.fail { background: rgba(248,113,113,.15); color: #f87171; }
.bt-verdict.pend { background: rgba(107,114,128,.12); color: #6b7280; }
/* launch tab */
.bt-launch-form { display: flex; flex-direction: column; gap: 14px; padding: 16px;
  overflow-y: auto; }
.bt-field { display: flex; flex-direction: column; gap: 4px; }
.bt-label { font-size: 11px; color: var(--dim); font-weight: 500; }
.bt-textarea { background: var(--bg); border: 1px solid var(--border); border-radius: 5px;
  color: var(--text); font-size: 11px; font-family: var(--mono); padding: 8px 10px;
  resize: vertical; min-height: 90px; width: 100%; box-sizing: border-box; }
.bt-row-inline { display: flex; gap: 10px; align-items: center; }
.bt-num { background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
  color: var(--text); font-size: 12px; padding: 5px 8px; width: 70px; }
.bt-launch-btn { background: rgba(52,211,153,.12); border: 1px solid #34d399;
  border-radius: 6px; color: #34d399; font-size: 13px; font-weight: 600;
  padding: 8px 20px; cursor: pointer; transition: background .15s; }
.bt-launch-btn:hover { background: rgba(52,211,153,.22); }
.bt-launch-btn:disabled { opacity: .4; cursor: not-allowed; }
.bt-launch-result { font-size: 11px; color: var(--dim); font-family: var(--mono);
  padding: 8px 10px; background: var(--bg); border: 1px solid var(--border);
  border-radius: 5px; display: none; }
/* CVE detail modal */
#cve-modal {
  display: none; position: fixed; inset: 0; z-index: 200;
  background: rgba(0,0,0,.55); align-items: center; justify-content: center;
}
#cve-modal.open { display: flex; }
.modal-box {
  background: var(--bg2); border: 1px solid var(--border); border-radius: 10px;
  width: 520px; max-width: 95vw; max-height: 90vh; display: flex;
  flex-direction: column; box-shadow: 0 8px 40px rgba(0,0,0,.6);
}
.modal-head {
  display: flex; align-items: center; justify-content: space-between;
  padding: 14px 18px 10px; border-bottom: 1px solid var(--border); flex-shrink: 0;
}
.modal-title { font-size: 14px; font-weight: 700; color: var(--text); font-family: var(--mono); }
.modal-x { background: none; border: none; color: var(--dim); cursor: pointer;
  font-size: 20px; line-height: 1; padding: 2px 6px; }
.modal-x:hover { color: var(--text); }
.modal-info { padding: 10px 18px; border-bottom: 1px solid var(--border);
  display: flex; gap: 10px; align-items: center; flex-wrap: wrap; flex-shrink: 0; }
.modal-verdict { font-size: 11px; padding: 2px 8px; border-radius: 3px; font-weight: 600; }
.modal-verdict.ok { background: rgba(52,211,153,.15); color: #34d399; }
.modal-verdict.fail { background: rgba(248,113,113,.15); color: #f87171; }
.modal-verdict.pend { background: rgba(107,114,128,.12); color: #6b7280; }
.modal-meta { font-size: 11px; color: var(--dim); }
.modal-error { font-size: 11px; color: #f87171; font-family: var(--mono);
  padding: 6px 18px; border-bottom: 1px solid var(--border); display: none; }
.modal-scroll { overflow-y: auto; padding: 14px 18px; flex: 1; display: flex;
  flex-direction: column; gap: 12px; }
.modal-field { display: flex; flex-direction: column; gap: 4px; }
.modal-flabel { font-size: 11px; color: var(--dim); font-weight: 500; }
.modal-input { background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
  color: var(--text); font-size: 12px; padding: 6px 8px; width: 100%; box-sizing: border-box;
  font-family: var(--mono); }
.modal-select { background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
  color: var(--text); font-size: 12px; padding: 6px 8px; width: 100%; cursor: pointer; }
.modal-row-check { display: flex; align-items: center; gap: 8px; }
.modal-check-label { font-size: 12px; color: var(--text); }
.modal-foot { display: flex; justify-content: flex-end; gap: 8px;
  padding: 12px 18px; border-top: 1px solid var(--border); flex-shrink: 0; }
.modal-cancel { background: none; border: 1px solid var(--border); border-radius: 5px;
  color: var(--dim); font-size: 12px; padding: 6px 14px; cursor: pointer; }
.modal-cancel:hover { color: var(--text); border-color: var(--text); }
.modal-save { background: rgba(96,165,250,.12); border: 1px solid #60a5fa;
  border-radius: 5px; color: #60a5fa; font-size: 12px; font-weight: 600;
  padding: 6px 16px; cursor: pointer; transition: background .15s; }
.modal-save:hover { background: rgba(96,165,250,.22); }
.modal-notes-box { font-size: 10px; color: #9ca3af; font-family: var(--mono);
  background: var(--bg); border: 1px solid var(--border); border-radius: 5px;
  padding: 8px; white-space: pre-wrap; word-break: break-all;
  max-height: 140px; overflow-y: auto; }
/* docker inner panel styles */
.dk-tabs { display: flex; border-bottom: 1px solid var(--border); flex-shrink: 0; }
.dk-tab { flex: 1; background: none; border: none; border-bottom: 2px solid transparent;
  color: var(--dim); font-size: 12px; font-weight: 500; padding: 8px 4px;
  cursor: pointer; transition: color .15s; margin-bottom: -1px; }
.dk-tab:hover { color: var(--text); }
.dk-tab.active { color: #60a5fa; border-bottom-color: #60a5fa; }
.dk-tabpane { display: none; flex-direction: column; overflow-y: auto; flex: 1; }
.dk-tabpane.active { display: flex; }
.dk-toolbar { display: flex; align-items: center; gap: 8px; padding: 10px 14px;
  border-bottom: 1px solid var(--border); flex-shrink: 0; }
.dk-tbtn { background: none; border: 1px solid var(--border); border-radius: 4px;
  color: var(--dim); font-size: 11px; padding: 4px 10px; cursor: pointer;
  transition: color .15s, border-color .15s; }
.dk-tbtn:hover { color: var(--text); border-color: var(--text); }
.dk-tbtn.danger:hover { color: #f87171; border-color: #f87171; }
.dk-empty { padding: 20px 16px; color: var(--dim); font-size: 12px; }
.dk-card { border-bottom: 1px solid var(--border); }
.dk-card-head { display: flex; align-items: center; gap: 8px; padding: 9px 14px;
  cursor: pointer; user-select: none; }
.dk-card-head:hover { background: rgba(255,255,255,.03); }
.dk-card-name { flex: 1; color: var(--text); font-family: monospace; font-size: 11px;
  word-break: break-all; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dk-status { font-size: 10px; padding: 2px 7px; border-radius: 3px; white-space: nowrap; flex-shrink: 0; }
.dk-status.up { background: rgba(52,211,153,.15); color: #34d399; }
.dk-status.ex { background: rgba(107,114,128,.15); color: #6b7280; }
.dk-chevron { color: var(--dim); font-size: 10px; transition: transform .15s; flex-shrink: 0; }
.dk-card.open .dk-chevron { transform: rotate(90deg); }
.dk-card-body { display: none; padding: 0 14px 10px; flex-direction: column; gap: 8px; }
.dk-card.open .dk-card-body { display: flex; }
.dk-card-actions { display: flex; gap: 6px; }
.dk-btn { background: none; border: 1px solid var(--border); border-radius: 3px;
  color: var(--dim); font-size: 10px; padding: 3px 8px; cursor: pointer;
  transition: color .12s, border-color .12s; }
.dk-btn:hover { color: #f87171; border-color: #f87171; }
.dk-btn.logs { }
.dk-btn.logs:hover { color: #60a5fa; border-color: #60a5fa; }
.dk-log-box { background: var(--bg); border: 1px solid var(--border); border-radius: 5px;
  font-size: 10px; color: #9ca3af; white-space: pre-wrap; overflow-y: auto;
  max-height: 220px; padding: 8px 10px; font-family: monospace; word-break: break-all; }
.dk-card-meta { font-size: 10px; color: var(--dim); font-family: monospace; }
.dk-setting-row { display: flex; align-items: center; justify-content: space-between;
  font-size: 12px; color: var(--text); }
.dk-setting-label { color: var(--dim); font-size: 12px; }
.dk-select { background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
  color: var(--text); font-size: 12px; padding: 4px 8px; cursor: pointer; }
.dk-input { background: var(--bg); border: 1px solid var(--border); border-radius: 4px;
  color: var(--text); font-size: 12px; padding: 4px 8px; width: 140px; }
/* repairs inner panel styles */
.rep-stat-grid {
  display: grid; grid-template-columns: 1fr 1fr; gap: 8px; padding: 14px 16px 0;
}
.rep-stat-tile {
  background: var(--bg); border: 1px solid var(--border); border-radius: 6px;
  padding: 10px 12px; display: flex; flex-direction: column; gap: 2px;
}
.rep-stat-tile .rst-val { font-size: 22px; font-weight: 700; color: var(--text); line-height: 1; }
.rep-stat-tile .rst-lbl { font-size: 10px; color: var(--dim); font-weight: 500; }
.rep-row {
  margin: 0 16px; padding: 10px 0; border-bottom: 1px solid var(--border);
  font-size: 11px;
}
.rep-row-cat { font-weight: 600; color: #a78bfa; font-size: 10px; text-transform: uppercase; }
.rep-row-fix { color: var(--dim); margin-top: 2px; word-break: break-all; }
.rep-row-meta { color: var(--dim); font-size: 10px; margin-top: 3px; }
.rep-row-ok  { color: var(--green); font-weight: 600; }
.rep-row-fail{ color: var(--yellow); font-weight: 600; }
.rep-section-hd {
  padding: 12px 16px 4px; font-size: 10px; font-weight: 700;
  letter-spacing: .07em; color: var(--dim); text-transform: uppercase;
}
/* history inner panel styles */
.hist-list { flex: 1; overflow-y: auto; padding: 8px 0; }
.hist-item {
  display: flex; align-items: center; gap: 10px;
  padding: 10px 16px; cursor: pointer; border-bottom: 1px solid rgba(255,255,255,.04);
  transition: background .12s; position: relative;
}
.hist-item:hover { background: rgba(255,255,255,.04); }
.hist-item.active { background: rgba(0,212,255,.07); }
.hist-icon {
  font-size: 9px; font-weight: 700; letter-spacing: .06em;
  flex-shrink: 0; padding: 2px 6px; border-radius: 3px;
  font-family: var(--mono); white-space: nowrap;
}
.hist-cve { font-family: var(--mono); font-size: 13px; font-weight: 600; }
.hist-meta { font-size: 10px; color: var(--dim); margin-top: 2px; }
.hist-empty { color: var(--dim); font-size: 13px; text-align: center; padding: 32px 16px; }
.hist-del {
  flex-shrink: 0; display: flex; align-items: center; justify-content: center;
  width: 26px; height: 26px; border-radius: 5px; border: none;
  background: transparent; cursor: pointer; opacity: 0;
  color: var(--dim); transition: opacity .15s, background .12s, color .12s;
}
.hist-item:hover .hist-del { opacity: 1; }
.hist-del:hover { background: rgba(248,81,73,.15); color: #f85149 !important; }
.hist-del svg { pointer-events: none; }
/* hist-overlay removed — sidebar replaces it */
.hist-pagination {
  display: flex; align-items: center; justify-content: space-between;
  padding: 10px 16px; border-top: 1px solid var(--border);
  gap: 8px; flex-shrink: 0;
}
.hist-pagination button {
  background: rgba(255,255,255,.05); border: 1px solid var(--border);
  color: var(--text); font-family: var(--sans); font-size: 11px; font-weight: 600;
  padding: 5px 12px; border-radius: 5px; cursor: pointer;
  transition: background .12s, border-color .12s;
}
.hist-pagination button:hover:not(:disabled) { background: rgba(0,212,255,.12); border-color: rgba(0,212,255,.4); color: var(--cyan); }
.hist-pagination button:disabled { opacity: .3; cursor: not-allowed; }
.hist-page-info { font-size: 11px; color: var(--dim); white-space: nowrap; }
.hist-page-info span { color: var(--text); font-weight: 600; }

/* ── empty state ── */
.empty-msg {
  color: var(--dim); font-size: 13px; padding: 20px 0;
  display: flex; align-items: center; justify-content: center; flex: 1;
}

/* ── binary lab ── */
#binlab-content { padding: 16px 20px; }
.binlab-upload-zone {
  border: 2px dashed var(--border); border-radius: 10px;
  padding: 40px 20px; text-align: center; cursor: pointer;
  transition: border-color .15s, background .15s;
  background: var(--bg2);
}
.binlab-upload-zone.drag-over { border-color: var(--cyan); background: rgba(0,212,255,.05); }
.binlab-drop-icon {
  font-family: var(--mono); font-size: 16px; font-weight: 700;
  color: var(--cyan); letter-spacing: .12em; margin-bottom: 10px;
}
.binlab-drop-sub { font-size: 11px; color: var(--dim); letter-spacing: .06em; margin-bottom: 16px; }
.binlab-browse-btn {
  font-family: var(--mono); font-size: 11px; cursor: pointer;
  padding: 7px 20px; border-radius: 5px; border: 1px solid var(--cyan);
  color: var(--cyan); background: rgba(0,212,255,.08); transition: background .15s;
  letter-spacing: .06em;
}
.binlab-browse-btn:hover { background: rgba(0,212,255,.18); }
.binlab-file-row {
  display: flex; align-items: center; gap: 10px; padding: 8px 0 14px;
  border-bottom: 1px solid var(--border); margin-bottom: 14px;
}
.binlab-fname { font-family: var(--mono); font-size: 13px; font-weight: 600; color: var(--text); }
.binlab-fsize { font-size: 11px; color: var(--dim); }
.binlab-clear-btn {
  margin-left: auto; font-family: var(--mono); font-size: 10px;
  background: none; border: 1px solid var(--border); border-radius: 3px;
  color: var(--dim); padding: 3px 10px; cursor: pointer; transition: all .12s;
}
.binlab-clear-btn:hover { color: #ff4444; border-color: #ff4444; }
.binlab-tools { margin-bottom: 14px; display: flex; flex-direction: column; gap: 12px; }
.binlab-tool-group { }
.binlab-tool-label {
  font-family: var(--mono); font-size: 9px; color: var(--dim);
  letter-spacing: .1em; margin-bottom: 7px;
}
.binlab-tool-row { display: flex; flex-wrap: wrap; gap: 7px; }
.binlab-tool-btn {
  font-family: var(--mono); font-size: 11px; cursor: pointer;
  padding: 5px 14px; border-radius: 4px; border: 1px solid var(--border);
  color: var(--text); background: var(--bg3); transition: all .12s;
  letter-spacing: .04em;
}
.binlab-tool-btn:hover { border-color: var(--cyan); color: var(--cyan); background: rgba(0,212,255,.07); }
.binlab-tool-btn.running { border-color: var(--orange); color: var(--orange); }
.binlab-terminal {
  background: var(--bg2); border: 1px solid var(--border); border-radius: 6px;
  padding: 12px 14px; font-family: var(--mono); font-size: 11.5px;
  line-height: 1.6; color: var(--text); height: 320px; overflow-y: auto;
  white-space: pre-wrap; word-break: break-all;
}
.bl-line-ok   { color: var(--green); }
.bl-line-err  { color: #ff4444; }
.bl-line-warn { color: var(--orange); }
.bl-line-sep  { color: var(--cyan); font-weight: 600; }
.bl-line-head { color: var(--cyan); font-weight: 700; }


/* ── recon tab ── */
.recon-wrap { padding: 14px 20px; display: flex; flex-direction: column; gap: 0; }
.recon-section {
  border: 1px solid var(--border); border-radius: 7px;
  padding: 14px 16px; margin-bottom: 10px; background: var(--bg2);
}
.recon-section-title { font-family: var(--mono); font-size: 12px; font-weight: 700; color: var(--cyan); margin-bottom: 5px; letter-spacing: .05em; }
.recon-desc { font-size: 11px; color: var(--dim); margin-bottom: 10px; line-height: 1.5; }
.recon-desc code { font-family: var(--mono); color: var(--cyan); }
.recon-row { display: flex; gap: 8px; }
.recon-input {
  flex: 1; background: var(--bg); border: 1px solid var(--border);
  border-radius: 6px; padding: 7px 12px; color: var(--text);
  font-family: var(--mono); font-size: 12px; outline: none;
}
.recon-input:focus { border-color: var(--cyan); }
.recon-run-btn {
  background: var(--cyan); color: #000; border: none; border-radius: 6px;
  font-family: var(--mono); font-size: 12px; font-weight: 700;
  padding: 0 16px; cursor: pointer; transition: opacity .15s; flex-shrink: 0;
}
.recon-run-btn:disabled { opacity: .5; cursor: not-allowed; }
.recon-terminal {
  background: var(--bg2); border: 1px solid var(--border); border-radius: 6px;
  padding: 12px 14px; font-family: var(--mono); font-size: 11.5px; line-height: 1.65;
  color: var(--text); overflow-y: auto; white-space: pre-wrap; word-break: break-word;
  min-height: 180px; max-height: 400px; margin-top: 2px;
}

/* ── system tab ── */
.sys-wrap { padding: 14px 20px; display: flex; flex-direction: column; gap: 0; }
.sys-section {
  border: 1px solid var(--border); border-radius: 7px;
  padding: 14px 16px; margin-bottom: 10px; background: var(--bg2);
}
.sys-section-title { font-family: var(--mono); font-size: 12px; font-weight: 700; color: var(--orange); margin-bottom: 5px; letter-spacing: .05em; }
.sys-desc { font-size: 11px; color: var(--dim); margin-bottom: 10px; line-height: 1.5; }
.sys-desc code { font-family: var(--mono); color: var(--cyan); }
.sys-run-btn {
  background: transparent; color: var(--orange); border: 1px solid var(--orange);
  border-radius: 6px; font-family: var(--mono); font-size: 12px; font-weight: 700;
  padding: 5px 16px; cursor: pointer; transition: all .15s;
}
.sys-run-btn:hover { background: var(--orange); color: #000; }
.sys-run-btn:disabled { opacity: .5; cursor: not-allowed; }
.sys-code-block {
  background: var(--bg); border: 1px solid var(--border); border-radius: 5px;
  padding: 8px 12px; font-family: var(--mono); font-size: 11.5px; color: var(--cyan);
  margin-bottom: 8px; overflow-x: auto;
}

/* ── binary lab utility buttons ── */
.binlab-util-btn { border-color: var(--dim) !important; color: var(--dim) !important; }
.binlab-util-btn:hover { border-color: var(--cyan) !important; color: var(--cyan) !important; }

/* ── binary lab sub-nav ── */
.binlab-subnav {
  display: flex; gap: 2px; padding: 0 20px 0;
  border-bottom: 1px solid var(--border); margin-bottom: 0;
}
.binlab-subbtn {
  font-family: var(--mono); font-size: 11px; font-weight: 600;
  letter-spacing: .07em; padding: 10px 18px; cursor: pointer;
  background: none; border: none; color: var(--dim);
  border-bottom: 2px solid transparent; margin-bottom: -1px;
  transition: color .15s, border-color .15s;
}
.binlab-subbtn:hover { color: var(--text); }
.binlab-subbtn.active { color: var(--cyan); border-bottom-color: var(--cyan); }
.binlab-panel { display: none; }
.binlab-panel.active { display: block; }

/* ── ask oracle ── */
.ask-wrap { padding: 16px 20px; display: flex; flex-direction: column; height: 100%; }
.ask-desc { font-size: 12px; color: var(--dim); margin-bottom: 12px; }
.ask-desc code { font-family: var(--mono); color: var(--cyan); }
.ask-row { display: flex; gap: 8px; margin-bottom: 10px; }
.ask-input {
  flex: 1; background: var(--bg2); border: 1px solid var(--border);
  border-radius: 6px; padding: 8px 14px; color: var(--text);
  font-family: var(--mono); font-size: 13px; outline: none;
}
.ask-input:focus { border-color: var(--cyan); }
.ask-btn {
  background: var(--cyan); color: #000; border: none; border-radius: 6px;
  font-family: var(--mono); font-size: 13px; font-weight: 700;
  padding: 0 20px; cursor: pointer; transition: opacity .15s;
}
.ask-btn:disabled { opacity: .5; cursor: not-allowed; }
.ask-terminal {
  flex: 1; background: var(--bg2); border: 1px solid var(--border);
  border-radius: 6px; padding: 12px 14px; font-family: var(--mono);
  font-size: 11.5px; line-height: 1.65; color: var(--text);
  overflow-y: auto; white-space: pre-wrap; word-break: break-word;
  min-height: 260px;
}

/* ── tools catalog ── */
.tools-catalog { padding: 14px 20px; }
.tools-search-row { margin-bottom: 14px; }
.tools-search {
  width: 100%; max-width: 380px; background: var(--bg2);
  border: 1px solid var(--border); border-radius: 6px; padding: 7px 14px;
  color: var(--text); font-family: var(--mono); font-size: 12px; outline: none;
}
.tools-search:focus { border-color: var(--cyan); }
.tools-grid {
  display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 10px;
}
.tool-card {
  background: var(--bg2); border: 1px solid var(--border); border-radius: 7px;
  padding: 12px 14px; cursor: pointer; transition: border-color .12s, background .12s;
}
.tool-card:hover { border-color: var(--cyan); background: rgba(0,212,255,.04); }
.tool-card-name {
  font-family: var(--mono); font-size: 13px; font-weight: 700; color: var(--cyan);
  margin-bottom: 4px;
}
.tool-card-cat {
  font-family: var(--mono); font-size: 9px; letter-spacing: .08em;
  color: var(--dim); margin-bottom: 6px; text-transform: uppercase;
}
.tool-card-desc { font-size: 11px; color: var(--dim); line-height: 1.5; }
.tool-card-cli {
  margin-top: 8px; font-family: var(--mono); font-size: 10px;
  color: var(--bg); background: var(--cyan); padding: 2px 8px;
  border-radius: 3px; display: inline-block; letter-spacing: .02em;
}
.tool-cat-header {
  grid-column: 1 / -1; font-family: var(--mono); font-size: 10px;
  letter-spacing: .12em; color: var(--dim); border-bottom: 1px solid var(--border);
  padding-bottom: 6px; margin-top: 8px; text-transform: uppercase;
}

/* ── print styles ── */
@media print {
  #app { height: auto; overflow: visible; }
  #sidebar, #sidebar-panel, .run-panel, .tab-bar, #status-badge, #verdict { display: none !important; }
  /* hide every tab except the report */
  .tab-pane { display: none !important; }
  #tab-report { display: flex !important; padding: 0 !important; }
  .tabs-wrap { overflow: visible; }
  #print-report { display: block !important; }
  body { background: white; color: #111; font-family: 'Inter', system-ui, sans-serif; }
  :root { --bg: white; --bg2: #f7f8fa; --bg3: #f0f2f5; --border: #d8dce6;
          --text: #111; --dim: #555; --cyan: #0055cc; --orange: #c05000;
          --green: #006622; --yellow: #7a5c00; }
  .report-section-title { background: #eef2ff; color: #0055cc; border-bottom: 1px solid #c8d4f0; }
  .report-step-num { background: #eef2ff; color: #0055cc; border-color: #c8d4f0; }
  .report-finding { break-inside: avoid; }
  .report-shot { break-inside: avoid; page-break-inside: avoid; }
}

@media (max-width: 600px) {
  .run-panel { flex-wrap: wrap; }
  #cve-input { max-width: 100%; }
}

/* ── CVE info panel ── */
#cve-info-panel {
  margin: 0 24px 16px;
  background: var(--bg2);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 14px 20px;
  display: grid;
  grid-template-columns: 1fr auto;
  gap: 10px 24px;
  align-items: start;
}
.cve-info-desc {
  font-size: 12px; color: var(--text); line-height: 1.6;
  grid-column: 1 / -1; border-bottom: 1px solid var(--border);
  padding-bottom: 10px; margin-bottom: 2px;
}
.cve-info-row {
  display: flex; flex-wrap: wrap; gap: 10px; grid-column: 1 / -1;
}
.cve-info-chip {
  font-family: var(--mono); font-size: 10px; font-weight: 600;
  padding: 3px 10px; border-radius: 3px; border: 1px solid var(--border);
  background: var(--bg3); color: var(--dim); letter-spacing: .04em;
  display: flex; align-items: center; gap: 6px;
}
.cve-info-chip b { color: var(--text); font-weight: 600; }
.cvss-crit  { color: #ff4444; border-color: rgba(255,68,68,.4);  background: rgba(255,68,68,.08); }
.cvss-high  { color: var(--orange); border-color: rgba(255,158,44,.4); background: rgba(255,158,44,.08); }
.cvss-med   { color: #ffd700; border-color: rgba(255,215,0,.4); background: rgba(255,215,0,.08); }
.cvss-low   { color: var(--green); border-color: rgba(0,230,118,.4); background: rgba(0,230,118,.08); }
.cve-poc-link {
  font-family: var(--mono); font-size: 10px; color: var(--cyan);
  text-decoration: none; padding: 3px 10px; border-radius: 3px;
  border: 1px solid rgba(0,212,255,.3); background: rgba(0,212,255,.07);
}
.cve-poc-link:hover { background: rgba(0,212,255,.15); }
.rerun-btn {
  font-family: var(--mono); font-size: 11px; color: var(--dim);
  background: none; border: 1px solid var(--border); border-radius: 4px;
  padding: 4px 12px; cursor: pointer; transition: all .15s;
  letter-spacing: .04em;
}
.rerun-btn:hover { color: var(--text); border-color: var(--cyan); }

/* ── patch intel + correlation panels ── */
.pi-panel {
  margin: 10px 0 0;
  background: rgba(14,165,233,.06);
  border: 1px solid rgba(14,165,233,.2);
  border-radius: 8px;
  padding: 10px 14px;
  font-size: 12px;
}
.pi-title {
  font-size: 11px; font-weight: 700; color: var(--cyan);
  text-transform: uppercase; letter-spacing: .07em; margin-bottom: 8px;
}
.pi-section { margin-bottom: 6px; }
.pi-label { font-weight: 600; color: var(--text); margin-right: 6px; }
.pi-items { display: flex; flex-direction: column; gap: 3px; margin-top: 4px; }
.pi-item { color: var(--dim); line-height: 1.5; }
.pi-item-clickable {
  cursor: pointer; border-radius: 4px; padding: 1px 4px; margin: 0 -4px;
  transition: background .15s;
}
.pi-item-clickable:hover { background: rgba(99,179,237,.08); }
.pi-item-clickable:hover .pi-cve-id { text-decoration: underline; }

/* ── Correlation panel ──────────────────────────────────────────────────── */
.corr-panel { margin-top: 12px; }
.corr-toggle-btn {
  display: flex; align-items: center; gap: 7px; width: 100%;
  background: none; border: none; cursor: pointer; padding: 4px 0;
  text-align: left; color: inherit;
}
.corr-toggle-btn:hover .pi-title-inline { text-decoration: underline; }
.corr-toggle-arrow { font-size: 11px; color: var(--cyan); flex-shrink: 0; }
.pi-title-inline { font-size: 11px; font-weight: 700; letter-spacing: .06em; color: var(--fg); text-transform: uppercase; }
.corr-hint  { font-size: 10px; color: var(--dim); font-weight: 400; }
.corr-grid  { display: flex; flex-direction: column; gap: 2px; margin-top: 6px; }
.corr-row   {
  display: flex; flex-direction: column;
  padding: 6px 10px; border-radius: 5px; cursor: pointer;
  border: 1px solid transparent;
  transition: background .12s, border-color .12s;
}
.corr-row:hover,
.corr-row.corr-row-open { background: rgba(99,179,237,.05); border-color: rgba(99,179,237,.15); }
.corr-row:hover .corr-investigate-btn { opacity: 1; }
.corr-row-open .corr-investigate-btn  { opacity: .8; }
.corr-row-arrow { font-size: 9px; color: var(--cyan); flex-shrink: 0; min-width: 12px; }
.corr-row-top   { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; }
.corr-cve-id    { font-family: var(--mono); font-size: 12px; color: var(--cyan); font-weight: 700; }
.corr-score-badge { font-size: 10px; font-weight: 700; font-family: var(--mono); }
.corr-rel-tag   { font-size: 10px; color: var(--dim); background: rgba(255,255,255,.05); padding: 1px 5px; border-radius: 3px; }
.corr-hist-badge { font-size: 9px; font-weight: 700; padding: 1px 5px; border-radius: 3px; font-family: var(--mono); }
.corr-hist-conf  { background: rgba(74,222,128,.15); color: #4ade80; }
.corr-hist-fail  { background: rgba(255,255,255,.07); color: var(--dim); }
.corr-investigate-btn {
  margin-left: auto; background: none; border: 1px solid rgba(99,179,237,.3);
  border-radius: 3px; padding: 2px 8px; cursor: pointer;
  font-size: 10px; color: var(--cyan); opacity: 0;
  transition: opacity .15s, background .12s; white-space: nowrap; font-family: var(--mono);
}
.corr-investigate-btn:hover { background: rgba(99,179,237,.12); }
.corr-desc-body {
  font-size: 11px; color: var(--dim); line-height: 1.6;
  padding: 6px 4px 2px 16px; border-left: 2px solid rgba(99,179,237,.2);
  margin-top: 4px;
}
.pi-link { color: var(--cyan); text-decoration: none; font-family: var(--mono); font-size: 11px; }
.pi-link:hover { text-decoration: underline; }
.pi-msg { color: var(--dim); font-size: 11px; }
.pi-files { color: var(--border2); font-size: 10px; font-family: var(--mono); }
.pi-ver { background: rgba(34,197,94,.12); color: #4ade80; border: 1px solid rgba(34,197,94,.25);
           border-radius: 4px; padding: 1px 7px; font-size: 11px; font-family: var(--mono); }
.pi-range { font-family: var(--mono); font-size: 11px; color: #f59e0b; }
.pi-sources { font-size: 10px; color: var(--dim); margin-top: 6px; }
.pi-cve-id { font-family: var(--mono); font-size: 11px; color: var(--cyan); font-weight: 600; }
.pi-rel-tag { background: rgba(168,85,247,.12); color: #c084fc; border: 1px solid rgba(168,85,247,.25);
               border-radius: 4px; padding: 1px 6px; font-size: 10px; }

/* ── phase progress tracker ── */
#phase-tracker {
  margin: 0 24px 8px;
  display: none;
}
.phase-track-inner {
  display: flex; gap: 0; overflow-x: auto;
}
.pt-step {
  display: flex; align-items: center; flex: 1; min-width: 0;
  font-size: 9px; font-family: var(--mono); color: var(--dim);
  letter-spacing: .04em; white-space: nowrap; overflow: hidden;
  text-overflow: ellipsis;
}
.pt-step.active { color: var(--cyan); }
.pt-step.done   { color: var(--green); }
.pt-dot {
  width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0;
  background: var(--bg3); border: 1px solid var(--border); margin-right: 5px;
}
.pt-step.active .pt-dot { background: var(--cyan); border-color: var(--cyan); box-shadow: 0 0 6px var(--cyan); }
.pt-step.done   .pt-dot { background: var(--green); border-color: var(--green); }
.pt-line { flex: none; width: 16px; height: 1px; background: var(--border); margin: 0 2px; }
.pt-step.done  ~ .pt-step .pt-line { background: var(--green); }

/* ── copy button ── */
.copy-btn {
  font-size: 9px; font-family: var(--mono); letter-spacing: .04em;
  background: none; border: 1px solid var(--border); border-radius: 3px;
  color: var(--dim); padding: 2px 7px; cursor: pointer; transition: all .15s;
  flex-shrink: 0;
}
.copy-btn:hover { color: var(--cyan); border-color: var(--cyan); }
.copy-btn.copied { color: var(--green); border-color: var(--green); }

/* ── evidence cards with copy button ── */
.ev-card-body {
  display: flex; align-items: flex-start; gap: 8px;
}
.ev-val { flex: 1; min-width: 0; word-break: break-all; }
</style>
</head>
<body>
<div id="app">
  <!-- Sidebar navigation -->
  <nav id="sidebar">
    <div class="sb-logo">
      <img src="/static/logo.png" alt="binoracle" id="logo-img">
      <span class="sb-logo-text">bin<span class="o">0</span>racle</span>
    </div>
    <button id="sb-toggle" title="Toggle sidebar">
      <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/></svg>
    </button>
    <div class="sb-sep"></div>
    <button class="sb-btn" data-sb="batch" id="sb-batch-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="9" y1="21" x2="9" y2="9"/></svg>
      <span class="sb-label">Batch</span>
      <span class="sb-badge" id="bt-count">—</span>
    </button>
    <button class="sb-btn" data-sb="reports" id="sb-reports-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/></svg>
      <span class="sb-label">Reports</span>
      <span class="sb-badge" id="rp-count"></span>
    </button>
    <button class="sb-btn" data-sb="docker" id="sb-docker-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5M2 12l10 5 10-5"/></svg>
      <span class="sb-label">Docker</span>
      <span class="sb-badge" id="dk-count"></span>
    </button>
    <button class="sb-btn" data-sb="history" id="sb-history-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
      <span class="sb-label">History</span>
      <span class="sb-badge" id="hist-count">0</span>
    </button>
    <button class="sb-btn" data-sb="repairs" id="sb-repairs-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/></svg>
      <span class="sb-label">Repairs</span>
      <span class="sb-badge" id="rep-count"></span>
    </button>
    <div class="sb-spacer"></div>
    <button class="sb-btn" data-sb="dash" id="sb-dash-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>
      <span class="sb-label">Dashboard</span>
    </button>
    <button class="sb-btn" data-sb="search" id="sb-search-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
      <span class="sb-label">Search</span>
    </button>
    <button class="sb-btn" data-sb="docs" id="sb-docs-btn">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>
      <span class="sb-label">Docs</span>
    </button>
    <div class="sb-bottom">
      <span id="status-badge"></span>
    </div>
  </nav>

  <!-- Sidebar panel (content area) -->
  <div id="sidebar-panel">
    <div class="sp-head">
      <span id="sp-title" style="font-size:12px;font-weight:600;letter-spacing:.08em;color:#60a5fa;text-transform:uppercase"></span>
      <button id="sp-close" style="background:none;border:none;color:var(--dim);cursor:pointer;font-size:20px;line-height:1;padding:2px 6px">×</button>
    </div>
    <div class="sp-body">

      <!-- BATCH section -->
      <div id="sp-batch" class="sp-section">
        <div class="sp-section-label">Batch Monitor</div>
        <div class="bt-tabs">
          <button class="bt-tab active" data-btab="monitor">Monitor</button>
          <button class="bt-tab" data-btab="launch">Launch</button>
        </div>
        <div class="bt-tabpane active" id="bt-tab-monitor">
          <div class="bt-summary">
            <div class="bt-rate" id="bt-rate">—</div>
            <div class="bt-counts">
              <div><span class="bt-count-ok" id="bt-n-ok">0</span> verified</div>
              <div><span class="bt-count-fail" id="bt-n-fail">0</span> failed</div>
              <div><span class="bt-count-pend" id="bt-n-pend">0</span> pending</div>
            </div>
            <span class="bt-refresh-ind" id="bt-refresh-ind"></span>
          </div>
          <div class="bt-filter-bar">
            <button class="bt-filter active" data-f="all">All</button>
            <button class="bt-filter" data-f="fail">Failed</button>
            <button class="bt-filter" data-f="ok">Verified</button>
            <button class="bt-filter" data-f="pend">Pending</button>
          </div>
          <div class="bt-list" id="bt-list"><div style="padding:16px;color:var(--dim);font-size:12px">Loading…</div></div>
        </div>
        <div class="bt-tabpane" id="bt-tab-launch">
          <div class="bt-launch-form">
            <div class="bt-field">
              <label class="bt-label">CVE IDs (one per line or space/comma separated)</label>
              <textarea id="bt-cves-input" class="bt-textarea" placeholder="CVE-2024-1071&#10;CVE-2025-1234"></textarea>
            </div>
            <div class="bt-field">
              <label class="bt-label">Parallel (1-5)</label>
              <input id="bt-parallel" class="bt-num" type="number" min="1" max="5" value="3">
            </div>
            <div class="bt-field">
              <label class="bt-label">Budget (seconds)</label>
              <input id="bt-budget" class="bt-num" type="number" min="100" max="2000" value="500">
            </div>
            <div class="bt-row-inline">
              <input id="bt-nocache" type="checkbox" checked>
              <label class="bt-check-label" style="font-size:12px;color:var(--text)">--no-cache</label>
            </div>
            <button id="bt-launch-btn" class="bt-launch-btn">Launch batch</button>
            <div id="bt-launch-result" class="bt-launch-result"></div>
          </div>
        </div>
      </div>

      <!-- DOCKER section -->
      <div id="sp-docker" class="sp-section">
        <div class="sp-section-label">Docker</div>
        <div class="dk-tabs">
          <button class="dk-tab active" data-tab="containers">Containers</button>
          <button class="dk-tab" data-tab="system">System</button>
          <button class="dk-tab" data-tab="settings">Settings</button>
        </div>
        <div class="dk-tabpane active" id="dk-tab-containers">
          <div class="dk-toolbar">
            <button class="dk-tbtn danger" id="dk-stop-all">Stop all</button>
            <span id="dk-refresh-indicator" style="font-size:10px;color:var(--dim);margin-left:auto"></span>
          </div>
          <div id="dk-containers-list"><div class="dk-empty">Loading…</div></div>
        </div>
        <div class="dk-tabpane" id="dk-tab-system">
          <div class="dk-toolbar">
            <button class="dk-tbtn" id="dk-prune">System prune</button>
            <button class="dk-tbtn" id="dk-prune-imgs">Image prune</button>
          </div>
          <div id="dk-disk-info" style="padding:12px 16px;font-size:12px;font-family:monospace;color:var(--dim);white-space:pre-wrap">—</div>
        </div>
        <div class="dk-tabpane" id="dk-tab-settings">
          <div style="padding:16px;display:flex;flex-direction:column;gap:14px">
            <label class="dk-setting-row">
              <span class="dk-setting-label">Auto-refresh</span>
              <select id="dk-interval" class="dk-select">
                <option value="0">Off</option>
                <option value="5000">5 s</option>
                <option value="10000" selected>10 s</option>
                <option value="30000">30 s</option>
                <option value="60000">1 min</option>
              </select>
            </label>
            <label class="dk-setting-row">
              <span class="dk-setting-label">Name filter</span>
              <input id="dk-filter" class="dk-input" type="text" placeholder="binoracle" value="binoracle">
            </label>
            <label class="dk-setting-row">
              <span class="dk-setting-label">Log lines</span>
              <select id="dk-log-lines" class="dk-select">
                <option value="50">50</option>
                <option value="100" selected>100</option>
                <option value="300">300</option>
                <option value="500">500</option>
              </select>
            </label>
          </div>
        </div>
      </div>

      <!-- HISTORY section -->
      <div id="sp-history" class="sp-section">
        <div class="sp-section-label" style="display:flex;align-items:center;justify-content:space-between">
          <span>Investigation History <span id="hist-total-badge" style="font-size:10px;font-weight:400;color:var(--dim)"></span></span>
          <div style="display:flex;align-items:center;gap:6px">
            <button id="hist-filter-btn" title="Show only verified" style="background:none;border:1px solid var(--border);border-radius:4px;color:var(--dim);font-size:10px;padding:2px 7px;cursor:pointer;font-family:var(--sans);font-weight:600;transition:color .12s,border-color .12s">ALL</button>
            <button id="hist-purge-btn" title="Delete all failed investigations" style="background:none;border:1px solid rgba(255,80,80,.35);border-radius:4px;color:rgba(255,100,100,.7);font-size:10px;padding:2px 7px;cursor:pointer;font-family:var(--sans);font-weight:600;transition:color .12s,border-color .12s">DEL FAIL</button>
          </div>
        </div>
        <div class="hist-list" id="hist-list">
          <div class="hist-empty">No previous investigations</div>
        </div>
        <div class="hist-pagination" id="hist-pagination" style="display:none">
          <button id="hist-prev" disabled>← Prev</button>
          <span class="hist-page-info">Page <span id="hist-page-cur">1</span> / <span id="hist-page-total">1</span></span>
          <button id="hist-next" disabled>Next →</button>
        </div>
      </div>

      <!-- REPAIRS section -->
      <div id="sp-repairs" class="sp-section">
        <div class="sp-section-label">Auto Repair Stats</div>
        <div class="rep-stat-grid" id="rep-stat-grid">
          <div class="rep-stat-tile"><div class="rst-val" id="rs-total">—</div><div class="rst-lbl">Total repairs</div></div>
          <div class="rep-stat-tile"><div class="rst-val" id="rs-succ">—</div><div class="rst-lbl">Succeeded</div></div>
          <div class="rep-stat-tile"><div class="rst-val" id="rs-rate">—</div><div class="rst-lbl">Success rate</div></div>
          <div class="rep-stat-tile"><div class="rst-val" id="rs-cats">—</div><div class="rst-lbl">Error classes</div></div>
        </div>
        <div class="rep-section-hd">By category</div>
        <div id="rep-by-cat"></div>
        <div class="rep-section-hd">Recent repairs</div>
        <div id="rep-recent"></div>
        <div style="height:20px"></div>
      </div>

      <!-- Reports section -->
      <div id="sp-reports" class="sp-section">
        <div class="rp-toolbar">
          <input class="rp-search" id="rp-search" type="text" placeholder="Search CVE…">
          <select class="rp-sort-select" id="rp-sort">
            <option value="date_desc">Newest</option>
            <option value="date_asc">Oldest</option>
            <option value="cvss_desc">CVSS ↓</option>
            <option value="cve_asc">CVE ID</option>
          </select>
          <div class="rp-filter-btns">
            <button class="rp-fbtn active" data-verdict="all">All</button>
            <button class="rp-fbtn" data-verdict="VERIFIED">✓ Verified</button>
            <button class="rp-fbtn" data-verdict="NOT_VERIFIED">✗ Failed</button>
            <button class="rp-fbtn" data-verdict="null">? Pending</button>
          </div>
        </div>
        <div class="vc-chips" id="rp-vc-chips"></div>
        <div class="rp-list" id="rp-list"><div style="padding:16px;color:var(--dim);font-size:12px">Loading…</div></div>
      </div>

      <!-- Dashboard section -->
      <div id="sp-dash" class="sp-section" style="overflow-y:auto">
        <div id="dash-content"><div style="padding:16px;color:var(--dim);font-size:12px">Loading…</div></div>
      </div>

      <!-- Search section -->
      <div id="sp-search" class="sp-section">
        <div class="srch-box-wrap">
          <input class="srch-box" id="srch-input" type="text" placeholder="CVE-ID, vuln class, CMS…">
          <div class="vc-chips" id="srch-vc-chips"></div>
          <div class="srch-hint">Live results · min 2 chars</div>
        </div>
        <div class="srch-results" id="srch-results"></div>
      </div>

      <!-- Docs section -->
      <div id="sp-docs" class="sp-section">
        <div class="docs-lang-bar">
          <button class="docs-lang-btn active" data-lang="en">EN</button>
          <button class="docs-lang-btn" data-lang="es">ES</button>
        </div>
        <div class="docs-toc" id="docs-toc">
          <button class="docs-toc-item active" data-doc="quickstart">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="5 3 19 12 5 21 5 3"/></svg>
            Quick Start
          </button>
          <button class="docs-toc-item" data-doc="investigation">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
            CVE Investigation
          </button>
          <button class="docs-toc-item" data-doc="engine">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14M4.93 4.93a10 10 0 0 0 0 14.14"/></svg>
            Engine Architecture
          </button>
          <button class="docs-toc-item" data-doc="targets">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            Supported Targets
          </button>
          <button class="docs-toc-item" data-doc="config">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>
            Configuration
          </button>
          <button class="docs-toc-item" data-doc="cli">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>
            CLI Reference
          </button>
          <button class="docs-toc-item" data-doc="webui">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>
            Web UI Guide
          </button>
          <button class="docs-toc-item" data-doc="chains">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="6" cy="6" r="3"/><circle cx="6" cy="18" r="3"/><path d="M6 9v6"/><circle cx="18" cy="12" r="3"/><path d="M9 6h4a3 3 0 0 1 3 3v0"/><path d="M9 18h4a3 3 0 0 0 3-3v0"/></svg>
            CVE Chains
          </button>
          <button class="docs-toc-item" data-doc="kernel">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="4" y="4" width="16" height="16" rx="2"/><path d="M9 9h.01M15 9h.01M9 15h6"/></svg>
            Kernel Exploits
          </button>
          <button class="docs-toc-item" data-doc="firmware">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="10" rx="1"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
            Firmware Analysis
          </button>
          <button class="docs-toc-item" data-doc="finetune">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2a10 10 0 1 0 10 10"/><path d="M12 2v10l7 4"/></svg>
            Fine-tuning
          </button>
          <button class="docs-toc-item" data-doc="mcp">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="6" height="6"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/></svg>
            MCP Tools
          </button>
          <button class="docs-toc-item" data-doc="roadmap">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>
            Roadmap
          </button>
        </div>
        <div class="docs-body">

          <!-- QUICK START -->
          <div class="docs-article active" id="docs-quickstart">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Quick Start</div>
            <div class="docs-h2">Prerequisites</div>
            <div class="docs-p">binoracle runs entirely locally using Ollama. No paid APIs, no external model calls.</div>
            <code class="docs-code">ollama pull qwen2.5-coder:7b
pip install -e .</code>
            <div class="docs-h2">Start the web UI</div>
            <code class="docs-code">binoracle web</code>
            <div class="docs-p">Opens on <code style="font-family:var(--mono);font-size:10px">http://localhost:8000</code> by default.</div>
            <div class="docs-h2">Investigate a CVE from the CLI</div>
            <code class="docs-code">binoracle investigate CVE-2024-1071
binoracle investigate CVE-2024-1071 --budget 500 --no-cache</code>
            <div class="docs-h2">Workflow</div>
            <div class="docs-phase">
              <div class="docs-phase-num">1</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Enter a CVE ID</div>
                <div class="docs-phase-desc">Type a CVE identifier in the input field and press Run.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">2</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Watch live progress</div>
                <div class="docs-phase-desc">The terminal streams intelligence gathering, hypothesis generation, and Docker lab verification in real time.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">3</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Review the verdict</div>
                <div class="docs-phase-desc">VERIFIED — working PoC confirmed with HTTP evidence. NOT_VERIFIED — investigation concluded without proof.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">4</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Export the report</div>
                <div class="docs-phase-desc">Download HTML or PDF from the report panel. Includes screenshots, evidence, and PoC code.</div>
              </div>
            </div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Inicio Rápido</div>
            <div class="docs-h2">Requisitos</div>
            <div class="docs-p">binoracle funciona completamente en local usando Ollama. Sin APIs de pago, sin llamadas a modelos externos.</div>
            <code class="docs-code">ollama pull qwen2.5-coder:7b
pip install -e .</code>
            <div class="docs-h2">Iniciar la interfaz web</div>
            <code class="docs-code">binoracle web</code>
            <div class="docs-p">Se abre en <code style="font-family:var(--mono);font-size:10px">http://localhost:8000</code> por defecto.</div>
            <div class="docs-h2">Investigar un CVE desde la CLI</div>
            <code class="docs-code">binoracle investigate CVE-2024-1071
binoracle investigate CVE-2024-1071 --budget 500 --no-cache</code>
            <div class="docs-h2">Flujo de trabajo</div>
            <div class="docs-phase">
              <div class="docs-phase-num">1</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Introduce un ID de CVE</div>
                <div class="docs-phase-desc">Escribe un identificador de CVE en el campo de entrada y pulsa Run.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">2</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Monitoriza el progreso</div>
                <div class="docs-phase-desc">El terminal muestra en tiempo real la recopilación de inteligencia, generación de hipótesis y verificación en Docker.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">3</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Revisa el veredicto</div>
                <div class="docs-phase-desc">VERIFIED — PoC confirmado con evidencia HTTP. NOT_VERIFIED — investigación concluida sin prueba.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">4</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Exporta el informe</div>
                <div class="docs-phase-desc">Descarga HTML o PDF desde el panel de informe. Incluye capturas, evidencia y código PoC.</div>
              </div>
            </div>
            </div><!-- /lang-es -->
          </div>

          <!-- CVE INVESTIGATION -->
          <div class="docs-article" id="docs-investigation">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">CVE Investigation</div>
            <div class="docs-h2">Investigation phases</div>
            <div class="docs-phase">
              <div class="docs-phase-num">1</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Intelligence</div>
                <div class="docs-phase-desc">Fetches NVD data, EPSS score, patch commits, affected version ranges, and PoC references from OSV.dev and GitHub.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">2</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Hypothesis</div>
                <div class="docs-phase-desc">Qwen LLM analyzes the intel and generates an exploit hypothesis: vuln class, endpoint, payload strategy.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">3</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Classify</div>
                <div class="docs-phase-desc">Routes to the appropriate handler based on vuln class (SQLi, SSRF, path traversal, RCE, XSS, SSTI, etc.).</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">4</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Web Investigation</div>
                <div class="docs-phase-desc">Spins up a Docker container with the target CMS, generates and executes HTTP probes, captures screenshots.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">5</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Re-hypothesis (if needed)</div>
                <div class="docs-phase-desc">If initial probes fail, the LLM re-analyzes evidence and generates an alternative approach.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">6</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Report</div>
                <div class="docs-phase-desc">Writes structured JSON report with verdict, evidence, PoC, and all investigation artifacts.</div>
              </div>
            </div>
            <div class="docs-h2">Verdicts</div>
            <div class="docs-kv"><span class="docs-kv-key">VERIFIED</span><span class="docs-kv-val">A working PoC was confirmed against the target. HTTP evidence was captured.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">NOT_VERIFIED</span><span class="docs-kv-val">The investigation concluded without proof. The vuln may still be real but was not reproduced.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">PENDING</span><span class="docs-kv-val">Investigation is still running or was interrupted.</span></div>
            <div class="docs-h2">Budget</div>
            <div class="docs-p">Each investigation has a time budget (default 300 s). Increasing it allows more re-hypothesis attempts. Set via <code style="font-family:var(--mono);font-size:10px">--budget</code> CLI flag or the Batch Launch form.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Investigación CVE</div>
            <div class="docs-h2">Fases de investigación</div>
            <div class="docs-phase">
              <div class="docs-phase-num">1</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Inteligencia</div>
                <div class="docs-phase-desc">Consulta NVD, EPSS, commits de parches, rangos de versión afectados y referencias PoC de OSV.dev y GitHub.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">2</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Hipótesis</div>
                <div class="docs-phase-desc">El LLM Qwen analiza la inteligencia y genera una hipótesis de exploit: clase de vuln, endpoint, estrategia de payload.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">3</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Clasificación</div>
                <div class="docs-phase-desc">Enruta al handler apropiado según la clase de vulnerabilidad (SQLi, SSRF, traversal, RCE, XSS, SSTI, etc.).</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">4</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Investigación web</div>
                <div class="docs-phase-desc">Levanta un contenedor Docker con el CMS objetivo, genera y ejecuta sondas HTTP, captura screenshots.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">5</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Re-hipótesis (si es necesario)</div>
                <div class="docs-phase-desc">Si las sondas iniciales fallan, el LLM re-analiza la evidencia y genera un enfoque alternativo.</div>
              </div>
            </div>
            <div class="docs-phase">
              <div class="docs-phase-num">6</div>
              <div class="docs-phase-body">
                <div class="docs-phase-name">Informe</div>
                <div class="docs-phase-desc">Escribe un informe JSON estructurado con veredicto, evidencia, PoC y todos los artefactos de la investigación.</div>
              </div>
            </div>
            <div class="docs-h2">Veredictos</div>
            <div class="docs-kv"><span class="docs-kv-key">VERIFIED</span><span class="docs-kv-val">PoC funcional confirmado contra el objetivo. Evidencia HTTP capturada.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">NOT_VERIFIED</span><span class="docs-kv-val">Investigación concluida sin prueba. La vulnerabilidad puede existir pero no se reprodujo.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">PENDING</span><span class="docs-kv-val">Investigación en curso o interrumpida.</span></div>
            <div class="docs-h2">Presupuesto</div>
            <div class="docs-p">Cada investigación tiene un presupuesto de tiempo (por defecto 300 s). Aumentarlo permite más intentos de re-hipótesis. Se configura con el flag <code style="font-family:var(--mono);font-size:10px">--budget</code> o el formulario Batch Launch.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- ENGINE ARCHITECTURE -->
          <div class="docs-article" id="docs-engine">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Engine Architecture</div>
            <div class="docs-p"><code style="font-family:var(--mono);font-size:10px">workflows/engine.py</code> orchestrates the full CVE pipeline as a chain of budget-managed steps.</div>
            <div class="docs-h2">Core modules</div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/engine.py</span><span class="docs-kv-val">Main orchestrator. Runs ChainStep phases, manages time budget, triggers re-hypothesis.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/cvelookup.py</span><span class="docs-kv-val">NVD + OSV.dev + EPSS score queries. Embeds patch diff intel.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/cve_intel.py</span><span class="docs-kv-val">GitHub PoC search, Nuclei template lookup, automated patch diffs.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/genericverify.py</span><span class="docs-kv-val">Universal verifier dispatcher. Routes to class-specific handlers (SQLi, SSRF, RCE, etc.).</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/docker_profiles.py</span><span class="docs-kv-val">Auto-generates Dockerfiles from the CVE's affected image. No hardcoded profiles.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">web_cve.py</span><span class="docs-kv-val">This web UI. Serves on port 8000.</span></div>
            <div class="docs-h2">Analyst lock</div>
            <div class="docs-p">Set <code style="font-family:var(--mono);font-size:10px">analyst_endpoint_lock: true</code> in a CVE's <code style="font-family:var(--mono);font-size:10px">llm_notes</code> to pin the endpoint and vuln class. The engine skips the LLM hypothesis step and goes straight to verification.</div>
            <div class="docs-h2">Repair loop</div>
            <div class="docs-p">When a PoC fails, the repair agent re-invokes the LLM with the full error trace and retries within the remaining budget.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Arquitectura del Motor</div>
            <div class="docs-p"><code style="font-family:var(--mono);font-size:10px">workflows/engine.py</code> orquestra la investigación CVE como una cadena de pasos con presupuesto de tiempo.</div>
            <div class="docs-h2">Módulos principales</div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/engine.py</span><span class="docs-kv-val">Orquestador principal. Ejecuta fases ChainStep, gestiona presupuesto de tiempo y lanza re-hipótesis.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/cvelookup.py</span><span class="docs-kv-val">Consultas NVD + OSV.dev + puntuación EPSS. Integra diffs de parches.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/cve_intel.py</span><span class="docs-kv-val">Búsqueda de PoCs en GitHub, plantillas Nuclei, diffs automatizados de parches.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/genericverify.py</span><span class="docs-kv-val">Dispatcher universal. Enruta a handlers específicos por clase (SQLi, SSRF, RCE, etc.).</span></div>
            <div class="docs-kv"><span class="docs-kv-key">workflows/docker_profiles.py</span><span class="docs-kv-val">Genera Dockerfiles automáticamente desde la imagen afectada. Sin perfiles hardcodeados.</span></div>
            <div class="docs-kv"><span class="docs-kv-key">web_cve.py</span><span class="docs-kv-val">Esta interfaz web. Sirve en el puerto 8000.</span></div>
            <div class="docs-h2">Analyst lock</div>
            <div class="docs-p">Establece <code style="font-family:var(--mono);font-size:10px">analyst_endpoint_lock: true</code> en <code style="font-family:var(--mono);font-size:10px">llm_notes</code> del CVE para fijar el endpoint y la clase de vuln. El motor omite la hipótesis LLM y va directamente a verificación.</div>
            <div class="docs-h2">Bucle de reparación</div>
            <div class="docs-p">Cuando un PoC falla, el agente de reparación re-invoca el LLM con el rastro de error completo y reintenta dentro del presupuesto restante.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- SUPPORTED TARGETS -->
          <div class="docs-article" id="docs-targets">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Supported Targets</div>
            <div class="docs-p">binoracle can investigate CVEs across a broad range of platforms. Docker containers are provisioned automatically from the CVE's affected package metadata.</div>
            <div class="docs-h2">CMS / Frameworks</div>
            <div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:10px">
              <span class="docs-pill ok">WordPress</span>
              <span class="docs-pill ok">Ghost</span>
              <span class="docs-pill ok">Drupal</span>
              <span class="docs-pill ok">Strapi</span>
              <span class="docs-pill ok">Directus</span>
              <span class="docs-pill ok">Nuxt</span>
              <span class="docs-pill ok">h3</span>
              <span class="docs-pill ok">Audiobookshelf</span>
              <span class="docs-pill warn">Django</span>
              <span class="docs-pill warn">Next.js</span>
              <span class="docs-pill warn">Laravel</span>
            </div>
            <div class="docs-h2">Vuln classes handled</div>
            <div class="docs-kv"><span class="docs-kv-key">sqli</span><span class="docs-kv-val">SQL injection via crafted parameters</span></div>
            <div class="docs-kv"><span class="docs-kv-key">path-traversal</span><span class="docs-kv-val">Directory traversal to read arbitrary files</span></div>
            <div class="docs-kv"><span class="docs-kv-key">ssrf</span><span class="docs-kv-val">Server-side request forgery via URL parameters</span></div>
            <div class="docs-kv"><span class="docs-kv-key">missing-authorization</span><span class="docs-kv-val">Unauthenticated access to privileged endpoints</span></div>
            <div class="docs-kv"><span class="docs-kv-key">rce</span><span class="docs-kv-val">Remote code execution via injection or deserialization</span></div>
            <div class="docs-kv"><span class="docs-kv-key">ssti</span><span class="docs-kv-val">Server-side template injection</span></div>
            <div class="docs-kv"><span class="docs-kv-key">xss</span><span class="docs-kv-val">Cross-site scripting (reflected/stored)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">other</span><span class="docs-kv-val">Generic handler for unlisted classes</span></div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Objetivos Soportados</div>
            <div class="docs-p">binoracle puede investigar CVEs en una amplia gama de plataformas. Los contenedores Docker se provisionan automáticamente desde los metadatos del paquete afectado.</div>
            <div class="docs-h2">CMS / Frameworks</div>
            <div style="display:flex;flex-wrap:wrap;gap:4px;margin-bottom:10px">
              <span class="docs-pill ok">WordPress</span>
              <span class="docs-pill ok">Ghost</span>
              <span class="docs-pill ok">Drupal</span>
              <span class="docs-pill ok">Strapi</span>
              <span class="docs-pill ok">Directus</span>
              <span class="docs-pill ok">Nuxt</span>
              <span class="docs-pill ok">h3</span>
              <span class="docs-pill ok">Audiobookshelf</span>
              <span class="docs-pill warn">Django</span>
              <span class="docs-pill warn">Next.js</span>
              <span class="docs-pill warn">Laravel</span>
            </div>
            <div class="docs-h2">Clases de vuln gestionadas</div>
            <div class="docs-kv"><span class="docs-kv-key">sqli</span><span class="docs-kv-val">Inyección SQL mediante parámetros manipulados</span></div>
            <div class="docs-kv"><span class="docs-kv-key">path-traversal</span><span class="docs-kv-val">Traversal de directorio para leer archivos arbitrarios</span></div>
            <div class="docs-kv"><span class="docs-kv-key">ssrf</span><span class="docs-kv-val">Server-side request forgery via parámetros URL</span></div>
            <div class="docs-kv"><span class="docs-kv-key">missing-authorization</span><span class="docs-kv-val">Acceso no autenticado a endpoints privilegiados</span></div>
            <div class="docs-kv"><span class="docs-kv-key">rce</span><span class="docs-kv-val">Ejecución remota de código via inyección o deserialización</span></div>
            <div class="docs-kv"><span class="docs-kv-key">ssti</span><span class="docs-kv-val">Inyección en plantillas del lado del servidor</span></div>
            <div class="docs-kv"><span class="docs-kv-key">xss</span><span class="docs-kv-val">Cross-site scripting (reflejado/almacenado)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">other</span><span class="docs-kv-val">Handler genérico para clases no listadas</span></div>
            </div><!-- /lang-es -->
          </div>

          <!-- CONFIGURATION -->
          <div class="docs-article" id="docs-config">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Configuration</div>
            <div class="docs-h2">Environment variables</div>
            <div class="docs-kv"><span class="docs-kv-key">OLLAMA_HOST</span><span class="docs-kv-val">Ollama server base URL (default: http://localhost:11434)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">OLLAMA_MODEL</span><span class="docs-kv-val">Model tag to use (default: first available Qwen model)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_MODEL</span><span class="docs-kv-val">Override model for binoracle (takes precedence over OLLAMA_MODEL)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_OLLAMA_URL</span><span class="docs-kv-val">Override Ollama URL for binoracle specifically</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_CACHE_DIR</span><span class="docs-kv-val">Directory for cached investigation results</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_TELEGRAM_TOKEN</span><span class="docs-kv-val">Telegram bot token for batch completion notifications (optional)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_TELEGRAM_CHAT_ID</span><span class="docs-kv-val">Telegram chat ID for notifications (optional)</span></div>
            <div class="docs-h2">Output paths</div>
            <div class="docs-p">Batch reports are stored in <code style="font-family:var(--mono);font-size:10px">binoracle_batch_reports/</code> in the project root. Use <code style="font-family:var(--mono);font-size:10px">--out-dir</code> to override per batch run.</div>
            <div class="docs-h2">Model selection</div>
            <div class="docs-p">binoracle is 100% local — only Qwen models via Ollama are supported. No paid API keys are required or accepted. Recommended: <code style="font-family:var(--mono);font-size:10px">qwen2.5-coder:7b</code> or larger for best results.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Configuración</div>
            <div class="docs-h2">Variables de entorno</div>
            <div class="docs-kv"><span class="docs-kv-key">OLLAMA_HOST</span><span class="docs-kv-val">URL base del servidor Ollama (por defecto: http://localhost:11434)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">OLLAMA_MODEL</span><span class="docs-kv-val">Etiqueta del modelo a usar (por defecto: primer modelo Qwen disponible)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_MODEL</span><span class="docs-kv-val">Override de modelo para binoracle (tiene precedencia sobre OLLAMA_MODEL)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_OLLAMA_URL</span><span class="docs-kv-val">Override de URL de Ollama específico para binoracle</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_CACHE_DIR</span><span class="docs-kv-val">Directorio para resultados de investigaciones en caché</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_TELEGRAM_TOKEN</span><span class="docs-kv-val">Token del bot de Telegram para notificaciones de batch (opcional)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">BINORACLE_TELEGRAM_CHAT_ID</span><span class="docs-kv-val">ID del chat de Telegram para notificaciones (opcional)</span></div>
            <div class="docs-h2">Rutas de salida</div>
            <div class="docs-p">Los informes de batch se almacenan en <code style="font-family:var(--mono);font-size:10px">binoracle_batch_reports/</code> en la raíz del proyecto. Usa <code style="font-family:var(--mono);font-size:10px">--out-dir</code> para sobreescribirlo por ejecución de batch.</div>
            <div class="docs-h2">Selección de modelo</div>
            <div class="docs-p">binoracle es 100% local — solo se soportan modelos Qwen via Ollama. No se requieren ni aceptan claves de API de pago. Recomendado: <code style="font-family:var(--mono);font-size:10px">qwen2.5-coder:7b</code> o superior para mejores resultados.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- CLI REFERENCE -->
          <div class="docs-article" id="docs-cli">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">CLI Reference</div>
            <div class="docs-h2">Commands</div>
            <div class="docs-kv"><span class="docs-kv-key">investigate &lt;CVE&gt;</span><span class="docs-kv-val">Investigate a single CVE end-to-end</span></div>
            <div class="docs-kv"><span class="docs-kv-key">investigate-batch &lt;CVEs…&gt;</span><span class="docs-kv-val">Run multiple CVEs in parallel with shared budget</span></div>
            <div class="docs-kv"><span class="docs-kv-key">web</span><span class="docs-kv-val">Start this web UI on port 8000</span></div>
            <div class="docs-kv"><span class="docs-kv-key">doctor</span><span class="docs-kv-val">Check Ollama and Docker availability</span></div>
            <div class="docs-h2">investigate flags</div>
            <div class="docs-kv"><span class="docs-kv-key">--budget &lt;s&gt;</span><span class="docs-kv-val">Time budget per CVE in seconds (default: 300)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--no-cache</span><span class="docs-kv-val">Ignore cached results and re-investigate from scratch</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--vuln-class &lt;cls&gt;</span><span class="docs-kv-val">Force a specific vuln class (sqli, ssrf, rce, path-traversal…)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--endpoint &lt;path&gt;</span><span class="docs-kv-val">Lock investigation to a specific endpoint path</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--confirm-string &lt;s&gt;</span><span class="docs-kv-val">String that must appear in the response to count as verified</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--source &lt;s&gt;</span><span class="docs-kv-val">Known source for a web CVE: a WordPress.org plugin slug, a Drupal.org module machine name, a git URL, or a local/remote .zip — overrides the LLM's guess</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--cms {wordpress,drupal}</span><span class="docs-kv-val">Disambiguates --source when the slug could be either</span></div>
            <div class="docs-kv"><span class="docs-kv-key">-o, --html &lt;path&gt;</span><span class="docs-kv-val">Also export the full HTML report</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--json &lt;path&gt;</span><span class="docs-kv-val">Dump the complete Investigation object as JSON</span></div>
            <div class="docs-h2">investigate-batch flags</div>
            <div class="docs-kv"><span class="docs-kv-key">--parallel &lt;n&gt;</span><span class="docs-kv-val">Concurrent workers (default: 2, hard cap: 6 — each spins up its own WordPress+MySQL Docker lab, so more at once is more likely to exhaust RAM/CPU than to finish faster)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--budget &lt;s&gt;</span><span class="docs-kv-val">Budget per CVE in seconds (default: 300)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--no-cache</span><span class="docs-kv-val">Re-run all CVEs ignoring cached results</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out-dir &lt;path&gt;</span><span class="docs-kv-val">Output directory for JSON reports (default: binoracle_batch_reports/)</span></div>
            <div class="docs-p">To get an HTML/PDF report for a result already stored in --out-dir, open it in the Web UI's History tab and use Export PDF / Download HTML — there is no standalone CLI command for this (only a fresh <code style="font-family:var(--mono);font-size:10px">investigate --html &lt;path&gt;</code> run writes HTML directly).</div>
            <div class="docs-h2">Other commands</div>
            <div class="docs-kv"><span class="docs-kv-key">doctor</span><span class="docs-kv-val">Show Ollama/LLM and Docker availability</span></div>
            <div class="docs-kv"><span class="docs-kv-key">view &lt;binary&gt;</span><span class="docs-kv-val">Build an interactive HTML report for a binary and open it in the browser</span></div>
            <div class="docs-kv"><span class="docs-kv-key">analyze &lt;file&gt;</span><span class="docs-kv-val">One-shot: give a .c source or a binary, get the full report</span></div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Referencia CLI</div>
            <div class="docs-h2">Comandos</div>
            <div class="docs-kv"><span class="docs-kv-key">investigate &lt;CVE&gt;</span><span class="docs-kv-val">Investigar un CVE de extremo a extremo</span></div>
            <div class="docs-kv"><span class="docs-kv-key">investigate-batch &lt;CVEs…&gt;</span><span class="docs-kv-val">Ejecutar múltiples CVEs en paralelo con presupuesto compartido</span></div>
            <div class="docs-kv"><span class="docs-kv-key">web</span><span class="docs-kv-val">Iniciar esta interfaz web en el puerto 8000</span></div>
            <div class="docs-kv"><span class="docs-kv-key">doctor</span><span class="docs-kv-val">Verificar disponibilidad de Ollama y Docker</span></div>
            <div class="docs-h2">Flags de investigate</div>
            <div class="docs-kv"><span class="docs-kv-key">--budget &lt;s&gt;</span><span class="docs-kv-val">Presupuesto de tiempo por CVE en segundos (por defecto: 300)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--no-cache</span><span class="docs-kv-val">Ignorar resultados en caché y re-investigar desde cero</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--vuln-class &lt;cls&gt;</span><span class="docs-kv-val">Forzar una clase de vulnerabilidad específica (sqli, ssrf, rce, path-traversal…)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--endpoint &lt;path&gt;</span><span class="docs-kv-val">Bloquear la investigación a un endpoint específico</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--confirm-string &lt;s&gt;</span><span class="docs-kv-val">Cadena que debe aparecer en la respuesta para contar como verificado</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--source &lt;s&gt;</span><span class="docs-kv-val">Fuente conocida para un CVE web: un slug de WordPress.org, un machine name de módulo Drupal.org, una URL git, o un .zip local/remoto — anula la suposición del LLM</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--cms {wordpress,drupal}</span><span class="docs-kv-val">Desambigua --source cuando el slug podría ser cualquiera de los dos</span></div>
            <div class="docs-kv"><span class="docs-kv-key">-o, --html &lt;path&gt;</span><span class="docs-kv-val">Exporta también el informe HTML completo</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--json &lt;path&gt;</span><span class="docs-kv-val">Vuelca el objeto Investigation completo como JSON</span></div>
            <div class="docs-h2">Flags de investigate-batch</div>
            <div class="docs-kv"><span class="docs-kv-key">--parallel &lt;n&gt;</span><span class="docs-kv-val">Workers concurrentes (por defecto: 2, máximo: 6 — cada uno levanta su propio lab Docker WordPress+MySQL, así que más de unos pocos a la vez agota antes la RAM/CPU que acelera el conjunto)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--budget &lt;s&gt;</span><span class="docs-kv-val">Presupuesto por CVE en segundos (por defecto: 300)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--no-cache</span><span class="docs-kv-val">Re-ejecutar todos los CVEs ignorando resultados en caché</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out-dir &lt;path&gt;</span><span class="docs-kv-val">Directorio de salida para informes JSON (por defecto: binoracle_batch_reports/)</span></div>
            <div class="docs-p">Para obtener un informe HTML/PDF de un resultado ya guardado en --out-dir, ábrelo en la pestaña Historial de la interfaz web y usa Export PDF / Download HTML — no hay un comando CLI independiente para esto (solo una ejecución nueva de <code style="font-family:var(--mono);font-size:10px">investigate --html &lt;ruta&gt;</code> escribe el HTML directamente).</div>
            <div class="docs-h2">Otros comandos</div>
            <div class="docs-kv"><span class="docs-kv-key">doctor</span><span class="docs-kv-val">Muestra disponibilidad de Ollama/LLM y Docker</span></div>
            <div class="docs-kv"><span class="docs-kv-key">view &lt;binario&gt;</span><span class="docs-kv-val">Genera un informe HTML interactivo de un binario y lo abre en el navegador</span></div>
            <div class="docs-kv"><span class="docs-kv-key">analyze &lt;fichero&gt;</span><span class="docs-kv-val">Un solo paso: da un .c o un binario, obtén el informe completo</span></div>
            </div><!-- /lang-es -->
          </div>

          <!-- WEB UI GUIDE -->
          <div class="docs-article" id="docs-webui">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Web UI Guide</div>
            <div class="docs-p">A full visual interface for every binoracle capability — no terminal needed. Output streams live via Server-Sent Events as investigations run.</div>
            <div class="docs-h2">Exploit Dev tab</div>
            <div class="docs-p">Type a CVE ID into the input bar and press Run. The engine executes the full autonomous pipeline: NVD lookup → LLM hypothesis → source code analysis → ephemeral Docker lab → PoC execution with live screenshots → report. The phase tracker shows progress across every stage; when the run finishes, Export PDF becomes active.</div>
            <div class="docs-h2">Binary Lab tab</div>
            <div class="docs-p">Drag and drop any binary — ELF, PE, APK, Mach-O, WASM, JAR, .NET, Go, Rust, firmware image, HAR, SQLite, EVM bytecode, JS/Electron, core dump — or use Browse. The file is identified automatically, then two sub-panels become available:</div>
            <div class="docs-kv"><span class="docs-kv-key">Exploit Dev Autónomo</span><span class="docs-kv-val">ROP/shellcode/format-string gadget generation, autopoc/autopwn, fuzzing, cyclic pattern helper, kernel-exploit technique picker</span></div>
            <div class="docs-kv"><span class="docs-kv-key">Análisis de Binarios</span><span class="docs-kv-val">Static identification (file format, architecture, mitigations), decompilation, vulnerability hunting, format-string/danger-function scans</span></div>
            <div class="docs-h2">PDF export</div>
            <div class="docs-p">Export PDF in the top bar downloads a full report generated server-side (via headless rendering) — dark theme, embedded screenshots, step-by-step evidence, no print dialog.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Guía de la Interfaz Web</div>
            <div class="docs-p">Una interfaz visual completa para cada capacidad de binoracle — sin necesidad de terminal. La salida se transmite en vivo vía Server-Sent Events mientras corren las investigaciones.</div>
            <div class="docs-h2">Pestaña Exploit Dev</div>
            <div class="docs-p">Escribe un CVE ID en la barra y pulsa Run. El motor ejecuta el pipeline autónomo completo: consulta NVD → hipótesis LLM → análisis de código fuente → laboratorio Docker efímero → ejecución del PoC con capturas en vivo → informe. El rastreador de fases muestra el progreso en cada etapa; al terminar, se activa Export PDF.</div>
            <div class="docs-h2">Pestaña Binary Lab</div>
            <div class="docs-p">Arrastra y suelta cualquier binario — ELF, PE, APK, Mach-O, WASM, JAR, .NET, Go, Rust, imagen de firmware, HAR, SQLite, bytecode EVM, JS/Electron, core dump — o usa Browse. El archivo se identifica automáticamente y aparecen dos subpaneles:</div>
            <div class="docs-kv"><span class="docs-kv-key">Exploit Dev Autónomo</span><span class="docs-kv-val">Generación de gadgets ROP/shellcode/format-string, autopoc/autopwn, fuzzing, generador de patrones cíclicos, selector de técnica kernel-exploit</span></div>
            <div class="docs-kv"><span class="docs-kv-key">Análisis de Binarios</span><span class="docs-kv-val">Identificación estática (formato, arquitectura, mitigaciones), descompilación, búsqueda de vulnerabilidades, escaneo de format-string/funciones peligrosas</span></div>
            <div class="docs-h2">Exportar PDF</div>
            <div class="docs-p">Export PDF en la barra superior descarga un informe completo generado en el servidor — tema oscuro, capturas incrustadas, evidencia paso a paso, sin diálogo de impresión.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- CVE CHAINS -->
          <div class="docs-article" id="docs-chains">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">CVE Chains</div>
            <div class="docs-p">A CVE chain is an ordered sequence of two or more vulnerabilities that, exploited in sequence, achieve an impact no single CVE reaches alone — e.g. an auth bypass granting a low-privilege session, chained to a local privilege escalation, chained to an SSRF reaching an internal service.</div>
            <div class="docs-h2">Command</div>
            <code class="docs-code">binoracle cve-chain CVE-2021-44228 CVE-2021-4034 --out reports/</code>
            <div class="docs-kv"><span class="docs-kv-key">cves (positional, 1+)</span><span class="docs-kv-val">Ordered CVE IDs forming the chain</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out &lt;dir&gt;</span><span class="docs-kv-val">Output directory for per-CVE HTML reports (default: current dir)</span></div>
            <div class="docs-h2">Pipeline</div>
            <div class="docs-p">Each CVE is investigated independently (NVD lookup, LLM hypothesis, source grounding, Docker verification), producing its own Investigation object. The engine then analyses pivot conditions — does CVE-A's output (an authenticated session, a leaked credential, a file write) satisfy CVE-B's preconditions? — and computes a combined CVSS and impact statement for the full chain, rendered as one unified report.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Cadenas de CVEs</div>
            <div class="docs-p">Una cadena de CVEs es una secuencia ordenada de dos o más vulnerabilidades que, explotadas en orden, logran un impacto que ningún CVE alcanza por sí solo — p. ej. un bypass de auth que da una sesión de bajo privilegio, encadenado a una escalada de privilegios local, encadenado a un SSRF que alcanza un servicio interno.</div>
            <div class="docs-h2">Comando</div>
            <code class="docs-code">binoracle cve-chain CVE-2021-44228 CVE-2021-4034 --out reports/</code>
            <div class="docs-kv"><span class="docs-kv-key">cves (posicional, 1+)</span><span class="docs-kv-val">IDs de CVE ordenados que forman la cadena</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out &lt;dir&gt;</span><span class="docs-kv-val">Directorio de salida para los informes HTML por CVE (por defecto: directorio actual)</span></div>
            <div class="docs-h2">Pipeline</div>
            <div class="docs-p">Cada CVE se investiga de forma independiente (consulta NVD, hipótesis LLM, grounding de código fuente, verificación Docker), produciendo su propio objeto Investigation. El motor analiza después las condiciones de pivote — ¿la salida del CVE-A (una sesión autenticada, una credencial filtrada, una escritura de fichero) satisface las precondiciones del CVE-B? — y calcula un CVSS combinado y un relato de impacto para toda la cadena, en un único informe unificado.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- KERNEL EXPLOITS -->
          <div class="docs-article" id="docs-kernel">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Kernel Exploits</div>
            <div class="docs-p">Generates a kernel exploit chain skeleton for a given CVE or primitive, targeting Linux kernel memory-corruption classes. Always work in an isolated VM — never run kernel exploits on production systems.</div>
            <div class="docs-h2">Command</div>
            <code class="docs-code">binoracle kernel-exploit CVE-2022-0847
binoracle kernel-exploit --primitive ret2usr</code>
            <div class="docs-kv"><span class="docs-kv-key">cve_id (positional, optional)</span><span class="docs-kv-val">NVD description auto-selects the primitive</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--primitive</span><span class="docs-kv-val">Force a specific technique: ret2usr, uaf_driver, heap_spray, rop_chain, modprobe_path, msg_msg, seq_operations, dirty_pipe, io_uring</span></div>
            <div class="docs-h2">Supported techniques</div>
            <div class="docs-kv"><span class="docs-kv-key">ret2usr</span><span class="docs-kv-val">Detects missing SMEP, generates a ret2usr PoC skeleton</span></div>
            <div class="docs-kv"><span class="docs-kv-key">uaf_driver</span><span class="docs-kv-val">Use-after-free in cdev/proc/netlink object lifetimes</span></div>
            <div class="docs-kv"><span class="docs-kv-key">heap_spray</span><span class="docs-kv-val">kmalloc slab spray / overflow scaffolding</span></div>
            <div class="docs-kv"><span class="docs-kv-key">dirty_pipe / io_uring</span><span class="docs-kv-val">Known CVE-class primitive templates</span></div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Exploits de Kernel</div>
            <div class="docs-p">Genera un esqueleto de cadena de exploit de kernel para un CVE o primitiva dada, dirigido a clases de corrupción de memoria del kernel Linux. Trabaja siempre en una VM aislada — nunca ejecutes exploits de kernel en sistemas de producción.</div>
            <div class="docs-h2">Comando</div>
            <code class="docs-code">binoracle kernel-exploit CVE-2022-0847
binoracle kernel-exploit --primitive ret2usr</code>
            <div class="docs-kv"><span class="docs-kv-key">cve_id (posicional, opcional)</span><span class="docs-kv-val">La descripción de NVD auto-selecciona la primitiva</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--primitive</span><span class="docs-kv-val">Fuerza una técnica concreta: ret2usr, uaf_driver, heap_spray, rop_chain, modprobe_path, msg_msg, seq_operations, dirty_pipe, io_uring</span></div>
            <div class="docs-h2">Técnicas soportadas</div>
            <div class="docs-kv"><span class="docs-kv-key">ret2usr</span><span class="docs-kv-val">Detecta ausencia de SMEP, genera un esqueleto de PoC ret2usr</span></div>
            <div class="docs-kv"><span class="docs-kv-key">uaf_driver</span><span class="docs-kv-val">Use-after-free en ciclos de vida de objetos cdev/proc/netlink</span></div>
            <div class="docs-kv"><span class="docs-kv-key">heap_spray</span><span class="docs-kv-val">Scaffolding de spray/overflow de slabs kmalloc</span></div>
            <div class="docs-kv"><span class="docs-kv-key">dirty_pipe / io_uring</span><span class="docs-kv-val">Plantillas de primitiva para clases de CVE conocidas</span></div>
            </div><!-- /lang-es -->
          </div>

          <!-- FIRMWARE -->
          <div class="docs-article" id="docs-firmware">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Firmware Analysis</div>
            <div class="docs-p">Analyses firmware images from IoT devices, routers, embedded systems and industrial controllers. Extracts the filesystem, enumerates ELF binaries inside it, and applies the same static analysis pipeline used for standalone binaries.</div>
            <div class="docs-h2">Command</div>
            <code class="docs-code">binoracle firmware router.bin --out firmware_out/</code>
            <div class="docs-kv"><span class="docs-kv-key">image (positional)</span><span class="docs-kv-val">Path to the firmware file — UEFI (.fd/.efi), SquashFS, JFFS2, uImage, or raw flash dump</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out &lt;dir&gt;</span><span class="docs-kv-val">Directory for extracted contents (default: auto temp dir)</span></div>
            <div class="docs-h2">Extraction pipeline</div>
            <div class="docs-p">File-signature detection identifies the container format by magic bytes, then a recursive extractor decompresses each layer (unsquashfs for SquashFS — must be installed separately; Python's stdlib tarfile/zipfile/gzip/lzma for the rest). Every file with ELF magic bytes is then collected and analysed, regardless of extension.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Análisis de Firmware</div>
            <div class="docs-p">Analiza imágenes de firmware de dispositivos IoT, routers, sistemas embebidos y controladores industriales. Extrae el sistema de archivos, enumera los binarios ELF que contiene y aplica el mismo pipeline de análisis estático usado para binarios independientes.</div>
            <div class="docs-h2">Comando</div>
            <code class="docs-code">binoracle firmware router.bin --out firmware_out/</code>
            <div class="docs-kv"><span class="docs-kv-key">image (posicional)</span><span class="docs-kv-val">Ruta al fichero de firmware — UEFI (.fd/.efi), SquashFS, JFFS2, uImage, o volcado de flash en bruto</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out &lt;dir&gt;</span><span class="docs-kv-val">Directorio para el contenido extraído (por defecto: directorio temporal automático)</span></div>
            <div class="docs-h2">Pipeline de extracción</div>
            <div class="docs-p">La detección por firma de fichero identifica el formato contenedor por magic bytes, y un extractor recursivo descomprime cada capa (unsquashfs para SquashFS — debe instalarse aparte; tarfile/zipfile/gzip/lzma de la librería estándar de Python para el resto). Después se recolecta y analiza cada fichero con magic bytes ELF, sin importar la extensión.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- FINE-TUNING -->
          <div class="docs-article" id="docs-finetune">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">LoRA Fine-tuning</div>
            <div class="docs-p">Exports your own completed CVE investigations as a supervised fine-tuning (SFT) dataset, then generates a LoRA training script — producing a local model better tuned to your specific tech stack and vulnerability classes.</div>
            <div class="docs-h2">Command</div>
            <code class="docs-code">binoracle finetune --reports-dir binoracle_batch_reports --model Qwen/Qwen2.5-Coder-7B-Instruct --out ./lora_run</code>
            <div class="docs-kv"><span class="docs-kv-key">--reports-dir &lt;dir&gt;</span><span class="docs-kv-val">Directory of binoracle JSON report files to include</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--model &lt;id&gt;</span><span class="docs-kv-val">HuggingFace model ID for the LoRA script (default: Qwen/Qwen2.5-Coder-7B-Instruct)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out &lt;dir&gt;</span><span class="docs-kv-val">Output directory for train.jsonl, val.jsonl and run_lora.py</span></div>
            <div class="docs-h2">How LoRA works</div>
            <div class="docs-p">LoRA (Low-Rank Adaptation) freezes the base model and injects small trainable rank-decomposition matrices into the attention layers (W' = W + BA), avoiding the 40-80 GB of GPU RAM a full fine-tune of a 7B model would need. At inference the LoRA weights merge with the base model with no extra latency.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Fine-tuning con LoRA</div>
            <div class="docs-p">Exporta tus propias investigaciones CVE completadas como un dataset de fine-tuning supervisado (SFT), y genera un script de entrenamiento LoRA — produciendo un modelo local mejor ajustado a tu stack tecnológico y clases de vulnerabilidad específicas.</div>
            <div class="docs-h2">Comando</div>
            <code class="docs-code">binoracle finetune --reports-dir binoracle_batch_reports --model Qwen/Qwen2.5-Coder-7B-Instruct --out ./lora_run</code>
            <div class="docs-kv"><span class="docs-kv-key">--reports-dir &lt;dir&gt;</span><span class="docs-kv-val">Directorio de ficheros JSON de informes de binoracle a incluir</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--model &lt;id&gt;</span><span class="docs-kv-val">ID de modelo HuggingFace para el script LoRA (por defecto: Qwen/Qwen2.5-Coder-7B-Instruct)</span></div>
            <div class="docs-kv"><span class="docs-kv-key">--out &lt;dir&gt;</span><span class="docs-kv-val">Directorio de salida para train.jsonl, val.jsonl y run_lora.py</span></div>
            <div class="docs-h2">Cómo funciona LoRA</div>
            <div class="docs-p">LoRA (Low-Rank Adaptation) congela el modelo base e inyecta pequeñas matrices de descomposición de bajo rango entrenables en las capas de atención (W' = W + BA), evitando los 40-80 GB de RAM de GPU que necesitaría un fine-tune completo de un modelo de 7B. En inferencia, los pesos LoRA se fusionan con el modelo base sin latencia extra.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- MCP TOOLS -->
          <div class="docs-article" id="docs-mcp">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">MCP Tools Reference</div>
            <div class="docs-p">binoracle exposes its capabilities as an MCP (Model Context Protocol) server, so Claude Desktop, VS Code/Continue, Zed or any MCP-compatible client can drive the exploit research pipeline directly from an AI assistant.</div>
            <div class="docs-h2">Starting the server</div>
            <code class="docs-code">binoracle mcp</code>
            <div class="docs-p">Communicates over stdio — no network port is opened. The client spawns binoracle as a subprocess and talks to it via stdin/stdout.</div>
            <div class="docs-h2">Claude Desktop config</div>
            <code class="docs-code">{
  "mcpServers": {
    "binoracle": {
      "command": "binoracle",
      "args": ["mcp"]
    }
  }
}</code>
            <div class="docs-p">Add this to your MCP client config and restart it — binoracle's tools then appear in the tool picker.</div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Referencia de Herramientas MCP</div>
            <div class="docs-p">binoracle expone sus capacidades como un servidor MCP (Model Context Protocol), para que Claude Desktop, VS Code/Continue, Zed o cualquier cliente compatible con MCP pueda manejar el pipeline de investigación de exploits directamente desde un asistente de IA.</div>
            <div class="docs-h2">Arrancar el servidor</div>
            <code class="docs-code">binoracle mcp</code>
            <div class="docs-p">Se comunica por stdio — no se abre ningún puerto de red. El cliente lanza binoracle como subproceso y habla con él vía stdin/stdout.</div>
            <div class="docs-h2">Configuración para Claude Desktop</div>
            <code class="docs-code">{
  "mcpServers": {
    "binoracle": {
      "command": "binoracle",
      "args": ["mcp"]
    }
  }
}</code>
            <div class="docs-p">Añade esto a la config de tu cliente MCP y reinícialo — las herramientas de binoracle aparecerán entonces en el selector de herramientas.</div>
            </div><!-- /lang-es -->
          </div>

          <!-- LINKS -->
          <div class="docs-article" id="docs-roadmap">
            <div class="docs-lang-block lang-en">
            <div class="docs-h1">Roadmap</div>
            <div class="docs-h2">Exploit Chains</div>
            <div class="docs-kv"><span class="docs-kv-key">Kernel exploit chains</span><span class="docs-kv-val">ret2usr, UAF in kernel drivers</span></div>
            <div class="docs-kv"><span class="docs-kv-key">Multi-CVE chains</span><span class="docs-kv-val">Web RCE chained to local privilege escalation</span></div>
            <div class="docs-h2">Binary &amp; Firmware</div>
            <div class="docs-kv"><span class="docs-kv-key">Firmware analysis</span><span class="docs-kv-val">UEFI and embedded Linux images</span></div>
            <div class="docs-kv"><span class="docs-kv-key">LibFuzzer corpus</span><span class="docs-kv-val">Auto-seeded from verified CVE PoCs</span></div>
            <div class="docs-kv"><span class="docs-kv-key">JEB decompiler</span><span class="docs-kv-val">Android native binary analysis</span></div>
            <div class="docs-h2">Tooling</div>
            <div class="docs-kv"><span class="docs-kv-key">Burp Suite MCP bridge</span><span class="docs-kv-val">Live proxy-assisted verification</span></div>
            <div class="docs-kv"><span class="docs-kv-key">CVSS v4 scoring</span><span class="docs-kv-val">Updated severity scoring in reports</span></div>
            <div class="docs-h2">Models</div>
            <div class="docs-kv"><span class="docs-kv-key">Fine-tuned exploit model</span><span class="docs-kv-val">Trained on binoracle's verified PoC corpus for better hypothesis generation</span></div>
            </div><!-- /lang-en -->
            <div class="docs-lang-block lang-es" style="display:none">
            <div class="docs-h1">Hoja de Ruta</div>
            <div class="docs-h2">Cadenas de Exploit</div>
            <div class="docs-kv"><span class="docs-kv-key">Cadenas de exploit de kernel</span><span class="docs-kv-val">ret2usr, UAF en drivers de kernel</span></div>
            <div class="docs-kv"><span class="docs-kv-key">Cadenas multi-CVE</span><span class="docs-kv-val">RCE web encadenado a escalada de privilegios local</span></div>
            <div class="docs-h2">Binario y Firmware</div>
            <div class="docs-kv"><span class="docs-kv-key">Análisis de firmware</span><span class="docs-kv-val">Imágenes UEFI y Linux embebido</span></div>
            <div class="docs-kv"><span class="docs-kv-key">Corpus LibFuzzer</span><span class="docs-kv-val">Auto-sembrado desde PoCs CVE verificados</span></div>
            <div class="docs-kv"><span class="docs-kv-key">JEB decompiler</span><span class="docs-kv-val">Análisis de binarios nativos Android</span></div>
            <div class="docs-h2">Herramientas</div>
            <div class="docs-kv"><span class="docs-kv-key">Puente Burp Suite MCP</span><span class="docs-kv-val">Verificación asistida por proxy en vivo</span></div>
            <div class="docs-kv"><span class="docs-kv-key">Puntuación CVSS v4</span><span class="docs-kv-val">Scoring de severidad actualizado en informes</span></div>
            <div class="docs-h2">Modelos</div>
            <div class="docs-kv"><span class="docs-kv-key">Modelo de exploit fine-tuned</span><span class="docs-kv-val">Entrenado en el corpus de PoCs verificados de binoracle para mejor generación de hipótesis</span></div>
            </div><!-- /lang-es -->
          </div>

        </div>
      </div>

    </div>
  </div>

  <!-- CVE detail / editor modal -->
  <div id="cve-modal">
    <div class="modal-box">
      <div class="modal-head">
        <span class="modal-title" id="modal-cve-id">CVE-…</span>
        <button class="modal-x" id="modal-close">×</button>
      </div>
      <div class="modal-info" id="modal-info"></div>
      <div class="modal-error" id="modal-error"></div>
      <div class="modal-scroll" id="modal-scroll">
        <div class="modal-field">
          <label class="modal-flabel">vuln_class</label>
          <select id="modal-vuln-class" class="modal-select">
            <option value="">— auto —</option>
            <option value="path-traversal">path-traversal</option>
            <option value="sqli">sqli</option>
            <option value="ssrf">ssrf</option>
            <option value="missing-authorization">missing-authorization</option>
            <option value="rce">rce</option>
            <option value="xss">xss</option>
            <option value="ssti">ssti</option>
            <option value="other">other</option>
          </select>
        </div>
        <div class="modal-field">
          <label class="modal-flabel">endpoint</label>
          <input id="modal-endpoint" class="modal-input" type="text" placeholder="/wp-admin/...">
        </div>
        <div class="modal-field">
          <label class="modal-flabel">docker_image</label>
          <input id="modal-docker-image" class="modal-input" type="text" placeholder="wordpress:6.4-apache">
        </div>
        <div class="modal-field">
          <div class="modal-row-check">
            <input id="modal-lock" type="checkbox">
            <label class="modal-check-label" for="modal-lock">analyst_endpoint_lock</label>
          </div>
        </div>
        <div class="modal-field">
          <div class="modal-row-check">
            <input id="modal-chain" type="checkbox">
            <label class="modal-check-label" for="modal-chain">analyst_request_chain</label>
          </div>
        </div>
        <div class="modal-field" style="display:flex;gap:12px">
          <div style="flex:1">
            <label class="modal-flabel">startup_delay (s)</label>
            <input id="modal-startup" class="modal-input" type="number" min="0" max="300" value="30">
          </div>
          <div style="flex:1">
            <label class="modal-flabel">budget_s (s)</label>
            <input id="modal-budget" class="modal-input" type="number" min="60" max="2000" value="300">
          </div>
        </div>
        <div class="modal-field" id="modal-notes-wrap" style="display:none">
          <label class="modal-flabel">llm_notes (read-only)</label>
          <div class="modal-notes-box" id="modal-notes"></div>
        </div>
      </div>
      <div id="modal-json-view" style="display:none;overflow:auto;flex:1;padding:14px 18px;"></div>
      <div class="modal-foot" id="modal-foot-editor">
        <button class="modal-cancel" id="modal-cancel">Cancel</button>
        <button class="modal-save" id="modal-save">Save</button>
      </div>
      <div class="modal-foot" id="modal-foot-json" style="display:none">
        <button class="modal-cancel" id="modal-json-close">Close</button>
      </div>
    </div>
  </div>

  <div id="phase-tracker">
    <div class="phase-track-inner" id="phase-track-inner"></div>
  </div>

  <main>
    <div class="run-panel">
      <input id="cve-input" type="text" placeholder="CVE-2024-1071" autocomplete="off" spellcheck="false">
      <button id="run-btn">Run</button>
      <button id="html-btn" disabled title="Download standalone HTML report with screenshots">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:5px">
          <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>
        </svg>Download HTML
      </button>
      <button id="pdf-btn" disabled title="Generate PDF via Playwright (includes screenshots)">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:middle;margin-right:5px">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/><polyline points="10 9 9 9 8 9"/>
        </svg>Export PDF
      </button>
    </div>

    <div id="verdict"></div>
    <div id="cve-info-panel" style="display:none"></div>

    <div class="tabs-wrap">
      <!-- Log section — no tab bar -->
      <div id="tab-log" class="tab-pane active">
        <div id="log-terminal"><div class="empty-msg">Enter a CVE ID and press Run to develop an exploit</div></div>
        <div id="done-panel"></div>
        <div id="exploit-poc-panel" style="display:none"></div>
      </div>
      <!-- Hidden panes kept for JS/Playwright compatibility — not visible in UI -->
      <div id="tab-report" class="tab-pane"><div id="report-content"></div></div>
      <div id="tab-evidence" class="tab-pane">
        <div id="evidence-content" class="evidence-grid"></div>
        <div id="http-content"></div>
      </div>
      <div id="tab-binary" class="tab-pane"><div id="binary-content" class="binary-wrap"></div></div>
      <div id="tab-btn-binary" style="display:none"></div>
      <div id="tab-screenshots" class="tab-pane"><div id="shots-content" class="shots-grid"></div></div>
      <div id="tab-binlab" class="tab-pane">
        <div id="binlab-content">
          <!-- Upload zone (hidden after file load) -->
          <div class="binlab-upload-zone" id="binlab-drop" style="margin:16px 20px 0">
            <div class="binlab-drop-inner">
              <div class="binlab-drop-icon">[ DROP BINARY HERE ]</div>
              <div class="binlab-drop-sub">ELF · PE · APK · Mach-O · WASM · JAR · .NET · Firmware · HAR · SQLite · EVM · JS</div>
              <label class="binlab-browse-btn">
                Browse File
                <input type="file" id="binlab-file" style="display:none">
              </label>
            </div>
          </div>
          <!-- File info + tools (shown after upload) -->
          <div id="binlab-info" style="display:none">
            <div class="binlab-file-row" style="margin:12px 20px 0;padding-bottom:12px;border-bottom:1px solid var(--border)">
              <span id="binlab-fname" class="binlab-fname"></span>
              <span id="binlab-fsize" class="binlab-fsize"></span>
              <button class="binlab-clear-btn" id="binlab-clear">Remove</button>
            </div>
            <!-- Sub-nav -->
            <div class="binlab-subnav">
              <button class="binlab-subbtn active" data-panel="exploit">EXPLOIT DEVELOPMENT</button>
              <button class="binlab-subbtn" data-panel="analysis">BINARY ANALYSIS</button>
            </div>
            <!-- Panel 1: Exploit Dev -->
            <div class="binlab-panel active" id="binlab-panel-exploit" style="padding:14px 20px 0">
              <div class="binlab-tools">
                <div class="binlab-tool-group">
                  <div class="binlab-tool-label">EXPLOITATION</div>
                  <div class="binlab-tool-row">
                    <button class="binlab-tool-btn" data-cmd="gadgets">ROP Gadgets</button>
                    <button class="binlab-tool-btn" data-cmd="arsenal">ROP Arsenal</button>
                    <button class="binlab-tool-btn" data-cmd="rop">Build ROP Chain</button>
                    <button class="binlab-tool-btn" data-cmd="shellcode">Shellcode</button>
                    <button class="binlab-tool-btn" data-cmd="fmtstring">Format String</button>
                    <button class="binlab-tool-btn" data-cmd="primitives">Primitives</button>
                    <button class="binlab-tool-btn" data-cmd="autopoc" style="border-color:var(--orange);color:var(--orange)">Auto-PoC</button>
                    <button class="binlab-tool-btn" data-cmd="autopwn" style="border-color:#ff4444;color:#ff4444">Auto-Pwn</button>
                  </div>
                </div>
                <div class="binlab-tool-group">
                  <div class="binlab-tool-label">FUZZING</div>
                  <div class="binlab-tool-row">
                    <button class="binlab-tool-btn" data-cmd="fuzz">Fuzz Harness</button>
                    <button class="binlab-tool-btn" data-cmd="exploit-skeleton">Exploit Skeleton</button>
                    <button class="binlab-tool-btn" data-cmd="cve-corpus">CVE Corpus</button>
                  </div>
                </div>
                <div class="binlab-tool-group">
                  <div class="binlab-tool-label">UTILITIES (no file needed)</div>
                  <div class="binlab-tool-row">
                    <button class="binlab-tool-btn binlab-util-btn" data-cmd="cyclic" data-prompt="Pattern length (e.g. 100):">Cyclic Pattern</button>
                    <button class="binlab-tool-btn binlab-util-btn" data-cmd="shellcode" data-prompt="Architecture (e.g. amd64):">Generate Shellcode</button>
                    <button class="binlab-tool-btn binlab-util-btn" data-cmd="kernel-exploit" data-prompt="Kernel exploit type (e.g. ret2usr, UAF, dirty-pipe):">Kernel Exploit</button>
                  </div>
                </div>
              </div>
            </div>
            <!-- Panel 2: Binary Analysis -->
            <div class="binlab-panel" id="binlab-panel-analysis" style="padding:14px 20px 0">
              <div class="binlab-tools">
                <div class="binlab-tool-group">
                  <div class="binlab-tool-label">STATIC ANALYSIS</div>
                  <div class="binlab-tool-row" id="binlab-static-row"></div>
                </div>
                <div class="binlab-tool-group">
                  <div class="binlab-tool-label">DEEP ANALYSIS</div>
                  <div class="binlab-tool-row">
                    <button class="binlab-tool-btn" data-cmd="secrets">Secrets Scan</button>
                    <button class="binlab-tool-btn" data-cmd="funcid">Function ID</button>
                    <button class="binlab-tool-btn" data-cmd="analyze">Full Analysis</button>
                    <button class="binlab-tool-btn" data-cmd="explain">Explain</button>
                    <button class="binlab-tool-btn" data-cmd="audit">Security Audit</button>
                    <button class="binlab-tool-btn" data-cmd="heap">Heap Analysis</button>
                    <button class="binlab-tool-btn" data-cmd="triage">Triage</button>
                    <button class="binlab-tool-btn" data-cmd="hunt">Vuln Hunt</button>
                  </div>
                </div>
              </div>
            </div>
            <div id="binlab-terminal" class="binlab-terminal" style="margin:14px 20px 20px">
              <div class="empty-msg">Select a tool above to run</div>
            </div>
          </div>
        </div>
      </div>

    </div>
  </main>
</div>

<script>
(function () {
  'use strict';

  const $ = id => document.getElementById(id);
  let currentJobId = null;
  let currentEs = null;

  // ── run ───────────────────────────────────────────────────────────────────
  $('run-btn').addEventListener('click', startRun);
  $('cve-input').addEventListener('keydown', e => { if (e.key === 'Enter') startRun(); });

  // Update placeholder based on mode
  function investigateRelated(cveId) {
    $('cve-input').value = cveId;
    $('cve-input').dispatchEvent(new Event('input', {bubbles: true}));
    // Close history modal if open
    const histModal = document.querySelector('[id*="hist"], .modal, .overlay');
    if (histModal) histModal.style.display = 'none';
    startRun();
  }

  async function startRun() {
    const rawInput = $('cve-input').value.trim();
    if (!rawInput) { alert('Enter a CVE ID, e.g. CVE-2024-1071'); return; }
    const cveId = rawInput.toUpperCase();

    if (!cveId.match(/^CVE-\d{4}-\d+$/i)) {
      alert('Enter a valid CVE ID, e.g. CVE-2024-1071');
      return;
    }

    // Reset UI
    if (currentEs) { currentEs.close(); currentEs = null; }
    _logPhases = []; _currentPhase = null;
    $('log-terminal').innerHTML = '';
    $('done-panel').className = '';
    $('done-panel').innerHTML = '';
    $('verdict').style.display = 'none';
    $('verdict').className = '';
    $('cve-info-panel').style.display = 'none';
    if ($('exploit-poc-panel')) { $('exploit-poc-panel').style.display = 'none'; $('exploit-poc-panel').innerHTML = ''; }
    $('phase-track-inner').innerHTML = '';
    $('phase-tracker').style.display = 'block';
    setStatus('running', 'Running…');
    $('run-btn').disabled = true;
    $('html-btn').disabled = true;
    if ($('pdf-btn')) $('pdf-btn').disabled = true;

    try {
      const res = await fetch('/api/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ cve_id: cveId }),
      });
      const data = await res.json();
      if (!data.job_id) { alert('Server error: ' + JSON.stringify(data)); return; }
      currentJobId = data.job_id;
      listenSSE(data.job_id);
    } catch (e) {
      setStatus('fail', 'Error');
      $('run-btn').disabled = false;
      alert('Could not connect to bin0racle server: ' + e);
    }
  }

  // ── SSE ───────────────────────────────────────────────────────────────────
  function listenSSE(jobId) {
    const es = new EventSource('/api/stream/' + jobId);
    currentEs = es;

    es.addEventListener('step', e => {
      const d = JSON.parse(e.data);
      appendLog(d.t, d.msg);
    });

    es.addEventListener('done', e => {
      es.close();
      const d = JSON.parse(e.data);
      renderResult(d);
      $('run-btn').disabled = false;
        $('html-btn').disabled = false;
      if ($('pdf-btn')) $('pdf-btn').disabled = false;
      setTimeout(() => loadHistory(1), 200);
    });

    es.onerror = () => {
      if (currentJobId) {
        setTimeout(() => fetchResult(currentJobId), 1500);
      }
    };
  }

  async function fetchResult(jobId) {
    try {
      const r = await fetch('/api/result/' + jobId);
      if (r.status === 202) return; // still running
      const d = await r.json();
      renderResult(d);
      $('run-btn').disabled = false;
        $('html-btn').disabled = false;
      if ($('pdf-btn')) $('pdf-btn').disabled = false;
      setTimeout(() => loadHistory(1), 200);
    } catch {}
  }

  // ── phase name translations ───────────────────────────────────────────────
  const PHASE_LABELS = {
    'CONSULTA NVD':     'Vulnerability Intelligence',
    'HIPÓTESIS LLM':    'Hypothesis & Planning',
    'ANÁLISIS DE CÓDIGO': 'Source Code Analysis',
    'ENDPOINT':         'Endpoint Discovery',
    'VERIFICACIÓN':     'Dynamic Verification',
    'LABORATORIO':      'Lab Environment Setup',
    'BOOTSTRAP':        'Lab Bootstrap',
    'EXPLOIT':          'Exploit Execution',
    'EVIDENCIA':        'Evidence Collection',
    'RESULTADO':        'Result',
    'ANÁLISIS BINARIO': 'Binary Analysis',
    'REVERSING':        'Binary Reversing',
    'DECOMPILACIÓN':    'Decompilation',
    'ANÁLISIS NATIVO':  'Native Code Analysis',
    'GROUNDING':        'Code Grounding',
    'NONCE':            'Nonce Resolution',
    'PAYLOAD':          'Payload Testing',
  };

  function translatePhase(raw) {
    const key = raw.replace(/^──+\s*|\s*──+$/g,'').trim().toUpperCase();
    for (const [k, v] of Object.entries(PHASE_LABELS)) {
      if (key.includes(k)) return v;
    }
    return raw.replace(/^──+\s*|\s*──+$/g,'').trim();
  }

  // ── log rendering ─────────────────────────────────────────────────────────
  const terminal = $('log-terminal');
  let autoScroll = true;
  terminal.addEventListener('scroll', () => {
    const atBottom = terminal.scrollHeight - terminal.scrollTop - terminal.clientHeight < 60;
    autoScroll = atBottom;
  });

  // Store phases for the report
  let _logPhases = [];   // [{name, label, entries:[{t,msg}]}]
  let _currentPhase = null;

  function _updatePhaseTracker() {
    const inner = $('phase-track-inner');
    if (!inner || !_logPhases.length) return;
    inner.innerHTML = _logPhases.map((ph, i) => {
      const isDone = i < _logPhases.length - 1;
      const isActive = i === _logPhases.length - 1;
      const cls = isDone ? 'done' : isActive ? 'active' : '';
      const sep = i < _logPhases.length - 1 ? '<div class="pt-line"></div>' : '';
      return `<div class="pt-step ${cls}"><div class="pt-dot"></div>${escHtml(ph.label)}</div>${sep}`;
    }).join('');
  }

  function appendLog(t, msg) {
    // detect phase headers (── PHASE NAME ──────)
    const isSep = msg.startsWith('──') || msg.startsWith('╠') || msg.startsWith('╚');
    if (isSep && msg.includes('──')) {
      const label = translatePhase(msg);
      _currentPhase = {name: msg, label, entries: []};
      _logPhases.push(_currentPhase);
      _updatePhaseTracker();
      // render phase header
      const hdr = document.createElement('div');
      hdr.className = 'log-phase-header';
      hdr.textContent = label;
      terminal.appendChild(hdr);
      if (autoScroll) terminal.scrollTop = terminal.scrollHeight;
      return;
    }

    if (_currentPhase) _currentPhase.entries.push({t, msg});

    let cls = 'log-info', icon = '[info]';
    if (msg.startsWith('[OK]'))      { cls = 'log-ok';      icon = '[ok]'; }
    else if (msg.startsWith('[WARN]')){ cls = 'log-warn';   icon = '[warn]'; }
    else if (msg.startsWith('[ERR]')) { cls = 'log-err';    icon = '[err]'; }
    else if (isSep)                   { cls = 'log-sep';    icon = ''; }
    else {
      const lo = msg.toLowerCase();
      if (/\bverificado\b|verified:|el secreto plantado|vulnerabilidad reproducida/.test(lo)) {
        cls = 'log-verified'; icon = '[conf]';
      } else if (/docker|contenedor|build|construyendo|esperando.*http|objetivo arriba|arranc|teardown|desmontando.*laboratorio|usando dockerfile|objetivo generico/.test(lo)) {
        cls = 'log-docker'; icon = '[docker]';
      } else if (/qwen|razonando.*lab|usando.*qwen|diagnosticando/.test(lo)) {
        cls = 'log-llm'; icon = '[llm]';
      } else if (/el llm analiz|hipotesis del llm|desarrollando.*poc/.test(lo)) {
        cls = 'log-llm'; icon = '[llm]';
      } else if (/consultando|clonando|descargando|recopilando.*inteligencia|poc.*leido|exploit.*existe|scraping|fetch/.test(lo)) {
        cls = 'log-network'; icon = '[net]';
      } else if (/scaffolded|lab at \/tmp|lab.*at |usando dockerfile del analista|plantando fichero canario/.test(lo)) {
        cls = 'log-lab'; icon = '[lab]';
      } else if (/escalada.*rce|envenenando|ataque|exploit|payload/.test(lo)) {
        cls = 'log-exploit'; icon = '[expl]';
      } else if (/limpieza|cleanup|purgando|huerfan|desmontando|teardown/.test(lo)) {
        cls = 'log-dim-msg'; icon = '[dim]';
      } else if (/\[correlate\]|\[info\]|\[historial\]|correlat/.test(lo)) {
        cls = 'log-dim-msg'; icon = '[dim]';
      }
    }

    // Humanize common verbose patterns
    const display = humanizeLog(msg);

    const line = document.createElement('div');
    line.className = 'log-line';
    if (cls === 'log-verified') {
      // verified gets a full-width highlighted block
      line.innerHTML =
        `<span class="log-t">${t}s</span>` +
        `<span class="log-icon log-ok">${icon}</span>` +
        `<span class="${cls}">${escHtml(display)}</span>`;
    } else {
      line.innerHTML =
        `<span class="log-t">${t}s</span>` +
        `<span class="log-icon ${cls}">${icon}</span>` +
        `<span class="${cls}">${escHtml(display)}</span>`;
    }
    terminal.appendChild(line);
    if (autoScroll) terminal.scrollTop = terminal.scrollHeight;
  }

  function humanizeLog(msg) {
    return msg
      .replace(/^\[OK\]\s*/,    '')
      .replace(/^\[WARN\]\s*/, 'WARNING: ')
      .replace(/^\[ERR\]\s*/,  'ERROR: ')
      .replace(/^\[INFO\]\s*/, '')
      .replace(/^\[HISTORIAL\]\s*/, '[hist] ')
      .replace(/^\[correlate\]\s*/i, '')
      .replace(/^auto-limpieza Docker:\s*/i, 'disk cleanup: ')
      .replace(/^recopilando inteligencia CVE de /i, 'intel: ')
      .replace(/^inteligencia CVE:\s*/i, 'intel: ')
      .replace(/^intentando verificacion DINAMICA GENERICA\b.*/, 'starting dynamic verification...')
      .replace(/^intentando obtener el codigo real\s*/i, 'fetching source: ')
      .replace(/^desmontando el laboratorio generico.*/, 'tearing down lab container')
      .replace(/^construyendo y arrancando el objetivo.*/, 'docker build + run...')
      .replace(/^esperando a que el objetivo responda HTTP.*/, 'waiting for HTTP...');
  }

  // ── result rendering ──────────────────────────────────────────────────────
  function renderResult(d) {
    // verdict
    const vEl = $('verdict');
    if (d.verified) {
      vEl.className = 'verdict-ok';
      vEl.textContent = 'CONFIRMED — ' + d.cve_id;
    } else {
      vEl.className = 'verdict-fail';
      vEl.textContent = 'NOT CONFIRMED — ' + d.cve_id;
    }
    vEl.style.display = 'flex';

    setStatus(d.verified ? 'ok' : 'fail',
      d.verified ? `CONFIRMED: ${d.cve_id}` : `NOT CONFIRMED: ${d.cve_id}`);

    // CVE info panel
    renderCveInfo(d);

    // evidence
    renderEvidence(d.verified_evidence || {}, d.evidence || {});

    // HTTP requests
    renderHttp(d.evidence || {});

    // screenshots + done panel
    showDonePanel(d);

    // exploit PoC panel (shown when verified=true and exploit_poc is populated)
    renderExploitPoc(d.exploit_poc || {}, d);

    // keep hidden evidence/report/binary data for export
    renderEvidence(d.verified_evidence || {}, d.evidence || {});
    renderHttp(d.evidence || {});
    renderScreenshots(d.evidence || {});
    buildReport(d);
    renderBinary(d);

    // stop phase tracker
    $('phase-tracker').style.display = 'none';
  }

  function buildPocFromEvidence(d) {
    const ve = d.verified_evidence || {};
    const ep = ve.endpoint || '';
    const metodo = (ve.metodo || 'GET').toUpperCase();
    const param = ve.sqli_param || ve.path_param || '';
    const payload = ve.payload_ganador || '';
    const target = 'http://TARGET';
    if (!ep) return {};

    let curl = '';
    let python = '';
    let http = '';
    const technique = ve.tecnica || ve.estrategia || (ve.sqli_param ? 'sqli' : ve.path_param ? 'path-traversal' : ve.bypass_header ? 'header-bypass' : 'generic');
    const fullUrl = target + ep;

    if (ve.mysql_version_extraida && ve.sqli_param) {
      // WordPress SQLi (error-based or union)
      const user = ve.login_bajo_privilegio || '';
      const pass = ve.login_bajo_privilegio_password || '';
      const auth = user ? `\n# 1. Authenticate\ncurl -s -c /tmp/jar.txt -b 'wordpress_test_cookie=WP+Cookie+check' \\\n  -X POST '${target}/wp-login.php' \\\n  --data-urlencode 'log=${user}' \\\n  --data-urlencode 'pwd=${pass}' \\\n  --data-urlencode 'wp-submit=Log In' \\\n  --data-urlencode 'testcookie=1' \\\n  -D /tmp/hdr.txt >/dev/null\n\n# 2. ` : '';
      const cookie = user ? '\\\n  -b /tmp/jar.txt ' : '';
      if (metodo === 'GET') {
        curl = `${auth}Trigger SQLi\ncurl -v ${cookie}'${fullUrl}?${param}=${encodeURIComponent(payload)}'`;
        http = `GET ${ep}?${param}=${encodeURIComponent(payload)} HTTP/1.1\nHost: TARGET\n`;
      } else {
        curl = `${auth}Trigger SQLi\ncurl -v ${cookie}-X POST '${fullUrl}' \\\n  --data-urlencode '${param}=${payload}'`;
        http = `POST ${ep} HTTP/1.1\nHost: TARGET\nContent-Type: application/x-www-form-urlencoded\n\n${param}=${encodeURIComponent(payload)}`;
      }
      python = `import requests\n\nsession = requests.Session()\n${user ? `session.post('${target}/wp-login.php', data={'log': '${user}', 'pwd': '${pass}', 'wp-submit': 'Log In', 'testcookie': '1'}, cookies={'wordpress_test_cookie': 'WP+Cookie+check'})\n\n` : ''}r = session.${metodo === 'GET' ? 'get' : 'post'}(\n    '${fullUrl}',\n    ${metodo === 'GET' ? `params={'${param}': '${payload.replace(/'/g, "\\'")}'}` : `data={'${param}': '${payload.replace(/'/g, "\\'")}'}`}\n)\nprint(r.text[:500])`;
    } else if (ve.tiempo_base_mediana_s && ve.sqli_param) {
      // Generic blind SQLi
      if (metodo === 'GET') {
        curl = `curl -v '${fullUrl}?${param}=${encodeURIComponent(payload)}'`;
        http = `GET ${ep}?${param}=${encodeURIComponent(payload)} HTTP/1.1\nHost: TARGET\n`;
      } else {
        curl = `curl -v -X POST '${fullUrl}' \\\n  --data-urlencode '${param}=${payload}'`;
        http = `POST ${ep} HTTP/1.1\nHost: TARGET\nContent-Type: application/x-www-form-urlencoded\n\n${param}=${encodeURIComponent(payload)}`;
      }
      python = `import requests\nr = requests.${metodo.toLowerCase()}(\n    '${fullUrl}',\n    ${metodo === 'GET' ? `params={'${param}': '${payload.replace(/'/g, "\\'")}'}` : `data={'${param}': '${payload.replace(/'/g, "\\'")}'}`}\n)\nprint(r.elapsed.total_seconds(), r.status_code)`;
    } else if (ve.path_param || ve.canary_path) {
      // Path traversal / LFI
      curl = `curl -v '${fullUrl}?${param}=${encodeURIComponent(payload)}'`;
      http = `GET ${ep}?${param}=${encodeURIComponent(payload)} HTTP/1.1\nHost: TARGET\n`;
      python = `import requests\nr = requests.get('${fullUrl}', params={'${param}': '${payload.replace(/'/g, "\\'")}'})\nprint(r.text[:500])`;
    } else if (ve.bypass_header && ve.bypass_value) {
      // Header bypass
      curl = `curl -v -X ${metodo} '${fullUrl}' \\\n  -H '${ve.bypass_header}: ${ve.bypass_value}'`;
      http = `${metodo} ${ep} HTTP/1.1\nHost: TARGET\n${ve.bypass_header}: ${ve.bypass_value}\n`;
      python = `import requests\nr = requests.${metodo.toLowerCase()}(\n    '${fullUrl}',\n    headers={'${ve.bypass_header}': '${ve.bypass_value}'}\n)\nprint(r.status_code, r.text[:200])`;
    } else if (ve.page_url && ve.marker) {
      // XSS
      curl = `# Trigger XSS (requires browser — see screenshot in evidence)\n# Marker: ${ve.marker}\ncurl -v '${ve.page_url.replace('http://TARGET', fullUrl)}'`;
      http = `GET ${ep} HTTP/1.1\nHost: TARGET\n`;
      python = `# XSS marker: ${ve.marker}\nimport requests\nr = requests.get('${ve.page_url.replace('http://TARGET', fullUrl)}')\nprint('${ve.marker}' in r.text)`;
    } else {
      curl = `curl -v -X ${metodo} '${fullUrl}'`;
      http = `${metodo} ${ep} HTTP/1.1\nHost: TARGET\n`;
      python = `import requests\nprint(requests.${metodo.toLowerCase()}('${fullUrl}').status_code)`;
    }

    return {
      curl: curl || '',
      python: python || '',
      http: http || '',
      technique,
      description: `Auto-generated PoC — replace TARGET with the real host. Payload verified in isolated lab.`
    };
  }

  function renderExploitPoc(poc, d) {
    // PoC is in the HTML informe — not shown in web UI
    const el = $('exploit-poc-panel');
    if (el) { el.style.display = 'none'; el.innerHTML = ''; }
    return;
    const tab = (k, label, active) =>
      `<button class="poc-tab${active?' poc-tab-active':''}" data-poc="${k}">${escHtml(label)}</button>`;
    const pre = (content) =>
      `<pre class="poc-code">${escHtml(content)}</pre>`;
    el.innerHTML = `
      <div class="poc-header" style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <div>
          <span class="poc-title">PoC — ${escHtml(poc.technique || 'exploit')}</span>
          <span class="poc-desc">${escHtml(poc.description || '')}</span>
        </div>
        <button id="poc-copy-btn" style="background:rgba(0,230,118,.12);border:1px solid rgba(0,230,118,.35);border-radius:4px;color:var(--green);font-size:10px;padding:3px 10px;cursor:pointer;font-family:var(--sans);font-weight:600;white-space:nowrap">Copy curl</button>
      </div>
      <div class="poc-tabs">
        ${tab('curl','curl',true)}${tab('python','Python',false)}${tab('http','HTTP raw',false)}
      </div>
      <div class="poc-body">
        <div class="poc-pane" id="poc-pane-curl">${pre(poc.curl||'')}</div>
        <div class="poc-pane" id="poc-pane-python" style="display:none">${pre(poc.python||'')}</div>
        <div class="poc-pane" id="poc-pane-http" style="display:none">${pre(poc.http||'')}</div>
      </div>`;
    el.style.display = 'block';

    // Copy button — copies the active pane's content
    let _activePoc = 'curl';
    const pocContents = {curl: poc.curl||'', python: poc.python||'', http: poc.http||''};
    const copyBtn = el.querySelector('#poc-copy-btn');
    if (copyBtn) {
      copyBtn.addEventListener('click', async () => {
        const txt = pocContents[_activePoc] || poc.curl || '';
        try { await navigator.clipboard.writeText(txt); } catch(e) {
          const ta = document.createElement('textarea');
          ta.value = txt; document.body.appendChild(ta); ta.select(); document.execCommand('copy'); ta.remove();
        }
        const orig = copyBtn.textContent;
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.textContent = orig; }, 1500);
      });
    }

    el.querySelectorAll('.poc-tab').forEach(btn => {
      btn.addEventListener('click', () => {
        const k = btn.dataset.poc;
        _activePoc = k;
        if (copyBtn) copyBtn.textContent = `Copy ${k}`;
        el.querySelectorAll('.poc-tab').forEach(b => b.classList.remove('poc-tab-active'));
        btn.classList.add('poc-tab-active');
        el.querySelectorAll('.poc-pane').forEach(p => p.style.display = 'none');
        const pane = $('poc-pane-' + k); if (pane) pane.style.display = 'block';
      });
    });
  }

  function showDonePanel(d) {
    const panel = $('done-panel');
    const ok = !!d.verified;
    const elapsed = d.elapsed ? (' · ' + Math.round(d.elapsed) + 's') : '';
    const icon = ok
      ? `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`
      : `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`;
    const subline = ok
      ? (d.cve_id || '') + escHtml(elapsed) + ' · Vulnerabilidad reproducida en lab aislado'
      : (d.cve_id || '') + escHtml(elapsed) + ' · No reproducido dinámicamente';

    panel.innerHTML = `
      <div class="done-banner ${ok ? 'done-banner-ok' : 'done-banner-fail'}">
        ${icon}
        <div class="done-banner-msg">binOracle ha terminado — Informe hecho<br><span style="font-weight:400;font-size:11px;opacity:.75">${subline}</span></div>
      </div>`;

    panel.classList.add('visible');
  }

  function renderCveInfo(d) {
    const panel = $('cve-info-panel');
    if (!d.description && !d.cvss_score && !d.vuln_class && !d.affected_version && !d.poc_source) {
      panel.style.display = 'none';
      return;
    }
    const score = d.cvss_score;
    let scoreCls = '';
    if (score >= 9) scoreCls = 'cvss-crit';
    else if (score >= 7) scoreCls = 'cvss-high';
    else if (score >= 4) scoreCls = 'cvss-med';
    else if (score > 0) scoreCls = 'cvss-low';

    const chips = [];
    if (score) chips.push(`<span class="cve-info-chip ${scoreCls}">CVSS <b>${score.toFixed(1)}</b>${d.cvss_severity ? ' · ' + escHtml(d.cvss_severity.toUpperCase()) : ''}</span>`);
    if (d.vuln_class) chips.push(`<span class="cve-info-chip">Class <b>${escHtml(d.vuln_class.toUpperCase())}</b></span>`);
    if (d.affected_version) chips.push(`<span class="cve-info-chip">Affected <b>${escHtml(d.affected_version)}</b></span>`);
    if (d.published) chips.push(`<span class="cve-info-chip">Published <b>${escHtml(d.published.slice(0,10))}</b></span>`);
    // Confidence badge
    const conf = d.confidence || 'none';
    if (conf && conf !== 'none') {
      const confColors = {confirmed:'var(--green)',probable:'var(--cyan)',inconclusive:'var(--yellow)',not_reproducible:'var(--dim)'};
      const confColor = confColors[conf] || 'var(--dim)';
      chips.push(`<span class="cve-info-chip" style="border-color:${confColor};color:${confColor}">Confidence <b>${escHtml(conf.toUpperCase())}</b></span>`);
    }
    if (d.poc_source) chips.push(`<a class="cve-poc-link" href="${escHtml(d.poc_source)}" target="_blank" rel="noopener">PoC Source</a>`);
    // reproduce.sh download button
    if (d.reproduce_sh) {
      chips.push(`<button class="rerun-btn" id="dl-reproduce-btn" style="background:rgba(0,212,255,.12);color:var(--cyan);border-color:rgba(0,212,255,.3)">Download reproduce.sh</button>`);
    }
    chips.push(`<button class="rerun-btn" id="rerun-btn">Run Again</button>`);

    panel.innerHTML = `
      ${d.description ? `<div class="cve-info-desc">${escHtml(d.description)}</div>` : ''}
      <div class="cve-info-row">${chips.join('')}</div>
    `;
    panel.style.display = 'grid';

    const rerunBtn = document.getElementById('rerun-btn');
    if (rerunBtn) rerunBtn.addEventListener('click', () => {
      $('cve-input').value = d.cve_id;
      startRun();
    });
    const dlBtn = document.getElementById('dl-reproduce-btn');
    if (dlBtn && d.reproduce_sh) {
      dlBtn.addEventListener('click', () => {
        const blob = new Blob([d.reproduce_sh], {type: 'text/plain'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = (d.cve_id || 'reproduce') + '_reproduce.sh';
        a.click(); URL.revokeObjectURL(url);
      });
    }

    // Patch intelligence panel
    renderPatchIntel(d, panel);
    // CVE correlation panel
    renderCorrelation(d, panel);
  }

  function renderPatchIntel(d, panel) {
    const pi = d.patch_intel || {};
    const commits = pi.fix_commits || [];
    const patched = pi.patched_versions || [];
    const ranges  = pi.affected_ranges || [];
    const timeline = pi.timeline || [];
    if (!commits.length && !patched.length && !ranges.length) return;

    let html = '<div class="pi-panel"><div class="pi-title">Patch Intelligence</div>';

    if (commits.length) {
      html += '<div class="pi-section"><span class="pi-label">Fix commits</span><div class="pi-items">';
      for (const c of commits.slice(0, 5)) {
        const files = (c.files || []).slice(0, 4).join(', ') || '';
        html += `<div class="pi-item"><a href="${escHtml(c.url)}" target="_blank" rel="noopener" class="pi-link">${escHtml(c.repo)}@${escHtml((c.sha||'').slice(0,7))}</a>`;
        if (c.message) html += ` <span class="pi-msg">${escHtml(c.message.split('\\n')[0].slice(0,80))}</span>`;
        if (files) html += ` <span class="pi-files">${escHtml(files)}</span>`;
        html += '</div>';
      }
      html += '</div></div>';
    }

    if (patched.length) {
      html += `<div class="pi-section"><span class="pi-label">Patched versions</span> `;
      html += patched.slice(0, 6).map(v => `<span class="pi-ver">${escHtml(v)}</span>`).join(' ');
      html += '</div>';
    }

    if (ranges.length) {
      html += '<div class="pi-section"><span class="pi-label">Affected ranges</span><div class="pi-items">';
      for (const r of ranges.slice(0, 4)) {
        const intro = r.introduced ? '≥ ' + r.introduced : '';
        const fixed = r.fixed ? ' &lt; ' + r.fixed : '';
        html += `<div class="pi-item pi-range">[${escHtml(r.type||'')}] ${escHtml(intro)}${escHtml(fixed)}</div>`;
      }
      html += '</div></div>';
    }

    if ((pi.sources||[]).length) {
      html += `<div class="pi-sources">sources: ${escHtml((pi.sources||[]).join(' · '))}</div>`;
    }
    html += '</div>';
    panel.insertAdjacentHTML('beforeend', html);
  }

  function renderCorrelation(d, panel) {
    const corr = d.correlation || {};
    const related = corr.related || [];
    if (!related.length) return;

    // Build a quick lookup of history (cve_id → {verified, job_id}) from the sidebar
    const histLookup = {};
    document.querySelectorAll('.hist-item').forEach(el => {
      const cid = el.dataset.cve;
      const isConf = el.querySelector('.hist-badge-conf') !== null;
      if (cid) histLookup[cid.toUpperCase()] = {verified: isConf};
    });

    function scoreLabel(cvss) {
      if (!cvss) return {label:'N/A', col:'var(--dim)', cls:'badge-na'};
      if (cvss >= 9)  return {label: cvss.toFixed(1)+' CRITICAL', col:'var(--red)',    cls:'badge-crit'};
      if (cvss >= 7)  return {label: cvss.toFixed(1)+' HIGH',     col:'#f97316',       cls:'badge-high'};
      if (cvss >= 4)  return {label: cvss.toFixed(1)+' MEDIUM',   col:'var(--yellow)', cls:'badge-med'};
      return             {label: cvss.toFixed(1)+' LOW',           col:'var(--dim)',    cls:'badge-low'};
    }

    function relIcon(rel) {
      if (!rel) return '';
      if (rel.includes('component')) return '&#9632;';  // same component
      if (rel.includes('cwe'))       return '&#9650;';  // same weakness class
      if (rel.includes('vendor'))    return '&#9679;';  // same vendor
      return '&#9670;';
    }

    const panelId = 'corr-panel-' + Date.now();
    const gridId  = 'corr-grid-' + Date.now();

    let html = `<div class="pi-panel corr-panel" id="${panelId}">
      <button class="corr-toggle-btn" onclick="
        const g=document.getElementById('${gridId}');
        const btn=this;
        const open=g.style.display!=='none';
        g.style.display=open?'none':'';
        btn.querySelector('.corr-toggle-arrow').textContent=open?'▸':'▾';
      ">
        <span class="corr-toggle-arrow">▸</span>
        <span class="pi-title-inline">Related CVEs (${related.length}) — ${escHtml(corr.component || 'same component')}</span>
        <span class="corr-hint">click to expand · select any to investigate</span>
      </button>
      <div class="corr-grid" id="${gridId}" style="display:none">`;

    for (const c of related.slice(0, 12)) {
      const sc = scoreLabel(c.cvss);
      const hist = histLookup[(c.cve_id||'').toUpperCase()];
      const histBadge = hist ? (hist.verified
        ? '<span class="corr-hist-badge corr-hist-conf">CONF</span>'
        : '<span class="corr-hist-badge corr-hist-fail">tested</span>')
        : '';
      const fullDesc = (c.desc || '').trim();
      const uid = 'corr-' + c.cve_id.replace(/[^a-z0-9]/gi,'');
      html += `
        <div class="corr-row" id="${uid}-row" onclick="
          const body=document.getElementById('${uid}-body');
          const arrow=document.getElementById('${uid}-arrow');
          const open=body.style.display!=='none';
          body.style.display=open?'none':'block';
          arrow.textContent=open?'▸':'▾';
          document.getElementById('${uid}-row').classList.toggle('corr-row-open',!open);
        ">
          <div class="corr-row-top">
            <span class="corr-row-arrow" id="${uid}-arrow">▸</span>
            <span class="pi-cve-id corr-cve-id">${escHtml(c.cve_id)}</span>
            <span class="corr-score-badge" style="color:${sc.col}">${sc.label}</span>
            <span class="corr-rel-tag">${relIcon(c.relation)} ${escHtml(c.relation||'')}</span>
            ${histBadge}
            <button class="corr-investigate-btn" onclick="event.stopPropagation();investigateRelated(${JSON.stringify(c.cve_id)})">Investigate →</button>
          </div>
          <div class="corr-desc-body" id="${uid}-body" style="display:none">${escHtml(fullDesc)}</div>
        </div>`;
    }
    html += '</div></div>';
    panel.insertAdjacentHTML('beforeend', html);
  }

  // ── professional report builder ──────────────────────────────────────────
  function buildReport(d) {
    const ev = d.evidence || {};
    const ve = d.verified_evidence || {};
    const shots = ev.screenshots || [];
    const now = new Date().toISOString().slice(0,10);

    // Key evidence values for the technical findings section
    const techFields = [
      ['Winning Payload',     ve.payload_ganador],
      ['Strategy',            ve.estrategia],
      ['Baseline Response',   ve.tiempo_base_mediana_s != null ? ve.tiempo_base_mediana_s + 's' : null],
      ['Delayed Response 1',  ve.tiempo_1_ganador_s != null ? ve.tiempo_1_ganador_s + 's' : null],
      ['Delayed Response 2',  ve.tiempo_2_ganador_s != null ? ve.tiempo_2_ganador_s + 's' : null],
      ['Container',           ve.contenedor],
      // RCE impact — id/whoami/uname from any verifier
      ['$ id',      ve.rce_id_output    || ev.rce_id_output    || null],
      ['$ whoami',  ve.rce_whoami_output|| ev.rce_whoami_output|| null],
      ['$ uname -a',ve.rce_uname_output || ev.rce_uname_output || null],
    ];
    const skip = new Set(['screenshots','http_log','http_requests','nonce_scraping_diagnostico',
                          'laboratorio_vivo','parametros_resueltos_con_valor_real']);
    for (const [k, v] of Object.entries(ev)) {
      if (!skip.has(k) && v != null && typeof v !== 'object')
        techFields.push([k.replace(/_/g,' '), String(v)]);
    }
    const techCards = techFields.filter(([,v]) => v != null);

    // Build investigation steps from phases collected during streaming.
    // If _logPhases is empty (fast run loaded from history), rebuild from raw logs.
    let phases = _logPhases;
    if (!phases.length && d.logs && d.logs.length) {
      phases = [];
      let cur = null;
      for (const entry of d.logs) {
        const isSep = entry.msg.startsWith('──') || entry.msg.startsWith('╠') || entry.msg.startsWith('╚');
        if (isSep && entry.msg.includes('──')) {
          cur = {name: entry.msg, label: translatePhase(entry.msg), entries: []};
          phases.push(cur);
        } else if (cur) {
          cur.entries.push(entry);
        }
      }
    }
    const stepItems = phases.map((ph, i) => {
      const best = ph.entries.find(e => e.msg.startsWith('[OK]'))
                || ph.entries.find(e => e.msg.startsWith('[WARN]'))
                || ph.entries[ph.entries.length - 1]
                || {msg: ''};
      return {num: i + 1, label: ph.label, detail: humanizeLog(best.msg)};
    });

    const verdictCls = d.verified ? 'report-verdict-ok' : 'report-verdict-fail';
    const verdictTxt = d.verified
      ? 'CONFIRMED — vulnerability reproduced in isolated lab'
      : 'NOT CONFIRMED — dynamic reproduction did not succeed';

    const shotsHtml = shots.map((s, i) => {
      const src   = _shotImgSrc(s, i);
      if (!src) return '';
      const label = _shotLabel(s, i);
      return `<div class="report-shot">
        <div class="report-shot-label">${escHtml(label)}</div>
        <img src="${src}" alt="${escHtml(label)}" loading="lazy">
      </div>`;
    }).join('');

    const techHtml = techCards.map(([label, val]) => `
      <div class="report-ev-card">
        <div class="report-ev-label">${escHtml(label)}</div>
        <div class="report-ev-val">${escHtml(String(val))}</div>
      </div>`).join('');

    const stepsHtml = stepItems.map(s => `
      <div class="report-step">
        <div class="report-step-num">${s.num}</div>
        <div class="report-step-content">
          <h4>${escHtml(s.label)}</h4>
          <p>${escHtml(s.detail)}</p>
        </div>
      </div>`).join('');

    // CVE metadata for report
    const rScore = d.cvss_score;
    let rScoreColor = '#888';
    if (rScore >= 9) rScoreColor = '#ff4444';
    else if (rScore >= 7) rScoreColor = '#ff9e2c';
    else if (rScore >= 4) rScoreColor = '#ffd700';
    else if (rScore > 0) rScoreColor = '#00e676';
    const metaChips = [];
    if (rScore) metaChips.push(`<span style="font-family:monospace;font-size:11px;font-weight:700;color:${rScoreColor};padding:2px 8px;border:1px solid ${rScoreColor}44;border-radius:3px;background:${rScoreColor}11">CVSS ${rScore.toFixed(1)}${d.cvss_severity ? ' · ' + d.cvss_severity.toUpperCase() : ''}</span>`);
    if (d.vuln_class) metaChips.push(`<span style="font-family:monospace;font-size:11px;padding:2px 8px;border:1px solid #333;border-radius:3px;background:#1a1a2a;color:#aaa">${escHtml(d.vuln_class.toUpperCase())}</span>`);
    if (d.affected_version) metaChips.push(`<span style="font-family:monospace;font-size:11px;padding:2px 8px;border:1px solid #333;border-radius:3px;background:#1a1a2a;color:#aaa">Affected: ${escHtml(d.affected_version)}</span>`);
    if (d.published) metaChips.push(`<span style="font-family:monospace;font-size:11px;padding:2px 8px;border:1px solid #333;border-radius:3px;background:#1a1a2a;color:#aaa">${escHtml(d.published.slice(0,10))}</span>`);
    const metaHtml = metaChips.length ? `<div style="display:flex;flex-wrap:wrap;gap:6px;margin-top:8px">${metaChips.join('')}</div>` : '';
    const descHtml = d.description ? `<div style="margin-top:10px;font-size:12px;color:#aaa;line-height:1.6;border-top:1px solid #222;padding-top:10px">${escHtml(d.description)}</div>` : '';

    $('report-content').innerHTML = `
      <div class="report-wrap">
        <div class="report-header">
          <img src="/static/logo.png" alt="bin0racle">
          <div class="report-header-text">
            <h1>${escHtml(d.cve_id)} — Verification Report</h1>
            <div class="rh-meta">bin0racle Autonomous Exploit Development · ${now} · @beafn28</div>
            <div class="rh-meta ${verdictCls}" style="margin-top:6px;font-weight:600">${verdictTxt}</div>
            ${metaHtml}
            ${descHtml}
          </div>
        </div>

        ${stepsHtml ? `<div class="report-section">
          <div class="report-section-title">Investigation Steps</div>
          <div class="report-section-body">${stepsHtml}</div>
        </div>` : ''}

        ${techCards.length ? `<div class="report-section">
          <div class="report-section-title">Technical Evidence</div>
          <div class="report-section-body">
            <div class="report-evidence-grid">${techHtml}</div>
          </div>
        </div>` : ''}

        ${shots.length ? `<div class="report-section">
          <div class="report-section-title">Screenshots</div>
          <div class="report-section-body">
            <div class="report-shots">${shotsHtml}</div>
          </div>
        </div>` : ''}

        ${(()=>{
          const reqs = ev.http_requests || ev.http_log || [];
          if (!reqs.length) return '';
          const reqHtml = reqs.slice(0,5).map(r => {
            const method = (r.method||'POST').toUpperCase();
            const url = r.url||r.endpoint||'';
            const status = r.status||r.status_code||'';
            const body = r.body||r.payload||'';
            const resp = r.response||'';
            return `<div style="margin-bottom:10px">
              <div style="font-family:var(--mono);font-size:11px;background:rgba(0,0,0,.2);border:1px solid var(--border);border-radius:4px;padding:6px 10px;color:var(--text)">
                <span style="color:var(--orange);font-weight:600">${escHtml(method)}</span> ${escHtml(url)}${status ? ` <span style="color:var(--green)">${escHtml(String(status))}</span>` : ''}
              </div>
              ${body ? `<div style="font-family:var(--mono);font-size:11px;background:rgba(0,0,0,.12);border:1px solid var(--border);border-top:none;border-radius:0 0 4px 4px;padding:6px 10px;color:var(--dim)">${escHtml(String(body).slice(0,300))}</div>` : ''}
            </div>`;
          }).join('');
          return `<div class="report-section">
            <div class="report-section-title">HTTP Evidence</div>
            <div class="report-section-body">${reqHtml}</div>
          </div>`;
        })()}

        <div class="report-section">
          <div class="report-section-title">Conclusion</div>
          <div class="report-section-body">
            <p style="font-size:13px;line-height:1.7;color:var(--text)">
              ${d.verified
                ? `The vulnerability <strong>${escHtml(d.cve_id)}</strong> was successfully reproduced in an isolated lab environment. The evidence above confirms that the described attack vector is exploitable under the documented conditions. Detailed reproduction steps and proof-of-concept payloads are included in this report.`
                : `Dynamic reproduction of <strong>${escHtml(d.cve_id)}</strong> was attempted but could not be confirmed in the automated lab. This may indicate that the lab conditions do not fully match the target environment, that additional configuration is required, or that the vulnerability requires manual interaction. The investigation steps and collected data above provide context for further manual testing.`
              }
            </p>
          </div>
        </div>
      </div>`;
  }

  function renderEvidence(ve, ev) {
    const container = $('evidence-content');
    const cards = [];

    // verified_evidence fields
    const veFields = {
      payload_ganador: 'Winning payload',
      estrategia: 'Strategy',
      tiempo_base_mediana_s: 'Baseline (median)',
      tiempo_1_ganador_s: 'Response 1',
      tiempo_2_ganador_s: 'Response 2',
      contenedor: 'Container',
    };
    // RCE impact fields — shown first if present (from either ve or ev)
    const rceFields = [
      ['rce_id_output',    '$ id'],
      ['rce_whoami_output','$ whoami'],
      ['rce_uname_output', '$ uname -a'],
    ];
    for (const [k, label] of rceFields) {
      const val = ve[k] || ev[k];
      if (val) cards.push([label, val]);
    }
    for (const [k, label] of Object.entries(veFields)) {
      if (ve[k]) cards.push([label, ve[k]]);
    }

    // key evidence dict entries (non-screenshots, non-HTTP)
    const skip = new Set(['screenshots', 'http_log', 'http_requests',
                          'nonce_scraping_diagnostico', 'laboratorio_vivo']);
    for (const [k, v] of Object.entries(ev)) {
      if (skip.has(k)) continue;
      if (typeof v === 'object') {
        cards.push([k.replace(/_/g,' '), JSON.stringify(v, null, 2)]);
      } else {
        cards.push([k.replace(/_/g,' '), String(v)]);
      }
    }

    if (cards.length === 0) {
      container.innerHTML = '<div class="empty-msg">No evidence keys found</div>';
      return;
    }
    container.innerHTML = cards.map(([label, val]) => {
      const id = 'cp-' + Math.random().toString(36).slice(2);
      return `<div class="ev-card">
        <div class="ev-card-head">${escHtml(label)}</div>
        <div class="ev-card-body">
          <span class="ev-val">${escHtml(String(val))}</span>
          <button class="copy-btn" data-val="${escHtml(String(val))}" data-id="${id}" id="${id}">COPY</button>
        </div>
      </div>`;
    }).join('');
    container.querySelectorAll('.copy-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const v = btn.dataset.val;
        navigator.clipboard.writeText(v).then(() => {
          btn.textContent = 'COPIED'; btn.classList.add('copied');
          setTimeout(() => { btn.textContent = 'COPY'; btn.classList.remove('copied'); }, 1500);
        }).catch(() => {
          const sel = document.createElement('textarea');
          sel.value = v; document.body.appendChild(sel);
          sel.select(); document.execCommand('copy');
          document.body.removeChild(sel);
          btn.textContent = 'COPIED'; btn.classList.add('copied');
          setTimeout(() => { btn.textContent = 'COPY'; btn.classList.remove('copied'); }, 1500);
        });
      });
    });
  }

  function renderHttp(ev) {
    const container = $('http-content');
    const reqs = ev.http_requests || ev.http_log || [];
    if (!reqs.length) {
      container.innerHTML = '';
      return;
    }
    // Show HTTP requests as a section inside the Evidence tab
    const header = `<div class="ev-card-head" style="background:rgba(255,158,44,.08);color:var(--orange);padding:7px 12px;font-size:10px;font-weight:700;letter-spacing:.08em;border:1px solid var(--border);border-bottom:none;border-radius:6px 6px 0 0;margin-top:8px">HTTP REQUESTS</div>`;
    const rows = reqs.map(r => {
      const method = (r.method || 'POST').toUpperCase();
      const url    = r.url || r.endpoint || '';
      const status = r.status || r.status_code || '';
      const body   = r.body || r.payload || '';
      const resp   = r.response || '';
      const sCls   = status ? ('http-status-' + String(status)[0]) : '';
      return `
        <div class="http-entry">
          <div class="http-line">
            <span class="http-method">${escHtml(method)}</span>
            ${escHtml(url)}
            ${status ? `<span class="${sCls}" style="margin-left:8px">${escHtml(String(status))}</span>` : ''}
          </div>
          ${body ? `<div class="http-line" style="color:var(--dim);margin-top:4px">${escHtml(body)}</div>` : ''}
          ${resp ? `<div class="http-line" style="color:var(--dim)">${escHtml(String(resp).slice(0,200))}</div>` : ''}
        </div>`;
    }).join('');
    container.innerHTML = header + `<div style="border:1px solid var(--border);border-radius:0 0 6px 6px;padding:8px 12px">${rows}</div>`;
  }

  function renderBinary(d) {
    const ev = d.evidence || {};
    const binaryKeys = ['binary_analysis','static_analysis','decompilation',
                        'native_analysis','android_analysis','strings_analysis',
                        'checksec','disassembly','jadx_output','ghidra_output'];
    const findings = [];
    for (const k of binaryKeys) {
      if (ev[k]) findings.push([k.replace(/_/g,' '), ev[k]]);
    }
    // also collect any log lines that look binary-related
    const binPatterns = /disasm|decompil|jadx|ghidra|objdump|checksec|strings|native|\.so\b|\.apk\b|\.dex\b|reversing|IDA|radare|r2\b|firmware/i;
    const binLogs = (_logPhases || []).flatMap(ph =>
      ph.entries.filter(e => binPatterns.test(e.msg))
    );
    if (binLogs.length) {
      findings.push(['Reversing Log Entries', binLogs.map(e => `[${e.t}s] ${e.msg}`).join('\n')]);
    }

    if (findings.length) {
      $('binary-content').innerHTML = findings.map(([label, val]) => `
        <div class="binary-finding">
          <div class="binary-finding-head">${escHtml(label)}</div>
          <div class="binary-finding-body">${escHtml(String(val))}</div>
        </div>`).join('');
    } else {
      $('binary-content').innerHTML = '<div class="empty-msg">No binary analysis data for this CVE</div>';
    }
  }

  function _shotImgSrc(s, i) {
    if (typeof s === 'object' && s.png_b64) return 'data:image/png;base64,' + s.png_b64;
    const path = typeof s === 'string' ? s : (s.path || '');
    if (!path) return '';
    return '/api/screenshot/' + btoa(path).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
  }
  function _shotLabel(s, i) {
    if (typeof s === 'object') return s.caption_en || s.caption_es || s.label || s.title || `Screenshot ${i+1}`;
    return `Screenshot ${i+1}`;
  }

  function renderScreenshots(ev) {
    const shots = ev.screenshots || [];
    const container = $('shots-content');
    if (!shots.length) {
      container.innerHTML = '<div class="empty-msg">No screenshots captured</div>';
      return;
    }
    container.innerHTML = shots.map((s, i) => {
      const src = _shotImgSrc(s, i);
      if (!src) return '';
      const label = _shotLabel(s, i);
      return `
        <div class="shot-wrap">
          <div class="shot-label">${escHtml(label)}</div>
          <img src="${src}" alt="${escHtml(label)}" loading="lazy">
        </div>`;
    }).join('');
  }

  // ── status badge ──────────────────────────────────────────────────────────
  function setStatus(kind, text) {
    const badge = $('status-badge');
    badge.className = 'badge-' + (kind === 'running' ? 'running' : kind === 'ok' ? 'done-ok' : 'done-fail');
    badge.textContent = text;
    badge.style.display = 'inline-block';
  }

  // ── HTML download ─────────────────────────────────────────────────────────
  $('html-btn').addEventListener('click', async () => {
    if (!currentJobId) return;
    const btn = $('html-btn');
    const origHTML = btn.innerHTML;
    btn.disabled = true;
    btn.textContent = 'Generating…';
    const cveId = ($('cve-input').value.trim() || 'report').toUpperCase()
                    .replace(/[^A-Z0-9_-]/g, '_');
    try {
      const r = await fetch('/api/export-html/' + currentJobId);
      if (!r.ok) {
        const err = await r.json().catch(() => ({}));
        alert('HTML export failed: ' + (err.error || r.status));
        return;
      }
      const blob = await r.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = cveId + '_report.html';
      document.body.appendChild(a); a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 8000);
    } catch (e) {
      alert('HTML download error: ' + e);
    } finally {
      btn.disabled = false;
      btn.innerHTML = origHTML;
    }
  });

  // ── PDF download (Playwright) ──────────────────────────────────────────────
  const pdfBtn = document.getElementById('pdf-btn');
  if (pdfBtn) {
    pdfBtn.addEventListener('click', async () => {
      if (!currentJobId) return;
      const btn = pdfBtn;
      const origHTML = btn.innerHTML;
      btn.disabled = true;
      btn.textContent = 'Generating PDF…';
      const cveId = ($('cve-input').value.trim() || 'report').toUpperCase()
                      .replace(/[^A-Z0-9_-]/g, '_');
      try {
        const r = await fetch('/api/export-pdf/' + currentJobId);
        if (!r.ok) {
          const err = await r.json().catch(() => ({}));
          alert('PDF export failed: ' + (err.error || r.status));
          return;
        }
        const blob = await r.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = cveId + '_report.pdf';
        document.body.appendChild(a); a.click();
        document.body.removeChild(a);
        setTimeout(() => URL.revokeObjectURL(url), 8000);
      } catch (e) {
        alert('PDF download error: ' + e);
      } finally {
        btn.disabled = false;
        btn.innerHTML = origHTML;
      }
    });
  }

  // ── history panel ─────────────────────────────────────────────────────────
  let _historyData = [];
  let _activeHistJobId = null;

  let _histPage = 1;
  let _histPages = 1;
  let _histTotal = 0;
  let _histFilter = 'verified'; // 'all' | 'verified'

  async function loadHistory(page) {
    page = page || _histPage;
    try {
      const filter = _histFilter === 'verified' ? '&verified=1' : '';
      const r = await fetch(`/api/history?page=${page}&limit=20${filter}`);
      const data = await r.json();
      // Support both old (array) and new (object) response formats
      if (Array.isArray(data)) {
        _historyData = data;
        _histPage = 1; _histPages = 1; _histTotal = data.length;
      } else {
        _historyData = data.items || [];
        _histPage = data.page || 1;
        _histPages = data.pages || 1;
        _histTotal = data.total || 0;
      }
      renderHistoryList();
      // Badge reflects ALL verified CVEs (batch + history), not just history entries
      fetch('/api/verified-count').then(r=>r.json()).then(d=>{
        if (d.count) { $('hist-count').textContent = d.count; $('hist-count').classList.add('show'); }
      }).catch(()=>{});
    } catch(e) { console.error('loadHistory error', e); }
  }

  function renderHistoryList() {
    const list = $('hist-list');
    const pgEl = $('hist-pagination');
    const totalBadge = $('hist-total-badge');
    if (totalBadge) totalBadge.textContent = _histTotal ? `(${_histTotal} total)` : '';

    // Pagination controls
    if (_histPages > 1) {
      pgEl.style.display = '';
      $('hist-page-cur').textContent = _histPage;
      $('hist-page-total').textContent = _histPages;
      $('hist-prev').disabled = _histPage <= 1;
      $('hist-next').disabled = _histPage >= _histPages;
    } else {
      pgEl.style.display = 'none';
    }

    // Filter button label
    const filterBtn = $('hist-filter-btn');
    if (filterBtn) {
      filterBtn.textContent = _histFilter === 'verified' ? 'CONF' : 'ALL';
      filterBtn.style.color = _histFilter === 'verified' ? 'var(--green)' : 'var(--dim)';
      filterBtn.style.borderColor = _histFilter === 'verified' ? 'rgba(0,230,118,.4)' : 'var(--border)';
    }

    if (!_historyData.length) {
      list.innerHTML = `<div class="hist-empty">${_histFilter === 'verified' ? 'No verified investigations' : 'No previous investigations'}</div>`;
      return;
    }
    list.innerHTML = _historyData.map(rec => {
      const icon = rec.verified ? 'CONF' : 'FAIL';
      const iconColor = rec.verified ? 'var(--green)' : 'var(--yellow)';
      const dt = new Date(rec.created * 1000);
      const dtStr = dt.toLocaleDateString('en-GB', {month:'short',day:'numeric'})
                  + ' ' + dt.toLocaleTimeString('en-GB', {hour:'2-digit',minute:'2-digit'});
      const elapsed = rec.elapsed ? rec.elapsed.toFixed(1) + 's' : '';
      const isActive = rec.job_id === _activeHistJobId ? ' active' : '';
      const iconBg = rec.verified ? 'rgba(0,230,118,.15)' : 'rgba(255,210,0,.12)';
      const iconBorder = rec.verified ? 'rgba(0,230,118,.35)' : 'rgba(255,210,0,.3)';
      return `<div class="hist-item${isActive}" data-jid="${escHtml(rec.job_id)}" data-cve="${escHtml(rec.cve_id)}">
        <span class="hist-icon" style="color:${iconColor};background:${iconBg};border:1px solid ${iconBorder}">${icon}</span>
        <div style="flex:1;min-width:0">
          <div class="hist-cve">${escHtml(rec.cve_id)}</div>
          <div class="hist-meta">${dtStr}${elapsed ? ' · ' + elapsed : ''}</div>
        </div>
        <button class="hist-del" title="Delete from history" aria-label="Delete ${escHtml(rec.cve_id)} from history">
          <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor">
            <path d="M6.5 1h3a.5.5 0 0 1 .5.5v1H6v-1a.5.5 0 0 1 .5-.5ZM11 2.5v-1A1.5 1.5 0 0 0 9.5 0h-3A1.5 1.5 0 0 0 5 1.5v1H2.506a.58.58 0 0 0-.01 0H1.5a.5.5 0 0 0 0 1h.538l.853 10.66A2 2 0 0 0 4.885 16h6.23a2 2 0 0 0 1.994-1.84l.853-10.66H14.5a.5.5 0 0 0 0-1h-.995a.59.59 0 0 0-.01 0H11Zm1.958 1-.846 10.58a1 1 0 0 1-.997.92h-6.23a1 1 0 0 1-.997-.92L3.042 3.5h9.916Zm-7.487 1a.5.5 0 0 1 .528.47l.5 8.5a.5.5 0 0 1-.998.06L5 5.03a.5.5 0 0 1 .47-.53Zm5.058 0a.5.5 0 0 1 .47.53l-.5 8.5a.5.5 0 1 1-.998-.06l.5-8.5a.5.5 0 0 1 .528-.47ZM8 4.5a.5.5 0 0 1 .5.5v8.5a.5.5 0 0 1-1 0V5a.5.5 0 0 1 .5-.5Z"/>
          </svg>
        </button>
      </div>`;
    }).join('');

    list.querySelectorAll('.hist-item').forEach(el => {
      el.addEventListener('click', (e) => {
        if (e.target.closest('.hist-del')) return;
        openHistoryItem(el.dataset.jid, el.dataset.cve);
      });
      el.querySelector('.hist-del').addEventListener('click', async (e) => {
        e.stopPropagation();
        const jobId = el.dataset.jid;
        try {
          const r = await fetch('/api/delete-history/' + jobId, {method: 'GET'});
          if (r.ok) {
            _historyData = _historyData.filter(x => x.job_id !== jobId);
            _histTotal = Math.max(0, _histTotal - 1);
            _histPages = Math.max(1, Math.ceil(_histTotal / 20));
            if (_histPage > _histPages) _histPage = _histPages;
            renderHistoryList();
            fetch('/api/verified-count').then(r=>r.json()).then(d=>{
              if (d.count) { $('hist-count').textContent = d.count; $('hist-count').classList.add('show'); }
            }).catch(()=>{});
          }
        } catch(err) { console.error('Delete error', err); }
      });
    });

    // Purge all FAILed
    const purgeBtn = $('hist-purge-btn');
    if (purgeBtn) {
      purgeBtn.onclick = async () => {
        purgeBtn.disabled = true;
        purgeBtn.textContent = '…';
        try {
          const r = await fetch('/api/delete-failed', {method: 'GET'});
          const d = await r.json();
          _histPage = 1;
          await loadHistory(1);
        } catch(err) { console.error('Purge error', err); }
        purgeBtn.disabled = false;
        purgeBtn.textContent = 'DEL FAIL';
      };
    }

    // Pagination buttons
    const prevBtn = $('hist-prev'), nextBtn = $('hist-next');
    if (prevBtn) prevBtn.onclick = () => { if (_histPage > 1) loadHistory(_histPage - 1); };
    if (nextBtn) nextBtn.onclick = () => { if (_histPage < _histPages) loadHistory(_histPage + 1); };

    // Filter toggle
    if (filterBtn) {
      filterBtn.onclick = () => {
        _histFilter = _histFilter === 'verified' ? 'all' : 'verified';
        _histPage = 1;
        loadHistory(1);
      };
    }
  }

  async function openHistoryItem(jobId, cveId) {
    closeHistPanel();
    _activeHistJobId = jobId;
    currentJobId = jobId;
    // Reset UI for the loaded run
    _logPhases = []; _currentPhase = null;
    $('log-terminal').innerHTML = '<div class="empty-msg">Loading from history…</div>';
    $('done-panel').className = '';
    $('done-panel').innerHTML = '';
    $('verdict').style.display = 'none';
    $('cve-input').value = cveId;
    $('html-btn').disabled = false;
    if ($('pdf-btn')) $('pdf-btn').disabled = false;

    try {
      const r = await fetch('/api/result/' + jobId);
      if (!r.ok) { alert('Could not load history item'); return; }
      const d = await r.json();

      // Replay logs
      $('log-terminal').innerHTML = '';
      (d.logs || []).forEach(entry => appendLog(entry.t, entry.msg));

      renderResult(d);
      setStatus(d.verified ? 'ok' : 'fail', d.verified ? `CONFIRMED: ${cveId}` : `NOT CONFIRMED: ${cveId}`);
    } catch (e) {
      alert('Error loading history: ' + e);
    }
    renderHistoryList();  // refresh active highlight
  }

  // ── Sidebar nav ────────────────────────────────────────────────────────────
  let _activeSb = null;

  function sbOpen(name) {
    if (_activeSb === name) { sbClose(); return; }
    _activeSb = name;
    document.querySelectorAll('.sb-btn').forEach(b => b.classList.toggle('active', b.dataset.sb === name));
    document.querySelectorAll('.sp-section').forEach(s => s.classList.remove('active'));
    const titles = {batch:'Batch',docker:'Docker',history:'History',repairs:'Repairs',reports:'Reports',dash:'Dashboard',search:'Search',docs:'Documentation'};
    const t = $('sp-title'); if (t) t.textContent = titles[name] || name;
    const sec = $('sp-' + name);
    if (sec) sec.classList.add('active');
    $('sidebar-panel').classList.add('open');
    const mainEl = document.querySelector('main');
    if (mainEl) mainEl.style.display = 'none';
    if (name === 'history') loadHistory();
    else if (name === 'docker') { _dkRefreshInterval(); loadDocker(); _dkUpdateSystem(); }
    else if (name === 'batch') { loadBatch(); if (!_btTimer) _btTimer = setInterval(loadBatch, 15000); }
    else if (name === 'repairs') openRepairsContent();
    else if (name === 'reports') loadReports();
    else if (name === 'dash') loadDash();
    else if (name === 'search') { $('srch-input')?.focus(); }
  }

  function sbClose() {
    _activeSb = null;
    document.querySelectorAll('.sb-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.sp-section').forEach(s => s.classList.remove('active'));
    $('sidebar-panel').classList.remove('open');
    const mainEl = document.querySelector('main');
    if (mainEl) mainEl.style.display = '';
    clearInterval(_dkTimer); _dkTimer = null;
    clearInterval(_btTimer); _btTimer = null;
  }

  $('sb-toggle').addEventListener('click', () => $('sidebar').classList.toggle('expanded'));
  $('sp-close').addEventListener('click', sbClose);
  document.querySelectorAll('.sb-btn').forEach(btn => {
    btn.addEventListener('click', () => sbOpen(btn.dataset.sb));
  });

  function openHistPanel() { sbOpen('history'); }
  function closeHistPanel() { sbClose(); }

  // ── Repair stats panel ────────────────────────────────────────────────────
  async function openRepairsContent() {
    // load content (was openRepairs, now fills sp-repairs section)
    try {
      const r = await fetch('/api/repair-stats');
      if (!r.ok) { console.warn('repair-stats', r.status); return; }
      const d = await r.json();
      // summary tiles
      const total = (d.total_cases || 0);
      const succ  = (d.total_succeeded || 0);
      const rate  = total > 0 ? Math.round(succ / total * 100) + '%' : '—';
      const cats  = Object.keys(d.by_category || {}).length;
      $('rs-total').textContent = total;
      $('rs-succ').textContent  = succ;
      $('rs-rate').textContent  = rate;
      $('rs-cats').textContent  = cats;
      $('rep-count').textContent = total;
      // by category
      const catEl = $('rep-by-cat');
      const byCat = d.by_category || {};
      catEl.innerHTML = Object.keys(byCat).length === 0
        ? '<div style="padding:10px 16px;color:var(--dim);font-size:11px">No data yet</div>'
        : Object.entries(byCat).map(([cat, info]) => {
            const t = info.tried || 0, s = info.succeeded || 0;
            const pct = t > 0 ? Math.round(s/t*100) : 0;
            return `<div class="rep-row">
              <div class="rep-row-cat">${escHtml(cat)}</div>
              <div class="rep-row-meta">${s}/${t} succeeded &nbsp;
                <span style="color:${pct>=70?'var(--green)':pct>=40?'var(--yellow)':'rgba(255,100,100,.8)'}">${pct}%</span>
              </div></div>`;
          }).join('');
      // recent repairs
      const recEl = $('rep-recent');
      const recent = d.recent || [];
      recEl.innerHTML = recent.length === 0
        ? '<div style="padding:10px 16px;color:var(--dim);font-size:11px">No repairs yet</div>'
        : recent.map(rep => {
            const ok = rep.outcome === 'success';
            const when = rep.when ? new Date(rep.when * 1000).toLocaleString() : '';
            return `<div class="rep-row">
              <div style="display:flex;justify-content:space-between;align-items:baseline">
                <span class="rep-row-cat">${escHtml(rep.category || '?')}</span>
                <span class="${ok ? 'rep-row-ok' : 'rep-row-fail'}">${ok ? '✓' : '✗'}</span>
              </div>
              ${rep.fix ? `<div class="rep-row-fix">${escHtml(rep.fix)}</div>` : ''}
              <div class="rep-row-meta">${escHtml(when)}</div>
            </div>`;
          }).join('');
    } catch(e) { console.error('repair-stats', e); }
  }
  function closeRepairs() { sbClose(); }

  // ── Docker panel ────────────────────────────────────────────────────────────
  let _dkTimer = null;
  let _dkOpenCards = new Set();

  function _dkRefreshInterval() {
    clearInterval(_dkTimer); _dkTimer = null;
    const ms = parseInt($('dk-interval')?.value || '10000', 10);
    if (ms > 0) _dkTimer = setInterval(() => {
      if (_activeSb === 'docker') { loadDocker(); _dkUpdateSystem(); }
    }, ms);
  }

  function loadDocker() {
    const filter = $('dk-filter')?.value?.trim() || '';
    const url = filter ? `/api/docker/status?filter=${encodeURIComponent(filter)}` : '/api/docker/status';
    fetch(url).then(r=>r.json()).then(d=>{
      const list = $('dk-containers-list');
      if (!d.daemon) { list.innerHTML='<div class="dk-empty" style="color:#f87171">Docker daemon unavailable</div>'; return; }
      const cs = d.containers;
      const running = cs.filter(c=>c.status.startsWith('Up')).length;
      const dkCount = $('dk-count');
      if (cs.length) { dkCount.textContent = running + '/' + cs.length; dkCount.classList.add('show'); }
      else { dkCount.textContent=''; dkCount.classList.remove('show'); }
      const ri = $('dk-refresh-indicator');
      if (ri) ri.textContent = `↻ ${new Date().toLocaleTimeString('es',{hour:'2-digit',minute:'2-digit',second:'2-digit'})}`;
      if (!cs.length) {
        list.innerHTML='<div class="dk-empty">No active containers</div>'; return;
      }
      list.innerHTML = cs.map(c=>{
        const up = c.status.startsWith('Up');
        const isOpen = _dkOpenCards.has(c.name);
        return `<div class="dk-card${isOpen?' open':''}" data-ctr="${escHtml(c.name)}">
          <div class="dk-card-head">
            <span class="dk-chevron">▶</span>
            <span class="dk-card-name" title="${escHtml(c.image)}">${escHtml(c.name)}</span>
            <span class="dk-status ${up?'up':'ex'}">${escHtml(c.status.split('(')[0].trim())}</span>
          </div>
          <div class="dk-card-body">
            <div class="dk-card-meta">${escHtml(c.image)}</div>
            <div class="dk-card-actions">
              <button class="dk-btn" data-action="stop">Stop</button>
              <button class="dk-btn" data-action="kill">Kill</button>
              <button class="dk-btn logs" data-action="logs">Logs</button>
            </div>
            <pre class="dk-log-box" id="dk-log-${escHtml(c.name)}" style="display:none"></pre>
          </div>
        </div>`;
      }).join('');
      list.querySelectorAll('.dk-card').forEach(card => {
        const name = card.dataset.ctr;
        card.querySelector('.dk-card-head').addEventListener('click', (e) => {
          if (e.target.closest('button')) return;
          card.classList.toggle('open');
          if (card.classList.contains('open')) _dkOpenCards.add(name);
          else _dkOpenCards.delete(name);
        });
        card.querySelectorAll('button[data-action]').forEach(btn => {
          btn.addEventListener('click', () => {
            const act = btn.dataset.action;
            if (act === 'logs') _dkShowLogs(name, card);
            else _dkAction({action: act, container: name});
          });
        });
      });
    }).catch(()=>{
      const list = $('dk-containers-list');
      if (list) list.innerHTML='<div class="dk-empty" style="color:#f87171">Docker unreachable</div>';
    });
  }

  function _dkShowLogs(name, card) {
    const lines = parseInt($('dk-log-lines')?.value || '100', 10);
    const logBox = card.querySelector('.dk-log-box');
    if (!logBox) return;
    logBox.textContent = 'Loading…';
    logBox.style.display = 'block';
    card.classList.add('open');
    _dkOpenCards.add(name);
    fetch('/api/docker/action', {method:'POST', headers:{'Content-Type':'application/json'},
      body:JSON.stringify({action:'logs', container: name, lines})})
      .then(r=>r.json()).then(d=>{
        logBox.textContent = d.output || '(empty)';
        logBox.scrollTop = logBox.scrollHeight;
      }).catch(()=>{ logBox.textContent = 'Error fetching logs'; });
  }

  function _dkAction(payload) {
    fetch('/api/docker/action', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)})
      .then(r=>r.json()).then(()=>{ setTimeout(loadDocker, 500); })
      .catch(()=>{});
  }

  function _dkUpdateSystem() {
    fetch('/api/docker/status').then(r=>r.json()).then(d=>{
      const di = $('dk-disk-info');
      if (di) di.textContent = d.disk || '—';
    }).catch(()=>{});
  }

  // tabs
  document.querySelectorAll('.dk-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.dk-tab').forEach(t=>t.classList.remove('active'));
      document.querySelectorAll('.dk-tabpane').forEach(p=>p.classList.remove('active'));
      tab.classList.add('active');
      $('dk-tab-' + tab.dataset.tab)?.classList.add('active');
    });
  });

  $('dk-stop-all').addEventListener('click', () => _dkAction({action:'stop_all'}));
  $('dk-prune').addEventListener('click', () => _dkAction({action:'prune'}));
  $('dk-prune-imgs').addEventListener('click', () => _dkAction({action:'prune_images'}));
  $('dk-interval')?.addEventListener('change', _dkRefreshInterval);

  // ── Batch monitor panel ───────────────────────────────────────────────────
  let _btTimer = null;
  let _btFilter = 'all';
  let _btData = null;

  function loadBatch() {
    fetch('/api/batch/status').then(r => r.json()).then(d => {
      _btData = d;
      $('bt-rate').textContent = d.total ? `${d.verified}/${d.total} (${d.rate}%)` : '—';
      $('bt-n-ok').textContent = d.verified;
      $('bt-n-fail').textContent = d.not_verified;
      $('bt-n-pend').textContent = d.pending;
      const ind = $('bt-refresh-ind');
      if (ind) ind.textContent = new Date().toLocaleTimeString('es', {hour:'2-digit',minute:'2-digit',second:'2-digit'});
      const btc = $('bt-count');
      if (d.total) { btc.textContent = `${d.verified}/${d.total}`; btc.classList.add('show'); }
      else { btc.textContent = ''; btc.classList.remove('show'); }
      renderBatchList(d.cves);
    }).catch(() => {
      $('bt-list').innerHTML = '<div style="padding:16px;color:#f87171;font-size:12px">Error loading batch status</div>';
    });
  }

  function renderBatchList(cves) {
    const list = $('bt-list');
    if (!cves || !cves.length) {
      list.innerHTML = '<div style="padding:16px;color:var(--dim);font-size:12px">Sin CVEs en batch reports</div>'; return;
    }
    let filtered = cves;
    if (_btFilter === 'ok') filtered = cves.filter(c => c.verdict === 'VERIFIED');
    else if (_btFilter === 'fail') filtered = cves.filter(c => c.verdict === 'NOT_VERIFIED');
    else if (_btFilter === 'pend') filtered = cves.filter(c => !c.verdict);
    list.innerHTML = filtered.map(c => {
      const v = c.verdict;
      const vc = v === 'VERIFIED' ? 'ok' : v === 'NOT_VERIFIED' ? 'fail' : 'pend';
      const vt = v || 'pending';
      return `<div class="bt-row" data-cve="${escHtml(c.cve_id)}" title="Click para editar">
        <span class="bt-cve">${escHtml(c.cve_id)}</span>
        <span class="bt-vc" title="${escHtml(c.vuln_class)}">${escHtml(c.vuln_class || c.cms || '—')}</span>
        <span class="bt-verdict ${vc}">${escHtml(vt)}</span>
      </div>`;
    }).join('');
    list.querySelectorAll('.bt-row').forEach(row => {
      row.addEventListener('click', () => openCveModal(row.dataset.cve));
    });
  }

  // batch tabs
  document.querySelectorAll('.bt-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.bt-tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.bt-tabpane').forEach(p => p.classList.remove('active'));
      tab.classList.add('active');
      $('bt-tab-' + tab.dataset.btab)?.classList.add('active');
    });
  });

  // batch filters
  document.querySelectorAll('.bt-filter').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.bt-filter').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      _btFilter = btn.dataset.f;
      if (_btData) renderBatchList(_btData.cves);
    });
  });

  /* batch-btn and bt-close are now handled by sidebar sbOpen/sbClose */

  // batch launch
  $('bt-launch-btn').addEventListener('click', () => {
    const raw = $('bt-cves-input').value;
    const cves = raw.split(/[\s,]+/).map(s => s.trim()).filter(Boolean);
    if (!cves.length) return;
    const parallel = parseInt($('bt-parallel').value) || 3;
    const budget = parseInt($('bt-budget').value) || 500;
    const no_cache = $('bt-nocache').checked;
    const btn = $('bt-launch-btn');
    btn.disabled = true; btn.textContent = 'Lanzando…';
    const res = $('bt-launch-result');
    fetch('/api/batch/launch', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({cves, parallel, budget, no_cache})})
      .then(r => r.json()).then(d => {
        btn.disabled = false; btn.textContent = 'Launch batch';
        res.style.display = 'block';
        if (d.ok) {
          res.style.color = '#34d399';
          res.textContent = `Lanzado PID ${d.pid} — ${d.cves} CVEs\nLog: ${d.log}`;
          // switch to monitor tab
          document.querySelectorAll('.bt-tab').forEach(t => t.classList.remove('active'));
          document.querySelectorAll('.bt-tabpane').forEach(p => p.classList.remove('active'));
          $('sp-batch').querySelector('[data-btab="monitor"]').classList.add('active');
          $('bt-tab-monitor').classList.add('active');
          setTimeout(loadBatch, 2000);
        } else {
          res.style.color = '#f87171';
          res.textContent = 'Error: ' + (d.error || 'desconocido');
        }
      }).catch(e => {
        btn.disabled = false; btn.textContent = 'Launch batch';
        res.style.display = 'block'; res.style.color = '#f87171';
        res.textContent = 'Error de red';
      });
  });

  // ── CVE detail / editor modal ─────────────────────────────────────────────
  let _modalCveId = null;

  function openCveModal(cveId) {
    _modalCveId = cveId;
    $('modal-cve-id').textContent = cveId;
    $('modal-info').innerHTML = '<span style="color:var(--dim);font-size:11px">Loading…</span>';
    $('modal-error').style.display = 'none';
    $('modal-notes-wrap').style.display = 'none';
    $('cve-modal').classList.add('open');
    fetch(`/api/cve/detail?id=${encodeURIComponent(cveId)}`)
      .then(r => r.json()).then(d => {
        // info bar
        const vc = d.verdict === 'VERIFIED' ? 'ok' : d.verdict === 'NOT_VERIFIED' ? 'fail' : 'pend';
        $('modal-info').innerHTML = `
          <span class="modal-verdict ${vc}">${d.verdict || 'pending'}</span>
          ${d.vuln_class ? `<span class="modal-meta">${escHtml(d.vuln_class)}</span>` : ''}
          ${d.cms ? `<span class="modal-meta">${escHtml(d.cms)}</span>` : ''}
        `;
        if (d.error_message) {
          $('modal-error').textContent = d.error_message;
          $('modal-error').style.display = 'block';
        }
        // fill fields
        $('modal-vuln-class').value = d.vuln_class || '';
        $('modal-endpoint').value = d.endpoint || '';
        $('modal-docker-image').value = d.docker_image || '';
        $('modal-lock').checked = !!d.analyst_endpoint_lock;
        $('modal-chain').checked = !!d.analyst_request_chain;
        $('modal-startup').value = d.startup_delay || 30;
        $('modal-budget').value = d.budget_s || 300;
        if (d.llm_notes_summary && d.llm_notes_summary !== '{}') {
          $('modal-notes').textContent = d.llm_notes_summary;
          $('modal-notes-wrap').style.display = 'block';
        }
      }).catch(() => {
        $('modal-info').innerHTML = '<span style="color:#f87171;font-size:11px">Error loading CVE detail</span>';
      });
  }

  function closeCveModal() {
    $('cve-modal').classList.remove('open');
    _modalCveId = null;
    // Reset JSON view back to editor view
    const jv = $('modal-json-view');
    if (jv && jv.style.display !== 'none') {
      jv.style.display = 'none';
      $('modal-scroll').style.display = '';
      $('modal-foot-editor').style.display = '';
      $('modal-foot-json').style.display = 'none';
    }
  }

  $('modal-close').addEventListener('click', closeCveModal);
  $('modal-cancel').addEventListener('click', closeCveModal);
  $('modal-json-close').addEventListener('click', closeCveModal);
  $('cve-modal').addEventListener('click', e => { if (e.target === $('cve-modal')) closeCveModal(); });

  $('modal-save').addEventListener('click', () => {
    if (!_modalCveId) return;
    const fields = {
      vuln_class: $('modal-vuln-class').value || null,
      endpoint: $('modal-endpoint').value || null,
      docker_image: $('modal-docker-image').value || null,
      analyst_endpoint_lock: $('modal-lock').checked,
      analyst_request_chain: $('modal-chain').checked,
      startup_delay: parseInt($('modal-startup').value) || null,
      budget_s: parseInt($('modal-budget').value) || null,
    };
    const btn = $('modal-save');
    btn.disabled = true; btn.textContent = 'Saving…';
    fetch('/api/cve/update', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({cve_id: _modalCveId, fields})})
      .then(r => r.json()).then(d => {
        btn.disabled = false; btn.textContent = 'Save';
        if (d.ok) {
          closeCveModal();
          if (_btData) loadBatch();
        } else {
          alert('Error: ' + (d.error || 'unknown'));
        }
      }).catch(() => {
        btn.disabled = false; btn.textContent = 'Save';
        alert('Network error');
      });
  });

  // edit button in batch rows opens the modal
  document.addEventListener('click', e => {
    const btn = e.target.closest('.bt-edit-btn');
    if (btn && btn.dataset.cve) {
      e.stopPropagation();
      openCveModal(btn.dataset.cve);
    }
  });

  // Load counts on page load
  loadHistory();
  fetch('/api/batch/status').then(r => r.json()).then(d => {
    if (d.total) {
      $('bt-count').textContent = `${d.verified}/${d.total}`;
      $('bt-count').classList.add('show');
    }
  }).catch(() => {});
  fetch('/api/repair-stats').then(r=>r.json()).then(d=>{
    const c = d.total_cases || 0;
    $('rep-count').textContent = c || '';
    if (c) $('rep-count').classList.add('show');
  }).catch(()=>{});
  // prime reports badge
  fetch('/api/reports/list').then(r=>r.json()).then(d=>{
    const c = (d.total_html||0) + (d.total_json||0);
    $('rp-count').textContent = d.reports?.length || '';
    if (d.reports?.length) $('rp-count').classList.add('show');
  }).catch(()=>{});

  // ── Reports section ───────────────────────────────────────────────────────
  const VC_CLASSES = ['sqli','path-traversal','missing-authorization','ssrf',
    'arbitrary-file-upload','auth-bypass','file-upload','lfi','rce','xss','ssti'];
  let _rpData = null;
  let _rpVerdictFilter = 'all';
  let _rpVcFilter = new Set();
  let _rpSearchQ = '';
  let _rpSort = 'date_desc';

  function _buildVcChips(containerId, activeSet, onToggle) {
    const wrap = $(containerId);
    if (!wrap) return;
    wrap.innerHTML = VC_CLASSES.map(vc =>
      `<button class="vc-chip${activeSet.has(vc)?' active':''}" data-vc="${escHtml(vc)}">${escHtml(vc)}</button>`
    ).join('');
    wrap.querySelectorAll('.vc-chip').forEach(chip => {
      chip.addEventListener('click', () => {
        const vc = chip.dataset.vc;
        if (activeSet.has(vc)) activeSet.delete(vc); else activeSet.add(vc);
        chip.classList.toggle('active', activeSet.has(vc));
        onToggle();
      });
    });
  }

  function _rpApplyFilters() {
    if (!_rpData) return;
    let items = [..._rpData.reports];
    if (_rpVerdictFilter !== 'all') {
      if (_rpVerdictFilter === 'null') items = items.filter(r => !r.verdict);
      else items = items.filter(r => r.verdict === _rpVerdictFilter);
    }
    if (_rpVcFilter.size > 0) items = items.filter(r => _rpVcFilter.has(r.vuln_class));
    if (_rpSearchQ) items = items.filter(r =>
      r.cve_id.toLowerCase().includes(_rpSearchQ) ||
      (r.vuln_class||'').toLowerCase().includes(_rpSearchQ) ||
      (r.cms||'').toLowerCase().includes(_rpSearchQ)
    );
    if (_rpSort === 'date_asc') items.sort((a,b) => (a.date||'').localeCompare(b.date||''));
    else if (_rpSort === 'cvss_desc') items.sort((a,b) => (b.cvss_score||0) - (a.cvss_score||0));
    else if (_rpSort === 'cve_asc') items.sort((a,b) => a.cve_id.localeCompare(b.cve_id));
    // date_desc is default from API (already sorted)
    _renderRpList(items);
  }

  function _renderRpList(items) {
    const list = $('rp-list');
    if (!items.length) { list.innerHTML = '<div style="padding:16px;color:var(--dim);font-size:12px">No results</div>'; return; }
    list.innerHTML = items.map(r => {
      const vc = r.verdict === 'VERIFIED' ? 'v' : r.verdict === 'NOT_VERIFIED' ? 'nv' : 'pend';
      const vt = r.verdict === 'VERIFIED' ? '✓ VERIFIED' : r.verdict === 'NOT_VERIFIED' ? '✗ FAILED' : '? PENDING';
      const meta = [r.vuln_class, r.cms, r.cvss_score ? `CVSS ${r.cvss_score.toFixed(1)}` : '', r.date].filter(Boolean).join(' · ');
      const cveE = escHtml(r.cve_id);
      const btns = [
        r.has_html ? `<button class="rp-btn" data-cve="${cveE}" data-act="html">View HTML</button>` : '',
        r.has_json ? `<button class="rp-btn" data-cve="${cveE}" data-act="json">View JSON</button>` : '',
        r.has_json ? `<button class="rp-btn edit" data-cve="${cveE}" data-act="edit">Edit</button>` : '',
        `<button class="rp-btn regen" data-cve="${cveE}" data-act="regen">↻ Regen</button>`,
        r.has_html ? `<button class="rp-btn del-html" data-cve="${cveE}" data-act="del-html">Del HTML</button>` : '',
        r.has_json ? `<button class="rp-btn del-json" data-cve="${cveE}" data-act="del-json">Del JSON</button>` : '',
      ].filter(Boolean).join('');
      return `<div class="rp-card" data-cve="${cveE}">
        <div class="rp-card-top">
          <span class="rp-cve">${cveE}</span>
          <span class="rp-verdict ${vc}">${vt}</span>
        </div>
        ${meta ? `<div class="rp-meta">${escHtml(meta)}</div>` : ''}
        <div class="rp-actions">${btns}<span class="rp-inline-confirm" id="rpc-${cveE}" style="display:none"></span></div>
      </div>`;
    }).join('');
    list.querySelectorAll('button[data-act]').forEach(btn => {
      btn.addEventListener('click', () => {
        const cve = btn.dataset.cve, act = btn.dataset.act;
        if (act === 'html') window.open(`/reports/${encodeURIComponent(cve)}.html`, '_blank');
        else if (act === 'json') {
          fetch(`/api/reports/raw?id=${encodeURIComponent(cve)}`)
            .then(r=>r.json()).then(d=>{
              const pre = document.createElement('pre');
              pre.style.cssText='background:var(--bg2,#0d1117);padding:16px;border-radius:6px;font-size:11px;color:var(--text);white-space:pre-wrap;word-break:break-all;margin:0';
              pre.textContent = JSON.stringify(d, null, 2);
              $('modal-cve-id').textContent = cve + ' — raw JSON';
              $('modal-info').innerHTML = '';
              $('modal-error').style.display = 'none';
              $('modal-scroll').style.display = 'none';
              const jv = $('modal-json-view');
              jv.innerHTML = ''; jv.appendChild(pre); jv.style.display = 'flex';
              $('modal-foot-editor').style.display = 'none';
              $('modal-foot-json').style.display = 'flex';
              $('cve-modal').classList.add('open');
            }).catch(e => alert('Error loading JSON: ' + e));
        }
        else if (act === 'edit') openCveModal(cve);
        else if (act === 'regen') _rpRegenerate(cve, btn.closest('.rp-card'));
        else if (act === 'del-html') _rpShowConfirm(cve, btn.closest('.rp-card'), 'html');
        else if (act === 'del-json') _rpShowConfirm(cve, btn.closest('.rp-card'), 'json');
      });
    });
  }

  function _rpShowConfirm(cve, card, delType) {
    const slot = card.querySelector('.rp-inline-confirm');
    if (!slot) return;
    const label = delType === 'html' ? 'Del HTML?' : delType === 'json' ? 'Del JSON?' : 'Delete all?';
    slot.style.display = 'inline-flex';
    slot.style.alignItems = 'center';
    slot.style.gap = '6px';
    slot.innerHTML = `<span style="font-size:10px;color:#f87171">${label}</span>
      <button class="rp-confirm-btn" data-yn="y">Yes</button>
      <button class="rp-confirm-btn cancel" data-yn="n">No</button>`;
    slot.querySelector('[data-yn="n"]').addEventListener('click', () => { slot.style.display='none'; slot.innerHTML=''; });
    slot.querySelector('[data-yn="y"]').addEventListener('click', () => {
      fetch('/api/reports/delete', {method:'POST', headers:{'Content-Type':'application/json'},
        body: JSON.stringify({cve_id: cve, type: delType || 'both'})})
        .then(r=>r.json()).then(()=>loadReports()).catch(()=>{});
    });
  }

  function _rpRegenerate(cve, card) {
    const slot = card.querySelector('.rp-inline-confirm');
    fetch('/api/reports/regenerate', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({cve_id: cve})})
      .then(r=>r.json()).then(d=>{
        if (d.ok && slot) {
          slot.style.display = 'inline-flex';
          slot.innerHTML = `<span class="rp-regen-pid">↻ pid ${d.pid}</span>`;
          setTimeout(()=>{ slot.style.display='none'; slot.innerHTML=''; }, 5000);
        }
      }).catch(()=>{});
  }

  function loadReports() {
    fetch('/api/reports/list').then(r=>r.json()).then(d=>{
      _rpData = d;
      $('rp-count').textContent = d.reports.length || '';
      if (d.reports.length) $('rp-count').classList.add('show');
      _buildVcChips('rp-vc-chips', _rpVcFilter, _rpApplyFilters);
      _rpApplyFilters();
    }).catch(()=>{ $('rp-list').innerHTML = '<div style="padding:16px;color:#f87171;font-size:12px">Error loading reports</div>'; });
  }

  // verdict filter buttons
  document.querySelectorAll('#sp-reports .rp-fbtn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#sp-reports .rp-fbtn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      _rpVerdictFilter = btn.dataset.verdict;
      _rpApplyFilters();
    });
  });
  $('rp-search')?.addEventListener('input', e => {
    _rpSearchQ = e.target.value.trim().toLowerCase();
    _rpApplyFilters();
  });
  $('rp-sort')?.addEventListener('change', e => {
    _rpSort = e.target.value;
    _rpApplyFilters();
  });

  // ── Dashboard section ─────────────────────────────────────────────────────
  function loadDash() {
    const content = $('dash-content');
    if (!content) return;
    content.innerHTML = '<div style="padding:20px;color:var(--dim);font-size:12px">Loading…</div>';

    function makeGauge(pct, color) {
      const r=36, cx=44, cy=44, circ=2*Math.PI*r, filled=circ*pct/100;
      return `<svg width="88" height="88" viewBox="0 0 88 88">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="8"/>
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${color}" stroke-width="8"
          stroke-dasharray="${filled.toFixed(2)} ${circ.toFixed(2)}" stroke-linecap="round"
          transform="rotate(-90 ${cx} ${cy})"/>
        <text x="${cx}" y="${cy}" text-anchor="middle" dominant-baseline="middle"
          fill="${color}" font-size="14" font-weight="700" font-family="monospace">${pct}%</text>
      </svg>`;
    }

    function makeDonut(slices) {
      const r=28, cx=36, cy=36, circ=2*Math.PI*r;
      const total=slices.reduce((s,x)=>s+x.v,0)||1;
      let offset=0;
      const paths=slices.map(s=>{
        const len=circ*s.v/total;
        const p=`<circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${s.c}" stroke-width="10"
          stroke-dasharray="${len.toFixed(2)} ${circ.toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}"
          transform="rotate(-90 ${cx} ${cy})"/>`;
        offset+=len; return p;
      });
      return `<svg width="72" height="72" viewBox="0 0 72 72">
        <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="rgba(255,255,255,.06)" stroke-width="10"/>
        ${paths.join('')}
        <text x="${cx}" y="${cy}" text-anchor="middle" dominant-baseline="middle"
          fill="var(--text,#e2e8f0)" font-size="10" font-family="monospace">${total}</text>
      </svg>`;
    }

    function makeSparkline(cves, days=14) {
      const W=300, H=48, now=Date.now()/1000;
      const buckets=Array.from({length:days},()=>({v:0,f:0}));
      cves.forEach(c=>{
        const daysAgo=Math.floor((now-c.ts)/86400);
        if(daysAgo>=0&&daysAgo<days){ const idx=days-1-daysAgo;
          if(c.verdict==='VERIFIED') buckets[idx].v++;
          else if(c.verdict==='NOT_VERIFIED') buckets[idx].f++;
        }
      });
      const maxV=Math.max(...buckets.map(b=>b.v+b.f),1);
      const pts=(key)=>buckets.map((b,i)=>`${Math.round(i*W/(days-1))},${Math.round(H-(b[key]/maxV)*(H-4)+2)}`).join(' ');
      return `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" style="overflow:visible">
        <polyline points="${pts('v')}" fill="none" stroke="#34d399" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round"/>
        <polyline points="${pts('f')}" fill="none" stroke="#f87171" stroke-width="1.5" stroke-linejoin="round" stroke-linecap="round"/>
      </svg>`;
    }

    function bibar(v,f,tot) {
      if(!tot) return '<div class="dash-bar-track"></div>';
      const vw=Math.round(v*100/tot), fw=Math.round(f*100/tot);
      return `<div class="dash-bar-track" style="display:flex;overflow:hidden;border-radius:4px">
        <div style="width:${vw}%;background:#34d399;height:100%"></div>
        <div style="width:${fw}%;background:#f87171;height:100%"></div>
      </div>`;
    }
    function vcTag(verdict) {
      if(verdict==='VERIFIED') return '<span class="rp-verdict v">✓</span>';
      if(verdict==='NOT_VERIFIED') return '<span class="rp-verdict nv">✗</span>';
      return '<span class="rp-verdict pend">?</span>';
    }

    fetch('/api/dashboard').then(r=>r.json()).then(d=>{
      const sys=d.system||{}, cves=d.cves||[];
      const vc=d.vc_breakdown||{}, cms=d.cms_breakdown||{}, cvss=d.cvss_buckets||{};
      const vcSorted=Object.entries(vc).sort((a,b)=>b[1].total-a[1].total);
      const cmsSorted=Object.entries(cms).filter(([k])=>k).sort((a,b)=>b[1].total-a[1].total).slice(0,5);
      const failedCves=cves.filter(c=>c.verdict==='NOT_VERIFIED').map(c=>c.cve_id);
      const verifiedWithHtml=cves.filter(c=>c.verdict==='VERIFIED'&&c.has_html).length;
      const verifiedNoHtml=cves.filter(c=>c.verdict==='VERIFIED'&&!c.has_html).length;
      const recent=[...cves].sort((a,b)=>b.ts-a.ts).slice(0,12);
      const topCvss=[...cves].filter(c=>c.cvss_score>0).sort((a,b)=>b.cvss_score-a.cvss_score).slice(0,10);
      const pct=d.rate||0;
      const pctColor=pct>=65?'#34d399':pct>=50?'#60a5fa':pct>=35?'#fbbf24':'#f87171';
      const cBkt=cvss.critical||{}, hBkt=cvss.high||{}, mBkt=cvss.medium||{}, lBkt=cvss.low||{};
      const maxCvss=Math.max(cBkt.total||0,hBkt.total||0,mBkt.total||0,lBkt.total||0,1);

      content.innerHTML = `
        <!-- Top bar: links + system status + refresh -->
        <div class="dash-sysbar">
          <div style="display:flex;align-items:center;gap:6px">
            <a href="https://github.com/beafn28/binoracle" target="_blank" rel="noopener" class="dash-link-btn" title="GitHub repository">
              <svg width="13" height="13" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.531 1.032 1.531 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0 1 12 6.844a9.59 9.59 0 0 1 2.504.337c1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0 0 22 12.017C22 6.484 17.522 2 12 2z"/></svg>
              GitHub
            </a>
          </div>
          <div style="display:flex;align-items:center;gap:6px;margin-left:12px">
            <div class="dash-syspill ${sys.ollama_ok?'ok':'err'}">
              <svg width="8" height="8" viewBox="0 0 8 8"><circle cx="4" cy="4" r="4" fill="currentColor"/></svg>
              ollama${sys.ollama_ok&&sys.ollama_model?' · '+escHtml(sys.ollama_model.split(':')[0]):''}
            </div>
            <div class="dash-syspill ${sys.docker_ok?'ok':'err'}">
              <svg width="8" height="8" viewBox="0 0 8 8"><circle cx="4" cy="4" r="4" fill="currentColor"/></svg>
              docker${sys.docker_ok?' · '+sys.docker_running+'/'+sys.docker_total+' up':''}
            </div>
          </div>
          <button class="dash-link-btn" id="dash-refresh-pill" style="cursor:pointer;margin-left:auto" title="Refresh dashboard">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/></svg>
            Refresh
          </button>
        </div>

        <!-- KPI tiles -->
        <div class="dash-kpi-row">
          <div class="dash-kpi" style="border-color:rgba(52,211,153,.3)">
            <div class="dash-kpi-val" style="color:#34d399">${d.verified}</div>
            <div class="dash-kpi-lbl">Verified</div>
            <div class="dash-kpi-sub">${verifiedWithHtml} with HTML report</div>
          </div>
          <div class="dash-kpi" style="border-color:rgba(248,113,113,.3)">
            <div class="dash-kpi-val" style="color:#f87171">${d.failed}</div>
            <div class="dash-kpi-lbl">Failed</div>
            <div class="dash-kpi-sub">${failedCves.length} retriable</div>
          </div>
          <div class="dash-kpi">
            <div class="dash-kpi-val">${d.total}</div>
            <div class="dash-kpi-lbl">Total CVEs</div>
            <div class="dash-kpi-sub">${d.pending||0} pending</div>
          </div>
          <div class="dash-kpi" style="border-color:rgba(96,165,250,.3);display:flex;flex-direction:column;align-items:center;justify-content:center">
            ${makeGauge(pct, pctColor)}
            <div class="dash-kpi-lbl" style="margin-top:4px">Rate</div>
          </div>
        </div>

        <!-- Progress bar -->
        <div style="padding:12px 14px 0">
          <div style="display:flex;justify-content:space-between;font-size:10px;color:var(--dim);margin-bottom:5px">
            <span>Verification progress</span><span style="color:${pctColor}">${d.verified} / ${d.total}</span>
          </div>
          <div style="height:7px;border-radius:4px;background:rgba(248,113,113,.18);overflow:hidden">
            <div style="height:100%;width:${pct}%;background:${pctColor};border-radius:4px;transition:width .5s ease"></div>
          </div>
        </div>

        <!-- Live batch status pill (polled separately) -->
        <div id="dash-batch-live" style="padding:6px 14px 0;min-height:24px"></div>

        <!-- Quick actions -->
        <div class="dash-section" style="display:flex;gap:8px;flex-wrap:wrap;padding-bottom:6px">
          <button class="dash-action-btn primary" id="dash-reinvestigar">↺ Re-investigate failed (${failedCves.length})</button>
          <button class="dash-action-btn" id="dash-export-csv">⬇ Export verified CSV</button>
          <button class="dash-action-btn danger" id="dash-clean-failed">✕ Clean failed (no HTML)</button>
        </div>
        <div id="dash-action-msg" style="padding:0 14px 6px;font-size:11px;color:var(--dim);min-height:16px"></div>

        <!-- Investigation Depth -->
        ${(()=>{const q=d.quality||{}; if(!Object.keys(q).length) return '';
          const ep_total=q.ep_llm+q.ep_analyst+q.ep_raw_http+q.ep_unknown||1;
          const poc_total=q.poc_github+q.poc_nuclei+q.poc_llm_only||1;
          const v_total=q.verified_first_try+q.verified_needed_fixes||1;
          function bar(n,tot,color){const w=Math.round(n*100/tot);return `<div style="display:flex;align-items:center;gap:6px;margin-bottom:3px"><div style="flex:1;height:5px;background:rgba(255,255,255,.06);border-radius:3px"><div style="width:${w}%;height:100%;background:${color};border-radius:3px"></div></div><span style="font-size:10px;font-family:monospace;color:var(--dim);min-width:28px;text-align:right">${n}</span></div>`;}
          return `
        <div class="dash-section" style="border-top:1px solid var(--border);padding-bottom:12px">
          <div class="dash-sh">Investigation depth</div>
          <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px">
            <div>
              <div style="font-size:9px;text-transform:uppercase;letter-spacing:.06em;color:var(--dim);margin-bottom:6px">Verification</div>
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">First try</div>${bar(q.verified_first_try,v_total,'#34d399')}
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">Needed fixes</div>${bar(q.verified_needed_fixes,v_total,'#60a5fa')}
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">Blocked (failed)</div>${bar(q.failed_blocked,poc_total,'#f87171')}
            </div>
            <div>
              <div style="font-size:9px;text-transform:uppercase;letter-spacing:.06em;color:var(--dim);margin-bottom:6px">PoC Source</div>
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">GitHub PoC</div>${bar(q.poc_github,poc_total,'#a78bfa')}
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">Nuclei template</div>${bar(q.poc_nuclei,poc_total,'#60a5fa')}
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">LLM-only</div>${bar(q.poc_llm_only,poc_total,'#6b7280')}
            </div>
            <div>
              <div style="font-size:9px;text-transform:uppercase;letter-spacing:.06em;color:var(--dim);margin-bottom:6px">Endpoint source</div>
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">LLM extract</div>${bar(q.ep_llm,ep_total,'#60a5fa')}
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">Analyst lock</div>${bar(q.ep_analyst,ep_total,'#34d399')}
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">Raw HTTP PoC</div>${bar(q.ep_raw_http,ep_total,'#a78bfa')}
              <div style="font-size:10px;color:var(--dim);margin-bottom:3px">Unknown</div>${bar(q.ep_unknown,ep_total,'#374151')}
            </div>
          </div>
        </div>`;})()}

        <!-- Two-col: vuln class + CVSS/CMS -->
        <div style="display:grid;grid-template-columns:1fr 1fr;border-top:1px solid var(--border)">
          <div class="dash-section" style="border-right:1px solid var(--border);padding-bottom:14px">
            <div class="dash-sh">By vuln class <span style="font-size:9px;font-weight:400">— click to filter</span></div>
            ${vcSorted.slice(0,10).map(([vcName,{total:t,verified:vv,failed:ff}])=>`
              <div class="dash-bar-row clickable" data-vc="${escHtml(vcName)}">
                <span class="dash-bar-label" title="${escHtml(vcName)}">${escHtml(vcName.replace(/-/g,' '))}</span>
                ${bibar(vv,ff,t)}
                <span class="dash-bar-count">${vv}/${t}</span>
              </div>`).join('')}
          </div>
          <div class="dash-section" style="padding-bottom:14px">
            <div class="dash-sh" style="display:flex;align-items:center;gap:10px">
              CVSS severity
              <span style="margin-left:4px">${makeDonut([
                {v:cBkt.total||0,c:'#ef4444'},{v:hBkt.total||0,c:'#f97316'},
                {v:mBkt.total||0,c:'#eab308'},{v:lBkt.total||0,c:'#6b7280'}
              ])}</span>
            </div>
            ${[['Critical ≥9',cBkt,'#ef4444'],['High 7–9',hBkt,'#f97316'],['Medium 4–7',mBkt,'#eab308'],['Low < 4',lBkt,'#6b7280']].map(([lbl,bkt,col])=>`
              <div class="dash-bar-row">
                <span class="dash-bar-label">${lbl}</span>
                <div class="dash-bar-track"><div class="dash-bar-fill" style="width:${Math.round((bkt.total||0)*100/maxCvss)}%;background:${col}"></div></div>
                <span class="dash-bar-count">${bkt.total||0}<span style="color:#34d399;margin-left:3px">(${bkt.verified||0}✓)</span></span>
              </div>`).join('')}
            ${cmsSorted.length?`<div class="dash-sh" style="margin-top:14px">By CMS</div>
            ${cmsSorted.map(([cmsName,{total:t,verified:vv}])=>`
              <div class="dash-bar-row">
                <span class="dash-bar-label">${escHtml(cmsName)}</span>
                <div class="dash-bar-track"><div class="dash-bar-fill" style="width:${Math.round(t*100/(cmsSorted[0][1].total||1))}%;background:#60a5fa"></div></div>
                <span class="dash-bar-count">${vv}/${t}</span>
              </div>`).join('')}`:''}
          </div>
        </div>

        <!-- Report coverage -->
        <div class="dash-section" style="border-top:1px solid var(--border);padding-bottom:14px">
          <div class="dash-sh">Report coverage</div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
            <div class="dash-cov-pill ok">${verifiedWithHtml} verified + HTML</div>
            <div class="dash-cov-pill warn">${verifiedNoHtml} verified, no report</div>
            <div class="dash-cov-pill err">${d.failed} failed</div>
          </div>
          <div style="height:6px;border-radius:3px;background:rgba(255,255,255,.06);overflow:hidden;display:flex">
            <div style="width:${Math.round(verifiedWithHtml*100/d.total)}%;background:#34d399"></div>
            <div style="width:${Math.round(verifiedNoHtml*100/d.total)}%;background:#60a5fa"></div>
            <div style="width:${Math.round(d.failed*100/d.total)}%;background:#f87171"></div>
          </div>
        </div>

        <!-- Sparkline activity -->
        <div class="dash-section" style="border-top:1px solid var(--border);padding-bottom:14px">
          <div class="dash-sh" style="margin-bottom:4px">14-day activity <span style="font-size:9px;font-weight:400;color:#34d399">— verified</span> <span style="font-size:9px;font-weight:400;color:#f87171">— failed</span></div>
          <div style="padding:4px 0">${makeSparkline(cves)}</div>
        </div>

        <!-- Top 10 CVSS -->
        <div class="dash-section" style="border-top:1px solid var(--border);padding-bottom:14px">
          <div class="dash-sh">Top 10 by CVSS score</div>
          <div class="dash-table">
            <div class="dash-table-head"><span>CVE</span><span>Vuln class</span><span>CVSS</span><span></span></div>
            ${topCvss.map(c=>`
              <div class="dash-table-row clickable" data-cve="${escHtml(c.cve_id)}">
                <span class="dash-mono">${escHtml(c.cve_id)}</span>
                <span class="dash-vc-tag">${escHtml(c.vuln_class||'')}</span>
                <span class="dash-score" style="color:${c.cvss_score>=9?'#ef4444':c.cvss_score>=7?'#f97316':'#eab308'}">${(c.cvss_score||0).toFixed(1)}</span>
                ${vcTag(c.verdict)}
              </div>`).join('')}
          </div>
        </div>

        <!-- Recent activity -->
        <div class="dash-section" style="border-top:1px solid var(--border);padding-bottom:14px">
          <div class="dash-sh">Recent activity (last 12)</div>
          <div class="dash-table">
            ${recent.map(c=>{
              const dt=c.ts?new Date(c.ts*1000).toLocaleDateString('en',{day:'2-digit',month:'short'}):'';
              return `<div class="dash-table-row clickable" data-cve="${escHtml(c.cve_id)}">
                <span class="dash-mono">${escHtml(c.cve_id)}</span>
                <span class="dash-vc-tag">${escHtml(c.vuln_class||'')}</span>
                <span style="font-size:10px;color:var(--dim)">${dt}</span>
                ${vcTag(c.verdict)}
              </div>`;
            }).join('')}
          </div>
        </div>

        <!-- Full CVE tracking grid -->
        <div class="dash-section" style="border-top:1px solid var(--border);padding-bottom:14px">
          <div class="dash-sh" style="display:flex;align-items:center;gap:8px">
            All CVEs — dense tracking
            <span style="font-size:10px;font-weight:400;color:var(--dim)">${d.verified}✓ ${d.failed}✗ ${d.pending||0}?</span>
            <div style="margin-left:auto;display:flex;gap:4px">
              <button class="dash-filter-btn active" data-tf="all">All</button>
              <button class="dash-filter-btn" data-tf="v">✓</button>
              <button class="dash-filter-btn" data-tf="nv">✗</button>
            </div>
          </div>
          <div class="dash-cve-grid" id="dash-cve-grid">
            ${[...cves].sort((a,b)=>{
              const o={'VERIFIED':0,'NOT_VERIFIED':1,'PENDING':2};
              return (o[a.verdict]??2)-(o[b.verdict]??2)||(b.cvss_score||0)-(a.cvss_score||0);
            }).map(c=>{
              const st=c.verdict==='VERIFIED'?'v':c.verdict==='NOT_VERIFIED'?'nv':'pend';
              const icon=c.verdict==='VERIFIED'?'✓':c.verdict==='NOT_VERIFIED'?'✗':'·';
              const scoreColor=c.cvss_score>=9?'#ef4444':c.cvss_score>=7?'#f97316':c.cvss_score>=4?'#eab308':'#6b7280';
              return `<div class="dash-cve-cell ${st} clickable" data-cve="${escHtml(c.cve_id)}" data-tf="${st}" title="${escHtml(c.vuln_class||'')} · CVSS ${(c.cvss_score||0).toFixed(1)}${c.has_html?' · has report':''}">
                <span class="dcc-icon">${icon}</span>
                <span class="dcc-id">${escHtml(c.cve_id.replace('CVE-',''))}</span>
                ${c.cvss_score?`<span class="dcc-score" style="color:${scoreColor}">${(c.cvss_score).toFixed(1)}</span>`:''}
              </div>`;
            }).join('')}
          </div>
        </div>
        <div style="height:24px"></div>`;

      // wire interactions
      // dense grid filter
      content.querySelectorAll('.dash-filter-btn').forEach(btn=>{
        btn.addEventListener('click',()=>{
          content.querySelectorAll('.dash-filter-btn').forEach(b=>b.classList.remove('active'));
          btn.classList.add('active');
          const f=btn.dataset.tf;
          content.querySelectorAll('.dash-cve-cell').forEach(cell=>{
            cell.style.display=(f==='all'||cell.dataset.tf===f)?'':'none';
          });
        });
      });
      content.querySelectorAll('.dash-cve-cell.clickable').forEach(cell=>{
        cell.addEventListener('click',()=>openCveModal(cell.dataset.cve));
      });
      content.querySelectorAll('.dash-bar-row.clickable[data-vc]').forEach(row=>{
        row.addEventListener('click',()=>{
          _rpVcFilter=new Set([row.dataset.vc]);
          sbOpen('reports');
          setTimeout(()=>{ _buildVcChips?.('rp-vc-chips',_rpVcFilter,_rpApplyFilters); _rpApplyFilters?.(); },60);
        });
      });
      content.querySelectorAll('.dash-table-row.clickable[data-cve]').forEach(row=>{
        row.addEventListener('click',()=>openCveModal(row.dataset.cve));
      });
      $('dash-refresh-pill')?.addEventListener('click',loadDash);
      $('dash-go-scanner')?.addEventListener('click', sbClose);
      $('dash-export-csv')?.addEventListener('click',()=>{ window.location.href='/api/export/verified'; });
      $('dash-reinvestigar')?.addEventListener('click',()=>{
        if(!failedCves.length) return;
        sbOpen('batch');
        setTimeout(()=>{
          const tab=document.querySelector('[data-bttab="launch"]');
          if(tab) tab.click();
          const ta=$('bt-cves-input');
          if(ta) ta.value=failedCves.join('\n');
        },80);
      });
      $('dash-clean-failed')?.addEventListener('click',()=>{
        const msg=$('dash-action-msg');
        const toDelete=cves.filter(c=>c.verdict==='NOT_VERIFIED'&&!c.has_html).map(c=>c.cve_id);
        if(!toDelete.length){msg.textContent='No failed CVEs without HTML report.';return;}
        msg.innerHTML=`Delete ${toDelete.length} JSON files? <button id="dash-confirm-del" class="dash-action-btn danger" style="padding:2px 8px;margin-left:8px">Yes</button> <button id="dash-cancel-del" class="dash-action-btn" style="padding:2px 8px">Cancel</button>`;
        $('dash-cancel-del')?.addEventListener('click',()=>{msg.textContent='';});
        $('dash-confirm-del')?.addEventListener('click',()=>{
          msg.textContent='Deleting…';
          Promise.all(toDelete.map(id=>fetch('/api/reports/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({cve_id:id,type:'json'})}))).then(()=>{
            msg.textContent=`Deleted ${toDelete.length} files.`;msg.style.color='#34d399';setTimeout(loadDash,800);
          });
        });
      });
    }).catch(err=>{
      if(content) content.innerHTML=`<div style="padding:16px;color:#f87171;font-size:12px">Error loading dashboard: ${escHtml(String(err))}</div>`;
    });
    // Poll live batch status every 8s while dashboard is open
    (function _pollBatchLive() {
      const el = $('dash-batch-live');
      if (!el || !document.contains(el)) return;
      fetch('/api/batch/live').then(r=>r.json()).then(d=>{
        if (!el || !document.contains(el)) return;
        if (d.running) {
          el.innerHTML = `<div style="display:flex;align-items:center;gap:6px;font-size:11px;color:#fbbf24">
            <span style="display:inline-block;width:7px;height:7px;border-radius:50%;background:#fbbf24;animation:blink 1s step-start infinite"></span>
            Batch running &nbsp;·&nbsp; ${d.total_verified}/${d.total_cves} verified &nbsp;·&nbsp; ${d.recent_10min} updated in last 10 min
          </div>`;
        } else {
          el.innerHTML = `<div style="font-size:11px;color:var(--dim)">Batch idle &nbsp;·&nbsp; ${d.total_verified}/${d.total_cves} verified</div>`;
        }
        setTimeout(_pollBatchLive, 8000);
      }).catch(()=>{ setTimeout(_pollBatchLive, 15000); });
    })();
  }

  // ── Search section ────────────────────────────────────────────────────────
  let _srchTimer = null;
  let _srchVcFilter = new Set();

  function _srchRender(items) {
    const list = $('srch-results');
    if (!items.length) { list.innerHTML = '<div style="padding:16px;color:var(--dim);font-size:12px">No results</div>'; return; }
    list.innerHTML = items.map(r => {
      const vc = r.verdict === 'VERIFIED' ? 'v' : r.verdict === 'NOT_VERIFIED' ? 'nv' : 'pend';
      const vt = r.verdict === 'VERIFIED' ? '✓' : r.verdict === 'NOT_VERIFIED' ? '✗' : '?';
      const meta = [r.vuln_class, r.cms].filter(Boolean).join(' · ');
      return `<div class="rp-card" style="cursor:pointer" data-cve="${escHtml(r.cve_id)}">
        <div class="rp-card-top">
          <span class="rp-cve">${escHtml(r.cve_id)}</span>
          <span class="rp-verdict ${vc}" style="font-size:9px;padding:1px 5px">${vt}</span>
          ${r.cvss_score ? `<span class="rp-cvss">CVSS ${r.cvss_score.toFixed(1)}</span>` : ''}
        </div>
        ${meta ? `<div class="rp-meta">${escHtml(meta)}</div>` : ''}
        ${r.description ? `<div class="rp-meta" style="color:var(--dim);margin-top:2px;font-size:10px">${escHtml(r.description)}</div>` : ''}
      </div>`;
    }).join('');
    list.querySelectorAll('.rp-card[data-cve]').forEach(card => {
      card.addEventListener('click', () => openCveModal(card.dataset.cve));
    });
  }

  function _doSearch() {
    const q = $('srch-input')?.value?.trim() || '';
    const vcParam = _srchVcFilter.size ? '&vuln_class=' + encodeURIComponent([..._srchVcFilter].join(',')) : '';
    if (q.length < 2 && _srchVcFilter.size === 0) { $('srch-results').innerHTML = ''; return; }
    fetch(`/api/search?q=${encodeURIComponent(q)}${vcParam}`)
      .then(r=>r.json()).then(items => _srchRender(items))
      .catch(()=>{ $('srch-results').innerHTML = '<div style="padding:16px;color:#f87171;font-size:12px">Error</div>'; });
  }

  $('srch-input')?.addEventListener('input', () => {
    clearTimeout(_srchTimer);
    _srchTimer = setTimeout(_doSearch, 300);
  });
  // build search vc chips once
  _buildVcChips('srch-vc-chips', _srchVcFilter, () => { clearTimeout(_srchTimer); _srchTimer = setTimeout(_doSearch, 100); });

  // ── Docs section ──────────────────────────────────────────────────────────
  document.querySelectorAll('#docs-toc .docs-toc-item').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#docs-toc .docs-toc-item').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('#sp-docs .docs-article').forEach(a => a.classList.remove('active'));
      btn.classList.add('active');
      const article = document.getElementById('docs-' + btn.dataset.doc);
      if (article) article.classList.add('active');
    });
  });

  // Docs language toggle
  document.querySelectorAll('.docs-lang-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      const lang = btn.dataset.lang;
      document.querySelectorAll('.docs-lang-btn').forEach(b => b.classList.toggle('active', b.dataset.lang === lang));
      document.querySelectorAll('.lang-en').forEach(el => el.style.display = lang === 'en' ? '' : 'none');
      document.querySelectorAll('.lang-es').forEach(el => el.style.display = lang === 'es' ? '' : 'none');
      try { localStorage.setItem('bo_docs_lang', lang); } catch(_) {}
    });
  });
  // Restore saved language preference
  try {
    const saved = localStorage.getItem('bo_docs_lang');
    if (saved && saved !== 'en') document.querySelector('.docs-lang-btn[data-lang="' + saved + '"]')?.click();
  } catch(_) {}

  // ── utils ─────────────────────────────────────────────────────────────────
  function escHtml(s) {
    return String(s)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;')
      .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }



  // ── Binary Lab ────────────────────────────────────────────────────────────
  (function () {
    let _binFileId = null;
    let _binEs = null;

    const STATIC_TOOLS = [
      {cmd: 'identify',  label: 'Identify'},
      {cmd: 'elf',       label: 'ELF'},
      {cmd: 'pe',        label: 'PE / DLL'},
      {cmd: 'macho',     label: 'Mach-O'},
      {cmd: 'apk',       label: 'APK'},
      {cmd: 'java',      label: 'JAR / Class'},
      {cmd: 'wasm',      label: 'WASM'},
      {cmd: 'dotnet',    label: '.NET'},
      {cmd: 'go',        label: 'Go'},
      {cmd: 'rust',      label: 'Rust'},
      {cmd: 'firmware',  label: 'Firmware'},
      {cmd: 'har',       label: 'HAR'},
      {cmd: 'sqlite',    label: 'SQLite'},
      {cmd: 'evm',       label: 'EVM'},
      {cmd: 'asar',      label: 'ASAR'},
      {cmd: 'plist',     label: 'Plist'},
      {cmd: 'js',        label: 'JavaScript'},
      {cmd: 'rawshellcode', label: 'Raw Shellcode'},
      {cmd: 'core',      label: 'Core Dump'},
      {cmd: 'jeb',       label: 'JEB'},
    ];

    const staticRow = document.getElementById('binlab-static-row');
    if (staticRow) {
      staticRow.innerHTML = STATIC_TOOLS.map(t =>
        `<button class="binlab-tool-btn" data-cmd="${t.cmd}">${t.label}</button>`
      ).join('');
    }

    const drop = document.getElementById('binlab-drop');
    const fileInput = document.getElementById('binlab-file');
    const binInfo = document.getElementById('binlab-info');
    const fnEl = document.getElementById('binlab-fname');
    const fsEl = document.getElementById('binlab-fsize');
    const clearBtn = document.getElementById('binlab-clear');
    const terminal = document.getElementById('binlab-terminal');

    if (!drop) return;

    // Sub-nav switching
    document.querySelectorAll('#tab-binlab .binlab-subbtn').forEach(btn => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('#tab-binlab .binlab-subbtn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('#tab-binlab .binlab-panel').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        const panel = document.getElementById('binlab-panel-' + btn.dataset.panel);
        if (panel) panel.classList.add('active');
      });
    });

    drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('drag-over'); });
    drop.addEventListener('dragleave', () => drop.classList.remove('drag-over'));
    drop.addEventListener('drop', e => {
      e.preventDefault(); drop.classList.remove('drag-over');
      const f = e.dataTransfer.files[0]; if (f) handleFile(f);
    });
    drop.addEventListener('click', e => {
      if (e.target !== fileInput) fileInput.click();
    });
    if (fileInput) fileInput.addEventListener('change', e => {
      const f = e.target.files[0]; if (f) handleFile(f);
    });

    async function handleFile(file) {
      drop.style.display = 'none';
      binInfo.style.display = 'block';
      fnEl.textContent = file.name;
      fsEl.textContent = '(' + (file.size > 1048576
        ? (file.size/1048576).toFixed(1)+'MB'
        : Math.round(file.size/1024)+'KB') + ')';
      terminal.innerHTML = '<div class="empty-msg">Uploading…</div>';

      // Read as base64
      const ab = await file.arrayBuffer();
      const bytes = new Uint8Array(ab);
      let binary = '';
      const chunk = 8192;
      for (let i = 0; i < bytes.length; i += chunk)
        binary += String.fromCharCode(...bytes.subarray(i, i+chunk));
      const b64 = btoa(binary);

      try {
        const r = await fetch('/api/binary/upload', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({filename: file.name, data: b64}),
        });
        const d = await r.json();
        if (!d.file_id) { terminal.textContent = 'Upload failed: ' + JSON.stringify(d); return; }
        _binFileId = d.file_id;
        terminal.innerHTML = `<span class="bl-line-ok">File uploaded (${d.size} bytes). Select a tool above to analyze.</span>`;
        // Auto-run identify
        runBinTool('identify');
      } catch (e) {
        terminal.textContent = 'Upload error: ' + e;
      }
    }

    if (clearBtn) clearBtn.addEventListener('click', () => {
      _binFileId = null;
      if (_binEs) { _binEs.close(); _binEs = null; }
      drop.style.display = '';
      binInfo.style.display = 'none';
      terminal.innerHTML = '<div class="empty-msg">Select a tool above to run</div>';
      if (fileInput) fileInput.value = '';
    });

    document.querySelectorAll('#tab-binlab .binlab-tool-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        const isUtil = btn.classList.contains('binlab-util-btn');
        if (!isUtil && !_binFileId) { terminal.textContent = 'Upload a file first.'; return; }
        if (isUtil) {
          // utility tools: prompt for arg then run without a file
          const promptText = btn.dataset.prompt || 'Argument:';
          const arg = prompt(promptText);
          if (arg === null) return;
          runBinUtilTool(btn.dataset.cmd, arg.trim());
        } else {
          runBinTool(btn.dataset.cmd);
        }
      });
    });

    function runBinTool(cmd) {
      if (!_binFileId) return;
      if (_binEs) { _binEs.close(); _binEs = null; }
      terminal.innerHTML = '';
      document.querySelectorAll('#tab-binlab .binlab-tool-btn').forEach(b => {
        b.classList.toggle('running', b.dataset.cmd === cmd);
      });

      fetch('/api/binary/run', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({file_id: _binFileId, cmd}),
      }).then(r => r.json()).then(d => {
        if (!d.job_id) { terminal.textContent = 'Error: ' + JSON.stringify(d); return; }
        const es = new EventSource('/api/binary/stream/' + d.job_id);
        _binEs = es;
        es.addEventListener('line', e => {
          const line = JSON.parse(e.data);
          appendBinLine(line);
        });
        es.addEventListener('done', () => {
          es.close(); _binEs = null;
          document.querySelectorAll('#tab-binlab .binlab-tool-btn').forEach(b => b.classList.remove('running'));
        });
        es.onerror = () => { es.close(); _binEs = null; };
      }).catch(e => { terminal.textContent = 'Error: ' + e; });
    }

    function runBinUtilTool(cmd, arg) {
      if (_binEs) { _binEs.close(); _binEs = null; }
      terminal.innerHTML = '';
      document.querySelectorAll('#tab-binlab .binlab-tool-btn').forEach(b => {
        b.classList.toggle('running', b.dataset.cmd === cmd);
      });
      fetch('/api/binary/run', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({file_id: '__nofile__', cmd, extra: arg ? [arg] : []}),
      }).then(r => r.json()).then(d => {
        if (!d.job_id) { terminal.textContent = 'Error: ' + JSON.stringify(d); return; }
        const es = new EventSource('/api/binary/stream/' + d.job_id);
        _binEs = es;
        es.addEventListener('line', e => appendBinLine(JSON.parse(e.data)));
        es.addEventListener('done', () => {
          es.close(); _binEs = null;
          document.querySelectorAll('#tab-binlab .binlab-tool-btn').forEach(b => b.classList.remove('running'));
        });
        es.onerror = () => { es.close(); _binEs = null; };
      }).catch(e => { terminal.textContent = 'Error: ' + e; });
    }

    function appendBinLine(line) {
      const div = document.createElement('div');
      let cls = '';
      if (line.startsWith('[OK]') || line.startsWith('OK:'))  cls = 'bl-line-ok';
      else if (line.startsWith('[ERR]') || line.startsWith('ERROR') || line.startsWith('error')) cls = 'bl-line-err';
      else if (line.startsWith('[WARN]') || line.startsWith('WARN'))  cls = 'bl-line-warn';
      else if (line.startsWith('──') || line.startsWith('===') || line.startsWith('---')) cls = 'bl-line-sep';
      else if (line.match(/^[A-Z][A-Z _]{2,}:?\s*$/)) cls = 'bl-line-head';
      if (cls) div.className = cls;
      div.textContent = line;
      if (terminal.querySelector('.empty-msg')) terminal.innerHTML = '';
      terminal.appendChild(div);
      terminal.scrollTop = terminal.scrollHeight;
    }
  })();

})();
</script>
</body>
</html>"""
