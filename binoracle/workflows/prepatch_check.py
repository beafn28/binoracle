"""Pre-patch ground-truth check (ReproBench-inspired).

Motivation (campaign 2026-12-12 competitive research): ReproBench (arXiv:2609.34450) found
that 45.3% of agent "successful" CVE reproductions in their study actually SIMULATED the
vulnerability against a fabricated/incorrect environment rather than exercising the real
pre-patch code path -- "something that looked right" mistaken for "the real vulnerable code
genuinely ran". CVE-Genie's pipeline has an analogous "RepoCritic" stage that checks the
cloned/built target is really the pre-patch vulnerable code BEFORE the exploit runs.

binoracle already HAS the ground truth needed for an equivalent check: `diff_analyzer.py` /
`websource.fetch_wp_plugin_patch_diff` / `fetch_github_patch_diff` / `fetch_github_commit_diff`
all parse the REAL patch diff and know exactly which lines were REMOVED by the fix -- those
removed lines ARE the vulnerable code. This module does not fetch anything new: given that
diff (in any of the shapes the engine already produces it in), it checks whether those removed
lines are still present (allowing whitespace/formatting drift, not byte-exact) in the actual
source the Docker lab is being built from -- or, as a fallback, inside a running container.

Semantics (`verify_prepatch_code_present`):
  - True  -> the vulnerable (pre-patch) lines were found: the lab is very likely built from
             genuinely vulnerable code.
  - False -> a patch diff WAS available, meaningful removed lines WERE extracted, but none (or
             too few) could be found in the lab's source/container -- the lab may be running an
             already-patched version, the wrong version entirely, or a synthetic/placeholder
             lab that never reproduces the real code path.
  - None  -> uncheckable: no patch diff was available, or it had no reusable "removed code"
             signal (e.g. the fix added validation but didn't remove the vulnerable line, or
             the diff is a pure-addition/new-file change). None is NOT a failure signal.

Confidence-impact decision (documented here, see CAMPAIGN_2026-12-05.md entry for 2026-12-12):
this is a BRAND NEW heuristic with an obvious false-negative risk (refactors, variable renames,
and reformatting between the vulnerable and patched tags can all make a textually-exact-ish
match fail even though the code IS still vulnerable). We therefore do NOT hard-block
`verified=True` on `prepatch_code_confirmed is False` in this first increment -- we only
surface it as `res.evidence["prepatch_code_confirmed"]` (True/False/None) for downstream
reporting/confidence-aggregation to use as a strong warning signal. Hard-blocking belongs to a
later increment, once the false-negative rate of the line-matching heuristic itself has been
measured against real campaign data.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Any, Callable, Iterable, List, Optional, Sequence

# ── sidecar file: the hand-off between cve_agent.py (fetches the patch diff) and any
#    verifier's lab-bootstrap routine (builds the Docker lab from `source_dir`) -- avoids
#    threading a new `patch_diff` parameter through every verify_* call site. ──────────────
_SIDECAR_NAME = ".binoracle_patch_diff.json"

# Directories never worth scanning: vendor/build/VCS noise, never where hand-written
# application source (and therefore the patch-diff's removed lines) would live.
_SKIP_DIRS = {
    ".git", ".svn", ".hg", "node_modules", "vendor", "bower_components",
    ".venv", "venv", "__pycache__", "dist", "build", ".next", "target",
    ".tox", ".mypy_cache", ".pytest_cache", "coverage",
}

# Binary/asset extensions: never contain source text, just wasted I/O.
_SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".bmp", ".webp", ".svg",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".webm", ".avi", ".mov",
    ".pdf", ".exe", ".dll", ".so", ".dylib", ".class", ".jar", ".o", ".a",
    ".pyc", ".pyo", ".min.js", ".min.css",
}

_MAX_FILE_BYTES = 2_000_000     # skip anything bigger (generated bundles, lockfiles, etc.)
_MAX_FILES_SCANNED = 6000       # bound total I/O for huge CMS-core checkouts
_WS_RE = re.compile(r"\s+")


# ── line extraction: normalize whatever shape the patch-diff happens to be in ──────────────

def extract_removed_lines(patch_diff) -> List[str]:
    """Pull the "removed" (= vulnerable, pre-patch) lines out of a patch-diff object,
    whatever shape it's in across binoracle's several patch-diff producers:

      - `patchdiff.PatchDiffAnalysis` dataclass (has `.removed_lines`)
      - `diff_analyzer.analyze_patch_diff()` dict (has `removed_code` / `vulnerable_lines`)
      - the dict actually stored in `inv.llm_notes["patch_diff_analysis"]` by
        `websource.fetch_wp_plugin_patch_diff` / `fetch_github_patch_diff` /
        `fetch_github_commit_diff` -- which only carries `raw_diff_snippet` (a truncated
        unified diff), so the "-" lines are parsed out of it here.
      - a bare `str`: `cve_agent.py`'s `auto_enrich_before_analysis()` path stores the raw
        unified diff text directly in `inv.llm_notes["patch_diff_analysis"]` (confirmed live
        against CVE-2024-23334's campaign report) -- treated the same way as the
        `raw_diff_snippet` dict key above.

    Returns [] when nothing usable is found (caller treats that as "uncheckable").
    """
    if patch_diff is None:
        return []

    # dataclass-shaped (patchdiff.PatchDiffAnalysis)
    if hasattr(patch_diff, "removed_lines"):
        lines = list(patch_diff.removed_lines or [])
        if lines:
            return lines

    if isinstance(patch_diff, str):
        return [ln[1:] for ln in patch_diff.splitlines()
                if ln.startswith("-") and not ln.startswith("---")]

    if not isinstance(patch_diff, dict):
        return []

    for key in ("removed_code", "removed_lines"):
        val = patch_diff.get(key)
        if val:
            return [v for v in val if isinstance(v, str)]

    vuln_lines = patch_diff.get("vulnerable_lines")
    if vuln_lines:
        out: List[str] = []
        for item in vuln_lines:
            if isinstance(item, dict) and item.get("content"):
                out.append(str(item["content"]))
            elif isinstance(item, str):
                out.append(item)
        if out:
            return out

    raw = (patch_diff.get("raw_diff_snippet") or patch_diff.get("raw_patch_text")
           or patch_diff.get("raw_hunk") or "")
    if raw:
        removed = [ln[1:] for ln in raw.splitlines()
                   if ln.startswith("-") and not ln.startswith("---")]
        if removed:
            return removed

    return []


def _normalize(line: str) -> str:
    """Whitespace-insensitive normalization: collapse all runs of whitespace to one space
    and strip the ends. Deliberately NOT byte-exact -- the task calls for allowing
    whitespace/minor formatting differences between the patch-diff tag and the lab's checkout."""
    return _WS_RE.sub(" ", line.strip())


def _is_meaningful(line: str) -> bool:
    """Filters out lines too generic to be a trustworthy signal on their own (bare braces,
    blank lines, single punctuation) -- matching those would produce false "present" hits
    almost anywhere, defeating the point of the check."""
    s = _normalize(line)
    if len(s) < 8:
        return False
    if not re.search(r"[A-Za-z0-9_]{3,}", s):
        return False
    return True


# ── scanning the lab's source tree ──────────────────────────────────────────────────────────

def _iter_text_files(source_dir: str, max_files: int = _MAX_FILES_SCANNED) -> Iterable[str]:
    count = 0
    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for fname in files:
            if count >= max_files:
                return
            # CRITICAL: never scan this module's own sidecar file. write_patch_diff_sidecar()
            # drops the raw patch-diff JSON (containing the removed/vulnerable lines verbatim,
            # just JSON-escaped) directly inside source_dir -- scanning it back would make this
            # check tautologically find its own target lines inside its own metadata file and
            # report "confirmed present" regardless of what the actual application code says,
            # completely defeating the point of the check. `.json` is not in `_SKIP_EXTS`
            # (plenty of real application config/source is legitimately JSON), so this file
            # must be excluded by exact name instead.
            if fname == _SIDECAR_NAME:
                continue
            _, ext = os.path.splitext(fname)
            if ext.lower() in _SKIP_EXTS:
                continue
            path = os.path.join(root, fname)
            try:
                if os.path.getsize(path) > _MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            count += 1
            yield path


def _scan_source_dir_for_lines(source_dir: str, targets: Sequence[str]) -> set:
    """Returns the set of indices (into `targets`) found verbatim (whitespace-normalized)
    somewhere in `source_dir`. Stops early once every target has been found.

    Matching is done per PHYSICAL LINE (each line individually whitespace-normalized), not by
    collapsing the whole file into one blob -- collapsing across newlines can spuriously join
    two unrelated adjacent lines (e.g. a file ending in `...foo(` whose next line starts with
    `bar)...` would erase the line boundary and falsely match a target line `foo(bar)` that
    doesn't actually exist in that file). Intra-line whitespace/formatting differences are
    still tolerated via `_normalize`, same as before."""
    found: set = set()
    remaining = set(range(len(targets)))
    if not remaining:
        return found
    for path in _iter_text_files(source_dir):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except OSError:
            continue
        if not content:
            continue
        norm_lines = [_normalize(ln) for ln in content.splitlines()]
        still = list(remaining)
        for idx in still:
            target = targets[idx]
            if any(target in nl for nl in norm_lines):
                found.add(idx)
                remaining.discard(idx)
        if not remaining:
            break
    return found


# ── fallback: scanning a running container (no local source checkout, e.g. docker_image-only
#    labs) via `docker exec ... grep`. Best-effort: any infra error here must NOT be conflated
#    with "line absent" -- an exec failure means the check didn't run, not that it found nothing.

_CONTAINER_SEARCH_ROOTS = ("/app", "/var/www/html", "/srv", "/usr/src/app", "/opt/app", "/")


def _existing_container_roots(container: str, roots: Sequence[str], timeout: int = 10) -> List[str]:
    """Probes which of `roots` actually exist inside `container` (one `docker exec ... sh -c`
    round trip, not one per root) so callers can grep only the real paths. A `grep` against a
    directory that doesn't exist exits non-zero for reasons that have nothing to do with
    whether the target lines are present, and that must never be conflated with "searched a
    real path and found nothing"."""
    if not container or not roots:
        return []
    script = "; ".join(f'[ -d "{r}" ] && echo "{r}"' for r in roots)
    try:
        r = subprocess.run(["docker", "exec", container, "sh", "-c", script],
                            capture_output=True, timeout=timeout, text=True)
    except Exception:
        return []
    out = r.stdout or ""
    roots_set = set(roots)
    return [ln.strip() for ln in out.splitlines() if ln.strip() in roots_set]


def _scan_container_for_lines(container: str, targets: Sequence[str], timeout: int = 10) -> Optional[set]:
    if not container:
        return None
    existing_roots = _existing_container_roots(container, _CONTAINER_SEARCH_ROOTS, timeout=timeout)
    if not existing_roots:
        # Either docker exec itself never worked, or NONE of the known container layouts
        # (WordPress/Drupal/Joomla mount at /var/www/html, generic images often at /app, ...)
        # exist in this container -- uncheckable, not "absent".
        return None
    found: set = set()
    any_exec_ok = False
    for idx, raw_line in enumerate(targets):
        needle = raw_line.strip()
        if not needle:
            continue
        # Literal match first (fast, exact); tolerant regex (whitespace-insensitive) if that fails.
        try:
            r = subprocess.run(
                ["docker", "exec", container, "grep", "-rlF", "--", needle] + existing_roots,
                capture_output=True, timeout=timeout)
            any_exec_ok = True
            if r.returncode == 0:
                found.add(idx)
                continue
        except Exception:
            continue
        try:
            pattern = re.escape(needle)
            pattern = re.sub(r"(\\ )+", r"\\s+", pattern)
            r2 = subprocess.run(
                ["docker", "exec", container, "grep", "-rlP", "--", pattern] + existing_roots,
                capture_output=True, timeout=timeout)
            any_exec_ok = True
            if r2.returncode == 0:
                found.add(idx)
        except Exception:
            continue
    if not any_exec_ok:
        return None  # docker exec itself never worked -- uncheckable, not "absent"
    return found


# ── public API ───────────────────────────────────────────────────────────────────────────

def verify_prepatch_code_present(source_dir: str = "", patch_diff=None, container: str = "",
                                  max_lines_checked: int = 15,
                                  min_match_ratio: float = 0.5) -> Optional[bool]:
    """Checks that the patch diff's REMOVED (= vulnerable, pre-patch) lines are actually
    present in the code the Docker lab is built from -- a ReproBench/RepoCritic-style ground
    truth check run BEFORE any exploit attempt. See module docstring for full semantics.

    `source_dir` is checked first (it's what gets COPY'd into the Docker build context for the
    overwhelming majority of labs); `container` (a running container name/id) is a fallback for
    labs built straight from a `docker_image` with no local checkout at all.

    Returns None (uncheckable) when there is no patch diff, no meaningful removed-line signal,
    or no source/container to check against -- callers must NOT treat None as a failure.
    """
    removed = extract_removed_lines(patch_diff)
    meaningful = [ln for ln in removed if _is_meaningful(ln)]
    if not meaningful:
        return None

    targets = [_normalize(ln) for ln in meaningful[:max_lines_checked]]
    targets = [t for t in targets if t]
    if not targets:
        return None

    # `source_dir` and `container` are treated as two INDEPENDENT, corroborating checks, not a
    # mutually-exclusive if/elif -- a lab with a slightly stale/incomplete local checkout (ratio
    # just under threshold) but a live, correctly-versioned container should still get the
    # container checked as a fallback before the check gives up. Either one confirming presence
    # is enough to return True; both have to fail (or be uncheckable) to return False; only when
    # NEITHER could be checked at all do we return None (uncheckable).
    source_result: Optional[bool] = None
    if source_dir and os.path.isdir(source_dir):
        found = _scan_source_dir_for_lines(source_dir, targets)
        ratio = len(found) / len(targets)
        source_result = ratio >= min_match_ratio
        if source_result:
            return True

    container_result: Optional[bool] = None
    if container:
        found_c = _scan_container_for_lines(container, meaningful[:max_lines_checked][:len(targets)])
        if found_c is not None:
            ratio_c = len(found_c) / len(targets)
            container_result = ratio_c >= min_match_ratio
            if container_result:
                return True

    if source_result is None and container_result is None:
        return None
    return False


# ── sidecar hand-off: cve_agent.py writes it once the patch diff is known; any verifier's
#    lab-bootstrap routine (e.g. genericverify._bootstrap_generic_lab) reads it opportunistically
#    right before the lab is handed off for exploitation. No verify_* signature needs to change. ─

def write_patch_diff_sidecar(source_dir: str, patch_diff: dict) -> bool:
    """Best-effort: writes the patch-diff dict next to the downloaded source so a later,
    unrelated lab-bootstrap call (which only ever receives `source_dir`, not the full
    Investigation/notes context) can still run the pre-patch check. Never raises."""
    if not source_dir or not patch_diff:
        return False
    try:
        if not os.path.isdir(source_dir):
            return False
        path = os.path.join(source_dir, _SIDECAR_NAME)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(patch_diff, f)
        return True
    except Exception:
        return False


def read_patch_diff_sidecar(source_dir: str) -> Optional[dict]:
    if not source_dir:
        return None
    path = os.path.join(source_dir, _SIDECAR_NAME)
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def maybe_verify_prepatch_from_sidecar(source_dir: str, container: str = "") -> Optional[bool]:
    """Convenience used by lab-bootstrap routines: loads the sidecar (if cve_agent.py wrote
    one for this `source_dir`) and runs `verify_prepatch_code_present`. Returns None (silently
    uncheckable) when there's no sidecar -- this is the common case for every call site that
    hasn't been wired to a fresh patch diff yet, and is deliberately NOT a warning."""
    patch_diff = read_patch_diff_sidecar(source_dir)
    if patch_diff is None:
        return None
    return verify_prepatch_code_present(source_dir=source_dir, patch_diff=patch_diff, container=container)


# ── shared call-site wiring: ONE implementation of the "run the check, log it, record it in
#    evidence" block every lab-bootstrap routine needs, instead of pasting the same ~9 lines
#    into wpverify.py/drupalverify.py/joomlaverify.py/genericverify.py (x2) independently --
#    which already caused one of them (genericverify._bootstrap_raw_tcp_lab) to be missed
#    entirely when the other four were wired in. Any FUTURE change to this wiring (a new
#    evidence key, a different log line, hard-blocking logic) now only needs editing here. ──

def run_prepatch_check_and_log(res: Any, source_dir: str, container: str,
                                step: Callable[[str], None]) -> Optional[bool]:
    """Runs the ReproBench-inspired pre-patch ground-truth check from whatever sidecar
    cve_agent.py may have dropped next to `source_dir` and -- when conclusive (not None) --
    records it as `res.evidence["prepatch_code_confirmed"]` and logs a `[WARN]` through `step`
    on a False result. `res` only needs an `.evidence` dict attribute (works with any
    verifier's result dataclass, e.g. WpVerifyResult). Never raises: this is a best-effort,
    non-blocking checkpoint, same discipline as every other call in this module."""
    try:
        prepatch_ok = maybe_verify_prepatch_from_sidecar(source_dir, container=str(container or ""))
        if prepatch_ok is not None:
            res.evidence["prepatch_code_confirmed"] = prepatch_ok
            if prepatch_ok is False:
                step("[WARN] prepatch_code_confirmed=False: el patch diff conocido no "
                     "encuentra sus lineas vulnerables en el source/container del lab -- "
                     "posible lab ya parcheado o version incorrecta (ver ReproBench 45.3%)")
        return prepatch_ok
    except Exception:
        return None
