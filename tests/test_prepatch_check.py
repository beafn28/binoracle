"""Tests for prepatch_check.py -- the ReproBench-inspired pre-patch ground-truth check.

ReproBench (arXiv:2609.34450) found that 45.3% of agent "successful" CVE reproductions in
their study actually simulated the vulnerability against a fabricated/incorrect environment
rather than exercising the real pre-patch code path. binoracle already fetches the real patch
diff (cve_intel.py / diff_analyzer.py / websource.fetch_*_patch_diff) -- this module's job is
only to check that the diff's removed (= vulnerable) lines are genuinely present in whatever
source the Docker lab is built from, BEFORE any exploit attempt is trusted.

The REAL_AIOHTTP_DIFF fixture below is the actual `raw_diff_snippet`/patch_diff_analysis text
binoracle fetched and stored for CVE-2024-23334 (aiohttp static-file path traversal via
symlink, verified=True/confidence=confirmed in binoracle_batch_reports/CVE-2024-23334.json) --
copied verbatim from that campaign report, not synthesized. The removed lines in it are the
exact vulnerable lines from the real aiohttp 3.9.1 `web_urldispatcher.py` (confirmed by
directly `pip download`-ing aiohttp 3.9.1 and 3.9.2 and grepping both trees -- see the
CAMPAIGN_2026-12-05.md entry for 2026-12-12 for that live confirmation)."""
import json
import os
import tempfile

from binoracle.workflows.prepatch_check import (
    extract_removed_lines,
    maybe_verify_prepatch_from_sidecar,
    read_patch_diff_sidecar,
    verify_prepatch_code_present,
    write_patch_diff_sidecar,
)

# Verbatim excerpt of the real patch diff binoracle fetched for CVE-2024-23334 (aiohttp).
REAL_AIOHTTP_DIFF = """diff --git a/aiohttp/web_urldispatcher.py b/aiohttp/web_urldispatcher.py
index fee4f61a1aa..a05ac6cc3de 100644
--- a/aiohttp/web_urldispatcher.py
+++ b/aiohttp/web_urldispatcher.py
@@ -573,9 +573,14 @@ def url_for(  # type: ignore[override]
             url = url / filename

         if append_version:
+            unresolved_path = self._directory.joinpath(filename)
             try:
-                filepath = self._directory.joinpath(filename).resolve()
-                if not self._follow_symlinks:
+                if self._follow_symlinks:
+                    normalized_path = Path(os.path.normpath(unresolved_path))
+                    normalized_path.relative_to(self._directory)
+                    filepath = normalized_path.resolve()
+                else:
+                    filepath = unresolved_path.resolve()
                     filepath.relative_to(self._directory)
             except (ValueError, FileNotFoundError):
                 # ValueError for case when path point to symlink
"""


def _write_tree(tmpdir: str, relpath: str, content: str) -> None:
    full = os.path.join(tmpdir, relpath)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)


# ── (a) vulnerable lines ARE present in the lab's source → check passes (True) ────────────

def test_present_in_vulnerable_source_returns_true():
    vulnerable_source = (
        "        if append_version:\n"
        "            try:\n"
        "                filepath = self._directory.joinpath(filename).resolve()\n"
        "                if not self._follow_symlinks:\n"
        "                    filepath.relative_to(self._directory)\n"
        "            except (ValueError, FileNotFoundError):\n"
        "                return web.HTTPNotFound()\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "aiohttp/web_urldispatcher.py", vulnerable_source)
        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=REAL_AIOHTTP_DIFF)
    assert result is True


def test_present_with_whitespace_drift_still_matches():
    """Fuzzy match requirement: minor reformatting (extra/variable indentation) must NOT
    cause a false "absent" -- only an exact byte match would miss this."""
    reformatted_source = (
        "if append_version:\n"
        "  try:\n"
        "    filepath = self._directory.joinpath(filename).resolve()\n"
        "    if not self._follow_symlinks:\n"
        "      filepath.relative_to(self._directory)\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "aiohttp/web_urldispatcher.py", reformatted_source)
        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=REAL_AIOHTTP_DIFF)
    assert result is True


# ── (b) vulnerable lines are ABSENT (lab built the patched version) → check flags it ──────

def test_absent_in_patched_source_returns_false():
    patched_source = (
        "        if append_version:\n"
        "            unresolved_path = self._directory.joinpath(filename)\n"
        "            try:\n"
        "                if self._follow_symlinks:\n"
        "                    normalized_path = Path(os.path.normpath(unresolved_path))\n"
        "                    normalized_path.relative_to(self._directory)\n"
        "                    filepath = normalized_path.resolve()\n"
        "                else:\n"
        "                    filepath = unresolved_path.resolve()\n"
        "                    filepath.relative_to(self._directory)\n"
        "            except (ValueError, FileNotFoundError):\n"
        "                return web.HTTPNotFound()\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "aiohttp/web_urldispatcher.py", patched_source)
        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=REAL_AIOHTTP_DIFF)
    assert result is False


def test_absent_entirely_unrelated_source_returns_false():
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", "print('hello world')\n")
        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=REAL_AIOHTTP_DIFF)
    assert result is False


# ── (c) no patch diff available → None/uncheckable, never a false flag ─────────────────────

def test_no_patch_diff_returns_none():
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", "print('hello world')\n")
        assert verify_prepatch_code_present(source_dir=tmp, patch_diff=None) is None
        assert verify_prepatch_code_present(source_dir=tmp, patch_diff={}) is None
        assert verify_prepatch_code_present(source_dir=tmp, patch_diff="") is None


def test_patch_diff_with_no_meaningful_removed_lines_returns_none():
    """A pure-addition diff (new file, or a fix that only ADDS a check without removing
    anything) has no vulnerable-code signal to check against -- must be None, not False."""
    pure_addition_diff = {
        "removed_code": [],
        "added_checks": ["if not current_user_can('manage_options'): wp_die();"],
    }
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", "print('hello world')\n")
        assert verify_prepatch_code_present(source_dir=tmp, patch_diff=pure_addition_diff) is None


def test_no_source_or_container_returns_none():
    assert verify_prepatch_code_present(source_dir="", patch_diff=REAL_AIOHTTP_DIFF) is None
    assert verify_prepatch_code_present(source_dir="/nonexistent/path/xyz",
                                         patch_diff=REAL_AIOHTTP_DIFF) is None


# ── extract_removed_lines: all the shapes patch-diff producers actually emit ───────────────

def test_extract_removed_lines_from_bare_string():
    """auto_enrich_before_analysis() stores inv.llm_notes["patch_diff_analysis"] as a bare
    raw-diff string -- confirmed live in binoracle_batch_reports/CVE-2024-23334.json."""
    removed = extract_removed_lines(REAL_AIOHTTP_DIFF)
    assert any("joinpath(filename).resolve()" in ln for ln in removed)
    assert any("follow_symlinks" in ln for ln in removed)


def test_extract_removed_lines_from_diff_analyzer_dict():
    patch_diff = {"removed_code": ["$wpdb->query(\"SELECT * FROM x WHERE id=\" . $_GET['id']);"]}
    removed = extract_removed_lines(patch_diff)
    assert removed == patch_diff["removed_code"]


def test_extract_removed_lines_from_vulnerable_lines_dicts():
    patch_diff = {"vulnerable_lines": [{"file": "x.php", "line_no": 10, "content": "eval($_GET['x']);"}]}
    assert extract_removed_lines(patch_diff) == ["eval($_GET['x']);"]


def test_extract_removed_lines_from_raw_diff_snippet_dict():
    patch_diff = {"raw_diff_snippet": REAL_AIOHTTP_DIFF}
    removed = extract_removed_lines(patch_diff)
    assert any("joinpath(filename).resolve()" in ln for ln in removed)


def test_extract_removed_lines_from_patchdiff_dataclass():
    from binoracle.workflows.patchdiff import PatchDiffAnalysis
    pda = PatchDiffAnalysis(removed_lines=["os.system(cmd)"])
    assert extract_removed_lines(pda) == ["os.system(cmd)"]


def test_extract_removed_lines_none_and_garbage():
    assert extract_removed_lines(None) == []
    assert extract_removed_lines(12345) == []
    assert extract_removed_lines({"unrelated_key": "value"}) == []


# ── sidecar hand-off (cve_agent.py write -> genericverify.py read, no shared param needed) ──

def test_sidecar_roundtrip():
    with tempfile.TemporaryDirectory() as tmp:
        patch_diff = {"removed_code": ["dangerous_sink($_GET['x']);"]}
        assert write_patch_diff_sidecar(tmp, patch_diff) is True
        loaded = read_patch_diff_sidecar(tmp)
        assert loaded == patch_diff


def test_sidecar_absent_returns_none():
    with tempfile.TemporaryDirectory() as tmp:
        assert read_patch_diff_sidecar(tmp) is None


def test_maybe_verify_from_sidecar_end_to_end():
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "aiohttp/web_urldispatcher.py",
                    "filepath = self._directory.joinpath(filename).resolve()\n"
                    "if not self._follow_symlinks:\n")
        write_patch_diff_sidecar(tmp, {"raw_diff_snippet": REAL_AIOHTTP_DIFF})
        assert maybe_verify_prepatch_from_sidecar(tmp) is True


def test_maybe_verify_from_sidecar_no_sidecar_is_none_not_false():
    """The overwhelming majority of call sites through _bootstrap_generic_lab will have no
    sidecar yet (patch diff never fetched, or not a web/source-based lab) -- this must stay
    silently uncheckable (None), never surface as a False warning."""
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", "print('hi')\n")
        assert maybe_verify_prepatch_from_sidecar(tmp) is None


def test_write_patch_diff_sidecar_handles_bad_inputs_gracefully():
    assert write_patch_diff_sidecar("", {"removed_code": ["x"]}) is False
    assert write_patch_diff_sidecar("/nonexistent/dir/xyz", {"removed_code": ["x"]}) is False
    assert write_patch_diff_sidecar("/tmp", {}) is False


# ── sanity: the sidecar is valid JSON on disk (so any other language/tool could read it too) ─

def test_sidecar_file_is_plain_json():
    with tempfile.TemporaryDirectory() as tmp:
        write_patch_diff_sidecar(tmp, {"removed_code": ["a"], "fix_type": "sqli"})
        with open(os.path.join(tmp, ".binoracle_patch_diff.json"), encoding="utf-8") as f:
            data = json.load(f)
        assert data["fix_type"] == "sqli"
