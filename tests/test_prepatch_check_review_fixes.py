"""Regression tests for the CRITICAL bugs a `/code-review high` run found in
`prepatch_check.py` on 2026-12-12 (the same day the ReproBench-inspired check was added) --
see binoracle_batch_reports/CAMPAIGN_2026-12-05.md for the full writeup. Each test below
corresponds 1:1 to one of the six findings:

  1. CRITICAL self-contamination: the sidecar file (`.binoracle_patch_diff.json`) written by
     `write_patch_diff_sidecar()` lives INSIDE `source_dir` and was being scanned by
     `_scan_source_dir_for_lines()` along with everything else -- so the check almost
     tautologically found its own target lines inside its own metadata file and returned
     `True` regardless of what the actual application code said. This is the single most
     important fix in this file: it defeated the entire point of the feature.
  2. The container search only ever grepped `_CONTAINER_SEARCH_ROOTS[:1]` ("/app"), even though
     WordPress/Drupal/Joomla containers mount code at "/var/www/html" -- so the container
     fallback always searched the wrong path for those labs.
  3. `_scan_source_dir_for_lines` used to collapse an entire file into one whitespace-
     normalized blob before substring-matching, which can spuriously join two unrelated
     adjacent lines into a false match.
  4. `verify_prepatch_code_present` treated `source_dir` and `container` as mutually exclusive
     (an early `return` inside the `source_dir` branch), so a container was never consulted as
     a corroborating fallback when the source checkout was stale/incomplete.
  5. `genericverify._bootstrap_raw_tcp_lab` (the 5th lab-bootstrap entry point, for non-HTTP/
     raw-TCP CVEs) was never wired to the check at all.
  6. The wiring block was duplicated near-verbatim across 4 (now 5) call sites instead of
     living in one shared helper -- which is exactly how #5 got missed in the first place.
"""
import os
import tempfile

from binoracle.workflows.prepatch_check import (
    _existing_container_roots,
    _scan_container_for_lines,
    _scan_source_dir_for_lines,
    run_prepatch_check_and_log,
    verify_prepatch_code_present,
    write_patch_diff_sidecar,
)

_SIDECAR_PATCH_DIFF = {
    "removed_code": [
        '$wpdb->query("SELECT * FROM wp_x WHERE id=" . $_GET[\'id\']);',
    ],
}
_VULNERABLE_PHP_SOURCE = (
    "<?php\n"
    '$wpdb->query("SELECT * FROM wp_x WHERE id=" . $_GET[\'id\']);\n'
)


def _write_tree(tmpdir: str, relpath: str, content: str) -> None:
    full = os.path.join(tmpdir, relpath)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)


# ── (1) CRITICAL: self-contamination via the sidecar file ──────────────────────────────────

def test_sidecar_only_occurrence_does_not_tautologically_confirm():
    """Adversarial case the review asked for explicitly: a source_dir whose ONLY occurrence of
    the target lines is inside the sidecar file itself (never in any real application file).
    Before the fix, `_scan_source_dir_for_lines` walked the sidecar along with everything
    else, found its own JSON-escaped copy of the removed lines, and returned True -- a
    tautology that would "confirm" ANY lab, patched, wrong-version, or even an empty
    placeholder repo, as long as cve_agent.py had dropped a sidecar for it. After the fix, the
    sidecar must be excluded from the scan, so this genuinely-unpatched-looking source (it
    has NO real occurrence of the vulnerable line anywhere else) correctly returns False."""
    # Deliberately no double quotes/backslashes in the removed line: JSON-encoding those
    # characters inside the sidecar would otherwise escape them and (by accident, not by the
    # fix) prevent the exact self-match -- this fixture isolates the real bug instead of an
    # artifact of JSON string escaping.
    patch_diff = {"removed_code": [
        "eval($_GET['cmd_payload_token']);",
    ]}
    with tempfile.TemporaryDirectory() as tmp:
        # The only "real" application file is already patched -- it does NOT contain the
        # vulnerable line anywhere.
        _write_tree(tmp, "app.php",
                    "<?php\n// already patched, no eval() of user input anywhere\necho 'safe';\n")
        # The sidecar is the ONLY place the raw vulnerable line text appears in source_dir.
        assert write_patch_diff_sidecar(tmp, patch_diff) is True

        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=patch_diff)

    assert result is False, (
        "tautological self-match via the sidecar file: the check found its own target lines "
        "inside its own .binoracle_patch_diff.json metadata file and incorrectly reported the "
        "lab as confirmed-vulnerable")


def test_sidecar_excluded_but_real_file_still_detected():
    """Sanity complement to the test above: excluding the sidecar must not break genuine
    detection when the vulnerable line IS also present in a real application file."""
    patch_diff = {"removed_code": [
        "$wpdb->query(\"SELECT * FROM wp_x WHERE id=\" . $_GET['id']);",
    ]}
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.php", _VULNERABLE_PHP_SOURCE)
        assert write_patch_diff_sidecar(tmp, patch_diff) is True
        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=patch_diff)
    assert result is True


def test_scan_source_dir_for_lines_skips_sidecar_file_directly():
    """Narrower unit test directly on the scanning primitive, independent of the public
    verify_prepatch_code_present ratio logic."""
    targets = ["totally_unique_sidecar_only_token_zzz"]
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", "print('nothing interesting here')\n")
        write_patch_diff_sidecar(tmp, {"removed_code": [targets[0]]})
        found = _scan_source_dir_for_lines(tmp, targets)
    assert found == set()


# ── (2) container search must try more than just "/app" ────────────────────────────────────

class _FakeCP:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def test_existing_container_roots_probes_all_candidates(monkeypatch):
    import binoracle.workflows.prepatch_check as pc

    seen_scripts = []

    def fake_run(cmd, **kwargs):
        assert cmd[:3] == ["docker", "exec", "fake-container"]
        assert cmd[3] == "sh" and cmd[4] == "-c"
        seen_scripts.append(cmd[5])
        # Simulate only /var/www/html existing in this container.
        return _FakeCP(returncode=0, stdout="/var/www/html\n")

    monkeypatch.setattr(pc.subprocess, "run", fake_run)
    roots = _existing_container_roots("fake-container", pc._CONTAINER_SEARCH_ROOTS)
    assert roots == ["/var/www/html"]
    # One round trip probing every candidate root, not a hardcoded single path.
    assert len(seen_scripts) == 1
    for root in pc._CONTAINER_SEARCH_ROOTS:
        assert root in seen_scripts[0]


def test_container_scan_finds_lines_under_var_www_html_not_just_app(monkeypatch):
    """The actual regression: WordPress/Drupal/Joomla containers mount code at
    /var/www/html, not /app. Before the fix, the grep call sites hard-sliced to
    `_CONTAINER_SEARCH_ROOTS[:1]` == ("/app",), so a genuinely-vulnerable, correctly-versioned
    WordPress container would never be searched in the right place and would wrongly report
    prepatch_code_confirmed=False."""
    import binoracle.workflows.prepatch_check as pc

    needle = "a_distinctive_vulnerable_sink_call_xyz"

    def fake_run(cmd, **kwargs):
        assert cmd[0] == "docker" and cmd[1] == "exec"
        if cmd[3] == "sh":
            # Only /var/www/html exists in this container (the WP/Drupal/Joomla case).
            return _FakeCP(returncode=0, stdout="/var/www/html\n")
        if cmd[3] == "grep":
            if "/var/www/html" in cmd:
                return _FakeCP(returncode=0)  # grep found it under the real root
            return _FakeCP(returncode=2)  # path doesn't exist in this container
        raise AssertionError(f"unexpected docker exec subcommand: {cmd[3]!r}")

    monkeypatch.setattr(pc.subprocess, "run", fake_run)
    found = _scan_container_for_lines("fake-container", [needle])
    assert found == {0}


def test_container_scan_uncheckable_when_no_known_root_exists(monkeypatch):
    """None of the known container layouts exist (or docker exec itself never worked) --
    must be None (uncheckable), never conflated with "searched and found nothing"."""
    import binoracle.workflows.prepatch_check as pc

    def fake_run(cmd, **kwargs):
        if cmd[3] == "sh":
            return _FakeCP(returncode=0, stdout="")  # nothing exists
        raise AssertionError("grep should never be reached when no root exists")

    monkeypatch.setattr(pc.subprocess, "run", fake_run)
    found = _scan_container_for_lines("fake-container", ["whatever"])
    assert found is None


# ── (3) line-boundary preservation: no cross-line join false positives ─────────────────────

def test_cross_line_join_does_not_produce_a_false_positive():
    """The exact failure mode the review described: a file whose line N ends in one token and
    line N+1 starts with another, which -- if the whole file were collapsed into a single
    whitespace-normalized blob -- would accidentally reconstruct a target string that does not
    actually exist on any single physical line."""
    target_line = "CALL_SINK_TOKEN NEXT_ARG_TOKEN"  # single space, as it would appear in real code
    patch_diff = {"removed_code": [target_line]}
    source = (
        "some_prefix_line();\n"
        "CALL_SINK_TOKEN\n"
        "NEXT_ARG_TOKEN\n"
        "some_suffix_line();\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", source)
        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=patch_diff)
    assert result is False, (
        "cross-line join false positive: 'CALL_SINK_TOKEN' and 'NEXT_ARG_TOKEN' are on two "
        "separate, unrelated physical lines but were matched as if adjacent")


def test_cross_line_join_fixture_direct_on_scan_primitive():
    targets = ["CALL_SINK_TOKEN NEXT_ARG_TOKEN"]
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py",
                    "prefix();\nCALL_SINK_TOKEN\nNEXT_ARG_TOKEN\nsuffix();\n")
        found = _scan_source_dir_for_lines(tmp, targets)
    assert found == set()


def test_same_line_match_still_works_after_per_line_normalization():
    """Sanity complement: the fix must not break matching when the target genuinely IS on one
    physical line, including with whitespace/indentation drift on that same line."""
    targets = ["CALL_SINK_TOKEN NEXT_ARG_TOKEN"]
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", "    CALL_SINK_TOKEN    NEXT_ARG_TOKEN   \n")
        found = _scan_source_dir_for_lines(tmp, targets)
    assert found == {0}


# ── (4) source_dir and container are corroborating, not mutually exclusive ─────────────────

def test_source_false_falls_through_to_container_corroboration(monkeypatch, tmp_path):
    """A stale/incomplete local checkout (source_dir match ratio below threshold) must not
    short-circuit the whole check -- a live, correctly-versioned container given alongside it
    should still be consulted, and confirming presence there should count."""
    import binoracle.workflows.prepatch_check as pc

    patch_diff = {"removed_code": ["UNIQUE_VULN_LINE_TOKEN_FOR_FALLTHROUGH_TEST"]}
    (tmp_path / "app.py").write_text("print('patched, nothing vulnerable here')\n")

    monkeypatch.setattr(pc, "_scan_container_for_lines", lambda container, targets, timeout=10: {0})

    result = verify_prepatch_code_present(
        source_dir=str(tmp_path), patch_diff=patch_diff, container="live-container")
    assert result is True


def test_both_source_and_container_fail_returns_false(monkeypatch, tmp_path):
    import binoracle.workflows.prepatch_check as pc

    patch_diff = {"removed_code": ["UNIQUE_VULN_LINE_TOKEN_BOTH_FAIL_TEST"]}
    (tmp_path / "app.py").write_text("print('nothing here')\n")

    monkeypatch.setattr(pc, "_scan_container_for_lines", lambda container, targets, timeout=10: set())

    result = verify_prepatch_code_present(
        source_dir=str(tmp_path), patch_diff=patch_diff, container="live-container")
    assert result is False


def test_source_false_and_container_uncheckable_still_returns_false():
    """Only source_dir could actually be checked (no container given at all) -- a False there
    must still surface as False, not get upgraded to None just because a container COULD have
    been consulted in theory."""
    patch_diff = {"removed_code": ["UNIQUE_VULN_LINE_TOKEN_NO_CONTAINER_GIVEN"]}
    with tempfile.TemporaryDirectory() as tmp:
        _write_tree(tmp, "app.py", "print('nothing here')\n")
        result = verify_prepatch_code_present(source_dir=tmp, patch_diff=patch_diff)
    assert result is False


# ── (5) genericverify._bootstrap_raw_tcp_lab is now wired to the check ─────────────────────

def test_bootstrap_raw_tcp_lab_wires_prepatch_check_into_evidence(monkeypatch, tmp_path):
    import binoracle.workflows.genericverify as gv
    from binoracle.workflows.wpverify import WpVerifyResult

    class _FakeCompletedProcess:
        returncode = 0
        stdout = ""
        stderr = ""

    class _FakeLab:
        def __init__(self, tag):
            pass

        def build_and_run(self, target, **kw):
            return _FakeCompletedProcess()

        def discover_raw_tcp(self, payload, **kw):
            return ("fake-container", 61616, "127.0.0.1", b"discovery-response")

        def teardown(self):
            pass

    monkeypatch.setattr(gv, "_GenericLab", _FakeLab)

    source_dir = tmp_path / "vuln-src"
    source_dir.mkdir()
    (source_dir / "vuln.c").write_text(_VULNERABLE_PHP_SOURCE)
    assert write_patch_diff_sidecar(str(source_dir), _SIDECAR_PATCH_DIFF) is True

    res = WpVerifyResult()
    boot = gv._bootstrap_raw_tcp_lab(
        str(source_dir), lambda _m: None, res, 600.0, b"hello",
        dockerfile_body="FROM scratch\n")

    assert boot is not None
    assert res.evidence.get("prepatch_code_confirmed") is True


def test_bootstrap_raw_tcp_lab_no_sidecar_leaves_evidence_unset(monkeypatch, tmp_path):
    import binoracle.workflows.genericverify as gv
    from binoracle.workflows.wpverify import WpVerifyResult

    class _FakeCompletedProcess:
        returncode = 0
        stdout = ""
        stderr = ""

    class _FakeLab:
        def __init__(self, tag):
            pass

        def build_and_run(self, target, **kw):
            return _FakeCompletedProcess()

        def discover_raw_tcp(self, payload, **kw):
            return ("fake-container", 61616, "127.0.0.1", b"discovery-response")

        def teardown(self):
            pass

    monkeypatch.setattr(gv, "_GenericLab", _FakeLab)

    source_dir = tmp_path / "some-src"
    source_dir.mkdir()
    (source_dir / "some.c").write_text("// nothing interesting\n")

    res = WpVerifyResult()
    boot = gv._bootstrap_raw_tcp_lab(
        str(source_dir), lambda _m: None, res, 600.0, b"hello",
        dockerfile_body="FROM scratch\n")

    assert boot is not None
    assert "prepatch_code_confirmed" not in res.evidence


# ── (6) one shared helper, not 5 pasted blocks ──────────────────────────────────────────────

def test_run_prepatch_check_and_log_records_evidence_and_warns_on_false(tmp_path):
    class _Res:
        def __init__(self):
            self.evidence = {}

    logs = []
    patch_diff = {"removed_code": ["UNIQUE_VULN_LINE_TOKEN_FOR_HELPER_TEST"]}
    (tmp_path / "app.py").write_text("print('patched already')\n")
    assert write_patch_diff_sidecar(str(tmp_path), patch_diff) is True

    res = _Res()
    result = run_prepatch_check_and_log(res, str(tmp_path), "", logs.append)

    assert result is False
    assert res.evidence.get("prepatch_code_confirmed") is False
    assert any("prepatch_code_confirmed=False" in m for m in logs)


def test_run_prepatch_check_and_log_no_sidecar_stays_silent(tmp_path):
    class _Res:
        def __init__(self):
            self.evidence = {}

    logs = []
    res = _Res()
    result = run_prepatch_check_and_log(res, str(tmp_path), "", logs.append)

    assert result is None
    assert "prepatch_code_confirmed" not in res.evidence
    assert logs == []


def test_run_prepatch_check_and_log_never_raises(tmp_path):
    """Best-effort discipline: even if maybe_verify_prepatch_from_sidecar somehow raised, the
    shared helper must swallow it, same as every inline try/except it replaces did."""
    class _Res:
        def __init__(self):
            self.evidence = {}

    class _ExplodingRes:
        @property
        def evidence(self):
            raise RuntimeError("boom")

    res = _ExplodingRes()
    patch_diff = {"removed_code": ["UNIQUE_VULN_LINE_TOKEN_FOR_EXPLODING_RES_TEST"]}
    write_patch_diff_sidecar(str(tmp_path), patch_diff)
    # Must not raise, even though accessing res.evidence blows up.
    result = run_prepatch_check_and_log(res, str(tmp_path), "", lambda _m: None)
    assert result in (True, False, None)
