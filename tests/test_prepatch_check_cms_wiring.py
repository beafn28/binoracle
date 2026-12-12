"""Wiring tests: prepatch_check.py's ReproBench-inspired pre-patch ground-truth check (see
tests/test_prepatch_check.py for the check's own unit tests) must also run from the three
CMS-specific lab-bootstrap routines -- wpverify._bootstrap_lab, drupalverify._bootstrap_drupal_lab,
joomlaverify._bootstrap_joomla_lab -- not just genericverify._bootstrap_generic_lab(), which was
the only call site wired in commit 93eac8e3. These three cover the majority of binoracle's actual
CVE queue (WordPress/Drupal/Joomla), so leaving them unwired left the check's highest-value targets
uncovered.

Sidecar hand-off: cve_agent.py._run_web_investigation() writes the `.binoracle_patch_diff.json`
sidecar next to `fr.local_path` BEFORE any CMS-kind dispatch happens (confirmed by reading that
call site: it fires unconditionally whenever `fr.local_path` and
`inv.llm_notes["patch_diff_analysis"]` are both set, well before the WordPress/Drupal/Joomla
`plugin_dir` resolution a few lines later) -- so the sidecar is already written for every CMS
investigation, and wiring only needed each bootstrap function to READ it via
`maybe_verify_prepatch_from_sidecar()`, the same convenience genericverify.py already uses.

Coverage note (documented honestly, see CAMPAIGN_2026-12-05.md 2026-12-12 entry): the WordPress
test below drives the REAL `_bootstrap_lab()` end-to-end against a fake `_Lab` (same pattern
tests/test_tools_and_config.py already uses for that function) all the way to a successful
`_LabSession` return, and is the fully-tested path. The Drupal/Joomla tests below also drive their
real bootstrap functions end-to-end with fakes, but are newer/less battle-tested than the
WordPress fake-lab pattern this file borrows from."""
import time

from binoracle.workflows.prepatch_check import write_patch_diff_sidecar

_SIDECAR_PATCH_DIFF = {
    "removed_code": [
        '$wpdb->query("SELECT * FROM wp_x WHERE id=" . $_GET[\'id\']);',
    ],
}
_VULNERABLE_PHP_SOURCE = (
    "<?php\n"
    '$wpdb->query("SELECT * FROM wp_x WHERE id=" . $_GET[\'id\']);\n'
)


class _FakeCompletedProcess:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _FakeSess:
    def get(self, url, **kw):
        class _R:
            status_code = 200
            text = ""
        return _R()


# ── WordPress: wpverify._bootstrap_lab -- fully tested end-to-end ─────────────────────────────

def test_wpverify_bootstrap_lab_wires_prepatch_check_into_evidence(monkeypatch, tmp_path):
    import binoracle.workflows.wpverify as wpverify

    class _FakeLab:
        def __init__(self):
            self.mysql = "fake-mysql"
            self.wp = "fake-wp"

        def setup_network_and_volume(self):
            pass

        def start_mysql(self, *a):
            return True

        def mysql_ready(self, *a, **kw):
            return True

        def start_wordpress(self, *a):
            return 12345

        def http_ready(self, *a):
            return True

        def wp_cli(self, *args, **kw):
            if args[:2] == ("user", "get"):
                return _FakeCompletedProcess(stdout="1")
            return _FakeCompletedProcess(returncode=0)

        def install_plugin(self, *a):
            return True

        def logs_tail(self, *a):
            return ""

        def sh(self, *a, **kw):
            class _R:
                stdout = "running"
            return _R()

    monkeypatch.setattr(wpverify, "_lab_host", lambda: "127.0.0.1")
    monkeypatch.setattr(wpverify, "_wp_login", lambda *a, **kw: _FakeSess())
    monkeypatch.setattr(wpverify, "_screenshot_authenticated", lambda *a, **kw: None)

    plugin_source_dir = tmp_path / "vuln-plugin"
    plugin_source_dir.mkdir()
    (plugin_source_dir / "vuln-plugin.php").write_text(_VULNERABLE_PHP_SOURCE)
    assert write_patch_diff_sidecar(str(plugin_source_dir), _SIDECAR_PATCH_DIFF) is True

    res = wpverify.WpVerifyResult()
    boot = wpverify._bootstrap_lab(_FakeLab(), str(plugin_source_dir), "vuln-plugin",
                                   lambda _m: None, res, time.time(), 1200.0)

    assert boot is not None
    assert res.evidence.get("prepatch_code_confirmed") is True


def test_wpverify_bootstrap_lab_no_sidecar_leaves_evidence_unset(monkeypatch, tmp_path):
    """No sidecar written (e.g. patch diff never fetched for this CVE) -- must stay silently
    absent from evidence, never surface as a False warning (None is not a failure signal)."""
    import binoracle.workflows.wpverify as wpverify

    class _FakeLab:
        def __init__(self):
            self.mysql = "fake-mysql"
            self.wp = "fake-wp"

        def setup_network_and_volume(self):
            pass

        def start_mysql(self, *a):
            return True

        def mysql_ready(self, *a, **kw):
            return True

        def start_wordpress(self, *a):
            return 12345

        def http_ready(self, *a):
            return True

        def wp_cli(self, *args, **kw):
            if args[:2] == ("user", "get"):
                return _FakeCompletedProcess(stdout="1")
            return _FakeCompletedProcess(returncode=0)

        def install_plugin(self, *a):
            return True

        def logs_tail(self, *a):
            return ""

        def sh(self, *a, **kw):
            class _R:
                stdout = "running"
            return _R()

    monkeypatch.setattr(wpverify, "_lab_host", lambda: "127.0.0.1")
    monkeypatch.setattr(wpverify, "_wp_login", lambda *a, **kw: _FakeSess())
    monkeypatch.setattr(wpverify, "_screenshot_authenticated", lambda *a, **kw: None)

    plugin_source_dir = tmp_path / "some-plugin"
    plugin_source_dir.mkdir()
    (plugin_source_dir / "some-plugin.php").write_text("<?php\n// nothing interesting\n")

    res = wpverify.WpVerifyResult()
    boot = wpverify._bootstrap_lab(_FakeLab(), str(plugin_source_dir), "some-plugin",
                                   lambda _m: None, res, time.time(), 1200.0)

    assert boot is not None
    assert "prepatch_code_confirmed" not in res.evidence


# ── Drupal: drupalverify._bootstrap_drupal_lab -- wired and tested, newer fake-lab pattern ────

def test_drupalverify_bootstrap_lab_wires_prepatch_check_into_evidence(monkeypatch, tmp_path):
    import binoracle.workflows.drupalverify as drupalverify

    class _FakeLab:
        def __init__(self):
            self.mysql = "fake-mysql"
            self.drupal = "fake-drupal"

        def ensure_drush_image(self, step):
            return True

        def setup_network(self):
            pass

        def start_mysql(self, *a):
            return True

        def mysql_ready(self, *a, **kw):
            return True

        def start_drupal(self, *a):
            return 12345

        def http_ready(self, *a):
            return True

        def drush(self, *args, **kw):
            return _FakeCompletedProcess(returncode=0)

        def install_module(self, *a):
            return True

        def logs_tail(self, *a):
            return ""

    monkeypatch.setattr(drupalverify, "_lab_host", lambda: "127.0.0.1")
    monkeypatch.setattr(drupalverify, "_drupal_login", lambda *a, **kw: _FakeSess())
    monkeypatch.setattr(drupalverify, "_try_drupal_oauth", lambda *a, **kw: None)

    module_source_dir = tmp_path / "vuln-module"
    module_source_dir.mkdir()
    (module_source_dir / "vuln_module.module").write_text(_VULNERABLE_PHP_SOURCE)
    assert write_patch_diff_sidecar(str(module_source_dir), _SIDECAR_PATCH_DIFF) is True

    res = drupalverify.WpVerifyResult()
    boot = drupalverify._bootstrap_drupal_lab(_FakeLab(), str(module_source_dir), "vuln-module",
                                              lambda _m: None, res, time.time(), 1200.0)

    assert boot is not None
    assert res.evidence.get("prepatch_code_confirmed") is True


# ── Joomla: joomlaverify._bootstrap_joomla_lab -- wired and tested, newer fake-lab pattern ────

def test_joomlaverify_bootstrap_lab_wires_prepatch_check_into_evidence(monkeypatch, tmp_path):
    import binoracle.workflows.joomlaverify as joomlaverify

    class _FakeLab:
        def __init__(self):
            self.mysql = "fake-mysql"
            self.joomla = "fake-joomla"

        def setup_network(self):
            pass

        def start_mysql(self, *a):
            return True

        def mysql_ready(self, *a, **kw):
            return True

        def start_joomla(self, *a):
            return 12345

        def install_ready(self, *a):
            return True

        def http_ready(self, *a):
            return True

        def mysql_query(self, sql):
            return "42"

        def install_extension(self, *a):
            return True

        def joomla_cli(self, *args, **kw):
            return _FakeCompletedProcess(returncode=0)

        def logs_tail(self, *a):
            return ""

    monkeypatch.setattr(joomlaverify, "_lab_host", lambda: "127.0.0.1")
    monkeypatch.setattr(joomlaverify, "_joomla_login", lambda *a, **kw: _FakeSess())

    ext_source_dir = tmp_path / "vuln-extension"
    ext_source_dir.mkdir()
    (ext_source_dir / "vuln_extension.php").write_text(_VULNERABLE_PHP_SOURCE)
    assert write_patch_diff_sidecar(str(ext_source_dir), _SIDECAR_PATCH_DIFF) is True

    res = joomlaverify.WpVerifyResult()
    boot = joomlaverify._bootstrap_joomla_lab(_FakeLab(), str(ext_source_dir), "vuln-extension",
                                              lambda _m: None, res, time.time(), 1200.0)

    assert boot is not None
    assert res.evidence.get("prepatch_code_confirmed") is True
