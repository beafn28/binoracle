"""Test (no Docker, no network — pure unit test, always runs) for a gap found while
researching binoracle's SSRF *weaponization* step (`_weaponize_ssrf` in
binoracle/workflows/weaponize.py).

Context: the engine already has a REAL out-of-band (OOB) callback mechanism for
*verifying* SSRF — a throwaway listener container joined to the same Docker network
as the live lab, confirmed only when the target server itself connects back to it
with a unique token (see `_Lab.start_listener()`/`listener_log()` in wpverify.py,
drupalverify.py, joomlaverify.py and genericverify.py, and the equivalent inline
listener pattern in directusverify.py/ghostverify.py). That mechanism is strong
evidence: a received callback proves the TARGET made a genuine outbound request,
independent of anything its HTTP response body says.

`_weaponize_ssrf`, however, runs *after* verification (from `run_weaponization()`,
called by wpverify.py/drupalverify.py/joomlaverify.py's `_finalize_lab`-style code
whenever `res.evidence.get("weaponization")` is still empty) and — before this fix —
used ONLY the weak mechanism: it POSTs/GETs well-known cloud-metadata URLs
(169.254.169.254/etc.) through the confirmed SSRF parameter and declares "cloud
metadata accessible" purely by pattern-matching the response body (e.g. "ami-id" in
body). That is response-shape matching, not out-of-band proof: an application could
return a similarly-shaped body (an error page, a WAF block page, a cached/proxied
response) without ever making the outbound request. The old code surfaced this as
confidently as real proof (`impact = "cloud metadata accessible (aws_imds_v1)"`, no
distinguishing field at all) and that string is exactly what reaches reports/the web
UI (`web_cve.py`: `add(f"[WEAPON] {_wep['impact']}", ...)`), so a reader had no way to
tell confirmed-real-request evidence apart from shape-match-only evidence.

This test proves the fix: `_weaponize_ssrf` now tries the REAL callback first, reusing
the lab's own listener (`boot.lab.start_listener()`/`listener_log()` — the exact
mechanism already used elsewhere in the engine, no new infrastructure invented), and
only when no real callback is received does it fall back to the old metadata-shape
probing — in that case the returned dict must say so explicitly (`confidence`
field + an "UNCONFIRMED"-worded `impact` string), rather than ever conflating the two
evidence tiers.

Fail-before/pass-after (git-stash protocol): before this fix, every one of the
assertions below marked "NEW BEHAVIOR" was false — the old `_weaponize_ssrf` had no
`confidence` field, no callback attempt at all, and a shape-match-only hit produced
`technique == "ssrf_probe"` with an un-hedged impact string
("cloud metadata accessible (aws_imds_v1)"), which this test's `test_shape_match_only_is_labeled_weak`
would have failed against (no "confidence" key, no "UNCONFIRMED"/"shape" wording).
"""
from types import SimpleNamespace

import pytest

from binoracle.workflows import weaponize


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    """_weaponize_ssrf polls the (fake) listener log once per second for up to 10s
    when no callback arrives -- pure-mock tests have nothing to wait for."""
    monkeypatch.setattr("time.sleep", lambda _s: None)


class _FakeLab:
    """Mimics _Lab.start_listener()/listener_log() (wpverify.py/drupalverify.py/
    joomlaverify.py/genericverify.py) without touching Docker: `deliver_callback`
    simulates the target server genuinely reaching the listener, exactly like a real
    `nc -l -p 8080 >> /var/log/ssrf.log` container would record it."""

    def __init__(self, server_actually_calls_back: bool):
        self._server_actually_calls_back = server_actually_calls_back
        self._log = ""
        self.listener_name = "binoracle-fakelab-ssrf"

    def start_listener(self, timeout: float = 30.0):
        return self.listener_name

    def listener_log(self, timeout: float = 10.0) -> str:
        return self._log

    def note_callback_url(self, callback_url: str) -> None:
        """Called by the fake HTTP layer whenever the probed app would make an
        outbound request to `callback_url` for real."""
        if self._server_actually_calls_back:
            token = callback_url.rsplit("/", 1)[-1]
            self._log += f"CALLBACK:/{token}\n"


class _FakeLabWithListenerAlreadyRunning:
    """Mimics the REALISTIC case: by the time `_weaponize_ssrf` runs, res.verified is
    already True only because verify_wordpress_ssrf/verify_generic_ssrf/
    verify_drupal_ssrf/verify_joomla_ssrf already called `lab.start_listener()` during
    *verification* and got a token-in-log hit — that same container (fixed name
    "binoracle-<tool>verify-<tag>-ssrf") is still alive here (weaponization runs BEFORE
    lab teardown — see weaponize.py module docstring) and is already recorded on
    `lab.listener`. Calling `start_listener()` a second time with the SAME fixed name
    would hit Docker's "name already in use" and fail (`start_listener()` returns None
    on any non-zero `docker run` exit, per `_Lab.start_listener()` in wpverify.py) —
    this fake's `start_listener()` asserts it is never called again, so this test
    catches a regression back to the unconditional-create version."""

    def __init__(self, server_actually_calls_back: bool):
        self._server_actually_calls_back = server_actually_calls_back
        self._log = ""
        self.listener = "binoracle-wpverify-realtag-ssrf"  # already set BEFORE weaponize runs

    def start_listener(self, timeout: float = 30.0):
        raise AssertionError(
            "start_listener() must NOT be called again when lab.listener already "
            "exists from the verification step — this would fail with a real Docker "
            "daemon ('name already in use'), making the real-callback tier dead code "
            "for the common case where SSRF was already verified via the lab's own "
            "listener."
        )

    def listener_log(self, timeout: float = 10.0) -> str:
        return self._log

    def note_callback_url(self, callback_url: str) -> None:
        if self._server_actually_calls_back:
            token = callback_url.rsplit("/", 1)[-1]
            self._log += f"CALLBACK:/{token}\n"


def _make_res():
    res = SimpleNamespace()
    res.verified = True
    res.evidence = {
        "endpoint": "/vuln",
        "url_param": "url",
        "metodo": "POST",
    }
    return res


def _make_fake_send(lab: _FakeLab, metadata_shaped_body: str = ""):
    """Builds a fake `weaponize._send` that:
    - when called with the OOB callback URL as the parameter value, tells the fake
      lab whether the "server" genuinely reaches back (mirrors a real target doing
      the outbound fetch for real, or not, over the wire);
    - when called with one of the hardcoded cloud-metadata probe URLs, returns a
      canned response body (empty by default == app does NOT echo back anything
      metadata-shaped; non-empty simulates an app whose response merely LOOKS like
      cloud metadata, which is exactly the weak-evidence case this fix must label).
    """
    def _fake_send(boot, method, endpoint, params=None, data=None, headers=None, session=None):
        payload = params or data or {}
        url_value = next(iter(payload.values()), "")
        if "binoracle-ssrf-" in url_value:
            lab.note_callback_url(url_value)
            return SimpleNamespace(status_code=200, text="ok")
        # One of the cloud-metadata/localhost probe targets.
        if metadata_shaped_body and "169.254.169.254" in url_value:
            return SimpleNamespace(status_code=200, text=metadata_shaped_body)
        return SimpleNamespace(status_code=403, text="forbidden")

    return _fake_send


def test_real_callback_is_the_strong_confirmed_signal(monkeypatch):
    """When the target genuinely makes the outbound request (OOB callback received),
    the result must say so unambiguously, via the dedicated technique/confidence
    fields — not merely a hopeful-sounding impact string."""
    lab = _FakeLab(server_actually_calls_back=True)
    boot = SimpleNamespace(lab=lab, base_url="http://lab.local", sub_sess=None)
    res = _make_res()
    monkeypatch.setattr(weaponize, "_send", _make_fake_send(lab))

    out = weaponize._weaponize_ssrf(boot, res, step_fn=None)

    # NEW BEHAVIOR: a real received callback is reported as strong, unambiguous proof.
    assert out["technique"] == "ssrf_callback_confirmed"
    assert out["confidence"] == "confirmed_real_request"
    assert out["data"]["callback_confirmed"] is True
    assert "real out-of-band callback" in out["impact"]
    assert "CONFIRMED" in out["impact"]


def test_shape_match_only_is_labeled_weak_not_confirmed(monkeypatch):
    """When the target never calls back (no genuine outbound request proven) but a
    probe response merely happens to LOOK like cloud metadata, the old code reported
    this with the same confident wording as a real hit. The fix must explicitly mark
    this as unconfirmed, weaker, response-shape-only evidence."""
    lab = _FakeLab(server_actually_calls_back=False)
    boot = SimpleNamespace(lab=lab, base_url="http://lab.local", sub_sess=None)
    res = _make_res()
    monkeypatch.setattr(
        weaponize, "_send",
        _make_fake_send(lab, metadata_shaped_body='{"ami-id": "i-0123456789"}'),
    )

    out = weaponize._weaponize_ssrf(boot, res, step_fn=None)

    # NEW BEHAVIOR: never claim "confirmed" when no real callback arrived.
    assert out["technique"] != "ssrf_callback_confirmed"
    assert out["confidence"] == "metadata_shape_match_only"
    assert out["data"]["callback_confirmed"] is False
    assert "UNCONFIRMED" in out["impact"]
    assert "shape" in out["impact"].lower()
    # The old un-hedged wording must be gone.
    assert "SSRF confirmed" not in out["impact"]


def test_neither_callback_nor_shape_match_is_unconfirmed(monkeypatch):
    """No callback, no metadata-shaped response at all: must not fabricate impact."""
    lab = _FakeLab(server_actually_calls_back=False)
    boot = SimpleNamespace(lab=lab, base_url="http://lab.local", sub_sess=None)
    res = _make_res()
    monkeypatch.setattr(weaponize, "_send", _make_fake_send(lab, metadata_shaped_body=""))

    out = weaponize._weaponize_ssrf(boot, res, step_fn=None)

    assert out["confidence"] == "unconfirmed"
    assert out["impact"] == ""
    assert out.get("error")


def test_reuses_already_running_listener_instead_of_recreating_it(monkeypatch):
    """Regression test for the realistic path: the lab's SSRF listener was already
    started during *verification* (that is a precondition for res.verified being True
    in the first place for every SSRF verify_* function in the engine). Weaponization
    must REUSE it (lab.listener / lab.listener_log()) rather than calling
    start_listener() again — which would fail against a real Docker daemon because the
    container name is already taken, silently degrading every already-verified SSRF
    case down to the weak shape-match tier only."""
    lab = _FakeLabWithListenerAlreadyRunning(server_actually_calls_back=True)
    boot = SimpleNamespace(lab=lab, base_url="http://lab.local", sub_sess=None)
    res = _make_res()
    monkeypatch.setattr(weaponize, "_send", _make_fake_send(lab))

    out = weaponize._weaponize_ssrf(boot, res, step_fn=None)

    # If this reached here without the AssertionError from start_listener(), the
    # existing listener was reused correctly -- and the real callback must still be
    # detected and reported as the strong, confirmed signal.
    assert out["technique"] == "ssrf_callback_confirmed"
    assert out["confidence"] == "confirmed_real_request"
    assert out["data"]["callback_confirmed"] is True


def test_missing_lab_attribute_falls_back_gracefully(monkeypatch):
    """Some callers may pass a `boot` without a `.lab` (or a lab lacking the
    listener helpers) — must degrade to the shape-matching path, not crash."""
    boot = SimpleNamespace(base_url="http://lab.local", sub_sess=None)  # no .lab
    res = _make_res()

    def _fake_send(boot, method, endpoint, params=None, data=None, headers=None, session=None):
        payload = params or data or {}
        url_value = next(iter(payload.values()), "")
        if "169.254.169.254" in url_value:
            return SimpleNamespace(status_code=200, text='{"instance-id": "i-abc"}')
        return SimpleNamespace(status_code=403, text="forbidden")

    monkeypatch.setattr(weaponize, "_send", _fake_send)

    out = weaponize._weaponize_ssrf(boot, res, step_fn=None)

    assert out["confidence"] == "metadata_shape_match_only"
    assert "callback_confirmed" not in out["data"]


def test_callback_probe_preserves_other_required_request_fields(monkeypatch):
    """Regression test for a param-dropping bug found by /code-review high on the OOB
    callback probe added above: it built its request as `p = {param: callback_url}` --
    the ENTIRE params/data dict -- which silently drops every other field the originally
    -verified exploit needed (CSRF token, nonce, other required form fields, ...). If the
    vulnerable endpoint rejects a request missing those fields (very common — a CSRF
    token mismatch or a missing required param triggers a 403/400 before the vulnerable
    sink is ever reached), the real target would NEVER get a chance to make the outbound
    callback, even though it is genuinely vulnerable -- a false "unconfirmed" verdict
    caused purely by the probe's own request shape, not by the target's actual behavior.

    Fail-before (git-stash protocol): pre-fix, `_weaponize_ssrf` sent ONLY
    `{param: callback_url}` for the callback probe, so `csrf_token`/`other_field` below
    would be absent from every captured payload -- this test's assertions on
    `callback_payloads[0]` would fail with a KeyError/None on the git-stashed old code.

    Fix: the probe now builds on a `base_params` copy of the full original evidence
    (mirroring the sibling `_weaponize_sqli`'s `dict(base_params)` pattern and
    `verify_generic_ssrf`'s `dict(parameters)` pattern) and only overrides the single
    SSRF-triggering field, so every other required field survives into the callback
    request.
    """
    lab = _FakeLab(server_actually_calls_back=True)
    boot = SimpleNamespace(lab=lab, base_url="http://lab.local", sub_sess=None)
    res = _make_res()
    # Two extra required fields the originally-verified exploit needed alongside the
    # SSRF url param -- a realistic CSRF token and an action/form field.
    res.evidence["csrf_token"] = "secret-csrf-value"
    res.evidence["other_field"] = "required-form-value"

    captured_payloads = []

    def _fake_send(boot, method, endpoint, params=None, data=None, headers=None, session=None):
        payload = params if params is not None else (data or {})
        captured_payloads.append(dict(payload))
        url_value = payload.get("url", "")
        if "binoracle-ssrf-" in url_value:
            lab.note_callback_url(url_value)
            return SimpleNamespace(status_code=200, text="ok")
        return SimpleNamespace(status_code=403, text="forbidden")

    monkeypatch.setattr(weaponize, "_send", _fake_send)

    out = weaponize._weaponize_ssrf(boot, res, step_fn=None)

    assert out["confidence"] == "confirmed_real_request"
    callback_payloads = [p for p in captured_payloads if "binoracle-ssrf-" in p.get("url", "")]
    assert callback_payloads, "the OOB callback probe never sent a request"
    # NEW BEHAVIOR: every other required field must survive into the callback request,
    # not just the single SSRF-triggering param.
    assert callback_payloads[0].get("csrf_token") == "secret-csrf-value"
    assert callback_payloads[0].get("other_field") == "required-form-value"


def test_shape_match_probes_also_preserve_other_required_request_fields(monkeypatch):
    """Same param-preservation requirement, for the Tier 2 (metadata-shape-match) probes:
    they share the exact same `base_params` construction as the Tier 1 callback probe, so
    a request missing a required field never silently falls back to the weaker tier for
    the wrong reason (request rejected before reaching the vulnerable sink) either."""
    lab = _FakeLab(server_actually_calls_back=False)
    boot = SimpleNamespace(lab=lab, base_url="http://lab.local", sub_sess=None)
    res = _make_res()
    res.evidence["csrf_token"] = "secret-csrf-value"

    captured_payloads = []

    def _fake_send(boot, method, endpoint, params=None, data=None, headers=None, session=None):
        payload = params if params is not None else (data or {})
        captured_payloads.append(dict(payload))
        url_value = payload.get("url", "")
        if "169.254.169.254" in url_value:
            return SimpleNamespace(status_code=200, text='{"ami-id": "i-0123456789"}')
        return SimpleNamespace(status_code=403, text="forbidden")

    monkeypatch.setattr(weaponize, "_send", _fake_send)

    out = weaponize._weaponize_ssrf(boot, res, step_fn=None)

    assert out["confidence"] == "metadata_shape_match_only"
    _shape_payloads = [p for p in captured_payloads if "169.254.169.254" in p.get("url", "")]
    assert _shape_payloads, "no metadata-shape probe was sent"
    assert all(p.get("csrf_token") == "secret-csrf-value" for p in _shape_payloads)
