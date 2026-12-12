"""Test (no Docker, no network) proving a gap found by /code-review high in cve_agent.py's
hard-proof/escalation gates for weaponization results (see `_apply_wpverify_result`, the
SanityGuy trigger around line ~7176 and the `inv.dynamic_verify["weaponization"]` persistence
gate around line ~7268 in binoracle/workflows/cve_agent.py).

Context: _weaponize_ssrf (binoracle/workflows/weaponize.py, commit 1ae44766) was changed to
attach an explicit `confidence` field to its result dict -- `confirmed_real_request` for a REAL
out-of-band callback received by the lab's own listener, vs. `metadata_shape_match_only`/
`unconfirmed` for the much weaker signal of a response merely LOOKING like cloud metadata (an
app could return similarly-shaped content without ever making the outbound request). But neither
of the two escalation gates in cve_agent.py ever read that new field -- both only checked
`wep.get("technique") not in ("not_applicable", "error", None, ...)`, and BOTH SSRF techniques
(`ssrf_callback_confirmed` for the strong case, `ssrf_probe` for the weak case) pass that check.
So a weak, unconfirmed SSRF probe was treated EXACTLY the same as a real confirmed callback for
escalation purposes -- the whole confidence distinction introduced for SSRF weaponization had
zero actual effect on where severity/escalation decisions get made.

Fix: binoracle/workflows/weaponize.py now exposes a general, technique-agnostic
`weaponization_is_hard_proof()` helper that keeps the exact same technique-only check for every
handler that never sets a `confidence` field (sqli/lfi/rce/...), and ADDITIONALLY downgrades a
result whose `confidence` field (when present) marks it as `metadata_shape_match_only` or
`unconfirmed`. Both gates in cve_agent.py now call this helper instead of inlining the
technique-only check.

Fail-before/pass-after (git-stash protocol): before this fix, calling `_apply_wpverify_result`
with a weak (`metadata_shape_match_only`) weaponization result populated
`inv.dynamic_verify["weaponization"]` exactly the same way a strong (`confirmed_real_request`)
one did, and the SanityGuy hard-proof signal list counted both as hard proof identically.
`test_weak_and_strong_weaponization_are_no_longer_treated_identically` below asserts they are now
treated DIFFERENTLY -- this fails against the git-stashed old code (both populate the key
identically / both count as hard proof).
"""
from binoracle.workflows import weaponize
from binoracle.workflows.cve_agent import Investigation, _apply_wpverify_result
from binoracle.workflows.wpverify import WpVerifyResult


def _wr_with_weaponization(wep: dict) -> WpVerifyResult:
    return WpVerifyResult(
        ok=True, available=True, verified=True,
        detail="confirmado en el laboratorio efimero",
        evidence={"endpoint": "/wp-json/x", "metodo": "GET", "weaponization": dict(wep)},
    )


def test_hard_proof_helper_distinguishes_confirmed_from_shape_match_only():
    """Direct unit coverage of the new helper: a real OOB callback is hard proof,
    metadata-shape-match-only and unconfirmed are not -- even though all three have a "real"
    (non-excluded) `technique` value, which is all the old inline check ever looked at."""
    strong = {"technique": "ssrf_callback_confirmed", "confidence": "confirmed_real_request"}
    weak_shape = {"technique": "ssrf_probe", "confidence": "metadata_shape_match_only"}
    weak_unconfirmed = {"technique": "ssrf_probe", "confidence": "unconfirmed"}

    assert weaponize.weaponization_is_hard_proof(strong) is True
    assert weaponize.weaponization_is_hard_proof(weak_shape) is False
    assert weaponize.weaponization_is_hard_proof(weak_unconfirmed) is False

    # Handlers that never set a confidence field at all (sqli/lfi/rce/...) are unaffected -- a
    # real technique with no confidence field is still hard proof, exactly as before this fix.
    assert weaponize.weaponization_is_hard_proof({"technique": "sqli_dump"}) is True
    assert weaponize.weaponization_is_hard_proof({"technique": "rce_shell"}) is True
    # The original exclusion list (not_applicable/error/None/"") still applies unchanged.
    assert weaponize.weaponization_is_hard_proof({"technique": "not_applicable"}) is False
    assert weaponize.weaponization_is_hard_proof({"technique": "error"}) is False
    assert weaponize.weaponization_is_hard_proof({"technique": None}) is False
    assert weaponize.weaponization_is_hard_proof({"technique": ""}) is False
    assert weaponize.weaponization_is_hard_proof(None) is False
    assert weaponize.weaponization_is_hard_proof({}) is False


def test_weak_and_strong_weaponization_are_no_longer_treated_identically():
    """Integration-level proof through _apply_wpverify_result's actual escalation gate
    (binoracle/workflows/cve_agent.py ~line 7268-7274): a weak, metadata-shape-match-only SSRF
    weaponization result must NOT populate inv.dynamic_verify["weaponization"] the same way a
    real confirmed one does, even though both have a non-excluded `technique` value."""
    strong_wep = {
        "technique": "ssrf_callback_confirmed",
        "confidence": "confirmed_real_request",
        "impact": "SSRF CONFIRMED via real out-of-band callback",
        "data": {"callback_confirmed": True},
    }
    weak_wep = {
        "technique": "ssrf_probe",
        "confidence": "metadata_shape_match_only",
        "impact": "SSRF impact UNCONFIRMED by real callback -- response merely LOOKS like "
                  "cloud metadata-shaped response",
        "data": {"probed": {"aws_imds_v1": {"url": "http://169.254.169.254/"}}},
    }

    inv_strong = Investigation(cve_id="CVE-2026-1001")
    wr_strong = _wr_with_weaponization(strong_wep)
    _apply_wpverify_result(inv_strong, wr_strong, es=True, llm=None, fast_llm=None)

    inv_weak = Investigation(cve_id="CVE-2026-1002")
    wr_weak = _wr_with_weaponization(weak_wep)
    _apply_wpverify_result(inv_weak, wr_weak, es=True, llm=None, fast_llm=None)

    # NEW BEHAVIOR: only the strong, confirmed result counts as hard proof for escalation.
    assert inv_strong.dynamic_verify.get("weaponization") == strong_wep
    assert "weaponization" not in inv_weak.dynamic_verify

    # Both CVEs are still verified=True (confidence-gating weaponization is about escalation,
    # not about whether the underlying CVE itself is verified) and the weak result's own
    # evidence -- with its honest "UNCONFIRMED"/shape-match wording -- is still fully preserved
    # for the report via verified_evidence: this fix must not make weak SSRF evidence disappear
    # from reports, only stop it being treated as hard proof for escalation decisions.
    assert inv_strong.verified is True
    assert inv_weak.verified is True
    assert inv_weak.verified_evidence.get("weaponization") == weak_wep
