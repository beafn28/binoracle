"""Regresión para el self-patch en disco de `_auto_learn_web_signal`
(binoracle/workflows/auto_chain.py), diagnosticado el 2026-12-11.

ROOT CAUSE: el codigo original localizaba el punto de inserccion en el archivo
fuente buscando una cadena ancla hardcodeada igual a la cola de `_WEB_SIGNALS`
en el momento en que ese parche se escribio ('"astro",\\n]' / el bloque
'"express", ..., "astro",\\n]'). Cada vez que la lista crece (y ha crecido
muchas veces desde entonces — ver las secciones "Headless CMS", "Monitoring",
"IoT", etc. añadidas despues), esa ancla deja de aparecer en el archivo, el
`if old_tail in src` (y su fallback) son False, `src` nunca se modifica, y el
codigo reescribe el archivo con el mismo contenido (un no-op) mientras logea
"actualizado en disco" como si el parche hubiera funcionado. Fallo silencioso:
ninguna excepcion, ningun warning, el caller (el motor en auto_chain.py) sigue
creyendo que la señal aprendida ahora persiste en disco para las proximas
ejecuciones, cuando en realidad solo vive en memoria para el run actual.

Este test reproduce el bug operando sobre una COPIA real y completa del propio
`auto_chain.py` (nunca el archivo fuente real del repo) para no modificar el
codigo del repo durante el test suite.
"""
import re
import shutil

from binoracle.workflows import auto_chain


class _FakeLLM:
    """Stub LLM que siempre devuelve una señal nueva fija en JSON."""

    def __init__(self, signal: str):
        self._signal = signal

    def available(self) -> bool:
        return True

    def chat(self, messages, json_mode=True):
        return '{"signal": "%s"}' % self._signal


def _fake_cve_info(signal: str):
    class _CveInfo:
        description = (
            f"This HTTP API vulnerability affects the {signal} web application, "
            "allowing unauthenticated attackers to bypass authentication via a "
            "crafted request to an admin endpoint."
        )
    return _CveInfo()


def _real_auto_chain_source_path() -> str:
    """Path to the actual on-disk auto_chain.py module (read-only reference)."""
    return auto_chain.__file__


def test_disk_patch_actually_lands_for_a_novel_signal(tmp_path, monkeypatch):
    """The disk self-patch must actually mutate the on-disk file with the new
    signal when the function reports success — not silently no-op while still
    claiming the file was updated.

    This is the regression for the stale-anchor bug: on the pre-fix code, this
    assertion fails because neither `old_tail` nor the `old_last` fallback
    anchor matches the current (grown) tail of `_WEB_SIGNALS`, so the file
    written to `tmp_file` ends up byte-identical to the original and never
    contains the new signal.
    """
    signal = "zzz_novel_test_signal_zzz"
    assert signal not in auto_chain._WEB_SIGNALS

    # Work on an isolated copy of the real module source so the test never
    # touches the actual repo file, and point auto_chain.__file__ (which the
    # function under test reads via `os.path.abspath(__file__)`) at that copy.
    tmp_file = tmp_path / "auto_chain_copy.py"
    shutil.copyfile(_real_auto_chain_source_path(), tmp_file)
    original_contents = tmp_file.read_text(encoding="utf-8")
    monkeypatch.setattr(auto_chain, "__file__", str(tmp_file))

    logged = []
    try:
        result = auto_chain._auto_learn_web_signal(
            cve_info=_fake_cve_info(signal),
            llm_notes={},
            llm=_FakeLLM(signal),
            step=logged.append,
        )
    finally:
        # Always restore in-memory global state so this test can't leak into
        # other tests regardless of outcome.
        if signal in auto_chain._WEB_SIGNALS:
            auto_chain._WEB_SIGNALS.remove(signal)

    assert result is True, "function should report the in-memory signal was learned"

    new_contents = tmp_file.read_text(encoding="utf-8")

    # The on-disk copy must have actually changed...
    assert new_contents != original_contents, (
        "disk self-patch was a silent no-op: the file on disk is byte-identical "
        "to the original even though the function reported success"
    )
    # ...and must contain the new signal inside the real _WEB_SIGNALS list literal.
    match = re.search(r'_WEB_SIGNALS = \[\n(.*?)\n\]', new_contents, re.DOTALL)
    assert match, "_WEB_SIGNALS list literal should still be well-formed after the patch"
    assert f'"{signal}"' in match.group(1), (
        "new signal was not inserted into the _WEB_SIGNALS list literal on disk"
    )

    # The step() log must not claim a disk update unless one actually happened.
    assert any("actualizado en disco" in msg for msg in logged)
    assert not any("fallo al parchear disco" in msg for msg in logged)


def test_disk_patch_logs_failure_instead_of_false_success_when_anchor_is_unfindable(
    tmp_path, monkeypatch
):
    """Safety property: if the list literal genuinely can't be located (e.g. the
    module source on disk doesn't even contain `_WEB_SIGNALS = [` — a stand-in
    for "the robust mechanism still can't find a safe insertion point"), the
    function must log a clear failure and must NOT claim the disk was updated.
    """
    signal = "zzz_another_test_signal_zzz"
    assert signal not in auto_chain._WEB_SIGNALS

    tmp_file = tmp_path / "auto_chain_no_list.py"
    tmp_file.write_text("# no _WEB_SIGNALS list literal in this file\n", encoding="utf-8")
    monkeypatch.setattr(auto_chain, "__file__", str(tmp_file))

    logged = []
    try:
        result = auto_chain._auto_learn_web_signal(
            cve_info=_fake_cve_info(signal),
            llm_notes={},
            llm=_FakeLLM(signal),
            step=logged.append,
        )
    finally:
        if signal in auto_chain._WEB_SIGNALS:
            auto_chain._WEB_SIGNALS.remove(signal)

    # In-memory learning (used for this run's reclassification) still succeeds...
    assert result is True
    # ...but the disk patch must be reported as failed, never as succeeded.
    assert any("fallo al parchear disco" in msg for msg in logged)
    assert not any("actualizado en disco" in msg for msg in logged)
    # The untouched stand-in file must remain exactly as written (no accidental write).
    assert tmp_file.read_text(encoding="utf-8") == "# no _WEB_SIGNALS list literal in this file\n"
