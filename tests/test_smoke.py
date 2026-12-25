"""Offline smoke tests: no model, no external network. Exercise the grounded pipeline."""
import subprocess
import sys
from pathlib import Path

from binoracle.oracles import build_registry
from binoracle.oracles.base import ToolRegistry
from binoracle.workflows.triage import run_triage
from binoracle.agent.tools import extract_action


def test_extract_action_from_fenced_json():
    text = 'sure!\n```json\n{"action":"tool","tool":"r2_info","args":{}}\n```\n'
    a = extract_action(text)
    assert a and a["action"] == "tool" and a["tool"] == "r2_info"


def test_extract_action_balanced_braces_in_prose():
    text = 'I will call {"action": "final", "answer": "done {ok}", "findings": []} now'
    a = extract_action(text)
    assert a and a["action"] == "final"


def test_extract_action_none_on_garbage():
    assert extract_action("no json here at all") is None


def test_registry_status_never_crashes(tmp_path):
    # a non-binary file: oracles must degrade, not raise
    f = tmp_path / "x.txt"
    f.write_text("hello")
    reg = build_registry(str(f))
    assert isinstance(reg, ToolRegistry)
    status = reg.status()
    assert any("elf_meta" in s for s in status)


def test_triage_runs_without_model(tmp_path):
    f = tmp_path / "x.txt"
    f.write_bytes(b"\x7fELF" + b"\x02\x01" + b"\x00" * 100)
    reg = build_registry(str(f))
    report = run_triage(reg, str(f))
    # elf_meta must have produced at least the header section
    titles = [t for (t, _s, _x) in report.sections]
    assert any("ELF" in t or "mitigation" in t.lower() for t in titles)


def test_cyclic_matches_pwntools_offset():
    from binoracle.oracles.exploit_helpers import de_bruijn, cyclic_find
    # pwntools: cyclic_find(0x6161616c) == 44
    assert cyclic_find(0x6161616c) == 44
    assert cyclic_find("laaa") == 44
    pat = de_bruijn("abcdefghijklmnopqrstuvwxyz", 4, 16)
    assert pat == b"aaaabaaacaaadaaa"


def test_fmtstr_offset_math():
    from binoracle.oracles.exploit_helpers import ExploitHelperOracle
    o = ExploitHelperOracle()
    r = o._fmt(40, 8)
    assert r.meta["index"] == 5  # 40 / 8


def test_skeleton_is_valid_python(tmp_path):
    import ast as _ast
    from binoracle.oracles import build_registry
    from binoracle.workflows.skeleton import generate_skeleton
    f = tmp_path / "b.bin"
    f.write_bytes(b"\x7fELF" + b"\x02\x01" + b"\x00" * 100)
    reg = build_registry(str(f))
    script = generate_skeleton(reg, str(f), offset=64)
    _ast.parse(script)  # must be syntactically valid Python
    assert "OFFSET = 64" in script


def test_skeleton_fills_ret2win_chain_when_primitive_given_and_win_found():
    # Bug real encontrado en vivo: generate_skeleton() aceptaba un parametro `primitive` (y la
    # CLI expone --primitive, documentado) pero nunca lo usaba en absoluto -- --primitive
    # ret2win generaba BYTE A BYTE el mismo script que --primitive auto, con el placeholder
    # generico de siempre ("# >>> build your chain here <<<"), pese a que ese mismo placeholder
    # ya sugiere "ret2win: elf.symbols['win']" como si debiera rellenarse solo. Cuando hay una
    # funcion 'regalo' localizable estaticamente (como en samples/bin/ret2win), ahora SI se
    # rellena un ret2win concreto -- confirmado en vivo ejecutando el script generado contra el
    # binario real: logra una shell real.
    import os
    import pytest
    from binoracle.oracles import build_registry
    from binoracle.workflows.skeleton import generate_skeleton
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        pytest.skip("sample ret2win no compilado (samples/build.sh)")
    reg = build_registry(binp)
    s = generate_skeleton(reg, binp, offset=72, primitive="ret2win")
    assert "ret2win: found statically" in s
    assert "ret_gadget, 0x" in s
    assert "build your chain here" not in s
    import ast
    ast.parse(s)
    # 'auto' (el valor por defecto de la CLI) debe comportarse igual cuando hay un win() real
    s_auto = generate_skeleton(reg, binp, offset=72, primitive="auto")
    assert "ret2win: found statically" in s_auto
    # un primitivo explicito que NO sea ret2win/auto no debe activar el relleno automatico
    s_other = generate_skeleton(reg, binp, offset=72, primitive="ret2libc")
    assert "build your chain here" in s_other


def test_patchdiff_render_no_crash():
    # Fix: `changed` pasaba un string crudo ("0.5 func x"), pero `DiffResult.changed` es
    # `List[ChangedFunc]` (ver patchdiff.py) y `render_patchdiff` lee `.security_score`/
    # `.similarity`/`.size_delta` de cada item -- el test nunca se actualizo cuando
    # `render_patchdiff` paso a esperar objetos estructurados en vez de strings crudas de
    # radiff2, asi que siempre lanzaba AttributeError antes de llegar a comprobar nada.
    from binoracle.workflows.patchdiff import ChangedFunc, DiffResult, render_patchdiff
    r = DiffResult(old="a", new="b", changed=[ChangedFunc(name="func x", similarity=0.5)],
                  raw="raw")
    out = render_patchdiff(r)
    assert "patch-diff" in out and "func x" in out


def test_gate_downgrades_verified_without_proof():
    from binoracle.agent.grounding import GroundingLedger, gate_findings
    from binoracle.store.session import Finding
    led = GroundingLedger()
    led.record(1, "r2_sinks", "radare2: dangerous sinks", "sink: gets main 0x1149 bl sym.imp.gets")
    f = Finding(title="overflow via gets", severity="high", verdict="verified",
                evidence="main 0x1149 bl sym.imp.gets", location="main")
    gated, notes = gate_findings([f], led)
    # no angr/dbg in ledger -> verified must be capped to grounded
    assert gated[0].verdict == "grounded"
    assert any("verified->grounded" in n for n in notes)


def test_gate_flags_empty_evidence():
    from binoracle.agent.grounding import GroundingLedger, gate_findings
    from binoracle.store.session import Finding
    led = GroundingLedger()
    f = Finding(title="hand-wavy claim", severity="high", verdict="grounded", evidence="")
    gated, notes = gate_findings([f], led)
    assert gated[0].verdict == "unverified"


def test_gate_allows_verified_with_angr_proof():
    from binoracle.agent.grounding import GroundingLedger, gate_findings
    from binoracle.store.session import Finding
    led = GroundingLedger()
    led.record(1, "angr: explore(find=0x401176)", "angr: explore(find=0x401176)", "REACHABLE from entry")
    f = Finding(title="win reachable", severity="high", verdict="verified",
                evidence="REACHABLE from entry 0x401176", location="win")
    gated, notes = gate_findings([f], led)
    assert gated[0].verdict == "verified"


def test_fuzz_harness_generation():
    from binoracle.workflows.fuzz import afl_command, libfuzzer_harness
    assert "afl-fuzz" in afl_command("./target")
    h = libfuzzer_harness("parse_header")
    assert "LLVMFuzzerTestOneInput" in h and "parse_header" in h


def test_fmtstring_leak_probe():
    from binoracle.workflows.fmtstring import leak_probe, leak_at
    assert "%1$p" in leak_probe() and leak_at(7) == "%7$p"


def test_shellcode_precompiled_table():
    from binoracle.workflows.shellcode import _PRECOMPILED_SH
    assert len(_PRECOMPILED_SH["amd64"]) == 23  # classic execve /bin/sh
    assert "i386" in _PRECOMPILED_SH


def test_patchdiff_parses_similarity():
    # Mismo fix que test_patchdiff_render_no_crash: `changed` debe ser una lista de
    # ChangedFunc, nunca la linea cruda de radiff2 -- la similitud ya viene parseada a esta
    # altura (quien construye el DiffResult real es quien parsea `radiff2 -A -C`, no
    # render_patchdiff).
    from binoracle.workflows.patchdiff import ChangedFunc, DiffResult, render_patchdiff
    r = DiffResult(old="a", new="b",
                  changed=[ChangedFunc(name="sym.f", similarity=0.833)], raw="x")
    # render_patchdiff formatea similarity a 2 decimales (":.2f"), no 3 -- "0.83", no "0.833".
    assert "0.83" in render_patchdiff(r)


def test_autopoc_pe_verifies_ret2win_under_wine():
    # "[M] Windows PE dynamic + symbolic" del ROADMAP v0.3, mitad dinamica: ret2win sobre un
    # PE32+ verificado ejecutando bajo Wine (no una suposicion). win_chall.exe tiene el mismo
    # patron que ret2win.c (overflow lineal + win() sin canary); el offset de la direccion de
    # retorno (72 = 64 de buf + 8 de saved rbp) coincide con la version ELF porque la ABI de
    # pila de x86-64 es la misma independientemente del SO.
    import os
    import shutil
    import pytest
    from binoracle.workflows.autopoc_pe import autopoc_pe, wine_available, find_win_pe, is_pe
    b = "samples/bin/win_chall.exe"
    if not os.path.exists(b):
        pytest.skip("sample win_chall.exe no compilado (samples/build.sh; necesita mingw)")
    if not wine_available():
        pytest.skip("wine no instalado (apt install wine)")
    assert is_pe(b) is True
    assert find_win_pe(b) is not None

    r = autopoc_pe(b)
    assert r.get("ok") and r.get("verified"), f"ret2win (PE/Wine) no verificado: {r.get('note')}"
    assert "off=72" in r.get("detail", "")


def test_autopoc_pe_warms_wine_prefix_before_the_timed_sweep(tmp_path, monkeypatch):
    # Gap real encontrado y confirmado en vivo construyendo el test anterior sobre un prefix
    # Wine genuinamente frio (sin ~/.wine previo, el caso de CUALQUIER runner de CI o
    # contenedor recien creado): la primera invocacion de wine tarda ~55s inicializando
    # registro/dosdevices/RPC -- nada que ver con el overflow -- y SIN pre-calentar, ese coste
    # se comia el budget_s del PRIMER offset probado (72, el que de verdad es correcto),
    # dejando el sweep probando offsets que por construccion nunca iban a disparar win():
    # falso 'no verificado' garantizado en cualquier entorno nuevo, no una casualidad. Aqui se
    # prueba el cacheo de _ensure_wine_ready en aislamiento (sin pagar los ~55s reales en cada
    # corrida de test): con system.reg ausente debe invocar `wine wineboot --init` una vez; con
    # system.reg ya presente, no debe invocar nada.
    import subprocess
    from binoracle.workflows import autopoc_pe as m

    monkeypatch.setattr(m.shutil, "which", lambda name: "/usr/bin/wine" if "wine" in name else None)
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: calls.append(a) or
                        subprocess.CompletedProcess(a, 0))

    cold = tmp_path / "cold"
    cold.mkdir()
    monkeypatch.setattr(m.os.environ, "get", lambda k, d=None: str(cold) if k == "WINEPREFIX" else d)
    m._ensure_wine_ready(timeout_s=5)
    assert len(calls) == 1 and calls[0][0][1:] == ["wineboot", "--init"]

    (cold / "system.reg").write_text("")
    calls.clear()
    m._ensure_wine_ready(timeout_s=5)
    assert calls == [], "no debe re-invocar wine si system.reg ya existe (prefix ya inicializado)"


def test_autopoc_pe_degrades_cleanly_on_non_pe():
    from binoracle.workflows.autopoc_pe import autopoc_pe
    r = autopoc_pe("samples/bin/ret2win")
    assert r.get("ok") is False
    assert "MZ" in r.get("note", "")


def test_autopwn_routes_pe_binaries_to_wine_ret2win():
    # autopwn() debe desviarse a ret2win-pe (Wine) para un PE, sin intentar el resto de combos
    # que asumen ELF (checksec de r2, pwntools ELF()/ROP(), etc.).
    import os
    import pytest
    from binoracle.workflows.autopoc_pe import wine_available
    b = "samples/bin/win_chall.exe"
    if not os.path.exists(b):
        pytest.skip("sample win_chall.exe no compilado")
    if not wine_available():
        pytest.skip("wine no instalado")
    from binoracle.workflows.autopwn import autopwn
    r = autopwn(b)
    assert r.attempts and r.attempts[0][0] == "ret2win-pe"
    assert r.win_exploit is True


def test_autopoc_script_and_render():
    from binoracle.workflows.autopoc import build_script, render_poc, PoCResult
    sc = build_script("/tmp/x", 72, 0x401176, 0x401016)
    assert "flat({" in sc and "0x401176" in sc and "0x401016" in sc
    r = PoCResult(ok=True, stage="built", offset=72, win=0x401176,
                  script=sc, payload_hex="4141", verified=True)
    out = render_poc(r)
    assert "Auto-PoC" in out and "offset" in out and "SI" in out


def test_autopwn_render():
    from binoracle.workflows.autopwn import AutopwnResult, render_autopwn
    r = AutopwnResult(binary="/tmp/x", verified_findings=3, win_exploit=True,
                      attempts=[("ret2win", True, "offset=72"), ("rop-chain", False, "no")])
    out = render_autopwn(r)
    assert "Auto-explotacion" in out and "ret2win" in out and "EXPLOIT VERIFICADO" in out


def test_autopwn_render_shows_context_and_rationale():
    # El informe debe reflejar el CONTEXTO (defensas) y POR QUE se eligio la tecnica, no solo el
    # resultado -- para que se lea como un analisis de exploiting profesional por binario.
    import json as _json
    from binoracle.workflows.autopwn import AutopwnResult, render_autopwn, autopwn_to_json
    r = AutopwnResult(binary="/tmp/x", verified_findings=1, win_exploit=True,
                      attempts=[("ret2win", False, "canary"),
                                ("canary-bypass", True, "VERIFIED bufsz=72 canary=0x..00")],
                      arch="x86", bits="64",
                      mit={"nx": "true", "pic": "false", "canary": "true", "relro": "partial"},
                      sinks=["system", "read"], has_win=True)
    out = render_autopwn(r)
    assert "Contexto del binario" in out
    assert "canary ON" in out and "NX ON" in out and "PIE off" in out
    assert "por que la tecnica elegida" in out and "fuga del canary" in out
    j = _json.loads(autopwn_to_json(r))
    assert j["context"]["mitigations"]["canary"] == "true"
    assert "fuga del canary" in j["rationale"]


def test_autopwn_why_covers_mprotect_and_leakchain_combos():
    # autopwn ahora orquesta tambien mprotect-shellcode y leak-chain (los dos ultimos
    # incrementos de v0.2: ROP builder v2 y automatic infoleak chaining) -- la razon
    # "defensa -> tecnica" del informe debe nombrarlos especificamente, no caer en el generico
    # "seleccionada segun las defensas observadas".
    from binoracle.workflows.autopwn import _why
    mp = _why({}, False, "mprotect-shellcode")
    assert "mprotect" in mp.lower()
    lc = _why({}, False, "leak-chain")
    assert "leak" in lc.lower() and "escritura" in lc.lower()


def test_autopwn_why_covers_ret2csu_and_pivot_combos():
    # Siguientes dos huecos encontrados en la auditoria de autopwn (autocsu/autopivot existian
    # como tools sueltas pero el orquestador nunca las probaba): la razon debe nombrarlos.
    from binoracle.workflows.autopwn import _why
    csu = _why({}, False, "ret2csu")
    assert "csu" in csu.lower()
    pv = _why({}, False, "pivot")
    assert "leave" in pv.lower() or "pivot" in pv.lower()


def test_autocsu_applicable_checks_symbols_cheaply():
    # _csu_applicable es el pre-filtro barato (sin sandbox) que autopwn usa antes de gastar una
    # tanda de ejecucion: necesita win+fnptr (strategy A), retptr (strategy B), o cualquier
    # funcion 'regalo' reconocible -- local o importada de una shared lib (strategy C, generica,
    # anadida tras probar esto contra el ret2csu REAL de ROP Emporium; ver docstring del modulo).
    # ret2win.c tambien tiene 'win' (candidato de strategy C) asi que ahora SI es "aplicable" --
    # un pre-filtro deliberadamente mas amplio, no un falso positivo: el filtro real (si los
    # gadgets __libc_csu_init de verdad existen en ese binario) vive en el driver, igual que para
    # A/B. leakchain.c no tiene NINGUN nombre 'regalo' ni fnptr/retptr -- negativo honesto.
    import os
    import pytest
    if not os.path.exists("samples/bin/ret2csu") or not os.path.exists("samples/bin/leakchain"):
        pytest.skip("samples ret2csu/leakchain no compilados")
    from binoracle.workflows.autocsu import _csu_applicable
    assert _csu_applicable("samples/bin/ret2csu") is True
    assert _csu_applicable("samples/bin/leakchain") is False


def test_autopivot_applicable_checks_symbols_cheaply():
    import os
    import pytest
    if not os.path.exists("samples/bin/pivot") or not os.path.exists("samples/bin/ret2win"):
        pytest.skip("samples pivot/ret2win no compilados")
    from binoracle.workflows.autopivot import _pivot_applicable
    assert _pivot_applicable("samples/bin/pivot") is True
    # ret2win tiene win() pero NINGUN buffer de staging de nombre conocido
    assert _pivot_applicable("samples/bin/ret2win") is False


def test_autopwn_why_covers_remaining_heap_internals_combos():
    # Ultimo paso del hueco de la auditoria de autopwn: 11 tecnicas de glibc-internals mas
    # (house-of-*, IO_FILE/FSOP, fastbin-dup, unsafe-unlink, tcache-stash) + SROP aarch64.
    from binoracle.workflows.autopwn import _why
    names_fragments = {
        "house-of-force": "top",
        "house-of-spirit": "tcache",
        "house-of-einherjar": "consolidacion",
        "house-of-botcake": "unsorted",
        "largebin-attack": "largebin",
        "house-of-mind": "ar_ptr",
        "iofile-fsop": "vtable",
        "fastbin-dup": "fasttop",
        "unsafe-unlink": "unlink",
        "house-of-corrosion": "global_max_fast",
        "tcache-stash": "stash",
        "srop-aarch64": "aarch64",
    }
    for name, frag in names_fragments.items():
        why = _why({}, False, name)
        assert frag in why.lower(), f"{name}: {why!r} no nombra el mecanismo real"
        assert why != "seleccionada segun las defensas y primitivas observadas"
    # srop-aarch64 no debe caer en el _why() generico de SROP x86 (que no menciona aarch64)
    assert "aarch64" not in _why({}, False, "srop").lower()


def test_heap_internals_applicable_checks_symbols_cheaply():
    # Pre-filtro barato (sin sandbox) de las 11 tecnicas de glibc-internals añadidas al
    # orquestador: True contra su propio fixture, False contra un binario sin esos simbolos.
    import os
    import pytest
    checks = [
        ("hof", "autohof", "_hof_applicable"),
        ("hos", "autohos", "_hos_applicable"),
        ("hoe", "autohoe", "_hoe_applicable"),
        ("botcake", "autobotcake", "_botcake_applicable"),
        ("largebin", "autolargebin", "_largebin_applicable"),
        ("homind", "autohomind", "_homind_applicable"),
        ("iofile", "autoiofile", "_iofile_applicable"),
        ("fastbindup", "autofastbindup", "_fastbindup_applicable"),
        ("unsafeunlink", "autounsafeunlink", "_unsafeunlink_applicable"),
        ("hoc", "autohoc", "_hoc_applicable"),
        ("stash", "autostash", "_stash_applicable"),
    ]
    if not os.path.exists("samples/bin/ret2win"):
        pytest.skip("sample ret2win no compilado")
    import importlib
    for sample, mod_name, fn_name in checks:
        binp = f"samples/bin/{sample}"
        if not os.path.exists(binp):
            continue
        mod = importlib.import_module(f"binoracle.workflows.{mod_name}")
        fn = getattr(mod, fn_name)
        assert fn(binp) is True, f"{fn_name} deberia aplicar a su propio fixture {binp}"
        assert fn("samples/bin/ret2win") is False, f"{fn_name} no deberia aplicar a ret2win"


def test_autolibc_render():
    from binoracle.workflows.autolibc import render_libc
    out = render_libc({"ok": True, "verified": True, "detail": "VERIFIED off=88 base=0x7f...",
                       "note": "ret2libc con leak", "output": "shell"})
    assert "ret2libc" in out and "SI" in out
    out2 = render_libc({"ok": False, "note": "docker no disponible"})
    assert "No disponible" in out2


def test_autolibc_one_gadget_path_is_honest():
    # The aggressive one_gadget path (og_only=True) prefers the one_gadget tool, falls back to an
    # execve-reach pure-python finder, and sweeps alignment+NULL-tails to satisfy stack constraints.
    # Grounding check: it runs cleanly and NEVER claims 'verified' without a real shell (if a firing
    # gadget exists on the sandbox libc the detail says one_gadget=...; many hardened glibc builds
    # have none, in which case it degrades honestly -- both outcomes are acceptable, a false positive
    # is not).
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/ret2libc"
    if not os.path.exists(binp):
        pytest.skip("sample ret2libc no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autolibc import autolibc
    r = autolibc(binp, og_only=True)
    assert r.get("ok")
    if r.get("verified"):
        assert "one_gadget=" in (r.get("detail") or "")   # a shell via a magic gadget, really fired
    else:
        assert "no verificado" in (r.get("note") or "")   # honest degrade, no false claim


def test_autofmt_render():
    from binoracle.workflows.autofmt import render_fmt
    out = render_fmt({"ok": True, "verified": True, "detail": "VERIFIED offset=6",
                      "note": "format-string", "output": "shell"})
    assert "format-string" in out and "SI" in out


def test_regress_render():
    from binoracle.workflows.regress import RegressResult, render_regress
    r = RegressResult(old="a", new="b", mit_changes=["Canary: false -> true"],
                      new_findings=["X @ y [grounded]"])
    out = render_regress(r)
    assert "Regresiones" in out and "Canary" in out and "NUEVOS" in out


def test_regression_tests_render():
    from binoracle.workflows.regress import RegressionTest, render_regression_tests
    passed = RegressionTest(technique="ret2win", old_detail="offset=72 win=0x401176",
                            new_verified=False, passed=True)
    failed = RegressionTest(technique="ret2libc", old_detail="leak=0x7f...",
                            new_verified=True, passed=False)
    out = render_regression_tests("old.bin", "new.bin", [passed, failed])
    assert "PASA" in out and "FALLA" in out and "fix incompleto o revertido" in out


def test_autoregress_generates_and_runs_real_regression_test():
    # "[M] Patch-diff v2 (n-day)" del ROADMAP v0.4: en vez de limitarse al diff estructural
    # (radiff2) o a comparar veredictos grounded/verified (run_regress, ya existente), esto
    # GENERA y EJECUTA un test de regresion real: la MISMA tecnica de autopwn que consiguio un
    # exploit verificado contra OLD se reintenta contra NEW. ret2win_patched es el MISMO fuente
    # que ret2win con -fstack-protector-all añadido (el "silent fix" clasico: un canary) --
    # el exploit que funcionaba en OLD debe dejar de verificar en NEW, y el test debe reportarlo.
    import os
    import pytest
    from binoracle.workflows.regress import autoregress_test
    old, new = "samples/bin/ret2win", "samples/bin/ret2win_patched"
    if not os.path.exists(old) or not os.path.exists(new):
        pytest.skip("samples ret2win/ret2win_patched no compilados (samples/build.sh)")
    _skip_if_cannot_exec_natively(old)
    tests = autoregress_test(old, new, techniques=["ret2win"])
    assert tests, "ret2win debe haber verificado en OLD -- no hay nada que generar"
    t = next(t for t in tests if t.technique == "ret2win")
    assert t.new_verified is False
    assert t.passed is True


def _skip_if_cannot_exec_natively(binp):
    # Fix compartido: `samples/bin/ret2win` es un ELF x86-64 real (ver samples/build.sh) --
    # en un host que no sea Linux/x86-64 (confirmado en vivo: macOS arm64) el kernel no puede
    # ejecutarlo en absoluto (ENOEXEC), asi que cualquier tecnica que necesite correrlo de
    # verdad (autopwn buscando el offset de overflow, coredump real) nunca puede verificar
    # nada -- no por un bug de autopwn/regress/ci_gate, sino porque la premisa del test (poder
    # ejecutar el binario) no se cumple en este host. Se prueba una ejecucion minima real y se
    # salta honestamente con ENOEXEC especificamente, sin esconder ningun otro fallo real.
    import errno
    import subprocess
    import pytest
    try:
        subprocess.run([binp], input=b"", stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=5)
    except OSError as e:
        if getattr(e, "errno", None) == errno.ENOEXEC:
            pytest.skip(f"{binp} es ELF x86-64; este host no puede ejecutarlo nativamente "
                       "(no es Linux/x86-64)")
        raise
    except subprocess.TimeoutExpired:
        pass  # corrio de verdad (colgado esperando input) -- host SI puede ejecutarlo


def test_autoregress_catches_a_fix_that_did_not_actually_fix_anything():
    # Control: si el "NEW" es el MISMO binario vulnerable (el fix no hizo nada, o se revirtio
    # en silencio), el test de regresion debe FALLAR -- nunca reportar passed=True solo porque
    # se pudo volver a ejecutar.
    import os
    import pytest
    from binoracle.workflows.regress import autoregress_test
    b = "samples/bin/ret2win"
    if not os.path.exists(b):
        pytest.skip("sample ret2win no compilado")
    _skip_if_cannot_exec_natively(b)
    tests = autoregress_test(b, b, techniques=["ret2win"])
    assert tests
    t = tests[0]
    assert t.new_verified is True
    assert t.passed is False


def test_ci_gate_passes_on_a_real_fix_no_llm_needed():
    # "[M] CI action" del ROADMAP v0.5: la verdad PASS/FAIL para una GitHub Action. Audit
    # (run_audit) necesita un LLM local, que un runner de CI generico no tiene -- este gate usa
    # el pipeline grounded (run_regress, llm=None) en su lugar, confirmado SIN ningun backend
    # LLM disponible. ret2win_patched es el fix real (canary anadido): debe PASAR -- anadir una
    # proteccion nunca debe fallar el build.
    import os
    import pytest
    from binoracle.config import Config
    from binoracle.workflows.ci_gate import run_ci_gate, render_ci_gate
    old, new = "samples/bin/ret2win", "samples/bin/ret2win_patched"
    if not os.path.exists(old) or not os.path.exists(new):
        pytest.skip("samples ret2win/ret2win_patched no compilados (samples/build.sh)")
    r = run_ci_gate(old, new, Config())
    assert r.ok, r.note
    assert r.passed is True, r.fail_reasons
    assert "PASA" in render_ci_gate(r)


def test_ci_gate_fails_on_a_real_exploit_regression():
    # Control: NEW es el MISMO binario vulnerable (ningun fix real) -- con --gen-test, el
    # exploit verificado en OLD SIGUE verificando en NEW, y el gate debe FALLAR con el motivo
    # correcto, nunca solo "paso porque se pudo volver a ejecutar".
    import os
    import pytest
    from binoracle.config import Config
    from binoracle.workflows.ci_gate import run_ci_gate, render_ci_gate
    b = "samples/bin/ret2win"
    if not os.path.exists(b):
        pytest.skip("sample ret2win no compilado")
    _skip_if_cannot_exec_natively(b)
    r = run_ci_gate(b, b, Config(), gen_test=True, techniques=["ret2win"])
    assert r.ok, r.note
    assert r.passed is False
    assert any("ret2win" in reason for reason in r.fail_reasons)
    assert "FALLA" in render_ci_gate(r)


def test_ci_gate_does_not_fail_on_strengthened_mitigation_alone():
    # Un mit_change de False->True (p.ej. Canary se ENCIENDE) no debe, por si solo, aparecer
    # como motivo de fallo -- solo un DEBILITAMIENTO (True->False) debe hacerlo.
    from binoracle.workflows.ci_gate import run_ci_gate
    from binoracle.workflows.regress import RegressResult

    class _FakeConfig:
        pass

    import binoracle.workflows.ci_gate as cg_mod
    fake = RegressResult(old="a", new="b", mit_changes=["Canary: False -> True"])
    orig = cg_mod.run_regress
    cg_mod.run_regress = lambda old, new, config: fake
    try:
        r = run_ci_gate("a", "b", _FakeConfig())
    finally:
        cg_mod.run_regress = orig
    assert r.ok and r.passed is True, r.fail_reasons


def test_autoheap_render():
    from binoracle.workflows.autoheap import render_heap
    out = render_heap({"ok": True, "confirmed": True,
                       "hits": [{"kind": "double-free", "input": "f", "pattern": "free():",
                                 "output": "free(): double free detected"}]})
    assert "double-free" in out and "SI" in out


def test_cyclic_offset_rejects_bogus_small_value():
    # Regresion: un modelo pequeno solia iterar cyclic_offset con 0,1,2,... quemando pasos.
    # Ahora un valor que no vino de un crash devuelve un error correctivo, no un 'not found' mudo.
    from binoracle.oracles.exploit_helpers import ExploitHelperOracle
    off = next(t for t in ExploitHelperOracle("x").tools() if t.name == "cyclic_offset")
    r = off.run(value=0)
    assert r.ok is False and r.meta.get("bogus") is True
    assert "not a value observed in a crash" in (r.error or "")
    # un valor real del patron ciclico sigue resolviendo el offset
    good = off.run(value="0x6161616c")
    assert good.ok is True and "offset" in good.data


def test_agent_loop_caps_repeated_tool_calls():
    # Regresion: la misma tool con args distintos (cyclic_offset value=0,1,2,...) ya no se
    # ejecuta sin fin; tras el tope por herramienta el loop empuja a otra cosa / final.
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    calls = {"n": 0}

    class _Echo(Oracle):
        name = "echo"
        def available(self):
            return True
        def tools(self):
            def run(value):
                calls["n"] += 1
                return ToolResult(True, "echo", f"got {value}")
            return [Tool("echo_tool", "echo", [ToolParam("value", "v")], run, self.name)]

    class _SpamLLM:
        # siempre pide la misma tool con un value incremental (nunca finaliza por si mismo)
        def __init__(self):
            self.i = 0
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            self.i += 1
            return '{"action":"tool","tool":"echo_tool","args":{"value":%d}}' % self.i

    cfg = load_config()
    cfg.max_steps = 12
    reg = ToolRegistry([_Echo()])
    res = AgentLoop(_SpamLLM(), reg, cfg).run("spam", mode="ask")
    # el tope (4) impide que se ejecute mas de 4 veces aunque el modelo lo pida 12
    assert calls["n"] <= 4
    assert res.steps <= cfg.max_steps


def test_agent_loop_uses_native_tool_calling_when_backend_and_config_opt_in():
    # "[M] Model quality" del ROADMAP.md -- "better native tool-calling for capable local
    # models". Simula lo que un backend real (Ollama/OpenAI-compat) devuelve cuando el modelo
    # usa function-calling de verdad: un backend fake que implementa `_supports_native_tools`
    # y de verdad lee el `tools=` que el loop le pasa (confirma que SI se construyo y envio el
    # esquema, con la tool synthetic 'finish' incluida), y devuelve la llamada convertida al
    # MISMO texto JSON portable que extract_action ya entiende -- exactamente como hacen
    # OllamaBackend/OpenAICompatBackend de verdad (ver sus propios chat()). Dirige un AgentLoop
    # REAL de principio a fin: una llamada a la tool real, luego 'finish'.
    import json
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    calls = {"n": 0}

    class _Echo(Oracle):
        name = "echo"
        def available(self):
            return True
        def tools(self):
            def run(value):
                calls["n"] += 1
                return ToolResult(True, "echo", f"got {value}")
            return [Tool("echo_tool", "echo", [ToolParam("value", "v")], run, self.name)]

    class _NativeToolsLLM:
        _supports_native_tools = True
        def __init__(self):
            self.step = 0
            self.seen_tools_arg = None
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False, tools=None):
            self.seen_tools_arg = tools   # confirma que el loop SI construyo/envio el esquema
            self.step += 1
            if self.step == 1:
                return json.dumps({"name": "echo_tool", "arguments": {"value": "hola"}})
            return json.dumps({"name": "finish",
                               "arguments": {"answer": "listo", "findings": []}})

    cfg = load_config()
    cfg.native_tools = True
    reg = ToolRegistry([_Echo()])
    llm = _NativeToolsLLM()
    res = AgentLoop(llm, reg, cfg).run("usa echo_tool y termina", mode="ask")

    assert calls["n"] == 1, "la llamada nativa a echo_tool debia ejecutar la tool real"
    assert res.answer.strip().startswith("listo") or "listo" in res.answer
    assert res.stopped_reason == "final"
    assert llm.seen_tools_arg is not None, "el esquema de tools no se envio al backend"
    names = {f["function"]["name"] for f in llm.seen_tools_arg}
    assert "echo_tool" in names and "finish" in names


def test_agent_loop_never_sends_tools_when_native_tools_is_off_by_default():
    # Opt-in de verdad: sin native_tools=True (el default), el loop NUNCA debe pasar `tools`
    # al backend, ni aunque el backend SI lo soporte -- un backend/modelo que lo soporta pero
    # que el usuario no activo explicitamente debe seguir usando el protocolo JSON portable.
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import ToolRegistry

    class _CapableButNotOptedInLLM:
        _supports_native_tools = True
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):   # a proposito SIN kwarg `tools`
            return '{"action":"final","answer":"ok","findings":[]}'

    cfg = load_config()
    assert cfg.native_tools is False, "native_tools debe ser False por defecto"
    res = AgentLoop(_CapableButNotOptedInLLM(), ToolRegistry([]), cfg).run("x", mode="ask")
    assert res.stopped_reason == "final"   # no lanzo TypeError por un kwarg `tools` inesperado


class _FakeOllamaStream:
    """Simula la respuesta de `urllib.request.urlopen` para el streaming ndjson real que
    `OllamaBackend._post_streaming` consume linea a linea (ver ollama.py) -- un `_fake_post`
    que solo reemplazara `self._post` nunca se ejercita, porque `chat()` real llama a
    `_post_streaming`, que hace su propio `urllib.request.urlopen` en vez de delegar a `_post`
    (ver bug real encontrado/arreglado: 2 tests aqui mockeaban `_post`, el metodo equivocado,
    y por eso nunca detectaron nada -- ver tambien el commit que agrego temperature/max_tokens
    a chat(), encontrado por la misma razon: una llamada real nunca pasaba por el mock)."""
    def __init__(self, chunks):
        import json as _json_mod
        # cada chunk es un dict tipo {"message": {...}, "done": bool}; se serializan a lineas
        # ndjson igual que el servidor real de Ollama.
        self._lines = [_json_mod.dumps(c).encode("utf-8") + b"\n" for c in chunks]
        self.fp = self  # para que el `resp.fp.raw._sock` del codigo real falle limpio (AttributeError, atrapado) y no intente tocar un socket real
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False
    def readline(self):
        return self._lines.pop(0) if self._lines else b""


def test_ollama_backend_converts_native_tool_call_to_portable_json(monkeypatch):
    # Confirma el backend REAL (no el fake de arriba): OllamaBackend.chat() con native_tools
    # activo construye el payload `tools` y convierte la respuesta `message.tool_calls` de
    # Ollama de vuelta al MISMO texto JSON portable {"name":...,"arguments":...} que
    # agent/tools.py.extract_action ya sabe parsear -- sin tocar la red real.
    #
    # Bug real encontrado arreglando este test (2026-12-04): mockeaba `backend._post`, un
    # metodo que `chat()` YA NO llama (ver ollama.py: `chat()` llama `_post_streaming`, que
    # hace su propio `urllib.request.urlopen` streaming ndjson, nunca `_post`) -- asi que el
    # mock nunca se ejecutaba y el test fallaba con KeyError al leer `captured["payload"]`.
    # Arreglado mockeando `urllib.request.urlopen` (el punto real de I/O) con una respuesta
    # ndjson fake, en vez de un metodo que el codigo real ya no usa.
    import json as _json
    import urllib.request as _urlreq
    from binoracle.agent.tools import extract_action
    from binoracle.config import load_config
    from binoracle.llm.ollama import OllamaBackend

    cfg = load_config()
    cfg.native_tools = True
    backend = OllamaBackend(cfg)
    captured = {}
    def _fake_urlopen(req, timeout=None):
        captured["payload"] = _json.loads(req.data.decode("utf-8"))
        return _FakeOllamaStream([
            {"message": {"tool_calls": [
                {"function": {"name": "r2_checksec", "arguments": {}}}
            ]}, "done": True},
        ])
    monkeypatch.setattr(_urlreq, "urlopen", _fake_urlopen)
    out = backend.chat([], json_mode=True, tools=[{"type": "function",
                       "function": {"name": "r2_checksec", "description": "d",
                                   "parameters": {"type": "object", "properties": {}}}}])
    assert "tools" in captured["payload"]
    assert "format" not in captured["payload"], "format=json no debe mezclarse con tool-calling nativo"
    action = extract_action(out)
    assert action == {"action": "tool", "tool": "r2_checksec", "args": {}}


def test_ollama_backend_ignores_tools_when_native_tools_config_is_off(monkeypatch):
    # Sin native_tools (el default), OllamaBackend.chat() NUNCA debe mandar `tools` al
    # servidor ni aunque el llamador se lo pase -- confirma el opt-in a nivel de backend,
    # no solo a nivel del agent loop. Mismo fix que el test anterior: mockea
    # `urllib.request.urlopen` (lo que `_post_streaming` usa de verdad), no `_post`.
    import json as _json
    import urllib.request as _urlreq
    from binoracle.config import load_config
    from binoracle.llm.ollama import OllamaBackend

    cfg = load_config()
    assert cfg.native_tools is False
    backend = OllamaBackend(cfg)
    captured = {}
    def _fake_urlopen(req, timeout=None):
        captured["payload"] = _json.loads(req.data.decode("utf-8"))
        return _FakeOllamaStream([{"message": {"content": "hola"}, "done": True}])
    monkeypatch.setattr(_urlreq, "urlopen", _fake_urlopen)
    out = backend.chat([], json_mode=True, tools=[{"type": "function", "function": {"name": "x"}}])
    assert "tools" not in captured["payload"]
    assert out == "hola"


def test_openai_compat_backend_converts_native_tool_call_to_portable_json():
    # Simetrico al test de OllamaBackend, para el otro backend real (llama.cpp server/vLLM/LM
    # Studio via la API estilo OpenAI): tool_calls -> el mismo texto JSON portable.
    import urllib.request
    from binoracle.agent.tools import extract_action
    from binoracle.config import load_config
    from binoracle.llm.openai_compat import OpenAICompatBackend

    cfg = load_config()
    cfg.native_tools = True
    backend = OpenAICompatBackend(cfg)
    captured = {}

    class _FakeResp:
        def __init__(self, body):
            self._body = body
        def read(self):
            import json as _json
            return _json.dumps(self._body).encode("utf-8")
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    def _fake_urlopen(req, timeout=None):
        import json as _json
        captured["payload"] = _json.loads(req.data.decode("utf-8"))
        return _FakeResp({"choices": [{"message": {"tool_calls": [
            {"function": {"name": "r2_checksec", "arguments": "{}"}}
        ]}}]})

    orig = urllib.request.urlopen
    urllib.request.urlopen = _fake_urlopen
    try:
        out = backend.chat([], json_mode=True, tools=[{"type": "function",
                           "function": {"name": "r2_checksec", "description": "d",
                                       "parameters": {"type": "object", "properties": {}}}}])
    finally:
        urllib.request.urlopen = orig
    assert "tools" in captured["payload"]
    assert "response_format" not in captured["payload"]
    assert extract_action(out) == {"action": "tool", "tool": "r2_checksec", "args": {}}


def test_openai_compat_backend_surfaces_http_error_body_not_unreachable():
    # Bug real encontrado en vivo resolviendo un CTF de pwn con el agente contra un servidor
    # llama.cpp local real: un 400 del servidor (urllib.error.HTTPError, que es SUBCLASE de
    # URLError) caia en el except generico de abajo y se reportaba como "server unreachable"
    # -- enganyoso (el servidor SI respondio) y, peor, descartaba el body de la respuesta, que
    # es justo donde llama.cpp/vLLM/LM Studio explican POR QUE rechazaron la peticion (p.ej.
    # "context size exceeded"). Sin esto, un 400/500 real del servidor se reportaba igual que
    # un servidor caido, haciendo imposible diagnosticar la causa real desde el mensaje de
    # error -- confirmado en vivo: la investigacion se paro con "server unreachable... HTTP
    # Error 400: Bad Request" y nada mas.
    import io
    import urllib.error
    import urllib.request
    from binoracle.config import load_config
    from binoracle.llm.base import LLMUnavailable
    from binoracle.llm.openai_compat import OpenAICompatBackend

    cfg = load_config()
    backend = OpenAICompatBackend(cfg)

    def _fake_urlopen(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 400, "Bad Request", {},
            io.BytesIO(b'{"error": {"message": "context size exceeded"}}'))

    orig = urllib.request.urlopen
    urllib.request.urlopen = _fake_urlopen
    try:
        with __import__("pytest").raises(LLMUnavailable) as exc:
            backend.chat([])
    finally:
        urllib.request.urlopen = orig
    msg = str(exc.value)
    assert "unreachable" not in msg, "un 400 no es un servidor inalcanzable"
    assert "400" in msg and "Bad Request" in msg
    assert "context size exceeded" in msg, "el body real del error debe aparecer en el mensaje"


def test_make_backend_anthropic_defaults_model_unless_explicitly_set():
    # binoracle solo tenia backends locales (ollama/openai-compat) -- se agrego un backend
    # real para la API de Anthropic tras confirmar en vivo el techo de calidad/recursos de los
    # modelos locales pequenos en un entorno con RAM limitada. Config.model siempre arranca
    # con el default de estilo ollama ("qwen2.5-coder:7b") sea cual sea el backend elegido --
    # make_backend debe sustituirlo por un modelo Claude real SOLO cuando el usuario no puso
    # su propio BINORACLE_MODEL, nunca pisando una eleccion explicita.
    from binoracle.config import load_config
    from binoracle.llm import make_backend
    from binoracle.llm.anthropic_backend import AnthropicBackend

    cfg = load_config()
    cfg.backend = "anthropic"
    backend = make_backend(cfg)
    assert isinstance(backend, AnthropicBackend)
    assert cfg.model == "claude-sonnet-5-5"

    cfg2 = load_config()
    cfg2.backend = "anthropic"
    cfg2.model = "claude-opus-5-5"
    make_backend(cfg2)
    assert cfg2.model == "claude-opus-5-5", "una eleccion explicita del usuario no debe pisarse"


def test_anthropic_backend_splits_system_message_and_extracts_text():
    import pytest
    try:
        import anthropic  # noqa: F401
    except ImportError:
        pytest.skip("paquete 'anthropic' no instalado (extra opcional: pip install binoracle[anthropic])")
    from binoracle.config import load_config
    from binoracle.llm.anthropic_backend import AnthropicBackend
    from binoracle.llm.base import Message

    cfg = load_config()
    cfg.backend = "anthropic"
    cfg.model = "claude-sonnet-5-5"
    backend = AnthropicBackend(cfg)
    assert backend._client is not None, "el paquete anthropic debe estar instalado para este test"
    captured = {}

    class _TextBlock:
        type = "text"
        text = "hola"

    class _FakeResponse:
        content = [_TextBlock()]
        stop_reason = "end_turn"
        stop_details = None

    class _FakeMessages:
        def create(self, **kwargs):
            captured.update(kwargs)
            return _FakeResponse()

    class _FakeWithOptions:
        def __init__(self):
            self.messages = _FakeMessages()

    backend._client = type("C", (), {"with_options": lambda self, **kw: _FakeWithOptions()})()
    out = backend.chat([Message("system", "eres un asistente"), Message("user", "hola")],
                       json_mode=False)
    assert out == "hola"
    assert captured["system"] == "eres un asistente"
    assert captured["messages"] == [{"role": "user", "content": "hola"}]
    assert "tools" not in captured


def test_anthropic_backend_converts_native_tool_call_to_portable_json():
    import pytest
    try:
        import anthropic  # noqa: F401
    except ImportError:
        pytest.skip("paquete 'anthropic' no instalado (extra opcional: pip install binoracle[anthropic])")
    from binoracle.config import load_config
    from binoracle.agent.tools import extract_action
    from binoracle.llm.anthropic_backend import AnthropicBackend
    from binoracle.llm.base import Message

    cfg = load_config()
    cfg.backend = "anthropic"
    cfg.model = "claude-sonnet-5-5"
    cfg.native_tools = True
    backend = AnthropicBackend(cfg)
    captured = {}

    class _ToolUseBlock:
        type = "tool_use"
        name = "r2_checksec"
        input = {}

    class _FakeResponse:
        content = [_ToolUseBlock()]
        stop_reason = "tool_use"
        stop_details = None

    class _FakeMessages:
        def create(self, **kwargs):
            captured.update(kwargs)
            return _FakeResponse()

    class _FakeWithOptions:
        def __init__(self):
            self.messages = _FakeMessages()

    backend._client = type("C", (), {"with_options": lambda self, **kw: _FakeWithOptions()})()
    out = backend.chat([Message("system", "s")], json_mode=True,
                       tools=[{"type": "function", "function": {
                           "name": "r2_checksec", "description": "d",
                           "parameters": {"type": "object", "properties": {}}}}])
    assert captured["tools"] == [{"name": "r2_checksec", "description": "d",
                                 "input_schema": {"type": "object", "properties": {}}}]
    assert "response_format" not in captured   # json_mode se ignora junto a native tools
    assert extract_action(out) == {"action": "tool", "tool": "r2_checksec", "args": {}}


def test_anthropic_backend_surfaces_real_error_not_generic_unreachable():
    # Mismo principio que el fix de OpenAICompatBackend: un 400/caida de conexion real debe
    # reportar el detalle real (status + mensaje del body), nunca un mensaje generico que
    # borre la diferencia entre "el servidor rechazo la peticion" y "no hay servidor".
    import pytest
    try:
        import httpx2
        import anthropic as _anthropic_pkg
    except ImportError:
        pytest.skip("paquete 'anthropic' no instalado (extra opcional: pip install binoracle[anthropic])")
    from binoracle.config import load_config
    from binoracle.llm.anthropic_backend import AnthropicBackend
    from binoracle.llm.base import Message, LLMUnavailable

    cfg = load_config()
    cfg.backend = "anthropic"
    cfg.model = "claude-sonnet-5-5"
    backend = AnthropicBackend(cfg)
    req = httpx2.Request("POST", "https://api.anthropic.com/v1/messages")
    resp = httpx2.Response(400, request=req)

    class _FakeMessages:
        def create(self, **kwargs):
            raise _anthropic_pkg.APIStatusError(
                "context_length_exceeded: too many tokens", response=resp, body=None)

    class _FakeWithOptions:
        def __init__(self):
            self.messages = _FakeMessages()

    backend._client = type("C", (), {"with_options": lambda self, **kw: _FakeWithOptions()})()
    with __import__("pytest").raises(LLMUnavailable) as exc:
        backend.chat([Message("system", "s"), Message("user", "u")])
    msg = str(exc.value)
    assert "400" in msg
    assert "context_length_exceeded" in msg


def test_anthropic_backend_raises_on_refusal_instead_of_returning_empty():
    from binoracle.config import load_config
    from binoracle.llm.anthropic_backend import AnthropicBackend
    from binoracle.llm.base import Message, LLMUnavailable

    cfg = load_config()
    cfg.backend = "anthropic"
    cfg.model = "claude-sonnet-5-5"
    backend = AnthropicBackend(cfg)

    class _StopDetails:
        category = "cyber"

    class _FakeResponse:
        content = []
        stop_reason = "refusal"
        stop_details = _StopDetails()

    class _FakeMessages:
        def create(self, **kwargs):
            return _FakeResponse()

    class _FakeWithOptions:
        def __init__(self):
            self.messages = _FakeMessages()

    backend._client = type("C", (), {"with_options": lambda self, **kw: _FakeWithOptions()})()
    with __import__("pytest").raises(LLMUnavailable) as exc:
        backend.chat([Message("system", "s"), Message("user", "u")])
    assert "refusal" in str(exc.value) and "cyber" in str(exc.value)


def test_gate_allows_verified_with_sandbox_exploit():
    # Un exploit ejecutado y confirmado en sandbox es prueba suficiente para 'verified'
    # (mas fuerte que la alcanzabilidad de angr); no debe degradarse a 'grounded'.
    from binoracle.agent.grounding import GroundingLedger, gate_findings
    from binoracle.store.session import Finding
    led = GroundingLedger()
    led.record(1, "try_ret2win", "autopoc: ret2win (sandbox-verified)",
               "EXPLOIT VERIFICADO offset=72 win=0x401176 ___POC_SHELL___ uid=0(root)")
    f = Finding(title="ret2win", severity="critical", verdict="verified",
                evidence="offset=72 win=0x401176 ___POC_SHELL___", location="win")
    gated, notes = gate_findings([f], led)
    assert gated[0].verdict == "verified"
    assert not any("verified->grounded" in n for n in notes)


def test_annotate_banner_tiers():
    # El banner se ajusta al grounding real, no a si la prosa lleva tags [src:].
    from binoracle.agent.grounding import GroundingLedger
    # 1) prosa ya citada -> sin banner
    led = GroundingLedger()
    led.record(1, "r2_checksec", "radare2: iI", "NX true")
    cited = "NX is enabled [src: radare2: iI]."
    assert led.annotate(cited) == cited
    # 2) sin tags pero con rastro de evidencia -> nota tranquila, no warning
    out = led.annotate("NX is enabled.")
    assert "[!note]" in out and "evidence trail" in out and "[!warning]" not in out
    # 3) sin tags y sin oraculos consultados -> warning duro
    empty = GroundingLedger()
    out2 = empty.annotate("The binary is safe.")
    assert "[!warning]" in out2 and "unverified" in out2


def test_fmtstr_offset_robust_to_bad_word():
    # Regresion: un modelo pequeno pasaba word=False (-> int 0 -> division por cero).
    # Ahora un 'word' invalido (bool/basura/0) se ajusta al tamano de puntero por defecto (8).
    from binoracle.oracles.exploit_helpers import ExploitHelperOracle
    fo = next(t for t in ExploitHelperOracle("x").tools() if t.name == "fmtstr_offset")
    for bad in (False, True, 0, "x", None):
        r = fo.run(byte_offset=32, word=bad)
        assert r.ok is True and "index = 4" in r.data   # 32 // 8
    # un word valido de 4 (x86) sigue respetandose
    assert "index = 8" in fo.run(byte_offset=32, word=4).data


def test_gate_flags_fabricated_citation():
    # Fundamentado: una cita [src: X] que no corresponde a ninguna tool ejecutada se marca.
    from binoracle.agent.grounding import GroundingLedger
    led = GroundingLedger()
    led.record(1, "r2_sinks", "radare2: dangerous sinks (ii + axt @ sym.imp.*)", "printf sink")
    led.record(2, "r2_checksec", "radare2: iI (checksec)", "NX true")
    ans = ("printf is a sink [src: radare2: dangerous sinks]. "
           "There are strings [src: r2_strings].")   # r2_strings NUNCA se llamo
    bad = led.fabricated_citations(ans)
    assert bad == ["r2_strings"]
    out = led.annotate(ans)
    assert "[!warning]" in out and "r2_strings" in out
    # una respuesta con solo citas reales no dispara el aviso
    assert led.fabricated_citations("sink here [src: radare2: iI (checksec)].") == []


def test_debugger_unrunnable_classifier():
    # Fundamentado: distinguir "no pudo ejecutar" (debugserver/ptrace) de un crash util.
    from binoracle.oracles.dynamic_dbg import _unrunnable, _LLDB_BROKEN, _GDB_BROKEN
    assert _unrunnable("error: Lost debug server connection", False, _LLDB_BROKEN) is True
    assert _unrunnable("ptrace: Operation not permitted", False, _GDB_BROKEN) is True
    # si hubo crash real, NO se trata como irrejecutable (el crash es la evidencia util)
    assert _unrunnable("stop reason = EXC_BAD_ACCESS", True, _LLDB_BROKEN) is False
    # una ejecucion normal no dispara
    assert _unrunnable("Process exited with status 0", False, _LLDB_BROKEN) is False


def test_quiet_pwn_sets_error_level():
    # El logger de pwnlib queda en ERROR tras _quiet_pwn (silencia el warning de Unicorn/PLT).
    import logging
    from binoracle import _quiet_pwn
    logging.getLogger("pwnlib").setLevel(logging.DEBUG)
    _quiet_pwn()
    assert logging.getLogger("pwnlib").level == logging.ERROR


def test_agent_loop_does_not_cap_exploration_tools():
    # Regresion: el cap por herramienta NO debe truncar tools de exploracion que aportan
    # info nueva por argumento (p.ej. r2_disasm de varias funciones).
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    calls = {"n": 0}

    class _Disasm(Oracle):
        name = "d"
        def available(self):
            return True
        def tools(self):
            def run(target):
                calls["n"] += 1
                return ToolResult(True, "radare2: pdf", f"disasm {target}")
            return [Tool("r2_disasm", "d", [ToolParam("target", "t")], run, self.name)]

    class _LLM:
        def __init__(self):
            self.i = 0
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            self.i += 1
            if self.i > 8:
                return '{"action":"final","answer":"done","findings":[]}'
            return '{"action":"tool","tool":"r2_disasm","args":{"target":"fn%d"}}' % self.i

    cfg = load_config(); cfg.max_steps = 12
    AgentLoop(_LLM(), ToolRegistry([_Disasm()]), cfg).run("x", mode="ask")
    assert calls["n"] >= 8   # r2_disasm esta exento del cap: se ejecuta las 8 veces


def test_agent_loop_evicts_oldest_context_once_budget_exceeded():
    # Bug real observado en vivo corriendo binoracle contra CTFs reales con un LLM local
    # (llama.cpp/CPU): un binario con muchas funciones/strings distintos hace crecer
    # `messages` sin limite -- cada llamada a una tool exenta del cap (r2_disasm) es
    # legitima (funcion distinta cada vez), asi que nunca activa el anti-repeticion, pero
    # el tamano acumulado SI supera el context window del servidor local y la peticion
    # termina en HTTP 400 o con la conexion cortada a mitad de investigacion (cero
    # hallazgos). `_enforce_context_budget` debe mantener lo que se ENVIA al modelo
    # acotado, evictando los intercambios mas viejos, sin perder los hechos ya vistos
    # (siguen en el GroundingLedger).
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    class _Big(Oracle):
        name = "big"
        def available(self):
            return True
        def tools(self):
            def run(which):
                return ToolResult(True, "radare2: pdf", "X" * 4000 + which)
            return [Tool("r2_disasm", "big", [ToolParam("which", "w")], run, self.name)]

    class _LLM:
        def __init__(self):
            self.i = 0
            self.seen_sizes = []
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            # tamano de todo lo que no es system/task -- lo que `_enforce_context_budget`
            # debe mantener acotado antes de que esto se mande al backend real.
            self.seen_sizes.append(sum(len(m.content) for m in messages[2:]))
            self.i += 1
            if self.i > 8:
                return '{"action":"final","answer":"done","findings":[]}'
            return '{"action":"tool","tool":"r2_disasm","args":{"which":"fn%d"}}' % self.i

    cfg = load_config(); cfg.max_steps = 12; cfg.max_context_chars = 9000
    llm = _LLM()
    res = AgentLoop(llm, ToolRegistry([_Big()]), cfg).run("x", mode="ask")

    # sin eviccion, el ultimo chat() habria visto ~8*4000=32000+ caracteres de historial;
    # con ella, nunca debe superar el presupuesto por mas de un intercambio de margen.
    assert max(llm.seen_sizes) <= cfg.max_context_chars + 4100, (
        "el contexto enviado al modelo crecio sin limite: " + str(llm.seen_sizes)
    )
    # pero ningun hecho se perdio: el ledger (fuente de verdad del reporte final) conserva
    # los 8 pasos aunque el historial visible al modelo se haya recortado.
    assert len(res.ledger.entries) == 8


def test_agent_loop_cuts_losses_when_model_ignores_the_forced_final_nudge():
    # Diseno mas fuerte: una vez que el loop ya le dijo al modelo "STOP investigating,
    # emite action=final" (tras 3 repeticiones exactas), si el modelo igual insiste en
    # llamar otra tool en vez de obedecer, el loop NO debe darle otra vuelta completa de
    # presupuesto -- debe sintetizar YA desde la evidencia ya reunida. Antes de este fix,
    # un modelo pequeno que ignora el nudge sigue atascado repitiendo hasta agotar
    # max_steps (o el contexto del servidor), que es exactamente el cuelgue observado en
    # vivo con jailbreak/key2success/recur.
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    calls = {"n": 0}

    class _Echo(Oracle):
        name = "echo"
        def available(self):
            return True
        def tools(self):
            def run(value):
                calls["n"] += 1
                return ToolResult(True, "echo", f"got {value}")
            return [Tool("echo_tool", "echo", [ToolParam("value", "v")], run, self.name)]

    class _StubbornLLM:
        # SIEMPRE pide la misma llamada exacta -- nunca emite final, ni siquiera despues
        # del nudge forzado.
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            return '{"action":"tool","tool":"echo_tool","args":{"value":"x"}}'

    cfg = load_config(); cfg.max_steps = 24
    res = AgentLoop(_StubbornLLM(), ToolRegistry([_Echo()]), cfg).run("x", mode="ask")

    assert calls["n"] == 1, "solo la primera llamada (unica no-duplicada) debia ejecutarse"
    assert res.stopped_reason == "forced_synthesis"
    assert res.steps < cfg.max_steps, (
        "debio cortar en cuanto el modelo ignoro el nudge, no agotar el presupuesto completo"
    )


def test_agent_loop_degrades_instead_of_losing_everything_on_a_backend_crash():
    # Bug real encontrado en vivo: con un servidor LLM local real (llama.cpp sobre CPU), una
    # peticion a mitad de una investigacion puede fallar de verdad -- un HTTP 400 (contexto
    # excedido) o la conexion cortada porque el proceso del servidor murio (confirmado en vivo:
    # el OOM killer del cgroup mato al servidor mientras procesaba el reto 'recur'). CADA OTRO
    # oraculo de este codebase degrada ante un fallo (el timeout de r2, el proceso hijo
    # forzado a terminar de angr) -- el backend LLM era la UNICA excepcion: la excepcion se
    # propagaba sin capturar a traves de todo el loop y de cmd_ask, perdiendo los hechos reales
    # YA reunidos (pasos previos con evidencia real de r2/angr) por un fallo del paso 7.
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    class _Disasm(Oracle):
        name = "d"
        def available(self):
            return True
        def tools(self):
            def run(target):
                return ToolResult(True, "radare2: pdf", f"disasm {target}")
            return [Tool("r2_disasm", "d", [ToolParam("target", "t")], run, self.name)]

    class _CrashesThenRecoversLLM:
        # 1ra llamada: un tool call real y valido (deja evidencia real en el ledger). 2da
        # llamada (el siguiente paso del loop principal): simula el servidor cayendose a
        # mitad de peticion. 3ra llamada (la sintesis que el loop intenta DESPUES de
        # capturar el fallo): el backend ya se recupero y SI responde, citando la evidencia
        # real ya reunida -- confirma que la sintesis usa el ledger real, no texto inventado.
        def __init__(self):
            self.n = 0
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            self.n += 1
            if self.n == 1:
                return '{"action":"tool","tool":"r2_disasm","args":{"target":"sym.main"}}'
            if self.n == 2:
                raise ConnectionResetError("Remote end closed connection without response")
            return "the flag is X [src: radare2: pdf]"

    cfg = load_config(); cfg.max_steps = 24
    llm = _CrashesThenRecoversLLM()
    res = AgentLoop(llm, ToolRegistry([_Disasm()]), cfg).run("x", mode="ask")

    assert res.stopped_reason == "backend_failure"
    assert len(res.ledger.entries) == 1, "el hecho real ya reunido antes del fallo no debe perderse"
    assert "the flag is X" in res.answer
    assert "LLM backend failed mid-investigation" in res.answer


def test_agent_loop_recovers_from_context_overflow_instead_of_giving_up():
    # Bug real encontrado en vivo, DOS VECES, resolviendo el mismo CTF real (ret2win de ROP
    # Emporium) contra un servidor llama.cpp local de 8192 tokens: _enforce_context_budget ya
    # corria cada paso y no via motivo para recortar (su presupuesto es en CARACTERES, y
    # desensamblado/hex denso tokeniza mucho peor de lo que esa cuenta asume), asi que la
    # investigacion llegaba al mismo paso (~18) y moria con el mismo 400 real: "This model's
    # maximum context length is 8192 tokens. However, you requested 9297 tokens..." -- la
    # investigacion entera se abortaba (backend_failure) en vez de simplemente recortar MAS y
    # seguir. Ahora, cuando el error es ESPECIFICAMENTE un rechazo de contexto (no un servidor
    # caido u otro 400), se recorta al minimo y se reintenta una vez antes de rendirse.
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    class _Disasm(Oracle):
        name = "d"
        def available(self):
            return True
        def tools(self):
            def run(target):
                return ToolResult(True, "radare2: pdf", f"disasm {target}")
            return [Tool("r2_disasm", "d", [ToolParam("target", "t")], run, self.name)]

    class _ContextOverflowThenRecovers:
        def __init__(self):
            self.n = 0
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            self.n += 1
            if self.n == 1:
                return '{"action":"tool","tool":"r2_disasm","args":{"target":"sym.main"}}'
            if self.n == 2:
                raise RuntimeError(
                    "openai-compat server at http://127.0.0.1:8711/v1 rejected the request "
                    '(HTTP 400 Bad Request): {"error": {"message": "This model\'s maximum '
                    'context length is 8192 tokens. However, you requested 9297 tokens '
                    '(9297 in the messages, None in the completion).", '
                    '"type": "invalid_request_error", "code": "context_length_exceeded"}}')
            return '{"action":"final","answer":"the flag is X [src: radare2: pdf]","findings":[]}'

    cfg = load_config(); cfg.max_steps = 24
    llm = _ContextOverflowThenRecovers()
    res = AgentLoop(llm, ToolRegistry([_Disasm()]), cfg).run("x", mode="ask")

    assert llm.n == 3, "debio reintentar UNA vez tras el rechazo de contexto, no rendirse"
    assert res.stopped_reason != "backend_failure", "debio recuperarse en vez de abortar la investigacion"
    assert "the flag is X" in res.answer
    assert len(res.ledger.entries) == 1, "la evidencia real ya reunida antes del fallo no debe perderse"


def test_agent_loop_gives_up_if_context_overflow_retry_also_fails():
    # Complementa el test anterior: si el reintento TAMBIEN falla (el contexto recortado al
    # minimo sigue sin caber, o el servidor cae de verdad en el reintento), debe degradar al
    # mismo backend_failure de siempre -- un solo reintento, no un bucle.
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    class _Disasm(Oracle):
        name = "d"
        def available(self):
            return True
        def tools(self):
            def run(target):
                return ToolResult(True, "radare2: pdf", f"disasm {target}")
            return [Tool("r2_disasm", "d", [ToolParam("target", "t")], run, self.name)]

    class _AlwaysContextOverflow:
        def __init__(self):
            self.n = 0
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            self.n += 1
            if self.n == 1:
                return '{"action":"tool","tool":"r2_disasm","args":{"target":"sym.main"}}'
            raise RuntimeError("maximum context length is 8192 tokens, you requested 9999")

    cfg = load_config(); cfg.max_steps = 24
    llm = _AlwaysContextOverflow()
    res = AgentLoop(llm, ToolRegistry([_Disasm()]), cfg).run("x", mode="ask")

    # llamada 1: tool call real. llamada 2: intento original (falla). llamada 3: el UNICO
    # reintento (falla tambien). llamada 4: _synthesize's propia llamada al backend (falla
    # tambien, capturada por su propio try/except -- ver test de sintesis-realmente-caida).
    assert llm.n == 4, "exactamente un reintento tras el rechazo de contexto, no un bucle"
    assert res.stopped_reason == "backend_failure"
    assert len(res.ledger.entries) == 1


def test_agent_loop_synthesis_falls_back_to_raw_evidence_when_backend_is_truly_down():
    # Complementa el test anterior: si el backend sigue caido incluso para la PROPIA sintesis
    # (no fue un fallo de una sola peticion, el servidor realmente no volvio), no debe
    # propagar una segunda excepcion sin capturar -- debe degradar a un mensaje honesto, y la
    # evidencia real sigue disponible via `ledger.annotate` en el reporte final.
    from binoracle.agent.loop import AgentLoop
    from binoracle.config import load_config
    from binoracle.oracles.base import Oracle, Tool, ToolParam, ToolResult, ToolRegistry

    class _Disasm(Oracle):
        name = "d"
        def available(self):
            return True
        def tools(self):
            def run(target):
                return ToolResult(True, "radare2: pdf", f"disasm {target}")
            return [Tool("r2_disasm", "d", [ToolParam("target", "t")], run, self.name)]

    class _AlwaysDownAfterFirstCall:
        def __init__(self):
            self.n = 0
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            self.n += 1
            if self.n == 1:
                return '{"action":"tool","tool":"r2_disasm","args":{"target":"sym.main"}}'
            raise ConnectionResetError("server is gone")

    cfg = load_config(); cfg.max_steps = 24
    res = AgentLoop(_AlwaysDownAfterFirstCall(), ToolRegistry([_Disasm()]), cfg).run("x", mode="ask")

    assert res.stopped_reason == "backend_failure"
    assert len(res.ledger.entries) == 1
    assert "no model response available" in res.answer
    # la evidencia real sigue disponible (el reporte final la saca de aqui, via render_agent_result)
    assert res.ledger.entries[0].data == "disasm sym.main"


def test_autopie_rop_degrades_cleanly():
    # ROP-PIE se apoya en el sandbox binoracle-pwn; sin docker/imagen debe devolver un dict
    # con ok=False y una nota, nunca lanzar (degradacion elegante como el resto de oraculos).
    from binoracle.workflows.autopie import autopie_rop
    r = autopie_rop("samples/bin/ropme_pie")
    assert isinstance(r, dict) and "ok" in r
    if not r["ok"]:
        assert r.get("note")   # explica por que (sin docker / sin imagen)


def test_find_win_gift_regex_no_substring_false_positive():
    # Regresion: "win" dentro de "_Unwind_Resume" (o "winner") NO debe contar como gift function,
    # o el backstop se desvia a un ret2win falso en binarios estaticos con glibc.
    from binoracle.workflows.autopoc import _GIFT_RE
    hit = lambda s: bool(_GIFT_RE.search(s.lower()))
    assert hit("0x7fb20 sym._Unwind_Resume") is False
    assert hit("sym.winner") is False
    assert hit("sym.__libc_start_main") is False
    # los nombres gift reales siguen detectandose
    assert hit("sym.win") and hit("sym.get_flag") and hit("sym.give_shell") and hit("sym.backdoor")


def test_autoheap_shell_degrades_cleanly():
    # heap->shell se apoya en el sandbox binoracle-pwn. Usamos una ruta en un directorio
    # inexistente para ejercer SIEMPRE la degradacion (dict ok=False + nota) sin arrancar el
    # contenedor ni el exploit real, en cualquier entorno.
    from binoracle.workflows.autoheap import autoheap_shell
    r = autoheap_shell("/nonexistent/dir/heapexp")
    assert isinstance(r, dict) and r.get("ok") is False and r.get("note")


def test_autocanary_degrades_cleanly():
    # El bypass de canary por fuga (autocanary) se verifica en sandbox; con una ruta inexistente
    # se ejerce la degradacion limpia (ok=False + nota) sin arrancar nada, en cualquier entorno.
    from binoracle.workflows.autocanary import autocanary, render_canary
    r = autocanary("/nonexistent/dir/canary")
    assert isinstance(r, dict) and r.get("ok") is False and r.get("note")
    assert isinstance(render_canary(r), str) and render_canary(r)


def test_autocanary_verifies_leakable_sample():
    # Verificacion POSITIVA: en el sample `canleak` (canary + fuga real via %s) el bypass obtiene
    # shell de verdad. Se auto-salta donde el sandbox nativo no aplica (sin pwntools / no x86-64 /
    # sin setarch) o el binario aun no esta compilado, de modo que no rompe CI en esos entornos.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/canleak"
    if not os.path.exists(binp):
        pytest.skip("sample canleak no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox nativo no disponible: {why}")
    from binoracle.workflows.autocanary import autocanary
    r = autocanary(binp)
    assert r.get("ok") and r.get("verified"), f"bypass de canary no verificado: {r.get('note')}"
    # el canary de glibc tiene LSB nulo (0x..00): el valor filtrado debe reflejarlo
    import re
    m = re.search(r"canary=(0x[0-9a-fA-F]+)", r.get("detail") or "")
    assert m and int(m.group(1), 16) % 0x100 == 0, f"canary filtrado invalido: {r.get('detail')}"


def test_jeb_connector_rpc_and_degrade():
    import os
    import json as _json
    from binoracle.workflows.jebconnect import build_rpc, parse_rpc, jeb_list_tools, render_jeb
    # pure JSON-RPC build/parse (no network)
    req = _json.loads(build_rpc("tools/list", {"x": 1}, rid=7))
    assert req["jsonrpc"] == "2.0" and req["method"] == "tools/list" and req["id"] == 7
    assert req["params"] == {"x": 1}
    ok = parse_rpc(b'{"jsonrpc":"2.0","id":1,"result":{"tools":["a"]}}')
    assert ok["ok"] and ok["result"]["tools"] == ["a"]
    err = parse_rpc(b'{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"nope"}}')
    assert err["ok"] is False
    # degrade honestly when no endpoint configured
    saved = os.environ.pop("BINORACLE_JEB_MCP_URL", None)
    try:
        r = jeb_list_tools()
        assert r["available"] is False and "BINORACLE_JEB_MCP_URL" in r["note"]
        assert "No disponible" in render_jeb(r)
    finally:
        if saved is not None:
            os.environ["BINORACLE_JEB_MCP_URL"] = saved


def test_native_query_static_tools():
    # First-class static function-level tools over the shared r2 session: analyze a function, read
    # the call graph, resolve xrefs/address, and find a static call path. r2 DISASSEMBLES (never
    # runs the target); skip cleanly when r2/r2pipe or the sample is unavailable.
    import os
    import pytest
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        pytest.skip("sample ret2win no compilado (samples/build.sh)")
    from binoracle.oracles import r2session
    if r2session.get(binp) is None:
        pytest.skip("radare2/r2pipe no disponible")
    from binoracle.workflows.nativequery import (analyze_function, get_call_graph,
                                                 find_xrefs_to_name, address_name, call_path)
    af = analyze_function(binp, "main")
    assert af["ok"] and af["func"].endswith("main") and len(af["disasm"]) > 0
    g = get_call_graph(binp)
    assert g["ok"] and g["function_count"] > 0 and isinstance(g["edges"], list)
    x = find_xrefs_to_name(binp, "win")
    assert x["ok"] and x["xref_count"] >= 1
    an = address_name(binp, hex(af["addr"]))
    assert an["ok"] and (an["function"] or "").endswith("main")
    cp = call_path(binp, "main", "win")
    assert cp["ok"] and cp["reachable"] and cp["path"][0]["name"].endswith("main")
    from binoracle.workflows.nativequery import inspect_native_api, binary_overview
    api = inspect_native_api(binp)
    assert api["ok"] and api["import_count"] >= 1 and any("libc" in l for l in api["libraries"])
    ov = binary_overview(binp)
    assert ov["ok"] and ov["bits"] == 64 and ov["function_count"] > 0 and ov["section_count"] > 0
    from binoracle.workflows.nativequery import trace_feature
    tf = trace_feature(binp, "win")
    assert tf["ok"] and tf["hit_count"] >= 1
    assert any((f["name"] or "").endswith("win") for f in tf["functions"])


def test_native_query_survives_real_r2_610_offset_to_addr_rename(tmp_path):
    # Bug real encontrado en vivo (no un mock): contra radare2 6.1.0 real, `aflj`/`afij` ya NO
    # exponen el campo `offset` de una funcion -- lo renombraron a `addr`, y `aflj` (a diferencia
    # de `afllj`) tambien deja de traer `callrefs` por completo. Antes del fix, esto rompia
    # SILENCIOSAMENTE: `analyze_function` nunca resolvia el nombre de la funcion (`_resolve`
    # dependia de `info[0]["offset"]`), y aunque se resolviera por otra via, `calls` salia
    # siempre `[]` y los nodos/aristas de `get_call_graph` salian siempre con `addr=None`/
    # `edges=[]` -- sin que ningun test lo notara porque el UNICO test con r2 REAL de este modulo
    # (`test_native_query_static_tools`) siempre se salta en este tipo de entorno (sin el sample
    # `samples/bin/ret2win` ya compilado). Compila un binario real minimo aqui mismo para que la
    # regresion se detecte sin depender de ese sample.
    import os
    import shutil
    import subprocess
    import pytest
    binp = str(tmp_path / "helper_call")
    src = binp + ".c"
    with open(src, "w") as f:
        f.write(
            "#include <stdio.h>\n"
            "__attribute__((noinline)) int helper(int x) { return x + 1; }\n"
            "int main(int argc, char **argv) { int r = helper(argc); printf(\"%d\\n\", r); "
            "return 0; }\n"
        )
    if not shutil.which("gcc"):
        pytest.skip("gcc no disponible")
    r = subprocess.run(["gcc", "-w", "-o", binp, src], capture_output=True, timeout=30)
    if r.returncode != 0 or not os.path.exists(binp):
        pytest.skip("no se pudo compilar el fixture minimo en este entorno")
    from binoracle.oracles import r2session
    if r2session.get(binp) is None:
        pytest.skip("radare2/r2pipe no disponible")
    from binoracle.workflows.nativequery import analyze_function, get_call_graph

    af = analyze_function(binp, "main")
    assert af["ok"], af
    assert af["addr"] is not None, "func_addr debe resolverse (bug real: 'offset' ya no existe)"
    assert af["calls"], "main llama a helper() de verdad -- 'calls' no debe salir vacio"
    assert any(isinstance(c, int) for c in af["calls"]), af["calls"]

    g = get_call_graph(binp)
    assert g["ok"]
    assert all(n["addr"] is not None for n in g["nodes"]), (
        "nodos con addr=None: la funcion sigue leyendo 'offset' de un dict que ya no lo tiene"
    )
    assert g["edges"], "main->helper es una arista real, get_call_graph no debe devolver []"
    main_addr = next(n["addr"] for n in g["nodes"] if n["name"] == "main")
    assert any(e["from"] == main_addr for e in g["edges"])


def test_web_bundle_imports_and_webmcp(tmp_path):
    # analyze_web_bundle (bundler + module estimate), trace_web_module_imports (external/relative/
    # dynamic edges), discover_webmcp_tools (WebMCP signals + candidate tool names). All static.
    import os
    from binoracle.workflows.jsinspect import (analyze_web_bundle, trace_web_module_imports,
                                               discover_webmcp_tools)
    (tmp_path / "app.bundle.js").write_text(
        "!function(e){function __webpack_require__(n){}webpackChunkapp=[];}();\n"
        "0:function(){};\n1:function(){};\n")
    b = analyze_web_bundle(str(tmp_path / "app.bundle.js"))
    assert b["ok"] and "webpack" in b["bundlers"] and b["is_bundle"]

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.js").write_text(
        "import x from 'react';\nconst y = require('./util');\nimport('./lazy');\n")
    ti = trace_web_module_imports(str(tmp_path))
    assert ti["ok"] and "react" in ti["packages"]
    kinds = {e["kind"] for e in ti["edges"]}
    assert {"external", "relative", "dynamic"} <= kinds

    (tmp_path / "mcp.js").write_text(
        "navigator.modelContext.registerTool({name:'search_files'});\n"
        "window.mcp = 1;\nregisterTool({name:'run_query'});\n")
    w = discover_webmcp_tools(str(tmp_path))
    assert w["ok"] and w["is_webmcp"]
    assert "search_files" in w["tool_names"] and "run_query" in w["tool_names"]
    assert "navigator.modelContext" in w["signals"]


def test_recover_javascript_sources(tmp_path):
    # Reconstruct the original source tree a bundle shipped in its .js.map (sourcesContent), with
    # path traversal neutralized so nothing escapes out_dir. Nothing executed.
    import json
    import os
    from binoracle.workflows.jsinspect import recover_js_sources, render_js_recover, _safe_rel
    assert _safe_rel("webpack://app/../../etc/passwd") == os.path.join("app", "etc", "passwd")
    assert _safe_rel("/abs/x.js") == os.path.join("abs", "x.js")
    mp = tmp_path / "bundle.js.map"
    mp.write_text(json.dumps({
        "version": 3,
        "sources": ["webpack://app/src/a.js", "webpack://app/../evil.js", "b.js"],
        "sourcesContent": ["console.log('a')", "EVIL", "export const b=1"]}))
    out = tmp_path / "recovered"
    r = recover_js_sources(str(mp), out_dir=str(out))
    assert r["ok"] and r["recovered"] == 3 and r["with_content"] == 3
    assert (out / "app" / "src" / "a.js").read_text() == "console.log('a')"
    # the "../evil.js" entry is contained under out_dir, never written outside it
    assert not (tmp_path / "evil.js").exists()
    assert "Recuperacion" in render_js_recover(r)
    # a map without sourcesContent yields nothing to recover, honestly
    mp2 = tmp_path / "nc.js.map"
    mp2.write_text(json.dumps({"version": 3, "sources": ["x.js"]}))
    assert recover_js_sources(str(mp2))["recovered"] == 0


def test_native_binary_session_lifecycle():
    # Stateful session over the cached r2 analysis: open -> handle resolves to the path and drives
    # the query tools -> analysis view -> close frees the handle. r2-gated skip.
    import os
    import pytest
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        pytest.skip("sample ret2win no compilado (samples/build.sh)")
    from binoracle.oracles import r2session
    if r2session.get(binp) is None:
        pytest.skip("radare2/r2pipe no disponible")
    from binoracle.workflows import nativesession as NS
    from binoracle.workflows.nativequery import analyze_function
    o = NS.open_binary(binp, label="demo")
    assert o["ok"] and o["warmed"] and o["session_id"].startswith("bin_")
    sid = o["session_id"]
    assert NS.resolve(sid) == os.path.abspath(binp)          # handle -> path
    assert analyze_function(NS.resolve(sid), "main")["ok"]    # query by handle
    v = NS.inspect_analysis_view(sid)
    assert v["ok"] and v["function_count"] > 0
    assert NS.binary_session(sid)["closed"] is False
    assert NS.close_binary(sid)["ok"] and NS.resolve(sid) is None   # closed -> no longer resolvable
    assert any(s["session_id"] == sid and s["closed"] for s in NS.list_binary_sessions()["sessions"])


def test_native_binary_session_bad_handle():
    from binoracle.workflows import nativesession as NS
    assert NS.open_binary("/nonexistent")["ok"] is False
    assert NS.inspect_analysis_view("bin_doesnotexist")["ok"] is False
    assert NS.close_binary("bin_doesnotexist")["ok"] is False


def test_native_query_degrades_without_r2(monkeypatch):
    # With no r2 session, every native-query tool degrades honestly (available False), never crashes.
    from binoracle.oracles import r2session
    from binoracle.workflows import nativequery
    monkeypatch.setattr(r2session, "get", lambda *a, **k: None)
    for fn, args in ((nativequery.analyze_function, ("x", "main")),
                     (nativequery.get_call_graph, ("x",)),
                     (nativequery.find_xrefs_to_name, ("x", "win")),
                     (nativequery.address_name, ("x", "0x1000")),
                     (nativequery.call_path, ("x", "main", "win")),
                     (nativequery.inspect_native_api, ("x",)),
                     (nativequery.binary_overview, ("x",))):
        r = fn(*args)
        assert r["ok"] is False and r["available"] is False and "radare2" in r["note"]


def test_android_query_over_decompiled_tree(tmp_path, monkeypatch):
    # Android class/method queries over a (seeded) JADX source tree: search, package listing, class
    # body + methods, and reference tracing. The JADX run itself is monkeypatched out so the query
    # logic is tested without the tool; the real tools degrade honestly when JADX is absent.
    import os
    from binoracle.workflows import androidquery as A
    root = tmp_path / "sources"
    (root / "com" / "app" / "net").mkdir(parents=True)
    (root / "com" / "app" / "MainActivity.java").write_text(
        "package com.app;\npublic class MainActivity {\n public void onCreate(){ Net.send(secretKey); }\n}\n")
    (root / "com" / "app" / "net" / "Net.java").write_text(
        "package com.app.net;\npublic class Net { public static void send(String s){} String secretKey; }\n")
    monkeypatch.setattr(A, "_decompile", lambda apk, timeout=240: (str(root), None))
    assert A.search_android_classes("x.apk", "Net")["classes"] == ["com.app.net.Net"]
    assert A.inspect_android_package("x.apk", "com.app.net")["classes"] == ["com.app.net.Net"]
    cl = A.inspect_android_class("x.apk", "com.app.MainActivity")
    assert cl["ok"] and "onCreate" in cl["methods"] and "class MainActivity" in cl["java"]
    refs = A.trace_android_references("x.apk", "secretKey")
    assert refs["ref_count"] == 2
    classes = {r["class"] for r in refs["references"]}
    assert "com.app.MainActivity" in classes and "com.app.net.Net" in classes


def test_android_method_extraction(tmp_path, monkeypatch):
    # inspect_android_method pulls one method's brace-matched body from the class Java (JADX stubbed).
    from binoracle.workflows import androidquery as A
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "C.java").write_text(
        "package com.app;\nclass C {\n public void foo(){ if (x) { y(); } }\n int bar(){ return 1; }\n}\n")
    monkeypatch.setattr(A, "_decompile", lambda apk, timeout=240: (str(root), None))
    r = A.inspect_android_method("x.apk", "com.app.C", "foo")
    assert r["ok"] and r["method"] == "foo" and "if (x)" in r["body"] and "bar" not in r["body"]
    miss = A.inspect_android_method("x.apk", "com.app.C", "nope")
    assert miss["ok"] is False and "bar" in miss["methods_available"]


def test_android_manifest_graph_and_resources(tmp_path, monkeypatch):
    # Mobile application graph from a decoded AndroidManifest: components + exported flag + intent
    # actions. The manifest XML parsing is pure; apktool is stubbed via a seeded decode dir.
    from binoracle.workflows import androidmanifest as AM
    xml = ('<?xml version="1.0"?>\n'
           '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">\n'
           ' <uses-permission android:name="android.permission.INTERNET"/>\n'
           ' <application>\n'
           '  <activity android:name=".MainActivity">\n'
           '   <intent-filter><action android:name="android.intent.action.MAIN"/>'
           '<category android:name="android.intent.category.LAUNCHER"/></intent-filter>\n'
           '  </activity>\n'
           '  <service android:name="com.demo.Bg" android:exported="false"/>\n'
           ' </application>\n</manifest>\n')
    m = AM.parse_manifest_xml(xml)
    assert m["ok"] and m["package"] == "com.demo"
    comps = {c["name"]: c for c in m["components"]}
    assert comps[".MainActivity"]["exported"] is True
    assert "android.intent.action.MAIN" in comps[".MainActivity"]["actions"]
    assert comps["com.demo.Bg"]["exported"] is False

    out = tmp_path / "out"
    (out / "res" / "layout").mkdir(parents=True)
    (out / "res" / "layout" / "main.xml").write_text("<x/>")
    (out / "res" / "drawable").mkdir()
    (out / "res" / "drawable" / "ic.png").write_bytes(b"\x89PNG")
    (out / "AndroidManifest.xml").write_text(xml)
    monkeypatch.setattr(AM, "_apktool_decode", lambda apk, timeout=240: (str(out), None))
    g = AM.project_mobile_application_graph("x.apk")
    assert g["ok"] and g["component_count"] == 2 and g["exported_count"] == 1
    assert any(e["kind"] == "intent-action" and e["to"].endswith("MAIN") for e in g["edges"])
    res = AM.decode_android_resources("x.apk")
    assert res["ok"] and res["resource_total"] == 2 and res["resource_buckets"]["layout"] == 1


def test_android_manifest_degrades_without_apktool(monkeypatch):
    import os
    from binoracle.workflows import androidmanifest as AM
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        for fn in (AM.project_mobile_application_graph, AM.decode_android_resources):
            r = fn("x.apk")
            assert r["ok"] is False and r["available"] is False and "apktool" in r["note"]
    finally:
        os.environ["PATH"] = old


def test_android_query_degrades_without_jadx(monkeypatch):
    # With no jadx on PATH, every Android query tool degrades honestly (available False).
    import os
    from binoracle.workflows import androidquery as A
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        for fn, a in ((A.search_android_classes, ("x.apk",)),
                      (A.inspect_android_class, ("x.apk", "C")),
                      (A.inspect_android_package, ("x.apk", "p")),
                      (A.trace_android_references, ("x.apk", "n"))):
            r = fn(*a)
            assert r["ok"] is False and r["available"] is False and "JADX" in r["note"]
    finally:
        os.environ["PATH"] = old


def _make_fake_apk(path):
    import zipfile
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")  # binary AXML magic-ish, content irrelevant
        z.writestr("classes.dex", b"dex\n035\x00")


def test_cmd_audit_on_apk_never_requires_a_local_model(tmp_path, monkeypatch, capsys):
    # Gap found testing this live against real-world vulnerable APKs (InsecureBankv2, a Trellix
    # CTF APK): run_android_audit's grounded core (manifest + Java decompiled patterns) never
    # NEEDS the LLM -- yet `binoracle audit some.apk` used to exit(3) with "no local model
    # reachable" before it ever reached that code, because cmd_audit required an available
    # backend unconditionally for EVERY target, native or Android. Confirmed live: with
    # apktool/jadx absent (PATH wiped, same honest-degradation path exercised by the tests
    # above) and no LLM backend reachable (available() -> False, not raising -- a real local
    # model, when reachable, SHOULD still be used downstream to narrate the grounded findings
    # via enrich_findings/executive_summary, same as the native audit path; only the hard
    # REQUIREMENT for an APK target is gone), `binoracle audit <apk>` runs to completion.
    import argparse
    import os
    from binoracle import cli as C
    from binoracle.config import Config

    apk = tmp_path / "demo.apk"
    _make_fake_apk(str(apk))

    old_path = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"

    class _Unavailable:
        def available(self):
            return False

    monkeypatch.setattr(C, "make_backend", lambda config: _Unavailable())
    try:
        args = argparse.Namespace(binary=str(apk), output=None, html=None, json=None, sarif=None)
        C.cmd_audit(args, Config())
    finally:
        os.environ["PATH"] = old_path
    out = capsys.readouterr()
    assert "no local model reachable" not in out.err
    assert "android-audit" in out.out or "Auditoria Android" in out.out


def test_android_audit_uses_a_reachable_llm_to_narrate_grounded_findings(monkeypatch):
    # Follow-up to the fix above: skipping the hard LLM REQUIREMENT for Android audits must not
    # mean the audit never uses a local model when one IS reachable -- run_android_audit should
    # still call the same enrich_findings/executive_summary layer the native audit path uses
    # (cmd_view), narrating the grounded findings without ever changing their code-assigned
    # verdict/severity. Stubs apktool/jadx out (so only the one manifest-style Finding exists)
    # and supplies a fake-but-available LLM backend to confirm both the per-finding rationale
    # and the executive summary are actually produced -- not skipped the way they are when no
    # model is reachable (covered by the test above).
    from binoracle.workflows import androidaudit as AA
    from binoracle.store.session import Finding

    one_finding = [Finding(title="application android:debuggable=true", severity="high",
                           verdict="grounded", evidence="e", location="AndroidManifest.xml",
                           rationale="original grounded rationale", recommendation="rec",
                           owasp="MASWE-0063", cwe="CWE-489")]
    monkeypatch.setattr(AA, "_manifest_findings", lambda apk, Finding: (one_finding, {}, None))

    class _FakeLLM:
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False):
            sys_msg = messages[0].content.lower() if messages else ""
            if "resumen ejecutivo" in sys_msg or "executive summary" in sys_msg:
                return "RESUMEN-IA-FALSO"
            return "**Descripcion:** analisis-IA-falso"

    class _Cfg:
        lang = "es"

    r = AA.run_android_audit("demo.apk", llm=_FakeLLM(), config=_Cfg())
    assert r.findings[0].rationale == "**Descripcion:** analisis-IA-falso"
    assert r.findings[0].severity == "high" and r.findings[0].verdict == "grounded"  # unchanged
    assert "RESUMEN-IA-FALSO" in r.answer
    assert "Resumen ejecutivo (IA" in r.answer


def test_render_agent_result_skips_desktop_owasp_for_android_and_shows_taxonomy():
    # Second half of the same gap: even once cmd_audit could reach run_android_audit, the
    # Finding.owasp/.cwe fields that androidaudit.py carefully attaches (real MASWE-XXXX / CWE
    # IDs) were computed and persisted but never shown in the rendered report, and the generic
    # "OWASP Desktop Top 10" coverage table (meant for native ELF/PE audits) was appended anyway
    # -- confusing framing for a mobile app. Confirmed live against InsecureBankv2.apk's real
    # findings (see ROADMAP.md): both are fixed.
    from binoracle.report.render import render_agent_result
    from binoracle.store.session import Finding
    from binoracle.agent.grounding import GroundingLedger

    class _Result:
        answer = "test"
        findings = [Finding(title="application android:debuggable=true", severity="high",
                            verdict="grounded", evidence="e", location="AndroidManifest.xml",
                            rationale="r", recommendation="rec", owasp="MASWE-0063", cwe="CWE-489")]
        ledger = GroundingLedger()
        steps = 1
        stopped_reason = "android-audit"

    out = render_agent_result("demo.apk", _Result())
    assert "OWASP Desktop Top 10" not in out
    assert "MASWE-0063" in out and "CWE-489" in out


def test_android_audit_java_patterns_tagged_with_owasp_cwe(tmp_path):
    # _scan_java's findings must carry the real MASVS/MASWE + CWE IDs assigned to each pattern
    # (androidaudit._PATTERNS), not just a title/severity/recommendation.
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "Secrets.java").write_text(
        'package com.app;\nclass Secrets {\n'
        '  String apiKey = "sk_live_abcdef123456";\n'
        '  byte[] h = MessageDigest.getInstance("MD5").digest(x);\n'
        '}\n')
    findings = AA._scan_java(str(root), Finding)
    by_title = {f.title: f for f in findings}
    secret = next(f for f in findings if "secreto" in f.title.lower())
    assert secret.owasp == "MASWE-0004" and secret.cwe == "CWE-798"
    md5 = next(f for f in findings if "hash debil" in f.title.lower() or "MD5" in f.evidence)
    assert md5.owasp == "MASWE-0008" and md5.cwe == "CWE-328"
    assert len(by_title) == 2
    for f in findings:
        assert f.verdict == "grounded" and f.evidence and f.recommendation


def test_android_audit_manifest_flags_and_exported_tagged_with_owasp_cwe(tmp_path, monkeypatch):
    # Manifest flags (debuggable/allowBackup/usesCleartextTraffic) and the exported-components
    # finding must carry their assigned OWASP MASVS/MASWE + CWE IDs.
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    from binoracle.workflows import androidmanifest as AM
    xml = ('<?xml version="1.0"?>\n'
           '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">\n'
           ' <application android:debuggable="true" android:allowBackup="true"'
           ' android:usesCleartextTraffic="true">\n'
           '  <activity android:name=".MainActivity" android:exported="true">\n'
           '   <intent-filter><action android:name="android.intent.action.MAIN"/></intent-filter>\n'
           '  </activity>\n'
           ' </application>\n</manifest>\n')
    out = tmp_path / "decoded"
    out.mkdir()
    (out / "AndroidManifest.xml").write_text(xml)
    monkeypatch.setattr(AM, "_apktool_decode", lambda apk, timeout=240: (str(out), None))
    findings, meta, limitation = AA._manifest_findings("x.apk", Finding)
    assert limitation is None and meta["package"] == "com.demo"
    tagged = {f.title: (f.owasp, f.cwe) for f in findings}
    debug_f = next(f for f in findings if "debuggable" in f.title)
    assert debug_f.owasp == "MASWE-0063" and debug_f.cwe == "CWE-489"
    backup_f = next(f for f in findings if "allowBackup" in f.title)
    assert backup_f.owasp == "MASWE-0006" and backup_f.cwe == "CWE-530"
    cleartext_f = next(f for f in findings if "usesCleartextTraffic" in f.title)
    assert cleartext_f.owasp == "MASWE-0026" and cleartext_f.cwe == "CWE-319"
    exported_f = next(f for f in findings if "exportado" in f.title)
    assert exported_f.owasp == "MASWE-0018" and exported_f.cwe == "CWE-926"
    assert len(tagged) == 4


def test_android_audit_resilience_absence_flagged_when_no_defenses_present(tmp_path):
    # With no root/debugger/emulator/anti-hooking signal anywhere in the decompiled tree, all 4
    # MASVS-RESILIENCE checks must fire as "Not Implemented" findings (info severity, grounded,
    # no CWE -- CWE-693 is MITRE-discouraged for mapping, see the comment above _RESILIENCE_CHECKS).
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "MainActivity.java").write_text(
        "package com.app;\nclass MainActivity {\n public void onCreate(){ doStuff(); }\n}\n")
    findings, nfiles = AA._resilience_findings(str(root), Finding)
    assert nfiles == 1
    owasp_ids = {f.owasp for f in findings}
    assert owasp_ids == {"MASWE-0051", "MASWE-0064", "MASWE-0053", "MASWE-0065"}
    for f in findings:
        assert f.severity == "info" and f.verdict == "grounded" and f.cwe == ""


def test_android_audit_java_patterns_cover_masvs_auth(tmp_path):
    # Legacy FingerprintManager usage and an explicit setInvalidatedByBiometricEnrollment(false)
    # opt-out must both be tagged with their real MASWE-AUTH IDs.
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "Auth.java").write_text(
        'package com.app;\nclass Auth {\n'
        '  FingerprintManager fm;\n'
        '  void setup(KeyGenParameterSpec.Builder b){ b.setInvalidatedByBiometricEnrollment(false); }\n'
        '}\n')
    findings = AA._scan_java(str(root), Finding)
    fp = next(f for f in findings if "FingerprintManager" in f.title)
    assert fp.owasp == "MASWE-0020" and fp.cwe == "CWE-477"
    inv = next(f for f in findings if "invalidada" in f.title)
    assert inv.owasp == "MASWE-0022" and inv.cwe == ""


def test_android_audit_detects_event_based_biometric_without_cryptoobject(tmp_path):
    # Biometric success callback with no CryptoObject anywhere in the file: the classic
    # "UI-only" biometric auth that a Frida hook on onAuthenticationSucceeded bypasses outright.
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "WeakBio.java").write_text(
        'package com.app;\nclass WeakBio extends BiometricPrompt.AuthenticationCallback {\n'
        '  public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r){ unlock(); }\n'
        '  void unlock(){}\n'
        '}\n')
    findings = AA._auth_findings(str(root), Finding)
    assert len(findings) == 1
    assert findings[0].owasp == "MASWE-0020" and findings[0].cwe == "CWE-304"
    assert findings[0].severity == "high" and "WeakBio" in findings[0].evidence


def test_android_audit_crypto_backed_biometric_not_flagged(tmp_path):
    # Same callback, but tied to a real CryptoObject in the same file: the strong variant.
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "StrongBio.java").write_text(
        'package com.app;\nclass StrongBio extends BiometricPrompt.AuthenticationCallback {\n'
        '  public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r){\n'
        '    BiometricPrompt.CryptoObject co = r.getCryptoObject(); use(co);\n'
        '  }\n  void use(BiometricPrompt.CryptoObject c){}\n}\n')
    assert AA._auth_findings(str(root), Finding) == []


def test_android_audit_detects_contentprovider_projection_sqli(tmp_path):
    # Gap found testing this live against a REAL deliberately-vulnerable app (OWASP
    # InsecureBankv2): its real TrackUserContentProvider.query() forwards its own `projection`
    # method parameter straight into a nested .query(...) call -- the classic OWASP MASTG
    # ContentProvider SQL injection test, which the flat rawQuery/execSQL string-concatenation
    # pattern does NOT catch (there's no string concatenation here at all). Neither that
    # existing pattern nor this session's real, fully-working MobSF install flagged it for this
    # exact APK. Embeds the real vulnerable method shape (trimmed) as a synthetic fixture.
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "TrackUserContentProvider.java").write_text(
        'package com.app;\n'
        'public class TrackUserContentProvider extends ContentProvider {\n'
        '  public Cursor query(Uri uri, String[] projection, String selection,\n'
        '                       String[] selectionArgs, String sortOrder) {\n'
        '    SQLiteQueryBuilder qb = new SQLiteQueryBuilder();\n'
        '    Cursor c = qb.query(this.db, projection, selection, selectionArgs, null, null, sortOrder);\n'
        '    return c;\n'
        '  }\n}\n')
    findings = AA._contentprovider_sqli_findings(str(root), Finding)
    assert len(findings) == 1
    f = findings[0]
    assert f.owasp == "MASWE-0050" and f.cwe == "CWE-89" and f.severity == "high"
    assert "TrackUserContentProvider" in f.evidence and "projection" in f.evidence


def test_android_audit_contentprovider_sqli_not_flagged_when_projection_is_validated(tmp_path):
    # Same shape, but with a visible guard on `projection` before it's forwarded: not flagged.
    # Also confirms a non-ContentProvider class with an unrelated .query(x, projection, call
    # never matches (the extends ContentProvider + query(..., String[] projection) signature
    # gate matters, not just the literal "projection" identifier appearing near ".query(").
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "SafeProvider.java").write_text(
        'package com.app;\n'
        'public class SafeProvider extends ContentProvider {\n'
        '  public Cursor query(Uri uri, String[] projection, String selection,\n'
        '                       String[] selectionArgs, String sortOrder) {\n'
        '    if (projection == null) { projection = DEFAULT_COLUMNS; }\n'
        '    SQLiteQueryBuilder qb = new SQLiteQueryBuilder();\n'
        '    return qb.query(this.db, projection, selection, selectionArgs, null, null, sortOrder);\n'
        '  }\n}\n')
    (root / "com" / "app" / "NotAProvider.java").write_text(
        'package com.app;\nclass NotAProvider {\n'
        '  Cursor query(String[] projection) { return helper.query(db, projection, null); }\n}\n')
    assert AA._contentprovider_sqli_findings(str(root), Finding) == []


def test_android_audit_resilience_not_flagged_when_defenses_present(tmp_path):
    # Each known defensive signal (one per category) suppresses its corresponding finding.
    from binoracle.store.session import Finding
    from binoracle.workflows import androidaudit as AA
    root = tmp_path / "sources"
    (root / "com" / "app").mkdir(parents=True)
    (root / "com" / "app" / "Security.java").write_text(
        'package com.app;\nimport com.scottyab.rootbeer.RootBeer;\nclass Security {\n'
        ' boolean rooted(){ return new RootBeer(null).isRooted(); }\n'
        ' boolean dbg(){ return Debug.isDebuggerConnected(); }\n'
        ' boolean emu(){ return Build.FINGERPRINT.contains("generic"); }\n'
        ' boolean hooked(){ return readTracerPid() > 0; }\n'
        ' int readTracerPid(){ return 0; }\n'
        '}\n')
    findings, nfiles = AA._resilience_findings(str(root), Finding)
    assert nfiles == 1
    assert findings == []


def test_native_connectors_degrade():
    # IDA/Hopper connectors: pure degrade when no endpoint is configured (no network).
    import os
    from binoracle.workflows.nativeconnect import (ida_list_tools, hopper_list_tools,
                                                    render_ida, render_hopper)
    saved_i = os.environ.pop("BINORACLE_IDA_MCP_URL", None)
    saved_h = os.environ.pop("BINORACLE_HOPPER_MCP_URL", None)
    try:
        ri = ida_list_tools()
        assert ri["available"] is False and "BINORACLE_IDA_MCP_URL" in ri["note"]
        assert "No disponible" in render_ida(ri)
        rh = hopper_list_tools()
        assert rh["available"] is False and "BINORACLE_HOPPER_MCP_URL" in rh["note"]
        assert "No disponible" in render_hopper(rh)
    finally:
        if saved_i is not None:
            os.environ["BINORACLE_IDA_MCP_URL"] = saved_i
        if saved_h is not None:
            os.environ["BINORACLE_HOPPER_MCP_URL"] = saved_h


def test_flutter_dart_aot_static_reader():
    # Static Flutter/Dart AOT facts from a synthetic libapp.so-shaped blob: the Dart snapshot magic
    # (f5 f5 dc dc), the 32-hex snapshot hash 20 bytes after it, and the Dart VM version string.
    # Nothing is executed; this is pure byte observation.
    import os
    import tempfile
    from binoracle.workflows.flutterinspect import (inspect_flutter, inspect_dart_aot,
                                                     render_flutter, render_dart_aot,
                                                     DART_SNAPSHOT_MAGIC)
    h = b"0123456789abcdef0123456789abcdef"
    blob = b"\x7fELF" + b"\x00" * 60 + DART_SNAPSHOT_MAGIC + b"P" * 16 + h + b"Dart VM version: 3.4.1\x00"
    p = tempfile.mktemp(suffix=".so")
    with open(p, "wb") as f:
        f.write(blob)
    try:
        rd = inspect_dart_aot(p)
        assert rd["ok"] and rd["is_dart_aot"] and h.decode() in rd["snapshot_hashes"]
        assert rd["dart_vm_version"] == "3.4.1"
        assert "Dart AOT" in render_dart_aot(rd)
        rf = inspect_flutter(p)
        assert rf["ok"] and rf["is_flutter"] and h.decode() in rf["snapshot_hashes"]
        assert "Flutter" in render_flutter(rf)
    finally:
        os.remove(p)


def _build_libapp_fixture(snapshot_hash=b"a" * 32,
                          features=b"product no-causal_async_stacks x64-sysv"):
    # Minimal but REAL ELF64 .so: one PT_LOAD (identity VA=offset), a .dynsym/.dynstr carrying the
    # four _kDart*Snapshot* symbols, and a genuine Dart snapshot header (magic + length + 32-hex
    # version hash at +20 + null-terminated features string at +52) at the VM/Isolate data symbols.
    # Lets the reader exercise VA->offset mapping and snapshot-header parsing without a toolchain.
    import struct
    MAGIC = b"\xf5\xf5\xdc\xdc"
    snap = MAGIC + struct.pack("<q", 0x4000) + struct.pack("<q", 2) + snapshot_hash + features + b"\x00"
    SNAP_OFF, DYNSTR_OFF, DYNSYM_OFF, SH_OFF = 0x1000, 0x1800, 0x1900, 0x1c00
    names = [b"_kDartVmSnapshotData", b"_kDartIsolateSnapshotData",
             b"_kDartVmSnapshotInstructions", b"_kDartIsolateSnapshotInstructions"]
    dynstr = b"\x00"
    noff = {}
    for n in names:
        noff[n] = len(dynstr)
        dynstr += n + b"\x00"

    def sym(nameoff, val, size):
        return struct.pack("<IBBHQQ", nameoff, 0x12, 0, 1, val, size)
    dynsym = sym(0, 0, 0)
    dynsym += sym(noff[b"_kDartVmSnapshotData"], SNAP_OFF, len(snap))
    dynsym += sym(noff[b"_kDartIsolateSnapshotData"], SNAP_OFF, len(snap))
    dynsym += sym(noff[b"_kDartVmSnapshotInstructions"], SNAP_OFF + 0x100, 0x10)
    dynsym += sym(noff[b"_kDartIsolateSnapshotInstructions"], SNAP_OFF + 0x200, 0x10)
    shstr = b"\x00"
    shn = {}
    for s in (b".dynsym", b".dynstr", b".shstrtab"):
        shn[s] = len(shstr)
        shstr += s + b"\x00"
    SHSTR_OFF = SH_OFF + 4 * 64
    total = max(SHSTR_OFF + len(shstr), SNAP_OFF + len(snap),
                DYNSTR_OFF + len(dynstr), DYNSYM_OFF + len(dynsym))
    buf = bytearray(total + 16)
    hdr = struct.pack("<4sBBBBB7xHHIQQQIHHHHHH", b"\x7fELF", 2, 1, 1, 0, 0, 3, 0x3e, 1, 0,
                      0x40, SH_OFF, 0, 64, 56, 1, 64, 4, 3)
    buf[0:len(hdr)] = hdr
    buf[0x40:0x40 + 56] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, len(buf), len(buf), 0x1000)
    buf[SNAP_OFF:SNAP_OFF + len(snap)] = snap
    buf[DYNSTR_OFF:DYNSTR_OFF + len(dynstr)] = dynstr
    buf[DYNSYM_OFF:DYNSYM_OFF + len(dynsym)] = dynsym
    buf[SHSTR_OFF:SHSTR_OFF + len(shstr)] = shstr

    def sh(name, typ, off, size, link, entsize):
        return struct.pack("<IIQQQQIIQQ", name, typ, 0, 0, off, size, link, 0, 0, entsize)
    sh_all = (sh(0, 0, 0, 0, 0, 0)
              + sh(shn[b".dynsym"], 11, DYNSYM_OFF, len(dynsym), 2, 24)
              + sh(shn[b".dynstr"], 3, DYNSTR_OFF, len(dynstr), 0, 0)
              + sh(shn[b".shstrtab"], 3, SHSTR_OFF, len(shstr), 0, 0))
    buf[SH_OFF:SH_OFF + len(sh_all)] = sh_all
    struct.pack_into("<H", buf, 0x3e, 3)
    return bytes(buf)


def test_dart_aot_deep_snapshot_parse(tmp_path):
    # Deep path: resolve the four AOT symbols from .dynsym, map the snapshot-data symbols through
    # PT_LOAD, parse the snapshot header, and decode the features string -> target arch + runtime mode.
    from binoracle.workflows.flutterinspect import inspect_dart_aot, inspect_flutter, render_dart_aot
    p = tmp_path / "libapp.so"
    p.write_bytes(_build_libapp_fixture())
    r = inspect_dart_aot(str(p))
    assert r["ok"] and r["is_dart_aot"]
    assert r["elf_arch"] == "x86-64" and r["elf_bits"] == 64
    assert r["dart_target_arch"] == "x64"          # decoded from the features string, not guessed
    assert r["dart_runtime_mode"] == "product"
    assert set(r["aot_snapshot_symbols"]) == {
        "_kDartVmSnapshotData", "_kDartIsolateSnapshotData",
        "_kDartVmSnapshotInstructions", "_kDartIsolateSnapshotInstructions"}
    syms = {s["symbol"] for s in r["snapshots"]}
    assert "_kDartVmSnapshotData" in syms and "_kDartIsolateSnapshotData" in syms
    assert all(s["version_hash"] == "a" * 32 for s in r["snapshots"])
    assert all("x64-sysv" in (s["features"] or "") for s in r["snapshots"])
    assert "Dart AOT" in render_dart_aot(r)
    # identify_flutter_build surfaces the same decoded facts
    rf = inspect_flutter(str(p))
    assert rf["is_flutter"] and rf["dart_target_arch"] == "x64" and rf["dart_runtime_mode"] == "product"


def test_flutter_apk_engine_and_assets(tmp_path):
    # inspect_flutter on an APK surfaces the libflutter.so engine fingerprint (build-id revision,
    # labeled Dart version line, render backend, graphics APIs, toolchain) AND the flutter_assets
    # bundle (build type, AssetManifest, FontManifest, shaders/NOTICES, version.json). All static.
    import json
    import struct
    import zipfile
    from binoracle.workflows.flutterinspect import inspect_flutter, render_flutter
    libapp = _build_libapp_fixture()
    note = struct.pack("<III", 4, 16, 3) + b"GNU\x00" + bytes(range(16))   # .note.gnu.build-id
    engine = (libapp + note
              + b"\x00Dart VM version: 3.4.1 (stable) on android_arm64\x00"
              + b"\x00Impeller\x00vkCreateInstance\x00glGetString\x00"
              + b"Android (12345 based on r487747) clang version 17\x00")
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("lib/arm64-v8a/libapp.so", libapp)
        z.writestr("lib/arm64-v8a/libflutter.so", engine)
        z.writestr("assets/flutter_assets/AssetManifest.json",
                   json.dumps({"assets/a.png": ["assets/a.png"], "assets/b.json": ["assets/b.json"]}))
        z.writestr("assets/flutter_assets/FontManifest.json",
                   json.dumps([{"family": "Roboto", "fonts": [{"asset": "fonts/Roboto.ttf"}]}]))
        z.writestr("assets/flutter_assets/NOTICES.Z", b"\x78\x9c\x03\x00\x00\x00\x00\x01")
        z.writestr("assets/flutter_assets/shaders/ink_sparkle.frag", b"\x00")
        z.writestr("assets/flutter_assets/version.json",
                   json.dumps({"app_name": "demo", "version": "1.2.3",
                               "build_number": "45", "package_name": "com.demo"}))
    r = inspect_flutter(str(apk))
    assert r["is_flutter"] and r["abis"] == ["arm64-v8a"]
    eng = r["engine"]
    assert eng and eng["build_id"] == "000102030405060708090a0b0c0d0e0f"
    assert eng["dart_version_line"].startswith("Dart VM version: 3.4.1")
    assert "Impeller" in eng["render_backends"]
    assert "Vulkan" in eng["graphics_apis"] and "OpenGL ES" in eng["graphics_apis"]
    assert eng["toolchain"] and "clang" in eng["toolchain"][0]
    a = r["flutter_assets"]
    assert a and a["asset_manifest_format"] == "json" and a["declared_assets"] == 2
    assert a["font_families"] == ["Roboto"] and a["has_shaders"] and a["has_notices"]
    assert a["version_json"]["package_name"] == "com.demo"
    assert a["build_type"].startswith("AOT")
    assert "flutter_assets" in render_flutter(r) and "Impeller" in render_flutter(r)


def test_standard_message_codec_decoder():
    # Decode Flutter's StandardMessageCodec from HAND-ENCODED bytes (independent of any encoder):
    # buffer-relative Float64 alignment, the varint size (>=254 -> uint16), nested list/map, and the
    # modern AssetManifest.bin shape Map<String, List<Map<String,Object>>> with {asset,dpr} variants.
    import struct
    from binoracle.workflows.flutterinspect import decode_standard_message, _parse_asset_manifest_bin

    # Float64 2.0: type byte at offset 0, 7 pad bytes, then the double at offset 8 (8-aligned).
    assert decode_standard_message(b"\x06" + b"\x00" * 7 + struct.pack("<d", 2.0)) == 2.0

    def S(x):
        x = x.encode()
        return bytes([7, len(x)]) + x

    def L(items):
        return bytes([12, len(items)]) + b"".join(items)

    def M(pairs):
        body = b"".join(k + v for k, v in pairs)
        return bytes([13, len(pairs)]) + body

    # size varint over 253 -> 254 + uint16
    big = "x" * 300
    assert decode_standard_message(bytes([7, 254]) + struct.pack("<H", 300) + big.encode()) == big

    # a realistic manifest: {"a.png": [], "img/b.png": [{"asset":"img/2.0x/b.png"}]}
    manifest = M([
        (S("a.png"), L([])),
        (S("img/b.png"), L([M([(S("asset"), S("img/2.0x/b.png"))])])),
    ])
    v = decode_standard_message(manifest)
    assert v["a.png"] == [] and v["img/b.png"][0]["asset"] == "img/2.0x/b.png"
    summ = _parse_asset_manifest_bin(manifest)
    assert summ["decoded"] and summ["declared_assets"] == 2 and summ["variant_count"] == 1
    assert "img/b.png" in summ["assets"]


def test_flutter_apk_assetmanifest_bin(tmp_path):
    # inspect_flutter decodes a real AssetManifest.bin (StandardMessageCodec) inside an APK and
    # reports the declared assets + variant count, not just "binary; not decoded".
    import zipfile
    from binoracle.workflows.flutterinspect import inspect_flutter

    def S(x):
        x = x.encode()
        return bytes([7, len(x)]) + x

    def L(items):
        return bytes([12, len(items)]) + b"".join(items)

    def M(pairs):
        return bytes([13, len(pairs)]) + b"".join(k + v for k, v in pairs)
    manifest = M([(S("assets/logo.png"), L([S("assets/logo.png")])),
                  (S("assets/data.json"), L([S("assets/data.json")]))])
    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("assets/flutter_assets/AssetManifest.bin", manifest)
        z.writestr("assets/flutter_assets/libapp_marker", b"x")
    r = inspect_flutter(str(apk))
    a = r["flutter_assets"]
    assert a["asset_manifest_format"].startswith("bin (StandardMessageCodec)")
    assert a["declared_assets"] == 2 and a["manifest_variants"] == 2
    assert "assets/logo.png" in a["manifest_assets"]


def test_flutter_apk_debug_kernel_build(tmp_path):
    # A debug/JIT APK ships kernel_blob.bin in flutter_assets and (often) no libapp.so; the reader
    # must label it debug/JIT from that marker, not misreport it as AOT.
    import zipfile
    from binoracle.workflows.flutterinspect import inspect_flutter
    apk = tmp_path / "debug.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("assets/flutter_assets/kernel_blob.bin", b"\x90\x0b\xf0\x00" + b"\x00" * 64)
        z.writestr("assets/flutter_assets/AssetManifest.bin", b"\x00\x01\x02")
    r = inspect_flutter(str(apk))
    assert r["is_flutter"] is True
    a = r["flutter_assets"]
    assert a["has_kernel_blob"] and "debug/JIT" in a["build_type"]
    assert a["asset_manifest_format"].startswith("bin")


def test_dart_aot_release_build_version_capped(tmp_path):
    # A release snapshot with no "product/profile" token and no "Dart VM version:" label must report
    # the absence honestly (dart_version_capped) rather than inventing a mode/version.
    from binoracle.workflows.flutterinspect import inspect_dart_aot
    p = tmp_path / "libapp.so"
    p.write_bytes(_build_libapp_fixture(features=b"arm64-sysv no-causal_async_stacks"))
    r = inspect_dart_aot(str(p))
    assert r["is_dart_aot"] and r["dart_target_arch"] == "arm64"
    assert r["dart_runtime_mode"] == "release/jit"
    assert r["dart_vm_version"] is None and r["dart_version_capped"] is True


def test_flutter_non_flutter_is_not_a_verdict():
    # A plain ELF with no Dart snapshot must degrade honestly, not claim "not Flutter" as proof.
    import os
    import tempfile
    from binoracle.workflows.flutterinspect import inspect_flutter
    p = tempfile.mktemp(suffix=".so")
    with open(p, "wb") as f:
        f.write(b"\x7fELF" + b"\x00" * 200)
    try:
        r = inspect_flutter(p)
        assert r["ok"] and r["is_flutter"] is False
        assert any("estatica" in l for l in r.get("limitations", []))
    finally:
        os.remove(p)


def test_js_inspect_electron_bundle_and_sourcemap():
    import os
    import json as _json
    import tempfile
    from binoracle.workflows.jsinspect import inspect_js, render_js
    d = tempfile.mkdtemp(prefix="binojs_")
    try:
        with open(os.path.join(d, "main.js"), "w") as f:
            f.write("const {app, BrowserWindow, ipcMain} = require('electron');\n"
                    "const cp = require('child_process');\n"
                    "import axios from 'axios';\n"
                    "ipcMain.handle('do-thing', () => {});\n"
                    "ipcMain.on('ping', () => {});\n"
                    "require('./util');\n")
        with open(os.path.join(d, "preload.js"), "w") as f:
            f.write("const {contextBridge, ipcRenderer} = require('electron');\n"
                    "contextBridge.exposeInMainWorld('api', {});\n")
        # a node_modules dir that must be skipped
        os.makedirs(os.path.join(d, "node_modules", "axios"))
        with open(os.path.join(d, "node_modules", "axios", "index.js"), "w") as f:
            f.write("require('http');\n")
        r = inspect_js(d)
        assert r["ok"] and r["is_js"] and r["is_electron"]
        assert r["file_count"] == 2                      # node_modules skipped
        assert "axios" in r["packages"]
        assert "http" not in r["packages"]               # from node_modules, skipped
        assert "do-thing" in r["ipc_channels"] and "ping" in r["ipc_channels"]
        assert "api" in r["context_bridge"]
        assert any("child_process" in k for k in r["electron"])
        out = render_js(r)
        assert "Electron" in out and "do-thing" in out
        # source map
        mp = os.path.join(d, "bundle.js.map")
        with open(mp, "w") as f:
            _json.dump({"version": 3, "file": "bundle.js",
                        "sources": ["webpack://app/src/index.js", "webpack://app/src/util.js"],
                        "sourcesContent": ["//a", "//b"], "names": []}, f)
        rm = inspect_js(mp)
        assert rm["kind"] == "sourcemap" and rm["source_count"] == 2
        assert rm["has_sources_content"] and rm["generator"] == "webpack"
        assert "index.js" in render_js(rm)
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


def test_dynamic_adb_frida_degrade():
    # El modulo dinamico es caller-supplied: sin adb/frida en PATH debe degradar con honestidad.
    import os
    from binoracle.workflows import dynamic as dyn
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        for r, kind in ((dyn.adb_devices(), "adb-devices"), (dyn.adb_packages(), "adb-packages"),
                        (dyn.adb_getprop(), "adb-getprop"), (dyn.frida_processes(), "frida-ps"),
                        (dyn.frida_devices(), "frida-devices")):
            assert r["available"] is False
            assert "No disponible" in dyn.render_dynamic(kind, r)
        # apk-path valida el nombre de paquete antes de tocar adb
        bad = dyn.adb_apk_path("../etc/passwd")
        assert bad["ok"] is False
    finally:
        os.environ["PATH"] = old


def test_dynamic_browser_observes_data_url():
    # Observacion RUNTIME real pero HERMETICA: una data: URL (sin red) con un script inline que
    # contiene un secreto -> el navegador la carga y binoracle extrae metricas + secreto.
    import pytest
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except Exception:
        pytest.skip("Playwright no disponible")
    from binoracle.workflows import dynamic as dyn
    html = ("<html><head><title>BinoDyn</title>"
            "<script>var k='AKIAIOSFODNN7EXAMPLE'; console.log('hi');</script>"
            "</head><body><form><input name=x></form><a href='#'>l</a></body></html>")
    import urllib.parse
    url = "data:text/html," + urllib.parse.quote(html)
    r = dyn.browser_observe(url, timeout_s=20)
    if not r.get("ok"):
        pytest.skip(f"navegador no operativo en este entorno: {r.get('note')}")
    assert r["title"] == "BinoDyn"
    assert r["metrics"]["forms"] == 1 and r["metrics"]["inputs"] == 1
    assert r["inline_scripts"] >= 1
    kinds = {s["kind"] for s in (r.get("secrets") or [])}
    assert "aws-access-key" in kinds
    out = dyn.render_dynamic("browser", r)
    assert "BinoDyn" in out and "RUNTIME" in out


def test_macho_objc_swift_metadata():
    import os
    import struct
    import tempfile
    from binoracle.workflows.machoinspect import inspect_macho, render_macho
    names = b"Foo\x00Bar\x00Baz\x00"            # __objc_classname C-strings
    sels = b"init\x00doThing:\x00"              # __objc_methname C-strings
    HDR = 32
    nsects = 4
    cmdsize = 72 + nsects * 80
    data_off = HDR + cmdsize                     # file region after the load commands
    # section file offsets (within data we append below)
    name_off = data_off
    sel_off = name_off + len(names)
    classlist_off = sel_off + len(sels)          # content irrelevant; only size is read
    swift_off = classlist_off
    blob = names + sels
    # Mach-O 64 header: magic, cputype x86_64, cpusub, filetype DYLIB(6), ncmds=1, sizeofcmds, flags PIE, rsvd
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 6, 1, cmdsize, 0x200000, 0)
    seg = struct.pack("<II16sQQQQiiII", 0x19, cmdsize, b"__DATA", 0x2000, 0x4000, data_off,
                      len(blob), 3, 3, nsects, 0)

    def sect(name, addr, size, off):
        return struct.pack("<16s16sQQIIIIIIII", name, b"__DATA", addr, size, off,
                           0, 0, 0, 0, 0, 0, 0)
    sects = (sect(b"__objc_classname", 0x2000, len(names), name_off)
             + sect(b"__objc_methname", 0x2100, len(sels), sel_off)
             + sect(b"__objc_classlist", 0x2200, 3 * 8, classlist_off)   # 3 class pointers
             + sect(b"__swift5_types", 0x2300, 2 * 4, swift_off))        # 2 type descriptors
    macho = hdr + seg + sects + blob
    p = tempfile.mktemp(suffix=".macho")
    with open(p, "wb") as f:
        f.write(macho)
    try:
        r = inspect_macho(p)
        assert r["ok"] and r["is_macho"]
        im = r["images"][0]
        objc = im["objc"]
        assert objc["present"] and objc["class_count"] == 3
        assert set(objc["classes"]) == {"Foo", "Bar", "Baz"}
        assert "doThing:" in objc["selectors"]
        sw = im["swift"]
        assert sw["present"] and sw["type_count"] == 2
        out = render_macho(r)
        assert "Obj-C" in out and "Swift" in out and "Foo" in out
    finally:
        os.remove(p)


def test_ghidra_decompile_degrades_and_parses():
    import os
    from binoracle.workflows.callertools import ghidra_decompile, parse_ghidra_pseudocode, render_caller
    # degrade honestly when Ghidra is absent (empty PATH + no GHIDRA_* env)
    old = os.environ.get("PATH", "")
    saved = {k: os.environ.pop(k) for k in ("GHIDRA_INSTALL_DIR", "GHIDRA_HOME", "GHIDRA_DIR")
             if k in os.environ}
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        r = ghidra_decompile("/tmp/whatever")
        assert r["available"] is False and "Ghidra" in r["note"]
        assert "No disponible" in render_caller("ghidra", r)
    finally:
        os.environ["PATH"] = old
        os.environ.update(saved)
    # the stdout parser recovers the marked pseudocode blocks (no Ghidra needed)
    sample = ("INFO  noise\n"
              "<<<BINO_FN main @ 0x401136>>>\n"
              "undefined8 main(void)\n{\n  puts(\"hi\");\n  return 0;\n}\n"
              "<<<BINO_END>>>\n"
              "<<<BINO_FN helper @ 0x401100>>>\nvoid helper(void){ return; }\n<<<BINO_END>>>\n"
              "<<<BINO_COUNT 2>>>\n")
    fns = parse_ghidra_pseudocode(sample)
    assert len(fns) == 2
    assert fns[0]["name"] == "main" and fns[0]["addr"] == "0x401136"
    assert "puts" in fns[0]["pseudocode"]
    assert fns[1]["name"] == "helper"
    out = render_caller("ghidra", {"ok": True, "count": 2, "functions": fns})
    assert "main @ 0x401136" in out and "```c" in out


def test_autobotcake_verifies_house_of_botcake():
    # Verificacion POSITIVA de house-of-botcake por EJECUCION (glibc real 2.39): un doble-free
    # enrutado por la unsorted bin (esquiva el key del tcache) produce chunks solapados; se
    # envenena el fd (con safe-linking) para asignar sobre `handler` -> win -> shell.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/botcake"
    if not os.path.exists(binp):
        pytest.skip("sample botcake no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autobotcake import autobotcake
    r = autobotcake(binp)
    assert r.get("ok") and r.get("verified"), f"house-of-botcake no verificado: {r.get('note')}"
    assert "a=" in (r.get("detail") or "")


def test_autohos_verifies_house_of_spirit():
    # Verificacion POSITIVA de house-of-spirit por EJECUCION (tcache de glibc real, NO mitigado):
    # se planta el tamano de un chunk falso solapando un puntero de funcion, se libera (entra en
    # tcache), el siguiente malloc lo devuelve y una escritura pone handler=win -> shell.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/hos"
    if not os.path.exists(binp):
        pytest.skip("sample hos no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autohos import autohos
    r = autohos(binp)
    assert r.get("ok") and r.get("verified"), f"house-of-spirit no verificado: {r.get('note')}"
    assert "size=" in (r.get("detail") or "")


def test_autohoe_verifies_house_of_einherjar():
    # Verificacion POSITIVA de house-of-einherjar por EJECUCION: se forja prev_size y se limpia
    # PREV_INUSE del chunk B; al liberarlo, la consolidacion hacia atras lo fusiona con un chunk
    # falso en &handler-0x10; el siguiente malloc devuelve &handler -> escritura -> win -> shell.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/hoe"
    if not os.path.exists(binp):
        pytest.skip("sample hoe no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autohoe import autohoe
    r = autohoe(binp)
    assert r.get("ok") and r.get("verified"), f"house-of-einherjar no verificado: {r.get('note')}"
    assert "size_a=" in (r.get("detail") or "")


def test_autohof_verifies_house_of_force():
    # Verificacion POSITIVA de house-of-force por EJECUCION: se sobrescribe el tamano del top chunk
    # con un valor enorme; una peticion huge (con wraparound) mueve `top` a &handler; la siguiente
    # asignacion devuelve ese puntero -> escritura arbitraria -> handler=win -> shell. glibc >=2.29
    # mitiga el HoF real, por eso el sample reproduce el carve del top-chunk pre-2.29 en el binario.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/hof"
    if not os.path.exists(binp):
        pytest.skip("sample hof no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autohof import autohof
    r = autohof(binp)
    assert r.get("ok") and r.get("verified"), f"house-of-force no verificado: {r.get('note')}"
    assert "need_a=" in (r.get("detail") or "")


def test_autolargebin_verifies_insertion_write():
    # Verificacion POSITIVA del largebin attack por EJECUCION: se corrompe bk_nextsize del chunk
    # residente en la largebin; al insertar un segundo chunk grande, el asignador ejecuta
    # `victim->bk_nextsize->fd_nextsize = victim`, escribiendo &victim en `slot` (direccion elegida);
    # slot apunta ahora a un chunk cuyo contenido controlamos -> se planta win -> shell. glibc >=2.30
    # endurece el largebin real, por eso el sample reproduce la escritura de insercion caracteristica.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/largebin"
    if not os.path.exists(binp):
        pytest.skip("sample largebin no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autolargebin import autolargebin
    r = autolargebin(binp)
    assert r.get("ok") and r.get("verified"), f"largebin attack no verificado: {r.get('note')}"
    assert "slot=" in (r.get("detail") or "")


def test_autosrop_aarch64_applicability_and_honesty():
    # SROP aarch64: on a non-aarch64 binary it must say NOT applicable and never claim a shell. If an
    # aarch64 sample exists AND an aarch64 runtime is present, it verifies a shell; otherwise it
    # degrades honestly (built, not executable here) -- a false positive is never allowed.
    import os
    from binoracle.workflows.autosrop_aarch64 import autosrop_aarch64, render_srop_aarch64
    # non-aarch64 input -> not applicable, not verified
    if os.path.exists("samples/bin/ret2win"):
        r = autosrop_aarch64("samples/bin/ret2win")
        assert r.get("verified") is not True and "no aplica" in (r.get("note") or "")
        assert "SROP aarch64" in render_srop_aarch64(r)
    # aarch64 sample (only where the cross-toolchain built it): verify or honest degrade, never false
    binp = "samples/bin/srop_aarch64"
    if os.path.exists(binp):
        r2 = autosrop_aarch64(binp)
        if r2.get("verified"):
            assert "tramp=" in (r2.get("detail") or "")
        else:
            assert "no verificado" in (r2.get("note") or "")


def test_autohomind_verifies():
    # Verificacion POSITIVA de house-of-mind por EJECUCION: free() toma la arena de
    # heap_for_ptr(p)->ar_ptr; con ar_ptr falso, arena->fastbinsY[idx]=&chunk escribe en &hom_slot
    # -> se llama al puntero de funcion del chunk (win) -> shell. Reproduce la seleccion de arena.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/homind"
    if not os.path.exists(binp):
        pytest.skip("sample homind no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autohomind import autohomind
    r = autohomind(binp)
    assert r.get("ok") and r.get("verified"), f"house-of-mind no verificado: {r.get('note')}"
    assert "ar_ptr=" in (r.get("detail") or "")


def test_autoiofile_verifies_fsop():
    # Verificacion POSITIVA de IO_FILE/FSOP por EJECUCION: se reapunta fp->vtable a una vtable falsa
    # cuyo slot __overflow (vtable+0x18) = win; la operacion de flujo lo invoca -> shell. Reproduce
    # la llamada vtable[__overflow](fp) (glibc moderno chequea la vtable; por eso se reproduce).
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/iofile"
    if not os.path.exists(binp):
        pytest.skip("sample iofile no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autoiofile import autoiofile
    r = autoiofile(binp)
    assert r.get("ok") and r.get("verified"), f"FSOP no verificado: {r.get('note')}"
    assert "fake_vtable=" in (r.get("detail") or "")


def test_autofastbindup_verifies():
    # Verificacion POSITIVA de fastbin-dup clasico por EJECUCION: el doble-free A,B,A esquiva el
    # chequeo debil ==fasttop; se envenena fd hacia un chunk falso (con size valido) y una alloc
    # posterior devuelve &hslot.fn -> se escribe win -> shell. Reproduce el fastbin pre-2.32.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/fastbindup"
    if not os.path.exists(binp):
        pytest.skip("sample fastbindup no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autofastbindup import autofastbindup
    r = autofastbindup(binp)
    assert r.get("ok") and r.get("verified"), f"fastbin-dup no verificado: {r.get('note')}"
    assert "hslot=" in (r.get("detail") or "")


def test_autounsafeunlink_verifies():
    # Verificacion POSITIVA de unsafe-unlink por EJECUCION: fd=&ptr-0x18 y bk=&ptr-0x10 satisfacen el
    # chequeo 2.3.4+ (FD->bk==P && BK->fd==P) y unlink deja ptr=&ptr-0x18; editando a traves de ptr se
    # redirige ptr a &handler y se escribe win -> shell. El sample reproduce la escritura de unlink +
    # el chequeo de consistencia.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/unsafeunlink"
    if not os.path.exists(binp):
        pytest.skip("sample unsafeunlink no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autounsafeunlink import autounsafeunlink
    r = autounsafeunlink(binp)
    assert r.get("ok") and r.get("verified"), f"unsafe-unlink no verificado: {r.get('note')}"
    assert "chunkptr=" in (r.get("detail") or "")


def test_autohoc_verifies_house_of_corrosion():
    # Verificacion POSITIVA de house-of-corrosion por EJECUCION: al corromper global_max_fast a un
    # valor enorme, free() trata un chunk grande como fastbin e indexa fastbinsY[(size-0x20)>>4] sin
    # cota; un `size` elegido hace que ese indice alias &hook_slot.target y la insercion escribe
    # &chunk ahi -> se llama al puntero de funcion del chunk (win) -> shell. glibc real encadena
    # hacia _IO_list_all/stdout; el sample reproduce la escritura de indice de fastbin sin cota.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/hoc"
    if not os.path.exists(binp):
        pytest.skip("sample hoc no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autohoc import autohoc
    r = autohoc(binp)
    assert r.get("ok") and r.get("verified"), f"house-of-corrosion no verificado: {r.get('note')}"
    assert "idx=" in (r.get("detail") or "")


def test_autostash_verifies_tcache_stashing():
    # Verificacion POSITIVA del tcache-stashing-unlink por EJECUCION: al servir de la smallbin con
    # hueco en el tcache, glibc "stashea" los chunks restantes al tcache; corrompiendo el `bk` de un
    # chunk se mete un chunk FALSO en el tcache -> el siguiente alloc devuelve una direccion elegida
    # -> se escribe win sobre un puntero de funcion -> shell. glibc >=2.31 endurece el bucle con
    # `bck->fd == tc_victim`; el sample reproduce ese chequeo y lo SATISFACE (disparo via calloc).
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/stash"
    if not os.path.exists(binp):
        pytest.skip("sample stash no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autostash import autostash
    r = autostash(binp)
    assert r.get("ok") and r.get("verified"), f"tcache stashing no verificado: {r.get('note')}"
    assert "hobj=" in (r.get("detail") or "")


def test_heap_families_as_verified_chains():
    # The dedicated heap verifiers are exposed as CHAINS in the chain-analyzer graph and, with
    # verify=True, run in the sandbox. Each sample's own family appears as a chain and verifies.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    cases = [("samples/bin/hos", "house-of-spirit"),
             ("samples/bin/largebin", "largebin attack"),
             ("samples/bin/stash", "tcache stashing unlink"),
             ("samples/bin/hoc", "house-of-corrosion"),
             ("samples/bin/unsafeunlink", "unsafe-unlink"),
             ("samples/bin/fastbindup", "fastbin-dup"),
             ("samples/bin/homind", "house-of-mind"),
             ("samples/bin/iofile", "IO_FILE/FSOP")]
    ran = 0
    from binoracle.workflows.chainanalyzer import analyze_chains
    for binp, chain_name in cases:
        if not os.path.exists(binp):
            continue
        ok, _why = native_available(binp)
        if not ok:
            continue
        an = analyze_chains(binp, verify=True)
        match = [c for c in an.chains if c.name == chain_name]
        assert match, f"{chain_name} no aparece como cadena para {binp}"
        assert any(c.verified for c in match), f"{chain_name} no verificada en {binp}"
        # a verified chain carries its proof strategy
        vc = next(c for c in match if c.verified)
        assert vc.proof.get("strategy")
        ran += 1
    if ran == 0:
        pytest.skip("sin samples de heap o sandbox no disponible")


def test_autocsu_verifies_execve_chain():
    # Verificacion POSITIVA de ret2csu -> execve ENCADENADO por EJECUCION: en csuexec no hay
    # `pop rsi`/`pop rdx`, asi que los gadgets csu fijan rsi=0/rdx=0 (la call forzada de gadget2
    # apunta a un `ret` benigno) y luego pop rdi=&binsh, pop rax=59, syscall -> execve -> shell.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/csuexec"
    if not os.path.exists(binp):
        pytest.skip("sample csuexec no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autocsu import autocsu
    r = autocsu(binp)
    assert r.get("ok") and r.get("verified"), f"ret2csu->execve no verificado: {r.get('note')}"
    assert "mode=execve" in (r.get("detail") or "")


def test_autopivot_verifies_stack_migration():
    # Verificacion POSITIVA de stack pivot por EJECUCION: en pivot el overflow es corto (solo llega
    # a saved rbp + saved rip), asi que se migra RSP a un buffer fijo en .bss (notes) donde se
    # escalona la cadena -> win() -> shell. Prueba saved_rbp=&buf + `leave; ret` + ret-slide 16B.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/pivot"
    if not os.path.exists(binp):
        pytest.skip("sample pivot no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autopivot import autopivot
    r = autopivot(binp)
    assert r.get("ok") and r.get("verified"), f"stack pivot no verificado: {r.get('note')}"
    assert "leave_ret=" in (r.get("detail") or "")


def test_autopivot_strategy_b_verifies_real_ropemporium_pivot():
    # Verificacion POSITIVA de la "strategy B" generica (ver docstring de autopivot.py) contra el
    # pivot REAL de ROP Emporium, no el fixture sintetico: su overflow corto usa `xchg rsp, rax`
    # (no `leave; ret`), su buffer de escalonado se reporta EN TIEMPO DE EJECUCION (no un simbolo
    # .bss nombrado), y su ret2win() NI SIQUIERA esta importado por el binario principal -- vive
    # solo en libpivot.so, alcanzado via un anchor (`foothold_function`, encontrado por
    # INTERSECCION -- "lo que el binario importa" x "lo que la lib exporta" -- sin ningun
    # conocimiento previo de ese nombre) cuyo GOT se filtra dentro de la propia cadena ROP y se
    # le suma un offset fijo (0x117, leido estaticamente del .so) para alcanzar el target real.
    # La flag real se captura en 'detail' (misma brecha de deteccion de exito ya cerrada esta
    # noche en autopoc.py/autocsu.py: esta gift function tampoco abre shell).
    #
    # Este binario NO se commitea a este repo (de terceros, ropemporium.com via el mirror
    # github.com/0xSoEasY/ROPemporium) -- la prueba se salta limpiamente si no esta presente.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "/tmp/claude-0/ropemporium/x64/6-pivot/pivot"
    if not os.path.exists(binp) or not os.path.exists(os.path.join(os.path.dirname(binp), "libpivot.so")):
        pytest.skip("binario externo pivot (ROP Emporium) no disponible")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autopivot import autopivot, _find_anchor_target_offset
    anchor, target, offset = _find_anchor_target_offset(binp)
    assert (anchor, target, offset) == ("foothold_function", "ret2win", 0x117), (anchor, target, offset)
    r = autopivot(binp)
    assert r.get("ok") and r.get("verified"), f"pivot (strategy B, real) no verificado: {r.get('note')}"
    assert "mode=generic" in (r.get("detail") or "")
    assert "ROPE{" in (r.get("detail") or ""), "la flag real no se capturo en el detalle"


def test_autopivot_strategy_b_degrades_cleanly_without_a_cross_lib_target():
    # Control negativo: ret2win.c no enlaza ninguna shared lib propia con un target 'regalo' --
    # no hay anchor que cruce a otra libreria, asi que strategy B no debe inventarse nada.
    import os
    from binoracle.workflows.autopivot import _find_anchor_target_offset
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample ret2win no compilado")
    assert _find_anchor_target_offset(binp) == (None, None, None)


def test_autocallme_verifies_real_ropemporium_callme_with_correct_order():
    # Verificacion POSITIVA de autocallme.py (nuevo primitivo: VARIAS funciones 'regalo', cada
    # una con sus propios argumentos exactos, llamadas EN EL ORDEN CORRECTO) contra el callme
    # REAL de ROP Emporium: callme_one/two/three ni siquiera matchean ningun nombre 'regalo'
    # conocido (win/shell/flag/backdoor/give) -- se encuentran por su PROPIA estructura (cada
    # una valida los mismos 3 argumentos via movabs+cmp, igual que autocsu.py's ret2win real) y
    # viven en una shared lib separada (libcallme.so), no en el ejecutable. Prueba que: se
    # encuentran las 3 (y solo esas 3 -- sin falsos positivos de funciones de arranque de la CRT
    # como frame_dummy/register_tm_clones, que esta justo al lado en memoria -- un bug real
    # encontrado y cerrado en el mismo pase anadiendo el acotado por st_size a
    # autocsu._infer_fixed_args), y que probar todos los ORDENES posibles encuentra el correcto
    # (one, two, three) sin necesitar ninguna convencion de nombres para inferirlo.
    #
    # Este binario NO se commitea a este repo (de terceros, ropemporium.com via el mirror
    # github.com/0xSoEasY/ROPemporium) -- la prueba se salta limpiamente si no esta presente.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "/tmp/claude-0/ropemporium/x64/2-callme/callme"
    if not os.path.exists(binp) or not os.path.exists(os.path.join(os.path.dirname(binp), "libcallme.so")):
        pytest.skip("binario externo callme (ROP Emporium) no disponible")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autocallme import autocallme, _find_call_targets
    targets = _find_call_targets(binp)
    assert sorted(t[0] for t in targets) == ["callme_one", "callme_three", "callme_two"], targets
    for _, _, vals in targets:
        assert vals == (0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d), vals
    r = autocallme(binp)
    assert r.get("ok") and r.get("verified"), f"callme (real) no verificado: {r.get('note')}"
    assert "order=callme_one,callme_two,callme_three" in (r.get("detail") or "")
    assert "ROPE{" in (r.get("detail") or ""), "la flag real no se capturo en el detalle"


def test_autocallme_degrades_cleanly_with_a_single_gift_function():
    # Control negativo: ret2win.c tiene UN solo target 'regalo' -- este primitivo es
    # especificamente para VARIOS targets encadenados, asi que no debe inventarse nada con solo
    # uno (autopoc.py/autocsu.py ya cubren ese caso mejor).
    import os
    from binoracle.workflows.autocallme import _find_call_targets, _callme_applicable
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample ret2win no compilado")
    assert _find_call_targets(binp) == []
    assert _callme_applicable(binp) is False


def test_autowrite4_verifies_real_ropemporium_write4():
    # Verificacion POSITIVA de autowrite4.py (nuevo primitivo: write-what-where + llamada) contra
    # el write4 REAL de ROP Emporium: chainanalyzer.analyze_chains() no detecta NINGUNA cadena
    # factible para este binario (ningun tipo existente modela "escribe luego llama"), y su
    # target real (`print_file`) no matchea ningun nombre 'regalo' conocido ni tiene argumentos
    # fijos que validar -- se encuentra por ESTRUCTURA (toma rdi y lo reenvia sin modificar a
    # fopen()), vive en libwrite4.so (no en el ejecutable), y el string a escribir ("flag.txt")
    # se adivina de una lista corta de nombres de flag habituales, no se lee de ningun sitio.
    # Prueba que: los gadgets pop-2-regs (r14/r15) + mov-a-memoria se encuentran por patron de
    # bytes, el target se encuentra por estructura, y la flag real se captura cuando print_file()
    # imprime-y-sale sin abrir shell (misma brecha de deteccion de exito ya cerrada esta noche en
    # autocsu.py/autopivot.py/autorop()).
    #
    # Este binario NO se commitea a este repo (de terceros, ropemporium.com via el mirror
    # github.com/0xSoEasY/ROPemporium) -- la prueba se salta limpiamente si no esta presente.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "/tmp/claude-0/ropemporium/x64/3-write4/write4"
    if not os.path.exists(binp) or not os.path.exists(os.path.join(os.path.dirname(binp), "libwrite4.so")):
        pytest.skip("binario externo write4 (ROP Emporium) no disponible")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autowrite4 import autowrite4, _find_write_gadgets, _find_write_target
    pop_addr, write_addr = _find_write_gadgets(binp)
    assert (pop_addr, write_addr) == (0x400690, 0x400628), (pop_addr, write_addr)
    assert _find_write_target(binp) == ("print_file", None)
    r = autowrite4(binp)
    assert r.get("ok") and r.get("verified"), f"write4 (real) no verificado: {r.get('note')}"
    assert "target=print_file" in (r.get("detail") or "")
    assert "ROPE{" in (r.get("detail") or ""), "la flag real no se capturo en el detalle"


def test_autowrite4_degrades_cleanly_without_the_write_gadget_pair():
    # Control negativo: ret2win.c no tiene ningun gadget pop-2-regs + mov-a-memoria -- no debe
    # inventarse nada.
    import os
    from binoracle.workflows.autowrite4 import _find_write_gadgets, _write4_applicable
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample ret2win no compilado")
    assert _find_write_gadgets(binp) == (None, None)
    assert _write4_applicable(binp) is False


def test_autobadchars_verifies_real_ropemporium_badchars():
    # Verificacion POSITIVA de autobadchars.py (nuevo primitivo: write-what-where PASANDO un
    # filtro de bytes de entrada) contra el badchars REAL de ROP Emporium: el filtro bloquea
    # 'x','g','a','.' (los bytes de "flag.txt" en si) en TODO el input, direcciones de gadget
    # incluidas -- no solo en el string objetivo. Prueba que: el conjunto de bytes prohibidos se
    # lee del simbolo real `badcharacters` (sin ningun conocimiento previo del reto, recupera
    # exactamente b"xga."), el cuarteto de gadgets (pop4/pop2/mov/xor) se encuentra por patron de
    # bytes, TODAS las direcciones usadas en la cadena se comprueban libres de bytes prohibidos,
    # la clave XOR se elige por fuerza bruta (coincide con la clave=2 del solve.py oficial,
    # redescubierta de forma independiente), y la flag real se captura cuando print_file()
    # imprime-y-sale sin abrir shell.
    #
    # Este binario NO se commitea a este repo (de terceros, ropemporium.com via el mirror
    # github.com/0xSoEasY/ROPemporium) -- la prueba se salta limpiamente si no esta presente.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "/tmp/claude-0/ropemporium/x64/4-badchars/badchars"
    if not os.path.exists(binp) or not os.path.exists(os.path.join(os.path.dirname(binp), "libbadchars.so")):
        pytest.skip("binario externo badchars (ROP Emporium) no disponible")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autobadchars import autobadchars, _find_badchars, _find_badchars_gadgets
    assert _find_badchars(binp) == b"xga."
    gadgets = _find_badchars_gadgets(binp)
    assert gadgets == {"pop4": 0x40069c, "pop2": 0x4006a0, "movw": 0x400634, "xorb": 0x400628}, gadgets
    r = autobadchars(binp)
    assert r.get("ok") and r.get("verified"), f"badchars (real) no verificado: {r.get('note')}"
    assert "target=print_file" in (r.get("detail") or "")
    assert "ROPE{" in (r.get("detail") or ""), "la flag real no se capturo en el detalle"


def test_autobadchars_degrades_cleanly_without_a_badchars_symbol():
    # Control negativo: ret2win.c no tiene ningun simbolo de bytes prohibidos -- no debe
    # inventarse nada.
    import os
    from binoracle.workflows.autobadchars import _find_badchars, _badchars_applicable
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample ret2win no compilado")
    assert _find_badchars(binp) is None
    assert _badchars_applicable(binp) is False


def test_autoropmprotect_verifies_nx_bypass():
    # Verificacion POSITIVA del tercer sub-item de "[M] ROP builder v2" (ROADMAP) por EJECUCION:
    # mprotectshell.c hace un primer read() que deja shellcode en un buffer .bss fijo conocido
    # (shellbuf, sin leak -- no-PIE), y un segundo read() desborda la pila con una cadena ROP que
    # llama a mprotect(shellbuf, 0x1000, RWX) y salta al buffer -- el shellcode real corre y abre
    # una shell. Prueba que pwntools encontro los gadgets para fijar rdi/rsi/rdx (incluido el
    # "pop rdx; ret" deliberadamente incluido en el fixture) y que el barrido de offset/padding
    # dio con el layout real del frame.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/mprotectshell"
    if not os.path.exists(binp):
        pytest.skip("sample mprotectshell no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autoropmprotect import autoropmprotect
    r = autoropmprotect(binp)
    assert r.get("ok") and r.get("verified"), f"mprotect()+shellcode no verificado: {r.get('note')}"
    assert "mprotect=" in (r.get("detail") or "")
    assert "stage=" in (r.get("detail") or "")


def test_autoropmprotect_degrades_cleanly_without_mprotect_symbol():
    # Control negativo: ret2win no referencia mprotect() -- el simbolo no es resoluble, asi que
    # no debe inventarse un primitivo; NOT_APPLICABLE honesto, no un falso "verified".
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        pytest.skip("sample ret2win no compilado")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autoropmprotect import autoropmprotect
    r = autoropmprotect(binp)
    assert r.get("ok")
    assert r.get("verified") is False
    assert "NOT_APPLICABLE" in (r.get("output") or "")


def test_autoleakchain_verifies_leak_informed_hijack():
    # Verificacion POSITIVA de "[M] Automatic infoleak chaining" (ROADMAP) por EJECUCION:
    # leakchain.c tiene UN solo bug (table[idx] sin cota) usado dos veces en la MISMA
    # ejecucion -- como OOB READ filtra un puntero libc YA resuelto (printf_leak, cuyo valor
    # real depende del build de libc y NUNCA se asume de antemano) y como OOB WRITE hijacka un
    # function-pointer con system() calculado a partir de ESE leak. Prueba que el oraculo
    # compuso ambos pasos en una sola cadena -- no dos hallazgos sueltos que un humano tendria
    # que unir a mano -- y que la shell final es real.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/leakchain"
    if not os.path.exists(binp):
        pytest.skip("sample leakchain no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autoleakchain import autoleakchain
    r = autoleakchain(binp)
    assert r.get("ok") and r.get("verified"), f"infoleak chaining no verificado: {r.get('note')}"
    assert "leak_fn=printf" in (r.get("detail") or "")
    assert "system=" in (r.get("detail") or "")


def test_autoleakchain_degrades_cleanly_without_known_symbols():
    # Control negativo: ret2win no tiene table/<fn>_leak/callback -- no debe inventarse una
    # cadena; NOT_APPLICABLE honesto, nunca un falso "verified".
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        pytest.skip("sample ret2win no compilado")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autoleakchain import autoleakchain
    r = autoleakchain(binp)
    assert r.get("ok")
    assert r.get("verified") is False
    assert "NOT_APPLICABLE" in (r.get("output") or "")


def test_autofmt_verifies_32bit_got_overwrite():
    # Verificacion POSITIVA de format-string de x86-32 por EJECUCION: en fmtgot32 el bug
    # printf(buf) permite sobrescribir printf@GOT con system (Partial RELRO, no-PIE) y luego
    # printf("/bin/sh") lanza shell. Prueba que la deteccion de offset es arch-aware (marcador
    # 0x41414141 de 4 bytes) y que fmtstr_payload escribe en 4 bytes. Auto-salta sin sandbox/sample.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/fmtgot32"
    if not os.path.exists(binp):
        pytest.skip("sample fmtgot32 no compilado (samples/build.sh; requiere multilib)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autofmt import autofmt
    r = autofmt(binp)
    assert r.get("ok") and r.get("verified"), f"format-string 32-bit no verificado: {r.get('note')}"
    assert "printf_got=" in (r.get("detail") or "")


def test_autocsu_verifies_ret2csu():
    # Verificacion POSITIVA de ret2csu por EJECUCION: los gadgets universales de __libc_csu_init
    # fijan rdi/rsi/rdx (edi via r13d) y hacen `call [r12+rbx*8]` sobre win(), que con los args
    # correctos lanza shell. Prueba el control de argumentos + la llamada indirecta + el ret-slide
    # de alineacion 16B. Se auto-salta sin sandbox o sin el sample.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/ret2csu"
    if not os.path.exists(binp):
        pytest.skip("sample ret2csu no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autocsu import autocsu
    r = autocsu(binp)
    assert r.get("ok") and r.get("verified"), f"ret2csu no verificado: {r.get('note')}"
    assert "align=" in (r.get("detail") or "")   # proves the 16B ret-slide was applied


def test_autocsu_strategy_c_verifies_real_ropemporium_ret2csu():
    # Verificacion POSITIVA de la "strategy C" generica (ver docstring de autocsu.py) contra el
    # ret2csu REAL de ROP Emporium, no el fixture sintetico de este proyecto: su ret2win() no
    # tiene 'fnptr' ni 'retptr' (esos nombres solo existen en samples/bin/ret2csu, inventados
    # para demostrar el primitivo) y vive en una shared lib separada (libret2csu.so), reachada
    # via el PLT del binario principal -- exactamente el patron real que las strategies A/B no
    # podian cubrir. Prueba que: el target se encuentra por nombre (local o importado), sus 3
    # valores de argumento exactos (0xdeadbeefdeadbeef/0xcafebabecafebabe/0xd00df00dd00df00d) se
    # recuperan por desensamblado real del cuerpo de ret2win() -- sin NINGUN conocimiento previo
    # del reto -- y DT_FINI sirve de puntero "seguro de llamar" sin necesitar un simbolo
    # inventado. La flag real se captura en 'detail' (misma brecha de deteccion de exito que
    # autopoc.py, cerrada aqui tambien: esta gift function imprime la flag y sale, no abre shell).
    #
    # Este binario NO se commitea a este repo (de terceros, ropemporium.com via el mirror
    # github.com/0xSoEasY/ROPemporium) -- la prueba se salta limpiamente si no esta presente.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "/tmp/claude-0/ropemporium/x64/7-ret2csu/ret2csu"
    if not os.path.exists(binp) or not os.path.exists(os.path.join(os.path.dirname(binp), "libret2csu.so")):
        pytest.skip("binario externo ret2csu (ROP Emporium) no disponible")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autocsu import autocsu, _strategy_c_args
    args = _strategy_c_args(binp)
    assert args == ("ret2win", 0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d), args
    r = autocsu(binp)
    assert r.get("ok") and r.get("verified"), f"ret2csu (strategy C, real) no verificado: {r.get('note')}"
    assert "mode=generic" in (r.get("detail") or "")
    assert "ROPE{" in (r.get("detail") or ""), "la flag real no se capturo en el detalle"


def test_autocsu_strategy_c_degrades_cleanly_without_a_gift_symbol():
    # Control negativo: leakchain.c no tiene ningun nombre 'regalo' (ni win/shell/flag/backdoor)
    # ni fnptr/retptr -- ninguna de las 3 estrategias debe inventarse un target; NOT_APPLICABLE
    # honesto, nunca un falso "verified".
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/leakchain"
    if not os.path.exists(binp):
        pytest.skip("sample leakchain no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autocsu import autocsu, _strategy_c_args
    assert _strategy_c_args(binp) is None
    r = autocsu(binp)
    assert r.get("ok") is False
    assert r.get("verified") is not True


def test_csu_gadget_detection_on_sample():
    import os
    import pytest
    binp = "samples/bin/ret2csu"
    if not os.path.exists(binp):
        pytest.skip("sample ret2csu no compilado")
    from binoracle.workflows.chainanalyzer import _find_csu_gadgets
    r = _find_csu_gadgets(binp)
    assert r and r.get("complete") and r.get("gadget1") and r.get("gadget2")


def test_autosrop_verifies_32bit():
    # Verificacion POSITIVA de SROP de x86-32 por EJECUCION: en srop32 el sigreturn (syscall 119
    # via int 0x80) restaura un frame i386 (con los segmentos cs=0x23/ss=0x2b correctos) que lanza
    # execve('/bin/sh') y obtiene shell. Se auto-salta sin sandbox o sin el sample 32-bit.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/srop32"
    if not os.path.exists(binp):
        pytest.skip("sample srop32 no compilado (samples/build.sh; requiere multilib+glibc-static i386)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autosrop import autosrop
    r = autosrop(binp)
    assert r.get("ok") and r.get("verified"), f"SROP 32-bit no verificado: {r.get('note')}"


def test_autorop_verifies_32bit_ret2libc():
    # Verificacion POSITIVA de una cadena ret2libc de x86-32 (cdecl, argumento en la pila) por
    # EJECUCION: en ret2win32 la cadena system('/bin/sh') obtiene shell de verdad. Confirma que el
    # motor ROP de 32-bit construye+verifica (pwntools rop.call -> layout cdecl) y que el sandbox
    # trae libc6:i386. Se auto-salta donde el sandbox no aplica o el binario no esta compilado.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/ret2win32"
    if not os.path.exists(binp):
        pytest.skip("sample ret2win32 no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autopoc import autorop
    r = autorop(binp, run=True)
    assert r.get("ok") and r.get("verified"), f"ret2libc 32-bit no verificado: {r.get('note')}"
    assert "ret2libc" in (r.get("strategy") or ""), f"estrategia inesperada: {r.get('strategy')}"


def test_autorop_verifies_real_ropemporium_split_with_non_binsh_string():
    # Verificacion POSITIVA de autorop() contra el ret2libc REAL de ROP Emporium (split), no un
    # fixture sintetico: su string ya-presente no es "/bin/sh" sino "/bin/cat flag.txt" (el
    # binario tambien referencia un "/bin/ls" senuelo en otro sitio) -- antes de este fix,
    # `binsh = elf.search(b"/bin/sh\x00")` nunca encontraba nada ahi y NINGUNA estrategia
    # construia cadena ("no se pudo construir cadena automatica") pese a tener system() en el
    # PLT y un string de comando perfectamente valido ya en .data. Prueba que: se elige el string
    # correcto (no el senuelo), se usa su DIRECCION YA EXISTENTE (no un bytes nuevo escalonado --
    # mas fragil), y la flag real se captura cuando system() imprime-y-sale sin abrir shell
    # (misma brecha de deteccion de exito ya cerrada esta noche en autocsu.py/autopivot.py).
    #
    # Este binario NO se commitea a este repo (de terceros, ropemporium.com via el mirror
    # github.com/0xSoEasY/ROPemporium) -- la prueba se salta limpiamente si no esta presente.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "/tmp/claude-0/ropemporium/x64/1-split/split"
    if not os.path.exists(binp):
        pytest.skip("binario externo split (ROP Emporium) no disponible")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autopoc import autorop, _find_shell_cmd_strings
    from pwn import ELF, context
    context.log_level = "error"
    elf = ELF(binp, checksec=False)
    cmds = _find_shell_cmd_strings(elf)
    assert cmds and cmds[0][1] == b"/bin/cat flag.txt\x00", cmds
    r = autorop(binp, run=True)
    assert r.get("ok") and r.get("verified"), f"ret2libc (split, real) no verificado: {r.get('note')}"
    assert r.get("offset") == 40, r.get("offset")
    assert "cat flag.txt" in (r.get("strategy") or "")
    assert r.get("flag") == "ROPE{split_ret2libc_in_x64}", r.get("flag")


def test_autorop_negative_control_wrong_offset_real_split():
    # Control negativo con el MISMO binario real: un offset deliberadamente incorrecto no debe
    # verificar -- sin falso positivo.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "/tmp/claude-0/ropemporium/x64/1-split/split"
    if not os.path.exists(binp):
        pytest.skip("binario externo split (ROP Emporium) no disponible")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox no disponible: {why}")
    from binoracle.workflows.autopoc import autorop
    r = autorop(binp, offset=20, run=True)
    assert r.get("ok") is True
    assert r.get("verified") is False


def test_autocanary_verifies_format_string_leak():
    # Verificacion POSITIVA de la 2a estrategia (fuga del canary por FORMAT-STRING %p, la mas
    # comun en CTF): en `canfmt` el bypass obtiene shell de verdad. Se auto-salta donde el sandbox
    # nativo no aplica o el binario no esta compilado.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/canfmt"
    if not os.path.exists(binp):
        pytest.skip("sample canfmt no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox nativo no disponible: {why}")
    from binoracle.workflows.autocanary import autocanary
    r = autocanary(binp)
    assert r.get("ok") and r.get("verified"), f"bypass de canary (fmt) no verificado: {r.get('note')}"
    assert "(fmt)" in (r.get("detail") or ""), f"se esperaba la ruta de fuga por format-string: {r.get('detail')}"
    import re
    m = re.search(r"canary=(0x[0-9a-fA-F]+)", r.get("detail") or "")
    assert m and int(m.group(1), 16) % 0x100 == 0, f"canary filtrado invalido: {r.get('detail')}"


def test_caller_tools_degrade_when_absent():
    # Sin la herramienta en PATH, cada integracion caller-supplied degrada honestamente nombrandola.
    import os
    from binoracle.workflows.callertools import wat_disassemble, pcap_summary, firmware_scan, render_caller
    # asegura que las herramientas no estan en un PATH vacio
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        for fn, kind, tool in ((wat_disassemble, "wat", "wasm2wat"),
                               (pcap_summary, "pcap", "tshark"),
                               (firmware_scan, "firmware", "binwalk")):
            r = fn("/tmp/whatever")
            assert r["ok"] is False and r["available"] is False and r["tool"] == tool
            assert tool in r["note"]
            assert "No disponible" in render_caller(kind, r)
    finally:
        os.environ["PATH"] = old


def test_process_capture_normalizes_and_diffs():
    # Captura de escenario de proceso (runtime): la NORMALIZACION hace que dos corridas con el mismo
    # argv pero salida no determinista (PID) comparen IGUAL; un cambio real de exit_code se detecta.
    import shutil
    import pytest
    if shutil.which("sh") is None:
        pytest.skip("sin /bin/sh")
    from binoracle.workflows.proccapture import capture_process, compare_captures
    a = capture_process(["sh", "-c", "echo run pid=$$"])
    b = capture_process(["sh", "-c", "echo run pid=$$"])
    assert a["ok"] and b["ok"]
    cmp = compare_captures(a["scenario"], b["scenario"])
    assert cmp["identical"] is True and cmp["stdout_diff"] == []
    # un cambio de comportamiento real (exit code) se reporta y rompe la identidad
    c = capture_process(["sh", "-c", "exit 3"])
    d = capture_process(["sh", "-c", "exit 0"])
    cmp2 = compare_captures(c["scenario"], d["scenario"])
    assert cmp2["identical"] is False
    assert any("exit_code: 3 -> 0" in ch for ch in cmp2["behavior_changes"])


def test_managed_compare_verify_boundaries(monkeypatch):
    # Managed (.NET) member comparison + reconstruction verification + native-boundary surface,
    # grounded on the CLI metadata reader (stubbed here so the logic is tested without a .NET sample).
    from binoracle.workflows import managedquery as M

    facts = {
        "orig.dll": {"ok": True, "is_dotnet": True, "runtime_version": "4.0",
                     "tables": {"TypeDef": 10, "MethodDef": 40, "ImplMap": 2},
                     "string_names": ["Foo", "Bar", "Baz", "send", "kernel32.dll"]},
        "recon.dll": {"ok": True, "is_dotnet": True, "runtime_version": "4.0",
                      "tables": {"TypeDef": 10, "MethodDef": 39, "ImplMap": 2},
                      "string_names": ["Foo", "Bar", "send", "kernel32.dll"]},  # missing Baz
    }
    monkeypatch.setattr(M, "inspect_dotnet", lambda p: facts[p])

    c = M.compare_managed_members("orig.dll", "recon.dll")
    assert c["ok"] and c["removed"] == ["Baz"] and c["table_delta"]["MethodDef"] == [40, 39]

    v = M.verify_reconstruction("orig.dll", "recon.dll", threshold=0.9)
    assert v["ok"] and v["verified"] is False and "Baz" in v["missing_members"]
    v2 = M.verify_reconstruction("orig.dll", "recon.dll", threshold=0.8)
    assert v2["verified"] is True        # 83% coverage clears a 0.8 obligation

    nb = M.verify_managed_native_boundaries("orig.dll")
    assert nb["pinvoke_implmap_rows"] == 2 and "kernel32.dll" in nb["native_libraries"]


def _build_dotnet_metadata():
    # Hand-build a minimal CLI metadata root (BSJB) with #Strings + #~ tables Module/TypeRef/TypeDef,
    # so the token-level type-graph parser can be tested without a real .NET assembly or pefile.
    import struct
    strings = bytearray(b"\x00")
    offs = {}

    def addn(s):
        offs[s] = len(strings)
        strings.extend(s.encode() + b"\x00")
    for n in ("App", "Foo", "Bar", "Base", "Sys", "Mod"):
        addn(n)
    valid = (1 << 0) | (1 << 1) | (1 << 2)                 # Module, TypeRef, TypeDef present
    hdr = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0)
    counts = struct.pack("<III", 1, 1, 2)
    mod = struct.pack("<HHHHH", 0, offs["Mod"], 0, 0, 0)
    tref = struct.pack("<HHH", 0, offs["Base"], offs["Sys"])          # ResolutionScope null
    td1 = struct.pack("<IHHHHH", 0, offs["Foo"], offs["App"], 5, 1, 1)  # extends TypeRef#1 (Base)
    td2 = struct.pack("<IHHHHH", 0, offs["Bar"], offs["App"], 4, 1, 1)  # extends TypeDef#1 (Foo)
    tstream = hdr + counts + mod + tref + td1 + td2
    ver = b"v4.0.30319\x00"
    ver += b"\x00" * ((4 - len(ver) % 4) % 4)

    def sh(offset, size, name):
        nb = name.encode() + b"\x00"
        nb += b"\x00" * ((4 - len(nb) % 4) % 4)
        return struct.pack("<II", offset, size) + nb
    root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(ver)) + ver + struct.pack("<HH", 0, 2)
    header_len = len(root) + len(sh(0, 0, "#Strings")) + len(sh(0, 0, "#~"))
    str_off = header_len
    ts_off = str_off + len(strings)
    return (root + sh(str_off, len(strings), "#Strings") + sh(ts_off, len(tstream), "#~")
            + bytes(strings) + tstream)


def test_dotnet_type_graph_by_token():
    # Parse the CLI metadata tables and resolve TypeDef/TypeRef Extends tokens into a type graph.
    from binoracle.workflows.dotnetgraph import build_graph_from_metadata, render_type_graph
    g = build_graph_from_metadata(_build_dotnet_metadata())
    assert g["typedef_count"] == 2 and g["typeref_count"] == 1
    assert g["types"] == ["App.Foo", "App.Bar"] and g["external_types"] == ["Sys.Base"]
    edges = {(e["from"], e["kind"], e["to"], e["external"]) for e in g["edges"]}
    assert ("App.Foo", "extends", "Sys.Base", True) in edges       # resolved to the external TypeRef
    assert ("App.Bar", "extends", "App.Foo", False) in edges        # resolved to the internal TypeDef
    assert "Grafo de tipos" in render_type_graph({**g, "ok": True})


def test_dotnet_type_graph_non_dotnet_degrades():
    from binoracle.workflows.dotnetgraph import project_type_graph
    r = project_type_graph("/nonexistent.dll")
    assert r["ok"] is False and r.get("note")


def test_dotnet_cil_call_graph_by_token():
    # Decode CIL method bodies and resolve call tokens: App.Foo::DoA calls the internal MethodDef
    # App.Bar::DoB and the external MemberRef Sys.Console::WriteLine. Metadata + IL are hand-built.
    import struct
    from binoracle.workflows.dotnetgraph import _Tables, build_call_graph, render_call_graph
    strings = bytearray(b"\x00")
    o = {}

    def addn(s):
        o[s] = len(strings)
        strings.extend(s.encode() + b"\x00")
    for s in ("App", "Foo", "Bar", "Sys", "Console", "DoA", "DoB", "WriteLine"):
        addn(s)
    valid = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 6) | (1 << 10)
    hdr = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0)
    counts = struct.pack("<IIIII", 1, 1, 2, 2, 1)
    mod = struct.pack("<HHHHH", 0, o["App"], 0, 0, 0)
    tref = struct.pack("<HHH", 0, o["Console"], o["Sys"])
    td1 = struct.pack("<IHHHHH", 0, o["Foo"], o["App"], 0, 1, 1)   # MethodList=1
    td2 = struct.pack("<IHHHHH", 0, o["Bar"], o["App"], 0, 1, 2)   # MethodList=2
    md1 = struct.pack("<IHHHHH", 0x100, 0, 0, o["DoA"], 0, 1)
    md2 = struct.pack("<IHHHHH", 0x200, 0, 0, o["DoB"], 0, 1)
    mr1 = struct.pack("<HHH", 9, o["WriteLine"], 0)               # parent = TypeRef#1 ((1<<3)|1)
    tstream = hdr + counts + mod + tref + td1 + td2 + md1 + md2 + mr1
    ver = b"v4.0\x00"
    ver += b"\x00" * ((4 - len(ver) % 4) % 4)

    def sh(off, size, name):
        nb = name.encode() + b"\x00"
        nb += b"\x00" * ((4 - len(nb) % 4) % 4)
        return struct.pack("<II", off, size) + nb
    root = struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(ver)) + ver + struct.pack("<HH", 0, 2)
    hl = len(root) + len(sh(0, 0, "#Strings")) + len(sh(0, 0, "#~"))
    so = hl
    to = so + len(strings)
    md = root + sh(so, len(strings), "#Strings") + sh(to, len(tstream), "#~") + bytes(strings) + tstream

    tables = _Tables(md)
    il = bytes([0x28, 0x02, 0x00, 0x00, 0x06, 0x28, 0x01, 0x00, 0x00, 0x0A, 0x2A])
    bodies = {0x100: bytes([(len(il) << 2) | 2]) + il, 0x200: bytes([(1 << 2) | 2, 0x2A])}
    g = build_call_graph(tables, lambda rva: bodies.get(rva))
    assert g["method_count"] == 2 and g["scanned_methods"] == 2
    e = {(x["from"], x["to"], x["external"]) for x in g["edges"]}
    assert ("App.Foo::DoA", "App.Bar::DoB", False) in e
    assert ("App.Foo::DoA", "Sys.Console::WriteLine", True) in e
    assert "Grafo de llamadas" in render_call_graph({**g, "ok": True})


def test_managed_non_dotnet_degrades(monkeypatch):
    # A non-.NET input degrades honestly rather than inventing members.
    from binoracle.workflows import managedquery as M
    monkeypatch.setattr(M, "inspect_dotnet",
                        lambda p: {"ok": True, "is_dotnet": False, "note": "PE nativo"})
    r = M.verify_managed_native_boundaries("x.exe")
    assert r["ok"] is False and "nativo" in (r.get("note") or "")


def test_find_changed_behavior_and_correlate(tmp_path):
    # find_changed_behavior: two scripts with different observable output -> changed; identical ->
    # not changed. correlate_static_and_runtime: a caller marker that appears at runtime is reported.
    import os
    import shutil
    import stat
    import pytest
    if shutil.which("sh") is None:
        pytest.skip("sin /bin/sh")
    from binoracle.workflows.proccapture import find_changed_behavior, correlate_static_and_runtime

    def script(name, body):
        p = tmp_path / name
        p.write_text("#!/bin/sh\n" + body + "\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC | stat.S_IRUSR)
        return str(p)
    a = script("a.sh", "echo ALPHA; exit 0")
    b = script("b.sh", "echo BETA; exit 7")
    same = script("same.sh", "echo ALPHA; exit 0")

    r = find_changed_behavior(a, b)
    assert r["ok"] and r["changed"] is True
    assert any("exit_code" in c for c in r["behavior_changes"])
    r2 = find_changed_behavior(a, same)
    assert r2["ok"] and r2["changed"] is False

    cor = correlate_static_and_runtime(a, markers=["ALPHA", "NOTPRESENT"])
    assert cor["ok"]
    names = {h["name"] for h in cor["correlations"]}
    assert "ALPHA" in names and "NOTPRESENT" not in names


def test_evidence_ledger_obligation_and_bundle(tmp_path):
    # El ledger solo cierra una incognita cuando una evidencia ALCANZA su obligacion
    # (authority+confidence); exporta/importa bundles sellados y rechaza los alterados.
    import json
    import os
    from binoracle.workflows import ledger as L
    lp = str(tmp_path / "led.json")
    u = L.record_unknown("branch X needs external svc?", severity="high", domain="protocol",
                         required_authority="controlled-replay", required_confidence="reproduced", ledger=lp)
    uid = u["unknown"]["id"]
    assert u["ok"] and u["unknown"]["revision"] == 1 and u["unknown"]["status"] == "open"
    # nada -> sigue abierta
    assert L.verify_unknown_resolution(uid, ledger=lp)["verified"] is False
    # evidencia debil no basta
    ew = L.add_evidence("static hint", authority="static-only", confidence="observed", ledger=lp)["evidence"]["id"]
    L.update_unknown(uid, supporting_evidence_ids=[ew], resolution="needs replay", ledger=lp)
    assert L.verify_unknown_resolution(uid, ledger=lp)["verified"] is False
    # evidencia fuerte cumple la obligacion
    es = L.add_evidence("replayed branch", authority="controlled-replay",
                        confidence="reproduced", ledger=lp)["evidence"]["id"]
    rev = L.list_unknowns(ledger=lp)["unknowns"][0]["revision"]
    L.update_unknown(uid, expected_revision=rev, supporting_evidence_ids=[ew, es], ledger=lp)
    v = L.verify_unknown_resolution(uid, ledger=lp)
    assert v["verified"] is True and v["status"] == "resolved"
    # concurrencia optimista: una revision caduca falla
    assert L.update_unknown(uid, expected_revision=1, status="open", ledger=lp)["ok"] is False
    # bundle sellado round-trip + deteccion de alteracion
    bp = str(tmp_path / "bundle.json")
    exp = L.export_evidence_bundle(bp, ledger=lp)
    assert exp["ok"] and exp["digest"].startswith("sha256:")
    imp = L.import_evidence_bundle(bp, ledger=str(tmp_path / "led2.json"))
    assert imp["ok"] and imp["unknown_count"] == 1 and imp["evidence_count"] == 2
    b = json.load(open(bp))
    b["payload"]["unknowns"][uid]["severity"] = "low"
    json.dump(b, open(bp, "w"))
    assert L.import_evidence_bundle(bp, ledger=str(tmp_path / "led3.json"))["ok"] is False


def test_signal_tools_degrade_when_absent():
    # sigrok-cli ausente -> inspect_signal_decoders / decode_signal_recording degradan nombrando
    # la herramienta (integracion caller-supplied, igual que TShark/Binwalk).
    import os
    from binoracle.workflows.callertools import signal_decoders, decode_signal, render_caller
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        r = signal_decoders("i2c")
        assert r["ok"] is False and r["available"] is False and r["tool"] == "sigrok-cli"
        assert "sigrok-cli" in r["note"]
        assert "No disponible" in render_caller("signal_decoders", r)
        d = decode_signal("/tmp/cap.sr", "i2c")
        assert d["ok"] is False and d["available"] is False and d["tool"] == "sigrok-cli"
        assert "No disponible" in render_caller("signal", d)
    finally:
        os.environ["PATH"] = old


def test_caller_tool_jadx_decompile(tmp_path):
    import os
    import stat
    from binoracle.workflows.callertools import jadx_decompile
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        assert jadx_decompile("/tmp/x.apk")["available"] is False
    finally:
        os.environ["PATH"] = old
    # fake jadx: writes a couple of .java files into the -d output dir
    fake = tmp_path / "jadx"
    fake.write_text(
        "#!/bin/sh\n"
        "out=\"\"\n"
        "while [ $# -gt 0 ]; do if [ \"$1\" = \"-d\" ]; then out=\"$2\"; fi; shift; done\n"
        "mkdir -p \"$out/sources/com/acme\"\n"
        "echo 'class Main {}' > \"$out/sources/com/acme/Main.java\"\n"
        "echo 'class Api {}' > \"$out/sources/com/acme/Api.java\"\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    os.environ["PATH"] = str(tmp_path) + os.pathsep + old
    try:
        r = jadx_decompile("/tmp/whatever.apk")
        assert r["ok"] and r["java_file_count"] == 2
        assert "com.acme.Main" in r["classes"] and "com.acme.Api" in r["classes"]
    finally:
        os.environ["PATH"] = old


def test_caller_tool_apktool_manifest(tmp_path):
    import os
    import stat
    from binoracle.workflows.callertools import apktool_manifest
    old = os.environ.get("PATH", "")
    # degrade
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        assert apktool_manifest("/tmp/x.apk")["available"] is False
    finally:
        os.environ["PATH"] = old
    # run path: fake apktool that writes a decoded AndroidManifest.xml into the -o dir
    fake = tmp_path / "apktool"
    fake.write_text(
        "#!/bin/sh\n"
        "out=\"\"\n"
        "while [ $# -gt 0 ]; do if [ \"$1\" = \"-o\" ]; then out=\"$2\"; fi; shift; done\n"
        "mkdir -p \"$out\"\n"
        "cat > \"$out/AndroidManifest.xml\" <<'XML'\n"
        "<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.acme.app\">\n"
        "  <uses-permission android:name=\"android.permission.INTERNET\"/>\n"
        "  <application><activity android:name=\".Main\"/></application>\n"
        "</manifest>\n"
        "XML\n")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    os.environ["PATH"] = str(tmp_path) + os.pathsep + old
    try:
        r = apktool_manifest("/tmp/whatever.apk")
        assert r["ok"] and r["package"] == "com.acme.app"
        assert "android.permission.INTERNET" in r["permissions"]
        assert ".Main" in r["components"].get("activity", [])
    finally:
        os.environ["PATH"] = old


def test_caller_tools_one_gadget_and_capinfos(tmp_path):
    import os
    import stat
    from binoracle.workflows.callertools import one_gadget, pcap_fileinfo
    # degrade (empty PATH)
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        assert one_gadget("/tmp/libc")["available"] is False
        assert pcap_fileinfo("/tmp/x.pcap")["available"] is False
    finally:
        os.environ["PATH"] = old
    # run path via fake one_gadget emitting raw offsets
    fake = tmp_path / "one_gadget"
    fake.write_text('#!/bin/sh\necho "0x4f2a5 0x4f302 0x10a2fc"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    os.environ["PATH"] = str(tmp_path) + os.pathsep + old
    try:
        r = one_gadget("/tmp/libc.so.6")
        assert r["ok"] and r["count"] == 3 and r["gadgets"][0] == "0x4f2a5"
    finally:
        os.environ["PATH"] = old


def test_arsenal_one_gadget_integration(tmp_path):
    import os
    import stat
    from binoracle.workflows.chainanalyzer import _detect_one_gadget
    # dynamic binary -> skipped here (libc resolved in autolibc), regardless of tool presence
    assert _detect_one_gadget("/tmp/whatever", {"static": False}) is None
    assert _detect_one_gadget("/tmp/whatever", {"static": None}) is None
    old = os.environ.get("PATH", "")
    # static + tool absent -> honest degrade
    os.environ["PATH"] = "/nonexistent-empty-dir"
    try:
        r = _detect_one_gadget("/tmp/static.elf", {"static": True, "pie": False})
        assert r is not None and r["available"] is False
    finally:
        os.environ["PATH"] = old
    # static + fake one_gadget on PATH -> integrated into arsenal with absolute offsets note
    fake = tmp_path / "one_gadget"
    fake.write_text('#!/bin/sh\necho "0x4f2a5 0x4f302 0x10a2fc"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    os.environ["PATH"] = str(tmp_path) + os.pathsep + old
    try:
        r = _detect_one_gadget("/tmp/static.elf", {"static": True, "pie": False})
        assert r["available"] is True and r["count"] == 3
        assert r["offsets"][0] == "0x4f2a5"
        assert "ABSOLUTAS" in r["note"]
        # PIE static -> note says offsets are load-base relative
        r2 = _detect_one_gadget("/tmp/static.elf", {"static": True, "pie": True})
        assert "base" in r2["note"].lower()
    finally:
        os.environ["PATH"] = old


def test_caller_tool_runs_when_present(tmp_path):
    # Con una herramienta FALSA en PATH que emite WAT conocido, el camino de ejecucion parsea OK.
    import os
    import stat
    fake = tmp_path / "wasm2wat"
    fake.write_text('#!/bin/sh\necho "(module (func $add (param i32 i32) (result i32)))"\n')
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    old = os.environ.get("PATH", "")
    os.environ["PATH"] = str(tmp_path) + os.pathsep + old
    try:
        from binoracle.workflows.callertools import wat_disassemble
        r = wat_disassemble("/tmp/whatever.wasm")
        assert r["ok"] and r["available"] and r["tool"] == "wasm2wat"
        assert r["functions"] == 1 and "(module" in r["wat"]
    finally:
        os.environ["PATH"] = old


def test_pe_mitigations_decoder():
    from binoracle.workflows.peinspect import decode_mitigations
    m = decode_mitigations(0x0040 | 0x0100 | 0x4000)   # ASLR + DEP + CFG
    assert m["aslr_dynamic_base"] and m["dep_nx"] and m["control_flow_guard"]
    assert not m["no_seh"] and not m["high_entropy_va"]


def test_pe_inspect_on_real_pe_if_present():
    # Bug real encontrado en vivo (pytest-timeout lo atrapo con -300s de limite): la version
    # anterior usaba glob.glob(root/**/*.dll, recursive=True), que recorre el arbol COMPLETO de
    # /usr (y /opt) antes de aplicar el [:50] -- el slice llega demasiado tarde para acotar nada.
    # En un contenedor con /usr lleno (paquetes de Python, docs, locales, r2/angr/docker...) ese
    # recorrido puede tardar minutos o mas; en una suite sin timeout por test, se traga la suite
    # entera en silencio. Ahora para en cuanto encuentra un PE real (es lo unico que necesita:
    # UN candidato para probar inspect_pe contra algo real), con os.walk acotado por numero de
    # directorios visitados en vez de un glob recursivo sin limite.
    import os
    import pytest
    from binoracle.workflows.peinspect import inspect_pe, render_pe
    pe = None
    MAX_DIRS = 4000   # tope duro de directorios visitados, no de resultados: para de verdad
    for root in ("/usr", "/opt"):
        if not os.path.isdir(root):
            continue
        visited = 0
        for dirpath, _dirnames, filenames in os.walk(root, onerror=lambda e: None):
            visited += 1
            if visited > MAX_DIRS:
                break
            for fn in filenames:
                if not fn.lower().endswith((".dll", ".exe")):
                    continue
                r = inspect_pe(os.path.join(dirpath, fn))
                if r.get("is_pe"):
                    pe = r
                    break
            if pe is not None:
                break
        if pe is not None:
            break
    if pe is None:
        pytest.skip("sin PE real en el sistema")
    assert pe["arch"] and isinstance(pe["mitigations"], dict)
    assert pe["sections"] and all("entropy" in s for s in pe["sections"])
    assert "PE" in render_pe(pe)


def test_pe_inspect_non_pe():
    import os
    from binoracle.workflows.peinspect import inspect_pe
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample no compilado")
    r = inspect_pe(binp)
    assert r["ok"] and r["is_pe"] is False


def test_identify_routes_formats():
    # El identificador unificado debe detectar y enrutar cada formato al lector correcto.
    import os
    import sqlite3
    import tempfile
    import zipfile
    import pytest
    from binoracle.workflows.identify import detect_format, identify, render_identify
    made = []
    try:
        dbp = tempfile.mktemp(suffix=".db")
        con = sqlite3.connect(dbp)
        con.execute("CREATE TABLE t(x)")
        con.commit()
        con.close()
        made.append(dbp)
        wp = tempfile.mktemp(suffix=".wasm")
        with open(wp, "wb") as f:
            f.write(b"\x00asm" + (1).to_bytes(4, "little"))
        made.append(wp)
        ap = tempfile.mktemp(suffix=".apk")
        z = zipfile.ZipFile(ap, "w")
        z.writestr("AndroidManifest.xml", b"\x03\x00")
        z.writestr("classes.dex", b"d")
        z.close()
        made.append(ap)
        plp = tempfile.mktemp(suffix=".plist")
        import plistlib
        with open(plp, "wb") as f:
            plistlib.dump({"CFBundleIdentifier": "com.x.y"}, f, fmt=plistlib.FMT_BINARY)
        made.append(plp)
        arp = tempfile.mktemp(suffix=".asar")
        with open(arp, "wb") as f:
            f.write(_build_asar({"package.json": b'{"name":"z","main":"m.js"}'}))
        made.append(arp)
        assert identify(dbp)["routed"] == "sqlite"
        assert identify(wp)["routed"] == "wasm"
        assert identify(ap)["routed"] == "apk"
        assert identify(plp)["routed"] == "plist"
        assert identify(arp)["routed"] == "asar"
        clp = tempfile.mktemp(suffix=".class")
        with open(clp, "wb") as f:
            f.write(_build_class(major=61))
        made.append(clp)
        jrp = tempfile.mktemp(suffix=".jar")
        import zipfile as _zf
        z2 = _zf.ZipFile(jrp, "w")
        z2.writestr("META-INF/MANIFEST.MF", "Main-Class: X\r\n")
        z2.writestr("a/B.class", _build_class("a/B"))
        z2.close()
        made.append(jrp)
        assert identify(clp)["routed"] == "class"
        assert identify(jrp)["routed"] == "jar"
        if os.path.exists("samples/bin/ret2win"):
            r = identify("samples/bin/ret2win")
            assert r["routed"] == "elf" and "mitigacion" in render_identify(r).lower()
        else:
            pytest.skip("sample ELF no compilado")
    finally:
        for p in made:
            try:
                os.remove(p)
            except OSError:
                pass


def test_apk_inspect_on_synthetic_apk():
    import os
    import tempfile
    import zipfile
    from binoracle.workflows.apkinspect import inspect_apk, render_apk
    p = tempfile.mktemp(suffix=".apk")
    z = zipfile.ZipFile(p, "w")
    z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00fakeAXML")
    z.writestr("classes.dex", b"dex\n035\x00")
    z.writestr("classes2.dex", b"dex\n035\x00")
    z.writestr("lib/arm64-v8a/libapp.so", b"FLUTTERSNAP" * 10)
    z.writestr("lib/arm64-v8a/libflutter.so", b"engine")
    z.writestr("META-INF/CERT.RSA", b"cert")
    z.close()
    try:
        r = inspect_apk(p)
        assert r["ok"] and r["is_apk"] and r["has_manifest"]
        assert r["dex"] == ["classes.dex", "classes2.dex"]
        assert "Flutter" in r["frameworks"]
        assert "arm64-v8a" in r["native_abis"]
        assert "arm64-v8a/libapp.so" in r["flutter_snapshots"]
        assert r["signing"]["v1_jar"] == ["META-INF/CERT.RSA"]
        assert "APK" in render_apk(r)
    finally:
        os.remove(p)


def test_apk_extract_native_libs_bridges_to_the_existing_elf_pipeline(tmp_path):
    # Gap real: el analisis de APK solo LISTABA los .so por ABI (inspect_apk), nunca los sacaba
    # a disco -- sin eso no hay forma de apuntar `binoracle hunt`/`cveplan`/`autopwn` (el
    # pipeline de exploiting ELF que binoracle ya tiene) contra una libreria nativa real
    # empaquetada en una app. Un .so dentro de una APK es un ELF normal con la MISMA superficie
    # de corrupcion de memoria que cualquier otro binario (juegos/codecs/JNI a medida son el
    # caso tipico). extract_native_libs() es el puente: saca los .so reales a <out>/<abi>/.
    import os
    import zipfile
    from binoracle.workflows.apkinspect import extract_native_libs

    apk = str(tmp_path / "fake.apk")
    z = zipfile.ZipFile(apk, "w")
    z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00fakeAXML")
    z.writestr("classes.dex", b"dex\n035\x00")
    z.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF" + b"arm64content")
    z.writestr("lib/x86_64/libnative.so", b"\x7fELF" + b"x86content")
    z.close()

    out_dir = str(tmp_path / "extracted")
    paths = extract_native_libs(apk, out_dir)
    assert len(paths) == 2
    assert all(os.path.exists(p) for p in paths)
    arm64_path = next(p for p in paths if "arm64-v8a" in p)
    with open(arm64_path, "rb") as f:
        assert f.read() == b"\x7fELFarm64content"

    # filtrado por ABI: solo extrae ese ABI, no los demas
    out_dir2 = str(tmp_path / "extracted_x86")
    paths2 = extract_native_libs(apk, out_dir2, abi="x86_64")
    assert len(paths2) == 1 and "x86_64" in paths2[0]

    # ABI inexistente: lista vacia, no crashea
    assert extract_native_libs(apk, str(tmp_path / "extracted_none"), abi="mips") == []


def test_apk_inspect_enriches_with_decoded_manifest_when_apktool_available(tmp_path, monkeypatch):
    # Gap found testing this live against InsecureBankv2.apk: `binoracle apk` (the "quick
    # facts" command people reach for first) kept advertising "AndroidManifest.xml is binary:
    # detected but not decoded" as a blanket limitation even when apktool IS installed and
    # `binoracle audit`/androidmanifest.py already decode it perfectly -- confusing for anyone
    # who only runs `apk` and never learns `audit` exists. inspect_apk now opportunistically
    # calls project_mobile_application_graph (same honest degrade-when-absent pattern as
    # everywhere else: apktool missing -> original limitation note, unchanged).
    import os
    import zipfile
    from binoracle.workflows import androidmanifest as AM
    from binoracle.workflows.apkinspect import inspect_apk, render_apk

    p = tmp_path / "demo.apk"
    with zipfile.ZipFile(str(p), "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00fakeAXML")
        z.writestr("classes.dex", b"dex\n035\x00")

    decoded = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">\n'
        ' <uses-permission android:name="android.permission.INTERNET"/>\n'
        ' <application>\n'
        '  <activity android:name=".Main" android:exported="true"/>\n'
        '  <service android:name=".Bg" android:exported="false"/>\n'
        ' </application>\n</manifest>')
    out_dir = tmp_path / "decoded"
    out_dir.mkdir()
    (out_dir / "AndroidManifest.xml").write_text(decoded)
    monkeypatch.setattr(AM, "_apktool_decode", lambda apk, timeout=240: (str(out_dir), None))

    r = inspect_apk(str(p))
    assert r["manifest_package"] == "com.demo"
    assert r["manifest_component_count"] == 2 and r["manifest_exported_count"] == 1
    assert "android.permission.INTERNET" in r["manifest_permissions"]
    assert "apktool" not in r["limitations"][0] or "decodificado" in r["limitations"][0]
    out = render_apk(r)
    assert "com.demo" in out and "exportados: 1" in out


def test_apk_inspect_non_apk():
    import os
    import tempfile
    from binoracle.workflows.apkinspect import inspect_apk
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(b"not a zip at all")
    try:
        r = inspect_apk(p)
        assert r["ok"] and r["is_apk"] is False
    finally:
        os.remove(p)


def test_macho_inspect_on_synthetic_binary():
    import os
    import struct
    import tempfile
    from binoracle.workflows.machoinspect import inspect_macho, render_macho
    e = "<"
    segname = b"__TEXT" + b"\x00" * 10
    seg = (struct.pack(e + "II", 0x19, 72) + segname
           + struct.pack(e + "QQQQiiII", 0x100000000, 0x1000, 0, 0x1000, 5, 5, 0, 0))
    name = b"/usr/lib/libSystem.B.dylib\x00"
    name = name + b"\x00" * ((-len(name)) % 8)
    dcmd = struct.pack(e + "IIIIII", 0x0C, 24 + len(name), 24, 0, 0, 0) + name
    main = struct.pack(e + "IIQQ", 0x80000028, 24, 0x1230, 0)
    cmds = seg + dcmd + main
    hdr = struct.pack(e + "IiiIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 3, len(cmds), 0x200000, 0)
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(hdr + cmds)
    try:
        r = inspect_macho(p)
        assert r["ok"] and r["is_macho"] and not r["fat"]
        im = r["images"][0]
        assert im["arch"] == "x86_64" and im["filetype"] == "EXECUTE" and im["pie"] is True
        assert im["dylibs"] == ["/usr/lib/libSystem.B.dylib"]
        assert any(s["name"] == "__TEXT" and s["perms"] == "r-x" for s in im["segments"])
        assert im["entry"] == 0x1230
        assert "Mach-O" in render_macho(r)
    finally:
        os.remove(p)


def test_macho_inspect_non_macho():
    import os
    from binoracle.workflows.machoinspect import inspect_macho
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample no compilado")
    r = inspect_macho(binp)
    assert r["ok"] and r["is_macho"] is False


def test_dotnet_metadata_parser_on_synthetic_root():
    # Parsea un metadata root BSJB sintetico: version, streams, conteos de tablas y nombres.
    import struct
    from binoracle.workflows.dotnetinspect import parse_metadata
    ver = b"v4.0.30319\x00"
    ver = ver + b"\x00" * (((len(ver) + 3) & ~3) - len(ver))
    valid = (1 << 0) | (1 << 6)  # Module, MethodDef
    tilde = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0) + struct.pack("<II", 1, 3)
    strings = b"\x00MyModule\x00Main\x00Program\x00"
    head = struct.pack("<IHHI", 0x424A5342, 1, 1, 0) + struct.pack("<I", len(ver)) + ver
    head += struct.pack("<H", 0) + struct.pack("<H", 2)
    sh1 = b"#~\x00\x00"
    sh2 = b"#Strings\x00\x00\x00\x00"
    hdr_len = len(head) + 8 + len(sh1) + 8 + len(sh2)
    off_t = hdr_len
    off_s = off_t + len(tilde)
    blob = (head + struct.pack("<II", off_t, len(tilde)) + sh1
            + struct.pack("<II", off_s, len(strings)) + sh2 + tilde + strings)
    r = parse_metadata(blob)
    assert r["version"] == "v4.0.30319"
    assert r["streams"] == ["#~", "#Strings"]
    assert r["tables"] == {"Module": 1, "MethodDef": 3}
    assert r["string_names"] == ["MyModule", "Main", "Program"]


def test_dotnet_metadata_parser_extracts_us_heap_string_literals():
    # Gap found testing this live against a real CTF .NET assembly (RaRCTF 2021's Dotty.exe):
    # its entire puzzle is a hardcoded string LITERAL (a Morse+Base32-encoded flag), readable
    # directly from the #US heap -- but parse_metadata only read #Strings (metadata NAMES:
    # types/methods/fields), never #US (the actual ldstr literals: connection strings,
    # passwords, embedded flags...). `binoracle dotnet` reported nothing beyond type/method
    # names for Dotty.exe, forcing a fallback to a raw-file strings scan to find its own puzzle
    # string -- defeating the point of a .NET-aware inspector. parse_metadata now also reads
    # #US (same synthetic-root style as the existing test, extended with a #US stream).
    import struct
    from binoracle.workflows.dotnetinspect import parse_metadata
    ver = b"v4.0.30319\x00"
    ver = ver + b"\x00" * (((len(ver) + 3) & ~3) - len(ver))
    valid = (1 << 0) | (1 << 6)
    tilde = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0) + struct.pack("<II", 1, 3)
    strings = b"\x00MyModule\x00Main\x00Program\x00"
    us_text = "Hello, secret flag!"
    us = b"\x00" + (len(us_text) * 2 + 1).to_bytes(1, "little") + us_text.encode("utf-16-le") + b"\x00"
    head = struct.pack("<IHHI", 0x424A5342, 1, 1, 0) + struct.pack("<I", len(ver)) + ver
    head += struct.pack("<H", 0) + struct.pack("<H", 3)
    sh1, sh2, sh3 = b"#~\x00\x00", b"#Strings\x00\x00\x00\x00", b"#US\x00"
    hdr_len = len(head) + 8 + len(sh1) + 8 + len(sh2) + 8 + len(sh3)
    off_t = hdr_len
    off_s = off_t + len(tilde)
    off_u = off_s + len(strings)
    blob = (head + struct.pack("<II", off_t, len(tilde)) + sh1
            + struct.pack("<II", off_s, len(strings)) + sh2
            + struct.pack("<II", off_u, len(us)) + sh3
            + tilde + strings + us)
    r = parse_metadata(blob)
    assert any("Hello, secret flag!" in s for s in r.get("user_strings", [])), r.get("user_strings")


def test_dotnet_inspect_finds_real_ctf_user_string_in_real_dotnet_assembly():
    # Same gap, against the real binary. External (RaRCTF 2021's Dotty.exe, via the
    # Kasimir123/CTFWriteUps mirror) -- not committed to this repo; skips cleanly if absent.
    import os
    import pytest
    from binoracle.workflows.dotnetinspect import inspect_dotnet
    binp = ("/home/user/kasimir123/ctfwriteups/2021-08-RaRCTF/Dotty/Original-Files/Dotty.exe")
    if not os.path.exists(binp):
        pytest.skip("binario externo 'Dotty.exe' (RaRCTF 2021, via CTFWriteUps) no disponible")
    r = inspect_dotnet(binp)
    assert r["ok"] and r.get("is_dotnet")
    assert any(s.startswith("-|....|.|/") for s in r.get("user_strings", []))


def test_dotnet_inspect_non_pe():
    import os
    from binoracle.workflows.dotnetinspect import inspect_dotnet, render_dotnet
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample no compilado")
    r = inspect_dotnet(binp)
    assert r["ok"] and r.get("is_dotnet") is False
    assert isinstance(render_dotnet(r), str)


def test_har_inspect_requests_and_secrets():
    import json
    import os
    import tempfile
    from binoracle.workflows.harinspect import inspect_har, render_har
    har = {"log": {"entries": [
        {"request": {"method": "GET", "url": "https://api.example.com/v1?api_key=SECRETKEY123456",
                     "headers": [{"name": "Authorization", "value": "Bearer abcdef0123456789"}]},
         "response": {"status": 200, "content": {"mimeType": "application/json", "size": 10}}},
        {"request": {"method": "POST", "url": "https://api.example.com/login", "headers": [],
                     "postData": {"text": "user=admin&password=hunter2"}},
         "response": {"status": 302, "content": {"mimeType": "text/html", "size": 0}}},
    ]}}
    p = tempfile.mktemp(suffix=".har")
    with open(p, "w") as f:
        json.dump(har, f)
    try:
        r = inspect_har(p)
        assert r["ok"] and r["is_har"] and r["entry_count"] == 2
        assert r["hosts"].get("api.example.com") == 2
        assert r["methods"] == {"GET": 1, "POST": 1}
        kinds = {s["kind"] for s in r["secrets"]}
        assert "api-key-param" in kinds and "authorization-header" in kinds
        assert "HAR" in render_har(r)
    finally:
        os.remove(p)


def test_plist_inspect_bundle_keys_and_privacy():
    import os
    import plistlib
    import tempfile
    from binoracle.workflows.plistinspect import inspect_plist, render_plist
    doc = {
        "CFBundleIdentifier": "com.example.app",
        "CFBundleExecutable": "ExampleApp",
        "CFBundleShortVersionString": "1.2.3",
        "MinimumOSVersion": "15.0",
        "NSCameraUsageDescription": "We need the camera to scan QR codes",
        "NSLocationWhenInUseUsageDescription": "To show nearby stores",
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["exampleapp", "exapp"]}],
    }
    for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
        p = tempfile.mktemp(suffix=".plist")
        with open(p, "wb") as f:
            plistlib.dump(doc, f, fmt=fmt)
        try:
            r = inspect_plist(p)
            assert r["ok"] and r["is_plist"]
            assert r["bundle_id"] == "com.example.app"
            assert r["executable"] == "ExampleApp"
            assert r["version"] == "1.2.3"
            assert set(r["url_schemes"]) == {"exampleapp", "exapp"}
            usage = r["usage_descriptions"]
            assert "NSCameraUsageDescription" in usage
            assert "NSLocationWhenInUseUsageDescription" in usage
            out = render_plist(r)
            assert "com.example.app" in out and "privacidad" in out.lower()
        finally:
            os.remove(p)


def _mkraw(opcodes):
    # shape of a radare2 /Rj gadget entry
    return {"opcodes": [{"offset": 0x1000 + i, "opcode": t, "type": ty}
                        for i, (t, ty) in enumerate(opcodes)]}


def test_classify_gadget_kinds():
    from binoracle.workflows.chainanalyzer import _classify
    # pop rdi ; ret
    g = _classify(_mkraw([("pop rdi", "pop"), ("ret", "ret")]))
    assert g.kind == "pop" and "rdi" in g.sets and g.stack_delta == 16
    # syscall gadget
    gs = _classify(_mkraw([("syscall", "syscall")]))
    assert gs.kind == "syscall"
    # write-what-where: mov qword [rdi], rax ; ret
    gw = _classify(_mkraw([("mov qword [rdi], rax", "mov"), ("ret", "ret")]))
    assert gw.kind == "write" and gw.mem_write and "[rdi]" in gw.mem_write
    # reg-to-reg move: mov rsi, rax ; ret
    gm = _classify(_mkraw([("mov rsi, rax", "mov"), ("ret", "ret")]))
    assert gm.kind == "move" and "rsi<-rax" in gm.moves
    # pivot via xchg rsp
    gp = _classify(_mkraw([("xchg rsp, rax", "mov"), ("ret", "ret")]))
    assert gp.kind == "pivot"
    # dirty gadget (jmp) rejected
    assert _classify(_mkraw([("jmp rax", "ujmp")])) is None


def test_render_arsenal_surface():
    from binoracle.workflows.chainanalyzer import render_arsenal
    # not applicable (non-ELF)
    assert "no aplicable" in render_arsenal({"ok": True, "applicable": False,
                                             "note": "binario pe no aplicable"}).lower()
    # a populated arsenal renders every section
    r = {"ok": True, "applicable": True, "arch": "x86_64", "static": True, "pie": False,
         "arsenal": {
             "total_gadgets": 9,
             "arg_regs": {"rdi": {"addr": "0x401000", "text": "pop rdi; ret", "delta": 16, "clobbers": []},
                          "rsi": {"addr": "0x401010", "text": "pop rsi; ret", "delta": 16, "clobbers": ["r15"]}},
             "syscall": {"addr": "0x401100", "text": "syscall"},
             "pivot": {"addr": "0x401200", "text": "leave; ret"},
             "write": {"addr": "0x401300", "mem_write": "mov [rdi], rax"},
             "moves": [{"move": "rdx<-rax", "addr": "0x401400", "text": "mov rdx, rax; ret"}],
             "execve_coverage": {"have": ["rdi", "rsi"], "need": ["rdi", "rsi", "rdx", "rax"],
                                 "complete": False},
             "ret2csu": {"gadget1": "0x4011ba", "gadget2": "0x4011a0", "complete": True},
             "one_gadget": {"available": True, "count": 2, "offsets": ["0x4f2a5", "0x10a2fc"],
                            "note": "absolutas", "constraints": "precondiciones"},
         }}
    out = render_arsenal(r)
    for needle in ("RDI", "pop rdi; ret", "syscall", "write-what-where", "rdx<-rax",
                   "ret2csu", "__libc_csu_init", "one_gadget", "0x4f2a5", "parcial"):
        assert needle in out, needle


def test_execve_arsenal_fallback_notes():
    from binoracle.workflows.chainanalyzer import _execve_arsenal_notes
    # no missing args, empty arsenal -> no notes
    assert _execve_arsenal_notes([], {}) == []
    # missing rsi/rdx + complete ret2csu -> a grounded alternative note mentioning ret2csu
    ars = {"ret2csu": {"gadget1": "0x401190", "gadget2": "0x4011a0", "complete": True}}
    notes = _execve_arsenal_notes(["rsi", "rdx"], ars)
    assert notes and "ret2csu" in notes[0][0] and "__libc_csu_init" in notes[0][1]
    # ret2csu only helps when args are actually missing
    assert _execve_arsenal_notes([], ars) == []
    # one_gadget available -> a shortcut note with the offsets, independent of missing args
    ars2 = {"one_gadget": {"available": True, "count": 2, "offsets": ["0x4f2a5", "0x10a2fc"]}}
    n2 = _execve_arsenal_notes([], ars2)
    assert n2 and "one_gadget" in n2[0][1] and "0x4f2a5" in n2[0][0]
    # unavailable one_gadget -> no shortcut note
    assert _execve_arsenal_notes([], {"one_gadget": {"available": False}}) == []


def test_parse_ret2csu_gadgets():
    from binoracle.workflows.chainanalyzer import _parse_csu
    # synthetic r2 `pdf` of a classic __libc_csu_init tail
    disasm = """
/ (fcn) sym.__libc_csu_init 101
|   0x00401190      4157           push r15
|   0x00401192      4989ff         mov r15, rdi
|   0x004011a0      4c89fa         mov rdx, r15
|   0x004011a3      4c89f6         mov rsi, r14
|   0x004011a6      4489ef         mov edi, r13d
|   0x004011a9      41ff14dc       call qword [r12 + rbx*8]
|   0x004011b6      4883c408       add rsp, 8
|   0x004011ba      5b             pop rbx
|   0x004011bb      5d             pop rbp
|   0x004011bc      415c           pop r12
|   0x004011be      415d           pop r13
|   0x004011c0      415e           pop r14
|   0x004011c2      415f           pop r15
|   0x004011c4      c3             ret
"""
    r = _parse_csu(disasm)
    assert r is not None
    assert r["gadget2"] == hex(0x004011a0)
    assert r["gadget1"] == hex(0x004011ba)
    assert r["complete"] is True
    # a function with no csu shape -> None
    assert _parse_csu("0x401000  90  nop\n0x401001  c3  ret\n") is None


def test_ret2libc_32bit_uses_stack_args():
    import os
    import pytest
    if not os.path.exists("samples/bin/ret2win32"):
        pytest.skip("sample 32-bit no compilado")
    from binoracle.workflows.chainanalyzer import analyze_chains
    an = analyze_chains("samples/bin/ret2win32", None, verify=False, lang="es")
    assert an.arch.endswith("32")
    r2l = [c for c in an.chains if c.name == "ret2libc system"]
    assert r2l, "falta la cadena ret2libc en 32-bit"
    c = r2l[0]
    # cdecl: argumentos en la pila -> NO requiere gadget pop de registro
    assert c.regs_needed == []
    assert not any("pop rdi" in req for req in c.requirements)
    assert any("cdecl" in x.lower() for x in c.constraints)
    # execve chain for the same binary must be the 32-bit int 0x80 variant
    ex = [c for c in an.chains if c.name == "execve syscall"][0]
    assert any("int 0x80" in req for req in ex.requirements)
    assert any("pop eax" in req for req in ex.requirements)


def test_build_arsenal_32bit():
    from binoracle.workflows.chainanalyzer import _classify, _build_arsenal
    def mk(ops):
        return {"opcodes": [{"offset": 0x8048000 + i, "opcode": t, "type": ty}
                            for i, (t, ty) in enumerate(ops)]}
    # x86-32 syscall arsenal: pop ebx/ecx/edx/eax + int 0x80
    gadgets = [
        _classify(mk([("pop ebx", "pop"), ("ret", "ret")])),
        _classify(mk([("pop ecx", "pop"), ("ret", "ret")])),
        _classify(mk([("pop edx", "pop"), ("ret", "ret")])),
        _classify(mk([("pop eax", "pop"), ("ret", "ret")])),
        _classify(mk([("int 0x80", "swi")])),
    ]
    ars = _build_arsenal(gadgets, bits=32)
    assert ars["bits"] == 32
    assert set(ars["arg_regs"]).issuperset({"ebx", "ecx", "edx", "eax"})
    assert ars["syscall"] is not None                  # int 0x80 counts as the syscall gadget
    cov = ars["execve_coverage"]
    assert cov["need"] == ["ebx", "ecx", "edx", "eax"]
    assert cov["complete"] is True
    # int 0x80 classified as a syscall-kind gadget
    gi = _classify(mk([("int 0x80", "swi")]))
    assert gi.kind == "syscall"


def test_build_arsenal_execve_coverage():
    from binoracle.workflows.chainanalyzer import _classify, _build_arsenal
    gadgets = [
        _classify(_mkraw([("pop rdi", "pop"), ("ret", "ret")])),
        _classify(_mkraw([("pop rsi", "pop"), ("ret", "ret")])),
        _classify(_mkraw([("pop rdx", "pop"), ("ret", "ret")])),
        _classify(_mkraw([("pop rax", "pop"), ("ret", "ret")])),
        _classify(_mkraw([("syscall", "syscall")])),
        _classify(_mkraw([("mov qword [rdi], rsi", "mov"), ("ret", "ret")])),
    ]
    ars = _build_arsenal(gadgets)
    assert ars["total_gadgets"] == 6
    assert ars["execve_coverage"]["complete"] is True
    assert ars["syscall"] and ars["write"]
    assert set(ars["arg_regs"]).issuperset({"rdi", "rsi", "rdx", "rax"})
    # drop syscall -> coverage incomplete
    ars2 = _build_arsenal(gadgets[:4])
    assert ars2["execve_coverage"]["complete"] is False


def _build_class(this_name="com/example/Main", super_name="java/lang/Object", major=52):
    # constant pool: 1=Utf8(this), 2=Class->1, 3=Utf8(super), 4=Class->3
    def utf8(s):
        b = s.encode("utf-8")
        return bytes([1]) + len(b).to_bytes(2, "big") + b
    cp = bytearray()
    cp += utf8(this_name)                     # idx 1
    cp += bytes([7]) + (1).to_bytes(2, "big")  # idx 2 Class -> 1
    cp += utf8(super_name)                    # idx 3
    cp += bytes([7]) + (3).to_bytes(2, "big")  # idx 4 Class -> 3
    out = bytearray(b"\xca\xfe\xba\xbe")
    out += (0).to_bytes(2, "big")             # minor
    out += major.to_bytes(2, "big")           # major
    out += (5).to_bytes(2, "big")             # cp_count = 5 (entries 1..4)
    out += cp
    out += (0x0021).to_bytes(2, "big")        # access_flags
    out += (2).to_bytes(2, "big")             # this_class -> cp[2]
    out += (4).to_bytes(2, "big")             # super_class -> cp[4]
    out += (0).to_bytes(2, "big")             # interfaces_count
    out += (0).to_bytes(2, "big")             # fields_count
    out += (0).to_bytes(2, "big")             # methods_count
    out += (0).to_bytes(2, "big")             # attributes_count
    return bytes(out)


def test_java_standalone_class():
    import os
    import tempfile
    from binoracle.workflows.jarinspect import inspect_jar, render_jar
    p = tempfile.mktemp(suffix=".class")
    with open(p, "wb") as f:
        f.write(_build_class(major=61))       # Java 17
    try:
        r = inspect_jar(p)
        assert r["ok"] and r["kind"] == "class"
        assert r["major"] == 61 and r["java_version"] == "17"
        assert r["this_class"] == "com/example/Main"
        assert r["super_class"] == "java/lang/Object"
        assert "17" in render_jar(r)
    finally:
        os.remove(p)


def test_java_jar_manifest_and_classes():
    import os
    import tempfile
    import zipfile
    from binoracle.workflows.jarinspect import inspect_jar, render_jar
    p = tempfile.mktemp(suffix=".jar")
    z = zipfile.ZipFile(p, "w")
    z.writestr("META-INF/MANIFEST.MF",
               "Manifest-Version: 1.0\r\nMain-Class: com.example.App\r\nCreated-By: test\r\n")
    z.writestr("com/example/App.class", _build_class("com/example/App", major=52))
    z.writestr("org/springframework/boot/Boot.class", _build_class("org/springframework/boot/Boot"))
    z.close()
    try:
        r = inspect_jar(p)
        assert r["ok"] and r["kind"] == "jar"
        assert r["main_class"] == "com.example.App"
        assert r["class_count"] == 2
        assert "Spring" in r["frameworks"]
        assert r["bytecode"]["java_version"] in ("8", "17")
        out = render_jar(r)
        assert "com.example.App" in out and "Spring" in out
    finally:
        os.remove(p)


def test_ioc_scan_finds_secrets_and_urls():
    import os
    import tempfile
    from binoracle.workflows.iocscan import scan_iocs, render_iocs
    blob = (b"\x00\x01binary prefix\x00"
            b"connect https://api.example.com/v1/users please\x00"
            b"AKIAIOSFODNN7EXAMPLE\x00"
            b"token=ghp_" + b"A1b2C3d4E5f6G7h8I9j0" * 2 + b"\x00"
            b"contact admin@example.com for help\x00"
            b"server at 203.0.113.42 listening\x00"
            b"-----BEGIN RSA PRIVATE KEY-----\x00"
            b"\xff\xfe random tail \x00")
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(blob)
    try:
        r = scan_iocs(p)
        assert r["ok"], r
        f = r["findings"]
        assert any("api.example.com" in u for u in f.get("url", []))
        assert f.get("aws-access-key") and f["aws-access-key"][0].startswith("AKIAIOSFOD")
        assert f.get("github-token")
        assert any("admin@example.com" in e for e in f.get("email", []))
        assert "203.0.113.42" in f.get("ipv4", [])
        assert f.get("private-key-pem")
        assert "api.example.com" in r["hosts"]
        assert "aws-access-key" in r["secret_kinds"]
        out = render_iocs(r)
        assert "IOC" in out and "aws-access-key" in out
    finally:
        os.remove(p)


def test_ioc_scan_finds_ctf_flag_both_prefixed_and_bare():
    # Gap real encontrado probando esto en vivo contra un binario real de una CTF (ShadowCTF 2021,
    # el crackme "Intro" -- no un fixture sintetico): su flag ("{steppingstone}") esta a la vista
    # entre sus strings (el writeup oficial lo resuelve solo con `strings`), pero este escaner
    # -- pensado para credenciales REALES (AWS/Stripe/GitHub...) -- no tenia ningun patron para
    # el formato de flag CTF mas comun (`nombre{...}` o un `{...}` suelto), asi que reportaba "sin
    # credenciales detectadas" en un binario cuyo reto ENTERO era esa flag en .rodata. Prueba las
    # dos formas (con prefijo tipo competicion, y suelta sin prefijo) y un control negativo
    # (`if (x) { do(); }`-like) para confirmar que no traga codigo/JSON con llaves.
    import os
    import tempfile
    from binoracle.workflows.iocscan import scan_iocs, render_iocs
    blob = (b"\x00\x01binary prefix\x00"
            b"you need patience to get the flag.\x00"
            b"{steppingstone}\x00"
            b"rarctf{3v3ry_s1ngl3_b4by_r3v_ch4ll3ng3}\x00"
            b"if (x) { do_something(); }\x00"
            b"%s{%d}\x00"
            b"\xff\xfe random tail \x00")
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(blob)
    try:
        r = scan_iocs(p)
        assert r["ok"], r
        flags = r["findings"].get("ctf-flag") or []
        assert "{steppingstone}" in flags
        assert "rarctf{3v3ry_s1ngl3_b4by_r3v_ch4ll3ng3}" in flags
        assert not any("do_something" in fl for fl in flags)
        assert not any("%s" in fl for fl in flags)
        assert "ctf-flag" not in r["secret_kinds"], "una flag no es un secreto a remediar"
        out = render_iocs(r)
        assert "{steppingstone}" in out and "posible(s) flag CTF" in out
    finally:
        os.remove(p)


def test_ioc_scan_finds_real_ctf_flag_in_real_shadowctf_binary():
    # Mismo hallazgo que el test anterior, pero contra el binario real (no un blob sintetico):
    # el crackme "Intro" de ShadowCTF 2021. Confirma el camino COMPLETO -- extraccion real de
    # strings (ASCII/UTF-16LE) de un ELF de verdad, no solo el patron sobre un blob construido a
    # mano. Este binario NO se commitea a este repo (de terceros, via el mirror de writeups
    # github.com/Kasimir123/CTFWriteUps) -- la prueba se salta limpiamente si no esta presente.
    import os
    import pytest
    from binoracle.workflows.iocscan import scan_iocs
    binp = ("/home/user/kasimir123/ctfwriteups/2021-01-ShadowCTF/Warm-up-rev/"
            "Original-Files/Intro")
    if not os.path.exists(binp):
        pytest.skip("binario externo 'Intro' (ShadowCTF 2021, via CTFWriteUps) no disponible")
    r = scan_iocs(binp)
    assert r["ok"], r
    assert "{steppingstone}" in (r["findings"].get("ctf-flag") or [])


def test_ioc_scan_expands_zip_to_find_secrets_invisible_in_raw_compressed_bytes():
    # Gap real encontrado probando esto en vivo contra una app Android deliberadamente vulnerable
    # de verdad (OWASP InsecureBankv2, no un fixture sintetico): MobSF encontro ~24 strings de
    # alta entropia (claves/IVs AES en base64) en su APK, pero `binoracle secrets` sobre el .apk
    # crudo no encontraba NADA util -- solo ruido de la tabla de nombres de fichero del ZIP
    # (res/layout/...), porque el contenido real esta DEFLATE-comprimido dentro del ZIP y una
    # extraccion de strings plana nunca lo ve. Ademas, una primera version de este fix anadia el
    # contenido descomprimido DESPUES de los bytes crudos del ZIP, asi que el ruido estructurado
    # del propio ZIP (que aparece primero) llenaba el cupo de 30 del bucket de alta entropia antes
    # de llegar al contenido real -- de ahi el ranking por entropia al final en vez de cortar por
    # orden de aparicion. Este test usa un ZIP sintetico (un secreto de alta entropia DENTRO de un
    # fichero comprimido, mas ruido estructurado tipo-ZIP que iria primero en el orden de bytes)
    # para fijar el comportamiento sin depender del fichero externo.
    import os
    import tempfile
    import zipfile
    from binoracle.workflows.iocscan import scan_iocs

    secret = "Zm9vYmFyMTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6QUJDREVGRw=="
    p = tempfile.mktemp(suffix=".apk")
    with zipfile.ZipFile(p, "w", compression=zipfile.ZIP_DEFLATED) as z:
        # ruido repetitivo tipo tabla-de-recursos (compresible, de entropia moderada, para que
        # el ZIP comprimido tenga algo de contenido ademas del secreto)
        z.writestr("res/layout/activity_main.xml", "res/layout/" * 50)
        z.writestr("assets/secret.b64", secret)
    try:
        raw = open(p, "rb").read()
        assert secret.encode() not in raw, "el secreto debe estar comprimido, no visible crudo"
        r = scan_iocs(p)
        assert r["ok"], r
        he = [h["evidence"] for h in r.get("high_entropy", [])]
        assert any(secret[:10] in e for e in he), he
    finally:
        os.remove(p)


def test_ioc_scan_finds_real_secrets_in_real_vulnerable_apk():
    # Mismo hallazgo que el test anterior, contra el APK real (OWASP InsecureBankv2, via
    # github.com/dineshshetty/Android-InsecureBankv2 -- no se commitea a este repo, de terceros).
    # Confirma el camino completo: expansion real de un ZIP/APK real, no solo del sintetico.
    import os
    import pytest
    from binoracle.workflows.iocscan import scan_iocs
    apk = "/home/user/dineshshetty/android-insecurebankv2/InsecureBankv2.apk"
    if not os.path.exists(apk):
        pytest.skip("APK externo 'InsecureBankv2.apk' no disponible")
    r = scan_iocs(apk)
    assert r["ok"], r
    he = [h["evidence"] for h in r.get("high_entropy", [])]
    # mismas claves base64 que MobSF reporta de forma independiente para este APK real
    assert any("3oIDJEetf" in e or "Fych2TPIS" in e or "2RUillTqy" in e for e in he), he


def test_ioc_scan_utf16_strings():
    import os
    import tempfile
    from binoracle.workflows.iocscan import scan_iocs
    # UTF-16LE encoded URL (common in Windows PE resources)
    u = "https://evil.example.net/beacon".encode("utf-16-le")
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(b"MZ\x00\x00" + u + b"\x00\x00")
    try:
        r = scan_iocs(p)
        assert r["ok"]
        assert any("evil.example.net" in x for x in r["findings"].get("url", []))
    finally:
        os.remove(p)


def _build_asar(tree_files):
    """Build a minimal real ASAR archive in memory. tree_files: {path: bytes}."""
    import json as _json
    # lay out file data, recording offsets; build a nested header tree
    data = bytearray()
    root = {"files": {}}
    for path, content in tree_files.items():
        off = len(data)
        data += content
        node = root
        parts = path.split("/")
        for p in parts[:-1]:
            node = node["files"].setdefault(p, {"files": {}})
        node["files"][parts[-1]] = {"size": len(content), "offset": str(off)}
    header_str = _json.dumps(root).encode("utf-8")
    str_len = len(header_str)
    pad = (-(4 + str_len)) % 4
    payload = str_len.to_bytes(4, "little") + header_str + b"\x00" * pad
    payload_len = len(payload)
    header_size = 4 + payload_len
    out = bytearray()
    out += (4).to_bytes(4, "little")             # pickle1 payload len
    out += header_size.to_bytes(4, "little")     # size of pickle2 buffer
    out += payload_len.to_bytes(4, "little")     # pickle2 payload len
    out += payload                               # str_len + json + pad
    out += data                                  # file data region
    return bytes(out)


def test_asar_inspect_tree_and_package():
    import os
    import json as _json
    import tempfile
    from binoracle.workflows.asarinspect import inspect_asar, render_asar
    pkg = _json.dumps({"name": "myapp", "version": "2.0.1", "main": "main.js",
                       "dependencies": {"electron-store": "^8.0.0", "axios": "^1.0.0"}}).encode()
    asar = _build_asar({
        "package.json": pkg,
        "main.js": b"require('./lib/x')\n",
        "lib/x.js": b"module.exports = 1\n",
        "node_modules/axios/index.js": b"// axios\n",
    })
    p = tempfile.mktemp(suffix=".asar")
    with open(p, "wb") as f:
        f.write(asar)
    try:
        r = inspect_asar(p)
        assert r["ok"] and r["is_asar"], r
        assert r["file_count"] == 4
        assert r["package"]["name"] == "myapp"
        assert r["package"]["version"] == "2.0.1"
        assert r["entry_point"] == "main.js"
        assert "axios" in r["package"]["dependencies"]
        assert r["js_count"] == 3
        assert "axios" in r["node_modules"]
        out = render_asar(r)
        assert "myapp" in out and "main.js" in out
    finally:
        os.remove(p)


def test_asar_inspect_non_asar():
    import os
    import tempfile
    from binoracle.workflows.asarinspect import inspect_asar
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(b"\x00\x01\x02\x03 this is not an asar archive at all")
    try:
        r = inspect_asar(p)
        assert r["ok"] and r["is_asar"] is False
    finally:
        os.remove(p)


def test_plist_inspect_non_plist():
    import os
    import tempfile
    from binoracle.workflows.plistinspect import inspect_plist
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(b"not a plist at all")
    try:
        r = inspect_plist(p)
        assert r["ok"] and r["is_plist"] is False
    finally:
        os.remove(p)


def test_har_inspect_non_har():
    import os
    import tempfile
    from binoracle.workflows.harinspect import inspect_har
    p = tempfile.mktemp()
    with open(p, "w") as f:
        f.write('{"not":"a har"}')
    try:
        r = inspect_har(p)
        assert r["ok"] and r["is_har"] is False
    finally:
        os.remove(p)


def test_sqlite_inspect_reads_schema_readonly():
    import os
    import sqlite3
    import tempfile
    from binoracle.workflows.sqliteinspect import inspect_sqlite, render_sqlite
    p = tempfile.mktemp(suffix=".db")
    con = sqlite3.connect(p)
    c = con.cursor()
    c.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT NOT NULL, pw TEXT)")
    c.execute("CREATE INDEX idx_name ON users(name)")
    c.execute('CREATE VIEW admins AS SELECT * FROM users')
    c.execute("CREATE TRIGGER t_ins AFTER INSERT ON users BEGIN SELECT 1; END")
    c.executemany("INSERT INTO users(name,pw) VALUES(?,?)", [("admin", "s3cr3t"), ("bob", "x")])
    con.commit()
    con.close()
    try:
        r = inspect_sqlite(p)
        assert r["ok"] and r["is_sqlite"]
        users = [t for t in r["tables"] if t["name"] == "users"]
        assert users and users[0]["row_count"] == 2
        cols = {c["name"]: c for c in users[0]["columns"]}
        assert cols["id"]["pk"] and cols["name"]["notnull"]
        assert users[0]["sample"] and users[0]["sample"][0]["name"] == "admin"
        assert any(v["name"] == "admins" for v in r["views"])
        assert any(t["name"] == "t_ins" for t in r["triggers"])
        assert r["indexes"]
        assert "SQLite" in render_sqlite(r)
    finally:
        os.remove(p)


def test_sqlite_inspect_non_sqlite():
    import os
    import tempfile
    from binoracle.workflows.sqliteinspect import inspect_sqlite
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(b"not a database")
    try:
        r = inspect_sqlite(p)
        assert r["ok"] and r["is_sqlite"] is False
    finally:
        os.remove(p)


def test_evm_inspect_selectors_and_metadata():
    import os
    import tempfile
    from binoracle.workflows.evminspect import inspect_evm, render_evm
    code = bytes.fromhex("63" + "70a08231" + "14" + "63" + "a9059cbb" + "14" + "f1")  # 2 sel + CALL
    cbor = (bytes.fromhex("a2") + b"\x64ipfs" + bytes.fromhex("42") + bytes.fromhex("1220")
            + b"\x64solc" + bytes.fromhex("43") + bytes.fromhex("000812"))
    blob = code + cbor + len(cbor).to_bytes(2, "big")
    p = tempfile.mktemp(suffix=".evm")
    try:
        with open(p, "wb") as f:
            f.write(blob)
        r = inspect_evm(p)
        assert r["ok"] and r["is_evm"]
        assert r["selectors"] == ["0x70a08231", "0xa9059cbb"]
        assert r["opcodes"].get("CALL") == 1
        assert r["metadata"]["solc"] == "0.8.18" and r["metadata"]["ipfs"] == "1220"
        assert "EVM" in render_evm(r)
        # hex-text input path
        p2 = tempfile.mktemp()
        with open(p2, "w") as f:
            f.write("0x" + blob.hex())
        try:
            assert inspect_evm(p2)["selectors"] == ["0x70a08231", "0xa9059cbb"]
        finally:
            os.remove(p2)
    finally:
        os.remove(p)


def test_wasm_inspect_parses_synthetic_module():
    # Parser WASM sobre un modulo minimo hecho a mano (sin WABT): type (i32,i32)->i32, un import
    # env.print y un export 'add'.
    import tempfile, os
    from binoracle.workflows.wasminspect import inspect_wasm, render_wasm

    def leb(n):
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            out.append(b | (0x80 if n else 0))
            if not n:
                return bytes(out)

    def sec(sid, payload):
        return bytes([sid]) + leb(len(payload)) + payload

    def nm(s):
        return leb(len(s)) + s.encode()

    mod = (b"\x00asm" + (1).to_bytes(4, "little")
           + sec(1, leb(1) + b"\x60" + leb(2) + b"\x7f\x7f" + leb(1) + b"\x7f")
           + sec(2, leb(1) + nm("env") + nm("print") + b"\x00" + leb(0))
           + sec(3, leb(1) + leb(0))
           + sec(7, leb(1) + nm("add") + b"\x00" + leb(0)))
    p = tempfile.mktemp(suffix=".wasm")
    try:
        with open(p, "wb") as f:
            f.write(mod)
        r = inspect_wasm(p)
        assert r["ok"] and r["is_wasm"] and r["version"] == 1
        assert [s["name"] for s in r["sections"]] == ["type", "import", "function", "export"]
        assert r["types"] == [{"params": ["i32", "i32"], "results": ["i32"]}]
        assert r["imports"] == [{"module": "env", "name": "print", "kind": "func"}]
        assert r["exports"] == [{"name": "add", "kind": "func"}]
        assert r["counts"]["function"] == 1
        assert "WAT" in render_wasm(r) or "WABT" in render_wasm(r)
    finally:
        try:
            os.remove(p)
        except OSError:
            pass


def test_wasm_inspect_non_wasm():
    from binoracle.workflows.wasminspect import inspect_wasm
    import tempfile, os
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(b"\x7fELFnot wasm")
    try:
        r = inspect_wasm(p)
        assert r["ok"] and r["is_wasm"] is False
    finally:
        os.remove(p)


def test_elf_layout_mitigations_match_known_samples():
    # El layout ELF debe derivar correctamente las mitigaciones de samples conocidos.
    import os
    import pytest
    from binoracle.workflows.elflayout import inspect_elf, render_elf
    checks = {
        "ret2win": {"position_independent": False, "nx": True, "stack_canary": False, "relro": "Partial"},
        "canary": {"position_independent": False, "stack_canary": True},
        "fmtstring_pie": {"position_independent": True, "relro": "Full"},
    }
    ran = 0
    for name, want in checks.items():
        p = "samples/bin/" + name
        if not os.path.exists(p):
            continue
        ran += 1
        r = inspect_elf(p)
        assert r["ok"] and r["is_elf"]
        m = r["mitigations"]
        for k, v in want.items():
            assert m[k] == v, f"{name}: {k}={m[k]} != {v}"
        assert isinstance(render_elf(r), str) and "mitigacion" in render_elf(r).lower()
    if ran == 0:
        pytest.skip("samples no compilados")


def test_elf_layout_static_canary_caveat():
    # En un estatico, __stack_chk_* puede venir de libc: el tool debe avisarlo honestamente.
    import os
    import pytest
    from binoracle.workflows.elflayout import inspect_elf
    p = "samples/bin/srop"
    if not os.path.exists(p):
        pytest.skip("sample no compilado")
    r = inspect_elf(p)
    if r["mitigations"]["stack_canary"]:
        assert any("estatico" in lim for lim in r.get("limitations", []))


def test_elf_layout_non_elf():
    from binoracle.workflows.elflayout import inspect_elf
    import tempfile, os
    p = tempfile.mktemp()
    with open(p, "wb") as f:
        f.write(b"not an elf at all")
    try:
        r = inspect_elf(p)
        assert r["ok"] and r["is_elf"] is False
    finally:
        os.remove(p)


def test_coredump_reads_signal_registers_mappings():
    # Genera un core real (crash de un sample con overflow) y verifica que el inspector extrae
    # senal, registros por hilo y mapeos. Se auto-salta si el entorno no permite volcar cores.
    import os
    import resource
    import shutil
    import subprocess
    import tempfile
    import pytest
    src = "samples/bin/ret2win"
    if not os.path.exists(src):
        pytest.skip("sample no compilado")
    d = tempfile.mkdtemp()
    try:
        binp = os.path.join(d, "crasher")
        shutil.copy(src, binp)

        def _preexec():
            try:
                resource.setrlimit(resource.RLIMIT_CORE, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            except Exception:
                pass
        try:
            subprocess.run([binp], input=b"A" * 120, cwd=d, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, preexec_fn=_preexec, timeout=20)
        except OSError as e:
            # Fix: samples/bin/ret2win es un ELF x86-64 real (ver samples/build.sh) -- en un
            # host que no sea Linux/x86-64 (confirmado en vivo: macOS arm64) el kernel no puede
            # ejecutarlo en absoluto ("Exec format error", errno 8), sin pasar siquiera por
            # Docker/QEMU aqui. No es un bug del inspector de coredumps -- es la MISMA clase de
            # limitacion que otros tests de este fichero ya degradan honestamente (ver
            # test_autosrop_aarch64_applicability_and_honesty). Se detecta especificamente
            # ENOEXEC (errno 8) para no esconder un fallo real distinto detras del skip.
            import errno as _errno
            if getattr(e, "errno", None) == _errno.ENOEXEC:
                pytest.skip("samples/bin/ret2win es ELF x86-64; este host no puede "
                           "ejecutarlo nativamente (no es Linux/x86-64)")
            raise
        cores = [os.path.join(d, f) for f in os.listdir(d) if f == "core" or f.startswith("core.")]
        if not cores:
            pytest.skip("el entorno no vuelca cores a cwd (core_pattern)")
        from binoracle.workflows.coredump import inspect_core, render_core
        r = inspect_core(cores[0])
        assert r["ok"] and r["is_core"]
        assert r["signal_name"] in ("SIGSEGV", "SIGABRT", "SIGBUS", "SIGILL") or r["signal"]
        assert r["threads"] and r["threads"][0]["regs"].get("rip") is not None
        assert r["mappings"]  # al menos el propio binario mapeado
        assert isinstance(render_core(r), str) and "core dump" in render_core(r)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_coredump_non_core_is_rejected():
    import os
    from binoracle.workflows.coredump import inspect_core
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample no compilado")
    r = inspect_core(binp)
    assert r["ok"] and r["is_core"] is False and r.get("note")


def test_artifact_size_guard_degrades():
    # Los lectores que leen el fichero completo deben rechazar artefactos sobre el limite, honesto.
    import importlib
    import os
    import tempfile
    os.environ["BINORACLE_MAX_ARTIFACT_BYTES"] = "16"
    try:
        import binoracle.workflows._artifact as a
        importlib.reload(a)
        from binoracle.workflows._artifact import read_bounded, ArtifactTooLarge
        p = tempfile.mktemp()
        with open(p, "wb") as f:
            f.write(b"A" * 100)
        try:
            raised = False
            try:
                read_bounded(p)
            except ArtifactTooLarge:
                raised = True
            assert raised
        finally:
            os.remove(p)
    finally:
        os.environ.pop("BINORACLE_MAX_ARTIFACT_BYTES", None)
        import binoracle.workflows._artifact as a
        importlib.reload(a)


def test_goinspect_parses_inline_buildinfo():
    # Parser de build-info Go sobre un blob INLINE sintetico (sin toolchain de Go): debe extraer
    # version, modulo principal, una dependencia con replacement y un build setting.
    from binoracle.workflows.goinspect import inspect_go, MODULE_START, MODULE_END, MAGIC
    import tempfile, os
    def uvarint(n):
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            out.append(b | (0x80 if n else 0))
            if not n:
                return bytes(out)
    version = b"go1.22.1"
    modtext = (b"path\tgithub.com/acme/tool\n"
               b"mod\tgithub.com/acme/tool\t(devel)\t\n"
               b"dep\tgithub.com/pkg/errors\tv0.9.1\th1:abc\n"
               b"=>\tgithub.com/fork/errors\tv0.9.2\th1:def\n"
               b"build\t-trimpath=true\n"
               b"build\tGOARCH=amd64\n")
    mod = MODULE_START + modtext + MODULE_END
    header = MAGIC + bytes([8, 2])    # [0:14] magic, [14]=ptrSize=8, [15]=flags=0x02 (inline, little)
    header = header + b"\x00" * (32 - len(header))
    blob = b"\x00" * 64 + header + uvarint(len(version)) + version + uvarint(len(mod)) + mod + b"\x00" * 16
    p = tempfile.mktemp(suffix=".gobin")
    try:
        with open(p, "wb") as f:
            f.write(blob)
        r = inspect_go(p)
        assert r["ok"] and r["is_go"] and r["encoding"] == "inline"
        assert r["go_version"] == "go1.22.1"
        assert r["main_path"] == "github.com/acme/tool"
        deps = r["dependencies"]
        assert any(d["path"] == "github.com/pkg/errors" and d["replacement"] and
                   d["replacement"]["path"] == "github.com/fork/errors" for d in deps)
        assert r["build_settings"].get("-trimpath") == "true" and r["build_settings"].get("GOARCH") == "amd64"
    finally:
        try:
            os.remove(p)
        except OSError:
            pass


def test_goinspect_non_go_is_not_a_verdict():
    # Un ELF que NO es Go -> is_go False, pero sin afirmar nada mas (honesto).
    import os
    from binoracle.workflows.goinspect import inspect_go
    binp = "samples/bin/ret2win"
    if not os.path.exists(binp):
        import pytest
        pytest.skip("sample no compilado")
    r = inspect_go(binp)
    assert r["ok"] and r["is_go"] is False and r.get("note")


def test_mcp_server_handshake_and_tools():
    # El servidor MCP debe anunciar binoracle, listar sus tools, marcar el output derivado del
    # binario como contenido no confiable, y manejar una tool call sin sandbox (kb_search).
    import binoracle.mcp_server as m
    assert len(m._TOOLS) >= 10
    names = {t["name"] for t in m._TOOLS}
    assert {"triage", "analyze_chains", "autopwn", "autosrop", "autodlresolve", "kb_search"} <= names
    init = m.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"]["name"] == "binoracle"
    assert "tools" in init["result"]["capabilities"]
    # una notificacion no lleva respuesta
    assert m.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    tl = m.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert len(tl["result"]["tools"]) == len(m._TOOLS)
    # cada contrato tiene schema de objeto
    for t in tl["result"]["tools"]:
        assert t["inputSchema"]["type"] == "object"
    # tool call sin sandbox + marcador untrusted
    call = m.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "kb_search", "arguments": {"query": "canary", "k": 1}}})
    res = call["result"]
    assert not res.get("isError") and res["content"][0]["text"]
    assert res["_meta"]["provenance"]["untrusted_content"] is True
    # tool desconocida -> error de protocolo
    bad = m.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                    "params": {"name": "nope", "arguments": {}}})
    assert "error" in bad
    # argumento faltante -> error de tool (isError), no crash de protocolo
    miss = m.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                     "params": {"name": "triage", "arguments": {}}})
    assert miss["result"].get("isError") is True


def test_autosrop_verifies_sigreturn_execve():
    # Verificacion POSITIVA de SROP: shell via rt_sigreturn -> execve('/bin/sh') en el sample
    # `srop` (estatico, pobre en gadgets, con syscall gadget + '/bin/sh'). Se auto-salta sin
    # sandbox nativo / sample.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/srop"
    if not os.path.exists(binp):
        pytest.skip("sample srop no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox nativo no disponible: {why}")
    from binoracle.workflows.autosrop import autosrop
    r = autosrop(binp)
    assert r.get("ok") and r.get("verified"), f"SROP no verificado: {r.get('note')}"
    assert "syscall=" in (r.get("detail") or "") and "binsh=" in (r.get("detail") or "")


def test_autosrop_degrades_cleanly():
    # Ruta inexistente -> degradacion limpia (ok=False + nota) sin arrancar nada.
    from binoracle.workflows.autosrop import autosrop, render_srop
    r = autosrop("/nonexistent/dir/srop")
    assert isinstance(r, dict) and r.get("ok") is False and r.get("note")
    assert isinstance(render_srop(r), str) and render_srop(r)


def test_autodlresolve_verifies_no_leak_shell():
    # Verificacion POSITIVA de ret2dlresolve: shell SIN leak de libc forjando el resolver dinamico,
    # en el sample `dlresolve` (dinamico, no-PIE, Partial RELRO, sin win/system). Se auto-salta
    # donde el sandbox nativo no aplica o el binario no esta compilado.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/dlresolve"
    if not os.path.exists(binp):
        pytest.skip("sample dlresolve no compilado (samples/build.sh)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox nativo no disponible: {why}")
    from binoracle.workflows.autodlresolve import autodlresolve
    r = autodlresolve(binp)
    assert r.get("ok")
    # En glibc < 2.35 (o con la libc antigua que trae un reto) verifica shell; aqui (glibc moderno)
    # pwntools igualmente lo logra. Exigimos shell verificada en el sample preparado.
    assert r.get("verified"), f"ret2dlresolve no verificado: {r.get('note')}"
    assert "data=" in (r.get("detail") or "")


def test_autodlresolve_verifies_32bit():
    # Verificacion POSITIVA de ret2dlresolve en 32-bit (i386, cdecl): forja Elf32_Rel+Elf32_Sym y
    # llama al stub del resolver -> system('/bin/sh'), sin leak. Auto-salta sin multilib o sandbox.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/dlresolve32"
    if not os.path.exists(binp):
        pytest.skip("sample dlresolve32 no compilado (sin multilib i386)")
    ok, why = native_available(binp)
    if not ok:
        pytest.skip(f"sandbox nativo no disponible: {why}")
    from binoracle.workflows.autodlresolve import autodlresolve
    r = autodlresolve(binp)
    assert r.get("ok") and r.get("verified"), f"ret2dlresolve 32-bit no verificado: {r.get('note')}"
    assert "bits=32" in (r.get("detail") or "")


def test_autodlresolve_not_applicable_on_pie():
    # ret2dlresolve no aplica a PIE (direcciones aleatorias) -> degrada limpio sin afirmar shell.
    import os
    import pytest
    from binoracle.workflows._sandbox import native_available
    binp = "samples/bin/ret2win_pie"
    if not os.path.exists(binp):
        pytest.skip("sample ret2win_pie no compilado")
    ok, _ = native_available(binp)
    if not ok:
        pytest.skip("sandbox nativo no disponible")
    from binoracle.workflows.autodlresolve import autodlresolve
    r = autodlresolve(binp)
    assert r.get("ok") and not r.get("verified")


def test_autodlresolve_degrades_cleanly():
    # Ruta inexistente -> degradacion limpia (ok=False + nota) sin arrancar nada.
    from binoracle.workflows.autodlresolve import autodlresolve, render_dlresolve
    r = autodlresolve("/nonexistent/dir/dlresolve")
    assert isinstance(r, dict) and r.get("ok") is False and r.get("note")
    assert isinstance(render_dlresolve(r), str) and render_dlresolve(r)


def test_chainanalyzer_canary_chain_builds():
    # La cadena determinista 'canary bypass' debe construirse (sin sandbox) cuando hay canary + win,
    # ser factible, y NO arrastrar el break-point de canary (su verificador lo rompe por diseno).
    import os
    import pytest
    from binoracle.workflows.chainanalyzer import analyze_chains
    binp = "samples/bin/canary"
    if not os.path.exists(binp):
        pytest.skip("sample canary no compilado")
    an = analyze_chains(binp, verify=False, lang="en")
    cc = [c for c in an.chains if c.name == "canary bypass"]
    assert cc, "no se emitio la cadena 'canary bypass' pese a canary ON + win()"
    c = cc[0]
    assert c.unmet_requirements == 0 and c.feasible
    assert c.break_points == [], "el canary no debe ser un break-point para la propia cadena de bypass"


def test_chainanalyzer_canary_proof_offset_is_return_address_distance():
    # Bug real encontrado en vivo generando un dataset de entrenamiento: el "offset" de la cadena
    # de canary se guardaba como el `bufsz` crudo que reporta autocanary() ("bufsz=72 rbpgap=8
    # align=ret ..."), no la distancia real hasta la direccion de retorno. Un script pwntools
    # renderizado con flat({OFFSET: payload}) usando ese bufsz solo llega hasta el borde del RBP
    # guardado, nunca sobreescribe RIP (confirmado en vivo: el ret2libc generado nunca se
    # ejecutaba). Con el prologo estandar (push rbp; mov rbp,rsp) la distancia real es
    # bufsz + rbpgap + 8 (el propio RBP guardado) = 72+8+8 = 88.
    from unittest.mock import patch
    from binoracle.workflows.chainanalyzer import _verify_chain
    detail = "VERIFIED bufsz=72 rbpgap=8 align=ret canary=0x57e3402cab543000 win=0x401176"
    fake = {"ok": True, "verified": True, "detail": detail, "output": detail + "\n",
            "note": "canary leak -> overflow -> win (verificado por ejecucion)"}
    with patch("binoracle.workflows.autocanary.autocanary", return_value=fake):
        text, verified, proof = _verify_chain("samples/bin/canleak", "canary", {}, "es")
    assert verified is True
    assert proof["bufsz"] == 72
    assert proof["rbpgap"] == 8
    assert proof["align"] == "ret"
    assert proof["offset"] == 88, f"offset debe ser bufsz+rbpgap+8=88, no bufsz={proof.get('offset')}"


def test_funcid_render_no_crash():
    from binoracle.workflows.funcid import FuncIdResult, FuncMatch, render_funcid
    r = FuncIdResult(ok=True, note="1 funcion recuperada", stripped="s", reference="r",
                     matches=[FuncMatch(addr=0x1209, size=37, stripped_name="fcn.00001209",
                                        recovered_name="sym.win", confidence="exact-calls", score=1.0)])
    out = render_funcid(r)
    assert "sym.win" in out and "fcn.00001209" in out and "ALTA" in out
    assert "No disponible" in render_funcid(FuncIdResult(ok=False, note="radare2 no esta instalado"))


def test_funcid_recovers_win_across_optimization_levels():
    # "[M] Stripped-binary function ID" del ROADMAP v0.4: recupera el nombre de una funcion en
    # un binario STRIPPED comparando su firma de llamadas (import calls resueltas via .dynsym,
    # que sobrevive a `strip`) contra un binario de referencia NOMBRADO -- no un no-op de
    # comparar un binario contra su propia copia stripped (eso emparejaria trivialmente por
    # direccion/tamanio). Aqui el target es la MISMA fuente recompilada a -O1 y luego stripped:
    # win() cambia de prologo/epilogo por completo (gana endbr64, pierde push/pop rbp) pero su
    # firma de llamadas (puts, system) debe seguir matcheando EXACTO y sin ambiguedad.
    #
    # Fix: la version anterior usaba el ELF x86-64 ya committeado (samples/bin/ret2win) como
    # referencia, pero compilaba el target -O1 con el `gcc` del host actual -- en un host
    # no-Linux (confirmado en vivo en macOS: `gcc` es clang, produce Mach-O arm64 NATIVO, nunca
    # ELF) eso compara dos FORMATOS DE BINARIO distintos, que nunca puede matchear nada (no es
    # un bug de identify_stripped_functions -- confirmado aparte que funciona perfecto contra
    # dos ELF x86-64 reales compilados via Docker). Ahora la referencia TAMBIEN se compila aqui
    # mismo, con el mismo gcc que el target -- ambos quedan siempre en el MISMO formato/
    # arquitectura del host que corre el test, sin depender de que sea Linux ni de Docker.
    import os
    import shutil
    import subprocess
    import pytest
    from binoracle.workflows.funcid import (r2_available, identify_stripped_functions,
                                            _list_functions, _is_anonymous)
    src = "samples/src/ret2win.c"
    if not os.path.exists(src):
        pytest.skip("fuente ret2win.c no disponible")
    if not r2_available():
        pytest.skip("radare2 no disponible (apt install radare2)")
    if not shutil.which("gcc") or not shutil.which("strip"):
        pytest.skip("gcc/strip no disponibles")

    ref = "/tmp/binoracle_test_ret2win_ref"
    o1 = "/tmp/binoracle_test_ret2win_O1"
    o1_stripped = o1 + "_stripped"
    try:
        subprocess.run(["gcc", "-O0", "-o", ref, src], capture_output=True, timeout=60)
        subprocess.run(["gcc", "-O1", "-o", o1, src], capture_output=True, timeout=60)
        if not os.path.exists(ref) or not os.path.exists(o1):
            pytest.skip("no se pudo compilar ret2win en este entorno")
        # Mach-O (macOS) es un formato distinto de ELF/PE (los dos que este proyecto soporta de
        # verdad -- ver elflayout.py/peinspect.py) y, confirmado en vivo, radare2 ni siquiera
        # reconoce `win()` como funcion separada en un Mach-O stripped (solo `main` sobrevive en
        # `aflj`) -- una limitacion real de r2 con Mach-O, no del modulo funcid.py en si (ya
        # confirmado aparte que esta misma funcion recupera win() perfecto contra dos ELF x86-64
        # reales). Se detecta por el magic header real en vez de asumir la plataforma.
        with open(ref, "rb") as _f:
            if _f.read(4) != b"\x7fELF":
                pytest.skip("el gcc de este host no genera ELF (Mach-O en macOS) -- radare2 no "
                           "separa funciones stripped en ese formato; funcid.py ya se confirma "
                           "aparte contra ELF real")
        shutil.copy(o1, o1_stripped)
        subprocess.run(["strip", o1_stripped], capture_output=True, timeout=30)

        # El nombre real de win() en la referencia depende de la convencion de simbolos del
        # host (p.ej. "sym.win" en ELF/Linux, "sym._win" en Mach-O/macOS por el prefijo '_'
        # historico de C) -- se busca dinamicamente en vez de asumir uno fijo.
        ref_fns = _list_functions(ref)
        win_ref_name = next((f.get("name") for f in ref_fns
                            if "win" in (f.get("name") or "").lower()
                            and not _is_anonymous(f.get("name") or "")), None)
        assert win_ref_name, f"no se encontro win() en la referencia: {[f.get('name') for f in ref_fns]}"

        r = identify_stripped_functions(o1_stripped, ref)
        assert r.ok, r.note
        win_matches = [m for m in r.matches if m.recovered_name == win_ref_name]
        assert win_matches, f"win() no se recupero: {[(m.stripped_name, m.recovered_name) for m in r.matches]}"
        assert win_matches[0].confidence == "exact-calls" and win_matches[0].score == 1.0
        # ninguna OTRA funcion anonima debe reclamar el mismo nombre (sin ambiguedad)
        assert len(win_matches) == 1
    finally:
        for p in (ref, o1, o1_stripped):
            if os.path.exists(p):
                os.remove(p)


def test_funcid_degrades_cleanly_without_named_reference():
    # Control negativo: si la "referencia" no tiene ninguna funcion nombrada que comparar
    # (p.ej. tambien esta stripped), no debe inventar ningun match -- debe degradar con nota.
    import os
    import pytest
    from binoracle.workflows.funcid import r2_available, identify_stripped_functions
    b = "samples/bin/ret2win.stripped"
    if not os.path.exists(b):
        pytest.skip("sample ret2win.stripped no disponible")
    if not r2_available():
        pytest.skip("radare2 no disponible")
    r = identify_stripped_functions(b, "/nonexistent/reference/binary")
    assert r.ok is False
    assert "nombradas" in r.note or "no tiene" in r.note or r.note


def test_funcid_degrades_cleanly_without_r2(monkeypatch):
    # Si r2/radare2 no esta en PATH, debe fallar limpio con una nota clara, nunca lanzar.
    from binoracle.workflows import funcid
    monkeypatch.setattr(funcid.shutil, "which", lambda name: None)
    r = funcid.identify_stripped_functions("samples/bin/ret2win.stripped", "samples/bin/ret2win")
    assert r.ok is False
    assert "radare2" in r.note.lower()


def test_rawshellcode_identifies_real_execve_shellcode_as_x86_64():
    # "[S] More formats & backends" del ROADMAP v0.4 -- "raw shellcode analysis": un blob SIN
    # contenedor ELF/PE. Usa el shellcode amd64 REAL (no sintetico) que este proyecto ya genera
    # en workflows/shellcode.py (execve("/bin/sh")) y confirma que x86-64 queda rankeado
    # primero, con la instruccion `syscall` detectada y la cadena `/bin//sh` extraida -- no solo
    # que "algo" se devuelva.
    import pytest
    from binoracle.workflows.rawshellcode import analyze_raw_shellcode as _ars, _HAVE_CAPSTONE
    from binoracle.workflows.shellcode import _PRECOMPILED_SH
    if not _HAVE_CAPSTONE:
        pytest.skip("capstone no disponible")
    r = _ars(_PRECOMPILED_SH["amd64"])
    assert r.ok
    assert r.best.arch == "x86-64"
    assert r.best.n_syscall_insns >= 1
    assert any("/bin" in s for s in r.strings)


def test_rawshellcode_degrades_cleanly_on_empty_input():
    from binoracle.workflows.rawshellcode import analyze_raw_shellcode, render_raw_shellcode
    r = analyze_raw_shellcode(b"")
    assert r.ok is False and r.note
    assert isinstance(render_raw_shellcode(r), str) and render_raw_shellcode(r)


def test_rustinspect_detects_real_stripped_rust_binary():
    # "[S] More formats & backends" del ROADMAP v0.4 -- "Rust binary heuristics". Compila una
    # fuente Rust minima, la STRIPEA, y confirma que las firmas (hash de commit de rustc, al
    # menos un crate de dependencia de Cargo) sobreviven y se recuperan -- no un no-op de leer
    # un binario ya nombrado.
    import os
    import shutil
    import subprocess
    import pytest
    from binoracle.workflows.rustinspect import inspect_rust
    if not shutil.which("rustc") or not shutil.which("strip"):
        pytest.skip("rustc/strip no disponibles")

    src = "/tmp/binoracle_test_rust_hello.rs"
    binp = "/tmp/binoracle_test_rust_hello"
    stripped = binp + ".stripped"
    with open(src, "w") as f:
        f.write('fn main() { println!("hola desde rust"); }\n')
    try:
        subprocess.run(["rustc", "-O", "-o", binp, src], capture_output=True, timeout=120)
        if not os.path.exists(binp):
            pytest.skip("no se pudo compilar el fixture Rust en este entorno")
        shutil.copy(binp, stripped)
        subprocess.run(["strip", stripped], capture_output=True, timeout=30)

        r = inspect_rust(stripped)
        assert r.ok
        assert r.is_likely_rust, r.note
        assert r.rustc_commit or r.dep_crates, "ninguna senal de alta confianza sobrevivio al strip"
    finally:
        for p in (src, binp, stripped):
            if os.path.exists(p):
                os.remove(p)


def test_rustinspect_c_binary_is_not_flagged_as_rust():
    # Control negativo: un binario C real (ret2win) no debe reportar is_likely_rust=True.
    import os
    import pytest
    from binoracle.workflows.rustinspect import inspect_rust
    b = "samples/bin/ret2win"
    if not os.path.exists(b):
        pytest.skip("sample ret2win no disponible")
    r = inspect_rust(b)
    assert r.ok
    assert r.is_likely_rust is False
    assert not r.rustc_commit and not r.dep_crates


def test_rustinspect_degrades_cleanly_on_missing_file():
    from binoracle.workflows.rustinspect import inspect_rust
    r = inspect_rust("/nonexistent/binary")
    assert r.ok is False and r.note


def test_identify_routes_real_rust_binary_to_elf_rust():
    # El identificador unificado (usado por `binoracle identify`/la web UI) debe preferir Go,
    # luego las heuristicas de Rust, antes de caer al layout ELF generico -- confirmado contra
    # un binario Rust REAL (no un ELF sintetico con bytes a mano).
    import os
    import shutil
    import subprocess
    import pytest
    from binoracle.workflows.identify import identify
    if not shutil.which("rustc") or not shutil.which("strip"):
        pytest.skip("rustc/strip no disponibles")
    src = "/tmp/binoracle_test_rust_identify.rs"
    binp = "/tmp/binoracle_test_rust_identify"
    with open(src, "w") as f:
        f.write('fn main() { println!("x"); }\n')
    try:
        subprocess.run(["rustc", "-O", "-o", binp, src], capture_output=True, timeout=120)
        if not os.path.exists(binp):
            pytest.skip("no se pudo compilar el fixture Rust en este entorno")
        # Fix: en un host no-Linux (confirmado en vivo: macOS), el `rustc` local del sistema
        # compila para la plataforma NATIVA del host en su formato nativo (Mach-O en macOS), no
        # ELF -- esta prueba es especificamente sobre el routing "elf-rust" (ver el docstring:
        # "antes de caer al layout ELF generico"), que no aplica a Mach-O. No es un bug de
        # identify() (que de hecho enruta correctamente a "macho" en ese caso, confirmado en
        # vivo) -- se detecta por el magic header real en vez de asumir la plataforma.
        with open(binp, "rb") as _f:
            if _f.read(4) != b"\x7fELF":
                pytest.skip("el rustc de este host no genera ELF (no es Linux) -- el routing "
                           "elf-rust no aplica a este formato")
        subprocess.run(["strip", binp], capture_output=True, timeout=30)
        r = identify(binp)
        assert r["ok"] and r["routed"] == "elf-rust"
    finally:
        for p in (src, binp):
            if os.path.exists(p):
                os.remove(p)


def test_gadget_cache_hit_skips_the_real_r2_scan():
    # "[L] Cross-engagement knowledge base" del ROADMAP v0.5 -- reuso de gadgets DESCUBIERTOS
    # entre targets. chainanalyzer._enum_gadgets corre un escaneo ROP real via radare2 (/Rj por
    # patron); esto confirma que una SEGUNDA llamada sobre el MISMO contenido (mismo hash sha256)
    # NUNCA vuelve a invocar r2 -- devuelve los gadgets cacheados tal cual, byte-identicos porque
    # la clave ES el contenido.
    import os
    import shutil
    import tempfile
    import pytest
    import binoracle.oracles.r2session as r2s
    import binoracle.workflows.chainanalyzer as ca
    from binoracle.config import Config
    b = "samples/bin/ret2win"
    if not os.path.exists(b):
        pytest.skip("sample ret2win no compilado")
    if not (shutil.which("r2") or shutil.which("radare2")):
        pytest.skip("radare2 no disponible")

    state_dir = tempfile.mkdtemp()
    old_env = os.environ.get("BINORACLE_STATE_DIR")
    os.environ["BINORACLE_STATE_DIR"] = state_dir
    try:
        g1 = ca._enum_gadgets(b, bits=64)
        assert g1, "el scan real no encontro ningun gadget -- nada que cachear/verificar"

        orig_get = r2s.get
        calls = {"n": 0}
        def _spy(*a, **kw):
            calls["n"] += 1
            return orig_get(*a, **kw)
        r2s.get = _spy
        try:
            g2 = ca._enum_gadgets(b, bits=64)
        finally:
            r2s.get = orig_get
        assert calls["n"] == 0, "cache MISS -- r2 se invoco de nuevo pese a contenido identico"
        assert [g.addr for g in g1] == [g.addr for g in g2]
        assert [g.text for g in g1] == [g.text for g in g2]
    finally:
        if old_env is None:
            os.environ.pop("BINORACLE_STATE_DIR", None)
        else:
            os.environ["BINORACLE_STATE_DIR"] = old_env
        shutil.rmtree(state_dir, ignore_errors=True)


def test_gadget_cache_degrades_cleanly_on_a_bad_db_path():
    # Si el cache de gadgets no se puede leer/escribir (ruta invalida), _enum_gadgets debe
    # seguir devolviendo el escaneo real via r2 -- nunca lanzar ni devolver [] por el fallo del
    # cache en si.
    import os
    import shutil
    import pytest
    import binoracle.workflows.chainanalyzer as ca
    b = "samples/bin/ret2win"
    if not os.path.exists(b):
        pytest.skip("sample ret2win no compilado")
    if not (shutil.which("r2") or shutil.which("radare2")):
        pytest.skip("radare2 no disponible")
    import binoracle.store.gadget_cache as gc
    orig_load = gc.load_gadgets
    orig_save = gc.save_gadgets
    gc.load_gadgets = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("cache roto"))
    gc.save_gadgets = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("cache roto"))
    try:
        g = ca._enum_gadgets(b, bits=64)
        assert g, "el fallo del cache no debe impedir el escaneo real"
    finally:
        gc.load_gadgets = orig_load
        gc.save_gadgets = orig_save


def test_ruff_lint_gate_passes_clean():
    # Cross-cutting quality (ROADMAP.md) -- "Type hints + mypy, ruff lint, and a coverage gate
    # in CI". El gate real es `ruff check binoracle` (ver [tool.ruff] en pyproject.toml, select
    # = ["F"] a proposito -- pyflakes puro, confirmado en cero). Este test reproduce EXACTAMENTE
    # ese comando para que una regresion de lint la capture la propia suite, no solo el CI.
    import os as _os
    import shutil
    import subprocess
    import pytest
    if not (shutil.which("ruff") or _module_importable("ruff")):
        pytest.skip("ruff no instalado (pip install ruff, o extra [dev])")
    r = subprocess.run(["python3", "-m", "ruff", "check", "binoracle"],
                       cwd=_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, f"ruff encontro hallazgos de pyflakes (F):\n{r.stdout}\n{r.stderr}"


def _module_importable(name: str) -> bool:
    import importlib
    try:
        importlib.import_module(name)
        return True
    except Exception:
        return False


def test_import_availability_probes_are_not_silently_broken():
    # Regresion especifica: el propio auto-fix de ruff (al limpiar F401 "unused import") borro
    # SILENCIOSAMENTE dos `try: import X ... except: _HAVE_X = False` -- un patron deliberado
    # donde el import solo existe para que su ImportError sea atrapado (el NOMBRE nunca se usa
    # despues), asi que un chequeo de "import sin usar" no puede distinguirlo de uno de verdad
    # muerto. Confirmado en vivo: tras el auto-fix, `_HAVE_R2PIPE`/`_HAVE_ANGR` quedaban SIEMPRE
    # en True (el try ya no podia fallar), incluso sin r2pipe/angr instalados -- restaurados con
    # `# noqa: F401` explicito. Este test fija el contrato: ambos modulos deben seguir teniendo
    # el import real (no solo la bandera) para que el ImportError real siga pudiendo ocurrir.
    import ast
    import os as _os

    def _has_real_import_inside_try(path: str, module_name: str, flag_name: str) -> bool:
        with open(path, "r", encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename=path)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            has_import = any(
                isinstance(n, ast.Import) and any(a.name == module_name for a in n.names)
                for n in ast.walk(node)
            )
            sets_flag = any(
                isinstance(n, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == flag_name for t in n.targets
                )
                for n in node.body
            )
            if has_import and sets_flag:
                return True
        return False

    root = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    assert _has_real_import_inside_try(
        _os.path.join(root, "binoracle", "oracles", "capstone_fallback.py"), "r2pipe", "_HAVE_R2PIPE")
    assert _has_real_import_inside_try(
        _os.path.join(root, "binoracle", "workflows", "autopoc.py"), "angr", "_HAVE_ANGR")


def test_auto_chain_classify_ignores_llm_notes_entirely_even_when_fully_poisoned():
    # Regresion real, la causa raiz FINAL tras 3 intentos previos sobre la misma CVE
    # (9ec7aab4, c8a86580, dea96f06 -- este ultimo filtraba claves/valores concretos pero no
    # bastaba). CVE-2026-127507 (Oracle XML DB, RCE via protocolo TNS binario) adivino mal
    # vuln_class='sqli' en la hipotesis inicial del LLM (stage 2) -- y _RESEARCH_SYS
    # (cve_agent.py) pide explicitamente que http_method/endpoint/parameters/trigger sean
    # COHERENTES con esa hipotesis, asi que TODO el dict llm_notes salio con prosa de sabor
    # web, no solo la clave vuln_class. Ningun filtrado selectivo de claves/valores es
    # suficiente: la unica fuente fiable, no circular, es cve_info.description por si sola.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "Vulnerability in the XML Database component of Oracle Database Server. Easily "
            "exploitable vulnerability allows unauthenticated attacker with network access "
            "via HTTPS to compromise XML Database.")

    # llm_notes realista y COMPLETAMENTE envenenado por la hipotesis equivocada del LLM --
    # cada campo coherente con 'sqli', ninguna clave ya cubierta por el fix anterior sola.
    poisoned = {
        "vuln_class": "sqli", "endpoint": "?", "auth_required": "?",
        "http_method": "POST", "trigger": "peticion HTTP al endpoint",
        "parameters": ["id", "query"],
    }
    assert _classify(_Info(), poisoned) == "native"

    class _WPInfo:
        description = ("A WordPress plugin REST API endpoint allows SQL injection via the "
                        "id parameter.")
    assert _classify(_WPInfo(), {"vuln_class": "sqli"}) == "web"


def test_auto_chain_classify_ignores_llm_notes_dict_keys_and_own_vuln_class_guess():
    # Regresion real, la causa raiz final tras 3 intentos previos (9ec7aab4, c8a86580): aun
    # con "oracle database" en _NATIVE_SIGNALS y _auto_learn_web_signal arreglado,
    # CVE-2026-127507 SEGUIA clasificandose "web". Motivo real: _classify() metia
    # str(llm_notes) ENTERO (no solo sus valores) en el texto a puntuar -- str({"endpoint":
    # "", ...}) incluye el NOMBRE de la clave "endpoint" aunque su valor este vacio, y
    # "endpoint" es un _WEB_SIGNALS literal; y llm_notes["vuln_class"] es la propia hipotesis
    # (aqui incorrecta: "sqli") del LLM del stage anterior, TAMBIEN un _WEB_SIGNALS literal --
    # alimentar esa adivinanza de vuelta a la funcion que decide la clase es circular. Juntos
    # bastaban para que "sqli"+"endpoint" (2 puntos web) le ganara a "oracle database" (1
    # punto native).
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "Vulnerability in the XML Database component of Oracle Database Server. Easily "
            "exploitable vulnerability allows unauthenticated attacker with network access "
            "via HTTPS to compromise XML Database.")

    # El llm_notes real de hoy: vuln_class='sqli' (adivinanza equivocada) + endpoint='' vacio.
    assert _classify(_Info(), {"vuln_class": "sqli", "endpoint": ""}) == "native"
    assert _classify(_Info(), {}) == "native"

    # Negativo: una CVE web real con un endpoint REAL (no vacio) debe seguir detectandose web
    # -- el fix no debe dejar de usar el CONTENIDO real de llm_notes, solo sus claves/el
    # campo vuln_class.
    class _WPInfo:
        description = ("A WordPress plugin REST API endpoint allows SQL injection via the "
                        "id parameter.")
    assert _classify(_WPInfo(), {"vuln_class": "sqli", "endpoint": "/wp-json/x/v1/y"}) == "web"


def test_auto_chain_classify_recognizes_git_as_a_native_cli_tool():
    # Bug real encontrado en vivo probando CVE-2024-32002 (Git RCE via submodulos
    # maliciosos/symlinks durante `git clone --recurse-submodules`, escribe un hook en
    # .git/ que se ejecuta durante el clone). La descripcion real de la NVD no contiene
    # ninguna palabra de _BIN_SIGNALS (no es corrupcion de memoria, es un bug logico de
    # path/symlink) ni de _NATIVE_SIGNALS (antes de este fix) -- puntuaba "unknown" en
    # las cuatro listas, y el pipeline enrutaba eso a WEB INVESTIGATION: el motor gasto
    # ~650s completos inventando servidores HTTP ficticios (Rust, luego Go, con
    # endpoints como 'GET /api/items?sorting=') que no tienen nada que ver con el bug
    # real, mientras el PoC publico real (un simple repo git con submodulos
    # maliciosos) ya estaba clonado y sin usar. Texto verbatim de la NVD real.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "Git is a revision control system. Prior to versions 2.45.1, 2.44.1, "
            "2.43.4, 2.42.2, 2.41.1, 2.40.2, and 2.39.4, repositories with submodules "
            "can be crafted in a way that exploits a bug in Git whereby it can be "
            "fooled into writing files not into the submodule's worktree but into a "
            ".git/ directory. This allows writing a hook that will be executed while "
            "the clone operation is still running, giving the user no opportunity to "
            "inspect the code that is being executed.")
    assert _classify(_Info(), {}) == "native"


def test_auto_chain_classify_recognizes_liblzma_as_a_native_library():
    # Bug real encontrado en vivo probando CVE-2024-3094 (el backdoor de XZ Utils/
    # liblzma en la cadena de suministro). La descripcion real de la NVD no tiene
    # ninguna palabra de _BIN_SIGNALS (no es un crash de memoria, es un backdoor
    # insertado en tiempo de build) ni de _NATIVE_SIGNALS (antes de este fix) --
    # puntuaba "unknown" y el pipeline enrutaba eso a WEB INVESTIGATION: el motor
    # gasto los ~900s completos del presupuesto inventando un servidor Node.js/
    # Express/SQLite ficticio con un endpoint vulnerable a SQLi, sin ninguna relacion
    # con un backdoor de build de una libreria C. Texto verbatim de la NVD real.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "Malicious code was discovered in the upstream tarballs of xz, starting "
            "with version 5.6.0. Through a series of complex obfuscations, the "
            "liblzma build process extracts a prebuilt object file from a disguised "
            "test file existing in the source code, which is then used to modify "
            "specific functions in the liblzma code. This results in a modified "
            "liblzma library that can be used by any software linked against this "
            "library, intercepting and modifying the data interaction with this "
            "library.")
    assert _classify(_Info(), {}) == "native"


def test_auto_chain_classify_recognizes_openssh_as_native_not_web_race_condition():
    # Bug real MAS GRAVE encontrado en toda la sesion (CVE-2024-6387, "regreSSHion" --
    # carrera de señales en sshd durante LoginGraceTime, CWE-362/364). La descripcion
    # real de la NVD no tiene palabras de _BIN_SIGNALS (no dice heap/buffer/overflow) ni
    # "openssh"/"sshd" estaban en _NATIVE_SIGNALS antes de este fix -- puntuaba "unknown"
    # y el pipeline lo enrutaba a WEB INVESTIGATION. A diferencia de otras CVEs mal
    # clasificadas esta sesion (que solo desperdiciaban presupuesto en NO CONFIRMADO),
    # aqui el verificador generico de race-condition SI marco VERIFIED=True al 88% de
    # confianza contra un lab web INVENTADO por Qwen desde cero ('POST /api/redeem',
    # un 'confirm_string' hardcodeado), sin ninguna relacion real con una carrera de
    # señales en C dentro de sshd -- un falso positivo real, viola directamente la regla
    # de "cero falsos positivos por construccion" del proyecto. Texto verbatim de NVD.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "A security regression (CVE-2006-5051) was discovered in OpenSSH's server "
            "(sshd). There is a race condition which can lead sshd to handle some "
            "signals in an unsafe manner. An unauthenticated, remote attacker may be "
            "able to trigger it by failing to authenticate within a set time period.")
    assert _classify(_Info(), {}) == "native"


def test_auto_chain_classify_recognizes_proftpd_as_native_not_unknown():
    # Bug real confirmado en vivo (CVE-2015-3306, ProFTPD mod_copy -- lectura/escritura de
    # ficheros arbitrarios via 'site cpfr'/'site cpto'). Texto verbatim de la NVD: no tiene
    # ninguna palabra de _BIN_SIGNALS (bug logico de autorizacion, no corrupcion de
    # memoria) ni "proftpd"/"ftp" estaban en ninguna de las cuatro listas -- puntuaba
    # 'unknown' en las cuatro, y el pipeline enrutaba eso a WEB INVESTIGATION para un
    # demonio FTP real en C, sin superficie HTTP alguna.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "The mod_copy module in ProFTPD 1.3.5 allows remote attackers to read and "
            "write to arbitrary files via the site cpfr and site cpto commands.")
    assert _classify(_Info(), {}) == "native"


def test_auto_chain_classify_sudo_heap_overflow_not_cli_despite_more_generic_hits():
    # Bug real GRAVE, confirmado en vivo (CVE-2021-3156, "Baron Samedit" -- heap-based
    # buffer overflow real en sudo, CVSS 7.8, CISA KEV, explotado activamente). Texto
    # verbatim de la NVD: binary puntuaba 1 ("buffer overflow"), native puntuaba 1
    # ("sudo"), pero cli puntuaba 2 ("command line", "argument") -- cli ganaba por
    # CANTIDAD BRUTA de coincidencias genericas pese a que la descripcion tiene
    # vocabulario inequivoco de corrupcion de memoria nativa en ambos otros lados. El
    # pipeline enruta 'cli' a WEB INVESTIGATION (igual que 'web'/'unknown'), nunca a
    # _auto_binary_stage -- el motor completo habria intentado inventar un endpoint
    # HTTP para una CVE que es, literalmente, un desbordamiento de heap local en sudo.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            'Sudo before 1.9.5p2 contains an off-by-one error that can result in a '
            'heap-based buffer overflow, which allows privilege escalation to root '
            'via "sudoedit -s" and a command-line argument that ends with a single '
            'backslash character.')
    assert _classify(_Info(), {}) == "binary"


def test_auto_chain_classify_still_recognizes_a_real_cli_case():
    # Cero regresion: el caso que _CLI_SIGNALS SI existe para distinguir -- una app web
    # pasando argv controlado por el atacante a un binario -- sin ninguna palabra de
    # _BIN_SIGNALS/_NATIVE_SIGNALS presente, debe seguir clasificando 'cli' como antes.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "A web application passes user-supplied input as a command-line argument "
            "to an external npm package without sanitization, allowing command "
            "injection via flag.")
    assert _classify(_Info(), {}) == "cli"


def test_signal_match_requires_word_boundary_for_long_single_word_signals():
    # Bug real, confirmado en vivo (CVE-2022-42889, Apache Commons Text "Text4Shell"): el
    # signal web 'express' (7 caracteres, por encima del viejo umbral de <=4 que exigia
    # limite de palabra) coincidia por SUBCADENA dentro de la palabra inglesa normal
    # "expressions" ("execute EXPRESSions using the JVM script execution engine"), sin
    # ninguna relacion con el framework Express.js, puntuando web=1 para una CVE de
    # interpolacion de variables en una libreria Java. El umbral fijo (<=4) solo protegia
    # señales cortas tipo 'rop'/'pe' -- cualquier señal de una sola palabra alfanumerica,
    # sea cual sea su longitud, tiene el mismo riesgo.
    from binoracle.workflows.auto_chain import _signal_match
    assert _signal_match("express", "execute expressions using the jvm") is False
    assert _signal_match("express", "a node.js express application") is True
    assert _signal_match("django", "the djangoapp module handles this") is False
    assert _signal_match("django", "a django web application") is True
    # Cero regresion: señales con puntuacion que \b no maneja de forma fiable siguen su
    # rama de siempre (substring/hyphen-tolerant), nunca la de limite de palabra.
    assert _signal_match("mach-o", "a mach-o binary") is True
    assert _signal_match("sudo", "sudo before 1.9.5p2") is True


def test_auto_chain_classify_breaks_binary_web_ties_toward_binary():
    # Bug real, encontrado corriendo `investigate CVE-2022-37434` (zlib, heap-based buffer
    # over-read/overflow REAL en inflate.c via inflateGetHeader) de punta a punta: se
    # clasificaba "web" pese a que la descripcion real de la NVD dice literalmente "buffer
    # overflow". Causa raiz: la NVD agrega una NOTA lateral ("Some common applications bundle
    # the affected zlib source code... see the nodejs/node reference") que menciona "nodejs"
    # -- un _WEB_SIGNALS literal -- como simple CONTEXTO de que' consumidores empaquetan este
    # codigo, no como el objetivo vulnerable. Eso empataba 1-1 con "binary" (via "buffer
    # overflow"), y max(scores, key=scores.get) con un empate siempre devolvia la primera
    # clave del dict segun orden de insercion -- "web" estaba definida primero. Texto real,
    # verbatim de NVD (fetch_cve('CVE-2022-37434') en vivo).
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        description = (
            "zlib through 1.2.12 has a heap-based buffer over-read or buffer overflow in "
            "inflate in inflate.c via a large gzip header extra field. NOTE: only "
            "applications that call inflateGetHeader are affected. Some common applications "
            "bundle the affected zlib source code but may be unable to call "
            "inflateGetHeader (e.g., see the nodejs/node reference).")

    assert _classify(_Info(), {}) == "binary"


def test_auto_chain_auto_learn_web_signal_does_not_undo_strong_native_classification():
    # Regresion real (la mas sutil de la sesion): _classify() ya devolvia correctamente
    # "native" para CVE-2026-127507 (Oracle XML DB, via el signal "oracle database" anadido
    # en 9ec7aab4), pero el pipeline SEGUIA acabando en "web" -- _auto_learn_web_signal() se
    # llama automaticamente tras cualquier clasificacion binary/native/unknown, y "Oracle
    # Database Server" contiene la palabra generica "server" (quitada de _QUICK_WEB_HINTS) Y
    # "https" (que sigue matcheando el substring "http", imposible de evitar sin romper CVEs
    # web reales) -- asi que el heuristico rapido igual llegaba a preguntarle al LLM, que
    # reclasificaba a "web". La guarda real: si la CVE ya matcheo un signal MULTI-PALABRA
    # especifico de _NATIVE_SIGNALS (no una palabra ambigua suelta), _auto_learn_web_signal
    # ni siquiera debe intentar preguntarle nada al LLM.
    from binoracle.workflows.auto_chain import _auto_learn_web_signal

    class _FailIfCalledLLM:
        def available(self):
            return True

        def chat(self, *a, **k):
            raise AssertionError("no deberia llamarse al LLM: el signal nativo ya es fuerte")

    class _Info:
        description = (
            "Vulnerability in the XML Database component of Oracle Database Server. Easily "
            "exploitable vulnerability allows unauthenticated attacker with network access "
            "via HTTPS to compromise XML Database.")

    assert _auto_learn_web_signal(_Info(), {}, _FailIfCalledLLM(), lambda m: None) is False


def test_auto_chain_known_docker_image_path_exists_for_proprietary_packages():
    # Regresion real: CVE-2026-127507 (Oracle Database, software propietario) siempre fallaba
    # en el auto-lab porque este SOLO sabia construir un Dockerfile con "apt-get install
    # <paquete>" -- Oracle Database no tiene NINGUN paquete apt/apk, nunca lo tendra. La
    # tercera estrategia (known_docker_image) usa una imagen Docker REAL conocida
    # directamente via verify_binary_crash_in_docker, sin generar ningun Dockerfile. Este test
    # fija el contrato minimo: el parametro existe y _auto_binary_stage sabe leerlo de
    # llm_notes sin romperse (la ejecucion real necesita Docker + LLM, fuera de alcance aqui).
    import inspect
    from binoracle.workflows.binaryverify import verify_binary_crash_in_docker
    sig = inspect.signature(verify_binary_crash_in_docker)
    assert "docker_image" in sig.parameters
    assert "setup_cmds" in sig.parameters

    import binoracle.workflows.auto_chain as _ac
    src = inspect.getsource(_ac._auto_binary_stage)
    assert "known_docker_image" in src
    assert "verify_binary_crash_in_docker" in src


def test_auto_chain_classifies_oracle_database_native_but_not_weblogic():
    # Regresion real: CVE-2026-127507 (Oracle XML DB pre-auth RCE) nunca se clasificaba como
    # native/binary -- la NVD (y los avisos tipo Oracle CPU en general) jamas mencionan
    # vocabulario de memoria (buffer overflow, integer underflow...) en su texto, asi que
    # ninguna senal de _BIN_SIGNALS matcheaba nunca, pasara lo que pasara por --vuln-class
    # (que solo alimenta inv.vuln_class, NO esta clasificacion de alto nivel _classify()).
    # "oracle database" (dos palabras, no "oracle" a secas) evita arrastrar otros productos
    # Oracle que SI son web/Java real (WebLogic, E-Business Suite) hacia la ruta binaria.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        def __init__(self, description):
            self.description = description

    oracle_db_desc = (
        "Vulnerability in the XML Database component of Oracle Database Server. Easily "
        "exploitable vulnerability allows unauthenticated attacker with network access via "
        "HTTPS to compromise XML Database.")
    assert _classify(_Info(oracle_db_desc), {}) == "native"

    weblogic_desc = ("Vulnerability in the Oracle WebLogic Server component allows remote "
                      "attackers via HTTP to take over the application server.")
    assert _classify(_Info(weblogic_desc), {}) != "native"


def test_auto_chain_classify_matches_hyphenated_memory_signals_and_double_free():
    # Bug real encontrado auditando _BIN_SIGNALS contra el fraseo REAL de NVD (busqueda en
    # vivo sobre varias CVEs de memoria de 2024, no inventado): dos gaps distintos.
    #
    # 1) "double free" (CWE-415) no tenia NINGUNA senal en _BIN_SIGNALS -- ni generica -- asi
    #    que una CVE que describe un double-free sin mencionar ademas "heap"/"corruption" en
    #    el mismo parrafo (p.ej. CVE-2024-2002/libdwarf: "a heavily corrupted DWARF object can
    #    make the library free the same allocation twice"; CVE-2024-3446/QEMU: "A double free
    #    vulnerability was found in QEMU virtio devices") nunca puntuaba binary/native.
    #
    # 2) El fraseo real de NVD usa GUION tan a menudo como espacio para los signals
    #    multi-palabra ya existentes -- "use-after-free"/"heap-use-after-free" (confirmado:
    #    CVE-2024-22956/CVE-2024-22920, swftools) y "double-free" (CVE-2024-2002) -- pero
    #    "use after free"/"double free" en la lista solo matcheaban la variante con ESPACIO,
    #    perdiendo la mitad de las CVEs reales de cada clase por puro formato del texto, el
    #    mismo tipo de gap guion-vs-espacio ya arreglado para nombres de paquete en
    #    _pkg_name_grounded_in_text.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        def __init__(self, description):
            self.description = description

    double_free_hyphen = (
        "swftools contains a heap-use-after-free vulnerability in rfxswf.c that could lead "
        "to a double-free condition when processing a crafted SWF file.")
    assert _classify(_Info(double_free_hyphen), {}) == "binary"

    double_free_space_no_other_bin_word = (
        "A double free vulnerability was found in QEMU virtio devices (virtio-gpu, "
        "virtio-serial-bus, virtio-crypto), tied to insufficient DMA reentrancy protection.")
    assert _classify(_Info(double_free_space_no_other_bin_word), {}) == "binary"


def test_auto_chain_classify_matches_null_pointer_dereference_real_nvd_phrasing():
    # Bug real: "null deref" (ya en _BIN_SIGNALS) es substring literal de "null dereference"
    # pero NO de "null pointer dereference" / "NULL-pointer dereference" -- el fraseo oficial
    # de CWE-476 ("Null Pointer Dereference", tres palabras) que usa la inmensa mayoria de
    # CVEs reales (confirmado en vivo: CVE-2024-0075/NVIDIA "NULL-pointer dereference",
    # CVE-2024-24194/robdns "a null pointer dereference"). Sin ninguna otra palabra de
    # _BIN_SIGNALS en el mismo parrafo, estas CVEs nunca puntuaban binary/native.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        def __init__(self, description):
            self.description = description

    desc = ("robdns contains a null pointer dereference in the item->tokens component at "
            "/src/conf-parse.c, which can be triggered by a crafted configuration file.")
    assert _classify(_Info(desc), {}) == "binary"


def test_auto_chain_classify_matches_reachable_assertion_cwe_617_phrasing():
    # Bug real en vivo (CVE-2026-9501, LibreDWG, CWE-617): el fraseo estandar de la NVD para
    # esta clase es literalmente "reachable assertion", que no tenia NINGUNA senal propia en
    # _BIN_SIGNALS. Sin "buffer"/"heap"/"overflow" en el mismo parrafo, la CVE puntuaba 0 en
    # binary y caia a 'unknown' -- que el pipeline enruta a WEB INVESTIGATION igual que 'cli',
    # nunca a _auto_binary_stage. Confirmado en vivo: el motor completo gasto ~600s inventando
    # un endpoint HTTP ficticio ('POST /api/v2/decode') para un parser de ficheros local.
    from binoracle.workflows.auto_chain import _classify

    class _Info:
        def __init__(self, description):
            self.description = description

    desc = ("A vulnerability was determined in GNU LibreDWG up to 0.14. The impacted element "
            "is the function decompress_R2004_section of the file src/decode.c of the "
            "component Dwgread Utility. Executing a manipulation can lead to reachable "
            "assertion. The attack is restricted to local execution.")
    assert _classify(_Info(desc), {}) == "binary"


def test_auto_chain_classify_does_not_route_memory_cve_to_cli_via_generic_utility_word():
    # Mismo caso real que arriba, pero exercitando especificamente la regresion previa de
    # _CLI_SIGNALS: "utility"/"tool" matcheaban el boilerplate GENERICO de la NVD ("the
    # component X Utility") para CUALQUIER binario nativo, sin relacion con si el vector de
    # ataque real es un argv controlado por una app web (lo que la clase 'cli' existe para
    # distinguir, ver cliverify.py). Confirmado en vivo que esto causaba exactamente la misma
    # ruta incorrecta a WEB INVESTIGATION que el caso de 'unknown' de arriba.
    from binoracle.workflows.auto_chain import _classify, _CLI_SIGNALS

    assert "utility" not in _CLI_SIGNALS and "tool" not in _CLI_SIGNALS

    class _Info:
        def __init__(self, description):
            self.description = description

    # Un CVE real de argv-injection (app web pasa entrada de usuario como argumento de linea
    # de comandos a un binario) debe seguir clasificando 'cli' con las senales que quedan.
    cli_desc = ("A command injection vulnerability exists where user input is passed "
                "unsanitized as a command line argument to an external conversion utility, "
                "allowing an attacker to inject arbitrary command line flags.")
    assert _classify(_Info(cli_desc), {}) == "cli"

    # El CVE de memoria real (CWE-617, "Dwgread Utility") ya NO debe caer en 'cli' solo por
    # la palabra generica "utility".
    mem_desc = ("A vulnerability was determined in GNU LibreDWG up to 0.14. The impacted "
                "element is the function decompress_R2004_section of the file src/decode.c "
                "of the component Dwgread Utility. Executing a manipulation can lead to "
                "reachable assertion.")
    assert _classify(_Info(mem_desc), {}) == "binary"


def test_auto_chain_classify_element_signal_requires_web_desktop_android_suffix():
    # Bug real en vivo, encontrado AL arreglar el de arriba (enmascarado hasta entonces por
    # el bug de 'utility'/'tool'): "element" a secas en _WEB_SIGNALS existia para detectar el
    # cliente de Matrix llamado Element, pero como palabra inglesa generica aparece en el
    # boilerplate de la NVD de CUALQUIER CVE ("the impacted/affected element is..."). Sin la
    # palabra "utility" ya quitada de _CLI_SIGNALS enmascarando el resultado, esta CVE de
    # LibreDWG clasificaba 'web' SOLO por esa coincidencia generica. Confirmado con busqueda
    # real: los avisos reales de Element siempre dicen "Element Web"/"Element Desktop"/
    # "Element Android" (CVE-2024-47779, CVE-2024-51749/51750, CVE-2025-32026/59161).
    from binoracle.workflows.auto_chain import _classify, _WEB_SIGNALS

    assert "element" not in _WEB_SIGNALS
    assert "element web" in _WEB_SIGNALS

    class _Info:
        def __init__(self, description):
            self.description = description

    # Boilerplate generico de NVD que menciona "element" sin ser el cliente Element real.
    generic_desc = ("A vulnerability was determined in GNU LibreDWG up to 0.14. The impacted "
                     "element is the function decompress_R2004_section of the file "
                     "src/decode.c. Executing a manipulation can lead to reachable "
                     "assertion.")
    assert _classify(_Info(generic_desc), {}) != "web"

    # El cliente Element real SI debe seguir clasificando 'web'.
    real_element_desc = ("Element Web before 1.11.81 can expose an access token to third "
                          "parties under specially crafted conditions involving widgets.")
    assert _classify(_Info(real_element_desc), {}) == "web"


def test_auto_chain_pkg_name_grounding_tolerates_distro_naming_but_not_unrelated_packages():
    # Regresion de un bug real: investigando CVE-2018-20346 (SQLite 'Magellan', heap overflow
    # real), el LLM propuso correctamente 'sqlite3' (el paquete Debian/Ubuntu real) pero
    # _value_grounded_in_text lo descarto como alucinacion porque la NVD describe el producto
    # como 'SQLite' (sin el '3') -- bloqueando sistematicamente cualquier CVE de libreria C
    # cuyo nombre de paquete de distro normalice el nombre del producto (sufijo de version,
    # prefijo 'lib'). _pkg_name_grounded_in_text() es mas permisivo SOLO para esta superficie
    # (nombres de producto/paquete son el mismo objeto real bajo una convencion de
    # nomenclatura, a diferencia de un payload citado), sin reabrir el riesgo de alucinacion
    # para paquetes genuinamente sin relacion.
    from binoracle.workflows.auto_chain import _pkg_name_grounded_in_text

    sqlite_desc = ("SQLite before 3.25.3, when the FTS3 extension is enabled, encounters an "
                   "integer overflow (and resultant buffer overflow) for FTS3 queries...")
    assert _pkg_name_grounded_in_text("sqlite3", sqlite_desc)        # el caso real de hoy
    assert _pkg_name_grounded_in_text("libxml2", "a bug in XML parsing via libxml")
    assert _pkg_name_grounded_in_text("zlib1g", "a bug in zlib compression")
    assert _pkg_name_grounded_in_text("openssl", "OpenSSL before 1.0.1g is affected")

    # Regresion real, encontrada DESPUES de este test (CVE-2026-127507, Oracle XML DB): la
    # variante de guion<->espacio tampoco estaba cubierta -- 'oracle-database' (el slug/nombre
    # de paquete que cualquier LLM propondria) no pasaba contra 'Oracle Database' (la NVD usa
    # espacio, no guion).
    oracle_desc = ("Vulnerability in the XML Database component of Oracle Database Server. "
                   "Easily exploitable vulnerability allows unauthenticated attacker with "
                   "network access via HTTPS to compromise XML Database.")
    assert _pkg_name_grounded_in_text("oracle-database", oracle_desc)

    # Un paquete SIN relacion real con el CVE debe seguir rechazandose -- la proteccion
    # contra alucinacion sigue intacta para esta superficie.
    assert not _pkg_name_grounded_in_text("lodash", sqlite_desc)
    assert not _pkg_name_grounded_in_text("express", sqlite_desc)
    assert not _pkg_name_grounded_in_text("lodash", oracle_desc)


def test_binaryverify_rejects_overly_generic_crash_patterns():
    # Regresion de un FALSO POSITIVO real (no un crash perdido -- el tipo de bug mas grave para
    # este proyecto): investigando CVE-2014-0160 (Heartbleed) end-to-end, el LLM devolvio
    # crash_pattern='error'. El PoC fallo por una razon de infraestructura totalmente AJENA a
    # la vulnerabilidad (el servicio nunca se arranco -> 'Connection refused'), pero OpenSSL
    # emite sus propios mensajes de error con el formato literal 'error:8000006F:...' -- la
    # palabra generica 'error' matcheo ese texto y el motor marco VERIFICADO con 100% de
    # confianza una CVE que en realidad ni se pudo intentar de verdad. _is_crash_pattern_too_
    # generic() es la guarda que lo impide: un patron candidato a prueba de vulnerabilidad debe
    # ser ESPECIFICO (no necesariamente "real" -- eso es ingroundable por diseño), nunca una
    # palabra que cualquier fallo de infraestructura tambien contendria.
    from binoracle.workflows.binaryverify import _is_crash_pattern_too_generic

    # El caso real exacto de hoy, y sus primos obvios: deben rechazarse.
    for bad in ("error", "Error", "  ERROR  ", "fail", "failed", "invalid", "refused",
                "Connection refused", "timeout", "cannot"):
        assert _is_crash_pattern_too_generic(bad), f"{bad!r} deberia rechazarse por generico"

    # Patrones REALES de corrupcion de memoria (la razon de ser de esta funcion) deben pasar.
    for good in ("heap-buffer-overflow", "malloc(): invalid pointer",
                 "double free or corruption", "AddressSanitizer", "corrupted double-linked list"):
        assert not _is_crash_pattern_too_generic(good), f"{good!r} NO deberia rechazarse"


def test_binaryverify_rejects_a_crash_pattern_that_is_an_echo_of_its_own_poc_cmd():
    # Falso positivo REAL, el mas grave encontrado en toda la sesion (CVE-2014-6271,
    # Shellshock): poc_cmd="bash -c '() { :; }; echo vulnerable'" tiene sintaxis incorrecta
    # (falta el 'env x=...' real que inyecta el payload como variable de entorno -- esto
    # NUNCA ejercita el bug real, solo falla con un error de sintaxis de bash corriente,
    # confirmado a mano: `bash -c '() { :; }; echo vulnerable'` da exit=2, "syntax error
    # near unexpected token `)'"). bash, al fallar, CITA EL TEXTO LITERAL de la linea que
    # no pudo parsear en su propio mensaje de error ("bash: -c: line 1: `() { :; }; echo
    # vulnerable'") -- y ese texto citado contiene la palabra "vulnerable" porque formaba
    # parte del script que nunca se EJECUTO, no porque el bug se disparase. El motor marco
    # VERIFICADO al 88% de confianza sobre esta base -- exactamente el tipo de falso
    # positivo que la regla de "cero falsos positivos por construccion" del proyecto
    # prohibe. crash_pattern='vulnerable' vino literalmente del mismo poc_cmd (el LLM eligio
    # el marcador clasico de Shellshock, razonable en si mismo) -- cualquier eco textual del
    # comando fallido (el comportamiento normal de bash/sh ante un error de sintaxis,
    # "command not found", etc.) lo confirmaria trivialmente, sin relacion con la CVE real.
    from binoracle.workflows.binaryverify import _is_crash_pattern_too_generic

    poc_cmd = "bash -c '() { :; }; echo vulnerable' /tmp/poc.gz"
    assert _is_crash_pattern_too_generic("vulnerable", poc_cmd), (
        "un patron que es subcadena literal del propio poc_cmd debe rechazarse -- "
        "cualquier eco del comando fallido lo confirmaria sin probar nada")

    # Negativo: un patron REAL de corrupcion de memoria, ausente del propio poc_cmd, nunca
    # debe rechazarse solo por pasarle poc_cmd -- cero regresion para el caso normal.
    assert not _is_crash_pattern_too_generic("Segmentation fault", poc_cmd)
    assert not _is_crash_pattern_too_generic(
        "ASLR_BYPASS_CONFIRMED", "/tmp/driver /tmp/poc.bin")
    # Sin poc_cmd (valor por defecto, llamadas existentes que no lo pasan): mismo
    # comportamiento de antes, nunca lanza.
    assert not _is_crash_pattern_too_generic("ASLR_BYPASS_CONFIRMED")


def test_auto_chain_patchdiff_block_uses_diffresult_changed_not_hunks():
    # Regresion especifica (bug real, hallado via mypy attr-defined): el bloque "patchdiff v2"
    # de run_full_chain (auto_chain.py) leia dr.security_score y dr.hunks directamente --
    # DiffResult NUNCA tuvo esos campos (es 'changed: List[ChangedFunc]'; 'security_score' es
    # una propiedad POR FUNCION de ChangedFunc, no un agregado). dr.security_score crasheaba
    # con AttributeError, atrapado en silencio por un 'except Exception' que caia siempre al
    # resumen crudo basado en regex -- la correlacion B10 (GitHub issues con el nombre de la
    # funcion vulnerable) nunca se ejecutaba. Fija el contrato con un DiffResult real (no un
    # mock) replicando exactamente el calculo que hace auto_chain.py.
    from binoracle.workflows.patchdiff import DiffResult, ChangedFunc, PatchType

    dr = DiffResult(
        old="a", new="b", cve_id="CVE-TEST",
        changed=[
            ChangedFunc(name="vuln_func", old_size=100, new_size=120, similarity=0.7, kind="CHANGE"),
            ChangedFunc(name="other_func", old_size=50, new_size=52, similarity=0.99, kind="CHANGE"),
        ],
        patch_type=PatchType.UNKNOWN,
    )
    assert not hasattr(dr, "security_score"), "DiffResult ya tiene security_score -- revisar este test"
    assert not hasattr(dr, "hunks"), "DiffResult ya tiene hunks -- revisar este test"

    # Mismo calculo que auto_chain.py tras el fix: no debe lanzar AttributeError.
    best_sec_score = max((f.security_score for f in dr.changed), default=0.0)
    assert dr and dr.changed
    best = max(dr.changed, key=lambda h: getattr(h, "security_score", 0), default=None)
    vuln_fn = getattr(best, "name", "") or ""

    assert best_sec_score > 0.0
    assert vuln_fn == "vuln_func"  # el de menor similarity/mayor size_delta -> mayor score


def test_wpverify_lab_has_no_exec_method_and_no_caller_assumes_it_does():
    # Regresion especifica (bug real, hallado via mypy attr-defined): dos sitios en
    # wpverify.py (la tecnica de weaponization "[url-fetch upload]") llamaban a `lab.exec(...)`
    # pero `_Lab` NUNCA tuvo ese metodo -- solo `sh(*args)` (que antepone "docker" crudo; el
    # patron real en >8 sitios de este mismo fichero es `lab.sh("exec", lab.wp, ...)`). Las dos
    # llamadas rotas siempre lanzaban AttributeError, tragado por un `except Exception` que solo
    # lo loggeaba como "[url-fetch] attempt failed" -- la tecnica llevaba muerta en silencio.
    # Este test fija el contrato: _Lab sigue sin metodo 'exec' (si alguna vez se anade uno de
    # verdad, borrar este test), Y ningun `lab.exec(` sobrevive en el fichero.
    import ast
    import os as _os
    from binoracle.workflows.wpverify import _Lab

    assert not hasattr(_Lab, "exec"), (
        "_Lab ahora SI tiene un metodo 'exec' -- este test ya no aplica, borrarlo")

    root = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    path = _os.path.join(root, "binoracle", "workflows", "wpverify.py")
    with open(path, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=path)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr != "exec", (
                f"wpverify.py:{node.lineno}: llamada a '.exec(' -- _Lab no tiene ese metodo, "
                f"usar lab.sh(\"exec\", lab.wp, ...) como en el resto del fichero")


def test_quiet_angr_silences_all_three_loggers_and_is_shared():
    # "Quieter optional dependencies (pwntools/angr logging)" del ROADMAP.md. angr SI se importa
    # directo en este proceso (symbolic_angr.py, concolic.py, autopoc.py) -- ahi la duplicacion
    # (3 copias del mismo getLogger().setLevel() x3) era real, y una de las 3 copias
    # (symbolic_angr.py) ni siquiera quietaba pyvex. Factorizado en `binoracle._quiet_angr()`,
    # usado por los 3. (`_quiet_pwn()` SIGUE existiendo y con llamadores reales -- un intento
    # anterior de borrarlo por "sin uso" solo greppeo imports de `pwn` en columna 0 y se perdio
    # 4 `from pwn import` indentados dentro de un `try:` a nivel de proceso host en rop.py/
    # shellcode.py/fmtstring.py/autopoc.py; lo capturo una ejecucion real de `autopwn`, no un
    # analisis estatico -- ver test_quiet_pwn_sets_error_level y test_autopwn_rop_chain_combo_
    # does_not_crash_on_missing_quiet_pwn mas abajo.)
    import logging
    import binoracle
    for name in ("angr", "cle", "pyvex"):
        logging.getLogger(name).setLevel(logging.DEBUG)   # reset para que la asercion sea real
    binoracle._quiet_angr()
    for name in ("angr", "cle", "pyvex"):
        assert logging.getLogger(name).level == logging.ERROR, f"{name} no quedo en ERROR"


def test_angr_importing_modules_all_use_the_shared_quiet_helper():
    import ast
    import os as _os
    root = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
    for rel in ("binoracle/oracles/symbolic_angr.py", "binoracle/oracles/concolic.py",
               "binoracle/workflows/autopoc.py"):
        path = _os.path.join(root, rel)
        with open(path, "r", encoding="utf-8") as f:
            src = f.read()
        assert "_quiet_angr" in src, f"{rel} importa angr pero no usa el helper compartido"
        ast.parse(src)   # y sigue siendo sintacticamente valido


def test_quiet_pwn_has_real_host_process_callers():
    # Regresion especifica (ver comentario en test_quiet_angr_silences_all_three_loggers_and_is_
    # shared): `_quiet_pwn` tiene 5 llamadores reales a nivel de proceso HOST (no dentro de un
    # driver-string que corre como subproceso aparte) -- rop.py, shellcode.py, fmtstring.py,
    # autopoc.py y autofuzz.py. Confirmado en vivo: sin `_quiet_pwn`, `rop.py`'s `_HAVE_PWN`
    # queda en False con el motivo real siendo un ImportError de `_quiet_pwn` mismo (no "pwntools
    # no instalado" -- un fallo mucho mas confuso), y `binoracle autopwn` sobre un binario con
    # canary (donde SI se intenta la combo rop-chain) reporta literalmente "pwntools no
    # disponible: cannot import name '_quiet_pwn'" en vez de un motivo real de por que la cadena
    # ROP no se pudo construir.
    import shutil
    import pytest
    from binoracle.workflows.rop import _HAVE_PWN
    if not shutil.which("python3"):
        pytest.skip("python3 no disponible")
    try:
        import pwn  # noqa: F401
    except Exception:
        pytest.skip("pwntools no instalado -- _HAVE_PWN=False es la respuesta correcta, nada que verificar")
    assert _HAVE_PWN is True, "rop.py no detecto pwntools -- revisa que binoracle._quiet_pwn exista"


def test_chromium_launch_kwargs_uses_the_preinstalled_binary_when_present(monkeypatch):
    # Bug real encontrado en vivo: `workflows/dynamic.py`'s `browser_observe` (el comando
    # `binoracle dynamic browser`) y DOS de los tres sitios de Playwright en
    # `workflows/wpverify.py` llamaban `chromium.launch(headless=True, ...)` sin mas -- en este
    # contenedor, el paquete pip de Playwright pide una revision de Chromium
    # ("chromium_headless_shell-1248") que no coincide con la version pre-instalada
    # ("...-1194"), asi que Playwright intenta DESCARGAR la que falta y falla sin red de salida
    # para eso. El UNICO sitio que SI lo hacia bien (`_XssBrowserSession` en wpverify.py, un
    # fix previo nunca extraido ni reutilizado) pasaba `executable_path` directo al binario pre-
    # instalado. `binoracle.chromium_launch_kwargs()` centraliza ese fix; confirma que lo usa
    # cuando el binario conocido esta presente, y que degrada a solo headless+no-sandbox si no.
    import binoracle
    monkeypatch.setattr("os.path.exists", lambda p: p == "/opt/pw-browsers/chromium")
    kw = binoracle.chromium_launch_kwargs()
    assert kw["executable_path"] == "/opt/pw-browsers/chromium"
    assert kw["headless"] is True
    assert "--no-sandbox" in kw["args"]

    monkeypatch.setattr("os.path.exists", lambda p: False)
    kw2 = binoracle.chromium_launch_kwargs()
    assert "executable_path" not in kw2
    assert kw2["headless"] is True


def test_dynamic_browser_observe_actually_loads_a_real_local_page():
    # Confirma el fix de punta a punta (no solo la funcion aislada): `browser_observe` debe
    # lanzar Chromium de verdad y cargar una pagina real -- sin el fix, esto fallaba en este
    # contenedor con "Executable doesn't exist at .../chrome-headless-shell..." en vez de
    # observar nada. Pagina local (http.server en localhost), no una URL externa: no depende
    # de red saliente ni de un sitio de terceros.
    import threading
    import pytest
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from binoracle.workflows.dynamic import browser_observe

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><title>binoracle-test-page</title><body>hi</body></html>")
        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    try:
        r = browser_observe(f"http://127.0.0.1:{port}/", timeout_s=10, secret_scan=False)
    finally:
        server.shutdown()
    if not r.get("available"):
        pytest.skip(f"Playwright no disponible en este entorno: {r.get('note')}")
    assert r.get("ok") is True, r.get("note")
    assert r.get("title") == "binoracle-test-page"


def test_docs_site_builds_real_valid_html_from_every_source_page():
    # "A docs site with a guided tutorial over the samples/ corpus" del ROADMAP.md. Corre el
    # generador DE VERDAD (docs/build_site.py) contra las fuentes reales del repo (no fixtures
    # sinteticas) y confirma que cada pagina (incluido el tutorial) sale como HTML valido con
    # contenido real -- no solo que el script "no lanzo excepcion".
    import glob
    import importlib.util
    import os
    import shutil
    import tempfile
    from html.parser import HTMLParser
    import pytest
    if importlib.util.find_spec("markdown") is None:
        pytest.skip("markdown no instalado (pip install -e '.[docs]')")

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    site_dir = os.path.join(root, "docs", "site")
    pre_existing = os.path.isdir(site_dir)
    try:
        import subprocess
        import sys
        # Fix: usaba el "python3" del PATH en vez de sys.executable -- en un entorno con
        # markdown instalado SOLO en el venv de este proyecto (no en el python3 global del
        # sistema), esto fallaba siempre con ModuleNotFoundError pese a que el propio chequeo
        # de arriba (find_spec) ya confirmo que el interprete ACTUAL si lo tiene. sys.executable
        # es el mismo interprete bajo el que corre este test, nunca ambiguo.
        r = subprocess.run([sys.executable, os.path.join(root, "docs", "build_site.py")],
                           cwd=root, capture_output=True, text=True, timeout=30)
        assert r.returncode == 0, r.stderr

        pages = sorted(glob.glob(os.path.join(site_dir, "*.html")))
        # Fix: esperaba 5 paginas ("index + 4"), una cuenta de una version muy anterior del
        # sitio -- la wiki real tiene hoy 16 temas x 2 idiomas (en/es) = 32 paginas (confirmado
        # contra docs/site/ real committeado). Se deja un minimo generoso (>=10) en vez de un
        # numero exacto para no volver a quedar obsoleto cada vez que se agregue una pagina mas,
        # mientras sigue siendo una prueba real de que el generador anduvo de verdad (no solo que
        # no crasheo).
        assert len(pages) >= 10, f"se esperaban al menos 10 paginas, se generaron: {pages}"

        class _Strict(HTMLParser):
            def error(self, message):
                raise AssertionError(message)

        for p in pages:
            with open(p, "r", encoding="utf-8") as f:
                content = f.read()
            assert len(content) > 500, f"{p} parece vacio/truncado"
            _Strict().feed(content)   # lanza si el HTML esta mal formado

        with open(os.path.join(site_dir, "tutorial.html"), "r", encoding="utf-8") as f:
            tut = f.read()
        # Fix: "SHELL VERIFICADA" era texto de una iteracion mucho mas vieja del tutorial (ver
        # git log de docs/build_site.py: reescrito de verdad varias veces desde, p.ej.
        # ba405f13 "docs: rewrite build_site.py... tutorial pages EN+ES") -- el contenido actual
        # ya no es ese walkthrough paso a paso con output literal, es una seccion real y util
        # sobre el corpus de practica, pero con otro texto. Se cambia el marcador por uno que
        # SI describe el contenido real de hoy (confirmado presente arriba, en el bloque de
        # comandos de ejemplo) en vez de reintroducir una frase que ya no pertenece a esta
        # pagina solo para que el test pase.
        assert "<pre>" in tut and "ret2win" in tut and "binoracle triage" in tut
    finally:
        if not pre_existing and os.path.isdir(site_dir):
            shutil.rmtree(site_dir)


def test_r2_heap_does_not_false_positive_on_reallocarray_as_bare_realloc():
    # Bug real encontrado investigando un CVE REAL contra un binario REAL (no un sample de
    # juguete): sudo 1.8.31 (CVE-2021-3156) importa `reallocarray` pero no una `realloc` suelta.
    # `_heap()`'s chequeo anterior ("realloc" in <texto de ii>) daba un falso positivo porque
    # "realloc" es substring literal de "reallocarray" -- pedia `axt @ sym.imp.realloc` sobre un
    # simbolo que NO EXISTE, y esa consulta invalida colgaba INDEFINIDAMENTE la sesion de
    # r2pipe de larga duracion de este oraculo (confirmado: una query equivalente en un proceso
    # r2 nuevo responde "Invalid address" en <1s -- es la sesion persistente la que se cuelga).
    # Esto bloqueaba `triage`/`audit`/`investigate_cve --binary` ENTEROS, sin limite de tiempo,
    # en CUALQUIER binario con reallocarray pero sin realloc -- bastante comun. Reproduce el
    # caso minimo real (compilado aqui, no el binario completo de sudo) y confirma que: (a)
    # termina rapido (el timeout de esta prueba es la red de seguridad, no el mecanismo real:
    # el fix real es el chequeo de nombre exacto en el propio oraculo); (b) solo reporta
    # reallocarray, nunca realloc.
    import os
    import shutil
    import subprocess
    import tempfile
    import pytest
    from binoracle.oracles.static_r2 import R2Oracle
    if not shutil.which("gcc"):
        pytest.skip("gcc no disponible")
    src = os.path.join(tempfile.mkdtemp(), "reallocarray_only.c")
    binp = src[:-2]
    with open(src, "w") as f:
        f.write("#include <stdlib.h>\nint main(){ void *p = reallocarray(NULL, 4, sizeof(int)); "
               "free(p); return 0; }\n")
    r = subprocess.run(["gcc", "-o", binp, src], capture_output=True, timeout=30)
    if r.returncode != 0 or not os.path.exists(binp):
        pytest.skip("no se pudo compilar el fixture minimo en este entorno")
    try:
        o = R2Oracle(binp)
        if not o.available():
            pytest.skip("radare2 no disponible")
        res = o._heap()
    finally:
        for p in (src, binp):
            if os.path.exists(p):
                os.remove(p)
    assert res.ok
    assert "reallocarray" in res.data
    assert "sym.imp.realloc:" not in res.data and "  realloc:" not in res.data


def test_r2oracle_cmd_timed_degrades_instead_of_hanging_forever():
    # El mecanismo de defensa general (no solo el bug especifico de arriba): CUALQUIER comando
    # que se quede colgado en la sesion persistente de r2pipe debe degradar, nunca bloquear el
    # pipeline para siempre. Simula el cuelgue (un r2.cmd que nunca retorna) sin depender de
    # encontrar OTRO bug real de r2 -- confirma el mecanismo en si, con un timeout de prueba
    # corto para no alargar la suite.
    import shutil as _shutil
    import time as _time
    import pytest
    from binoracle.oracles.static_r2 import R2Oracle
    if not (_shutil.which("r2") or _shutil.which("radare2")):
        pytest.skip("radare2 no disponible")

    o = R2Oracle("samples/bin/ret2win" if __import__("os").path.exists("samples/bin/ret2win")
                 else __file__)
    o.cmd_timeout_s = 1.0   # corto a proposito -- es la red de seguridad, no el bug real

    class _HangingR2:
        process = type("P", (), {"kill": lambda self: None})()
        def cmd(self, c):
            _time.sleep(10)   # mas largo que cmd_timeout_s -- simula el pipe colgado
            return "nunca llega aqui"

    out = o._cmd_timed(_HangingR2(), "cualquier comando")
    assert out is None, "un comando colgado debe degradar (None), nunca bloquear indefinidamente"
    assert o._r2 is None and o._analyzed is False, "el pipe colgado debe descartarse para la siguiente llamada"


def test_r2oracle_axt_timeout_latches_and_short_circuits_future_xref_calls():
    # Bug real encontrado en vivo contra un PE con trucos anti-debug: `axt` se colgaba de
    # verdad dentro de r2 para TODA la sesion (no solo para un simbolo concreto) -- el timeout
    # por comando ya existente SI lo atrapaba cada vez, pero `_sinks()`/`_heap()` repiten axt
    # por cada candidato, asi que varios sinks cada uno pagando el timeout completo convertian
    # un paso de triage que deberia ser barato en varios minutos. Confirma el mecanismo en si
    # (sin r2 real, sin depender de encontrar OTRO binario que reproduzca el cuelgue): una vez
    # que `_cmd_timed` devuelve None para un comando axt, la SIGUIENTE llamada axt debe
    # degradar al instante (ni abrir el pipe, ni esperar el timeout otra vez).
    from binoracle.oracles.static_r2 import R2Oracle

    o = R2Oracle(__file__)
    o.cmd_timeout_s = 1.0
    calls = {"n": 0}

    def _fake_cmd_timed(r2, cmd):
        calls["n"] += 1
        return None   # simula el cuelgue -- cada llamada real "tarda" el timeout completo

    o._cmd_timed = _fake_cmd_timed
    o._pipe = lambda: object()        # nunca se inspecciona cuando no hay timeout real que simular
    o._ensure_analyzed_pipe = lambda: None
    o._analysis_timed_out = False

    first = o._run("axt @ sym.imp.memcpy")
    assert "timed out" in first
    assert calls["n"] == 1
    assert o._xref_timed_out is True

    second = o._run("axt @ 0x401000")
    assert "already timed out" in second, "la 2a llamada axt debe degradar sin intentar de nuevo"
    assert calls["n"] == 1, "no debio abrir el pipe ni invocar _cmd_timed una segunda vez"

    # un comando NO-axt (p.ej. 'ii') no esta afectado por el latch -- sigue intentandose normal.
    third = o._run("ii")
    assert calls["n"] == 2


def test_sinks_degrades_remaining_candidates_once_xref_engine_times_out():
    # Complementa el test anterior probando el flujo completo de `_sinks()`: una vez que el
    # primer axt de un sink se cuelga, el sink SIGUIENTE no debe intentar su propio axt (el
    # latch de `_run` ya lo corta), y el mensaje debe ser honesto, no basura.
    from binoracle.oracles.static_r2 import R2Oracle

    o = R2Oracle(__file__)
    real_calls = {"axt": 0}

    def _fake_run(cmd, analyze=True):
        if cmd == "ii":
            return ("[Imports]\n1 0x00401000 NONE FUNC KERNEL32.dll memcpy\n"
                    "2 0x00401010 NONE FUNC KERNEL32.dll printf\n")
        if cmd.startswith("axt"):
            if not o._xref_timed_out:
                real_calls["axt"] += 1
                o._xref_timed_out = True
                return "[r2 command timed out after 60s on this session (...) -- degrading]"
            return "[r2 cross-reference engine (axt//r) already timed out once in this session]"
        return ""

    o._run = _fake_run
    res = o._sinks()
    assert real_calls["axt"] == 1, "solo el primer axt debe parecer un intento real"
    assert "memcpy" in res.data and "printf" in res.data
    assert "timed out" in res.data
    # ninguna de las dos entradas debe colarse como si fuera un caller real resuelto
    assert "importado; sin llamador" not in res.data


def test_heap_reports_timed_out_allocs_cleanly_instead_of_parsing_garbage():
    # Bug real encontrado arreglando lo de arriba: `_heap()` parseaba CUALQUIER linea no vacia
    # de la salida de axt como "linea de caller real" -- el texto del degradado (una frase en
    # ingles, no una linea de r2) se colaba y producia buckets de caller inventados. Confirma
    # que ahora lo detecta y lo reporta aparte, sin alucinar un caller.
    from binoracle.oracles.static_r2 import R2Oracle

    o = R2Oracle(__file__)

    def _fake_run(cmd, analyze=True):
        if cmd == "ii":
            return "1 0x00401000 NONE FUNC KERNEL32.dll calloc\n2 0x00401010 NONE FUNC KERNEL32.dll free\n"
        if cmd.startswith("axt"):
            return "[r2 command timed out after 60s on this session (...) -- degrading]"
        return ""

    o._run = _fake_run
    res = o._heap()
    assert res.meta["xref_timed_out"] is True
    assert res.meta["candidates"] == [], "no debe inventar un candidato DOUBLE-FREE/UAF de texto degradado"
    assert "calloc" in res.data and "free" in res.data
    assert "timed out" in res.data


def test_module_invocation_propagates_main_exit_code():
    # Bug real encontrado corriendo batches de `binoracle ask`/`hunt` contra CTFs reales desde
    # un script de shell: `python3 -m binoracle.cli ...` SIEMPRE salia con status 0, aunque
    # `main()` internamente ya devuelve 130/1/2/3/etc. en cada error -- el `if __name__ ==
    # "__main__": main()` del final nunca envolvia esa llamada en sys.exit(), asi que el valor
    # de retorno se descartaba. Un run que fallaba (archivo inexistente, excepcion no esperada)
    # se veia IDENTICO a uno exitoso para el shell que lo invoco (`$?` == 0), rompiendo
    # silenciosamente cualquier automatizacion que confie en el exit code. El entry point
    # instalado (`binoracle`, via project.scripts en pyproject.toml) nunca tuvo este bug: el
    # wrapper que genera setuptools ya hace sys.exit(main()) el solo; esto solo afecta a
    # `python3 -m binoracle.cli`.
    import os
    import subprocess
    import sys as _sys

    ok = subprocess.run([_sys.executable, "-m", "binoracle.cli", "doctor"],
                        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        capture_output=True, text=True, timeout=30)
    assert ok.returncode == 0, "un comando que corre limpio debe salir con status 0"

    bad = subprocess.run([_sys.executable, "-m", "binoracle.cli", "explain",
                          "/does/not/exist/binary", "main"],
                         cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         capture_output=True, text=True, timeout=30)
    assert bad.returncode != 0, (
        "un binario inexistente debe propagar un exit code distinto de cero al shell "
        f"(stderr: {bad.stderr!r})"
    )


def test_ask_hunt_chat_now_actually_consult_the_knowledge_base(tmp_path, monkeypatch):
    # Gap real encontrado en vivo: `rag.build_kb_hint` (la logica real detras de "binoracle
    # learn hace que binoracle tenga sus propias resoluciones") solo estaba conectada en
    # `binoracle audit` -- `ask`, `hunt` y `chat` construian su AgentLoop SIN pasarle nunca
    # `kb_hint`, aunque AgentLoop lo soporta y `binoracle learn`/`train` existen especificamente
    # para hacer crecer esa base de conocimiento. El material aprendido no tenia ningun camino
    # hacia una investigacion en vivo que no fuera `audit`. Confirma que los tres ahora
    # construyen y pasan un kb_hint real al loop (capturado via el mensaje de sistema que el
    # LLM fake recibe), no solo que `build_kb_hint` funciona de forma aislada.
    import binoracle.cli as cli_mod
    from binoracle.config import load_config

    sentinel = "[[SENTINEL-TECHNIQUE-NOTE-FOR-THIS-TEST]]"
    monkeypatch.setattr(cli_mod, "build_kb_hint", lambda reg, store=None: sentinel)

    class _FakeLLM:
        def __init__(self):
            self.system_prompts = []
        def available(self):
            return True
        def chat(self, messages, *, json_mode=False, **kw):
            self.system_prompts.append(messages[0].content)
            return '{"action":"final","answer":"ok [src: x]","findings":[]}'

    fake = _FakeLLM()
    monkeypatch.setattr(cli_mod, "make_backend", lambda config: fake)

    config = load_config()
    config.state_dir = tmp_path / ".binoracle"
    binary = "samples/bin/ret2win" if __import__("os").path.exists("samples/bin/ret2win") else __file__

    import argparse
    args = argparse.Namespace(binary=binary, dynamic=False, output=None, html=None,
                              json=None, question="what is the flag?", no_verify=True)

    cli_mod.cmd_ask(args, config)
    assert fake.system_prompts and sentinel in fake.system_prompts[-1], (
        "cmd_ask no paso el kb_hint real al AgentLoop"
    )

    fake.system_prompts.clear()
    cli_mod.cmd_hunt(args, config)
    assert fake.system_prompts and sentinel in fake.system_prompts[-1], (
        "cmd_hunt no paso el kb_hint real al AgentLoop"
    )

    fake.system_prompts.clear()
    answers = iter(["what is the flag?"])   # una pregunta real, luego EOF para salir del REPL
    def _fake_input(_prompt=""):
        try:
            return next(answers)
        except StopIteration:
            raise EOFError
    monkeypatch.setattr("builtins.input", _fake_input)
    cli_mod.cmd_chat(args, config)
    assert fake.system_prompts and sentinel in fake.system_prompts[-1], (
        "cmd_chat no paso el kb_hint real al AgentLoop"
    )


def test_build_kb_hint_detects_self_recursion_and_surfaces_the_matching_skill():
    # Gap real encontrado en vivo resolviendo un CTF real (recur): su flag se computa con una
    # funcion recursiva sin memoizar (R(n)=2*R(n-1)+3*R(n-2)) XOR'd contra el ciphertext -- un
    # puzzle de computo puro, SIN sinks de overflow clasicos y SIN funcion win. `build_kb_hint`
    # solo construia su consulta desde hechos de mitigacion de exploits (checksec/sinks/win),
    # asi que nunca tenia ninguna senal para este tipo de reto -- la nota de tecnica
    # 'recurrence-keystreams' (aprendida via `binoracle learn` en un commit anterior) estaba
    # en la base de conocimiento pero JAMAS se recuperaba para el binario que la necesitaba.
    # Confirma el detector de auto-recursion contra un binario REAL compilado aqui (no un mock
    # del oraculo) y que el hint resultante SI incluye esa nota.
    import os
    import shutil
    import subprocess
    import tempfile
    import pytest
    from binoracle.oracles import build_registry
    from binoracle.rag import _detect_recursive_functions, build_kb_hint
    if not shutil.which("gcc"):
        pytest.skip("gcc no disponible")

    src = os.path.join(tempfile.mkdtemp(), "fib_recursive.c")
    binp = src[:-2]
    with open(src, "w") as f:
        f.write(
            "int fib(int n) {\n"
            "    if (n == 0) return 0;\n"
            "    if (n == 1) return 1;\n"
            "    return fib(n - 1) + fib(n - 2);\n"
            "}\n"
            "int main(int argc, char **argv) { return fib(argc + 5); }\n"
        )
    r = subprocess.run(["gcc", "-O0", "-fno-inline", "-o", binp, src], capture_output=True, timeout=30)
    if r.returncode != 0 or not os.path.exists(binp):
        pytest.skip("no se pudo compilar el fixture minimo en este entorno")
    try:
        reg = build_registry(binp)
        rec = _detect_recursive_functions(reg)
        assert any("fib" in name for name in rec), f"no detecto la auto-recursion real: {rec}"

        hint = build_kb_hint(reg)
        assert "recurrence-keystreams" in hint or "recurs" in hint.lower(), (
            "el hint no recupero la nota de tecnica aprendida sobre funciones recursivas "
            f"(hint: {hint[:300]!r})"
        )
    finally:
        for p in (src, binp):
            if os.path.exists(p):
                os.remove(p)


def test_detect_recursive_functions_has_no_false_positive_on_a_non_recursive_binary():
    # Contraparte honesta: un binario sin ninguna funcion que se llame a si misma no debe
    # reportar nada, confirmado contra un ret2win ya compilado en el repo (ninguna de sus
    # funciones es recursiva).
    import os
    import pytest
    from binoracle.oracles import build_registry
    from binoracle.rag import _detect_recursive_functions
    b = "samples/bin/ret2win"
    if not os.path.exists(b):
        pytest.skip("sample ret2win no compilado")
    reg = build_registry(b)
    assert _detect_recursive_functions(reg) == []


def test_mcp_investigate_cve_and_scan_tools_registered_and_wired():
    # Hueco real encontrado hoy: el servidor MCP exponia cve_chain (cadenas multi-CVE) y las
    # herramientas de RE binaria, pero NINGUNA forma de investigar una sola CVE autonomamente
    # (investigate_cve(), el nucleo del motor) ni de escanear un directorio de codigo fuente
    # (scan/UniversalEngine) -- las dos capacidades mas fundamentales del "dev autonomo" no
    # eran alcanzables via MCP en absoluto. Verifica que ambas herramientas se registran con
    # el contrato correcto y que investigate_cve pasa los argumentos reales a investigate_cve()
    # (cve_id, lang, budget_s, hints con source_url/endpoint/analyst_endpoint_lock) tal y como
    # lo hace el comando CLI real `binoracle investigate`.
    import binoracle.mcp_server as m
    names = {t["name"] for t in m._TOOLS}
    assert {"investigate_cve", "scan"} <= names

    captured = {}

    def _fake_investigate_cve(cve_id, config=None, lang="es", budget_s=300.0,
                               hints=None, use_cache=True, **kw):
        captured.update(cve_id=cve_id, lang=lang, budget_s=budget_s,
                        hints=hints, use_cache=use_cache)
        # The real Investigation dataclass, not a hand-rolled fake -- only cve_id is
        # required, every other field keeps its real default, so render_investigation()
        # (which reads ~15 fields) gets a genuinely valid object, not a guess at which
        # attributes it happens to touch.
        return _ca.Investigation(cve_id=cve_id)

    import binoracle.workflows.cve_agent as _ca
    orig = _ca.investigate_cve
    _ca.investigate_cve = _fake_investigate_cve
    try:
        out = m._HANDLERS["investigate_cve"]({
            "cve_id": "CVE-2024-1071", "source": "ultimate-member",
            "endpoint": "/wp-admin/admin-ajax.php", "lang": "es", "budget_s": 60,
        })
    finally:
        _ca.investigate_cve = orig
    assert isinstance(out, str) and "CVE-2024-1071" in out
    assert captured["cve_id"] == "CVE-2024-1071"
    assert captured["lang"] == "es"
    assert captured["budget_s"] == 60.0
    assert captured["hints"]["source_url"] == "ultimate-member"
    assert captured["hints"]["endpoint"] == "/wp-admin/admin-ajax.php"
    assert captured["hints"]["analyst_endpoint_lock"] is True

    scan_out = m._HANDLERS["scan"]({"source_dir": "binoracle/workflows", "cve_ids": []})
    assert isinstance(scan_out, str) and "Full Analysis" in scan_out
