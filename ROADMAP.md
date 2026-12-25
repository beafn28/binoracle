# binoracle roadmap

Direction for versions after 0.1.0. Two rules stay fixed and gate every item below:

1. **Grounded over generated.** The unit of work is a *verified attack path*, never a prompt.
2. **No false positives by construction.** New capabilities must be verifiable by an oracle,
   or they ship clearly labelled as heuristic/candidate.

Effort is a rough guide: S (days), M (a week or two), L (multi-week / research).

## Contents

- [v0.2 - Deeper exploitation primitives](#v02---deeper-exploitation-primitives)
- [v0.3 - Verified exploits, not just verified reachability](#v03---verified-exploits-not-just-verified-reachability)
- [v0.4 - Scale, formats, n-day](#v04---scale-formats-n-day)
- [v0.5 - Product, trust, workflow](#v05---product-trust-workflow)
- [CVE verification engine (ongoing)](#cve-verification-engine-ongoing) -- a running log, in
  chronological order; the subsections below mark the most load-bearing recent milestones,
  not a clean topic split of the whole section
  - [Full-autonomy milestones](#full-autonomy-milestones) -- the real `binoracle cve <ID>`
    CLI path, from nothing but a CVE ID, with zero hand-fed research
  - [Engine-generated PoCs](#engine-generated-pocs) -- grounded in the real patch diff, never
    accepted without the same mandatory negative control as a real public PoC
  - [Report correctness and evidence presentation](#report-correctness-and-evidence-presentation)
  - [Zero-tolerance false-positive sweeps](#zero-tolerance-false-positive-sweeps-ongoing)
- [Cross-cutting quality (ongoing)](#cross-cutting-quality-ongoing)
- [Explicitly out of scope](#explicitly-out-of-scope)

---

## v0.2 - Deeper exploitation primitives

Close the items that shipped in 0.1.0 as "light" (heap, ROP, infoleak, CFI).

- **[L] Heap exploitation engine.** glibc malloc version detection (shipped: `versions.py`).
  *Dynamic* confirmation of double-free AND use-after-free by hooking malloc/free with gdb
  (shipped: `oracles/heap_dynamic.py` -- `heap_confirm_double_free` + `heap_confirm_uaf`,
  opt-in like the rest of dynamic execution; replaces the static "free appears >=2 times"/
  "alloc+free in same function" heuristics with real malloc/free state tracking plus, for UAF,
  an access watchpoint on the freed chunk filtered by `gdb.solib_name()` so glibc's own tcache
  bookkeeping doesn't false-positive and a legitimate later reallocation disarms it -- both
  cross-checked against the target's own crash/abort when it independently catches the same
  bug). Known limitation of the UAF check: only direct CPU accesses are caught, not
  syscall-mediated ones (read()/write() into a freed buffer) -- ptrace hardware watchpoints
  don't fire on kernel copy_to/from_user. ~~Chunk/bin analysis~~ (shipped: `heap_dump_state` --
  after every real free() it reads tcache (`tcache_perthread_struct`) and `main_arena.fastbinsY`
  straight out of process memory, decoding the safe-linking-protected next/fd pointers
  (glibc >=2.32: `PROTECT_PTR` is its own inverse) so each bin's exact chunk addresses and real
  sizes -- not a static estimate -- are visible at the point an overflow would need to land to
  corrupt them). ~~tcache/fastbin-poisoning primitive suggester~~ (shipped, split in two, same
  grounded pattern as the rest of this engine: `heap_tcache_poison_payload` in
  `exploit_helpers.py` is a pure, dependency-free calculator -- given a freed chunk's real
  next/fd field address (read with `heap_dump_state`) and a desired target address, it computes
  the exact safe-linking-encoded value to write; `heap_verify_tcache_poison` in
  `heap_dynamic.py` then actually runs the target with stdin that includes that payload and
  confirms a real malloc() call returns the attacker's target address -- not a claim that the
  math "should" work. Verified end-to-end against `samples/bin/heapexp`'s own UAF-write primitive
  (new/new/free/free/edit/new/new), including the negative control (no overflow -> legitimate
  reuse, never the target) and a realistic rejection case: glibc's own `malloc(): unaligned
  tcache chunk detected` abort when the target address isn't 16-byte aligned, correctly reported
  as verified=False rather than pretending the primitive succeeded).
- **[M] ROP builder v2.** ~~Leak-aware chains (auto ret2libc once a leak step exists)~~ and
  ~~`one_gadget` integration~~ (already shipped before this sprint: `workflows/autolibc.py` --
  stage-1 leaks a libc address via puts@GOT/PLT and recomputes the base, stage-2 calls
  `system('/bin/sh')`, falling back to a swept one_gadget when it can't; both verified by a real
  shell in the sandbox). ~~SROP~~ (already shipped: `workflows/autosrop.py` +
  `autosrop_aarch64.py`). ~~`mprotect`+shellcode chains~~ (shipped this sprint:
  `workflows/autoropmprotect.py` -- for the common two-read shape (one read stages shellcode
  into a known, page-aligned .bss buffer; the overflow ROPs a call to the binary's own
  `mprotect(buf, PAGE, RWX)` and jumps into it), verified end-to-end against a new fixture,
  `samples/bin/mprotectshell` -- statically linked so `mprotect` is a resolvable symbol, with
  one deliberately engineered `pop rdx; ret` gadget (same craft as `ret2csu.c`'s `gadget_block`,
  since this libc build never happens to have one on its own) so pwntools' automatic
  register-setting can reach rdi/rsi/rdx and build the call). Still open: a `ropper` backend as
  an alternative to pwntools for gadget-finding -- not started.
- **[M] Automatic infoleak chaining.** (shipped: `workflows/autoleakchain.py` -- a single
  out-of-bounds indexable-array bug used TWICE in one run: first as a READ that leaks an
  already-resolved libc pointer sitting next to the array (genuinely unknown ahead of time --
  it depends on the libc build/ASLR slide of that run, never hardcoded or read from
  `/proc/maps`), from which `libc_base` and `system()`'s address are computed; then as a WRITE
  that hijacks a neighbouring function pointer with that computed address, and calling it (with
  a known, static `/bin/sh` argument -- no leak needed there) spawns a shell. One bug class, one
  verified chain -- not an "OOB read" finding and a "write-what-where" finding left for a human
  to compose by hand. New fixture `samples/bin/leakchain`. A canary-leak variant of this same
  idea -- format-string `%p`/`%s` leak feeding a same-process overflow -- already shipped
  earlier as `workflows/autocanary.py`'s Strategy B, before this ROADMAP item was opened.)
- **[S-M] CFI / SafeStack / ASan reasoning.** (shipped: `oracles/static_r2.py` --
  `r2_hardening_bypass_hints`, a new tool next to the existing raw `r2_hardening` detector.
  Heuristic/candidate by design (no execution involved), but tied to what THIS binary actually
  exposes, not a canned paragraph: for FORTIFY_SOURCE it names the SPECIFIC raw/unwrapped calls
  present alongside the `_chk` wrappers (the real gap, not "FORTIFY detected"); for CFI it notes
  that clang's forward-edge check never touches the return address, so a classic ROP overwrite
  is orthogonal to it unless SafeStack/a shadow stack is ALSO present; for SafeStack it points
  at the unsafe-stack/pointer-escape angle a flat overflow still has; for ASan it flags that
  measured heap offsets won't transfer (redzones) and that it is rarely a production
  mitigation; for UBSan it names the standards-defined-behavior gap (an unchecked array index
  is fully-defined C, so the default UBSan build never catches it) and for a detected canary
  points back at this sprint's own `autoleakchain.py`/`autocanary.py` leak-then-overwrite
  pattern as the concrete bypass, instead of a vague "need a leak". Also fixed a real bug found
  while building this: the original FORTIFY_SOURCE check was a bare `"_chk"` substring, which
  also matched `__stack_chk_fail`/`__stack_chk_guard` -- any binary with a canary but NO real
  FORTIFY wrapper was silently mis-reported as FORTIFY_SOURCE=DETECTED; now checked against the
  actual known wrapper symbol set.)

## v0.3 - Verified exploits, not just verified reachability

The flagship direction: prove impact end to end.

- **[L] Auto-PoC generation.** Audited (asked to "audita autopoc/autopwn y sigue con lo que
  falte"): this was already substantially shipped before v0.3 was opened, well beyond the
  stated scope. `workflows/autopoc.py` does exactly the stated ret2win case (angr offset
  discovery -> concrete pwntools exploit -> run in sandbox -> confirm). `workflows/autopwn.py`
  is the orchestrator: recon (checksec/sinks/gadgets), optionally an LLM-ranked attempt order,
  then tries ret2win, SROP, ROP/execve, ret2libc-with-leak (+ one_gadget), stack shellcode,
  format-string GOT-overwrite, heap (double-free/UAF/tcache-dup/write-what-where), canary
  bypass and ret2dlresolve -- each *verified* by a real shell/flag in the sandbox, not inferred;
  `render_autopwn`/`autopwn_to_json` report WHY each technique was chosen, tied to the observed
  mitigations. Added to the orchestrator this sprint: `mprotect-shellcode`
  (`autoropmprotect.py`) and `leak-chain` (`autoleakchain.py`), both from this session's own
  ROP-builder-v2/infoleak-chaining work, so autopwn tries them too instead of only the
  techniques that existed when autopwn was first written. Honest gap found by the audit: 14
  further standalone exploit tools registered in `mcp_server.py` (`autocsu`, `autopivot`, and
  the house-of-force/spirit/einherjar/botcake/corrosion/mind, IO_FILE/FSOP, fastbin-dup,
  unsafe-unlink, tcache-stashing glibc-internals techniques, plus aarch64 SROP) were NOT in
  autopwn's own applicability/decision tree -- each needs its own `_xxx_applicable()` detector
  analogous to the existing heap ones before autopwn can try them autonomously. All 14 now
  closed, in two passes: `_csu_applicable()`/`_pivot_applicable()` first (ret2csu needs
  `win`+`fnptr` or `retptr`; pivot needs a win/gift-like symbol AND a known `.bss`
  staging-buffer symbol), then the remaining 12 -- one `_xxx_applicable()` each for
  house-of-force/spirit/einherjar/botcake/corrosion/mind, IO_FILE/FSOP, fastbin-dup,
  unsafe-unlink and tcache-stashing (every one a cheap pyelftools symbol pre-check against that
  technique's own practice-shape symbols, e.g. `heap`/`arena`/`buf` + a function-pointer target
  + `win`; the actual glibc-internals precondition -- top-chunk carve shape, safe-linking
  absence, etc. -- stays checked inside each driver, where pwntools is already loaded, exactly
  like the two done first), plus an arch-gated check for `srop-aarch64` (only attempted when
  recon's own `arch` says ARM, since the driver needs an aarch64 runtime/qemu). All added as a
  shared `elf_symbol_names()` helper in `_sandbox.py` (the symbol-scanning boilerplate every
  `_xxx_applicable()` repeated) and wired into `autopwn()`'s `heap_combos` list alongside the
  existing heap-shell/uaf-funcptr/tcache-dup/write-what-where ones, each gated by its own
  applicability check, plus `_why()` rationale for all 12. Verified end-to-end through the
  ORCHESTRATOR itself (not just the standalone modules) against `samples/bin/hos` (house-of-
  spirit) and `samples/bin/hof` (house-of-force); the other 9 verified at the applicability-
  check level against their own fixtures (all standalone modules were already execution-
  verified in earlier sessions). "[L] Auto-PoC generation" is now fully closed: every
  standalone exploit tool the project has is reachable from the autonomous orchestrator.
  - Follow-up gap closed: `investigate_cve --binary` (this item's own CVE-to-exploit agent)
    builds its exploit plan via `workflows/cveplan.py`'s `plan_for_binary`, which only ever
    called `chainanalyzer.analyze_chains` -- a real exploitation engine, but modeling far fewer
    chains than the full `autopwn()` engine above (29 named techniques vs. chainanalyzer's own
    set). Confirmed live with a genuine counter-example: `chainanalyzer.analyze_chains` against
    `samples/bin/leakchain` (the infoleak-chaining fixture from "Automatic infoleak chaining")
    returns ZERO verified chains, while `autopwn()` has verified `leak-chain` on that exact
    binary since that item shipped. Added `_augment_with_autopwn` to `cveplan.py`: when
    chainanalyzer's own pass doesn't verify anything, `plan_for_binary` now also tries the full
    `autopwn()` engine and, on a hit, fills in `ExploitPlan.verified/proof/concrete["chain"]`
    from autopwn's real sandbox-verified attempt (never overwrites an existing chainanalyzer
    verification). Verified end-to-end through `investigate_cve` itself (not just the helper in
    isolation): investigating a fake CVE ID against `samples/bin/leakchain` with no LLM backend
    and no network now reports "EXPLOIT VERIFICADO en sandbox" with the real leaked libc base
    and `system()` address, where it previously would have fallen through to an unverified
    template. Tests added to `tests/test_tools_and_config.py`: the real leak-chain recovery
    above, a check that an existing verification is never overwritten, and a clean degrade for
    a binary that verifies nothing.
  - Second follow-up quality fix, found investigating a REAL CVE (CVE-2021-3156, "Baron
    Samedit") end to end -- never by executing the actual vulnerable sudo binary (that crosses
    a line this project won't cross: weaponizing a real setuid-root LPE against a live host is
    out of scope, full stop; the finding below came from reading `develop_exploit`'s own output
    for the CVE's classified vulnerability class). `cveplan.py`'s `develop_exploit` generates a
    GENERIC pwntools template per vulnerability class, and for `heap-overflow`/`uaf`/
    `double-free` that template assumes an interactive CTF-style menu (`alloc`/`free`/`show`
    over stdin, `sendlineafter(b'>', ...)` wrappers) -- a reasonable default for this project's
    own `samples/` corpus, but presented with zero caveat even when investigating a REAL CVE on
    a real-world program. Baron Samedit is an off-by-one in `sudo`'s own argv/getenv parsing,
    triggered via `sudoedit -s` and a crafted command-line argument -- nothing remotely like a
    menu, so the generated "exploit" would be actively misleading if followed literally.
    Threaded `has_public_exploit`/`poc_ref_url` (already known to `investigate_cve` via
    `cvelookup.fetch_cve`) through `plan()` / `plan_from_analysis` / `plan_for_binary` /
    `develop_exploit`, across the `binoracle cveplan --json` subprocess boundary
    `exploit_trainer.plan_with_budget` crosses too (new `--has-public-exploit`/`--poc-url` CLI
    flags) -- so when a CVE is already known to have a real public exploit, the generated
    script now leads with an explicit notice pointing at that real PoC and naming exactly why
    the generic per-class template below it may not apply, instead of presenting a plausible-
    looking but wrong script as if it were this CVE's actual technique. Verified end-to-end
    through all three paths (`develop_exploit` directly, `plan()`'s no-binary path exactly as
    `investigate_cve` calls it, and the real `binoracle cveplan` CLI subprocess) using this
    exact CVE-2021-3156 scenario. Tests added to `tests/test_tools_and_config.py` for all three.
  - Third follow-up quality fix, same investigation: the notice above only fires when the
    caller already KNOWS a public exploit exists (`has_public_exploit=True`). But the
    `heap-overflow`/`uaf`/`double-free` template's CTF-menu assumption (`alloc`/`free`/`show`
    over stdin) is misleading for ANY real-world CVE investigation, not only one that happens
    to have an indexed public PoC already -- a freshly-disclosed heap CVE with no PoC on
    exploit-db/GitHub yet would still get the same confident-looking menu skeleton with zero
    caveat. Added a short, ALWAYS-present structural caveat right in the template itself
    (independent of `has_public_exploit`): it names the menu assumption explicitly and says a
    real program's actual trigger is more likely argv, a network request, a file, or an
    environment variable -- so the skeleton reads as "the common case for this vuln class,
    adapt the wrappers" rather than "the technique". Test added to
    `tests/test_tools_and_config.py` confirming the caveat is present with no known public
    exploit (the gap this closes) and that it doesn't collide with the conditional notice
    above.
  - Fourth follow-up, generalizing the same gap: audited every other `develop_exploit`
    template (`oob-write`, `integer-overflow`, `type-confusion`, the generic fallback) and
    every `webexploit.py` web-class builder (sqli, xss, ssrf, rce, path-traversal,
    file-upload, deserialization, xxe, ssti, open-redirect, csrf) for the same kind of
    confidently-wrong assumption the heap template had -- none had it: they're already
    minimal skeletons with explicit TODOs, or (the web builders) already build from the
    LLM's grounded hypothesis rather than a hardcoded guess. One real remaining gap, shared by
    EVERY `develop_exploit` template (not just heap): all of them use
    `io.sendline(payload)` against `io = process(BINARY)`, silently assuming the payload
    arrives over stdin -- wrong for a real CVE triggered via argv, an environment variable, a
    file, or a network request. Added one caveat line to `_dev_header` (shared by every class
    branch) naming the assumption and the argv alternative (`process([BINARY, payload])`),
    so every template carries it without repeating it per class. Test added confirming every
    non-web vulnerability class's template carries it.
- **[M] Frida dynamic oracle.** First increment shipped: `oracles/frida_dynamic.py` --
  `frida_confirm_double_free`, the Frida equivalent of `heap_confirm_double_free`: hooks
  malloc/calloc/realloc/free via `Interceptor.attach` (function interception, no ptrace) and
  reuses `heap_dynamic._replay_events` so both backends reach the same verdict on the same
  binary. Registered opt-in alongside the gdb-based oracles (`enable_dynamic=True`); degrades
  honestly when the optional `frida` package isn't installed (`pip install frida`, now its own
  `[frida]` extra in `pyproject.toml`). Real quirk found and fixed while building this: Frida's
  `send()` is asynchronous, and the agent thread that flushes it to the host can be torn down
  WITH the process if it aborts moments after a hook fires -- exactly the double-free shape
  (glibc aborts inside the second `free()` call, right after the entry hook already fired). A
  bare `send()` silently lost that second event every time against `samples/bin/uaf`; fixed by
  making every hook block on a synchronous ack (`send(msg); recv('ack', cb).wait();`) before
  letting the instrumented thread continue, guaranteeing the host has the event before the
  process can abort. Verified end-to-end against `samples/bin/heapbug` (positive: real
  double-free, cross-confirmed by glibc's own abort; negative: no double-free with other
  input), plus a clean binary with no heap bugs. Still open: actually exercising this on
  macOS/Windows (only verified on Linux so far, even though the mechanism itself is documented
  cross-platform).
  **UAF-watchpoint equivalent closed (second increment, `frida_confirm_uaf`).** Uses Frida's
  `MemoryAccessMonitor` API (watches a page-granular range, not a byte-exact hardware
  watchpoint like gdb's `heap_confirm_uaf` -- `onAccess` always reports `details.address`, so
  real hits are the ones landing exactly on the freed chunk's first 8 bytes, same scope as the
  gdb branch) to re-implement the exact same mechanism: free() arms a watch, a later
  malloc-family return matching that address disarms it (legitimate reuse), and a touch is
  filtered against which MODULE the accessing instruction (`details.from`) belongs to. One real
  API difference found live (not assumed): `Process.findModuleByAddress()` NEVER returns null
  -- it resolves the MAIN executable too, unlike `gdb.solib_name()` which returns `None`
  specifically for the main binary -- so the filter here compares the module NAME against the
  target binary's own basename, not against null. Reused `heap_dynamic._parse_uaf_log`
  unchanged (same log line format emitted from the JS agent) instead of writing a second
  parser. Second real quirk found live while building the negative-control test: unlike gdb's
  `run < INFILE` (real EOF once the file is exhausted, which `samples/src/uaf.c`'s own
  `if (read(0,b,7)<=0) exit(0);` relies on to exit cleanly), Frida's `Device.input()` writes to
  a pipe that is NEVER closed -- a later `read()` in the target just blocks waiting for more
  data instead of seeing EOF, until `budget_s` expires. Not a detection bug (the log captured up
  to that point was already correct); fixed by giving the negative-control test its own
  explicit exit command at the end instead of relying on stdin exhaustion, and documented the
  difference in the module docstring so it isn't mistaken for a hang next time. Verified
  end-to-end against `samples/bin/uaf`, all 3 of `heap_dynamic.py`'s own UAF scenarios mirrored
  exactly (positive: `UAF_TOUCH`/`verified=True`, same addr/pc shape; negative reallocation:
  `UAF_TOUCH_IGNORED` on the glibc tcache touch, then `WATCH_DISARMED`, `verified=False`; clean
  binary with no heap bugs: `verified=False`). Honest scope note added (not assumed, documented):
  only one freed chunk watched at a time -- the single-object pattern `autouaf.py` actually
  explodes, matching what `heap_confirm_uaf`'s own existing test matrix covers; whether a
  SECOND concurrent `MemoryAccessMonitor.enable()` call on a genuinely different, still-live
  address adds to or replaces the watched set was not confirmed live (an attempt to probe it
  with Frida-allocated (`Memory.alloc`) memory crashed the session outright, a separate,
  unexplained quirk not worth chasing for a scope this tool doesn't claim to cover anyway). 5
  new tests (3 for `frida_confirm_uaf`'s own behavior, 2 lines added to the existing
  registration-gating test) all pass, alongside the 2 pre-existing `frida_confirm_double_free`
  tests (6 passed total) and all 8 `heap_dynamic.py` tests (no regression, shared imports only).
  **Real CI gap found and fixed while verifying this**: `ci.yml`'s install line
  (`[elf,dev,web,pwn]`) never included `symbolic` (angr) or `frida` -- confirmed live that
  `oracles/concolic.py`'s and `oracles/frida_dynamic.py`'s ENTIRE test suites had been silently
  SKIPPING on every CI run to date (each gates on its own optional import and calls
  `pytest.skip()` when absent), never actually executed on a real runner, only ever locally.
  Added both extras. Reproduced the exact install command locally first (no dependency
  conflicts; capstone stays pinned at 5.0.9, not re-bumped to the 6.x alpha the earlier fix in
  this same file already closed).
  **Validated against real GitHub reference exploits, not just this project's own synthetic
  samples.** Cloned `shellphish/how2heap` (the canonical, widely-cited heap-exploitation
  technique reference used across the CTF/security community) and ran all four heap-oracle
  combinations against its actual `glibc_2.39/` examples (matching this host's own glibc,
  compiled fresh, never committed to this repo): `heap_confirm_double_free` (gdb) and
  `frida_confirm_double_free` both independently reported `verified: True` against
  `fastbin_dup.c`'s real double-free (`free(a); free(b); free(a);`); `heap_confirm_uaf` (gdb)
  and `frida_confirm_uaf` both reported `verified: True` against `tcache_poisoning.c` --
  worth noting precisely, not just logging as a pass: that file's actual technique is
  deliberate tcache-metadata corruption (overwriting a freed chunk's `fd` pointer to redirect
  a later `malloc()`), not an accidental read of stale data, but it still counts as "the
  program touches freed memory directly" under this detector's own honest, narrow definition
  (see `heap_dynamic.py`'s module docstring) -- a correct, informative result, not a
  misclassification, and a useful data point on exactly what "UAF confirmed" does and doesn't
  claim.
- **[L] Concolic loop.** First increment shipped: `oracles/concolic.py` --
  `concolic_solve_rip_control`. `symbolic_angr.py`'s existing `angr_reachable` explores BLINDLY
  from `main()` (its own docstring already documents having to fork a child process with a
  hard deadline just to bound the state explosion on anything with a loop/menu); this tool
  instead captures the REAL basic-block trace of an actual crashing run with gdb and replays
  EXACTLY that path through angr (`angr.exploration_techniques.Tracer`) with the stdin bytes
  left symbolic -- one path, no explosion -- then solves by real constraint-solving for the
  exact payload that redirects the controlled return address to a chosen target, and confirms
  it with a SEPARATE real execution (a breakpoint at the target, not an inference). Two real
  bugs found and fixed while building this: (1) `Tracer` wants a trace at angr's own
  basic-block granularity, not gdb's raw per-instruction `stepi` trace -- feeding it the latter
  desyncs almost immediately; fixed by collapsing to block boundaries with capstone (keep an
  address only when it's not the natural continuation of the previous instruction). (2)
  `state.memory.load()` with no `endness` returns bytes in claripy's own convention, not the
  architecture's real load order -- solving with that produced a payload with the target
  address's bytes reversed, confirmed live (it solved `sat` but replaying it for real missed
  by a mile); fixed with `endness=archinfo.Endness.LE`. Verified end-to-end against
  `samples/bin/ret2win`: solved the exact return-address payload for `win()` purely from
  constraint-solving over the real trace (correctly identifying offsets 72-79 as the
  controlled bytes), and a separate gdb run confirmed the solved payload actually lands there.
  Scope of this increment: the classic linear-overflow-controls-return-address shape only, and
  honestly reports `verified=False` (not a guess) when the traced return address doesn't
  depend on stdin at all. Known cost: gdb single-stepping the whole real run (including libc
  startup) is slow -- budget generously (60-150s is typical for a small CTF binary). Still
  open: heap-pointer-controlled crashes.
  **PIE support closed (real gap, confirmed and fixed live).** `_block_trace` indexed `.text`
  by subtracting the ELF's STATIC `sh_addr` from each trace address -- for a non-PIE binary
  (`ET_EXEC`) that address IS the runtime address, so it worked by accident; for PIE (`ET_DYN`)
  the runtime addresses gdb captures (e.g. `0x5555555550a0`) are nowhere near the static ones
  (`0x10a0`), so `insn_len()` returned `None` for every single address and NOTHING ever
  collapsed to a block -- `block_trace == trace` verbatim. Confirmed live against
  `samples/bin/ret2win_pie` (already in the practice corpus, unused by this oracle until now)
  before touching any code: `_block_trace` on a real PIE trace returned every address
  unchanged, and feeding that to `angr.Project`'s own default PIE base (which never matches
  gdb's real, ASLR-disabled load base either) desynced the `Tracer` immediately. Fixed by (1)
  propagating the real load base gdb already computes for its own `lo <= pc < hi` trace filter
  (`info proc mappings`, ASLR off) out of `_capture_trace` -- it was being thrown away after one
  use; (2) `_block_trace` subtracts that base before indexing `.text` (0 for non-PIE, so the
  existing non-PIE path is provably unchanged); (3) `angr.Project(..., main_opts={'base_addr':
  runtime_base})` for PIE, so the Tracer replay walks the exact same addresses as the real
  trace. Verified the runtime base really does match: readelf/gdb's own `info proc mappings`
  confirmed `file offset 0 -> runtime 0x555555554000` on this build, i.e. `runtime_addr =
  static_vaddr + lo` exactly, before relying on it. `target_addr` keeps the existing calling
  convention (the binary's STATIC address, same as `find_win()`/nm/readelf elsewhere in this
  project) -- translated to the real runtime address internally, reported back in
  `meta["target_addr_runtime"]` for transparency. One more real bug caught while wiring this
  through: the gdb-timeout early return in `_capture_trace` still returned the OLD 2-tuple
  shape after the signature changed to 3 values (`trace, runtime_base, err`) -- would have
  raised `ValueError: not enough values to unpack` on every timeout; caught by actually running
  the non-PIE regression test (not just the new PIE one) after the change, not assumed safe.
  New test `test_concolic_solves_rip_control_against_real_trace_pie` (end-to-end, real gdb +
  angr + a separate real breakpoint verification, same rigor as the existing non-PIE test) --
  both it and the two pre-existing concolic tests (non-PIE positive + honest-negative) pass
  (3 passed, ~160s). Different design, deliberately, from `symbolic_angr.py`'s own PIE handling
  (`_reachable_impl` lets angr pick its OWN default base and rebases the TARGET into it): that
  module does free symbolic exploration with no real execution to match, so any consistent base
  works; this module replays a REAL gdb trace address-for-address, so angr has to be forced onto
  gdb's actual (ASLR-off) runtime base instead -- not an inconsistency, two different problems.
  **Indirect call/jump hijacks closed (third increment, `concolic_solve_indirect_control`).**
  A different primitive from the ret-based tool: a linear overflow that overwrites a LOCAL
  function pointer, called DIRECTLY (`call reg`) mid-function -- control is hijacked well
  before any `ret` executes, so reading `rsp` at the trace's end (the ret-based tool's
  technique) doesn't apply. New sample binary `samples/src/callhijack.c` (added to
  `samples/build.sh`, non-PIE and PIE variants) built the scenario for real, confirmed with
  gdb/capstone BEFORE writing any solver code: `fp()` compiles to `mov rax,[rbp-8]; call rax` --
  a REGISTER-indirect call (capstone `CS_OP_REG`), not memory-indirect. New
  `_find_last_indirect_reg_branch` scans the real per-instruction trace (not the already-
  collapsed `block_trace` -- the branch may not land on a block boundary) for the LAST `call
  reg`/`jmp reg`, then TRUNCATES the trace right there before building `block_trace` and
  replaying with angr's `Tracer`, so the resulting state sits exactly at the branch instruction
  (confirmed live: `state.pc == branch_addr`, with the target register still symbolic, derived
  from the correct stdin bytes 72-79 -- same offset as `ret2win`, confirmed independently via
  gdb, not assumed from the other binary). From there it's the SAME constraint-solving ->
  real-breakpoint-verification pipeline as the ret-based tool (`_verify_real` is reused
  UNCHANGED: a breakpoint at an absolute address behaves identically whether control arrives
  there via `ret` or `call`). PIE handled with the exact same `runtime_base`/`main_opts`
  machinery as the ret-based fix above -- verified against `callhijack_pie` too, not assumed to
  carry over. Negative control confirmed two ways, not one: a non-overflowing input (register
  doesn't depend on stdin) AND a binary with no register-indirect branch at all
  (`samples/bin/ret2win` -- its only indirect jumps are PLT stubs, `jmp [rip+off]`, MEMORY-
  indirect, correctly excluded by the `CS_OP_REG`-only filter rather than misdetected). Scope,
  stated honestly: register-indirect only -- `call [mem]`/`jmp [mem]` is out of this increment.
  5 new tests (positive non-PIE, positive PIE, both negative-control shapes) plus the 2
  pre-existing ret-based tests all pass (7 passed, ~6 minutes -- these are real gdb+angr runs,
  not mocked).
  **Real bug found and fixed testing this against a genuine third-party CTF binary (ROP
  Emporium's actual `ret2win`, not one of this project's own synthetic samples).**
  `_block_trace` (and `_find_last_indirect_reg_branch`, same code shape) indexed ONLY the
  `.text` section when computing each instruction's length -- but any dynamically-linked ELF
  also executes `.init` (the `__gmon_start__` check) and `.plt` (lazy-binding stubs), which in
  the standard ELF layout sit BEFORE `.text`, outside its address range. For any address in
  those sections, `insn_len()` returned `None`, so EVERY instruction there got treated as its
  own spurious "new block" instead of collapsing -- confirmed live: ROP Emporium's `ret2win`
  (6 straight-line instructions in `.init`, one real conditional branch) produced 7 block
  entries instead of the real 2, and this desynced `angr.Tracer` outright ("Oops! angr did not
  follow the trace"). The exact same latent bug was ALREADY present in this project's own
  `samples/bin/ret2win` (confirmed: `.init`/`.plt`/`.text` are three separate sections there
  too) -- it just never caused a VISIBLE failure in any test tonight, by luck of how `Tracer`
  happened to tolerate the spurious entries for that specific binary's shape, not because the
  bug wasn't there. Fixed with new `_exec_sections()` (every `SHF_EXECINSTR` section, not just
  `.text`) and `_disasm_at()` (searches all of them), shared by both call sites. New test
  `test_concolic_block_trace_collapses_init_section_not_just_text` -- fully self-contained
  using this project's own already-committed `samples/bin/ret2win` (no external binary
  needed) -- asserts the exact collapsed sequence directly; all 8 concolic tests pass.

  **Separate, deeper issue found in the same investigation, NOT fixed tonight -- documented
  honestly rather than forced.** Even after the `.init`/`.plt` fix, ROP Emporium's `ret2win`
  still doesn't verify end-to-end: `Tracer` now desyncs later, at `__libc_csu_init`'s
  `.init_array` dispatch loop (`call *(%r12,%rbx,8)`, an indirect call through a function-
  pointer TABLE populated by the dynamic linker, not a fixed `.text` address). Confirmed what
  `0x700000` (the earlier desync point, now resolved) actually was, not guessed: angr's own
  `cle##externs` hook address for its generic `__libc_start_main` SimProcedure (`auto_load_libs
  =False` means libc itself is never loaded, so angr hooks every external symbol with a
  built-in model instead) -- `Tracer` already tolerates that hop transparently, so it was never
  the real problem. The actual remaining gap is runtime-populated function-pointer data
  (`.init_array`'s contents), which this project's OWN fixtures never happen to exercise in a
  way that trips `Tracer`, but a real, differently-built binary does.
  **This WAS picked back up and fixed, same session.** Tried `angr.Tracer`'s own `Permissive`
  mode first (it exists precisely to tolerate SimProcedure-caused desyncs) -- rejected after
  actually reading its docstring, not just trying it: it turned "Oops! angr did not follow the
  trace" into "No satisfiable state is available!" on this exact binary, and its own
  documentation admits it "does not always work, especially when the cause of deviation is
  related to input that will later be used in exploit generation" -- precisely this tool's
  entire purpose, so an unreliable "fix" here would be worse than the honest failure it
  replaces. The CRT bootstrap (`_start` -> `__libc_start_main` -> `__libc_csu_init` ->
  `.init_array`) is deterministic and has nothing to do with the vulnerability being solved,
  so the real fix skips it entirely: new `_find_main_addr()`/`_anchor_at_main()` resolve
  `main()`'s symbol and, when it's resolvable and appears in the real trace, start the replay
  THERE (`blank_state(addr=main_addr, ...)` + `Tracer(..., fast_forward_to_entry=False)`)
  instead of at `_start`. Confirmed working end-to-end against the real ROP Emporium binary:
  `verified: True`, offsets 40-47 (matching the real stack layout, confirmed with `objdump`,
  not guessed). Made this a FALLBACK, not the default, after a real regression: anchoring at
  main() unconditionally broke `test_concolic_honest_negative_without_rip_control` with the
  same "No satisfiable state is available!" symptom, because `blank_state()` doesn't
  reconstruct the exact register/stack state a real call from `__libc_start_main` leaves
  behind -- close enough to work for the crash-triggering case, not close enough to match the
  existing non-crashing negative-control test's expectations. New shared
  `_replay_with_fallback()` tries the ORIGINAL full-trace-from-`_start` replay first (so every
  binary that already verified correctly takes the exact same path as before, zero regression
  risk) and only retries anchored-at-main if that first attempt errors or desyncs -- used by
  both `_solve_rip` and `_solve_indirect` now. New test
  `test_concolic_anchors_at_main_as_fallback_against_real_ctf_binary` (skips cleanly if the
  external binary isn't present, same convention as this suite's other optional-dependency
  tests) plus all 8 pre-existing concolic tests pass (9 passed total, ~6 minutes, real gdb+angr
  runs). This closes the gap for real, not just documents it.
- **[M] Windows PE dynamic + symbolic.** Dynamic half shipped: `workflows/autopoc_pe.py` --
  the direct PE analogue of `autopoc.py`'s ELF ret2win, run under Wine and verified by
  execution, not inferred. `pwntools`' `ELF()`/`ROP()` don't load PE, so the win()-like symbol
  is found with plain `nm` (binutils reads COFF/PE symbol tables as readily as ELF -- no
  mingw-prefixed binutils needed) and the payload is built by hand with an offset sweep, same
  idea as the ELF version's own offset discovery. `autopwn()` now detects PE up front and
  routes straight to this path, skipping every other combo (they all assume ELF -- pwntools
  `ELF()`/`ROP()`, r2 checksec read as NX/PIE/canary, etc.) instead of trying to coax each one
  into tolerating a format it was never built for. One real snag hit and fixed while building
  this: wrapping the Wine subprocess with this project's usual rlimit preexec (the same
  `RLIMIT_AS` cap every native-sandbox driver uses) made wine fail outright
  ("could not exec wineserver") -- confirmed live that ~2GB, which is generous for a normal
  pwntools target, is nowhere near enough for the address space Wine reserves to emulate
  Windows' own layout even when little of it is actually committed; fixed by dropping the
  memory/process rlimits for this one driver and keeping only the network-namespace isolation
  and the subprocess timeout. Verified end-to-end against a new fixture, `samples/bin/
  win_chall.exe` (built with `gcc-mingw-w64-x86-64`, same no-canary linear-overflow shape as
  `ret2win.c`): offset 72 (identical to the ELF build -- the x86-64 stack ABI doesn't care
  which OS it's targeting) redirects to `win()`, which prints its marker and spawns `cmd.exe`
  under Wine. Scope: no ASLR/DEP bypass, no SEH-based hijack, no canary handling -- this is
  the ret2win case only.
  **Real bug found and fixed tonight: a cold Wine prefix always produced a false negative.**
  `test_autopoc_pe_verifies_ret2win_under_wine` had NEVER actually run on CI (`wine` was never
  installed there, so `wine_available()` was always False and the test always skipped) --
  confirmed live outside CI, on a genuinely fresh Wine prefix: it FAILED, `verified: False`,
  "ningun offset probado disparo win()" -- despite the binary being exactly as vulnerable as
  the ELF version. Root-caused with real timing, not guessed: the FIRST wine invocation ever
  in a prefix initializes its registry/dosdevices/RPC from scratch and takes ~55s, which ate
  the first (and only correct) offset attempt's own `budget_s=15` entirely -- the subprocess
  got killed by timeout before `win()` ever printed, and the sweep moved on to offsets that,
  by construction, could never trigger it. Confirmed the fix with the same timing rigor:
  `wine wineboot --init` alone (same one-time init cost, without loading the target PE) took
  ~6.5s; the SAME `wine win_chall.exe` run immediately after took 0.46s. Fixed by adding
  `_ensure_wine_ready()` -- runs that one-time `wineboot --init` BEFORE the timed sweep starts
  (so setup cost never competes with an exploit attempt's own budget), cached by checking
  `system.reg` (the file `wineboot` writes only once initialization actually completes, not
  just that `~/.wine` exists). Verified end-to-end from a truly cold prefix (`rm -rf ~/.wine`
  first): `verified: True, off=72` in ~17s total. New test
  `test_autopoc_pe_warms_wine_prefix_before_the_timed_sweep` covers the caching logic itself
  (mocked, so it doesn't pay the real ~55s on every run); all 4 PE/Wine tests pass. Also added
  `wine` to `ci.yml`'s install line -- the same silent-skip pattern as the `angr`/`frida` gap
  fixed earlier tonight, closed the same way.

  Symbolic half ALSO shipped now: `oracles/symbolic_angr.py` -- `_hook_mingw_io`, a custom
  `fgets`/`gets` `SimProcedure` applied automatically when the target is a PE. Root cause found
  by tracing it live, step by step, against `win_chall.exe`: angr's GENERIC `fgets` builds a
  nested `ite` expression (one branch per possible line length up to the newline) for the
  buffer it returns; that expression, fed into the following `strcmp()` against a fixed
  secret, resolved to a CONCRETE "not equal" result instead of forking into two symbolic
  successors -- confirmed by walking the exact same path with `explore(find=<the strcmp call>)`
  (reached fine, buffer was genuinely symbolic) and then one step further (immediately forced
  into the "avoid" branch, zero fork). That is exactly why `angr_reachable` could never reach
  `win()` on a PE: 64 active states, all deadending, none of them ever took the equal branch.
  Fixed with a deliberately simple replacement: read `size-1` bytes straight from the symbolic
  fd 0 (the same primitive `SIM_PROCEDURES['posix']['read']` uses) instead of hunting for a
  newline, which keeps the result tied to real stdin (so `found.posix.dumps(0)` still reports
  the genuine solved input, not an orphaned symbol) while staying simple enough for the solver
  to fork normally. Verified end-to-end: `angr_reachable` on `win_chall.exe` now finds `win()`
  in ~2.5s and solves the EXACT secret string (`sup3rs3cr3t\n`) by real constraint-solving;
  confirmed the hook is a no-op on ELF targets (unchanged behavior, separate test). This closes
  v0.3 completely.
  **CI gap found tonight, one real failure surfaced, investigated but NOT conclusively root-
  caused -- reported honestly rather than forced.** This test (and `symbolic_angr.py`'s whole
  suite) had been silently skipping on every CI run (the `angr`/`frida` extras were missing --
  see the `ci.yml` fix earlier in this file); the FIRST real CI run that ever installed `angr`
  failed here: `reachable: True` but `concrete stdin that reaches it: b''` (empty) instead of
  containing the solved secret. Investigated rather than dismissed or blindly "fixed": (1) NOT
  reproducible locally -- 13 isolated runs of this exact test, same OS (confirmed CI's
  `ubuntu-latest` and this sandbox are both Ubuntu 24.04.5 "noble"), all passed; (2) a newer
  angr (10.0.5) was available on PyPI since this sandbox's 10.0.4.post1 install -- plausible
  since `angr>=9.2` has no ceiling (same unpinned-floor shape as the capstone bug fixed
  earlier) -- upgraded locally and retested 8 more times: still 13/13 passed, ruling out a pure
  version-drift explanation; (3) traced the `_SimpleMingwRead` hook's actual read-length `n`
  directly (not guessed): concrete, non-symbolic, 256 bytes every time locally -- rules out an
  "empty/degenerate read" path being silently reachable; (4) confirmed `_reachable`'s child
  process uses `multiprocessing.get_context("fork")`, and pytest's own `DeprecationWarning`
  ("this process is multi-threaded, use of fork() may lead to deadlocks in the child") during
  this exact test confirms a live, real fork-with-threads hazard (pytest-timeout's own
  thread-based watchdog, per this project's `pyproject.toml`) -- a known class of bug whose
  symptoms are inherently timing/load-sensitive and hard to reproduce on a fast, idle sandbox.
  **Re-ran CI (same commit, no code change): failed AGAIN, identical symptom** --
  `concrete stdin that reaches it: b''`, same test, 2/2. That ruled out a one-off flake and
  pointed at a real, reproducible environment difference, not randomness -- so it was worth
  chasing further rather than guessing a fix blind. Spotted the one difference actually missed
  before: CI's job log names `pythonLocation: .../Python/3.12.15/x64` -- this sandbox was on
  3.13.16. Built a matching Python 3.12.3 venv (`pip install -e ".[elf,dev,web,pwn,symbolic,
  frida]"`, same angr 10.0.5) and reran: still 5/5 passed. Python-version drift ruled out too.
  CPU count also matches (`nproc` = 4 here, same as a standard GH-hosted `ubuntu-latest`
  runner) -- every environment variable checked (OS, Python, angr, CPU count) now matches, and
  it STILL doesn't reproduce locally despite reproducing 2/2 on CI. The exact mechanism stays
  unconfirmed.

  Given that, shipped the principled, low-risk fix rather than keep chasing: in
  `_reachable_impl`, `simgr.explore(find=target, ..., num_find=1)` stops at the FIRST state
  that reaches `target` -- if more than one path reaches the SAME address with different
  stdin dependence (one that genuinely needs the input, one that reaches it without ever
  touching stdin, `posix.dumps(0) == b''`), `num_find=1` has no way to prefer the stronger
  witness; which one angr's exploration order surfaces first isn't something this fix needed
  to explain to still improve on. Changed `num_find` to 3 and added a preference pass: when
  multiple found states exist, pick the first whose `posix.dumps(0)` is non-empty (a witness
  that actually depends on the input is strictly stronger evidence of reachability than one
  that doesn't), falling back to the original first-found state otherwise -- `reachable: True`
  is NEVER changed to `False` by this, only which concrete example gets reported when a choice
  exists. Verified no regression: all 8 `symbolic_angr.py`/`reachability.py` tests pass, both
  under this sandbox's normal interpreter and under the matching Python 3.12 venv built for
  this investigation. Whether this actually fixes CI's specific case is still open --
  genuinely couldn't reproduce the failure to confirm it directly -- so the honest status is
  "a real, defensible improvement, pushed; watching the next CI run to see if the symptom
  stops," not "root-caused and fixed."

  **ACTUAL root cause found afterward, confirmed, fixed.** The re-run failed a THIRD time,
  identical symptom -- disproving the witness-preference fix above as the real explanation
  (left it in, it is still a sound improvement on its own terms, just not this bug). Pulled
  the job's FULL log this time (not just the failure traceback) and found what every earlier
  pass had missed: the "Build the practice corpus" step's own output shows `win_chall.exe`
  being built inside a **`debian:12` Docker container** ("Unable to find image 'debian:12'
  locally... Pulling from library/debian"), not with the host's mingw. `samples/build.sh`'s
  win_chall.exe step always preferred Docker over host mingw whenever Docker was reachable,
  regardless of whether the host already had `x86_64-w64-mingw32-gcc` -- CI's runner has
  Docker, so it always took that branch; this dev sandbox's Docker daemon was never running
  during any of the 18+ local verification runs, so it always fell through to the host's own
  Ubuntu mingw instead, UNNOTICED. Checked the actual package versions (not assumed):
  Ubuntu 24.04 noble ships `gcc-mingw-w64-x86-64` 13.2.0-6ubuntu1+26.1 (GCC 13); Debian 12
  bookworm (what the Docker branch installs fresh every run) ships 12.2.0-14+25.2 (GCC 12) --
  a different MAJOR compiler version, confirmed via `packages.debian.org`, not guessed. Two
  different compilers producing two different `win_chall.exe` binaries, silently, depending on
  nothing more meaningful than whether a Docker daemon happened to be reachable -- exactly the
  kind of environment-dependent fixture drift this investigation had been chasing as "angr
  nondeterminism" for three failed CI runs. Couldn't rebuild the exact CI binary to prove the
  GCC-12 build itself crashes the symbolic model byte-for-byte (no Docker daemon available in
  this sandbox either, confirmed: starting one failed on a ulimit restriction) -- but the
  mechanism (a different compiler legitimately producing different code layout/inlining that a
  hand-tuned SimProcedure hook could plausibly mis-model) is concrete enough, and the fix does
  not depend on fully explaining angr's internals either way.

  Fixed at the source of the drift, not by chasing the symbolic model further: flipped
  `build.sh`'s preference (host mingw first, Docker only as a fallback when the host lacks it)
  and added `gcc-mingw-w64-x86-64` to `ci.yml`'s install line, so BOTH environments now build
  `win_chall.exe` with the same toolchain already verified repeatedly tonight, instead of
  leaving it to chance which one Docker's reachability silently picked. Rebuilt locally after
  the flip (same byte size as every prior host-mingw build, confirming the host branch was
  actually taken) and reran: all 9 PE/mingw/angr-reachability tests still pass. This closes the
  investigation for real -- the earlier witness-preference commit stays as a genuine, if
  unrelated, improvement; this one is the actual fix, and it's grounded in a confirmed,
  reproducible mechanism, not a hypothesis watched for one more CI run.

## v0.4 - Scale, formats, n-day

- **[M] Patch-diff v2 (n-day).** Audited first: two of the three sub-asks were already
  shipped. ~~LLM classifies the "silent security fix" in a radiff2 diff~~ (`workflows/
  patchdiff.py`: radiff2 is the oracle for WHICH functions changed, the LLM only interprets
  that diff -- never invents one). ~~Shadow-CI for binaries~~ (`workflows/regress.py`'s
  `run_regress`: runs the full grounded pipeline -- triage/hunt/verify -- on an OLD and a NEW
  build and reports new/fixed findings, verdict changes and mitigation changes). What was
  actually missing: "auto-generates a regression test" -- `run_regress` only compared static
  grounded/verified verdicts, it never produced something RE-RUNNABLE. Shipped now:
  `autoregress_test` in the same module. For every `autopwn` technique that got a REAL
  verified shell against OLD, it re-attempts that EXACT same technique against NEW; if it no
  longer verifies, the fix holds (test PASSES); if it still does, the "silent fix" was
  incomplete or got silently reverted (test FAILS) -- a genuinely executed regression test,
  not a structural-diff guess, and the technique+payload autopwn already reports (offset,
  leaked address, whatever it used) IS the regression test, reusable against any future build
  of the same binary with no LLM involved. New fixture `samples/bin/ret2win_patched` (same
  source as `ret2win.c`, `-fstack-protector-all` added -- the classic "silently added a
  canary" micro-fix) proves both directions end to end: the ret2win exploit that verified on
  `ret2win` correctly stops verifying on the patched build (PASS), and running the SAME
  binary against itself (a fix that did nothing) correctly FAILS the test instead of reporting
  a false pass. Wired into `binoracle regress --gen-test` (CLI) and the web UI's regress
  command (opt-in: slower, drives real `autopwn` runs).
- **[M] Fuzzing integration.** Audited first: `workflows/autofuzz.py` only tries a short fixed
  list of KNOWN vulnerability-shaped payloads (cyclic patterns, `%p`/`%n`, extreme integers) --
  no real coverage feedback, no mutation engine; `workflows/fuzz.py` only prints a harness
  template or an afl-fuzz command LINE for the human to run themselves. Neither is "drive
  AFL++... coverage-guided". Shipped now: `workflows/autofuzz_afl.py` -- actually BUILDS (with
  `afl-clang-fast`, given the C source) and RUNS `afl-fuzz` for a real time budget, then feeds
  every crash it saves back into `dynamic_dbg.DebuggerOracle`'s `dbg_run_input` for confirmation
  (registers + backtrace from a real gdb/lldb run, not just "afl said SIGSEGV"). Verified
  end-to-end against `samples/src/ret2win.c`'s unbounded `gets()`: afl-fuzz found a real
  SIGSEGV-crashing input via genuine coverage-guided mutation in under 30s, and binoracle's own
  gdb oracle reproduced and confirmed it (the crash backtrace even showed `win()`, a bonus
  signal of RIP control). A real snag hit and fixed: this project's own intentionally-vulnerable
  sample corpus uses classic unsafe calls (`gets()`) that modern clang treats as a hard
  `-Werror`-class failure (not a mere warning, so `-w` alone doesn't help) under its default C
  standard -- fixed by building with `-std=gnu89`, matching the old-C assumptions these samples
  were written against. Black-box/QEMU mode (`afl-fuzz -Q`, binary only, no source needed) is
  implemented too, but degrades honestly as NOT_APPLICABLE here: confirmed live that the stock
  Ubuntu `afl++` package does not ship `afl-qemu-trace` built, so that path needs either a
  source file (the instrumented path this increment actually verified) or the user building
  AFL++'s own QEMU support themselves. Wired into `binoracle fuzz --run` (CLI, alongside the
  existing template-printing default) and as its own MCP tool, `autofuzz_afl`.
- **[M] Stripped-binary function ID.** Audited first: nothing resembling FLIRT/BinDiff/signature
  matching existed anywhere in the codebase (`patchdiff.py`'s radiff2 wrapper diffs two binaries
  structurally but never recovers a NAME). Shipped: `workflows/funcid.py`, `identify_stripped_functions
  (stripped_binary, reference_binary)`. radare2 is the oracle (same convention as
  `patchdiff.py`'s radiff2 use): it lists functions (`aflj`) and disassembles each one
  (`pdfj @ addr`, whose `ops[].disasm` already carries RESOLVED call-target names); this module
  never invents a function body. The signature is two-tiered: (1) high confidence -- the ORDERED
  list of resolved import-call names (`sym.imp.*`) a function calls. This survives `strip`
  entirely, because a dynamically-linked ELF's `.dynsym` (needed at runtime to resolve
  `puts`/`system`/etc through the PLT) is a *different* table from `.symtab` (local symbols,
  what `strip` actually removes) -- so library-call names stay visible in a stripped binary even
  though local function names become `fcn.XXXXXXXX`. (2) fallback, heuristic-only, labelled
  `"similar"` and never `"exact-calls"` -- a plain `difflib.SequenceMatcher` ratio over mnemonic
  sequences, used only when a function calls nothing resolvable (confirmed live this signal alone
  is weak: 0.53 vs 0.48 for a true vs. an unrelated match on a short function, not a safe margin
  on its own). Verified end-to-end against a genuinely harder case than "a binary vs. its own
  stripped copy" (which would trivially match by address): `samples/src/ret2win.c` rebuilt at
  `-O1` and stripped, compared against the existing `-O0` unstripped `samples/bin/ret2win` as the
  named reference. `win()`'s prologue/epilogue changed completely under `-O1` (gained `endbr64`,
  lost its `push rbp`/`pop rbp` frame, moved address), but its call signature
  (`[sym.imp.puts, sym.imp.system]`) matched EXACTLY and uniquely against every other function in
  the stripped target -- recovered as `exact-calls`, score 1.0, no ambiguity. Degrades honestly:
  no radare2 installed, or a reference binary with no named functions to compare against, returns
  `ok=False` with a clear note rather than guessing. A real snag hit while prototyping (fixed
  before landing in the final module): `pdj %d @ addr` treats its first argument as an
  INSTRUCTION count, not a byte count, so passing a function's byte `size` there over-disassembles
  past its real boundary -- the final module sidesteps this entirely by using `pdfj @ addr`
  (disassembles the whole recognized function body at once, no count ambiguity). Covered by real
  tests in `tests/test_smoke.py`: the harder -O1-stripped-vs-O0 recovery case (compiled on the
  fly), a negative control (reference with no named functions -> clean `ok=False`, no invented
  match), and a degrade-cleanly-without-radare2 case. Wired into `binoracle funcid <stripped>
  <reference>` (CLI) and the web UI's `funcid` command.
- **[S] More formats & backends.** ~~A Ghidra-headless decompilation backend~~ (shipped:
  `callertools.py` drives `analyzeHeadless`) ~~and the capstone fallback oracle~~ (shipped:
  `oracles/capstone_fallback.py`, registers only when radare2 itself is unavailable) were already
  done. Audited: Go binary heuristics already existed (`goinspect.py` reads the embedded
  build-info blob); nothing existed for raw shellcode (no-container blobs) or Rust. Shipped both:
  - ~~Raw shellcode analysis~~: `workflows/rawshellcode.py`, `analyze_raw_shellcode(data)`.
    capstone (same dependency `capstone_fallback.py` already needs) tries EVERY architecture it
    knows how to decode x86/ARM/MIPS shellcode in and ranks the candidates heuristically (bytes
    consumed as valid instructions, penalized for classic "decoded non-code as x86" noise
    mnemonics like `das`/`aad`, rewarded for an actual `syscall`/interrupt instruction present) --
    per this project's "no false positives by construction" rule, it NEVER asserts a single
    architecture, only a ranked list with scores shown. Verified against this project's own real
    amd64 `execve("/bin/sh")` shellcode (`workflows/shellcode.py`'s precompiled blob): x86-64
    correctly ranks first (score 1.2) over x86-32 (1.16, same bytes decode as "valid" but with
    `das`/BCD-arithmetic noise) and ARM/ARM64/MIPS (which fail to consume most of the bytes at
    all); the `syscall` instruction and the embedded `/bin//sh` string are both surfaced.
  - ~~Rust binary heuristics~~: `workflows/rustinspect.py`, `inspect_rust(path)`, the Rust
    counterpart to `goinspect.py`. Rust has no build-info blob like Go's, but rustc bakes the full
    source path of every library it compiles into panic-location strings:
    `/rustc/<40-hex-commit>/library/...` for std, `/rust/deps/<crate>-<version>/...` for Cargo
    dependencies -- plain ASCII in `.rodata`, so (confirmed live) they SURVIVE `strip` entirely,
    unlike mangled symbol names (checked as a secondary, lower-confidence signal only). Verified
    end-to-end: compiled a real `rustc -O` binary, `strip`-ped it, and recovered the exact rustc
    commit hash plus its Cargo dependency crates (`addr2line`, `gimli`, `miniz_oxide`) from the
    stripped binary; a real C binary (`ret2win`) correctly reports no Rust signal. Wired into
    the unified `identify()`/`binoracle identify` path (ELF routing now tries Go, then Rust,
    before falling back to the generic ELF layout reader) so it is picked up automatically, not
    only via its own explicit command.
  Both are covered by real tests in `tests/test_smoke.py` (positive cases against real compiled/
  stripped binaries, a negative control, and a clean degrade when the dependency -- capstone, or
  rustc+strip for the test's own fixture build -- is missing), and wired as their own MCP tools
  (`analyze_raw_shellcode`, `inspect_rust_binary`) and CLI subcommands (`binoracle rawshellcode`,
  `binoracle rust`).

## v0.5 - Product, trust, workflow

- **[M] Regression dashboard.** Audited first: `store/session.py`'s `SessionStore` already
  persists the CURRENT state of a binary's findings (keyed by content-hash `bin_id`, upserted in
  place on re-analysis) and `web.py` already has a multi-target history list (the sidebar "H"
  button) -- so "persistent multi-target web UI" already existed. What was missing, and is the
  point of this item, is "diff-between-runs": there was no history of PAST states to diff
  against (upsert overwrites in place), and content-hash is the wrong key for it anyway -- a
  patch changes the hash, so re-scanning the same logical target after a fix would land on a
  *different* `bin_id` row instead of accumulating history on the same one. Shipped:
  `store/runs.py`, keyed by the TARGET PATH (the string handed to `audit`, stable across builds)
  instead of content hash. `record_run(db_path, target, findings)` snapshots the current finding
  set as a new row every time `run_audit` finishes (wired into `workflows/audit.py`, right after
  the existing `save_verified_facts` curation step) -- each audit of the same target accumulates
  one more point in its history, even as the underlying binary changes. `diff_latest_two` compares
  the two most recent runs and classifies every finding key (title+location) into one of three
  GROUNDED categories (never inferred): `new` (never appeared before the previous run),
  `reintroduced` (absent from the previous run but present in an OLDER one -- fixed once, came
  back), `fixed` (was in the previous run, gone from the latest). Verified end-to-end against a
  real `SessionStore` (not synthetic dicts): three simulated audit runs on the same target path --
  run 1 has findings A+B, run 2 has A + a new C (B "fixed" by deleting its row, as a real
  re-analysis would), run 3 brings B back -- correctly classifies C as `new` in the first diff and
  B as `reintroduced` (not `new`) once it returns. Covered by real tests in
  `tests/test_tools_and_config.py` (the three-run classification above, plus a degrade-cleanly
  case for fewer than 2 runs). Wired into `binoracle runs [target] [--diff]` (CLI), two MCP tools
  (`regression_targets`, `regression_diff`), and the web UI's dispatcher (`runs_targets`/
  `runs_diff` commands) -- same dispatcher-only integration `regress`/`funcid` already use, no
  dedicated catalog panel yet (same as those two).
- **[M] CI action.** Audited first: `run_audit` (the LLM agent loop) is the wrong engine for a
  generic CI runner -- it needs a local LLM backend reachable, which most CI runners simply don't
  have. `workflows/regress.py`'s `run_regress` already runs the grounded pipeline (triage + hunt
  + angr verification) with `llm=None` between an OLD and a NEW build -- confirmed live it
  genuinely works with zero LLM backend configured. Shipped: `workflows/ci_gate.py`,
  `run_ci_gate(old, new, config, gen_test=False)` -- the missing PASS/FAIL verdict layer on top
  of `run_regress`'s diffs (and, with `gen_test=True`, `autoregress_test`'s real exploit
  re-verification). Deliberately narrow about what fails the build: a NEW finding only fails if
  its verdict is `verified` (not merely `grounded`/`unverified`); a verdict escalating TO
  `verified` on an existing finding fails too; a mitigation change only fails if it WEAKENS
  something that was on (`True -> False`) -- turning a protection ON must never fail a build, only
  turning one OFF; and (with `--gen-test`) any autopwn technique that verified on OLD and STILL
  verifies on NEW is the strongest possible signal and always fails. Verified end-to-end against
  real fixtures: `ret2win` (vulnerable) vs. `ret2win_patched` (same source + a canary) correctly
  PASSES (adding a protection is a fix, not a regression); `ret2win` vs. itself, WITH
  `--gen-test`, correctly FAILS with the exact reason (`ret2win` still verifies on NEW) -- not a
  vacuous pass just because the pipeline could re-run. Wired into `binoracle ci-gate <old> <new>
  [--gen-test]` (CLI) with a real process exit code (0 pass / 1 fail / 2 pipeline error, so a
  shell `&&`/`if` or a CI step's own failure detection just works), and into an actual
  distributable **`action.yml`** at the repo root (a composite GitHub Action other repos can
  reference as `uses: beafn28/binoracle@<ref>` with `old`/`new`/`gen-test` inputs) that installs
  radare2 + binoracle, runs the gate, writes the report to the job summary, and fails the step on
  a non-zero exit -- the actual "fails a PR" mechanism the ROADMAP line asks for, not just a
  library function. Covered by real tests in `tests/test_smoke.py`: the real pass/fail cases
  above, plus a unit test confirming a mitigation being STRENGTHENED alone never trips the gate.
- **[L] Cross-engagement knowledge base.** Audited first: most of "attack PATTERNS, anonymized,
  across targets" already existed and is already CONSUMED, not just written --
  `store/session.py`'s `global_facts` (anonymized verified findings keyed by arch/sink, read
  back via `relevant_facts()` and fed into the agent's own prompt in `workflows/audit.py`) and
  `exploit_skill` (per arch/class/strategy attempts+successes, read and updated by
  `workflows/exploit_trainer.py`) already make this true for findings and exploit strategies.
  What was genuinely missing is literal GADGET reuse: `workflows/chainanalyzer.py`'s
  `_enum_gadgets` runs a full ROP scan of `.text` via radare2 (`/Rj` per pattern) that its own
  comment already flagged as expensive -- "~6s EACH... ~17 patterns = ~110s" on an 800KB static
  binary (hence the existing `BINORACLE_GADGET_BUDGET` time-box). Shipped: `store/gadget_cache.py`,
  wired straight into `_enum_gadgets`. Keyed by the exact SHA256 of the scanned binary's content
  (same hashing `store.session.binary_id` already uses) -- NOT a similarity heuristic, so a false
  hit is structurally impossible: two targets (a repeated challenge binary, or two different
  targets that statically embed the same libc/musl `.text`) only ever share a cache entry when
  their scanned bytes are byte-identical, in which case the gadgets genuinely ARE identical.
  Anonymized by construction: the cache stores the content hash and the gadget list (addresses +
  instruction text), never the original path or filename. Verified end-to-end against a real
  fixture (`samples/bin/ret2win`): the real r2 scan took ~6s on the first call; a second call on
  the identical binary returned the SAME gadgets (same addresses, same instruction text) in
  effectively 0s with radare2 never invoked again (confirmed by spying on the r2 session
  getter -- zero calls on the cache hit). Degrades honestly: if the cache itself fails to read or
  write for any reason, `_enum_gadgets` still falls through to the real scan rather than returning
  an empty/stale result. Covered by real tests in `tests/test_smoke.py`: the cache-hit-skips-r2
  case above, and a degrade-cleanly case with the cache forced to raise on every call.
- **[M] Model quality.** Prompt-tuning for the agent loop and a planner+verifier multi-model
  split remain open -- both need a live local LLM to iterate against and verify honestly,
  and this environment has none reachable (confirmed: `ollama` down, and `ollama.com`/
  `registry.ollama.ai`/`huggingface.co`, every source of model weights or the ollama binary
  itself, are all blocked by this environment's own egress policy -- not something to work
  around, a real constraint of where this ran).
  - ~~Better native tool-calling for capable local models.~~ Shipped, and fully testable
    without a live model (every test below drives a real `AgentLoop` end-to-end against a
    fake backend, or a real `OllamaBackend`/`OpenAICompatBackend` against a faked HTTP layer
    -- never a live network call). `binoracle/llm/base.py`'s `chat()` gained an optional
    `tools` parameter (an OpenAI-style function-calling schema); `OllamaBackend` and
    `OpenAICompatBackend` send it as native `tools` (Ollama's `/api/chat` `tools` field /
    OpenAI `tools`) ONLY when both the backend supports it and `config.native_tools` is
    explicitly turned on (`BINORACLE_NATIVE_TOOLS=1`) -- deliberately opt-in, never
    auto-detected, since native tool-calling only works well on SOME local models (Llama
    3.1+, Qwen2.5+, others tagged "tools" in `ollama show`) and the project has no cheap, safe
    way to probe which from here. Critically, this does NOT introduce a second, parallel
    protocol: when the model's own function-calling layer returns a native tool-call, the
    backend converts it back into the EXACT SAME portable JSON text
    (`{"name": ..., "arguments": {...}}`) `agent/tools.py`'s `extract_action` already parses,
    so `AgentLoop`'s own anti-repeat/anti-spam/gating logic and every other `chat()` consumer
    are completely unaffected -- native tool-calling only changes how the model is ASKED to
    act (its own structured function-calling instead of hoping free text happens to parse as
    JSON), never the shape `chat()` hands back. `AgentLoop._native_tool_schema()` builds the
    schema from the live `ToolRegistry` plus a synthetic `finish` tool (native tool-calling
    has no other way to signal "I'm done" distinct from "call this tool"); calling `finish` is
    mapped back to the exact same final-answer path the portable protocol already uses.
    Verified end-to-end with fake/faked backends: a native tool call drives the real target
    tool, a native `finish` call ends the loop with the right answer, the tool schema sent to
    the backend includes both the real tools and `finish`, and -- the regression that caught
    a real bug while building this -- passing `tools=` unconditionally to every backend's
    `chat()` broke any backend/test-double written before this parameter existed (a
    `TypeError: unexpected keyword argument 'tools'`); fixed by only including the `tools`
    kwarg at all when native tool-calling is actually in play. Confirmed off by default: with
    `native_tools` unset, `chat()` never even receives a `tools` kwarg, so a backend whose
    `chat()` predates this feature entirely keeps working unchanged. 7 tests added to
    `tests/test_smoke.py` covering all of the above.

## CVE verification engine (ongoing)

Separate track from the binary-exploitation roadmap above: 48/107 CVEs verified end-to-end against real, ephemeral Docker labs -- hard dynamic evidence required, never a claim without it (counts are live from `binoracle_batch_reports/CVE-*.json`, re-checked 2026-12-21; update this line whenever that corpus grows instead of letting it go stale again). Started as mostly WordPress plugins; now also covers Drupal, Ghost, Strapi, Directus, Craft CMS, and plain Python/Node/Ruby targets with their own Dockerfile/compose. The separate memory-corruption/native track below (real C/C++ projects built from source, never a package or a synthetic harness) is up to thirteen real CVEs verified end-to-end across four projects (seven LibreDWG, two WebAssembly Binaryen, two FreeType, two OpenJPEG): two (CVE-2026-9504 and CVE-2026-15182) only confirmable thanks to the new AddressSanitizer build fallback, one (CVE-2026-90622) the first confirmed via a compiled researcher-published C reproducer instead of an existing CLI tool, CVE-2025-14957 and CVE-2026-8257 the first from a project other than LibreDWG, CVE-2026-50811 the first whose original report is framed as an information leak rather than a crash, CVE-2026-23865 the first whose reporter attached a complete ready-to-run reproduction bundle rather than just a description, CVE-2026-107080 the first encoder-side bug (triggered by the caller's own image/tile geometry, no malicious input file at all) and the first verified against a real fix that exists only on the reporter's fork because the upstream PR isn't merged yet, and the latest (CVE-2024-56827) the second from OpenJPEG, this time against the real merged upstream fix. A real, maintainer-confirmed, fixed FreeType vulnerability (GitLab issue #1459) was ALSO verified end-to-end with identical rigor but deliberately left out of this count -- it never got a CVE ID assigned at all, and counting it would overclaim what this document is about (see the correction note further down for detail on both this and the off-by-one caught on 2026-12-22 in the ordinal labels below; the CVE IDs and their evidence were never wrong, only some section headings' ordinal words).

- **Memory-corruption/native CVE corpus is still at zero.** (Update, later the same sprint: no
  longer true -- see "The memory-corruption CVE corpus is no longer at zero" below, CVE-2026-
  15520/LibreDWG, verified by hand with a real negative control. Leaving this entry as-is since
  it accurately describes the starting state this sprint worked from.) All 107+ verified CVEs to date are
  web (WordPress, Drupal, Joomla, Django, Flask, Ghost, Strapi, Directus, Ruby, Rack...) -- the
  heap/ROP dynamic-verification engine (`heap_dynamic.py`, `autopoc.py`, `dynamic_dbg.py`) was
  built and tested only against synthetic/CTF-style sample binaries, never a real CVE with a
  public PoC. Investigated CVE-2014-0160 (Heartbleed) end-to-end through `investigate
  --vuln-class memory-disclosure` as the first real attempt, inside an actual Linux container
  (gdb + radare2 built from source + pwntools, `platform=linux/amd64` under Rosetta on this
  Apple Silicon dev machine, with the host's Ollama reachable via
  `--add-host=host.docker.internal:host-gateway` and nested Docker via the mounted host socket
  -- reusable as `binoracle-dev:latest`, see Dockerfile in session scratch). Found and fixed a
  real bug along the way (`_sanitize_poc_cmd_placeholders`, see commit `3caa70e0`): the binary
  auto-lab's LLM-generated `poc_cmd` came back with literal `<target_host>:<target_port>`
  placeholders the shell choked on, so `binary_auto_lab` had silently never worked for this CVE
  shape. After that fix, hit a DEEPER, still-open gap: `verify_binary_crash_via_dockerfile()`
  (the Dockerfile-building entry point `_auto_binary_stage` uses) has no way to start a
  background network SERVICE before running a client-style PoC against it -- it only knows "apt-
  get install the package, then run a command that crashes it directly" (a CLI-tool/parser
  shape), not "start a daemon (openssl s_server, any TLS/network service) in the background,
  THEN attack it over a socket" (confirmed: `openssl s_client -connect 127.0.0.1:443 ...` got
  `Connection refused` -- nothing was ever listening). Its sibling `verify_binary_crash_in_docker`
  (pre-built image, not generated-Dockerfile) DOES have a `setup_cmds` loop for exactly this;
  `verify_binary_crash_via_dockerfile` needs the same, plus a Dockerfile `CMD`/background-start
  convention the LLM prompt can target. Next CVE of this shape should add that, not special-case
  Heartbleed. (The `setup_cmds` plumbing itself is now in the code shipped alongside this
  ROADMAP entry -- `verify_binary_crash_via_dockerfile` passes it straight through to
  `verify_binary_crash_in_docker`, confirmed by reading the current source, not re-verified live
  against a fresh network-service CVE in this session.)

- **Classification signal audit against REAL NVD phrasing (sesion 2026-12-17) -- two real gaps
  fixed, found by live web search against actual NVD CVE descriptions, not guessed.**
  `_BIN_SIGNALS` (auto_chain.py's `_classify()`) had NO signal at all for "double free" (CWE-415
  -- confirmed against real 2024 NVD text: CVE-2024-2002/libdwarf, CVE-2024-3446/QEMU both say
  "double free"/"double-free" with no other `_BIN_SIGNALS` word in the same sentence, so these
  CVE shapes never scored "binary"), and `"null deref"` (already in the list) is a substring of
  "null dereference" but NOT of "null pointer dereference"/"NULL-pointer dereference" -- the
  three-word CWE-476-official phrasing that most real NVD text actually uses (confirmed:
  CVE-2024-0075/NVIDIA, CVE-2024-24194/robdns). Separately, `_signal_match()` only matched a
  multi-word signal's exact spacing -- "use after free"/"double free" (space) never matched the
  equally-common hyphenated NVD phrasing "use-after-free"/"heap-use-after-free"/"double-free"
  (confirmed: CVE-2024-22956, CVE-2024-22920/swftools). Fixed: added `"double free"`/`"null
  pointer dereference"` to `_BIN_SIGNALS`, and `_signal_match` now also tries the hyphen<->space
  variant of a multi-word signal against the text (same normalization convention already used by
  `_pkg_name_grounded_in_text` for package names) -- this is routing-only (which verifier to try
  first), never feeds the dynamic-verification proof itself, so a wrong guess here costs an
  attempt, not a false "VERIFIED". Two new regression tests in `test_smoke.py`, grounded in the
  real NVD phrasing above, not invented examples.

- **Second real memory-corruption CVE attempted end-to-end (CVE-2026-15520, GNU LibreDWG
  `decompress_R2004_section` heap-based buffer overflow, real public PoC file in
  `HackC0der/CVE-Repos`) -- classification now correctly reaches `binary` and the auto-lab stage
  (confirming the signal-audit fix above actually matters in practice, not just in unit tests),
  but still NO CONFIRMADO. Found and fixed a real robustness bug along the way, then hit the
  actual remaining blocker, reproduced live, twice, with the fix isolating it cleanly:**
  - Bug found: the package/Dockerfile-extraction LLM call inside `_auto_binary_stage` had no
    `max_tokens` cap, unlike equivalent JSON-extraction calls in `cve_agent.py` (which use
    800-1800). First live run: the local model (`qwen2.5-coder:7b` on Ollama, CPU-only on this
    Apple Silicon dev box) never produced valid JSON and the call ran for the FULL 600s
    wall-clock cap (`config.request_timeout`) before giving up with "probably stuck in a
    reasoning loop" -- a real finding, but with a confound: the full test suite was running in
    parallel on the same machine during that run, so some of the slowness may have been CPU
    contention, not the model itself looping. Fixed: added `max_tokens=1200` to that call.
    Re-ran clean (nothing else running): total time dropped from 722s to 296s, and the failure
    became immediate and legible -- `Unterminated string starting at: line 7 column 14` -- i.e.
    the model's JSON was genuinely cut off mid-generation, now bounded instead of silently
    burning the whole wall-clock budget with zero diagnostic signal either way.
  - Remaining real blocker (not fixed this session, scoped out honestly): NVD's own
    `search_github_poc()` (via the curated `nomi-sec/PoC-in-GitHub` index, falling back to
    `trickest/cve`) reported `PoC=0` for this CVE during the intelligence-gathering stage, even
    though a real PoC file exists
    (`github.com/HackC0der/CVE-Repos/blob/main/libredwg/libredwg_0b57303_heap_overflow_decompress_R2004_section.dwg`,
    confirmed by manual web search). Both curated indexes work by matching a CVE ID against
    repos/commits that explicitly mention it -- a multi-CVE "PoC collection" repo whose
    top-level README doesn't surface each individual CVE ID the way a dedicated
    `CVE-YYYY-NNNNN-poc` repo would is a real, structural blind spot of that discovery method,
    not something this session's fix touches. Without a real PoC's bytes, the LLM has to
    fabricate a crash trigger for a binary file-format bug (the exact compressed byte layout
    `decompress_R2004_section` expects) from the NVD prose alone -- which is why it kept
    generating a long, ultimately-truncated `poc_cmd` instead of a short, grounded one.
  - **The obvious-looking fix for the PoC-discovery gap was tried live and does NOT work --
    corrected here instead of left as a stale suggestion.** The first instinct (written above
    before testing it) was "add a GitHub code-search fallback for the CVE ID as a filename/
    commit-message substring". Tested that directly against this exact CVE before writing any
    code (`gh auth token` + `GET api.github.com/search/code?q=CVE-2026-15520+in:path,file`,
    real authenticated call, 48 real results): NOT ONE of them is `HackC0der/CVE-Repos` -- the
    PoC is a binary `.dwg` file whose PATH (`libredwg_0b57303_heap_overflow_decompress_
    R2004_section.dwg`) never contains the literal CVE ID string, and the file has no text
    content to match either, so no code-search query built on the CVE ID string can ever find
    it, no matter how the fallback is written. The generic web search that originally found
    this PoC succeeded only because some THIRD-PARTY aggregator page (INCIBE/SentinelOne-style
    vulnerability-database write-ups, not GitHub itself) explicitly links the CVE ID to that
    GitHub blob URL in its own prose -- a fundamentally different, much larger problem
    (scraping heterogeneous third-party advisory sites and trusting their CVE<->URL mapping,
    each with its own page structure and own risk of a wrong/stale link) than a GitHub API
    query, and squarely an [L] research item, not a quick fallback. Next session on a CVE of
    this shape: either scope and build that third-party-aggregator-scraping feature properly
    (new item, not a one-line fallback), or accept the hypothesis-only "HUECO sin PoC público"
    outcome as correct for this specific CVE and move to one with a PoC the curated indexes DO
    catch.

- **Third real memory-corruption CVE attempted end-to-end (CVE-2022-37434, zlib heap-based
  buffer over-read/overflow in `inflate.c` via `inflateGetHeader`, CVSS 9.8, real PoC indexed by
  nomi-sec AND a real GitHub issue with repro steps) -- picked specifically because the curated
  PoC index DOES have it (11 entries), unlike the LibreDWG attempt above. By far the most
  productive single CVE of this sprint: found and fixed FIVE real bugs in sequence, each one
  only surfacing once the previous fix let the pipeline get further than ever before --
  including a genuine FALSE POSITIVE the engine itself reported ("VERIFICADO, 98% confianza")
  that got caught and corrected by double-checking the win instead of reporting it, which is
  the most important finding of the whole session:**
  - Bug found: `_classify()`'s tie-breaking. The real NVD text for this CVE scored 1-1 between
    "web" (ONLY via "nodejs" -- a `_WEB_SIGNALS` literal that appears purely as a NOTE about
    which *consumers* bundle zlib, e.g. "see the nodejs/node reference", not that the bug lives
    in Node.js) and "binary" (via the literal "buffer overflow"). `max(scores, key=scores.get)`
    on a tie always returns the FIRST key at that value in the dict's insertion order --
    "web" was defined first, so any 1-1 tie with binary/native/cli silently resolved to "web"
    regardless of how specific each side's matching signal actually was. Reproduced directly:
    `_classify()` returned `"web"` for this CVE's real description even with `llm_notes={}` (so
    not a repeat of the already-fixed llm_notes-poisoning bug -- a different root cause in the
    same function). Fixed: reordered the `scores` dict so binary/native/cli are checked before
    web, meaning a tie now favors the native-leaning classes -- justified because `_BIN_SIGNALS`/
    `_NATIVE_SIGNALS`/`_CLI_SIGNALS` are almost entirely specific vuln-class/product terms,
    while `_WEB_SIGNALS` mixes real vuln-class terms (sqli, xss, idor...) with a long list of
    bare framework/product names (nodejs, django, rails...) that commonly show up in NVD prose
    as incidental context, not as the actual target. New regression test in `test_smoke.py`
    using the real NVD text verbatim.
  - Bug found: the mechanically-generated apt Dockerfile (`_auto_binary_stage`, not LLM-written)
    only ever tries the bare product name as the apt package (`zlib`, `zlib=1.2.12`, then
    unversioned `zlib`) -- confirmed with a REAL `docker build --platform linux/amd64` against
    `ubuntu:22.04` that this fails every time with `E: Unable to locate package zlib`, because
    Ubuntu/Debian's real package is `zlib1g`/`zlib1g-dev`, not `zlib`. This is the SAME
    product-name-vs-distro-package-name mismatch that `_pkg_name_grounded_in_text` already
    tolerates on the opposite side (validating an LLM-proposed name against the CVE text), but
    nothing on the Dockerfile-WRITING side compensated for it -- every memory-corruption CVE in
    a C library whose product name doesn't exactly equal its Debian package name (a large
    fraction of this entire CVE class) hit this and silently failed the Docker build. Fixed: one
    more fallback attempt, `apt-get install '{pkg_name}*'` (an UNVERSIONED prefix wildcard,
    which apt natively supports) -- confirmed live with the same real `docker build` that this
    installs `zlib1g`/`zlib1g-dev` correctly. New regression test
    (`test_generated_apt_dockerfile_has_unversioned_wildcard_fallback`) asserts the generated
    Dockerfile text contains this fallback, without coupling to a real Docker build.
  - **Third bug found immediately after both fixes above: the auto-lab build now succeeded and
    the container ran, but `poc_cmd` came back as `"make test"` -- the LLM echoed a literal
    snippet from the real PoC text it was given rather than adapting it, and the container had
    no `make`, no compiler, no source tree. `inflateGetHeader` is an internal zlib API with no
    end-user CLI exposing it, so confirming this CVE for real needs a small compiled C test
    harness -- something `_auto_binary_stage`'s prompt never asked for. Fixed with a PURE
    prompt-engineering change (no new Dockerfile/parsing logic): added an explicit instruction
    telling the LLM that when the vulnerable code is an internal library API with no CLI trigger,
    `setup_cmds` must install a build toolchain, write the harness source via heredoc, compile
    it, and `poc_cmd` should just run the compiled binary.**
  - **Fourth bug, found the moment the third fix was tested live: the LLM correctly started
    emitting `setup_cmds: ["apt-get install -y build-essential", ...]` as asked -- but
    `verify_binary_crash_in_docker` launches the container with `--network none` (deliberate,
    "the PoC shouldn't need it"), and `setup_cmds` runs via `docker exec` INSIDE that already-
    running, network-less container. Confirmed live with a real `docker exec`: any package
    install there fails outright, with or without network, regardless of which package.
    Fixed, generically (detects the apt/apk/yum/dnf install COMMAND PATTERN, not any specific
    package name): new `_move_pkg_installs_from_setup_to_dockerfile()` moves any package-install
    command the LLM puts in `setup_cmds` into the Dockerfile itself as an extra `RUN` line
    (build time has real network), leaving only the harness-writing/compiling steps in
    `setup_cmds`. Four new tests, including a full `_auto_binary_stage` integration test with a
    mocked LLM response shaped exactly like the real one.**
  - **With all four fixes active, the auto-lab reached, for the first time all session, an
    actual compiled-and-run crash: a self-written C harness calling `inflateGetHeader` crashed
    with `SIGSEGV` (exit 139), and the engine reported `★ VERIFICADO, 98% confianza`.**
  - **CRITICAL FIFTH FINDING, caught by double-checking the "win" above instead of reporting it
    as one: this VERIFIED result is a FALSE POSITIVE, and the root cause is a real, structural
    gap this session's own new capability just opened up.** The apt package `verify_binary_
    crash_in_docker` actually installs for "zlib" on `ubuntu:22.04` is `zlib1g 1:1.2.11.dfsg-
    2ubuntu9.2` -- confirmed against Ubuntu's own security tracker (USN-5570-2) that this EXACT
    version STRING is the one Canonical shipped containing the backported fix for THIS SAME CVE.
    A minimal, correctly-written C harness (`inflateInit2` + a properly-initialized `gz_header`
    + `inflateGetHeader`) does NOT crash against that same installed package -- tested live,
    `exit=0`. So the real run's SIGSEGV can only have come from a bug in the ad-hoc C code the
    7B model improvised (an uninitialized `z_stream`/`gz_header` field, a missing `inflateInit2`
    call, etc. -- a well-known failure mode for small models writing C from scratch), not from
    the actual CVE. `_CRASH_EXIT_CODES` (binaryverify.py) is a sound oracle for a REAL, known
    binary (sudo, curl, a real CLI) where a crash has no other plausible explanation -- it is
    NOT sound for a harness the LLM just wrote and compiled seconds earlier, where a SIGSEGV
    cannot distinguish "the real CVE fired" from "the harness itself is buggy". The exact
    harness source from the winning run could not be recovered afterward (non-deterministic
    sampling; a later attempt to recapture it via a monkeypatched `on_step` hit the same
    `max_tokens` truncation instead), but the independent negative-control test above is
    sufficient on its own to disqualify the result. **Fixed**: `_auto_binary_stage` now detects
    this exact shape mechanically -- the SAME signal already computed for the fourth fix
    (`_move_pkg_installs_from_setup_to_dockerfile` moved something, i.e. a build toolchain had
    to be installed, i.e. this is a self-compiled harness, not a known binary) -- and when that
    signal is present, a crash is downgraded from `result.verified = True` to an explicit "NO
    CONFIRMADO, revision manual necesaria" with the crash evidence still shown, never silently
    discarded. Two new tests lock this in: one proving the exact false-positive shape from this
    session now returns `verified=False`, and a paired negative test proving a crash against a
    real KNOWN binary (no compile step) still returns `verified=True` as always -- the downgrade
    is scoped to self-compiled harnesses only, not a blanket "crashes no longer count" change.
  - **What is still open, honestly:** this downgrade makes the engine stop lying about this
    specific CVE, but it does NOT give it a way to positively confirm a memory-corruption CVE
    whose only trigger is a custom-compiled harness against a library -- the corpus item stays
    open for this shape of CVE. A real fix would need either (a) a negative control (build/run
    the exact same harness against a KNOWN-patched version too, and require it NOT to crash
    there, the same discipline `heap_dynamic.py`'s own tests already use) or (b) much stronger
    scrutiny of the LLM-written harness itself (e.g. actually reading it for the exact API
    sequence the CVE's own patch diff implies) before trusting any crash from it -- both are
    real new capability, not a quick follow-up, and deserve their own scoped session rather than
    a rushed patch tacked onto this one.

- **The memory-corruption CVE corpus is no longer at zero -- the first real one (CVE-2026-15520,
  GNU LibreDWG), verified by hand with the exact negative-control discipline the item above
  says the automated pipeline still lacks, not yet wired into `_auto_binary_stage` itself.**
  Picking up the LibreDWG PoC from earlier in this session (the real `.dwg` file from
  `HackC0der/CVE-Repos`, downloaded directly since the curated PoC-discovery indexes miss it --
  see above): instead of letting the LLM improvise a harness (the exact failure mode just
  caught for zlib), built the REAL, UNMODIFIED upstream `dwgread` CLI from LibreDWG's own git
  repo at the EXACT vulnerable commit the NVD names (`0b573035`, from the version string
  "GNU LibreDWG 0.13.4-154-g0b573035") inside an ephemeral Docker container (`ubuntu:22.04` +
  `build-essential`/`autoconf`/`automake`/`libtool`/`gperf`/`python3` -- `--disable-dxf` looked
  harmless but actually breaks the link with `undefined reference to find_numfield` because
  `in_json.c` calls a DXF-only helper regardless; dropping that flag fixed it, a real build
  quirk worth remembering for any future LibreDWG build). Ran the real `dwgread` against the
  real PoC file: **`malloc(): invalid size (unsorted)`, `Aborted`, exit 134** -- a genuine glibc
  heap-corruption abort from unmodified, real project code, not a crash in ad-hoc LLM-written C.
  Then the actual negative control the zlib finding said was missing: checked out the real fix
  commit (`3d0f9fc2eddbd6579c99af3111c37c98f03475d0`, "decode: fix heap-buffer-overflow WRITE in
  decompress_R2004_section (GHSA-qg2f-8389-w95j)"), rebuilt the identical way, ran the SAME PoC
  file again -- **exit 1, a clean `ERROR: Failed to decode file ... ERROR 0x155`, no crash at
  all.** Same binary project, same exact input, only the commit differs, and the crash tracks
  the patch exactly -- about as strong as dynamic evidence gets without a debugger attached.
  Evidence (PoC file, patched-commit build log, summary) saved under this session's scratch
  dir, not yet moved into the permanent `samples`/report corpus.
  - **UPDATE, same sprint: automated end-to-end, and verified live that the automated version
    reproduces the exact by-hand result above.** Added `_try_build_from_source_strategy` (new
    THIRD lab strategy in `_auto_binary_stage`, alongside apt-install and known_docker_image),
    with two small pure helpers: `_extract_vulnerable_commit_hash` (finds a `git describe`-style
    commit in the CVE's own description, e.g. "0.13.4-154-g0b573035" -> `0b573035`) and
    `_repo_and_patch_commit_from_patch_urls` (reuses the EXISTING `_find_patch_urls` -- already
    used elsewhere for patch-diff scoring -- to get the repo + the real fix commit). When BOTH
    are resolvable (and only then -- the vast majority of CVEs lack one or the other and fall
    through to the existing strategies completely unchanged), this strategy clones the real
    repo, builds it unmodified at the exact vulnerable commit (generic Dockerfile, confirmed no
    project-specific `./configure` flags -- see the `--disable-dxf` quirk above), runs the given
    `poc_cmd`, and -- only if that crashes -- MANDATORILY rebuilds and reruns the identical PoC
    at the known fix commit as a negative control; `result.verified` is only ever set `True` when
    the vulnerable commit crashes AND the patched commit does not. Found and fixed one real
    infra bug along the way: `verify_binary_crash_via_dockerfile`'s `docker build` timeout was
    hardcoded to `min(300, budget_s * 0.5)` -- fine for an apt-install Dockerfile, too tight for
    a real `git clone` + `autoreconf`/`./configure`/`make -j4` under `linux/amd64` QEMU emulation
    on this Apple Silicon box (confirmed live: a build that legitimately finishes in ~200-250s
    hit `TimeoutExpired` at the 300s ceiling). Raised to `min(900, budget_s * 0.5)` -- never
    changes behavior for an existing caller with a small `budget_s` (apt installs stay capped
    the same), only lets a caller that explicitly passes a larger `budget_s` (this new strategy
    passes 1800) actually use more of it. 14 new unit tests (pure-function extraction, all four
    negative-control branches mocked, one full `_auto_binary_stage` integration test) plus a
    LIVE run with real Docker and the real LibreDWG repo (package/poc_cmd given directly via
    `llm_notes` to isolate this from the separate, already-documented PoC-discovery gap): the
    automated strategy independently reproduced the exact by-hand result -- vulnerable commit
    `exit=134`/`SIGABRT`/`malloc(): invalid size`, patched commit `exit=1`/clean, `result.
    verified = True`. This is now real, tested, working capability, not a next-session TODO.
  - **Generalized further, same sprint, from auditing more real CVEs of this exact shape.**
    Went looking for other CVEs with a `git describe`-style vulnerable commit to exercise the
    strategy again, and found two real, independent ones instead (CVE-2026-9501/CVE-2026-9502,
    LibreDWG -- the SAME function `decompress_R2004_section`, a DIFFERENT bounds check, fixed by
    a DIFFERENT real commit `e501cb9926c1e9a07a0d1cc997f3e69e9be801c9`): their NVD text never
    gives a `git describe` string at all, just "GNU LibreDWG up to 0.14" -- so
    `_extract_vulnerable_commit_hash` found nothing, even though `_find_patch_urls` resolves a
    real fix commit for both. Generalized `_try_build_from_source_strategy`: when no explicit
    vulnerable commit is named but a fix commit IS known, fall back to that commit's own PARENT
    (`<patch_commit>~1`, plain git ref syntax -- confirmed it resolves fine against a real repo
    clone, no `--depth` shallow-clone restriction in the generated Dockerfile) as the vulnerable
    commit to build and test -- by definition the commit immediately before a fix still has the
    bug, with the only failure mode being an honest, harmless "no confirmado" (never a false
    positive) on the rare revert/merge commit where that doesn't hold. One new unit test added
    (15 total now for this strategy).
  - **Re-validated live against CVE-2026-9502 specifically, later the same session, with a REAL
    third-party PoC file (not a mocked one): found two new real infra bugs along the way,
    both fixed, and the negative-control discipline itself held up correctly on a genuinely
    ambiguous real case.** Found the real `.dwg` PoC at
    `github.com/HackC0der/CVE-Repos/.../libredwg_6d6a339_heap_overflow_decompress_R2004_section.dwg`
    (confirmed via live web search, not guessed) and ran it through the automated strategy
    end to end (package/poc_cmd given directly via `llm_notes`, same isolation technique as the
    first live run, to separate this from the already-documented PoC-discovery gap):
    - **Infra bug 1 (fixed): "argument list too long" injecting a real binary PoC file.** The
      ~188KB real `.dwg` base64-encodes to ~250KB; a single `setup_cmd` of the form
      `echo <all-the-base64> | base64 -d > file` failed with
      `exec /usr/bin/sh: argument list too long` -- `docker exec` passes the setup command as
      ONE process argument, and the kernel's argv length ceiling is hit long before 250KB. Not
      a one-off: ANY file-format-parser CVE (image/document/archive) with a PoC published as a
      binary file rather than a script would hit the identical wall past a few KB. Added
      `_chunked_base64_write_cmds(dest_path, data, chunk_size=65536)` in `auto_chain.py`: splits
      the base64 string into chunk-size-divisible-by-4 pieces (so each piece decodes
      independently and correctly -- the real padding `=` characters can only ever land in the
      LAST piece), each written with its own short `echo ... | base64 -d >>` command. Verified
      with a real round-trip test (200003 random bytes, chunk_size=64 to stress it harder than
      the default, actually executed through a real `sh` subprocess, not just inspected as
      text) before trusting it against Docker. 4 new unit tests.
    - **Infra bug 2 (fixed), found by the first retry of the fix above: the PoC DID crash the
      real binary (confirmed by the raw Docker log: `double free or corruption (out)`, exit
      134/SIGABRT), but the verifier itself crashed with an uncaught `UnicodeDecodeError`
      instead of reporting it.** `subprocess.run(..., text=True)` decodes stdout/stderr as
      UTF-8 in "strict" mode by default; a REAL memory-corruption crash routinely dumps raw
      heap/stack bytes to stderr, which is not valid UTF-8 (confirmed: byte `0x9b` at a fixed
      offset in the real captured output). This is about as bad a failure mode as this project
      can have: the exact moment the tool is confirming the crash it exists to confirm is the
      moment it instead throws an unhandled exception and loses the result. Fixed at the root
      (`wpverify._run`, shared by 98 call sites across the codebase including every `*verify.py`
      module) and at the two direct `subprocess.run(..., text=True)` calls in
      `binaryverify.py` (PoC execution, docker build) by adding `errors="replace"` -- invalid
      bytes become `U+FFFD`, normal UTF-8 output is completely unaffected. Scoped deliberately
      to the binary/memory-CVE verification path (`wpverify._run` + `binaryverify.py`) rather
      than the many other unrelated `text=True` call sites across `web_cve.py`/`web.py`/
      `cli.py` (HTTP/web-CVE paths, far less likely to ever see raw binary crash output, and
      touching them is a separate, unrelated cleanup -- not done here to avoid scope creep).
      2 new unit tests (one exercises `_run` directly with a byte that is genuinely invalid
      UTF-8, built with `printf`, not a mock).
    - **The actual verification result, with both bugs fixed: NOT confirmed -- and this is the
      correct, honest outcome, not a bug.** The same PoC crashes BOTH the vulnerable commit
      (`e501cb9926c1...~1`) AND the patch commit (`e501cb9926c1...` itself) with the identical
      `double free or corruption (out)` signature. Read the real patch diff to understand why
      instead of assuming the mechanism is broken: the patch adds exactly one bounds check
      before a `memmove` (`if (end > dec->size || ...) return DWG_ERR_VALUEOUTOFBOUNDS;`) --
      it's plausible this specific third-party PoC (built, per its own filename, against a
      DIFFERENT base commit, `6d6a339`) trips a different/additional bug path in the same
      function that this one bounds check doesn't cover, so "both commits crash" is a genuine,
      correct observation about this PoC/commit-pair combination, not a mechanism failure. This
      is exactly the designed-for degrade-to-"no confirmado" case the code's own comments
      describe (previously only exercised by mocked tests) -- now proven for real: the
      negative-control discipline refused to claim `verified=True` on real, live, ambiguous
      Docker output instead of pattern-matching the crash string and declaring victory. The
      mechanism's correctness (never a false positive, even under a real confusing input) is
      the actual result of this validation pass -- CVE-2026-9502 itself stays unconfirmed by
      this specific PoC, honestly reported as such.

- **Chain of three real classification bugs found running CVE-2026-9501 (the SIBLING CVE of
  9502 above, LibreDWG, CWE-617 reachable assertion -- same function, different bug) through
  the FULL automated `binoracle cve` pipeline end to end (no manual `llm_notes` shortcut this
  time).** The goal was to see whether the engine finds the package/PoC on its own; instead it
  surfaced a real, serious misrouting bug, found by watching the live log rather than assuming
  success from a clean exit code: `[3/8] CLASSIFY` printed `CVE class: cli`, the pipeline then
  spent ~600s in `[5/8] WEB INVESTIGATION` making the LLM invent a fictitious HTTP endpoint
  (`POST /api/v2/decode`) and a fake Dockerfile-based web server for what is actually a local
  file-format parser bug -- `_auto_binary_stage` was never even tried. Root-caused by testing
  `_classify()` directly against the real NVD text instead of guessing, which uncovered THREE
  separate bugs, each masking the next:
  1. `_CLI_SIGNALS` had bare `"utility"` and `"tool"` -- the NVD's own generic boilerplate
     calls the vulnerable program "the component Dwgread **Utility**", so ANY native binary
     described this way outscores binary/native by default by matching these two
     words alone, with zero relation to this class's real purpose (a web app passing
     user-controlled argv to a CLI tool -- see `cliverify.py`). Removed both; the remaining
     signals (`"command line"`, `"argument"`, `"command injection via flag"`, ...) still
     correctly classify a real argv-injection CVE as `cli` (new test).
  2. Removing bug 1 unmasked a SECOND real bug it had been hiding: with `cli` no longer
     scoring, this CVE classified `web` -- via the single generic English word `"element"`
     in `_WEB_SIGNALS`, matching the NVD's own boilerplate ("the impacted **element** is the
     function..."). That entry existed to catch the Matrix chat client "Element", not the
     word "element" in general. Confirmed via live search that real Element CVEs always say
     "Element Web"/"Element Desktop"/"Element Android" (CVE-2024-47779, CVE-2024-51749/51750,
     CVE-2025-32026/59161, CVE-2026-55850) -- replaced the bare word with those three
     multi-word forms, same "specific multi-word signal beats a generic single word" principle
     already applied earlier this session to "oracle database" vs bare "oracle".
  3. With both 1 and 2 fixed, the CVE correctly scored 0 everywhere and classified `unknown` --
     which the pipeline routes to WEB INVESTIGATION exactly like `cli`/`web` (same root problem
     by a different path). The real root cause: CWE-617's own standard NVD phrasing is
     literally "**reachable assertion**", a real memory-safety bug class with zero representation
     in `_BIN_SIGNALS` (no `"buffer"`/`"heap"`/`"overflow"` anywhere in a CWE-617 description).
     Added `"reachable assertion"`, `"assertion failure"`, `"assert("` to `_BIN_SIGNALS` --
     same pattern as the `"double free"`/`"null pointer dereference"` additions from earlier
     this session for CWE classes NVD describes without ever using "generic memory-bug"
     vocabulary. With all three fixed: `_classify()` now correctly returns `binary` for this
     CVE's real description, verified directly (not just inferred from the pipeline's exit
     status). 4 new regression tests (`test_smoke.py`), one per bug plus the combined case.

- **Third independent real memory-corruption CVE validated end to end through
  `_try_build_from_source_strategy`: CVE-2026-84383 (libheif, CVSS 9.8, heap buffer overflow
  in `scale_nearest_neighbor()` via duplicate Alpha planes from nested `iden`/`auxl` items,
  GHSA-g89c-p67h-r497), fixing a real and generalizable gap in the generic build Dockerfile.**
  Unlike the two LibreDWG CVEs (9501/9502, same codebase), this is a different real project
  entirely, chosen specifically to stress a different part of the strategy: `_classify()`
  correctly returned `binary` on the real NVD text on the first try (no new classification
  bug here), and `_find_patch_urls` correctly resolved the real patch commit
  (`f4fb8bde4704ebb46e46ff9fb94407c9774153b2`, confirmed against the NVD REST API's own
  `references` field) without needing the GHSA-API fallback. The real PoC is the exact
  generator script (`gen_poc.py`) published in the GitHub Security Advisory itself (not
  reconstructed or guessed): it shells out to `ffmpeg`/`libx265` to build three raw HEVC
  bitstreams, then hand-builds the HEIF box structure (`ftyp`/`mdat`/`meta` with `iinf`/
  `iref`/`iprp`/`iloc`) encoding the advisory's exact 5-item attack graph. Running it for real
  surfaced a genuine infra bug: the generic `_build_from_source_dockerfile` installs no
  optional codec/parsing libraries, so cmake silently builds libheif WITHOUT HEVC decode
  support -- the binary builds cleanly (no build failure to notice), but the real PoC then
  fails with `"No decoding plugin installed for this compression format"` before ever
  reaching the vulnerable alpha-plane-scaling code, which would have produced a false
  "no confirmado" on a CVE that is, in fact, real and reproducible. Confirmed by hand first
  (a one-off Dockerfile with `libde265-dev libx265-dev libjpeg-dev libpng-dev` added): the
  SAME PoC then crashes the vulnerable commit (`free(): corrupted unsorted chunks`/
  `double free or corruption (!prev)`, SIGABRT, exit 134) and does NOT crash the patched
  commit (clean `"Invalid input: ... Destination image already has a plane for this
  channel"` rejection, exit 1) -- textbook negative-control behavior on a real, independently
  sourced bug. Fixed generically (commit touches only `_build_from_source_dockerfile`): added
  `libde265-dev libx265-dev libjpeg-dev libpng-dev zlib1g-dev libxml2-dev libssl-dev` to the
  apt install line. This is NOT a project-specific flag (the rule this Dockerfile must never
  break, per the LibreDWG `--disable-dxf` regression above) -- these are optional dependencies
  common across real-world file-format/codec-parsing C/C++ libraries in general; cmake/
  autotools auto-detects them via pkg-config when a project uses them and silently ignores
  them when it doesn't, so adding them only ever gains coverage, never changes behavior for a
  project that doesn't use them. Re-ran `_try_build_from_source_strategy` itself (not the
  manual Dockerfile) after the fix: `verified=True`, same crash signature, same correct
  negative control, fully automated. One new regression test
  (`test_build_from_source_dockerfile_includes_common_optional_codec_libs`, `tests/
  test_build_from_source_negative_control.py`) pins the 7 packages in the generic
  Dockerfile's apt install line.

- **Fourth real memory-corruption CVE verified end to end, CVE-2026-9501 (LibreDWG,
  `decompress_R2004_section`, CWE-617 reachable assertion) -- the SIBLING CVE whose
  classification bug was fixed earlier this session (see "Chain of three real classification
  bugs" above), now actually driven all the way to `verified=True` by the real engine, with a
  second real and generalizable infra bug found and fixed along the way.** The user asked
  directly for this after reviewing the session's "verified" count: picked CVE-2026-9501 back
  up specifically because the earlier work only fixed its misrouting (web vs binary), never
  actually confirmed a crash. Its own NVD entry (fetched via the REST API, not assumed) names
  the SAME patch commit as CVE-2026-9502 (`e501cb9926c1e9a07a0d1cc997f3e69e9be801c9`) but a
  DIFFERENT real third-party PoC file (`libredwg_6d6a339_assert_fail_decompress_R2004_section.
  dwg`, vs. 9502's `..._heap_overflow_...dwg`) -- explaining in hindsight why 9502's PoC gave
  the honest "both commits crash" ambiguous result documented above: these are two distinct
  bugs in the same function, and each CVE's own PoC only trips its own bug. Confirmed
  `fetch_public_poc_binary_files` finds this exact blob URL unassisted (the discovery feature
  built earlier this session). First attempt through the real engine (plain `poc_cmd="dwgread
  /tmp/poc.dwg"`, no hand-picked path) failed with `exit=127`/"dwgread: not found" -- NOT
  fixed by hardcoding the real build path by hand (confirmed the crash exists that way first,
  `decode.c:1293: decompress_R2004_section: Assertion '(long)pos >= (long)comp_offset' failed`,
  but the user correctly pushed back: the ENGINE has to resolve this on its own, not a
  manually-patched test script, or the "fix" doesn't generalize to any future CVE). Root cause:
  `_build_from_source_dockerfile` never runs `make install` -- the compiled binary stays
  inside the build tree (`/src/programs/dwgread`), never on `PATH`, so a `poc_cmd` naming just
  the program (the form an LLM actually generates, and the only form that generalizes across
  projects -- no engine code can predict every project's internal build-tree layout) always
  fails before ever reaching the vulnerable code. This is the exact same failure-mode shape as
  the libheif codec-libs gap above: the build succeeds, so there's nothing to notice at build
  time, but the PoC then fails for an infrastructure reason unrelated to the real
  vulnerability, silently degrading to a false "no confirmado". Fixed generically (only touches
  `_build_from_source_dockerfile`): added `RUN (make install || (test -d build && cmake
  --install build) || true) && ldconfig || true` -- default install prefix (`/usr/local`) is
  already on `ubuntu:22.04`'s `PATH`; `|| true` throughout so a project without a standard
  `install` target (or one that fails for an unrelated reason) degrades to exactly today's
  behavior instead of breaking the build. Re-ran the SAME plain `poc_cmd` through the real,
  unmodified `_try_build_from_source_strategy` after the fix: `verified=True` -- vulnerable
  commit (`e501cb99...~1`) crashes with the exact named assertion, `SIGABRT`, exit 134; patch
  commit (`e501cb99...`) exit 0, clean, with the identical PoC and command. One new regression
  test (`test_build_from_source_dockerfile_runs_make_install`) pins `make install`/`ldconfig`
  in the generated Dockerfile. The memory-CVE corpus genuinely verified end to end by the real
  engine (not by hand, not by a test mock) is now three: CVE-2026-15520, CVE-2026-84383, and
  CVE-2026-9501 confirmed `verified=True`; CVE-2026-9502 stays honestly "no confirmado" with
  its own specific third-party PoC, as documented above -- not a bug, a correct degrade.

- **The ONE export that actually matters (`--html`/`-o`, the only HTML export of chain mode --
  the DEFAULT mode of `binoracle cve`/`investigate`/`investigate-batch`) never rendered a
  SINGLE screenshot as an actual image, web or binary, since the feature existed.** Found by
  the user asking to actually check "lo estatico" (the exported static report) looks good for
  the new binary screenshot feature above, not just that the markdown string contains the
  right substring. Generated a real report for the freshly-verified CVE-2026-9501 end to end
  (real Playwright screenshot, not mocked) and rendered the ACTUAL CLI export path
  (`cli._export_chain_html`) with Playwright itself to see it as a user would: the screenshot
  showed up as a multi-kilobyte wall of raw base64 text, not an image. Root cause:
  `_export_chain_html` wraps `report_md` **whole** inside one `<pre>` tag with
  `&`/`<`/`>` escaped -- no markdown rendering at all, so the exact
  `![alt](data:image/png;base64,...)` syntax that BOTH `cve_agent.render_investigation` (web
  path) and `auto_chain._run_report_stage` (the new binary path above) emit was never turned
  into an `<img>` tag. Since this is the ONLY HTML export for the chain/default mode (3 call
  sites in cli.py, all the same function), this means every verified web CVE's screenshots
  were ALSO silently broken in this exact export the whole time -- not a regression from this
  session's binary-screenshot work, a pre-existing bug this work's own visual check happened
  to surface. Fixed at the root with the smallest correct change: `web._md_to_html` (the
  wiki's own markdown->HTML renderer, already handling headers/tables/lists/bold/italic, just
  never image syntax) gained a block-level `_IMG_RE` case
  (`^!\[alt\]\(url\)$` -> `<img src=... loading="lazy">`), and `_export_chain_html` now calls
  that renderer instead of raw-escaping into a `<pre>`, keeping the same dark-theme CSS.
  Re-verified visually: the same CVE-2026-9501 report now shows a real, legible terminal-style
  screenshot image in the exported HTML. Two new regression tests (`test_tools_and_config.py`):
  one on `_md_to_html` directly, one on `_export_chain_html` itself, both asserting a real
  `<img src="data:image/png;base64,...">` tag appears and the old escaped-`<pre>` wrapper is
  gone.

- **Real binary PoC payloads (the actual crafted `.dwg`/`.heic`/`.png`/... file that triggers a
  memory CVE) can now be discovered and injected automatically -- previously invisible to the
  whole engine.** Direct consequence of validating CVE-2026-9501/9502/84383 by hand this
  session: every single time, the real published PoC was a crafted BINARY file, and every
  single time the engine's existing `fetch_public_poc_source` (cve_agent.py) came back empty
  for it, because it only ever reads files matching `_POC_TEXT_EXT`
  (`.py`/`.php`/`.js`/`.sh`/`.md`/`.txt`/...) -- a `.dwg`/`.heic` is invisible to it, and even
  if it weren't, reading it with `open(..., "r", errors="replace")` would corrupt the exact
  bytes that make it crash. Without the real payload, `_auto_binary_stage` had no choice but
  to ask the LLM to reconstruct the file's content itself inside a shell heredoc -- something
  no model can do reliably for arbitrary binary bytes (same root cause as the CVE-2022-37434/
  zlib fabricated-harness false positive, applied here to "fabricated file payload" instead of
  "fabricated C harness"). Added `fetch_public_poc_binary_files` (cve_agent.py): clones the
  same PoC repo refs, walks the tree, and returns any file matching a curated list of ~35 real
  binary file-format extensions (image/document/archive/font/CAD/media) as raw
  `(filename, bytes)` -- no text decoding anywhere in the path. Wired into `_auto_binary_stage`:
  when found, the LLM is told the exact fixed path (`/tmp/poc<ext>`) the real file will be
  written to and instructed to reference it in `poc_cmd`/not invent its own write command; the
  real bytes are then prepended to `setup_cmds` via the already-existing
  `_chunked_base64_write_cmds` (built and proven in vivo earlier this session for exactly this
  purpose) BEFORE whatever `setup_cmds` the LLM proposed, so the real file always exists by the
  time `poc_cmd` runs regardless of what the LLM did. This feeds both remaining binary-lab
  strategies (`known_docker_image` and the apt-install Dockerfile), not just
  `_try_build_from_source_strategy` -- all three consume `setup_cmds` through the same
  `docker exec` path. Three new regression tests: two unit tests for the discovery function
  (byte-perfect round-trip on non-UTF-8 data; oversized-file skip) and one integration test on
  `_auto_binary_stage` proving the real payload's base64-write commands land BEFORE the LLM's
  own (fake) setup_cmd in the final list actually passed to the Docker verifier. Extended twice
  more this session: first so `fetch_public_poc_binary_files` also resolves a single-file URL
  directly (GitHub blob/raw, converted to `raw.githubusercontent.com`; and
  `github.com/user-attachments/files|assets/...` issue/PR attachments, accepted as binary only
  when the content does NOT decode as clean UTF-8) via direct `urllib.request` GET rather than
  `git clone`, which fails for either shape; then a third regex for
  `github.com/<owner>/<repo>/releases/download/<tag>/<file>` (a release asset matched neither
  the blob/raw nor the attachment pattern, so it fell through to the whole-repo-clone branch
  and silently failed), same direct-GET handling but still filtered by `_POC_BINARY_EXT` since
  a release asset's filename, unlike an attachment's, is real and reliable. Five more
  regression tests across both extensions, all passing.

- **A verified memory/binary CVE produced zero visual evidence (screenshots) in the final
  report, unlike a verified web CVE.** Raised directly by the user after reviewing this
  session's work: "si ponemos un cve de memoria sabes en binoracle saque el poc y lo revise
  con capturas y todo como hicimos con web". Root cause: a verified web CVE goes through
  `investigate_cve` (cve_agent.py), which at the very end calls
  `wpverify._screenshot_terminal_step` and stores the PNG in
  `inv.verified_evidence["screenshots"]`; `_run_report_stage` (auto_chain.py) then calls
  `report_generator.generate_report`/`cve_agent.render_investigation`, both of which embed
  those screenshots as `![...](data:image/png;base64,...)` markdown images -- but ONLY when
  `result.inv is not None`. `_auto_binary_stage` (the memory/native CVE path) never creates an
  `Investigation` object at all (`result.inv` stays `None` for this entire class of CVE), so
  neither generator ever ran for it, and the engine never produced a single screenshot for a
  memory CVE even when fully verified with a real crash + negative control. Fixed with the
  equivalent mechanism for this path: new `_capture_binary_verify_screenshot()`
  (auto_chain.py) reuses the SAME already-proven `_screenshot_terminal_step` helper (no new
  Playwright/Chromium code, same 15s best-effort timeout pattern already used for the web
  path) to render the already-displayed text evidence (`wr.detail`, the exact crash output
  already shown as a text code block) as a terminal-style PNG, stored in
  `result.evidence["screenshots"]`; called at both places `_auto_binary_stage` marks
  `result.verified = True` (the build-from-source-plus-negative-control strategy and the
  known-image/apt-Dockerfile strategy). `_run_report_stage` gained a new section that embeds
  these the same way the web path's generators already do. No new evidence is fabricated --
  it's a visual rendering of evidence the report already showed as text. Two new regression
  tests: one confirms the screenshot gets captured and stored on a verified crash (mocking
  `_screenshot_terminal_step`, no real Playwright/Docker), the other confirms
  `_run_report_stage` actually embeds it as a markdown image in the final report.

- **Fifth real memory-corruption CVE verified end to end, CVE-2026-15184 (LibreDWG,
  `dwg_next_entity` in `src/dwg.c`, CWE-476 NULL pointer dereference) -- a DIFFERENT bug class
  than every CVE verified so far this session (617 reachable assertion for 9501, heap
  buffer overflow/double-free for 84383), found specifically to stress a part of the engine
  none of the earlier ones exercised.** Found by searching independently for a new candidate
  (not reused from an earlier session's list): confirmed against the real NVD REST API text
  ("the function dwg_next_entity of the file src/dwg.c ... results in null pointer
  dereference ... The patch is named dde45dac3c4d902e4d8fed150a8017b9732019c9. Different than
  CVE-2026-9503" -- the NVD entry itself flags the sibling CVE, the same shape as 9501/9502),
  with the real PoC fetched straight from the NVD's own reference link
  (`github.com/HackC0der/CVE-Repos/.../libredwg_0b57303_dwggrep_segv_null_read_dwg_next_entity_
  dwg.c_1231.dwg`, a 400KB real crafted DWG, not reconstructed). This CVE's own PoC targets a
  DIFFERENT LibreDWG program than every prior one: `dwggrep` (usage confirmed by reading
  `programs/dwggrep.c` from the exact vulnerable ref before guessing the invocation --
  `dwggrep PATTERN FILE`), not `dwgread`. Ran the real, unmodified `_try_build_from_source_
  strategy` directly (`poc_cmd="dwggrep x /tmp/poc.dwg"`, no vulnerable-commit override in the
  description so the existing `<patch_commit>~1` fallback applied) -- `verified=True` on the
  FIRST attempt, no new infra bug needed this time: vulnerable commit crashes
  `exit_code=139 (SIGSEGV)` in 0.13s, patched commit runs clean (`exit=0`, prints matched
  entities normally) in the same 0.13s, textbook negative control. Confirmed separately that
  `_classify()` already returns `binary` for this CVE's real description with zero changes
  (no classification bug here, unlike the 9501/9502 case earlier this session). Docker image/
  container cleaned up automatically by `verify_binary_crash_via_dockerfile` itself (confirmed:
  `docker ps -a`/`docker images` show nothing left over). The memory-CVE corpus genuinely
  verified end to end by the real, unmodified engine is now four: CVE-2026-15520,
  CVE-2026-84383, CVE-2026-9501, and CVE-2026-15184; CVE-2026-9502 stays honestly "no
  confirmado" as documented above. No code change was needed for this one -- it's included
  here as evidence that the generic fixes made earlier this session (codec libs, `make
  install`) genuinely generalize to a CVE picked independently, in a different bug class, for
  a program not previously exercised, rather than being coincidences tailored to the CVEs that
  happened to motivate them.

- **Correction to the entry above (CVE-2026-9503): a real PoC and a real patch commit DO exist
  for it -- the first search (done quickly, in the middle of the other candidates below) missed
  them; found on a second, more careful pass over the NVD reference list itself.** NVD's own
  text names patch commit `8f03865f37f5d4ffd616fef802acc980be54d300` (the SAME commit that
  fixes CVE-2026-9605 below, confirmed via its own commit message: "Fixes GH #1245, #1248" --
  #1245 is this CVE's own issue). The real PoC for issue #1245
  (`libredwg_6d6a339_segv_nullread_dwg_next_entity.dwg`, confirmed via the GitHub issue body
  itself, tool `dwg2SVG`) was run through the real, unmodified `_try_build_from_source_strategy`
  -- but it ALSO came back `no confirmado`: the exact same PoC crashes `dwg2SVG` with
  `SIGSEGV` (exit 139) on BOTH the vulnerable commit (`8f03865f...~1`) and the patched commit
  (`8f03865f...` itself), so the crash cannot be attributed specifically to this CVE at this
  patch boundary -- either the patch didn't fully fix issue #1245's own symptom (the commit
  message claims it fixes both #1245 and #1248, but the engine's own evidence says otherwise
  for #1245), or the `<patch_commit>~1` fallback landed on the wrong vulnerable reference point
  for this specific issue. Not investigated further (out of scope for a "verify this exact CVE"
  task -- a real discrepancy between a commit message's own claim and what the engine actually
  observes is worth a note, not a guess at which one is wrong). The honest result stands:
  CVE-2026-9503 is NOT part of the verified corpus, same as CVE-2026-9502 and CVE-2026-9605
  above, for the same reason -- an ambiguous negative control, correctly refused rather than
  forced.

- **Seventh and eighth candidates (CVE-2026-9605, `bit_read_RC`/bits.c, Dwgbmp Utility, heap
  overflow; and CVE-2026-9529, `match_BLOCK_HEADER`/dwggrep.c, NULL deref) were both found with
  a real PoC in the same `HackC0der/CVE-Repos` collection, via `services.nvd.nist.gov` keyword
  search on the exact function names from two more PoC `.md` writeups that had no CVE ID
  attached in that repo's own listing.** CVE-2026-9529 was NOT attempted: its NVD description
  gives no patch commit, and the GitHub issue it links (`LibreDWG/libredwg#1247`) was closed
  with no commit linked in its timeline (confirmed via the GitHub API, not assumed) -- without
  a real patch commit, `_try_build_from_source_strategy`'s negative control has nothing to run
  against, so this stays an honest gap rather than a fabricated verification. CVE-2026-9605 WAS
  attempted, through the real, unmodified engine, with its own confirmed patch commit
  (`8f03865f37f5d4ffd616fef802acc980be54d300`, confirmed via the GitHub commits API: message
  "decode: fix decompression overflow ... Fixes GH #1245, #1248") -- but came back `no
  confirmado`, correctly: the exact same PoC file crashes BOTH the vulnerable and the patched
  commit with the identical assertion (`decode.c:1293: decompress_R2004_section: Assertion
  '(long)pos >= (long)comp_offset' failed`) -- the SAME assertion CVE-2026-9501 fixes, at a
  LATER commit than the one tested here, so at this point in LibreDWG's history the file still
  trips that earlier, unrelated bug before ever reaching `bit_read_RC`. Exactly the same
  ambiguous-negative-control shape as CVE-2026-9502 earlier this session: the engine correctly
  refused to call it verified rather than attribute a non-version-specific crash to this CVE.
  Not an engine bug -- a correct degrade, and evidence the ambiguity-detection logic keeps
  working on a CVE picked independently of the one that originally motivated it.

  PoCs.** Found live investigating CVE-2026-127507 (Oracle XML DB pre-auth RCE, "Oracle24Shell",
  CVSS 9.8, real vendor advisory + ZDI-26-1268 + a detailed public PoC --
  `github.com/Masriyan/CVE-2026-127507`, `oracle24shell.py`). The real exploit speaks Oracle
  Net/TNS over a raw TCP socket (hand-built TNS CONNECT handshake, `struct.pack`/`unpack`
  binary framing), not HTTP -- binoracle's web/HTTP investigation path assumed every public PoC
  is HTTP and, reading the PoC's `Authorization` field (a value quoted *inside* the binary TNS
  payload, not a real HTTP header), fabricated `endpoint='/' parameters=['Authorization']` out
  of thin air, then rendered a fabricated HTTP PoC plus a generic PHP/`eval()` remediation
  paragraph with zero relation to the real vulnerability. Fixed the fabrication itself (commit
  `3f6de7a9`): `_poc_is_raw_socket_protocol()` in `cve_agent.py` detects this PoC shape
  (builds its own TCP socket + binary framing, no real HTTP client) and short-circuits hint
  extraction instead of guessing; `report_generator.py` now renders an honest "not reproducible
  by this pipeline" notice instead of a fabricated HTTP block. What's still NOT done, on
  purpose, instead of faking it: an actual dynamic-verification route for this PoC shape (spin
  up a target-specific Docker lab -- here, Oracle Database Free 23.26.3.0.0 -- and drive the
  PoC's own script against it the way `cliverify.py` already drives third-party CLI tools for
  argv-injection CVEs, just over a raw socket instead of argv). Separately confirmed by reading
  `oracle24shell.py` in full: even with that lab running, its own author marks the callback
  function address (the piece that actually reaches `system()`) as an unverified "placeholder
  region" requiring its own `--brute` address-range search to confirm -- so a lab-based run of
  this exact CVE would need to let the PoC's own brute-forcing finish, not something binoracle
  should special-case for one CVE. Next CVE of this shape should build the generic raw-socket
  lab route, not an Oracle-specific one.

- **Ninth real infra gap found and fixed, same shape as the libheif codec-libs gap and the
  LibreDWG `make install` gap above: `dwggrep` compiles cleanly without `libpcre2-dev` but
  with ZERO pattern-matching engine, so EVERY invocation (`dwggrep PATTERN FILE`, the only way
  to use it) exits 1 with no output before even opening the DWG file.** Found live validating
  CVE-2026-9504 (LibreDWG, `bit_convert_TU`, `programs/dwggrep.c`, heap out-of-bounds read,
  patch commit `be996bf2178a40e98720f18c2414815d244413db`, confirmed via its own real commit
  message: "Fix heap-buffer-overflow in bit_convert_TU via dwggrep LTYPE search (GH #1246)").
  Root cause confirmed by reading `dwggrep.c` itself: the ENTIRE pattern-compilation block
  (`pcre2_compile_8`/`_16`, `pcre2_match_data_create_from_pattern_*`) lives inside
  `#ifdef HAVE_PCRE2_H` with no fallback matcher at all -- without the dev headers, the binary
  still links and runs, it just can never match anything. Fixed generically (only touches
  `_build_from_source_dockerfile`): added `libpcre2-dev` to the apt install line -- a generic
  optional dependency, not a LibreDWG-specific flag. One new regression test
  (`test_build_from_source_dockerfile_includes_libpcre2_dev`).

  CVE-2026-9504 itself, however, stayed "no confirmado" even after the fix, for a reason that
  is NOT an engine bug: this PoC's own writeup is explicit that the crash needs
  AddressSanitizer (`CFLAGS="... -fsanitize=address ..."`) to manifest as a crash at all --
  the real underlying bug is a 1-2 byte heap-buffer-overflow READ, the kind of out-of-bounds
  access that, on a normal (non-ASan) glibc build, typically just reads adjacent heap bytes
  without touching an unmapped page, so nothing signals. Confirmed directly: running the exact
  same PoC against our (non-ASan) build exits 0, but the `LTYPE 3: ...` line it prints contains
  visibly garbled/mojibake text exactly where the out-of-bounds read would land -- the bug IS
  present and IS being exercised, it just doesn't crash without instrumentation this engine
  doesn't build with. This exposes a real, generic blind spot: `_try_build_from_source_
  strategy`'s crash-exit-code detection (SIGSEGV/SIGABRT) cannot see a non-crashing memory-
  safety bug at all, and an entire class of real CWE-125/CWE-122 CVEs found by ASan-equipped
  fuzzers (exactly the kind this session's PoC source specializes in) will always degrade to
  an honest "no confirmado" under the current generic Dockerfile. Not fixed this session:
  adding `-fsanitize=address` to the generic build is a real option, but a bigger, riskier
  change than the dependency additions above -- it roughly doubles build time (confirmed:
  this specific cold build took over 20 minutes even WITHOUT ASan, under `linux/amd64`
  emulation on Apple Silicon) and can change or break the build for projects that don't expect
  sanitizer flags, so it deserves its own deliberate decision rather than being bundled into a
  one-line dependency fix. Documented here as a known, honest limitation of the current
  negative-control strategy, not silently papered over.

  Separately, while debugging why this specific validation appeared to hang: confirmed in vivo
  that neither `subprocess.run(..., timeout=900)` (used internally by
  `verify_binary_crash_via_dockerfile` for the build step) nor the shell `timeout 1200 docker
  build ...` wrapper reliably kills a slow/stuck `docker build` process on this dev machine --
  a process that had been running for over 1h28m (nearly 90x its intended 900s cap) was still
  alive and had to be stopped with a direct `kill -9` from outside. The actual root cause
  turned out to be a cold, never-before-built LibreDWG commit compiling very slowly under
  `linux/amd64` QEMU emulation on Apple Silicon (one file alone, `out_json.lo`, took ~890s) --
  not a true hang, just far slower than the 900s cap assumes. But the cap not firing at all is
  a separate, real reliability gap in the timeout enforcement itself, worth noting even though
  it was not investigated or fixed this session (out of scope for a single CVE's validation;
  needs its own careful look at why `Popen.kill()` is not terminating the process promptly in
  this environment).

- **Three more candidates surfaced while searching, all in the same `read_2004_compressed_
  section`/R2004-decompression cluster as the CVEs above, none added to the verified corpus.**
  CVE-2026-9500 (`read_2004_compressed_section`, Dwgread Utility, heap overflow): its closing
  GitHub issue (`LibreDWG/libredwg#1241`) has no commit linked in its timeline (confirmed via
  the GitHub API) -- no patch commit, same honest-gap shape as CVE-2026-9529/CVE-2026-9503
  above. CVE-2026-9530 (`read_2004_compressed_section`, Dwgbmp Utility, out-of-bounds read):
  NVD names the exact SAME patch commit as CVE-2026-9605 above (`8f03865f...`, "Fixes GH
  #1245, #1248") and cites `#1248`, the same issue CVE-2026-9605 already covers -- not re-run,
  since it would exercise the identical build/PoC pair already tested and already correctly
  degraded to "no confirmado" there; NVD/VulDB appear to carry duplicate near-identical entries
  for this one underlying GitHub issue under slightly different function-name phrasing.
  CVE-2026-155022 (`read_2004_compressed_section`, CWE-787, GHSA-rhh7-9m95-rh87, 32-bit integer
  wraparound in page-address/size bounds checks -- confirmed via its own real patch commit,
  `25d36f05a607aedab9356260dc09e8315effca17`: "read_2004_compressed_section added the page
  address, a copy size and max_decomp_size as uint32_t, so crafted values wrapped the sums...")
  is a genuinely distinct bug class from everything else in this cluster (real integer
  overflow, not reachable-assertion/null-deref/plain-heap-overflow), but was NOT attempted: no
  public PoC file exists for it anywhere in its own GHSA advisory or NVD references (checked
  both the GitHub API and the advisory's own page) -- it is a maintainer-reported, self-fuzzed
  finding with no published payload. Crafting one by hand from the bug's description alone
  would be exactly the "fabricated PoC" failure mode this project's own CVE-2022-37434/zlib
  lesson already rules out -- documented as an honest gap, not attempted.

- **AddressSanitizer fallback added to close the blind spot CVE-2026-9504 exposed above: a
  non-crashing memory-safety bug (OOB read that just reads adjacent heap bytes on a normal
  build) now gets a second, ASan-instrumented build attempt instead of silently degrading to
  "no confirmado."** New `_build_from_source_dockerfile_asan(repo_url, commit_hash)` in
  `auto_chain.py` -- the same generic Ubuntu 22.04 Dockerfile as `_build_from_source_dockerfile`
  (same deps, same `make install`/`ldconfig` fix, same `libpcre2-dev`), but with
  `CFLAGS`/`CXXFLAGS="-fsanitize=address -g -O0 -fno-omit-frame-pointer"`,
  `LDFLAGS="-fsanitize=address"`, and `ASAN_OPTIONS="abort_on_error=1:detect_leaks=0"` (leak
  detection off on purpose -- this engine verifies the specific crash a CVE's patch commit
  fixes, not unrelated leaks the same binary might also have). `_try_build_from_source_strategy`
  tries the normal (non-ASan) build first, as always; only when that build compiled and ran the
  PoC cleanly but found no crash does it retry once with the ASan variant, adding
  `"AddressSanitizer"` to the crash-pattern substring list so an ASan abort report counts as a
  confirmed crash even when the process exit code isn't one of the two hardcoded SIGSEGV/SIGABRT
  codes. Never tried when the normal build itself failed to compile -- ASan doesn't fix a broken
  Dockerfile, so retrying with it would just waste the build budget on a build that was already
  going to fail. Critically, whichever variant (normal or ASan) is the one that actually confirms
  the vulnerable-commit crash is the SAME variant reused for the mandatory patched-commit negative
  control -- never a mismatched variant, which would make the negative control meaningless (an
  ASan-only crash disappearing on a non-ASan patched build proves nothing about the patch; it has
  to disappear under the identical instrumentation that found it). Four new/updated tests in
  `test_build_from_source_negative_control.py`: `test_build_from_source_dockerfile_asan_sets_
  sanitizer_flags` (the new Dockerfile body has the sanitizer flags), `test_strategy_retries_
  with_asan_when_normal_build_runs_but_finds_no_crash` (mocks three calls -- normal build no
  crash, ASan build crash, ASan patched build no crash -- and asserts the negative control's
  Dockerfile also carries the ASan flags, not the normal ones), plus the pre-existing
  `test_strategy_returns_unconfirmed_when_vulnerable_commit_does_not_even_crash` updated to expect
  the new second (ASan) call before giving up.

  Not yet re-confirmed live against CVE-2026-9504 itself through the real production code path
  (only unit-tested with mocked Docker calls so far) -- the live run was interrupted mid-build by
  an unrelated disk-full incident on this dev machine (Docker's own VM disk had grown to 45GB from
  the session's repeated builds and filled the volume) before it could finish.

  **Re-run live through the real production code path (not mocks) once Docker was back up --
  CVE-2026-9504 is now VERIFIED, the sixth real memory-corruption CVE in this corpus.** Called
  `_try_build_from_source_strategy` directly with the real PoC file
  (`libredwg_6d6a339_heap_overflow_bit_convert_TU.dwg` from `HackC0der/CVE-Repos`, downloaded
  fresh) and `poc_cmd='dwggrep ".*" /tmp/poc.dwg'`. Exactly the designed sequence happened: (1)
  normal (non-ASan) build on the vulnerable commit compiled and ran the PoC cleanly, exit=0, no
  crash signal; (2) retried with `_build_from_source_dockerfile_asan` on the same vulnerable
  commit -- `exit=134 (SIGABRT)`, `AddressSanitizer: heap-buffer-overflow` in the output,
  confirmed as a real crash; (3) mandatory negative control against the patch commit, same ASan
  variant -- exit=0, no crash, PoC output identical to the non-ASan vulnerable run. Full chain:
  CVE-2026-9504 (LibreDWG, `bit_convert_TU`/`src/bits.c`, heap-buffer-overflow READ of 2 bytes,
  patch commit `be996bf2178a40e98720f18c2414815d244413db`) -- `verified=True`, confidence backed
  by a real crash AND a real version-dependent negative control, both through the unmodified
  upstream project. This is the first CVE in this project's corpus that needed the ASan fallback
  to confirm at all -- direct evidence the new feature closes a real, previously-undetectable
  class of memory-safety CVE (a non-crashing OOB read/write that only aborts under
  instrumentation), not just a theoretical improvement.

- **Seventh real memory-corruption CVE verified end to end, CVE-2026-15182 (LibreDWG, `dwg_bmp`
  in `src/dwg.c`, heap-buffer-overflow in BMP thumbnail extraction) -- found by re-reading NVD's
  own LibreDWG CVE list from scratch rather than only the candidates already in hand, and the
  second CVE (after 9504) that only confirms through the ASan fallback.** Real patch commit
  `18fd542bb4d5ccedf9de12052bf50068b2b26f06` (NVD names it directly: "The name of the patch is
  18fd542b..."), real PoC straight from `HackC0der/CVE-Repos`
  (`libredwg_0b57303_heap_overflow_decode_R13_R2000.dwg`, despite that file's own misleading
  name -- its writeup's actual content is about `dwgbmp`/BMP thumbnail writing, not
  `decode_R13_R2000`; read the writeup body, not just the filename, to confirm what it really
  exercises). `poc_cmd="dwgbmp /tmp/poc.dwg"`. Exactly the same designed sequence as CVE-2026-9504
  above: normal build on the vulnerable commit (`18fd542b...~1`, no exact `git describe` hash in
  the CVE's own NVD description so the patch-commit-parent fallback applies) ran the PoC clean,
  exit=0, no crash; ASan retry on the same commit -- exit=134 (SIGABRT), `AddressSanitizer:
  heap-buffer-overflow`, confirmed; mandatory negative control against the patch commit, same
  ASan variant -- exit=0, "No thumbnail image in /tmp/poc.dwg" (the patched code takes an early,
  safe exit instead of reading past the buffer). `verified=True` with a real crash and a real
  version-dependent negative control. Second piece of direct evidence (after 9504) that the ASan
  fallback isn't a one-off fix for a single CVE -- it generalizes to a different function, a
  different program (`dwgbmp` vs `dwggrep`) and a different bug trigger path in the same
  library, closing exactly the blind spot it was designed for each time a non-crashing OOB
  access shows up. Separately, confirmed CVE-2026-138381 (LibreDWG, heap-use-after-free in
  `in_dxf.c new_object()` via a crafted OLE2FRAME DXF entity, real GHSA-c6r9-crw2-jcq3 advisory
  and real patch commit `2ecc5d0d79df346d632dd7f975ca7463f8fce4c2`) was NOT attempted: the patch
  commit's own diff adds only a C-level unit test (`test/unit-testing/add_test.c`), not a
  droppable DXF/DWG input file, and no PoC file is published anywhere in the advisory -- crafting
  an OLE2FRAME DXF entity by hand from the bug's description alone would be exactly the
  fabricated-PoC failure mode this project refuses, so it's documented here as an honest gap, not
  attempted.

- **Eighth real memory-corruption CVE verified end to end, CVE-2026-90622 (LibreDWG,
  `dwg_encode_LAYER_private` in `src/dwg.spec`, NULL pointer dereference via an unchecked
  `material` handle) -- the first in this corpus confirmed through a real researcher-published C
  reproducer compiled against the library, not a CLI tool invocation.** Real patch commit
  `f5b548c4c1697d66c3dabd0f6a49280a14365a3a`, real PoC bundle (`poc.dwg` +
  `repro_bugA.c`) straight from the CVE's own GitHub attachment
  (`user-attachments/files/28549357/repro.zip`, linked directly from NVD's reference list). This
  CVE's own bug is only reachable through LibreDWG's public `dwg_read_file`/`dwg_write_file` API
  (decode an R2007 file, then re-encode it to R2010 -- the `SINCE(R_2007a)` LAYER encoder writes
  through the `material` handle without a NULL check only on that re-encode path), not through
  any existing CLI program's normal usage -- so the published PoC is a ~30-line C driver
  (`repro_bugA.c`) that links against `libdwg`/`libredwg` and calls those two functions directly.
  `_try_build_from_source_strategy` was used completely unmodified: its `setup_cmds` mechanism
  (already built for writing arbitrary binary payloads into the container) just as easily writes
  a C source file, and a setup_cmd can just as easily be `cc` instead of anything DWG-specific --
  compiled it inside the already-`make install`-ed container with `cc -I/usr/local/include
  repro_bugA.c -o repro_bugA -L/usr/local/lib -ldwg -lm` (with two more linker-name fallbacls
  tried via shell `||` in case the install used a different library name), then ran the resulting
  binary as `poc_cmd` exactly like any other binary. Vulnerable commit: exit=139 (SIGSEGV,
  "Segmentation fault"); patched commit, same driver, same input: exit=0, "encode returned 0x0
  (no crash)". `verified=True` with a real crash and a real negative control. Confirms the
  build-from-source strategy generalizes beyond "run an existing CLI tool on a file" to "compile
  and run the researcher's own exact reproducer against the real library" -- a meaningfully wider
  class of CVE than the ones verified so far this corpus, all of which happened to have an
  existing CLI entry point.

- **Eighth real memory-corruption CVE verified end to end (see correction note right after this
  entry: this heading originally said "Ninth," off by one), CVE-2025-14957 (WebAssembly Binaryen,
  `IRBuilder::makeLocalGet`/`makeLocalSet`/`makeLocalTee` in `src/wasm/wasm-ir-builder.cpp`, null
  pointer dereference) -- the first CVE in this corpus from a project other than LibreDWG,
  immediately exposing and forcing a fix for a real generic infra gap (`git submodule
  update`/cmake-test-flags, see the `auto_chain.py` fix above this entry).** Real patch commit
  `6fb2b917a79578ab44cf3b900a6da4c27251e0d4`, real PoC wasm binary from `oneafter/1204` (linked
  directly from the CVE's own NVD reference list), `poc_cmd="wasm-opt /tmp/poc.wasm -o
  /dev/null"`. First attempt (before the submodule/cmake fix) degraded to "no confirmado" for an
  infrastructure reason unrelated to the CVE itself: the normal build silently never produced
  `wasm-opt` at all (`cmake`'s own `BUILD_TESTS=ON` default tried to pull in a
  `third_party/googletest` submodule that was never initialized, aborting the whole configure
  step) -- exit=127, "wasm-opt: not found", correctly NOT counted as a crash. After the fix:
  vulnerable commit crashes with `exit=134 (SIGABRT)`, an assertion failure
  (`wasm::Function::isVar`) firing before the null pointer is actually dereferenced -- the same
  underlying bug the CVE describes (debug assertions catch it earlier/louder than the raw SEGV a
  release build would hit, but it's the identical malformed-local-index root cause, not a
  different bug); patched commit, same PoC: exit=1, a clean `[parse exception: invalid local.get
  index]` instead of a crash. `verified=True` with a real crash and a real version-dependent
  negative control. Confirms the generic build-from-source strategy -- Dockerfile, ASan fallback,
  and now the submodule fix -- was never actually LibreDWG-specific despite every CVE in this
  corpus so far coming from that one project.

  **Correction to this entry's own ordinal, caught re-counting the corpus by hand after the
  user asked for the exact count: this is the EIGHTH verified CVE, not the ninth.** The ordinal
  labels on these entries drifted off by one starting with CVE-2026-9504 above ("the sixth real
  memory-corruption CVE") -- counting "Second" (CVE-2026-15520) through "Fifth" (CVE-2026-15184)
  gives exactly four verified CVEs, matching the "four" stated at the end of that Fifth entry;
  CVE-2026-9504 should have been labeled the fifth NEW one (overall fifth, not sixth), and every
  ordinal after it inherited the same one-off error. The underlying CVE IDs and their evidence
  were never wrong -- only the English ordinal WORD attached to each entry's heading. Leaving
  the existing headings as-is (renumbering eight already-written entries risks a copy-paste slip
  worse than the original one), and switching to a correct running COUNT instead of ordinals for
  every entry from here on.

- **Ninth real memory-corruption CVE verified end to end, CVE-2026-8257 (WebAssembly Binaryen,
  `wasm::Type::getHeapType`/`wasm-type.h`, reachable assertion via `wasm-ctor-eval`).** Real
  patch commit `1251efbc1ea471c1311d2726b2bbe061ff2a291c`, real PoC wasm binary from
  `HackC0der/CVE-Repos` (`wasm-binaryen/Assertion_Failure_isRef_wasm_Type_getHeapType_commit_
  3ef8d19`, linked directly from the CVE's own GitHub issue #8633, which NVD's reference list
  also cites), `poc_cmd="wasm-ctor-eval /tmp/poc.wasm"`. Vulnerable commit: `exit=134 (SIGABRT)`,
  an assertion failing inside `wasm::Type::getExactness` (the same `wasm-type.h` assertion
  family the CVE names, reached one frame earlier than the issue's own log shows -- same root
  cause, a non-reference type reaching code that assumes a reference); patched commit, same PoC:
  exit=1, a clean `[parse exception: br_on* ref must be a ref]` instead of a crash. `verified=
  True` with a real crash and a real version-dependent negative control. Second Binaryen CVE
  confirmed without needing the ASan fallback at all (a plain C++ `assert()` aborts in both a
  debug and an ASan build identically) -- CVE-2025-14956 (the third Binaryen candidate, a heap-
  buffer-overflow that genuinely needs ASan to manifest) remains queued: its normal build
  degraded correctly to "no confirmado" (clean parse exception, no crash) and its ASan retry hit
  a real `TimeoutExpired` on this dev machine's cold build under `linux/amd64` emulation --
  the same documented reliability gap as the LibreDWG case above, not attempted further this
  session, not counted as verified, and not a false positive.

- **Tenth real memory-corruption CVE verified end to end, CVE-2026-50811 (FreeType,
  `TT_Get_Var_Design` in `src/truetype/ttgxvar.c`, heap-buffer-overflow out-of-bounds read via
  `FT_Get_Var_Design_Coordinates`) -- the first CVE in this corpus from a THIRD distinct project
  (LibreDWG, then Binaryen, now FreeType), and the first whose original report is framed as an
  information-disclosure bug (a heap/libc pointer leak, not a crash) rather than a crash bug.**
  Real patch commit `5a280ecde6f324de0d226261036e736e0cb49a71`, real PoC bundle (a 4-axis
  variable TrueType font plus a ~90-line C driver, `ft_get_design_dump.c`) from the reporter's
  own attached `PoC.zip` on the upstream GitLab issue
  (`gitlab.freedesktop.org/freetype/freetype/-/issues/1436`), `poc_cmd="/tmp/ft_get_design_dump
  /tmp/poc.font 64"` (requests 64 design coordinates from a font with only 4 real axes; the
  documented API contract says excess entries must read back as zero). The info-disclosure
  framing doesn't change how this engine verifies it: the same out-of-bounds read that leaks a
  heap pointer on a release build also trips `AddressSanitizer: heap-buffer-overflow` and aborts
  (`exit=134/SIGABRT`) on an ASan build, which is exactly the crash-shaped signal
  `_try_build_from_source_strategy` already looks for -- no new oracle needed, just the existing
  ASan fallback plus a compiled driver (the same `_chunked_base64_write_cmds`-for-arbitrary-
  files technique as the CVE-2026-90622 C reproducer above, applied to a font file and a .c file
  instead of a .dwg). One real false-positive-shaped mistake caught and fixed in MY validation
  script (not production code) while confirming this: the first attempt compiled the driver
  with plain `cc ... $(pkg-config --cflags --libs freetype2)`, no sanitizer flags of its own --
  it crashed with `exit=134` on BOTH the vulnerable and the patched build, but reading the
  actual output showed why: `"ASan runtime does not come first in initial library list"`, ASan's
  own self-check abort from linking an ASan-instrumented `libfreetype.so` into a driver that
  wasn't itself compiled with `-fsanitize=address` -- an infrastructure artifact, not the real
  bug, and the negative control correctly refused `verified=True` for it (both commits crashing
  identically is precisely the shape the negative control exists to catch). Fixed by compiling
  the driver with the same `$CFLAGS`/`$LDFLAGS` environment variables the ASan Dockerfile already
  exports. After the fix: vulnerable commit crashes with a real `heap-buffer-overflow`; patched
  commit, same PoC: exit=0, all 64 coordinates print as `0x00000000` exactly as the API contract
  promises. `verified=True` with a real crash and a real negative control.

  **Current true count: ten real memory-corruption CVEs verified end-to-end by the engine**
  (CVE-2026-15520, CVE-2026-84383, CVE-2026-9501, CVE-2026-15184, CVE-2026-9504, CVE-2026-15182,
  CVE-2026-90622, CVE-2025-14957, CVE-2026-8257, CVE-2026-50811), across three distinct real
  projects (LibreDWG, WebAssembly Binaryen, FreeType), each with a real patch commit, a real
  public PoC, a real crash on the vulnerable commit, and a real negative control that does NOT
  crash on the patched commit, all through the real, unmodified upstream project.

  **Deliberately NOT counted in that ten: a real FreeType heap out-of-bounds write
  (`ft_stroke_border_close`, `src/base/ftstroke.c`, GitLab issue #1459, fix commit
  `5c79d6cd1ac73d70a55f3d963fb568aa32f6d794`) verified end-to-end through the exact same
  engine, with the exact same rigor (real crash, real negative control) -- checked NVD by
  function name and by issue number and found no CVE ID was ever assigned to it.** The
  reproducer (a ~50-line C driver calling only the public `FT_Stroker_*` API with hardcoded
  parameters, no font file needed at all) crashed with a plain `SIGSEGV` on the vulnerable
  commit -- not even ASan was needed, a real wild pointer write from an unsigned-integer
  wraparound (`(FT_UInt)border->start` wraps `-1` to `0xFFFFFFFF` when a sub-path's every
  segment is zero-length) -- and cleanly exited on the patched commit with the same input. This
  is a genuine, maintainer-confirmed, fixed security bug, verified with identical evidence
  quality to every numbered CVE above -- it is excluded purely because this project's own scope
  is a *CVE* verification engine, and inflating the count with real-but-unnumbered
  vulnerabilities would be exactly the kind of overclaim this document exists to avoid. Kept
  here as a reminder that the engine's reach already exceeds the public CVE database: plenty of
  real, fixed memory-safety bugs in actively maintained projects never get a CVE assigned at
  all (especially ones reported directly to upstream via an issue tracker, as this one was,
  rather than through a CNA).

  **A second real, fixed, non-CVE FreeType bug was also verified end-to-end with the same
  rigor: a one-character typo in `gray_raster_render`'s stack-buffer size estimate
  (`src/smooth/ftgrays.c:2024`, `min_ey` written where `min_ex` was meant, GitLab issue #1449,
  fix commit `ee38c68245653b3b09e1afaa63fe2deb0d5ff3ee`, "Fixes #1449").** The PoC is the
  simplest in this entire corpus: no font file, no library beyond FreeType itself -- three
  hardcoded `FT_Vector` points and a direct call to `FT_Outline_Render` with
  `FT_RASTER_FLAG_DIRECT`, taken verbatim from the issue's own inline C code block. Vulnerable
  commit: glibc's own stack protector catches the overflow before anything worse happens --
  `*** stack smashing detected ***: terminated`, `exit=134 (SIGABRT)`; patched commit, same
  input: clean completion, exit=0. `verified=True` with a real crash and a real negative
  control. Neither this nor the `ft_stroke_border_close` finding above changes the CVE count
  above (still eleven) -- both are kept here as evidence, not as entries in that count.

- **Real bug found and fixed in the crash-detection oracle itself (`binaryverify.py`), not in
  a Dockerfile or build step: `_CRASH_EXIT_CODES` listed 138 for SIGFPE, which was never
  correct.** An exit code for a fatal signal is `128 + signal number`; SIGFPE is POSIX signal
  8, so its exit code is 136 -- 138 is `128 + 10`, which is SIGUSR1, an unrelated signal that
  doesn't indicate a crash at all. Found while searching for a candidate for CVE-2026-75466
  (libjpeg-turbo, integer division-by-zero in `alloc_sarray()` -> SIGFPE, no usable public PoC
  found so not added to the corpus) -- reading the oracle's own exit-code table to check
  whether SIGFPE would even be recognized surfaced the wrong number. With the bug, any real PoC
  that genuinely raised SIGFPE (divide-by-zero, `INT_MIN / -1`, certain integer-overflow traps)
  would have silently degraded to "no confirmado" with nothing in the code ever flagging why --
  the same shape of silent false-negative as the build-time infra gaps already documented above
  (`make install`, `libpcre2-dev`, `git submodule update`), just in the detection oracle
  instead of the Dockerfile. Fixed to 136, and also added SIGBUS (135, misaligned/invalid
  memory access -- functionally indistinguishable from SIGSEGV in most real crashes) and SIGILL
  (132, illegal instruction, which can follow from jumping through corrupted function-pointer or
  vtable memory). Replaced the hardcoded `{134: "SIGABRT", 139: "SIGSEGV"}` display-name lookup
  (silently falling back to a generic `"signal-<N>"` for every other code already in the crash
  set) with a `_CRASH_SIGNAL_NAMES` dict covering all of them. Three new regression tests
  (`tests/test_binaryverify_crash_exit_codes.py`) assert 136 (not 138) is in the set, that all
  six common crash signals are present, and that every code in the set has a correct name.

- **Eleventh real memory-corruption CVE verified end to end, CVE-2026-23865 (FreeType,
  `tt_var_load_item_variation_store`/`tt_var_get_item_delta` in `src/truetype/ttgxvar.c`, 32-bit
  integer overflow in a `deltaSet` buffer-size computation, CWE-190 leading to CWE-125) -- the
  second from FreeType, and the first in this corpus whose crash needs neither ASan nor a
  hand-written driver, because the reporter's own GitLab issue attachment already bundled a
  complete, ready-to-run reproduction (prebuilt PoC font plus a minimal driver source, not just
  a description).** Real patch commit `fc85a255849229c024c8e65f536fe1875d84841c` ("Fixes issue
  #1382"); real PoC bundle (`poc_itemvar.ttf` + `runner.c`, a ~90-line driver doing
  `FT_New_Face` -> `FT_Get_MM_Var` -> `FT_Set_Var_Design_Coordinates`, nothing stubbed)
  extracted straight from the issue's own attached `freetype.tar.gz` (the full upstream repo
  with the PoC files added, found via `gitlab.freedesktop.org/freetype/freetype/-/issues/1382`
  -- note the attachment's real download URL needed the `/-/project/<id>/uploads/<hash>/<name>`
  path; the bare `/uploads/<hash>/<name>` href GitLab's markdown renders is relative to the
  wrong base and 404s). The root cause itself (`per_region_size * item_count` computed in plain
  32-bit `FT_UInt` arithmetic silently wrapping when the product exceeds 2^32, so FreeType
  allocates a 4-byte buffer for what its own later indexing math treats as a multi-gigabyte
  one) is exactly the CWE-190-into-CWE-125 pattern CVE-2026-155022 (LibreDWG,
  `read_2004_compressed_section`) hit earlier in this corpus with no available PoC -- this one
  had one. `poc_cmd="/tmp/runner /tmp/poc_itemvar.ttf"`. Vulnerable commit: `exit=139 (SIGSEGV,
  "Segmentation fault")`, no ASan needed at all (the OOB read lands far enough past the
  4-byte allocation -- the issue's own math puts the reachable displacement past 2^32 bytes --
  that it reliably hits an unmapped page on a plain build); patched commit, same PoC: exit=0,
  `"FT_Set_Var_Design_Coordinates completed"`. `verified=True` with a real crash and a real
  negative control.

  **Current true count: eleven real memory-corruption CVEs verified end-to-end by the engine**
  (CVE-2026-15520, CVE-2026-84383, CVE-2026-9501, CVE-2026-15184, CVE-2026-9504, CVE-2026-15182,
  CVE-2026-90622, CVE-2025-14957, CVE-2026-8257, CVE-2026-50811, CVE-2026-23865), across three
  distinct real projects (LibreDWG, WebAssembly Binaryen, FreeType).

- **Twelfth real memory-corruption CVE verified end to end, CVE-2026-107080 (OpenJPEG,
  `opj_dwt_encode_and_deinterleave_v` in `src/lib/openjp2/dwt.c`, heap buffer
  overflow/underflow in the forward 5/3 wavelet-transform vertical pass when a tile's
  resolution level has zero height) -- the fourth distinct project in this corpus
  (LibreDWG, Binaryen, FreeType, now OpenJPEG), and the first encoder-side bug (every
  previous CVE here was triggered decoding/reading a malicious file; this one is triggered
  by the caller's own choice of image/tile geometry when ENCODING, no malicious input file
  involved at all).** Real PoC: the maintainers' own non-regression test
  (`tests/test_empty_resolution_encode.c`, 281 lines, calls only the public
  `opj_create_compress`/`opj_encode`/... API with four hardcoded geometries, two vulnerable
  and two as controls) from the real, still-open fix pull request
  `uclouvain/openjpeg#1674`. **Honest caveat on the "patch commit" used**: as of this
  writing that PR is NOT YET MERGED into `uclouvain/openjpeg` -- `git log` on the real
  upstream repo's `dwt.c` shows nothing past 2026-04-24, well before this bug was even
  reported (2026-10). The PR's commits exist only on the reporter's fork
  (`agenthandler/openjpeg`, branch `fix-dwt-encode-v-zero-height`, head commit
  `843b78e2712edab13bbda30662465d443a062716`), so `repo_url`/`patch_commit` for this run
  pointed at that fork, not upstream -- still 100% real, unmodified source (a GitHub fork is
  a verbatim clone plus additional real commits, nothing fabricated), just not yet part of
  the canonical project history. `poc_cmd="/tmp/test"` (the compiled test binary takes no
  arguments; it encodes all four geometries in one process, which is what makes the damage
  visible -- a single encode round-trips cleanly, exactly as the test's own comment
  explains). Vulnerable (fork) commit: `exit=134 (SIGABRT)`, glibc's own allocator catching
  the heap corruption after repeated encodes in the same process -- `"corrupted size vs.
  prev_size"`, the exact signature the issue's own report predicted, with no sanitizer
  involved at all; patched (fork) commit, same binary: clean exit=0, all four geometries
  round-trip. `verified=True` with a real crash and a real negative control, against the
  real fix, even though that fix is still pending upstream merge.

- **Thirteenth real memory-corruption CVE verified end to end, CVE-2024-56827 (OpenJPEG,
  `opj_j2k_add_tlmarker` in `src/lib/openjp2/j2k.c`, heap-buffer-overflow WRITE reached via
  `opj_decompress -t 1`) -- the second OpenJPEG CVE, this one against the real, merged
  upstream fix (no fork caveat needed this time).** Real patch commit
  `e492644fbded4c820ca55b5e50e598d346e850e8` (the same commit NVD also cites for the sibling
  CVE-2024-56826, which uses a different PoC and a different code path -- see below); real PoC
  codestream (`poc2openjpeg`, 648 bytes) from the reporter's own GitHub repo, originally
  `Frank-Z7/z-vulnerabilitys` (account/repo since renamed/transferred to `gbdngb12/
  z-vulnerabilitys` -- same file, found by retrying the fetch against the new owner after the
  original URL 404'd). `poc_cmd="opj_decompress -i /tmp/poc.j2k -o /tmp/out.pnm -t 1"`. Normal
  build on the vulnerable commit ran clean (exit=1, a handled "Unknown marker" warning, no
  crash); ASan retry on the same commit: `exit=134 (SIGABRT)`, `AddressSanitizer:
  heap-buffer-overflow`, confirmed; patched commit, same ASan variant, same PoC: exit=1, the
  same handled warning, no crash. `verified=True` with a real crash and a real negative
  control. (The sibling CVE-2024-56826, same patch commit, different PoC `poc1openjpeg` via
  `opj_decompress ... -r 2`, was ALSO attempted through this engine but did not confirm --
  the normal build exits 1 with "Main header has been correctly read" and nothing crashes
  under ASan either; not investigated further, not counted, not a false positive.)

### Full-autonomy milestones

The entries below all share one bar: the real, unmodified `binoracle cve <ID>` CLI command,
given nothing but a CVE ID -- no hand-researched `poc_cmd`, patch commit, or PoC file supplied
in advance. Every fix referenced here was found by running that exact command end-to-end and
reading what it actually did, never by reasoning about the code from the outside.

- **[M] Honest test of full autonomy, asked for directly: "tiene que ser 100 el motor" --
  ran `binoracle cve CVE-2026-23865` with NOTHING but the CVE ID (no manually-researched
  `poc_cmd`/`patch_commit` hand-fed in, unlike every verification above this session), three
  times in a row, fixing a real bug after each failure. Two real, generic bugs in the
  autonomous pipeline found and fixed; one real, bigger gap found and left open.**
  1. First run: stage `[4/8] PATCH DIFF` failed with `"sin URL de parche en referencias
     NVD"` even though NVD's own reference list for this CVE DOES give the patch commit --
     just as a `gitlab.com` URL (FreeType's repo is mirrored there), never a `github.com`
     one. `_find_patch_urls`/`_repo_and_patch_commit_from_patch_urls` only ever recognized
     GitHub commit links. Fixed (added the equivalent GitLab pattern, any instance -- same
     `/-/commit/<hash>` URL shape and `.diff` suffix convention as GitHub).
  2. Second run (after fix 1): stage `[5/8] BINARY AUTO-LAB` now reached the package-name
     LLM call, but it failed with `"Unterminated string starting at: line 7 column 14"` --
     `json_mode=True` does not guarantee Ollama won't truncate mid-string if the local model
     hits `max_tokens`. The bare `json.loads()` had no recovery path, so ONE malformed
     response threw away the entire stage (even "package", a field with a real grounding
     check, that WAS present verbatim in the raw text before the truncation point) and fell
     through to a wrong WEB-investigation fallback -- which then misclassified this native
     C library CVE as `"sqli"` and burned ~300s building random Docker SQLi labs that had
     nothing to do with the real bug. Fixed (regex-recover ONLY "package" from the raw text
     on a JSON parse failure, same grounding check as the success path; `poc_cmd`/
     `crash_pattern`/etc. are deliberately NOT regex-recovered -- generative fields, and
     extracting them from truncated JSON risks silently cutting a value mid-string with
     nothing to catch it; the existing code already covers an empty `poc_cmd` by generating
     one through a second, simpler LLM call).
  3. Third run (after both fixes): the chain now reaches `_try_build_from_source_strategy`
     itself -- real autonomous progress, building the real FreeType project from the real
     vulnerable commit, with and without ASan, entirely unattended. Still does NOT confirm:
     the LLM generated `poc_cmd="freetype-config --version"`, a generic command nowhere near
     the actual vulnerable code path. Root cause, NOT fixed this session: stage `[1/8]`
     concluded `"PoC=0, gap=True"` for this CVE -- the engine's PoC-discovery heuristics
     never found the real public PoC at all, because it isn't a standalone file at an
     obvious URL; it's bundled inside a `freetype.tar.gz` attachment on the GitLab issue
     page (the exact bundle used by hand earlier in this document to verify this same CVE).
     Teaching the engine to notice, download, and extract relevant files from an arbitrary
     issue-tracker attachment (GitHub AND GitLab, zip/tar.gz, locate the right PoC+driver
     pair inside) is a real, substantial feature -- not a one-line fix like the two above --
     and is left as an open, clearly-scoped gap rather than claimed as solved. Final verdict
     for all three runs: `NO CONFIRMADO`, confidence 33% -> 38% -> 38%. Every CVE verified
     end-to-end in this corpus so far was fed a manually-researched `poc_cmd`/patch commit
     through the internal strategy function directly -- this is the first honest attempt at
     the real, fully unattended `binoracle cve <ID>` path, and it does not yet reach
     `verified=True` on its own for a case this engine CAN verify once given the right PoC.

  **The gap from run 3 WAS built (see `fetch_poc_members_via_issue_attachment` above), and
  the test continued for seven more runs, fixing one more real bug after each failure, until
  the fully unattended `binoracle cve CVE-2026-23865` run reached `verified=True` on its
  own -- zero manual input, 98% engine confidence.**
  4. Fourth run (after wiring the new issue-attachment PoC discovery into
     `_auto_binary_stage`): found nothing, silently, in ~0.6s -- too fast for the real chain
     to have run. Root cause: NVD's patch-commit reference points at `gitlab.com/freetype/
     freetype`, a read-only mirror whose issue tracker 404s; the real issue (with the PoC
     attachment) only exists on the canonical project, `gitlab.freedesktop.org/freetype/
     freetype`. Fixed: `_resolve_canonical_repo_url` reads the mirror's own README for its
     "Official Mirror of: <a href=...>" line (a real, common GitLab convention) and retries
     there when the first host yields nothing.
  5. Fifth run: correctly found and injected the real PoC font (`poc_itemvar.ttf`,
     confirmed in the log: `"PoC real encontrado via adjunto de issue"`) -- but the LLM,
     seeing only the payload's path and no driver code, invented a nonsensical
     `poc_cmd='freetype-config --cflags | xargs gcc -o /tmp/poc /tmp/poc.c'` referencing a
     `/tmp/poc.c` that was never written anywhere. Fixed: feed the real driver's source
     (`runner.c`, preferring `.c`/`.cpp` over a `.py` fixture generator found in the same
     attachment) into `_real_poc_text`, the same mechanism already used to give the LLM a
     GitHub-sourced PoC's real code to adapt from.
  6. Sixth run: the LLM now wrote a real, correct `/tmp/poc.c` (real FreeType includes,
     real API calls) via heredoc -- but its multi-step plan never included the `gcc -o
     /tmp/poc /tmp/poc.c ...` compile step; `poc_cmd` ran `/tmp/poc` as expected and got
     `exit=127 "not found"`. A small local model doesn't always reliably chain a
     "write + compile + run" plan in one response. Fixed: `_ensure_compile_step_for_
     written_c_source`, a generic guardrail that detects "a .c/.cc/.cpp was heredoc'd,
     nothing compiles it" and appends a best-effort `pkg-config`-based compile command.
  7. Seventh run: the LLM this time put the compile step directly into `poc_cmd` itself
     (`gcc -o /tmp/poc /tmp/poc.c -lfreetype && /tmp/poc`, a reasonable plan) but ALSO added
     its own `setup_cmd`, `"apt-get install -y libfreetype6-dev"` -- redundant (the
     build-from-source strategy already runs `make install` with network access during its
     own `docker build`) and doomed to fail (`exit 100`, no network inside the already-
     launched `--network none` container). `_move_pkg_installs_from_setup_to_dockerfile`
     already existed to catch exactly this pattern, and the previous fix's compile-step
     guardrail already existed too -- but BOTH were only ever called *after*
     `_try_build_from_source_strategy`, never in time for it. Fixed: apply both, on a
     dedicated copy of `setup_cmds`, right before that call.
  8. Eighth run: both guardrails fired correctly this time (the redundant `apt-get`
     discarded, a real compile step appended by the engine itself) -- but the compile still
     failed silently. Root cause: FreeType installs its `pkg-config` module as `freetype2`,
     not `freetype` -- the package name this engine extracts from a CVE (the real apt/distro
     name) doesn't always match its `pkg-config` module name, the exact mismatch hit by hand
     multiple times this session validating FreeType/OpenJPEG CVEs manually. Fixed: added a
     second `pkg-config` attempt trying `<pkg_name>2` before the bare `-l` last resort.
  9. Ninth run: the compile finally succeeded and the driver actually RAN (`"ejecutando
     PoC: /tmp/poc"`, no longer "not found") -- but `poc_cmd='/tmp/poc'` had no argument, so
     the driver fell back to its own default font path (`"No font path argument given,
     using default: tests/poc_itemvar_store/poc_itemvar.ttf"`, a path relative to the
     researcher's own repo that doesn't exist in the container) and exited cleanly without
     ever opening the real font injected at `/tmp/poc.ttf`. Fixed: `_ensure_poc_cmd_passes_
     real_poc_path` appends the known real PoC path as a final argument when `poc_cmd`
     never mentions it.
  10. **Tenth run: `binoracle cve CVE-2026-23865` -- nothing but the CVE ID -- reached
      `verified=True` entirely on its own.** `poc_cmd="/tmp/poc /tmp/poc.ttf"` against the
      vulnerable commit: `"Segmentation fault", exit=139 (SIGSEGV)`; the mandatory negative
      control against the patched commit, same compiled driver, same font: `exit=0,
      "FT_Set_Var_Design_Coordinates completed"`. `"BINARIO VERIFICADO (build desde fuente
      real + control negativo): freetype crash confirmado"`. Engine confidence: 98%.

  Five real, generic bugs found and fixed across runs 4-9, each one discovered only by
  actually running the full unattended pipeline and reading what it really did -- not by
  reasoning about the code in the abstract. None of the fixes are specific to FreeType or to
  this one CVE (a GitLab-mirror canonical-host resolver, a driver-source-to-LLM feed, a
  write-but-never-compiled guardrail, a `pkg-config` module-name fallback, and a
  PoC-path-argument guardrail are all equally applicable to any future CVE that reaches the
  same code paths). This is, as far as this corpus's own history goes, the first CVE this
  engine has ever verified completely unattended, from nothing but a CVE ID, with zero
  hand-fed `poc_cmd`/patch-commit/PoC-file research -- exactly what was asked for.

- **[M] Second full-autonomy run, a genuinely harder and different case: CVE-2026-50811
  (FreeType, `FT_Get_Var_Design_Coordinates` OOB read -> heap/libc info leak, not a
  memory-corruption crash). Twelve runs, eight more real generic bugs found and fixed, ending
  in `VERIFICADO` at 98% engine confidence, entirely unattended.** Run immediately after the
  CVE-2026-23865 milestone above specifically to test whether those five fixes generalize or
  were accidentally overfit to that one CVE -- they did NOT fully generalize; this CVE forced
  eight *more* distinct, equally generic fixes.
  1. The compile-step guardrail's old "skip entirely if the LLM already attempted a compile"
     check let a broken LLM attempt (`gcc ... -lz`, the wrong library) through unprotected --
     `verify_binary_crash_via_dockerfile` aborts the whole setup phase on the first command
     that returns non-zero, so no later fallback ever got a chance to run. Fixed: wrap the
     LLM's own attempt in `test -f <bin> || (...)`, and ALWAYS append the cascading fallback
     after it, both guarded against recompiling if a binary already exists.
  2. That same wrapper still propagated a failure one step later (`test -f X || (Y)` returns
     Y's exit code when Y also fails) -- the exact same abort, only delayed. Fixed with a
     trailing `|| true`, confirmed with a real (non-mocked) `subprocess.run` of the generated
     command against a guaranteed-to-fail compile.
  3. The same issue-tracker attachment bundled TWO `.c` files -- a harmless inspection utility
     (`ft_get_design_dump.c`) and the real exploit driver (`ft_info_leak_poc.c`) -- and taking
     `driver_candidates[0]` picked the harmless one by file order, so the LLM only ever saw
     inert code as context. Fixed: prefer a candidate with "poc"/"crash"/"exploit"/"trigger"/
     "repro" in its filename, the same signal already used to pick the right PAYLOAD.
  4. `_build_from_source_dockerfile` uses `|| true` generically so it tolerates any project's
     missing build target -- but that means a step that genuinely failed in an EARLIER run
     (say, a transient network hiccup during `git clone`) still exits 0 and gets cached by
     Docker as "successful" forever, since the Dockerfile text never changes. Confirmed by
     hand: `docker builder prune -af` + a clean rebuild compiled correctly with zero code
     changes. Fixed: `verify_binary_crash_via_dockerfile` gained a `no_cache` parameter, and
     the build-from-source strategy's three builds (vulnerable, ASan retry, patched control)
     always pass it -- a fair price (a few extra minutes) for a CVE that could otherwise never
     be verified again in that session, however many other fixes land.
  5. The secondary LLM call that generates `poc_cmd` sometimes wraps its answer in a markdown
     fence (`` ```sh\n<command>\n``` ``) despite being told "ONLY the shell command" --
     `resp2.strip().split("\n")[0]` landed on the literal fence opener. Fixed: strip a
     leading/trailing fence (with an optional language tag) before taking the first line.
  6. The driver's own header comment documents its usage ("usage: %s <poc_font.ttf> [runs] /
     poc_font: crash_reproducer_rep01.font"), and the LLM copied that EXAMPLE filename
     literally into `poc_cmd` -- since an argument that looked like a PoC path was already
     present, the existing "append only if entirely absent" guardrail never touched it, and
     the driver's own `fopen("poc_font.font")` failed before ever reaching the real file.
     Fixed: when no exact match exists, also look for an argument sharing the real path's
     extension and REPLACE it in place instead of appending a new one.
  7. This CVE's own NVD description reads "versions before commit 5a280ecde6f3... in
     src/truetype/ttgxvar.c" -- that hash is the FIX commit (the same one `_find_patch_urls`
     already resolves), not the vulnerable one; the text says the opposite. The bare-mention
     regex, with no regard for a preceding qualifier, returned the fix hash as if it were the
     vulnerable commit, so the strategy built and tested the PoC against the
     ALREADY-PATCHED code for several runs straight -- a clean, consistent `LEAK_SUCCESS=0/20`
     that looked exactly like a real PoC that just doesn't work, not an infra bug. Fixed:
     reject a "before"/"prior to"/"older than" (English and Spanish) qualified match, letting
     the existing `patch_commit~1` fallback compute the real parent commit.
  8. Even once the real vulnerable commit, the real driver, and the real font all lined up,
     the exploit genuinely never crashes by design (an OOB *read* that leaks a pointer, not a
     write that corrupts memory) -- confirmed directly with a real, non-mocked call to
     `verify_binary_crash_via_dockerfile`: 20/20 real libc-pointer leaks,
     `ASLR_BYPASS=CONFIRMED (stable)`, `exit_code=0`. The system prompt's `crash_pattern`
     instruction only ever said "<string that confirms **crash**>", narrow enough that the
     LLM left it empty for a bug class with no OS-level crash signal at all. Fixed: reworded
     to explain crash_pattern does not require an OS crash -- for a non-crashing class (info
     leak, OOB read, logic/auth bypass) it is whatever distinctive string the driver's own
     success path prints, and to look at the real driver's own prints when one is given.
     Confirmed the real local LLM then returned `crash_pattern="ASLR_BYPASS=CONFIRMED"`
     verbatim.
  9. One more non-determinism-driven run then had the LLM copy the driver's OWN
     documentation placeholder notation ("gcc ... -I<ft-include> -L<ft-lib> ...") literally
     into a setup_cmds compile line. The existing placeholder safety net correctly refused to
     run it blindly -- but aborted the ENTIRE stage, throwing away the heredoc that had
     written the .c source correctly too, degrading to the much weaker web-investigation
     fallback. Fixed: when the specific blocked line is a compiler invocation, discard only
     that one line (letting the existing compile-step guardrail supply a working replacement)
     instead of aborting the whole stage -- any other kind of blocked placeholder (network
     host/port, no equivalent generic guardrail) keeps the original full-abort behavior.
  10. The deepest fix: giving the LLM the real driver source as prompt CONTEXT and asking it
      to reproduce it via a heredoc is fundamentally unreliable -- confirmed by temporarily
      instrumenting the setup phase to log every command's own stdout/stderr (reverted after):
      the heredoc-written file inside the container had `fatal error ... missing terminating
      " character` on a line the real 7,919-byte driver never has a string literal on at
      all. A 7B local model cannot reliably retype 100+ lines of real C from memory without
      occasionally corrupting it, even when given the real bytes as context. Fixed at the
      architecture level: when the driver comes from a real attachment (exact bytes, not a
      description), it is now written VERBATIM via the same `_chunked_base64_write_cmds`
      mechanism already used for the binary PoC payload, bypassing the LLM's retyping
      entirely; if the LLM also writes its own heredoc for the same path anyway, that heredoc
      is discarded in favor of the verbatim one. This was the run that finally reached
      `VERIFICADO`.

  Real log evidence from the 12th and final run: `crash_pattern='ASLR_BYPASS=CONFIRMED'`
  matched the vulnerable commit's real output ("*** VERIFICADO: patron de crash
  'ASLR_BYPASS=CONFIRMED' en salida ***"); the patched commit's negative control exited with
  a different, non-matching output ("PoC no produjo crash reconocible" -- "CONTROL NEGATIVO
  OK"); final verdict `VERIFICADO`, engine confidence 98%, 551.9s total. Eight more real,
  generic bugs on top of the five from CVE-2026-23865 -- none FreeType-specific, none
  CVE-50811-specific -- confirm the lesson of this whole exercise: autonomous-pipeline bugs
  are found by actually running the pipeline end-to-end and reading what it really did, never
  by reasoning about the code from the outside.

- **[M] Third full-autonomy milestone, a THIRD distinct project (WebAssembly Binaryen, not
  FreeType): CVE-2025-14957, `IRBuilder::makeLocalGet` null-pointer dereference. Nine runs,
  nine more real generic bugs, ending in `VERIFICADO` at 98% engine confidence, entirely
  unattended -- also the first run to produce the real step-by-step screenshots (see the
  feature below) for a non-FreeType project.** Run immediately after CVE-2026-50811 to keep
  testing generalization across codebases (also tried CVE-2026-15520, GNU LibreDWG, which
  has no public PoC reachable through ANY automated channel -- an honest, unfixable "no PoC
  found" gap, not a bug, left as `NO CONFIRMADO`; one small generic fix from that attempt,
  stripping inline-code backticks from a generated `poc_cmd`, is listed among the nine below).
  All nine bugs share the same root cause, a new one not seen validating FreeType: the
  generated Dockerfile for the build-from-source strategy already clones, checks out the
  exact commit, configures, and fully builds the ENTIRE project with network access -- but
  the LLM, following its general "install a toolchain, write a harness, compile it" playbook
  (written for the *other*, generic-Dockerfile strategy, where the LLM genuinely does have to
  assemble the build itself), kept re-doing that same project-level work in `setup_cmds`,
  which runs with no network against an already-fully-built tree.
  1. `git clone https://github.com/WebAssembly/binaryen.git /tmp/binaryen` in setup_cmds --
     redundant (the Dockerfile already clones into `/src`) and doomed (no network in the
     already-launched container), aborting the whole setup phase on the first failure.
  2. The LLM's inline-code-backtick bug (CVE-2026-15520, GNU LibreDWG, no public PoC found
     by any channel): the WHOLE command wrapped in a single pair of backticks on one line
     ("`` `./libredwg -d /path/to/vulnerable/file.dwg` ``"), not a triple-backtick block --
     the existing fence-stripping regex (built for CVE-2026-50811's block-fence case) never
     matched a single-backtick inline-code wrap. This CVE still can't reach `VERIFIED`
     without a real PoC, but the backtick fix is fully generic.
  3. The orphaned `cd binaryen` left after discarding the clone above -- same directory name
     git would have created, now nonexistent, aborting setup exactly like the clone did.
  4. `git checkout 6fb2b917a79578ab...` -- the PATCH commit's own hash, taken literally from
     the CVE/patch URL, added by the LLM on top of a Dockerfile that already checks out the
     correct VULNERABLE commit (which can be `<patch>~1` when the CVE names no explicit
     vulnerable commit, something the LLM has no way to know). Worse than the others: on
     success this doesn't fail loudly, it silently swaps the tree to the ALREADY-PATCHED code
     with zero visible error -- the single most dangerous failure mode found all session (a
     false negative, or a false positive if the PoC happened to behave identically on both).
  5. `mkdir build` -- the Dockerfile already runs `cmake -B build .` for any CMakeLists.txt
     project, which already creates that directory; a plain `mkdir` (no `-p`) then fails
     outright (exit 1, File exists).
  6. `cd build` + `cmake .. -DCMAKE_BUILD_TYPE=Release ...` with the LLM's own flags, distinct
     from what the Dockerfile already configured the SAME build directory with -- cmake
     refuses to reconfigure an existing cache with different flags without clearing it first
     (exit 1). All five of 1/3/4/5/6 were consolidated into one
     `_discard_redundant_project_build_steps` instead of staying five separate ad-hoc filters
     -- one place to reason about "any project-level build step the LLM adds here is always
     redundant, sometimes dangerous," rather than five.
  7. A bare `make -j$(nproc)` slipped through that same filter's first version, which only
     matched `-j` followed by literal digits, not a command substitution for the real core
     count; widened to `-j\S*`. A later run also had `AFL_USE_ASAN=1 make -j$(nproc)` (an
     inline environment-variable assignment copied from the issue's own fuzzing build
     instructions) slip through the same way, needing a second widening to allow leading
     `VAR=value` tokens before `make`.
  8. Once the project finally built clean, `poc_cmd='./wasm-opt repro -o /dev/null'` still
     failed ("./wasm-opt: not found") despite `make` having compiled it successfully -- the
     Dockerfile's `make install`/`cmake --install build` step leaves the real tool on the
     standard `$PATH` (e.g. `/usr/local/bin`), never in the later `docker exec` session's
     working directory, which a leading `./` forces the shell to search instead. Stripped
     generically for the source-build strategy, mirroring the reasoning already established
     for LibreDWG's `dwgread` in this same function family.
  9. Even with `wasm-opt` now resolvable, it failed opening `'repro'` -- a THIRD distinct
     PoC-hosting pattern, on top of the two already handled (an attachment listed as an NVD
     reference; a file uploaded directly to a GitHub issue): the issue's own body TEXT linked
     the real malformed `.wasm` file hosted in an unrelated scratch repo as plain markdown
     prose ("Download Link: `[repro](https://github.com/oneafter/1204/blob/main/af1)`").
     `poc_cmd` was already correctly derived from that same text -- the command was right,
     the file it named was simply never written anywhere. `_fetch_poc_blob_link_from_text`
     rewrites GitHub's rendered-HTML `/blob/` URL to `raw.githubusercontent.com` and downloads
     the real bytes. Surfaced a second bug in the same area: the real file has NO extension at
     all (`repro`, not `poc.wasm`), which neither of the existing poc_cmd-path guardrails
     (exact-match, or matching-extension) could handle -- fixed by checking for an exact
     basename match first.

  Real log evidence from the 9th and final run: `poc_cmd='wasm-opt /tmp/repro -o /dev/null'`
  against the vulnerable commit crashed with a real assertion failure (`wasm-opt: /src/src/
  wasm/wasm.cpp:1603: bool wasm::Function::isVar(wasm::Index):`, SIGABRT, exit 134); the same
  command against the patched commit instead hit the patch's own new input-validation error
  (`[parse exception: invalid local.get index (at 0:38)] Fatal: error parsing wasm`, exit 1,
  no crash) -- a different, non-matching failure mode, exactly what a real version-dependent
  fix looks like. Final verdict `VERIFICADO`, engine confidence 98%. Binaryen's build is
  genuinely slow under this machine's amd64 emulation (roughly 650-1600s per fresh
  no-cache build, sometimes consuming most of a single strategy call's 1800s budget on its
  own) -- several of the nine runs above needed the full budget just to reach the point where
  the NEXT bug could even surface, a real cost of testing generalization against a large
  C++ codebase rather than a logic flaw in itself.

### Report correctness and evidence presentation

- **[S] Real step-by-step evidence screenshots, requested directly after reviewing the first
  two full-autonomy milestones above.** The "visual evidence" screenshot already rendered
  only real data (stdout/stderr/exit_code captured from an actual Docker run, never
  fabricated), but it showed just `wr.detail`, a one-line summary, as a single image -- the
  full real evidence from BOTH runs (vulnerable commit AND the patched negative control) was
  already being captured into each `WpVerifyResult`'s own `evidence` dict, but
  `_try_build_from_source_strategy` discarded the patched run's evidence entirely right after
  checking `wr_patched.verified`, so the report/screenshots could only ever show the
  vulnerable side, never the full "before vs. after" that is what actually proves a negative
  control. `wr_patched.evidence` is now preserved as `evidence['patched_control_evidence']`,
  and `_capture_binary_verify_steps_screenshots` renders two separate real images instead of
  one: step 1/2 (the real PoC run against the vulnerable commit, full stdout/stderr/exit
  code/signal name) and step 2/2 (the same PoC against the patched commit, same real fields,
  clean). Confirmed embedded in the generated report for both CVE-2026-50811 and this
  CVE-2025-14957 Binaryen run above. No new evidence fabricated anywhere -- this only exposes
  data that was already captured from real Docker runs but never rendered.

- **[S] Two real report-rendering bugs, found reading a saved report for a CVE the engine had
  already verified at 98% confidence.** (1) `engine_confidence` was computed by
  `run_full_chain_impl()` AFTER calling `_run_report_stage()`, which had already saved the
  report with `ChainResult`'s default of 0.0 -- the saved `.md` read "Confianza del motor: 0%
  (BAJO)" for every binary/native CVE verified this way, contradicting the real number the CLI
  printed moments later from the same object. Fixed by moving the (already self-contained)
  confidence formula to run before the report stage. (2) `add_step("binary_auto_lab",
  "verified", ...)` uses the status string `"verified"` for a success, but both step-icon
  renderers only ever recognized the literal string `"ok"` as success -- `"verified"` fell
  through to the default failure icon (✗), showing it right next to text describing a real,
  confirmed crash. Both are display-only bugs (the underlying verification was always correct)
  but both could make a real `VERIFICADO` result look like a failure to anyone who only reads
  the saved `.md` file -- the normal case for a bug-bounty triager, who never sees the CLI.

- **[S] `fetch_public_poc_source` could hand the LLM generic repo boilerplate instead of real
  PoC content, found testing a FIFTH different project (CVE-2024-56827, OpenJPEG).** Both of
  NVD's `exploit_refs` for this CVE are generic tooling/tracker repos with no actual OpenJPEG
  exploit embedded (SEC-bench, a benchmark-building framework covering hundreds of unrelated
  CVEs; a Debian security tracker with a sqlite cache) -- walking the cloned repo and taking
  the first files found in directory order handed the LLM `requirements.txt`/`README.md` as if
  it were PoC context, and because that non-empty result satisfied the caller's "got
  something" check, a SECOND ref that might have had something better was never even tried.
  Candidates are now ranked to prefer a path containing `poc`/`exploit`/`crash`/`repro`/`bug`
  before reading content, and the ref loop now distinguishes a "strong" match (a relevantly
  named file was found) from a "weak" one (pure boilerplate), trying every ref before falling
  back to a weak result as a last resort. This CVE still can't reach `VERIFICADO` without
  real PoC content -- an honest "no usable public PoC" gap, same shape as GNU LibreDWG's
  CVE-2026-15520 earlier -- but the ranking/fallback fix is fully generic. Caught two
  self-inflicted regex bugs writing this fix: a bare substring search matched `repro` inside
  `preprocessor` and separately never matched `poc` inside `view_poc_results.py` (Python's
  `\b` treats `_` as a word character) -- fixed with letter-only lookarounds. Also caught,
  writing the regression test for this, that scoring relevance against the file's ABSOLUTE
  path let pytest's own tmp-dir naming (which embeds the test function's name) leak into every
  file's score -- fixed by scoring the path relative to the cloned repo root, removing the
  same latent risk from a user's own OS temp-directory naming in production.

### Engine-generated PoCs

Requested directly, after confirming that several real CVEs this session (GNU LibreDWG
CVE-2026-15520, OpenJPEG CVE-2024-56827) have no public PoC reachable through any known
channel. Until this point every verified result in this corpus used a PoC someone else had
already published; the explicit ask was for the engine to be *able* to construct one itself
when none exists, on the condition that whatever it builds is **always tested**, never just
claimed.

- **[M] `_generate_poc_driver_from_patch_diff`: a last-resort fallback, deliberately narrow.**
  It only runs when a real patch diff is available (the actual added/removed lines, already
  extracted earlier in the pipeline from the real git diff) and refuses outright without one
  -- inventing a driver with no real basis at all would be exactly the "LLM-invented C
  harness" this pipeline has deliberately avoided everywhere else. Given the diff, the LLM
  writes a self-contained C driver calling the real API the diff touches, grounded in what
  the removed/added lines actually show was missing (a bounds check, a null check, a size
  validation). Crucially, this is not a shortcut around the project's correctness bar: the
  generated driver goes through the exact same build-from-source strategy as any other
  `poc_cmd`, so the mandatory negative control still applies unchanged -- if a generated
  driver "succeeds" for an unrelated reason, the patched commit will very likely crash too
  under the same input, and the result degrades honestly to unconfirmed, never a false
  positive. The only real difference from a downloaded public PoC is provenance, tracked
  explicitly in `result.evidence['poc_provenance'] = 'generated_by_engine'` and surfaced in
  the markdown report with its own clearly labelled note, so a verified result's evidence can
  never be mistaken for someone else's published exploit.
- **[S] Five more real bugs found validating the feature against GNU LibreDWG and OpenJPEG,
  each the same underlying lesson: a generated artifact needs exactly the same infrastructure
  guardrails a real one does, never fewer.** (1) The condition gating generation was `not
  _real_poc_text`, but the PoC-discovery fallback above already always returns *something*
  non-empty as a last resort -- even pure repo boilerplate -- so generation never triggered
  in the one case it was built for; fixed by also generating when the existing text has no
  relevance signal at all. (2) The generated driver, handed to the LLM as prompt context to
  "write via its own heredoc" (the same mechanism used for a real downloaded PoC's source),
  hit the exact unreliability already fixed for CVE-2026-50811's real driver -- a small local
  model doesn't reliably chain a write-then-compile plan, and in one run skipped the heredoc
  entirely, referencing a file that was never created. Fixed by writing the generated driver
  VERBATIM via the same mechanism already built for a real driver (`_real_driver_path`/
  `_real_driver_bytes`) -- there is no reason to trust the LLM to faithfully retype content
  the engine already holds as a Python string, generated or not. (3) The same
  executable-name mismatch already fixed for a verbatim real driver recurred for a *normal*
  heredoc-written one: `poc_cmd` invoked a generic invented name with no connection to the
  file actually compiled; generalized the existing fix to fall back to the first
  heredoc-detected source when there's no verbatim driver. (4) The package-name extraction
  proposed `"src/decode.c"` -- a file path quoted inside the real diff given as context, not
  an apt/apk package name -- which passed the existing "appears in the given CVE text" check
  because the CVE's own description also names that file; "appears in the text" and "is a
  plausible package name" are different questions, and only the first was ever checked.
  Fixed with a mechanical, language-independent rejection: no real package name contains `/`
  or ends in a source-file extension. (5) The generation LLM call had no `max_tokens` cap --
  it hung for 6+ minutes with no output in one run, the exact same root cause already fixed
  for an earlier, unrelated package-inference call elsewhere in the file; found only by
  reproducing the call directly in a standalone script, since inside the pipeline it just
  looked like a generic timeout. (6) With the hang fixed, the actual generated driver turned
  out to be a **simulation**: it redefined its own local `struct Bit_Chain`/`struct Dwg_Data`
  and a locally-named function mimicking the real one, then printed an invented
  `"Vulnerability triggered"` message based entirely on fabricated logic, never calling real
  LibreDWG code at all -- this is exactly the "fake PoC" risk the user explicitly flagged
  ("corrige de verdad nada hardcodeado"). Fixed two ways at once: a substantially stronger
  system prompt that requires calling the library's real public entry point, explicitly
  forbids simulating/redefining internal types or functions, and instructs the model to
  reply the literal word `NONE` rather than guess when it cannot determine the real API; plus
  a mechanical, prompt-independent rejection regex (`simulat\w*|mock\w*|fake\w*|pretend\w*`
  anywhere in the generated source) that does not depend on the model actually following that
  instruction. (7) The strengthened prompt's next attempt used a real-looking library call
  but appended a stray, unbalanced closing fence followed by an explanatory paragraph *after*
  the actual C code, which would break compilation; fixed by detecting and truncating at that
  trailing fence.
- **[M] `_driver_calls_undefined_library_symbol`: verifying a generated driver's function
  names against the real library source, not just trusting the prompt.** Re-running the
  LibreDWG case after the simulation fix above surfaced a *third*, harder-to-spot failure
  mode: the next generated driver called `read_2004_compressed_section` -- a name that is
  genuinely real in LibreDWG's own source (not hallucinated at all), but declared `static`
  (file-internal, in LibreDWG's own real K&R-style `static int\nname (...)` convention),
  so an external driver can never link against it. The compile failure ("undefined
  reference") was indistinguishable from a truly invented name or a generic build problem.
  "Exists in the source" and "is callable from outside" are different questions, and nothing
  checked the second one. The fix shallow-clones the real repo (HEAD is enough -- a library's
  public API changes far less over time than the internal details a security patch touches)
  and checks every non-libc identifier the driver calls as a function against the real source
  tree two ways: genuinely absent anywhere (likely hallucinated), or present only as a
  `static`-qualified definition (real, but never exported). Rejection only fires once at
  least one *other* candidate in the same driver is confirmed present in the real source --
  this proves the clone/grep itself actually worked, so a clone or grep infrastructure
  failure degrades to "don't know" rather than a false rejection. Writing this feature's own
  regression test surfaced one more real parsing bug: `grep -B1`'s context lines use `-` as
  the field separator, not `:` like a matching line does; the original parser assumed `:`
  universally, so a test's own `tmp_path` (which happened to contain the literal word
  "static" from pytest's own directory naming -- the same class of self-inflicted
  test-path-pollution risk already seen with "poc"/"bug" substrings elsewhere this session)
  leaked through as if it were part of the real source line. Fixed with a single regex that
  accepts either separator. This closes most, but explicitly not all, of the symbol-trust
  gap: the model can still hallucinate a plausible non-static name that happens to collide
  with something real but semantically unrelated elsewhere in a large codebase -- a smaller
  residual risk than an outright-fake or `static` name, and not yet specifically addressed.
- **[S] The symbol-verification candidate regex also flagged the driver's own local
  helpers, a real false-rejection risk found by `/code-review`.** It matched any `name(`
  in the generated driver indiscriminately, including a helper the driver defines for
  itself (e.g. `static void dump_hex(...)`) or a local `#define`. Those can never appear
  in the real library's repo (they only exist inside the driver), so an otherwise-correct
  driver that calls the real API but also defines its own helper would be rejected as if
  that helper were a hallucinated library symbol. Fixed by excluding identifiers the
  driver source itself defines (ANSI-style `name(...) {` and `#define name(`) before
  treating a name as a library-call candidate. The same review pass also caught a real
  stored XSS in the unrelated Markdown image renderer added earlier this session
  (`binoracle/web.py`'s `_md_to_html`: `alt` was escaped, `src` was not) and a chained
  `apt-get install && <unrelated runtime step>` in `_move_pkg_installs_from_setup_to_
  dockerfile` moving the whole line into the Dockerfile instead of just the install part --
  both fixed the same day they were found.
- **[S] A benchmark results-viewer script wrongly counted as a "strong" public PoC match,
  blocking the generate-from-diff fallback from ever running for OpenJPEG
  (CVE-2024-56827).** `secb/evaluator/view_poc_results.py` genuinely contains "poc" as a
  substring (not a coincidence like `preprocessor`/`bug` were -- the relevance regex is
  working exactly as designed), but the file itself is SEC-bench's own CLI for displaying
  success-rate tables across agents (imports `rich`/`datasets`/`loguru`; its docstring
  literally says "PoC Results Viewer") -- it never contains or constructs the exploit
  itself. Counting it as "strong" skipped both the weak-fallback scoring and the
  generate-from-diff fallback entirely, leaving the CVE with no usable path at all. Fixed
  with a narrow, concretely-grounded exclusion: a "strong" filename match is downgraded
  if the matched file's own body imports one of those evaluation-dashboard-specific
  libraries, never present in real exploit code. Re-running the same CVE live afterward
  confirmed SEC-bench's content now correctly falls through to the weak-fallback path --
  though the CVE still ends `NO CONFIRMADO`, because the diff that OpenJPEG's own real
  fix touches is a 3-line, 1-hunk guard clause with no obviously-reachable public entry
  point for the generator to call; a secondary, not-yet-fixed gap found while verifying
  this live run: when generation is attempted but refuses or is rejected (no raw diff,
  `NONE`, non-C, simulation, bad symbol), `_auto_binary_stage`'s wiring logs nothing at
  all and silently falls back to the pre-existing weak-text poc_cmd flow -- making a
  tried-and-declined generation attempt indistinguishable from one that was never
  attempted at all in the chain log. Both logging gaps fixed the same day: the silent
  no-diff early return now logs too, and the caller logs an explicit "attempted but
  produced nothing usable" line when generation returns empty for any reason.
- **[M] `_real_public_api_candidates`: grounding the generated driver in the real public
  API, not just detecting a hallucinated name after the fact.** Symbol verification
  (above) only catches a wrong function name *after* a full LLM round-trip was already
  spent on it. This attacks the cause instead: before asking the model to write the
  driver, the repo's own header files are scanned for real declared function names, and
  the model is told to call one of those rather than invent a name from the diff alone.
  Three real bugs found building and verifying this against LibreDWG and OpenJPEG, same
  pattern as always -- reproduce, then fix: (1) a single-line `grep` never found
  LibreDWG's own `dwg_read_file` because its real declaration splits the parameter list
  across two lines, ordinary C style that a line-based tool can't see across; switched to
  reading each header's full text and matching with a multiline-mode regex. (2) OpenJPEG
  bundles LCMS entirely under `thirdparty/` -- those vendor headers were walked before
  the library's own public header, filling the candidate cap with LCMS internals before
  reaching `opj_decode`/`opj_image_destroy`; thirdparty/vendor/deps-style directories are
  now skipped outright. (3) Even past that, `src/bin/` (CLI-tool helpers) was still
  walked first by plain directory order; the header whose filename matches the repo's own
  name is now searched first. Also rejects two classes of false-positive match: a macro
  invocation preceding a real declaration in the same shape, and a bare C type keyword
  (`void`, `size_t`, ...) the regex can match on a malformed/truncated line.
- Re-running CVE-2024-56827 (OpenJPEG) live with this grounding in place surfaced a
  **different, harder, not-yet-fixed gap**: this CVE actually has a known exact
  vulnerable commit, so the pipeline correctly preferred the *better* strategy (building
  the real project and driving it with its own real CLI tool, `opj_decompress`, over a
  from-scratch C driver) -- but the earlier poc_cmd/setup_cmds planning step referenced
  an input file (`input.jp2`) that no `setup_cmds` entry ever actually wrote, so the real
  tool correctly refused with "infile cannot be read" and the run degraded honestly to
  `NO CONFIRMADO`. Crafting a malformed-but-parseable input file for a specific tile-index
  edge case is a materially harder generation problem than writing a C driver (the engine
  would need to construct valid container/format framing around the one malicious field),
  not attempted yet.
- Live-tested CVE-2024-32002 (Git RCE via a malicious submodule writing a hook into
  `.git/` that runs during `git clone --recurse-submodules`) end to end and found three
  more real bugs in sequence, each fixed and verified before moving to the next: (1)
  this CVE's NVD description has no `_BIN_SIGNALS` vocabulary at all (it's a path/symlink
  logic bug, not memory corruption) and `"git"` wasn't in `_NATIVE_SIGNALS`, so it scored
  `"unknown"` and the pipeline routed it to WEB INVESTIGATION -- the engine burned its
  whole budget scaffolding fictitious Rust/Go HTTP servers with made-up endpoints that
  have nothing to do with the real bug; fixed by adding `"git"` to `_NATIVE_SIGNALS`,
  same category as the existing `curl`/`openssl`/`tar` entries. (2) The real PoC repo's
  README (`amalmurali47/git_rce`) embeds screenshots (`pic1.png`, and another repo's
  `screenshot1.png`/`screenshot2.png`) via Markdown image syntax, and
  `fetch_public_poc_binary_files` was grabbing them as "the real binary payload" purely
  by extension match -- fixed by excluding any filename referenced inside `![...](...)`
  in the repo's own `.md` files (found originally testing CVE-2023-38545, curl SOCKS5,
  where the *only* binary-extension file in the real PoC repo was a README screenshot).
  (3) After both fixes, the pipeline correctly reached the real PoC script
  (`create_poc.sh`) and the LLM correctly set `poc_cmd='bash create_poc.sh'`, but only
  extracted the loose `git config` lines from it into `setup_cmds` -- never the script
  itself (`exit=127`). `_missing_poc_script_from_real_text` now detects a script
  referenced by name with no `setup_cmds` entry writing it, and writes it VERBATIM from
  the already-read PoC text instead. Re-running after all three fixes: the script now
  runs successfully (`exit=0`) inside the real build-from-source negative-control lab --
  but the run still ends `NO CONFIRMADO`, surfacing a **fourth, different, not-yet-fixed
  gap**: this bug's "success" signal is a *side effect* (the malicious hook writes a
  marker to `/tmp/pwnd` when it runs during the clone), not a crash signal or anything
  printed to stdout by the clone command itself -- the engine's crash-pattern matching is
  built around stdout/stderr text and OS-level crash signals (SIGSEGV/ASan), so it has no
  generic way yet to tell the LLM "for this bug class, append a follow-up command that
  surfaces the side effect (e.g. `cat /tmp/pwnd`) and match ITS output as crash_pattern".
  Not attempted yet -- a genuinely separate, open-ended prompt/verification problem from
  the three fixed above, not a simple bug.
- Live-tested two more real CVEs, same session, each misclassified the same way as
  CVE-2024-32002 above for the same structural reason (no `_BIN_SIGNALS` vocabulary at
  all): CVE-2024-3094 (the XZ Utils/liblzma supply-chain backdoor) and -- fixed by adding
  `"liblzma"` to `_NATIVE_SIGNALS` -- went from burning its whole budget scaffolding a
  fictitious Node.js/SQLite SQLi server to routing correctly, though this specific bug
  class (a backdoor planted at build time, not a crash primitive) has no verification path
  that fits yet either, same honest gap as CVE-2022-0847 (Dirty Pipe, below). Separately,
  CVE-2022-0847 surfaced no bug at all -- a genuinely good result: the engine correctly
  recognized `pkg_name=='linux'` as the kernel itself, not an installable user-space
  package, and declined rather than fabricate a fake web scenario (verifying it for real
  needs a QEMU VM, not yet automated) -- and along the way the README-screenshot filter
  (above) correctly ignored 7 more screenshots across 3 different PoC repos on its own,
  unmodified, confirming that fix generalizes well beyond the one CVE it was written for.
- CVE-2023-4863 (libwebp heap-buffer-overflow, the CISA-KEV 0-day used against Chrome/iOS
  in 2023) surfaced two more real bugs, fixed in sequence, then **verified end to end at
  100% confidence** -- `dwebp /tmp/poc.webp` crashing with "double free or corruption"
  (SIGABRT) on the vulnerable commit, clean exit on the patched commit (mandatory negative
  control). (1) The LLM's poc_cmd hardcoded `/usr/bin/dwebp`, but
  `_build_from_source_dockerfile`'s `make install` always places a freshly built binary at
  the default prefix (`/usr/local/bin`, on PATH) -- confirmed by reproducing the exact
  build: `/usr/bin/dwebp` never existed, `/usr/local/bin/dwebp` did, `exit=127` twice (with
  and without ASan) despite the real binary being one bare command name away. Fixed with
  `_bare_command_path_for_build_from_source`: rewrites any `/usr/bin/`, `/bin/`,
  `/usr/sbin/`, `/sbin/` prefix in COMMAND position (never a later argument that happens to
  look like a path) to the bare name, letting PATH resolve to wherever the build actually
  installed it. (2) After that fix, the LLM's next guess was `webp-decode /tmp/poc.webp` --
  a plausible-sounding but entirely invented binary name (libwebp's real tool is `dwebp`).
  Fixed the same way the C-API-name hallucination was fixed earlier in this section:
  `_real_cli_tool_candidates(repo_url)` extracts real executable names a repo's own build
  declares (automake `bin_PROGRAMS`/`noinst_PROGRAMS`, CMake `add_executable(...)`) and
  feeds them to the poc_cmd prompt as a hint, grounding the name in reality instead of only
  detecting the hallucination afterward. Found and fixed one bug writing the extractor
  itself: the automake regex's `\s*` after `=` matched across newlines (`\s` includes
  `\n`), so `noinst_PROGRAMS =` (empty value on its own line -- confirmed against
  libwebp's own real `extras/Makefile.am`, the actual pattern when a list is filled in
  later via `+=`) swallowed the following whole line as if it were its own value; fixed
  with `[ \t]*` (never crossing a line).
- CVE-2021-3449 (OpenSSL NULL pointer dereference, TLS renegotiation DoS) surfaced two more
  real bugs on two different runs (the package-inference LLM call is non-deterministic, so
  the same CVE hit two distinct failure modes across retries). First run: the LLM claimed
  `docker_image='openssl:1.1.1j'`, labeling OpenSSL "proprietary, no apt/apk package" --
  exactly backwards, OpenSSL is about as apt-installable as software gets. Fixed by wiring
  `binaryverify.is_image_not_found` (already existed, already used by a different lab flow
  in cve_agent.py, just never connected here) into `_auto_binary_stage`'s
  `known_docker_image` branch: on a genuine "image not found", it now retries once via the
  ordinary apt-based Dockerfile instead of giving up. Second run, confirmed this fix works
  (no docker_image hallucination this time) but surfaced a **different, not-yet-fixed
  gap**: the LLM generated `poc_cmd='go run . -host 127.0.0.1:4433'`, correctly reflecting
  that the real public PoC (`riptl/cve-2021-3449`) is a Go program acting as a malicious TLS
  client -- but the generic apt-based lab Dockerfile only installs the vulnerable C library
  (`openssl`) plus `build-essential`, never a language toolchain matching the PoC's own
  language, so `go run` failed with `exit=127 'go: not found'`. This is a different class of
  gap from the CLI-tool-name grounding above (that's for a project's OWN build output; this
  is for running the PoC driver's source code, which can be in any language -- Go here, but
  just as plausibly Python/Rust/C for a different CVE). Not attempted yet: would need
  detecting the PoC's language (from file extensions already seen when
  `fetch_public_poc_source`/`fetch_public_poc_binary_files` read the repo) and adding the
  matching toolchain install to the Dockerfile generically.
- CVE-2021-44832 (log4j 2.17.0 pre-auth RCE via the JDBC Appender) hit a related but
  distinct Docker-image hallucination, in the *other* lab-scaffolding path (the generic
  web-lab Dockerfile Qwen generates from scratch, not `_auto_binary_stage`'s
  `known_docker_image`): the regenerated Dockerfile named `openjdk:7-jdk` as its base
  image, which has never existed on Docker Hub (official OpenJDK images start at 8) --
  the engine correctly retried the transient-pull-failure path once, then spent two more
  full Qwen diagnose-and-regenerate cycles (~200s) without ever landing on a working Java
  base image, burning most of the budget before degrading honestly to `NO CONFIRMADO`.
  Not fixed yet: unlike the `known_docker_image` case (one specific field, one call site,
  already fixed above), this hallucination can appear in any Qwen-regenerated Dockerfile
  for any language/runtime, a broader surface that would need either a small allowlist of
  verified-real base image tags per common runtime (Java, Node, Python, Go, Rust) to hint
  the regeneration prompt with, or a cheap `docker manifest inspect`-style existence check
  before committing a full rebuild cycle to an image that may not exist.
- **The real root cause behind this whole class, found later the same night with two more
  independent occurrences and a direct reproduction of the actual `docker build` output**
  (CVE-2017-5638/Apache Struts with base image `tomcat:9.0`, and CVE-2016-10033/PHPMailer
  with `php:7.4-cli` -- both images confirmed real and pullable by hand with `docker
  pull`): it was never really about the LLM inventing nonexistent image names at all.
  `_bootstrap_generic_lab`'s own `_is_image_missing` check had a clause looking for
  `"load metadata for"` ANYWHERE in the full build log AND `"not found"` ANYWHERE else,
  with no relation between the two occurrences. buildkit always prints a
  `#N [internal] load metadata for <image>` line for any `FROM` instruction, whether or
  not the image exists -- and `"not found"` can come from a totally unrelated failure
  later in the *same* build. Reproduced exactly: a `COPY` step referencing a file the LLM
  never actually wrote (`Dockerfile` said `server.php`, the generated file on disk was
  `index.php`) failed with `failed to calculate checksum...: "/server.php": not found` --
  a plain filename mismatch, nothing to do with the base image at all. The engine told
  Qwen the base image "doesn't exist" and burned a full regeneration cycle chasing a
  phantom. Fixed by extracting the check into `_build_error_means_image_missing` and
  requiring `"not found"` to appear on the *same line* as `"load metadata for"` (the real
  shape of a genuine metadata-resolution failure) -- the other three conditions already
  fully cover a real missing image on their own, confirmed by reproducing a `docker
  build` against an image that genuinely doesn't exist, where all three appear together.
  This likely explains a meaningful share of every "Docker image hallucination" noted
  above and elsewhere tonight -- not every one was necessarily the LLM's fault.
- **A real, confirmed gap in the Drupal-core lab, found live testing CVE-2018-7600
  ("Drupalgeddon2").** The lab (`drupalverify.py::_bootstrap_drupal_lab`) IS genuinely
  grounded, not fabricated -- it installs a real Drupal site via `drush site:install`
  inside a real Docker container, the same honest mechanism already working for
  contrib-module CVEs. The problem: `_DRUPAL_DRUSH_IMAGE = "binoracle-drupal-drush:10"` is
  built from the official `drupal:10-apache` image, HARDCODED to major version 10, with no
  parameter anywhere to pin a different one. CVE-2018-7600 only affects Drupal core 7.x/
  8.x (patched before 9 or 10 ever existed) -- the lab installed a current, fully-patched
  Drupal 10 site and correctly found nothing, an honest `NO CONFIRMADO` but for the wrong
  reason (testing a version the CVE was never about, not a failed exploit attempt). This
  silently affects EVERY Drupal-core CVE whose affected range doesn't include 10 -- a
  large fraction of historical Drupal-core CVEs, Drupalgeddon2 being the most famous.
  Not fixed tonight: unlike the contrib-module path (which already parameterizes the
  module/version to install), properly supporting Drupal 7/8/9 would mean building and
  maintaining separate Drush/Composer/PHP toolchain images per major version -- Drupal's
  major versions are near-total rewrites (7 doesn't even use Composer the way 8+ does),
  not just a version string to swap in the same Dockerfile. A real, scoped feature for a
  future session, not a one-line fix.
- **A real, confirmed gap in `_auto_binary_stage`'s apt-install lab, found live testing
  CVE-2022-24834 (Redis/Lua cjson heap overflow).** Three REAL infra bugs in this same CVE's
  chain were found and fixed tonight (see the Node.js/npm entries above for the sibling
  build-from-source path's analogous bugs): (1) the generic Dockerfile installed only the
  vulnerable package (`redis-server`), never a scripting interpreter the real public PoC
  needs -- fixed by `_interpreter_apt_packages_for_poc_cmd`; (2) once Python was installed,
  the PoC's own `import pwn` (pwntools, third-party) still failed -- fixed by
  `_python_pip_packages_for_script`, with an explicit import-name-to-pip-package-name map
  (a naive `pip install pwn` would silently install the WRONG, unrelated PyPI package
  literally named `pwn`). Both fixes confirmed with real `docker build`s. After both, the
  PoC ran and actually started talking to its target (`[*] Starting server on
  127.0.0.1:4444`, `[*] Sending evil lua script to 127.0.0.1:6379`) -- but never crashed:
  `setup_cmds` never starts `redis-server` itself as a background service before `poc_cmd`
  connects to it (no `redis-server & sleep 1`-shaped command anywhere in the three
  `setup_cmds` this run produced). `verify_binary_crash_in_docker`'s own docstring already
  documents the expected pattern for this (`comando & sleep 1`, added for CVE-2014-0160/
  Heartbleed) -- the LLM simply never emitted it for this CVE, and nothing in
  `_auto_binary_stage` enforces it for a known network-service package the way the
  interpreter/pip fixes now enforce their own dependencies.
  **Update, same night:** this exact gap recurred twice more against different CVEs
  (CVE-2015-3306/ProFTPD, and a Zephyr RTOS socket case) before it got fixed -- confirming
  it as a real, recurring class, not a one-off. Fixed via `_maybe_prepend_service_start`:
  when `poc_cmd` targets `127.0.0.1`/`localhost` and nothing in `setup_cmds` already
  backgrounds anything, prepends `service <pkg> start || (<pkg> & sleep 1)` (both legs
  silent no-ops when they don't apply). Confirmed with a real `docker build`+`run` that
  `service proftpd start` genuinely starts proftpd (`* Starting ftp server proftpd ...
  done.`, confirmed listening via `ps`). Still doesn't cover the package/binary name
  mismatch case flagged below (`openssh-server`/`sshd`, `mysql-server`/`mysqld`) -- a
  reliable generic mapping for that remains out of scope, but this now covers the common
  case (package name == binary name == init script name) that all three CVEs above hit.
- **No dedicated Log4Shell/JNDI lab, found live testing CVE-2021-44228.** The engine's own
  pre-validate guardrail is working correctly here, not silently wrong: it explicitly logs
  "El endpoint '/' no esta relacionado con Log4j2 ni con JNDI" and "El metodo GET no es
  apropiado para una inyeccion JNDI" -- it KNOWS the attempt doesn't fit, but proceeds anyway
  because the only lab available for this hypothesis class is the generic one labeled
  "EXPRESSION LANGUAGE INJECTION (Spring SpEL/JSP EL/Thymeleaf/Velocity/FreeMarker)". That
  lab family is the wrong shape for this bug class entirely: Log4Shell isn't an expression-
  language injection (no SpEL/JSP-EL/Thymeleaf/Velocity/FreeMarker templating engine is
  involved at all) -- it needs its own lab that logs an attacker-controlled string through a
  real log4j-core at the vulnerable version, with a real listener to receive the resulting
  callback and a planted canary to confirm it, structurally different from every templating-
  engine EL lab this generic verifier already handles correctly. Reproduced twice (once after
  a transient Docker-pull hiccup on the first attempt, confirmed not the cause by a clean
  rerun) -- both times genuinely `NO CONFIRMADO`, never a false positive, but for the same
  reason as the Drupal/Redis gaps above: the right lab for this specific, famous vulnerability
  class doesn't exist yet. A real, scoped feature for a future session.

### Zero-tolerance false-positive sweeps (ongoing)

This project's hard rule for the CVE track is the same one stated at the top of this
document: no false positives by construction. Two real false-positive patterns were found
and fixed this sprint, both by the same root cause -- a verifier treating "the HTTP request
succeeded" or "a loose substring matched" as proof instead of requiring a real
confirm_string/confirm_timing/canary signal:
  `verify_wordpress_request_chain` (wpverify.py) and the generic multi-step chain executor
  (genericverify.py) both used to return `verified=True` on a bare HTTP 200 with no
  confirm_string configured -- this is what let CVE-2024-54239 verify against nothing more than
  WordPress's own homepage HTML (now correctly `verified=False`, `confidence="none"`). A second,
  narrower instance: the login-bypass verifier's REST-API fallback path confirmed an admin
  session if the substring "admin" appeared anywhere in the first 300 bytes of a non-JSON
  response -- also fixed (falls through to the dashboard-marker check instead, which has real
  evidence requirements). Both patterns were found by directly auditing suspiciously-thin
  evidence on a specific result, then systematically re-auditing every other `verified = True`
  site in both files for the same shape.
- **[M] Werkzeug/Flask debug-console RCE verifier, fixed end to end.** CVE-2024-34069-class
  targets (an exposed `/__debugger__` with `WERKZEUG_DEBUG_PIN` either off or guessable) were
  going through three separate wrong assumptions, each one found by building a real throwaway
  Flask/Werkzeug instance and testing against it rather than trusting the werkzeug source read
  alone: (1) the PIN algorithm itself was structurally wrong (missing the
  username/modname/appname/filepath inputs werkzeug actually hashes first) -- fixed and verified
  byte-for-byte against a real `pip install werkzeug` reference computation; (2) code execution
  was attempted via a fabricated `/__debugger__/console` POST endpoint that doesn't exist in real
  werkzeug (always 404s) -- the real mechanism is a GET with `__debugger__`/`cmd`/`frm`/`s` as
  query params on the SAME url that rendered the exception page; (3) the `frm` parameter was
  hardcoded to `"0"`, which only coincidentally worked in an isolated single-exception test --
  it is actually CPython's `id()` of the live traceback frame object, freshly generated per
  exception, so it silently never matched once more than one exception had fired against the
  target process (which is exactly what happens for real: the engine's own endpoint-discovery
  probe fires an exception before the real exec attempt does). Now extracts the real frame id
  from the exception page's own `id="frame-<id>"` markup. Confirmed working end-to-end against
  CVE-2024-34069 with a real `os.system()` call and a canary file written to disk.
- **[M] Beyond WordPress.** The verification engine's dynamic-lab machinery (ephemeral Docker
  targets, confirm_string/confirm_timing oracles, the generic multi-step chain executor) is
  already CMS-agnostic by construction -- the near-term direction is pointing it at CVEs from
  actively-maintained non-WordPress CMSs on GitHub (Drupal, Ghost, Strapi, Directus and similar)
  to find and fix the engine's blind spots on unfamiliar auth/routing/plugin-install shapes,
  rather than continuing to deepen WordPress-specific coverage alone.
- **[L] The most severe false positive found in this whole project, live (CVE-2024-6387,
  "regreSSHion" -- a signal-handling race condition in sshd during `LoginGraceTime`, CWE-
  362/364).** Its NVD description has no `_BIN_SIGNALS` vocabulary (no "heap"/"buffer"/
  "overflow" -- it's a C-level signal-safety bug, not memory corruption) and neither
  "openssh" nor "sshd" were in `_NATIVE_SIGNALS`, so `_classify` scored it `"unknown"` and
  the pipeline routed it to WEB INVESTIGATION -- the same structural gap already found and
  fixed three times this session for `git`/`liblzma` (see above). Every one of those three
  prior misroutes just wasted budget scaffolding an irrelevant web app and ended `NO
  CONFIRMADO`. This one did not: `verify_generic_race_condition`'s double-burst mechanism
  ran against a lab Qwen had invented entirely from scratch (no real source was ever
  fetched for this run -- the report literally says "No hay evidencia de código fuente
  disponible") -- `POST /api/redeem` with a hardcoded `confirm_string`, `CWE-78` mentioned
  with no connection to the real bug -- found its OWN fabricated double-redemption race
  (which is real, just irrelevant), and the engine reported `VERIFIED` at 88% confidence
  for a CVE whose real mechanism is a signal race inside sshd's C code. Fixed the narrow
  cause the same proven way: added `"openssh"`/`"sshd"` to `_NATIVE_SIGNALS`. **The broader
  risk is NOT fixed and is explicitly flagged here as the top-priority follow-up**: nothing
  stops a FUTURE CVE that also scores `"unknown"` (any native/C bug whose NVD prose happens
  to lack every keyword in these lists -- an inherently incomplete, open-ended set) and
  whose `vuln_class` happens to map to a generic web verifier that can self-confirm without
  any real source grounding (race-condition/TOCTOU here, but business-logic/IDOR-style
  verifiers built the same way are equally exposed) from reaching `VERIFIED=True` the exact
  same way again. The root fix that would close this class of risk generically, not
  attempted tonight given the risk of a late-night regression across many already-passing
  CVE scenarios: before any generic web verifier is allowed to report `verified=True`,
  require that SOME real source/grounding was actually fetched for this CVE (not a lab
  invented wholesale by Qwen from the CVE's prose alone) -- mirroring the guard that
  already exists for binary labs (`_moved_installs` → "un crash en un harness recien
  escrito... NO se marca verificado sin evidencia mas fuerte", `_auto_binary_stage`) but
  currently missing from the generic web-verifier family entirely.
- **[L] A second, structurally different false positive found immediately after the one
  above, on the very next CVE tried (CVE-2014-6271, Shellshock).** This time the
  classification was already correct (`native`, build-from-source strategy ran) -- the bug
  was entirely inside the crash-pattern matcher. The real exploit needs `env x='() {
  :;}; echo vulnerable' bash -c "..."` (injecting the payload through an environment
  variable's name, the actual Shellshock bug), but the LLM generated
  `poc_cmd='bash -c '"'"'() { :; }; echo vulnerable'"'"' /tmp/poc.gz'` -- running the
  payload text directly as a `-c` script, which is simply a bash syntax error
  (confirmed by hand: `exit=2`, "syntax error near unexpected token `)'"), never anywhere
  near the real bug. bash's own error message quotes the unparseable line verbatim back
  into stderr ("bash: -c: line 1: `() { :; }; echo vulnerable'"), and
  `crash_pattern='vulnerable'` -- which the LLM derived straight from that same poc_cmd,
  a reasonable choice for a correctly-constructed Shellshock PoC -- matched that quoted
  echo trivially. `VERIFIED` at 88% confidence, for a PoC that never executed past a
  parse error. Fixed by extending `_is_crash_pattern_too_generic` (binaryverify.py) to
  also reject any pattern that is a literal substring of the exact `poc_cmd` that was
  run -- the same principle already applied to single generic words
  ("error"/"fail"/...), now also covering a pattern that merely echoes back the command
  itself. Confirmed both fixes end to end: CVE-2024-6387 now degrades honestly to `NO
  CONFIRMADO` (38%) instead of the prior false `VERIFIED` (88%), and CVE-2014-6271 the
  same (`NO CONFIRMADO` 40% instead of false `VERIFIED` 100%) -- note this also means the
  underlying Shellshock `poc_cmd` generation is itself still wrong (missing the `env
  x=...` injection syntax); not fixed tonight, a narrower follow-up than the two false
  positives themselves, which were the priority.

## Cross-cutting quality (ongoing)

- **Confirmed dev-environment limitation (not a code bug): ptrace/gdb-based dynamic
  verification is unreliable under Docker's x86_64 emulation on Apple Silicon.** Found testing
  the memory-corruption-CVE gap above, on THIS dev machine (Apple Silicon Mac, Docker Desktop,
  `--platform linux/amd64` containers running under Rosetta 2). Three independent real tests
  all hit the same root cause: `autopoc`'s ret2win PoC failed at the actual `execve` with
  `rosetta error: mmap_anonymous_rw mmap failed`; a corefile captured after a deliberate crash
  showed `Exe: /run/rosetta/rosetta` instead of the real x86-64 process state, making
  `cyclic_find` return garbage; and `heap_dynamic.HeapDynamicOracle._confirm()` against a real
  double-free binary failed at the gdb layer itself with
  `Cannot PTRACE_GETREGS: Input/output error` / `Couldn't get CS register: Input/output error`.
  ptrace attaches at a level (CPU register state, hardware watchpoints) that binary translation
  doesn't transparently support -- this is a known class of Rosetta/qemu-style emulation gap,
  not something to "fix" in binoracle's own gdb-scripting code. The engine itself ran correctly
  up to that point every time (found `win`, built the right payload, correctly intercepted
  malloc/free hooks setup) -- the hard dynamic-confirmation step is what needs genuine x86-64
  hardware (bare metal, a cloud VM, or this project's own CI on GitHub's `ubuntu-latest`
  runners) to actually exercise. Anyone validating the heap/ROP dynamic engine from an Apple
  Silicon laptop should expect this and not mistake it for a regression.
- ~~Type hints + mypy, `ruff` lint, and a coverage gate in CI.~~ First increment shipped.
  `[tool.ruff]`/`[tool.mypy]` added to `pyproject.toml`: the ruff gate is deliberately narrow --
  `select = ["F"]` (pyflakes only: unused imports, undefined names, unused variables, pointless
  f-strings), confirmed at zero across the whole codebase. Broader style/modernization rulesets
  (line length, import sorting, py3-upgrade rewrites) found thousands of pre-existing hits across
  this codebase's history and are deliberately deferred rather than mass-mechanically
  "fixed" -- enforcing those now would mean either a risky mechanical reformat or ignoring real
  findings just to get a passing gate; broadening the ruleset is future "ongoing" work, done
  rule-by-rule with the same scrutiny. A real regression was caught and fixed while reaching that
  zero: ruff's own `--fix` for "unused import" silently deleted TWO deliberate `try: import X ...
  except: _HAVE_X = False` availability probes (`oracles/capstone_fallback.py`'s r2pipe check and
  `workflows/autopoc.py`'s angr check) -- the import's NAME is never referenced again by design
  (only its potential `ImportError` matters), which a plain unused-import check can't tell apart
  from a genuinely dead import; confirmed live that after the auto-fix `_HAVE_R2PIPE`/`_HAVE_ANGR`
  were stuck at `True` even without r2pipe/angr installed, since the try block could no longer
  fail. Restored both with an explicit `# noqa: F401`, and added a regression test
  (`tests/test_smoke.py`) that parses both files' ASTs and asserts the real import sits inside the
  `try` next to the flag it guards -- so a future "cleanup" can't silently reintroduce this bug.
  mypy is wired in as ADVISORY, not a hard gate yet: a first `--ignore-missing-imports` pass over
  this ~15k-line, mostly-untyped codebase found ~400 pre-existing errors across ~70 files (a few
  look like genuine latent bugs worth triaging later, most are missing-annotation noise) --
  burying a brand-new CI gate under 400 failures on day one would just get it disabled, so CI runs
  it and reports the count without failing the build; promote files to a hard per-module gate as
  they get cleaned up. The coverage gate (`pytest --cov=binoracle --cov-fail-under=N`) is real and
  enforced from day one, deliberately started at a conservative floor (20%) rather than the
  measured value -- this codebase's own test suite is slow enough (many tests drive real
  sandboxes/angr/docker/Wine) that a full coverage run didn't finish before this increment shipped;
  raise it to the real measured number (with headroom) once that run completes. All three are
  wired into `.github/workflows/ci.yml`.
  - Audited, NOT applied: `pytest-xdist` (`-n auto`) as a fix for the slow-suite problem named
    above. It's already an installed dependency and looks like a free, low-risk win on paper --
    the suite is mostly independent test files, and a quick check confirmed no fixed ports or
    named Docker containers that would collide across workers (every socket test binds port 0,
    every Docker test lets the daemon assign a random container name). But two separate live
    attempts to run the full suite with `-n auto` in this environment did NOT complete cleanly:
    one stalled around 93-97% with no worker processes left alive and no final summary; a
    second attempt WITH `-x` (meant to abort fast on the first failure) still didn't exit within
    280s, consistent with xdist's own limitation that `-x` can only stop scheduling new tests,
    not interrupt whichever slow test is already running in another worker. Most likely cause:
    this suite runs real Docker containers and real angr symbolic execution directly (per the
    comment above), and 4 of those competing for memory/CPU at once behaves very differently
    from one running at a time. Conclusion: `-n auto` is not the safe drop-in it looks like for
    THIS suite without first identifying and isolating (or serial-only marking) the handful of
    heavy sandbox/angr tests -- real work, not worth it for a workflow that's `workflow_dispatch`
    only (zero ongoing cost pressure; see the item above). Left `ci.yml` as plain serial pytest.
    Revisit with a bounded worker count (`-n 2`) and/or `pytest.mark.serial` on the Docker/angr
    tests specifically, if the full-suite runtime ever becomes an actual blocker.
  - Follow-up: found the ACTUAL root cause of the slow/apparently-hanging full-suite runs above
    (a manual `ci.yml` run was left running 4+ hours with no sign of finishing before being
    cancelled). It was never the lack of parallelism or genuinely stuck `r2session.cmd_timeout`
    machinery (that machinery's own daemon-thread-join-then-kill design turned out to be sound):
    it was `tests/test_smoke.py::test_pe_inspect_on_real_pe_if_present`, which used
    `glob.glob(os.path.join(root, "**", "*.dll"), recursive=True)` (and `*.exe`) over `/usr` and
    `/opt` to find a real PE file to sanity-test `inspect_pe` against, then sliced `[:50]` --
    but the slice happens AFTER `glob.glob` returns, so it has to finish walking the ENTIRE tree
    first. In a container with a full `/usr` (every Python package, every doc/locale file, plus
    r2/angr/Docker's own installed footprint), that unbounded recursive walk is slow enough to
    plausibly explain hours, not minutes. Two real fixes landed together: (1) `pytest-timeout`
    was an installed dependency in some environments but never a DECLARED dependency nor
    configured anywhere -- added `pytest-timeout>=2.3` to the `dev` extras and a
    `[tool.pytest.ini_options]` with `timeout = 300` (`timeout_method = "thread"`, since this
    suite's own real subprocess/thread use doesn't play well with signal-based interruption) in
    `pyproject.toml`, set comfortably above every known-legitimate slow operation
    (`r2session.py`'s own internal 180s/90s timeouts) so it only fires on a genuine hang, not a
    merely-slow test -- this is what actually caught the glob bug live (300s timeout tripped
    mid-walk) instead of it staying silently undiagnosed. (2) Rewrote the test itself to use a
    directory-count-capped `os.walk` that stops at the FIRST real PE found, instead of
    enumerating the whole tree twice per directory -- confirmed live: 4+ minutes (hit the new
    300s cap) down to 4 seconds. Caught and fixed a real mistake made while editing this: the
    first edit to add `[tool.pytest.ini_options]` accidentally deleted the `[tool.ruff]` table
    header line it was inserted next to, silently reparenting `line-length`/`target-version`
    under the wrong table (confirmed via a `PytestConfigWarning: Unknown config option` pytest
    itself emitted) -- caught before anything was pushed, fixed, and reverified (`ruff check
    binoracle` clean, TOML re-parses correctly) rather than shipped broken. Verified end to end:
    the fixed test (4s), then the full `test_smoke.py`/`test_autoheap.py`/`test_rag.py`/
    `test_sandbox.py` regression subset (199 passed, 6 skipped, 0 failed, ~8 min, no hangs).
- ~~Quieter optional dependencies (pwntools/angr logging), graceful-degradation everywhere.~~
  angr, which IS imported straight into this process (`oracles/symbolic_angr.py`,
  `oracles/concolic.py`, `workflows/autopoc.py`), had real duplication: three separate copies of
  the same `getLogger(...).setLevel(ERROR)` block, one of them (`symbolic_angr.py`) missing
  `pyvex` entirely (quieting `angr`+`cle` only). Factored into a shared `binoracle._quiet_angr()`,
  now used by all three (and automatically covers `pyvex` everywhere). `binoracle/__init__.py`
  also has a `_quiet_pwn()` helper for the small number of workflows that build a pwntools chain
  / PoC snippet directly in THIS process (`rop.py`, `shellcode.py`, `fmtstring.py`, `autopoc.py`,
  and now `autofuzz.py`'s `_cyclic` too, added here for the same consistency); every OTHER
  exploit workflow instead builds a driver SCRIPT (a separate `from pwn import ...` string) that
  runs as its own subprocess and quiets itself inline via `context.log_level = "error"`, since
  `_quiet_pwn()` can only run in the process it was imported into. A real mistake was made and
  caught mid-session: an initial pass concluded `_quiet_pwn()` was dead (grepped only for
  TOP-LEVEL, column-0 `from pwn import` and missed the four indented host-process call sites
  above) and deleted it -- confirmed broken not by static analysis but by actually running
  `binoracle autopwn` against a real sample (`samples/bin/canleak`) and seeing its `rop-chain`
  combo report `pwntools no disponible: cannot import name '_quiet_pwn'` instead of a real
  reason. Restored immediately, with a test (`test_quiet_pwn_has_real_host_process_callers`)
  confirming `rop.py` genuinely detects pwntools again. Graceful-degradation audit: every oracle
  file already guards its optional import with `try/except` (no bare unguarded `import` found
  across `oracles/*.py`) -- already solid, no gap found there. Covered by real tests in
  `tests/test_smoke.py`: `_quiet_angr` confirmed to pin all three loggers to ERROR, an AST-based
  check that all three angr-importing modules call the shared helper, and the restored
  `_quiet_pwn` coverage above.
- ~~A docs site with a guided tutorial over the `samples/` corpus.~~ Shipped `docs/TUTORIAL.md`:
  a progressive, hands-on walkthrough of the practice corpus -- `triage` first (grounded facts,
  no execution), then `ret2win` (no canary, verified), `canleak` (canary ON but with a genuine
  leak -- the right bypass technique is chosen automatically because the canary is detected,
  verified), `fmtstring` (no gift function at all, format-string GOT overwrite to a shell,
  verified), and an HONEST heap negative (`notes_heap` under the generic heap prober genuinely
  doesn't trigger with its fixed test inputs -- the tutorial explains why that's the CORRECT
  behavior, not a bug, and points to the dedicated per-technique heap fixtures that DO verify).
  Every command's output in the tutorial is copy-pasted from an actual run against the real
  compiled sample, not invented. Shipped `docs/build_site.py`: an actual static-site generator
  (needs only the `markdown` package, no server/JS) that renders the tutorial plus `USAGE.md`/
  `ENGINE.md`/this file into real, navigable HTML with a shared nav sidebar -- `python3
  docs/build_site.py` writes `docs/site/*.html`, openable directly in a browser. Verified
  end-to-end: ran the generator for real and parsed every one of its 5 output pages with a
  strict HTML parser (catches malformed markup, not just "the script didn't crash"), and
  confirmed the tutorial page's rendered HTML actually contains its real verified-exploit
  content. Covered by a real test in `tests/test_smoke.py` doing exactly that. `docs/site/` is
  a build artifact (gitignored), not committed -- rebuild it whenever a source `.md` changes.
- ~~Dynamic n-day verification for CLI-tool filename-driven command injection, with no network
  endpoint at all.~~ First shipped against a real, current CVE rather than a guessed shape --
  CVE-2025-64756 (`glob` npm CLI, GHSA-5j98-mcp5-4vw2): `-c`/`--cmd` passes matched filenames to
  a shell with `shell: true`, so a crafted filename (e.g. `` $(touch injected) ``) executes
  arbitrary commands. Every existing `investigate_cve` verifier (`wpverify.py`/`drupalverify.py`/
  `joomlaverify.py`/`genericverify.py`) was built around `notes.get("endpoint")` -- an HTTP
  request sent to a running service -- which this vulnerability shape has none of: the "request"
  is a local filename, there's no server to spin up a lab against. First investigated and
  audited here as a deliberately-deferred gap, then actually built once asked to: a NEW,
  narrowly-scoped verifier, `workflows/cliverify.py`'s
  `verify_cli_filename_command_injection(setup_cmd, run_cmd, ...)` -- no Docker, no network, no
  session: a disposable `tempfile.mkdtemp()` work dir, a file whose NAME IS the payload
  (`$(touch <canary>)`), the tool run exactly as an analyst would, and a canary-file check
  (never a deduction from exit code/stdout). Reproduced for real, locally and disposably (an
  isolated `/tmp` npm install of the real vulnerable `glob@11.0.0`, nothing touching a real/
  production system): `verified=True` with the injected file actually present. Negative control
  against the real PATCHED version (`glob@11.1.0`) confirmed `verified=False` -- not a verifier
  that just always says yes. Wired into `cve_agent.py`'s dispatch (`_run_web_investigation`,
  right after `notes = inv.llm_notes or {}`, returning early): reuses the existing
  `command-injection`/`os-command-injection` vuln_class (a new invented label would never win --
  `classify_cve(inv.description)` is tried before any analyst hint when `inv.vuln_class` is
  assigned), gated instead on two new hints, `cli_setup_cmd`/`cli_run_cmd` (new `--cli-setup-cmd`/
  `--cli-run-cmd` CLI flags), since those are what actually distinguishes "no endpoint, a local
  tool" from the web case -- confirmed end-to-end for real via `binoracle investigate
  CVE-2025-64756 --cli-setup-cmd "npm install glob@11.0.0" --cli-run-cmd '...' --no-cache`:
  "Estado: VERIFICADO en sandbox".
  That same end-to-end run surfaced a SECOND real, broader honesty bug while reading the
  rendered report: the "Evidencia real de la ejecucion" section hard-coded the WordPress
  account-takeover evidence shape (`login_bajo_privilegio`/`admin_user`/...) and an unconditional
  caption claiming "contra el WordPress desechable de arriba" -- for ANY other verified class
  (command-injection/SQLi/SSRF/SSTI/path-traversal across wpverify.py/drupalverify.py/
  genericverify.py, dozens of real call sites that set `evidence["payload_ganador"]`) the report
  showed literally NOTHING of the real proof, or worse, composite `None` strings (the old filter
  `value not in ("None", "`None`")` never caught `` `None` (id=None) ``) under a false "WordPress"
  claim -- for this CLI CVE specifically it rendered "Usuario de bajo privilegio: `None` /
  `None`" for a target that was never WordPress, never had a login at all. Fixed generically:
  the caption no longer names any CMS, the row list is now built conditionally per the KEYS
  actually present in `evidence` (WordPress account-takeover shape / HTTP request+status shape /
  the new CLI shape), a new row surfaces `parametro_ganador`/`payload_ganador` whenever present
  (the fix with the widest blast radius -- every command-injection/SQLi/SSRF/SSTI/path-traversal
  verifier across all three CMS-specific modules plus the generic one gets its real winning
  payload shown for the first time), and the `None`-filter now rejects any row whose rendered
  value contains "None" anywhere, not just an exact match. Covered by 5 new tests in
  `tests/test_tools_and_config.py`: the verifier against a self-contained offline repro of the
  exact bug shape (no network needed for CI: an `eval` over shell-globbed filenames, not the
  real npm package) with both a positive and a safely-quoted negative control, a setup-failure
  path, the full dispatch+render path for the CLI case, and a render test proving the
  `payload_ganador` row now appears for a non-WordPress verified class with zero WordPress-shaped
  fields.
  Deliberately still narrow: covers exactly the proven shape (a crafted FILENAME reaching a
  shell via `shell: true`), not a generic "any CLI tool" framework -- if payload-in-an-argv-VALUE
  (rather than a filename) turns up as a second real confirmed case, it gets added with the same
  "poco a poco" discipline, not guessed ahead of time.
- Dynamic n-day verification for a THIRD form of WordPress missing-authorization, distinct from
  the two `wpverify.py` already had (`verify_wordpress_account_takeover`: an authenticated
  low-privilege session changes another user's credential by ID; `verify_wordpress_direct_login_as`:
  an authenticated low-privilege session impersonates another user by ID) -- grounded in a real,
  current CVE, not guessed: CVE-2026-2991 (KiviCare for WordPress,
  `AuthController::patientSocialLogin`, `POST /wp-json/kivicare/v1/auth/patient/social-login`,
  `permission_callback => '__return_true'`). Read the real plugin source (downloaded straight
  from the official wordpress.org SVN/API, both the vulnerable 4.1.2 and the patched 4.1.3) to
  confirm the exact mechanism: the handler looks up an existing user by email/phone and, if
  found, calls `wp_set_auth_cookie($user_id)` with ZERO validation of the "access_token" it
  claims to check -- anyone who knows a registered patient's email is logged in as them, no
  password or real token needed at all. The patched version simply deletes the endpoint. Shipped
  `verify_wordpress_unauthenticated_login_bypass(plugin_source_dir, slug, endpoint, http_method,
  parameters, email_param_hint, victim_role="subscriber", ...)` in `wpverify.py`: unlike the two
  existing techniques, it needs NO prior session at all -- attacks with a brand-new anonymous
  `requests.Session()`, creates its OWN victim user (not the shared bootstrap subscriber, since
  some plugins including this one only accept a role they define) with a known email, and
  confirms via a SEPARATE, independent page the attacked endpoint never touches
  (`/wp-admin/profile.php`, cookie-only auth, no REST nonce involved at all) that the real email
  of that exact victim shows up -- never a deduction from the attacked endpoint's own status
  code, which this CVE's own plugin proves can mislead: it returns 403 ("not a patient account")
  AFTER already calling `wp_set_auth_cookie`, so the real compromise happens regardless of that
  403. First proof mechanism attempted (`/wp-json/wp/v2/users/me` + a nonce scraped from the
  attacked endpoint's own JSON response) was found live, while writing this verifier's own test,
  to be fragile: that REST endpoint demands a valid `X-WP-Nonce` even with a correct session
  cookie (anti-CSRF), and a nonce only comes out correctly formed in the response if the
  attacked plugin does a specific trick (rewriting `$_COOKIE[LOGGED_IN_COOKIE]` mid-request
  before calling `wp_create_nonce`) that KiviCare happens to do but nothing guarantees any other
  vulnerable plugin will -- would have produced a FALSE NEGATIVE against an equally-real bypass
  on a plugin that doesn't do that trick. Switched to the admin profile page instead (same
  cookie-only pattern `verify_wordpress_direct_login_as` already uses), which needs no nonce at
  all. A second real, generalizable infrastructure gap surfaced along the way and was fixed at
  the SHARED bootstrap level (`_bootstrap_lab`, used by every WordPress dynamic verifier, not
  just this one): a fresh `wp core install` leaves permalinks on "plain" (`?p=123`), under which
  `/wp-json/...` REST routes (the pattern newer plugins increasingly use instead of the older
  `admin-ajax.php`) silently return the homepage HTML with a 200 instead of routing at all --
  every real WordPress CVE this project had verified before this one happened to be
  `admin-ajax.php`-based, which works under any permalink structure, so this had never been hit.
  Fixed by running `wp rewrite structure '/%postname%/'` + `wp rewrite flush` right after core
  install. Wired into `cve_agent.py`'s dispatch behind an explicit new hint,
  `unauthenticated_login_bypass` (`--unauthenticated-login-bypass`/`--victim-role` CLI flags) --
  never auto-detected from the parameter shape alone, since an email+password pair in the
  hypothesis could just as plausibly mean the EXISTING credential-change pattern; only an
  analyst who read the real advisory knows the endpoint is genuinely unauthenticated. Also
  widened that dispatch's vuln_class gate to include `auth-bypass` alongside
  `missing-authorization`/`idor`: a second real bug found live -- `classify_cve()` maps an
  advisory that literally says "authentication bypass" to its own `auth-bypass` category, which
  WINS over any `--vuln-class missing-authorization` the analyst passes by hand (`classify_cve`
  is tried on the real description first), so the whole branch was being skipped entirely before
  this widening, regardless of the new technique. Verified end-to-end for real: the real
  vulnerable 4.1.2 plugin (downloaded from wordpress.org, installed in an ephemeral WordPress+
  MySQL Docker lab) gives `verified=True`; the real patched 4.1.3 gives `verified=False` (404 --
  the route is simply gone). Confirmed through the actual CLI end to end too: `binoracle
  investigate CVE-2026-2991 --source <plugin.zip> --cms wordpress --version 4.1.2 --vuln-class
  missing-authorization --endpoint /wp-json/kivicare/v1/auth/patient/social-login --method POST
  --params "login_type=google,password=...,first_name=Attacker,email"
  --unauthenticated-login-bypass --victim-role kiviCare_patient` -> "Estado: VERIFICADO en
  sandbox". Covered by 2 new tests in `tests/test_tools_and_config.py`: a quick offline degrade
  case (no email param identifiable), and a LIVE test (skipped without Docker, matching the
  house convention for the other two WordPress techniques) against a SYNTHETIC minimal plugin
  reproducing the exact vulnerability shape plus a genuinely-fixed negative control (validates a
  real per-user secret token that no attacker can know) -- never downloads the real KiviCare zip
  in CI, which stays a manual, one-off investigation step.
  (One lab-only snag hit investigating the real plugin, never shipped: KiviCare 4.1.2/4.1.3's
  own `KCMigrator.php` references `KCScaffold::class` unqualified from inside the
  `App\database\classes` namespace, but the real class lives in `App\database\CLI` -- an
  authoring bug in the THIRD-PARTY plugin itself, unrelated to the CVE, that blocks `wp plugin
  activate` under WP-CLI; worked around with a one-line `use` import added to the LOCAL
  downloaded copy only, purely to stand the lab up, the same spirit as this session's earlier
  vendor-pip-install workarounds -- never touches anything binoracle ships.)
- Audited (not applied): dynamic n-day verification for SQL injection via ORM KEYWORD-NAME
  injection through dict expansion -- a fourth SQLi shape, distinct from the one
  `genericverify.py` already covers (`verify_generic_sqli_blind`: time-based, injects into the
  VALUE of a named parameter). Investigated against a real, current, framework-level CVE rather
  than guessing a shape: CVE-2025-64459 (Django, `QuerySet.filter()`/`.exclude()`/`.get()` and
  `Q()`, fixed in 5.2.8/5.1.14/4.2.26) -- `Q.__init__`'s `_connector` kwarg went straight into
  `WhereNode.connector` with zero validation before the fix (confirmed by diffing the real
  5.1.14 vs. 5.1.7 source, cloned from the official django/django repo), and
  `WhereNode.as_sql()` interpolates that connector RAW into the SQL text (`conn = " %s " %
  self.connector`, `where.py`) -- never parameterized, since it is structural glue between
  clauses, not a value. Any app using the documented-as-risky-but-real pattern
  `Model.objects.filter(**request.GET.dict())` (or any dict built from unvalidated request data)
  lets an attacker add a `_connector` key with a value like `") OR 1=1 OR ("` and bypass the
  entire WHERE clause. Reproduced for real, locally and disposably (two isolated venvs, real
  `pip install Django==5.1.0` and `Django==5.1.14`, a from-scratch minimal Django app/view
  written for this investigation using exactly that real-world pattern -- not a copy of the
  public PoC repo found while researching this, which was read for the confirmed payload shape
  but never executed): a baseline request for a nonexistent, non-admin user correctly returns
  nothing; the identical request plus `_connector=") OR 1=1 OR ("` against the real vulnerable
  5.1.0 dumps every row including the admin's `secret_token` field; the same request against the
  real patched 5.1.14 is rejected outright (`"The following kwargs are invalid: '_connector'"`).
  Deliberately NOT built into genericverify.py: the injection point is a dict KEY name reachable
  only via kwarg-unpacking into an ORM call, not an HTTP parameter VALUE reaching a SQL string --
  existing verifiers inject candidate SQL fragments into a value and look for a generic side
  channel (a canary file, a timing delay); this CVE's proof instead requires knowing which
  response rows are supposed to be absent for a given filter (an app-specific canary, not a
  generic file/timing oracle), and the vulnerability itself lives in the Django FRAMEWORK, not
  in a one-off third-party plugin -- the shape `investigate_cve`'s architecture (fetch a
  plugin/module's source, install it, attack it) is built around. A future verifier for this
  shape would need its own narrow contract: an endpoint, a baseline filter expected to match
  nothing, and a canary value expected to appear only on bypass -- closer to
  `verify_generic_idor`'s "known difference, not a generic oracle" shape than to the
  time-based/canary-file verifiers.

- Dynamic n-day verification for a Joomla extension whose own PHP code is too OLD to run inside
  this project's Joomla lab at all -- grounded in a real, current CVE: CVE-2025-40636
  (`mod_vvisit_counter` 2.0.4j3 / "Vinaora Visitors Counter", INCIBE-2025-0540, CVSS v4.0 9.3,
  unauthenticated SQLi via the `cip_vvisitcounter` cookie). Found and downloaded the real
  module source (no GitHub/SourceForge mirror exists; the Joomla Extensions Directory listing
  and the old `joomlacode.org` project page are both gone) via an Internet Archive snapshot of
  the original author's own download page (`mmajunke.de`), exact version `2.0.4j3`. Read the
  real `helper.php`: `modVisitCounterHelper::init()` computes the cookie name as
  `"cip_" . $this->s_createtableName_raw` (default `vvisitcounter` -> exactly
  `cip_vvisitcounter`, matching the advisory), `base64_decode()`s it with ZERO sanitization into
  `$this->callerIP`, then builds `"... WHERE ip=UNHEX(SHA1('$ip')) AND (...)"` and
  `"INSERT INTO ... VALUES ( ..., UNHEX(SHA1('$ip')), ... )"` by raw string concatenation --
  confirmed exactly where INCIBE's advisory said it would be, reachable with the module's
  factory-default settings (locktime>0, cookies on, not read-only) on every page it renders.
  First tried the obvious path -- install the real extension into `joomlaverify.py`'s existing
  Joomla 5 + MySQL 8 lab via the official `extension:install --path=<zip>` CLI, the same call
  the image's own entrypoint uses for `JOOMLA_EXTENSIONS_PATHS` -- and this closes a real open
  question the module's own docstring had been carrying since it was written: `extension:install`
  worked perfectly against this real third-party extension (manifest installed, `#__extensions`
  row created and already enabled). But the extension itself never got to execute its SQL: its
  `helper.php` calls `$db->query()`, `$db->Quote()`, `$db->getErrorNum()`, `$db->getErrorMsg()` --
  the legacy `JDatabaseDriver` API from Joomla <4.0 -- and the `joomla/database` Composer package
  that BOTH Joomla 4 and Joomla 5 ship removed every one of those method names (confirmed by
  grepping their own `DatabaseDriver.php`: only `execute()`/`quote()`, lowercase, remain). The
  module fatals with "Call to undefined method" on its very first database touch
  (`CREATE TABLE IF NOT EXISTS`), before the vulnerable `SELECT`/`INSERT` ever run. The
  Joomla version this module WAS built for (3.x, per its own install manifest) can't fill the
  gap either: its official Docker image's `entrypoint.sh` only wires up DB connectivity, it
  never calls any installer -- Joomla 3 has no CLI-driven unattended install at all, only a
  multi-step, session-stateful web wizard, which this project has no automation for and isn't
  building speculatively for one CVE.
  Rather than stop at "can't verify" or force a fragile Joomla-3-web-wizard scripting effort,
  shipped a genuinely new (and tested) path: `verify_joomla_legacy_module_sqli_cookie()` in
  `joomlaverify.py` skips the Joomla container entirely. It spins up only MySQL + a bare
  `php:8.3-cli` container (with `mysqli` installed at boot), copies the extension's real,
  UNMODIFIED source into it via `docker cp`, and runs it through a ~150-line stub environment
  (`_LEGACY_STUBS_PHP`) that does exactly one job: puts back the handful of `JFactory`/
  `JDatabaseDriver`/`JURI`/`JError`/`JLanguage*` method NAMES Joomla 4/5 deleted. Every stub
  either no-ops (UI/doc helpers) or passes the SQL straight to `mysqli_query()` with zero
  escaping or rewriting -- faithfully reproducing what the real Joomla 3 driver did, so the
  vulnerability executes exactly as shipped, not as reinterpreted. This is a genuinely different
  verification shape than every other `verify_joomla_*`/`verify_wordpress_*` function (which all
  hit a live, fully-rendered CMS over HTTP) -- it directly instantiates the extension's own
  helper class and times its constructor, the same time-based-blind-SQLi oracle
  `verify_generic_sqli_blind` already uses (median of 2 control runs as baseline,
  `verified=True` only if 2 INDEPENDENT repeats of the same payload both clear baseline + half
  the requested `SLEEP`), but with deeper closing-paren contexts
  (`_LEGACY_SQLI_CONTEXTS` includes `'))`/`')))` variants) than `genericverify.py`'s own list
  carries, because Joomla-legacy SQL typically nests the tainted value inside function calls
  (`UNHEX(SHA1('$val'))`, confirmed live against this exact CVE needing precisely 2 closing
  parens) rather than a bare `WHERE col='$val'`. (`genericverify.py`'s shared `_SQLI_CONTEXTS`
  was deliberately left untouched here -- the same nested-paren gap likely applies there too,
  but that constant is exercised by its own existing test suite against different assumptions,
  and fixing it blind without re-running that suite against something concrete would be the
  kind of unverified change this project doesn't ship.)
  Confirmed end-to-end for real, twice: first by hand, directly against the real downloaded
  `2.0.4j3` source (never committed -- policy), with timings that scale EXACTLY with the
  requested delay against a real, disposable MySQL (`SLEEP(0)` -> ~0.02s noise, `SLEEP(2)` ->
  ~2.03s twice independently, `SLEEP(5)` -> ~5.03s twice independently, against a ~0.02s
  benign-cookie baseline) -- proof it's the attacker-controlled cookie value actually being
  interpreted as SQL, not a fixed timeout artifact. Then shipped as a real, repeatable test,
  `test_joomlaverify_legacy_sqli_live_confirms_and_negative_control` in
  `tests/test_tools_and_config.py` (skipped without Docker): a SYNTHETIC module written to
  reproduce the identical vulnerability shape (never the real third-party zip, which the
  project doesn't distribute) gives `verified=True`, and the exact same module with the one
  real fix (`$db->Quote($this->callerIP)` instead of raw interpolation) gives `verified=False`
  -- not a verifier that always says yes.
  Deliberately NOT done in this session, flagged honestly rather than forced: (1) not wired
  into `cve_agent.py`'s automatic `investigate_cve` dispatch (which only knows
  `verify_joomla_account_takeover`/`verify_joomla_deserialization` for Joomla) -- this needed a
  second real CVE of this exact "legacy-extension-can't-even-boot" shape to generalize the
  dispatch hint correctly, and inventing that hint off a sample size of one would be guessing;
  (2) no automated Joomla 3 lab exists or was built for the "run the real extension inside an
  actual Joomla 3 frontend" version of this confirmation -- the web-installer-wizard automation
  that would require is real, scoped work of its own, not something to bolt on speculatively
  here.

- `drupalverify.py`'s FIRST real-CVE confirmation (it had a mature `verify_drupal_sqli` and
  Docker-lab bootstrap since before this session, but no CVE had ever been run through it end to
  end). Grounded in a real, current, open-source Drupal contrib module CVE:
  **CVE-2026-15081** / **SA-CONTRIB-2026-072** (contrib module `location_selector`, Views filter
  `LocationSelectorFilter::opEqual()`, affecting <1.3.0, fixed in 1.3.0, CWE-89). Unlike the two
  previous CVEs this project worked (Joomla/WordPress commercial extensions with no public
  mirror), this one is GPL and hosted on `git.drupalcode.org/project/location_selector` --
  cloned directly, confirmed the exact vulnerable/fixed boundary by diffing tag `8.x-1.2`
  (vulnerable) against `8.x-1.3` (fixed): `opEqual()` does `$value = key($values['selected'])` --
  the KEY of a nested JSON object the exposed filter's value decodes into, not a value -- then
  concatenates it RAW into `'JSON_CONTAINS_PATH(' . $field . ', \'one\', \'$."selected"."' .
  $value . '"\')'` via `addWhereExpression()`. The fix (`8.x-1.3`) switches to bound placeholders
  (`:mode`/`:path`).
  Two genuine, concrete gaps found by actually trying to run the existing `verify_drupal_sqli`
  against the real module (not guessed in advance):
  1. **The injection point is a JSON object KEY nested inside the parameter's value, not the
     raw value itself.** Drupal Views requires `$this->value` to be valid JSON
     (`json_decode()` gates the whole vulnerable branch) -- every existing SQLi technique in
     this project (`_SQLI_CONTEXTS`/`_LEGACY_SQLI_CONTEXTS`, and `verify_drupal_sqli`'s own
     local `contexts`) assumes the raw parameter value directly becomes the SQL fragment, so
     splicing a context+payload suffix onto it always breaks JSON syntax and the vulnerable
     code never even reaches the query builder. Fixed with a new, narrowly-scoped
     `json_key_envelope` parameter on `verify_drupal_sqli`: an opt-in template with a literal
     `{key}` placeholder: each candidate the 4 existing techniques already build gets
     substituted into the placeholder (double-quote-escaped for safety) before being sent, so
     the parameter stays valid JSON with the payload living in the nested key -- reusable for
     any future CVE with this same JSON-envelope shape, zero behavior change when unused.
  2. **The exploitable context needs a closing paren AFTER the injected SQL, not before it, and
     no closing comment.** Breaking out of the single-quoted JSON-path string lands INSIDE
     `JSON_CONTAINS_PATH(...)`'s still-open argument list, not at the top-level WHERE clause (the
     mirror image of the nested-paren shape `09e1daf` already handles) -- confirmed by reading
     the real MySQL 1064 error returned by a deliberately-too-simple payload. Worse: the
     vulnerable PHP template always appends a literal stray `"` right after the injection point,
     outside any string once broken out, so the obvious fix (`-- ` comment to eat the rest)
     backfires -- it also eats the derived-table's own closing paren that Views appends on the
     SAME line AFTER the WHERE clause, turning a working injection into an unrelated 1064. The
     winning real payload needs no comment at all: `x' OR SLEEP(5) OR '` breaks the string,
     injects the condition, and re-opens a one-character string that absorbs that stray `"` as
     literal content, letting the template's own trailing `'` and `)` resume their normal role.
     Added as one new entry to `verify_drupal_sqli`'s `timing_pairs` (the other 3 pre-existing
     entries are real attempts that simply can't reach this CVE's sink, not weakened).
  Also fixed a real, concrete scoring bug this CVE exposed in `verify_drupal_sqli`'s time-based
  blind step: it required 2 of N *different* `timing_pairs` entries to each independently show
  one delayed request, but for THIS CVE only 1 of the 4 entries is even syntactically capable of
  reaching the sink, so that threshold could never pass no matter how real the injection was.
  `genericverify.py`'s `verify_generic_sqli_blind` already solves this correctly (2 INDEPENDENT
  repeats of the SAME winning payload, both over threshold) -- ported that exact discipline into
  `verify_drupal_sqli`, which is a strictly stronger confirmation (two tries of one payload, not
  one try each of two), not a weaker one.
  A third real, concrete gap, scoped and fixed without generalizing beyond what this CVE
  actually needs: the advisory's own precondition ("a View that uses the affected filter AND is
  configured to accept user input") requires site configuration beyond what any previous
  `verify_drupal_*` needed -- a field of the vulnerable type, a node with it populated (with no
  matching row the JOIN has nothing to evaluate the WHERE expression against, and `SLEEP()`
  never runs), and a View exposing the filter as a GET parameter -- none of which `pm:enable`
  alone produces. Added `extra_setup_script` (optional PHP, run via `drush scr` right after the
  module is active): NOT a generic Drupal-site-building mechanism, exactly the verbatim script
  that creates the field (`FieldStorageConfig`/`FieldConfig`), the node (`Node::create()`), and
  the View (`View::create()` with the real schema a working Views config entity needs -- filter
  `plugin_id` matching what the module's own `hook_field_views_data_alter()` registers for its
  field type, same mechanism the real `location_selector_field_views_data_alter()` uses).
  Confirmed end-to-end for real, against the actual downloaded module (never committed):
  cloned `location_selector` at tag `8.x-1.2`, installed it into `drupalverify.py`'s real
  Drupal 10 + MySQL 5.7 lab, configured the field/node/View by hand first (via `drush scr`) to
  prove the precondition is buildable at all, then confirmed the real time-based blind SQLi by
  hand with `curl` (slow payload ~5.1s vs ~0.2s baseline, 3 independent repeats) before touching
  `verify_drupal_sqli` itself. After shipping the 3 fixes above, ran the ACTUAL extended
  `verify_drupal_sqli()` (not a hand-rolled script) against the same real module twice more:
  `verified=True` both times (`~5.0s` vs `~0.03s`, 2 independent repeats each run), and against
  the real FIXED `8.x-1.3` module as a negative control: `verified=False`, no delay at all --
  not a verifier that always says yes. Shipped as a real, repeatable test,
  `test_drupalverify_sqli_json_key_envelope_live_confirms_and_negative_control` in
  `tests/test_tools_and_config.py` (skipped without Docker): a SYNTHETIC module reproducing the
  identical vulnerability shape (never the real GPL module, which the project still doesn't
  distribute even though its license would allow it, for consistency with how the Joomla/
  WordPress tests already handle this) gives `verified=True`, and the same module with the real
  fix (bound `:mode`/`:path` placeholders) gives `verified=False`.
  Deliberately NOT done, flagged honestly rather than forced: not wired into `cve_agent.py`'s
  automatic `investigate_cve` dispatch (which has no hint for "needs `json_key_envelope`
  and/or `extra_setup_script`") -- same reasoning as the Joomla entry above, a second real CVE
  of this JSON-envelope-nested-key shape is needed before generalizing the dispatch hint
  correctly.

- Attempted second real-CVE generalization test for `verify_joomla_legacy_module_sqli_cookie()`
  (the reusable harness `ec3f98b` shipped and explicitly flagged as needing "a second real CVE
  of this exact legacy-extension-can't-even-boot shape" before trusting it as generic) --
  **could not be run, for an honest reason outside this project's control, not a code
  problem.** Target: **CVE-2025-26855** (`mod_articles_calendar` / "Articles Calendar",
  `joomcar.net`, 1.0.0-1.0.1.0007, CWE-89, CVSS 9.8), independently confirmed real via
  `cveawg.mitre.org`'s own CVE record. Unlike CVE-2025-40636 (the `mod_vvisit_counter` CVE this
  harness was built against), which had a real INCIBE advisory naming the exact cookie and
  helper method, this CVE's own CNA record (`providerMetadata.shortName: "Joomla"`) carries
  ONLY the boilerplate description ("A SQL injection ... allows attackers to execute arbitrary
  SQL commands") and a single reference -- the vendor homepage, nothing product-specific. No
  CWE location, no parameter, no file, no PoC anywhere.
  Tried every legitimate channel this project used successfully for the two prior Joomla/
  WordPress-class CVEs, and each came up empty:
  - `joomcar.net` itself: the live site no longer sells/serves the vulnerable 1.0.0-1.0.1.0007
    line at all. Its only "Articles Calendar" product today is **"Articles Calendar 2," built
    for Joomla 6** (a different major version than the CVE's affected range) -- and even that
    is gated behind a MetaMask/crypto-only payment flow (`payment_ajax=1&task=serveDownload`,
    confirmed by reading the page's own JS), not a free download. No changelog, no version
    history, no archived download link anywhere on the current site.
  - Internet Archive Wayback Machine: queried the CDX API for the whole `joomcar.net` domain
    (2000+ captures, 2011-2026) AND specifically for `/articles-calendar*` -- zero captures of
    any Articles Calendar product page EVER existed. The domain's actual archived history
    (2011-2020) is a completely unrelated Joomla K2/car-catalog demo site; the "Articles
    Calendar" storefront is a later, unarchived addition. `archive.ph` also has no snapshot.
  - Joomla Extensions Directory (JED): a real listing exists
    (`extensions.joomla.org/extension/calendars-a-events/time/articles-calendar`, found via a
    third-party aggregator, CommonNinja, that still links to it) but it is **unpublished**,
    marked `PE1` ("Under Investigation" -- "The JED team has received one or more user
    reports," can stay in this state indefinitely per JED's own knowledgebase) -- no vendor
    link, no download link, no description are shown on the live page. Searching JED's public
    Vulnerable/Resolved lists (both the browse pages and the title-filter query param) for
    "Articles Calendar" or "joomcar" returned nothing, consistent with PE1 (investigation) being
    a separate, earlier stage than the public VEL listing (UR3).
  - GitHub: no source mirror found anywhere. The one GitHub artifact that exists,
    `GHSA-qg92-5gwc-2jxx`, is an auto-generated advisory that only restates the NVD record --
    zero additional technical content.
  - MITRE/NVD/GCVE/`cve.imfht.com`/`cvelogic.com`/`mysites.guru`/INCIBE's own early-warning
    mirror: all independently re-publish the SAME one-line boilerplate description and the
    SAME single vendor-homepage reference; none names a parameter, file, or line, and none
    links a PoC or vendor advisory. (Contrast with INCIBE's CVE-2025-40636 page, which named the
    exact cookie and helper method -- confirmed by direct comparison.)
  - The credited finders (Kamil Szczurowski, Robert Kruczek) are real Polish security
    researchers, but their public work in this period (a DEF CON 2026 talk on scanning Poland's
    public-facing web en masse) is consistent with a bulk/automated extension-scanning campaign
    feeding Joomla's VEL/CNA pipeline directly, not a per-target technical write-up -- which
    matches this CVE record's complete absence of disclosed detail.
  No source code, no PoC, no advisory, no archived snapshot: **step 1 of this investigation
  (get the real vulnerable source and read the actual injection point) could not be completed
  by any available legitimate channel**, so steps 2-6 (confirm the injection shape, decide
  whether to reuse `verify_joomla_legacy_module_sqli_cookie()` vs. build something new, attempt
  live dynamic verification) could not honestly be attempted either. Deliberately did NOT: (a)
  guess at the injection point and write a "plausible" synthetic module as if it were a
  confirmed reproduction of this CVE's real shape -- every prior synthetic-module test in this
  project (`09e1daf`, the two entries above) was built only AFTER reading real vulnerable code
  first, to reproduce a shape that was actually confirmed, not invented; doing that here would
  be exactly the kind of unverified claim this project's own standard forbids; (b) use a piracy/
  "nulled extension" mirror to obtain the zip even though some likely exist, since that's outside
  this project's authorized-research scope regardless of the CVE being real.
  Net honest result: `verify_joomla_legacy_module_sqli_cookie()`'s generalization to a second
  real CVE remains UNTESTED -- not because it failed, but because no second real CVE candidate
  of this shape with actual public technical detail and obtainable source has been found yet.
  The concrete, reusable lesson for whoever picks this up next: prefer CVEs with a real vendor/
  CERT advisory naming the injection point (like CVE-2025-40636's INCIBE page) or an open-source
  target (like CVE-2026-15081's GPL Drupal module) over a Joomla-VEL/bulk-scan-sourced CVE whose
  only reference is a bare vendor homepage -- the latter is a strong signal that no public
  technical detail or source will exist, no matter how real the CVE itself is.

  **Follow-up search (2026-12-16), still no second candidate -- widened the search axis
  instead of giving up on a narrower one.** Searched specifically for a second cookie-based
  SQLi in a legacy (pre-4.0) Joomla extension with real public detail + source. None found:
  CVE-2026-49048 (JoomCCK, `task=tags.save` param, modern Joomla-4/5-compatible API -- wrong
  shape on two counts) and CVE-2026-57832 (EDocman, mySites.guru's writeup explicitly withholds
  the PoC/request, and the extension targets Joomla 4.3/3.9 generation, not legacy) were the
  closest hits and both ruled out. The whole 2026 wave of mySites.guru Joomla-extension
  disclosures (AcyMailing, DPCalendar, Quix, SP Page Builder, SP Property Finder, JCTables,
  ochSubscriptions, Events Booking) is parameter/form-based, none cookie-based, and all appear
  to target current (Joomla 4/5-compatible) extensions, not the legacy JDatabaseDriver API this
  verifier exists for. Reframe for next time: the technique's real generalization axis isn't
  "cookie" -- it's the PHP-CLI harness that stubs back in the *legacy JDatabaseDriver method
  names* (`query()`/`Quote()`/`getErrorNum()`/`getErrorMsg()`, deleted by Joomla 4/5's
  `joomla/database` package) so pre-4.0-only extension code can run its real SQL against a bare
  MySQL container without a full Joomla install. A legacy extension with the SAME API-generation
  problem but a GET/POST-param (not cookie) injection point would still validate this harness
  fine -- `cookie_name` just needs generalizing to an input-channel hint, a small change, once a
  real candidate shows up. One concrete lead worth re-checking later, NOT yet a candidate:
  CVE-2025-25226, a SQLi in `quoteNameStr()` of Joomla's own `joomla/database` package itself
  (framework code, 3.0.0-3.3.1, patched 3.4.0) -- Joomla's own advisory notes the method is
  unused by stock 2.x/3.x code but "extending classes that call it may be" exploitable, which
  means some legacy extension out there DOES call it directly. No such extension identified yet;
  finding one would be a third-party-extension CVE of exactly the right generation, just not via
  a cookie.

- Investigated a real, current, non-CMS CVE to exercise `genericverify.py`'s own
  (un-CMS-specific) lab bootstrap for the first time against a real target: **CVE-2026-9469**
  (`yashpokharna2555/StudentManagementSystem`, GitHub, plain PHP, commit
  `cb2f558ddf8d19396de0f92abf2d224d46a0a203`), unauthenticated SQLi in `/success.php` via the
  `user` POST parameter, CWE-89, independently confirmed real via `cveawg.mitre.org`'s own CVE
  record. Cloned the real repo at the exact commit and read the real vulnerable code: `success.php`
  builds `"SELECT * FROM \`admin\` WHERE \`user\` = '" .$user. "' AND \`password\` = '" . $h_pass . "' "`
  from `trim($_POST['user'])` with zero escaping, then `$db->query($sql)` (`connection.php`:
  `mysqli_connect('localhost', 'root', '')` against database `studinfosystem`) -- confirmed
  exactly where the CVE record's `/success.php` + `User` parameter said, with a real seed dump
  (`studinfosystem (8).sql`) providing the `admin` table and a real admin account.
  Found and fixed two genuine, concrete gaps in `genericverify.py`, each reproduced live against
  the OLD code first (per this project's own standard) before fixing:
  1. `_STACK_SIGNALS`/`_detect_and_write_auto_dockerfile` checked `package.json` BEFORE
     `composer.json`/bare-PHP detection, with no check that it actually declared a runnable Node
     app. This real repo's `package.json` is the one bundled with the "SB Admin" Bootstrap
     template (gulp/sass/jquery front-end tooling only, no `main`, no `scripts` at all) -- the
     OLD code misdetected it as a Node stack (confirmed live: `_find_build_target` on the real
     repo returned `stack_detectado: "package.json"`, generating a Dockerfile whose
     `npm start || node index.js || ...` never reaches anything real), which would have left the
     actual PHP app -- and the real SQLi -- unreachable. Fixed with
     `_package_json_has_runnable_entry()`: a `package.json` only counts as a Node signal if it
     declares a `main` or a non-empty `scripts`; otherwise detection falls through to
     composer.json/bare-PHP as before (confirmed live, same repo, same function: now returns
     `stack_detectado: "*.php (sin composer.json)"`).
  2. `verify_generic_sqli_blind` only ever tried `"<val> AND <sleep>"`. That requires the
     ORIGINAL parameter value to already match a real row -- true for CMS-specific verifiers
     that already know a valid identity, false for a generic login form probed without known
     credentials (the most common real case). Confirmed live against the real admin table (6
     rows): 45/45 AND-based context/dialect/comment combinations gave exactly 0.0s, despite the
     injection being real and independently confirmable with `curl` using `OR`. Raw `"<val> OR
     <sleep>"` does fire without needing a matching row, but `SLEEP()` inside an `OR` is
     evaluated once per row SCANNED, not once per query (confirmed live: `OR SLEEP(4)` against
     the same 6-row table took ~24s, not ~4s) -- a delay that grows unboundedly with table size
     and risks exceeding the request timeout on a larger table. Fixed by adding `OR` as a second
     boolean combinator (`_SQLI_BOOLEAN_OPS`), wrapping its sleep expression in a non-correlated
     derived subquery (`(SELECT 1 FROM (SELECT SLEEP(n)) x)`, `_sqli_sleep_clause`) that MySQL
     materializes once per query instead of once per row -- confirmed live, same real table:
     `~4.01s`/`~4.01s` across 2 independent repeats. Ran the ACTUAL extended
     `verify_generic_sqli_blind()` (not a hand-rolled script) against the real app, with a
     purpose-built lab Dockerfile (PHP + a local MariaDB server in the SAME container, needed
     because `connection.php` hardcodes `'localhost'` -- a separate compose `db` service would
     never be reachable by the real, unmodified source; never committed): `verified=True`, winning
     payload `user="nope' OR (SELECT 1 FROM (SELECT SLEEP(4)) binoracle_sqli_sleep)-- -"`,
     `~4.0s` vs a `~0.07s` baseline, 2 independent repeats. Negative control: the same real app
     with `success.php`'s query switched to a bound `mysqli` prepared statement (`?`/
     `bind_param`) gave `verified=False` across 81 combinations tried -- not a verifier that
     always says yes.
  Shipped two repeatable tests in `tests/test_tools_and_config.py` (skip cleanly without
  Docker): `test_genericverify_package_json_without_main_or_scripts_is_not_a_node_signal` (+ a
  positive-control sibling for a `package.json` that DOES declare `scripts.start`), and
  `test_genericverify_sqli_blind_live_confirms_or_combinator_login_no_match_and_negative_control`
  -- a SYNTHETIC Flask + real MySQL (via `docker-compose.yml`, never the real third-party PHP
  source) fixture reproducing the identical login-form/no-matching-row shape, confirmed
  `verified=True` (OR-based payload) against the vulnerable version and `verified=False` against
  the same fixture with a parameterized query. Ran the full genericverify-related suite: 55/56
  passed (including both new tests); the 1 failure
  (`test_genericverify_xss_blocked_without_build_target`) is the same pre-existing, unrelated
  Playwright-missing-sandbox gap `09e1daf`/`1b59422` already documented, confirmed by reproducing
  it identically against the pre-fix code. `ruff` clean on both changed regions (pre-existing
  findings elsewhere in the test file, untouched, same as prior commits). `mypy` errors on
  `genericverify.py`: the exact same pre-existing 11, confirmed by diff, just shifted by line
  number.
  Honestly incomplete, flagged rather than forced: SQLite does NOT execute the non-correlated
  derived-subquery form the same way MySQL does -- confirmed separately, by hand, while
  designing the test fixture: SQLite's query planner folds
  `(SELECT 1 FROM (SELECT SLEEP(n)))` to a constant WITHOUT ever invoking the registered
  `SLEEP()` function at all (returns instantly, no delay), unlike MySQL/MariaDB which
  materializes it exactly once. This only risks a missed detection on SQLite targets using this
  specific OR-bounded shape, never a false positive (consistent with this function's own stated
  tolerance for imperfect per-engine generalization) -- not fixed further here, since it wasn't
  needed for the real CVE (MySQL/MariaDB) and over-generalizing a SQLite-specific workaround
  without a second real CVE needing it would be guessing. Also not done: not wired into
  `cve_agent.py`'s automatic dispatch beyond what already existed for generic SQLi (this CVE
  needed no new dispatch hint -- `sqli_param_hint="user"` plus the existing generic path was
  enough once the two gaps above were fixed).

- First **path-traversal** CVE worked in this repo (vs. the three SQLi CVEs above): **CVE-2026-
  65694**, unauthenticated arbitrary file read in **Microweber CMS** <=2.0.20,
  `ServeStaticFileContoller::serveFromUserfiles()`, CWE-22, CVSS v4.0 8.7. Independently
  confirmed real via `cveawg.mitre.org`'s own CVE record. Read the real researcher PR
  (`microweber/microweber#1181`, unmerged at investigation time) and diffed it against the real
  base commit (`51ac711`, cloned straight from GitHub): the vulnerable code is
  `$path = $request->path; $path = normalize_path(userfiles_path() . $path, false); return
  $this->sendResponse($path, $request);` -- `$request->path`, accessed as a PROPERTY (not
  called as `$request->path()`), resolves via Laravel's own
  `Illuminate\Http\Request::__get($key) { return Arr::get($this->all(), $key, fn () =>
  $this->route($key)); }`, i.e. it checks the request's QUERY/POST input FIRST and only falls
  back to the bound `{path}` route parameter -- so an unauthenticated `?path=../../../../etc/
  passwd` query string silently overrides the real `{path}` route segment on `GET /userfiles/
  {path}` (`routes/web.php`, middleware group `api.static` = only `SessionlessMiddleware` +
  `CheckResponseForModifications`, no auth, no install-check). `normalize_path()`
  (`App/functions/common.php`) only normalizes path SEPARATORS (`/`/`\` -> `DIRECTORY_SEPARATOR`,
  collapses doubles) -- it never strips `..`. The real fix (PR #1181): read the bound route
  segment via `$request->route('path')` instead, then confine with `realpath()` + a prefix check
  against `realpath(userfiles_path())`.
  Stood up the REAL, unmodified vulnerable app (not a reproduction): cloned the real repo at
  `51ac711`, built it with its OWN shipped `docker-compose.yml` (`thecodingmachine/php` +
  MariaDB) after one test-only infra fix -- the shipped compose pinned
  `thecodingmachine/php:8.1-v4-apache-node16`, but `composer.lock` requires PHP ~8.2/~8.3
  (confirmed live: the 8.1 image failed dependency resolution before even reaching the
  vulnerable code) -- bumped the tag to the `8.2` variant of the SAME image family (no
  application code touched). Installed Microweber for real via its own unattended CLI installer
  (`php artisan microweber:install --db-host=mariadb ...`), confirmed necessary live: an
  uninstalled Microweber returns HTTP 200 with its own "Installation" page on EVERY route,
  including the vulnerable one, so testing against a merely-booted-but-uninstalled instance is a
  guaranteed false negative, not evidence of anything. One more real, concrete gap found and
  fixed along the way (narrower than Microweber's own install flakiness, see below): the
  project's shipped `.htaccess` has an unconditional `RewriteCond %{REQUEST_URI} ^/userfiles/.*$
  [NC,OR] ... RewriteRule . - [PT,L]` that intercepts EVERY `/userfiles/*` request at the Apache
  layer before Laravel's router ever runs, for both existing files (served directly, fine) and
  non-existing ones (Apache's own `ErrorDocument 404`, confirmed live via the exact "Not Found"
  Apache signature vs. Laravel's own 404 view) -- an Apache-specific accidental partial
  mitigation that a standard nginx `try_files $uri $uri/ /index.php?$query_string;` deployment of
  this same app does NOT have. Disabled that one rewrite block (test-only, clearly commented,
  never touching the vulnerable PHP) to test the REAL vulnerable-code behavior rather than an
  Apache config artifact.
  Confirmed end-to-end for real, by hand with `curl` against the real installed app: `GET
  /userfiles/x?path=../../../../../../../../etc/passwd` returned the real `/etc/passwd` from
  inside the container; the same technique against `?path=../.env` returned the real `APP_KEY`/
  `DB_PASSWORD` (matching PR #1181's own stated impact); a planted random canary at
  `/tmp/binoracle_canary2.txt` came back verbatim too. Negative control: applied the REAL PR
  #1181 patch to the same running app (live-reloaded, no container rebuild needed since PHP is
  interpreted) -- both the `/etc/passwd` and canary reads then 404'd, while the legitimate
  `/userfiles/modules/microweber/default.css` asset kept working (no regression from the
  patch).
  While getting this real app running long enough to drive the ACTUAL `genericverify.py`
  function (not a hand-rolled script) against it, found and fixed one genuine, concrete,
  generalizable gap: `_bootstrap_generic_lab`/`verify_generic_path_traversal` had no way to run
  anything inside the container AFTER it starts responding to HTTP but BEFORE the attack begins
  -- exactly the Microweber "always-200-until-installed" problem above, which is not
  Microweber-specific (any framework needing a real install/migration step before its routes
  behave like production -- Drupal's Views needed the analogous thing, fixed in
  `drupalverify.py`'s `extra_setup_script` by `1b59422`). Added `setup_commands` (a list of real
  shell commands run via `docker exec` right after `discover_http()` succeeds, before any
  attack payload is sent; any failing command aborts with the real stdout/stderr instead of
  silently probing a half-booted target) to both `_bootstrap_generic_lab` and
  `verify_generic_path_traversal`. Shipped as a repeatable test (skips cleanly without Docker),
  `test_genericverify_path_traversal_live_needs_setup_commands_and_negative_control` in
  `tests/test_tools_and_config.py`, against a SYNTHETIC gated-install PHP app (never a real
  third-party source) reproducing the identical shape (always-200-until-a-flag-file-exists, plus
  the same `?path=` query-overrides-route-segment pattern as the real CVE): first proves the gap
  was real by running the vulnerable app WITHOUT `setup_commands` (`verified=False` despite being
  genuinely vulnerable -- the "not installed" page masks it), then WITH `setup_commands`
  (`verified=True`), then the patched app with the same `setup_commands` as a negative control
  (`verified=False`). A second unit test,
  `test_genericverify_path_traversal_setup_command_failure_aborts_honestly`, confirms a failing
  setup command aborts with the real error instead of continuing. Full genericverify-related
  suite: 69/70 passed (both new tests included); the 1 failure
  (`test_genericverify_xss_blocked_without_build_target`) is the same pre-existing, unrelated
  Playwright-missing-sandbox gap already documented in `09e1daf`/`1b59422`/the CVE-2026-9469
  entry above. `ruff` clean on both changed files.
  Honestly incomplete, flagged rather than forced: the actual LIVE, automated
  `verify_generic_path_traversal()` run against the real Microweber app (as opposed to the
  by-hand `curl` confirmation above, which IS complete and conclusive) could not be completed in
  this environment. Root cause is NOT a genericverify.py bug: Microweber's own `composer
  install` (run by its shipped `docker-compose.yml` on every fresh container) triggers, as a
  `post-autoload-dump` side effect of `artisan package:discover`, an EAGER database read
  (`ModuleRepository::getSystemLicenses()`, `SELECT * FROM system_licenses`) during its OWN
  first-boot bootstrap, BEFORE any migration has created that table -- this crashed the
  container with an uncaught `QueryException` on 2 of 3 attempts (including after adding a real
  `depends_on: condition: service_healthy` MariaDB healthcheck plus a 15s buffer, AND on a fully
  fresh `composer install` with no cached `vendor/`), but NOT on the very first attempt, which
  installed and booted cleanly end-to-end (that is the run the by-hand `curl` confirmation above
  used). This looks like non-determinism inside Microweber's own first-boot sequence (plausibly
  tied to Composer's own autoload/class-discovery ordering, which this investigation did not
  chase further) rather than a timing race this project's tooling can reliably paper over --
  documented here rather than forced, same standard as the Joomla-3-web-installer gap in
  `ec3f98b`. The new `setup_commands` mechanism and `verify_generic_path_traversal`'s own attack
  logic ARE confirmed correct and sufficient for this exact CVE shape (query-param-overrides-
  route-segment, `../` depth up to 12) via the synthetic live test above, which deterministically
  exercises the identical mechanism without Microweber's own flaky boot sequence in the way.
  Whoever revisits Microweber specifically should pin the install step with a retry loop around
  `docker compose up` (observed to self-resolve on retry) rather than trying to fix Microweber's
  package-discovery ordering from the outside.

- **PHP exposure/triage (`phpestate.py`), defensive-only, built the same night as the trigger
  that caused it**: on 2026-10-21, PHP's security team pre-announced two critical core RCEs
  nicknamed "php2shell" in the wild -- **CVE-2026-109618** / **CVE-2026-109619**, each
  pre-announced CVSS v4.0 9.2, security release scheduled 14:00 UTC the same day. Confirmed by
  hand, independently, before writing anything: php.net's own archive feed
  (`https://www.php.net/archive/2026.php`) carries exactly the advance notice described above and
  nothing more ("With the release, we will publish ... further details") -- no root cause, no
  affected-version range, no fixed version yet; `cveawg.mitre.org`'s own API returns
  `CVE_RECORD_DNE` for both IDs (RESERVED, no description). Several public GitHub repos already
  claim working PoCs for these IDs; independent review found strong evidence those are fake/bait
  (internal inconsistencies, claims contradicting the official unpublished status, anomalous
  star/fork ratios for day-old repos) -- not fetched, not trusted, not reproduced here. Building
  an exploit/trigger for a mechanism that is not published yet would be pure guessing dressed up
  as research -- exactly the overclaiming this project's whole standard (`versions.py`,
  `wpverify.py`: grounded over generated) forbids, so this ships as inventory/classification only,
  the same pre-CVE hygiene question `versions.py` already asks of other components: is this
  install old enough to be exposed to whatever the next security release turns out to fix.
  Three pieces: (1) `scan_php_local` finds real `php`/`phpX.Y` interpreters under given paths (or
  common install layouts), runs `php -v` for REAL (never inferred from package-manager metadata),
  and classifies the real version EOL/BEHIND/CURRENT/UNKNOWN; (2) `fingerprint_php_remote` is
  opt-in and gated behind an explicit `authorized=True` the caller must pass before a single byte
  is sent -- unset, it returns immediately without building or sending any request, mirroring
  this project's own Docker-gated dynamic verifiers (`wpverify.py` et al. never touch a target
  without an explicit, checked opt-in either); authorized, it sends exactly one passive GET and
  reads only standard response headers/cookies already sent to any visitor, never a crafted path
  or payload; (3) `classify_php_version` returns one of EOL/BEHIND/CURRENT/UNKNOWN, with UNKNOWN
  reserved for "no data available" so a branch this tool simply hasn't catalogued is never rounded
  up to CURRENT or down to EOL. Output is `Finding` (the static-inventory shape `versions.py`
  uses), not `WpVerifyResult` -- this module never runs or confirms an exploit end-to-end, so a
  `verified` flag would be a lie here.
  Verified live, the same day, by hand: `https://www.php.net/releases/index.php?json&version=
  <major.minor>` is real and reachable (confirmed with `curl`) -- for a supported branch (e.g.
  `8.2`) it returns that branch's real latest patch (`8.2.34` as of this writing) plus the full
  list of currently-supported branches (`8.2`-`8.5`); for an EOL branch (`7.4`, `8.1`, `8.0`, all
  confirmed live) the same query returns the SAME supported-branch list with that branch absent
  from it -- exactly the EOL signal `classify_php_version` needs, with no extra endpoint or
  guesswork. This is the live counterpart to the static fallback table (`_STATIC_LATEST`,
  confirmed by hand against `https://www.php.net/archive/2026.php`'s own release announcements,
  dated `2026-09-24`): same "umbral conservador" honesty as `versions.py` -- every finding built
  from the fallback says so, and says it can go stale.
  One genuine, concrete, honestly-documented environment gap found while testing, not papered
  over: the live feed fetch succeeds under this machine's Homebrew Python (`/opt/homebrew/bin/
  python3`, confirmed live with `curl` and with a bare `urllib` call) but fails with
  `SSLCertVerificationError: self signed certificate in certificate chain` under this repo's own
  tested interpreter (`/Library/Frameworks/Python.framework/Versions/3.10`, the one `pytest` runs
  under in this sandboxed dev container) -- reproduced with a bare `urllib.request.urlopen` call
  with no `phpestate.py` code involved at all, so it is a property of this dev sandbox's
  TLS-intercepting proxy and that specific interpreter's trust store, not a bug in this module.
  `fetch_live_release_data` already catches this (and any other network failure) generically and
  returns `None`, which is exactly the fallback-to-static-table path the tests exercise -- so the
  behavior this gap exposes IS the intended honest degradation, not a defect; flagged here only so
  whoever next runs this tool's one opportunistic live test somewhere else is not confused if it
  behaves differently depending on which `python3` binary matters.
  Shipped as its own module and test file: `tests/test_phpestate.py`, 17 tests, 16 passed + 1
  skipped (the one opportunistic real-network test against php.net itself, which skips cleanly --
  not fails -- when the feed is unreachable, same pattern as this repo's Docker-availability
  skips) -- version parsing against a real (fake, but genuinely executed) `php -v` script,
  EOL/BEHIND/CURRENT/UNKNOWN classification against both a faked live feed and the static
  fallback, the bounded-depth directory walk, vendor/lookalike-name filtering, and -- the hard
  requirement from this task -- a test proving `fingerprint_php_remote` calls `urllib.request.
  urlopen` ZERO times when `authorized` is unset, plus a second test confirming it sends EXACTLY
  one request to the EXACT URL given once authorized. `ruff` clean on both the module and the
  test file. Wired into the CLI (`binoracle phpestate [paths...] [--url URL] [--authorized]
  [--json PATH] [--output PATH]`), since this operates on filesystem paths/URLs rather than a
  compiled binary, the same shape as `fetch`'s standalone command, not something that fits inside
  `audit.py`'s per-binary ToolRegistry pipeline alongside `versions.py`.
  Honestly incomplete, flagged rather than forced: (1) the live feed gives the latest patch for a
  specific branch but no historical CVE-count/severity data -- classification here is purely
  version-skew (EOL/BEHIND/CURRENT), never a CVE claim, by design; (2) remote fingerprinting is
  passive-header-only, confirmed against a REAL target (php.net's own homepage, fetched live,
  authorized as the tool's own informational source rather than a system under test) to return
  the honest "no PHP version visible" result, since php.net itself serves through BunnyCDN with
  no `X-Powered-By`/`Server: PHP` token -- this is the real-world shape of the exact limitation
  documented in the module's own rationale text (`expose_php=Off`, CDN/WAF stripping headers),
  not a hypothetical; (3) nothing here references CVE-2026-109618/109619 by mechanism, and nothing
  ever will from this module alone -- if/when php.net publishes real technical detail this
  afternoon, a FOLLOW-UP CVE-specific verifier (grounded in the real advisory, not this guess-free
  placeholder) would be the next real step, not a change to this file.
- Correction to the "Playwright-missing-sandbox gap" repeatedly cited across several earlier
  entries (`09e1daf`/`1b59422`/the CVE-2026-9469/CVE-2026-65694 entries) as a pre-existing,
  accepted CI limitation: it was never that. Confirmed live by actually reading CI run #188/#189's
  logs and reproducing locally: `verify_generic_xss`/`verify_wordpress_xss`/`verify_drupal_xss`
  all check Playwright's availability BEFORE attempting `_bootstrap_lab`/
  `_bootstrap_generic_lab` -- a deliberate, consistent fail-fast design (don't spend time
  standing up a Docker lab that would be useless without a browser anyway), confirmed identical
  across all three. `test_genericverify_xss_blocked_without_build_target` genuinely tests a
  DIFFERENT thing (a target with no Dockerfile at all) but, because of that check order, only
  ever reaches the Dockerfile-missing code path in an environment that ALSO happens to have
  Playwright installed -- which this development sandbox did (confirmed: `pip show playwright`
  -> 1.64.0), but a bare `ubuntu-latest` CI runner never does. The test was silently depending on
  an environment property it never declared or controlled, not on a real CI-only limitation.
  Fixed the test itself (not the production code, whose check order is correct and shared by
  three other verifiers): injects a fake `playwright`/`playwright.sync_api` into `sys.modules`
  (the mirror-image of the existing `test_wpverify_xss_degrades_honestly_without_playwright`
  pattern, which forces ABSENCE -- this forces PRESENCE) so the test isolates exactly what its
  name promises. Verified both directions by hand before touching the test: with Playwright
  genuinely absent (`sys.modules["playwright"] = None`), the OLD test logic reproduces the exact
  CI failure (`limitations[0]` is the Playwright message); applying the fake-module injection on
  top flips it to the expected Dockerfile message. This was CI's last real failure as of run
  #189 (down from 15 -> 4 -> 1 across tonight's fixes) -- with this, nothing concrete remains
  known-failing.
- **OWASP MASVS/MASWE + CWE tagging for the Android static audit** (`workflows/androidaudit.py`).
  Status check before this: the module's 14 Java patterns, the 3 manifest-flag checks and the
  exported-components finding all had a title/severity/recommendation but ZERO formal taxonomy
  anywhere in the project -- no MASVS/MASWE control, no CWE. Fixed: `store/session.py`'s shared
  `Finding` dataclass gained `owasp`/`cwe` fields (plus a `PRAGMA table_info`-based migration
  for existing `.db` files, since `CREATE TABLE IF NOT EXISTS` never retroactively adds columns);
  every pattern/flag/finding in `androidaudit.py` was tagged one by one with real IDs confirmed
  live against `mas.owasp.org/MASVS/controls` (MASWE catalog) and MITRE's own CWE definitions --
  never guessed (e.g. hardcoded secret -> `MASWE-0004`/`CWE-798`, SQL-by-concatenation ->
  `MASWE-0050`/`CWE-89`, `addJavascriptInterface` -> `MASWE-0033`/`CWE-749`, weak hash (MD5/SHA-1)
  -> `MASWE-0008`/`CWE-328`, `debuggable=true` -> `MASWE-0063`/`CWE-489`, `allowBackup=true` ->
  `MASWE-0006`/`CWE-530`, cleartext traffic -> `MASWE-0026`/`CWE-319`, exported components ->
  `MASWE-0018`/`CWE-926`; a couple of patterns -- JS-enabled WebView, static-IV heuristic -- got
  a MASWE control but deliberately NO CWE, since no existing CWE ID fit with enough precision
  and forcing one would be worse than leaving it blank). Also wired the new fields through to
  where a human/tool actually reads a finding: the HTML report now shows a small taxonomy badge
  (`MASWE-xxxx · CWE-yyy`) on each finding card; the SARIF exporter adds `external/cwe/cwe-N` and
  `external/owasp/...` rule tags plus `owasp`/`cwe` result properties; the JSON export
  (`findings_to_json`) includes both fields. `androidaudit.py` had zero direct test coverage
  before this (confirmed via `grep -rln "androidaudit\|_scan_java\|_manifest_findings"
  tests/*.py` returning empty) -- added two tests exercising `_scan_java` and
  `_manifest_findings` directly against synthetic Java/manifest fixtures (no jadx/apktool
  needed, since both functions take an already-decompiled/decoded tree), asserting the exact
  owasp/cwe values landed on the right findings. Verified: migration tested against a simulated
  pre-migration DB (old rows backfill to `owasp=''`/`cwe=''`, new rows persist correctly);
  `pytest -k "android_audit or sarif or render or html_report or finding or session"` all green;
  `ruff check` clean on every touched file. Still open, not started in this pass: MASVS-RESILIENCE
  detection (root/jailbreak/emulator/debugger detection, obfuscation absence) and MASVS-AUTH
  detection (biometric/local-auth bypass) -- both need their own grounded, real API/pattern
  research before any code, same bar as everything above.
- **MASVS-RESILIENCE detection for the Android static audit** (`workflows/androidaudit.py`,
  `_resilience_findings`/`_RESILIENCE_CHECKS`). Different shape from every other check in this
  module: the finding is the ABSENCE of a known hardening technique across the WHOLE decompiled
  tree (one scan, not per-file evidence), not a vulnerable pattern's presence. Covers 4 real
  MASWE-0051..0065 weaknesses confirmed live against `mas.owasp.org/MASVS/controls`: root/
  jailbreak detection (RootBeer, known su paths, known root-app packages, `Build.TAGS=test-keys`),
  debugger detection (`Debug.isDebuggerConnected`, `FLAG_DEBUGGABLE`, `waitingForDebugger`),
  emulator detection (`Build.FINGERPRINT/HARDWARE/PRODUCT/MODEL` AVD signatures), and
  hooking-framework detection (Frida/Xposed/LSPosed/objection/`TracerPid`) -- all well-documented,
  stable, public API/string signatures (RootBeer and the su-path/root-package list are the same
  ones MASTG itself and the open-source RootBeer library use), never invented. Severity is
  `info` (a missing optional hardening layer, not an active flaw) and `cwe` is deliberately left
  blank on all 4: the only remotely-related CWE, CWE-693 "Protection Mechanism Failure", is a
  Pillar-level weakness MITRE itself marks `Vulnerability Mapping: DISCOURAGED` (confirmed via
  WebSearch against the live MITRE page) -- forcing it would violate this project's own
  never-force-an-imprecise-ID rule. Honestly scoped: this is a Java-decompiled-source heuristic,
  so a protection implemented ONLY in native/JNI code, or renamed/obfuscated beyond these
  signatures, reads as a false "not implemented" -- stated explicitly in the audit's own
  `limits` list whenever any resilience finding fires, not buried in code comments only. Two
  new tests (`test_android_audit_resilience_absence_flagged_when_no_defenses_present`,
  `test_android_audit_resilience_not_flagged_when_defenses_present`) cover both directions
  directly against `_resilience_findings` (no jadx needed, same as the owasp/cwe-tagging tests
  above). Verified: `pytest -k "android or sarif or render or html_report or finding or
  session"` all green (57 passed); `ruff check`/`py_compile` clean.
- **MASVS-AUTH detection for the Android static audit** (`workflows/androidaudit.py`). Three
  checks, all mapped to real MASWE IDs confirmed live against `mas.owasp.org/MASVS/controls`:
  (1) legacy `FingerprintManager` usage (deprecated since API 28, superseded by BiometricPrompt/
  BiometricManager) -> `MASWE-0020`/`CWE-477` (`Use of Obsolete Function`, MITRE mapping
  ALLOWED -- confirmed via WebSearch, unlike the Pillar-level CWEs rejected elsewhere in this
  phase); (2) an explicit `setInvalidatedByBiometricEnrollment(false)` opt-out (the secure
  default is `true` on API 24+, so only the explicit opt-out is flagged -- mere absence of the
  call is NOT a finding, that would be a false positive against the default-safe case) ->
  `MASWE-0022`, `cwe=""` (no existing CWE maps precisely to "crypto key not invalidated on
  biometric re-enrollment"; forcing one would repeat the mistake corrected earlier this phase);
  (3) new `_auth_findings`: the classic MASTG crypto-backed-vs-event-based biometric
  distinction -- a file with `onAuthenticationSucceeded()` but no `CryptoObject`/`Cipher`
  anywhere in it is "UI-only" biometric auth, bypassable outright by a Frida/Xposed hook on the
  callback without touching the Keystore -> `MASWE-0020`/`CWE-304` (`Missing Critical Step in
  Authentication`, a Base-level weakness, mapping ALLOWED -- confirmed via WebSearch; fits
  precisely, unlike the broader `CWE-287`/`CWE-693` which MITRE marks DISCOURAGED and which
  this phase deliberately avoided throughout). Four new tests cover all three checks plus the
  negative case (a `CryptoObject`-backed callback in the same file is correctly NOT flagged).
  Verified: `pytest -k "android or sarif or render or html_report or finding or session"` all
  green (60 passed); `ruff check`/`py_compile` clean. This completes all three OWASP/APK
  priorities requested in this phase (tag existing findings, MASVS-RESILIENCE, MASVS-AUTH).
- **Full local suite run (815 tests) after this phase: 4 failures, all a sandbox-only Docker
  networking artifact, NOT a code bug.** `test_drupalverify_sqli_json_key_envelope_live_...`,
  both `test_genericverify_sqli_blind_live_confirms_..._and_negative_control` tests, and
  `test_genericverify_path_traversal_live_needs_setup_commands_...` (all pre-existing, unrelated
  to this phase's Android changes) failed with Docker build errors inside this dev sandbox: a
  `pip install` inside a container's `RUN` step hit `SSLError: self-signed certificate in
  certificate chain` against pypi.org, and one run separately hit a transient Docker Hub `429
  Too Many Requests` pulling a base image. Reproduced by hand with a minimal
  `FROM python:3.11-slim` + `pip install flask` Dockerfile -- same SSL error, confirming it is
  not test-specific. Root cause confirmed against this session's own proxy docs
  (`/root/.ccr/README.md`, "docker build / docker run" section): this sandbox's outbound HTTPS
  is intercepted by a local TLS-terminating proxy whose CA is trusted on the HOST, but
  "processes inside containers cannot reach 127.0.0.1:37587 and do not trust the CA" -- a
  documented, intentional limitation of the sandbox's own network policy, not something
  binoracle's Dockerfiles should be changed to work around (that would mean baking a
  sandbox-specific CA install into fixtures real users and CI never need). Confirmed
  definitively by triggering a real GitHub Actions run (run #191, commit 24be71f, the latest
  commit in this phase) on genuine unrestricted-internet runners: `conclusion: success`, same
  commit, same tests. These 4 are sandbox-local only; nothing to fix in the code.
- **Real bug found running the FULL `autopwn()` orchestrator (not just `concolic.py`
  directly) against ROP Emporium's real `ret2win` CTF binary.** `autopwn()`'s own `ret2win`
  combo (`workflows/autopoc.py`, separate infrastructure from `concolic.py` -- Docker-sandboxed
  real execution + output-string matching, not angr) found the EXACT correct offset (40) and
  `win()` address, built and ran the real payload, and still reported `verified: False`.
  Root-caused with the real captured output, not guessed: ROP Emporium's `ret2win()` gift
  function does `puts("Well done! Here's your flag:")` then `system("/bin/cat flag.txt")` --
  no interactive shell, no "win reached"/"you win"/"win()" string -- a pattern the ENTIRE ROP
  Emporium challenge series uses, and `_check_success()`'s known-marker list didn't cover it.
  The real flag (`ROPE{ret2win_in_x64_rip_save}`, confirmed byte-for-byte against the
  challenge's own `flag.txt`) WAS right there in the captured output the whole time -- the
  function already had a flag-pattern regex, but only ever checked it AFTER one of the other
  markers had already set `verified=True`, so a working exploit with this exact (common) gift
  function shape was reported as failed. Fixed by making the flag pattern an INDEPENDENT
  success signal, not a bonus extracted after the fact. Verified the fix doesn't introduce
  false positives: fed the SAME binary's REAL captured output from a deliberately WRONG offset
  (20, not 40) -- the program prints "Exiting" and returns cleanly, no flag, correctly stays
  `verified: False`. Two new regression tests
  (`test_autopoc_check_success_recognizes_a_ctf_flag_without_a_known_marker`,
  `..._negative_control_wrong_offset_no_flag`) use the REAL captured output verbatim (both the
  working and the failing run), not synthetic strings -- `_check_success`/`autopoc()` had
  ZERO existing test coverage of this success-detection logic before tonight, confirmed via
  grep. `autopoc`/`autopwn` test subset (18 tests) passes; one unrelated flaky failure on a
  Wine test (`test_autopoc_pe_verifies_ret2win_under_wine`) seen once in a larger batch run
  did not reproduce on retry (18/18 clean) -- almost certainly leftover state from this same
  session's earlier manual `wine`/`wineboot` invocations while debugging the cold-prefix
  fix, not a regression from this change (confirmed: this fix touches a completely different
  file/code path).

- **`workflows/autocsu.py`'s ret2csu verifier generalized to work against a REAL ret2csu CTF
  binary, not just this project's own synthetic fixture.** Continuing the same real-world
  validation pass (ROP Emporium's binaries, cloned via the GitHub mirror
  `0xSoEasY/ROPemporium`): `chainanalyzer.analyze_chains(verify=True)` already correctly
  detected a feasible `ret2csu` chain against the real `7-ret2csu/ret2csu` binary (gadgets
  found, score=100), but its EXECUTION-verification layer (`autocsu.autocsu` -> strategy A)
  reported "no aplicable (falta win+fnptr o retptr)" -- `_csu_applicable`'s gate (and strategy
  A's own gadget2 target) hard-required symbols named `win`/`fnptr` (or `retptr` for strategy
  B's execve path), which only ever exist in `samples/bin/ret2csu` (this project's own fixture,
  invented specifically to demonstrate the primitive) -- never in a real binary. The real
  challenge is a textbook ret2csu target (gadget-poor for rsi/rdx, needs `ret2csu_init`'s
  universal gadgets to call `ret2win(rdi,rsi,rdx)` with 3 EXACT 64-bit values), yet had no path
  to verification. Added a third, generic strategy that drops both symbol dependencies:
  1. the csu call's indirect-call pointer (`r12`) no longer needs a named global -- `DT_FINI`'s
     own `d_un` field (an `Elf64_Dyn` entry inside `.dynamic`, present in every dynamically
     linked ELF) already points at a pointer safe to call with garbage register state (the
     CRT's own `_fini` stub, a no-op `sub rsp,8; add rsp,8; ret` with nothing in
     `.fini_array`) -- the SAME technique ROP Emporium's own published `solve.py` uses
     (confirmed byte-for-byte: `0x600E48`/`0x4006B4` match this code's own computation exactly).
  2. the real target function is found by NAME among BOTH locally-defined symbols and
     PLT-imported ones (reusing `autopoc.find_win`'s gift-keyword heuristic instead of
     reinventing it) -- the real challenge's `ret2win` lives in a *separate* shared library
     (`libret2csu.so`), reached through the main binary's PLT like any other imported libc
     function, something no existing strategy looked for. Its expected EXACT argument values
     are recovered by disassembling its own prologue with capstone (`mov [rbp-N], <argreg>` to
     map a stack slot to its register, then `movabs <reg>, imm64` + `cmp [rbp-N], <reg>` for the
     checked value) -- confirmed live: recovers
     `0xdeadbeefdeadbeef`/`0xcafebabecafebabe`/`0xd00df00dd00df00d` from the real `.so`, byte
     for byte, with ZERO hardcoded knowledge of the challenge; falls back to small sentinels
     when no such check exists (a `win()` that doesn't validate args, same as strategy A).
  3. `edi` (gadget2's `mov edi, r13d`) only ever gives the LOWER 32 bits of a 64-bit rdi --
     invisible on this project's own fixture (sentinels fit in 32 bits by design) but fatal
     against the real challenge's full-64-bit first argument. Fixed with a trailing
     `pop rdi; ret` after the csu tail's own epilogue, right before the final jump.
  A SEPARATE real bug surfaced testing this end to end: the shared `run()` helper (used by all
  3 strategies) sent a payload, then ALWAYS tried `io.sendline("echo MARK; id")` assuming a
  shell was spawned -- but this real `ret2win()` prints the flag and calls `exit()` itself
  (same "no shell, just a flag" pattern as the `autopoc.py` fix above, hit independently here),
  so the process had already exited by the time that followup command was sent; the resulting
  `EOFError`, caught by ONE try/except wrapping the whole function, discarded the ALREADY
  CAPTURED output -- flag included -- reporting "no verificado" for an exploit that had, in
  fact, worked. Fixed by narrowing the try/except to each individual I/O step so a failed
  followup never discards output already read, and by checking that output for a CTF-flag
  pattern (not just a shell marker) before giving up. Verified live end to end against the real
  binary: offset=40 (correct) -> `verified: True`, real flag `ROPE{Un1v3rs4l_R0P_w1th_ret2csu}`
  captured in `detail`; offsets 32/48/56 (deliberately wrong) and deliberately wrong argument
  values both -> `NOT_VERIFIED`, no false positive. `_csu_applicable`'s cheap pre-filter also
  broadened to recognize a generic gift-symbol candidate (not just `win`+`fnptr`/`retptr`) --
  updated `test_autocsu_applicable_checks_symbols_cheaply`'s negative control accordingly
  (`samples/bin/ret2win` now legitimately counts as "applicable" via the new strategy; the
  real negative is `samples/bin/leakchain`, which has no gift-named symbol and no fnptr/retptr).
  Two new regression tests
  (`test_autocsu_strategy_c_verifies_real_ropemporium_ret2csu`,
  `..._degrades_cleanly_without_a_gift_symbol`); full `autocsu`/`chainanalyzer`/`autopwn`/
  `autopivot` subset (16 tests) passes.

- **`workflows/autopivot.py`'s stack-pivot verifier generalized the same way, tested against
  ROP Emporium's real `pivot` binary.** Continuing the same real-world validation pass: the
  existing strategy (`leave; ret` into a NAMED `.bss` buffer, landing in a locally-named `win()`)
  matched none of the real challenge's shape. Added a generic strategy B:
  1. pivot gadget: the real overflow is too short even for `leave;ret` to have anything useful
     to pivot FROM -- it reaches `rbp` itself, which this exploit instead uses to carry the next
     stage's address via `pop rax; <addr>; xchg rsp, rax` (two real encodings found by byte
     pattern, like `autocsu.py`'s csu gadgets: the short accumulator form `REX.W 0x94` and the
     ModRM form `REX.W 0x87 0xc4`, both ending in `ret`).
  2. staging address: the real challenge allocates its buffer at RUNTIME and prints it
     ("The Old Gods kindly bestow upon you a place to pivot: 0x...") instead of exposing a fixed
     `.bss` symbol. Generalized to scan whatever the program prints before the first send for
     any `0x`-prefixed hex literal and use the last one found, rather than hardcoding that exact
     wording.
  3. target resolution: the real `ret2win()` isn't even IMPORTED by the main binary -- it lives
     alone in `libpivot.so`. Solved with no leak sent back to the attacker at all: find an
     "anchor" -- any function the main binary DOES import that is ALSO exported by that SAME
     library (confirmed live: the intersection of "what this binary imports" and "what
     libpivot.so exports" is exactly `{foothold_function}`, discovered purely by that
     intersection, zero hardcoded name) -- call the anchor via its own PLT (forces the dynamic
     linker to resolve its GOT entry for real), then entirely WITHIN the ROP chain: dereference
     that GOT slot (`mov rax,[rax]`) for the anchor's real runtime address, add the FIXED,
     ASLR-independent byte offset between the anchor and the target -- read once, statically,
     straight from both symbols' addresses in the `.so` file on disk (confirmed live:
     `ret2win` - `foothold_function` = 0x117 in the real library) -- and call the result. Same
     technique `autolibc.py`/`autoleakchain.py` already use for libc offsets, applied here to an
     arbitrary linked library instead of libc.
  Verified live end to end against the real `pivot` binary: offset=40 (rediscovered
  independently, matching ROP Emporium's own solve script) -> `verified: True`, real flag
  `ROPE{st4ck_p1v0t1ng_in_x64!!}` captured in `detail`. Two new regression tests
  (`test_autopivot_strategy_b_verifies_real_ropemporium_pivot`,
  `..._degrades_cleanly_without_a_cross_lib_target`); full `autopwn`/`chainanalyzer`/`autocsu`/
  `autopivot` subset (18 tests) passes twice in a row (one unrelated Wine-test flake seen once
  mid-batch -- `test_autopwn_routes_pe_binaries_to_wine_ret2win`, same pre-existing flakiness
  already documented above -- did not reproduce in isolation or on a clean full re-run).

- **`workflows/autopoc.py`'s `autorop()` ret2libc engine generalized the same way, tested
  against ROP Emporium's real `split` binary.** Continuing the same real-world validation pass:
  `autorop()` hard-required the literal string `/bin/sh\x00` (`binsh = next(elf.search(b"/bin/sh\x00"), ...)`)
  before trying ANY ret2libc strategy -- but the real challenge's already-present command string
  is `/bin/cat flag.txt\x00` (the real pattern this entire CTF series teaches: give the
  exploit-writer `system()` in the PLT and a ready-made command string, no staging needed), so
  `binsh` was always `None` and every strategy failed, reporting "no se pudo construir cadena
  automatica" against a binary that trivially has everything a ret2libc chain needs. Added
  `_find_shell_cmd_strings()`: scans the binary for ANY NUL-terminated `/bin/...` string
  (confirmed live: finds both the real `/bin/cat flag.txt` AND a decoy `/bin/ls` the same binary
  references elsewhere, for an unrelated feature), prioritizing an exact `/bin/sh` match first
  (existing behavior preserved byte-for-byte), then any string mentioning `cat`/`flag` (the real
  pattern), then the rest -- and tries ALL of them during verification, not just the first one
  that happens to build a chain. A second, more subtle bug surfaced building this: the first
  attempt passed the candidate STRING ITSELF (`bytes`) to `rop.call(sysaddr, [cmd])`, which makes
  pwntools STAGE a brand-new copy of it onto the end of the payload (an `AppendedArgument`) --
  fragile for a plain stack-overflow-over-stdin exploit, since pwntools can't know the real
  runtime stack address the appended bytes land at without more context than this driver gives
  it (confirmed live: the chain built fine but never verified -- the staged pointer just didn't
  point where the string actually ended up). Fixed by using the string's OWN EXISTING address
  (found via the same `elf.search()` used to confirm it's there), exactly like the original code
  already did correctly for literal `/bin/sh` -- no staging, no fragility. A THIRD, already-
  familiar bug (same class fixed tonight in `autocsu.py`/`autopivot.py`): the verification loop
  only checked for a shell marker echoed back over the SAME stdin pipe, but `system()` here runs
  once and the program exits right after -- nothing ever reads that trailing "echo MARK", so a
  working exploit was silently invisible to the check. Fixed by also matching a CTF-flag pattern
  in the captured output. Verified live end to end against the real `split` binary: the correct
  string is picked over the decoy, offset=40 (found by the engine's own dynamic search, no
  hint given) -> `verified: True`, real flag `ROPE{split_ret2libc_in_x64}` captured; a
  deliberately wrong offset (20) -> `verified: False`, no false positive. Two new regression
  tests (`test_autorop_verifies_real_ropemporium_split_with_non_binsh_string`,
  `..._negative_control_wrong_offset_real_split`); full `autopoc`/`autopwn`/`autorop`/
  `chainanalyzer` subset (16 tests) passes.

- **New primitive: `workflows/autocallme.py`, a distinct shape from everything above, found
  continuing the same real-world ROP Emporium validation pass.** Its `callme` challenge doesn't
  fit `autocsu.py` (gadget-poor, needs the csu trick) or `autopoc.py`/`autorop()` (one gift
  target): the binary is gadget-RICH (a plain `pop rdi; pop rsi; pop rdx; ret` exists), but the
  gift is split across THREE functions (`callme_one`/`two`/`three`, each validating its own
  fixed 3 arguments, each living in a separate shared library like `autocsu.py`'s ret2csu
  target), and -- confirmed live -- calling them in the WRONG order (alphabetical: one, three,
  two) silently corrupts the resulting flag instead of failing cleanly; there's no reliable
  name-based rule to infer the right order generically ("one/two/three" is this one challenge's
  own convention). New module tries every ORDERING of the discovered targets (cheap: 3 is 6
  permutations, capped at 4 targets / 24 permutations) instead of guessing one. Target discovery
  has two levels: by gift-keyword name first (same heuristic `autopoc.py`/`autocsu.py` already
  use), then, since `callme_one/two/three` match NONE of those keywords at all, by STRUCTURE --
  any function whose own body `autocsu._infer_fixed_args` recognizes as "validates registers
  against fixed constants," with no naming assumption whatsoever.
  Building the structural fallback surfaced a real, SHARED latent bug in
  `autocsu._infer_fixed_args` itself (used by both `autocsu.py` and this new module): it
  disassembled a fixed 0x300-byte window from each candidate's address with no bound on the
  function's own size, so scanning EVERY function in `libcallme.so` produced 4 false positives
  (`deregister_tm_clones`/`register_tm_clones`/`__do_global_dtors_aux`/`frame_dummy` -- tiny CRT
  boilerplate, none of which actually check anything) all "recognized" as checking the exact
  same 3 values as the real `callme_one`, which sits only 10 bytes after `frame_dummy` -- the
  disassembly simply ran past the tiny function's own `ret` into its neighbor's bytes and
  attributed them to the wrong symbol. This was invisible on `autocsu.py`'s own single-target
  use (`ret2win` there is large enough that 0x300 bytes never reaches a neighbor) but a real
  correctness bug for a function meant to be reused across arbitrary candidates. Fixed by adding
  an optional `size` parameter (the symbol's own `st_size`) that bounds the disassembly window
  to the function's real body; the existing single-target call site is untouched (doesn't pass
  `size`, same behavior as before, confirmed by the full existing `autocsu` suite still passing).
  Verified live end to end against the real `callme` binary: exactly the 3 real functions found
  (no CRT false positives), the brute-forced ordering search lands on the correct one (one, two,
  three) and returns the real flag `ROPE{C4ll1ng_w1th_params_1n_x64}`; a binary with only one
  gift function (`ret2win.c`) correctly finds nothing and reports NOT_APPLICABLE, not a forced
  match. Wired into `autopwn()`'s combo orchestrator (`want("callme")`, tried after the
  single-target strategies, same pattern as `ret2csu`/`pivot`) and into `_why()`'s rationale
  strings. Two new regression tests
  (`test_autocallme_verifies_real_ropemporium_callme_with_correct_order`,
  `..._degrades_cleanly_with_a_single_gift_function`); full `autopoc`/`autopwn`/`autorop`/
  `chainanalyzer`/`autocsu`/`autopivot`/`autocallme` subset (28 tests) passes clean.

- **CI flake diagnosed and fixed: `test_autocanary_verifies_leakable_sample` (run #202, commit
  `bbfe407`).** Root-caused, not assumed flaky: that commit's own diff touches only
  `autopoc.py`/`tests/test_smoke.py`, nothing in `autocanary.py` or `samples/`; the test passed
  3/3 on a clean local re-run; and it passed in every OTHER CI run tonight before and after this
  one. The likely trigger: three `workflow_dispatch` runs (#201/#202/#203) were fired back to
  back without waiting for each to finish, landing concurrently on GitHub's shared runner pool --
  resource contention under that is a well-known source of exactly this symptom (a real
  subprocess I/O `recv()` with a tight, hardcoded `timeout=2` just missing its window on a loaded
  box, not a logic bug). Fixed defensively regardless of the exact trigger: bumped the leak read's
  two `timeout=2` calls to `timeout=4` (comfortably above the driver's own `context.timeout = 3`
  default) -- cheap insurance against the next loaded run, at worst +2s per one of the up to 78
  bufsz/rbpgap/align combinations this driver sweeps (only on combinations that were going to
  fail anyway). Going forward: don't fire overlapping `workflow_dispatch` runs back to back --
  wait for one to land before triggering the next.

- **New primitive: `workflows/autowrite4.py` (write-what-where + call), found continuing the
  same real-world ROP Emporium validation pass.** `chainanalyzer.analyze_chains()` found NO
  feasible chain at all for the real `write4` binary (score 0 across every existing kind) -- a
  genuine missing primitive, not a verification-layer gap like `ret2csu`/`pivot`/`callme`: this
  binary has no useful pre-existing string and no gift function reachable by jumping anywhere,
  but it DOES expose a `pop r14; pop r15; ret` + `mov [r14], r15; ret` gadget pair, enough to
  write 8 attacker-chosen bytes to any address and repeat for a longer string. New module:
  1. gadgets found by byte pattern (like `autocsu.py`'s csu gadgets), starting with the
     confirmed-live r14/r15 pair (extensible to more pairs without touching the rest of the
     module).
  2. the staging address needs no named symbol or hardcoded `.data` offset -- `ELF.bss()`
     (pwntools) already gives a safe, writable address for free.
  3. the target (`print_file`) matches no gift keyword and validates no fixed argument -- found
     STRUCTURALLY instead: disassemble every candidate function (local, or if none, imported
     from a linked `.so` like `autocsu.py`'s strategy C) with capstone and check whether it
     forwards its own first argument into a call to `fopen`/`open`, the same shape ANY
     "read-and-print-a-file-by-path" function has, confirmed live to find exactly `print_file`
     (which lives in `libwrite4.so`, not the executable) and nothing else.
  4. since there's no leak to recover the real filename from, a short list of common CTF
     flag-file names is tried (`flag.txt`, `flag`, `/flag.txt`, `/flag`), each chunked into
     8-byte writes and NUL-padded to the next multiple of 8 -- a wrong guess just fails to
     verify, never a false positive.
  Verified live end to end against the real `write4` binary: writes `flag.txt` to a fresh `.bss`
  address, calls the real `print_file` with it, and returns the real flag
  `ROPE{WR1t34_in_x64_data_section}`; a binary with no write-gadget pair (`ret2win.c`) correctly
  finds nothing. Wired into `autopwn()`'s combo orchestrator (`want("write4")`, tried after
  `callme`) and into `_why()`. Two new regression tests
  (`test_autowrite4_verifies_real_ropemporium_write4`,
  `..._degrades_cleanly_without_the_write_gadget_pair`); full `autopoc`/`autopwn`/`autorop`/
  `chainanalyzer`/`autocsu`/`autopivot`/`autocallme`/`autowrite4`/`autocanary` subset (31 tests,
  1 skipped for a missing 32-bit multilib sample) passes clean.

- **New primitive: `workflows/autobadchars.py` (write-what-where PAST an input byte filter),
  found continuing the same real-world ROP Emporium validation pass -- the last and hardest step
  up from `autowrite4.py` in this series.** The real `badchars` binary filters the ENTIRE input
  for 4 forbidden bytes (confirmed live: exactly `b"xga."`, read straight from the binary's own
  `badcharacters` data symbol with zero prior knowledge, matching ROP Emporium's own published
  solve.py byte for byte) before processing it -- not just the string being written, EVERY byte
  of the payload, gadget addresses included, with any match silently replaced. `autowrite4.py`
  would get its raw string write corrupted here (its target string's own bytes -- "flag.txt" --
  are exactly the forbidden set, by design: the challenge's whole point is that you CAN'T write
  it raw). Solved by XOR-encoding: pick a key (brute-forced over 1..255, not guessed) that keeps
  both the key byte and every byte of the encoded string out of the forbidden set, write the
  ENCODED bytes (which the filter lets through untouched, since none of them match), then
  XOR-decode each byte back to its real value IN PLACE using a `xor [r15], r14b; ret` gadget --
  the filter only ever runs on the incoming payload, never on the target's own memory afterward.
  A real correctness requirement surfaced building this that's easy to miss: since the filter
  covers the WHOLE payload, every address the chain places on the stack (every gadget, the
  staging address, the target function) has to be checked byte-by-byte against the forbidden set
  too, not just the string -- an address that happened to contain a forbidden byte would get
  silently corrupted mid-chain with no obvious symptom besides "didn't work." Reused
  `autowrite4.py`'s structural target-finding (`print_file`, same function, same shape) and
  filename-guessing list unchanged. Verified live end to end: auto-discovers the forbidden-byte
  set, the gadget quartet (`pop r12/r13/r14/r15`, `pop r14/r15`, `mov [r13],r12`,
  `xor [r15],r14b`, all by byte pattern), and a key (2, independently rediscovering ROP
  Emporium's own solve.py's choice) that encodes "flag.txt" past the filter, then decodes and
  prints it for the real flag `ROPE{XORing_1n_d4ta_s3ct10n_x64}`; a binary with no forbidden-byte
  symbol (`ret2win.c`) correctly finds nothing. Wired into `autopwn()`'s combo orchestrator
  (`want("badchars")`, tried after `write4`) and into `_why()`. Two new regression tests
  (`test_autobadchars_verifies_real_ropemporium_badchars`,
  `..._degrades_cleanly_without_a_badchars_symbol`).

- **Real false-positive bug found in `heap_dynamic.py`'s and `frida_dynamic.py`'s
  `glibc_also_aborted` double-free confirmation, testing against a real how2heap binary
  (shellphish/how2heap's `glibc_2.39/tcache_house_of_spirit.c`, not a synthetic fixture of this
  project).** Both backends' `heap_confirm_double_free` marks the independent-confirmation field
  `glibc_also_aborted` by searching the captured output for the loose substrings `"double free"`
  / `"corrupt"`. The real how2heap binary's own EDUCATIONAL printf text literally contains the
  phrase "double free or corruption" -- as a search hint describing the general concept, not a
  claim that it happened -- so both backends reported `glibc_also_aborted: True` even though the
  technique it demonstrates (freeing a forged stack chunk, confirmed independently as a genuine
  `verified: True` -- "a direccion se libera sin estar viva, nunca asignada en esta ejecucion")
  does NOT actually make glibc abort: the process exits normally (confirmed live: exit code 0,
  its own `assert()` passes) and gdb's log ends in "[Inferior 1 (process N) exited normally]",
  never a real signal. Fixed with a precise regex (`_GLIBC_FATAL_ERROR_RE`, shared between both
  oracles) matching the EXACT prefix glibc's own malloc/free fatal-error reporter uses
  ("free(): ", "malloc(): "...) -- a format no ordinary program replicates, confirmed live
  against both a real abort (a naive double-free: "free(): double free detected in tcache 2",
  matched) and the how2heap binary (not matched, since it only quotes the bare words as a search
  hint, never that exact prefixed format). Tried and discarded two other fixes along the way:
  gdb's "Program received signal SIGABRT" line (worked for the gdb backend, but `frida_dynamic.py`
  has no equivalent -- it only captures the inferior's own stdout/stderr, never a debugger's own
  diagnostic text) and Frida's own `on_detached(reason, crash)` callback (confirmed live that
  `reason` is "process-terminated" for ANY process ending in this environment, crash or clean
  exit alike, and `crash` stays `None` even for a confirmed real SIGABRT -- neither distinguishes
  anything here). Verified live end to end on both backends: the real how2heap binary now
  correctly reports `glibc_also_aborted: False` (still `verified: True` -- the primary
  determination, from the actual malloc/free interception replay, was never affected); a genuine
  double-free still correctly reports `True`. Two new regression tests, one per backend
  (`test_heap_dynamic_does_not_false_flag_educational_text_as_a_real_glibc_abort`,
  `test_frida_dynamic_...`), embedding the real how2heap source directly (short, dependency-free,
  so the test needs no external clone); full `heap_dynamic`/`frida_dynamic` subset (16 tests)
  passes clean, including the two pre-existing tests that already expected `True` for this
  project's own `samples/bin/heapbug` fixture (confirmed unaffected: that fixture's real crash
  message passes the new, more precise check too).

- **Real gap found running binoracle end to end against a genuine, unread public reversing CTF
  binary -- a different kind of validation than the exploitation-focused ROP Emporium series:
  this one tests whether binoracle's STATIC/grounded tooling (no exploit, no shell -- just
  read the binary) actually helps solve a "find the flag" challenge, and it does, but a real
  gap turned up in one specific tool along the way.** Picked a real competition binary blind
  (ShadowCTF 2021's "Intro" crackme, via the `Kasimir123/CTFWriteUps` mirror, the solution
  unread until after solving it independently) and ran `binoracle secrets` (the credential/IOC
  scanner, `workflows/iocscan.py`, built as REA parity) against it first. It reported "sin
  credenciales detectadas" -- but the binary's ENTIRE challenge is a flag sitting in plain text
  among its strings (`{steppingstone}`; the published writeup solves it with nothing more than
  `strings`). The scanner's patterns are all for REAL credentials (AWS/Stripe/GitHub/Slack
  keys...) -- there was no pattern at all for the single most common shape a CTF/malware
  analyst specifically also wants surfaced: a `name{...}` or bare `{...}` flag/marker string.
  Added `ctf-flag` (two forms, content restricted to alnum/underscore/hyphen so it can't swallow
  a code or JSON snippet that happens to contain braces) and excluded it from the "secret_kinds"
  / redaction treatment the real credential kinds get -- a flag is something you want to see in
  full, not a leak to mask and rotate. Verified live: finds exactly the one real flag in the real
  binary; finds NOTHING in a second real CTF binary (ROP Emporium's `split`, reused from
  earlier tonight) whose flag is genuinely absent as plain text (confirming no over-eager false
  positive); stays clean against `/bin/ls`/`/bin/bash`; a large, unrelated interpreter binary
  (`/usr/bin/python3.13`, full of embedded bytecode) does produce some noise (~16 candidates,
  mostly obvious byte-garbage) -- acceptable for an explicitly-heuristic scanner meant to be
  eyeballed, same as every other pattern in this module, and bounded by the existing
  `max_hits_per_kind` cap. Separately, confirmed `explain`/`ask`/`hunt`/`primitives`/`chat` all
  genuinely require a reachable local model (`binoracle doctor` reported none in this
  environment) -- unlike `triage`/`secrets`/`identify`, they are not "grounded-only with the
  model as an optional narrator" the way some of the README's phrasing could be read; the actual
  reversing (recovering the flag via the binary's own disassembly, read directly) still worked
  using the SAME grounded facts those commands would have handed to a model, just reasoned over
  directly instead of through that pipeline. A second, harder real challenge from the same
  mirror (RaRCTF 2021's `verybabyrev`, an in-place XOR-chain cipher, no plaintext flag anywhere)
  was solved the same way end to end and the recovered flag matched that challenge's own
  published writeup exactly. Two new regression tests
  (`test_ioc_scan_finds_ctf_flag_both_prefixed_and_bare`,
  `test_ioc_scan_finds_real_ctf_flag_in_real_shadowctf_binary`); full `secrets`/`ioc_scan`
  subset (5 tests) passes clean.

- **Real gaps found running binoracle's Android audit (`androidaudit.py`/`workflows/apkinspect.py`/
  `secrets`) end to end against a REAL, fully-working install of MobSF (Mobile Security Framework,
  the established open-source mobile pentest tool: cloned upstream, `poetry install`'d with its
  full dependency set -- androguard, apktool, JADX, frida, mitmproxy, yara... -- migrated and run
  as a local server) and two genuinely third-party, deliberately-vulnerable Android apps: OWASP's
  own `InsecureBankv2` (cloned from `dineshshetty/Android-InsecureBankv2`) and `Fit32.apk` (the
  Trellix "Killer-App" CTF challenge, already in this environment's CTF-writeup mirror). The goal
  was the question the user actually asked: is binoracle's own Android support any good, measured
  against a real, independently-maintained tool on real vulnerable targets -- not against a
  synthetic fixture. Three concrete gaps turned up, all now fixed:
  1. **`binoracle audit some.apk` refused to even start.** `cmd_audit` called
     `make_backend(config).available()` and hard-exited(3) with "no local model reachable" for
     EVERY target before dispatching -- but `run_android_audit` (what `run_audit` routes an APK
     to) is 100% grounded/static and never touches the LLM at all; the gate made zero sense for
     Android and, with no local model reachable in this environment (confirmed earlier via
     `binoracle doctor`), made the entire Android audit path unusable from the CLI, full stop.
     Fixed: `cmd_audit` now checks `_is_apk(binary)` first and skips the backend probe entirely
     for APK targets. Confirmed live: `binoracle audit InsecureBankv2.apk` now runs to completion
     with no model reachable and reports 14 real findings (4 high/5 medium/2 low/3 info) --
     `android:debuggable=true`, `android:allowBackup=true`, 7 exported components (activities/
     receiver/provider with no permission), a hardcoded-looking `System.out.println("newpassword="
     + ...)`, a `rawQuery(... + str ...)` SQL-injection-shaped call, `addJavascriptInterface`/
     `setJavaScriptEnabled(true)` on a WebView, `Runtime.exec("which su")`, weak MD5/SHA-1 hashing
     and logging -- which, cross-checked against the SAME app scanned by the real, fully-working
     MobSF install in this session, is MORE findings than MobSF's own static scan surfaced for
     the comparable Fit32.apk CTF target (MobSF: 2 manifest + 2 code findings there; binoracle's
     own `androidaudit.py` already had MASVS-RESILIENCE/biometric-CryptoObject checks MobSF
     doesn't even attempt).
  2. **Real OWASP MASVS/MASWE + CWE taxonomy data was computed, attached to every `Finding`,
     persisted to the DB (`owasp`/`cwe` columns already existed) -- and then silently dropped by
     `render_findings()`, which never printed those two fields.** Separately, `render_agent_result`
     unconditionally appended an "OWASP Desktop Top 10" coverage table to EVERY audit report,
     Android included -- a desktop-app framework, nonsensical for a mobile APK, confusingly
     layered on top of findings that already carry their own correct MASWE IDs per-finding.
     Fixed both: `render_findings` now prints a `taxonomy:` line (`MASWE-xxxx · CWE-yyy`) per
     finding when either is set; `render_agent_result` skips the Desktop Top 10 table when
     `stopped_reason == "android-audit"` rather than invent a half-verified Mobile-Top-10 mapping
     to replace it with (a real per-category MASVS/MASWE coverage table is a natural follow-up,
     deliberately left as a TODO rather than shipped unverified -- the MASWE catalog itself just
     went through a v1.0.0 renumbering in August 2026, consolidating 119 IDs down to 78, so a
     coverage table built from today's IDs needs re-checking against that, not a guess).
  3. **`binoracle secrets`/`iocscan.py` found nothing useful on a real APK.** An APK is a ZIP;
     `scan_iocs` reads the file's raw bytes and extracts printable strings from THOSE bytes --
     but a ZIP's actual file contents are DEFLATE-compressed, so a flat strings scan only ever
     sees the (mostly useless) central-directory filename table. Confirmed live: the real,
     fully-working MobSF install's own secrets scanner found ~24 high-entropy base64-looking
     strings (AES keys/IVs embedded in InsecureBankv2's decompiled resources/Java) in the same
     APK that `binoracle secrets` reported zero useful hits on. Added `_expand_zip`: when the
     scanned file is a valid ZIP (APK/JAR/AAR/plain .zip), each inner entry's DECOMPRESSED bytes
     are appended to the scan buffer (bounded: <=4000 entries, <=8MiB/entry, <=64MiB total, so a
     zip bomb can't make this unboundedly slow or exhaust memory) -- decompressed content FIRST,
     the outer ZIP's own bytes last, so the central-directory filename-table noise never crowds
     out real findings. Caught and fixed one own mistake along the way: the `high_entropy`
     bucket's first-seen-wins 30-item cap meant even with the right scan ORDER, moderate-entropy
     structured resource-table strings (`@style/...`, `res/layout/...`) that happen to appear
     before the real secrets in byte order still filled the cap first; switched it to collect a
     larger pool and keep the top-30 BY ENTROPY instead of by arrival order. Verified live,
     end to end: `binoracle secrets InsecureBankv2.apk` now surfaces the exact same base64
     strings MobSF's independent scan reported for this same real app, ranked at the top of the
     high-entropy bucket. Three new regression tests
     (`test_cmd_audit_on_apk_never_requires_a_local_model`,
     `test_render_agent_result_skips_desktop_owasp_for_android_and_shows_taxonomy`,
     `test_ioc_scan_expands_zip_to_find_secrets_invisible_in_raw_compressed_bytes`,
     `test_ioc_scan_finds_real_secrets_in_real_vulnerable_apk` -- the last one skips cleanly if
     the external APK isn't present, same pattern as the existing ShadowCTF regression test).

- **Fourth gap from the same Android/MobSF testing round: `binoracle apk` (the "quick facts"
  command, `apkinspect.py` -- deliberately dependency-free, zipfile only, nothing executed)
  kept advertising "AndroidManifest.xml is binary: detected but not decoded" as a blanket
  limitation even on a real target where apktool IS installed and `binoracle audit`
  (`androidmanifest.py`) already decodes it perfectly** -- confusing for anyone who runs the
  "quick" command first and never learns `audit` exists. `inspect_apk` now opportunistically
  calls `project_mobile_application_graph` (same honest degrade-when-apktool-absent pattern used
  everywhere else in this codebase) and, when it succeeds, surfaces `manifest_package`/
  `manifest_permissions`/`manifest_component_count`/`manifest_exported_count` and rewrites the
  limitation note to point at `binoracle audit` for the full breakdown instead of implying the
  manifest can never be decoded. Confirmed live on InsecureBankv2.apk: `binoracle apk` now shows
  `paquete: com.android.insecurebankv2 | componentes: 13 (exportados: 7) | permisos: 9` instead of
  nothing. New test (apktool stubbed, same pattern as the existing `androidmanifest.py` tests);
  the pre-existing synthetic-APK test (fake, non-decodable AXML bytes) is unaffected -- apktool
  fails to decode it, so the enrichment silently stays off, exactly as before.

- **Sixth gap from the same Android/MobSF testing round: SARIF export (`findings_to_sarif`,
  consumed by GitHub code scanning and other SARIF tooling via `binoracle audit --sarif`) built
  a malformed CWE identifier in TWO places for the only real-world producer of `Finding.cwe` in
  this codebase.** `androidaudit.py` always stores that field WITH its `"CWE-"` prefix (e.g.
  `"CWE-489"`), but `findings_to_sarif` blindly interpolated it both into the per-rule tag
  (`f"external/cwe/cwe-{f.cwe}"`) and into the per-result property (`f"CWE-{f.cwe}"`), producing
  the doubled, non-standard `external/cwe/cwe-CWE-489` and `CWE-CWE-489` instead of the
  `external/cwe/cwe-489` / `CWE-489` that GitHub code scanning (and SARIF tooling generally)
  expect. Confirmed live generating real SARIF from an Android audit's own findings. Fixed both
  by stripping any existing `CWE-`/`cwe-` prefix before rebuilding the identifier -- handles both
  the real prefixed form and a bare numeric one, so it isn't just special-cased to today's one
  shape. New test covers both forms, in both places, in the same export call.

- **New Android detector, found by continuing to dig into the same real InsecureBankv2 target
  rather than just the manifest/crypto patterns already caught: ContentProvider SQL injection
  via the `projection` (column list) parameter -- the classic OWASP MASTG ContentProvider SQLi
  test, a genuinely different vector from the existing `rawQuery(...+ / execSQL(...+` string-
  concatenation pattern (there is no string concatenation in this vulnerability at all).**
  InsecureBankv2's real `TrackUserContentProvider.query()` forwards its own `projection` method
  parameter (always attacker-controlled, export or not) straight into a nested
  `SQLiteQueryBuilder.query(this.db, projection, ...)` call with no validation -- exactly the
  training vulnerability this app is built to teach. Neither the pre-existing pattern NOR this
  session's real, fully-working MobSF install (its code-analysis pass returned zero findings for
  this APK) flagged it. New `_contentprovider_sqli_findings` (same spirit as `_auth_findings`/
  `_resilience_findings`: a per-file, multi-condition check rather than the flat single-regex
  `_PATTERNS` list) requires BOTH `extends ContentProvider` AND a `query(..., String[]
  projection, ...)` override signature AND that same `projection` identifier forwarded into a
  nested `.query(` call, with no visible guard (`projection == null`, length check, a
  "sanitize"-named call) in the file -- confirmed live: finds exactly the one real vulnerable
  provider and line in InsecureBankv2.apk, clean negative on Fit32.apk (no ContentProvider at
  all) and on a synthetic provider that validates `projection` first. Tagged MASWE-0050/CWE-89
  (same real OWASP/CWE IDs as the existing SQLi pattern -- it's the same underlying weakness
  class, just a different injection vector). Two new tests (detects the real vulnerable shape;
  does not flag a validated provider or an unrelated non-ContentProvider class).

- **Gap found solving a real .NET CTF challenge (RaRCTF 2021's Dotty, a Morse+Base32-encoded
  flag hardcoded as a string literal): `binoracle dotnet`'s metadata parser (`dotnetinspect.py`,
  a self-contained ECMA-335 reader -- no ilspycmd/monodis needed) read the `#Strings` heap
  (metadata NAMES: types/methods/fields) but never the `#US` heap -- the one that holds the
  actual string LITERALS the IL's `ldstr` opcode pushes (hardcoded passwords, connection
  strings, embedded flags/puzzle text).** For Dotty.exe, the entire challenge is one such
  literal, readable directly in `#US` -- but `binoracle dotnet` surfaced nothing beyond type/
  method names, forcing a fallback to a raw-file strings scan (defeating the point of a
  .NET-aware inspector). Added `#US` heap reading to `parse_metadata`: rather than re-implement
  ECMA-335's exact compressed-length-prefixed framing for each entry (real risk of an off-by-one
  corrupting every later offset in the walk), it extracts printable UTF-16LE runs heuristically
  straight from the heap bytes -- the same proven technique `iocscan.py` already uses for
  UTF-16LE text in raw binaries, documented as heuristic (not exact ECMA-335 framing) in the
  result's own limitations. Confirmed live: `binoracle dotnet Dotty.exe` now surfaces the exact
  Morse-coded puzzle string directly. Two new tests (a synthetic metadata root with a `#US`
  stream; the real external CTF assembly, skips cleanly if absent).

- **CI gap investigated with the real failing logs (not guessed): the same 9 tests had been
  failing on every single CI run for several commits in a row, independent of what each commit
  actually changed -- a strong signal it was environmental, not a real regression in the diffs.
  Root-caused 1 of 9 with certainty and fixed it; the other 8 are narrowed to a real, named
  cause but deliberately NOT blind-fixed.**
  - **Fixed**: `test_default_corpus_is_elf_only` failed because `samples/build.sh` silently
    failed to build `canary`/`canleak`/`canfmt`/`fmt_got`/`oobwrite` (and the whole
    `ret2win`/`callhijack` family) on CI's runner image specifically
    (`ubuntu-26.04`) while building them fine in this dev sandbox (`ubuntu-24.04`). Confirmed
    from the real CI log: `error: implicit declaration of function 'system'` /
    `'gets'` -- these samples deliberately call undeclared/removed-from-modern-headers
    functions on purpose (that IS the vulnerability: `system()` without `#include <stdlib.h>`
    in 5 of them; `gets()`, which C23 no longer declares anywhere, in the ret2win/callhijack
    family). The project's own `run()` wrapper already passes `-w` (suppress warnings) on every
    host-gcc build, but that does nothing here: on a newer GCC whose DEFAULT C dialect is
    `gnu23` (confirmed by reproducing `gcc --version`/package versions from the CI log --
    `ubuntu-26.04` ships a materially newer toolchain than this sandbox's `gcc 13.3.0`/Ubuntu
    24.04), an undeclared function call is a hard C23 CONSTRAINT VIOLATION, not a warning
    `-w` can silence -- confirmed locally too: the exact same source compiles with only a
    warning under this sandbox's default (`gnu17`). Fixed by pinning `-std=gnu17` explicitly in
    `run()`'s existing vanilla-gcc-defaults injection point (same mechanism already used there
    for `-fno-stack-protector -fcf-protection=none`), restoring the old GNU dialect's
    warning-not-error behavior on ANY gcc version without touching each vulnerable source file
    individually (which risks subtly changing their intentionally-unsafe behavior/offsets).
    Rebuilt the full corpus locally and confirmed no behavior change (same 39 binaries, same
    sizes within normal variance); `test_default_corpus_is_elf_only` passes.
  - **Investigated the remaining 8 with a real local reproduction, not a guess -- the first
    hypothesis (glibc/mingw version drift between this sandbox and CI) turned out to be WRONG,
    caught by actually testing it instead of writing it down and moving on.** The 8:
    `test_autopoc_pe_verifies_ret2win_under_wine`, `test_autopwn_routes_pe_binaries_to_wine_ret2win`,
    `test_symbolic_angr_reachable_works_on_pe_via_mingw_simprocedures`,
    `test_autobotcake_verifies_house_of_botcake`,
    `test_heap_dynamic_confirms_real_double_free_in_heapbug`,
    `test_heap_dynamic_uaf_no_false_positive_on_legitimate_reallocation`,
    `test_heap_dynamic_dump_state_reports_real_tcache_contents`,
    `test_frida_dynamic_confirms_real_double_free_in_heapbug`. Rebuilt the exact corpus CI
    builds (`samples/build.sh`, host mingw 13.2.0 -- the same package version CI's log shows)
    and ran each of these 8 directly against those fresh binaries, in isolation: **all 8 pass,
    reliably, repeatedly.** That rules out the version-drift theory outright -- disassembled
    `win_chall.exe`'s `main()` by hand first (not a guess): `buf` sits exactly 72 bytes below the
    return address (`sub $0x160,%rsp; lea 0x80(%rsp),%rbp`, `buf` at `rbp+0xa0`, return address
    at the pre-prologue `rsp`), so the existing hardcoded offset (72, already first in `_OFFS`)
    was correct all along; brute-forced every offset 0-160 under Wine to confirm 72 is the ONLY
    one that ever prints `[+] win reached`, and `heap_dynamic`/`autobotcake` against
    freshly-built `heapbug`/`botcake` under this sandbox's real glibc 2.39 pass cleanly too, so
    there was never a byte-offset or glibc-struct-layout bug to chase.
    What actually reproduced the failure LOCALLY (not just in CI): running `autopoc_pe()`
    directly (bypassing pytest) against a **freshly deleted `~/.wine` prefix** once showed the
    exact CI symptom (the sweep's first Wine invocation racing against Wine's own background
    `explorer.exe`/systray startup -- `"tried to create a window, but no driver could be
    loaded"` noise, then a spurious `"stack overflow"` report, neither of which is the real
    exploit failing); a second attempt with the SAME fresh prefix passed cleanly in 26s via the
    existing `_ensure_wine_ready()` warm-up. And running all 4 of the heap/botcake tests back
    to back right after a 10-test batch that includes several slow angr-backed tests reproduced
    ONE transient failure on `test_autopoc_pe_verifies_ret2win_under_wine` that did not
    reproduce again moments later in isolation. Conclusion, consistent with the SAME
    pytest-timeout/fork-hazard class of issue already on record above for the sibling angr
    test: these are genuinely timing/resource-contention-sensitive when run as part of the
    FULL, heavy suite (Docker + angr + Wine + gdb + frida, all exercising real sandboxes, not
    mocks) -- exactly the profile that makes a CI runner (typically more memory/CPU-constrained
    than this dev sandbox) hit it far more reliably than a lightly-loaded local run. Deliberately
    did NOT ship a speculative fix (a longer `budget_s`, a settle-sleep after `wineboot --init`,
    a retry-the-first-offset-once change) for a cause that's real but not narrowed to one exact
    line -- same discipline as the angr entry above. The useful, CONFIRMED result of this pass:
    the exploit logic, the hardcoded offset, and the glibc-dependent parsing in all 4 oracles are
    correct right now, verified against the exact binaries CI builds -- this is resource/timing
    flakiness in the harness around them, not a latent correctness bug to keep hunting for.

## Explicitly out of scope

- Weaponization against real third-party systems. Everything stays for authorized software,
  CTF challenges, lab malware, and authorized engagements.
- Turn-key malware payload kits.
- A dedicated primitive for ROP Emporium's `fluff` challenge (the last of this series left
  untouched after `ret2win`/`ret2csu`/`pivot`/`callme`/`ret2libc`/`write4`/`badchars`, all now
  covered). Looked at it and deliberately passed: it decodes "flag.txt" one byte at a time with
  `bextr`+`xlat`+`stosb`, where the FIRST byte's decode depends on whatever happened to be left
  in `AL` by an earlier library call (`puts()`'s return count, in the real binary) -- a genuinely
  runtime-dependent detail with no clean static recovery, only a 256-way brute force or
  hardcoding this one binary's own behavior. Unlike every primitive added above, it isn't a
  pattern that generalizes to real-world exploitation -- it's a deliberately exotic "look what
  weird gadgets can do" teaching gimmick specific to this one challenge. Lower value for the
  implementation cost; not pursued.
