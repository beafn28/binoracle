# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- **`binoracle cve-chain` was 100% broken**: called a function (`run_cve_investigation`)
  that never existed anywhere in `cve_agent.py`'s history — every invocation crashed with
  an `ImportError` before doing anything. Rewrote the stage runner against the real
  `investigate_cve()` API and reimplemented per-stage HTML report generation (which
  `investigate_cve()` itself doesn't do). Verified end-to-end live with two real CVEs
  (`CVE-2024-1071` → `CVE-2024-27956`): full pipeline runs — NVD lookup, correlation,
  real public PoC download, per-stage ephemeral Docker labs, HTML reports — and produces
  the chain narrative/table exactly as documented.
- **Binary Lab (web UI) used the wrong Python interpreter for every tool**: `_start_bin_job()`
  ran `Popen(["python", "-m", "binoracle"] + cmd_args)`, a bare `"python"` resolved by PATH
  order. On a machine with an older Python 2.7 ahead in PATH, every Binary Lab tool
  (Identify, ELF, PE, ROP Gadgets, Auto-PoC, Auto-Pwn, Fuzz Harness...) crashed instantly
  with a `SyntaxError` importing `binoracle/__init__.py`. Found via a dedicated real-browser
  UI QA pass (Chrome automation driving the actual running web app, not just reading code).
  Fixed to `sys.executable`, which is always the real interpreter serving the request.
- **`binoracle autofuzz` had its entire API deleted**: an unrelated commit's "doc-string
  cleanup" actually rewrote `autofuzz.py` from scratch, silently dropping the binary
  trigger-discovery fuzzer (`Trigger`, `autofuzz()`, `directed_fuzz()`, `render_fuzz()`) in
  favor of an unrelated HTTP-parameter fuzzer that already lived in the same file. Restored
  the original API from its last commit before deletion (renamed the result dataclass to
  avoid colliding with the file's current `FuzzResult`), live-verified against a real sample
  binary (found a genuine stack-overflow trigger in `ret2win`).
- **`binoracle scan` crashed on any CVE classified as SQLi**: `suggest_test_strategy()` read
  `profile.parameters`, a field that doesn't exist on `CveProfile` under any name.
- **Python-deserialization verifier (`genericverify.py`) had never confirmed a single CVE**:
  called `lab.find_in_webroot(...)`, a method `_DockerLab` never had. Added it, reusing the
  grep pattern already used elsewhere in the same file.
- **~10 retry/enrichment code paths across `cve_agent.py`/`auto_chain.py`/`websource.py`/
  `wpverify.py` silently never ran**, each caught by a generic `except Exception` further up:
  wrong module paths (`binoracle.workflows.fetchsource` never existed — real module is
  `.websource`), wrong keyword-argument names (`poc_command`/`timeout_s` instead of
  `poc_cmd`/`timeout_seconds`; `budget_s`/`step` instead of `timeout`/`on_step`), and
  constructing dataclasses with fields that don't exist (`Finding(verdict=...)` missing
  entirely in one `androidaudit.py` call; `VulnSink(function=..., source_confirmed=...)`
  instead of the real `sink`/`tech`/`confidence` fields, which meant the JS DOM-XSS sink
  scanner had never returned a single result in its history; `NVDCVEEntry(cvss_vector=...,
  cwes=..., modified=...)`, three fields that don't exist on that dataclass).
- **`wpverify.py`/`auto_chain.py` silently returned `None`/wrong data in a handful of other
  spots**: `wp_cli()` returns a `subprocess.CompletedProcess`, not a string — a CPT-post
  metadata-seeding helper called `.strip()` directly on it; `ToolRegistry.get("r2_checksec")`
  returns `None` when radare2 isn't installed and both `autopwn.py` and `regress.py` called
  `.run()` on it unguarded (radare2 happens to be installed in this dev environment, which
  is exactly why neither had ever surfaced); an operator-precedence bug in `patch_intel.py`
  (`A or B if C else D` parses as `(A or B) if C else D`, not the intended `A or (B if C else
  D)`) meant a plain-string NVD reference would crash instead of being read as-is.
- **Docs wiki**: left/right sidebar columns are now independently collapsible (fully hidden,
  not just shrunk), with a fixed pair of toggle buttons always reachable regardless of
  either column's state; removed the top gradient bar, the redundant "Language" nav entry,
  and every emoji from the documentation and from `cve_chain.py`'s own real output; fixed a
  mobile nav overflow (GitHub button + language toggle pushed off-screen below 460px), a
  false claim that CVE-chain stage preconditions feed back into the LLM investigation (they
  only ever reach a log line), and an architecture page that described the wrong default
  pipeline (`run_full_chain()`'s 8-stage flow, not a direct call to `investigate_cve()`) and
  cited step-function names that don't exist anywhere in `cve_agent.py`.

Found via a systematic mypy sweep (`mypy binoracle/ --ignore-missing-imports`, triaging the
`attr-defined`/`call-arg`/`call-overload`/`union-attr`/`assignment` backlog file by file,
runtime-verifying every candidate before trusting it — most flagged lines turned out to be
confirmed-safe patterns mypy can't trace: dict literals with uniform-but-unioned value
types, variable names reused across independent branches of one dispatch function, and
control-flow invariants spanning an intermediate boolean or an `isinstance` check) plus a
dedicated real-browser QA pass exercising the actual running web UI end to end.
- **Duplicate blockers/limitations shown 2-4x in reports**: ~20 different retry-loop call
  sites across `cve_agent.py` append to `inv.blockers` on every attempt, so the same
  warning (e.g. a timing-threshold notice or a `[cheerleader]` failure) commonly got listed
  2-4 times in a single report, sometimes byte-identical, sometimes with a different
  trailing note or truncation. Never deduped before rendering, in either the HTML/PDF
  export (`report/html.py`) or the `.md` renderer used by `investigate-batch`
  (`cve_agent.py::render_investigation`). Now deduped in both renderers and again at save
  time (`save_investigation_to_cache`), grouping by a normalized prefix and keeping the
  longest variant. A retroactive pass applied the same fix to ~90 already-saved reports.
- **`confidence`/`verified_detail` left at their default for most verification paths**: only
  2 of ~20 verification code paths ever set `inv.confidence` directly, and only 5 set
  `inv.verified_detail` — the rest left both at their default (`"none"`/empty) even though
  `dynamic_verify` already had the real, consistent value. The top-level `confidence` field
  drives the Confidence badge in the live web UI, so this was a user-visible gap, not just
  JSON tidiness. Now backfilled at save time whenever the top-level field is still at its
  default and `dynamic_verify` agrees with `inv.verified`, never overriding a value a more
  specific path already set. The report page now also shows a CONFIANZA/CONFIDENCE card in
  the executive summary, which never existed before despite the field being in the data.
- **A verified native-binary Docker exploit still got "missing binary" blockers appended**:
  in `investigate_cve()`, once the native-binary-via-Docker path (no local binary file, just
  a `docker_image`/`dockerfile_body` + `poc_cmd`) confirmed an exploit and set
  `inv.verified=True`, execution still fell through unconditionally into the generic
  "no binary" fallback below it, appending blockers that directly contradicted the
  "EXPLOIT VERIFICADO" paragraph shown just above them, and overwriting the real verified
  repro command with a generic unverified template. Changed the unconditional `else` to
  `elif not inv.verified`.
- **Reports audit surfaced 6 reports with a dangerous overclaim and 3 with an underclaim**:
  a deep audit of `binoracle_batch_reports/` found 6 `.md` files still showing "EXPLOIT
  VERIFICADO" after their matching `.json` had already been corrected to `verified=false`
  by an earlier false-positive cleanup, and 3 showing "no verificado" despite their `.json`
  already having real `verified=true` evidence — both caused by the `.md` going stale
  relative to later `.json` updates. All 9 reconciled to match their `.json` (verdicts only
  ever downgraded/upgraded to the source of truth, never invented or upgraded on guesswork).
- **`capstone` 6.x alpha mis-decodes real x86 instructions**: installing `pwntools` (now a
  declared dependency, needed for SROP payload construction with no fallback) pulled in
  `capstone==6.0.0a11` with no upper bound pinned, since no stable 5.x wheel resolves for
  this project's Python version. Confirmed live: capstone 6.x renamed `CS_ARCH_ARM64` to
  `CS_ARCH_AARCH64` and its x86 decoder drops `endbr64` in some real ELF entry points,
  which looked like 2 test bugs but was actually a disassembler regression. Pinned
  `capstone<6`; `rawshellcode.py`'s arch detection now also accepts either constant name.
- **F27 global timeout watchdog left `SIGALRM` pointed at its own handler after firing**:
  `run_full_chain()`'s SIGALRM-based watchdog relied only on the *next* `signal.alarm()`
  call to supersede a pending alarm (correct per POSIX, but left the signal still wired to
  the timeout handler until that next call). The handler now calls `signal.alarm(0)` and
  restores the previous handler itself before raising `TimeoutError`.
- **PHP notice-suppression patch broke namespace-first files (composer autoloaders)**:
  `_php_patch()`'s step 6 (suppress notices in non-main plugin PHP files) matched any file
  containing the substring `function (`, then inserted `@ini_set(...)` right after `<?php`
  with no check for what followed. Composer-generated `vendor/composer/autoload_static.php`
  files almost always contain `function () use ($loader) {` inside their static initializer
  closure, and start with `<?php` / a comment / `namespace Composer\Autoload;` — so the patch
  landed between `<?php` and the comment, pushing a real statement before `namespace`, which
  PHP fatals on ("Namespace declaration statement has to be the very first statement..."). This
  made plugin activation fail identically across four batches for CVE-2024-12209 (wp-health),
  CVE-2024-1512 (masterstudy-lms), and likely others sharing the same composer-autoloader
  shape, all previously misdiagnosed as a generic activation failure. Fixed by skipping the
  injection (and the analogous `utf8_decode()` helper injection) when a `namespace` declaration
  appears near the top of the file.
- **Cross-file parent/child mismatch in the PHP 8 static-method patch**: the same function's
  step 2a decides whether to make a `public function` static based only on whether *that
  file's* body references `$this`, with no visibility into other files in the same plugin. A
  method declared in two files with an inheritance relationship, where only one body happens to
  use `$this`, ends up static in one file and non-static in the other — PHP 8 fatal ("Cannot
  make static method X non static in class Y"). Reproduced against the real plugin source for
  CVE-2024-3605 (wp-hotel-booking 2.1.0): the abstract class's `rest_api_includes()` has no
  `$this` (got made static), while the subclass's override calls `parent::rest_api_includes()`
  then uses `$this->version` (stays non-static) — so the plugin's REST routes never registered,
  and the CVE never got a real shot at verification. The same mixed-`$this`-per-name pattern
  was confirmed across dozens of method names in LearnPress (CVE-2022-45808), which crashed
  identically. Fixed with a pre-pass (`_collect_this_usage`) that scans every `.php` file in
  the plugin before any patching to build a global set of method names that must never be made
  static (anywhere in the plugin) because at least one file's body needs `$this`.
- **Two path-traversal false positives from a missing success marker**: `genericverify.py`'s
  backup-file fallback (used when the canary-based traversal probe fails but static system/
  framework files might still be readable) had `("etc/hostname", None)`, `("proc/self/
  environ", None)`, `("config.yml", None)` and `("config.yaml", None)` — a `None` marker meant
  "any HTTP 200 response over 10 chars counts as success," which is true for almost any request
  to a live app. This produced two confirmed false positives (CVE-2024-10516, CVE-2024-23340
  before its real-canary retry; see audit below) across batch21/22, both reset. Fixed: dropped
  the two framework-config targets entirely (no reliable always-true marker exists for
  arbitrary YAML), and `etc/hostname` now requires the response to structurally look like a
  hostname (no HTML tags, matches hostname charset/length) while `proc/self/environ` requires
  the near-universal `PATH=` substring.
- **HTML/PDF export served a near-empty report for batch-generated CVEs**: the web UI's
  `/api/export-html` and `/api/export-pdf` only knew how to load a live in-memory job or
  `~/.binoracle/history/<job_id>.json` (random hex ids from UI-started runs) — never
  `binoracle_batch_reports/<CVE>.json`, the real output of `investigate`/`investigate-batch`
  with actual evidence, screenshots and attack-chain data. Viewing one of those from the
  reports panel and exporting produced a thin fallback instead of the real report. Added
  `_load_batch_report()` (backfills `markdown_report` from the sibling `.md` when present) as a
  fallback source, plus "Export HTML"/"Export PDF" buttons in the reports panel.

### Removed
- **`charla/` and `reports/`**: demo PoCs from a past presentation and legacy static CVE-report
  HTML, neither part of the actual tool. `docs/build_reports_gallery.py` and the matching
  GitHub Pages workflow steps (which read from `reports/`) went with them; the Pages workflow
  now runs `docs/build_site.py` directly in CI instead of relying on a manually-committed
  `docs/site/`.
- **13 orphaned report-generation scripts** (`scripts/gen_*.py`, `scripts/export_pdf.js` +
  its Puppeteer `package.json`, two one-off data-migration scripts): all built for the
  static gallery above, referenced by nothing in the CLI, web UI, `Makefile` or CI.
- **7 loose `docs/*.md` files** (`CVE_PIPELINE.md`, `CVE_QUICKSTART.md`, `CVE_REFERENCE.md`,
  `CVE_TROUBLESHOOTING.md`, `ENGINE.md`, `USAGE.md`, `TUTORIAL.md`): predated the GitHub Pages
  wiki and duplicated content already covered there, undermining the wiki as the single source
  of truth. `docs/README.es.md` is untouched (linked from `README.md` as the Spanish README,
  not a wiki duplicate).

### Changed
- **GitHub Pages wiki now has full EN/ES parity** (8 pages previously English-only:
  architecture, cve-chains, finetune, firmware, kernel-exploits, mcp-tools, roadmap, web-ui),
  and two passes of fact-checking against the real codebase fixed real drift that predated this
  session: wrong oracle filenames/classes, a wrong session-store description, an MCP backend
  description that contradicted the project's local-only constraint, 13 fictional MCP tool
  names replaced with the real ones (of 93 actual registered tools, not ~14), a fabricated
  CLI-command/flag reference (`pwn`, `cve-batch`, `--open-report`, `--version`, non-existent
  `pip install binoracle`, practice-corpus sample names that don't match what `samples/
  build.sh` outputs), and three contradictory env-var defaults between pages (`BINORACLE_
  BACKEND`/`_API_KEY`/`_MODEL`).

### Added
- **Direct unit tests for `_apply_generic_wp_suggestion`**: `notes.get("parameters")` can be a
  dict (`{name: example_value}`, as several existing investigation notes already use) rather
  than a plain list of names — the `isinstance(params, dict)` branch handling that case had no
  test anywhere and could have silently broken (e.g. overwriting a real submitted value with a
  placeholder) without any test catching it. Added
  `test_apply_generic_wp_suggestion_dedupes_nonce_and_setup_pages`,
  `test_apply_generic_wp_suggestion_adds_extra_param_to_list`,
  `test_apply_generic_wp_suggestion_adds_extra_param_to_dict_without_overwriting` and
  `test_apply_generic_wp_suggestion_is_noop_without_fields`.
- **Regression tests for `parametro_adicional_requerido`**: this field (the one that actually
  unblocks CVE-2024-1071-style sinks, e.g. `directory_id`) had no test of its own anywhere,
  for SQLi or any other technique, even though the prompt asking the LLM for it predates this
  session. Added `test_cve_agent_sqli_retry_applies_parametro_adicional_requerido` and
  `test_cve_agent_path_traversal_retry_applies_parametro_adicional_requerido`, confirming the
  suggested parameter name actually lands in the retried request's parameter list end-to-end
  (not just that `_apply_generic_wp_suggestion`'s code compiles) for both SQLi and a non-SQLi
  technique.
- **Generalized the LLM retry-suggestion handling to all 12 retry-capable WordPress dynamic
  verifiers** (previously only SQLi read `parametro_adicional_requerido`, even though the
  shared retry prompt — `_WP_NONCE_SETUP_RETRY_HINT` — already asks every technique's LLM for
  it): `_apply_generic_wp_suggestion` factors the three suggestion fields
  (`pagina_extra_para_nonce`, `pagina_setup_admin_requerida`, `parametro_adicional_requerido`)
  into one shared function, called by all 12 `_on_*_suggestion` closures
  (account-takeover, direct-login-as, path-traversal, command-injection, SQLi, SSRF, XSS,
  SSTI, XXE, open-redirect, file-upload, deserialization and deserialization-custom-table)
  instead of each duplicating the same two-field mutation and silently dropping the third.
  Before this, an LLM correctly identifying that e.g. an XSS or SSRF attack needed one more
  POST parameter to reach the vulnerable sink had no way to act on that insight — only SQLi's
  retry loop actually applied the suggestion.
- **Generalized `--keep-lab-on-failure` to all 13 WordPress dynamic verifiers** (previously
  SQLi-only): `_finalize_lab`, shared by every `verify_wordpress_*` function (including CSRF),
  decides once whether to tear the ephemeral lab down or leave it alive for manual
  `wp-content/debug.log` inspection. `_retry_or_keep_lab_alive` wraps every technique's
  evidence-based retry loop in `cve_agent.py` the same way: with the flag set, no technique
  retries (since every `verify_wordpress_*` call creates its own independent lab — retrying
  would tear down the one just left alive to spin up a fresh one, and worse, leave several
  orphaned containers behind if each attempt also failed). Both are computed/applied once per
  investigation and threaded into every technique's dispatch, not duplicated per technique.
- **Generalized the shortcode-page-for-nonce fix to all 12 WordPress dynamic verifiers**
  (previously SQLi-only): `verify_wordpress_account_takeover`, `_direct_login_as`,
  `_path_traversal`, `_command_injection`, `_ssrf`, `_xss`, `_ssti`, `_xxe`,
  `_open_redirect`, `_file_upload`, `_deserialization` and `_deserialization_custom_table`
  now all accept `shortcode_name` and thread it into `_bootstrap_lab` — a real, generic
  page using the plugin's own shortcode, which `_auto_resolve_wp_blockers` can scrape for a
  nonce specific to the AJAX action under attack. Before this, only SQLi could ask for that
  page at all; any other technique attacking a plugin's own AJAX action (not a generic
  login/front page) hit the exact same unsolvable "Wrong Nonce" wall SQLi did against
  CVE-2024-1071, with no way to fix it short of passing a raw nonce by hand.
  `cve_agent.py` now computes this shortcode name ONCE per investigation (shared across every
  technique's dispatch, WordPress-only) instead of only within the SQLi branch, and threads
  it into all corresponding `verify_wordpress_*` calls, including their retry-loop closures.
- **`investigate --keep-lab-on-failure`**: when the automatic WordPress SQLi verification
  doesn't confirm, leaves the ephemeral WordPress+MySQL Docker lab ALIVE (base URL + admin
  credentials surfaced in the report) instead of tearing it down, and skips the retry loop
  (which would otherwise destroy that same lab to spin up a new one each attempt). For the
  real case that motivated it (CVE-2024-1071): the target's AJAX handler can swallow the real
  MySQL error and always return clean JSON, so none of the 5 automated techniques can see it
  — at that point retrying different payloads blindly doesn't help; inspecting
  `wp-content/debug.log` inside the live container by hand does. The analyst is responsible
  for tearing the lab down afterwards (by the printed Docker tag).
- **WordPress SQLi verifier, a sixth technique: syncing a "custom sort field" gate meta before
  each payload (Ultimate Member/CVE-2024-1071)**: the official patch (2.8.2 -> 2.8.3) reveals
  the real sink — a `LEFT JOIN` with the raw value inside single quotes
  (`...um_key = '{$sortby}'`, rewritten to `$wpdb->prepare()` in the fix) — but that line never
  runs unless the submitted value matches, by exact string equality, a value already stored in
  a real post's `_um_sortby_custom` meta (the Member Directory's configured custom sort field).
  Every injection context (quote + AND/OR) was already covered by techniques 1-4, but without
  that gate open they never reached the vulnerable line at all. Since the ephemeral lab is our
  own, `verify_wordpress_sqli` now recovers the real post ID from the already-resolved hashed
  `directory_id` and writes the exact same value being tested into that meta immediately before
  every single payload — opening the gate itself instead of depending on it already being
  configured. Gated by a small per-plugin registry (`_SQLI_CUSTOM_SORT_GATE`), inactive for any
  other slug.
- **WordPress SQLi verifier, a fifth technique for ORDER BY-context injection**: the first
  four techniques (error-based, UNION-based, boolean-blind, time-based blind) all assume the
  injected value stays part of a WHERE clause (`<value><closer> AND/OR <condition>`) — a sink
  that puts the parameter directly into an ORDER BY (e.g. an unwhitelisted `WP_User_Query`
  `orderby`, confirmed live against CVE-2024-1071/Ultimate Member's `sorting` parameter) can
  never be confirmed that way: there's no WHERE to concatenate onto, and a quote just breaks
  the column/expression syntax instead of closing a string. The new last-resort technique
  sends the injected value as a complete, bare scalar subquery (no AND/OR, no quotes, no
  comment) — first error-based (`extractvalue`/`updatexml`), then, if that filters nothing, a
  CONDITIONAL time-based pair (`CASE WHEN 1=1/1=2 THEN SLEEP(5) ELSE 0 END`, stricter than an
  unconditional `SLEEP` since it proves a real condition controls the delay). Not specific to
  this plugin — any dynamic column/orderby sink without a whitelist hits the same pattern.
- **WordPress SQLi verifier, two real infrastructure fixes chained from CVE-2024-1071**: the
  shortcode page `_bootstrap_lab` creates to source a real nonce now gets created even when
  the attack targets a concrete endpoint (e.g. an AJAX action) rather than the bare homepage —
  previously it was skipped whenever a real endpoint was already known, so the nonce scraped
  always came from a generic page that never carried that specific AJAX action's nonce
  ("Wrong Nonce" forever). Separately, an endpoint placeholder shaped like an id/directory
  (e.g. `{dir_id}`) is no longer resolved by guessing "the first 1-6 digit number anywhere in
  the scraped HTML" — a real page always has *some* unrelated number (a copyright year, a
  post ID...) that silently wins over the far more reliable validated hashed-ID brute force
  that already exists for exactly this. ID/dir placeholders are now always left for that
  brute force. The SQLi retry loop can also now recognize a response rejecting the request
  for a reason unrelated to the parameter being injected (e.g. "Wrong member directory data")
  and ask for that additional real parameter by name (`parametro_adicional_requerido`) — added
  to the request, never replacing the one actually being injected.
- **`investigate --sqli-param`**: lets the analyst pin the exact injectable parameter name,
  bypassing the generic id/search/sort heuristic when `--params` also carries another
  required parameter (e.g. a real directory/resource id) whose name would otherwise be
  preferred by that heuristic over the real injectable one.
- **Generic (CMS-agnostic) dynamic verifiers for 10 web vuln classes** (`genericverify.py`):
  for any CVE whose downloaded source isn't a recognized WordPress/Drupal/Joomla plugin,
  binoracle builds and runs the target's own Dockerfile/docker-compose.yml (or, if it has
  neither, auto-detects Node/Python/PHP by its own manifest files and writes a minimal
  Dockerfile itself) and attacks the real resulting container — never `verified=True` by a
  status code, always by an independent check (a canary written to disk, inside the
  container, a listener on its own network, a real browser executing JS, a real timing
  delay...). Covers command-injection, path-traversal, SSRF, blind SQLi, XXE, XSS, SSTI,
  open-redirect (pre-existing), plus three added this session: an unauthenticated,
  deliberately WEAKER IDOR check (two IDs, no session — never marks `verified`, only a real
  observed difference), a file-upload check (confirms real on-disk storage of a dangerous
  file via `docker exec grep`, not execution), and an LFI-to-RCE escalation via access-log
  poisoning (confirms real code execution, never a raw-reflection false positive).
- **WordPress SQLi verifier, three real fixes chained from one CVE (CVE-2024-3552)**: the
  ephemeral lab now enables `WP_DEBUG`/`WP_DEBUG_DISPLAY` (error-based SQLi was structurally
  blind without it), auto-creates a real page using the plugin's own shortcode when the given
  endpoint is the bare homepage (which shows nothing to inject into), and inserts a real,
  schema-aware row (via a `DESCRIBE`-driven `wp eval`) into whatever relationship table a
  `LEFT JOIN`-based sink joins by post ID — closing a real class of "sink is real but the
  test target has no matching row" false negative.
- **`investigate --json path.json`** (and always in `investigate-batch`): dumps the complete
  `Investigation` object, untouched by the markdown/HTML report's truncation of every
  response body to a few hundred chars — closes a real gap hit repeatedly diagnosing the
  CVE-2024-3552 SQLi, where the full evidence never left the process.
- **LLM-driven evidence-based retry loop** (`cve_agent.py`), now wired across 26 dispatch
  sites (WordPress, Drupal, and the CMS-agnostic generic verifier, up from the 3 it started
  with this session): on a negative, the LLM is handed the same real evidence a human analyst
  would read (a real response-body snippet from the first/control attempt) and asked to name
  a concrete alternative endpoint/parameter grounded in something visible there, or say
  honestly there's no lead — bounded to `_RETRY_MAX_ATTEMPTS` (3) total attempts per
  technique, never a blind or unbounded retry. Built on a shared, technique-agnostic
  `_run_evidence_retry_loop()` helper plus a generic `_GENERIC_RETRY_SYS` prompt (the
  technique name is injected into the evidence payload, not baked into a bespoke prompt per
  site) so new sites cost one dispatch-site edit, not a new prompt. Covers SQLi,
  path-traversal, command-injection, SSTI, XXE, file-upload, open-redirect, XSS, SSRF, and
  blind (time-based) SQLi. Two real evidence-capture bugs were found and fixed along the way:
  several Drupal verifiers only wrote their response-body snippet on the *winning* branch
  (useless to a retry loop, which only runs on a negative), and three verifiers (SSRF, blind
  SQLi, both WP/generic XSS) were silently discarding a usable HTTP response body entirely.
  Deliberately NOT wired: CSRF/account-takeover/deserialization across all three CMS — their
  failure mode doesn't reduce to a single endpoint+parameter retry (3+ params exchanged at
  once, or no endpoint/param axis at all), so forcing them in would mean an ungrounded retry,
  which defeats the whole point of reading real evidence first.
- **bash/curl PoC templates** (`webexploit.py`): all 13 web-vuln-class PoC builders now
  generate copy-pasteable `bash`+`curl` scripts instead of Python/requests.
- **pytest-xdist** for parallel test runs (`pip install -e .[dev]`): the fast suite (~584
  tests, excluding angr/chainanalyzer/rop) drops from ~13-15 min serial to ~4.5 min with
  `-n 4` on a 4-core machine, same pass/fail result.

### Removed
- **Burp Suite routing from the ephemeral CMS lab** (WordPress/Drupal/Joomla): `_wp_login`/
  `_drupal_login`/`_joomla_login` now always use a direct `requests.Session()`, even when
  `--burp-mcp-url` is configured. Routing the lab's own login through Burp was the root cause
  of two distinct real bugs this session (an `UnknownHostException` on `host.docker.internal`,
  then a regression in `http_ready()` when `_lab_host()` was made Burp-aware to fix that) for
  a fully-automated lab that never needed an external proxy in the first place. Burp MCP stays
  available for `genericverify.py`'s analyst-directed verifiers.

### Added (prior)
- **Heap-to-shell (tcache-UAF) exploit**: `autoheap.autoheap_shell` drives a menu-style
  use-after-free (new/free/edit/show, e.g. the `heapexp` sample) to a verified shell — it
  defeats glibc safe-linking without needing exact heap offsets (freeing one chunk into an
  empty tcache bin makes its fd = `mangle(NULL)` = `&chunk >> 12`, so `show` leaks the key
  directly), poisons the tcache to allocate over `free@GOT` (no-PIE / partial RELRO) and
  overwrites it with `win`, then triggers a `free` to spawn the shell. Wired into the `audit`
  backstop (runs regardless of `find_win`) and the `try_heap` agent tool, alongside the
  existing corruption-confirming `autoheap`. Runs in the `binoracle-pwn` image; degrades
  cleanly without it.
- **Dangerous-sink detection now covers statically-linked binaries**: `r2_sinks` previously
  keyed only off PLT imports, so a static binary (no imports) reported "no sinks" even when it
  calls `read`/`gets`. It now also detects compiled-in sink symbols and keeps those reached
  from USER code (`sym.vuln`, not glibc internals like `sym._IO_*`), resolving all candidates
  in a single r2 pass (no per-sink re-analysis). Keyword matching is token-delimited so `read`
  no longer matches `fgets`/`readdir`/`pread`.
- **ROP on PIE (verified by execution)**: `autopie.autopie_rop` resolves the (ASLR-off) PIE
  base in the sandbox, rebases the ELF, builds a ret2libc-`system` or execve-syscall ROP chain
  with absolute addresses and confirms a real shell via a marker — closing the ROP-on-PIE gap
  the scope table listed as not automated. Wired into the `audit` backstop cascade (ROP →
  ret2libc → format-string → ROP-PIE) and covered by a `-static-pie` practice target
  (`samples/src/ropme_pie.c`, no gift function). Runs in the `binoracle-pwn` image; degrades
  cleanly (dict with `ok=False` + note) when Docker or the image is absent.

### Fixed
- **Gift-function detection no longer false-matches substrings**: `find_win` (and the
  `r2_win` gift finder) matched the bare substring `win`, so a static binary's glibc symbol
  like `_Unwind_Resume` was taken as a `win()` gift — false-routing the audit backstop to a
  bogus ret2win instead of the correct ROP/ROP-PIE path. Keywords now match as delimited
  tokens (`win`, `shell`, `backdoor`, `flag`, `give`), so `_Unwind_Resume`/`winner` don't hit
  while `win`/`get_flag`/`give_shell` still do.
- **Agent protocol reliability**: the LLM backends now support a JSON-constrained output
  mode (Ollama `format:json`, OpenAI-compatible `response_format`), and the agent loop
  enables it for every action turn. Small local models (e.g. `qwen2.5-coder:7b`) no longer
  wrap their action in prose after a long tool result, which was the main cause of the
  "model reply was not valid protocol" nudges. Toggle with `BINORACLE_JSON_MODE=0`; prose
  layers (executive summary, per-finding enrichment, synthesis) stay free-form.
- **Anti-loop per tool**: the loop already refused byte-identical tool calls; it now also
  caps how many times the same tool may be called with *different* arguments, so a model
  can no longer burn the step budget scanning (e.g. `cyclic_offset value=0,1,2,...`).
- **`cyclic_offset` guard**: passing a small integer that was never observed in a crash now
  returns a corrective error (send the cyclic pattern with `dbg_run_input`, read the value
  that overwrote RIP/EIP, or use `try_ret2win`/autopoc) instead of a silent "not found".
- **Verdict gate recognises sandbox-verified exploits**: an exploit actually executed and
  confirmed in the sandbox (`sandbox-verified` / `sandbox-confirmed`) now counts as a proof
  source for the `verified` verdict, alongside angr/debugger. Previously a genuinely
  executed ret2win/ROP/fmt/ret2libc finding was wrongly downgraded to `grounded`.
- **Provenance banner sized to real grounding**: the answer no longer shows a scary
  "no citations" warning when a full evidence trail exists — it shows a calm note pointing to
  the grounding ledger. The hard warning now fires only when no oracle was consulted at all.
  The agent prompt also reinforces inline `[src: ...]` citation with a concrete example.
- **`fmtstr_offset` robust to a bad `word`**: a small model passing `word=false`/`0`/garbage
  used to divide by zero and fail the tool repeatedly; the pointer size now snaps to 8 (x64)
  or 4 (x86) instead of crashing.
- **Audit backstop cascades to format-string**: the deterministic shell backstop now tries
  ROP → ret2libc → **format-string** for a binary with no gift function, so a pure
  `printf(user)` target reliably ends the audit with a sandbox-verified exploit (previously
  only ret2win/ROP/ret2libc were attempted, so a format-string binary got no verified PoC).
- **Fabricated-citation detection**: `[src: ...]` tags in the model's prose that reference a
  tool the agent never ran (e.g. a hallucinated `[src: r2_strings]`) are now detected against
  the grounding ledger and flagged with a warning, so an invented citation can no longer pass
  as grounded.
- **Debugger surfaces a clear message when it cannot run the target**: an lldb debugserver /
  gdb ptrace failure (macOS codesigning/SIP, ptrace-not-permitted, non-native binary) now
  returns an actionable error pointing to the sandbox / angr, instead of a raw "Lost debug
  server connection" dump that looked like a crash.
- **Quiet pwntools**: pwntools' cosmetic WARNING noise (e.g. "Could not populate PLT: Cannot
  allocate 1GB memory to run Unicorn Engine") is pinned out of reports via a `_quiet_pwn()`
  helper called after each `from pwn import`, without hiding real errors.
- **Backstop exploits recorded as verified findings**: a sandbox-verified ROP / ret2libc /
  format-string exploit produced by the audit backstop now becomes a `verified` critical
  Finding (like ret2win already did), so the report, the findings JSON and the learned corpus
  record it consistently instead of only mentioning it in the prose.

### Added
- **Local RAG knowledge base** (`binoracle/kb/*.md` + `binoracle/rag.py`): curated
  exploitation cheat sheets (ret2win, ROP/ret2syscall, ret2libc, format-string, heap/tcache,
  PIE/leaks, mitigations, methodology, tools) indexed with a stdlib TF-IDF retriever (no
  external deps). Retrieval is grounding for the model, never a source of verdicts.
  - `binoracle kb [query]` — list cheat sheets or retrieve the most relevant snippets.
  - Wired into `primitives` (LLM narrative) and `audit` (agent system prompt) so the model
    reasons over real technique notes selected from the binary's own facts (checksec + sinks
    + gift functions), via `AgentLoop(kb_hint=...)`.
  - **Learned layer**: the `audit` hint blends the curated cheat sheets with facts binoracle
    has already VERIFIED on similar targets (`global_facts`, same arch + overlapping sinks),
    and `run_audit` now curates its verified findings back into that corpus — so retrieval
    improves on every audit (curated = reference, learned = prior verified evidence).
  - Exposed in the web dashboard (Utiles group) with a query field.
- **`binoracle tools`**: detects the installed binary-pentest toolchain (radare2/rizin,
  pyelftools, angr, pwntools, one_gadget, ROPgadget/ropper, gdb+pwndbg, lldb, ltrace/strace,
  checksec, binutils, docker) and maps each to how binoracle uses it. Also in the web UI.
- Tests: `tests/test_rag.py` (indexing, retrieval relevance, bounded context, fact queries).
- **RAG references** (`binoracle/kb/references.md`): curated index of authoritative external
  sources (ir0nstone, Practical CTF, how2heap, pwn.college, ROP Emporium, libc.rip, pwninit,
  pwntools, GTFOBins, syscall tables) plus a glibc version-notes table (tcache 2.26,
  key-check 2.29, safe-linking 2.32, hooks removed 2.34, FSOP 2.35+). Synthesized notes, not
  copied text; the file points to the originals.

### Changed
- **AI-first workflow**: the autonomous `audit` agent now has the FULL tool catalog at its
  disposal, including newly-wired `gen_shellcode` and `gen_fuzz_harness` helpers, so it
  reasons over and drives every capability itself (recon, gadgets, cyclic/offset, shellcode,
  fuzz, format-string index, reachability, and build+run+verify exploit actions) with the RAG
  as technique context. AUDIT_SYSTEM prompt rewritten to make this explicit.
- Web dashboard sidebar streamlined to be AI-centric: the autonomous audit is the primary
  entry; the manual per-technique buttons (triage/hunt/disasm/gadgets/primitives/autopwn/rop/
  shellcode/fmtstring/fuzz/cyclic/verify) were removed from the UI since the AI performs them
  itself. Result views (dashboard, report), the 2-binary `regress`, and reference (kb, tools,
  doctor) remain. The underlying commands still exist in the CLI.

## [0.1.0] - 2026-09-22

First public release. A local, oracle-grounded LLM copilot for binary reverse engineering
and exploitation.

### Added
- **Local-first core** using only the Python standard library; local LLM backends for
  Ollama and any OpenAI-compatible server (llama.cpp, LM Studio, vLLM).
- **Oracle framework** with graceful degradation:
  - `static_r2` (radare2): info, imports, functions, strings, disassembly, xrefs, dangerous
    sinks, cross-format checksec, ROP gadget search, gift-function finder, stack frames.
  - `elf_meta` (pyelftools + stdlib fallback): header, mitigations, GOT/PLT, relocations,
    symbols.
  - `symbolic_angr`: reachability proofs with concrete-input synthesis.
  - `dynamic_dbg` (lldb/gdb): run a target and observe real crashes.
  - `exploit_helpers` (pure stdlib): De Bruijn cyclic patterns, offset finding,
    format-string offset math, bad-char reference.
- **Grounded agent loop**: JSON tool-call protocol, anti-repetition guard, forced
  finalization, and end-of-run synthesis.
- **Anti-false-positive layer enforced in code**: a verdict gate (only angr/debugger proof
  allows `verified`), an evidence gate (empty/untraceable evidence is downgraded), and an
  automatic angr verification pass that promotes `grounded` findings to `verified`.
- **Workflows**: triage, vulnerability hunt, exploitation-primitive reasoner, function
  explanation, pwntools skeleton generation, patch-diffing (radiff2), automatic
  verification, and AI enrichment (professional per-finding analysis + executive summary).
- **Heap corruption confirmed by execution**: autoheap runs the target with probe
  inputs in the sandbox and confirms a real double-free / heap overflow via glibc's
  allocator abort, promoting the static heap candidates to a confirmed bug. Wired
  into autopwn, a try_heap tool and a `heap` CLI command.
- **ret2win on PIE (verified)**: resolves the PIE base in the sandbox and jumps to
  win(), confirmed by execution.
- **Format-string exploitation (verified)**: for a printf(user)-in-a-loop binary, it
  finds the format offset, overwrites printf@GOT with system and gets a real shell,
  confirmed in the sandbox. Works on PIE binaries too (the PIE base is resolved in
  the sandbox, so printf@GOT is overwritten at its real address).
- **ret2libc with leak (verified)**: leaks a libc address, computes the base and
  runs system('/bin/sh'), confirming a real shell in an isolated sandbox (pwntools
  image, ASLR off). Covers dynamic NX+ASLR binaries. Alongside ret2win and static
  ROP/ret2syscall, four exploit classes are now verified by execution (ret2win, static ROP, ret2libc, format-string).
- **Exploitation builders (pwntools)**: `rop` (ret2libc / execve syscall chain builder),
  `shellcode` (execve /bin/sh, with a precompiled fallback when no cross-assembler is
  present), `fmtstring` (format-string leak/write helper for infoleak), and `fuzz`
  (libFuzzer harness / AFL command generator).
- **Deeper static analysis**: modern hardening detection (FORTIFY, ASan, CFI, SafeStack,
  UBSan), C++/vtable detection, and heap attack surface (UAF / double-free candidates).
- **`analyze` one-shot**: give it a `.c`/`.cpp` source (it compiles) or a binary, and it
  runs the full pipeline (triage -> hunt -> angr verification -> AI report -> HTML).
- **`serve` web dashboard** (stdlib http.server, localhost only): metric charts (severity
  donut, exploitability gauge, KPI cards), a concrete mitigation grid, every command
  runnable from the browser (including ROP chains), and binary/source file upload.
- **CLI**: doctor, triage, hunt, ask, chat, report, primitives, gadgets, cyclic,
  exploit-skeleton, explain, diff, verify, view.
- **Interactive HTML report**: self-contained, bilingual (ES/EN toggle), light/dark toggle,
  KPI dashboard, severity distribution, mitigation risk panel, filterable findings,
  attack surface and full evidence trail.
- **Bilingual output** controlled by `BINORACLE_LANG` (default `es`).
- **Format coverage**: ELF, PE/.exe and Mach-O for static analysis and checksec; angr for
  ELF and PE.
- **Practice corpus** (`samples/`): reproducible ELF (ret2win, format-string, ret2libc,
  stripped) and Windows PE targets built via Docker.
- Test suite, `Makefile`, and GitHub Actions CI (Python 3.10-3.12).

### Known limitations
- `angr_reachable` on Windows PE is limited by the mingw C runtime; it reports "not proven"
  rather than a false positive.
- Dynamic execution requires a host that can run the target (Linux ELF on Linux, Windows
  .exe under Windows/wine, Mach-O on macOS).

[0.1.0]: https://example.com/binoracle/releases/tag/v0.1.0
