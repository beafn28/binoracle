"""Shared helper for parsing JSON out of a local LLM's chat() reply.

Originally this lived as a private function (`_strip_json_fences`) inside `cve_agent.py`.
Promoted here because other workflow modules need the exact same robustness and must NOT
reimplement a second, slightly-different version of it (that's how these bugs happen in the
first place -- see the call-site fix commits that reference this module). Some of those
modules (`exploit_dev.py`, `autofuzz.py`) are themselves imported *from* `cve_agent.py`
(lazily, inside function bodies) to keep the dependency graph acyclic -- `cve_agent.py` ->
`exploit_dev.py`/`autofuzz.py` -> back to `cve_agent.py` would be a real cycle if those two
imported the helper from `cve_agent.py` instead. A tiny leaf module with no workflow imports
of its own (the same pattern already used by `_sandbox.py`, `_binfacts.py`, `_artifact.py`)
sidesteps that entirely: every workflow module can import from here with no ordering risk.

Confirmed in production against Ollama/qwen2.5-coder (7b/14b), the project's default local
backend: even with json_mode=True (Ollama `format=json` / OpenAI `response_format`), a small
model still sometimes:
  (i)   wraps the JSON in a ```json ... ``` markdown code fence,
  (ii)  wraps it in a bare ``` ... ``` fence with no language tag,
  (iii) prepends prose before the JSON ("Here is the JSON:\n{...}"),
  (iv)  appends prose after the JSON ("{...}\nLet me know if you need anything else.").
A bare `json.loads(raw)` raises `json.JSONDecodeError` on all four, which upstream callers
typically catch with a broad `except Exception: return None` -- so the bug doesn't crash
anything, it just silently discards a perfectly good answer and degrades to "the LLM said
nothing useful", which is wrong and very hard to notice without comparing against the raw
model output.
"""
from __future__ import annotations

import json
import re
from typing import Any, Optional

# Matches a single markdown code fence ```<optional lang tag>\n ... ``` and captures its
# body. Non-greedy so a reply with multiple fences (rare, but seen) only captures up to the
# FIRST closing ``` rather than swallowing everything in between.
_FENCE_RE = re.compile(r"```[a-zA-Z0-9_+-]*[ \t]*\n?(.*?)```", re.DOTALL)


def _extract_balanced_json(s: str) -> Optional[str]:
    """Finds the first balanced top-level JSON value ({...} or [...]) anywhere in `s`,
    skipping any leading prose and ignoring anything after it, while correctly ignoring
    brace/bracket characters that occur inside JSON string literals (so a payload string like
    "{\\"a\\": \\"}\\"}" doesn't close the match early).

    Depth is tracked using only the FIRST bracket's own matching pair -- an object's closing
    is always '}' regardless of any arrays nested inside it, and vice versa for an array's
    ']' regardless of objects nested inside it -- so this handles either a top-level object or
    a top-level array without needing a full type-aware bracket stack.

    Returns the matched substring, or None if no balanced value starts anywhere in `s`.
    """
    open_ch: Optional[str] = None
    close_ch: Optional[str] = None
    depth = 0
    start: Optional[int] = None
    in_str = False
    esc = False
    for i, ch in enumerate(s):
        if start is None:
            if ch == "{":
                open_ch, close_ch, start, depth = "{", "}", i, 1
            elif ch == "[":
                open_ch, close_ch, start, depth = "[", "]", i, 1
            continue
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return s[start:i + 1]
    return None


def strip_json_fences(raw: str) -> str:
    """Robustens parsing of whatever text a local LLM returned, against the four patterns
    documented at module level. Tries, in order:

      1. the text as-is -- if it already parses as JSON, nothing to do (the common case with
         a model that honors json_mode cleanly).
      2. the body of a ```<lang>? ... ``` markdown fence, if present anywhere in the text
         (handles (i) and (ii); `re.search` finds it regardless of leading prose before the
         fence, handling (iii) too in that case).
      3. inside that fence body, if it's not immediately valid JSON either (e.g. the model
         ALSO added a line of prose inside the fence), the first balanced top-level JSON
         value found inside it.
      4. if there was no fence at all, the first balanced top-level JSON value anywhere in
         the raw text -- handles bare leading/trailing prose with no fence (iii)+(iv).

    Never raises; if nothing recognizable as JSON is found, returns the input unchanged so
    the caller's own `json.loads` fails exactly as it would have before and degrades honestly
    (never fabricates a value).
    """
    s = (raw or "").strip()
    if not s:
        return s
    try:
        json.loads(s)
        return s  # already valid JSON as-is -- don't touch it
    except Exception:
        pass
    m = _FENCE_RE.search(s)
    if m:
        fenced = m.group(1).strip()
        if fenced:
            try:
                json.loads(fenced)
                return fenced
            except Exception:
                extracted = _extract_balanced_json(fenced)
                if extracted is not None:
                    return extracted
    extracted = _extract_balanced_json(s)
    if extracted is not None:
        return extracted
    return s  # nothing recognizable -- leave as-is so json.loads fails and callers degrade honestly


# ── Bounded repair round-trip for GENUINELY malformed JSON ──────────────────────────────
#
# strip_json_fences() (above) only fixes WRAPPING problems: markdown fences and surrounding
# prose around an otherwise well-formed JSON value. It does nothing for a reply that is
# malformed JSON even once unwrapped -- a trailing comma, an unescaped quote inside a string
# value, a response truncated mid-object by a token/timeout limit, duplicate keys from a
# confused model. Audited on 2026-12-11: every json.loads(strip_json_fences(raw)) call site in
# cve_agent.py/auto_chain.py/autofuzz.py/exploit_dev.py catches that failure with a broad
# `except Exception` and falls back to None/{} -- discarding a reply that, in practice, usually
# got the CONTENT right and only the JSON syntax wrong. A 7B/14B local model is good at fixing
# its own syntax mistake when told exactly what json.loads() complained about (this is the same
# "ask the model to repair its own malformed output" technique used by structured-output
# libraries like `instructor`/`outlines`), so discarding the reply outright wastes a real,
# mostly-correct answer instead of spending one more cheap local call to recover it.
#
# parse_llm_json() is the opt-in upgrade: callers that pass nothing but `raw` get EXACTLY
# today's behavior (strip fences, parse, return None on failure -- no new round-trip, no
# behavior change). Callers that also pass `llm` and `original_messages` get one extra,
# strictly bounded repair attempt before giving up. Not wired into every call site that uses
# strip_json_fences() -- see the campaign report dated 2026-12-11 for which ones were judged
# high-value enough (a malformed-but-mostly-correct reply there actually hurts investigation
# outcomes: the main vulnerability hypothesis, the pre-attempt approval gate that decides
# whether a Docker lab even launches, grounded endpoint/parameter extraction from real source,
# and the post-failure re-hypothesis that feeds the next retry) versus low-stakes/best-effort
# enrichment where a silent None is already fine and a repair round-trip would just spend local
# model time for no real benefit.
def parse_llm_json(
    raw: str,
    *,
    llm: Any = None,
    original_messages: Any = None,
    max_repairs: int = 1,
    chat_kwargs: Optional[dict] = None,
) -> Any:
    """Parses a local LLM's chat() reply as JSON, same as
    `json.loads(strip_json_fences(raw))`, but with ONE bounded, OPT-IN repair round-trip when
    the reply is genuinely malformed (not just fence-wrapped) and the caller supplied enough
    context to ask the model to fix it.

    Without `llm`/`original_messages`, this is a drop-in, behavior-identical replacement for
    `json.loads(strip_json_fences(raw))` wrapped in a try/except: never raises, returns None
    on any parse failure exactly like the callers' own `except Exception: return None/{}` do
    today.

    With `llm` (an `..llm.base.LLMBackend`-shaped object with `.available()`/`.chat()`) AND
    `original_messages` (the exact `List[Message]` already sent to get `raw`) also supplied:
    on a genuine `json.JSONDecodeError` (never on a network/backend error -- that's a different
    failure and retrying it wastes a call for no reason), sends exactly ONE follow-up message
    appended to `original_messages` -- "Your previous response was not valid JSON (error:
    <the real JSONDecodeError message>). Return ONLY the corrected, valid JSON object/array,
    nothing else." -- and tries parsing THAT reply (also through `strip_json_fences()`). If
    that also fails, or the backend isn't available, or anything else goes wrong building/
    sending the repair request, returns None exactly as the no-repair path would.

    `max_repairs` exists only so a call site can opt OUT (pass 0) while still passing `llm`/
    `original_messages` for some other reason; it is clamped to at most 1 regardless of what's
    passed in -- this is NOT a configurable retry budget. Never loop more than once: a local
    Ollama call is not free, and an unbounded "ask it to fix itself" loop against a model that
    keeps getting it wrong would quietly burn the investigation's time/token budget for no
    guaranteed gain.
    """
    cleaned = strip_json_fences(raw)
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError as exc:
        parse_error = exc
    except Exception:
        return None

    repairs_allowed = 1 if (max_repairs and max_repairs >= 1) else 0
    if repairs_allowed < 1 or llm is None or not original_messages:
        return None
    try:
        if not getattr(llm, "available", lambda: False)():
            return None
    except Exception:
        return None

    try:
        from ..llm.base import Message  # leaf import, no cycle (see module docstring)
    except Exception:
        return None

    repair_prompt = (
        "Your previous response was not valid JSON (error: "
        f"{parse_error}). Return ONLY the corrected, valid JSON object/array, "
        "nothing else -- no markdown fences, no prose before or after."
    )
    try:
        repair_messages = list(original_messages) + [Message("user", repair_prompt)]
        kwargs = dict(chat_kwargs or {})
        kwargs.setdefault("json_mode", True)
        repaired_raw = llm.chat(repair_messages, **kwargs)
    except Exception:
        return None

    try:
        return json.loads(strip_json_fences(repaired_raw))
    except Exception:
        return None
