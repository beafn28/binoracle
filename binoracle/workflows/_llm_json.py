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
from typing import Optional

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
