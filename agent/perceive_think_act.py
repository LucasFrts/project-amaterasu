"""Perceive-think-act loop (Track 1): capture, analyze, act, and run_loop.

`_capture` snapshots what the browser currently shows: URL, DOM text, and a
tail of recent network activity. It fails safe in the same style as
lightpanda_probe.py: each backend call has its own try/except and degrades to
an empty value, and nothing is ever raised into the caller.

`_analyze` is the single LLM judgment call: given a `Capture` + the hunt goal
+ a bounded tail of prior-step history, it asks the model for exactly one
next `Decision` as fenced JSON (same "ONE action as JSON, nothing else"
convention as `copilot.decide_action` — see that function for the style
model). Any provider exception, unparseable reply, or a reply missing a
required field degrades to a clean stop `Decision`; nothing is ever raised
into the caller.
"""
from __future__ import annotations

import json
import random
import re
import time
from urllib.parse import urljoin, urlsplit
from dataclasses import dataclass, field

from amaterasu.agent.browser_backend import get_browser_backend
from amaterasu.agent.config import MODEL_CHEAP
from amaterasu.agent.crawl import normalize_path
from amaterasu.agent.dispatch import extract_json
from amaterasu.agent.targeturl import target_url


@dataclass
class Capture:
    url: str
    dom: str
    network_tail: list[dict]
    step_index: int


def _coerce_dom_text(raw) -> str:
    """Coerce a backend's `snapshot_dom()` result into text at the SINGLE capture
    boundary, so every downstream consumer (`_trim_dom`/`_dom_chunks`/
    `_find_submit_target`/`_dom_has_form`, all of which do `dom.split(...)`) is
    safe without sprinkling isinstance guards.

    The real backends return the RAW result of an MCP tool call
    (`self._live.call("take_snapshot", {})` /
    `self._session.call("agent_browser_snapshot", {})`), which is frequently
    structured JSON (a dict/list), not a str. A dict/list reaching `.split` is an
    `AttributeError` that silently kills the explore step.

    Rendering rules (generic — NO framework/juice-shop specifics):
      * `str`   -> unchanged.
      * `None`  -> "".
      * dict/list shaped like an MCP content envelope
        (`{"content":[{"type":"text","text":...}]}` or a bare list of such text
        parts) -> join the `text` fields, so the interactive-node markers
        downstream code scans for (uid/href/<input/<button/ref/role/...) survive.
      * any other dict/list -> `json.dumps(..., ensure_ascii=False)`.
      * anything else / any failure -> `str(raw)` last resort.
    Never raises."""
    if isinstance(raw, str):
        return raw
    if raw is None:
        return ""
    try:
        parts = _mcp_text_parts(raw)
        if parts is not None:
            return "\n".join(parts)
        if isinstance(raw, (dict, list)):
            return json.dumps(raw, ensure_ascii=False)
        return str(raw)
    except Exception:
        try:
            return str(raw)
        except Exception:
            return ""


def _mcp_text_parts(raw):
    """If `raw` looks like an MCP content envelope, return its ordered list of
    `text` strings; otherwise None. Accepts `{"content":[{"type":"text",
    "text":...}, ...]}` and a bare list of `{"type":"text","text":...}` parts.
    A part missing a string `text` is skipped. Returns None (not []) when the
    shape does not match, so the caller can fall back to a json dump."""
    content = raw.get("content") if isinstance(raw, dict) else raw
    if not isinstance(content, list):
        return None
    texts = []
    matched = False
    for part in content:
        if isinstance(part, dict) and part.get("type") == "text":
            matched = True
            t = part.get("text")
            if isinstance(t, str):
                texts.append(t)
    return texts if matched else None


def _capture(backend, *, step_index: int, since=None) -> Capture:
    try:
        url = backend.current_url()
    except Exception:
        url = ""
    try:
        dom = _coerce_dom_text(backend.snapshot_dom())
    except Exception:
        dom = ""
    try:
        network_tail = backend.observe_network(since=since)
    except Exception:
        network_tail = []
    return Capture(url=url, dom=dom, network_tail=network_tail, step_index=step_index)


_ACTIONS = ("click", "type", "navigate", "submit", "wait", "stop")
_HISTORY_TAIL = 8
# Write methods whose observed network rows are offered to an optional
# `on_request` capture hook (IIV body capture rides this — see explore_bot).
_WRITE_METHODS = ("POST", "PUT", "PATCH")


# Sentinel rationales of the clean-stop Decisions `_analyze` returns when it
# DEGRADES (provider failure / bad reply). `_analyze` itself uses these
# constants, so the set below cannot drift from what it actually returns.
_R_PROVIDER_ERROR = "provider-error"
_R_UNPARSEABLE = "unparseable reply"
_R_MISSING_FIELD = "invalid decision: missing required field"
_R_INVALID_ACTION = "invalid action"
_DEGRADED_STOP_RATIONALES = frozenset({
    _R_PROVIDER_ERROR, _R_UNPARSEABLE, _R_MISSING_FIELD, _R_INVALID_ACTION})


# How much of the raw provider reply to retain on a DEGRADED Decision, so a
# later debugger can see WHAT the model actually returned instead of guessing.
# Bounded + whitespace-collapsed — never an unbounded blob (see `_raw_reply_tail`).
_RAW_REPLY_TAIL_CAP = 300

# Prompt budget for the rendered DOM fed to `_analyze`. Juice-shop-class SPAs
# render tens of KB of DOM; handing all of it to a one-shot flash-tier model
# truncates/empties the reply (the dominant IIV body-capture blocker). Bounded
# generically to this many chars (keep head + interactive nodes — see
# `_trim_dom`); tunable per call via the `dom_budget` param. Default ~10 KB.
_DOM_PROMPT_BUDGET = 10000
# Per-chunk cap when the DOM is minified onto one huge line: isolate each tag so
# an interactive node near the end of a long line still survives the trim.
_CHUNK_CAP = 400
# Generic (not framework-specific) interactive-node markers — the bot's whole
# job is to click/type/submit, so these are the DOM parts worth keeping.
_INTERACTIVE_MARKERS = (
    "uid", "href", "<input", "<button", "<form", "<a ", "<select",
    "<textarea", "<label", "<option", "[ref", "role=\"button\"",
    "role='button'", "onclick", "contenteditable", "type=\"submit\"", "name=",
)

# Generic (framework-agnostic) markers of a FILLABLE/SUBMITTABLE form on the
# current screen. Used two ways: (1) `_analyze` injects a "fill-then-submit, do
# not navigate away" steer when one is present, and (2) `run_loop`'s stop-floor
# only pushes the bot toward a `submit` when a form is actually on-screen (so a
# formless dead end still stops honestly instead of being nudged forever). Kept
# deliberately generic — any SPA/any framework — never a juice-shop/Angular
# selector (see memory feedback_generic_over_juiceshop).
_FORM_MARKERS = (
    "<input", "<textarea", "<select", "<form", "type=\"submit\"",
    "type='submit'", "role=\"textbox\"", "role='textbox'", "contenteditable",
)


def _dom_has_form(dom) -> bool:
    """True when the captured DOM shows a fillable/submittable form element
    (input/textarea/select/form/submit-button/contenteditable), generically.
    Runs on the FULL captured DOM, not the trimmed prompt slice, so detection
    never depends on what survived `_trim_dom`."""
    if not isinstance(dom, str) or not dom:
        return False
    low = dom.lower()
    return any(m in low for m in _FORM_MARKERS)


# Generic (framework-agnostic) markers of a SUBMIT CONTROL in the captured DOM
# -- a real submit button, a submit-typed input, or an element with the button
# role. `_find_submit_target` uses these to pick the handle the deterministic
# forced-submit clicks. Never a juice-shop/Angular selector (memory
# feedback_generic_over_juiceshop).
_SUBMIT_CONTROL_MARKERS = (
    "type=\"submit\"", "type='submit'", "<button", "</button",
    "role=\"button\"", "role='button'",
)


def _find_submit_target(dom):
    """Best-effort, generic scan of the captured DOM for a submit control's
    handle (uid/ref), so the deterministic forced-submit clicks the FORM'S
    SUBMIT BUTTON rather than the text field the bot just filled.

    Each DOM line is examined tag-by-tag (so an `<input>` and a neighbouring
    `<button type=submit>` on the same minified line are isolated -- the input's
    uid is never mistaken for the button's), while a line with no tags (an
    accessibility-tree node such as `button "Save" uid=b7`) is examined whole.
    The FIRST element carrying a submit marker AND a uid/ref token wins. Returns
    None when no submittable control can be identified -- the caller then falls
    back to the last-typed field's own target, so a `submit` is always still
    dispatched. Framework-agnostic; never raises."""
    if not isinstance(dom, str) or not dom:
        return None
    for line in dom.split("\n"):
        parts = re.split(r"(<[^<>]+>)", line) if "<" in line else [line]
        for part in parts:
            if not part:
                continue
            low = part.lower()
            if not any(m in low for m in _SUBMIT_CONTROL_MARKERS):
                continue
            for pat in (r'uid="([^"]+)"', r"uid='([^']+)'", r'uid=([^\s>"\']+)',
                        r'\[ref=([^\]]+)\]', r'\bref="([^"]+)"', r"\bref='([^']+)'"):
                m = re.search(pat, part, re.I)
                if m:
                    return m.group(1)
    return None


# Decisions that LEAVE a form (abandon it without submitting). When a field has
# been filled but not yet submitted, run_loop deterministically fires one
# `submit` of that form before honoring any of these (IIV body-capture lever 3).
_FORCE_SUBMIT_BEFORE = ("navigate", "wait", "stop")
_FORCED_SUBMIT_RATIONALE = (
    "forced-submit: deterministic submit of a filled-but-unsubmitted form")


def _raw_reply_tail(text) -> str | None:
    """A bounded, single-line snapshot of the raw provider reply, for degraded-
    step telemetry. Never unbounded: whitespace is collapsed and the body is
    capped at `_RAW_REPLY_TAIL_CAP` chars, with the ORIGINAL total length
    prefixed so a debugger can tell an empty reply from a truncated one.
    Returns None for a non-string (e.g. the provider-error path, where no reply
    text exists)."""
    if not isinstance(text, str):
        return None
    collapsed = " ".join(text.split())
    return f"len={len(text)} tail={collapsed[:_RAW_REPLY_TAIL_CAP]!r}"


def _dom_chunks(dom: str) -> list[str]:
    """Split a DOM snapshot into trim candidates. Newline-structured snapshots
    (accessibility trees) split on lines; a minified HTML line longer than
    `_CHUNK_CAP` is further split so each `<tag ...>` is isolated as its own
    chunk (otherwise an interactive node buried in a huge single line could
    never be kept)."""
    chunks: list[str] = []
    for line in dom.split("\n"):
        if len(line) <= _CHUNK_CAP:
            chunks.append(line)
        else:
            chunks.extend(p for p in re.split(r"(<[^<>]+>)", line) if p)
    return chunks


def _trim_dom(dom: str, budget: int = _DOM_PROMPT_BUDGET) -> str:
    """Bound the DOM fed to the model to `budget` chars, deterministically and
    generically (no framework-specific selectors). A DOM already within budget
    is returned UNTOUCHED. Otherwise keep a head slice (context) plus the
    interactive nodes (elements carrying a uid/selector/form/input/button/
    a[href]) from the remainder, up to the budget — so the bot still gets real
    uids/selectors to act on. Guaranteed to return <= `budget` chars."""
    if not isinstance(dom, str) or budget <= 0 or len(dom) <= budget:
        return dom
    head_budget = budget // 2
    head = dom[:head_budget]
    note = "\n<!-- dom-trimmed: head + interactive nodes kept -->\n"
    used = len(head) + len(note)
    kept: list[str] = []
    seen: set[str] = set()
    for chunk in _dom_chunks(dom[head_budget:]):
        low = chunk.lower()
        if not any(m in low for m in _INTERACTIVE_MARKERS):
            continue
        c = chunk if len(chunk) <= _CHUNK_CAP else chunk[:_CHUNK_CAP]
        if c in seen:
            continue
        if used + len(c) + 1 > budget:
            break
        seen.add(c)
        kept.append(c)
        used += len(c) + 1
    return head + note + "\n".join(kept)


@dataclass
class Decision:
    action: str
    target: str | None
    value: str | None
    rationale: str
    confidence: float
    new_knowledge: list[str]
    # On a DEGRADED Decision (rationale in `_DEGRADED_STOP_RATIONALES`), a
    # bounded tail of the raw provider reply (`_raw_reply_tail`); None on a
    # cleanly-parsed Decision and on the provider-error path.
    raw_reply_tail: str | None = None


# ---------------------------------------------------------------------------
# Tolerant JSON extraction for the explore `_analyze` reply.
#
# Live evidence (a `raw_reply_tail`-instrumented eval run) showed DeepSeek-flash
# returning a CORRECT, actionable decision that was NOT valid JSON — the sole
# defect being an UNQUOTED string value, e.g.:
#     { "action":"type", "target":"input[name='name']", "value":Test User One, ...
# The shared, strict `extract_json` (pure `json.loads`) rejects this, the model
# re-makes the same class of quoting error on retry, and the explore bot
# degrade-stops at iteration 0 → 0 POST bodies captured → the IIV battery is
# starved. The repair below is SCOPED TO THE EXPLORE LOOP (it is not wired into
# the shared `extract_json` used by the main hunt's `run_agent`, so hunt/promote
# behavior is unchanged). It is pure text→JSON repair: it NEVER evals/executes
# the reply, and the repaired dict still goes through `_analyze`'s existing
# field/action validation, so a bad repair just degrades as before — it can
# never synthesize an unsafe action.
#
# Malformations repaired (deterministic, dependency-free, stdlib only):
#   * an UNQUOTED scalar string value after `"key":` (spaces, no quotes) → quoted
#   * single-quote-delimited strings → double-quoted (JSON requires double)
#   * trailing commas before `}`/`]`
#   * a TRUNCATED / cut-off object (reply ran out mid-value): the fields that DID
#     parse are salvaged by closing the object at the last complete key/value
#     pair — so action/target/value (the fields that matter for acting) survive a
#     tail that got cut.


def _rebuild_json_scalars(s: str) -> str:
    """Rewrite `s` so single-quoted strings become double-quoted and any UNQUOTED
    scalar string value after a `:` is wrapped in double quotes. Numbers / true /
    false / null are left bare. Double-quoted strings (and single quotes nested
    INSIDE them, e.g. `input[name='name']`) are copied verbatim. Pure string
    transform — no parsing, no eval."""
    out: list[str] = []
    i = 0
    n = len(s)
    expect_value = False  # True right after a structural ':'
    while i < n:
        c = s[i]
        if c == '"':
            # Copy a double-quoted string verbatim, honoring backslash escapes.
            j = i + 1
            buf = ['"']
            while j < n:
                if s[j] == '\\' and j + 1 < n:
                    buf.append(s[j:j + 2]); j += 2; continue
                buf.append(s[j])
                if s[j] == '"':
                    j += 1; break
                j += 1
            out.append(''.join(buf)); i = j; expect_value = False; continue
        if c == "'":
            # Single-quoted string → double-quoted (escape inner double quotes).
            j = i + 1
            inner: list[str] = []
            while j < n:
                if s[j] == '\\' and j + 1 < n:
                    inner.append(s[j:j + 2]); j += 2; continue
                if s[j] == "'":
                    j += 1; break
                inner.append(s[j]); j += 1
            text = ''.join(inner).replace('"', '\\"')
            out.append('"' + text + '"'); i = j; expect_value = False; continue
        if c == ':':
            out.append(c); i += 1; expect_value = True; continue
        if c == ',':
            out.append(c); i += 1; expect_value = False; continue
        if c in ' \t\r\n':
            out.append(c); i += 1; continue  # whitespace keeps expect_value as-is
        if c in '{[}]':
            out.append(c); i += 1; expect_value = False; continue
        if expect_value:
            # A value that is not a string/object/array: read the raw token up to
            # the next top-level `,`/`}`/`]`. Keep it bare if it is a JSON scalar
            # (number/true/false/null); otherwise it is an unquoted string → quote.
            j = i
            depth = 0
            while j < n:
                cj = s[j]
                if depth == 0 and cj in ',}]':
                    break
                if cj in '{[':
                    depth += 1
                elif cj in '}]':
                    depth -= 1
                j += 1
            raw = s[i:j].strip()
            if _is_json_scalar(raw):
                out.append(raw)
            else:
                out.append('"' + raw.replace('\\', '\\\\').replace('"', '\\"') + '"')
            i = j; expect_value = False; continue
        out.append(c); i += 1  # stray char outside a value position: copy as-is
    return ''.join(out)


def _is_json_scalar(raw: str) -> bool:
    """True if `raw` is a bare JSON scalar (number / true / false / null) that
    must NOT be wrapped in quotes."""
    if raw in ("true", "false", "null"):
        return True
    try:
        float(raw)
        return True
    except (ValueError, TypeError):
        return False


def _strip_trailing_commas(s: str) -> str:
    return re.sub(r",(\s*[}\]])", r"\1", s)


def _balanced_object_prefix(s: str) -> str | None:
    """The substring from the first `{` through its matching `}` (ignoring braces
    inside strings), or None if the object is never closed (truncated)."""
    start = s.find('{')
    if start == -1:
        return None
    depth = 0; in_str = False; esc = False
    for idx in range(start, len(s)):
        c = s[idx]
        if in_str:
            if esc:
                esc = False
            elif c == '\\':
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return s[start:idx + 1]
    return None


def _truncation_candidates(s: str):
    """For a `{...` that never closes (truncated reply), yield closeable prefixes:
    cut at each top-level comma (latest first) and append `}`, salvaging every
    complete key/value pair that landed before the cut-off field."""
    depth = 0; in_str = False; esc = False
    cuts: list[int] = []
    for idx, c in enumerate(s):
        if in_str:
            if esc:
                esc = False
            elif c == '\\':
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c in '{[':
            depth += 1
        elif c in '}]':
            depth -= 1
        elif c == ',' and depth == 1:
            cuts.append(idx)
    for idx in reversed(cuts):
        yield s[:idx] + '}'


def _repair_and_load(text: str) -> dict | None:
    """Deterministically repair a near-valid object reply into a dict, or None.
    Repairs unquoted scalar string values, single quotes, trailing commas, and a
    truncated tail (see module note above). Returns None for genuinely garbage
    with no recoverable object — so tolerance never masks a real failure."""
    if not isinstance(text, str):
        return None
    start = text.find('{')
    if start == -1:
        return None
    rebuilt = _rebuild_json_scalars(text[start:])
    candidates: list[str] = []
    seen: set[str] = set()

    def _add(c: str):
        c = c.strip()
        if c and c not in seen:
            seen.add(c)
            candidates.append(c)

    bp = _balanced_object_prefix(rebuilt)
    for base in ([bp] if bp else []) + [rebuilt]:
        _add(base)
        _add(_strip_trailing_commas(base))
    for t in _truncation_candidates(rebuilt):
        _add(t)
        _add(_strip_trailing_commas(t))
    for cand in candidates:
        try:
            obj = json.loads(cand)
        except Exception:
            continue
        if isinstance(obj, dict):
            return obj
    return None


def _tolerant_extract_json(text):
    """Explore-scoped JSON extraction: strict `extract_json` first; on failure,
    a deterministic repair pass (`_repair_and_load`). Returns the strict result
    when it is a dict (unchanged behavior for valid replies), the repaired dict
    when a near-valid reply could be salvaged, else the strict result (None /
    non-dict) so the caller degrades exactly as before."""
    strict = extract_json(text)
    if isinstance(strict, dict):
        return strict
    repaired = _repair_and_load(text)
    if repaired is not None:
        return repaired
    return strict


def _analyze(capture: Capture, *, goal: str, history: list[dict], provider, model: str,
             in_scope_hint: str | None = None,
             dom_budget: int = _DOM_PROMPT_BUDGET) -> Decision:
    tail = (history or [])[-_HISTORY_TAIL:]
    scope_line = (f"IN SCOPE: {in_scope_hint}. Only navigate to URLs on this host; "
                  "never navigate off it.\n\n" if in_scope_hint else "")
    # Per-screen bias (IIV body-capture lever 2): when a fillable form is on the
    # current screen, the correct next move is almost always to fill a field and
    # submit it -- NOT to navigate away. A submit is what fires the POST/PUT the
    # IIV battery needs a body from, so steer the model hard toward it here.
    form_line = (
        "A FORM or input field is PRESENT on this screen. Unless you have already "
        "submitted it, the correct next move is to `type` a plausible, realistic "
        "value into a visible input field on this screen (set target to that "
        "field's uid or selector) and then `submit` the form (or click its submit "
        "button) -- do NOT navigate away from a fillable form before submitting "
        "it.\n\n" if _dom_has_form(capture.dom) else "")
    prompt = (
        "You are hunting one goal in a web application, one step at a time. "
        "Return ONE next decision as JSON, nothing else. Schema: "
        '{"action":"click|type|navigate|submit|wait|stop", '
        '"target":"<uid or selector, if applicable>", '
        '"value":"<text to type/submit, if applicable>", '
        '"rationale":"<one line>", "confidence":<0.0-1.0>, '
        '"new_knowledge":["<fact learned this step, if any>"]}. '
        'Use "stop" when the goal is met or you are stuck. '
        "Return a SINGLE strict JSON object and nothing else -- no prose, no "
        "code fence, no text before or after it. EVERY string value MUST be "
        'wrapped in double quotes (e.g. "value":"Test User One", never '
        '"value":Test User One). '
        "Choosing to navigate to an adjacent or intermediate in-scope screen "
        "instead of the most direct path toward the goal is a legitimate "
        "decision, not a failure to find the shortest route -- non-linear "
        "navigation is a valid option when it helps you learn the app or "
        "reach the goal another way.\n\n"
        f"{scope_line}"
        f"{form_line}"
        f"GOAL: {goal}\n\n"
        f"CURRENT URL: {capture.url}\n\n"
        f"CURRENT DOM:\n{_trim_dom(capture.dom, dom_budget)}\n\n"
        f"RECENT HISTORY (last {_HISTORY_TAIL} steps):\n{tail}\n"
    )
    try:
        text = provider.complete(prompt, model=model or "", max_turns=1,
                                 timeout=120, tools_on=False)
        decision = _tolerant_extract_json(text)
    except Exception:
        return Decision(action="stop", target=None, value=None,
                        rationale=_R_PROVIDER_ERROR, confidence=0.0,
                        new_knowledge=[], raw_reply_tail=None)
    reply_tail = _raw_reply_tail(text)
    if not isinstance(decision, dict):
        return Decision(action="stop", target=None, value=None,
                        rationale=_R_UNPARSEABLE, confidence=0.0,
                        new_knowledge=[], raw_reply_tail=reply_tail)
    if ("action" not in decision or "rationale" not in decision
            or "confidence" not in decision):
        return Decision(action="stop", target=None, value=None,
                        rationale=_R_MISSING_FIELD,
                        confidence=0.0, new_knowledge=[], raw_reply_tail=reply_tail)
    if decision.get("action") not in _ACTIONS:
        return Decision(action="stop", target=None, value=None,
                        rationale=_R_INVALID_ACTION, confidence=0.0,
                        new_knowledge=[], raw_reply_tail=reply_tail)
    return Decision(
        action=decision["action"],
        target=decision.get("target"),
        value=decision.get("value"),
        rationale=decision["rationale"],
        confidence=decision["confidence"],
        new_knowledge=decision.get("new_knowledge") or [],
    )


def _analyze_with_retry(capture: Capture, *, goal: str, history: list[dict],
                        provider, model: str, in_scope_hint: str | None,
                        attempts: int, on_attempt=None,
                        dom_budget: int = _DOM_PROMPT_BUDGET) -> Decision:
    """`_analyze` with a BOUNDED in-iteration retry on a degraded reply.

    A single malformed/unparseable `_analyze` reply (DeepSeek-flash returning
    junk JSON on the first call of an iteration) is transient LLM noise, not a
    provider outage -- honoring its degraded `stop` makes the bot never act
    (the dominant IIV body-capture blocker). So we re-ask up to `attempts`
    TOTAL times whenever the Decision came back degraded (rationale in
    `_DEGRADED_STOP_RATIONALES`: provider-error / unparseable / missing-field /
    invalid-action), and return the first clean Decision.

    A Decision that parsed cleanly -- INCLUDING a legitimate `stop` -- is never
    retried (its rationale is model text, not a degraded sentinel), so a real
    model give-up still ends the loop at once. If every attempt degrades (a
    genuine outage), the last degraded Decision is returned and the caller
    honors its stop: bounded attempts, no hang, no unbounded token burn.

    `on_attempt()` is called once per `_analyze` call so the caller can account
    each attempt's cost."""
    decision = None
    for _ in range(max(1, attempts)):
        decision = _analyze(capture, goal=goal, history=history,
                            provider=provider, model=model,
                            in_scope_hint=in_scope_hint, dom_budget=dom_budget)
        if on_attempt is not None:
            on_attempt()
        if decision.rationale not in _DEGRADED_STOP_RATIONALES:
            return decision
    return decision


# ---------------------------------------------------------------------------
# Act stage: scope gate, timing jitter, wander tracking, rate/cooldown.
#
# Every action the hunter decides to take is funneled through `_act`, which
# enforces three deterministic safety layers before any backend call:
#   1. scope gate — a navigate/submit whose target resolves off-scope is
#      refused outright, never touching the backend (fail-closed: a gate
#      that raises is treated as a refusal, never as an accidental allow).
#   2. timing jitter — `_act` calls `jitter_fn()` to get a human-plausible
#      delay in seconds, then itself does `time.sleep(...)` on it before
#      dispatching, so every executed action actually pauses first instead
#      of looking machine-paced. `jitter_fn` (e.g. `default_jitter`) is a
#      pure function returning seconds; it never sleeps itself — `_act` is
#      the single place that owns the real `time.sleep` call.
#   3. rate tracker — a per-endpoint hit counter (K_HAMMER hits per
#      T_HAMMER-second window) refuses to hammer the same normalized
#      endpoint, independent of scope.
#
# "wait"/"stop" are deliberate no-ops: no backend call, acted=False, and
# blocked_reason=None (None means "nothing to do", distinct from an actual
# refusal, which always names a reason string).
# ---------------------------------------------------------------------------

K_HAMMER = 3
T_HAMMER = 300.0

_NAVIGATE_LIKE = ("navigate", "submit")
_NOOP_ACTIONS = ("wait", "stop")


def default_jitter() -> float:
    """Returns a human-plausible pause length in seconds. Pure function —
    it does NOT sleep itself; `_act` is what calls `time.sleep()` on the
    value this returns. Conservative starting distribution: usually a short
    2-6s beat, with roughly a 1-in-6 chance of a longer 20-45s "reading
    pause"."""
    if random.randint(1, 6) == 1:
        return random.uniform(20, 45)
    return random.uniform(2, 6)


@dataclass
class RateTracker:
    """In-memory per-endpoint hit counter. Not thread-safe, not persisted —
    one instance per hunt session, by design (SP per Global Constraints)."""
    k: int = K_HAMMER
    window_s: float = T_HAMMER
    now_fn: callable = field(default=time.monotonic)
    _hits: dict = field(default_factory=dict)

    def _prune(self, key: tuple) -> list:
        now = self.now_fn()
        remaining = [t for t in self._hits.get(key, []) if now - t < self.window_s]
        self._hits[key] = remaining
        return remaining

    def allow(self, key: tuple) -> bool:
        return len(self._prune(key)) < self.k

    def record(self, key: tuple) -> None:
        self._prune(key)
        self._hits.setdefault(key, []).append(self.now_fn())


def _rate_key(action: str, target: str | None) -> tuple:
    return (action, normalize_path(target) if target else "")


def _is_unsafe_target(target) -> bool:
    """True when the target must be refused WITHOUT consulting the scope gate.

    The gate judges with Python urllib; the browser parses with WHATWG. They
    disagree on backslashes (`https://evil.com\\@localhost` -> urllib host
    localhost, browser host evil.com), control chars/tab/CR/LF (browser strips
    them), edge whitespace, and malformed scheme-ish authorities
    (`localhost:80.evil.com`). Any such target is fail-closed, never handed to
    the gate. Only http/https schemes (or none) are acceptable."""
    if not isinstance(target, str):
        return True
    if "\\" in target or target != target.strip():
        return True
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in target):
        return True
    try:
        scheme = urlsplit(target).scheme
    except Exception:
        return True
    return bool(scheme) and scheme.lower() not in ("http", "https")


def _resolve_in_scope_target(target: str, base: str | None) -> str:
    """Resolve a genuinely-relative target against the in-scope `base` so the
    scope gate sees a host. Anything that could carry an authority or scheme
    (absolute URL, `//host`, `https:host`, backslash tricks, userinfo) is
    returned UNCHANGED so the gate judges it as-is (fail-closed). Raises on
    parse errors; the caller treats that as out-of-scope."""
    if not base or not isinstance(target, str):
        return target
    t = target.strip()
    if _is_unsafe_target(target):
        return target
    parts = urlsplit(t)
    if parts.scheme or parts.netloc or t.startswith("//"):
        return target
    joined = urljoin(base, t)
    if urlsplit(joined).netloc != urlsplit(base).netloc:
        return target  # defence in depth: never leave the base origin
    return joined


def _act(decision: Decision, backend, *, scope_gate, jitter_fn, rate_tracker,
         wander_state: dict, base: str | None = None) -> dict:
    # `wander_state` is an accepted-but-unused forward-compat hook: a later
    # task wires wander/exploration tracking through it. It is intentionally
    # inert here, not a silently dropped parameter.
    action = decision.action
    target = decision.target

    if action in _NOOP_ACTIONS:
        return {"acted": False, "blocked_reason": None, "result": None}

    resolved = target
    if action in _NAVIGATE_LIKE and target:
        # NOTE: for `submit` the target is normally a DOM uid, so the gate is
        # intentionally near-vacuous there; the real controls are the capturer's
        # on_request scope re-check and the post-PoC audit (click is ungated too).
        if _is_unsafe_target(target):
            return {"acted": False, "blocked_reason": "out-of-scope", "result": None}
        try:
            resolved = _resolve_in_scope_target(target, base)
            allowed = scope_gate.allows(resolved)
        except Exception:
            allowed = False
            resolved = target
        if not allowed:
            return {"acted": False, "blocked_reason": "out-of-scope", "result": None}

    key = _rate_key(action, target)
    if not rate_tracker.allow(key):
        return {"acted": False, "blocked_reason": "rate-limited", "result": None}

    time.sleep(jitter_fn())

    try:
        if action == "navigate":
            # navigate to exactly the URL the gate approved
            result = backend.navigate(resolved)
        elif action == "click":
            result = backend.click(target)
        elif action == "type":
            result = backend.fill(target, decision.value)
        elif action == "submit":
            result = backend.click(target)
        else:
            return {"acted": False, "blocked_reason": f"unknown action: {action}",
                    "result": None}
    except Exception as exc:
        return {"acted": False, "blocked_reason": f"backend error: {exc}",
                "result": None}

    rate_tracker.record(key)
    return {"acted": True, "blocked_reason": None, "result": result}


# ---------------------------------------------------------------------------
# run_loop(): the full capture -> analyze -> decide -> act primitive, with
# stopping conditions. This is the capstone that ties Tasks 2-4 together.
#
# Exit conditions (first one hit wins):
#   - the model decides "stop"              -> status "completed"
#   - `no_progress_limit` consecutive steps
#     with empty new_knowledge              -> status "stopped"
#   - `max_iterations` steps run out         -> status "stopped"
#   - the backend fails to open              -> status "error" (steps == [])
#
# `backend.close()` always runs (success, stop, no-progress, max-iterations,
# or an exception escaping the loop body), via try/finally; the close call
# itself is guarded so a close failure never masks the loop's real result.
# ---------------------------------------------------------------------------


@dataclass
class LoopResult:
    status: str            # "completed" | "stopped" | "blocked" | "error"
    steps: list[dict]
    knowledge: list[str]
    cost_usd: float
    why: str


_RATIONALE_CAP = 200


def _emit_step(event_log, *, host: str, agent_id, parent, step_index: int,
               decision, acted: bool, blocked_reason) -> None:
    """Best-effort per-iteration telemetry (additive, never raises): the only
    signal that distinguishes this agent "thinking" (a slow LLM call between
    iterations) from "stalled" (stuck/hung), since run_loop can otherwise run
    many iterations between its caller's single wrap-up event.

    Also carries the decision's `target` and a truncated `rationale` (capped
    at `_RATIONALE_CAP` chars) so a later debugger can see WHERE the bot
    navigated and WHY it acted/stopped, straight from events.jsonl, without
    having to re-read the source."""
    if event_log is None:
        return
    try:
        rationale = getattr(decision, "rationale", None)
        if isinstance(rationale, str) and len(rationale) > _RATIONALE_CAP:
            rationale = rationale[:_RATIONALE_CAP]
        detail = {"iteration": step_index,
                  "action": getattr(decision, "action", None),
                  "acted": acted, "blocked_reason": blocked_reason,
                  "target": getattr(decision, "target", None),
                  "rationale": rationale}
        # On a degraded step, surface the bounded raw provider reply so the
        # true failure mode (empty? truncated? non-JSON prose?) is visible in
        # events.jsonl without re-reading source. Omitted when absent so a
        # clean step's detail stays unchanged.
        raw_reply_tail = getattr(decision, "raw_reply_tail", None)
        if raw_reply_tail is not None:
            detail["raw_reply_tail"] = raw_reply_tail
        event_log.emit("explore_step", host=host, phase="explore_bot",
                       agent_id=agent_id, parent=parent, detail=detail)
    except Exception:
        pass  # telemetry must never break the loop


def _target_identity(target: str) -> str:
    """Seen-set identity of an acted target (progress accounting only).

    Non-URL targets (selector/uid: no "://" and not starting with "/") key on
    the RAW string. URL targets drop the query and a plain-anchor fragment, but
    KEEP a route fragment ("#/..." or "#!...") so hash-routed SPA screens
    (/#/login vs /#/basket) stay distinct; the route's own query is dropped."""
    if "://" not in target and not target.startswith("/"):
        return target
    base, _, frag = target.partition("#")
    ident = normalize_path(base.split("?", 1)[0])
    if frag.startswith(("/", "!")):
        ident += "#" + frag.split("?", 1)[0]
    return ident


def run_loop(host: str, goal: str, *, scope_gate, provider, model_tier=MODEL_CHEAP,
             backend_factory=get_browser_backend, max_iterations: int = 25,
             no_progress_limit: int = 4, out_of_scope_limit: int = 6,
             in_scope_hint: str | None = None, jitter_fn=None, rate_tracker=None,
             auth_ctx: dict | None = None, event_log=None, on_request=None,
             agent_id: str | None = None, parent: str | None = None,
             min_acted_before_stop: int = 1, min_submits_before_stop: int = 1,
             max_stop_rejections: int = 3, analyze_attempts: int = 3,
             dom_budget: int = _DOM_PROMPT_BUDGET) -> LoopResult:
    if jitter_fn is None:
        jitter_fn = default_jitter
    if rate_tracker is None:
        rate_tracker = RateTracker()
    if in_scope_hint is None:
        in_scope_hint = host

    try:
        backend = backend_factory()
    except Exception as exc:
        return LoopResult(status="error", steps=[], knowledge=[], cost_usd=0.0,
                           why=f"backend open failed: {exc}")

    if auth_ctx:
        try:
            backend.set_cookies(auth_ctx.get("cookies") or {},
                                 auth_ctx.get("domain", ""))
        except Exception:
            pass  # best-effort identity injection; never blocks the loop

    try:
        backend.navigate(target_url(host))
    except Exception:
        pass  # best-effort initial navigation; never blocks the loop

    history: list[dict] = []
    steps: list[dict] = []
    knowledge: list[str] = []
    cost_usd = 0.0
    no_progress = 0
    out_of_scope_blocks = 0
    acted_count = 0
    submits_attempted = 0
    stop_rejections = 0
    # Identities of every ACTED target seen so far in this call. Reaching a
    # NEVER-SEEN target counts as progress even with empty new_knowledge. Keyed
    # off decision.target (capture.url lags one step: capture precedes the
    # act). Identity = target with query/fragment stripped, then normalize_path
    # (same as the rate key), so /x?i=0 and /x?i=1 collapse and A->B->A->B
    # ping-pong cannot reset forever. The very first acted target is seeded
    # without resetting (nothing prior to differ from), preserving the
    # pre-existing no-progress-on-first-repeated-step semantics.
    seen_targets: set = set()
    # A form field has been filled this run but not yet submitted. Holds the
    # handle the deterministic forced-submit will click (preferring the form's
    # submit button, else the filled field itself) and the value last typed.
    # Set on a successful `type` onto a form; cleared the moment a submit (forced
    # or model-chosen) is dispatched -- so at most ONE forced submit per filled
    # form (IIV body-capture lever 3).
    pending_submit_target: str | None = None
    pending_submit_value: str | None = None
    status = "stopped"
    why = f"reached max_iterations={max_iterations}"

    def _harvest_writes(cap):
        """Offer every observed WRITE row in `cap` to the on_request body hook
        (inert when on_request is None; never raises)."""
        if on_request is None:
            return
        for _row in (cap.network_tail or []):
            if str((_row or {}).get("method", "")).upper() in _WRITE_METHODS:
                try:
                    on_request(backend, _row)
                except Exception:
                    pass

    def _flush_pending_submit(step_index):
        """Fire exactly ONE `submit` of a filled-but-unsubmitted form through the
        SAME scope/rate/safety `_act` gate, then clear the pending handle so it
        is never retried in a loop. A gate-refused submit is recorded (acted
        False) and dropped, never retried. Clicking the form's discovered submit
        button is what fires the POST/PUT the IIV battery captures a body from;
        the resulting write is harvested immediately (there may be no next
        iteration -- e.g. at budget exhaustion). No-op when nothing is pending."""
        nonlocal pending_submit_target, pending_submit_value
        nonlocal acted_count, submits_attempted, out_of_scope_blocks
        if pending_submit_target is None:
            return
        target, value = pending_submit_target, pending_submit_value
        pending_submit_target = None   # one forced submit per filled form
        pending_submit_value = None
        forced = Decision(action="submit", target=target, value=value,
                          rationale=_FORCED_SUBMIT_RATIONALE, confidence=0.0,
                          new_knowledge=[])
        fr = _act(forced, backend, scope_gate=scope_gate, jitter_fn=jitter_fn,
                  rate_tracker=rate_tracker, wander_state={}, base=target_url(host))
        fstep = {"capture_summary": target, "decision": forced,
                 "acted": fr["acted"], "blocked_reason": fr["blocked_reason"]}
        steps.append(fstep)
        history.append(fstep)
        _emit_step(event_log, host=host, agent_id=agent_id, parent=parent,
                  step_index=step_index, decision=forced, acted=fr["acted"],
                  blocked_reason=fr["blocked_reason"])
        if fr["acted"]:
            acted_count += 1
            submits_attempted += 1
            out_of_scope_blocks = 0
            _harvest_writes(_capture(backend, step_index=step_index))

    try:
        for i in range(max_iterations):
            capture = _capture(backend, step_index=i)
            # Optional capture hook: offer each observed WRITE request to
            # `on_request(backend, row)` so a caller (explore_bot) can fetch its
            # body and persist a shape. Best-effort — never breaks the loop,
            # inert when on_request is None.
            _harvest_writes(capture)
            # TODO(cost tracking): no step-level cost API exists below this
            # layer yet beyond the provider's own last-call attribute; sum
            # that per _analyze attempt (the bounded retry can make several),
            # else 0.0 is an acceptable v1 default.
            def _account_attempt_cost():
                nonlocal cost_usd
                cost_usd += getattr(provider, "last_cost_usd", 0.0) or 0.0

            decision = _analyze_with_retry(
                capture, goal=goal, history=history, provider=provider,
                model=model_tier, in_scope_hint=in_scope_hint,
                attempts=analyze_attempts, on_attempt=_account_attempt_cost,
                dom_budget=dom_budget)

            # IIV body-capture lever 3: once the bot has typed into a form, it
            # cannot be trusted to CHOOSE `submit` on its own (the live run showed
            # it `type`ing 5 times then wandering off, 0 submits). Before honoring
            # any move that LEAVES the form (navigate/wait/stop), deterministically
            # fire one submit of the filled form first, so the POST actually fires
            # and the body is captured. The leave-move is re-decided next iteration
            # (by then a submit has been attempted, so a stop is honored normally).
            # A model-chosen `submit`/`type` is handled by the paths below, not here.
            if (pending_submit_target is not None
                    and decision.action in _FORCE_SUBMIT_BEFORE):
                _flush_pending_submit(i)
                continue

            if decision.action == "stop":
                # A DEGRADED stop (_analyze's failure fallback) is not a model
                # give-up: never nudge/retry it (a dead provider would burn up
                # to max_stop_rejections more LLM calls) -- end immediately.
                degraded = decision.rationale in _DEGRADED_STOP_RATIONALES
                # Submit-attempt floor (IIV body-capture lever 1): a mere
                # wander/navigate satisfies min_acted_before_stop but produces NO
                # POST body, so the IIV battery stays starved. When a fillable
                # form is on the CURRENT screen, the goal is not "satisfied" until
                # the bot has actually attempted a `submit` -- so hold the stop
                # (nudge toward fill+submit) while a form is right there and no
                # submit has been tried yet. A formless screen cannot be submitted
                # to, so the submit floor does not apply there and the acted floor
                # alone governs (no false nudge-hang on a genuine dead end). Both
                # paths stay bounded by max_stop_rejections below.
                submit_floor_pending = (
                    min_submits_before_stop > 0
                    and submits_attempted < min_submits_before_stop
                    and _dom_has_form(capture.dom))
                floor_met = (acted_count >= min_acted_before_stop
                             and not submit_floor_pending)
                if degraded or floor_met:
                    step = {"capture_summary": capture.url, "decision": decision,
                            "acted": False, "blocked_reason": None}
                    steps.append(step)
                    history.append(step)
                    _emit_step(event_log, host=host, agent_id=agent_id, parent=parent,
                              step_index=i, decision=decision, acted=False,
                              blocked_reason=None)
                    status = "completed"
                    why = "model decided to stop"
                    break
                if stop_rejections < max_stop_rejections:
                    # Reject the premature stop: the model has taken ZERO real
                    # in-scope actions yet (e.g. its only move so far was
                    # blocked out-of-scope), and the goal text invites giving
                    # up ("Stop ... if you get stuck") -- honoring that here
                    # would ship zero surface/body capture every time the bot
                    # wanders into a dead end first. Nudge it instead: append
                    # a step the next _analyze() call sees in its history tail,
                    # and keep going. Bounded by max_stop_rejections (so a bot
                    # that truly cannot act in-scope still terminates) AND by
                    # max_iterations (the outer for-loop budget).
                    stop_rejections += 1
                    nudge_note = ("premature-stop: you have not submitted a form yet. "
                                  "Do NOT stop — find a form that CREATES something "
                                  "(an order, a comment, a profile field), fill it with "
                                  "a plausible value, and submit it; if this screen has "
                                  "none, navigate to an in-scope screen that does.")
                    step = {"capture_summary": capture.url, "decision": decision,
                            "acted": False, "blocked_reason": nudge_note}
                    steps.append(step)
                    history.append(step)
                    _emit_step(event_log, host=host, agent_id=agent_id, parent=parent,
                              step_index=i, decision=decision, acted=False,
                              blocked_reason=nudge_note)
                    continue
                # Already nudged max_stop_rejections times and still no
                # in-scope action -- accept the stop, but tell the truth
                # about it: this is NOT "completed", it's a bot that never
                # managed to act.
                step = {"capture_summary": capture.url, "decision": decision,
                        "acted": False, "blocked_reason": None}
                steps.append(step)
                history.append(step)
                _emit_step(event_log, host=host, agent_id=agent_id, parent=parent,
                          step_index=i, decision=decision, acted=False,
                          blocked_reason=None)
                status = "stopped"
                if acted_count == 0:
                    why = (f"stopped without any in-scope action after "
                           f"{stop_rejections} nudges")
                else:
                    why = (f"stopped without submitting a form after "
                           f"{stop_rejections} nudges")
                break

            act_result = _act(decision, backend, scope_gate=scope_gate,
                               jitter_fn=jitter_fn, rate_tracker=rate_tracker,
                               wander_state={}, base=target_url(host))
            step = {
                "capture_summary": capture.url,
                "decision": decision,
                "acted": act_result["acted"],
                "blocked_reason": act_result["blocked_reason"],
            }
            steps.append(step)
            history.append(step)
            _emit_step(event_log, host=host, agent_id=agent_id, parent=parent,
                      step_index=i, decision=decision, acted=act_result["acted"],
                      blocked_reason=act_result["blocked_reason"])

            new_facts = decision.new_knowledge or []
            for fact in new_facts:
                if fact not in knowledge:
                    knowledge.append(fact)

            if act_result["blocked_reason"] == "out-of-scope":
                # Off-scope blocks are not "no progress": the bot is behaving
                # correctly by refusing to leave scope, it's just wandered
                # into a dead end. Track them on their own counter with their
                # own cap so a bot that can ONLY find off-scope links still
                # terminates, instead of silently eating into the shared
                # no_progress budget and halting a bot that is otherwise
                # making real in-scope progress.
                out_of_scope_blocks += 1  # CONSECUTIVE: reset on acted step
                if out_of_scope_blocks >= out_of_scope_limit:
                    status = "stopped"
                    why = f"only off-scope targets for {out_of_scope_blocks} steps"
                    break
                continue

            if act_result["acted"]:
                out_of_scope_blocks = 0  # cap is for CONSECUTIVE off-scope steps
                acted_count += 1
                # A dispatched `submit` is the move that actually fires the
                # POST/PUT the IIV battery captures a body from -- count it so the
                # stop-floor (lever 1) knows the bot has tried to submit a form.
                if decision.action == "submit":
                    submits_attempted += 1
                    # the model submitted the form itself: clear any pending
                    # forced-submit so lever 3 never fires a duplicate.
                    pending_submit_target = None
                    pending_submit_value = None
                elif decision.action == "type" and _dom_has_form(capture.dom):
                    # a field was filled on a form screen: remember to force a
                    # submit (prefer the form's discovered submit button, else
                    # the filled field's own handle) before the bot leaves this
                    # form (lever-3 intercept) or the iteration budget runs out.
                    pending_submit_target = (_find_submit_target(capture.dom)
                                             or decision.target)
                    pending_submit_value = decision.value
            is_new_target = False
            if act_result["acted"] and decision.target is not None:
                ident = _target_identity(str(decision.target))
                is_new_target = bool(seen_targets) and ident not in seen_targets
                seen_targets.add(ident)

            if new_facts or is_new_target:
                no_progress = 0
            else:
                no_progress += 1
                if no_progress >= no_progress_limit:
                    # stuck with a filled-but-unsubmitted form -> fire it first
                    # so the POST still lands before the run ends.
                    _flush_pending_submit(i)
                    status = "stopped"
                    why = f"no new knowledge for {no_progress_limit} steps"
                    break
        else:
            # budget exhausted mid-form (the exact live failure: the bot wandered
            # out of iterations with a field filled and never submitted) -> fire
            # one final forced submit so the IIV battery is not starved.
            _flush_pending_submit(max_iterations)
            status = "stopped"
            why = f"reached max_iterations={max_iterations}"
    finally:
        try:
            backend.close()
        except Exception:
            pass

    return LoopResult(status=status, steps=steps, knowledge=knowledge,
                       cost_usd=cost_usd, why=why)
