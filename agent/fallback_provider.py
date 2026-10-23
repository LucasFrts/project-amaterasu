"""A provider wrapper: try an opus primary, fall back to DeepSeek on failure.

Routes the three low-volume judgment phases (senior consult, report, validate)
to Claude opus while keeping DeepSeek as the universal fallback. The primary
(`claude -p` via ClaudeCodeProvider) returns "" on any failure — timeout,
is_error, usage-limit — rather than raising, so an empty/whitespace result is
the fallback trigger. The DeepSeek fallback can raise LimitHit, so its call is
guarded too: complete() never raises past the fallback.

The per-call `model=` is deliberately IGNORED: the call sites pass inconsistent
ids (senior passes an opus id, validate/report pass DeepSeek ids), so the wrapper
uses its own construction-time `primary_model` (opus) and `fallback_model`
(DeepSeek) and only the *provider object* is swapped at the call sites.
"""
from __future__ import annotations

from amaterasu.agent.provider import abort_dangling_llm_call


class FallbackProvider:
    def __init__(self, primary, fallback, *, primary_model: str,
                 fallback_model: str, event_log=None):
        self._primary = primary
        self._fallback = fallback
        self._primary_model = primary_model
        self._fallback_model = fallback_model
        self._event_log = event_log
        self._propagate_event_log()

    @property
    def event_log(self):
        return self._event_log

    @event_log.setter
    def event_log(self, value):
        self._event_log = value
        self._propagate_event_log()

    def _propagate_event_log(self):
        for child in (self._primary, self._fallback):
            try:
                if hasattr(child, "event_log"):
                    child.event_log = self._event_log
            except Exception:
                pass

    def _emit_fallback(self, reason: str) -> None:
        """Loud signal that the opus primary failed and DeepSeek served instead —
        so a Claude outage billing every judgment call to DeepSeek is visible,
        not silent. Telemetry must never break a run."""
        try:
            log = self._event_log
            if log is not None:
                log.subsystem("provider_health", primary_failed=True, reason=reason,
                              primary_model=self._primary_model,
                              fallback_model=self._fallback_model)
        except Exception:
            pass

    def _emit_both_down(self, reason: str) -> None:
        """Loudest signal: primary AND fallback both failed (e.g. opus empty +
        a zero-balance DeepSeek raising a fatal LimitHit). We still return "" so
        the caller's existing deterministic degrade (e.g. the deterministic
        report builder) takes over rather than crashing the run — but this must
        never be silent."""
        try:
            log = self._event_log
            if log is not None:
                log.subsystem("provider_health", both_down=True, reason=reason,
                              primary_model=self._primary_model,
                              fallback_model=self._fallback_model)
        except Exception:
            pass

    @staticmethod
    def _complete_ex(child, prompt, **kw):
        """Call child.complete_ex when it has one, else wrap complete() as
        (text, None). Lets a child that only implements complete() still work."""
        fn = getattr(child, "complete_ex", None)
        if fn is not None:
            return fn(prompt, **kw)
        return child.complete(prompt, **kw), None

    def complete(self, prompt: str, *, model: str | None = None, max_turns: int = 40,
                 timeout: int = 600, tools_on: bool = False, thinking=None) -> str:
        return self.complete_ex(prompt, model=model, max_turns=max_turns,
                                timeout=timeout, tools_on=tools_on,
                                thinking=thinking)[0]

    def complete_ex(self, prompt: str, *, model: str | None = None, max_turns: int = 40,
                    timeout: int = 600, tools_on: bool = False,
                    thinking=None) -> tuple[str, int | None]:
        reason = "empty"
        try:
            out, turns = self._complete_ex(
                self._primary, prompt, model=self._primary_model,
                max_turns=max_turns, timeout=timeout, tools_on=tools_on,
                thinking=thinking)
            if out and out.strip():
                return out, turns
        except Exception:
            reason = "exception"
        # Falling through to the fallback now — if the primary's own
        # llm_call_start is still open (it raised, or returned empty via a
        # path that never reached its own close, e.g. ClaudeCodeProvider's
        # timeout/is_error/limit branches), it would otherwise dangle forever.
        # A no-op when the primary already closed its own pair (e.g. it
        # returned a real-but-whitespace result through its normal success
        # path) — nothing to abort there.
        abort_dangling_llm_call(self._event_log, reason=reason, tier="primary")
        self._emit_fallback(reason)
        try:
            out, turns = self._complete_ex(
                self._fallback, prompt, model=self._fallback_model,
                max_turns=max_turns, timeout=timeout, tools_on=tools_on,
                thinking=thinking)
        except Exception as exc:
            self._emit_both_down(repr(exc)[:120])
            return "", None
        if not (out and out.strip()):
            self._emit_both_down("fallback_empty")
        return out, turns

    def close(self):
        for child in (self._primary, self._fallback):
            try:
                if hasattr(child, "close"):
                    child.close()
            except Exception:
                pass
