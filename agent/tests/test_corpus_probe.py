"""Tests for agent/corpus_probe.py — liveness + param-removed baseline pass
(Task 4, docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md).

Review focus #1 this task owns: an archive corpus that is mostly dead — the
liveness pass must mark dead URLs without letting them reach an oracle, and
must not spend a probe per duplicate.
"""
from __future__ import annotations

from amaterasu.agent.corpus import from_url
from amaterasu.agent.corpus_probe import is_probe_worthy, probe_corpus
from amaterasu.agent.scope_gate import ScopeGate


def _recorder():
    """Fake send_fn; records every URL sent, in order (same shape as the
    replay.py/test_replay.py convention: send_fn(method, url, headers, body)
    -> {status, headers, body})."""
    sent: list = []

    def send_fn(method, url, headers, body):
        sent.append(url)
        if url == "https://h/dead":
            return {"status": 404, "headers": {}, "body": "not found"}
        if url.startswith("https://h/a"):
            # error page echoes the id param back only when it's present
            if "id=1" in url:
                return {"status": 200, "headers": {}, "body": "you asked for id 1"}
            return {"status": 200, "headers": {}, "body": "plain page"}
        return {"status": 200, "headers": {}, "body": "ok"}
    send_fn.sent = sent
    return send_fn


class _AllowGate:
    def allows(self, url):
        return True


class _OnlyHostGate:
    def __init__(self, host):
        self._host = host

    def allows(self, url):
        from urllib.parse import urlparse
        return urlparse(url).netloc == self._host


class _SpyPacer:
    def __init__(self):
        self.acquired = 0

    def acquire(self, host):
        self.acquired += 1
        return 0.0


def test_dead_url_is_marked_not_live_and_sends_no_second_probe():
    rec_404 = from_url("https://h/dead", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_404], send_fn=recorder, scope_gate=_AllowGate())
    assert rows[0]["live"] is False
    assert recorder.sent == ["https://h/dead"]


def test_live_url_gets_a_param_removed_baseline():
    rec_with_param = from_url("https://h/a?id=1", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_with_param], send_fn=recorder, scope_gate=_AllowGate())
    assert rows[0]["baseline_status"] is not None
    assert "id=" not in recorder.sent[-1]          # baseline drops the param


def test_param_echo_is_true_when_only_the_param_request_echoes():
    rec_with_param = from_url("https://h/a?id=1", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_with_param], send_fn=recorder, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is True


def test_param_echo_is_false_when_the_baseline_echoes_too():
    def send_fn(method, url, headers, body):
        # error page echoes "id" whether or not the param is present -> no signal
        return {"status": 200, "headers": {}, "body": "error: id required"}

    rec_with_param = from_url("https://h/a?id=1", source="gau")
    rows = probe_corpus([rec_with_param], send_fn=send_fn, scope_gate=_AllowGate())
    assert rows[0]["param_echo"] is False


def test_out_of_scope_record_is_refused_and_never_sent():
    rec_evil = from_url("https://evil.test/x", source="gau")
    recorder = _recorder()
    rows = probe_corpus([rec_evil], send_fn=recorder, scope_gate=_OnlyHostGate("h"))
    assert "scope" in rows[0]["refused"]
    assert recorder.sent == []


def test_duplicate_records_are_probed_once():
    rec_a = from_url("https://h/a?id=1", source="gau")
    rec_a_same_shape = from_url("https://h/a?id=999", source="katana")
    recorder = _recorder()
    rows = probe_corpus([rec_a, rec_a_same_shape], send_fn=recorder, scope_gate=_AllowGate())
    assert len(recorder.sent) <= 2                 # one probe + one baseline
    assert len(rows) == 1


def test_every_send_goes_through_the_pacer_when_one_is_given():
    rec_a = from_url("https://h/a?id=1", source="gau")
    recorder = _recorder()
    spy_pacer = _SpyPacer()
    probe_corpus([rec_a], send_fn=recorder, scope_gate=_AllowGate(), pacer=spy_pacer)
    assert spy_pacer.acquired >= 1


def test_per_host_cap_truncates_without_raising():
    recs = [from_url(f"https://h/p{i}?id={i}", source="gau") for i in range(5)]
    recorder = _recorder()
    rows = probe_corpus(recs, send_fn=recorder, scope_gate=_AllowGate(), cap=2)
    assert len(rows) == 2


def test_a_malformed_url_is_refused_without_calling_scope_gate_or_send_fn():
    rec_bad = from_url("not-a-url", source="gau")

    calls = {"scope": 0}

    class _CountingGate:
        def allows(self, url):
            calls["scope"] += 1
            return True

    recorder = _recorder()
    rows = probe_corpus([rec_bad], send_fn=recorder, scope_gate=_CountingGate())
    assert rows[0]["live"] is False
    assert rows[0]["refused"]
    assert recorder.sent == []
    assert calls["scope"] == 0


def test_is_probe_worthy_rejects_malformed_or_non_http_urls():
    assert is_probe_worthy(from_url("https://h/a", source="gau")) is True
    assert is_probe_worthy(from_url("not-a-url", source="gau")) is False


def test_a_refused_record_never_raises_and_yields_a_row():
    rec_evil = from_url("https://evil.test/x", source="gau")
    rows = probe_corpus([rec_evil], send_fn=_recorder(), scope_gate=_OnlyHostGate("h"))
    assert len(rows) == 1
    assert rows[0]["record"] is rec_evil
