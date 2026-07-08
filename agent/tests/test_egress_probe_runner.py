"""Fix B: the auth-context liveness probe must route through the leak-guarded
egress send_fn (the host has no VPN — egress is the only IP cover), never the
bare host network. These tests exercise _egress_probe_runner in isolation with
a fake send_fn; no real network."""
from amaterasu.agent import orchestrator


def test_egress_probe_runner_converts_header_args_to_dict():
    calls = []

    def fake_send_fn(method, url, headers, body):
        calls.append((method, url, headers, body))
        return {"status": 200, "body": "ok"}

    run = orchestrator._egress_probe_runner(fake_send_fn)
    run("https://h.test/", ["Cookie: a=b", "X-Foo: bar"])

    assert calls == [("GET", "https://h.test/",
                       {"Cookie": "a=b", "X-Foo": "bar"}, None)]


def test_egress_probe_runner_returns_status_and_body_on_success():
    def fake_send_fn(method, url, headers, body):
        return {"status": 200, "body": "hi"}

    run = orchestrator._egress_probe_runner(fake_send_fn)
    assert run("https://h.test/", []) == (200, "hi")


def test_egress_probe_runner_refusing_send_fn_reads_not_live():
    def refusing_send_fn(method, url, headers, body):
        return {"status": 0, "refused": "egress-leak"}

    run = orchestrator._egress_probe_runner(refusing_send_fn)
    assert run("https://h.test/", []) == (0, "")
