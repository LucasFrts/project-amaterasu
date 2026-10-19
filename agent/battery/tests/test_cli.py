import json

from amaterasu.agent.battery import cli


def _scope(tmp_path, host):
    d = tmp_path / "scope"
    d.mkdir()
    (d / "program.txt").write_text(host + "\n")
    return str(d)


def test_cli_mock_run_reports(tmp_path):
    out_json = tmp_path / "out.json"
    scope = _scope(tmp_path, "mock.local")

    def reflecting(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": f"<div><script>{url}</script></div>"}

    eps = [{"method": "GET", "path": "/s", "params": ["q"], "url": "http://mock.local/s"}]
    rc = cli.main(
        ["mock.local", "--scope", scope, "--json", str(out_json), "--mock"],
        send_fn=reflecting,
        endpoints=eps,
    )
    assert rc == 0
    data = json.loads(out_json.read_text())
    assert any(r["tier"] == "strong" and r["vuln_class"] == "xss" for r in data)


def test_cli_refuses_bare_ip_real_target(tmp_path):
    scope = _scope(tmp_path, "mock.local")

    def refuser(method, url, headers, body):
        return {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}

    eps = [{"method": "GET", "path": "/s", "params": ["q"], "url": "http://mock.local/s"}]
    rc = cli.main(
        ["mock.local", "--scope", scope, "--egress", "off"],
        send_fn=refuser,
        endpoints=eps,
    )
    assert rc == 0  # refused sends do not crash the CLI
