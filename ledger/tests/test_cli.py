import json
from amaterasu.ledger.cli import main

def test_add_then_list_roundtrip(tmp_path, capsys):
    path = tmp_path / "ledger.json"
    main(["--path", str(path), "add", "--id", "a", "--program", "privy.io",
          "--apex", "privy.io", "--vuln-class", "ssrf",
          "--finding-path", "targets/privy.io/findings/x.md"])
    main(["--path", str(path), "list"])
    out = capsys.readouterr().out
    assert "privy.io" in out and "ssrf" in out

def test_update_then_stale(tmp_path, capsys):
    path = tmp_path / "ledger.json"
    main(["--path", str(path), "add", "--id", "a", "--program", "p", "--apex", "p",
          "--vuln-class", "ssrf", "--finding-path", "f"])
    main(["--path", str(path), "update", "--id", "a", "--status", "rejected"])
    data = json.loads(path.read_text())
    assert data[0]["status"] == "rejected"

def test_stale_reports_nothing_for_fresh_ledger(tmp_path, capsys):
    path = tmp_path / "ledger.json"
    main(["--path", str(path), "add", "--id", "a", "--program", "p", "--apex", "p",
          "--vuln-class", "ssrf", "--finding-path", "f"])
    main(["--path", str(path), "stale", "--days", "9999"])
    assert "a" not in capsys.readouterr().out
