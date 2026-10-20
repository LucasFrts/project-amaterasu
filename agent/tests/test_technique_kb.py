"""Technique KB — loader, schema, oracle shim (Task 1)."""
import textwrap

from amaterasu.agent import technique_kb as tk


def _write(d, rel, body):
    p = d / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body))
    return p


def test_load_skips_malformed(tmp_path):
    _write(tmp_path, "sqli/ok.yml", """
        id: sqli-ok
        vuln_class: sqli
        title: valid entry
        injection_points: [{in: json-body, field: email}]
        payloads: ["' OR 1=1--"]
        oracle: {type: auth-state-change, signal: logged in without creds}
    """)
    _write(tmp_path, "xss/no_oracle.yml", """
        id: xss-bad
        vuln_class: xss
        title: missing oracle
        payloads: ["<script>1</script>"]
    """)
    _write(tmp_path, "bad/badclass.yml", """
        id: bad-class
        vuln_class: not-a-real-class-token-xyz
        title: bad class
        payloads: ["x"]
        oracle: {type: diff, signal: s}
    """)
    entries = tk.load(root=tmp_path)
    ids = {e["id"] for e in entries}
    assert ids == {"sqli-ok"}


def test_load_never_raises_on_garbage(tmp_path):
    _write(tmp_path, "sqli/garbage.yml", "::: not valid yaml :::\n  - [}{")
    assert tk.load(root=tmp_path) == []


def test_every_real_entry_valid():
    # The committed corpus must be schema-clean.
    for e in tk.load():
        assert tk.normalize_vuln_class(e["vuln_class"]) in tk._canonical_set()
        assert e["oracle"]["type"] in tk.ORACLE_TYPES
        assert e["payloads"] and all(isinstance(p, str) for p in e["payloads"])


def test_shim_oracle_type():
    assert tk.shim_oracle_type("body-reflection") == "reflect"
    assert tk.shim_oracle_type("timing-blind") == "timing"
    assert tk.shim_oracle_type("oob-interaction") == "callback"
    assert tk.shim_oracle_type("error-leak") == "error"
    assert tk.shim_oracle_type("dom-render") == "diff"
    assert tk.shim_oracle_type("auth-state-change") == "diff"
    assert tk.shim_oracle_type("content-diff") == "diff"
