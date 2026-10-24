from amaterasu.agent.battery import assemble as asm
from amaterasu.agent.battery.assemble import scenario_key
from amaterasu.agent.battery.executor import Scenario
from amaterasu.agent.battery.oracle import OracleSpec

# A minimal, self-contained XSS template so these tests exercise assemble LOGIC
# independent of the shipping seed library (which grows over time).
_XSS_TPL = """
id: t-xss
vuln_class: xss
match:
  tech_sig: ["*"]
  param_profile: [q]
send:
  method: GET
  inject_at: param
  payload: "<x{{marker}}>"
oracle:
  type: reflection
  marker: "{{rand_marker}}"
tier: strong
"""


def _root(tmp_path, with_xss=True):
    d = tmp_path / "tpl"
    d.mkdir()
    if with_xss:
        (d / "xss.yaml").write_text(_XSS_TPL)
    return d


def _eps(params):
    return [{"method": "GET", "path": "/s", "params": params, "url": "http://h/s"}]


class _Ledger:
    def __init__(self, ok):
        self._ok = ok

    def admit(self):
        return self._ok


def test_seed_only_no_provider(tmp_path):
    out = asm.assemble(host="h", fingerprint={}, endpoints=_eps(["q"]),
                       suspected=[], in_scope=["h"], forge_ctx=None,
                       template_root=_root(tmp_path), cap=20)
    assert out
    assert all(s.source == "library" for s in out)


def test_forge_fills_uncovered_class(tmp_path):
    forge_calls = []

    def fake_forge(item, fingerprint, **kw):
        forge_calls.append(item["vuln_class"])
        return [{"id": "forge-sqli", "vuln_class": "sqli", "payload": "' OR 1=1--",
                 "inject_at": {"location": "param", "name": "id"},
                 "oracle": {"type": "error", "expect": None}, "url": "http://h/x?id=1"}]

    ctx = asm.ForgeCtx(provider=object(), ledger=_Ledger(True), model="m",
                       run_agent=lambda *a, **k: "", forge_fn=fake_forge)
    out = asm.assemble(host="h", fingerprint={}, endpoints=_eps(["q"]),
                       suspected=["sqli"], in_scope=["h"], forge_ctx=ctx,
                       template_root=_root(tmp_path), cap=20)
    assert "sqli" in forge_calls
    assert any(s.source == "forge" and s.vuln_class == "sqli" for s in out)


def test_forge_skipped_when_budget_exhausted(tmp_path):
    forge_calls = []

    def fake_forge(item, fingerprint, **kw):
        forge_calls.append(item["vuln_class"])
        return []

    ctx = asm.ForgeCtx(provider=object(), ledger=_Ledger(False), model="m",
                       run_agent=lambda *a, **k: "", forge_fn=fake_forge)
    asm.assemble(host="h", fingerprint={}, endpoints=_eps(["q"]),
                 suspected=["sqli"], in_scope=["h"], forge_ctx=ctx,
                 template_root=_root(tmp_path), cap=20)
    assert forge_calls == []  # admit() False -> forge never called


def test_empty_when_no_match_and_no_budget(tmp_path):
    out = asm.assemble(host="h", fingerprint={}, endpoints=_eps(["nomatchparam"]),
                       suspected=[], in_scope=["h"], forge_ctx=None,
                       template_root=_root(tmp_path), cap=20)
    assert out == []  # the only template needs a "q" param, which is absent


def _scn(*, url="http://h/s", param="id", inject_at="param", payload="'",
         template_id="sqli-error", vuln_class="sqli", tier="strong", method="GET"):
    return Scenario(template_id=template_id, vuln_class=vuln_class, tier=tier,
                     method=method, url=url, inject_at=inject_at,
                     oracle=OracleSpec(type="sql-error"), param=param,
                     payload=payload)


def test_same_template_different_urls_are_distinct_scenarios():
    # two endpoints, one literal-payload sqli template -> two scenarios, not one
    eps = [{"method": "GET", "path": "/a", "params": ["id"], "url": "https://h/a?id=1"},
           {"method": "GET", "path": "/b", "params": ["id"], "url": "https://h/b?id=1"}]
    out = asm.assemble(host="https://h", fingerprint={}, endpoints=eps,
                       suspected=["sqli"], in_scope=["h"], forge_ctx=None)
    urls = {(s.url, s.param) for s in out if s.vuln_class == "sqli"}
    assert len(urls) >= 2


def test_scenario_key_separates_param_and_inject_at():
    a = _scn(url="https://h/a", param="id", inject_at="param")
    b = _scn(url="https://h/a", param="q", inject_at="param")
    c = _scn(url="https://h/a", param="id", inject_at="header")
    keys = {scenario_key(s, host="https://h", tech_sig="x") for s in (a, b, c)}
    assert len(keys) == 3
