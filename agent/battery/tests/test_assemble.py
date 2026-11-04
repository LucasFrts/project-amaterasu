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


def _many_eps(n):
    # n-1 "weak" endpoints (no id-prone/sqli-matching param — only the
    # param-less host-header template matches) followed by 1 endpoint carrying
    # an "id" param, which additionally matches the strong-tier sqli templates.
    eps = [{"method": "GET", "path": f"/w{i}", "params": ["foo"],
            "url": f"http://h/w{i}?foo=1"} for i in range(n - 1)]
    eps.append({"method": "GET", "path": "/strong", "params": ["id"],
                "url": "http://h/strong?id=1"})
    return eps


def test_budget_truncates_by_rank_not_insertion_order():
    # 200 weak scenarios then 1 strong-tier one, budget 10 -> strong survives
    out = asm.assemble(host="https://h", fingerprint={}, endpoints=_many_eps(200),
                       suspected=["sqli"], in_scope=["h"], forge_ctx=None, budget=10)
    assert len(out) == 10
    assert any(s.tier == "strong" for s in out)


def test_low_signal_tail_is_sampled_not_erased():
    out = asm.assemble(host="https://h", fingerprint={}, endpoints=_many_eps(200),
                       suspected=["sqli"], in_scope=["h"], forge_ctx=None, budget=40)
    assert len({s.url for s in out}) > 1  # not all budget spent on one endpoint


def _many_id_eps(n):
    # n distinct endpoints all carrying an "id" param -> each matches all 3
    # strong-tier sqli templates (x encoding variants), so this corpus comfortably
    # clears both 24 and the config default of 400 candidates, which is what lets
    # this test tell "cap=24 honored" apart from "cap=24 silently replaced by the
    # 400 default".
    return [{"method": "GET", "path": f"/e{i}", "params": ["id"],
            "url": f"http://h/e{i}?id=1"} for i in range(n)]


def test_explicit_cap_24_is_honored_not_treated_as_default():
    # Regression pin for the fix-round-1 finding: cap's "not passed" sentinel
    # must be None, not a magic literal 24 — an explicit cap=24 has to be
    # honored as 24, not silently replaced by the (larger) config default.
    # (With this corpus there are >24 and <400 total candidate scenarios, so
    # the old `cap != 24` sentinel bug — which would fall through to the 400
    # config default here — and the fixed `cap is not None` check disagree.)
    out = asm.assemble(host="https://h", fingerprint={}, endpoints=_many_id_eps(30),
                       suspected=["sqli"], in_scope=["h"], forge_ctx=None, cap=24)
    assert len(out) == 24


def test_budget_default_comes_from_config():
    from amaterasu.agent import config
    # _many_id_eps (not _many_eps): every endpoint carries an "id" param, so
    # each matches all 3 strong-tier sqli templates x encoding variants —
    # the candidate pool comfortably exceeds the 400 budget. _many_eps's weak
    # "foo"-param endpoints mostly match nothing, so 5000 of them produced far
    # fewer than 400 candidates and <= passed even with the budget ignored.
    out = asm.assemble(host="https://h", fingerprint={}, endpoints=_many_id_eps(500),
                       suspected=["sqli"], in_scope=["h"], forge_ctx=None)
    assert len(out) == config.BATTERY_SCENARIO_BUDGET
