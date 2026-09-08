from amaterasu.agent import orchestrator as O
from amaterasu.agent.provider import FakeProvider


def _runner(hosts):
    def runner_fn(tool, target):
        class _R:
            stdout = "".join(f"{h}\n" for h in hosts) if tool == "subfinder" else ""
        return _R()
    return runner_fn


def test_all_hosts_are_crawled_before_the_first_hunt(tmp_path, monkeypatch):
    """D4: on the privy run the later hosts were crawled at 04:09 and the phase
    ended at 04:10 — their surface was discovered after the budget was gone."""
    order = []
    monkeypatch.setattr(O, "_anon_nav_seed",
                        lambda host, **k: order.append(("crawl", host)) or [])

    provider = FakeProvider([])
    real_allocate = O.host_budget_mod.allocate
    def spy_allocate(hosts, total, **k):
        order.append(("allocate", tuple(sorted(hosts))))
        return real_allocate(hosts, total, **k)
    monkeypatch.setattr(O.host_budget_mod, "allocate", spy_allocate)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=_runner(["a.t.com", "b.t.com"]),
          query_fn=lambda t: [], phases=["recon", "hunt"], max_hunts=4, crawl_anon=True,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    crawled = [h for kind, h in order if kind == "crawl"]
    alloc_at = [i for i, (kind, _) in enumerate(order) if kind == "allocate"]
    assert set(crawled) == {"a.t.com", "b.t.com"}
    assert alloc_at, "allocate never ran"
    assert all(i < alloc_at[0] for i, (kind, _) in enumerate(order) if kind == "crawl"), \
        "a host was crawled after allocation — its surface could not be priced"


def test_one_hosts_crawl_failure_does_not_sink_the_pass(tmp_path, monkeypatch):
    crawled = []
    def flaky(host, **k):
        crawled.append(host)
        if host == "a.t.com":
            raise RuntimeError("browser down")
        return []
    monkeypatch.setattr(O, "_anon_nav_seed", flaky)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=_runner(["a.t.com", "b.t.com"]),
          query_fn=lambda t: [], phases=["recon", "hunt"], max_hunts=4, crawl_anon=True,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    assert "b.t.com" in crawled, "a raising crawl aborted the pre-pass"


def test_no_crawl_when_crawl_anon_is_off(tmp_path, monkeypatch):
    crawled = []
    monkeypatch.setattr(O, "_anon_nav_seed", lambda host, **k: crawled.append(host) or [])

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider([]), runner_fn=_runner(["a.t.com"]),
          query_fn=lambda t: [], phases=["recon", "hunt"], max_hunts=4, crawl_anon=False,
          reachability_send_fn=lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""})

    assert crawled == []
