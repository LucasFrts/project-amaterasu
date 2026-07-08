from amaterasu.agent import auth_hunt


def test_live_auth_contexts_filters_dead(monkeypatch):
    ctxs = {"userA": {"origin_apex": "x.test"}, "userB": {"origin_apex": "x.test"}}
    monkeypatch.setattr(auth_hunt.session_mod, "load",
                        lambda apex_dir, name: ctxs.get(name))
    live = auth_hunt.live_auth_contexts(
        "/t/apex", ["userA", "userB", "gone"],
        probe_fn=lambda ctx: ctx.get("origin_apex") == "x.test" and ctx is ctxs["userA"])
    assert live == ["userA"]          # userB probes dead, gone doesn't load


def test_sweep_pairs_single_is_self_for_unauth_diff():
    assert auth_hunt.sweep_pairs(["userA"]) == [("userA", "userA")]


def test_sweep_pairs_two_is_both_directions():
    assert set(auth_hunt.sweep_pairs(["a", "b"])) == {("a", "b"), ("b", "a")}


def test_build_authed_surface_tags_and_merges(monkeypatch):
    def capture_fn(host, *, contexts):
        return {c: {"endpoints": [{"method": "GET", "path": "/api/orders/:id",
                                   "url": f"https://{host}/api/orders/8"}]}
                for c in contexts}

    def sweep_fn(apex_dir, *, owner_ctx, other_ctx, scope_gate, send_fn):
        return [{"type": "replay_case", "vuln_class": "idor", "method": "GET",
                 "url": "https://h.test/api/orders/8", "ref": "8",
                 "confidence": "strong", "why": "cross 200"}]

    items = auth_hunt.build_authed_surface(
        "h.test", apex_dir="/t/apex", scope_gate=None, send_fn=None,
        live_ctxs=["userA", "userB"], capture_fn=capture_fn, sweep_fn=sweep_fn)
    assert items and all(it["auth_level"] == "authed" for it in items)
    sources = {it["source"] for it in items}
    assert "crawl" in sources and "replay" in sources     # both step-2 and step-4 seeded
    # replay_case is impact-tier 1 and outranks a plain crawl endpoint
    assert items[0]["source"] == "replay"


def test_retag_needs_session_flips_login_walled_items():
    class _SD:
        def __init__(self):
            self.state = {
                "surface": [{"url": "https://h/a", "param": "", "vuln_class": "idor",
                             "auth_level": "unauth"}],
                "probe_memory": [{"url": "https://h/a", "param": "",
                                  "observed": "Please log in to continue", "verdict": "no"}],
            }
            self.saved = False

        def save(self):
            self.saved = True

    sd = _SD()
    n = auth_hunt.retag_needs_session(sd)
    assert n == 1 and sd.state["surface"][0]["auth_level"] == "authed"
    assert sd.state["surface"][0]["source"] == "feedback"
    assert sd.saved


class _SD:
    def __init__(self, surface):
        self.state = {"surface": surface}
        self.saved = False

    def save(self):
        self.saved = True


def test_merge_authed_surface_promotes_colliding_item_in_place():
    unauth = {"url": "https://h/x", "param": "1", "vuln_class": "idor",
              "auth_level": "unauth"}
    sd = _SD([unauth])
    authed = {"url": "https://h/x", "param": "1", "vuln_class": "idor",
              "auth_level": "authed", "source": "replay", "rank_boost": 3,
              "confidence": "strong"}

    n = auth_hunt.merge_authed_surface(sd, [authed])

    assert n == 1
    assert len(sd.state["surface"]) == 1          # promoted, not duplicated
    merged = sd.state["surface"][0]
    assert merged is unauth                        # promoted in place
    assert merged["auth_level"] == "authed"
    assert merged["source"] == "replay"
    assert merged["rank_boost"] == 3
    assert merged["confidence"] == "strong"
    assert sd.saved


def test_merge_authed_surface_appends_noncolliding_item():
    existing = {"url": "https://h/x", "param": "1", "vuln_class": "idor",
                "auth_level": "unauth"}
    sd = _SD([existing])
    new_item = {"url": "https://h/y", "param": "2", "vuln_class": "bac",
                "auth_level": "authed", "source": "crawl"}

    n = auth_hunt.merge_authed_surface(sd, [new_item])

    assert n == 1
    assert len(sd.state["surface"]) == 2
    assert sd.state["surface"][1] is new_item
    assert sd.saved
