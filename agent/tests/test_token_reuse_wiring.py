"""#2 token reuse wiring: the hunt dispatch resolves its session from the token store
so a cached token is reused instead of re-authenticating (the 2026-10-17 run spent
~18% of its shells on re-login curls). A static run-session seeds the store; a cached
record is injected into the hunt body as the auth header."""
from amaterasu.agent import orchestrator as O
from amaterasu.agent import session as session_mod
from amaterasu.agent.provider import FakeProvider


def _runner_fn(tool, target):
    class _R:
        stdout = "a.t.com\n" if tool == "subfinder" else ""
    return _R()


def _seed(tmp_path):
    return [{"url": "https://a.t.com/x", "host": "a.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1}]


def test_static_session_seeds_token_store(tmp_path):
    sess = {"name": "u1", "headers": {"Authorization": "Bearer STATIC"}, "cookies": {}}
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=FakeProvider(['```json\n[]\n```'] * 3), runner_fn=_runner_fn,
          query_fn=lambda t: [], seed_surface=_seed(tmp_path),
          phases=["recon", "hunt"], max_hunts=20, always_on=False,
          payload_forge=False, session=sess,
          session_refresh_probe_fn=lambda ctx: True,  # no live egress probe in a unit test
          reachability_send_fn=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    rec = session_mod.get_token(tmp_path / "t.com", "a.t.com", "u1")
    assert rec is not None and rec["headers"]["Authorization"] == "Bearer STATIC"


def test_cached_token_injected_into_hunt_body(tmp_path):
    # pre-populate the store BEFORE the run; the hunt must reuse it (session=None run)
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir(parents=True, exist_ok=True)
    session_mod.put_token(apex_dir, "a.t.com", "default",
                          {"headers": {"Authorization": "Bearer CACHED"}, "cookies": {}})
    provider = FakeProvider(['```json\n[]\n```'] * 3)
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=_runner_fn, query_fn=lambda t: [],
          seed_surface=_seed(tmp_path), phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False, session=None,
          reachability_send_fn=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    assert hunt_prompts, "no hunt ran"
    assert any("Bearer CACHED" in c for c in hunt_prompts), \
        "the cached token was not injected into the hunt body"


def test_no_session_no_store_is_unchanged(tmp_path):
    # unauthenticated run with an empty store: no auth header injected, still hunts
    provider = FakeProvider(['```json\n[]\n```'] * 3)
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=_runner_fn, query_fn=lambda t: [],
          seed_surface=_seed(tmp_path), phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False, session=None,
          reachability_send_fn=lambda *a, **k: {"status": 200, "headers": {}, "body": ""})
    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    assert hunt_prompts and not any("AUTHENTICATED SESSION" in c for c in hunt_prompts)
