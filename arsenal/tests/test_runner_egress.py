import pytest

from amaterasu.arsenal import runner
from amaterasu.arsenal.egress.wrapper import EgressError


def test_services_for_off_and_proxy_use_main_only():
    assert runner.services_for("off") == ["amaterasu-arsenal"]
    assert runner.services_for("proxy") == ["amaterasu-arsenal"]


def test_services_for_direct_brings_up_proton_and_scan():
    assert runner.services_for("direct") == ["proton-egress", "amaterasu-arsenal-scan"]


def test_require_proxy_ready_raises_when_down():
    with pytest.raises(EgressError):
        runner.require_proxy_ready(False)


def test_require_proxy_ready_ok_when_up():
    assert runner.require_proxy_ready(True) is None


def test_compose_has_no_hard_haproxy_dependency_on_arsenal():
    import yaml
    from amaterasu.arsenal.config import COMPOSE_FILE
    spec = yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))
    dep = spec["services"]["amaterasu-arsenal"].get("depends_on") or {}
    assert "haproxy" not in dep, "amaterasu-arsenal must not hard-depend on haproxy"


def test_resolve_egress_explicit_wins(monkeypatch):
    from amaterasu.arsenal.runner import resolve_egress
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    assert resolve_egress("direct") == "direct"      # explicit CLI overrides env


def test_resolve_egress_inherits_env(monkeypatch):
    from amaterasu.arsenal.runner import resolve_egress
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    assert resolve_egress(None) == "proxy"           # omitted -> run's tier


def test_resolve_egress_defaults_off_when_unset(monkeypatch):
    from amaterasu.arsenal.runner import resolve_egress
    monkeypatch.delenv("AMATERASU_EGRESS", raising=False)
    assert resolve_egress(None) == "off"             # standalone, env unset -> off (back-compat)
