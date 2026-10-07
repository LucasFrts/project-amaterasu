"""The canary fixture is what makes a capability probe possible without sending
a packet at anyone's target. Each planted artifact exists to make exactly one
tool's full chain provable."""
from pathlib import Path

CANARY = Path(__file__).resolve().parents[1] / "docker" / "canary"
DOCKERFILE = Path(__file__).resolve().parents[1] / "docker" / "Dockerfile"


def test_fixture_plants_one_artifact_per_probed_capability():
    assert (CANARY / "git-config").exists()          # nuclei exposed-git template
    assert (CANARY / "actuator-env.json").exists()   # nuclei misconfiguration set
    assert (CANARY / "app.bundle.js").exists()       # katana JS endpoint harvest
    assert (CANARY / "app.bundle.js.map").exists()   # leaklens sourcemap recovery
    assert (CANARY / "index.html").exists()          # httpx title/tech, gowitness


def test_the_planted_secret_is_what_leaklens_must_find():
    assert "CANARY_SECRET" in (CANARY / "app.bundle.js.map").read_text()


def test_the_planted_endpoints_are_what_katana_must_find():
    bundle = (CANARY / "app.bundle.js").read_text()
    assert "/api/canary-api/v1/" in bundle


def test_nginx_serves_the_fixture_on_the_contract_port():
    conf = (CANARY / "nginx-canary.conf").read_text()
    assert "listen 127.0.0.1:9901" in conf
    assert "/.git/config" in conf                     # mapped to git-config
    assert "/actuator/env" in conf
    assert "autoindex on" in conf                     # ffuf directory listing
    assert "return 403" in conf                       # byp4xx 403 fixture


def test_fixture_binds_loopback_only():
    """The fixture must never be reachable from outside the container."""
    conf = (CANARY / "nginx-canary.conf").read_text()
    assert "listen 9901" not in conf                  # i.e. not 0.0.0.0:9901
    assert "0.0.0.0:9901" not in conf


def test_dockerfile_installs_the_tools_that_were_missing():
    text = DOCKERFILE.read_text()
    assert "nuclei -update-templates" in text          # the 90 zero-byte runs
    assert "gowitness" in text                         # the 90 exit-127 runs
    assert "chromium" in text                          # katana/leaklens/gowitness
    assert "canary" in text                            # fixture copied in


def test_dockerfile_forces_container_chromium_through_the_proxy():
    """The host has no VPN: a container browser that bypasses haproxy leaks the
    real IP, which is exactly the chrome-MCP incident."""
    text = DOCKERFILE.read_text()
    assert "--proxy-server=http://haproxy:8888" in text
    assert "--webrtc-ip-handling-policy=disable_non_proxied_udp" in text
