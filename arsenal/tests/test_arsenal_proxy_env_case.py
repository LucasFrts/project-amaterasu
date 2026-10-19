"""curl does not honor uppercase HTTP_PROXY for a plain http:// request (the
2016 "httpoxy" convention), only the lowercase form; HTTPS_PROXY is read in
either case. Without the lowercase pair, a bare `curl http://target` from the
shell tool skips haproxy, then hangs until arsenal-firewall.sh's default-deny
OUTPUT policy times it out instead of routing through the proxy like every
other request. This guard makes that drift fail loudly (2026-10-19)."""
import re
from pathlib import Path

_COMPOSE = Path(__file__).resolve().parents[1] / "docker" / "docker-compose.yml"


def test_arsenal_service_sets_lowercase_proxy_env_too():
    text = _COMPOSE.read_text()
    m = re.search(r"^  amaterasu-arsenal:\n(.*?)^  \S", text, flags=re.MULTILINE | re.DOTALL)
    assert m, "amaterasu-arsenal service block not found in docker-compose.yml"
    block = m.group(1)
    assert "HTTP_PROXY:" in block and "HTTPS_PROXY:" in block
    assert "http_proxy:" in block, "lowercase http_proxy missing — curl ignores the uppercase form for http://"
    assert "https_proxy:" in block
