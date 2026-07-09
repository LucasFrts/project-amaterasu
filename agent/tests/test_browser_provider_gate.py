from amaterasu.agent.agent_browser import resolve_browser_provider


def test_default_is_chrome_cdp():
    prov, banner = resolve_browser_provider("chrome-cdp", {})
    assert prov == "chrome-cdp" and banner == ""


def test_cloud_requires_all_latches():
    env = {"KERNEL_API_KEY": "k", "AMATERASU_ALLOW_CLOUD_BROWSER": "1"}
    prov, banner = resolve_browser_provider("kernel", env)
    assert prov == "kernel"
    assert "NOT the VPNGate/Proton pool" in banner


def test_cloud_missing_allow_latch_falls_back():
    env = {"KERNEL_API_KEY": "k"}   # no AMATERASU_ALLOW_CLOUD_BROWSER
    prov, banner = resolve_browser_provider("kernel", env)
    assert prov == "chrome-cdp"
    assert "AMATERASU_ALLOW_CLOUD_BROWSER" in banner


def test_cloud_missing_api_key_falls_back():
    env = {"AMATERASU_ALLOW_CLOUD_BROWSER": "1"}   # no KERNEL_API_KEY
    prov, banner = resolve_browser_provider("kernel", env)
    assert prov == "chrome-cdp"
    assert "KERNEL_API_KEY" in banner
