from amaterasu.agent.fingerprint import merge_service_scan


def test_merge_service_scan_adds_versions_and_tech_for_matching_host():
    fp = {"server": {"tech": ["nginx/1.18"], "versions": {"nginx": "1.18"}}}
    scans = [
        {"host": "a.example.com", "port": 8080, "service": "http",
         "product": "jetty", "version": "9.4.31"},
        {"host": "other.example.com", "port": 22, "service": "ssh",
         "product": "openssh", "version": "8.2"},
    ]
    out = merge_service_scan(fp, scans, "a.example.com")
    assert out["server"]["versions"]["jetty"] == "9.4.31"
    assert "jetty" in out["server"]["tech"]
    assert "openssh" not in out["server"]["versions"]  # different host, not merged


def test_merge_service_scan_skips_entries_without_product():
    fp = {"server": {"tech": [], "versions": {}}}
    scans = [{"host": "a.example.com", "port": 21, "service": "ftp",
              "product": "", "version": ""}]
    out = merge_service_scan(fp, scans, "a.example.com")
    assert out["server"]["versions"] == {}


def test_merge_service_scan_never_mutates_input_fp():
    fp = {"server": {"tech": ["x"], "versions": {}}}
    scans = [{"host": "a.example.com", "port": 8080, "service": "http",
              "product": "jetty", "version": "9.4"}]
    merge_service_scan(fp, scans, "a.example.com")
    assert fp["server"]["tech"] == ["x"]   # unchanged
    assert fp["server"]["versions"] == {}  # unchanged
