import json

from amaterasu.agent import crawl as C


def _in_scope(url):
    from urllib.parse import urlparse
    h = (urlparse(url).hostname or "").lower()
    return h == "t.com" or h.endswith(".t.com")


# ── Task 1: collect_js_bundles + merge_bundle_secrets ────────────────────────

def test_collect_js_bundles_by_resource_and_ext():
    recs = [
        {"url": "https://app.t.com/a.js", "resource": "script", "status": 200},
        {"url": "https://app.t.com/b.js", "resource": "script", "status": 200},
        {"url": "https://app.t.com/main.js.map", "resource": "other", "status": 200},
        {"url": "https://app.t.com/api/me", "resource": "xhr", "status": 200},    # not a bundle
        {"url": "https://cdn.evil.io/x.js", "resource": "script", "status": 200},  # out of scope
        {"url": "https://app.t.com/a.js", "resource": "script", "status": 200},    # dup
    ]
    b = C.collect_js_bundles(recs, _in_scope)
    assert b == ["https://app.t.com/a.js", "https://app.t.com/b.js",
                 "https://app.t.com/main.js.map"]


def test_merge_bundle_secrets_dedups_into_fp():
    fp = {"js": {"secrets": ["existing: /x"]}}
    out = C.merge_bundle_secrets(fp, ["new: /y", "existing: /x"])
    assert out["js"]["secrets"] == ["existing: /x", "new: /y"]
    fp2 = {}                                        # no js key yet
    assert C.merge_bundle_secrets(fp2, ["a: /z"])["js"]["secrets"] == ["a: /z"]


# ── Task 2: scan_bundles_for_secrets ─────────────────────────────────────────

def test_scan_bundles_orchestrates_body_scan_parse():
    seen = {}

    def body_fn(url):
        return "var k='AKIA...';" if url.endswith("a.js") else ""   # only a.js has content

    def scan_fn(bodies):
        seen["bodies"] = bodies
        return json.dumps([{"rule": "aws-key", "url": "a.js", "validation": "valid"}])

    out = C.scan_bundles_for_secrets(["https://app.t.com/a.js", "https://app.t.com/b.js"],
                                     body_fn=body_fn, scan_fn=scan_fn)
    assert out == ["aws-key: a.js [valid]"]
    assert set(seen["bodies"]) == {"https://app.t.com/a.js"}   # empty body dropped


def test_scan_bundles_empty_when_no_bodies():
    out = C.scan_bundles_for_secrets(["https://app.t.com/a.js"],
                                     body_fn=lambda u: "", scan_fn=lambda b: "x")
    assert out == []


def test_scan_bundles_swallows_scan_error():
    def boom(bodies):
        raise RuntimeError("leaklens died")
    out = C.scan_bundles_for_secrets(["https://app.t.com/a.js"],
                                     body_fn=lambda u: "code", scan_fn=boom)
    assert out == []


# ── 403 bridge live seams (normalizer + scan_fn factory) ─────────────────────

# Real leaklens `scan <dir>` output shape (noseyparker: RuleID/RuleName, no file).
_NOSEYPARKER = json.dumps([
    {"RuleID": "np.aws.1", "RuleName": "", "Location": {"Offset": {"Start": 13}},
     "Snippet": {"Matching": "QUtJQQ=="}}])


def test_leaklens_filescan_to_json_normalizes_and_renders():
    from amaterasu.agent.fingerprint import _leaklens_secrets
    norm = C.leaklens_filescan_to_json(_NOSEYPARKER, "browser bundle (t.com)")
    lines = _leaklens_secrets(norm)                      # flows through the existing parser
    assert lines == ["np.aws.1: browser bundle (t.com)"]
    assert C.leaklens_filescan_to_json("not json", "x") == "[]"


def test_leaklens_scan_fn_writes_bundles_and_normalizes(tmp_path):
    captured = {}

    def fake_exec(host_dir, container):
        captured["dir"] = host_dir
        captured["files"] = sorted(p.name for p in host_dir.glob("*.js"))
        return _NOSEYPARKER

    scan = C.leaklens_scan_fn(tmp_path / "t.com", host="t.com", exec_fn=fake_exec)
    out = scan({"https://t.com/a.js": "var k='AKIA';", "https://t.com/b.js": "x"})
    assert len(captured["files"]) == 2                  # both bodies written to disk
    from amaterasu.agent.fingerprint import _leaklens_secrets
    assert _leaklens_secrets(out) == ["np.aws.1: browser bundle (t.com)"]
