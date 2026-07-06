from amaterasu.arsenal.runner import ToolResult
from amaterasu.agent.mcp.arsenal_mcp_server import _summarize


def _res(**kw):
    base = dict(tool="nuclei", target="https://h", command="nuclei -u https://h",
                exit_code=0, stdout="", stderr="", duration_s=1.2,
                scope_ok=True, ran=True)
    base.update(kw)
    return ToolResult(**base)


def test_scanner_result_is_counted_and_topped():
    lines = "\n".join(f"[cve-2024-{i}] https://h/p{i}" for i in range(10))
    out = _summarize("nuclei", _res(stdout=lines))
    assert out["finding_count"] == 10
    assert len(out["top"]) == 5
    assert out["exit_code"] == 0 and out["ran"] is True and out["scope_ok"] is True


def test_non_scanner_has_no_count():
    out = _summarize("interactsh-client", _res(tool="interactsh-client", stdout="callback zz9 from 1.2.3.4"))
    assert out["finding_count"] is None and out["top"] == []
    assert "zz9" in out["raw"]


def test_large_output_is_bounded_but_len_preserved():
    big = "x" * 50_000
    out = _summarize("ffuf", _res(tool="ffuf", stdout=big))
    assert out["raw_len"] == 50_000
    assert len(out["raw"]) < 50_000
    assert "truncated" in out["raw"]


def test_refusal_result_surfaces_stderr():
    out = _summarize("nuclei", _res(exit_code=126, ran=False, scope_ok=False,
                                    stdout="", stderr="OUT OF SCOPE or missing --target: https://evil"))
    assert out["ran"] is False and out["scope_ok"] is False
    assert "OUT OF SCOPE" in out["raw"]
