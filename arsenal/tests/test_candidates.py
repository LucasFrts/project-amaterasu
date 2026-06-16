from amaterasu.arsenal.candidates import (
    infer_safety, parse_external_arsenal, build_candidates,
)

ARSENAL_SAMPLE = '''
ARSENAL_TOOLS=(
  "subfinder|recon|go install x|github.com/x/subfinder"
  "nuclei|scan|go install y|github.com/y/nuclei"
  "sqlmap|sqli|brew install sqlmap|github.com/z/sqlmap"
)
'''


def test_infer_safety_by_category():
    assert infer_safety("recon") == "passive"
    assert infer_safety("scan") == "active"
    assert infer_safety("sqli") == "active"
    assert infer_safety("exploit") == "exploit"


def test_parse_external_arsenal_rows():
    rows = parse_external_arsenal(ARSENAL_SAMPLE)
    names = {r["name"]: r for r in rows}
    assert set(names) == {"subfinder", "nuclei", "sqlmap"}
    assert names["subfinder"]["category"] == "recon"
    assert names["subfinder"]["safety"] == "passive"
    assert names["nuclei"]["engine"] == "kali"
    assert names["sqlmap"]["upstream"] == "github.com/z/sqlmap"


def test_build_candidates_adds_cbb_and_scripts():
    cands = build_candidates(ARSENAL_SAMPLE)
    names = {c["name"] for c in cands}
    assert "subfinder" in names                      # from arsenal
    assert "recon-engine" in names                   # cbb runner
    assert "recon-pipeline" in names                 # scripts runner
    cbb = next(c for c in cands if c["name"] == "recon-engine")
    assert cbb["engine"] == "cbb-script"
    assert cbb["upstream"] == "claude-bug-bounty/tools/recon_engine.sh"
    # every candidate has an undecided keep flag for the curation pass
    assert all(c["keep"] is None for c in cands)
