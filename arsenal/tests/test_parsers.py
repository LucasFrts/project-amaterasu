from amaterasu.arsenal.parsers import (
    infer_vuln_class, parse_yaml_skill, parse_redteam_skill,
    parse_markdown_doc, parse_command,
)

YAML_SKILL = '''---
name: hunt-ssrf
description: "Hunt SSRF — server-side request forgery to internal metadata and RCE."
report_count: 12
---

# HUNT-SSRF
body
'''

REDTEAM_SKILL = '''# SKILL: OAuth Security Testing

## Metadata
- **Skill Name**: oauth-attacks
- **Folder**: offensive-oauth
- **Source**: https://example/oauth.md

## Description
OAuth 2.0 attack checklist: redirect_uri bypass, CSRF on OAuth flow, token leakage.

## Trigger Phrases
...
'''

MARKDOWN_DOC = '''# HTTP Request Smuggling — Hunting Methodology

When a front-end and back-end disagree on request boundaries, an attacker can smuggle a request.

## Next section
more
'''

COMMAND = '''---
description: Pick up a previous hunt on a target. Usage: /pickup target.com
---

# /pickup
'''


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return p


def test_infer_vuln_class_hits_and_misses():
    assert infer_vuln_class("server-side request forgery here") == "ssrf"
    assert infer_vuln_class("nothing exploitable") is None


def test_parse_yaml_skill(tmp_path):
    p = _write(tmp_path, "SKILL.md", YAML_SKILL)
    a = parse_yaml_skill(p, "Claude-BugHunter", "bughunter", None, "skill")
    assert a.id == "bughunter/hunt-ssrf"
    assert a.name == "hunt-ssrf"
    assert "server-side request forgery" in a.description
    assert a.vuln_class == "ssrf"
    assert a.kind == "skill"


def test_parse_yaml_skill_missing_frontmatter_degrades(tmp_path):
    d = tmp_path / "mything"
    d.mkdir()
    p = d / "SKILL.md"
    p.write_text("# no frontmatter here\nbody", encoding="utf-8")
    a = parse_yaml_skill(p, "src", "cbb", None, "skill")
    assert a.name == "mything"        # falls back to parent dir name
    assert a.description is None
    assert a.vuln_class is None


def test_parse_redteam_skill(tmp_path):
    nested = tmp_path / "Skills" / "auth" / "offensive-oauth"
    nested.mkdir(parents=True)
    p = nested / "SKILL.md"
    p.write_text(REDTEAM_SKILL, encoding="utf-8")
    a = parse_redteam_skill(p, "Claude-Red", "claude-red", None, "skill")
    assert a.name == "oauth-attacks"
    assert a.category == "auth"        # from path
    assert "redirect_uri bypass" in a.description


REDTEAM_SKILL_FRONTMATTER = '''---
name: offensive-sqli
description: "SQL injection offensive checklist: UNION-based, error-based, blind boolean/time."
---

# SQLi
body
'''

MARKDOWN_DOC_SUBHEADING_FIRST = '''# SSRF — Hunting Methodology

## High-Value SSRF Targets

Cloud metadata endpoints, internal admin panels, and webhook fetchers.
'''


def test_parse_redteam_skill_yaml_frontmatter(tmp_path):
    nested = tmp_path / "Skills" / "web" / "offensive-sqli"
    nested.mkdir(parents=True)
    p = nested / "SKILL.md"
    p.write_text(REDTEAM_SKILL_FRONTMATTER, encoding="utf-8")
    a = parse_redteam_skill(p, "Claude-Red", "claude-red", None, "skill")
    assert a.name == "offensive-sqli"
    assert "SQL injection offensive checklist" in a.description
    assert a.vuln_class == "sqli"
    assert a.category == "web"


def test_parse_markdown_doc_skips_subheading(tmp_path):
    p = _write(tmp_path, "ssrf.md", MARKDOWN_DOC_SUBHEADING_FIRST)
    a = parse_markdown_doc(p, "bug-reaper-main", "bug-reaper", "vuln-ref", "reference")
    assert not a.description.startswith("#")     # no leaked markdown heading
    assert a.description.startswith("Cloud metadata endpoints")


def test_parse_markdown_doc(tmp_path):
    p = _write(tmp_path, "request-smuggling.md", MARKDOWN_DOC)
    a = parse_markdown_doc(p, "bug-reaper-main", "bug-reaper", "vuln-ref", "reference")
    assert a.name == "request-smuggling"   # from filename stem
    assert a.description.startswith("When a front-end")
    assert a.category == "vuln-ref"
    assert a.kind == "reference"


def test_parse_command(tmp_path):
    p = _write(tmp_path, "pickup.md", COMMAND)
    a = parse_command(p, "claude-bug-bounty", "cbb", "command", "command")
    assert a.id == "cbb/pickup"
    assert a.description.startswith("Pick up a previous hunt")
    assert a.kind == "command"
