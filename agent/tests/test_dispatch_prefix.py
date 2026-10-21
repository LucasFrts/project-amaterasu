from amaterasu.agent.dispatch import _assemble_prompt
from amaterasu.agent.personas import build_context
from amaterasu.agent.dispatch import build_roe


ROLE = "hunt"
VULN_CLASS = "xss"
IN_SCOPE = ["api.example.com"]


def _static_part():
    context = build_context(ROLE, VULN_CLASS)
    return ((context + "\n\n") if context else "") + build_roe(IN_SCOPE)


def test_prefix_stable_across_leads():
    static_part = _static_part()
    p1 = _assemble_prompt(build_context(ROLE, VULN_CLASS), IN_SCOPE, ROLE, "lead body one")
    p2 = _assemble_prompt(build_context(ROLE, VULN_CLASS), IN_SCOPE, ROLE, "a completely different lead body")
    assert p1[:len(static_part)] == static_part
    assert p2[:len(static_part)] == static_part
    assert p1[:len(static_part)] == p2[:len(static_part)]


def test_prompt_content_unchanged():
    context = build_context(ROLE, VULN_CLASS)
    body = "some lead body"
    original = ((context + "\n\n") if context else "") + \
        build_roe(IN_SCOPE) + "\n# ROLE: " + ROLE + "\n" + body
    new = _assemble_prompt(context, IN_SCOPE, ROLE, body)
    assert sorted(original.splitlines()) == sorted(new.splitlines())
