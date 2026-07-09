from amaterasu.agent.agent_browser import _result_text


class _Content:
    def __init__(self, text):
        self.text = text


class _Res:
    def __init__(self, structuredContent=None, content=None):
        self.structuredContent = structuredContent
        self.content = content


def test_result_text_prefers_structured_content_stdout():
    res = _Res(structuredContent={"stdout": "hello from stdout"}, content=[_Content("ignored")])
    assert _result_text(res) == "hello from stdout"


def test_result_text_falls_back_to_joined_content_when_stdout_missing():
    res = _Res(structuredContent=None, content=[_Content("line one"), _Content("line two")])
    assert _result_text(res) == "line one\nline two"


def test_result_text_falls_back_when_structured_content_missing_stdout_key():
    res = _Res(structuredContent={"other": "value"}, content=[_Content("fallback text")])
    assert _result_text(res) == "fallback text"
