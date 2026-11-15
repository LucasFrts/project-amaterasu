"""B2: feed explore_bot's body_shape capture rows into the IIV corpus.

The rows carry a pre-derived `body_shape` (never a raw body — approach-A privacy
finding), so `corpus.from_capture` must use that shape directly, and the
orchestrator reader must collect the rows for the post-explore_bot IIV pass.
"""
from __future__ import annotations

import json

from amaterasu.agent.corpus import from_capture
from amaterasu.agent.orchestrator import _explore_capture_rows


def test_from_capture_uses_pre_derived_body_shape():
    # An explore row: body_shape present, NO raw body.
    row = {"method": "POST", "url": "http://x.test/api/Feedbacks",
           "headers": {"Content-Type": "application/json"},
           "body_shape": {"comment": "str", "rating": "int"}}
    rec = from_capture(row, source="explore")
    assert rec is not None
    assert rec.body_shape == {"comment": "str", "rating": "int"}
    # collection POST (no :id) is NOT dropped — from_capture has no object-scope gate
    assert rec.method == "POST"


def test_from_capture_still_derives_shape_from_raw_body_when_no_shape():
    row = {"method": "POST", "url": "http://x.test/api/Users",
           "headers": {"Content-Type": "application/json"},
           "body": '{"email":"a@b.co","password":"x"}'}
    rec = from_capture(row, source="crawl")
    assert rec.body_shape == {"email": "str", "password": "str"}


def test_explore_capture_rows_reads_persisted_shape_rows(tmp_path):
    d = tmp_path / "replay" / "explore"
    d.mkdir(parents=True)
    (d / "x.test.jsonl").write_text(
        json.dumps({"method": "POST", "url": "http://x.test/api/Feedbacks",
                    "headers": {}, "body_shape": {"comment": "str"}}) + "\n"
        + "not-json-garbage\n"
        + json.dumps({"method": "POST", "url": "http://x.test/api/Users",
                      "headers": {}, "body_shape": {"email": "str"}}) + "\n",
        encoding="utf-8")
    (d / "y.test.jsonl").write_text(
        json.dumps({"method": "PUT", "url": "http://y.test/api/x/1",
                    "headers": {}, "body_shape": {"a": "int"}}) + "\n",
        encoding="utf-8")
    rows = _explore_capture_rows(tmp_path)
    urls = sorted(r["url"] for r in rows)
    assert urls == ["http://x.test/api/Feedbacks", "http://x.test/api/Users",
                    "http://y.test/api/x/1"]          # garbage line skipped
    assert all(r.get("body_shape") for r in rows)


def test_explore_capture_rows_fail_open_when_absent(tmp_path):
    assert _explore_capture_rows(tmp_path) == []       # no replay/explore dir
