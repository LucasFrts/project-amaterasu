import json
import threading

from amaterasu.agent import swarm_bus as sb


def test_emit_then_read_roundtrip(tmp_path):
    r = sb.emit(tmp_path, "discovery", {"url": "https://x/api", "class": "idor"})
    got = sb.read(tmp_path, kinds={"discovery"})
    assert len(got) == 1
    assert got[0]["id"] == r["id"] and got[0]["detail"]["class"] == "idor"
    assert got[0]["owner"] == sb.owner_id()


def test_read_filters_by_kind_and_since(tmp_path):
    a = sb.emit(tmp_path, "discovery", {"n": 1})
    sb.emit(tmp_path, "message", {"n": 2})
    assert [r["detail"]["n"] for r in sb.read(tmp_path, kinds={"message"})] == [2]
    assert [r["detail"]["n"] for r in sb.read(tmp_path, since_ts=a["ts"])] == [2]


def test_oversized_detail_is_elided_not_raw(tmp_path):
    sb.emit(tmp_path, "discovery", {"blob": "A" * 10000})
    raw = (tmp_path / sb.BUS_FILE).read_text().splitlines()
    assert len(raw) == 1 and len(raw[0].encode()) < sb.MAX_RECORD_BYTES
    rec = json.loads(raw[0])
    assert rec["detail"].get("elided") is True


def test_read_skips_corrupt_trailing_line(tmp_path):
    sb.emit(tmp_path, "discovery", {"ok": 1})
    with open(tmp_path / sb.BUS_FILE, "a") as fh:
        fh.write('{"partial": ')  # no newline, no close
    got = sb.read(tmp_path, kinds={"discovery"})
    assert len(got) == 1 and got[0]["detail"]["ok"] == 1


def test_concurrent_appends_no_interleave(tmp_path):
    def worker(k):
        for i in range(50):
            sb.emit(tmp_path, "discovery", {"k": k, "i": i})

    ts = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    lines = (tmp_path / sb.BUS_FILE).read_text().splitlines()
    assert len(lines) == 400
    for ln in lines:  # every line is a complete, parseable record
        json.loads(ln)
