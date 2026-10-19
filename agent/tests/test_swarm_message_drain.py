from amaterasu.agent import swarm_bus as sb


def test_drain_messages_fail_closed(tmp_path):
    sb.emit(tmp_path, "message", {"seed_host": "in.x.com", "suspected": ["idor"]})
    sb.emit(tmp_path, "message", {"seed_host": "evil.com", "suspected": ["rce"]})
    sb.emit(tmp_path, "message", {"suspected": ["xss"]})  # no host
    acc, rej = sb.drain_messages(tmp_path, lambda h: h == "in.x.com")
    assert [m["detail"]["seed_host"] for m in acc] == ["in.x.com"]
    assert len(rej) == 2


def test_drain_messages_since_ts(tmp_path):
    a = sb.emit(tmp_path, "message", {"seed_host": "in.x.com", "suspected": ["idor"]})
    sb.emit(tmp_path, "message", {"seed_host": "in.x.com", "suspected": ["sqli"]})
    acc, _ = sb.drain_messages(tmp_path, lambda h: True, since_ts=a["ts"])
    assert [m["detail"]["suspected"] for m in acc] == [["sqli"]]
