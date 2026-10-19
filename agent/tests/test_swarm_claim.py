import threading

from amaterasu.agent import swarm_claim as sc


def test_claim_then_second_owner_blocked(tmp_path):
    a = sc.claim(tmp_path, "https://x||idor", owner="A", ttl=300, now=1000)
    assert a is not None and a.owner == "A"
    b = sc.claim(tmp_path, "https://x||idor", owner="B", ttl=300, now=1001)
    assert b is None


def test_expired_lease_reclaimed_with_higher_token(tmp_path):
    a = sc.claim(tmp_path, "k", owner="A", ttl=100, now=1000)
    b = sc.claim(tmp_path, "k", owner="B", ttl=100, now=1200)  # A expired
    assert b is not None and b.owner == "B" and b.token > a.token


def test_verify_fails_for_zombie_after_reclaim(tmp_path):
    a = sc.claim(tmp_path, "k", owner="A", ttl=100, now=1000)
    sc.claim(tmp_path, "k", owner="B", ttl=100, now=1200)  # reclaimed
    assert sc.verify(tmp_path, a, now=1250) is False  # A is a zombie


def test_release_frees_key(tmp_path):
    a = sc.claim(tmp_path, "k", owner="A", ttl=300, now=1000)
    sc.release(tmp_path, a)
    assert sc.claim(tmp_path, "k", owner="B", ttl=300, now=1001) is not None


def test_concurrent_claim_exactly_one_winner(tmp_path):
    wins = []

    def go(o):
        c = sc.claim(tmp_path, "k", owner=o, ttl=300, now=1000)
        if c:
            wins.append(o)

    ts = [threading.Thread(target=go, args=(f"o{i}",)) for i in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(wins) == 1


def test_reap_expired_counts(tmp_path):
    sc.claim(tmp_path, "k1", owner="A", ttl=50, now=1000)
    sc.claim(tmp_path, "k2", owner="A", ttl=50, now=1000)
    assert sc.reap_expired(tmp_path, now=2000) == 2


def test_renew_extends_for_current_owner(tmp_path):
    a = sc.claim(tmp_path, "k", owner="A", ttl=100, now=1000)
    a2 = sc.renew(tmp_path, a, ttl=100, now=1050)
    assert a2 is not None and a2.expires_at == 1150
    assert sc.verify(tmp_path, a2, now=1140) is True
