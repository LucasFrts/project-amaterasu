from pathlib import Path

from amaterasu.arsenal.egress import vpngate
from amaterasu.arsenal.egress.config import (COUNTRY_ALLOWLIST, MIN_SCORE,
                                             MIN_UPTIME_MS)

FIXTURE = Path(__file__).parent / "fixtures" / "vpngate_sample.csv"


def test_parse_relays_reads_rows_by_header_name():
    relays = vpngate.parse_relays(FIXTURE.read_text())
    assert {r.country for r in relays} == {"US", "NL", "FR", "JP"}
    a = next(r for r in relays if r.host_ip == "1.1.1.1")
    assert a.score == 5_000_000
    assert a.uptime_ms == 7_200_000


def test_select_applies_country_score_uptime_filters_then_topn():
    relays = vpngate.parse_relays(FIXTURE.read_text())
    chosen = vpngate.select_relays(relays, allowlist=COUNTRY_ALLOWLIST,
                                   min_score=MIN_SCORE, min_uptime=MIN_UPTIME_MS, n=5)
    assert [r.host_ip for r in chosen] == ["1.1.1.1"]


def test_select_sorts_by_score_desc_and_caps_at_n():
    relays = vpngate.parse_relays(FIXTURE.read_text())
    # loosen filters so >1 survive, prove ordering + cap
    chosen = vpngate.select_relays(relays, allowlist=("US", "NL", "FR", "JP"),
                                   min_score=0, min_uptime=0, n=2)
    assert [r.host_ip for r in chosen] == ["4.4.4.4", "1.1.1.1"]  # 9M, 5M


def test_write_pool_decodes_base64_to_ovpn_files(tmp_path):
    relays = vpngate.parse_relays(FIXTURE.read_text())
    a = [r for r in relays if r.host_ip == "1.1.1.1"]
    paths = vpngate.write_pool(a, tmp_path)
    assert len(paths) == 1
    assert paths[0].read_text() == "OVPN_A"
    assert paths[0].name == "relay-0.ovpn"
