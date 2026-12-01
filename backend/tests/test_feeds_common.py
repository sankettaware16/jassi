from datetime import datetime, timezone

import httpx
import pytest
import respx

import app.connectors  # noqa: F401  (fills the registry)
from app.connectors.base import CATEGORIES, REGISTRY, ConnectorError, make_http
from app.connectors.feed_common import (
    categorize,
    detect_type,
    parse_ts,
    refang,
    strip_port,
)

FEED_KINDS = {
    "abuseipdb_blacklist", "otx_pulses", "openphish", "urlhaus", "feodo_tracker", "sslbl_ip", "threatfox",
    "spamhaus_drop", "et_compromised", "cins_army", "blocklist_de", "tor_exits", "dshield_block",
    "phishing_army", "botvrij", "misp", "generic_feed",
}


def test_all_feeds_registered_with_sane_metadata():
    assert FEED_KINDS <= set(REGISTRY)
    for kind in FEED_KINDS:
        meta = REGISTRY[kind].meta()
        assert meta["category"] == "feed"
        assert meta["default_reliability"] in "ABCDE"
        assert meta["default_schedule_minutes"] >= 30
        assert meta["ioc_types"] and set(meta["ioc_types"]) <= {"ip", "cidr", "domain", "url"}
        assert meta["name"] and meta["description"]
        for f in meta["fields"]:
            assert {"name", "label", "type"} <= set(f)


def test_abuseipdb_schedule_respects_free_plan():
    assert REGISTRY["abuseipdb_blacklist"].default_schedule_minutes * 5 >= 24 * 60


@pytest.mark.parametrize("value,expected", [
    ("1.2.3.4", "ip"), ("2001:db8::1", "ip"), ("1.2.3.4:8080", "ip"), ("10.0.0.0/8", "cidr"),
    ("evil.example.com", "domain"), ("evil[.]example[.]com", "domain"), ("hxxp://evil.com/a", "url"),
    ("https://x.y/z?a=1", "url"), ("not a value", None), ("foo", None), ("", None), ("bad.com:443", "domain"),
])
def test_detect_type(value, expected):
    assert detect_type(value) == expected


def test_helpers():
    assert refang("hxxps://a[.]b") == "https://a.b"
    assert strip_port("1.2.3.4:443") == "1.2.3.4"
    assert strip_port("[2001:db8::1]:443") == "2001:db8::1"
    assert strip_port("2001:db8::1") == "2001:db8::1"
    assert parse_ts("2024-01-02 03:04:05") == datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert parse_ts("2024-01-02 03:04:05 UTC") == datetime(2024, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert parse_ts("2024-01-02T03:04:05+02:00") == datetime(2024, 1, 2, 1, 4, 5, tzinfo=timezone.utc)
    assert parse_ts("2024-01-02T03:04:05.123Z").tzinfo is not None
    assert parse_ts("1700000000").year == 2023
    assert parse_ts("garbage") is None and parse_ts(None) is None


def test_categorize():
    assert categorize(["Cobalt Strike beacon"]) == ["c2"]
    assert "ransomware" in categorize(["LockBit 3.0 affiliate"])
    assert "phishing" in categorize(["Phishing kit"])
    assert categorize(["operate", "pirate"]) == []
    assert categorize([], default="suspicious") == ["suspicious"]
    assert set(categorize(["botnet", "mirai", "scanner", "RAT", "spam", "tor"])) <= set(CATEGORIES)


@respx.mock
def test_auth_error_raises_connector_error():
    respx.get("https://openphish.com/feed.txt").mock(return_value=httpx.Response(403))
    with make_http() as http:
        c = REGISTRY["openphish"]({}, None, http)
        with pytest.raises(ConnectorError, match="403"):
            list(c.fetch())
        ok, msg = c.test()
        assert not ok and "403" in msg


@respx.mock
def test_max_items_cap():
    respx.get("https://check.torproject.org/torbulkexitlist").mock(
        return_value=httpx.Response(200, text="\n".join(f"1.1.1.{i}" for i in range(50))))
    with make_http() as http:
        assert len(list(REGISTRY["tor_exits"]({"max_items": 7}, None, http).fetch())) == 7
