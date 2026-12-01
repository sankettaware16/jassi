import pytest

from app.iocs.allowlist import Allowlist, builtin_reason
from app.iocs.normalize import detect_type, normalize


@pytest.mark.parametrize("t,v,expected", [
    ("ip", " 1.2.3.4 ", ("ip", "1.2.3.4")),
    ("ip", "1.2.3[.]4", ("ip", "1.2.3.4")),
    ("ip", "1.2.3.4:8080", ("ip", "1.2.3.4")),
    ("ip", "[2001:DB8::1]:443", ("ip", "2001:db8::1")),
    ("ip", "2001:0db8:0000::0001", ("ip", "2001:db8::1")),
    ("ip", "::ffff:5.6.7.8", ("ip", "5.6.7.8")),
    ("ip", "1.2.3.0/24", ("cidr", "1.2.3.0/24")),
    ("ip", "999.1.1.1", None),
    ("cidr", "1.2.3.4/24", ("cidr", "1.2.3.0/24")),
    ("cidr", "1.2.3.4/32", ("ip", "1.2.3.4")),
    ("cidr", "2001:db8::1/128", ("ip", "2001:db8::1")),
    ("cidr", "nonsense", None),
    ("domain", "Evil.Example.COM.", ("domain", "evil.example.com")),
    ("domain", "evil[.]example[.]com", ("domain", "evil.example.com")),
    ("domain", "'*.bad.co.uk'", ("domain", "bad.co.uk")),
    ("domain", "bücher.de", ("domain", "xn--bcher-kva.de")),
    ("domain", "com", None),
    ("domain", "co.uk", None),
    ("domain", "localhost", None),
    ("domain", "foo.notarealtld", None),
    ("domain", "-bad-.com", None),
    ("domain", "9.9.9.10", ("ip", "9.9.9.10")),
    ("domain", "hxxp://evil.com/path", ("domain", "evil.com")),
    ("url", "hxxps://Evil.COM/a/b?x=1#frag", ("url", "https://evil.com/a/b?x=1")),
    ("url", "evil.com/login.php", ("url", "http://evil.com/login.php")),
    ("url", "http://evil.com", ("url", "http://evil.com/")),
    ("url", "http://evil.com:80/x", ("url", "http://evil.com/x")),
    ("url", "https://evil.com:8443/x", ("url", "https://evil.com:8443/x")),
    ("url", "http://1.2.3.4:8080/bins/x.sh", ("url", "http://1.2.3.4:8080/bins/x.sh")),
    ("url", "hxxp://evil[.]com[/]x", ("url", "http://evil.com/x")),
    ("url", "ftp://evil.com/x", None),
    ("url", "javascript:alert(1)", None),
    ("url", "http://" + "a" * 10 + ".com/" + "x" * 3000, None),
    ("auto", "1.2.3.4", ("ip", "1.2.3.4")),
    ("auto", "10.0.0.0/8", ("cidr", "10.0.0.0/8")),
    ("auto", "evil.com", ("domain", "evil.com")),
    ("auto", "http://evil.com/x", ("url", "http://evil.com/x")),
    ("auto", "", None),
    ("bogus", "evil.com", None),
])
def test_normalize(t, v, expected):
    assert normalize(t, v) == expected


def test_detect_type():
    assert detect_type("hxxp://a.com") == "url"
    assert detect_type("a.com/x") == "url"
    assert detect_type("2001:db8::/32") == "cidr"
    assert detect_type("just words") is None


@pytest.mark.parametrize("t,v", [
    ("ip", "10.1.2.3"), ("ip", "127.0.0.1"), ("ip", "100.64.1.1"), ("ip", "169.254.1.1"),
    ("ip", "224.0.0.1"), ("ip", "192.0.2.5"), ("ip", "8.8.8.8"), ("ip", "1.1.1.1"),
    ("ip", "fe80::1"), ("ip", "fd00::5"), ("ip", "2001:4860:4860::8888"),
    ("cidr", "8.8.8.0/24"), ("cidr", "10.0.0.0/16"), ("cidr", "4.0.0.0/6"),
    ("domain", "google.com"), ("domain", "update.microsoft.com"), ("url", "http://192.168.1.1/x"),
])
def test_builtin_allowlist_hits(t, v):
    assert builtin_reason(t, v)


@pytest.mark.parametrize("t,v", [
    ("ip", "45.33.32.156"), ("cidr", "45.33.0.0/16"), ("domain", "evil-google.com"),
    ("domain", "google.com.evil.ru"), ("url", "https://sites.google.com/phish"),
    ("url", "http://8.8.8.8/x"),
])
def test_builtin_allowlist_misses(t, v):
    assert builtin_reason(t, v) is None


def test_db_allowlist_matching():
    al = Allowlist([
        ("domain", "corp.example", "our domain"), ("cidr", "45.10.0.0/16", "office"),
        ("ip", "46.1.1.1", None), ("url", "https://cdn.vendor.com/safe/", "vendor"),
    ])
    assert al.matches("domain", "corp.example")
    assert al.matches("domain", "mail.corp.example")
    assert al.matches("domain", "notcorp.example") is None
    assert al.matches("ip", "45.10.3.4")
    assert al.matches("cidr", "45.0.0.0/8")
    assert al.matches("ip", "46.1.1.1")
    assert al.matches("ip", "46.1.1.2") is None
    assert al.matches("url", "https://cdn.vendor.com/safe/file.js")
    assert al.matches("url", "https://cdn.vendor.com/other") is None
    assert al.matches("url", "http://corp.example/login")
    assert al.matches("url", "http://x.corp.example/login") is None
    assert al.matches("url", "https://google.com/x") is None
    assert al.matches("domain", "google.com").startswith("built-in")
