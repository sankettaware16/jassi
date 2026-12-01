"""Indicator validation and canonicalisation: refang, canonical IPs/CIDRs, domains, URLs."""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

import tldextract

IOC_TYPES = ("ip", "cidr", "domain", "url")
MAX_URL_LEN = 2048
MAX_DOMAIN_LEN = 253

_extract = tldextract.TLDExtract(suffix_list_urls=())

_REFANG = [
    (re.compile(r"h(?:xx|XX|xX|Xx|\*\*)p(s?)", re.I), r"http\1"),
    (re.compile(r"f(?:x|X)p", re.I), "ftp"),
    (re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}", re.I), "."),
    (re.compile(r"\[\s*:\s*\]|\(\s*:\s*\)"), ":"),
    (re.compile(r"\[\s*/\s*\]"), "/"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
]
_STRIP = " \t\r\n\"'`<>,;"
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_HOSTISH = re.compile(r"^[^\s/?#]+\.[^\s/?#]+([/?#].*)?$")


def refang(value: str) -> str:
    """Undo common defanging (hxxp, [.], (.), [:], [dot]) and strip whitespace/quotes."""
    v = (value or "").strip(_STRIP)
    for pat, rep in _REFANG:
        v = pat.sub(rep, v)
    return v.strip(_STRIP)


def _ip(value: str) -> str | None:
    v = value.strip()
    if v.startswith("[") and "]" in v:  # [v6]:port
        v = v[1:v.index("]")]
    elif v.count(":") == 1:  # v4:port
        host, _, port = v.partition(":")
        if port.isdigit():
            v = host
    v = v.split("%", 1)[0]  # zone id
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return str(ip)


def _cidr(value: str) -> tuple[str, str] | None:
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    if net.prefixlen == net.max_prefixlen:
        return "ip", str(net.network_address)
    return "cidr", str(net)


@lru_cache(maxsize=65536)
def _domain(value: str) -> str | None:
    v = value.strip().lower().rstrip(".")
    while v.startswith("*."):
        v = v[2:]
    v = v.lstrip(".")
    if not v or len(v) > MAX_DOMAIN_LEN or "." not in v:
        return None
    try:
        v = v.encode("idna").decode("ascii")
    except UnicodeError:
        if not v.isascii():
            return None
    labels = v.split(".")
    if any(not _LABEL.match(lbl) for lbl in labels):
        return None
    ext = _extract(v)
    if not ext.suffix or not ext.domain:
        return None
    return v


def _url(value: str) -> str | None:
    v = value.strip()
    if "://" not in v:
        if v.startswith("//"):
            v = "http:" + v
        elif _HOSTISH.match(v):
            v = "http://" + v
        else:
            return None
    try:
        parts = urlsplit(v)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    host_raw = parts.hostname
    ip = _ip(host_raw)
    if ip is not None:
        host = f"[{ip}]" if ":" in ip else ip
    else:
        host = _domain(host_raw)
        if host is None:
            return None
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    userinfo = parts.netloc.rpartition("@")[0]
    netloc = f"{userinfo}@{host}" if userinfo else host
    path = parts.path or "/"
    out = urlunsplit((scheme, netloc, path, parts.query, ""))
    if len(out) > MAX_URL_LEN or any(c.isspace() for c in out):
        return None
    return out


def detect_type(value: str) -> str | None:
    """Best-effort type for a raw value: ip, cidr, domain or url (None if unrecognisable)."""
    v = refang(value)
    if not v:
        return None
    if "://" in v or v.startswith("//"):
        return "url"
    if _ip(v):
        return "ip"
    if "/" in v:
        if _cidr(v):
            return "cidr"
        return "url" if _url(v) else None
    if _domain(v):
        return "domain"
    return None


def normalize(type_: str, value: str) -> tuple[str, str] | None:
    """Validate and canonicalise one indicator. Returns (type, value) — type may change
    (e.g. a /32 CIDR becomes an ip, an IP given as domain becomes ip) — or None if invalid."""
    if value is None:
        return None
    v = refang(str(value))
    if not v:
        return None
    t = (type_ or "auto").lower()
    if t in ("auto", ""):
        t = detect_type(v) or ""
    if t in ("ipv4", "ipv6", "ip-dst", "ip-src", "ipv4-addr", "ipv6-addr"):
        t = "ip"
    elif t in ("hostname", "fqdn", "domain-name"):
        t = "domain"
    if t == "ip":
        if "/" in v:
            return _cidr(v)
        ip = _ip(v)
        return ("ip", ip) if ip else None
    if t == "cidr":
        return _cidr(v)
    if t == "domain":
        if "://" in v or "/" in v:
            u = _url(v)
            if u is None:
                return None
            v = urlsplit(u).hostname or ""
        ip = _ip(v)
        if ip:
            return "ip", ip
        d = _domain(v)
        return ("domain", d) if d else None
    if t == "url":
        u = _url(v)
        return ("url", u) if u else None
    return None
