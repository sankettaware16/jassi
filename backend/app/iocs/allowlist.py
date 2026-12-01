"""Built-in safety allowlist and DB allowlist matching."""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from urllib.parse import urlsplit

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models import AllowEntry

Net = ipaddress.IPv4Network | ipaddress.IPv6Network

BUILTIN_NETWORKS: list[tuple[str, str]] = [
    ("0.0.0.0/8", "this-network"), ("10.0.0.0/8", "private (RFC1918)"),
    ("100.64.0.0/10", "carrier-grade NAT"), ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"), ("172.16.0.0/12", "private (RFC1918)"),
    ("192.0.0.0/24", "IETF protocol assignments"), ("192.0.2.0/24", "documentation"),
    ("192.88.99.0/24", "6to4 relay anycast"), ("192.168.0.0/16", "private (RFC1918)"),
    ("198.18.0.0/15", "benchmarking"), ("198.51.100.0/24", "documentation"),
    ("203.0.113.0/24", "documentation"), ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"), ("255.255.255.255/32", "broadcast"),
    ("::/128", "unspecified"), ("::1/128", "loopback"), ("::ffff:0:0/96", "IPv4-mapped"),
    ("64:ff9b::/96", "NAT64"), ("64:ff9b:1::/48", "NAT64 local"), ("100::/64", "discard-only"),
    ("2001:db8::/32", "documentation"), ("2001:10::/28", "ORCHID"), ("2001:20::/28", "ORCHIDv2"),
    ("2002::/16", "6to4"), ("3fff::/20", "documentation"), ("fc00::/7", "unique local"),
    ("fe80::/10", "link-local"), ("fec0::/10", "site-local"), ("ff00::/8", "multicast"),
]

PUBLIC_RESOLVERS = [
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
    "2620:119:35::35", "2620:119:53::53",
]

CRITICAL_DOMAINS = [
    "google.com", "googleapis.com", "gstatic.com", "gmail.com", "youtube.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "office.com", "office365.com",
    "microsoftonline.com", "live.com", "outlook.com", "azure.com", "bing.com", "msftncsi.com",
    "apple.com", "icloud.com", "mzstatic.com", "amazon.com", "amazonaws.com", "cloudflare.com",
    "akamai.net", "akamaiedge.net", "akamaitechnologies.com", "fastly.net", "github.com",
    "githubusercontent.com", "gitlab.com", "mozilla.org", "mozilla.net", "ubuntu.com",
    "canonical.com", "debian.org", "redhat.com", "letsencrypt.org", "digicert.com",
    "sectigo.com", "globalsign.com", "verisign.com", "pki.goog", "facebook.com",
    "whatsapp.net", "okta.com", "salesforce.com", "zoom.us", "slack.com", "dropbox.com",
    "elastic.co",
]

_BUILTIN_NETS: list[tuple[Net, str]] = [(ipaddress.ip_network(n), r) for n, r in BUILTIN_NETWORKS]
_RESOLVERS = {ipaddress.ip_address(a) for a in PUBLIC_RESOLVERS}
_CRITICAL = set(CRITICAL_DOMAINS)
MIN_PREFIX = {4: 8, 6: 19}


def _suffix_match(domain: str, entries: set[str]) -> str | None:
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        cand = ".".join(labels[i:])
        if cand in entries:
            return cand
    return None


def _net(value: str) -> Net | None:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


def _builtin_net(net: Net) -> str | None:
    if net.prefixlen < MIN_PREFIX[net.version]:
        return f"built-in: network too broad (/{net.prefixlen})"
    for bn, reason in _BUILTIN_NETS:
        if bn.version == net.version and net.overlaps(bn):
            return f"built-in: {reason} {bn}"
    for r in _RESOLVERS:
        if r.version == net.version and r in net:
            return f"built-in: public DNS resolver {r}"
    return None


def builtin_reason(type_: str, value: str) -> str | None:
    """Reason a normalised indicator must never be delivered, or None."""
    if type_ in ("ip", "cidr"):
        net = _net(value)
        if net is None:
            return None
        if type_ == "ip" and net.network_address in _RESOLVERS:
            return f"built-in: public DNS resolver {value}"
        return _builtin_net(net)
    if type_ == "domain":
        hit = _suffix_match(value, _CRITICAL)
        return f"built-in: critical domain {hit}" if hit else None
    if type_ == "url":
        host = (urlsplit(value).hostname or "").strip("[]")
        net = _net(host) if host else None
        if net is not None:
            r = _builtin_net(net)
            return r if r and "resolver" not in r else None
    return None


class Allowlist:
    """Snapshot of the DB allowlist (non-expired entries) plus the built-in safety list."""

    def __init__(self, entries: list[tuple[str, str, str | None]]):
        self.domains: dict[str, str] = {}
        self.nets: list[tuple[Net, str]] = []
        self.urls: list[tuple[str, str]] = []
        for type_, value, reason in entries:
            label = f"allowlist: {reason or value}"
            if type_ == "domain":
                self.domains[value.lower().rstrip(".")] = label
            elif type_ in ("ip", "cidr"):
                net = _net(value)
                if net is not None:
                    self.nets.append((net, label))
            elif type_ == "url":
                self.urls.append((value, label))
        self._domain_set = set(self.domains)

    @classmethod
    def load(cls, db: Session, now: datetime | None = None) -> Allowlist:
        now = now or datetime.now(timezone.utc)
        rows = db.execute(
            select(AllowEntry.type, AllowEntry.value, AllowEntry.reason).where(
                or_(AllowEntry.expires_at.is_(None), AllowEntry.expires_at > now)
            )
        ).all()
        return cls([tuple(r) for r in rows])

    def db_reason(self, type_: str, value: str) -> str | None:
        if type_ in ("ip", "cidr"):
            net = _net(value)
            if net is None:
                return None
            for an, label in self.nets:
                if an.version == net.version and net.overlaps(an):
                    return label
            return None
        if type_ == "domain":
            hit = _suffix_match(value, self._domain_set)
            return self.domains[hit] if hit else None
        if type_ == "url":
            for prefix, label in self.urls:
                if value.startswith(prefix):
                    return label
            host = (urlsplit(value).hostname or "").strip("[]")
            if host in self.domains:
                return self.domains[host]
            net = _net(host) if host else None
            if net is not None:
                for an, label in self.nets:
                    if an.version == net.version and net.subnet_of(an):
                        return label
        return None

    def matches(self, type_: str, value: str) -> str | None:
        """Reason the indicator is allowlisted (built-in first, then DB), or None."""
        return builtin_reason(type_, value) or self.db_reason(type_, value)
