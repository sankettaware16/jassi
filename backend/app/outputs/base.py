"""Output contract (docs/ARCHITECTURE.md "Outputs") and ECS document builder."""
from __future__ import annotations

import hashlib
import ipaddress

import httpx

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class Output:
    kind: str = ""
    name: str = ""
    description: str = ""
    requires_secret: bool = False
    secret_label: str = "Secret"
    fields: list[dict] = []

    def __init__(self, config: dict | None, secret: str | None, http: httpx.Client):
        self.config = config or {}
        self.secret = secret
        self.http = http

    def cfg(self, name: str, default=None):
        v = self.config.get(name)
        if v in (None, ""):
            for f in self.fields:
                if f["name"] == name:
                    return f.get("default", default)
            return default
        return v

    def test(self) -> tuple[bool, str]:
        return True, "OK"

    def setup(self) -> None:
        return None

    def push(self, upserts: list[dict], deletes: list[dict]) -> dict:
        raise NotImplementedError

    @classmethod
    def meta(cls) -> dict:
        return {"kind": cls.kind, "name": cls.name, "description": cls.description,
                "requires_secret": cls.requires_secret, "secret_label": cls.secret_label,
                "fields": cls.fields}


OUTPUT_REGISTRY: dict[str, type[Output]] = {}


def register_output(cls: type[Output]) -> type[Output]:
    OUTPUT_REGISTRY[cls.kind] = cls
    return cls


def doc_id(type_: str, value: str) -> str:
    return hashlib.sha1(f"{type_}:{value}".encode()).hexdigest()


def _confidence_label(score: int) -> str:
    if score >= 70:
        return "High"
    if score >= 45:
        return "Medium"
    if score >= 20:
        return "Low"
    return "None"


def ioc_doc(ioc, sources: list[str]) -> dict:
    """ECS threat.indicator document for one IOC (works with Elastic Security indicator match)."""
    ind: dict = {
        "first_seen": ioc.first_seen.isoformat(),
        "last_seen": ioc.last_seen.isoformat(),
        "modified_at": ioc.updated_at.isoformat() if ioc.updated_at else None,
        "confidence": _confidence_label(ioc.score),
        "provider": ", ".join(sources)[:1024],
        "marking": {"tlp": "WHITE"},
        "description": f"Jassi {ioc.effective_severity} ({ioc.score}/100) seen by {ioc.source_count} source(s)",
    }
    if ioc.type == "ip":
        ind["type"] = "ipv6-addr" if ":" in ioc.value else "ipv4-addr"
        ind["ip"] = ioc.value
    elif ioc.type == "cidr":
        net = ipaddress.ip_network(ioc.value, strict=False)
        ind["type"] = "ipv6-addr" if net.version == 6 else "ipv4-addr"
        ind["ip"] = ioc.value  # ES ip_range-compatible string; template maps as keyword+ip_range in jassi.cidr
    elif ioc.type == "domain":
        ind["type"] = "domain-name"
        ind["url"] = {"domain": ioc.value}
    else:
        ind["type"] = "url"
        ind["url"] = {"full": ioc.value, "original": ioc.value}
    return {
        "@timestamp": (ioc.updated_at or ioc.last_seen).isoformat(),
        "event": {"kind": "enrichment", "category": ["threat"], "type": ["indicator"],
                  "dataset": "jassi.indicator", "module": "jassi"},
        "threat": {"indicator": ind, "feed": {"name": "Jassi"}},
        "jassi": {
            "id": ioc.id, "ioc_type": ioc.type, "value": ioc.value, "score": ioc.score,
            "severity": ioc.effective_severity, "status": ioc.status,
            "source_count": ioc.source_count, "sources": sources,
            "categories": list(ioc.categories or []),
            "expires_at": ioc.expires_at.isoformat() if ioc.expires_at else None,
        },
        "labels": {"severity": ioc.effective_severity},
        "tags": list(ioc.tags or []) + list(ioc.categories or []),
    }
