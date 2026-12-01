"""Generic feed: any text / CSV / JSON-lines URL list with configurable parsing."""
from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterator

from app.connectors.base import CATEGORIES, ConnectorError, Indicator, register
from app.connectors.feed_common import (
    MAX_ITEMS_FIELD,
    FeedConnector,
    detect_type,
    refang,
    strip_port,
)


def _dig(obj, key: str):
    for part in key.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


@register
class GenericFeed(FeedConnector):
    kind = "generic_feed"
    name = "Generic feed (URL)"
    description = "Any public or private block list: plain text, CSV or JSON lines, with optional regex extraction."
    homepage = ""
    key_optional = True
    key_help = "Optional secret sent in the header named in 'Auth header' (e.g. Authorization: Bearer ...)."
    ioc_types = ["ip", "cidr", "domain", "url"]
    default_schedule_minutes = 60
    default_reliability = "C"
    fields = [
        {"name": "url", "label": "Feed URL", "type": "text", "default": ""},
        {"name": "ioc_type", "label": "Indicator type", "type": "select", "default": "auto",
         "options": ["auto", "ip", "cidr", "domain", "url"], "help": "'auto' detects the type of every line."},
        {"name": "format", "label": "Format", "type": "select", "default": "text", "options": ["text", "csv", "jsonl"]},
        {"name": "column", "label": "Column", "type": "text", "default": "",
         "help": "CSV: 0-based column index. JSON lines: key (dots for nesting). Text: unused."},
        {"name": "regex", "label": "Extraction regex", "type": "text", "default": "",
         "help": "Optional. Every match (group 1 if present) on each line becomes an indicator."},
        {"name": "category", "label": "Category", "type": "select", "default": "suspicious", "options": CATEGORIES},
        {"name": "confidence", "label": "Confidence (0-100)", "type": "number", "default": 70},
        {"name": "auth_header", "label": "Auth header name", "type": "text", "default": "Authorization"},
        MAX_ITEMS_FIELD,
    ]

    def _url(self) -> str:
        url = str(self.cfg("url", "") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ConnectorError("Set the feed URL (http:// or https://)")
        return url

    def _headers(self) -> dict:
        if not self.secret:
            return {}
        return {str(self.cfg("auth_header", "Authorization") or "Authorization"): self.secret}

    def _regex(self) -> re.Pattern | None:
        pat = str(self.cfg("regex", "") or "")
        if not pat:
            return None
        try:
            return re.compile(pat)
        except re.error as e:
            raise ConnectorError(f"Invalid regex: {e}") from e

    def test(self) -> tuple[bool, str]:
        try:
            url = self._url()
            self._regex()
        except ConnectorError as e:
            return False, str(e)
        return self.probe(url, headers=self._headers())

    def _values(self) -> Iterator[str]:
        fmt = self.cfg("format", "text")
        column = str(self.cfg("column", "") or "").strip()
        rx = self._regex()
        comment = "" if fmt == "jsonl" else "#"
        lines = self.data_lines(self._url(), comment=comment, headers=self._headers()) if comment else (
            ln.strip() for ln in self.stream_lines(self._url(), headers=self._headers()) if ln.strip())
        if fmt == "csv":
            idx = int(column) if column.lstrip("-").isdigit() else 0
            for row in csv.reader(lines):
                if row and -len(row) <= idx < len(row):
                    yield from self._extract(row[idx], rx)
        elif fmt == "jsonl":
            key = column or "indicator"
            for line in lines:
                try:
                    v = _dig(json.loads(line), key)
                except ValueError:
                    continue
                if isinstance(v, str):
                    yield from self._extract(v, rx)
        else:
            for line in lines:
                if rx:
                    yield from self._extract(line, rx)
                else:
                    yield line.split()[0]

    @staticmethod
    def _extract(text: str, rx: re.Pattern | None) -> Iterator[str]:
        if not rx:
            yield text.strip()
            return
        for m in rx.finditer(text):
            yield (m.group(1) if rx.groups else m.group(0)).strip()

    def fetch(self) -> Iterator[Indicator]:
        ioc_type = self.cfg("ioc_type", "auto")
        category = self.cfg("category", "suspicious")
        cats = [category] if category in CATEGORIES else ["suspicious"]
        try:
            conf = min(100, max(0, int(self.cfg("confidence", 70))))
        except (TypeError, ValueError):
            conf = 70

        def rows() -> Iterator[Indicator]:
            for raw in self._values():
                value = refang(raw)
                if not value:
                    continue
                detected = detect_type(value)
                if ioc_type == "auto":
                    if not detected:
                        continue
                    itype = detected
                elif ioc_type in ("ip", "cidr") and detected in ("ip", "cidr"):
                    itype = detected
                else:
                    itype = ioc_type
                if itype == "ip":
                    value = strip_port(value)
                yield Indicator(type=itype, value=value, confidence=conf, categories=list(cats),
                                tags=["generic-feed"])
        self._url()
        return self.capped(rows())
