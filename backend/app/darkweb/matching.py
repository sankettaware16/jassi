"""Asset matching helpers shared by DarkWatch connectors (false-positive guards live here)."""
from __future__ import annotations

import hashlib
import re
from functools import lru_cache

import tldextract

MIN_TERM_LEN = 4
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# Generic words that appear in most leak-site / onion titles: never matched on their own.
COMMON_WORDS = frozenset("""
about access account admin bank breach cloud company corp data database digital download dump
email file files free from full global group hack hacked health home info internet leak leaked
leaks login mail media more network news online part password post sale secure security service
services shop software solutions source sources store system systems team tech test update user
users with world
""".split())

_extract = tldextract.TLDExtract(suffix_list_urls=())


def fingerprint(source: str, *key: str) -> str:
    """Stable finding id: sha256 of the source plus its unique key parts (case-insensitive)."""
    raw = "|".join([source, *(str(k).strip().lower() for k in key)])
    return hashlib.sha256(raw.encode()).hexdigest()


def split_domain(host: str) -> tuple[str, str, str]:
    """(subdomain, domain label, suffix) for a host name, e.g. 'a.acme.co.uk' -> ('a','acme','co.uk')."""
    ext = _extract(host.strip().lower().rstrip("."))
    return ext.subdomain, ext.domain, ext.suffix


def registered_domain(host: str) -> str:
    _, dom, suf = split_domain(host)
    return f"{dom}.{suf}" if dom and suf else dom


def root_label(domain: str) -> str:
    """Brand label of a domain: 'acme' for www.acme.com."""
    return split_domain(domain)[1]


def is_same_or_subdomain(host: str, domain: str) -> bool:
    host, domain = host.strip().lower().rstrip("."), domain.strip().lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def is_safe_term(term: str) -> bool:
    """False for terms too short or too generic to match without flooding false positives."""
    term = term.strip()
    return len(term) >= MIN_TERM_LEN and term.lower() not in COMMON_WORDS


@lru_cache(maxsize=1024)
def term_pattern(term: str) -> re.Pattern | None:
    """Case-insensitive whole-word pattern for a term; None if the term is too short/generic to be safe."""
    term = term.strip()
    if not is_safe_term(term):
        return None
    return re.compile(r"(?<![A-Za-z0-9])" + re.escape(term) + r"(?![A-Za-z0-9])", re.IGNORECASE)


def contains_term(text: str | None, term: str) -> bool:
    pat = term_pattern(term)
    return bool(text and pat and pat.search(text))


def search_terms(asset: dict) -> list[str]:
    """Terms worth searching for an asset (domain, its brand label, the email, the keyword)."""
    kind, value = asset["kind"], asset["value"].strip()
    if kind == "domain":
        label = root_label(value)
        return [value] + ([label] if is_safe_term(label) else [])
    if kind in ("email", "keyword", "brand", "ip"):
        return [value] if is_safe_term(value) or kind == "ip" else []
    return []


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def max_severity(*sevs: str) -> str:
    return max(sevs, key=lambda s: SEVERITY_RANK.get(s, 0))


def count_bucket(n: int) -> str:
    """Order-of-magnitude bucket so small count drift does not re-alert: 0, 1-9, 10-99, ..."""
    if n <= 0:
        return "0"
    return f"1e{len(str(int(n))) - 1}"
