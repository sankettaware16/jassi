"""GitHub code search: public code mentioning your domain next to credentials."""
from __future__ import annotations

import logging
import time
from collections.abc import Iterable

from app.connectors.base import Connector, ConnectorError, Finding, register
from app.darkweb.matching import fingerprint

log = logging.getLogger(__name__)
API = "https://api.github.com"
TOKEN_NEEDED = "GitHub token needed: code search requires authentication (a classic or fine-grained token with no scopes is enough)"


@register
class GithubLeaks(Connector):
    kind = "github_leaks"
    name = "GitHub leak search"
    category = "darkweb"
    description = ("Searches public GitHub code for your domains next to passwords, secrets or API "
                   "keys (leaked configs, scripts, credentials).")
    homepage = "https://github.com/settings/tokens"
    key_optional = True
    key_help = "Personal access token (no scopes needed). Without it this source is idle."
    default_schedule_minutes = 720
    default_reliability = "C"
    fields = [
        {"name": "ignore_orgs", "label": "Ignore repos owned by (comma list)", "type": "text",
         "default": "", "help": "Your own GitHub organisations, to skip expected matches."},
        {"name": "max_assets", "label": "Max domains per scan", "type": "number", "default": 10},
        {"name": "delay_seconds", "label": "Delay between searches (s)", "type": "number",
         "default": 7, "help": "Code search allows 10 requests/minute."},
    ]

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.secret}", "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28"}

    def test(self) -> tuple[bool, str]:
        if not self.secret:
            return False, TOKEN_NEEDED
        try:
            d = self.get(f"{API}/rate_limit", headers=self._headers()).json()
        except (ConnectorError, ValueError) as e:
            return False, str(e)
        left = ((d.get("resources") or {}).get("code_search") or {}).get("remaining", "?")
        return True, f"OK - token valid, code search remaining {left}"

    def search(self, assets: list[dict]) -> Iterable[Finding]:
        if not self.secret:
            return
        ignore = {o.strip().lower() for o in str(self.cfg("ignore_orgs", "")).split(",") if o.strip()}
        delay = float(self.cfg("delay_seconds", 7))
        domains = [a for a in assets if a["kind"] == "domain"][: int(self.cfg("max_assets", 10))]
        for i, a in enumerate(domains):
            if i and delay:
                time.sleep(delay)
            q = f'"{a["value"]}" password OR secret OR api_key'
            try:
                d = self.get(f"{API}/search/code", params={"q": q, "per_page": 50},
                             headers=self._headers()).json()
            except ConnectorError as e:
                if "authentication" in str(e):
                    raise
                log.warning("github search failed for asset %s: %s", a["id"], e)
                self.warnings.append(f"asset {a['id']}: {e}"[:300])
                continue
            for item in d.get("items") or []:
                repo = (item.get("repository") or {}).get("full_name") or ""
                if repo.split("/")[0].lower() in ignore:
                    continue
                path = item.get("path") or ""
                yield Finding(
                    asset_value=a["value"], source=self.kind,
                    title=f"Possible credential leak for {a['value']} in GitHub {repo}/{path}",
                    url=item.get("html_url"), severity="high",
                    fingerprint=fingerprint(self.kind, a["value"], repo, path),
                    data={"repo": repo, "path": path, "sha": item.get("sha"),
                          "query": q, "_material": repo + "/" + path},
                )
