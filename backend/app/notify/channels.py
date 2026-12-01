"""Notification channel senders: Slack, Microsoft Teams, generic webhook, email (SMTP)."""
from __future__ import annotations

import json
import smtplib
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import EmailMessage
from html import escape

import httpx

from app.connectors.base import USER_AGENT

TIMEOUT = 20.0
SEV_EMOJI = {"critical": ":red_circle:", "high": ":large_orange_circle:", "medium": ":large_yellow_circle:",
             "low": ":large_blue_circle:", "info": ":white_circle:"}
SEV_COLOR = {"critical": "D92D20", "high": "F79009", "medium": "EAAA08", "low": "2E90FA", "info": "98A2B3"}

CATALOG: list[dict] = [
    {"kind": "slack", "name": "Slack", "secret_label": "Incoming webhook URL", "secret_required": True,
     "help": "Slack app > Incoming Webhooks > Add New Webhook to Workspace.",
     "fields": []},
    {"kind": "teams", "name": "Microsoft Teams", "secret_label": "Webhook URL", "secret_required": True,
     "help": "Teams Workflows 'Post to a channel when a webhook request is received' (Adaptive Card) "
             "or a legacy Incoming Webhook connector (MessageCard).",
     "fields": [{"name": "format", "label": "Card format", "type": "select", "default": "adaptive",
                 "options": ["adaptive", "messagecard"],
                 "help": "adaptive for Workflows/Power Automate URLs, messagecard for legacy connectors."}]},
    {"kind": "webhook", "name": "Generic webhook", "secret_label": "Bearer token (optional)",
     "secret_required": False,
     "help": "POSTs JSON {event, severity, title, body, data, at, link} to your URL (SOAR, ticketing, n8n).",
     "fields": [{"name": "url", "label": "URL", "type": "text", "default": "", "required": True},
                {"name": "verify_tls", "label": "Verify TLS certificate", "type": "bool", "default": True}]},
    {"kind": "email", "name": "Email (SMTP)", "secret_label": "SMTP password", "secret_required": False,
     "help": "Any SMTP relay. Port 465 uses implicit TLS; otherwise STARTTLS when enabled.",
     "fields": [{"name": "host", "label": "SMTP host", "type": "text", "default": "", "required": True},
                {"name": "port", "label": "Port", "type": "number", "default": 587},
                {"name": "starttls", "label": "Use STARTTLS", "type": "bool", "default": True},
                {"name": "username", "label": "Username", "type": "text", "default": ""},
                {"name": "from", "label": "From address", "type": "text", "default": "", "required": True},
                {"name": "to", "label": "To (comma separated)", "type": "text", "default": "",
                 "required": True}]},
]


class NotifyError(Exception):
    """A channel failed; the message never contains the secret webhook URL."""


@dataclass
class Message:
    event: str
    severity: str
    title: str
    body: str
    link: str
    data: dict = field(default_factory=dict)
    at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _post(url: str | None, payload: dict, headers: dict | None = None, verify: bool = True) -> None:
    if not url or not url.startswith(("https://", "http://")):
        raise NotifyError("webhook URL missing or not http(s)")
    try:
        with httpx.Client(timeout=TIMEOUT, verify=verify, headers={"User-Agent": USER_AGENT}) as c:
            r = c.post(url, content=json.dumps(payload, default=str),
                       headers={"Content-Type": "application/json", **(headers or {})})
    except httpx.HTTPError as e:
        raise NotifyError(f"network error: {type(e).__name__}") from None
    if r.status_code >= 400:
        raise NotifyError(f"HTTP {r.status_code}: {r.text[:200]}")


def slack_payload(m: Message) -> dict:
    head = f"{SEV_EMOJI.get(m.severity, '')} [{m.severity.upper()}] {m.title}"
    return {
        "text": head,
        "blocks": [
            {"type": "section", "text": {"type": "mrkdwn", "text": f"*{head}*\n{m.body[:2800]}"}},
            {"type": "context", "elements": [{"type": "mrkdwn", "text": f"Jassi · {m.event} · <{m.link}|Open in Jassi>"}]},
        ],
    }


def teams_payload(m: Message, fmt: str = "adaptive") -> dict:
    head = f"[{m.severity.upper()}] {m.title}"
    if fmt == "messagecard":
        return {"@type": "MessageCard", "@context": "https://schema.org/extensions",
                "summary": head[:200], "themeColor": SEV_COLOR.get(m.severity, "98A2B3"), "title": head,
                "text": m.body.replace("\n", "<br>")[:4000],
                "potentialAction": [{"@type": "OpenUri", "name": "Open in Jassi",
                                     "targets": [{"os": "default", "uri": m.link}]}]}
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
            "version": "1.4",
            "body": [{"type": "TextBlock", "text": head, "weight": "Bolder", "size": "Medium", "wrap": True,
                      "color": "Attention" if m.severity in ("critical", "high") else "Default"},
                     {"type": "TextBlock", "text": m.body[:4000], "wrap": True},
                     {"type": "TextBlock", "text": f"Jassi · {m.event}", "isSubtle": True, "size": "Small"}],
            "actions": [{"type": "Action.OpenUrl", "title": "Open in Jassi", "url": m.link}]}
    return {"type": "message", "attachments": [
        {"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None, "content": card}]}


def webhook_payload(m: Message) -> dict:
    return {"event": m.event, "severity": m.severity, "title": m.title, "body": m.body,
            "data": m.data, "at": m.at, "link": m.link, "source": "jassi"}


def build_email(m: Message, config: dict) -> EmailMessage:
    to = [a.strip() for a in str(config.get("to") or "").split(",") if a.strip()]
    if not config.get("from") or not to:
        raise NotifyError("email needs a From address and at least one To address")
    msg = EmailMessage()
    msg["Subject"] = f"[Jassi {m.severity.upper()}] {m.title}"[:250]
    msg["From"] = config["from"]
    msg["To"] = ", ".join(to)
    msg.set_content(f"{m.title}\nSeverity: {m.severity}\nEvent: {m.event}\n\n{m.body}\n\nOpen in Jassi: {m.link}\n")
    msg.add_alternative(
        f"<h3 style='margin:0'>{escape(m.title)}</h3>"
        f"<p><b style='color:#{SEV_COLOR.get(m.severity, '98A2B3')}'>{escape(m.severity.upper())}</b>"
        f" · {escape(m.event)}</p><p style='white-space:pre-wrap'>{escape(m.body)}</p>"
        f"<p><a href='{escape(m.link)}'>Open in Jassi</a></p>", subtype="html")
    return msg


def send_email(m: Message, config: dict, password: str | None) -> None:
    host = str(config.get("host") or "").strip()
    if not host:
        raise NotifyError("SMTP host missing")
    port = int(config.get("port") or 587)
    msg = build_email(m, config)
    ctx = ssl.create_default_context()
    try:
        if port == 465:
            smtp: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=ctx)
        else:
            smtp = smtplib.SMTP(host, port, timeout=TIMEOUT)
        with smtp:
            if port != 465 and config.get("starttls", True):
                smtp.starttls(context=ctx)
            if config.get("username"):
                smtp.login(str(config["username"]), password or "")
            smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as e:
        raise NotifyError(f"SMTP error: {type(e).__name__}: {str(e)[:200]}") from None


def send(kind: str, config: dict, secret: str | None, m: Message) -> None:
    """Deliver one message; raises NotifyError."""
    if kind == "slack":
        _post(secret, slack_payload(m))
    elif kind == "teams":
        _post(secret, teams_payload(m, str(config.get("format") or "adaptive")))
    elif kind == "webhook":
        headers = {"X-Jassi-Event": m.event}
        if secret:
            headers["Authorization"] = f"Bearer {secret}"
        _post(config.get("url"), webhook_payload(m), headers, bool(config.get("verify_tls", True)))
    elif kind == "email":
        send_email(m, config, secret)
    else:
        raise NotifyError(f"unknown channel kind {kind!r}")
