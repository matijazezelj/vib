"""Slack / Teams webhook message for critical CVEs that were not there before this scan."""

import json
import logging
import os
import sys
import time
from typing import Optional
from urllib.parse import urlsplit

import requests

logger = logging.getLogger("vib")

# Far beyond any sane SCAN_INTERVAL_HOURS; VictoriaMetrics stops at its own retention anyway.
LOOKBACK = "365d"
# No query sees a sample VictoriaMetrics is still buffering: measured up to 12s for a new series.
# Without the wait, a scan started right after another would miss what that one wrote.
SETTLE_SECONDS = 15
TIMEOUT = 10
RETRY_DELAY = 2
MAX_RETRY_DELAY = 30

# Slack: "limit the text field to 4,000 characters", longer text may be split into several messages.
SLACK_MAX_CHARS = 4000
# Teams: about 28 KB for the whole message. The workflow adds its own envelope, so stay below.
TEAMS_MAX_BYTES = 24 * 1024
MAX_ROWS = 200
MAX_FIELD_CHARS = 200


class _HideUrl(logging.Filter):
    """urllib3 logs the full request URL when a response has malformed headers."""

    def filter(self, record):
        return "url=" not in str(record.msg)


def _fatal(message: str) -> None:
    logger.error("FATAL: %s", message)
    sys.exit(1)


def from_env(severities: list[str]) -> "CriticalAlerts":
    """Build the alerter from ALERT_WEBHOOK_*; exits on bad config, never printing either value."""
    url = os.environ.get("ALERT_WEBHOOK_URL", "").strip()
    kind = os.environ.get("ALERT_WEBHOOK_TYPE", "").strip().lower()
    if kind not in ("", "slack", "teams"):
        _fatal("ALERT_WEBHOOK_TYPE must be slack or teams")
    if not url:
        return CriticalAlerts("", "")
    if not kind:
        _fatal("ALERT_WEBHOOK_TYPE must be set to slack or teams when ALERT_WEBHOOK_URL is set")
    try:
        parts = urlsplit(url)
        valid = parts.scheme in ("http", "https") and bool(parts.hostname) and parts.port != 0
    except ValueError:
        valid = False
    if not valid or any(c.isspace() for c in url):
        _fatal("ALERT_WEBHOOK_URL must be a full http(s):// URL")
    if "CRITICAL" not in severities:
        _fatal("ALERT_WEBHOOK_URL is set but SEVERITY_FILTER leaves out CRITICAL, so no alert could ever be sent")
    # Which of the two logs it depends on the urllib3 version.
    for name in ("urllib3.connection", "urllib3.connectionpool"):
        logging.getLogger(name).addFilter(_HideUrl())
    return CriticalAlerts(url, kind)


class CriticalAlerts:
    """One scan is begin(), then record() per scanned image, then finish(). None of them raise."""

    def __init__(self, url: str, kind: str):
        self.url = url
        self.kind = kind
        self.active: Optional[set] = None
        self.new: dict[tuple, dict] = {}

    def begin(self, vm_url: str) -> None:
        """Read which criticals are active now. Must run before the scan pushes anything."""
        self.active, self.new = None, {}
        if not self.url:
            return
        time.sleep(SETTLE_SECONDS)
        try:
            self.active = read_active(vm_url)
        except Exception as e:
            logger.warning("No critical CVE alert for this scan, could not read the previous state: %s", e)
            return
        if self.active is None:
            logger.info("No earlier scan found: this one is the baseline, critical CVE alerts start with the next")

    def record(self, image: str, host: str, vulns: list[dict]) -> None:
        if self.active is None:
            return
        try:
            for v in vulns:
                if v["severity"] != "CRITICAL" or (image, host, v["cve_id"], v["package"]) in self.active:
                    continue
                fixes = self.new.setdefault((image, host), {}).setdefault((v["cve_id"], v["package"]), [])
                if v["fixed_version"] and v["fixed_version"] not in fixes:
                    fixes.append(v["fixed_version"])
        except Exception as e:
            logger.warning("Could not check %s for new critical CVEs: %s", image, e)

    def finish(self) -> None:
        """Send what was recorded. Also after an interrupted scan: the next one will not see it as new."""
        if not self.new:
            return
        try:
            payload = build_payload(self.kind, _group(self.new))
            _send(self.url, self.kind, payload)
        except Exception as e:
            # Only the type: requests puts the webhook URL in its exception text.
            logger.error("Failed to send the critical CVE alert: %s", type(e).__name__)


# ── Previous state ────────────────────────────────────────────────────────────

def _query(vm_url: str, query: str) -> list[dict]:
    resp = requests.get(
        f"{vm_url}/api/v1/query",
        # By default instant queries leave out the last 30 seconds and may answer from a cache that
        # does not expect samples dated at the start of a scan.
        params={"query": query, "time": time.time(), "nocache": 1, "latency_offset": "1ms"},
        timeout=30,
    )
    resp.raise_for_status()
    return resp.json()["data"]["result"]


def read_active(vm_url: str) -> Optional[set]:
    """(image, host, cve_id, package) of every active critical, or None if no scan has ever run.

    A scan stamps all it writes for an image with one timestamp, so a critical is active if its
    last sample is above 0 and as new as the image's last good scan. The timestamp matters when
    zero_stale_series() could not write the 0, for example past its own lookback.
    """
    if not _query(vm_url, f"last_over_time(vib_last_scan_timestamp[{LOOKBACK}])"):
        return None
    last_good = {
        (s["metric"].get("image", ""), s["metric"].get("host", "")): float(s["value"][1])
        for s in _query(vm_url, f"tlast_over_time(vib_scan_timestamp[{LOOKBACK}])")
    }
    if not last_good:
        # Scans ran, but none got as far as an image (Docker not reachable yet, for example).
        return None
    critical = f'vib_cve_info{{severity="CRITICAL"}}[{LOOKBACK}]'
    active = set()
    for s in _query(vm_url, f"tlast_over_time({critical}) if (last_over_time({critical}) > 0)"):
        # VictoriaMetrics drops empty labels.
        image, host, cve, package = (s["metric"].get(k, "") for k in ("image", "host", "cve_id", "package"))
        if float(s["value"][1]) >= last_good.get((image, host), 0):
            active.add((image, host, cve, package))
    return active


# ── Message ───────────────────────────────────────────────────────────────────

def _group(new: dict[tuple, dict]) -> list[tuple[str, list[str], list[tuple]]]:
    """[(image, hosts, [(cve, package, fixed versions)])], hosts with the same findings merged."""
    groups: dict[tuple, list[str]] = {}
    for (image, host), found in sorted(new.items()):
        rows = tuple((cve, pkg, ", ".join(fixes)) for (cve, pkg), fixes in sorted(found.items()))
        groups.setdefault((image, rows), []).append(host)
    return [(image, hosts, list(rows)) for (image, rows), hosts in groups.items()]


def _clean(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= MAX_FIELD_CHARS else text[:MAX_FIELD_CHARS - 1] + "…"


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _slack_code(text: str) -> str:
    # &, < and > are Slack's control characters. A code span stops * _ ~ from formatting, and a
    # backtick cannot be escaped inside one.
    text = _clean(text).replace("`", "'")
    return "`" + text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") + "`"


def _slack(title: str, groups: list, footer: str) -> dict:
    lines = [f"*{title}*"]
    for image, hosts, rows in groups:
        lines.append(f"\n{_slack_code(image)} on {_slack_code(', '.join(hosts))}")
        for cve, package, fixed in rows:
            fix = f"fixed in {_slack_code(fixed)}" if fixed else "no fix yet"
            lines.append(f"• {_slack_code(cve)} in {_slack_code(package)}, {fix}")
    if footer:
        lines.append(f"\n{footer}")
    return {"text": "\n".join(lines)}


def _teams(title: str, groups: list, footer: str) -> dict:
    # Text from images goes into RichTextBlock only: unlike TextBlock it does not parse Markdown,
    # so nothing in it needs escaping.
    def text_line(text: str, **style) -> dict:
        return {"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": text, **style}]}

    body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True}]
    for image, hosts, rows in groups:
        body.append(text_line(f"{_clean(image)} on {_clean(', '.join(hosts))}", weight="Bolder"))
        for cve, package, fixed in rows:
            fix = f"fixed in {_clean(fixed)}" if fixed else "no fix yet"
            body.append({**text_line(f"• {_clean(cve)} in {_clean(package)}, {fix}"), "spacing": "None"})
    if footer:
        body.append({"type": "TextBlock", "text": footer, "wrap": True})
    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.2",
                "body": body,
            },
        }],
    }


def _fits(kind: str, payload: dict) -> bool:
    if kind == "slack":
        return len(payload["text"]) <= SLACK_MAX_CHARS
    return len(json.dumps(payload).encode()) <= TEAMS_MAX_BYTES


def build_payload(kind: str, groups: list) -> dict:
    """The largest message that fits the service, with a count of what was left out."""
    render = _slack if kind == "slack" else _teams
    total = sum(len(rows) for _, _, rows in groups)
    images = {image for image, _, _ in groups}
    title = f"VIB: {_plural(total, 'new critical finding')} in {_plural(len(images), 'image')}"
    for limit in range(min(total, MAX_ROWS), -1, -1):
        shown, left = [], limit
        for image, hosts, rows in groups:
            if left <= 0:
                break
            shown.append((image, hosts, rows[:left]))
            left -= len(rows)
        footer = ""
        if limit < total:
            hidden = len(images - {image for image, _, _ in shown})
            footer = f"{total - limit} more not shown"
            if hidden:
                footer += f", including everything in {_plural(hidden, 'other image')}"
            footer += ". See the VIB dashboard for the full list."
        payload = render(title, shown, footer)
        if _fits(kind, payload):
            break
    return payload


# ── Delivery ──────────────────────────────────────────────────────────────────

def _retry_after(resp: requests.Response) -> float:
    try:
        return min(max(float(resp.headers.get("Retry-After", "")), 0), MAX_RETRY_DELAY)
    except ValueError:
        return RETRY_DELAY


def _send(url: str, kind: str, payload: dict) -> None:
    """POST with at most one retry. Nothing logged here may contain the URL: it is the secret."""
    for attempt in range(2):
        delay = RETRY_DELAY
        try:
            # A followed redirect turns the POST into a GET, whose 200 would look like a delivery.
            resp = requests.post(url, json=payload, timeout=TIMEOUT, allow_redirects=False)
            if 200 <= resp.status_code < 300:
                logger.info("Sent the critical CVE alert to %s", kind)
                return
            problem = f"HTTP {resp.status_code}"
            retry = resp.status_code == 429 or resp.status_code >= 500
            delay = _retry_after(resp)
        except requests.exceptions.ReadTimeout:
            # The service has the request and may still post it: a retry could post it twice.
            problem, retry = "no answer in time, it may or may not have been posted", False
        except requests.exceptions.ConnectionError as e:
            problem, retry = type(e).__name__, True
        if not retry or attempt == 1:
            logger.error("Failed to send the critical CVE alert to %s: %s", kind, problem)
            return
        logger.warning("Critical CVE alert to %s failed (%s), retrying once", kind, problem)
        time.sleep(delay)
