# Integrations

## AIB — Asset Inventory in a Box

> **Not working yet.** No AIB release has the endpoint `POST /api/v1/graph/findings`. AIB answers 404, VIB logs a warning, and nothing is stored. Leave `AIB_BASE_URL` empty unless your own service accepts this format.

VIB can POST critical and high-severity findings to [AIB](https://github.com/matijazezelj/aib). The current implementation sends the original image reference with the findings; it does not look up an asset node or send a `node_id`. Automatic asset resolution is not implemented in VIB.

### How it works

When `AIB_BASE_URL` is configured, VIB:
1. Filters findings to `CRITICAL` and `HIGH` severity only; sends nothing if there are no matches
2. Builds a payload from the first 20 matching findings, with lowercase severity values
3. Sends `POST /api/v1/graph/findings` with the original image reference and the findings

There is no `GET /api/v1/graph/nodes/resolve` call. Any association with inventory assets depends on the receiving service; VIB does not establish that association itself.

### Setup

In your `.env`:

```env
AIB_BASE_URL=http://aib:8080
AIB_API_TOKEN=your-token-here
```

If AIB is on the same Docker network, use the container name. Otherwise use the host/IP. When `AIB_API_TOKEN` is set, VIB sends it as a Bearer token.

### Finding format sent to AIB

```json
{
  "image": "nginx:latest",
  "findings": [
    {
      "title": "[VIB] CVE-2024-1234 in libssl3 (CRITICAL)",
      "severity": "critical",
      "source": "vib",
      "image": "nginx:latest",
      "cve_id": "CVE-2024-1234",
      "fixed_version": "3.0.2-0ubuntu1.10"
    }
  ]
}
```

### Graceful degradation

VIB uses a 10-second request timeout. Request exceptions and responses other than HTTP 200, 201, or 204 are logged as warnings rather than raised as scan failures. There is no asset-lookup failure path because VIB does not perform that lookup.

---

## SIB — SIEM in a Box

VIB does not resolve its findings to AIB asset nodes, so this reporting path alone does not establish automatic enrichment of [SIB](https://github.com/matijazezelj/sib) alert triage. Any downstream enrichment requires the receiving services to support the payload and associate it with the relevant assets.

---

## Alerting

### Slack or Teams message for new critical CVEs

VIB can post one message after each scan that finds new critical CVEs. It is off until you set both of these in `.env`:

```env
ALERT_WEBHOOK_URL=https://hooks.slack.com/services/...
ALERT_WEBHOOK_TYPE=slack        # or: teams
```

The scanner refuses to start if the URL is not a full `http(s)://` URL, if the type is missing or unknown, or if `SEVERITY_FILTER` leaves out `CRITICAL`. The URL is a secret, since anyone who has it can post to the channel. VIB never writes it to the log.

**Slack:** create a Slack app, turn on *Incoming Webhooks*, add one for the channel and copy its URL ([Slack docs](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/)).

**Teams:** in the channel's *Workflows* menu, pick the template *Send webhook alerts to a channel*, save it and copy the webhook URL ([Microsoft docs](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook)). The trigger must accept calls from *Anyone*, because VIB does not send a sign-in token. The old Office 365 connector webhooks were retired in May 2026.

#### What counts as new

A finding is a critical CVE in one package of one image on one host. It is new if it was not active in VictoriaMetrics when the scan started.

- The first scan ever is a baseline and sends nothing. If earlier scans ran and found no criticals, the first critical is reported.
- An image VIB has not scanned before is reported with all its criticals. So is an image that was gone during the previous scan and is back, for example a job that only runs sometimes.
- An image whose last scan failed is compared with its last good scan.
- A fix becoming available for a known CVE is not new. A CVE raised to critical is.
- If VictoriaMetrics cannot be read at the start of a scan, that scan sends nothing and logs a warning. Its findings then count as known, so check the dashboard.
- State lives in VictoriaMetrics. Keep `VICTORIAMETRICS_RETENTION` longer than `SCAN_INTERVAL_HOURS`, or every scan is a baseline.

#### The message

Findings are grouped by image, with the fixed version where Trivy knows one. A long list is cut to fit one message (4,000 characters for Slack, 24 KB for Teams, whose limit is about 28 KB) and ends with the number of findings left out.

#### When delivery fails

VIB waits up to 10 seconds, and retries once on a connection error, HTTP 429 or HTTP 5xx. After that it logs `Failed to send the critical CVE alert` with the reason and goes on. The message is not sent again by later scans. A Teams workflow accepts the request before it posts, so a failure inside the workflow shows only in its run history.

### Other alerting tools

The metrics are in VictoriaMetrics (Prometheus-compatible), so other tools can alert on them:

- **Grafana Alerting:** create a rule on the provisioned VictoriaMetrics datasource.
- **Prometheus Alertmanager:** run [vmalert](https://docs.victoriametrics.com/victoriametrics/vmalert/) against VictoriaMetrics and point it at your Alertmanager.

Example expression, true while any image has a critical CVE. The window must be longer than `SCAN_INTERVAL_HOURS`, because the scanner writes one sample per scan:

```
sum(last_over_time(vib_vulnerabilities_total{severity="CRITICAL"}[8h])) > 0
```
