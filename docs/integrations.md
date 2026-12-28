# Integrations

## AIB — Asset Inventory in a Box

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

VIB doesn't ship its own alertmanager, but since metrics are in VictoriaMetrics (Prometheus-compatible), you can wire it to any existing alerting stack:

- **Prometheus Alertmanager**: point a remote_write to VictoriaMetrics, or scrape VictoriaMetrics `/api/v1/export/prometheus`
- **Grafana Alerting**: create alert rules directly on the Grafana panels — Grafana reads from the provisioned VictoriaMetrics datasource

Example Grafana alert for new critical CVEs:
```
ALERT: vib_vulnerabilities_total{severity="CRITICAL"} > 0
```
