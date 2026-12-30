# VIB — Vulnerability in a Box

**One `docker compose up` to scan every running container for CVEs and visualise them in Grafana.**

VIB discovers all images running on the Docker host, scans them with [Trivy](https://aquasecurity.github.io/trivy/), ships the results to VictoriaMetrics, and shows you a live dashboard — no agents, no cloud accounts, no API keys required.

Part of the [in-a-box-tools](https://in-a-box-tools.tech) ecosystem.

---

## What you get

| Component | Purpose |
|-----------|---------|
| **Trivy scanner** | CVE scanning via Docker socket — OS packages + language deps |
| **VictoriaMetrics** | Lightweight Prometheus-compatible storage (90 day retention) |
| **Grafana** | Pre-built dashboard: severity counts, trend chart, per-image table, CVE list with NVD links, failed scans |

![Dashboard preview](docs/dashboard-preview.png)

---

## Quick start

```bash
git clone https://github.com/matijazezelj/vib.git
cd vib
cp .env.example .env          # edit as needed
make up
```

Open **http://localhost:3001** — login `admin` / your `GRAFANA_ADMIN_PASSWORD`.

The first scan starts immediately and completes in 5–15 minutes depending on image count and network speed (Trivy downloads the vuln DB on first run).

---

## Requirements

- Docker + Docker Compose v2
- `/var/run/docker.sock` mounted (included in `docker-compose.yml`) **or** `DOCKER_HOST` / `DOCKER_HOSTS` pointing at a remote daemon

---

## Configuration

Copy `.env.example` to `.env` and adjust:

| Variable | Default | Description |
|----------|---------|-------------|
| `GRAFANA_ADMIN_PASSWORD` | — (required) | Grafana admin password; the stack refuses to start without it |
| `GRAFANA_PORT` | `3001` | Host port for Grafana |
| `VICTORIAMETRICS_PORT` | `8429` | Host port for VictoriaMetrics |
| `VICTORIAMETRICS_RETENTION` | `90d` | How long VictoriaMetrics keeps samples |
| `SCAN_INTERVAL_HOURS` | `6` | How often to re-scan (hours) |
| `SCAN_ON_STARTUP` | `true` | Run a scan immediately on start |
| `SEVERITY_FILTER` | all | Severities to report (`CRITICAL,HIGH,MEDIUM,LOW,UNKNOWN`) |
| `IGNORE_UNFIXED` | `false` | Only report CVEs that have a fix available |
| `IGNORE_DIR` | `/ignores` (set in `docker-compose.yml`) | Directory inside the scanner container with [ignore lists](#ignoring-cves); unset turns them off |
| `TRIVY_TIMEOUT` | `300` | Trivy timeout per image (seconds) |
| `ADDITIONAL_IMAGES` | — | Extra images to scan beyond running containers |
| `SBOM_FORMAT` | — (off) | Write an SBOM per host and image after each scan: `cyclonedx` or `spdx-json`. See [docs/sbom.md](docs/sbom.md) |
| `SBOM_VOLUME` | `vib-sboms` | Named volume or host directory (`./sboms`) that receives the SBOMs |
| `DOCKER_HOST` | — | Single remote Docker daemon (`tcp://host:port`); leave unset for local socket |
| `DOCKER_HOSTS` | — | Multiple daemons as `name=url` pairs, comma-separated; takes priority over `DOCKER_HOST` |
| `K8S_KUBECONFIG` | — | Kubeconfig path inside the scanner container; set it to also scan the images of running pods. See [docs/kubernetes.md](docs/kubernetes.md) |
| `K8S_CONTEXT` | current context | Kubeconfig context to use |
| `K8S_NAMESPACES` | all | Namespaces to scan, comma-separated |
| `K8S_PLATFORM` | `linux/amd64` | Platform of the nodes, for multi-platform images (`linux/arm64` on ARM) |
| `K8S_CLUSTER_NAME` | `kubernetes` | `host` label for the cluster's images; must differ from every Docker host name and from `additional` |
| `BIND_ADDR` | `127.0.0.1` | Interface the Grafana/VictoriaMetrics ports bind to |
| `AIB_BASE_URL` | — | URL to send critical/high findings to. No AIB release accepts them yet, see [docs/integrations.md](docs/integrations.md) |
| `AIB_API_TOKEN` | — | AIB API token |
| `ALERT_WEBHOOK_URL` | — | Slack or Teams webhook that gets one message per scan with new critical CVEs; empty = off. See [docs/integrations.md](docs/integrations.md#alerting) |
| `ALERT_WEBHOOK_TYPE` | — | `slack` or `teams`; required when `ALERT_WEBHOOK_URL` is set |
| `GRAFANA_IMAGE` | pinned in `docker-compose.yml` | Full Grafana image reference (`grafana/grafana:<tag>`) |
| `VICTORIAMETRICS_IMAGE` | pinned in `docker-compose.yml` | Full VictoriaMetrics image reference (`victoriametrics/victoria-metrics:<tag>`) |

---

## Ignoring CVEs

Put `.trivyignore` files in `ignores/` to stop reporting CVEs you have accepted, with an optional expiry date:

| File in `ignores/` | Applies to |
|------|------------|
| `.trivyignore` | every image |
| `nginx.trivyignore` | every tag of `nginx` |
| `nginx@1.25.trivyignore` | only `nginx:1.25` |

They take effect on the next scan, no restart needed. See [ignores/README.md](ignores/README.md) for registries, ports, digests and the file format.

---

## Metrics

VIB pushes these metrics to VictoriaMetrics (queryable as Prometheus):

| Metric | Labels | Description |
|--------|--------|-------------|
| `vib_vulnerabilities_total` | `image`, `severity`, `has_fix`, `host` | CVE count per image/severity |
| `vib_cve_info` | `image`, `cve_id`, `package`, `severity`, `has_fix`, `host` | One series per CVE (value = CVSS score) |
| `vib_scan_timestamp` | `image`, `host` | Unix timestamp of last scan per image |
| `vib_image_vulnerabilities_total` | `image`, `host` | Total CVE count per image |
| `vib_scan_errors_total` | `image`, `host` | `1` while an image's latest scan failed; back to `0` once it scans cleanly or is gone |
| `vib_images_scanned_total` | — | Total images scanned in last run |
| `vib_total_vulnerabilities` | — | Total CVEs found in last run |
| `vib_last_scan_timestamp` | — | Unix timestamp of last full scan |

---

## Useful commands

```bash
make up          # start the stack
make down        # stop
make logs        # follow all container logs
make scan-now    # trigger an immediate scan
make build       # rebuild scanner image
make test        # run the scanner unit tests
make clean       # stop and delete all volumes (destroys data)
```

---

## Kubernetes

VIB can also scan the images of running pods, using a read-only kubeconfig you mount into the scanner. See [docs/kubernetes.md](docs/kubernetes.md) for the ServiceAccount it needs and what does not work.

---

## Backup and restore

```bash
make backup                                # writes backups/vib-<time>
make restore BACKUP=backups/vib-<time>
```

It holds the scan history, Grafana, the SBOMs, `.env` and your ignore lists. VIB stops for the copy, usually for a few seconds, so that the data is consistent.

- The backup contains the passwords and tokens from `.env`. Only your user can read it. Encrypt it before you copy it to another machine.
- A damaged backup is refused before anything changes.
- After a complete loss, clone the repository and run `make restore`. It puts `.env` back and starts VIB.
- An existing `.env` is never overwritten. If yours differs, the restore stops and tells you what to do.
- `make test-backup` loses and restores a throwaway copy. It needs a machine where VIB isn't running.

## AIB integration

VIB can send critical and high-severity findings to an endpoint meant for [AIB (Asset Inventory in a Box)](https://github.com/matijazezelj/aib). **No AIB release has this endpoint yet**, so AIB answers 404 and stores nothing. See [docs/integrations.md](docs/integrations.md).

---

## In-a-box ecosystem

| Tool | What it does |
|------|-------------|
| [SIB](https://github.com/matijazezelj/sib) | SIEM in a Box — alert triage via LLM |
| [AIB](https://github.com/matijazezelj/aib) | Asset Inventory in a Box — asset graph |
| [OIB](https://github.com/matijazezelj/oib) | Observability in a Box |
| [NIB](https://github.com/matijazezelj/nib) | NIDS in a Box |
| **VIB** | **Vulnerability in a Box** |

---

## License

MIT
