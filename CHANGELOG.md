# Changelog

All notable changes to VIB are documented here.

## [Unreleased]

## [0.4.0] — 2026-12-30

### Added

- `make backup` and `make restore`: the data, Grafana and `.env` in one private folder. A damaged backup is refused before anything changes.

### Fixed
- After a scan, the tiles and the severity chart showed "No data" or the previous scan's numbers for up to half an hour, while the table already had the
  new ones. They now ask for the current value instead of the last step of a 7-day graph.
- The documentation said that VIB feeds findings into AIB. It never did: no AIB release has the endpoint, so AIB answered 404 and stored nothing. The
  documentation says so now, and so does the scanner's warning.

## [0.3.0] — 2026-12-28

### Added
- Dependabot version updates for GitHub Actions, Python packages, the scanner base image and the Compose images: weekly, with a 7-day cooldown.
  Trivy is still bumped by hand.
- An end-to-end smoke test in CI and as `make smoke`: it scans a real image and reads the result back through VictoriaMetrics and Grafana.
- Kubernetes: set `K8S_KUBECONFIG` to also scan the images of running pods in a cluster, by the digest each node reports. They appear under their own
  `host` label (`K8S_CLUSTER_NAME`). Needs only `list` on pods. EKS/GKE exec-plugin kubeconfigs and `imagePullSecrets` are not supported. See
  `docs/kubernetes.md`.
- The scanner image now contains `kubectl` 1.37.4 (about 58 MB), checked against pinned sha256 sums. It is bumped by hand, like Trivy.
- Slack or Teams message for new critical CVEs: set `ALERT_WEBHOOK_URL` and `ALERT_WEBHOOK_TYPE` (`slack` or `teams`). One message per scan, grouped
  by image, with fixed versions. The first scan is a baseline and sends nothing. Off by default.
- Ignore lists: `.trivyignore` files in `ignores/` hide accepted CVEs for every image, one repository or one tag, with optional `exp:YYYY-MM-DD`
  expiry. The log says how many entries apply to each image, and warns about expired or unreadable lines and files that match no image. See
  `ignores/README.md`. `.trivyignore.yaml` is not supported.
- SBOM export: set `SBOM_FORMAT` to `cyclonedx` or `spdx-json` to write one SBOM per host and image after each successful scan, into the `vib-sboms`
  volume or a host directory (`SBOM_VOLUME`). It lists every package whatever the severity filter, and needs no second scan. Off by default.

### Changed
- `GRAFANA_TAG` and `VICTORIAMETRICS_TAG` are replaced by `GRAFANA_IMAGE` and `VICTORIAMETRICS_IMAGE`, which take a full image reference. The old
  names are now ignored: remove them from an existing `.env`. Dependabot cannot update an image whose tag alone is a variable.
- Grafana 13.2.3 → 13.4.0, VictoriaMetrics 1.153.0 → 1.159.0, scanner base image Python 3.12 → 3.15, `docker` package 7.1.0 → 7.2.0.

### Fixed
- On ARM hosts, images read from a registry were scanned as `linux/amd64`, not as the variant the host runs. This affected `ADDITIONAL_IMAGES` the host
  has no copy of and the registry retry. For Kubernetes nodes that are not amd64, set `K8S_PLATFORM`.
- The alerting docs suggested a remote_write to VictoriaMetrics for Alertmanager, which does not raise alerts. They now point to vmalert.

## [0.2.0] — 2026-12-06

### Added
- A "Scan Errors" stat and a "Failed Scans" table on the dashboard. A failed scan used to be invisible there: the image just kept the counts from
  its last good scan.

### Changed
- `vib_scan_errors_total` goes back to 0 when the image next scans cleanly, or when it is no longer on a scanned host. It used to stay at 1 until it
  aged out of the query window.
- `SEVERITY_FILTER` is normalised (case, spaces) before it reaches Trivy, and an empty or unknown severity stops the scanner at startup instead of
  failing every scan.
- The Trivy tarball is checked against pinned sha256 sums at build time. Bumping `TRIVY_VERSION` now means updating the sums too.
- `requests` 2.32.3 → 2.34.2 (2.32.3 is affected by CVE-2024-47081).

### Removed
- `configs/trivy.yaml`: nothing mounted or read it.

### Fixed
- Images removed from a host, and CVEs fixed in an image, kept their last counts inside every `last_over_time(...[8h])` window, so for two hours after each
  scan the totals were the union of two scans (live: 240 critical against a real 154). At the end of each complete scan the scanner now reads back the
  per-image series from VictoriaMetrics and writes 0 for any it did not report this time. Hosts that could not be listed and images whose scan failed keep
  their last values. The tables hide zero rows.
- The trend graph queried the bare series, so its legend disagreed with the stat tiles (CRITICAL 100 against 240). It now uses the same `last_over_time`
  as the tiles, and "Last Scan" holds its value between scans.
- Docker on one host exports `gotenberg/gotenberg` with a layer blob missing, so Trivy exited 1 with no output on every scan and the image was never scanned.
  A failed daemon scan is now retried against the same digest from the registry (`--image-src remote`), and exit 1 is no longer accepted: without
  `--exit-code`, Trivy exits 0 even when it finds vulnerabilities.

## [0.1.0] — 2026-05-29

### Added
- Trivy-based scanner with automatic Docker container image discovery
- VictoriaMetrics time-series storage for CVE metrics
- Grafana dashboard with 9 panels: critical/high/medium counts, trend chart, severity pie, per-image table, CVE detail table with NVD links
- AIB integration — feeds critical/high findings into the asset graph
- `ADDITIONAL_IMAGES` support for scanning images not currently running
- `SCAN_ON_STARTUP` option to run a full scan immediately on start
- Configurable severity filter, ignore-unfixed flag, and Trivy timeout
