# Roadmap

Already shipped: multi-host scanning via remote Docker daemons (`DOCKER_HOSTS`); failed-scan reporting on the dashboard (v0.2.0).

## v0.3
- [ ] Slack / Teams alert webhook for new critical CVEs
- [ ] Per-image ignore lists (`.trivyignore` per image)
- [ ] Kubernetes pod scanning via kubeconfig mount
- [ ] SBOM export (CycloneDX / SPDX) alongside metrics

## v0.4
- [ ] Historical CVE trend comparison (week-over-week delta)
- [ ] OIB integration — expose CVE counts as OpenCost context

## Backlog
- GitHub Container Registry / ECR / GCR image scanning without a running container
- Policy-as-code: fail scan if critical CVE count exceeds threshold
- Auto-open GitHub issues for newly discovered critical CVEs
