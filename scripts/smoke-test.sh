#!/usr/bin/env bash
# End-to-end check: build the scanner, scan one image, and read the result back through VictoriaMetrics
# and Grafana. Uses its own Compose project, volumes and ports, and removes them afterwards.
# The container names are fixed, so it refuses to run next to a live VIB stack.
set -euo pipefail
cd "$(dirname "$0")/.."

# An old release on purpose: it has known CVEs, so 0 findings means scanning is broken.
IMAGE="${SMOKE_IMAGE:-alpine:3.18.0}"
export COMPOSE_PROJECT_NAME=vib-smoke
export GRAFANA_ADMIN_PASSWORD=smoke-test BIND_ADDR=127.0.0.1
export VICTORIAMETRICS_PORT=18429 GRAFANA_PORT=13001
export ADDITIONAL_IMAGES="$IMAGE" SCAN_ON_STARTUP=false
export SBOM_FORMAT=cyclonedx SBOM_VOLUME=vib-sboms
VM="http://127.0.0.1:$VICTORIAMETRICS_PORT"
GRAFANA="http://127.0.0.1:$GRAFANA_PORT"

# Ignore any local .env, so the run does not depend on (or report to) the user's own setup.
compose() { docker compose --env-file /dev/null "$@"; }

existing=$(docker ps -a --format '{{.Names}}' | grep -E '^vib-(scanner|victoriametrics|grafana)$' || true)
if [ -n "$existing" ]; then
  echo "VIB containers already exist; run 'make down' first:" >&2
  echo "$existing" >&2
  exit 1
fi

# Ignore one CVE the image is known to have. In the repo, because Docker may not share the system temp directory.
IGNORED_CVE=CVE-2022-48174
ignores=$(mktemp -d "$PWD/.smoke-ignores-XXXXXX")
chmod 755 "$ignores"
ignore_file="$ignores/${IMAGE//:/@}.trivyignore"

cleanup() {
  status=$?
  rm -rf "$ignores"
  if [ "$status" -ne 0 ]; then compose logs --tail 80 || true; fi
  compose down -v --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

# retry SECONDS COMMAND...: run COMMAND until it succeeds.
retry() {
  local deadline=$((SECONDS + $1)); shift
  until "$@"; do
    if [ "$SECONDS" -ge "$deadline" ]; then echo "Timed out: $*" >&2; return 1; fi
    sleep 2
  done
}

# Succeeds when the PromQL query returns at least one series.
has_result() {
  curl -sf -G "$1/api/v1/query" "${@:3}" --data-urlencode "query=$2" --data-urlencode nocache=1 \
    | grep -q '"metric":'
}

compose build vib-scanner
compose up -d vib-victoriametrics
retry 60 curl -sf -o /dev/null "$VM/health"

# Grafana starts after the scan: the scanner scans every running container, and Grafana's image is large.
mkdir -p "$(dirname "$ignore_file")"
echo "$IGNORED_CVE" > "$ignore_file"
compose run --rm --no-deps -T -v "$ignores:/ignores:ro" vib-scanner python scanner.py --once

echo "Checking metrics for $IMAGE"
labels="image=\"$IMAGE\",host=\"additional\""
retry 60 has_result "$VM" "last_over_time(vib_scan_timestamp{$labels}[1h])"
retry 60 has_result "$VM" "last_over_time(vib_image_vulnerabilities_total{$labels}[1h]) > 0"
retry 60 has_result "$VM" "last_over_time(vib_cve_info{$labels}[1h]) > 0"
retry 60 has_result "$VM" "last_over_time(vib_scan_errors_total{$labels}[1h]) == 0"

if has_result "$VM" "last_over_time(vib_cve_info{$labels,cve_id=\"$IGNORED_CVE\"}[1h])"; then
  echo "$IGNORED_CVE is in an ignore list but was still reported" >&2
  exit 1
fi

echo "Checking the long-running scanner and Grafana"
compose up -d
retry 90 curl -sf -o /dev/null "$GRAFANA/api/health"
auth=(-u "admin:$GRAFANA_ADMIN_PASSWORD")
retry 30 curl -sf -o /dev/null "${auth[@]}" "$GRAFANA/api/dashboards/uid/vib-overview"
retry 30 has_result "$GRAFANA/api/datasources/proxy/uid/vib-vm" \
  "last_over_time(vib_image_vulnerabilities_total{$labels}[1h]) > 0" "${auth[@]}"
if [ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' vib-scanner)" != "true 0" ]; then
  echo "The scanner container is not staying up" >&2
  exit 1
fi

echo "Checking the SBOM"
docker exec vib-scanner sh -c 'grep -q "pkg:apk/alpine/busybox" /sboms/additional--*.cdx.json'

echo "Smoke test passed"
