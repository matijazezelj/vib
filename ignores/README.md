# Ignore lists

`.trivyignore` files in this directory hide CVEs you have decided to accept. It is mounted read-only into the scanner and
read again for every image, so changes take effect on the next scan (`make scan-now`). Git ignores everything here except
this README.

## Which file applies to which image

Take the image name **exactly as the dashboard shows it**, drop any `@sha256:...`, write every `:` as `@`, and add
`.trivyignore`. Slashes are directories. Leave the tag out to cover every tag.

| Image | Every tag | One tag |
|-------|-----------|---------|
| `nginx:1.25` | `nginx.trivyignore` | `nginx@1.25.trivyignore` |
| `grafana/grafana:13.2.3` | `grafana/grafana.trivyignore` | `grafana/grafana@13.2.3.trivyignore` |
| `ghcr.io/acme/app:v2` | `ghcr.io/acme/app.trivyignore` | `ghcr.io/acme/app@v2.trivyignore` |
| `registry.lan:5000/app:1.0` | `registry.lan@5000/app.trivyignore` | `registry.lan@5000/app@1.0.trivyignore` |

A file named just `.trivyignore`, directly in this directory, applies to every image. All matching files apply together.

- A name without a tag or digest means `latest`, as in Docker.
- A digest is not a tag: `app@sha256:...` gets the every-tag file, `app:1.0@sha256:...` also gets the `1.0` one.
- An image shown only as `sha256:...` has no name to match, so only the global file applies.
- Names are not expanded: `nginx` and `docker.io/library/nginx` are different names here.

## File format

```
# Not reachable: we do not use the busybox shell
CVE-2022-48174
CVE-2023-5363 exp:2027-03-31   # look at it again in spring
```

One ID per line, exactly as the dashboard shows it, without wildcards. From 00:00 UTC on its `exp:` date an entry no longer
applies and the CVE is reported again. Only `exp:YYYY-MM-DD` or a `#` comment may follow the ID. Trivy itself accepts any other
text there; VIB skips the line and logs a warning, so that a mistyped expiry does not hide a CVE for good.

Trivy's YAML format (`.trivyignore.yaml`) is not supported.

## What you will see

An ignored CVE leaves the dashboard the way a fixed one does, and is not sent to AIB. The scanner log (`make logs`) says how many
entries apply to each image and which files they came from. After each complete scan it also warns about lines it skipped, expired
entries, files it does not read, and files that match no scanned image (only when every Docker host returned images and the Kubernetes
cluster, if there is one, could be listed).
