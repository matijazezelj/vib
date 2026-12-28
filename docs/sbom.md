# SBOM export

VIB can write a software bill of materials (SBOM) for every image it scans. It is off by default. In your `.env`:

```env
SBOM_FORMAT=cyclonedx     # or spdx-json
SBOM_VOLUME=./sboms       # optional; the default is the named volume vib-sboms
```

Then run `docker compose up -d`. A host directory must start with `./` or `/`; a bare name must be a volume declared in `docker-compose.yml`.
An unknown format, or a directory the scanner cannot write to, stops the scanner at startup.

To copy the files out of the named volume:

```bash
docker cp vib-scanner:/sboms ./sboms
```

When you run `scanner.py` without Compose, `SBOM_DIR` sets the output directory (default `/sboms`).

## Files

There is one file per host and image, replaced after each successful scan:

```
local--nginx_1.27--<hash>.cdx.json
docker-vm--ghcr.io_acme_app_2.0--<hash>.spdx.json
```

Characters that are not safe in a file name become `_`. The hash is taken from the exact host and image names, so it stays the same between
scans and keeps similar names apart. Images from `ADDITIONAL_IMAGES` use the host name `additional`.

- If a scan or an export fails, the last good SBOM stays. Files are replaced atomically, so a reader never sees half of one.
- SBOMs of images that are no longer running are **kept**, and so are files in the old format after you change `SBOM_FORMAT`. VIB never deletes
  an SBOM; remove the ones you do not need. The file's modification time is when it was last written.
- `make clean` deletes the named volume with the rest of the data. It does not touch a host directory.

## Contents

The SBOM is converted from the scan that produced the metrics, so the image is not scanned twice. It lists every package Trivy found, whatever
`SEVERITY_FILTER` and `IGNORE_UNFIXED` say. It does not list vulnerabilities: those are in VictoriaMetrics, and a filtered list inside an SBOM
would look complete when it is not.

When the scan of the host's copy fails and VIB retries from the registry, the SBOM names the image by digest (`repo@sha256:...`); the file name
still uses the name of the running image.

Trivy also goes to the registry by itself when the host has no copy of the image, as is common for `ADDITIONAL_IMAGES`. Either way VIB asks for
the platform of the host's copy, or of the host itself. If the image has no such variant, the log says so and Trivy's default is used.
