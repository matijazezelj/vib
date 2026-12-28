"""
SBOM export: one CycloneDX or SPDX file per host and image, made from the scan VIB already ran.

Off unless SBOM_FORMAT is set. `trivy convert` turns the scan result into the SBOM, so an image is not
scanned twice and the SBOM describes the same bytes as the metrics, registry retry included.
"""

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import tempfile

logger = logging.getLogger("vib")

EXTENSIONS = {"cyclonedx": ".cdx.json", "spdx-json": ".spdx.json"}
CONVERT_TIMEOUT = 120

SBOM_FORMAT = ""
SBOM_DIR = "/sboms"


def configure() -> None:
    """Read and check the settings; exit if they cannot work."""
    global SBOM_FORMAT, SBOM_DIR
    SBOM_FORMAT = os.environ.get("SBOM_FORMAT", "").strip().lower()
    SBOM_DIR = os.environ.get("SBOM_DIR", "").strip() or "/sboms"
    if not SBOM_FORMAT:
        return
    if SBOM_FORMAT not in EXTENSIONS:
        logger.error("FATAL: SBOM_FORMAT must be empty or one of %s, got %r", ",".join(EXTENSIONS), SBOM_FORMAT)
        sys.exit(1)
    try:
        os.makedirs(SBOM_DIR, exist_ok=True)
        with tempfile.TemporaryFile(dir=SBOM_DIR):
            pass
    except OSError as e:
        logger.error("FATAL: SBOM_DIR %r is not a writable directory: %s", SBOM_DIR, e)
        sys.exit(1)


def _slug(value: str, limit: int) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value)[:limit].lstrip(".")


def file_name(host: str, image: str) -> str:
    """A safe name for an untrusted image reference.

    The readable part is lossy (a/b and a_b look the same); the hash of the raw names keeps files apart.
    """
    digest = hashlib.sha256(json.dumps([host, image]).encode()).hexdigest()[:16]
    return f"{_slug(host, 40)}--{_slug(image, 120)}--{digest}{EXTENSIONS[SBOM_FORMAT]}"


def _convert(scan_result: dict) -> str:
    # The findings are cut by SEVERITY_FILTER and IGNORE_UNFIXED, and Trivy would embed that partial list
    # in the SBOM. Without them the output is a plain package inventory, as `trivy image --format` gives.
    inventory = {**scan_result, "Results": [
        {k: v for k, v in result.items() if k != "Vulnerabilities"} for result in scan_result.get("Results") or []
    ]}
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8") as source:
        json.dump(inventory, source)
        source.flush()
        done = subprocess.run(["trivy", "convert", "--quiet", "--format", SBOM_FORMAT, source.name],
                              capture_output=True, text=True, timeout=CONVERT_TIMEOUT)
    if done.returncode != 0:
        raise RuntimeError(f"trivy convert exited {done.returncode}: {done.stderr[:300]}")
    json.loads(done.stdout)
    return done.stdout


def _write_atomically(path: str, content: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".sbom-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        # mkstemp makes the file 0600, which only root could read on a bind mount.
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def export(image: str, host: str, scan_result: dict) -> None:
    """Write the SBOM of a successful scan. A failure is logged and leaves the previous file in place."""
    if not SBOM_FORMAT:
        return
    try:
        path = os.path.join(SBOM_DIR, file_name(host, image))
        _write_atomically(path, _convert(scan_result))
        logger.info("Wrote SBOM for %s to %s", image, path)
    except Exception as e:
        logger.error("Failed to write SBOM for %s: %s", image, e)
