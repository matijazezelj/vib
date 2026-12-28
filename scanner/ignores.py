"""
Per-image ignore lists: .trivyignore files in IGNORE_DIR, combined into the one file Trivy accepts.

    .trivyignore                    every image
    <repository>.trivyignore        every tag of a repository
    <repository>@<tag>.trivyignore  one tag

A ":" in the image name is written "@": it cannot occur in a repository or tag, and unlike ":" it is
allowed in file names everywhere.
"""

import logging
import os
import re
import sys
import tempfile
from datetime import datetime, timezone

logger = logging.getLogger("vib")

IGNORE_DIR = os.environ.get("IGNORE_DIR", "").strip()
SUFFIX = ".trivyignore"

_REPO_PART = re.compile(r"[A-Za-z0-9][\w.:-]*")
# Trivy compares IDs exactly, so a glob or a lowercase cve- would silently match nothing.
_ENTRY_ID = re.compile(r"(?!cve-)[A-Za-z0-9][\w.:-]*")

_matched: set[str] = set()
_tmp = None


def check_config() -> None:
    if IGNORE_DIR and not os.path.isdir(IGNORE_DIR):
        logger.error("FATAL: IGNORE_DIR must be an existing directory, got %r", IGNORE_DIR)
        sys.exit(1)


def files_for(image: str) -> list[str]:
    """The file names, relative to IGNORE_DIR, that apply to an image."""
    name, _, digest = image.partition("@")
    repo, colon, tag = name.rpartition(":")
    if not colon or "/" in tag:  # no tag: that colon, if any, was a registry port
        repo, tag = name, "" if digest else "latest"

    files = [SUFFIX]
    # An untagged image is only known by its ID. The pattern also keeps "../" inside IGNORE_DIR.
    if image.startswith("sha256:") or not all(_REPO_PART.fullmatch(part) for part in repo.split("/")):
        return files
    repo = repo.replace(":", "@")
    files.append(repo + SUFFIX)
    if tag:
        files.append(f"{repo}@{tag}{SUFFIX}")
    return files


def parse(text: str) -> tuple[set[str], list[str]]:
    """Return (IDs in force today, problems found).

    Trivy skips a line it cannot read without a word, so the lines are checked here and it only gets
    plain IDs. As in Trivy, an entry stops applying at 00:00 UTC on its exp: date.
    """
    ids, problems = set(), []
    today = datetime.now(timezone.utc).date()
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        entry, extra = fields[0], fields[1:]
        if not _ENTRY_ID.fullmatch(entry):
            problems.append(f"line {number}: {entry!r} is not a vulnerability ID")
            continue
        if extra:
            try:
                if len(extra) > 1 or not extra[0].startswith("exp:"):
                    raise ValueError
                expires = datetime.strptime(extra[0][4:], "%Y-%m-%d").date()
            except ValueError:
                problems.append(f"line {number}: {entry} may only be followed by exp:YYYY-MM-DD or a # comment")
                continue
            if expires <= today:
                problems.append(f"line {number}: {entry} expired on {expires}")
                continue
        ids.add(entry)
    return ids, problems


def _read(name: str) -> tuple[set[str], list[str]]:
    # utf-8-sig: a byte order mark would otherwise become part of the first ID.
    with open(os.path.join(IGNORE_DIR, name), encoding="utf-8-sig", errors="replace") as f:
        return parse(f.read())


def trivy_args(image: str) -> list[str]:
    """The --ignorefile arguments for an image, or [] when no entry applies to it."""
    global _tmp
    if not IGNORE_DIR:
        return []
    ids, used = set(), []
    for name in files_for(image):
        if not os.path.isfile(os.path.join(IGNORE_DIR, name)):
            continue
        _matched.add(name)
        try:
            found, _ = _read(name)
        except OSError as e:
            logger.error("Cannot read ignore file %s, scanning %s without it: %s", name, image, e)
            continue
        if found:
            ids |= found
            used.append(name)
    if not ids:
        return []
    try:
        # One file, rewritten for each image: scans run one at a time. The directory is private to
        # this process because `make scan-now` runs a second one in the same container.
        if _tmp is None:
            _tmp = tempfile.TemporaryDirectory(prefix="vib-ignores-")
        path = os.path.join(_tmp.name, "combined" + SUFFIX)
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(sorted(ids)) + "\n")
    except OSError as e:
        logger.error("Cannot write the ignore file for %s, scanning without ignores: %s", image, e)
        return []
    logger.info("%d ignore entries apply to %s (from %s)", len(ids), image, ", ".join(used))
    return ["--ignorefile", path]


def report_files(all_hosts_scanned: bool) -> None:
    """Once per complete scan, warn about files and lines that did nothing.

    With a host missing, a file may belong to an image there, so unmatched files are not reported.
    """
    if not IGNORE_DIR:
        return
    for folder, _, names in os.walk(IGNORE_DIR):
        for base in sorted(names):
            name = os.path.relpath(os.path.join(folder, base), IGNORE_DIR)
            if not base.endswith(SUFFIX):
                if "trivyignore" in base or not (base.startswith(".") or base == "README.md"):
                    logger.warning("Ignore file %s is not used: only names ending in %s are read", name, SUFFIX)
                continue
            if all_hosts_scanned and name not in _matched:
                logger.warning("Ignore file %s matches no image in this scan", name)
            try:
                _, problems = _read(name)
            except OSError as e:
                logger.warning("Cannot read ignore file %s: %s", name, e)
                continue
            for problem in problems:
                logger.warning("Ignore file %s, %s; not applied", name, problem)
    _matched.clear()
