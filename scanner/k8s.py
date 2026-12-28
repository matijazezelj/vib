"""Kubernetes discovery: the images of running pods, listed read-only with kubectl."""

import json
import logging
import os
import re
import shutil
import subprocess
import sys
from typing import Callable, Iterable, NamedTuple, Optional

logger = logging.getLogger("vib")

KUBECTL_TIMEOUT = 60
_NAMESPACE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
_PLATFORM = re.compile(r"[a-z0-9]+/[a-z0-9]+(/[a-z0-9]+)?")
_REPO_DIGEST = re.compile(r"[^@\s]+@sha256:[0-9a-f]{64}")


class Cluster(NamedTuple):
    name: str
    kubeconfig: str
    context: str = ""
    namespaces: tuple[str, ...] = ()
    platform: str = ""


def _kubectl(cluster: Cluster, *args: str) -> subprocess.CompletedProcess:
    # --kubeconfig is always explicit, so kubectl never falls back to $KUBECONFIG or ~/.kube/config.
    cmd = ["kubectl", f"--kubeconfig={cluster.kubeconfig}", "--request-timeout=30s"]
    if cluster.context:
        cmd.append(f"--context={cluster.context}")
    return subprocess.run(cmd + list(args), capture_output=True, text=True, timeout=KUBECTL_TIMEOUT)


# ── Config ───────────────────────────────────────────────────────────────────

def load_config(docker_hosts: Callable[[], list[tuple[str, str]]]) -> Optional[Cluster]:
    """Read the K8S_* settings. None when K8S_KUBECONFIG is empty; exits on a bad value."""
    path = os.environ.get("K8S_KUBECONFIG", "").strip()
    if not path:
        return None
    cluster = Cluster(
        name=os.environ.get("K8S_CLUSTER_NAME", "").strip() or "kubernetes",
        kubeconfig=path,
        context=os.environ.get("K8S_CONTEXT", "").strip(),
        namespaces=tuple(dict.fromkeys(
            ns.strip() for ns in os.environ.get("K8S_NAMESPACES", "").split(",") if ns.strip())),
        platform=os.environ.get("K8S_PLATFORM", "").strip().lower(),
    )
    problem = _config_problem(cluster, {name for name, _ in docker_hosts()} | {"additional"})
    if problem:
        logger.error("FATAL: %s", problem)
        sys.exit(1)
    return cluster


def _config_problem(cluster: Cluster, taken: set[str]) -> Optional[str]:
    if cluster.name in taken:
        return f"K8S_CLUSTER_NAME {cluster.name!r} is already the host label of a Docker host or of ADDITIONAL_IMAGES"
    for ns in cluster.namespaces:
        if not _NAMESPACE.fullmatch(ns):
            return f"K8S_NAMESPACES must be a comma-separated list of namespace names, got {ns!r}"
    if cluster.platform and not _PLATFORM.fullmatch(cluster.platform):
        return f"K8S_PLATFORM must look like linux/arm64, got {cluster.platform!r}"
    # Docker creates an empty directory when the source of a bind mount does not exist.
    if not os.path.isfile(cluster.kubeconfig) or not os.access(cluster.kubeconfig, os.R_OK):
        return f"K8S_KUBECONFIG {cluster.kubeconfig!r} is not a readable file; is it mounted into the container?"

    # Reads the file only, does not contact the cluster. kubectl's own message is left out
    # because a parse error can quote the file.
    try:
        view = _kubectl(cluster, "config", "view", "--minify", "-o", "json")
        users = json.loads(view.stdout).get("users") or [] if view.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ValueError):
        users = None
    if users is None:
        wanted = f"context {cluster.context!r}" if cluster.context else "current-context"
        return f"kubectl cannot use {wanted} in K8S_KUBECONFIG {cluster.kubeconfig!r}: invalid file or no such context"
    for user in users:
        plugin = ((user.get("user") or {}).get("exec") or {}).get("command")
        if plugin and not shutil.which(plugin):
            return (f"K8S_KUBECONFIG logs in with the exec plugin {plugin!r}, which is not in the scanner image; "
                    "use a ServiceAccount token instead")
    return None


# ── Discovery ────────────────────────────────────────────────────────────────

def discover_images(cluster: Cluster) -> tuple[list[tuple[str, str]], bool]:
    """Return ([(image name for the metrics, reference to scan)], complete).

    complete is False when any part of the cluster could not be listed: the images found are
    still worth scanning, but missing ones are not proof that they are gone.
    """
    pods: list[list[tuple[str, str]]] = []
    complete = True
    for ns in cluster.namespaces or (None,):
        found = _list_pod_images(cluster, ns)
        if found is None:
            complete = False
            continue
        if ns and not found:
            logger.warning("No running pods in namespace %s of %s; is the name right?", ns, cluster.name)
        pods += found
    images = _unique_images(pair for pod in pods for pair in pod)
    logger.info("Discovered %d images in %d running pods on %s", len(images), len(pods), cluster.name)
    return images, complete


def _list_pod_images(cluster: Cluster, namespace: Optional[str]) -> Optional[list[list[tuple[str, str]]]]:
    """The (name, reference) pairs of each running pod, or None if they could not be listed."""
    scope = f"--namespace={namespace}" if namespace else "--all-namespaces"
    where = f"namespace {namespace}" if namespace else "all namespaces"
    try:
        result = _kubectl(cluster, "get", "pods", scope, "--field-selector=status.phase=Running", "-o", "json")
        if result.returncode != 0:
            logger.warning("Kubernetes discovery failed on %s (%s): %s",
                           cluster.name, where, (result.stderr.strip().splitlines() or [""])[-1][:300])
            return None
        return [_pod_images(pod) for pod in json.loads(result.stdout)["items"]]
    except Exception as e:
        # The type only: these exceptions carry the command line or the whole reply.
        logger.warning("Kubernetes discovery failed on %s (%s): %s", cluster.name, where, type(e).__name__)
        return None


def _unique_images(pairs: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    refs: dict[str, dict[str, str]] = {}
    for name, ref in pairs:
        refs.setdefault(name, {}).setdefault(ref.partition("@")[2], ref)
    images = {}
    for name, by_digest in refs.items():
        if len(by_digest) > 1:
            by_digest.pop("", None)  # a pod without a digest adds nothing to one that has it
        elif "" in by_digest:
            logger.warning("No registry digest reported for %s; scanning whatever its registry has now", name)
        for digest, ref in by_digest.items():
            # One tag running as several digests (a moved tag, a rollout). Under one name they would
            # overwrite each other's series, so each gets its digest in the name.
            label = f"{name.partition('@')[0]}@{digest}" if digest and len(by_digest) > 1 else name
            images[label] = ref
    return sorted(images.items())


def _pod_images(pod: dict) -> list[tuple[str, str]]:
    images = []
    spec, status = pod.get("spec") or {}, pod.get("status") or {}
    for containers, statuses in (("containers", "containerStatuses"),
                                 ("initContainers", "initContainerStatuses"),
                                 ("ephemeralContainers", "ephemeralContainerStatuses")):
        # The spec has the name as the user wrote it; runtimes rewrite the one in the status.
        names = {c["name"]: c.get("image") for c in spec.get(containers) or []}
        for s in status.get(statuses) or []:
            name = names.get(s.get("name")) or s.get("image")
            if name and _has_run(s):
                images.append((name, _scan_ref(s.get("imageID") or "", name)))
    return images


def _has_run(status: dict) -> bool:
    state, last = status.get("state") or {}, status.get("lastState") or {}
    return "running" in state or "terminated" in state or "terminated" in last


def _scan_ref(image_id: str, name: str) -> str:
    """The digest the node resolved, or the image name when the node reports no pullable one.

    containerd, CRI-O   docker.io/library/nginx@sha256:<digest>
    docker              docker-pullable://nginx@sha256:<digest>
    not pullable        sha256:<id>, docker://sha256:<id>, <id>: the local ID of an image config
    """
    ref = image_id.split("://", 1)[-1]
    return ref if _REPO_DIGEST.fullmatch(ref) else name
