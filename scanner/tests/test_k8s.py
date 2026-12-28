import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import k8s  # noqa: E402
import scanner  # noqa: E402

A, B = "sha256:" + "a" * 64, "sha256:" + "b" * 64
CLUSTER = k8s.Cluster("prod", "/test/kubeconfig", platform="linux/arm64")
RUNNING = {"running": {"startedAt": "2026-12-28T00:00:00Z"}}
DONE = {"terminated": {"exitCode": 0, "reason": "Completed"}}
WAITING = {"waiting": {"reason": "ImagePullBackOff"}}
SCANNED = {"Results": [{"Target": "x", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-1", "PkgName": "zlib", "Severity": "HIGH"}]}]}


def pod(*containers, kind="container"):
    """A pod from (image in the spec, imageID, state[, lastState]) tuples."""
    spec, status = [], []
    for i, (image, image_id, state, *last) in enumerate(containers):
        spec.append({"name": f"c{i}", "image": image})
        status.append({"name": f"c{i}", "image": "rewritten:by-runtime", "imageID": image_id,
                       "state": state, "lastState": last[0] if last else {}})
    return {"spec": {f"{kind}s": spec}, "status": {"phase": "Running", f"{kind}Statuses": status}}


def reply(*pods):
    return subprocess.CompletedProcess([], 0, stdout=json.dumps({"kind": "List", "items": list(pods)}), stderr="")


FORBIDDEN = subprocess.CompletedProcess([], 1, stdout="", stderr="Error from server (Forbidden): pods is forbidden")


# kubectl is always mocked here: a developer's machine may have a real one with real clusters.
def discover(*replies, cluster=CLUSTER):
    with mock.patch.object(k8s.subprocess, "run", side_effect=replies) as run:
        return k8s.discover_images(cluster), run


class DiscoverImagesTest(unittest.TestCase):
    def test_image_id_formats(self):
        cases = {
            "containerd": (f"docker.io/library/nginx@{A}", f"docker.io/library/nginx@{A}"),
            "cri-o": (f"quay.io:443/org/nginx@{A}", f"quay.io:443/org/nginx@{A}"),
            "docker": (f"docker-pullable://nginx@{A}", f"nginx@{A}"),
            "docker, local image": (f"docker://{A}", "nginx:1.25"),
            "containerd, imported image": (A, "nginx:1.25"),
            "bare image id": ("a" * 64, "nginx:1.25"),
            "not reported": ("", "nginx:1.25"),
        }
        for runtime, (image_id, ref) in cases.items():
            with self.subTest(runtime):
                (images, complete), _ = discover(reply(pod(("nginx:1.25", image_id, RUNNING))))
                self.assertEqual(images, [("nginx:1.25", ref)])
                self.assertTrue(complete)

    def test_init_and_ephemeral_containers_count_once_they_have_run(self):
        (images, _), _ = discover(reply(
            pod(("migrate:1", f"migrate@{A}", DONE), kind="initContainer"),
            pod(("debug:1", f"debug@{A}", RUNNING), ("never:1", "", WAITING), kind="ephemeralContainer"),
            pod(("crashing:1", f"crashing@{A}", {"waiting": {"reason": "CrashLoopBackOff"}}, DONE),
                ("unpulled:1", "", WAITING)),
        ))
        self.assertEqual([name for name, _ in images], ["crashing:1", "debug:1", "migrate:1"])

    def test_same_image_in_many_pods_is_scanned_once(self):
        (images, _), _ = discover(reply(pod(("app:1", f"app@{A}", RUNNING)), pod(("app:1", f"mirror/app@{A}", RUNNING))))
        self.assertEqual(images, [("app:1", f"app@{A}")])

    def test_a_known_digest_wins_over_a_pod_that_reports_none(self):
        (images, _), _ = discover(reply(pod(("app:1", "", DONE), kind="initContainer"), pod(("app:1", f"app@{A}", RUNNING))))
        self.assertEqual(images, [("app:1", f"app@{A}")])

    def test_one_tag_running_as_two_digests_gets_two_names(self):
        (images, _), _ = discover(reply(pod(("app:1", f"app@{A}", RUNNING)), pod(("app:1", f"app@{B}", RUNNING))))
        self.assertEqual(images, [(f"app:1@{A}", f"app@{A}"), (f"app:1@{B}", f"app@{B}")])

    def test_empty_is_complete_and_failure_is_not(self):
        self.assertEqual(discover(reply())[0], ([], True))
        for failure in (FORBIDDEN, subprocess.TimeoutExpired("kubectl", 60), FileNotFoundError("kubectl"),
                        subprocess.CompletedProcess([], 0, stdout="not json", stderr="")):
            with self.subTest(failure=failure):
                self.assertEqual(discover(failure)[0], ([], False))

    def test_one_failed_namespace_keeps_the_others_but_is_not_complete(self):
        cluster = CLUSTER._replace(context="ctx", namespaces=("web", "secret"))
        found, run = discover(reply(pod(("app:1", f"app@{A}", RUNNING))), FORBIDDEN, cluster=cluster)
        self.assertEqual(found, ([("app:1", f"app@{A}")], False))
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual([c[4:7] for c in commands],
                         [["get", "pods", "--namespace=web"], ["get", "pods", "--namespace=secret"]])
        for command in commands:
            self.assertIn("--kubeconfig=/test/kubeconfig", command)
            self.assertIn("--context=ctx", command)


class LoadConfigTest(unittest.TestCase):
    def load(self, view='{"users": []}', returncode=0, **env):
        with tempfile.NamedTemporaryFile() as kubeconfig, \
             mock.patch.dict(os.environ, {"K8S_KUBECONFIG": kubeconfig.name, **env}, clear=True), \
             mock.patch.object(k8s.subprocess, "run", return_value=subprocess.CompletedProcess(
                 [], returncode, stdout=view, stderr="yaml: token: s3cret")):
            return k8s.load_config(lambda: [("vm", "tcp://vm:2375")])

    def assertFatal(self, text, **kwargs):
        with self.assertLogs("vib", "ERROR") as logs, self.assertRaises(SystemExit):
            self.load(**kwargs)
        self.assertIn("FATAL", logs.output[0])
        self.assertIn(text, logs.output[0])
        self.assertNotIn("s3cret", logs.output[0])

    def test_off_by_default(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(k8s.subprocess, "run") as run:
            self.assertIsNone(k8s.load_config(lambda: self.fail("Docker hosts parsed")))
        run.assert_not_called()

    def test_settings_are_read(self):
        cluster = self.load(K8S_CLUSTER_NAME="prod", K8S_CONTEXT="ctx", K8S_NAMESPACES="web, api,,web")
        self.assertEqual((cluster.name, cluster.context, cluster.namespaces), ("prod", "ctx", ("web", "api")))
        self.assertEqual((self.load().name, self.load().platform), ("kubernetes", ""))
        self.assertEqual(self.load(K8S_PLATFORM="linux/arm64").platform, "linux/arm64")

    def test_bad_settings_are_fatal(self):
        self.assertFatal("K8S_CLUSTER_NAME", K8S_CLUSTER_NAME="vm")
        self.assertFatal("K8S_CLUSTER_NAME", K8S_CLUSTER_NAME="additional")
        self.assertFatal("K8S_PLATFORM", K8S_PLATFORM="arm64")
        self.assertFatal("K8S_NAMESPACES", K8S_NAMESPACES="web,--all")
        self.assertFatal("not a readable file", K8S_KUBECONFIG="/nonexistent/kubeconfig")
        self.assertFatal("not a readable file", K8S_KUBECONFIG=tempfile.gettempdir())
        self.assertFatal("no such context", returncode=1, K8S_CONTEXT="nope")
        self.assertFatal("exec plugin 'no-such-helper'",
                         view='{"users": [{"user": {"exec": {"command": "no-such-helper"}}}]}')


class RunScanTest(unittest.TestCase):
    def run_scan(self, discovered):
        with mock.patch.object(scanner, "K8S_CLUSTER", CLUSTER), \
             mock.patch.object(scanner.k8s, "discover_images", return_value=discovered), \
             mock.patch.object(scanner, "discover_images", return_value=[]), \
             mock.patch.object(scanner, "ADDITIONAL_IMAGES", []), \
             mock.patch.object(scanner.subprocess, "run", side_effect=self.trivy) as trivy, \
             mock.patch.object(scanner.requests, "post") as post, \
             mock.patch.object(scanner, "zero_stale_series") as zero, \
             mock.patch.object(scanner, "push_scan_summary"):
            post.return_value.status_code = 204
            scanner.run_scan()
        _, scanned_hosts, failed, _ = zero.call_args.args
        return trivy, post, scanned_hosts, failed

    @staticmethod
    def trivy(cmd, **kwargs):
        ok = cmd[-1].startswith("app@")
        return subprocess.CompletedProcess(cmd, 0 if ok else 1, stdout=json.dumps(SCANNED) if ok else "", stderr="")

    def test_digest_is_scanned_from_the_registry_under_the_readable_name(self):
        with mock.patch.object(scanner, "_docker_client") as docker_client:
            trivy, post, scanned_hosts, failed = self.run_scan(
                ([("app:1", f"app@{A}"), ("private:1", f"private@{A}")], True))
        docker_client.assert_not_called()
        self.assertEqual(trivy.call_args_list[0].args[0][-5:],
                         ["--platform", "linux/arm64", "--image-src", "remote", f"app@{A}"])
        self.assertIn('vib_image_vulnerabilities_total{image="app:1",host="prod"} 1 ',
                      post.call_args_list[0].kwargs["data"])
        self.assertEqual(scanned_hosts, {"prod"})
        self.assertEqual(failed, {("private:1", "prod")})

    def test_only_a_complete_discovery_marks_the_cluster_as_scanned(self):
        self.assertEqual(self.run_scan(([], True))[2], {"prod"})
        self.assertEqual(self.run_scan(([], False))[2], set())
        self.assertEqual(self.run_scan(([("app:1", f"app@{A}")], False))[2], set())

    def test_unlisted_cluster_does_not_make_ignore_files_look_unused(self):
        for complete in (True, False):
            with mock.patch.object(scanner, "_parse_docker_hosts", return_value=[]), \
                 mock.patch.object(scanner.ignores, "report_files") as report:
                self.run_scan(([], complete))
            report.assert_called_once_with(all_hosts_scanned=complete)


if __name__ == "__main__":
    unittest.main()
