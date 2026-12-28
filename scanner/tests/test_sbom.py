import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import sbom  # noqa: E402
import scanner  # noqa: E402

RESULT = {"ArtifactName": "x", "Results": [{"Target": "x", "Packages": [{"Name": "zlib"}], "Vulnerabilities": [
    {"VulnerabilityID": "CVE-1", "PkgName": "zlib", "Severity": "CRITICAL"}]}]}


class SbomTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        for name, value in (("SBOM_FORMAT", "cyclonedx"), ("SBOM_DIR", self.dir)):
            patch = mock.patch.object(sbom, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def export(self, stdout='{"components": []}', returncode=0, image="app:1"):
        """Export with a fake trivy; returns the scan results it was given."""
        given = []

        def fake_run(cmd, **kwargs):
            with open(cmd[-1]) as f:
                given.append(json.load(f))
            return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr="boom")

        with mock.patch.object(sbom.subprocess, "run", side_effect=fake_run):
            sbom.export(image, "local", RESULT)
        return given

    def files(self):
        contents = {}
        for name in os.listdir(self.dir):
            with open(os.path.join(self.dir, name)) as f:
                contents[name] = f.read()
        return contents

    def test_names_are_safe_and_distinct(self):
        pairs = [("local", image) for image in (
            "../../etc/passwd", "/etc/passwd", "..", "", "a/b:1", "a_b:1", "a:b_1", "app:RC", "app:rc", "a\0b\n",
            "sha256:" + "a" * 64, "r/" + "x" * 300, "r/" + "x" * 301)]
        pairs += [("vm", "a/b:1"), ("../vm", "a/b:1"), ("local--a", "b"), ("local", "a--b")]
        names = [sbom.file_name(host, image) for host, image in pairs]
        self.assertEqual(len({n.lower() for n in names}), len(pairs))
        for name in names:
            self.assertRegex(name, r"\A[A-Za-z0-9_-][A-Za-z0-9._-]*\Z")
            self.assertLess(len(name), 255)
            self.assertEqual(os.path.dirname(os.path.realpath(os.path.join(self.dir, name))),
                             os.path.realpath(self.dir))

    def test_success_replaces_the_file(self):
        self.export('{"v": 1}')
        self.export('{"v": 2}')
        self.assertEqual(self.files(), {sbom.file_name("local", "app:1"): '{"v": 2}'})

    def test_failed_export_keeps_the_last_good_file_and_does_not_raise(self):
        self.export('{"v": 1}')
        good = self.files()
        self.export("", returncode=1)
        self.export('{"v": ')
        with mock.patch.object(sbom.os, "replace", side_effect=OSError("disk full")):
            self.export('{"v": 2}')
        with mock.patch.object(sbom.subprocess, "run", side_effect=subprocess.TimeoutExpired("trivy", 1)):
            sbom.export("app:1", "local", RESULT)
        self.assertEqual(self.files(), good)

    def test_filtered_findings_stay_out_of_the_sbom_and_in_the_scan_result(self):
        before = json.dumps(RESULT)
        given = self.export()[0]
        self.assertEqual(given["Results"], [{"Target": "x", "Packages": [{"Name": "zlib"}]}])
        self.assertEqual(json.dumps(RESULT), before)

    def test_off_does_nothing(self):
        with mock.patch.object(sbom, "SBOM_FORMAT", ""):
            self.assertEqual(self.export(), [])
        self.assertEqual(self.files(), {})

    def test_only_a_successful_scan_exports(self):
        for scan, calls in ((None, 0), ({"Results": [None]}, 0), (RESULT, 1)):
            with mock.patch.object(scanner, "scan_image", return_value=scan), \
                 mock.patch.object(scanner, "push_scan_error"), \
                 mock.patch.object(scanner, "push_metrics", return_value=set()), \
                 mock.patch.object(scanner, "report_to_aib"), \
                 mock.patch.object(sbom, "export") as export:
                scanner._process_image("app:1", "", "vm", 1.0)
            self.assertEqual(export.call_count, calls)
        export.assert_called_once_with("app:1", "vm", RESULT)


class ConfigureTest(unittest.TestCase):
    def configure(self, **env):
        with mock.patch.object(sbom, "SBOM_FORMAT", ""), mock.patch.object(sbom, "SBOM_DIR", ""), \
             mock.patch.dict(os.environ, env, clear=True):
            sbom.configure()
            return sbom.SBOM_FORMAT

    def test_off_ignores_the_directory(self):
        self.assertEqual(self.configure(SBOM_FORMAT="", SBOM_DIR="/dev/null/x"), "")

    def test_good_settings(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.configure(SBOM_FORMAT=" CycloneDX ", SBOM_DIR=os.path.join(d, "new")), "cyclonedx")
            self.assertEqual(os.listdir(os.path.join(d, "new")), [])

    def test_bad_settings_stop_the_scanner(self):
        for env in ({"SBOM_FORMAT": "spdx"}, {"SBOM_FORMAT": "cyclonedx", "SBOM_DIR": "/dev/null/x"}):
            with self.assertLogs("vib", "ERROR") as logs, self.assertRaises(SystemExit):
                self.configure(**env)
            self.assertIn("FATAL: SBOM_", logs.output[0])


if __name__ == "__main__":
    unittest.main()
