import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scanner  # noqa: E402

RESULT = {"ArtifactName": "x", "Results": [{"Target": "x", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-1", "PkgName": "zlib", "Severity": "CRITICAL"}]}]}


class RunScanTest(unittest.TestCase):
    def test_host_and_additional_images_are_counted_and_failures_kept_apart(self):
        def fake_scan(image, docker_url=""):
            return {"good:1": RESULT, "extra:1": RESULT, "odd:1": {"Results": [None]}}.get(image)

        with mock.patch.object(scanner, "_parse_docker_hosts", return_value=[("vm", "tcp://vm:2375")]), \
             mock.patch.object(scanner, "ADDITIONAL_IMAGES", ["extra:1", "gone:1"]), \
             mock.patch.object(scanner.os.path, "exists", return_value=True), \
             mock.patch.object(scanner, "discover_images", return_value=["bad:1", "good:1", "odd:1"]), \
             mock.patch.object(scanner, "scan_image", side_effect=fake_scan), \
             mock.patch.object(scanner, "push_scan_error") as error, \
             mock.patch.object(scanner, "push_metrics", side_effect=lambda i, v, t, host: {(i, host)}) as push, \
             mock.patch.object(scanner, "report_to_aib") as aib, \
             mock.patch.object(scanner, "zero_stale_series") as zero, \
             mock.patch.object(scanner, "push_scan_summary") as summary:
            scanner.run_scan()

        emitted, hosts, failed, _ = zero.call_args.args
        self.assertEqual(emitted, {("good:1", "vm"), ("extra:1", "additional")})
        self.assertEqual(hosts, {"vm", "additional"})
        self.assertEqual(failed, {("bad:1", "vm"), ("odd:1", "vm"), ("gone:1", "additional")})
        self.assertEqual(error.call_count, 3)
        self.assertEqual(push.call_count, 2)
        self.assertEqual(aib.call_count, 2)
        self.assertEqual(summary.call_args.args[:2], (2, 2))


if __name__ == "__main__":
    unittest.main()
