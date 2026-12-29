"""Reporting to AIB: a missing endpoint is said plainly, and never stops a scan."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import scanner  # noqa: E402

VULN = [{"cve_id": "CVE-2099-0001", "package": "lib", "severity": "HIGH", "fixed_version": ""}]


class TestReport(unittest.TestCase):
    def report(self, status):
        with mock.patch.object(scanner, "AIB_BASE_URL", "http://aib"), \
             mock.patch.object(scanner.requests, "post", return_value=mock.Mock(status_code=status)) as post, \
             self.assertLogs(scanner.logger, "INFO") as logs:
            scanner.report_to_aib("app:1", VULN)
        self.assertEqual(post.call_args.args[0], "http://aib/api/v1/graph/findings")
        return " ".join(logs.output)

    def test_missing_endpoint(self):
        text = self.report(404)
        self.assertIn("nothing was stored", text)
        self.assertNotIn("Reported", text)

    def test_other_answers(self):
        self.assertIn("returned 500", self.report(500))
        self.assertIn("Reported 1 findings", self.report(201))


if __name__ == "__main__":
    unittest.main()
