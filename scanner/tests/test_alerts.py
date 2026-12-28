import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import alerts  # noqa: E402

SECRET = "https://hooks.example/services/T0/B0/s3cret"
VM = "http://vm:8428"


def vuln(cve, package="zlib", fixed="", severity="CRITICAL"):
    return {"cve_id": cve, "package": package, "fixed_version": fixed, "severity": severity}


def vm(last_scan=True, images=(), criticals=()):
    """Fake /api/v1/query. images: (image, host, ts); criticals: (image, host, cve, package, ts)."""
    def get(url, params, timeout):
        query = params["query"]
        if "vib_last_scan_timestamp" in query:
            result = [{"metric": {}, "value": [0, "1"]}] if last_scan else []
        elif "vib_scan_timestamp" in query:
            result = [{"metric": {"image": i, "host": h}, "value": [0, str(ts)]} for i, h, ts in images]
        else:
            result = [{"metric": {k: v for k, v in zip(("image", "host", "cve_id", "package"), c) if v},
                       "value": [0, str(c[4])]} for c in criticals]
        resp = mock.Mock()
        resp.json.return_value = {"data": {"result": result}}
        return resp
    return get


def response(status, headers=None):
    return mock.Mock(status_code=status, headers=headers or {})


class FromEnvTest(unittest.TestCase):
    def load(self, url="", kind="", severities=("CRITICAL",)):
        with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": url, "ALERT_WEBHOOK_TYPE": kind}):
            return alerts.from_env(list(severities))

    def test_off_by_default_and_makes_no_request(self):
        alerter = self.load()
        with mock.patch.object(alerts.requests, "get") as get, mock.patch.object(alerts.requests, "post") as post, \
             mock.patch.object(alerts.time, "sleep") as sleep:
            alerter.begin(VM)
            alerter.record("a:1", "h", [vuln("CVE-1")])
            alerter.finish()
        get.assert_not_called()
        post.assert_not_called()
        sleep.assert_not_called()

    def test_good_config(self):
        self.assertEqual(self.load(SECRET, " Teams ").kind, "teams")

    def test_bad_config_is_fatal_and_never_printed(self):
        bad = [
            (SECRET, ""), (SECRET, "discord"), ("", "discord"), ("slack", SECRET),
            ("hooks.example/s3cret", "slack"), ("ftp://hooks.example/s3cret", "slack"),
            ("https:///s3cret", "slack"), ("https://hooks.example:s3cret/", "slack"),
            ("https://hooks.example/s3cret x", "slack"), ("https://[s3cret", "slack"),
        ]
        for url, kind in bad:
            with self.subTest(url=url, kind=kind), self.assertLogs("vib", "ERROR") as logs, \
                 self.assertRaises(SystemExit):
                self.load(url, kind)
            self.assertIn("FATAL: ALERT_WEBHOOK_", logs.output[0])
            self.assertNotIn("s3cret", "".join(logs.output))

    def test_severity_filter_without_critical_is_fatal(self):
        with self.assertLogs("vib", "ERROR"), self.assertRaises(SystemExit):
            self.load(SECRET, "slack", ["HIGH"])


class ScanTest(unittest.TestCase):
    def scan(self, get, *records):
        """Run one scan; returns (text of the message or None, log lines)."""
        alerter = alerts.CriticalAlerts(SECRET, "slack")
        with mock.patch.object(alerts.requests, "get", side_effect=get), \
             mock.patch.object(alerts.requests, "post", return_value=response(200)) as post, \
             mock.patch.object(alerts.time, "sleep"), self.assertLogs("vib", "INFO") as logs:
            alerts.logger.info("start")
            alerter.begin(VM)
            for record in records:
                alerter.record(*record)
            alerter.finish()
        self.assertLessEqual(post.call_count, 1)
        return (post.call_args.kwargs["json"]["text"] if post.called else None), logs.output

    def test_only_unknown_criticals_are_sent(self):
        get = vm(images=[("a:1", "h", 100)], criticals=[("a:1", "h", "CVE-1", "zlib", 100)])
        text, _ = self.scan(get, ("a:1", "h", [vuln("CVE-1"), vuln("CVE-2", fixed="1.3"), vuln("CVE-3", severity="HIGH")]))
        self.assertIn("1 new critical finding in 1 image*", text)
        self.assertIn("`CVE-2` in `zlib`, fixed in `1.3`", text)
        self.assertNotIn("CVE-1", text)
        self.assertNotIn("CVE-3", text)

    def test_same_cve_on_another_host_image_or_package_is_new(self):
        get = vm(images=[("a:1", "h", 100)], criticals=[("a:1", "h", "CVE-1", "zlib", 100)])
        for record in (("a:1", "h2", [vuln("CVE-1")]), ("b:1", "h", [vuln("CVE-1")]),
                       ("a:1", "h", [vuln("CVE-1", package="zlib-dev")])):
            self.assertIsNotNone(self.scan(get, record)[0])

    def test_first_scan_is_a_baseline(self):
        text, logs = self.scan(vm(last_scan=False), ("a:1", "h", [vuln("CVE-1")]))
        self.assertIsNone(text)
        self.assertIn("baseline", "".join(logs))

    def test_earlier_scan_that_reached_no_image_is_not_a_baseline_yet(self):
        self.assertIsNone(self.scan(vm(images=[]), ("a:1", "h", [vuln("CVE-1")]))[0])

    def test_clean_earlier_scan_is_not_the_first_scan(self):
        self.assertIsNotNone(self.scan(vm(images=[("a:1", "h", 100)]), ("a:1", "h", [vuln("CVE-1")]))[0])

    def test_unreadable_state_sends_nothing_and_warns(self):
        text, logs = self.scan(alerts.requests.ConnectionError("down"), ("a:1", "h", [vuln("CVE-1")]))
        self.assertIsNone(text)
        self.assertTrue([line for line in logs if line.startswith("WARNING")])

    def test_sample_older_than_the_last_good_scan_is_not_active(self):
        # Fixed in the scan at 200, but its 0 was never written.
        get = vm(images=[("a:1", "h", 200)], criticals=[("a:1", "h", "CVE-1", "zlib", 100)])
        self.assertIsNotNone(self.scan(get, ("a:1", "h", [vuln("CVE-1")]))[0])

    def test_empty_package_label_still_matches(self):
        get = vm(images=[("a:1", "h", 100)], criticals=[("a:1", "h", "CVE-1", "", 100)])
        self.assertIsNone(self.scan(get, ("a:1", "h", [vuln("CVE-1", package="")]))[0])

    def test_findings_do_not_leak_into_the_next_scan(self):
        alerter = alerts.CriticalAlerts(SECRET, "slack")
        with mock.patch.object(alerts.requests, "get", side_effect=vm(images=[("a:1", "h", 1)])), \
             mock.patch.object(alerts.requests, "post", return_value=response(200)) as post, \
             mock.patch.object(alerts.time, "sleep"):
            alerter.begin(VM)
            alerter.record("a:1", "h", [vuln("CVE-1")])
            alerter.finish()
            alerter.begin(VM)
            alerter.finish()
        self.assertEqual(post.call_count, 1)


class PayloadTest(unittest.TestCase):
    def test_hosts_with_the_same_findings_are_merged_and_fixes_joined(self):
        new = {("a:1", host): {("CVE-1", "zlib"): ["1.2", "1.3"]} for host in ("vm2", "vm1")}
        text = alerts.build_payload("slack", alerts._group(new))["text"]
        self.assertIn("`a:1` on `vm1, vm2`", text)
        self.assertIn("fixed in `1.2, 1.3`", text)
        self.assertEqual(text.count("CVE-1"), 1)

    def test_slack_escaping(self):
        groups = [("a&b:1", ["h"], [("CVE-1", "<!channel>`*x*", "")])]
        text = alerts.build_payload("slack", groups)["text"]
        self.assertIn("`a&amp;b:1`", text)
        self.assertIn("`&lt;!channel&gt;'*x*`", text)

    def test_teams_keeps_image_text_out_of_markdown_fields(self):
        groups = [("a:1", ["h"], [("CVE-1", "[x](https://evil.example)", "1.2")])]
        payload = alerts.build_payload("teams", groups)
        attachment = payload["attachments"][0]
        self.assertEqual((payload["type"], attachment["contentType"], attachment["contentUrl"]),
                         ("message", "application/vnd.microsoft.card.adaptive", None))
        holders = [b["type"] for b in attachment["content"]["body"] if "evil.example" in json.dumps(b)]
        self.assertEqual(holders, ["RichTextBlock"])

    def test_long_lists_fit_and_count_what_is_missing(self):
        groups = [(f"image-{i:02}:1", ["h"], [(f"CVE-{i}-{n}", "é&" * 150, "1.2") for n in range(50)])
                  for i in range(20)]
        for kind in ("slack", "teams"):
            with self.subTest(kind=kind):
                payload = alerts.build_payload(kind, groups)
                self.assertTrue(alerts._fits(kind, payload))
                raw = json.dumps(payload)
                shown = raw.count("CVE-")
                self.assertGreater(shown, 0)
                self.assertIn("1000 new critical findings in 20 images", raw)
                self.assertIn(f"{1000 - shown} more not shown, including everything in", raw)

    def test_oversized_first_row_still_gives_a_message(self):
        groups = [("i" * 5000, ["h" * 5000] * 50, [("CVE-1", "&" * 5000, "&" * 5000)])]
        for kind in ("slack", "teams"):
            self.assertTrue(alerts._fits(kind, alerts.build_payload(kind, groups)))


class SendTest(unittest.TestCase):
    def send(self, *outcomes):
        with mock.patch.object(alerts.requests, "post", side_effect=outcomes) as post, \
             mock.patch.object(alerts.time, "sleep") as sleep, self.assertLogs("vib", "INFO") as logs:
            alerter = alerts.CriticalAlerts(SECRET, "slack")
            alerter.new = {("a:1", "h"): {("CVE-1", "zlib"): []}}
            alerter.finish()
        self.assertNotIn("s3cret", "".join(logs.output))
        return post, sleep, logs.output[-1]

    def test_retries_once_then_reports_without_the_url(self):
        error = alerts.requests.ConnectionError(f"Max retries exceeded with url: {SECRET}")
        post, _, last = self.send(error, error)
        self.assertEqual(post.call_count, 2)
        self.assertTrue(last.startswith("ERROR"))

    def test_5xx_then_success(self):
        post, _, last = self.send(response(503), response(202))
        self.assertEqual(post.call_count, 2)
        self.assertTrue(last.startswith("INFO"))
        self.assertEqual(post.call_args.kwargs["timeout"], alerts.TIMEOUT)

    def test_429_waits_as_asked_up_to_a_limit(self):
        _, sleep, _ = self.send(response(429, {"Retry-After": "5"}), response(200))
        sleep.assert_called_once_with(5)
        _, sleep, _ = self.send(response(429, {"Retry-After": "3600"}), response(200))
        sleep.assert_called_once_with(alerts.MAX_RETRY_DELAY)

    def test_no_retry_when_it_cannot_help_or_could_post_twice(self):
        for outcome in (response(404), response(302), alerts.requests.ReadTimeout(SECRET),
                        ValueError(SECRET)):
            post, _, last = self.send(outcome)
            self.assertEqual(post.call_count, 1)
            self.assertTrue(last.startswith("ERROR"))

    def test_malformed_response_headers_do_not_log_the_url(self):
        # Real socket: the line comes from urllib3, not from our code.
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.wfile.write(b"HTTP/1.1 200 OK\r\nbad header line\r\nContent-Length: 0\r\n\r\n")

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.handle_request, daemon=True)
            thread.start()
            url = f"http://127.0.0.1:{server.server_port}/s3cret"
            with mock.patch.dict(os.environ, {"ALERT_WEBHOOK_URL": url, "ALERT_WEBHOOK_TYPE": "slack"}):
                alerter = alerts.from_env(["CRITICAL"])
            alerter.new = {("a:1", "h"): {("CVE-1", "zlib"): []}}
            with self.assertLogs(level="INFO") as logs:
                alerter.finish()
            thread.join(5)
        self.assertIn("Sent the critical CVE alert", "".join(logs.output))
        self.assertNotIn("s3cret", "".join(logs.output))


if __name__ == "__main__":
    unittest.main()
