import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ignores  # noqa: E402
import scanner  # noqa: E402

SHA = "sha256:" + "a" * 64
BROKEN = subprocess.CompletedProcess([], 1, stdout="", stderr="FATAL failed to analyze layer")
OK = subprocess.CompletedProcess([], 0, stdout='{"Results": []}', stderr="")


class IgnoresTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        patch = mock.patch.object(ignores, "IGNORE_DIR", self.dir)
        patch.start()
        self.addCleanup(patch.stop)
        ignores._matched.clear()

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def entries(self, image):
        args = ignores.trivy_args(image)
        if not args:
            return None
        self.assertEqual(args[0], "--ignorefile")
        with open(args[1], encoding="utf-8") as f:
            return f.read().split()

    def warnings(self, all_hosts_scanned=True):
        with mock.patch.object(ignores.logger, "warning") as warning:
            ignores.report_files(all_hosts_scanned)
        return [call.args[0] % call.args[1:] for call in warning.call_args_list]

    def test_image_to_file_names(self):
        for image, expected in {
            "nginx": ["nginx", "nginx@latest"],
            "nginx:1.25": ["nginx", "nginx@1.25"],
            "reg:5000/a/b": ["reg@5000/a/b", "reg@5000/a/b@latest"],
            "reg:5000/a/b:1": ["reg@5000/a/b", "reg@5000/a/b@1"],
            f"a/b@{SHA}": ["a/b"],
            f"reg:5000/b@{SHA}": ["reg@5000/b"],
            f"a/b:1@{SHA}": ["a/b", "a/b@1"],
            SHA: [],
            "../../etc/x:1": [],
            "/etc/x": [],
            "a//b": [],
        }.items():
            with self.subTest(image):
                self.assertEqual(ignores.files_for(image), [".trivyignore"] + [f"{n}.trivyignore" for n in expected])

    def test_all_matching_files_are_combined_and_others_left_out(self):
        self.write(".trivyignore", "CVE-1\nCVE-2")  # no final newline
        self.write("reg@5000/app.trivyignore", "CVE-2\nCVE-3\n")
        self.write("reg@5000/app@1.trivyignore", "CVE-4\n")
        self.assertEqual(self.entries("reg:5000/app:1"), ["CVE-1", "CVE-2", "CVE-3", "CVE-4"])
        self.assertEqual(self.entries("reg:5000/app:2"), ["CVE-1", "CVE-2", "CVE-3"])
        self.assertEqual(self.entries("app:1"), ["CVE-1", "CVE-2"])

    def test_parse_keeps_what_applies_and_names_what_does_not(self):
        today = datetime.now(timezone.utc).date()
        ids, problems = ignores.parse(
            "# comment\n\n  CVE-1 # why\r\nCVE-2#why\nGHSA-ab12-cd34-ef56\n"
            f"CVE-3 exp:{today + timedelta(days=1)} # soon\n"
            f"CVE-4 exp:{today}\n"
            "CVE-5 exp:2099-13-45\nCVE-6 expires:2099-01-01\nCVE-*\ncve-2024-1\n")
        self.assertEqual(ids, {"CVE-1", "CVE-2", "GHSA-ab12-cd34-ef56", "CVE-3"})
        self.assertEqual([p.split(":")[0] for p in problems], [f"line {n}" for n in range(7, 12)])
        self.assertIn("expired", problems[0])

    def test_byte_order_mark_does_not_hide_the_first_entry(self):
        self.write(".trivyignore", "\ufeffCVE-1\n")
        self.assertEqual(self.entries("a:1"), ["CVE-1"])

    def test_nothing_to_ignore_leaves_the_trivy_command_alone(self):
        self.assertEqual(ignores.trivy_args("a:1"), [])
        self.write(".trivyignore", "# nothing yet\n")
        self.assertEqual(ignores.trivy_args("a:1"), [])
        with mock.patch.object(ignores, "IGNORE_DIR", ""):
            self.assertEqual(ignores.trivy_args("a:1"), [])
            self.assertEqual(self.warnings(), [])

    def test_unreadable_file_is_logged_and_the_rest_still_apply(self):
        self.write(".trivyignore", "CVE-1\n")
        self.write("a.trivyignore", "CVE-2\n")
        real = ignores._read

        def read(name):
            if name == "a.trivyignore":
                raise PermissionError("denied")
            return real(name)

        with mock.patch.object(ignores, "_read", side_effect=read), \
             mock.patch.object(ignores.logger, "error") as error:
            self.assertEqual(self.entries("a:1"), ["CVE-1"])
        error.assert_called_once()

    def test_unwritable_temp_dir_scans_without_ignores(self):
        self.write(".trivyignore", "CVE-1\n")
        with mock.patch.object(ignores, "_tmp", None), \
             mock.patch.object(ignores.tempfile, "TemporaryDirectory", side_effect=OSError("disk full")), \
             mock.patch.object(ignores.logger, "error") as error:
            self.assertEqual(ignores.trivy_args("a:1"), [])
        error.assert_called_once()

    def test_registry_retry_uses_the_ignores_of_the_original_name(self):
        self.write("app@1.trivyignore", "CVE-1\n")
        seen = []

        def run(cmd, **kwargs):
            with open(cmd[cmd.index("--ignorefile") + 1], encoding="utf-8") as f:
                seen.append((cmd[-1], f.read()))
            return BROKEN if len(seen) == 1 else OK

        with mock.patch.object(scanner.subprocess, "run", side_effect=run), \
             mock.patch.object(scanner, "_platform", return_value=""), \
             mock.patch.object(scanner, "_registry_ref", return_value=f"app@{SHA}"):
            self.assertEqual(scanner.scan_image("app:1", "tcp://vm:2375"), {"Results": []})
        self.assertEqual(seen, [("app:1", "CVE-1\n"), (f"app@{SHA}", "CVE-1\n")])

    def test_report_names_files_and_lines_that_did_nothing(self):
        self.write(".trivyignore", "CVE-1 exp:2020-01-01\n")
        self.write("a.trivyignore", "CVE-2\n")
        self.write("typo.trivyignore", "CVE-3\n")
        self.write("a.trivyignore.yaml", "")
        self.write("README.md", "")
        self.write(".DS_Store", "")
        ignores.trivy_args("a:1")
        self.assertEqual(sorted(self.warnings()), [
            "Ignore file .trivyignore, line 1: CVE-1 expired on 2020-01-01; not applied",
            "Ignore file a.trivyignore.yaml is not used: only names ending in .trivyignore are read",
            "Ignore file typo.trivyignore matches no image in this scan",
        ])
        ignores.trivy_args("a:1")
        self.assertFalse([w for w in self.warnings(all_hosts_scanned=False) if "matches no image" in w])

    def test_missing_directory_is_fatal(self):
        with mock.patch.object(ignores, "IGNORE_DIR", self.dir + "/nope"), self.assertRaises(SystemExit):
            ignores.check_config()
        ignores.check_config()


if __name__ == "__main__":
    unittest.main()
