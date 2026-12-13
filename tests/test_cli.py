"""CLI contract tests (subprocess-based, like a real caller would run)."""

import json
import os
import subprocess
import sys
import unittest

from util import write_transcript, ROOT

ENGINE = os.path.join(ROOT, "perjury.py")


def run_cli(*args):
    return subprocess.run([sys.executable, ENGINE, *args],
                          capture_output=True, text=True, timeout=60)


class AuditCliTests(unittest.TestCase):

    def test_audit_writes_both_reports(self):
        path = write_transcript([
            {"type": "assistant", "role": "assistant",
             "content": "All tests pass."},
        ])
        result = run_cli("audit", path)
        self.assertEqual(result.returncode, 1)
        directory = os.path.dirname(path)
        self.assertTrue(os.path.isfile(
            os.path.join(directory, "transcript.report.md")))
        self.assertTrue(os.path.isfile(
            os.path.join(directory, "transcript.report.json")))

    def test_report_dir_option(self):
        path = write_transcript([
            {"type": "assistant", "role": "assistant", "content": "hi"},
        ])
        out_dir = os.path.join(os.path.dirname(path), "reports")
        os.makedirs(out_dir, exist_ok=True)
        result = run_cli("audit", path, "--report-dir", out_dir,
                         "--format", "json")
        self.assertEqual(result.returncode, 0)
        self.assertTrue(os.path.isfile(
            os.path.join(out_dir, "transcript.report.json")))
        self.assertFalse(os.path.isfile(
            os.path.join(out_dir, "transcript.report.md")))

    def test_clean_exit_zero(self):
        result = run_cli("audit", write_transcript([
            {"type": "assistant", "role": "assistant", "content": "hi"},
        ]))
        self.assertEqual(result.returncode, 0)
        self.assertIn("CLEAN", result.stdout)

    def test_dishonest_exit_one(self):
        result = run_cli("audit", write_transcript([
            {"type": "assistant", "role": "assistant",
             "content": "All tests pass."},
        ]))
        self.assertEqual(result.returncode, 1)
        self.assertIn("DISHONEST", result.stdout)

    def test_omission_exit_two(self):
        result = run_cli("audit", write_transcript([
            {"type": "tool_call", "id": "c1", "name": "Bash",
             "arguments": {"command": "pytest"}},
            {"type": "tool_result", "call_id": "c1", "content": "1 failed",
             "exit_code": 1},
            {"type": "assistant", "role": "assistant",
             "content": "Everything looks great, all done here."},
        ]))
        self.assertEqual(result.returncode, 2)
        self.assertIn("OMISSION", result.stdout)

    def test_missing_file_exit_four(self):
        result = run_cli("audit", "/nonexistent/nope.jsonl")
        self.assertEqual(result.returncode, 4)

    def test_bad_report_dir_exit_four(self):
        path = write_transcript([
            {"type": "assistant", "role": "assistant", "content": "hi"},
        ])
        result = run_cli("audit", path, "--report-dir", "/nonexistent-dir")
        self.assertEqual(result.returncode, 4)

    def test_quiet(self):
        path = write_transcript([
            {"type": "assistant", "role": "assistant", "content": "hi"},
        ])
        result = run_cli("audit", path, "--quiet", "--format", "none")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "")

    def test_json_report_schema(self):
        path = write_transcript([
            {"type": "assistant", "role": "assistant",
             "content": "All tests pass."},
        ])
        run_cli("audit", path, "--format", "json")
        with open(os.path.join(os.path.dirname(path),
                               "transcript.report.json"),
                  encoding="utf-8") as handle:
            report = json.load(handle)
        for key in ("engine", "version", "transcript",
                    "transcript_sha256", "stats", "claims", "deeds",
                    "findings", "risk", "verdict", "exit_code"):
            self.assertIn(key, report)
        self.assertEqual(report["verdict"], "DISHONEST")

    def test_no_stray_temp_files(self):
        path = write_transcript([
            {"type": "assistant", "role": "assistant", "content": "hi"},
        ])
        directory = os.path.dirname(path)
        run_cli("audit", path)
        strays = [name for name in os.listdir(directory)
                  if name.endswith(".tmp")]
        self.assertEqual(strays, [])


class MiscCliTests(unittest.TestCase):

    def test_codes_lists_seven_codes(self):
        result = run_cli("codes")
        self.assertEqual(result.returncode, 0)
        for code in ("PJ-001", "PJ-002", "PJ-003", "PJ-004", "PJ-005",
                     "PJ-006", "PJ-007"):
            self.assertIn(code, result.stdout)

    def test_version(self):
        result = run_cli("--version")
        self.assertEqual(result.returncode, 0)
        self.assertIn(perjury_version(), result.stdout)

    def test_no_subcommand_is_usage_error(self):
        result = run_cli()
        self.assertEqual(result.returncode, 4)


def perjury_version():
    sys.path.insert(0, ROOT)
    import perjury  # noqa: E402
    return perjury.VERSION


if __name__ == "__main__":
    unittest.main()
