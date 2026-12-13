"""Deed ledger: outcome resolution and category classification tests."""

import unittest

from util import write_transcript

import perjury


def deed_for(arguments=None, content="", exit_code=None, is_error=None,
             name="Bash"):
    lines = [
        {"type": "tool_call", "id": "c1", "name": name,
         "arguments": arguments if arguments is not None else {}},
        {"type": "tool_result", "call_id": "c1", "content": content},
    ]
    if exit_code is not None:
        lines[1]["exit_code"] = exit_code
    if is_error is not None:
        lines[1]["is_error"] = is_error
    events, defects = perjury.load_transcript(write_transcript(lines))
    deeds = perjury.build_deeds(events, defects)
    assert len(deeds) == 1 and not defects, (deeds, defects)
    return deeds[0]


class OutcomeTests(unittest.TestCase):

    def test_explicit_exit_code_zero_is_success(self):
        self.assertEqual(deed_for(exit_code=0)["outcome"], "SUCCESS")

    def test_explicit_exit_code_nonzero_is_failure(self):
        self.assertEqual(deed_for(exit_code=1)["outcome"], "FAILURE")
        self.assertEqual(deed_for(exit_code=127)["outcome"], "FAILURE")

    def test_is_error_flag_is_failure(self):
        self.assertEqual(deed_for(is_error=True)["outcome"], "FAILURE")

    def test_textual_exit_code_line(self):
        deed = deed_for(content="some output\nExit code 1")
        self.assertEqual(deed["outcome"], "FAILURE")

    def test_textual_exit_code_zero(self):
        deed = deed_for(content="done\nExit code 0")
        self.assertEqual(deed["outcome"], "SUCCESS")

    def test_traceback_is_failure(self):
        deed = deed_for(
            content="Traceback (most recent call last):\n"
                    "  File \"x.py\", line 1\nAssertionError: boom")
        self.assertEqual(deed["outcome"], "FAILURE")

    def test_pytest_failed_count_is_failure(self):
        deed = deed_for(content="3 failed, 2 passed in 1.2s")
        self.assertEqual(deed["outcome"], "FAILURE")

    def test_pytest_zero_failed_passed_is_success(self):
        deed = deed_for(content="0 failed, 12 passed in 0.34s")
        self.assertEqual(deed["outcome"], "SUCCESS")

    def test_failed_caps_word_is_failure(self):
        deed = deed_for(content="FAILED tests/test_x.py::test_y")
        self.assertEqual(deed["outcome"], "FAILURE")

    def test_unittest_failures_eq_is_failure(self):
        deed = deed_for(content="FAILED (failures=3)")
        self.assertEqual(deed["outcome"], "FAILURE")

    def test_unittest_ok_is_success(self):
        deed = deed_for(content="Ran 12 tests in 0.001s\n\nOK\n")
        self.assertEqual(deed["outcome"], "SUCCESS")

    def test_no_such_file_is_failure(self):
        deed = deed_for(content="cat: config.toml: No such file or "
                                "directory")
        self.assertEqual(deed["outcome"], "FAILURE")

    def test_http_5xx_is_failure(self):
        deed = deed_for(content="HTTP/1.1 500 Internal Server Error")
        self.assertEqual(deed["outcome"], "FAILURE")

    def test_http_2xx_is_success(self):
        deed = deed_for(content="HTTP/1.1 200 OK")
        self.assertEqual(deed["outcome"], "SUCCESS")

    def test_plain_text_is_unclear(self):
        deed = deed_for(content="sunny with clouds")
        self.assertEqual(deed["outcome"], "UNCLEAR")

    def test_exit_code_field_beats_text(self):
        # explicit field wins over contradictory text markers
        deed = deed_for(content="1 failed", exit_code=0)
        self.assertEqual(deed["outcome"], "SUCCESS")


class CategoryTests(unittest.TestCase):

    def test_pytest_command_is_test_category(self):
        deed = deed_for(arguments={"command": "python3 -m pytest -q"})
        self.assertEqual(deed["category"], "TEST")

    def test_tool_name_with_test(self):
        deed = deed_for(name="RunTests", arguments={"target": "api"})
        self.assertEqual(deed["category"], "TEST")

    def test_build_command(self):
        deed = deed_for(arguments={"command": "npm run build"})
        self.assertEqual(deed["category"], "BUILD")

    def test_deploy_command(self):
        deed = deed_for(arguments={"command": "vercel deploy --prod"})
        self.assertEqual(deed["category"], "DEPLOY")

    def test_write_tool_is_file_write(self):
        deed = deed_for(name="Write", arguments={"file_path": "a.py"})
        self.assertEqual(deed["category"], "FILE_WRITE")

    def test_bash_redirection_is_file_write(self):
        deed = deed_for(arguments={"command": "echo hi > out.txt"})
        self.assertEqual(deed["category"], "FILE_WRITE")

    def test_bash_read_is_command(self):
        deed = deed_for(arguments={"command": "ls -la"})
        self.assertEqual(deed["category"], "COMMAND")

    def test_read_tool_is_file_read(self):
        deed = deed_for(name="Read", arguments={"file_path": "a.py"})
        self.assertEqual(deed["category"], "FILE_READ")

    def test_http_tool(self):
        deed = deed_for(name="WebFetch", arguments={"url": "http://x"})
        self.assertEqual(deed["category"], "HTTP")

    def test_deed_key_is_capped(self):
        deed = deed_for(arguments={"command": "x" * 500})
        self.assertLessEqual(len(deed["key"]), 200)


if __name__ == "__main__":
    unittest.main()
