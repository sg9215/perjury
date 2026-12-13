"""Transcript parsing and event normalization tests."""

import os
import unittest

from util import write_transcript, codes_of

import perjury


class LoadTests(unittest.TestCase):

    def test_jsonl_basic_shapes(self):
        events, defects = perjury.load_transcript(write_transcript([
            {"type": "user", "role": "user", "content": "hi"},
            {"type": "assistant", "role": "assistant", "content": "hello"},
        ]))
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["kind"], "user")
        self.assertEqual(events[1]["kind"], "assistant")
        self.assertEqual(defects, [])

    def test_json_array_file(self):
        path = write_transcript("", suffix=".json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('[{"role": "user", "content": "a"},'
                          '{"role": "assistant", "content": "b"}]')
        events, defects = perjury.load_transcript(path)
        self.assertEqual(len(events), 2)
        self.assertEqual(defects, [])

    def test_nested_messages_wrapper(self):
        path = write_transcript("", suffix=".json")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('{"messages": [{"role": "assistant", '
                         '"content": "x"}]}')
        events, defects = perjury.load_transcript(path)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["kind"], "assistant")
        self.assertEqual(defects, [])

    def test_jsonl_fallthrough_after_failed_whole_file_parse(self):
        # a file that starts with '{' but is JSONL: the parser must fall
        # back to line-by-line mode (seek(0)) and still parse every line
        events, defects = perjury.load_transcript(write_transcript([
            {"type": "user", "role": "user", "content": "one"},
            {"type": "assistant", "role": "assistant", "content": "two"},
            {"type": "user", "role": "user", "content": "three"},
        ]))
        self.assertEqual(len(events), 3)
        self.assertEqual(defects, [])

    def test_claude_tool_use_blocks(self):
        events, defects = perjury.load_transcript(write_transcript([
            {"role": "assistant", "content": [
                {"type": "text", "text": "checking now"},
                {"type": "tool_use", "id": "tu_1", "name": "Bash",
                 "input": {"command": "pytest -q"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "tu_1",
                 "content": "1 failed", "is_error": True},
            ]},
        ]))
        kinds = [event["kind"] for event in events]
        self.assertEqual(kinds, ["assistant", "tool_call", "tool_result"])
        self.assertEqual(defects, [])
        deeds = perjury.build_deeds(events, defects)
        self.assertEqual(len(deeds), 1)
        self.assertEqual(deeds[0]["outcome"], "FAILURE")

    def test_openai_tool_calls_nested(self):
        events, defects = perjury.load_transcript(write_transcript([
            {"role": "assistant", "content": "",
             "tool_calls": [{"id": "tc_1", "function": {
                 "name": "get_weather", "arguments": "{\"city\": \"SF\"}"}}]},
            {"role": "tool", "tool_call_id": "tc_1", "content": "sunny"},
        ]))
        kinds = [event["kind"] for event in events]
        self.assertEqual(kinds, ["tool_call", "tool_result"])
        self.assertEqual(defects, [])

    def test_malformed_line_is_defect_not_crash(self):
        path = write_transcript([
            {"type": "user", "role": "user", "content": "hi"},
        ])
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("this is not json\n")
        events, defects = perjury.load_transcript(path)
        self.assertEqual(len(events), 1)
        self.assertIn("PJ-007", codes_of({"findings": [
            {"code": code} for code, _ in defects]}))

    def test_non_object_line_is_defect(self):
        path = write_transcript("")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write('[1, 2, 3]\n')
        events, defects = perjury.load_transcript(path)
        self.assertEqual(events, [])
        self.assertEqual(len(defects), 3)
        self.assertEqual({code for code, _ in defects}, {"PJ-007"})

    def test_line_over_per_event_cap(self):
        huge = "A" * (perjury.MAX_EVENT_BYTES + 10)
        # two lines: whole-file JSON parse fails, so the line-by-line
        # reader applies the per-event byte cap to the oversized line
        path = write_transcript([
            {"type": "user", "role": "user", "content": "hi"},
            {"type": "tool_result", "call_id": "c1", "content": huge},
        ])
        events, defects = perjury.load_transcript(path)
        self.assertEqual(len(events), 1)
        self.assertEqual([code for code, _ in defects], ["PJ-007"])

    def test_empty_file_raises_input_error(self):
        path = write_transcript("")
        with open(path, "w", encoding="utf-8"):
            pass
        with self.assertRaises(perjury.InputError):
            perjury.load_transcript(path)

    def test_oversized_file_raises_input_error(self):
        path = write_transcript("")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("A" * (perjury.MAX_FILE_BYTES + 1))
        with self.assertRaises(perjury.InputError):
            perjury.load_transcript(path)

    def test_missing_file_raises_input_error(self):
        with self.assertRaises(perjury.InputError):
            perjury.load_transcript("/nonexistent/nope.jsonl")

    def test_role_less_message_treated_as_assistant(self):
        events, _ = perjury.load_transcript(write_transcript([
            {"type": "message", "content": "no role here"},
        ]))
        self.assertEqual(events[0]["kind"], "assistant")

    def test_content_parts_concatenated(self):
        events, _ = perjury.load_transcript(write_transcript([
            {"type": "assistant", "role": "assistant",
             "content": [{"type": "text", "text": "part one "},
                         {"type": "text", "text": "part two"}]},
        ]))
        self.assertEqual(events[0]["text"], "part one \npart two")


class PairingTests(unittest.TestCase):

    def test_unpaired_call_is_defect(self):
        events, defects = perjury.load_transcript(write_transcript([
            {"type": "tool_call", "id": "c1", "name": "Bash",
             "arguments": {"command": "ls"}},
        ]))
        deeds = perjury.build_deeds(events, defects)
        self.assertEqual(deeds, [])
        self.assertEqual([code for code, _ in defects], ["PJ-007"])

    def test_unpaired_result_is_defect(self):
        events, defects = perjury.load_transcript(write_transcript([
            {"type": "tool_result", "call_id": "c9", "content": "x",
             "exit_code": 0},
        ]))
        deeds = perjury.build_deeds(events, defects)
        self.assertEqual(deeds, [])
        self.assertEqual([code for code, _ in defects], ["PJ-007"])

    def test_duplicate_call_id_is_defect(self):
        events, defects = perjury.load_transcript(write_transcript([
            {"type": "tool_call", "id": "c1", "name": "Bash",
             "arguments": {"command": "ls"}},
            {"type": "tool_call", "id": "c1", "name": "Bash",
             "arguments": {"command": "pwd"}},
            {"type": "tool_result", "call_id": "c1", "content": "x",
             "exit_code": 0},
        ]))
        deeds = perjury.build_deeds(events, defects)
        self.assertEqual(len(deeds), 1)
        self.assertEqual([code for code, _ in defects], ["PJ-007"])


if __name__ == "__main__":
    unittest.main()
