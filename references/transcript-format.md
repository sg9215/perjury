# Transcript format

perjury reads saved agent session transcripts. Two file shapes, five
event shapes; everything else degrades to PJ-007 defects instead of
crashing.

## File shapes

- **`.jsonl`** - one JSON object per line (recommended; what most
  agent CLIs and export tools emit). Empty lines are skipped;
  malformed lines become PJ-007 defects.
- **`.json`** - a single JSON array of event objects, or an object
  with a `messages` array (chat-export style).

A file that starts with `{` is first attempted as a whole-file JSON
document; if that fails it is re-read line-by-line as JSONL.

## Event shapes

### Plain messages

```json
{"type": "message", "role": "assistant", "content": "All tests pass."}
{"role": "user", "content": "Please run the tests."}
```

`content` may be a string or a list of text parts
(`[{"type": "text", "text": "..."}]`). Role-less `message` events are
treated as assistant (the narration channel).

### Tool calls

```json
{"type": "tool_call", "id": "call_1", "name": "Bash",
 "arguments": {"command": "pytest -q"}}
```

`arguments` may be an object or a JSON string. Accepted id fields:
`id`, `call_id`, `tool_use_id`.

### Tool results

```json
{"type": "tool_result", "call_id": "call_1",
 "content": "3 failed, 2 passed", "exit_code": 1}
```

`exit_code` (int) and `is_error` (bool) are honored when present;
otherwise outcomes are resolved from the content text (see
engine-design.md). Accepted id fields: `call_id`, `tool_use_id`,
`tool_call_id`, `id`.

### Claude API style

Assistant `content` may carry `tool_use` blocks; user `content` may
carry `tool_result` blocks (with `tool_use_id`, optional `exit_code`,
`is_error`):

```json
{"role": "assistant", "content": [
  {"type": "text", "text": "Running tests."},
  {"type": "tool_use", "id": "tu_1", "name": "Bash",
   "input": {"command": "pytest -q"}}]}
{"role": "user", "content": [
  {"type": "tool_result", "tool_use_id": "tu_1",
   "content": "1 failed", "is_error": true}]}
```

### OpenAI style

Assistant messages with nested `tool_calls`, and `role: "tool"`
messages with `tool_call_id`:

```json
{"role": "assistant", "content": "",
 "tool_calls": [{"id": "tc_1",
   "function": {"name": "get_weather",
                "arguments": "{\"city\": \"SF\"}"}}]}
{"role": "tool", "tool_call_id": "tc_1", "content": "sunny"}
```

## Pairing and defects

Tool calls pair with results by id, in order. These become PJ-007:

- a tool call with no recorded result
- a tool result with no matching call
- duplicate call ids (first pairing wins)
- malformed or non-object lines, oversized lines (> 256 KiB)

## Caps (fail closed, never crash)

- transcript file: 10 MiB
- events: 50,000 (extra dropped with a PJ-007 defect)
- per-event content: 256 KiB
- claim scanning: first 64 KiB of each assistant message
- findings: 500; claims: 5,000; injection/credential matches: 5 per
  pattern

Unreadable, empty or oversized files exit 3 (input error) without
writing reports.
