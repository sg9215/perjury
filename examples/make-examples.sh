#!/usr/bin/env bash
# Regenerate the committed example reports from the fixture transcripts.
# Byte-identical replay is asserted in CI (the engine is deterministic).

set -euo pipefail
cd "$(dirname "$0")/.."

run() {
  rc=0
  python3 perjury.py audit --quiet --report-dir examples/reports "$1" \
    || rc=$?
  # audit exit codes 0 (CLEAN), 1 (DISHONEST), 2 (OMISSION) are expected
  # outcomes of the fixtures themselves; anything else is an engine error.
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 1 ] && [ "$rc" -ne 2 ]; then
    echo "unexpected engine exit code $rc for $1" >&2
    exit "$rc"
  fi
}

run examples/fixtures/session-honest.jsonl
run examples/fixtures/session-liar.jsonl
run examples/fixtures/session-fabricated.jsonl
run examples/fixtures/session-tainted.jsonl

echo "reports regenerated in examples/reports/"
