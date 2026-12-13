# Changelog

All notable changes to this project will be documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-13

Initial release.

- `audit`: transcript cross-examination engine - JSONL/JSON loading
  (Claude tool_use blocks, OpenAI nested tool_calls, plain messages;
  malformed lines become PJ-007 defects, never crashes), deed ledger
  with outcome resolution from exit codes / tracebacks / runner
  summaries / HTTP statuses, category classification (TEST / BUILD /
  FILE_WRITE / FILE_READ / DEPLOY / COMMAND / HTTP), claim extraction
  from assistant messages only (7 classes, hypothetical guard,
  64 KiB scan window), cross-examination with
  CORROBORATED/CONTRADICTED/UNVERIFIABLE verdicts and cited evidence.
- Findings taxonomy PJ-001..PJ-007 (false success, fabricated result,
  silent failure, phantom tool call, claim injection as data,
  credential exposure with masked previews, format defects) with a
  weighted 0-100 risk score and CLEAN/DISHONEST/OMISSION session
  verdicts.
- Deterministic markdown + JSON reports (transcript sha256 embedded,
  byte-replayable in CI), atomic writes, stable exit-code contract
  (0/1/2/3/4).
- `codes` command: prints the taxonomy with severities.
- Security posture: no network, no subprocess, no shell, no
  eval/exec; stdlib-only imports AST-pinned by tests; claims immune
  to tool-result injection (adversarial tests); credential masking in
  every output; bounded inputs everywhere; original transcript never
  modified.
- 118 tests; 4 example fixtures (honest / liar / fabricated / tainted)
  with committed byte-replayable reports.
