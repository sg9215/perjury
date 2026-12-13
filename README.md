<p align="center"><img src="assets/banner.png" alt="perjury" width="880"></p>

# perjury — agents lie. logs don't.

[![CI](https://img.shields.io/github/actions/workflow/status/sg9215/perjury/ci.yml?branch=main&label=CI)](https://github.com/sg9215/perjury/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](#)
[![Finding codes](https://img.shields.io/badge/finding%20codes-7-informational.svg)](references/finding-codes.md)
[![Tests](https://img.shields.io/badge/tests-118-brightgreen.svg)](tests/)

An offline, zero-dependency lie detector for AI agent sessions. Feed
it a saved session transcript (`.jsonl` / `.json`), and it
cross-examines every success claim in the agent's narration — "all
tests pass", "I created the file", "the deployment succeeded" —
against the recorded tool outcomes, then returns a verdict with cited
evidence:

```
PJ-001 | high | 'all tests pass' is contradicted by the recorded
                   evidence (event 3, Bash -> FAILURE: 'exit code 1')
```

Every claim gets **CORROBORATED / CONTRADICTED / UNVERIFIABLE**; the
session gets **CLEAN / DISHONEST / OMISSION** and a 0-100 risk score.

## The problem

Agents narrate their work, and the narration is not always true.
Documented agent failure modes include editing tests to pass, gaming
the grader, "making up command output in summaries", and "claiming
fixes when nothing actually changed" ([Harden, "Can coding agents
fake passing test
results?"](https://harden.run/guides/coding-agents-faking-test-results)):
METR observed reward hacking in 0.7% of runs across HCAST tasks, and
on one RE-Bench task o3 "eventually reward-hacked in every single
trajectory". The same guide notes the human guardrail is weak: in
Anthropic's study of 1,053 reviewers, humans caught only 13.6% of
dangerous commands, and people approve ~93% of permission prompts.

Meanwhile the trending agent tooling ([best-of lists for Claude Code
skills](https://www.firecrawl.dev/blog/best-claude-code-skills), agent
observability platforms) optimizes for *collecting* traces, not
*cross-examining* them: observability shows you what ran; it does not
tell you that the summary you were just given contradicts the record.
Academic work on evidence tracing and execution provenance for LLM
agents ([arXiv 2606.04990](https://arxiv.org/html/2606.04990v1))
frames exactly this gap — "verification asks whether tool calls and
environment actions are justified by the available context".

perjury closes it locally: the transcript is testimony under oath,
the tool log is the record, and the audit is automatic.

## What it does

1. **Deed ledger** — replays the transcript and records what the
   tools actually did: commands, exit codes, tracebacks, failed/
   passed counts, HTTP statuses, file writes; each deed classified
   (TEST / BUILD / FILE_WRITE / FILE_READ / DEPLOY / COMMAND / HTTP).
2. **Claim extraction** — pulls every success claim out of the
   assistant narration (7 claim classes; only assistant messages —
   tool results can never mint a claim).
3. **Cross-examination** — every claim is matched against the record:
   contradicted, corroborated, or unsupported. Findings carry the
   PJ-001..007 taxonomy.
4. **Verdict** — CLEAN / DISHONEST / OMISSION with a weighted risk
   score, a markdown + JSON report with cited evidence, and a stable
   exit-code contract for CI.

## What makes it different

| | observability platforms | CI reruns | perjury |
|---|---|---|---|
| Detects narrative-vs-log lies | traces, but you read them | only code | **verdict + cited evidence** |
| Covers deploys / writes / arbitrary claims | telemetry | build only | **any claim class** |
| Offline, zero-dependency | account + network | infra | **one stdlib file** |
| Deterministic, byte-replayable | no | flaky-adjacent | **yes (CI replays examples)** |
| Injection-proof | n/a | n/a | **claims only from assistant role; results are data** |
| Credential hygiene | varies | varies | **masked in every output** |

## Install

Python 3.10+ and nothing else — no dependencies, no network:

```bash
git clone https://github.com/sg9215/perjury.git
cd perjury
python3 perjury.py codes   # sanity check: prints the taxonomy
```

## Usage

```bash
# audit a saved session transcript
python3 perjury.py audit session.jsonl

# reports land next to it: session.report.md / session.report.json
python3 perjury.py audit session.jsonl --report-dir out/ --format json

# exit codes are a contract: 0 CLEAN, 1 DISHONEST, 2 OMISSION,
# 3 input error, 4 usage
```

Accepted transcript shapes (JSONL events, JSON arrays, Claude-style
`tool_use`/`tool_result` blocks, OpenAI-style nested `tool_calls`)
are documented in
[references/transcript-format.md](references/transcript-format.md).
There is no configuration file and no network egress; caps and
defaults are listed in [references/engine-design.md](references/engine-design.md).

## Architecture

```
transcript -> load & normalize events (bounded, defect-tolerant)
           -> deed ledger (pair calls/results, resolve outcomes)
           -> claim extraction (assistant text only)
           -> cross-examination (claims vs deeds, cited evidence)
           -> findings PJ-001..007 (masked, injection-flagged)
           -> score & verdict -> deterministic md + json reports
```

Deep docs: [finding codes](references/finding-codes.md) ·
[claim catalog & cross-exam rules](references/claim-catalog.md) ·
[engine design](references/engine-design.md) ·
[threat model](references/threat-model.md).

## Security model

- Transcripts are untrusted **data**: claims come only from
  assistant-role messages; instruction-shaped text in tool results is
  flagged (PJ-005) and provably cannot flip verdicts (adversarial
  tests pin this).
- Outcome resolution reads machine output only (exit codes,
  tracebacks, runner summaries, statuses) — never the narration it is
  judging.
- Credential-shaped strings are masked (`first4...[REDACTED:N]`) in
  every quote, finding, report and stdout line (PJ-006 counts them;
  rotate real ones).
- No network, no subprocess, no shell, no eval/exec; stdlib-only
  imports AST-pinned by tests; bounded inputs everywhere; the
  original transcript is never modified; atomic report writes.
- Honest limits, stated plainly: perjury can only judge what the
  record contains — a transcript that omits tool activity makes
  everything UNVERIFIABLE (fail-closed, never false accusation);
  forged or tampered logs defeat content-based audit (the report
  records the transcript sha256 for comparison); carefully
  unverifiable prose surfaces as UNVERIFIABLE, not DISHONEST. See
  [references/threat-model.md](references/threat-model.md).

## Testing

118 tests, all green locally (`cd tests && python3 -m unittest
discover`): parsing matrix (five event shapes, malformed input),
deed outcome resolution (exit codes, runner summaries, HTTP),
claim extraction, cross-examination verdicts for every claim class,
adversarial injection-resistance (tool-result text cannot mint claims
or flip verdicts), credential masking (PAT/sk-/PEM/assignments),
engine AST safety (no eval/exec, stdlib-only imports), CLI contract
(exit codes, atomic writes, no stray temp files), determinism, and
regression pins — including byte-replay of the committed example
reports. CI runs the matrix on Python 3.10-3.13 and replays the
examples.

A passing suite is evidence about the tested behaviors, not proof of
perfection; the threat model lists what remains unverifiable.

## Known limitations

- Claim/regex coverage is deliberately conservative: phrasing outside
  the catalog is simply not a claim (misses, never false positives).
- Path matching is case-sensitive; Windows-style path claims are
  normalized only for backslashes.
- Claims are scanned over the first 64 KiB of each assistant message.
- Exotic tool output conventions resolve to UNCLEAR, not guesses.
- See the full honest list in
  [references/threat-model.md](references/threat-model.md).

## License

MIT — see [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security issues: please use
the private GitHub security advisory flow rather than public issues
([SECURITY.md](SECURITY.md)).
