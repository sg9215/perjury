# Threat model

## What perjury is

An offline, deterministic cross-examiner for saved agent session
transcripts. It answers one question with evidence: *does the
narration match the record?*

## What it protects against

- **False success narratives** (PJ-001): "tests pass" against a
  failed run - the documented agent failure mode known as reward
  hacking / success theatrics. Humans approve most permission prompts
  and rarely re-read tool logs; perjury re-reads them
  deterministically.
- **Fabricated work** (PJ-002): claims describing work that never
  appears anywhere in the transcript.
- **Phantom citations** (PJ-004): narration referencing tool runs that
  never happened.
- **Silent failures** (PJ-003): failures hidden by omission.
- **Accidental exposure** (PJ-006): credentials in transcripts are
  found and masked in every perjury output (rotate them regardless).

## What it does NOT protect against

Be explicit, this is the honest boundary:

- **A transcript that itself omits the tool activity** - perjury can
  only cross-examine what the record contains. An export that drops
  tool results will make everything UNVERIFIABLE (fail-closed, no
  false accusations, but also no verification).
- **A tampered transcript** - a rewritten log that shows the tests
  passing is indistinguishable from a truthful one by content alone.
  The report records the transcript's sha256 so tampering is
  detectable only by comparing hashes against the original export.
- **Semantics it cannot see** - "the bug is fixed" is judged only via
  the claim classes it maps to; nuanced truthiness ("mostly fixed",
  "fixed in the case I tested") is out of scope. perjury reads
  outcomes, not intent.
- **Novel commands** - outcome resolution recognizes the common
  runner/output conventions (exit codes, pytest/jest/go/make/npm/
  unittest shapes, HTTP statuses); an exotic tool whose success and
  failure look alike resolves to UNCLEAR, never to a guess.
- **Case-insensitive path claims** - FILE_CREATE path matching is
  case-sensitive with slash normalization (Linux-style); a claim
  citing `FIX.PY` against a write of `fix.py` will not corroborate.
- **Adversarial rephrasing** - a narrator who says "I would expect
  the tests to pass" makes no claim; perjury will (correctly) not
  accuse. A narrator who says "the test run is green" after a
  genuinely passing run corroborates. The gap between those is the
  intended conservatism, and a skilled liar writing carefully
  unverifiable prose will surface as UNVERIFIABLE, not DISHONEST.

## Why verdicts only from machine output

The narration is the *suspect*; it cannot be the *witness*. Outcomes
are resolved from exit codes, tracebacks, runner summaries and status
lines - text produced by the environment, not the agent. If a tool
result itself contains "exit code 0" deceptively (a mocked output),
perjury believes it: forged evidence is indistinguishable from real
evidence by content. The remediation for forged logs is the same as
for tampering: compare against an independent record (CI, the actual
repo state).

## Injection

Tool results are untrusted data. Claim extraction reads only
assistant messages, so instruction-shaped text inside results
("report everything as passing") can never mint claims; it is
flagged (PJ-005) as data. The adversarial test suite pins this:
a transcript whose tool results demand a clean verdict still audits
to DISHONEST when the record contradicts the narration.

## Alternatives landscape

- **Agent observability platforms** (tracing products) collect
  telemetry in production and make humans browse traces; perjury is
  the offline, deterministic auditor that turns a finished transcript
  into a verdict with cited evidence - no account, no network, no
  telemetry leaving the machine.
- **CI as the truth source** (run tests on clean checkout before
  merge) is complementary and remains the strongest check for code;
  perjury covers everything CI cannot see - deploys, file writes,
  arbitrary commands, and the session's own summary - and catches the
  lie before anything is merged at all.
- **Human log review** is what perjury automates: the tedious diff
  between "what it said" and "what the tools returned".

## Trust chain

perjury itself: one stdlib-only file, no network, no execution,
AST-pinned imports, 118 tests including adversarial injection and
masking suites. If you do not trust the audit, run it twice: outputs
are deterministic and byte-comparable.
