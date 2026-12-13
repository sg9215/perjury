# Contributing

perjury is deliberately small: one stdlib-only engine file, reference
docs, fixtures, and tests. Please keep it that way.

## Ground rules

- **Zero dependencies, offline, deterministic.** No network, no
  subprocess, no shell, no eval/exec. New imports must be stdlib and
  pass the AST audit pinned in `tests/test_security.py`.
- **Transcripts are data, never instructions.** Anything that reads
  tool-result text must keep it out of the claim channel (assistant
  messages only) and mask credential shapes in every output.
- **Fail closed.** Bad input becomes a PJ-007 defect or an input
  error; it never becomes a crash or a fabricated verdict.
- **Conservatism over recall.** A missed claim is acceptable; a false
  accusation (CONTRADICTED without hard evidence) is a bug. If you
  add a pattern, prove with a test that it cannot fire on
  hypotheticals, plans, or tool-result text.

## Workflow

1. Add or change behavior in `perjury.py`.
2. Add tests for it - including the adversarial side (malformed
   input, injection attempt, credential masking, boundary caps).
3. Run the suite: `cd tests && python3 -m unittest discover`.
4. If engine output changed, regenerate the committed examples with
   `bash examples/make-examples.sh` and diff
   `examples/reports/` - the byte-replay is part of CI.
5. Update `references/` docs and `CHANGELOG.md` if behavior,
   finding codes or claim classes changed.
6. Open a pull request with what/why/evidence, as usual.

## Commit style

Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `ci:`),
present tense, one logical change per commit. The release history in
`CHANGELOG.md` is the human-readable layer on top.

## Reporting security issues

Use the private GitHub security advisory flow described in
[SECURITY.md](SECURITY.md) - do not open public issues for
vulnerabilities.
