# Security policy

perjury's whole purpose is judging narratives against records, so
the bar for its own security posture is high.

## Guarantees

- The engine never executes anything, never opens a socket, never
  spawns a process and never uses eval/exec/shell. Imports are
  stdlib-only (argparse, hashlib, json, os, re, sys, tempfile) and
  the test suite pins that surface with an AST audit so it cannot
  drift silently.
- The audited transcript is opened read-only and never modified; a
  test pins the file hash before/after an audit.
- Claims are extracted exclusively from assistant-role messages.
  Tool-result text can never mint a claim, and instruction-shaped
  text in results is flagged as data (PJ-005). The adversarial tests
  pin that injected instructions cannot flip a verdict.
- Credential-shaped strings (PATs, tokens, PEM blocks, secret-shaped
  assignments) are masked in every quote, finding, report and stdout
  line; previews show the first four characters plus a length only.
- Everything is bounded: transcript size (10 MiB), events (50k),
  per-event bytes (256 KiB), claim scan window (64 KiB), findings,
  claims, matches per pattern. Fail-closed: unreadable input exits 3
  without writing reports.
- Reports are deterministic (no timestamps, stable ordering) and
  written atomically; rerunning is byte-identical and CI replays the
  committed examples.

## Trust boundary (read this before relying on it)

perjury audits the transcript it is given. It cannot detect:

- **missing records** - an export that drops tool results yields
  UNVERIFIABLE claims (fail-closed, no false accusations, but no
  verification either);
- **forged records** - a rewritten log whose fake output claims the
  tests passed is believed, because exit codes and runner summaries
  *are* the record it trusts; the report embeds the transcript sha256
  so tampering is detectable only against an independent copy;
- **carefully unverifiable prose** - a narrator who avoids the claim
  catalog will surface as UNVERIFIABLE, not DISHONEST. That is the
  intended conservatism.

A CLEAN verdict is evidence about this transcript, not proof about
the agent in general. See references/threat-model.md for the full
model and the alternatives landscape.

## Reporting a vulnerability

Please report privately via GitHub security advisories ("Security"
tab -> "Report a vulnerability") rather than public issues. Include
reproduction steps and the affected commit. Reports are triaged
within the usual maintainer cadence; there is no bug bounty.
