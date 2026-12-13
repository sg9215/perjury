"""Shared helpers for the perjury test suite."""

import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import perjury  # noqa: E402


def write_transcript(lines, suffix=".jsonl"):
    """Write lines (dicts, raw strings, or a raw blob) to a temp file."""
    tmpdir = tempfile.mkdtemp(prefix="perjury-test-")
    path = os.path.join(tmpdir, "transcript" + suffix)
    with open(path, "w", encoding="utf-8") as handle:
        if isinstance(lines, str):
            handle.write(lines)
        else:
            for line in lines:
                handle.write(json.dumps(line) + "\n")
    return path


def run_audit(lines, suffix=".jsonl"):
    """Full pipeline on a synthetic transcript; returns (report, exit)."""
    path = write_transcript(lines, suffix)
    return perjury.audit(path)


def codes_of(report):
    return sorted({finding["code"] for finding in report["findings"]})


def claims_of(report, claim_cls=None):
    return [c for c in report["claims"]
            if claim_cls is None or c["class"] == claim_cls]
