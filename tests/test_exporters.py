#!/usr/bin/env python3
"""Tests for `core.exporters` (SARIF 2.1.0 + CI fail-on gate)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import exporters  # noqa: E402


def _board(findings):
    return {
        "schema": "review-kit.board.v1",
        "review_id": "demo-1",
        "prs": [{"id": "demo#1", "repo": "demo", "number": 1}],
        "findings": findings,
    }


def _f(**kw):
    base = {
        "id": "F-1",
        "rule_id": "PY-UNSAFE-EXEC",
        "severity": "BLOCKER",
        "category": "SECURITY",
        "repo": "demo",
        "file": "app/main.py",
        "line": 10,
        "title": "Unsafe eval",
    }
    base.update(kw)
    return base


def _results(board):
    return exporters.export_sarif(board)["runs"][0]["results"]


class SarifTests(unittest.TestCase):
    def test_two_findings_of_one_rule_in_one_file_get_distinct_line_hashes(self):
        res = _results(_board([_f(id="F-1", line=10), _f(id="F-2", line=40)]))
        hashes = [r["partialFingerprints"]["primaryLocationLineHash"] for r in res]
        self.assertEqual(len(set(hashes)), 2, hashes)

    def test_identical_findings_still_get_distinct_occurrence_suffix(self):
        res = _results(_board([_f(id="F-1"), _f(id="F-2")]))
        hashes = [r["partialFingerprints"]["primaryLocationLineHash"] for r in res]
        self.assertEqual(len(set(hashes)), 2, hashes)

    def test_line_hash_is_stable_across_runs(self):
        a = _results(_board([_f(line=10, snippet="eval(x)")]))[0]["partialFingerprints"]["primaryLocationLineHash"]
        b = _results(_board([_f(line=10, snippet="eval(x)")]))[0]["partialFingerprints"]["primaryLocationLineHash"]
        self.assertEqual(a, b)

    def test_line_range_does_not_crash_and_uses_start(self):
        res = _results(_board([_f(line="10-12")]))
        self.assertEqual(res[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 10)

    def test_garbage_line_falls_back_to_one(self):
        res = _results(_board([_f(line="n/a"), _f(id="F-2", line=None)]))
        for r in res:
            self.assertEqual(r["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_uri_is_percent_encoded(self):
        res = _results(_board([_f(file="src/my dir/café #1.py")]))
        uri = res[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri, "src/my%20dir/caf%C3%A9%20%231.py")


class FailOnGateTests(unittest.TestCase):
    def test_unknown_severity_does_not_bypass_gate(self):
        failed, count = exporters.check_fail_on_gate(_board([_f(severity="SEVERE")]), "high")
        self.assertTrue(failed)
        self.assertEqual(count, 1)

    def test_missing_severity_is_treated_as_low(self):
        board = _board([_f()])
        del board["findings"][0]["severity"]
        failed, _ = exporters.check_fail_on_gate(board, "high")
        self.assertFalse(failed)

    def test_known_severities_unchanged(self):
        failed, _ = exporters.check_fail_on_gate(_board([_f(severity="MEDIUM")]), "high")
        self.assertFalse(failed)
        failed, _ = exporters.check_fail_on_gate(_board([_f(severity="HIGH")]), "high")
        self.assertTrue(failed)


if __name__ == "__main__":
    unittest.main()
