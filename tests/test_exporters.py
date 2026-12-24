#!/usr/bin/env python3
"""Tests for `core.exporters` (SARIF 2.1.0 + CI fail-on gate)."""

from __future__ import annotations

import re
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

    def test_a_defect_in_two_files_names_both(self):
        there = _f(id="F-2", file="app/b c.py", line=7, title="The same here")
        near, far = _f(id="F-3", line=12), _f(id="F-4", line=99)
        board = _board([_f(also_in=["app/b c.py:7", "app/main.py:99"], merged_from=[there, near, far])])
        one, = _results(board)
        self.assertEqual([(place["physicalLocation"]["artifactLocation"]["uri"], place["physicalLocation"]["region"]["startLine"]) for place in one["relatedLocations"]], [("app/b%20c.py", 7), ("app/main.py", 99)])
        self.assertIn("Also in: app/b c.py:7, app/main.py:99", one["message"]["text"])
        self.assertIn("| `demo/app/main.py:10`, `app/b c.py:7`, `app/main.py:99` |", exporters.export_markdown(board))
        for old in ({}, {"merged_from": [{"id": "F-5", "title": "Without a file", "line": 11}]}):
            self.assertNotIn("relatedLocations", _results(_board([_f(**old)]))[0])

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


class MarkdownTableTests(unittest.TestCase):
    def test_a_finding_is_one_row(self):
        page = exporters.export_markdown(_board([_f(title="First\nsecond | line", file="app/a|b.py", action="Do this\r\n\nthen | that")]))
        row = next(line for line in page.splitlines() if "First" in line)
        cells = [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", row)]
        self.assertEqual(cells[3:6], ["`demo/app/a|b.py:10`", "First second | line", "Do this then | that"])
        self.assertEqual(len(cells), 7)

    def test_a_resolved_finding_is_one_item(self):
        page = exporters.export_markdown({**_board([]), "resolved_findings": [_f(title="First\n\n# second")]})
        self.assertIn("First # second", page)

    def test_a_list_that_goes_on_says_so(self):
        def page(count):
            stops = [{"stop_no": n, "layer_id": "L1", "title": f"Stop {n}"} for n in range(count)]
            return exporters.export_markdown({
                **_board([]), "verdict": {"human_must_check": [f"Check {n}" for n in range(count)]}, "reading_tour": stops,
                "resolved_findings": [_f(title=f"Gone {n}") for n in range(count)],
                "security_posture": {"total_security_findings": count, "cwe_counts": {f"CWE-{n}": 1 for n in range(count)}},
            })

        self.assertEqual(re.findall(r"\+\d+", page(17)), ["+12", "+12", "+2", "+9"], "weaknesses, checks, resolved findings and stops")
        self.assertEqual(re.findall(r"\+\d+", page(5)), [])

    def test_it_says_how_much_of_the_spec_was_set_aside(self):
        def line(outside):
            board = {**_board([]), "scorecards": {"business_accuracy": {"score": 100, "status": "PASS", "out_of_scope_reqs": outside}}}
            return next(row for row in exporters.export_markdown(board).splitlines() if "Business Accuracy" in row)

        self.assertTrue(line(54).endswith("**100/100** (`PASS`), without 54 requirement(s) that `rk-biz` calls not about this change"), line(54))
        self.assertTrue(line(0).endswith("**100/100** (`PASS`)"))

    def test_it_says_what_the_change_does_and_what_to_ask_the_author(self):
        """`rk-cockpit` makes its report from this page. The board is a hundred times larger, and whoever opens it pays for all of it."""
        questions = [{"priority": "HIGH", "question_vi": "File nào\nđúng?", "draft_en": "Which file is right?", "source_ref": "confluence:900#L24"}, {"question_vi": "", "draft_en": "How long?"}, {}, "x"]
        brief = {"one_liner": "The report reads a new table.", "reviewer_questions": questions}
        vi = exporters.export_markdown({**_board([]), "ticket_brief": brief})
        self.assertIn("- **Change:** The report reads a new table.\n", vi)
        self.assertEqual(vi.partition("### Questions for the Author\n")[2].splitlines()[:3], ["- **HIGH** File nào đúng? (confluence:900#L24)", "- **MEDIUM** How long?", ""])
        en = exporters.export_markdown({**_board([]), "ticket_brief": brief, "project_brand": {"ui_lang": "en"}})
        self.assertIn("- **HIGH** Which file is right?", en)
        many = exporters.export_markdown({**_board([]), "ticket_brief": {"reviewer_questions": questions[:1] * 8}})
        self.assertIn("+3 more in the Cockpit", many)
        self.assertNotIn("Questions for the Author", exporters.export_markdown(_board([])))


if __name__ == "__main__":
    unittest.main()
