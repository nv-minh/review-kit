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

from core import exporters, rk_common as rk  # noqa: E402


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


class MarkdownTests(unittest.TestCase):
    def test_what_the_page_folds_is_named(self):
        folded = [_f(id=f"Q-{n}", severity="LOW", category="QUALITY", title=f"Style {n}", line=n) for n in range(1, 8)]
        text = exporters.export_markdown({**_board([_f()]), "low_omitted_count": 7, "low_omitted": folded})
        self.assertIn("### Verified Findings (1)", text)
        self.assertIn("7 more LOW remarks: Style 1 (`app/main.py:1`), ", text)
        self.assertIn("Style 5 (`app/main.py:5`), +2", text)
        self.assertNotIn("more LOW", exporters.export_markdown(_board([_f()])))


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
        places = ["app/main.py:12", "app/main.py:99", "app/b c.py:7"]
        board = _board([_f(also_in=places, merged_from=[there, far, near])])
        one, = _results(board)
        self.assertEqual([(place["physicalLocation"]["artifactLocation"]["uri"], place["physicalLocation"]["region"]["startLine"]) for place in one["relatedLocations"]], [("app/main.py", 12), ("app/main.py", 99), ("app/b%20c.py", 7)])
        self.assertIn(f"Also in: {', '.join(places)}", one["message"]["text"])
        self.assertIn("| `demo/app/main.py:10`, `app/main.py:12`, `app/main.py:99`, `app/b c.py:7` |", exporters.export_markdown(board))
        self.assertEqual(rk.also_in(_f(merged_from=[_f(file="(cross-repo)"), _f(file=""), there])), ["app/b c.py:7"], "only what is a file")
        for old, lines in (({}, []), ({"merged_from": [{"id": "F-5", "title": "Without a file", "line": 11}]}, [11]), ({"merged_from": [{"id": "F-5", "title": "Without a place"}]}, [])):
            self.assertEqual([place["physicalLocation"]["region"]["startLine"] for place in _results(_board([_f(**old)]))[0].get("relatedLocations", [])], lines, old)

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
        self.assertEqual(cells[1:7], ["`F-1`", "🚫 **BLOCKER**", "`SECURITY`", "`demo/app/a|b.py:10`", "First second | line", "Do this then | that"])
        self.assertEqual(len(cells), 8)

    def test_a_severe_finding_says_why(self):
        why = "Anybody can\nread | this. " + "x" * 400
        page = exporters.export_markdown(_board([_f(id="A-01", severity="HIGH", title="No check", why=why), _f(id="A-02", severity="MEDIUM", title="A name", why="It is long.")]))
        rows = {row.split("|")[1].strip(): row for row in page.splitlines() if row.startswith("| `A-")}
        self.assertIn("No check: Anybody can read \\| this.", rows["`A-01`"])
        self.assertLess(len(rows["`A-01`"]), 420, "the page has the rest")
        self.assertNotIn("It is long", rows["`A-02`"])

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

    def test_it_names_the_points_of_the_spec_that_are_open(self):
        """The headline has only their number, such as "1 missing REQ(s)"."""
        coverage = [
            {"req_id": "AC1", "status": "MATCH", "requirement": "At most 100 rows."},
            {"req_id": "AC2", "status": "UNVERIFIABLE", "requirement": "Only an admin\nmay open it. " + "x" * 300, "source_ref": "jira:PAY-7#L6"},
            {"req_id": "AC3", "status": "MISSING", "requirement": "The list has a search.", "source_ref": "jira:PAY-7#L7", "finding_ids": ["B-01", "B-02"]},
            {"req_id": "AC4", "status": "OUT_OF_SCOPE", "requirement": "The buyer gets a mail."},
            {"req_id": "AC5", "status": "UNTESTED", "requirement": "The list is sorted."},
            {"status": "SCOPE_CREEP", "title": "A new column"},
        ]
        cases = [{"rule_id": "RULE-01", "status": "DRIFT", "input_condition": "no rows", "spec_expected": "an empty list", "code_actual": "an error"}, {"rule_id": "RULE-02", "status": "UNVERIFIABLE"}]
        fields = [{"screen_item": "Total", "status": "MISSING", "required_spec": "orders.total", "source_ref": "confluence:900#L9"}, {"screen_item": "Buyer", "status": "MATCH"}, "x"]
        page = exporters.export_markdown({**_board([]), "spec_coverage": coverage, "business_truth_table": cases, "field_mapping_checks": fields})
        _, _, said = page.partition("### Open Points of the Spec (5)\n")
        rows = said.splitlines()
        self.assertEqual(rows[:4], [
            "- **MISSING** AC3: The list has a search. (jira:PAY-7#L7) See B-01, B-02.",
            "- **MISSING** Total: orders.total (confluence:900#L9)",
            "- **DRIFT** RULE-01: no rows: an empty list. In the code: an error",
            "- **SCOPE_CREEP** A new column",
        ])
        self.assertTrue(rows[4].startswith("- **UNVERIFIABLE** AC2: Only an admin may open it. xxx") and rows[4].endswith("… (jira:PAY-7#L6)"), rows[4])
        self.assertLess(len(rows[4]), 250)
        self.assertEqual(rows[5], "")
        self.assertNotIn("Open Points", exporters.export_markdown({**_board([]), "spec_coverage": coverage[:1]}))
        many = exporters.export_markdown({**_board([]), "spec_coverage": coverage[1:2] * 12})
        self.assertEqual((many.count("**UNVERIFIABLE**"), "- _+4 more in the Cockpit_" in many), (8, True))

    def test_it_says_whether_the_description_is_right(self):
        def line(**said):
            page = exporters.export_markdown({**_board([]), "ticket_brief": {"tech_summary": {"author_intent_vs_diff": said}}})
            return next((row for row in page.splitlines() if "Description" in row), "")

        texts = {"pr_claimed": "Only the\nlist changes.", "diff_actual": "The total changes too."}
        self.assertEqual(line(status="DRIFT_DETECTED", **texts), "- **Description vs. diff:** `DRIFT_DETECTED`. Description: Only the list changes. Diff: The total changes too.")
        self.assertEqual(line(status="ALIGNED", **texts), "- **Description vs. diff:** `ALIGNED`")
        self.assertEqual(line(), "")

    def test_it_names_what_nobody_could_read_and_why(self):
        def row(n, note, **more):
            return {"type": "figma", "title": f"Page {n}", "ref": f"https://acme.example/{n}", "status": "unavailable", "note": note, **more}

        limit, gone = [row(n, "over the limit") for n in range(7)], row(8, "page 8\nnot found")
        page = exporters.export_markdown({**_board([]), "spec_sources": [{"title": "Read", "status": "parsed"}, *limit, gone, row(9, "old", **{"from": "background"})]})
        _, _, said = page.partition("### Documents That Nobody Read (8)\n")
        self.assertEqual(said.splitlines()[:3], ["- over the limit: " + ", ".join(f"[Page {n}](https://acme.example/{n})" for n in range(5)) + ", +2", "- page 8 not found: [Page 8](https://acme.example/8)", ""])
        self.assertNotIn("Nobody Read", exporters.export_markdown({**_board([]), "spec_sources": [{"title": "Read", "status": "parsed"}]}))
        many = [row(n, f"page {n} not found", title=f"https://acme.example/{n}") for n in range(17)]
        page = exporters.export_markdown({**_board([]), "spec_sources": many})
        self.assertIn("- page 0 not found: https://acme.example/0\n", page)
        self.assertIn("- _+2 more in the Cockpit_", page)


if __name__ == "__main__":
    unittest.main()
