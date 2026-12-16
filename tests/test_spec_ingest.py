#!/usr/bin/env python3
"""Regression tests for `core.spec_ingest` (spec extraction, source status, caps)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import context_pack as cp  # noqa: E402
from core import spec_ingest as si  # noqa: E402
from core import rk_common as rk  # noqa: E402

RULES = rk.load_rules(profile="default")


def ingest(*texts, slice_data=None, doc_paths=()):
    return si.ingest_specs(
        spec_id="t",
        doc_paths=list(doc_paths),
        inline_texts=list(texts),
        slice_data=slice_data,
        rules=RULES,
        discover_external=False,
    )


def source(payload, src_type):
    return next(s for s in payload["sources"] if s["type"] == src_type)


class SourceStatusTests(unittest.TestCase):
    def test_source_with_no_extractable_requirements_is_parsed_empty(self):
        p = ingest("Just a paragraph of prose with no criteria at all, nothing to extract here.")
        self.assertEqual(source(p, "inline_text")["status"], "parsed_empty")
        self.assertEqual(p["summary"]["sources_parsed"], 0)
        self.assertTrue(any("parsed_empty" in w or "0 requirement" in w for w in p.get("warnings", [])))

    def test_source_with_requirements_stays_parsed(self):
        p = ingest("## Acceptance Criteria\n- Users can export invoices as CSV within 5 seconds\n")
        self.assertEqual(source(p, "inline_text")["status"], "parsed")
        self.assertEqual(len(p["requirements"]), 1)

    def test_pr_body_without_spec_is_parsed_empty(self):
        sl = {"prs": [{"id": "svc#7", "url": "u", "title": "t", "body": "Small refactor of export helper."}]}
        p = ingest(slice_data=sl)
        self.assertEqual(source(p, "pr_body")["status"], "parsed_empty")


class FormatSupportTests(unittest.TestCase):
    def test_plain_ac_lines_are_extracted(self):
        p = ingest("AC-1: Users can export invoices as CSV\nAC-2: Export fails with 403 for viewers\n")
        ids = [r["id"] for r in p["requirements"]]
        self.assertEqual(ids, ["AC-1", "AC-2"])

    def test_heading_style_acs_are_extracted_with_body(self):
        p = ingest(
            "### AC-1: Export limit\nThe export must reject totals above the configured LIMIT.\n"
            "It returns HTTP 422 with code TOO_BIG.\n\n### AC-2: Audit trail\nEvery export writes an audit row.\n"
        )
        self.assertEqual([r["id"] for r in p["requirements"]], ["AC-1", "AC-2"])
        self.assertIn("422", p["requirements"][0]["statement"])

    def test_given_when_then_scenarios_are_extracted(self):
        p = ingest(
            "Scenario: Over limit\n"
            "Given an order total above the limit\nWhen the user exports\nThen a 422 error is returned\n"
        )
        self.assertEqual(len(p["requirements"]), 1)
        stmt = p["requirements"][0]["statement"]
        self.assertIn("Given", stmt)
        self.assertIn("Then", stmt)

    def test_adf_task_list_becomes_checkboxes(self):
        adf = {
            "type": "doc",
            "content": [
                {"type": "heading", "attrs": {"level": 2}, "content": [{"type": "text", "text": "Acceptance Criteria"}]},
                {
                    "type": "taskList",
                    "content": [
                        {"type": "taskItem", "attrs": {"state": "TODO"},
                         "content": [{"type": "text", "text": "Export rejects totals above the limit"}]},
                        {"type": "taskItem", "attrs": {"state": "DONE"},
                         "content": [{"type": "text", "text": "Audit row is written on export"}]},
                    ],
                },
            ],
        }
        md = si.adf_to_markdown(adf)
        self.assertIn("- [ ] Export rejects totals above the limit", md)
        self.assertIn("- [x] Audit row is written on export", md)

    def test_jira_issue_with_adf_task_list_yields_requirements(self):
        issue = {
            "key": "PROJ-9",
            "fields": {
                "summary": "Export limit",
                "description": {
                    "type": "doc",
                    "content": [
                        {"type": "heading", "attrs": {"level": 2}, "content": [{"type": "text", "text": "Acceptance Criteria"}]},
                        {"type": "taskList", "content": [
                            {"type": "taskItem", "content": [{"type": "text", "text": "Export rejects totals above the limit"}]}]},
                    ],
                },
            },
        }
        acc = si.SpecAccumulator(spec_id="t")
        self.assertTrue(si._ingest_jira_obj(acc, issue, "jira:PROJ-9"))
        self.assertEqual(len(acc.requirements), 1)

    def test_confluence_storage_html_yields_requirements(self):
        html = (
            "<h2>Acceptance Criteria</h2><ul>"
            "<li><p>Export rejects totals above the configured limit</p></li>"
            "<li><p>Every export writes an audit row</p></li></ul>"
            "<h2>Related pages</h2><ul><li><p>See the architecture overview page</p></li></ul>"
        )
        acc = si.SpecAccumulator(spec_id="t")
        page = {"pageId": "123", "title": "Export", "body": {"storage": {"value": html}}}
        self.assertTrue(si._ingest_confluence_obj(acc, page, "Export"))
        self.assertEqual(len(acc.requirements), 2)
        self.assertEqual(acc.sources[-1]["status"], "parsed")

    def test_confluence_storage_task_list(self):
        html = (
            "<h2>Acceptance criteria</h2><ac:task-list>"
            "<ac:task><ac:task-status>incomplete</ac:task-status><ac:task-body>Export rejects totals above the limit</ac:task-body></ac:task>"
            "</ac:task-list>"
        )
        acc = si.SpecAccumulator(spec_id="t")
        si._ingest_confluence_obj(acc, {"pageId": "9", "title": "T", "body": html}, "T")
        self.assertEqual(len(acc.requirements), 1)


class HeadingFilterTests(unittest.TestCase):
    def test_notification_preferences_is_not_a_non_spec_heading(self):
        self.assertIsNone(si.NON_SPEC_HEADING_RE.search("Notification Preferences"))
        self.assertIsNone(si.NON_SPEC_HEADING_RE.search("Preferences"))

    def test_real_non_spec_headings_are_still_skipped(self):
        for h in ("References", "Related Links", "Test Results", "Screenshots", "Deployment checklist", "Changelog"):
            self.assertIsNotNone(si.NON_SPEC_HEADING_RE.search(h), h)

    def test_requirements_under_preferences_heading_are_kept(self):
        p = ingest(
            "## Notification Preferences\n- AC-4: Users can mute email notifications per project\n"
            "- AC-5: Mute settings persist across sessions and devices\n"
        )
        self.assertEqual([r["id"] for r in p["requirements"]], ["AC-4", "AC-5"])


class PrBodyCapTests(unittest.TestCase):
    def test_pr_body_explicit_ids_cannot_flood_the_spec(self):
        body = "\n".join(f"- AC-{i}: Behaviour number {i} must hold under load" for i in range(1, 201))
        sl = {"prs": [{"id": "svc#7", "url": "u", "title": "t", "body": body}]}
        p = ingest("## Acceptance Criteria\n- Users can export invoices as CSV within 5 seconds\n", slice_data=sl)
        pr_reqs = [r for r in p["requirements"] if r["source_ref"].startswith("pr:")]
        self.assertLessEqual(len(pr_reqs), 20)
        self.assertTrue(any(r["source_ref"].startswith("inline:") for r in p["requirements"]))

    def test_pack_prefers_independent_requirements_over_pr_body(self):
        reqs = [{"id": f"AC-{i}", "source_ref": "pr:svc#7#L1"} for i in range(90)]
        reqs += [{"id": "REQ-01", "source_ref": "jira:PROJ-1#L3"}]
        ordered = cp._requirements_by_priority(reqs)
        self.assertEqual(ordered[0]["id"], "REQ-01")
        self.assertIn("REQ-01", [r["id"] for r in ordered[:80]])


if __name__ == "__main__":
    unittest.main()
