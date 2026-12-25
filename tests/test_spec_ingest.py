#!/usr/bin/env python3
"""Regression tests for `core.spec_ingest` (spec extraction, source status, caps)."""

from __future__ import annotations

import json
import sys
import tempfile
import time
import unicodedata
import unittest
import zipfile
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import spec_ingest as si  # noqa: E402
from core import spec_pack  # noqa: E402
from core.document_text import adf_to_markdown  # noqa: E402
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

    def test_an_id_without_a_hyphen_is_an_id(self):
        for line in ("AC{0}: {1}", "**AC{0}:** {1}", "**AC{0}**: {1}", "**AC{0}** {1}", "__AC{0}:__ {1}", "AC {0} - {1}", "AC#{0}. {1}", "- AC{0}: {1}", "### AC{0}: {1}", "### AC {0}\n\n{1}", "**AC{0}: Title**\n{1}", "AC{0}:\n- {1}"):
            for ids in (("1", "2"), ("1.1", "1.2"), ("3a", "3b")):
                text = "\n\n".join(line.format(n, f"Report number {n} is sent by email") for n in ids)
                with self.subTest(line=line, ids=ids):
                    p = ingest(f"## Acceptance criteria\n\n{text}\n")
                    self.assertEqual([r["id"] for r in p["requirements"]], [f"AC{n}" for n in ids])
                    for n, r in zip(ids, p["requirements"]):
                        self.assertIn(f"Report number {n} is sent by email", r["statement"])
        p = ingest("| ID | Criterion |\n|---|---|\n| AC1 | Every report is sent by email |\n")
        self.assertEqual([r["id"] for r in p["requirements"]], ["AC1"])
        self.assertEqual([r["id"] for r in ingest("AC-1:\n- Reports are sent by email\n\nAC-2:\n- Reports have a title\n")["requirements"]], ["AC-1", "AC-2"])
        for text in ("- AC1\u2013AC6 are part of another change", "- AC2 - AC4 are done"):
            self.assertEqual([r["id"] for r in ingest(f"## Acceptance criteria\n{text}\n")["requirements"]], ["REQ-01"], text)
        for text in ("AC1-3 are part of another change.", "AC 1\u20133 are done.", "AC1, AC2 and AC3 are done.", "AC3000 is a device.", "FRANCE1: a name", "AC 1200 units: a number"):
            self.assertEqual(ingest(text)["requirements"], [], text)

    def test_an_id_next_to_a_japanese_word_is_an_id(self):
        p = ingest("## 受入条件\n\n- 条件AC-1を満たすこと\n- 条件AC-2を満たすこと\n")
        self.assertEqual([r["id"] for r in p["requirements"]], ["AC-1", "AC-2"])

    def test_scenarios_in_a_code_block_are_extracted(self):
        p = ingest("""## Acceptance criteria

```gherkin
# language: en
@checkout
Feature: Checkout
  Customers pay their order.

  Background:
    Given a cart with one item

  @smoke
  Scenario: Pay by card
    When the customer pays by card
    Then an order is created
    And the cart is empty

  # Declined cards
  Scenario Outline: Declined card
    Given these cards:
      | number | reason |
      | 4000   | funds  |
    When the customer pays with <number>
    Then the page shows <reason>

    Examples:
      | number | reason |
      | 4242   | stolen |
```

- Every order has a receipt
""")
        self.assertEqual([(r["title"], r["source_ref"]) for r in p["requirements"]], [
            ("Scenario: Pay by card", "inline:1#L13"), ("Scenario: Declined card", "inline:1#L19"), ("Every order has a receipt", "inline:1#L31"),
        ])
        pay, declined = (r["statement"] for r in p["requirements"][:2])
        self.assertEqual(pay, "[Acceptance criteria] Given a cart with one item When the customer pays by card Then an order is created And the cart is empty")
        for part in ("a cart with one item", "| 4000 | funds |", "shows <reason>", "4242"):
            self.assertIn(part, declined)
        self.assertNotIn("Declined cards", declined)

    def test_steps_in_a_code_block_without_a_language_are_extracted(self):
        steps = "Given a cart with {0} items\nWhen the customer pays\nThen {0} receipts are sent\n"
        p = ingest(f"```\n\n{steps.format(1)}\n{steps.format(2)}```\n\n```\n{steps.format(3)}```\n")
        self.assertEqual([r["title"] for r in p["requirements"]], [f"Scenario: Given a cart with {n} items" for n in (1, 2, 3)])
        self.assertIn("Then 2 receipts are sent", p["requirements"][1]["statement"])
        self.assertEqual(len(ingest(f"```gherkin\n{steps.format(1)}")["requirements"]), 1, "GitHub shows a code block without an end as code")

    def test_a_scenario_below_its_criterion_belongs_to_it(self):
        fence = "```gherkin\nScenario: By card\n  Given a cart\n  When the customer pays\n  Then an order is created\n```\n"
        p = ingest(f"### AC-1: Payment\n{fence}\n### AC-2: Receipt\nEvery order has one.\n")
        self.assertEqual([r["id"] for r in p["requirements"]], ["AC-1", "AC-2"])
        self.assertIn("Then an order is created", p["requirements"][0]["statement"])
        self.assertEqual(ingest(f"## Out of scope\n{fence}")["requirements"], [])

    def test_other_code_is_not_a_scenario(self):
        for fence in ("```js\n// a test\nGiven a cart\nWhen x\nThen y\n```", "```\nconst given = 1;\nGiven a cart\nWhen x\nThen y\n```", "```yaml\nscenario: a\n```", "```\nScenario: a\n```", "```\nFeature: a\n\nGiven names only\n```"):
            with self.subTest(fence=fence):
                self.assertEqual(ingest(f"## Acceptance criteria\n\n{fence}\n")["requirements"], [])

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
        md = adf_to_markdown(adf)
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
        si._ingest_jira_obj(acc, issue, "jira:PROJ-9")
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
        si._ingest_confluence_obj(acc, page)
        self.assertEqual(len(acc.requirements), 2)
        self.assertEqual(acc.sources[-1]["status"], "parsed")

    def test_a_bold_header_names_the_same_column(self):
        rows = "|---|---|---|---|---|---|\n| 1 | Order number | I | yes | orders | order_no |"
        plain, bold = (
            ingest(f"| {' | '.join(mark + name + mark for name in ('No', 'Item', 'IO', 'Required', 'Table', 'Column'))} |\n{rows}")["field_mappings"]
            for mark in ("", "**")
        )
        self.assertEqual([(m["io"], m["db_path"]) for m in plain], [("I", "orders.order_no")])
        self.assertEqual(bold, plain)

    def test_confluence_storage_task_list(self):
        html = (
            "<h2>Acceptance criteria</h2><ac:task-list>"
            "<ac:task><ac:task-status>incomplete</ac:task-status><ac:task-body>Export rejects totals above the limit</ac:task-body></ac:task>"
            "</ac:task-list>"
        )
        acc = si.SpecAccumulator(spec_id="t")
        si._ingest_confluence_obj(acc, {"pageId": "9", "title": "T", "body": html})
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


def statements(payload):
    return [r["statement"] for r in payload["requirements"]]


def texts(payload):
    """Requirements and rules without their `[section]` prefix."""
    return [s.split("] ", 1)[-1] for s in statements(payload)] + [r["expected_outcome"] for r in payload["business_rules"]]


class NothingIsLostTests(unittest.TestCase):
    """A criterion that is dropped or cut looks like a criterion the PR does not have to meet."""

    LONG = "Given a signed-in customer who has a saved card, a valid shipping address and at least one item in the cart when they press Pay, "

    def test_criteria_that_start_alike_are_kept(self):
        self.assertGreater(len(self.LONG), 120)
        ends = ["then the card is charged once", "then a receipt is emailed", "then the stock is reduced"]
        items = "".join(f"- {self.LONG}{end}\n" for end in ends)
        p = ingest(f"## Acceptance Criteria\n\n{items}")
        self.assertEqual([s.rsplit(", ", 1)[1] for s in statements(p)], ends)
        rules = ingest(f"## Notes\n\n{items.replace('Given', 'The API must ensure that for')}")["business_rules"]
        self.assertEqual([r["expected_outcome"].rsplit(", ", 1)[1] for r in rules], ends)

    def test_documents_that_start_alike_are_kept(self):
        intro = "This page follows the company template. " * 20
        p = ingest(*(f"{intro}\n\n## Requirements\n- Refunds above {usd} USD need a second approval\n" for usd in (100, 200)))
        self.assertEqual(len(p["requirements"]), 2)

    def test_a_wrapped_item_is_one_requirement(self):
        first, second = "The coupon is not applied", "when the cart has a gift card"
        for name, text in {
            "indented": f"- {first}\n  {second}\n",
            "not indented": f"- {first}\n{second}\n",
            "checkbox": f"- [ ] {first}\n      {second}\n",
            "numbered": f"1. {first}\n   {second}\n",
            "numbered with a parenthesis": f"1) {first}\n   {second}\n",
        }.items():
            with self.subTest(name):
                p = ingest(f"## Acceptance Criteria\n\n{text}- Every order has a receipt\n")
                self.assertEqual(texts(p)[:2], [f"{first} {second}", "Every order has a receipt"])
                self.assertEqual([r["source_ref"] for r in p["requirements"]], ["inline:1#L3", "inline:1#L5"])

    def test_indented_text_below_an_item_belongs_to_it(self):
        for name, below in {
            "after an empty line": "\n  It is rounded.", "after code": "  ```\n  x = 1\n  ```\n  It is rounded.", "bold": "  **It is rounded.**",
        }.items():
            with self.subTest(name):
                p = ingest(f"## Acceptance Criteria\n\n- The total includes tax\n{below}\n- Every order has a receipt\n")
                self.assertEqual([s.replace("*", "") for s in texts(p)], ["The total includes tax It is rounded.", "Every order has a receipt"])
        p = ingest("## Acceptance Criteria\n\n- The form checks these\n  parts of a card:\n  - the number of it\n")
        self.assertEqual(statements(p), ["[Acceptance Criteria] The form checks these parts of a card:", "[Acceptance Criteria] the number of it"])

    def test_wrapped_lines_of_numbered_criteria_and_scenarios_are_kept(self):
        p = ingest("AC-1: Users can export invoices\nas CSV and as PDF\nAC-2: Viewers get a 403\n")
        self.assertEqual(statements(p), ["AC-1: Users can export invoices as CSV and as PDF", "AC-2: Viewers get a 403"])
        p = ingest("Given an order total\nabove the limit\n\nWhen the user exports\n\nThen a 422 error\nis returned\n")
        self.assertEqual(statements(p), ["Given an order total above the limit When the user exports Then a 422 error is returned"])
        p = ingest("## Requirements\n- When a card is declined\n  and the order is open\n  then sellers get an email\n")
        self.assertEqual(texts(p), ["When a card is declined and the order is open then sellers get an email"])
        p = ingest("Given a cart\nWhen I pay\nThen I get a receipt\n\nGiven a refund\nWhen it is approved\nThen the money is back\n")
        self.assertEqual(len(statements(p)), 2)

    def test_text_after_an_item_is_not_part_of_it(self):
        for name, after in {
            "paragraph": "\nThe design is not final.", "heading": "### Later", "table": "| a | b |", "code": "```\nx = 1\n```",
            "quote": "> Said Alice", "rule": "---",
        }.items():
            with self.subTest(name):
                p = ingest(f"## Acceptance Criteria\n\n- Every order has a receipt\n{after}\n")
                self.assertEqual(texts(p), ["Every order has a receipt"])

    def test_sub_headings_belong_to_the_section_above(self):
        p = ingest(
            "## Acceptance Criteria\n\n### Declined cards\n\n- The form shows a retry button\n\n#### Mobile\n\n- The button fills the row\n\n"
            "## Team\n\n### History\n\n- The shop was founded in 2012 by two people\n"
        )
        self.assertEqual(texts(p), ["The form shows a retry button", "The button fills the row"])

    def test_sub_headings_that_are_not_criteria_are_left_out(self):
        for heading, item in {
            "Out of scope": "Only refunds by bank transfer", "Background": "Sellers asked for this last year",
            "Open questions": "Who pays the bank fee", "Deployment": "Release it on a Tuesday morning",
        }.items():
            with self.subTest(heading):
                self.assertEqual(texts(ingest(f"## Requirements\n\n### {heading}\n\n- {item}\n")), [])

    def test_the_title_of_a_document_is_not_a_section(self):
        self.assertEqual(texts(ingest("# Payment spec\n\n## Team\n\n- The shop was founded in 2012 by two people\n")), [])
        self.assertEqual(texts(ingest("# Acceptance Criteria\n\n## Mobile\n\n- The button fills the row\n")), ["The button fills the row"])
        acc = si.SpecAccumulator(spec_id="t")
        si._ingest_jira_obj(acc, {"key": "PAY-7", "summary": "Show the deployment status", "description": "- The page must show the last one"}, "x")
        self.assertEqual([r["expected_outcome"] for r in acc.business_rules], ["The page must show the last one"])
        acc = si.SpecAccumulator(spec_id="t")
        si._ingest_jira_obj(acc, {"key": "REQ-7", "summary": "Payment limit", "description": "## Requirements\n- Every order has a receipt"}, "x")
        self.assertEqual([r["statement"] for r in acc.requirements], ["[Requirements] Every order has a receipt"])

    def test_which_headings_name_requirements(self):
        for text, kept in {
            "## Acceptance Criteria Checklist\n\n- [ ] Every order has a receipt": True,
            "## Checklist\n\n### Acceptance Criteria\n\n- Every order has a receipt": True,
            "## Changelog\n\n### May\n\n- Every order must have a receipt": False,
            "## Special thanks\n\n- Alice wrote the first version of this": False,
        }.items():
            with self.subTest(text):
                self.assertEqual(bool(texts(ingest(text))), kept)

    def test_vietnamese_headings(self):
        """The default language of the board is Vietnamese, so its readers write such tickets."""
        item = "- Đơn hàng nào cũng có hoá đơn"
        for heading, kept in {
            "Yêu cầu": True, "Tiêu chí chấp nhận": True, "TIÊU CHÍ NGHIỆM THU": True, "Quy tắc nghiệp vụ": True, "Điều kiện": True, "Đặc tả": True,
            "Ngoài phạm vi": False, "Không thuộc phạm vi": False, "Ảnh chụp màn hình": False, "Kết quả kiểm thử": False, "Lời cảm ơn": False,
        }.items():
            for form in ("NFC", "NFD"):
                with self.subTest(heading=heading, form=form):
                    self.assertEqual(bool(ingest(unicodedata.normalize(form, f"## {heading}\n\n{item}\n"))["requirements"]), kept)
        self.assertEqual(texts(ingest(f"## Yêu cầu\n{item}\n### Bối cảnh\n- Khách hàng hay hỏi về hoá đơn\n### Ngoài phạm vi\n- Hoá đơn phải có mã QR\n")), [item[2:]])
        rules = ingest("- Mật khẩu phải có ít nhất 8 ký tự\n- Không được xoá đơn đã thanh toán\n- Nút Lưu nằm ở bên phải màn hình\n")["business_rules"]
        self.assertEqual([r["expected_outcome"] for r in rules], ["Mật khẩu phải có ít nhất 8 ký tự", "Không được xoá đơn đã thanh toán"])

    def test_lines_that_people_use_as_headings(self):
        for heading in ("**Acceptance Criteria**", "**Acceptance criteria:**", "__Acceptance Criteria__:", "Acceptance criteria:", "受入条件："):
            for end in ("**Out of scope**", "Out of scope:", "**Later**", "## Later"):
                with self.subTest(heading=heading, end=end):
                    p = ingest(f"Sellers asked for this.\n\n{heading}\n\n- Every order has a receipt\n\n{end}\n\n- Receipts by regular mail\n")
                    self.assertEqual(texts(p), ["Every order has a receipt"])
                with self.subTest(heading=heading, end=end, empty_lines=False):
                    p = ingest(f"When a card fails, sellers lose money.\n{heading}\n- Every order has a receipt\n{end}\n- Receipts by regular mail\n")
                    self.assertEqual(texts(p), ["Every order has a receipt"])
        p = ingest("## Acceptance Criteria\n\nWhen a card is declined:\n- the form shows a retry button\n")
        self.assertEqual(statements(p), ["[When a card is declined] the form shows a retry button"])

    def test_code_does_not_hide_the_rest_of_the_document(self):
        for name, code in {
            "on one line": "```rk prepare```", "longer fence": "````md\n```\n- The sample must be ignored\n````",
            "other fence inside": "~~~\n```\n- The sample must be ignored\n~~~",
        }.items():
            with self.subTest(name):
                p = ingest(f"{code}\n\n## Acceptance Criteria\n\n- Every order has a receipt\n")
                self.assertEqual(texts(p), ["Every order has a receipt"])

    def test_a_criterion_below_its_heading_is_complete(self):
        lines = [f"Detail number {n}." for n in range(1, 16)]
        body = "\n".join([*lines, "```json", "{}", "```", "It also writes an audit row."])
        p = ingest(f"### AC-1: Export\n\n{body}\n\n### AC-2: Audit\n\nGiven an export\nWhen it ends\nThen a row exists\n")
        self.assertEqual([r["id"] for r in p["requirements"]], ["AC-1", "AC-2"])
        self.assertIn("Detail number 15. It also writes an audit row.", statements(p)[0])
        p = ingest("## Acceptance Criteria\n\n**AC-1: Card form**\n\nIt checks:\n- the card number\n- the expiry date\n\nAC-2: It is translated\n")
        self.assertEqual([r["id"] for r in p["requirements"]], ["AC-1", "AC-2"])
        self.assertEqual(statements(p)[0], "AC-1: Card form: It checks: the card number the expiry date")
        p = ingest("## Acceptance Criteria\n\n### AC-1: Card form\n\nIt has two parts.\n\n#### Errors\n\n- The form shows a retry button\n")
        self.assertEqual(statements(p), ["AC-1: Card form: It has two parts.", "[Errors] The form shows a retry button"])

    def test_every_column_of_a_table_is_kept(self):
        rows = {
            "| ID | Requirement | Rows allowed | Owner |\n|---|---|---|---|\n| AC-1 | Export invoices | 500 | Alice |": "Export invoices — Rows allowed: 500",
            "| Requirement | Condition | Expected |\n|---|---|---|\n| Refund an order | paid less than 30 days ago | money is returned |":
                "Refund an order — Condition: paid less than 30 days ago — money is returned",
            "| # | Rule | Value |\n|---|---|---|\n| 1 | Longest password | 64 characters |": "Longest password — Value: 64 characters",
        }
        for table, expected in rows.items():
            with self.subTest(expected):
                self.assertEqual(statements(ingest(table)), [expected])
        p = ingest("| Item | Required | Longest text | Note |\n|---|---|---|---|\n| Name | yes | 50 | shown on the invoice |")
        self.assertEqual(p["field_mappings"][0]["note"], "Longest text: 50 — shown on the invoice")
        for first in ("Field", "Input"):
            p = ingest(f"| {first} | Condition | Error code | Message |\n|---|---|---|---|\n| amount | above 500 | E_LIMIT | Too much money |")
            self.assertEqual(p["business_rules"][0]["expected_outcome"], "E_LIMIT — Too much money")

    def test_pipes_and_empty_cells_do_not_shift_the_columns(self):
        for row, expected in {
            "| Export format | csv\\|pdf | shown in the menu |": "Export format — Values: csv|pdf — shown in the menu",
            "|| csv\\|pdf | shown in the menu |": "csv|pdf — shown in the menu",
        }.items():
            with self.subTest(row):
                self.assertEqual(statements(ingest(f"| Requirement | Values | Note |\n|---|---|---|\n{row}")), [expected])
        cell = lambda kind, text: {"type": kind, "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]}  # noqa: E731
        table = {"type": "table", "content": [
            {"type": "tableRow", "content": [cell("tableHeader", h) for h in ("Requirement", "Values")]},
            {"type": "tableRow", "content": [cell("tableCell", c) for c in ("Export format", "csv|pdf")]},
        ]}
        self.assertEqual(statements(ingest(adf_to_markdown(table))), ["Export format — Values: csv|pdf"])

    def test_a_long_text_is_read_quickly(self):
        steps, scenario = "Given a cart\n" * 5000, "Scenario: a\nWhen b\n"
        for name, text in {
            "steps": steps,
            "steps in a code block": f"```\n{steps}```\n",
            "a large background": f"```gherkin\nBackground:\n{steps}{scenario * 3000}```\n",
            "criteria": "AC1:\n- a\n\n" * 6000,
            "code blocks": "```\nGiven a\nWhen b\n```\n" * 3000,
            "spaces after a label": "Note:" + " " * 40000 + "x",
        }.items():
            with self.subTest(text=name):
                start = time.process_time()
                ingest(text)
                self.assertLess(time.process_time() - start, 3)

    def test_nested_jira_lists_are_separate_criteria(self):
        def item(text, *children):
            return {"type": "listItem", "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}, *children]}

        nested = {"type": "bulletList", "content": [item("Declined cards show a retry button"), item("Expired cards are removed")]}
        heading = {"type": "heading", "attrs": {"level": 2}, "content": [{"type": "text", "text": "Acceptance Criteria"}]}
        def text(words):
            return {"type": "paragraph", "content": [{"type": "text", "text": words}]}

        later = [text("The design is not final."), text("Out of scope:"), {"type": "bulletList", "content": [item("Payment by check")]}]
        doc = {"type": "doc", "content": [heading, {"type": "bulletList", "content": [item("Payment by card works", nested)]}, *later]}
        p = ingest(adf_to_markdown(doc))
        self.assertEqual(texts(p), ["Payment by card works", "Declined cards show a retry button", "Expired cards are removed"])

    def test_comments_in_a_template_are_not_requirements(self):
        p = ingest("## Requirements\n<!-- Example:\n- The API must return 200 for everyone\n-->\n- Every order has a receipt\n")
        self.assertEqual(texts(p), ["Every order has a receipt"])
        self.assertEqual(p["requirements"][0]["source_ref"], "inline:1#L5")
        self.assertEqual(texts(ingest("## Requirements\n- Every order has a receipt\n\n<!-- Template:\n- The API must return 200 for everyone\n")), ["Every order has a receipt"])
        self.assertEqual(texts(ingest("The tag is `<!--`.\n\n## Requirements\n- Every order has a receipt\n")), ["Every order has a receipt"])

    def test_criteria_over_the_limit_are_reported(self):
        rules = {**RULES, "discovery_limits": {**RULES.get("discovery_limits", {}), "max_total_spec_requirements": 3}}
        text = "## Requirements\n" + "".join(f"- Report number {n} is sent by email\n" for n in range(5))
        p = si.ingest_specs(spec_id="t", doc_paths=[], inline_texts=[text], slice_data=None, rules=rules, discover_external=False)
        self.assertEqual(len(p["requirements"]), 3)
        self.assertEqual(p["warnings"], ["`Inline Spec #1`: only 3 of its 5 requirements are kept (max_total_spec_requirements=3)"])
        self.assertEqual([(s["requirements_kept"], s["requirements_stated"]) for s in p["sources"]], [(3, 5)])

    def test_nothing_is_said_about_a_document_that_is_kept_whole(self):
        p = ingest("## Requirements\n- Every order has a receipt\n- Every refund has a receipt\n", "## Requirements\n- Every order has a receipt\n")
        self.assertEqual([sorted(s) for s in p["sources"]], [["note", "ref", "status", "title", "type"]] * 2, "a sentence of another document is not left out")
        self.assertEqual(p["warnings"], [])


class WhichRequirementsAreKeptTests(unittest.TestCase):
    """With more requirements than places, the ones that the change is about stay."""

    PLAIN = [f"Screen {n} keeps the order of the list" for n in range(1, 31)]

    def kept(self, *lines, most=4, patch="@@ -0,0 +1 @@\n+func LoadPreview(path string) { open(path, FullCsv) }"):
        rules = {**RULES, "discovery_limits": {**RULES["discovery_limits"], "max_total_spec_requirements": most}}
        text = "## Specification\n" + "".join(f"- {line}\n" for line in lines)
        change = {"prs": [], "logic_files": [{"filename": "svc/reader.go", "patch": patch}]}
        p = si.ingest_specs(spec_id="t", doc_paths=[], inline_texts=[text], slice_data=change, rules=rules, discover_external=False)
        return [s.split("] ", 1)[1] for s in statements(p)]

    def test_lines_that_share_a_word_with_the_change_come_first(self):
        about = ["The preview shows the first lines of `preview.csv`", "Export uses `full.csv`"]
        self.assertEqual(self.kept(*self.PLAIN, *about), [*self.PLAIN[:2], *about])

    def test_a_word_that_most_lines_have_says_little(self):
        common = [f"Preview {n} keeps the order of the list" for n in range(30)]
        self.assertIn("The full list is open to everyone", self.kept(*common, "The full list is open to everyone"))

    def test_lines_with_a_limit_stay(self):
        for limit in (
            "An upload has up to 2 GB", "The answer comes within 25 seconds", "At most 1,000 rows are shown", "Above 500 USD nobody is asked",
            "ファイルは最大2GBまでとする", "処理は25秒以内に終わること", "Mỗi lần tải lên tối đa 500 dòng",
        ):
            with self.subTest(limit):
                self.assertIn(limit, self.kept(*self.PLAIN, limit))
        for date in ("この画面は2026年12月23日に更新された", "The office opens again at 10時30分 on that day"):
            with self.subTest(date):
                self.assertNotIn(date, self.kept(*self.PLAIN, date))

    def test_japanese_names_are_compared_too(self):
        patch = '@@ -0,0 +1 @@\n+label = "請求書番号"'
        self.assertIn("請求書番号は十桁の数字である", self.kept(*self.PLAIN, "請求書番号は十桁の数字である", patch=patch))

    def test_criteria_with_an_id_are_always_kept(self):
        criteria = [f"AC-{n}: Every refund has a receipt with the number {n}" for n in range(1, 7)]
        self.assertEqual(self.kept(*self.PLAIN, *criteria), criteria)

    def test_the_number_of_a_requirement_does_not_depend_on_the_change(self):
        """The next round has another diff. `REQ-31` must still be the same sentence."""
        lines = [*self.PLAIN, "The preview shows `preview.csv`", "The invoice shows `invoice.csv`"]
        text = "## Specification\n" + "".join(f"- {line}\n" for line in lines)
        rules = {**RULES, "discovery_limits": {**RULES["discovery_limits"], "max_total_spec_requirements": 3}}
        ids = {}
        for word in ("Preview", "Invoice"):
            change = {"prs": [], "logic_files": [{"filename": "a.go", "patch": f"@@ -0,0 +1 @@\n+Load{word}()"}]}
            p = si.ingest_specs(spec_id="t", doc_paths=[], inline_texts=[text], slice_data=change, rules=rules, discover_external=False)
            ids[word] = {r["id"]: r["statement"].split("] ", 1)[1] for r in p["requirements"]}
        self.assertEqual((ids["Preview"]["REQ-31"], ids["Invoice"]["REQ-32"]), tuple(lines[-2:]))
        self.assertEqual({k: v for k, v in ids["Preview"].items() if k in ids["Invoice"]}, {k: v for k, v in ids["Invoice"].items() if k in ids["Preview"]})


class NamesNotInDiffTests(unittest.TestCase):
    """The data files and tables that the design names and the change does not."""

    PATCH = '@@ -1,2 +1,2 @@\n func LoadPreview(id string) {\n-\treturn open(id, "draft.csv")\n+\treturn open(id, "Full.csv")'

    def listed(self, *texts, patch=PATCH, filename="svc/preview_reader.go", body="", rules=RULES):
        change = {"prs": [{"id": "shop#5", "title": "t", "body": body}], "logic_files": [{"filename": filename, "patch": patch}]}
        p = si.ingest_specs(spec_id="t", doc_paths=[], inline_texts=texts, slice_data=change, rules=rules, discover_external=False)
        return p["names_not_in_diff"]

    def names(self, *texts, **change):
        return [n["name"] for n in self.listed(*texts, **change)]

    def test_a_file_that_only_the_design_names_comes_with_its_sentence(self):
        design = "# Upload\n\nEvery upload has two files.\n\n## Preview\n\nThe screen is fast. It shows the first 100 rows of `preview.csv`,\nand `full.csv` is only for the export. Nothing else is read.\n"
        self.assertEqual(self.listed(design), [{
            "name": "preview.csv", "kind": "file", "source_ref": "inline:1#L7",
            "text": "[Preview] It shows the first 100 rows of `preview.csv`, and `full.csv` is only for the export.",
        }])

    def test_only_the_new_side_of_the_change_counts(self):
        self.assertEqual(self.names("The job reads draft.csv and full.csv"), ["draft.csv"], "the change removes `draft.csv`")
        self.assertEqual(self.names("The job reads draft.csv", filename="testdata/draft.csv"), [])

    def test_a_name_inside_a_longer_word_is_another_name(self):
        for code, expected in (('open(id + "_port.csv")', []), ('open("report.csv")', ["port.csv"]), ('open(dir + "/port.csv.gz")', ["port.csv"])):
            with self.subTest(code):
                self.assertEqual(self.names("The preview reads port.csv", patch=f"@@ -0,0 +1 @@\n+{code}"), expected)

    def test_names_are_found_between_words_of_other_languages(self):
        self.assertEqual(self.names("プレビューはpreview.csvを読む。"), ["preview.csv"])
        self.assertEqual(self.names("Màn hình đọc preview.csv, không đọc full.csv."), ["preview.csv"])
        self.assertEqual(self.names("The name is preview\\_v2.csv"), ["preview_v2.csv"])

    def test_a_linked_document_is_not_a_data_file(self):
        self.assertEqual(self.names("See [mapping.xlsx](https://acme.example/files/mapping.xlsx) and https://acme.example/list.csv"), [])

    def test_names_in_the_part_that_was_cut_are_found(self):
        rules = {**RULES, "discovery_limits": {**RULES["discovery_limits"], "max_total_spec_requirements": 1}}
        design = "## Specification\n- The preview loads at once\n- Nightly jobs write archive.csv\n"
        self.assertEqual(self.names(design, rules=rules), ["archive.csv"])

    def test_tables(self):
        for text, expected in (
            ("The total is in the `orders` table", ["orders"]),
            ("Rows go to table order_items", ["order_items"]),
            ("ordersテーブルに保存する", ["orders"]),
            ("Lưu vào bảng `orders`", ["orders"]),
            ("```sql\nSELECT id\nFROM shop.orders o\nJOIN refunds r ON r.order_id = o.id\n```", ["shop.orders", "refunds"]),
            ("```sql\nUPDATE orders SET paid = 1\n```", ["orders"]),
            ("The table below shows the fields. See the table of contents.", []),
            ("Các cột trong bảng dưới đây", []),
            ("DATA FROM the last month", []),
        ):
            with self.subTest(text):
                self.assertEqual(self.names(text), expected)

    def test_a_table_may_have_another_spelling_in_the_code(self):
        for table, code in (("order_items", "class OrderItem(Base)"), ("orders", "repo.findOrder(id)"), ("categories", "type Category struct"), ("shop.orders", "from orders")):
            with self.subTest(table):
                self.assertEqual(self.names(f"Rows go to the `{table}` table", patch=f"@@ -0,0 +1 @@\n+{code}"), [])

    def test_the_tables_of_a_field_mapping_count(self):
        design = "## Mapping\n| Screen item | Table | Column |\n|---|---|---|\n| Total | invoices | total |\n| Name | - | - |\n"
        self.assertEqual(self.names(design), ["invoices"])

    def test_the_sentence_that_is_closest_to_the_change_is_shown_and_comes_first(self):
        design = "Files: raw.csv, preview.csv.\n\nThe nightly job deletes raw.csv.\n\nTo load a preview, the service opens preview.csv.\n"
        self.assertEqual([(n["name"], n["text"]) for n in self.listed(design)], [
            ("preview.csv", "To load a preview, the service opens preview.csv."), ("raw.csv", "Files: raw.csv, preview.csv."),
        ])

    def test_what_a_file_is_for_matters_more_than_where_it_is(self):
        patch = '@@ -0,0 +1,2 @@\n+func LoadPreview(order_id, export_id, file_id string) {\n+\treturn open(order_id, export_id, file_id, "full.csv")'
        design = "Stored as `gs://exports/{order_id}/{export_id}/{file_id}/preview.csv`.\n\n| File | Used by |\n|---|---|\n| `preview.csv` | preview tab |\n"
        [preview] = self.listed(design, patch=patch)
        self.assertEqual((preview["text"], preview["source_ref"]), ("| `preview.csv` | preview tab |", "inline:1#L5"))
        self.assertEqual(preview["more"], [{"text": "Stored as `gs://exports/{order_id}/{export_id}/{file_id}/preview.csv`.", "source_ref": "inline:1#L1"}])

    def test_a_sentence_comes_before_a_block_of_code(self):
        """A diagram has many names of the code around the file, and does not say what the file is for. The author got a piece of one as the question."""
        names = ("order_id", "export_id", "owner_id", "bucket_id")
        patch = "@@ -0,0 +1 @@\n+func LoadPreview(" + ", ".join(names) + ' string) { return open("full.csv") }'
        columns = "\n".join(f'    bigint {name} "the number of the {name}"' for name in names)
        row = "\n| File | Used by |\n|---|---|\n| `preview.csv` | first tab |\n"
        for what, block in (
            ("a long diagram", f'```mermaid\nerDiagram\n  exports {{\n{columns}\n    bigint file_id "preview.csv"\n{columns}\n  }}\n```\n'),
            ("a short diagram", "```mermaid\nflowchart LR\n  job[export_id] --> file[preview.csv: order_id, bucket_id]\n```\n"),
            ("JSON", '~~~json\n{"order_id": 1, "export_id": 7, "files": ["full.csv", "preview.csv"]}\n~~~\n'),
            ("folders", "````\nbucket_id/\n```\n  export_id/\n    preview.csv\n````\n"),
        ):
            for design in (block + row, row + "\n" + block):
                with self.subTest(what, first=design[:1]):
                    [preview] = self.listed(design, patch=patch)
                    self.assertEqual((preview["text"], len(preview["more"])), ("| `preview.csv` | first tab |", 1))
            with self.subTest(what, alone=True):
                self.assertIn("preview.csv", self.listed(block, patch=patch)[0]["text"], "a piece is better than nothing")

    def test_a_long_sentence_about_the_change_comes_before_a_short_remark(self):
        long = "When a person opens the preview of an export, the page takes the first rows from `preview.csv`, " + "and it asks again every ten seconds until the job has written them, " * 4
        for design in (f"{long}\n\nNobody deletes `preview.csv` before 30 days.\n", f"- `preview.csv`\n\n{long}\n", f"### preview.csv\n\n{long}\n"):
            with self.subTest(design[:20]):
                self.assertIn("When a person opens the preview", self.listed(design)[0]["text"])

    def test_a_name_alone_is_no_sentence(self):
        for design in ("### preview.csv\n\n最初の行だけを持つ `preview.csv` は画面が使う。\n", "- `preview.csv`\n\n| ファイル | 用途 |\n|---|---|\n| `preview.csv` | 最初の画面 |\n"):
            with self.subTest(design[:20]):
                self.assertRegex(self.listed(design)[0]["text"], "画面")

    def test_the_order_of_the_names_counts_every_sentence(self):
        """An example in a block of code has many names of the change around it. That does not make it more important than a file with a sentence of its own."""
        names = ("order_id", "export_id", "owner_id", "bucket_id")
        patch = "@@ -0,0 +1 @@\n+func LoadPreview(" + ", ".join(names) + ' string) { return open("full.csv") }'
        columns = "\n".join(f'    "{name}": "the number of the {name}",' for name in names)
        block = "```json\n{\n" + columns + '\n    "file": "%s",\n' + columns + "\n}\n```\n"
        design = f"{block % 'sample.csv'}\nThe preview of an export reads `preview.csv`.\n\n{block.replace('the number', 'the preview') % 'preview.csv'}"
        self.assertEqual([(n["name"], n["text"][:20]) for n in self.listed(design, patch=patch)][0], ("preview.csv", "The preview of an ex"))

    def test_a_sentence_in_another_language_counts_more_than_a_path(self):
        design = "保存先は `gs://exports/{id}/preview.csv` とする。\n\n`preview.csv` はプレビュータブが使う。\n"
        [preview] = self.listed(design)
        self.assertEqual([preview["text"], *(m["text"] for m in preview["more"])], ["`preview.csv` はプレビュータブが使う。", "保存先は `gs://exports/{id}/preview.csv` とする。"])

    def test_a_name_comes_with_up_to_three_sentences(self):
        """Which one tells most about a file is a guess, above all in another language than the code."""
        parts = [f"Part {n} has `preview.csv`." for n in range(1, 6)]
        design = "\n\n".join([*parts, parts[0], "To load a preview, the service opens `preview.csv`. The job writes `preview.csv`."])
        [preview] = spec_pack.build(ingest(design, slice_data={"prs": [], "logic_files": [{"filename": "svc/order_preview.go", "patch": self.PATCH}]})).pack["names_not_in_diff"]
        self.assertEqual([preview["text"], *(m["text"] for m in preview["more"])], ["To load a preview, the service opens `preview.csv`.", *parts[:2]])
        self.assertEqual([m["src"] for m in preview["more"]], ["inline:1#L1", "inline:1#L3"])

    def test_a_name_that_the_code_builds_is_in_the_diff(self):
        design = "The job writes `users_error.csv`, `users.csv` and `terror.csv`."
        for code in ('fmt.Sprintf("%s_error.csv", name)', 'f"{name}_error.csv"', 'name + "_error.csv"', "`${name}_error.csv`"):
            with self.subTest(code):
                self.assertEqual([n["name"] for n in self.listed(design, patch=f"@@ -0,0 +1,1 @@\n+open({code})")], ["users.csv", "terror.csv"])
        for code in ('f"{name}.csv"', '"error.csv"'):
            with self.subTest(code):
                self.assertEqual(len(self.listed(design, patch=f"@@ -0,0 +1,1 @@\n+open({code})")), 3)

    def test_a_sentence_may_start_with_a_name(self):
        for text in ("The customer sends `full.csv`. `preview.csv` has 100 rows. `full.csv` stays.", "All is kept. `preview.csv` has 100 rows."):
            self.assertEqual(self.listed(text)[0]["text"], "`preview.csv` has 100 rows.")
        self.assertEqual(self.listed("It reads a short file, e.g. `preview.csv`.")[0]["text"], "It reads a short file, e.g. `preview.csv`.")

    def test_a_very_long_sentence_is_cut_on_both_sides(self):
        text = self.listed("word " * 200 + "reads preview.csv " + "word " * 200)[0]["text"]
        self.assertRegex(text, r"^….{150,170}reads preview\.csv.{140,160}…$")

    def test_the_description_of_the_pull_request_is_not_the_design(self):
        self.assertEqual(self.names("The preview is fast", body="Reads preview.csv"), [])

    def test_a_file_is_not_for_a_change_because_of_a_word_that_every_code_has(self):
        for title, path, context, names, wanted in (
            ("Remind of an invoice", "src/invoice/invoice.service.ts", "export class InvoiceService {", "export service_list class invoice", ["invoice.csv"]),
            ("Fix login", "cmd/main.go", "func main() {", "main func_list login", ["login.csv"]),
            ("Fix login", "app/api/user_service.py", "class UserService:", "api_keys users user", ["user.csv"]),
            ("Add new button", "web/src/pages/index.tsx", "export default function Page() {", "export report_new index page web", []),
            ("Export of all orders", "src/export/index.ts", "export class ExportJob {", "export class all jobs orders", ["export.csv", "orders.csv"]),
            ("Check each order", "src/order.ts", "export class Order {", "check each order", ["order.csv"]),
        ):
            with self.subTest(title):
                change = {"prs": [{"id": "svc#7", "title": title}], "logic_files": [{"filename": path, "patch": f'@@ -1,2 +1,3 @@ {context}\n+read("a.json")'}]}
                rows = [{"kind": "file", "name": f"{name}.csv"} for name in names.split()]
                self.assertEqual([n["name"] for n in si.files_for_the_change(si.Change(change), rows)], wanted)

    def test_without_a_change_there_is_nothing_to_compare(self):
        self.assertEqual(ingest("The preview reads preview.csv")["names_not_in_diff"], [])

    def test_a_huge_document_is_read_quickly(self):
        began = time.process_time()
        text = "```\n" + "\n".join(f'{{"file": "part-{n}.csv", "text": "a.b.c-{n}_{n}"}}' for n in range(20000)) + "\n```\n" + "a-" * 200000 + "\n" + "a." * 200000
        self.assertEqual(len(self.listed(text)), 20000)
        self.assertLess(time.process_time() - began, 8)  # 2.5 on a laptop, and twice that on a slow machine of the CI

    def test_a_long_document_is_compared_quickly_with_a_large_change(self):
        """Each name of the document is looked up, and not compared with all names of the change."""
        lines = "\n".join(f"+    order_field_{n} = load_value_{n}(row)" for n in range(5000))
        change = si.Change({"prs": [{"title": "Export orders"}], "logic_files": [{"filename": "src/export.py", "patch": f"@@ -0,0 +1,5001 @@\n+created_at = now()\n{lines}"}]})
        text = "\n".join(f"The column other_field_{n} has the name of buyer_{n}_name." for n in range(5000))
        began = time.process_time()
        self.assertEqual(change.names_in(f"{text}\norder_field_7 and order_field_7, created_at"), {"order_field_7": 2})
        self.assertLess(time.process_time() - began, 1)


class LimitsInProseTests(unittest.TestCase):
    def limits(self, *texts, **more):
        return [limit["text"] for limit in ingest(*texts, **more)["limits_in_prose"]]

    def test_a_limit_that_no_requirement_states_is_listed(self):
        design = "# Upload\n\nThe worker checks the file. The file may be as large as 2 GB. It is deleted later.\n\n## Notes\n- 変換は30秒以内に終わる。\n"
        self.assertEqual(self.limits(design), ["[Upload] The file may be as large as 2 GB.", "[Notes] 変換は30秒以内に終わる。"])

    def test_the_length_of_a_field_is_no_limit_of_the_work(self):
        table = "# Upload\n\n| Field | Note |\n|---|---|\n| Name | 255 characters |\n| Code | 10桁の数字 |\n| Label | tối đa 20 ký tự |\n| File | 2 GB, its name has 80 characters |\n"
        self.assertEqual(self.limits(table), ["[Upload] | File | 2 GB, its name has 80 characters |"])

    def test_a_limit_is_found_in_every_way_to_write_it(self):
        for text in (
            "The gateway has a 25-second timeout.", "A 2-GB file must work.", "A call takes 10-20 seconds.", "A customer sends up to 10 million rows.", "An export has 500K rows.",
            "Up to 2 gigabytes per file.", "Exports are kept for 1 week.", "At most 100 users work at the same time.", "A survey has 2 million answers.",
            "ファイルは最大２ＧＢです。", "件数は最大10万件です。", "件数は最大100,000件です。", "タイムアウトは２５秒です。", "保存期間は1週間です。", "保存期間は30日です。",
            "File có tới 10 triệu dòng.", "Mỗi lần tải khoảng 500 nghìn bản ghi.", "Giữ file trong 1 tuần.",
        ):
            with self.subTest(text):
                self.assertEqual(self.limits(text), [text])

    def test_a_number_in_a_name_a_date_or_an_order_is_no_limit(self):
        for text in (
            "The worker lists the S3 files of the tenant.", "OAuth2 requests use the token.", "See the V2 requests of the client.", "The PAY-7 files are in the bucket.",
            "第1回レビューで決めた。", "2行目はヘッダーです。", "1回目の指摘を直す。", "23日までに直す。", "12月23日に直す。", "Họp ngày 23 tháng 12 năm 2026.",
        ):
            with self.subTest(text):
                self.assertEqual(self.limits(text), [])

    def test_how_long_the_work_takes_comes_last(self):
        """It is no limit of the code. But "ETA: 3 days" can also be about a parcel, so it is not left out."""
        change = {"prs": [{"id": "svc#7", "title": "Mail the report"}]}
        plan = "- Report page: 5h (API: 3h, test: 2h)\n- Mail job : 3.5h\n- Label: 1,5 hours\n- ETA: 10h"
        for text, lines in (
            *((one, [one]) for one in ("ETA: 10h", "ETA: ~30 mins", "Estimate: 3 days", "Estimated time: 3 days, with the mail", "Total effort: 2 weeks", "見積：3日", "合計工数: 2日", "Ước tính: 4 giờ")),
            (plan, ["Report page: 5h (API: 3h, test: 2h)", "Mail job : 3.5h", "ETA: 10h", "Label: 1,5 hours"]),
        ):
            with self.subTest(text):
                first, *last = self.limits(f"{text}\n\nLogs stay 30 days.", slice_data=change)
                self.assertEqual((first, sorted(last)), ("Logs stay 30 days.", sorted(lines)))

    def test_a_limit_next_to_an_estimate_is_a_limit(self):
        for text in (
            "- Batch timeout: 30 minutes\n- Job time limit: 2h\n- Retention: 30 days", "The ETA is updated every 2 hours.", "An estimate expires after 30 days.", "The estimated delivery time of an order is at most 5 days.",
            "見積書の有効期限は30日です。", "Estimated time of the batch: 2 hours", "Estimated upload: 2 GB per user", "バッチ処理の見積時間は2時間です。", "Thời gian chạy ước tính là 2 giờ.", "- Access token: 1h\n- Refresh token: 24h",
            "- Exports: 30 days\n- Links: 7 days", "- Batch timeout: 1 minute\n- Job time limit: 2h",
        ):
            with self.subTest(text):
                lines = [line.removeprefix("- ") for line in text.splitlines()]
                self.assertEqual(self.limits(f"- ETA: 3 days\n{text}" if text[0] == "-" else f"ETA: 3 days\n\n{text}"), [*lines, "ETA: 3 days"])
        self.assertEqual(self.limits("ETA: 10h. Links work for 7 days."), ["Links work for 7 days.", "ETA: 10h."])
        self.assertEqual(self.limits("- Access token: 1h\n- Refresh token: 24h"), ["Access token: 1h", "Refresh token: 24h"], "nobody says what they add up to")

    def test_a_size_a_time_a_large_number_and_the_others_take_turns(self):
        """How much there is and how long it may take are two questions. Many answers to one of them must not push out those to the other."""
        change = {"prs": [{"id": "svc#7", "title": "Load the preview of phase files"}]}
        small = [f"The preview of phase {n} files comes later." for n in range(2, 6)] + ["In 2026 files get a preview."]
        size, time, *large = "An upload has up to 2 GB in 3 files.", "It stops after 25 seconds.", "A sheet has 100,000 rows.", "A survey has 2 million answers."
        limits = self.limits("\n\n".join([*small, "An order over 1,000,000 VND is checked.", *large, time, size]), slice_data=change)
        self.assertEqual(limits, [size, time, large[0], small[0], large[1], *small[1:], "An order over 1,000,000 VND is checked."])

    def test_none_at_all_is_no_limit(self):
        self.assertEqual(self.limits("When there are 0 rows, the list is empty.\n\n0件の場合は空の一覧を表示する。\n\nIt takes 0.5 seconds."), ["It takes 0.5 seconds."])

    def test_the_contract_does_not_grow_with_every_number(self):
        self.assertEqual(len(self.limits("\n\n".join(f"Part {n} has {n} files." for n in range(1, 400)))), 120)

    def test_the_description_of_the_pull_request_does_not_count(self):
        self.assertEqual(self.limits(slice_data={"prs": [{"id": "svc#7", "url": "u", "title": "t", "body": "Files up to 2 GB."}]}), [])

    def test_the_limit_that_is_closest_to_the_change_comes_first(self):
        change = {"prs": [{"id": "svc#7", "title": "Load the preview"}]}
        self.assertEqual(self.limits("Logs stay 30 days.\n\nThe preview has 100 rows.", slice_data=change), ["The preview has 100 rows.", "Logs stay 30 days."])


class PagesAroundThePullRequestTests(unittest.TestCase):
    """A page that nobody linked may be old or about something else. It may also be the only design there is."""

    CHANGE = {
        "prs": [{"id": "shop#5", "title": "Read the preview rows of the export"}],
        "logic_files": [{"filename": "preview/query.go", "patch": '@@ -1,2 +1,3 @@ func QueryPreviewRows()\n package preview\n+const rowSource = "converted.csv"'}],
    }
    DESIGN = (
        "## Files\n\n| File | Written by | Used by | Size |\n|---|---|---|---|\n"
        "| `converted.csv` | export job | aggregation, merge | 2 GB or more |\n"
        "| `preview.csv` | export job | preview tab | 1 MB, at most 1000 rows |\n"
    )

    def read(self, *pages, own=(), relevance=55):
        """The contract of a pull request with some given documents, and pages with a relevance."""
        with tempfile.TemporaryDirectory() as tmp:
            listed = []
            for n, text in enumerate(pages, 1):
                path = Path(tmp) / f"{n}.json"
                path.write_text(json.dumps({"id": str(n), "title": f"Page {n}", "markdown": text}), encoding="utf-8")
                listed.append({"page_id": str(n), "relevance_score": relevance, "fetched": True, "cached_path": str(path)})
            return si.ingest_specs(
                spec_id="t", doc_paths=[], inline_texts=list(own), slice_data=self.CHANGE, rules=RULES, discover_external=False,
                investigation_data={"confluence_pages": listed},
            )

    def test_the_names_and_limits_of_a_page_that_was_found_count(self):
        for relevance, mark in ((55, {"from": "background"}), (85, {"from": "background"}), (100, {})):
            with self.subTest(relevance=relevance):
                p = self.read(self.DESIGN, relevance=relevance)
                original, preview = (
                    {"text": f"[Files] {row}", "source_ref": place, **mark}
                    for row, place in zip(self.DESIGN.splitlines()[4:], ("confluence:1#L7", "confluence:1#L8"))
                )
                self.assertEqual(p["names_not_in_diff"], [{"name": "preview.csv", "kind": "file", **preview}])
                self.assertEqual(p["limits_in_prose"], [preview, original])

    def test_only_what_has_to_do_with_the_change_counts(self):
        text = "The billing job writes `billing.csv` for the accounts.\n\nThe mail server keeps logs for 30 days.\n"
        found, linked = self.read(text), self.read(text, relevance=100)
        self.assertEqual((found["names_not_in_diff"], found["limits_in_prose"]), ([], []))
        self.assertEqual((len(linked["names_not_in_diff"]), len(linked["limits_in_prose"])), (1, 1))

    def test_a_page_about_the_code_counts_as_a_whole(self):
        """A sentence in another language than the code has no word in common with it. The names of columns and functions are the same."""
        code = '@@ -1,2 +1,4 @@ func SearchOrderPreview()\n package preview\n+const source = "converted.csv" // order_id, bucket_file_id'
        change = {**self.CHANGE, "logic_files": [{"filename": "preview/query.go", "patch": code}]}
        limit = "アップロードの上限は 2 GB とする。"
        for names, wanted in (
            ("`searchOrderPreview`、`order_id`、`bucketFileId`", [{"text": f"[Page 1] {limit}", "source_ref": "confluence:1#L5", "from": "background"}]),
            ("`searchOrderPreview`、`order_id`、`user_id`", []),
            ("GitHub、BigQuery、GraphQL", []),
        ):
            with self.subTest(names=names), mock.patch.object(self, "CHANGE", change):
                self.assertEqual(self.read(f"{names} を使う。\n\n{limit}\n")["limits_in_prose"], wanted)

    def test_a_short_japanese_word_says_what_a_change_is_about(self):
        with mock.patch.object(self, "CHANGE", {"prs": [{"id": "shop#5", "title": "返金の一覧"}], "logic_files": []}):
            p = self.read("返金は最大 500,000 件です。\n\n在庫は最大 2 GB です。\n")
        self.assertEqual([n["text"] for n in p["limits_in_prose"]], ["[Page 1] 返金は最大 500,000 件です。"])

    def test_what_the_ticket_says_too_is_not_from_a_found_page(self):
        said = "# Page 1\n\nThe preview has at most 1000 rows."
        (limit,) = self.read(said, own=[said])["limits_in_prose"]
        self.assertEqual((limit["source_ref"], "from" in limit), ("inline:1#L3", False))

    def test_the_title_says_more_about_a_change_than_its_code(self):
        """The code of a large change has some words of almost every sentence."""
        code = '@@ -0,0 +1,3 @@\n+func load() {\n+\tjob.saves(accounts, totals)\n+\topen("full.csv")'
        change = {**self.CHANGE, "logic_files": [{"filename": "svc/query.go", "patch": code}]}
        design = "The daily job saves accounts, invoices and totals for the auditors in `audit.csv`.\n\nThe preview reads `small.csv`.\n"
        with mock.patch.object(self, "CHANGE", change):
            for own, pages, names in (([design], (), ["small.csv", "audit.csv"]), ((), [design], ["small.csv"])):
                with self.subTest(own=bool(own)):
                    self.assertEqual([n["name"] for n in self.read(*pages, own=own)["names_not_in_diff"]], names)

    def test_words_that_every_code_has_do_not_tell_what_a_change_is_about(self):
        code = (
            "@@ -10,2 +10,7 @@ export class InvoiceService {\n+  public async remind(id: string): Promise<void> {\n+    const message = new Message(invoice.status, total);\n"
            "+    await this.repo.update(id, { date: new Date() });\n+    return message;\n+  }"
        )
        title = "SHOP-12 Add a new mail after all 100 reminders of an unpaid invoice (データの追加)"
        change = {"prs": [{"id": "shop#5", "title": title}], "logic_files": [{"filename": "src/pages/invoice.service.ts", "patch": code}]}
        about_it = "An unpaid invoice is sent again after 30 days."
        page = (
            "A new `stock_update.csv` arrives each 15 minutes.\n\nThe export service must return within 300 seconds.\n\nThe status page of a class reads `status.json`.\n\n"
            "A public message has 4 KB.\n\nThe total of a shelf is at most 100,000 items.\n\nAfter 30 days, all logs are deleted.\n\nSHOP-3 stays open for 14 days.\n\n"
            f"At most 100 users work at the same time.\n\nデータの追加は1日1回です。\n\n{about_it}\n"
        )
        with mock.patch.object(self, "CHANGE", change):
            p = self.read(page)
        self.assertEqual(([n["text"] for n in p["limits_in_prose"]], p["names_not_in_diff"]), ([f"[Page 1] {about_it}"], []))

    def test_columns_that_every_table_has_do_not_make_a_page_a_design(self):
        code = "@@ -0,0 +1,4 @@\n+CREATE TABLE refund (user_id BIGINT, created_at TIMESTAMP, updated_at TIMESTAMP,\n+  deleted_at TIMESTAMP, created_by BIGINT, updated_by BIGINT, amount_minor BIGINT);"
        change = {"prs": [{"id": "shop#5", "title": "Store each refund"}], "logic_files": [{"filename": "db/0042.sql", "patch": code}]}
        page = "| Column |\n|---|\n| `user_id` |\n| `created_at` |\n| `updated_at` |\n| `deleted_at` |\n| `created_by` |\n| `updated_by` |\n| `amount_minor` |\n\n在庫は `stock.csv` で、最大 2 GB です。\n"
        with mock.patch.object(self, "CHANGE", change):
            p = self.read(page)
        self.assertEqual((p["limits_in_prose"], p["names_not_in_diff"]), ([], []))

    def test_names_and_limits_come_in_the_order_of_what_they_have_to_do_with_the_change(self):
        """A given workbook has all screens of a product. One found page can say more about this change."""
        def files(topic, about):
            return "\n\n".join(f"{about} {n} reads `{topic}-{n}.csv` of up to {n} GB." for n in range(1, 21))

        for own, found, first in (("The preview of part", "The preview of part", "own"), ("The mail of part", "The preview of part", "background")):
            with self.subTest(own):
                contract = self.read(files("other", found), own=[files("own", own)])
                pack, limits = spec_pack.build(contract).pack, spec_pack.limits(contract)
                self.assertEqual({n.get("from", "own") for n in (*pack["names_not_in_diff"], *limits["limits_in_prose"])}, {first})
                self.assertEqual((pack["omitted"], limits["limits_in_prose_omitted"]), ({"names_not_in_diff": 28}, 28))

    def test_a_found_page_does_not_push_the_small_limits_of_the_ticket_out(self):
        ticket = "A link works for 7 days.\n\nThe preview has 100 rows.\n\nThe mail names 3 files.\n"
        page = "\n\n".join(f"The preview server {n} keeps {n} GB of rows." for n in range(1, 11))
        rows = spec_pack.limits(self.read(page, own=[ticket]))["limits_in_prose"]
        self.assertEqual([n.get("from", "own") for n in rows], [*["background", "own"] * 3, *["background"] * 6])

    def test_a_page_about_the_code_comes_before_one_that_shares_a_word(self):
        """The first place tells whether the author is asked about a file. A page about something else must not take that from the design."""
        code = '@@ -1,2 +1,4 @@ func SearchOrderPreview()\n package preview\n+const source = "converted.csv" // order_id, bucket_file_id'
        change = {**self.CHANGE, "logic_files": [{"filename": "preview/query.go", "patch": code}]}
        design = "`searchOrderPreview` finds the `order_id` and its `bucket_file_id`.\n\nThe tab with the first rows, which is fast also for a large order, takes `preview.csv`.\n"
        with mock.patch.object(self, "CHANGE", change):
            (named,) = self.read("The preview of the preview rows: `preview.csv`.\n", design)["names_not_in_diff"]
        self.assertEqual([named["source_ref"], *(more["source_ref"] for more in named["more"])], ["confluence:2#L5", "confluence:1#L3"])

    def test_what_a_document_of_the_pull_request_names_too_is_no_background(self):
        p = self.read("The preview rows of the export are in `preview.csv`.", own=["Nobody deletes `preview.csv`."])
        self.assertEqual(p["names_not_in_diff"], [{
            "name": "preview.csv", "kind": "file", "text": "Nobody deletes `preview.csv`.", "source_ref": "inline:1#L1",
            "more": [{"text": "[Page 1] The preview rows of the export are in `preview.csv`.", "source_ref": "confluence:1#L3", "from": "background"}],
        }])


class PrBodyIsNotTheSpecTests(unittest.TestCase):
    """The PR author often pastes or renumbers the criteria. The ticket stays the source of truth."""

    CRITERIA = "## Acceptance Criteria\n\n- AC-1: Payments above 500 USD are rejected\n- AC-2: Every refund has a receipt\n"

    def ingest_with_body(self, body):
        return ingest(self.CRITERIA, slice_data={"prs": [{"id": "svc#7", "url": "u", "title": "t", "body": body}]})

    def test_pasted_criteria_keep_the_ticket_as_their_source(self):
        p = self.ingest_with_body(self.CRITERIA.replace("AC-2: Every refund has a receipt", "AC-2: Refunds work"))
        self.assertEqual([(r["id"], r["source_ref"].split("#")[0]) for r in p["requirements"]][:2], [("AC-1", "inline:1"), ("AC-2", "inline:1")])

    def test_the_kit_does_not_use_a_number_that_a_document_has(self):
        p = ingest("## Requirements\n- REQ-1: The ticket shows 100 rows\n", "## Requirements\n- The page keeps a file for a month\n")
        self.assertEqual([r["id"] for r in p["requirements"]], ["REQ-1", "REQ-02"])

    def test_the_ticket_keeps_its_own_ids(self):
        p = self.ingest_with_body("- AC-1: Payments above 900 USD are rejected\n")
        by_id = {r["id"]: r["statement"] for r in p["requirements"]}
        self.assertIn("500 USD", by_id["AC-1"])
        self.assertTrue(any("900 USD" in s for i, s in by_id.items() if i != "AC-1"))


class SpreadsheetTests(unittest.TestCase):
    MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)

    def workbook(self, rows, *, merge="", shared=()):
        """Save an .xlsx with one sheet. A cell is a text, or a number: the index of an entry in `shared` (raw XML)."""
        def cell(value, ref):
            if isinstance(value, int):
                return f'<c r="{ref}" t="s"><v>{value}</v></c>'
            return f'<c r="{ref}" t="inlineStr"><is><t>{value}</t></is></c>'

        body = "".join(
            f'<row r="{r}">' + "".join(cell(v, f"{chr(65 + c)}{r}") for c, v in enumerate(row) if v != "") + "</row>"
            for r, row in enumerate(rows, start=1)
        )
        merged = f'<mergeCells><mergeCell ref="{merge}"/></mergeCells>' if merge else ""
        rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        path = self.tmp / "spec.xlsx"
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("xl/workbook.xml", f'<workbook xmlns="{self.MAIN}" xmlns:r="{rel}"><sheets><sheet name="Items" sheetId="1" r:id="r1"/></sheets></workbook>')
            zf.writestr("xl/_rels/workbook.xml.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Target="worksheets/sheet1.xml"/></Relationships>')
            zf.writestr("xl/sharedStrings.xml", f'<sst xmlns="{self.MAIN}">{"".join(f"<si>{s}</si>" for s in shared)}</sst>')
            zf.writestr("xl/worksheets/sheet1.xml", f'<worksheet xmlns="{self.MAIN}"><sheetData>{body}</sheetData>{merged}</worksheet>')
        return path

    def test_furigana_is_not_part_of_the_text(self):
        invoice = '<t>請求書番号</t><rPh sb="0" eb="5"><t>セイキュウショバンゴウ</t></rPh>'
        p = ingest(doc_paths=[self.workbook([["項目名", "必須", "備考"], [0, "○", "10桁の数字のみ"]], shared=[invoice])])
        self.assertEqual([m["screen_item"] for m in p["field_mappings"]], ["請求書番号"])

    def test_the_header_is_found_below_a_title(self):
        header, row = ["No", "Item", "Required", "Note"], ["1", "Name", "yes", "shown on the invoice"]
        for name, title, merge in (("merged", ["Validation"], "A1:D1"), ("whole row", ["Validation"], "A1:XFD1"), ("words", ["Screen item", "note about the required field"], "")):
            with self.subTest(name):
                p = ingest(doc_paths=[self.workbook([title, header, row], merge=merge)])
                self.assertEqual([m["screen_item"] for m in p["field_mappings"]], ["Name"])

    def test_the_header_is_found_above_wordy_rows(self):
        rows = [["ID", "Requirement"], ["AC-1", "Refunds"], ["the error status", "a required field", "the endpoint returns a message"]]
        p = ingest(doc_paths=[self.workbook(rows)])
        self.assertIn("AC-1", [r["id"] for r in p["requirements"]])

    def test_the_header_of_a_csv_is_found_below_a_title(self):
        path = self.tmp / "spec.csv"
        path.write_text("Payment screen,,\nItem,Required,Note\nName,yes,shown on the invoice\n", encoding="utf-8")
        self.assertEqual([m["screen_item"] for m in ingest(doc_paths=[path])["field_mappings"]], ["Name"])

    def test_names_and_limits_are_read_with_their_row(self):
        rows = [["File", "Contents", "Size"], ["preview.csv", "the first 100 rows", ""], ["original.csv", "the file of the customer", "2 GB"]]
        csv_file = self.tmp / "files.csv"
        csv_file.write_text("\n".join(",".join(row) for row in rows), encoding="utf-8")
        change = {"prs": [{"id": "shop#5", "title": "t"}], "logic_files": [{"filename": "svc/reader.go", "patch": '@@ -0,0 +1 @@\n+open("original.csv")'}]}
        for path, place in ((self.workbook(rows), "xlsx:spec.xlsx:Items!R"), (csv_file, "csv:files.csv!R")):
            with self.subTest(path.name):
                p = ingest(doc_paths=[path], slice_data=change)
                heading = "[Items] " if path.suffix == ".xlsx" else ""
                self.assertEqual(p["names_not_in_diff"], [{"name": "preview.csv", "kind": "file", "text": f"{heading}preview.csv — the first 100 rows", "source_ref": f"{place}2"}])
                self.assertEqual({(n["text"], n["source_ref"]) for n in p["limits_in_prose"]}, {
                    (f"{heading}preview.csv — the first 100 rows", f"{place}2"), (f"{heading}original.csv — the file of the customer — 2 GB", f"{place}3"),
                })

    def test_a_merged_cell_states_its_limit_once(self):
        rows = [["Files up to 2 GB", "Name", "Note"], ["", "preview", "small"], ["", "original", "as sent"]]
        self.assertEqual([n["source_ref"] for n in ingest(doc_paths=[self.workbook(rows, merge="A1:A3")])["limits_in_prose"]], ["xlsx:spec.xlsx:Items!R1"])

    def test_the_name_of_a_design_counts_and_not_that_of_its_folder(self):
        for name, is_design in (("figma-items.json", True), ("checkout/Figma-items.json", True), ("figma-export/orders.json", False), ("figma/comments.json", False), ("a/figma_comments.json", True)):
            data = {"comments": []} if "comments" in name else {"items": [{"label": "Pay now"}]}
            with self.subTest(name):
                self.assertEqual(si._shows_a_design(name, data), is_design)

    def test_a_file_without_requirements_is_reported(self):
        csv_file, broken, unknown = self.tmp / "list.csv", self.tmp / "broken.xlsx", self.tmp / "unknown.json"
        csv_file.write_text("Name,Age\nBo,7\n", encoding="utf-8")
        with zipfile.ZipFile(broken, "w") as zf:
            zf.writestr("readme.txt", "not a workbook")
        unknown.write_text('{"hello": "world"}', encoding="utf-8")
        for path in (self.workbook([["Name", "Age"], ["Bo", "7"]]), csv_file, broken, unknown):
            with self.subTest(path.name):
                p = ingest(doc_paths=[path])
                self.assertEqual(p["summary"]["sources_parsed"], 0)
                self.assertTrue(any(path.name in w for w in rk.spec_warnings(p)), p)


class VisibleTextTests(unittest.TestCase):
    """What GitHub shows of a text with HTML comments. Each case was checked with its Markdown renderer."""

    def test_only_what_github_hides_is_removed(self) -> None:
        for source, shown in (
            ("a <!-- b\nc --> d", "a \n d"),
            ("<!-- a --> AC1 <!-- b --> AC2", " AC1  AC2"),
            ("Text\n<!-- a\n\n- AC1: b", "Text\n\n\n"),
            ("- one\n- <!-- a\n\n- AC1: b", "- one\n- \n\n"),
            ("> <!-- a\n\nAC1: b", "> \n\n"),
            ("1. <!-- a\n\nAC1: b", "1. \n\n"),
            ("<!--> AC1", " AC1"),
            ("`a <!-- b --> c", "`a  c"),
            ("a <!-- `b --> c` d", "a  c` d"),
            ("`a\n\n<!-- b -->`c", "`a\n\n`c"),
            ("total\U000e0041\U000e0042 1", "total 1"),
        ):
            self.assertEqual(rk.strip_html_comments(source), shown, source)
        for source in (
            "Text <!-- a\n\nAC1: b\n\nc --> d",
            "Text <!-- a\n\nAC1: b",
            "```\n<!-- a\n```\n\nAC1: b",
            "~~~html\n<!-- a -->\n~~~\n\nAC1: b",
            "    <!-- a\n\nAC1: b",
            "Use `<!--` here.\n\nAC1: b",
            "Use `<!--` to begin and `-->` to end.",
            "Use ``a ` <!-- b --> c`` and `<!-- d -->`.",
        ):
            self.assertEqual(rk.strip_html_comments(source), source)

    def test_a_hostile_text_takes_no_time(self) -> None:
        for source in ("<!--" * 16_000, "a <!--" * 11_000 + "\n\n-->", "```\n<!--" * 8_000, "\n<!--" * 13_000, "- " * 32_000, "- <!-- a\n\n" * 6_000, "a`" * 32_000, " ".join("`" * n for n in range(1, 900)), "`a``b" * 13_000):
            started = time.process_time()
            rk.strip_html_comments(source)
            self.assertLess(time.process_time() - started, 0.5, source[:12])


if __name__ == "__main__":
    unittest.main()
