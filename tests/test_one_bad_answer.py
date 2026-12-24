#!/usr/bin/env python3
"""An answer in a form that nobody expects costs the document that it is about: never the others, and never the review."""

from __future__ import annotations

import json
import os
import unittest
from typing import Any, Dict, List
from unittest import mock

from pipeline_support import a_reader_that_fails
from test_ticket_flow import SITE, TicketTestCase, page_url, ticket_url

from core import context_investigator as ci, rk_common as rk  # noqa: E402  (pipeline_support puts the repo on sys.path)

FIGMA_KEY = "AbCdEf1234567890AbCdEf"


def nested(levels: int = 3000) -> Dict[str, Any]:
    """A text of Atlassian's editor with quotes inside of each other. No program can read so many of them."""
    part: Dict[str, Any] = {"type": "paragraph", "content": [{"type": "text", "text": "x"}]}
    for _ in range(levels):
        part = {"type": "blockquote", "content": [part]}
    return {"type": "doc", "content": [part]}


class OneBadAnswerTests(TicketTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.twg.add_issue("PAY-7", "Limit payments", f"See {ticket_url('PAY-8')} and {page_url(900)} and {page_url(901)}")
        self.twg.add_issue("PAY-8", "Mails", "One mail for each order.")
        self.twg.add_page("900", "Orders", "The order.")
        self.twg.add_page("901", "Rules", "The rules.")
        self.all = ["Jira PAY-7: Limit payments", "Jira PAY-8: Mails", "Orders (900)", "Rules (901)"]

    def review_with(self, command: str = "", answer: Any = None, about: str = "") -> None:
        """`twg` gives this answer to a command, or only to the one that has `about` among its words."""
        real = self.twg.run

        def run(args: List[str], **more: Any) -> Any:
            return (answer, None) if command and command in " ".join(args) and (not about or about in args) else real(args, **more)

        with mock.patch.object(self.twg, "run", run):
            self.review(title="PAY-7 Limit payments", twg=True)

    def all_unread(self) -> Dict[str, str]:
        return {**self.unread(), **self.unread_around()}

    def test_a_ticket_or_a_page_that_nobody_can_read_is_named_and_the_others_are_read(self) -> None:
        ticket = {"data": [{"key": "PAY-8", "fields": {"summary": "Mails", "description": nested()}}]}
        page = {"data": {"id": "900", "title": "Orders", "body": {"atlas_doc_format": {"value": nested()}}}}
        for command, about, answer, name, title in (("workitem get", "PAY-8", ticket, ticket_url("PAY-8"), self.all[1]), ("content get", "900", page, page_url(900), self.all[2])):
            with self.subTest(name):
                self.review_with(command, answer, about)
                self.assertEqual(sorted(self.texts()), [other for other in self.all if other != title])
                self.assertIn("it cannot be read here (RecursionError", self.all_unread()[name])

    def test_a_document_that_breaks_when_the_spec_is_made_is_named_by_its_address(self) -> None:
        for reader, number, name, title in (("ticket_to_markdown", "8", ticket_url("PAY-8"), self.all[1]), ("page_to_markdown", "900", page_url(900), self.all[2])):
            with self.subTest(reader), a_reader_that_fails(reader, number):
                self.review_with()
                self.assertEqual(sorted(self.texts()), [other for other in self.all if other != title])
                self.assertIn("nobody expected that", self.all_unread()[name])
                self.assertFalse([s["ref"] for s in self.contract()["sources"] if "json#" in s["ref"]], "each is in a file of its own")

    def test_an_answer_that_is_too_deep_for_any_program(self) -> None:
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE, "space_key": "PAY"}})
        self.twg.add_issue("PAY-7", "Limit payments on SCR-012", f"See {ticket_url('PAY-8')} and {page_url(900)} and {page_url(901)}")
        self.all[0] += " on SCR-012"
        deep: Dict[str, Any] = {}
        for _ in range(3000):
            deep = {"data": deep}
        for command, about, lost, unread in (
            ("workitem get", "PAY-8", 1, ticket_url("PAY-8")), ("content get", "900", 2, page_url(900)), ("comments list", "900", None, "comments on Orders"), ("search query", "", None, "pages about SCR-012"),
            ("rovo search", "", None, "pages about PAY-7"), ("confluence tree", "", None, f"pages below {page_url(900)}"),
        ):
            with self.subTest(command):
                self.review_with(command, deep, about)
                self.assertEqual(sorted(self.texts()), [title for n, title in enumerate(self.all) if n != lost])
                self.assertIn(unread, self.all_unread())

    def test_one_wrong_key_does_not_cost_the_tickets_that_were_asked_for_with_it(self) -> None:
        """An old `twg` gives up at the first key that is no ticket."""
        self.twg.add_issue("PAY-7", "Limit payments", f"See {ticket_url('PAY-8')}, PAY-404 and {page_url(900)}")
        real = self.twg.run

        def run(args: List[str], **more: Any) -> Any:
            keys = [word for word in args if word.startswith("PAY-")]
            return (None, "PAY-404 does not exist") if args[:3] == ["jira", "workitem", "get"] and "PAY-404" in keys else real(args, **more)

        with mock.patch.object(self.twg, "run", run):
            self.review(title="PAY-7 Limit payments", twg=True)
        self.assertEqual(sorted(self.texts()), self.all[:3])

    def test_a_copy_of_what_was_asked_for_is_the_ticket_or_the_page_whatever_its_form_is(self) -> None:
        """A file that somebody gives in this form can be anything, such as a list of errors."""
        for name, saved in (("jira-PAY-7", {"key": "PAY-7", "description": "One mail", "severity": "high"}), ("confluence-900", {"id": 900, "title": "Orders", "body": "The order.", "team": "Shop"})):
            self.write(f"run/specs/twg-{name}.json", json.dumps({"total": 7, "data": [saved]}))
        self.review(title="PAY-7 Limit payments", body=page_url(900))
        self.assertEqual(sorted(self.texts()), ["Jira PAY-7: ", "Orders (900)"])
        self.assertFalse([name for name in self.all_unread() if "twg-" in name], "the rest of the list was not asked for")
        self.assertIn("comments on Orders", self.all_unread())
        for more in ({"comments": []}, {"footerComments": ["Not for gift cards"]}):
            self.write("run/specs/twg-confluence-900.json", json.dumps({"id": 900, "title": "Orders", "body": "The order.", **more}))
            self.review(title="PAY-7 Limit payments", body=page_url(900))
            self.assertNotIn("comments on Orders", self.all_unread())

    def test_a_hit_of_a_search_that_nobody_can_read_is_said_and_the_others_count(self) -> None:
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE, "space_key": "PAY"}})
        self.twg.add_page("902", "SCR-012 rules", "The screen.")
        hits = [{"content": {"id": "77", "title": "SCR-012", "_links": ["x"]}}, {"content": {"id": "902", "title": "SCR-012 rules"}}]
        self.review_with("search query", {"data": hits})
        self.assertEqual(sorted(self.texts()), self.all)
        self.twg.add_issue("PAY-7", "Limit payments on SCR-012", "The limit.")
        self.review_with("search query", {"data": hits})
        self.assertIn("SCR-012 rules (902)", self.texts())
        self.assertIn("it cannot be read here (AttributeError", self.all_unread()["pages about SCR-012"])

    def test_numbers_in_other_letters_are_no_numbers(self) -> None:
        cell = {"type": "tableCell", "attrs": {"colspan": "\u00b2"}, "content": [{"type": "paragraph", "content": [{"type": "text", "text": "100 USD"}]}]}
        blocks = [{"type": "heading", "attrs": {"level": "\u00b2"}, "content": [{"type": "text", "text": "Limits"}]}, {"type": "table", "content": [{"type": "tableRow", "content": [cell]}]}]
        self.twg.add_issue("PAY-8", "Mails", {"type": "doc", "content": blocks})  # type: ignore[arg-type]
        self.review_with()
        self.assertIn("L3 ## Limits\nL5 | 100 USD |", self.texts()["Jira PAY-8: Mails"])

    def test_an_address_that_is_no_page_does_not_stop_the_review(self) -> None:
        for path in ("wiki/x/tgM%E3%82%92", "wiki/x/%E3%82%92", "wiki/x/A", "wiki/pages/%C2%B2", "wiki/pages/viewpage.action?pageId=%C2%B2"):
            with self.subTest(path):
                self.twg.add_issue("PAY-8", "Mails", f"See https://{SITE}/{path}")
                self.review_with()
                self.assertEqual(sorted(self.texts()), self.all)

    def test_a_design_with_parts_that_nobody_expects_is_read(self) -> None:
        address = f"https://www.figma.com/design/{FIGMA_KEY}/Shop?node-id=1-2"
        self.twg.add_issue("PAY-8", "Mails", f"See {address}")
        for odd, comments, says in (
            ({}, [], "[text] The total | "), ({"interactions": [None, {"actions": None}, {"actions": ["BACK"]}], "annotations": [None, "x"], "devStatus": "READY"}, [], "[text] The total | "),
            ({"componentProperties": [None], "annotations": "x"}, [{"id": "1", "message": "New", "client_meta": [1], "user": ["ux"]}], "[text] The total | [comment] New"), ({"connectorStart": "1:3"}, [], ""),
        ):
            root = {"id": "1:2", "type": "FRAME", "name": "Orders", "children": [{"id": "1:4", "type": "TEXT", "name": "t", "characters": "The total", **odd}]}
            answers = {"nodes": {"1:2": {"document": root, "components": {"9:1": None}}, "2:2": None}, "comments": comments, "dev_resources": []}
            with self.subTest(odd=odd, comments=comments), mock.patch.dict(os.environ, {"FIGMA_ACCESS_TOKEN": "t"}), mock.patch.object(ci, "_default_figma_rest_fetch", lambda *_, answers=answers, **__: (answers, None)):
                for saved in (self.tmp / "run").glob("specs/figma-*"):
                    saved.unlink()
                self.review_with()
                texts = self.texts()
                self.assertEqual([title for title in sorted(texts) if title.startswith(("Jira", "Orders", "Rules"))], self.all)
                self.assertEqual([title for title in texts if title.startswith("Figma")], ["Figma Shop: Orders (1:2)"] if says else [])
                self.assertTrue(all(part in str(texts.get("Figma Shop: Orders (1:2)")) for part in says.split(" | ")), texts)
                self.assertEqual("AttributeError" in self.all_unread().get(address, ""), not says)

    def test_the_review_goes_on_when_nobody_can_look_for_documents_at_all(self) -> None:
        with mock.patch.object(ci, "_collect_signals", side_effect=KeyError("x")):
            self.review(title="PAY-7 Limit payments", twg=True, docs=[self.write("rules.md", "# Rules\n\nOne mail.")])
            self.assertEqual(list(self.texts()), ["rules.md"])
            self.assertIn("KeyError: 'x'", self.unread()["tickets, documents and designs of this PR"])
            self.assertIn("KeyError: 'x'", " ".join(self.warnings()))
            with mock.patch.dict(os.environ, {"REVIEW_KIT_DEBUG": "1"}), self.assertRaises(KeyError):
                self.review(title="PAY-7 Limit payments", twg=True)


class LimitsOfTheProfileTests(TicketTestCase):
    def test_null_is_the_default(self) -> None:
        names = ("max_jira_issues", "max_confluence_pages", "max_document_chars", "max_total_spec_requirements", "max_reqs_per_background_doc", "max_reqs_per_primary_doc")
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE}}, discovery_limits=dict.fromkeys(names))
        self.twg.add_issue("PAY-7", "Limit payments", f"See {page_url(900)}")
        self.twg.add_page("900", "Orders", "The order.")
        self.review(title="PAY-7 Limit payments", twg=True)
        self.assertEqual(sorted(self.texts()), ["Jira PAY-7: Limit payments", "Orders (900)"])
        self.assertIn("The order.", str(self.artifact("spec-pack.json")["documents"]))

    def test_a_limit_below_zero_leaves_no_place(self) -> None:
        places = rk.Places(-1)
        self.assertEqual((places.left, places.give_back(1), places.left), (0, 0, 0))

    def test_another_word_is_an_error_that_names_the_limit(self) -> None:
        self.assertEqual([rk.limit({"discovery_limits": {"max_jira_issues": given}}, "max_jira_issues", 10) for given in ("5", 0, 7.0)], [5, 0, 7])
        self.assertEqual([rk.limit(rules, "max_jira_issues", 10) for rules in ({}, {"discovery_limits": None}, {"discovery_limits": {}})], [10, 10, 10])
        for given in ("many", [1]):
            with self.assertRaisesRegex(rk.ReviewKitError, "`discovery_limits.max_jira_issues` in the profile must be a number"):
                rk.limit({"discovery_limits": {"max_jira_issues": given}}, "max_jira_issues", 10)


if __name__ == "__main__":
    unittest.main()
