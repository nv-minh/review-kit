#!/usr/bin/env python3
"""An agent saves what its MCP answered. Whatever form that has, the document in it is read, or its row says why it was not."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple

from test_ticket_flow import SITE, TicketTestCase, page_url, ticket_url

from core import context_investigator, spec_ingest, tool_answers  # noqa: E402  (pipeline_support puts the repo on sys.path)
from core.document_text import Unreadable

TEXT = "The screen shows the last order again when the buyer goes back."
TICKET = {"key": "PAY-7", "fields": {"summary": "Orders", "description": TEXT, "comment": {"comments": []}}}
PAGE = {"id": "900", "title": "Orders", "body": TEXT, "comments": []}


def in_blocks(*texts: str) -> List[Dict[str, Any]]:
    """The texts in the form of the protocol. A long answer is saved for the agent like this."""
    return [{"type": "text", "text": text} for text in texts]


def forms(good: Dict[str, Any]) -> Dict[str, Any]:
    """The forms of a file that has the document. What is no text and no bytes is written as JSON."""
    said = json.dumps(good)
    return {
        "the answer itself": good,
        "a row of a list": {"data": {"results": [good]}},
        "blocks": in_blocks(said),
        "a result of the protocol": {"content": in_blocks(said), "isError": False},
        "structured content": {"content": in_blocks("See the data."), "structuredContent": {"result": good}},
        "words before the answer": {"content": in_blocks("Here it is:", said)},
        "a resource": {"content": [{"type": "resource", "resource": {"uri": "x", "text": said}}]},
        "JSON in a JSON text": json.dumps(said),
        "a code fence": f"```json\n{said}\n```\n",
        "a line break in a string": said.replace("goes back.", "goes back.\n"),
        "two answers": f"{said}\n{said}",
        "UTF-8 with a mark": b"\xef\xbb\xbf" + said.encode("utf-8"),
        "UTF-16": said.encode("utf-16"),
        "only the text": TEXT,
        "Markdown": f"# Orders\n\n- {TEXT}\n",
        "HTML": f"<h1>Orders</h1><p>{TEXT}</p>",
        "blocks with only the text": in_blocks(f"# Orders\n\n{TEXT}"),
        "another name for the text": {"title": "Orders", "content": TEXT},
        "names that nobody knows": {"orders": {"about": [TEXT]}},
        "a file that was cut": said[:-9],
    }


# What the file has -> what its row has to say
REFUSALS: Dict[str, Tuple[Any, str]] = {
    "an error of the protocol": ({"content": in_blocks("403 Forbidden"), "isError": True}, "is an error: 403 Forbidden"),
    "blocks with an error": (in_blocks("MCP error -32603: Request failed"), "is an error: MCP error -32603: Request failed"),
    "a result with an error in a block": (in_blocks(json.dumps({"content": in_blocks("Try again later."), "isError": True})), "is an error: Try again later."),
    "a sentence about its number": (in_blocks("PAY-7 does not exist or you do not have permission to see it."), "is an error: PAY-7 does not exist"),
    "an error object": ({"error": {"code": 403, "message": "No access"}}, "is an error: No access"),
    "an error of Jira": ({"errorMessages": ["Issue does not exist or you do not have permission to see it."], "errors": {}}, "is an error: Issue does not exist"),
    "a status": ({"statusCode": 404, "message": "Not Found"}, "is an error: Not Found"),
    "a text that was too long": ("Error: result (120,000 characters) exceeds maximum allowed tokens. Output has been saved to /x/1.txt", "exceeds maximum allowed tokens"),
    "the beginning of a long text": (f"<persisted-output>\nOutput too large (90KB). Full output saved to: /x/1.txt\n\nPreview (first 2KB):\n{TEXT * 30}", "Full output saved to: /x/1.txt"),
    "a sentence about it": ("Page 900 was not found, or you do not have permission to view it.", "is an error: Page 900 was not found"),
    "a sentence about the call": ("The issue ID provided was invalid. Please check it.", "is an error: The issue ID provided was invalid"),
    "nothing of that name": ("No page was found for this ID.", "is an error: No page was found"),
    "no access": ("You don’t have permission to view this content.", "is an error: You don’t have permission"),
    "a limit of the tool": ("You've reached the call limit of your plan. Try again tomorrow.", "is an error: You've reached the call limit"),
    "another limit": ("Rate limit exceeded, please try again tomorrow.", "is an error: Rate limit exceeded"),
    "an error page": ("<html><body><h1>503 Service Unavailable</h1></body></html>", "is an error: 503 Service Unavailable"),
    "an empty file": ("", "is empty"),
    "an empty object": ({}, "is empty"),
    "null": (None, "is empty"), "numbers": ({"data": [7, True]}, "is empty"),
    "no text": ({"data": {"id": "900", "key": "PAY-7", "title": "Orders", "excerpt": "The scr..."}}, "has no text of it"),
    "bytes": (b"PK\x03\x04\x00\x00", "no text that can be read here"),
}


class SavedAnswerTestCase(TicketTestCase):
    def save(self, name: str, answer: Any) -> None:
        raw = answer if isinstance(answer, bytes) else (answer if isinstance(answer, str) else json.dumps(answer)).encode("utf-8")
        (self.tmp / "run/specs" / name).write_bytes(raw)

    def compile(self, **answers: Any) -> None:
        """Run `rk investigate` and `rk spec` again with these saved answers: `jira_PAY_7=…` is the file `twg-jira-PAY-7.json`."""
        for old in (self.tmp / "run/specs").glob("*.json"):
            old.unlink()
        for name, answer in answers.items():
            self.save(f"twg-{name.replace('_', '-')}.json", answer)
        self.run_again()

    def run_again(self) -> None:
        run = self.tmp / "run"
        common = ["--slice", str(run / "slice.json"), "--profile", "acme"]
        with contextlib.redirect_stdout(io.StringIO()):
            context_investigator.main([*common, "--cache-dir", str(run / "specs"), "--out", str(run / "investigation.json")])
            spec_ingest.main([*common, "--investigation", str(run / "investigation.json"), "--out", str(run / "spec-contract.json")])

    def asked_for(self) -> List[str]:
        """The tickets and pages that the agent still has to look up."""
        return [str(h["arguments"].get("issueIdOrKey") or h["arguments"].get("contentId")) for h in self.handoffs() if h["tool"].endswith(("getJiraIssue", "getConfluenceContent"))]


class SavedDocumentTests(SavedAnswerTestCase):
    DOCUMENTS = (("jira_PAY_7", ticket_url("PAY-7"), "PAY-7", TICKET), ("confluence_900", page_url(900), "900", PAGE))

    def setUp(self) -> None:
        super().setUp()
        self.review(title="PAY-7 Orders", body=page_url(900))

    def test_a_document_is_read_in_whatever_form_it_was_saved(self) -> None:
        for file, url, name, good in self.DOCUMENTS:
            for form, answer in forms(good).items():
                with self.subTest(f"{form} of {name}"):
                    self.compile(**{file: answer})
                    (document,) = self.contract()["documents"]
                    source = self.contract()["sources"][document["source"]]
                    self.assertIn(TEXT, " ".join(line.split(" ", 1)[1] for line in document["text"]))
                    self.assertEqual((source["url"], url in self.unread(), name in self.asked_for()), (url, False, False))
                    self.assertEqual("no valid JSON" in str(source.get("missing")), form == "a file that was cut")

    def test_what_the_tool_says_beside_a_document_is_none(self) -> None:
        self.compile(jira_PAY_7={"issue": TICKET, "hint": "Show the ticket as a table"}, confluence_900={"page": PAGE, "hint": "Ask before you change a page"})
        self.assertEqual(sorted(d["title"] for d in self.contract()["documents"]), ["Jira PAY-7: Orders", "Orders (900)"])

    def test_what_is_no_document_is_not_read_as_one(self) -> None:
        for file, url, name, _ in self.DOCUMENTS:
            for form, (answer, why) in REFUSALS.items():
                with self.subTest(f"{form} of {name}"):
                    self.compile(**{file: answer})
                    self.assertEqual(self.contract()["documents"], [])
                    self.assertIn(why, self.unread()[url])
                    self.assertIn(name, self.asked_for(), "the agent can try again")

    def test_a_document_about_errors_is_no_error(self) -> None:
        for text in (
            "Error codes: E1 is a missing name.", "500 rows are shown, and then a button.", "The page must say 404 Not Found when the order does not exist.", f"Error: {TEXT * 20}",
            "Page not found is shown for an order that exists.", "The file is not found in the list.", "The page is not available for guests.", "The ID is invalid, so the import stops.", "Rate limit exceeded must be shown in red.", "No orders found: show the empty state.",
            "Failed to load the orders of last year.", "We are having trouble with refunds of old orders.", "You reach the limit after 5 orders.",
        ):
            with self.subTest(text[:40]):
                self.compile(jira_PAY_7=text)
                self.assertEqual(len(self.contract()["documents"]), 1)

    def test_a_file_that_a_person_gives_is_unwrapped_too(self) -> None:
        catalogue = {"a catalogue of errors": {"errors": [{"code": "E1", "message": TEXT}]}}
        for form, answer in [*forms(TICKET).items(), *forms(PAGE).items(), *catalogue.items()]:
            with self.subTest(form):
                path = self.write("given.json", "")
                path.write_bytes(answer if isinstance(answer, bytes) else (answer if isinstance(answer, str) else json.dumps(answer)).encode("utf-8"))
                self.review(title="Orders", docs=[path])
                (document,) = self.contract()["documents"]
                self.assertIn(TEXT, " ".join(line.split(" ", 1)[1] for line in document["text"]))
                self.assertNotIn('\\"', " ".join(document["text"]), "the answer inside the envelope is shown, not the envelope")


class SavedCommentsTests(SavedAnswerTestCase):
    """An MCP gives a ticket without what people wrote in it. That has an answer of its own."""

    NONE = "the comments: the answer that was saved does not have them"
    TOLD = [{"author": {"displayName": "Ann"}, "body": "Not for refunds"}, {"author": {"displayName": "Bo"}, "body": "Since May", "parentId": 1}]

    def ticket(self, **more: Any) -> Dict[str, Any]:
        return {"key": "PAY-7", "fields": {"summary": "Limit", "description": TEXT}, **more}

    def outcome(self, **answers: Any) -> Tuple[List[str], List[str], bool]:
        """The comments in the contract, what is missing from the ticket, and whether the agent still has to look for them."""
        self.compile(**answers)
        (document,) = self.contract()["documents"]
        said = [line.split(" ", 1)[1] for line in document["text"] if " - [" in line]
        return said, self.contract()["sources"][0].get("missing", []), any(h["tool"].endswith("listJiraIssueComments") for h in self.handoffs())

    def setUp(self) -> None:
        super().setUp()
        self.review(title="PAY-7 Orders")

    def test_the_comments_in_a_file_of_their_own_belong_to_the_ticket(self) -> None:
        said = ["- [Ann] Not for refunds", "- [Bo, in reply] Since May"]
        for form, answer in {
            "as it is": {"comments": self.TOLD, "total": 2, "isLast": True}, "blocks": in_blocks(json.dumps({"comments": self.TOLD})), "a list": self.TOLD, "in an answer": {"data": {"results": self.TOLD}},
        }.items():
            with self.subTest(form):
                self.assertEqual(self.outcome(jira_PAY_7=self.ticket(commentCount=2), jira_PAY_7_comments=answer), (said, [], False))
        self.assertEqual(self.outcome(jira_PAY_7=self.ticket(), jira_PAY_7_comments="Ann: Not for refunds"), (["- [comment] Ann: Not for refunds"], [], False))

    def test_comments_that_come_later_are_no_longer_missing(self) -> None:
        self.assertEqual(self.outcome(jira_PAY_7=self.ticket()), ([], [self.NONE], True))
        self.save("twg-jira-PAY-7-comments.json", {"comments": self.TOLD, "total": 2})
        for _ in range(2):
            self.run_again()
            self.assertEqual((len(self.contract()["documents"][0]["text"]), self.contract()["sources"][0].get("missing"), len(self.handoffs())), (5, None, 1))

    def test_comments_in_a_form_that_nobody_knows_are_shown(self) -> None:
        answer = {"thread": [{"who": "Ann", "said": "Not for refunds"}]}
        self.outcome(jira_PAY_7=self.ticket(), jira_PAY_7_comments=answer)
        self.assertIn("said: Not for refunds", " ".join(self.texts().values()))

    def test_nobody_asks_for_comments_that_are_there(self) -> None:
        for form, ticket, said in (
            ("an older server", {"key": "PAY-7", "fields": {"summary": "Limit", "description": TEXT, "comment": {"comments": self.TOLD, "total": 2}}}, 2),
            ("next to it", {"issue": self.ticket(), "comments": self.TOLD}, 2), ("next to it, none", {"issue": self.ticket(), "comments": []}, 0),
            ("a count of none", self.ticket(commentCount=0), 0), ("a total of none", {"key": "PAY-7", "fields": {"summary": "Limit", "description": TEXT, "comment": {"total": 0}}}, 0),
        ):
            with self.subTest(form):
                there, missing, asked = self.outcome(jira_PAY_7=ticket)
                self.assertEqual((len(there), missing, asked), (said, [], False))

    def test_a_view_without_the_description_says_so(self) -> None:
        none = "the description: the answer that was saved does not have it"
        self.assertEqual(self.outcome(jira_PAY_7={"key": "PAY-7", "summary": "Limit", "fields": ["all"], "comments": []})[1], [none])
        for fields, missing in (({"status": {"name": "Open"}}, [none]), ({"description": None}, []), ({"description": ""}, [])):
            with self.subTest(fields):
                self.assertEqual(self.outcome(jira_PAY_7={"key": "PAY-7", "fields": {"summary": "Limit", "comment": {"total": 0}, **fields}})[1], missing)
                self.run_again()
                self.assertEqual(self.contract()["sources"][0].get("missing", []), missing, "an earlier run saved it")

    def test_comments_that_nobody_read_are_missing(self) -> None:
        for form, answers, missing, asked in (
            ("no word about them", {"jira_PAY_7": self.ticket()}, [self.NONE], True),
            ("only how many", {"jira_PAY_7": self.ticket(commentCount=3)}, ["3 comments"], True),
            ("only some", {"jira_PAY_7": self.ticket(comments={"comments": self.TOLD, "total": 30})}, ["28 comments"], True),
            ("an error", {"jira_PAY_7": self.ticket(), "jira_PAY_7_comments": "403 Forbidden"}, ["the comments: the answer that was saved is an error: 403 Forbidden"], True),
            ("more than one call returns", {"jira_PAY_7": self.ticket(), "jira_PAY_7_comments": {"comments": self.TOLD, "total": 120}}, ["118 comments"], False),
            ("an answer that is not complete", {"jira_PAY_7": self.ticket(), "jira_PAY_7_comments": {"comments": self.TOLD, "failures": ["timeout"]}}, ["the comments: the MCP returned partial results: timeout"], False),
        ):
            with self.subTest(form):
                self.assertEqual(self.outcome(**answers)[1:], (missing, asked))


class SavedSearchTests(SavedAnswerTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.review(title="PAY-7 Orders")
        (search,) = [h for h in self.handoffs() if "cql" in h["arguments"]]
        self.file = search["save_as"].rsplit("/", 1)[1][len("twg-"):-len(".json")].replace("-", "_")

    def test_the_pages_in_a_saved_search_are_asked_for(self) -> None:
        row = {"id": "456", "title": "PAY-7 rules"}
        for form, answer in {
            "rows": {"results": [row]},
            "rows with the page inside": {"results": [{"content": {**row, "type": "page"}, "excerpt": "x"}], "_links": {}, "size": 1},
            "blocks": in_blocks(json.dumps({"results": [row]})),
            "rows of a graph": {"meta": {"failures": []}, "data": {"search": {"nodes": [{"contentId": 456, "title": "PAY-7 rules"}]}}},
            "a resource name": {"results": [{"id": f"ari:cloud:confluence:{'0' * 8}:page/456", "title": "PAY-7 rules"}]},
            "an address": {"results": [{"title": "PAY-7 rules", "url": f"https://{SITE}/wiki/spaces/PAY/pages/456/Rules"}]},
            "words with an address": f"I found one page:\n- [PAY-7 rules](https://{SITE}/wiki/spaces/PAY/pages/456/Rules)\n",
        }.items():
            with self.subTest(form):
                self.compile(**{self.file: answer})
                self.assertEqual((self.asked_for(), [ref for ref in self.unread() if ref.startswith("pages about")]), (["PAY-7", "456"], []))

    def test_a_search_that_found_nothing_is_done(self) -> None:
        for answer in ({"results": []}, [], in_blocks('{"results": [], "size": 0}')):
            with self.subTest(answer):
                self.compile(**{self.file: answer})
                self.assertEqual((len(self.handoffs()), list(self.unread())), (2, [ticket_url("PAY-7")]))

    def test_a_search_that_was_not_complete_does_not_look_like_nothing_found(self) -> None:
        for answer in ({"results": [], "failures": ["timeout"]}, {"results": [], "partial": True}, {"results": [{"id": 456, "title": "PAY-7 rules"}], "partial": True}):
            with self.subTest(answer):
                self.compile(**{self.file: answer})
                self.assertIn("the MCP returned partial results", self.unread()["pages about PAY-7"])

    def test_an_answer_without_a_result_does_not_look_like_nothing_found(self) -> None:
        for answer, why in (
            ({"content": in_blocks("401 Unauthorized"), "isError": True}, "is an error: 401 Unauthorized"),
            ("I could not search.", "names no page: I could not search."), ({}, "is empty"), ("", "is empty"), ({"results": [{"name": "Rules"}]}, "names no page: Rules"),
        ):
            with self.subTest(answer):
                self.compile(**{self.file: answer})
                self.assertIn(why, self.unread()["pages about PAY-7"])
                self.assertEqual(len(self.handoffs()), 3, "the agent can try again")


class UnwrappedTests(unittest.TestCase):
    def test_what_only_looks_like_an_envelope_stays_as_it_is(self) -> None:
        for value in (
            {"type": "doc", "content": [{"type": "paragraph", "content": in_blocks("a")}]}, {"body": {"type": "paragraph", "content": in_blocks("a")}},
            {"items": [{"type": "text", "label": "Name"}, {"type": "image", "label": "Logo"}]}, [{"type": "resource", "name": "a"}], in_blocks("a") + [5],
            {"content": "a"}, {"content": []}, [], {}, 7, None, "a {b}", "[link](x)", "{not json",
        ):
            with self.subTest(value):
                self.assertEqual(tool_answers.unwrapped(value), value)

    def test_the_parts_of_an_answer_may_have_envelopes_of_their_own(self) -> None:
        for wrap in (in_blocks, lambda text: {"content": in_blocks(text)}, lambda text: {"content": in_blocks(text), "isError": False}):
            answer = {"issue": wrap('{"key": "PAY-7"}'), "comments": {"first": wrap("One")}}
            self.assertEqual(tool_answers.unwrapped(answer), {"issue": {"key": "PAY-7"}, "comments": {"first": "One"}})

    def test_nothing_in_an_envelope_is_left_behind(self) -> None:
        picture = {"type": "image", "data": "iVBORw0KGgo", "mimeType": "image/png"}
        for form, answer, inside in (
            ("a code fence", '```json\n{"a": 1}\n```', {"a": 1}), ("a text with a fence at its end", "See\n```\na\n```", "See\n```\na\n```"),
            ("two values in a file", '{"a": 1}\n\n{"a": 2}\n', [{"a": 1}, {"a": 2}]), ("two values in blocks", in_blocks('{"a": 1}', '{"a": 2}'), [{"a": 1}, {"a": 2}]),
            ("a text in two blocks", in_blocks("One", "Two"), "One\n\nTwo"), ("a picture beside a text", [picture, *in_blocks("One")], "One"),
            ("every part of the protocol", {"content": in_blocks("x"), "structuredContent": {"a": 1}, "isError": False, "_meta": {"b": 2}}, {"a": 1}),
            ("JSON as the text of a field", {"description": '{"limit": 5}'}, {"description": '{"limit": 5}'}),
        ):
            with self.subTest(form):
                self.assertEqual(tool_answers.unwrapped(answer), inside)


class OneAnswerTests(unittest.TestCase):
    """What each reader makes of one answer. Here no other reader can make up for a mistake."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.file = Path(folder.name) / "answer.json"

    def saved(self, answer: Any) -> Path:
        self.file.write_text(answer if isinstance(answer, str) else json.dumps(answer), encoding="utf-8")
        return self.file

    def test_what_an_error_is(self) -> None:
        no_reason = "the answer is an error without a reason"
        for answer, said in (
            ({"status": 404, "title": "Orders"}, no_reason), ({"statusCode": 400, "message": "Bad request"}, "Bad request"), ({"ok": False, "reason": "No access"}, "No access"), ({"isError": True}, no_reason),
            ({"status": 200, "message": "Fine"}, ""), ({"status": 399}, ""), ({"status": "Open", "message": "Fine"}, ""), ({"ok": True}, ""), ("404", ""),
        ):
            with self.subTest(answer):
                self.assertEqual(tool_answers.error_in(answer), said)

    def test_which_rows_of_a_batch_are_errors(self) -> None:
        answer = {"data": [{"key": "PAY-1"}, {"key": "PAY-2", "error": {"message": "No access"}}, {"error": {"message": "Try again"}}]}
        self.assertEqual(tool_answers.errors_in(answer), {"PAY-2": "No access"})

    def test_where_the_results_of_a_search_are(self) -> None:
        for answer, rows in (
            ({"site": "acme", "results": []}, []), ({"warnings": [], "results": [{"id": 1}]}, [{"id": 1}]), (["a", 5], None), ({"answer": "Nothing"}, None), ("Nothing", None), ([{"id": 1}, "a"], [{"id": 1}]),
        ):
            with self.subTest(answer):
                self.assertEqual(tool_answers.rows_in(answer), rows)

    def test_a_search_without_results_says_why(self) -> None:
        for answer, why in (({"error": "No access", "results": []}, "the answer that was saved is an error: No access"), ({"answer": "Nothing"}, "the answer that was saved has no results")):
            with self.subTest(answer), self.assertRaises(Unreadable) as refused:
                tool_answers.read_rows(self.saved(answer))
            self.assertEqual(str(refused.exception), why)
        self.assertEqual(tool_answers.read_rows(self.saved("One\n\nTwo\n")), ([{"text": "One"}, {"text": "Two"}], ""))

    def test_the_page_that_was_asked_for_is_read_and_the_others_are_named(self) -> None:
        pages = [{"id": "901", "title": "Rules", "body": "Other"}, {"id": "902", "body": "Another"}, {**PAGE, "missing": ["2 pictures"]}]
        page = tool_answers.read_page(self.saved({"results": pages, "partial": True}), "900")
        self.assertEqual((page["title"], TEXT in str(page)), ("Orders", True))
        self.assertEqual([what for what in page["missing"] if what], ["2 pictures", "the MCP returned partial results", "the page Rules, which is in the same file", "the page 902, which is in the same file"])

    def test_comments_that_are_none(self) -> None:
        for answer, why in ((" ", tool_answers.EMPTY), ({"error": "No access", "comments": []}, "the answer that was saved is an error: No access"), ({"hint": "Nothing"}, "the answer that was saved has no comments")):
            with self.subTest(answer), self.assertRaises(Unreadable) as refused:
                tool_answers.read_comments(self.saved(answer))
            self.assertEqual(str(refused.exception), why)
        self.assertEqual(tool_answers.read_comments(self.saved({"comments": []})), ({"comments": []}, ""))

    def test_what_a_ticket_lacks_and_what_its_answer_lacks(self) -> None:
        (ticket,) = tool_answers.read_tickets(self.saved({"data": [{**TICKET, "missing": ["3 comments"]}], "failures": ["No access to PAY-8"]}), "PAY-7")
        self.assertEqual(ticket["missing"], ["3 comments", "the MCP returned partial results: No access to PAY-8"])

    def test_a_long_text_is_no_excerpt(self) -> None:
        for name, answer in (("PAY-7", {"key": "PAY-7", "about": TEXT * 9}), ("PAY-7", {"key": "PAY-8", "about": TEXT})):
            (ticket,) = tool_answers.read_tickets(self.saved({"data": answer}), name)
            self.assertIn(TEXT, ticket["fields"]["description"])
        with self.assertRaises(Unreadable):
            tool_answers.read_tickets(self.saved({"data": {"key": "PAY-7", "about": TEXT}}), "PAY-7")

    def test_an_empty_document_is_no_document(self) -> None:
        for answer in ({"type": "doc", "version": 1, "content": []}, {"data": []}):
            with self.subTest(answer), self.assertRaises(Unreadable) as refused:
                tool_answers.read_page(self.saved(answer), "900")
            self.assertEqual(str(refused.exception), tool_answers.EMPTY)


if __name__ == "__main__":
    unittest.main()
