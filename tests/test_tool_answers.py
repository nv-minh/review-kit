#!/usr/bin/env python3
"""An agent saves what its MCP answered. Whatever form that has, the document in it is read, or its row says why it was not."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from typing import Any, Dict, List, Tuple

from test_ticket_flow import SITE, TicketTestCase, page_url, ticket_url

from core import context_investigator, spec_ingest, tool_answers  # noqa: E402  (pipeline_support puts the repo on sys.path)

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
    "an error object": ({"error": {"code": 403, "message": "No access"}}, "is an error: No access"),
    "an error of Jira": ({"errorMessages": ["Issue does not exist or you do not have permission to see it."], "errors": {}}, "is an error: Issue does not exist"),
    "a status": ({"statusCode": 404, "message": "Not Found"}, "is an error: Not Found"),
    "a text that was too long": ("Error: result (120,000 characters) exceeds maximum allowed tokens. Output has been saved to /x/1.txt", "exceeds maximum allowed tokens"),
    "the beginning of a long text": (f"<persisted-output>\nOutput too large (90KB). Full output saved to: /x/1.txt\n\nPreview (first 2KB):\n{TEXT * 30}", "Full output saved to: /x/1.txt"),
    "a sentence about it": ("Page 900 was not found, or you do not have permission to view it.", "is an error: Page 900 was not found"),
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
        run = self.tmp / "run"
        for old in (run / "specs").glob("*.json"):
            old.unlink()
        for name, answer in answers.items():
            self.save(f"twg-{name.replace('_', '-')}.json", answer)
        common = ["--slice", str(run / "slice.json"), "--profile", "acme"]
        with contextlib.redirect_stdout(io.StringIO()):
            context_investigator.main([*common, "--cache-dir", str(run / "specs"), "--out", str(run / "investigation.json")])
            spec_ingest.main([*common, "--investigation", str(run / "investigation.json"), "--out", str(run / "spec-contract.json")])

    def asked_for(self) -> List[str]:
        """The tickets and pages that the agent still has to look up."""
        return [str(h["arguments"].get("issueIdOrKey") or h["arguments"].get("contentId")) for h in self.handoffs() if "cql" not in h["arguments"]]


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

    def test_what_is_no_document_is_not_read_as_one(self) -> None:
        for file, url, name, _ in self.DOCUMENTS:
            for form, (answer, why) in REFUSALS.items():
                with self.subTest(f"{form} of {name}"):
                    self.compile(**{file: answer})
                    self.assertEqual(self.contract()["documents"], [])
                    self.assertIn(why, self.unread()[url])
                    self.assertIn(name, self.asked_for(), "the agent can try again")

    def test_a_document_about_errors_is_no_error(self) -> None:
        for text in ("Error codes: E1 is a missing name.", "500 rows are shown, and then a button.", "The page must say 404 Not Found when the order does not exist.", f"Error: {TEXT * 20}"):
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
                self.assertEqual((len(self.handoffs()), list(self.unread())), (1, [ticket_url("PAY-7")]))

    def test_an_answer_without_a_result_does_not_look_like_nothing_found(self) -> None:
        for answer, why in (
            ({"content": in_blocks("401 Unauthorized"), "isError": True}, "is an error: 401 Unauthorized"),
            ("I could not search.", "names no page: I could not search."), ({}, "is empty"), ("", "is empty"), ({"results": [{"name": "Rules"}]}, "names no page: Rules"),
        ):
            with self.subTest(answer):
                self.compile(**{self.file: answer})
                self.assertIn(why, self.unread()["pages about PAY-7"])
                self.assertEqual(len(self.handoffs()), 2, "the agent can try again")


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


if __name__ == "__main__":
    unittest.main()
