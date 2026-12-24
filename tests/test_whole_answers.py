#!/usr/bin/env python3
"""Whatever people wrote in a ticket or on a page is in its text, also where nobody here expects it, or the text says what it lacks."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pipeline_support import a_reader_that_fails  # noqa: E402
from test_spec_documents import DocumentTestCase  # noqa: E402

from core import document_text as dt  # noqa: E402
from core.tool_answers import what_it_lacks  # noqa: E402

CUT = "the rest of it: the answer says that it is cut"

SITE = "https://acme.atlassian.net"
ANN = {"accountId": "5b10", "displayName": "Ann Lee", "emailAddress": "ann@acme.io", "timeZone": "Asia/Ho Chi Minh"}
DOC = {"type": "doc", "version": 1, "content": [{"type": "paragraph", "content": [{"type": "text", "text": "A buyer gets one mail"}]}]}
TICKET: Dict[str, Any] = {
    "id": "10001", "key": "PAY-7", "self": f"{SITE}/rest/api/3/issue/10001", "expand": "names,schema", "names": {"customfield_1": "Team notes"},
    "fields": {
        "summary": "Refund an order", "description": DOC, "customfield_1": "See the rules", "customfield_2": [{"id": 5, "name": "Sprint 12", "goal": "Refunds go live", "state": "active"}],
        "status": {"self": f"{SITE}/rest/api/3/status/3", "name": "In Progress", "description": "Somebody works on it at the moment", "statusCategory": {"key": "indeterminate", "name": "In Progress"}},
        "issuetype": {"name": "Story", "description": "A story is the smallest unit of work"}, "assignee": ANN, "reporter": ANN, "project": {"key": "PAY", "name": "Payments of buyers"}, "created": "2026-01-01T09:00:00.000+0900",
        "comment": {"total": 1, "comments": [{"id": "1", "author": ANN, "body": DOC, "created": "2026-01-01T09:00:00.000+0900"}]},
    },
}
COMMENT = {"id": "1", "status": "current", "title": "Re: Refund rules", "author": ANN, "body": {"storage": {"value": "<p>Not for gift cards</p>", "representation": "storage"}}}
PAGE: Dict[str, Any] = {
    "id": "900", "type": "page", "status": "current", "title": "Refund rules", "spaceId": "77", "version": {"number": 3, "message": "small changes", "by": ANN}, "space": {"key": "PAY", "name": "Payments of buyers"},
    "body": {"storage": {"value": "<h2>Limits</h2><p>At most <b>14 days</b> after the order, see <a href=\"https://acme.io/a\">the law</a>.</p><table><tr><td>One card</td><td>Two mails</td></tr></table>", "representation": "storage"}},
    "_links": {"webui": "/spaces/PAY/pages/900/Refund+rules", "base": f"{SITE}/wiki"}, "comments": {"results": [{**COMMENT, "replies": [COMMENT]}], "_links": {}},
}


def places_in(value: Any, path: Tuple[Any, ...] = ()) -> Iterator[Tuple[Any, ...]]:
    """Each object and each list in an answer."""
    if isinstance(value, (dict, list)):
        yield path
        for name, row in value.items() if isinstance(value, dict) else enumerate(value):
            yield from places_in(row, (*path, name))


def with_words(answer: Any, path: Tuple[Any, ...], words: str) -> Any:
    answer = json.loads(json.dumps(answer))
    place = answer
    for name in path:
        place = place[name]
    if isinstance(place, dict):
        place["howToTest"] = words
    else:
        place.append(words)
    return answer


class WholeAnswerTests(unittest.TestCase):
    WORDS = "click the red button"
    # What a program says of the work, and who did it. People write nothing there that a review needs.
    OF_PROGRAMS = {"status", "statusCategory", "issuetype", "assignee", "reporter", "project", "author", "names", "version", "by", "space", "_links"}

    def read(self, answer: Dict[str, Any]) -> str:
        return dt.ticket_to_markdown(answer)[0] if "key" in answer else dt.page_to_markdown(answer)

    def test_what_people_wrote_is_there_wherever_it_stands(self) -> None:
        for answer in (TICKET, PAGE):
            for path in places_in(answer):
                with self.subTest(answer.get("key") or "page", path=path):
                    text = self.read(with_words(answer, path, self.WORDS))
                    if self.OF_PROGRAMS & set(path):
                        self.assertNotIn(self.WORDS, text)
                    else:
                        self.assertEqual(text.count(self.WORDS), 1, text)

    def test_nothing_is_there_twice(self) -> None:
        for answer, unknown in ((TICKET, "Refunds go live"), (PAGE, None)):
            text = self.read(answer)
            self.assertEqual(text.partition("## Also in the answer")[2].strip(), f"- goal: {unknown}" if unknown else "")
            for words in ("A buyer gets one mail",) if answer is TICKET else ("14 days", "the law", "One card"):
                self.assertEqual(text.count(words), 2 if words.startswith("A buyer") else 1)

    def test_the_same_text_in_another_form_is_there_once(self) -> None:
        rendered = "<p>A buyer gets <strong>one mail</strong></p>\n<ul><li>See the rules</li></ul>"
        self.assertNotIn("Also", dt.ticket_to_markdown({**TICKET, "renderedFields": {"description": rendered}, "fields": {**TICKET["fields"], "customfield_2": None}})[0])
        both = {**PAGE["body"], "atlas_doc_format": {"value": json.dumps({"type": "doc", "content": [{"type": "text", "text": "At most 14 days"}]})}}
        self.assertNotIn("Also", dt.page_to_markdown({**PAGE, "body": both}).replace("At most **14 days**", "At most 14 days"))

    def test_a_ticket_with_its_text_only_in_the_rendered_form(self) -> None:
        rendered = {"description": "<p>One mail, see <a href=\"https://acme.io/a\">the law</a></p><p>Two</p>", "customfield_2": "<ul><li>One card</li><li>Two cards</li></ul>"}
        text, _ = dt.ticket_to_markdown({"key": "PAY-7", "fields": {"summary": "Refund"}, "renderedFields": rendered})
        self.assertEqual(text, "# PAY-7: Refund\n\nOne mail, see [the law](https://acme.io/a)\n\nTwo\n\n## Also in the answer\n\n- customfield_2: - One card\n  - Two cards")

    def test_the_look_of_a_page_is_no_text_of_it(self) -> None:
        body = "<style>p > a {color: red}</style><!-- a note --><p>One&nbsp;mail &amp; two cards</p><script>if (a < b) {go to it}</script>"
        self.assertEqual(dt.page_to_markdown({"id": "900", "title": "Refund", "body": {"value": body, "representation": "storage"}, "other": body}), "One mail & two cards")

    def test_a_page_that_nobody_keeps_up_to_date_says_so(self) -> None:
        self.assertIn("- Status: archived", dt.page_to_markdown({**PAGE, "status": "archived"}).splitlines())
        self.assertNotIn("- Status", dt.page_to_markdown(PAGE))

    def test_the_labels_and_the_files_of_a_page(self) -> None:
        more = {"labels": {"results": [{"id": "1", "name": "draft", "prefix": "global"}]}, "attachments": {"results": [{"id": "att1", "title": "limits.xlsx", "mediaType": "application/x"}]}}
        text = dt.page_to_markdown({**PAGE, **more})
        self.assertIn("- Labels: draft", text.splitlines())
        self.assertIn("- limits.xlsx", text.splitlines())
        self.assertEqual(dt.what_a_page_lacks({**PAGE, **more}), ["1 attachment"])
        file = {"size": 1, "results": more["attachments"]["results"]}
        for other in ({"metadata": {"labels": more["labels"]}, "attachments": file}, {"metadata": {"labels": more["labels"]}, "children": {"attachment": file}}):
            self.assertEqual(dt.page_to_markdown({**PAGE, **other}), text)

    def test_only_what_is_new_in_another_form_of_a_text_is_shown(self) -> None:
        view = "<p>At most 14 days after the order, see the law.</p><p>Not for vouchers &amp; tips</p>"
        text = dt.page_to_markdown({**PAGE, "body": {**PAGE["body"], "view": {"value": view}}, "properties": {"notes": json.dumps({"items": [{"text": "Check the limit"}]})}})
        self.assertEqual(text.partition("## Also in the answer")[2].strip().splitlines(), ["- value: Not for vouchers & tips", "- text: Check the limit"])


class FieldTests(unittest.TestCase):
    def lines(self, value: Any, **names: str) -> List[str]:
        return dt.ticket_to_markdown({"key": "PAY-7", "names": names, "fields": {"summary": "Refund", "customfield_1": value}})[0].splitlines()[2:]

    def test_a_field_has_its_value_whatever_that_is(self) -> None:
        for value, line in (
            (5000, "- customfield_1: 5000"), (0, "- customfield_1: 0"), (True, "- customfield_1: true"), (2.5, "- customfield_1: 2.5"), (12345678901234567, "- customfield_1: 12345678901234567"),
            ("2027-01-31T10:00:00.000+0900", "- customfield_1: 2027-01-31T10:00:00.000+0900"), ({"min": 1, "max": 5}, "- customfield_1: min: 1; max: 5"), ([{"title": "The law", "url": "https://acme.io/a"}], "- customfield_1: [The law](https://acme.io/a)"),
            ({"value": 0}, "- customfield_1: 0"), ({"name": "", "limit": 5}, "- customfield_1: limit: 5"),
        ):
            with self.subTest(value):
                self.assertEqual(self.lines(value), ["## Fields", "", line])

    def test_the_steps_of_a_test_are_a_list(self) -> None:
        steps = [{"id": 1, "fields": {"Action": "Refund", "Expected Result": "One mail"}}, {"id": 2, "fields": {"Action": "Again", "Expected Result": "Refused"}}]
        expected = ["## Steps", "", "- Action: Refund; Expected Result: One mail", "- Action: Again; Expected Result: Refused"]
        self.assertEqual(self.lines(steps, customfield_1="Steps"), expected)
        self.assertEqual(self.lines({"steps": [step["fields"] for step in steps]}, customfield_1="Steps")[2:], ["steps: ", *expected[2:]])

    def test_a_person_and_an_empty_field_say_nothing(self) -> None:
        for value in (ANN, [ANN], None, "", [], {}, {"self": SITE, "id": "7", "iconUrl": SITE}):
            with self.subTest(value):
                self.assertEqual(self.lines(value), [])

    def test_what_stands_beside_the_fields_is_a_field_too(self) -> None:
        text, _ = dt.ticket_to_markdown({"key": "PAY-7", "fields": {"summary": "Refund"}, "acceptanceCriteria": "One mail", "storyPoints": 3, "missing": ["a part"], "format": "json"})
        self.assertEqual(text.splitlines()[2:], ["## Fields", "", "- Acceptancecriteria: One mail", "- Storypoints: 3"])


class CommentTests(unittest.TestCase):
    ONE = {"author": "Ann", "body": "Not for gift cards"}

    def test_a_comment_in_whatever_form(self) -> None:
        for comments in (
            [self.ONE], {"10001": self.ONE}, [{"id": "1", "message": "Not for gift cards", "author": "Ann"}], {"results": [self.ONE]}, {"data": {"comments": {"nodes": [self.ONE]}}}, self.ONE, {"footer": [], "inline": [self.ONE]}, [{"author": "Ann", "comment": "Not for gift cards"}],
            [{"author": "Ann", "message": "Not for gift cards"}], [{"author": "Ann", "content": "Not for gift cards"}],
        ):
            for answer in ({"key": "PAY-7", "summary": "Refund", "comments": comments}, {"id": "900", "title": "Refund", "body": "x", "comments": comments}):
                with self.subTest(comments, key=answer.get("key")):
                    text = dt.ticket_to_markdown(answer)[0] if "key" in answer else dt.page_to_markdown(answer)
                    self.assertEqual(text.splitlines()[-1], "- [Ann] Not for gift cards")
                    self.assertNotIn("Also", text)

    def test_a_page_may_have_its_comments_in_two_lists(self) -> None:
        page = {"id": "900", "title": "Refund", "body": "x", "footerComments": {"results": [self.ONE], "total": 2}, "inlineComments": [{"author": "Bo", "body": "two"}]}
        self.assertEqual(dt.page_to_markdown(page).splitlines()[-2:], ["- [Ann] Not for gift cards", "- [Bo] two"])
        self.assertEqual((dt.what_a_page_lacks(page), dt.what_a_page_lacks({**page, "footerComments": 3, "inlineComments": None})), (["1 comment"], ["3 comments"]))

    def test_an_error_is_no_comment(self) -> None:
        for error in ({"code": 403, "message": "You may not see them"}, {"errors": [{"id": 1, "message": "You may not see them"}]}):
            self.assertEqual(dt.spoken_in(error), [])

    def test_a_comment_that_is_only_a_text(self) -> None:
        for comments in (["Ann: not for gift cards"], "Ann: not for gift cards"):
            text, missing = dt.ticket_to_markdown({"key": "PAY-7", "summary": "Refund", "comments": comments})
            self.assertEqual((text.splitlines()[-1], missing), ("- [comment] Ann: not for gift cards", []))

    def test_each_reply_stands_behind_its_comment(self) -> None:
        third = {"author": "Cy", "body": "three", "replies": {"results": [{"author": "Di", "body": "four"}]}}
        comments = [{"author": "Ann", "body": "one", "replies": [{"author": "Bo", "body": "two", "children": [third]}]}, {"author": "Ed", "body": "five"}]
        self.assertEqual(dt.spoken_in(comments), ["- [Ann] one", "- [Bo, in reply] two", "- [Cy, in reply] three", "- [Di, in reply] four", "- [Ed] five"])

    def test_a_list_that_goes_on_says_so(self) -> None:
        for about, missing in (
            ({}, []), ({"total": 9}, ["8 comments"]), ({"totalSize": 9, "size": 1}, ["8 comments"]), ({"total_count": "9"}, ["8 comments"]), ({"total": 1, "isLast": True, "nextCursor": None, "hasMore": False, "_links": {"self": SITE}}, []),
            *((more, ["the comments after the first 1"]) for more in (
                {"nextCursor": "x"}, {"next_cursor": "x"}, {"isLast": False}, {"_links": {"next": "/x"}}, {"hasMore": True}, {"has_more": True}, {"nextPageToken": "x"}, {"pageInfo": {"hasNextPage": True}}, {"truncated": True},
            )),
        ):
            with self.subTest(about):
                self.assertEqual(dt.ticket_to_markdown({"key": "PAY-7", "summary": "Refund", "comments": {"results": [self.ONE], **about}})[1], missing)

    def test_replies_that_are_not_in_the_answer(self) -> None:
        for replies, missing in (({"results": [self.ONE], "total": 3}, ["2 replies"]), ({"results": [self.ONE], "total": 2}, ["1 reply"]), ({"results": [self.ONE], "hasMore": True}, ["some replies"]), ([self.ONE], [])):
            self.assertEqual(dt.what_a_page_lacks({"id": "900", "title": "Refund", "body": "x", "comments": [{**self.ONE, "replies": replies}]}), missing)


class CutAnswerTests(unittest.TestCase):
    def test_an_answer_that_is_cut_says_so(self) -> None:
        for cut in ({"truncated": True}, {"isTruncated": True}, {"is_truncated": True}, {"data": {"truncated": True}}, {"meta": {"truncated": True}}):
            with self.subTest(cut):
                self.assertEqual(what_it_lacks({"title": "Refund", **cut}), CUT)
        for whole in ({"truncated": False}, {"truncated": None}, {"data": []}, {"_links": {"next": "/x"}}):
            self.assertEqual(what_it_lacks(whole), "")

    def test_a_page_or_a_ticket_that_is_cut_says_so(self) -> None:
        for cut in ({"truncated": True}, {"body": {"value": "x", "truncated": True}}):
            self.assertEqual(dt.what_a_page_lacks({"id": "900", "title": "Refund", "body": "x", **cut}), [CUT])
        self.assertEqual(dt.ticket_to_markdown({"key": "PAY-7", "summary": "Refund", "isTruncated": True})[1], [CUT])

    def test_a_list_that_is_cut_says_so(self) -> None:
        for more in ({"nextPageToken": "x"}, {"isLast": False}, {"data": {"hasMore": True}}, {"_links": {"next": "/x"}}, {"data": {"pageInfo": {"hasNextPage": True}}}, {"meta": {"next_cursor": "x"}}):
            self.assertTrue(dt.goes_on({"issues": [], **more}), more)
        for whole in ({"isLast": True}, {"nextPageToken": ""}, {"_links": {"self": SITE}}, {"data": []}):
            self.assertFalse(dt.goes_on({"issues": [], **whole}), whole)
        self.assertFalse(dt.goes_on([]) or dt.goes_on(None))
        self.assertEqual([dt.is_longer({"total": 1}, count) for count in (0, 1, 2)], [True, False, False])


class OtherFileTests(DocumentTestCase):
    """Many a JSON file has a `key` with a `description`, or an `id`, a `title` and a `body`."""

    def documents(self, data: Any) -> List[Tuple[str, str]]:
        return [(d["title"], "\n".join(d["text"])) for d in self.compile(self.file("file.json", data)).get("documents") or []]

    def test_a_file_that_only_looks_like_a_page_or_a_ticket_stays_whole(self) -> None:
        text = {"type": "string"}
        for data in (
            [{"id": "TC-1", "title": "Refund", "body": "Pay one order", "steps": ["Click on refund"], "expected": "One mail"}],
            {"id": 1, "title": "Refund", "body": {"amount": 500, "note": "One order"}}, {"key": "MAX-1", "description": "Most rows", "summary": ""},
            [{"id": "I_1", "number": 5, "title": "Refund", "body": "One mail", "labels": [{"name": "bug"}], "comments": []}], [{"id": 2382, "number": 5, "title": "Refund", "body": "One mail", "state": "closed"}],
            {"errors": [{"key": "ERR-1001", "description": "Too late", "httpStatus": 409, "retryAfter": 60}]}, [{"key": "ERR-1001", "description": "Too late"}], {"key": "MAX-1", "description": "Most rows", "default": 500, "min": 1},
            {"components": {"schemas": {"Post": {"properties": {"id": {"type": "integer"}, "title": {**text, "maxLength": 120}, "body": text}}}}, "info": {"title": "The API of orders"}},
            {"paths": {"/refunds": {"get": {"summary": "All refunds", "responses": {"200": {"description": "The list", "content": {"application/json": {"example": {"id": 1, "title": "Refund", "body": "One mail"}}}}}}}}},
        ):
            with self.subTest(data):
                ((title, text_of_it),) = self.documents(data)
                self.assertEqual(title, "file.json")
                shown = "".join(line.partition(" ")[2] for line in text_of_it.splitlines())
                self.assertEqual("".join(json.dumps(data, ensure_ascii=False).split()), "".join(shown.split()))

    def test_an_export_with_only_the_first_tickets_says_so(self) -> None:
        ticket = {"key": "PAY-7", "summary": "Refund", "description": "Two mails"}
        for more in ({"total": 120, "maxResults": 1}, {"nextPageToken": "x"}, {"_links": {"next": "/x"}}):
            with self.subTest(more):
                (row,) = [u for u in self.compile(self.file("file.json", {"issues": [ticket], **more}))["unavailable_sources"] if u["type"] == "file"]
                self.assertEqual((row["title"], row["reason"]), ("the rest of file.json", "the list in it is longer: export all of it, and pass that with `--doc`"))

    def test_each_ticket_in_an_export_is_a_document(self) -> None:
        """In one document, the limit of the last ticket was one of the first."""
        path = self.file("file.json", {"issues": [{"key": f"PAY-{n}", "summary": "Refund", "description": f"AC-{n}: at most {n} mails"} for n in (7, 8)]})
        contract = self.compile(path)
        self.assertEqual([(d["title"], d["src"], d["text"][1:]) for d in contract["documents"]], [(f"Jira PAY-{n}: Refund", f"jira:PAY-{n}#", [f"L3 AC-{n}: at most {n} mails"]) for n in (7, 8)])
        self.assertEqual([s["ref"] for s in contract["sources"]], [f"{path}#PAY-{n}" for n in (7, 8)])
        self.assertEqual([(r["id"], r["source_ref"]) for r in contract["requirements"]], [(f"AC-{n}", f"jira:PAY-{n}#L3") for n in (7, 8)])

    def test_an_odd_document_in_an_export_costs_only_itself(self) -> None:
        for reader, export, read, unread in (
            ("ticket_to_markdown", {"issues": [{"key": f"PAY-{n}", "summary": "Refund", "description": f"{n} mails"} for n in (7, 8, 9)]}, ["Jira PAY-7: Refund", "Jira PAY-9: Refund"], "PAY-8"),
            ("page_to_markdown", {"results": [{"id": str(n), "title": f"Rules {n}", "body": f"{n} mails"} for n in (7, 8, 9)]}, ["Rules 7 (7)", "Rules 9 (9)"], "Rules 8"),
        ):
            path = self.file("file.json", export)
            with self.subTest(reader), a_reader_that_fails(reader, "8"):
                contract = self.compile(path)
                self.assertEqual([d["title"] for d in contract["documents"]], read)
                self.assertEqual({u["ref"]: "nobody expected that" in u["reason"] for u in contract["unavailable_sources"] if u["type"] == "file"}, {f"{path}#{unread}": True})

    def test_an_export_of_atlassian_is_one(self) -> None:
        page, ticket = {"id": "900", "title": "Rules", "body": "One mail"}, {"key": "PAY-7", "summary": "Refund", "description": "Two mails"}
        for data, titles in (
            (page, ["Rules (900)"]), ({"pages": [page]}, ["Rules (900)"]), ([ticket], ["Jira PAY-7: Refund"]), ({"key": "PAY-7", "description": "Two mails", "issuetype": {"name": "Bug"}}, ["Jira PAY-7: "]),
            ({"issues": [ticket], "total": 1, "isLast": True}, ["Jira PAY-7: Refund"]), ({**page, "spaceId": "7", "steps": ["Click on refund"]}, ["Rules (900)"]), ({**page, "note": "Click on refund", "_links": {"webui": "/spaces/PAY/pages/900"}}, ["Rules (900)"]), ({**page, "body": {"storage": {"value": "x"}}, "note": "a b"}, ["Rules (900)"]),
        ):
            with self.subTest(data):
                found = self.documents(data)
                self.assertEqual([title for title, _ in found], titles)
                self.assertEqual("Click on refund" in found[0][1], "Click on refund" in json.dumps(data))


if __name__ == "__main__":
    unittest.main()
