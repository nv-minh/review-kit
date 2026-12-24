#!/usr/bin/env python3
"""What Atlassian's `twg` is asked for, and what is said when it answers only in part or not at all."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any, Optional, Sequence, Tuple

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import twg  # noqa: E402
from core.document_text import KEPT, LOST_IN_MARKDOWN, page_to_markdown  # noqa: E402
from core.tool_answers import NO_TEXT, is_unknown  # noqa: E402

SITE = "acme.atlassian.net"
PARTIAL = "twg returned partial results"


class FakeRun:
    """Stands for `rk_common.twg_run_json`. The first answer whose words are all in the command counts."""

    def __init__(self, *answers: Tuple[str, Any, Optional[str]]) -> None:
        self.answers, self.asked = answers, []  # type: Any, List[List[str]]

    def __call__(self, args: Sequence[str]) -> Tuple[Any, Optional[str]]:
        self.asked.append(list(args))
        return next(((data, error) for words, data, error in self.answers if set(words.split()) <= set(args)), (None, "no such command"))


def ticket(key: str) -> dict:
    return {"key": key, "fields": {"summary": f"Orders {key}"}}


class TicketTests(unittest.TestCase):
    def test_nothing_is_asked_without_a_key(self) -> None:
        run = FakeRun()
        self.assertEqual((twg.get_tickets(run, SITE, []), run.asked), (([], {}), []))

    def test_all_fields_of_all_tickets_are_asked_for_at_once(self) -> None:
        run = FakeRun(("workitem", [ticket("PAY-7"), ticket("PAY-8")], None))
        self.assertEqual(twg.get_tickets(run, SITE, ["PAY-7", "PAY-8"]), ([ticket("PAY-7"), ticket("PAY-8")], {}))
        self.assertEqual(run.asked, [["jira", "workitem", "get", "PAY-7", "PAY-8", "--site", SITE, "--full", "-o", "json"]])

    def test_what_an_answer_with_all_tickets_lacks_is_a_part_of_them(self) -> None:
        issues, unread = twg.get_tickets(FakeRun(("workitem", [ticket("PAY-7"), ticket("PAY-8")], PARTIAL)), SITE, ["PAY-7", "PAY-8"])
        self.assertEqual(([issue["missing"] for issue in issues], unread), ([[PARTIAL], [PARTIAL]], {}))

    def test_each_ticket_that_did_not_come_has_the_reason_that_belongs_to_it(self) -> None:
        rows = [ticket("PAY-7"), {"key": "PAY-8", "error": "you cannot see it"}]
        for error, expected in ((PARTIAL, PARTIAL), (None, twg.NOT_RETURNED)):
            with self.subTest(error):
                issues, unread = twg.get_tickets(FakeRun(("workitem", rows, error)), SITE, ["PAY-7", "PAY-8", "PAY-9"])
                self.assertEqual((issues, unread), ([ticket("PAY-7")], {"PAY-8": "you cannot see it", "PAY-9": expected}))
        self.assertTrue(is_unknown(twg.NOT_RETURNED), "an old `twg` says nothing about a ticket that does not exist")

    def test_a_ticket_that_comes_back_under_its_new_key_did_come(self) -> None:
        gone = {"key": "PAY-9", "error": "there is none"}
        for keys, rows, expected in (
            (["PAY-7", "PAY-9"], [ticket("WEB-3"), gone], {"PAY-9": "there is none"}),
            (["PAY-7", "PAY-8", "PAY-9"], [ticket("WEB-3"), gone], {"PAY-7": PARTIAL, "PAY-8": PARTIAL, "PAY-9": "there is none"}),  # nobody can tell which of the two it is
        ):
            with self.subTest(keys):
                self.assertEqual(twg.get_tickets(FakeRun(("workitem", rows, PARTIAL)), SITE, keys), ([ticket("WEB-3")], expected))


class PageTests(unittest.TestCase):
    PAGE = {"id": "900", "title": "Orders", "body": {"format": "html", "value": "<p>The rows.</p>"}}
    COMMENTS = {"results": [{"author": "Mai", "body": "Only paid ones."}]}

    def read(self, *answers: Tuple[str, Any, Optional[str]]) -> Tuple[dict, str, FakeRun]:
        run = FakeRun(*answers)
        page, why = twg.get_page(run, SITE, "900")
        return page or {}, why, run

    def test_a_page_comes_in_the_form_that_has_everything_and_with_its_comments(self) -> None:
        page, why, run = self.read(("get html", self.PAGE, None), ("comments", self.COMMENTS, None))
        self.assertEqual((why, page["comments"], page["comments_missed"], list(filter(None, page["missing"]))), ("", self.COMMENTS, "", []))
        self.assertIn("The rows.", page_to_markdown(page))
        self.assertEqual(run.asked, [
            ["confluence", "content", "get", "900", "--site", SITE, "--detail", "full", "--format", "html", "-o", "json"],
            ["confluence", "content", "comments", "list", "--id", "900", "--include-replies", "true", "--limit", "250", "--body-format", "md", "--site", SITE, "-o", "json"],
        ])

    def test_an_old_twg_that_only_knows_markdown_is_asked_again(self) -> None:
        old = {"id": "900", "title": "Orders", "markdown": "The rows."}
        page, _, _ = self.read(("get html", None, "unknown format"), ("get md", old, None), ("comments", self.COMMENTS, None))
        self.assertEqual((page["markdown"], list(filter(None, page["missing"]))), ("The rows.", [LOST_IN_MARKDOWN]))

    def test_what_twg_says_about_its_answer_stays_with_the_page(self) -> None:
        page, _, _ = self.read(("get html", self.PAGE, PARTIAL), ("comments", self.COMMENTS, "there are more"))
        self.assertEqual((list(filter(None, page["missing"])), page["comments_missed"]), ([PARTIAL, "some comments: there are more"], ""))

    def test_a_page_without_its_comments_says_why(self) -> None:
        for error, expected in (("unknown command", "unknown command"), (None, twg.NOT_RETURNED)):
            with self.subTest(error):
                page, _, _ = self.read(("get html", self.PAGE, None), ("comments", None, error))
                self.assertEqual((page["comments"], page["comments_missed"], list(filter(None, page["missing"]))), (None, expected, []))

    def test_a_page_that_did_not_come_has_the_last_reason(self) -> None:
        summary = {"id": "900", "title": "Orders"}
        for data, error, expected in ((None, "HTTP 403", "HTTP 403"), (summary, None, NO_TEXT), (None, None, twg.NOT_RETURNED)):
            with self.subTest(expected):
                page, why, run = self.read(("get html", None, "unknown format"), ("get md", data, error))
                self.assertEqual((page, why, len(run.asked)), ({}, expected, 2))

    def test_a_page_is_kept_with_all_its_words_in_one_text(self) -> None:
        page = {**self.PAGE, "comments": self.COMMENTS, "missing": ["", PARTIAL]}
        kept = twg.to_keep(page, "900", "a hint")
        self.assertEqual((kept["id"], kept["title"], kept["format"], kept["body"], kept["comments"], kept["missing"]), ("900", "Orders", KEPT, None, None, [PARTIAL]))
        self.assertEqual(kept["markdown"], "The rows.\n\n## Comments\n\n- [Mai] Only paid ones.")
        self.assertEqual(page_to_markdown(kept), kept["markdown"], "read again, it is the same")

    def test_a_kept_page_does_not_say_that_nobody_wrote_a_comment(self) -> None:
        kept = twg.to_keep({"id": "900", "markdown": "The rows."}, "900", "a hint")
        self.assertEqual((kept["title"], "comments" in kept), ("a hint", False))


if __name__ == "__main__":
    unittest.main()
