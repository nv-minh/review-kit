#!/usr/bin/env python3
"""A link is found in every text, and two addresses of one document are one document."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import doc_links  # noqa: E402

WIKI = "https://acme.atlassian.net/wiki"


class FindLinksTests(unittest.TestCase):
    def test_a_link_ends_where_the_text_goes_on(self) -> None:
        for text in (
            f"See {WIKI}/x/1.", f"([page]({WIKI}/x/1))", f"<{WIKI}/x/1>", f'"{WIKI}/x/1"', f"`{WIKI}/x/1`", f"{WIKI}/x/1を参照", f"（{WIKI}/x/1）", f"{WIKI}/x/1、他", f"| {WIKI}/x/1 |",
            f"**{WIKI}/x/1**", f"{WIKI}/x/1\\\n", f"[{WIKI}/x/1|{WIKI}/x/1]",
        ):
            with self.subTest(text):
                self.assertEqual(doc_links.find_links(text), [f"{WIKI}/x/1"])

    def test_signs_of_a_converter_are_undone(self) -> None:
        self.assertEqual(
            doc_links.find_links("https://www.figma.com/design/k\\_1/My\\-App?node\\-id=1\\-2&amp;t=x https://acme.io/a_(b)"),
            ["https://www.figma.com/design/k_1/My-App?node-id=1-2&t=x", "https://acme.io/a_(b"],
        )

    def test_each_link_is_there_once_and_in_order(self) -> None:
        self.assertEqual(doc_links.find_links("https://b.io https://a.io https://b.io"), ["https://b.io", "https://a.io"])
        self.assertEqual(doc_links.find_links(""), [])


    def test_the_words_of_a_link_are_the_title(self) -> None:
        text = f"[Order\\_export](<{WIKI}/x/1>) and [Rows]({WIKI}/x/2 \"tip\"), [{WIKI}/x/3]({WIKI}/x/3), {WIKI}/x/4, [here]({WIKI}/x/1)"
        self.assertEqual(doc_links.link_titles(text), {f"{WIKI}/x/1": "Order_export", f"{WIKI}/x/2": "Rows"})


class ReadLinkTests(unittest.TestCase):
    def test_every_address_of_a_document_names_the_same_document(self) -> None:
        for kind, name, urls in (
            ("confluence", "123456", (
                f"{WIKI}/spaces/PAY/pages/123456/Orders+%26+Mails", f"{WIKI}/spaces/PAY/pages/123456", f"{WIKI}/pages/123456", f"{WIKI}/pages/viewpage.action?spaceKey=PAY&pageId=123456",
                f"{WIKI}/spaces/PAY/pages/edit-v2/123456?draftShareId=1", f"{WIKI}/spaces/PAY/blog/2026/01/31/123456/News", f"{WIKI}/pages/resumedraft.action?draftId=123456",
                "https://confluence.acme.co.jp/pages/viewpage.action?pageId=123456",
            )),
            ("confluence", "18344931", (f"{WIKI}/x/4_sXAQ", f"{WIKI}/spaces/PAY/pages/18344931/x")),
            ("jira", "PAY-7", (
                "https://acme.atlassian.net/browse/PAY-7", "https://acme.atlassian.net/browse/PAY-7?focusedCommentId=1", "https://acme.atlassian.net/jira/software/projects/PAY/boards/1?selectedIssue=PAY-7",
                "https://acme.atlassian.net/jira/software/c/projects/PAY/issues/PAY-7", "https://jira.acme.co.jp/browse/PAY-7",
            )),
            ("figma", "abc/1:2", ("https://www.figma.com/design/abc/App?node-id=1-2&t=x", "https://figma.com/file/abc/App?node-id=1%3A2", "figma://abc/1:2")),
            ("figma", "abc/", ("https://www.figma.com/design/abc/App", "https://www.figma.com/file/abc", "figma://abc")),
            ("google_sheets", "s1", ("https://docs.google.com/spreadsheets/d/s1/edit#gid=0", "https://docs.google.com/spreadsheets/u/0/d/s1/")),
            ("google_drive", "d1", ("https://docs.google.com/document/d/d1/edit", "https://drive.google.com/file/d/d1/view?usp=sharing", "https://drive.google.com/open?id=d1")),
            ("github_issue", "acme/shop#70", ("https://github.com/acme/shop/issues/70", "https://github.com/acme/shop/issues/70#issuecomment-1")),
        ):
            for url in urls:
                with self.subTest(url):
                    link = doc_links.read_link(url)
                    self.assertEqual((link.kind, link.name), (kind, name))

    def test_what_nobody_can_read_here_is_still_a_document(self) -> None:
        for url, kind in (
            (f"{WIKI}/spaces/PAY/whiteboard/77", "confluence"), (f"{WIKI}/spaces/PAY/database/78", "confluence"), ("https://confluence.acme.co.jp/display/PAY/Orders", "confluence"),
            ("https://www.notion.so/acme/Orders-1f", "document"), ("https://acme.sharepoint.com/:x:/s/pay/E1", "document"), ("https://miro.com/app/board/o9", "document"),
            ("https://app.diagrams.net/#G1a2B3c", "document"), ("https://acme.backlog.jp/view/PAY-7", "document"), ("https://acme.slack.com/archives/C1/p2", "document"), ("https://acme.io/files/orders.xlsx?dl=1", "document"),
            *((f"https://acme.io/files/orders.{suffix}", "document") for suffix in ("rtf", "odt", "msg", "eml", "mht", "vsd")),
            ("https://github.com/acme/shop/blob/main/docs/orders.md", "github"), ("https://github.com/acme/shop/wiki/Orders", "github"),
            ("https://github.com/user-attachments/files/1/orders.xlsx", "document"), ("https://github.com/acme/shop/files/1/orders.xlsx", "document"),
        ):
            with self.subTest(url):
                link = doc_links.read_link(url, owners=("Acme",))
                self.assertEqual((link.kind, link.is_page), (kind, False))
                self.assertTrue(link.name)

    def test_other_links_are_no_documents(self) -> None:
        for url in (
            "https://acme.io", "https://github.com/acme/shop/pull/5", "https://github.com/acme/shop/commit/ab12", "https://github.com/other/lib/blob/main/CHANGELOG.md", "https://github.com/acme",
            "https://pkg.go.dev/context", "https://notion.example.com/a", "https://acme.atlassian.net/", "https://acme.atlassian.net/jira/software/projects/PAY/boards/1", f"{WIKI}/spaces/PAY/overview",
            "https://github.com/user-attachments/assets/1", "http://[broken", "not a link", "https://www.figma.com/api/mcp/asset/1f2e3d4c-aa", "https://www.figma.com/blog/abc", "https://www.figma.com/community/file/1",
        ):
            with self.subTest(url):
                self.assertEqual(doc_links.read_link(url, owners=("acme",)).kind, "")

    def test_an_application_keeps_the_address_of_a_document_behind_the_sign(self) -> None:
        for url, name in (
            ("https://app.diagrams.net/#G1a2B3c", "app.diagrams.net/#G1a2B3c"), ("https://tool.acme.io/#/orders/7", "tool.acme.io/#/orders/7"), ("https://tool.acme.io/app/#!/orders/8", "tool.acme.io/app/#!/orders/8"),
            ("https://tool.acme.io/orders#rules", "tool.acme.io/orders"), ("https://acme.io/#prices", ""),
        ):
            with self.subTest(url):
                self.assertEqual([doc_links.read_link(link).name for link in doc_links.find_links(f"See [it]({url}).")], [name])

    def test_a_page_is_one_that_can_be_asked_for_by_its_number(self) -> None:
        self.assertEqual([doc_links.read_link(f"{WIKI}/{path}").is_page for path in ("pages/900", "x/4_sXAQ", "spaces/PAY/whiteboard/77")], [True, True, False])
        self.assertEqual(doc_links.read_link(f"{WIKI}/pages/900").host, "acme.atlassian.net")


if __name__ == "__main__":
    unittest.main()
