#!/usr/bin/env python3
"""A link is found in every text, and two addresses of one document are one document."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from urllib.parse import quote

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import doc_links  # noqa: E402

WIKI = "https://acme.atlassian.net/wiki"


class FindLinksTests(unittest.TestCase):
    def test_a_link_ends_where_the_text_goes_on(self) -> None:
        for text in (
            f"See {WIKI}/x/1.", f"([page]({WIKI}/x/1))", f"<{WIKI}/x/1>", f'"{WIKI}/x/1"', f"`{WIKI}/x/1`", f"{WIKI}/x/1を参照", f"（{WIKI}/x/1）", f"{WIKI}/x/1、他", f"| {WIKI}/x/1 |",
            f"**{WIKI}/x/1**", f"~~{WIKI}/x/1~~", f"{WIKI}/x/1\\\n", f"[{WIKI}/x/1|{WIKI}/x/1]",
        ):
            with self.subTest(text):
                self.assertEqual(doc_links.find_links(text), [f"{WIKI}/x/1"])

    def test_signs_of_a_converter_are_undone(self) -> None:
        self.assertEqual(
            doc_links.find_links("https://www.figma.com/design/k\\_1/My\\-App?node\\-id=1\\-2&amp;t=x https://acme.io/a_(b)"),
            ["https://www.figma.com/design/k_1/My-App?node-id=1-2&t=x", "https://acme.io/a_(b"],
        )
        self.assertEqual(doc_links.find_links("[the \\[b\\]](https://acme.io/a_(b)) and [c](https://acme.io/c_(d)_e \"tip\")"), ["https://acme.io/a_(b)", "https://acme.io/c_(d)_e"])

    def test_an_address_may_have_letters_of_any_language(self) -> None:
        docs = "https://github.com/acme/shop/blob/main/docs"
        for address in (
            f"{docs}/注文仕様.md", f"{docs}/注文/上限.md", f"{docs}/order注文.md", f"{docs}/注文_v2-最新.md", f"{docs}/Đặc-tả.md", f"{docs}/đặc tả.md".replace(" ", "%20"), f"{docs}/か\u3099いよう.md", f"{docs}/01.概要", f"{docs}/order注文/a.md",
            f"{WIKI}/display/PAY/返金ルール", f"{WIKI}/display/PAY/Quy+định+hoàn+tiền", f"{WIKI}/display/PAY/Quy+định", "https://acme.sharepoint.com/sites/shop/仕様A.xlsx", "https://acme.io/search?q=注文&page=2", "https://acme.io/주문/규칙",
        ):
            for text in (f"See {address} for all", f"{address}", f"- {address}\n- b", f"（{address}）", f"{address}、他", f"[注文]({address})", f"[注文](<{address}>)", f"<{address}>を参照", f"[注文]({address} \"tip\")"):
                with self.subTest(text):
                    self.assertEqual(doc_links.find_links(text), [address])

    def test_japanese_goes_on_behind_an_address_without_a_space(self) -> None:
        for text, address in (
            ("https://acme.io/browse/PAY-7を参照", "https://acme.io/browse/PAY-7"), ("https://acme.io/docs/を参照", "https://acme.io/docs/"), ("https://acme.io/docs/に記載.", "https://acme.io/docs/"), ("https://acme.io/a.mdを参照", "https://acme.io/a.md"),
            ("https://acme.io/PAY-7です.See it", "https://acme.io/PAY-7"), ("https://acme.io/a?b=1の場合", "https://acme.io/a?b=1"), ("https://acme.io/PAY-7를 참고", "https://acme.io/PAY-7"), ("https://acme.io/PAY-7「上限」", "https://acme.io/PAY-7"),
        ):
            with self.subTest(text):
                self.assertEqual(doc_links.find_links(text), [address])
        for text in ("https://acme.io/aとhttps://acme.io/b", "https://acme.io/a、https://acme.io/b", "[a](https://acme.io/a)と<https://acme.io/b>"):
            self.assertEqual(doc_links.find_links(text), ["https://acme.io/a", "https://acme.io/b"])
        self.assertEqual(doc_links.find_links("https://acme.io/仕様とhttps://acme.io/b")[1:], ["https://acme.io/b"])

    def test_links_that_stand_next_to_each_other(self) -> None:
        two = [f"{WIKI}/x/1", f"{WIKI}/x/2"]
        for between in (",", ";", ", ", ";;", "|", "、", "と", ""):
            with self.subTest(between):
                self.assertEqual(doc_links.find_links(f"See {between.join(two)}."), two)

    def test_a_link_as_slack_writes_it(self) -> None:
        for text in (f"<{WIKI}/x/1|注文仕様書>", f"<{WIKI}/x/1|Spec>を参照", f"<{WIKI}/x/1|Order limits>", f"<{WIKI}/x/1|{WIKI}/x/1>", f"<{WIKI}/x/1|>"):
            with self.subTest(text):
                self.assertEqual(doc_links.find_links(text), [f"{WIKI}/x/1"])

    def test_what_is_no_address_stops_nothing(self) -> None:
        """`urlsplit` takes the brackets for an address with numbers, and gives up."""
        for text in ("[Staging](https://[branch].staging.acme.io/orders)", "<https://[branch].staging.acme.io/orders>", "https://[::1", "[a](https://acme.io]/b)", "[a](https://[)", "https://acme.io:port/a"):
            with self.subTest(text):
                self.assertIn(f"{WIKI}/x/1", doc_links.find_links(f"{text} {WIKI}/x/1"))
                doc_links.link_titles(text)
                self.assertEqual([doc_links.read_link(url).kind for url in doc_links.find_links(text)], [""] * len(doc_links.find_links(text)))

    def test_a_number_ends_where_words_go_on(self) -> None:
        for text, key in ((f"{WIKI}/spaces/PAY/pages/901と設計.md", "confluence:901"), (f"{WIKI}/spaces/PAY/pages/901/上限と設計.md を参照", "confluence:901"), ("https://acme.atlassian.net/browse/PAY-7と設計.md", "jira:PAY-7")):
            with self.subTest(text):
                self.assertEqual([doc_links.read_link(url).key for url in doc_links.find_links(text)], [key])

    def test_a_part_of_an_address_that_only_looks_like_a_short_one(self) -> None:
        for address, name in ((f"{WIKI}/display/x/Orders", "display/x/Orders"), (f"{WIKI}/spaces/x/Orders", "acme.atlassian.net/wiki/spaces/x/Orders"), (f"{WIKI}/x/1", str(int.from_bytes(b"\xd4", "little"))), ("https://wiki.acme.io/x/1", "212"), ("https://acme.io/confluence/x/1", "212")):
            with self.subTest(address):
                self.assertEqual(doc_links.read_link(address).name, name)

    def test_an_address_as_a_phone_or_a_browser_writes_it(self) -> None:
        for text in ("See Https://acme.atlassian.net/wiki/x/1", "HTTPS://acme.atlassian.net/wiki/x/1", "acme.atlassian.net/wiki/x/1", "[page](acme.atlassian.net/wiki/x/1)", "詳細はacme.atlassian.net/wiki/x/1を参照", "<Https://acme.atlassian.net/wiki/x/1>"):
            with self.subTest(text):
                self.assertEqual(doc_links.find_links(text), [f"{WIKI}/x/1"])
        self.assertEqual(doc_links.find_links("acme.atlassian.net/wiki/x/1?from=https://acme.io"), [f"{WIKI}/x/1?from=https://acme.io", "https://acme.io"])
        self.assertEqual(doc_links.find_links("www.figma.com/design/abc/App?node-id=1-2 figma.com/file/abc docs.google.com/document/d/1/edit"), [
            "https://www.figma.com/design/abc/App?node-id=1-2", "https://figma.com/file/abc", "https://docs.google.com/document/d/1/edit",
        ])
        for text in ("ann@acme.atlassian.net/wiki", "ftp://acme.atlassian.net/wiki/x/1", "my.docs.google.com/a", "github.com/acme/shop/pay", "acme.atlassian.net", "https://acme.io/?u=acme.atlassian.net/wiki/x/1"):
            self.assertEqual([url for url in doc_links.find_links(text) if "?u=" not in url], [], text)

    def test_each_link_is_there_once_and_in_order(self) -> None:
        self.assertEqual(doc_links.find_links("https://b.io https://a.io https://b.io"), ["https://b.io", "https://a.io"])
        self.assertEqual(doc_links.find_links(""), [])


    def test_an_address_inside_another_one_counts(self) -> None:
        page = f"{WIKI}/spaces/PAY/pages/900/Orders"
        for url, expected in (
            (f"https://www.google.com/url?q={quote(page, safe='')}&sa=D&source=editors", [page]), (f"https://www.google.com/url?q={page}&sa=D", [page]),
            (f"https://apc01.safelinks.protection.outlook.com/?url={quote(page, safe='')}&data=05&reserved=0", [page]), (f"https://slack-redir.net/link?url={quote(page, safe='')}", [page]),
            ("https://www.figma.com/embed?embed_host=share&url=https%3A%2F%2Fwww.figma.com%2Fdesign%2Fabc%2FApp%3Fnode-id%3D1-2", ["https://www.figma.com/design/abc/App?node-id=1-2"]),
            ("https://embed.figma.com/design/abc/App?node-id=1-2", ["https://www.figma.com/design/abc/App?node-id=1-2"]),
            (f"https://id.acme.io/login?continue={quote(page, safe='')}", [f"https://id.acme.io/login?continue={quote(page, safe='')}", page]),
            ("https://acme.io/search?q=orders", ["https://acme.io/search?q=orders"]), ("https://www.google.com/url?q=orders", ["https://www.google.com/url?q=orders"]),
        ):
            with self.subTest(url):
                self.assertEqual(doc_links.find_links(f"See [the rules]({url})."), expected)
                self.assertEqual(doc_links.link_titles(f"See [the rules]({url})."), dict.fromkeys(expected, "the rules"))

    def test_the_words_of_a_link_are_the_title(self) -> None:
        text = f"[Order\\_export](<{WIKI}/x/1>) and [Rows]({WIKI}/x/2 \"tip\"), [{WIKI}/x/3]({WIKI}/x/3), {WIKI}/x/4, [here]({WIKI}/x/1)"
        self.assertEqual(doc_links.link_titles(text), {f"{WIKI}/x/1": "Order_export", f"{WIKI}/x/2": "Rows"})


    def test_a_link_without_its_site_is_made_whole(self) -> None:
        text = "[Rules](/wiki/x/1), [PAY-7](/browse/PAY-7 \"tip\"), [here](#rules), [b](//cdn.acme.io/x), [c](https://acme.io/c), rows (/wiki/x/3), [d](d.md)"
        whole = doc_links.with_site(text, "acme.atlassian.net")
        self.assertEqual(doc_links.find_links(whole), [f"{WIKI}/x/1", "https://acme.atlassian.net/browse/PAY-7", "https://acme.io/c"])
        self.assertEqual(whole.count("acme.atlassian.net"), 2)
        self.assertEqual(doc_links.with_site(text, ""), text)

    def test_a_document_may_be_linked_by_its_place(self) -> None:
        for text, places in (
            ("[Limits](limits.csv)", ["limits.csv"]), ("[Limits](./a/Order%20limits.md#part)", ["./a/Order limits.md"]), ("[Limits](<Order limits.md>)", ["Order limits.md"]),
            ("[Limits](../limits.xlsx \"tip\") and [Limits](../limits.xlsx)", ["../limits.xlsx"]), ("[Limits](limits (1).docx)", ["limits (1).docx"]), ("詳細は[上限](上限.md)を参照", ["上限.md"]),
            ("[link on C2] files/limits.csv", ["files/limits.csv"]), ("[link on C2:D3] https://acme.io/limits.csv", []),
            ("[a](#part), [b](https://acme.io/b.md), [c](mailto:pm@acme.io), [d](//acme.io/d.md), rows[0](limits.csv)", []), ("[Code](orders.py), ![flow](flow.png), [Folder](docs/)", []),
        ):
            with self.subTest(text):
                self.assertEqual(doc_links.find_places(text), places)


class ReadLinkTests(unittest.TestCase):
    def test_every_address_of_a_document_names_the_same_document(self) -> None:
        for kind, name, urls in (
            ("confluence", "123456", (
                f"{WIKI}/spaces/PAY/pages/123456/Orders+%26+Mails", f"{WIKI}/spaces/PAY/pages/123456", f"{WIKI}/pages/123456", f"{WIKI}/pages/viewpage.action?spaceKey=PAY&pageId=123456",
                f"{WIKI}/spaces/PAY/pages/edit-v2/123456?draftShareId=1", f"{WIKI}/spaces/PAY/blog/2026/01/31/123456/News", f"{WIKI}/pages/resumedraft.action?draftId=123456", f"{WIKI}/spaces/PAY/overview?homepageId=123456",
                "https://confluence.acme.co.jp/pages/viewpage.action?pageId=123456",
            )),
            ("confluence", "18344931", (f"{WIKI}/x/4_sXAQ", f"{WIKI}/spaces/PAY/pages/18344931/x")),
            ("confluence", "wiki/spaces/PAY", (f"{WIKI}/spaces/PAY", f"{WIKI}/spaces/PAY/", f"{WIKI}/spaces/PAY/overview")),
            ("jira", "PAY-7", (
                "https://acme.atlassian.net/browse/PAY-7", "https://acme.atlassian.net/browse/PAY-7?focusedCommentId=1", "https://acme.atlassian.net/jira/software/projects/PAY/boards/1?selectedIssue=PAY-7",
                "https://acme.atlassian.net/jira/software/c/projects/PAY/issues/PAY-7", "https://jira.acme.co.jp/browse/PAY-7",
                "https://acme.atlassian.net/browse/pay-7", "https://acme.atlassian.net/jira/software/projects/PAY/boards/1?selectedIssue=pay-7",
            )),
            ("figma", "abc/1:2", ("https://www.figma.com/design/abc/App?node-id=1-2&t=x", "https://figma.com/file/abc/App?node-id=1%3A2", "figma://abc/1:2")),
            ("figma", "abc/", ("https://www.figma.com/design/abc/App", "https://www.figma.com/file/abc", "figma://abc")),
            ("figma", "def/1:2", ("https://www.figma.com/design/abc/branch/def/App?node-id=1-2",)),
            ("google_sheets", "s1", ("https://docs.google.com/spreadsheets/d/s1/edit#gid=0", "https://docs.google.com/spreadsheets/u/0/d/s1/")),
            ("google_drive", "d1", ("https://docs.google.com/document/d/d1/edit", "https://drive.google.com/file/d/d1/view?usp=sharing", "https://drive.google.com/open?id=d1")),
            ("github_issue", "acme/shop#70", ("https://github.com/acme/shop/issues/70", "https://github.com/acme/shop/issues/70#issuecomment-1")),
            ("github_pr", "acme/shop#5", ("https://github.com/acme/shop/pull/5", "https://github.com/Acme/shop/pull/5/files#diff-1", "https://github.com/acme/shop/pull/5#discussion_r1")),
            ("github", "acme/shop/docs/orders.md", ("https://github.com/acme/shop/blob/main/docs/orders.md?plain=1", "https://raw.githubusercontent.com/acme/shop/main/docs/orders.md")),
            ("github", "acme/shop/docs/rules.xlsx", ("https://github.com/acme/shop/blob/main/docs/rules.xlsx",)), ("github", "acme/shop/wiki", ("https://github.com/acme/shop/wiki",)),
            ("github", "acme/shop/wiki/Orders", ("https://github.com/acme/shop/wiki/Orders",)), ("github", "acme/shop/discussions/7", ("https://github.com/acme/shop/discussions/7",)),
            ("document", "app.diagrams.net/#G1", ("https://app.diagrams.net/#G1", "https://app.diagrams.net#G1")),
            ("document", "www.notion.so/acme/Orders-1f?p=9a", ("https://www.notion.so/acme/Orders-1f?v=2&p=9a&pvs=4", "https://www.notion.so/acme/Orders-1f?p=9a")),
            ("document", "miro.com/app/board/o9", ("https://miro.com/app/board/o9/", "https://miro.com/app/board/o9/?share_link_id=4")),
            ("document", "acme.sharepoint.com/Doc.aspx?seq=1", ("https://acme.sharepoint.com/Doc.aspx?seq=1",)), ("document", "acme.slack.com/archives/C1/p2", ("https://acme.slack.com/archives/C1/p2",)),
        ):
            for url in urls:
                with self.subTest(url):
                    link = doc_links.read_link(url, owners=("acme",))
                    self.assertEqual((link.kind, link.name, link.key), (kind, name, f"{kind}:{name}"))

    def test_what_nobody_can_read_here_is_still_a_document(self) -> None:
        for url, kind in (
            (f"{WIKI}/spaces/PAY/whiteboard/77", "confluence"), (f"{WIKI}/spaces/PAY/database/78", "confluence"),
            ("https://acme.atlassian.net/l/cp/Q1w2", "confluence"), ("https://acme.atlassian.net/secure/attachment/1/orders.xlsx", "document"), ("https://confluence.acme.co.jp/display/PAY/Orders", "confluence"),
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

    def test_a_word_with_a_number_is_a_ticket_only_on_a_site_of_atlassian(self) -> None:
        self.assertEqual([doc_links.read_link(f"https://{host}/browse/shoes-12").key for host in ("acme.atlassian.net", "shop.acme.io")], ["jira:SHOES-12", ""])

    def test_other_links_are_no_documents(self) -> None:
        for url in (
            "https://acme.io", "https://acme.io/#prices", "https://github.com/acme/shop/commit/ab12", "https://github.com/acme/shop/blob/main/svc/a.py", "https://github.com/acme",
            "https://notion.example.com/a", "http://localhost:3000/a", "https://10.0.0.4/a", "https://miro.com/", "https://app.diagrams.net/", "https://help.miro.com/hc/1", "https://acme.atlassian.net/",
            "https://docs.google.com/document/u/0/", "https://github.com/user-attachments/assets/1", "http://[broken", "https://www.figma.com/api/mcp/asset/1f2e3d4c-aa", "https://www.figma.com/blog/abc", "https://www.figma.com/community/file/1",
        ):
            with self.subTest(url):
                self.assertEqual(doc_links.read_link(url, owners=("acme",)), doc_links.Link())

    def test_an_address_that_nobody_here_knows_has_only_a_name(self) -> None:
        """Then it is a quiet row in the list of unread documents. Two of them are one row only when they lead to the same."""
        for url, name in (
            ("https://pkg.go.dev/context", "pkg.go.dev/context"), ("https://acme.slack.com/team/U1", "acme.slack.com/team/U1"), ("https://tool.acme.io/archives/7", "tool.acme.io/archives/7"),
            ("https://docs.acme.io/orders", "docs.acme.io/orders"), ("https://acme.io/a", "acme.io/a"),
            ("https://tool.acme.io/orders?id=7&tab=2", "tool.acme.io/orders?id=7"), ("https://tool.acme.io/orders?pageId=8", "tool.acme.io/orders?pageId=8"), ("https://tool.acme.io/k/10/show#record=5", "tool.acme.io/k/10/show#record=5"),
            ("https://tool.acme.io/orders#rules", "tool.acme.io/orders"), ("https://tool.acme.io/#/orders/7", "tool.acme.io/#/orders/7"), ("https://tool.acme.io/app/#!/orders/8", "tool.acme.io/app#!/orders/8"),
            ("https://github.com/acme/shop/tree/main/docs/orders", "acme/shop/docs/orders"), ("https://github.com/other/lib/blob/main/docs/rules.md", "other/lib/docs/rules.md"),
            ("https://acme.atlassian.net/issues/?filter=12", "acme.atlassian.net/issues?filter=12"), (f"{WIKI}/label/PAY/orders", "acme.atlassian.net/wiki/label/PAY/orders"),
        ):
            with self.subTest(url):
                link = doc_links.read_link(url, owners=("acme",))
                self.assertEqual((link.kind, link.name, link.key), ("", name, ""))

    def test_a_page_is_one_that_can_be_asked_for_by_its_number(self) -> None:
        self.assertEqual([doc_links.read_link(f"{WIKI}/{path}").is_page for path in ("pages/900", "x/4_sXAQ", "spaces/PAY/whiteboard/77")], [True, True, False])
        self.assertEqual(doc_links.read_link(f"{WIKI}/pages/900").host, "acme.atlassian.net")


if __name__ == "__main__":
    unittest.main()
