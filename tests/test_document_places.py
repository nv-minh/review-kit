#!/usr/bin/env python3
"""How a text points at a document and at a place in it. What is read wrong here gets looked up, compared or set aside in the wrong document."""

from __future__ import annotations

import unittest
from typing import Any, Dict, List, Sequence

import pipeline_support  # noqa: F401  (puts the repo on sys.path)

from core.document_places import Documents, Place


def document(title: str, src: str, *places: str) -> Dict[str, Any]:
    return {"title": title, "src": src, "text": [f"{place} Some words." for place in places], "parts": []}


def reader_of(documents: List[Dict[str, Any]], sources: Sequence[Dict[str, Any]] = ()) -> Documents:
    return Documents([{"source": n, **d} for n, d in enumerate(documents)], sources)


LINES = ("L1", "L3", "L5", "L7", "L8", "L9")
DOCUMENTS = [
    document("refund.md", "md:refund.md#", *LINES),
    document("Refund (900)", "confluence:900#", *LINES),
    document("PAY-7 Mails (901)", "confluence:901#", *LINES),
    document("Jira PAY-7: Refund list", "jira:PAY-7#", *LINES),
    document("GitHub Issue acme/shop#70: Prices", "gh:acme/shop#70#", *LINES),
    document("Screens.xlsx", "xlsx:Screens.xlsx:", *(f"{sheet}!R{n}" for sheet in ("Order list", "Orders", "PAY-7 (1)") for n in range(1, 7))),
    document("limits.csv", "csv:limits.csv!", "R1", "R2", "R3"),
    document("Shop (1:1)", "figma:Shop:", "1:1", "1:2", "I1:2;8:8", "9:9"),
    document("Shop (2:1)", "figma:Shop:", "2:1", "2:2", "9:9"),
]
SOURCES = [
    {"ref": "/run/refund.md"}, {"ref": "900", "url": "https://acme.example/wiki/spaces/PAY/pages/900/Refund"}, {"ref": "901"}, {"ref": "/run/PAY-7.json"}, {}, {"ref": "/run/Screens.xlsx"}, {},
    {"url": "https://www.figma.com/design/AbCdEf123456/Shop?node-id=1-1"}, {"url": "https://www.figma.com/design/AbCdEf123456/Shop?node-id=2-1"},
]
READER = reader_of(DOCUMENTS, SOURCES)
BOOK = "xlsx:Screens.xlsx:Order list"

# How an AI can write a place, and what it means: the document, the sheet or layer, and the lines. A question mark is something that is no place in it.
WAYS = {
    **dict.fromkeys((
        "md:refund.md#L3", "MD:Refund.md#l3", "md:refund.md#L03", "md:refund.md!R3", "md:refund.md#3", "md:refund.md:3", "md:refund.md:L3", "md:refund.md L3", "md:refund.md (L3)", "md:refund.md, L3",
        "md:refund.md line 3", "md:refund.md, dòng 3", "refund.md#L3", "refund.md:3", "docs/refund.md#L3", "`md:refund.md#L3`", "`md:refund.md`#L3", '"refund.md#L3"', "(md:refund.md#L3)", "md：refund.md＃L3",
        "md:refund.md#L3 (AC1)", "md:refund.md#L3 (R2)", "md:refund.md#L3: at most 100 rows", "md:refund.md#L3, 100 rows", "md:refund.md#L3, 2 GB", "AC1 (md:refund.md#L3)", "AC1, md:refund.md#L3", "詳細はrefund.md#L3を参照",
    ), ["md:refund.md 3"]),
    **dict.fromkeys((
        "md:refund.md#L3, md:refund.md#L9", "md:refund.md#L3; md:refund.md#L9", "md:refund.md#L3\nmd:refund.md#L9", "md:refund.md#L3,L9", "md:refund.md#L3, 9", "md:refund.md#L3, #L9", "md:refund.md#L3;L9",
        "md:refund.md#L3/L9", "md:refund.md#L3 and L9", "md:refund.md#L3 và 9", "md:refund.md#L3 (AC1), L9 (AC2)", "md:refund.md:3,9",
    ), ["md:refund.md 3", "md:refund.md 9"]),
    **dict.fromkeys((
        "md:refund.md#L3-L9", "md:refund.md#L3-9", "md:refund.md#L3–L9", "md:refund.md#L3 — L9", "md:refund.md#L3~9", "md:refund.md#L3..L9", "md:refund.md#L9-L3", "md:refund.md:3-9", "refund.md lines 3-9", "md:refund.md!R3-R9",
    ), ["md:refund.md 3-9"]),
    "md:refund.md#L3-L5, L7-L9": ["md:refund.md 3-5", "md:refund.md 7-9"],
    "md:refund.md#L9000": ["md:refund.md 9000"],
    **dict.fromkeys(("md:refund.md", "refund.md", "/run/refund.md", "md:refund.md#"), ["md:refund.md"]),
    **dict.fromkeys(("md:refund.md#the-key", "md:refund.md#3-limits", "md:refund.md#l10n", "md:refund.md: 3 rows", "md:refund.md (R3)", "md:refund.md, row 3", "refund.md, section Mails"), ["md:refund.md ?"]),
    **dict.fromkeys((
        "confluence:900#L3", "confluence:900!R3", "Refund (900)#L3", "Refund (900), L3", "Refund (900) line 3", "Refund（900）#L3", "(900)#L3", "Refund#L3", "Refund L3", "Refund: L3", "AC1, Refund#L3",
        "https://acme.example/wiki/spaces/PAY/pages/900/Refund#L3", "https://acme.example/wiki/spaces/PAY/pages/900/Refund+list#L3",
    ), ["confluence:900 3"]),
    **dict.fromkeys(("Refund", "Refund (900)", "“Refund”", "see Refund (900)"), ["confluence:900"]),
    **dict.fromkeys(("Refund (mục 2)", "Refund §2.3", "Refund section 2", "Refund: the limit", "the limit of Refund (900) is 9"), ["confluence:900 ?"]),
    **dict.fromkeys(("confluence:901#L3", "PAY-7 Mails (901)#L3", "PAY-7 Mails#L3"), ["confluence:901 3"]),
    **dict.fromkeys(("jira:PAY-7#L3", "PAY-7#L3", "PAY-7 L3", "PAY-07#L3", "Jira PAY-7: Refund list#L3", "https://acme.example/browse/PAY-7#L3"), ["jira:PAY-7 3"]),
    **dict.fromkeys(("gh:acme/shop#70#L3", "acme/shop#70#L3", "#70 L3", "GitHub Issue acme/shop#70: Prices#L3"), ["gh:acme/shop#70 3"]),
    "confluence:900#L3; confluence:901#L5": ["confluence:900 3", "confluence:901 5"],
    "Refund, PAY-7": ["confluence:900", "jira:PAY-7"],
    **dict.fromkeys((
        f"{BOOK}!R2", "Screens.xlsx:Order list!R2", "xlsx:Screens.xlsx:'Order list'!R2", "xlsx:Screens.xlsx:'Order list!R2'", f"{BOOK}!A2", f"{BOOK}!2", f"{BOOK}!L2", f"{BOOK}#R2", f"{BOOK} R2", f"{BOOK}, row 2",
        "xlsx:Screens.xlsx!Order list!R2", "Screens.xlsx, sheet Order list, row 2", "Screens.xlsx [Order list] R2", "xlsx:Order list!R2", f"{BOOK}!R2 (order limit)",
    ), ["xlsx:Screens.xlsx order list 2"]),
    **dict.fromkeys((f"{BOOK}!R2-R5", f"{BOOK}!R2-5", f"{BOOK}!R2-Order list!R5", f"{BOOK}!A2:D5", f"{BOOK}!A2-D5", f"{BOOK}!R5-R2"), ["xlsx:Screens.xlsx order list 2-5"]),
    **dict.fromkeys((f"{BOOK}!R2, R5", f"{BOOK}!R2, Order list!R5", f"{BOOK}!R2; {BOOK}!R5", f"{BOOK}!A2, B5", f"{BOOK}!R2,5"), ["xlsx:Screens.xlsx order list 2", "xlsx:Screens.xlsx order list 5"]),
    f"{BOOK}!R2, Orders!R5": ["xlsx:Screens.xlsx order list 2", "xlsx:Screens.xlsx orders 5"],
    "xlsx:Screens.xlsx:Orders!R2": ["xlsx:Screens.xlsx orders 2"],
    "xlsx:Screens.xlsx:PAY-7 (1)!R2": ["xlsx:Screens.xlsx pay-7 (1) 2"],
    **dict.fromkeys((BOOK, f"{BOOK} (AC1)", "Screens.xlsx, sheet Order list"), ["xlsx:Screens.xlsx order list"]),
    **dict.fromkeys(("xlsx:Screens.xlsx!R2", "Screens.xlsx, row 2", "xlsx:Screens.xlsx:Order lists!R2", "Screens.xlsx, the limit of all orders"), ["xlsx:Screens.xlsx ?"]),
    **dict.fromkeys(("csv:limits.csv!R2", "limits.csv:2", "limits.csv row 2", "limits.csv L2", "csv:limits.csv#L2"), ["csv:limits.csv 2"]),
    **dict.fromkeys(("figma:Shop:1:2", "Figma:shop:1:2", "figma:Shop:1-2", "figma:Shop, node 1:2"), ["figma:Shop 1:2"]),
    "figma:Shop:I1:2;8:8": ["figma:Shop i1:2;8:8"],
    **dict.fromkeys(("figma:Shop:1:2, 2:2", "figma:Shop:1:2; 2:2", "figma:Shop:1:2;2:2", "figma:Shop:1:2; figma:Shop:2:2"), ["figma:Shop 1:2", "figma:Shop 2:2"]),
    **dict.fromkeys(("Shop (1:1)", "figma:Shop:1:1", "https://www.figma.com/design/AbCdEf123456/Shop?node-id=1-1"), ["figma:Shop"]),
}
NOTHING = (
    "refunds.md#L3", "new-refund.md#L3", "my_refund.md#L3", "old.refund.md#L3", "refund.mdx#L3", "refund.service.ts:12", "refund/list.ts:3", "confluence:9000#L3", "confluence:90#L3", "(90)", "PAY-70", "PAY-71#L3", "XPAY-7", "shop#70", "acme/shop#701",
    "Refund policy", "Refunds", "the refund", "900 rows", "at 1:1", "Refunded: 3", "返金", "L3", "3", "AC1", "Order list!R9", "figma:Shop", "figma:Shop:7:7", "node 1:2", "", "-", "n/a", None, 7, [],
)


def shown(reader: Documents, text: Any, by_title: bool = True) -> List[str]:
    rows = []
    for mention in reader.mentions(text, by_title=by_title):
        name = reader.documents[mention.document]["src"][:-1]
        for place in mention.places:
            lines = f" {place.first}" + (f"-{place.last}" if place.last != place.first else "") if place.first else ""
            rows.append(f"{name}{f' {place.part}' if place.part else ''}{lines}")
        if not mention.places:
            rows.append(name + (" ?" if mention.has_more else ""))
    return rows


class PlaceTests(unittest.TestCase):
    def test_a_place_is_read_however_it_is_written(self) -> None:
        for text, places in WAYS.items():
            with self.subTest(text):
                self.assertEqual(shown(READER, text), places)

    def test_a_line_belongs_to_the_name_in_front_of_it(self) -> None:
        """The file or the document there can be one that nobody read, such as a file of the code."""
        for text, places in {
            **dict.fromkeys((
                "md:refund.md#L3, svc/a.py#L11", "md:refund.md#L3; svc/a.py:11", "md:refund.md#L3; svc/a.py line 11", "md:refund.md#L3 (svc/a.py, line 11)", "refund.md#L3, prices.md#L5", "md:refund.md#L3; confluence:999#L5",
                "md:refund.md#L3; Prices (999)#L5", "md:refund.md#L3; svc/a.py, line 11, L12", "md:refund.md#L3; svc/Makefile:L11", "docs/refund.md?plain=1#L3;Prices#L5", "docs/refund.md?plain=1#L3,Prices#L5",
            ), ["md:refund.md 3"]),
            "PAY-7, PAY-8#L5": ["jira:PAY-7 ?"], "Refund, prices.md#L5": ["confluence:900 ?"], "refund.md, prices.md, line 5": ["md:refund.md ?"], "docs/refund.md?plain=1 svc/Makefile:11": ["md:refund.md ?"],
            **dict.fromkeys((f"{BOOK}!R2; Prices!R5", f"{BOOK}!R2, xlsx:Prices.xlsx:List!R5", f"{BOOK}!R2, Prices.xlsx:Orders!R5"), ["xlsx:Screens.xlsx order list 2"]),
            **dict.fromkeys(("md:refund.md (see #L9)", "md:refund.md: #L9", "md:refund.md §2.3, line 9", "md:refund.md: at most 100 rows (line 9)", "md:refund.md: orders.amount_cents, line 9"), ["md:refund.md 9"]),
        }.items():
            with self.subTest(text):
                self.assertEqual(shown(READER, text), places)

    def test_a_number_that_no_line_can_have_is_no_place(self) -> None:
        """Python refuses to read one with more than 4300 digits."""
        for text in ("md:refund.md#L{}", "md:refund.md#L3-L{}", "md:refund.md line {}", f"{BOOK}!A{{}}"):
            with self.subTest(text):
                self.assertEqual(shown(READER, text.format("9" * 5000)), shown(READER, text.format("x")))

    def test_a_document_without_an_address_changes_nothing(self) -> None:
        """Somebody can write a contract by hand."""
        reader = reader_of([{"title": "Notes", "text": ["L3 Some words."]}, *DOCUMENTS])
        self.assertEqual((shown(reader, "Notes#L3; PAY-7#L3"), shown(reader, "Notes")), (["jira:PAY-7 3"], []))

    def test_what_is_like_a_name_names_nothing(self) -> None:
        for text in NOTHING:
            with self.subTest(text):
                self.assertEqual(shown(READER, text), [])

    def test_the_layer_tells_which_design_is_meant(self) -> None:
        for text, designs in {"figma:Shop:1:2": [7], "figma:Shop:2:2": [8], "figma:Shop:9:9": [7, 8], "Shop (2:1)": [8], "Shop": [], "figma:Shop:1:2, 2:2": [7, 8]}.items():
            with self.subTest(text):
                self.assertEqual([mention.document for mention in READER.mentions(text, by_title=True)], designs)

    def test_a_title_in_a_sentence_can_be_any_word(self) -> None:
        for text, places in {"Refund": [], "Refund: 3 rows": [], "Refund (900) says so": ["confluence:900 ?"], "Refund (900)": ["confluence:900"], "Jira PAY-7: Refund list": ["jira:PAY-7"], "PAY-7 Mails (901)": ["confluence:901"]}.items():
            with self.subTest(text):
                self.assertEqual(shown(READER, text, by_title=False), places)

    def test_a_name_of_two_documents_means_none(self) -> None:
        reader = reader_of([document("Limits (900)", "confluence:900#", *LINES), document("Limits (901)", "confluence:901#", *LINES), document("a/limits.md", "md:a/limits.md#", *LINES), document("b/limits.md", "md:b/limits.md#", *LINES)])
        for text, places in {"Limits#L3": [], "limits.md#L3": [], "Limits (901)#L3": ["confluence:901 3"], "b/limits.md:3": ["md:b/limits.md 3"], "docs/b/limits.md:3": ["md:b/limits.md 3"]}.items():
            with self.subTest(text):
                self.assertEqual(shown(reader, text), places)

    def test_a_number_as_a_title_is_still_a_line(self) -> None:
        reader = reader_of([*DOCUMENTS, document("3 (905)", "confluence:905#", *LINES)], SOURCES)
        self.assertEqual(shown(reader, "md:refund.md#L1, 3"), ["md:refund.md 1", "md:refund.md 3"])
        self.assertEqual(shown(reader, "3 (905)#L1"), ["confluence:905 1"])

    def test_a_sheet_that_two_workbooks_have_needs_the_name_of_one(self) -> None:
        reader = reader_of([document(name, f"xlsx:{name}:", "Limits!R1", "Limits!R2", *more) for name, *more in (("Old.xlsx",), ("New.xlsx", "Prices!R1"))])
        for text, places in {"xlsx:Limits!R2": [], "xlsx:Prices!R1": ["xlsx:New.xlsx prices 1"], "New.xlsx:Limits!R2": ["xlsx:New.xlsx limits 2"], "Old.xlsx": ["xlsx:Old.xlsx"], "Old.xlsx!R2": ["xlsx:Old.xlsx limits 2"], "Old.xlsx row 2": ["xlsx:Old.xlsx limits 2"]}.items():
            with self.subTest(text):
                self.assertEqual(shown(reader, text), places, "a workbook with one sheet needs no name of the sheet")

    def test_a_list_of_documents_has_nothing_but_their_names(self) -> None:
        """What is set aside is not compared, so a text that speaks of a part must not set the whole document aside."""
        for text, documents in {
            "Refund (900)": [1], "refund": [1], "confluence:900": [1], "confluence:900#": [1], "`confluence:900` — Refund (900)": [1], "- Refund (900)": [1], "[Refund (900)]": [1], "https://acme.example/wiki/spaces/PAY/pages/900/Refund": [1],
            "PAY-7 Mails (901)": [2], "PAY-7 Mails": [2], "PAY-7": [3], "Jira PAY-7: Refund list": [3], "#70": [4], "GitHub Issue acme/shop#70: Prices": [4], "Shop (1:1)": [7], "figma:Shop:2:1": [8], "limits.csv": [6],
            "Refund (900), PAY-7 Mails (901)": [1, 2], "Refund (900); PAY-7 Mails (901)": [1, 2], "Refund (900)\n\nPAY-7 Mails (901)": [1, 2],
            "Refund (900), section Mails": [], "Refund (900)#Mails": [], "Refund (900) - PAY-7 Mails": [], "confluence:900#L5": [], "all of Refund (900) but L5": [], "Refund (900) and Prices": [], "the page Refund (900)": [], "Refund (900) or PAY-7": [], "Refund policy": [],
            "xlsx:Screens.xlsx": [5], "xlsx:Screens.xlsx:Orders": [], "figma:Shop": [], "figma:Shop:1:2": [], "Shop": [], "": [], "AC1": [],
        }.items():
            with self.subTest(text):
                self.assertEqual(sorted(READER.only_names(text)), documents)

    def test_a_range_holds_its_lines_in_the_same_sheet(self) -> None:
        whole, sheet, rows = Place(5), Place(5, "orders"), Place(5, "orders", 2, 4)
        self.assertTrue(whole.holds(sheet) and whole.holds(rows) and sheet.holds(rows) and rows.holds(Place(5, "orders", 3, 3)) and rows.holds(rows))
        for other in (Place(5, "orders", 5, 5), Place(5, "orders", 1, 2), Place(5, "order list", 3, 3), Place(4, "orders", 3, 3), sheet, whole):
            self.assertFalse(rows.holds(other), other)
        self.assertFalse(sheet.holds(whole))


if __name__ == "__main__":
    unittest.main()
