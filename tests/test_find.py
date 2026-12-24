#!/usr/bin/env python3
"""`rk find`: the lines of the documents that have a name of the code, for a lens that checks one name after another."""

from __future__ import annotations

import contextlib
import io
import json
import unicodedata
import unittest
from pathlib import Path
from typing import Any, Dict, List

from pipeline_support import PipelineTestCase, write_workbook

from core import cli, rk_common as rk, spec_ingest  # noqa: E402  (pipeline_support puts the repo on sys.path)

CHANGE = {
    "prs": [{"id": "shop#5", "owner": "acme", "repo": "shop-api", "title": "Monthly totals", "body": ""}],
    "logic_files": [{"filename": "services/shop/totals.go", "patch": "@@ -0,0 +1,2 @@ func ListMonthlyTotals()\n+func ListMonthlyTotals(shop_id string) {\n+}"}],
}


class FindTests(PipelineTestCase):
    def compile(self, **documents: str) -> None:
        self.read(*(self.write(f"{name}.md", text) for name, text in documents.items()))

    def read(self, *paths: Path) -> Dict[str, Any]:
        contract = spec_ingest.ingest_specs(spec_id="t", doc_paths=paths, slice_data=CHANGE, rules=rk.load_rules(profile="default"), discover_external=False)
        self.write("run/spec-contract.json", json.dumps(contract))
        return contract

    def find(self, *args: str, exit_code: int = 0) -> List[str]:
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            self.assertEqual(cli.main(["find", str(self.tmp / "run"), *args]), exit_code, printed.getvalue())
        return printed.getvalue().splitlines()

    def test_a_name_is_found_however_it_is_written(self) -> None:
        self.compile(orders="# Orders\n\nThe `order_id` is the key.\n\nThe page shows orderId.\n\n| Order ID | yes |\n|---|---|\n\nA reorder_idle job, and an orderIdentity.\n\nAll ORDER-IDs are kept.\n")
        first, *lines = self.find("order_id")
        self.assertEqual(first, "`order_id`: 4 lines in 1 document")
        self.assertEqual([line.split(" ")[0] for line in lines], [f"md:orders.md#L{n}" for n in (3, 5, 7, 12)])
        self.assertEqual(lines[1], "md:orders.md#L5 [Orders] The page shows orderId.", "the place to cite, and the heading above the line")

    def test_japanese_words_stand_next_to_others_without_a_border(self) -> None:
        self.compile(orders="# 注文一覧\n\nCSV出力は管理者だけが使える。\n\n返金1回につき1件のログを残す。\n\n注文idは必須。\n\n画面SCR012で返金する。\n")
        for name, lines in {"出力": [3], "返金": [5, 9], "注文": [1, 7], "ログ": [5], "SCR-012": [9], "csv": [3], "1件": [5], "id": [7], "CR012": []}.items():
            with self.subTest(name):
                self.assertEqual([line.split(" ")[0] for line in self.find(name)[1:]], [f"md:orders.md#L{n}" for n in lines])

    def test_a_vietnamese_word_is_no_part_of_another_one(self) -> None:
        self.compile(orders="# Quy tắc\n\nMã đơn là một số.\n\nĐơn đã đóng thì mãi mãi không mở lại.\n")
        for name in ("mã", unicodedata.normalize("NFD", "mã"), "MÃ ĐƠN"):
            with self.subTest(name):
                self.assertEqual(self.find(name)[1:], ["md:orders.md#L3 [Quy tắc] Mã đơn là một số."])
        self.assertEqual(len(self.find("đơn")), 3)

    def test_the_line_that_is_closest_to_the_change_comes_first(self) -> None:
        self.compile(mails="# Mails\n\nA mail has the currency of the buyer.\n", totals="# Totals\n\nThe currency of `ListMonthlyTotals` is that of the shop.\n")
        self.assertEqual([line.split("#")[0] for line in self.find("currency")[1:]], ["md:totals.md", "md:mails.md"])

    def test_a_long_line_shows_what_stands_around_the_name(self) -> None:
        self.compile(orders=f"# Orders\n\n{'Some words. ' * 60}The limit is 2GB for `orders.csv`. {'More words. ' * 60}\n")
        (_, line, how), other = self.find("orders.csv"), self.find("2 GB")
        self.assertIn("The limit is 2GB for `orders.csv`. More", line)
        self.assertLess(len(line), 420)
        self.assertIn("The limit is 2GB", other[1])
        self.assertEqual(how, "(`…` is a cut: the place, such as `md:orders.md#L3`, shows the whole line)")
        self.assertEqual("".join(self.find("md:orders.md#L3", "--around", "0")[1:]).count("words."), 120)
        self.compile(orders="# Orders\n\n" + f"{'Some words. ' * 60}`orders.csv`\n\n" * 3)
        self.assertEqual(["is a cut" in line for line in self.find("orders.csv")], [False, False, False, False, True], "once is enough")

    def test_what_is_not_shown_is_counted(self) -> None:
        rows = "".join(f"The currency number {n}.\n\n" for n in range(9))
        self.compile(a=f"# A\n\n{rows}", b="# B\n\nOne currency.\n")
        lines = self.find("currency", "--most", "3")
        self.assertEqual((lines[0], len(lines)), ("`currency`: 10 lines in 2 documents", 5))
        shown = [line.split("#")[0] for line in lines[1:4]]
        more = {name: count - shown.count(f"md:{name}.md") for name, count in (("a", 9), ("b", 1))}
        self.assertEqual(lines[4], "(+7 lines: " + ", ".join(f"{count} in md:{name}.md#" for name, count in more.items() if count) + ". `--most 10` shows all)")
        self.assertEqual(len(self.find("currency", "--most", "10")), 11)
        self.compile(a="# A\n\n" + "".join(f"The currency number {n}.\n\n" for n in range(50)), b="# B\n\nOne currency.\n")
        self.assertTrue(self.find("currency")[-1].endswith(". `--in md:a.md` shows more of that document)"), "nobody should read 51 lines at once")
        in_one = self.find("currency", "--in", "md:a.md")
        self.assertEqual((in_one[0], in_one[-1]), ("`currency`: 50 lines in 1 document", "(+42 lines: 42 in md:a.md#. `--most 40` shows more)"))
        self.assertTrue(self.find("currency", "--in", "md:a.md", "--most", "40")[-1].endswith(". `--most 50` shows all)"))

    def test_several_names_are_looked_up_at_once(self) -> None:
        self.compile(orders="# Orders\n\nThe `order_id` is the key.\n")
        self.assertEqual(self.find("refund_id", "order_id"), ["`refund_id`: no document has it", "", "`order_id`: 1 line in 1 document", "md:orders.md#L3 [Orders] The `order_id` is the key."])

    def test_a_place_shows_the_lines_around_it(self) -> None:
        self.compile(orders="# Orders\n\n" + "".join(f"Line {n}.\n\n" for n in range(1, 20)))
        self.assertEqual(self.find("md:orders.md#L9", "--around", "1"), ["`md:orders.md#L9`: orders.md", "L7 Line 3.", "L9 Line 4.", "L11 Line 5."])
        self.assertEqual(self.find("md:orders.md#L900"), ["`md:orders.md#L900`: orders.md has no such place"])

    def test_every_place_that_the_contract_cites_can_be_looked_up(self) -> None:
        """A lens copies the place of a row into its finding, and the judge looks it up. When nothing is there, a true finding gets lost."""
        table = "| Screen item | Table | Column | Required |\n|---|---|---|---|\n| Shop | shops | shop_id | yes |\n| Total | totals | amount_cents | must be <= 500 |\n"
        rules = "| Parameter | Condition | Error |\n|---|---|---|\n| shop_id | not empty | The shop is missing |\n"
        rows = [["Screen item", "Table", "Column"], ["Shop", "shops", "shop_id"], ["Total", "totals", "amount_cents"]]
        contract = self.read(
            self.write("totals.md", f"# Totals\n\n- AC1: A shop must see at most 100 rows.\n\n## Mapping\n\n{table}\n## Validation\n\n{rules}"),
            self.write("limits.csv", "Item,Rule\nTotal,The total must be at most 500 USD\n"),
            write_workbook(self.tmp / "Screens.xlsx", {"Monthly totals": rows, "Rules (1)": [["Notes"], ["`loadReport` must not take longer than 25 seconds"]]}),
            self.write("figma-items-A_1_2.json", '<frame id="1:2" name="Totals"><text id="1:3" name="Total of the month" /></frame>'),
            self.write("figma-items-A_2_2.json", '<frame id="2:2" name="Shops"><text id="2:3" name="Name of the shop" /></frame>'),
        )
        cited = {row["source_ref"] for table in (*rk.SPEC_LISTS, "limits_in_prose") for row in contract.get(table) or [] if not row["source_ref"].startswith("pr:")}
        self.assertEqual({place.partition(":")[0] for place in cited}, {"md", "csv", "xlsx", "figma"}, cited)
        for place in sorted(cited):
            with self.subTest(place):
                self.assertNotIn("no ", self.find(place, "--around", "0")[0])

    def test_the_place_of_a_sheet_with_several_words_is_whole(self) -> None:
        rows = [["No", "Item", "Rule"], *([str(n), f"Item {n}", f"The buyer sees the address {n}"] for n in range(1, 60)), ["60", "Shop", "shop_id is a number"]]
        self.read(write_workbook(self.tmp / "Screens.xlsx", {"Order list": rows}))
        line = self.find("shop_id")[1]
        self.assertEqual(line, "xlsx:Screens.xlsx:Order list!R61 [No | Item | Rule] | 60 | Shop | shop_id is a number |")
        self.assertEqual(self.find(line.split(" [")[0], "--around", "0")[1:], ["Order list!R61 | 60 | Shop | shop_id is a number |"])
        first = json.loads((self.tmp / "run/spec-contract.json").read_text(encoding="utf-8"))
        again = self.read(self.write("spec.json", json.dumps(first)))
        self.assertEqual([(d["text"], d["parts"]) for d in again["documents"]], [(d["text"], d["parts"]) for d in first["documents"]], "each part of the table still has its header")

    def test_two_files_with_one_name_are_two_documents(self) -> None:
        contract = self.read(*(self.write(f"{who}/spec.md", f"# Rules\n\nThe {who} sees the currency.\n") for who in ("buyer", "admin")), self.write("mails.md", "# Mails\n\nIt has no total.\n"))
        self.assertEqual([d["title"] for d in contract["documents"]], ["buyer/spec.md", "admin/spec.md", "mails.md"])
        self.assertEqual(self.find("currency", "--in", "admin"), ["`currency`: 1 line in 1 document", "md:admin/spec.md#L3 [Rules] The admin sees the currency."])
        self.assertEqual(self.find("md:admin/spec.md#L3", "--around", "0"), ["`md:admin/spec.md#L3`: admin/spec.md", "L3 The admin sees the currency."])

    def test_the_layer_of_a_design_is_found_in_whichever_design_has_it(self) -> None:
        """The designs in one file of Figma share the name of the file."""
        documents = [
            {"source": n, "title": f"Shop ({n}:1)", "src": "figma:Shop:", "text": [f"{n}:1 [frame] Screen {n}", f"{n}:2 [text] Total {n}", f"9:9 [text] Menu {n}"], "parts": []} for n in (1, 2)
        ]
        self.write("run/spec-contract.json", json.dumps({"schema": "review-kit.spec.v1", "documents": documents}))
        self.assertEqual(self.find("figma:Shop:2:2", "--around", "0"), ["`figma:Shop:2:2`: Shop (2:1)", "2:2 [text] Total 2"])
        self.assertEqual(self.find("figma:Shop:9:9", "--around", "0"), ["`figma:Shop:9:9`: Shop (1:1)", "9:9 [text] Menu 1", "`figma:Shop:9:9`: Shop (2:1)", "9:9 [text] Menu 2"])
        self.assertEqual(self.find("figma:Shop:3:3"), ["`figma:Shop:3:3`: Shop (1:1), Shop (2:1) have no such place"])
        documents.append({**documents[0], "source": 3, "title": "Shop: Mails (1:1)", "src": "figma:Shop: Mails:"})
        self.write("run/spec-contract.json", json.dumps({"schema": "review-kit.spec.v1", "documents": documents}))
        self.assertEqual(self.find("figma:Shop: Mails:1:2", "--around", "0"), ["`figma:Shop: Mails:1:2`: Shop: Mails (1:1)", "1:2 [text] Total 1"])

    def test_a_long_line_and_the_title_of_a_page(self) -> None:
        documents = [
            {"source": 0, "title": "Shop (1:1)", "src": "figma:Shop:", "text": ["1:1 [frame] Screen", "1:2 [text] A long text", "1:2 goes on in the next row", "1:3 [text] Total"], "parts": []},
            {"source": 1, "title": "Refund (900)", "src": "confluence:900#", "text": ["L1 # Refund", "L3 At most 100 rows."], "parts": []},
        ]
        self.write("run/spec-contract.json", json.dumps({"schema": "review-kit.spec.v1", "documents": documents}))
        self.assertEqual(self.find("figma:Shop:1:2", "--around", "0")[1:], ["1:2 [text] A long text", "1:2 goes on in the next row"], "both rows have this place")
        self.assertEqual(self.find("Refund#L3", "--around", "0"), ["`Refund#L3`: Refund (900)", "L3 At most 100 rows."])

    def test_a_range_begins_at_its_first_line(self) -> None:
        self.compile(orders="# Orders\n\n" + "".join(f"Line {n}.\n\n" for n in range(1, 20)))
        for place in ("md:orders.md#L9-L13", "md:orders.md#L9-13", "md:orders.md#L9–L13"):
            with self.subTest(place):
                self.assertEqual(self.find(place, "--around", "0"), [f"`{place}`: orders.md", "L9 Line 4.", "L11 Line 5.", "L13 Line 6."])
        self.assertEqual(self.find("md:orders.md#L8", "--around", "0"), ["`md:orders.md#L8`: orders.md", "L9 Line 4."], "line 8 is empty")
        self.assertEqual(self.find("md:orders.md!R9", "--around", "0"), ["`md:orders.md!R9`: orders.md", "L9 Line 4."], "a row of a table is a line of the page")
        rows = {name: [["No", "Item"], *([str(n), f"{name} {n}"] for n in range(1, 9))] for name in ("Order list", "Orders")}
        self.read(write_workbook(self.tmp / "Screens.xlsx", rows))
        for place in ("xlsx:Screens.xlsx:Order list!R4-R5", "xlsx:Screens.xlsx:Order list!R4-Order list!R5"):
            with self.subTest(place):
                self.assertEqual(self.find(place, "--around", "0")[1:], ["Order list!R4 | 3 | Order list 3 |", "Order list!R5 | 4 | Order list 4 |"])

    def test_a_place_is_found_however_it_is_written(self) -> None:
        """An AI copies a place from a finding with all that stands around it. What is not found counts as wrong."""
        self.read(
            self.write("refund.md", "# Refund\n\n- AC1: At most 100 rows.\n\n## Fields\n\nThe buyer sees the total.\n"),
            write_workbook(self.tmp / "Screens.xlsx", {name: [["No", "Item"], ["1", f"First of {name}"], ["2", f"Second of {name}"]] for name in ("Order list", "Orders")}),
        )
        third, seventh, second = "L3 - AC1: At most 100 rows.", "L7 The buyer sees the total.", "Order list!R2 | 1 | First of Order list |"
        for place, lines in {
            **dict.fromkeys(("md:refund.md#L3 (AC1)", "md:refund.md#l3", "md:refund.md:3", "refund.md#L3", "`md:refund.md#L3`", "MD:refund.md#L3"), [third]),
            **dict.fromkeys(("md:refund.md#L3, md:refund.md#L7", "md:refund.md#L3; md:refund.md#L7", "md:refund.md#L3,L7"), [third, seventh]),
            "md:refund.md#L7-L3": [third, "L5 ## Fields", seventh],
            **dict.fromkeys(("xlsx:Screens.xlsx:'Order list'!R2", "xlsx:Screens.xlsx:Order list!A2", "xlsx:Order list!R2"), [second]),
            "xlsx:Screens.xlsx:Order list": ["Order list!R1 | No | Item |"],
        }.items():
            with self.subTest(place):
                title, *shown = self.find(place, "--around", "0")
                self.assertEqual(title, f"`{place}`: {'Screens.xlsx' if 'xlsx' in place else 'refund.md'}")
                self.assertEqual(shown, lines)
        self.assertEqual(self.find("md:refund.md#L3, L5", "--around", "2")[1:], ["L1 # Refund", third, "L5 ## Fields", seventh], "each line once")
        self.assertEqual(self.find("md:refund.md#L3; xlsx:Screens.xlsx:Order list!R2", "--around", "0"), [f"`md:refund.md#L3; xlsx:Screens.xlsx:Order list!R2`: {title}" if title else line for title, line in (("refund.md", ""), ("", third), ("Screens.xlsx", ""), ("", second))])

    def test_one_of_several_places_that_is_not_there_is_named(self) -> None:
        self.compile(orders="# Orders\n\nThe `order_id` is the key.\n", mails="# Mails\n\nThe buyer gets a mail.\n")
        self.assertEqual(self.find("md:orders.md#L3, L900", "--around", "0"), ["`md:orders.md#L3, L900`: orders.md", "L3 The `order_id` is the key.", "(orders.md has no line 900)"])
        self.assertEqual(self.find("md:orders.md#L3, md:mails.md#the-key", "--around", "0")[2:], ["`md:orders.md#L3, md:mails.md#the-key`: mails.md has no such place"])

    def test_the_title_of_a_document_is_known(self) -> None:
        self.compile(orders="# Orders\n\nThe `order_id` is the key.\n", mails="# Mails\n\nSee orders.md for the key.\n")
        self.assertEqual(self.find("mails.md"), ["`mails.md`: no line has it. It is the document `md:mails.md`."])
        self.assertEqual(self.find("orders.md"), ["`orders.md`: 1 line in 1 document", "md:mails.md#L3 [Mails] See orders.md for the key."])

    def test_an_address_shows_that_the_document_is_there(self) -> None:
        self.compile(orders="# Orders\n\nThe `order_id` is the key.\n")
        self.assertEqual(self.find("md:orders.md", "--around", "0"), ["`md:orders.md`: orders.md", "L1 # Orders"])
        self.assertEqual(self.find("md:orders.md#the-key"), ["`md:orders.md#the-key`: orders.md has no such place"])
        self.assertEqual(self.find("md:orders.mdx#L1"), ["`md:orders.mdx#L1`: no document has it"])
        self.assertEqual(self.find("pr:shop#5#L2"), ["`pr:shop#5#L2`: the description of a pull request is in `prs` of `llm-pack.json`"])

    def test_a_page_that_names_the_row_of_a_workbook(self) -> None:
        self.compile(orders="# Orders\n\nSee xlsx:Rules.xlsx:Limits!R5 for `order_id`.\n")
        self.assertEqual(self.find("order_id")[1:], ["md:orders.md#L3 [Orders] See xlsx:Rules.xlsx:Limits!R5 for `order_id`."])

    def test_one_document_can_be_searched_alone(self) -> None:
        """For the question whether this one says anything about the change. The closest lines of all documents may be in others."""
        self.compile(mails="# Mails\n\nThe currency of a mail.\n", totals="# Totals\n\nThe currency of `ListMonthlyTotals`.\n")
        self.assertEqual(self.find("currency", "refund_id", "--in", "Mails"), ["`currency`: 1 line in 1 document", "md:mails.md#L3 [Mails] The currency of a mail.", "", "`refund_id`: no document called `Mails` has it"])
        self.assertIn("no document is called `letters`", " ".join(self.find("currency", "--in", "letters", exit_code=2)))

    def test_a_folder_without_documents_is_an_error(self) -> None:
        self.assertIn("spec-contract.json", " ".join(self.find("order_id", exit_code=2)))


if __name__ == "__main__":
    unittest.main()
