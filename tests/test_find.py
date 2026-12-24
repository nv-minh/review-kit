#!/usr/bin/env python3
"""`rk find`: the lines of the documents that have a name of the code, for a lens that checks one name after another."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from typing import List

from pipeline_support import PipelineTestCase

from core import cli, rk_common as rk, spec_ingest  # noqa: E402  (pipeline_support puts the repo on sys.path)

CHANGE = {
    "prs": [{"id": "shop#5", "owner": "acme", "repo": "shop-api", "title": "Monthly totals", "body": ""}],
    "logic_files": [{"filename": "services/shop/totals.go", "patch": "@@ -0,0 +1,2 @@ func ListMonthlyTotals()\n+func ListMonthlyTotals(shop_id string) {\n+}"}],
}


class FindTests(PipelineTestCase):
    def compile(self, **documents: str) -> None:
        paths = [self.write(f"{name}.md", text) for name, text in documents.items()]
        contract = spec_ingest.ingest_specs(spec_id="t", doc_paths=paths, slice_data=CHANGE, rules=rk.load_rules(profile="default"), discover_external=False)
        self.write("run/spec-contract.json", json.dumps(contract))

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

    def test_the_line_that_is_closest_to_the_change_comes_first(self) -> None:
        self.compile(mails="# Mails\n\nA mail has the currency of the buyer.\n", totals="# Totals\n\nThe currency of `ListMonthlyTotals` is that of the shop.\n")
        self.assertEqual([line.split("#")[0] for line in self.find("currency")[1:]], ["md:totals.md", "md:mails.md"])

    def test_a_long_line_shows_what_stands_around_the_name(self) -> None:
        self.compile(orders=f"# Orders\n\n{'Some words. ' * 60}The limit is 2GB for `orders.csv`. {'More words. ' * 60}\n")
        (_, line), other = self.find("orders.csv"), self.find("2 GB")
        self.assertIn("The limit is 2GB for `orders.csv`. More", line)
        self.assertLess(len(line), 420)
        self.assertIn("The limit is 2GB", other[1])

    def test_what_is_not_shown_is_counted(self) -> None:
        rows = "".join(f"The currency number {n}.\n\n" for n in range(9))
        self.compile(a=f"# A\n\n{rows}", b="# B\n\nOne currency.\n")
        lines = self.find("currency", "--most", "3")
        self.assertEqual((lines[0], len(lines)), ("`currency`: 10 lines in 2 documents", 5))
        shown = [line.split("#")[0] for line in lines[1:4]]
        more = {name: count - shown.count(f"md:{name}.md") for name, count in (("a", 9), ("b", 1))}
        self.assertEqual(lines[4], "(+7 lines: " + ", ".join(f"{count} in md:{name}.md#" for name, count in more.items() if count) + ")")

    def test_several_names_are_looked_up_at_once(self) -> None:
        self.compile(orders="# Orders\n\nThe `order_id` is the key.\n")
        self.assertEqual(self.find("refund_id", "order_id"), ["`refund_id`: no document has it", "", "`order_id`: 1 line in 1 document", "md:orders.md#L3 [Orders] The `order_id` is the key."])

    def test_a_place_shows_the_lines_around_it(self) -> None:
        self.compile(orders="# Orders\n\n" + "".join(f"Line {n}.\n\n" for n in range(1, 20)))
        self.assertEqual(self.find("md:orders.md#L9", "--around", "1"), ["`md:orders.md#L9`: orders.md", "L7 Line 3.", "L9 Line 4.", "L11 Line 5."])
        self.assertEqual(self.find("md:orders.md#L900"), ["`md:orders.md#L900`: orders.md has no such place"])

    def test_one_document_can_be_searched_alone(self) -> None:
        """For the question whether this one says anything about the change. The closest lines of all documents may be in others."""
        self.compile(mails="# Mails\n\nThe currency of a mail.\n", totals="# Totals\n\nThe currency of `ListMonthlyTotals`.\n")
        self.assertEqual(self.find("currency", "refund_id", "--in", "Mails"), ["`currency`: 1 line in 1 document", "md:mails.md#L3 [Mails] The currency of a mail.", "", "`refund_id`: no document called `Mails` has it"])
        self.assertIn("no document is called `letters`", " ".join(self.find("currency", "--in", "letters", exit_code=2)))

    def test_a_folder_without_documents_is_an_error(self) -> None:
        self.assertIn("spec-contract.json", " ".join(self.find("order_id", exit_code=2)))


if __name__ == "__main__":
    unittest.main()
