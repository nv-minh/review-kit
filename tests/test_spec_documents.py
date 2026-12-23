#!/usr/bin/env python3
"""The whole text of each document is in the spec contract, each line with its place, and what is not there is counted."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import document_text as dt  # noqa: E402
from core import rk_common as rk  # noqa: E402
from core import spec_ingest as si  # noqa: E402
from pipeline_support import write_workbook  # noqa: E402

RULES = rk.load_rules(profile="default")
CHANGE = {
    "prs": [{"id": "shop#5", "title": "Read the preview rows of the export"}],
    "logic_files": [{"filename": "preview/query.go", "patch": '@@ -1,2 +1,3 @@ func QueryPreviewRows()\n package preview\n+const rowSource = "converted.csv"'}],
}


class DocumentTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def file(self, name: str, content: Any) -> Path:
        path = self.folder / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
        return path

    def compile(
        self, *files: Path, texts: Sequence[str] = (), pages: Sequence[str] = (), relevance: int = 100, change: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """The contract of given files and texts, and of pages that the investigation read."""
        listed = [
            {"page_id": str(n), "url": f"https://acme.atlassian.net/wiki/pages/{n}", "relevance_score": relevance, "fetched": True,
             "cached_path": str(self.file(f"page-{n}.json", {"id": str(n), "title": f"Page {n}", "markdown": text}))}
            for n, text in enumerate(pages, 900)
        ]
        return si.ingest_specs(
            spec_id="t", doc_paths=list(files), inline_texts=list(texts), slice_data=change, rules=RULES, discover_external=False,
            investigation_data={"confluence_pages": listed} if listed else None,
        )

    def text_of(self, *files: Path) -> List[str]:
        """The text of the only document."""
        contract = self.compile(*files)
        self.assertEqual(len(contract["documents"]), 1, contract["unavailable_sources"])
        return list(contract["documents"][0]["text"])


class WholeTextTests(DocumentTestCase):
    PAGE = (
        "The export writes files in prose too.\n\n## Files\n\n| File | Rows |\n|---|---|\n| preview\\_new.csv | 100 |\n\n"
        "```sql\nSELECT re\\_name\n```\n\n## Acceptance criteria\n\n- [ ] Every order has a receipt"
    )

    def test_a_page_is_there_from_the_first_to_the_last_line(self) -> None:
        contract = self.compile(pages=[self.PAGE])
        (document,) = contract["documents"]
        self.assertEqual((document["title"], document["src"], document["source"]), ("Page 900 (900)", "confluence:900#", 0))
        self.assertEqual(document["text"], [
            "L1 # Page 900", "L3 The export writes files in prose too.", "L5 ## Files", "L7 | File | Rows |", "L8 |---|---|", "L9 | preview_new.csv | 100 |",
            "L11 ```sql", "L12 SELECT re\\_name", "L13 ```", "L15 ## Acceptance criteria", "L17 - [ ] Every order has a receipt",
        ])
        self.assertEqual([r["source_ref"] for r in contract["requirements"]], ["confluence:900!R9", "confluence:900#L17"], "the numbers are those of the lines")

    def test_a_page_around_the_change_is_marked(self) -> None:
        for relevance, mark in ((100, None), (85, "background"), (55, "background")):
            with self.subTest(relevance):
                self.assertEqual(self.compile(pages=[self.PAGE], relevance=relevance)["documents"][0].get("from"), mark)

    def test_the_description_of_the_pull_request_is_no_document(self) -> None:
        change = {**CHANGE, "prs": [{**CHANGE["prs"][0], "body": "## Acceptance criteria\n\n- Every order has a receipt"}]}
        self.assertEqual(self.compile(change=change)["documents"], [])

    def test_every_kind_of_file_is_read(self) -> None:
        for name, content, src, text in (
            ("notes.txt", "one\n\ntwo", "md:notes.txt#", ["L1 one", "L3 two"]),
            ("page.html", "<h1>Orders</h1><p>one mail</p>", "md:page.html#", ["L1 # Orders", "L3 one mail"]),
            ("api.yaml", "paths:\n  /orders: {}\n", "md:api.yaml#", ["L1 paths:", "L2   /orders: {}"]),
            ("api.json", '{\n  "openapi": "3.0.0"\n}', "md:api.json#", ["L1 {", 'L2   "openapi": "3.0.0"', "L3 }"]),
            ("rows.json", '["one", "two"]', "md:rows.json#", ["L1 [", 'L2  "one",', 'L3  "two"', "L4 ]"]),
            ("broken.json", '{"rows": 100, // as the bank says\n}', "md:broken.json#", ['L1 {"rows": 100, // as the bank says', "L2 }"]),
            ("orders.xsd", "<schema>\n <element name='order'/>\n</schema>", "md:orders.xsd#", ["L1 <schema>", "L2  <element name='order'/>", "L3 </schema>"]),
            ("orders.xml", "<schema>\n <element name='order'/>\n</schema>", "md:orders.xml#", ["L1 <schema>", "L2  <element name='order'/>", "L3 </schema>"]),
            ("orders.csv", 'File,Rows\n"preview\n.csv",100\n', "csv:orders.csv!", ["R1 | File | Rows |", "R2 | preview .csv | 100 |"]),
            ("orders.tsv", "File\tRows\npreview.csv\t1,000\n", "csv:orders.tsv!", ["R1 | File | Rows |", "R2 | preview.csv | 1,000 |"]),
            ("excel.csv", "File;Rows\npreview.csv;1,000\n", "csv:excel.csv!", ["R1 | File | Rows |", "R2 | preview.csv | 1,000 |"]),
        ):
            with self.subTest(name):
                contract = self.compile(self.file(name, content))
                self.assertEqual([(d["src"], d["text"]) for d in contract["documents"]], [(src, text)])
                self.assertEqual(contract["unavailable_sources"], [])

    def test_a_word_file_is_read(self) -> None:
        path = self.folder / "orders.docx"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>AC-1: one mail</w:t></w:r></w:p></w:body></w:document>')
        contract = self.compile(path)
        self.assertEqual((contract["documents"][0]["text"], [r["id"] for r in contract["requirements"]]), (["L1 AC-1: one mail"], ["AC-1"]))

    def test_a_file_without_a_text_says_why(self) -> None:
        for name, content, reason in (("spec.pdf", b"%PDF-1.7", "PDF"), ("flow.png", b"\x89PNG\r\n\x1a\n\x00", "picture"), ("empty.md", b"\n", "empty"), ("rows.csv", b"PK\x03\x04\x00", "no text")):
            with self.subTest(name):
                contract = self.compile(self.file(name, content))
                self.assertEqual(contract["documents"], [])
                self.assertEqual([(u["ref"], reason in u["reason"]) for u in contract["unavailable_sources"]], [(str(self.folder / name), True)])

    def test_a_design_is_there_with_every_label_and_comment(self) -> None:
        contract = self.compile(self.file("figma-items.json", {
            "screen": "Checkout", "source": "figma://abc/1:2", "status": "ok",
            "items": [{"label": "Order number", "type": "input", "required": True, "node": "1:3"}],
            "states": [{"name": "error", "note": "Figma frame `Error`", "node": "1:4"}],
            "comments": [{"author": "Ann", "message": "Show the code\nof the bank", "node": "1:3"}],
        }))
        self.assertEqual([(d["src"], d["text"]) for d in contract["documents"]], [
            ("figma:Checkout:", ["1:3 [input, required] Order number", "1:4 [state error] Figma frame `Error`", "1:3 [comment by Ann] Show the code of the bank"]),
        ])
        self.assertIn("figma:Checkout:1:3", {u["source_ref"] for u in contract["ui_states"]})

    def test_a_contract_that_is_given_keeps_its_documents(self) -> None:
        first = self.compile(pages=[self.PAGE])
        second = self.compile(self.file("spec-contract.json", first))
        self.assertEqual([(d["title"], d["src"], d["text"]) for d in second["documents"]], [(d["title"], d["src"], d["text"]) for d in first["documents"]])

    def test_a_credential_in_a_document_is_masked(self) -> None:
        text = self.text_of(self.file("notes.md", "Log in with\n\nPASSWORD=Tr0ub4dor-and-3x\n\nat the test system."))
        self.assertEqual((text[0], text[2]), ("L1 Log in with", "L5 at the test system."))
        self.assertNotIn("Tr0ub4dor-and-3x", text[1])


class WorkbookTests(DocumentTestCase):
    def test_a_sheet_is_there_with_what_is_around_its_table(self) -> None:
        path = write_workbook(
            self.folder / "orders.xlsx",
            {"Items": [["", "Orders", "", ""], [], ["", "Item", "", "Required"], ["", "Order | number", "", "yes"], ["", "Written after the refund"]], "Notes": [["Ask the bank"]]},
            comments={"Items": {"D4": "Since May", "B9": "Not final"}}, shapes={"Items": {3: "Only for new\ncustomers"}}, allowed={"Items": {"D4:D9": '"yes,no"'}}, pictures=2,
        )
        contract = self.compile(path)
        self.assertEqual(contract["documents"][0]["src"], "xlsx:orders.xlsx:")
        self.assertEqual(contract["documents"][0]["text"], [
            "Items!R1 | Orders |", "Items!R3 | Item | Required |", "Items!R3 [text box] Only for new customers", "Items!R4 | Order \\| number | yes |",
            "Items!R4 [comment on D4] Since May", "Items!R4 [allowed in D4:D9] yes,no", "Items!R5 | Written after the refund |", "Items!R9 [comment on B9] Not final", "Notes!R1 | Ask the bank |",
        ])
        self.assertEqual(contract["sources"][0]["missing"], ["2 pictures"])
        self.assertEqual([m["source_ref"] for m in contract["field_mappings"]], ["xlsx:orders.xlsx:Items!R4", "xlsx:orders.xlsx:Items!R5"])


class MissingPartTests(DocumentTestCase):
    def test_what_has_no_text_is_counted(self) -> None:
        contract = self.compile(texts=["A flow:\n\n![flow.png]()\n\n![mail](https://acme.io/mail.png)", "Only words, as the bank wants it."])
        self.assertEqual([s.get("missing") for s in contract["sources"]], [["2 pictures"], None])

    def test_a_huge_document_is_cut_with_a_count(self) -> None:
        line = "The bank sends the file of the day."
        with mock.patch.object(si, "MOST_DOCUMENT_CHARS", 10 * len(line)):
            contract = self.compile(texts=["\n".join([line] * 25)])
        self.assertEqual(len(contract["documents"][0]["text"]), 10)
        self.assertEqual(contract["sources"][0]["missing"], ["15 more lines"])

    def test_the_same_text_in_two_documents_is_there_once_and_both_are_named(self) -> None:
        contract = self.compile(texts=["- AC-1: one mail", "- AC-1: one mail"])
        self.assertEqual(len(contract["documents"]), 1)
        self.assertEqual([(s["title"], s["status"], s["note"]) for s in contract["sources"]], [
            ("Inline Spec #1", "parsed", "1 line(s)"), ("Inline Spec #2", "parsed", "the same text as `Inline Spec #1`"),
        ])


class PartTests(DocumentTestCase):
    """`rk pack` chooses among these parts when it has no room for everything."""

    LONG = "".join(f"The bank sends report {n} in the night.\n\n" for n in range(60))

    def parts(self, contract: Dict[str, Any]) -> List[Dict[str, Any]]:
        """The parts in the order of their rank, each with its document and its text."""
        found = [{**part, "document": d["title"], "text": d["text"][part["first"]:][: part["count"]], "above": [d["text"][n] for n in part.get("above", [])]} for d in contract["documents"] for part in d["parts"]]
        return sorted(found, key=lambda part: part["rank"])

    def test_the_parts_are_the_whole_document(self) -> None:
        for text in (self.LONG, "# One\n\n" + self.LONG + "## Two\n\n" + self.LONG, "one line"):
            contract = self.compile(texts=[text])
            (document,) = contract["documents"]
            places = [n for part in document["parts"] for n in range(part["first"], part["first"] + part["count"])]
            self.assertEqual(places, list(range(len(document["text"]))))
            self.assertEqual(sorted(part["rank"] for part in document["parts"]), list(range(1, len(document["parts"]) + 1)))
            self.assertLess(max(sum(map(len, part["text"])) for part in self.parts(contract)), 2 * dt.PART_CHARS)

    def test_the_part_about_the_change_comes_first(self) -> None:
        page = f"{self.LONG}## Preview\n\nThe preview rows come from `converted.csv`.\n\n## Mails\n\n{self.LONG}"
        best = self.parts(self.compile(texts=[page], change=CHANGE))[0]
        self.assertEqual(best["text"][:2], ["L121 ## Preview", "L123 The preview rows come from `converted.csv`."])

    def test_a_part_knows_the_heading_and_the_header_of_the_table_above_it(self) -> None:
        rows = "".join(f"| Report {n} | in the night, by the bank |\n" for n in range(60))
        page = f"# Orders\n\n## Reports\n\n| Report | When |\n|---|---|\n{rows}| Preview | at once |\n"
        for contract, above in (
            (self.compile(texts=[page], change=CHANGE), ["L3 ## Reports", "L5 | Report | When |"]),
            (self.compile(self.file("reports.csv", "Orders\nReport,When,Note\n" + "".join(f"Report {n},in the night,by the bank\n" for n in range(60)) + "Preview,at once,-\n"), change=CHANGE),
             ["R2 | Report | When | Note |"]),
        ):
            best = self.parts(contract)[0]
            self.assertIn("| Preview | at once |", best["text"][-1].partition(" ")[2] + " |")
            self.assertEqual(best["above"], above)

    def test_the_documents_of_the_pull_request_come_first_and_take_turns(self) -> None:
        ticket, page = "One mail for each order.", "## Preview\n\n" + "The preview rows are sent.\n\n" * 200
        with_background = self.compile(texts=[ticket, page], pages=[page + "Really."], relevance=55, change=CHANGE)
        first = [part["document"] for part in self.parts(with_background)[:6]]
        self.assertIn("Inline Spec #1", first, "a long document does not push out a short one")
        self.assertEqual(first.count("Page 900 (900)"), 1, "three of four places are for the documents of the pull request itself")


if __name__ == "__main__":
    unittest.main()
