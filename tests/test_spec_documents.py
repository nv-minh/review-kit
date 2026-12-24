#!/usr/bin/env python3
"""The whole text of each document is in the spec contract, each line with its place, and what is not there is counted."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from base64 import b64encode
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import document_text as dt  # noqa: E402
from core import rk_common as rk  # noqa: E402
from core import spec_ingest as si  # noqa: E402
from pipeline_support import STRICT, with_other_words, write_workbook  # noqa: E402

RULES = rk.load_rules(profile="default")
CHANGE = {
    "prs": [{"id": "shop#5", "title": "Read the preview rows of the export"}],
    "logic_files": [{"filename": "preview/query.go", "patch": '@@ -1,2 +1,3 @@ func QueryPreviewRows()\n package preview\n+const rowSource = "converted.csv"'}],
}


class DocumentTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name).resolve()  # on a Mac, the way to it has a link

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
             "cached_path": str(self.file(f"page-{n}.json", {"id": str(n), "title": f"Page {n}", "markdown": text, "comments": []}))}
            for n, text in enumerate(pages, 900)
        ]
        return si.ingest_specs(
            spec_id="t", doc_paths=list(files), inline_texts=list(texts), slice_data=change, rules=RULES, discover_external=False,
            investigation_data={"site": "acme.atlassian.net", "confluence_pages": listed} if listed else None,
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
        self.assertEqual([r["source_ref"] for r in contract["requirements"]], ["confluence:900#L9", "confluence:900#L17"], "the numbers are those of the lines")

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
            ("old.csv", "項目,必須\n".encode("euc_jp"), "csv:old.csv!", ["R1 | 項目 | 必須 |"]),
            ("page.doc", f"Subject: Exported\nMIME-Version: 1.0\nContent-Type: text/html; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n{b64encode('<h1>払い戻し</h1>'.encode()).decode()}", "md:page.doc#", ["L1 Subject: Exported", "L3 # 払い戻し"]),
        ):
            with self.subTest(name):
                contract = self.compile(self.file(name, content))
                self.assertEqual([(d["src"], d["text"]) for d in contract["documents"]], [(src, text)])
                self.assertEqual(contract["unavailable_sources"], [])

    def test_a_picture_in_a_text_does_not_take_its_place(self) -> None:
        data = "iVBORw0KGgoAAAANSUhEUgAA" * 200
        text = f"Before\n\n![][image1]\n\nAfter\n\n[image1]: <data:image/png;base64,{data}>"
        for contract in (self.compile(self.file("a.md", text)), self.compile(texts=[text]), self.compile(pages=[text])):
            self.assertEqual([line.partition(" ")[2] for line in contract["documents"][0]["text"]][-4:], ["Before", "![][image1]", "After", "[image1]: <data:image/png>"])
            self.assertEqual(contract["sources"][0]["missing"], ["1 picture"])

    def test_what_is_struck_out_is_no_requirement(self) -> None:
        text = "## Acceptance criteria\n\n- [ ] ~~AC-1: Every order gets a letter~~\n- [ ] AC-2: At most ~~50~~ 100 orders a day\n\n| File | Rows |\n|---|---|\n| ~~full.csv~~ | ~~50~~ |\n| preview.csv | 100 |"
        contract = self.compile(pages=[text])
        self.assertIn("L5 - [ ] ~~AC-1: Every order gets a letter~~", contract["documents"][0]["text"], "the text says what is struck out")
        self.assertEqual([r["id"] for r in contract["requirements"] if r["id"].startswith("AC")], ["AC-2"])
        self.assertIn("At most 100 orders a day", contract["requirements"][0]["statement"])
        self.assertNotIn("50", json.dumps([contract["requirements"], contract["field_mappings"], contract["business_rules"]]))

    def test_a_backslash_that_somebody_typed_stays(self) -> None:
        """Only in Markdown it may be one that a converter wrote before a sign."""
        rule = r"AC-1: the price matches [0-9]+\.[0-9]{2} or ^\d+\.\d{2}$ and lies in \\nas\_share\orders"
        word = self.folder / "a.docx"
        with zipfile.ZipFile(word, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>{rule}</w:t></w:r></w:p></w:body></w:document>')
        said = {"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": rule}]}]}
        for path in (
            word, self.file("a.txt", rule), self.file("a.yaml", rule), self.file("a.html", f"<p>{rule}</p>"), self.file("a.csv", f"ID,Rule\nAC-1,{rule[6:]}\n"),
            self.file("ticket.json", {"key": "PAY-7", "fields": {"summary": "Price", "description": said}}), self.file("page.json", {"id": "9", "title": "Price", "body": {"storage": {"value": f"<p>{rule}</p>"}}, "comments": []}),
        ):
            with self.subTest(path.name):
                contract = self.compile(path)
                self.assertIn(rule[6:], "\n".join(contract["documents"][0]["text"]))
                self.assertIn(rule[6:], contract["requirements"][0]["statement"])

    def test_the_backslashes_of_a_converter_are_undone(self) -> None:
        for written, meant in (
            ("at most 1\\.5 GB per order\\_id", "at most 1.5 GB per order_id"), (r"the price matches ^\\d+\\.\\d{2}$", r"the price matches ^\d+\.\d{2}$"), ("only \\[new\\] orders \\(all\\)", "only [new] orders (all)"),
            (r"the price matches ^\d+\.\d{2}$", r"the price matches ^\d+\.\d{2}$"), (r"files lie in C:\data\_tmp", r"files lie in C:\data\_tmp"), (r"the price matches `[0-9]+\.[0-9]{2}`", r"the price matches `[0-9]+\.[0-9]{2}`"),
            ("mail \\| letter", "mail | letter"),
        ):
            text = f"- AC-1: {written}"
            ticket = self.file("ticket.json", {"key": "PAY-7", "fields": {"summary": "Price", "description": text}})
            for contract in (self.compile(self.file("a.md", text)), self.compile(texts=[text]), self.compile(pages=[text]), self.compile(ticket)):
                with self.subTest(written, source=contract["sources"][0]["title"]):
                    self.assertIn(f"- AC-1: {meant}", "\n".join(contract["documents"][0]["text"]))
                    self.assertEqual([r["statement"].partition("AC-1: ")[2] for r in contract["requirements"]], [meant])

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
            "comments": [{"author": "Ann", "message": "Show the code\nof the bank", "node": "1:3"}], "missing": ["the comments of the file"],
        }))
        self.assertEqual([(d["src"], d["text"]) for d in contract["documents"]], [
            ("figma:Checkout:", ["1:3 [input, required] Order number", "1:4 [state error] Figma frame `Error`", "1:3 [comment by Ann] Show the code of the bank"]),
        ])
        self.assertIn("figma:Checkout:1:3", {u["source_ref"] for u in contract["ui_states"]})
        self.assertEqual(contract["sources"][0]["missing"], ["the comments of the file"])

    def test_a_design_in_a_file_of_any_name_is_the_one_that_a_text_links(self) -> None:
        link = "https://www.figma.com/design/abc/Shop?node-id=1-2"
        design = {"screen": "Checkout", "source": "figma://abc/1:2", "items": [{"label": "Order number", "node": "1:3"}]}
        contract = self.compile(self.file("checkout.json", design), texts=[f"See {link}"])
        self.assertEqual((contract["documents"][0]["text"], contract["unavailable_sources"]), (["1:3 [text] Order number"], []))
        contract = self.compile(self.file("checkout.json", {**design, "items": [], "states": [], "status": "unavailable", "reason": "No access"}), texts=[f"See {link}"])
        self.assertEqual([(u["type"], u["reason"]) for u in contract["unavailable_sources"]], [("figma", "No access")], "one design is one row")

    def test_a_ticket_and_its_comments_in_two_answers_are_one_document(self) -> None:
        ticket = {"data": {"key": "PAY-7", "fields": {"summary": "Limit", "description": "One"}}}
        contract = self.compile(self.file("ticket.json", {"issue": ticket, "comments": {"comments": [{"author": "Ann", "body": "Two"}], "total": 3}}))
        self.assertEqual([d["text"] for d in contract["documents"]], [["L1 # PAY-7: Limit", "L3 One", "L5 ## Jira Comments", "L7 - [Ann] Two"]])
        self.assertEqual(contract["sources"][0]["missing"], ["2 comments"])

    def test_each_page_of_an_export_is_a_document(self) -> None:
        pages = [{"id": str(n), "title": title, "body": {"storage": {"value": f"<p>About {title}</p>"}}} for n, title in ((9, "Rules"), (10, "Files"))]
        contract = self.compile(self.file("pages.json", {"results": pages}))
        self.assertEqual([(row["ref"], row["reason"], row["from"]) for row in contract["unavailable_sources"]], [("comments on Rules, Files", "nobody read them: the answer that was saved does not have them", "background")])
        self.assertEqual([(d["title"], d["text"][-1]) for d in contract["documents"]], [("Rules (9)", "L3 About Rules"), ("Files (10)", "L3 About Files")])

    def test_a_file_with_tickets_and_pages_has_both(self) -> None:
        export = {"issues": [{"key": "PAY-7", "summary": "Limit"}], "pages": [{"id": "9", "title": "Rules", "body": "One mail"}, {"id": "10", "body": "no title"}]}
        documents = self.compile(self.file("export.json", export))["documents"]
        self.assertEqual([d["title"] for d in documents], ["Jira PAY-7: Limit", "Rules (9)", "the rest of export.json"])
        self.assertIn("no title", " ".join(documents[2]["text"]))

    def test_other_rows_with_a_body_stay_one_text(self) -> None:
        text = " ".join(self.text_of(self.file("mails.json", {"messages": [{"id": 1, "body": "One mail"}, {"id": 2, "body": "Two mails"}]})))
        self.assertTrue("One mail" in text and "Two mails" in text, text)

    def test_a_contract_that_is_given_keeps_its_documents(self) -> None:
        first = self.compile(pages=[self.PAGE])
        second = self.compile(self.file("spec-contract.json", first))
        self.assertEqual([(d["title"], d["src"], d["text"]) for d in second["documents"]], [(d["title"], d["src"], d["text"]) for d in first["documents"]])

    def test_what_a_contract_that_is_given_has_counts_as_read(self) -> None:
        ticket = self.file("ticket.json", {"key": "PAY-7", "summary": "Preview", "description": "At most 5 rows", "comments": []})
        contract = self.file("contract.json", self.compile(ticket, pages=["Two mails."]))
        self.assertEqual(self.compile(contract, texts=[f"See https://acme.atlassian.net/browse/PAY-7 and {WIKI}/pages/900"])["unavailable_sources"], [])

    def test_a_contract_that_is_given_keeps_all_that_was_recognised(self) -> None:
        design = {"screen": "Checkout", "source": "figma://abc/1:2", "items": [{"label": "Order number", "type": "input", "required": True, "node": "1:3"}], "states": [{"name": "error", "note": "Declined", "node": "1:4"}]}
        design["comments"] = [{"author": "Ann", "message": "Show the code", "node": "1:3"}]
        rules = "# Rules\n\n## Acceptance criteria\n- AC-1: The mail goes out once\n- The limit must be at most 100 rows\n\n| Item | Required | Table | Column |\n|---|---|---|---|\n| Order number | yes | orders | order_id |\n"
        first = self.compile(self.file("figma-items.json", design), self.file("rules.md", rules))
        again = self.compile(self.file("contract.json", first))
        for name in ("requirements", "field_mappings", "ui_states", "business_rules"):
            with self.subTest(name):
                self.assertTrue(first[name])
                self.assertEqual(*([{key: value for key, value in row.items() if key not in ("id", "rank", "source")} for row in contract[name]] for contract in (again, first)))

    def test_a_contract_that_is_given_keeps_its_gaps(self) -> None:
        first = self.compile(texts=[f"See {WIKI}/pages/900, [Export]({WIKI}/pages/901) and ![a flow](flow.png)"], pages=["Two mails."])
        first["unavailable_sources"][0]["reason"] = "HTTP 403"
        first["unavailable_sources"].append({"type": "jira", "ref": "https://acme.atlassian.net/browse/PAY-8", "reason": "over the limit", "from": "background"})
        second = self.compile(self.file("spec-contract.json", first))
        self.assertEqual(second["unavailable_sources"], first["unavailable_sources"])
        self.assertEqual([s["missing"] for s in second["sources"] if s.get("missing")], [["1 picture"]])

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

    def test_what_is_struck_out_in_a_sheet_does_not_look_valid(self) -> None:
        run = "<r><rPr>{}</rPr><t>{}</t></r>"
        text = run.format("<strike/>", "At most 50 ") + run.format('<strike val="0"/>', "At most 10") + run.format('<vertAlign val="superscript"/>', "6")
        path = write_workbook(self.folder / "orders.xlsx", {"Items": [["Item", "Required"], ["Order number", "yes"], ["Fax number", "yes"], [text]]}, looks={"Items": {"A3": "strike", "B3": "strike"}})
        contract = self.compile(path)
        self.assertEqual(contract["documents"][0]["src"], "xlsx:orders.xlsx:")
        self.assertEqual(contract["documents"][0]["text"], [
            "Items!R1 | Item | Required |", "Items!R2 | Order number | yes |", "Items!R3 | ~~Fax number~~ | ~~yes~~ |", "Items!R4 | ~~At most 50~~ At most 10^6 |",
        ])
        found = json.dumps([contract["field_mappings"], contract["requirements"], contract["business_rules"]])
        self.assertEqual(("Order number" in found, "Fax number" in found, "50" in found), (True, False, False))

    def test_what_stands_beside_a_table_is_a_requirement_too(self) -> None:
        notes = write_workbook(self.folder / "notes.xlsx", {"Notes": [["Every order must have a receipt."], ["AC-4: one mail for each order", "by the bank"], ["See you on Monday"]]})
        wide = self.file("rules.csv", "ID,Rule\nR-1,Every bill must have a number,by mail\n")
        said = [r["statement"] for r in self.compile(notes, wide)["requirements"]]
        self.assertEqual(said, ["Every order must have a receipt.", "AC-4: one mail for each order — by the bank", "Every bill must have a number — by mail"])

    def test_what_stands_beside_the_tickets_and_pages_of_a_file_is_there(self) -> None:
        page, ticket = {"id": "901", "title": "Orders", "markdown": "One mail"}, {"key": "PAY-7", "fields": {"summary": "Limit", "description": "One fax"}}
        others = ({"id": "902", "title": "Bills", "excerpt": "Two mails"}, {"id": "903", "title": "Refunds"}, {"key": "PAY-8"}, {"key": "PAY-9", "note": "Two faxes"})
        for name, data, rest in (
            ("an export", [page, *others, ticket], list(others)),
            ("notes", {"rules": ["No fax at night"], "tickets": [ticket], "limit": "夜間は送信しない"}, {"rules": ["No fax at night"], "limit": "夜間は送信しない"}),
            ("a page and its comments", {"page": page, "comments": [{"body": "Two mails"}]}, {"comments": [{"body": "Two mails"}]}),
            ("a ticket and its comments", {"issue": ticket, "comments": [{"author": "Ann", "body": "Two mails"}]}, None),
            ("an answer", {"startAt": 0, "expand": "names,schema", "issues": [ticket], "_links": {"base": "https://acme.atlassian.net/wiki"}}, None),
        ):
            with self.subTest(name):
                texts = {d["title"]: d["text"] for d in self.compile(self.file("file.json", data))["documents"]}
                shown = texts.pop("the rest of file.json", None)
                self.assertEqual(shown and json.loads("".join(line.split(" ", 1)[1] for line in shown)), rest)
                self.assertEqual(sorted(texts), sorted((["Orders (901)"] if page in json.loads(json.dumps(data if isinstance(data, list) else list(data.values()))) else [])
                                                       + (["Jira PAY-7: Limit"] if "PAY-7" in json.dumps(data) else [])))

    def test_a_file_with_a_list_of_items_is_no_design(self) -> None:
        for name, data in (("orders.json", {"items": [{"name": "Order", "rows": 100}]}), ("about-figma.json", {"rule": "one mail"})):
            with self.subTest(name):
                self.assertEqual(json.loads("".join(line.split(" ", 1)[1] for line in self.text_of(self.file(name, data)))), data)

    def test_a_number_in_a_sheet_says_what_people_see(self) -> None:
        shown = {
            "yyyy/mm/dd": ("46366", "2026-12-10"), '[$-411]ggge"年"m"月"d"日";@': ("46366", "2026-12-10"), "14": ("46366", "2026-12-10"), "m/d/yy h:mm": ("46366.395833333336", "2026-12-10 09:30"),
            "22": ("46366", "2026-12-10"), "20": ("0.39583333333333331", "09:30"), "h:mm:ss": ("0.39584490740740741", "09:30:01"), "0.0%": ("0.10000000000000001", "10%"), "9": ("0.125", "12.5%"),
            '#,##0"days"': ("1.1000000000000001", "1.1days"), "#,##0_);[Red]\\(#,##0\\)": ("46366", "46366"), "[h]:mm": ("1.5", "36:00"), "0.00E+00": ("123456789012345", "123456789012345"), "d": ("1e99", "1e+99"),
        }
        looks = {f"A{n}": look for n, look in enumerate(shown, 1)}
        for first_year, days in ((1900, 0), (1904, 1462)):
            rows = [[str(int(value) - days) if value == "46366" else str(float(value) - days) if "h:mm" in look and float(value) > 1000 else value] for look, (value, _) in shown.items()]
            contract = self.compile(write_workbook(self.folder / f"{first_year}.xlsx", {"Items": rows}, looks={"Items": looks}, first_year=first_year))
            numbers = [line.split("| ")[1][:-2] for line in contract["documents"][0]["text"]]
            expected = [str(46366 - days) if expected == "46366" else expected for _, expected in shown.values()]
            self.assertEqual(dict(zip(shown, numbers)), dict(zip(shown, expected)), first_year)

    def test_a_number_has_the_words_that_its_format_puts_around_it(self) -> None:
        shown = {
            '#,##0"days"': ("30", "30days"), '0"MB"': ("0", "0MB"), '"No."0': ("5", "No.5"), "0\\ \"MB\"": ("2.5", "2.5 MB"), "[$¥-411]#,##0;[Red]-[$¥-411]#,##0": ("5000", "¥5000"), 'General"rows"': ("7", "7rows"),
            '#,##0,"k"': ("12000", "12k"), "000;-000": ("7", "007"), "0;-0": ("0", "0"), "0": ("7", "7"), '"yes";;"no"': ("1", "yes"), '#,##0"m";;"no";@': ("0", "no"), '#,##0;-#,##0;"-"': ("0", "0"), '0000"/"00': ("202612", "2026/12"), "000.0": ("7", "7"), '_-* #,##0\\ "EUR"_-;"none"': ("3", "3 EUR"), '0"%"': ("5", "5%"),
        }
        looks = {f"A{n}": look for n, look in enumerate(shown, 1)}
        contract = self.compile(write_workbook(self.folder / "orders.xlsx", {"Items": [[value] for value, _ in shown.values()]}, looks={"Items": looks}))
        self.assertEqual(dict(zip(shown, [line.split("| ")[1][:-2] for line in contract["documents"][0]["text"]])), {look: expected for look, (_, expected) in shown.items()})

    def test_a_formula_that_nobody_has_calculated_is_there(self) -> None:
        path = write_workbook(self.folder / "orders.xlsx", {"Items": [["Item", "Rows"], ["Order", "ONE"], ["Mail", "TWO"], ["Fax", "THREE"], ["Bill", "FOUR"]]})
        changes = {"ONE": "<f>B3*2</f>", "TWO": "<f>B9*3</f><v></v>", "THREE": "<f>B9*4</f><v>8</v>"}
        with_other_words(path, *((f't="inlineStr"><is><t>{old}</t></is>', f">{new}") for old, new in changes.items()), ('t="inlineStr"><is><t>FOUR</t></is>', 't="str"><f>IF(B9="","",B9)</f><v></v>'))
        self.assertEqual(self.text_of(path), ["Items!R1 | Item | Rows |", "Items!R2 | Order | =B3*2 |", "Items!R3 | Mail | =B9*3 |", "Items!R4 | Fax | 8 |", "Items!R5 | Bill |"])

    def test_a_list_of_values_from_another_sheet_is_named(self) -> None:
        path = write_workbook(self.folder / "orders.xlsx", {"Items": [["Item", "State"], ["Order", "new"]]})
        rule = '<x14:dataValidation type="list"><x14:formula1><xm:f>Lists!$A$1:$A$3</xm:f></x14:formula1><xm:sqref>B2:B9</xm:sqref></x14:dataValidation>'
        spaces = 'xmlns:x14="http://schemas.microsoft.com/office/spreadsheetml/2009/9/main" xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main"'
        with_other_words(path, ("</worksheet>", f"<extLst><ext><x14:dataValidations {spaces}>{rule}</x14:dataValidations></ext></extLst></worksheet>"))
        self.assertEqual(self.text_of(path)[-1], "Items!R2 [allowed in B2:B9] Lists!$A$1:$A$3")

    def test_a_line_end_in_a_value_moves_no_other_row(self) -> None:
        rows = [["Item", "Rows"], ["Order", "OPEN"], ["Mail", "100"], ["Fax", "200"]]
        path = write_workbook(self.folder / "orders.xlsx", {"Items": rows}, allowed={"Items": {"B2": '"OPEN,\nCLOSED,\nDONE"'}}, links={"Items": {"A2": "https://acme.io/a\nb"}})
        self.assertEqual([line.partition("!")[2] for line in self.text_of(path)], [
            "R1 | Item | Rows |", "R2 | Order | OPEN |", "R2 [link on A2] https://acme.io/a b", "R2 [allowed in B2] OPEN, CLOSED, DONE", "R3 | Mail | 100 |", "R4 | Fax | 200 |",
        ])

    def test_arrows_and_frames_are_counted(self) -> None:
        path = write_workbook(self.folder / "flow.xlsx", {"Flow": [["Refund"]]}, shapes={"Flow": {2: "Check the order", 5: "Pay"}})
        with_other_words(path, ("</x:wsDr>", "<x:twoCellAnchor><x:cxnSp/></x:twoCellAnchor><x:twoCellAnchor><x:grpSp><x:sp><x:txBody><a:p/></x:txBody></x:sp><x:cxnSp/></x:grpSp></x:twoCellAnchor></x:wsDr>"))
        contract = self.compile(path)
        self.assertEqual(contract["documents"][0]["text"], ["Flow!R1 | Refund |", "Flow!R2 [text box] Check the order", "Flow!R5 [text box] Pay"])
        self.assertEqual(contract["sources"][0]["missing"], ["3 shapes without words, such as arrows and frames"])

    def test_a_workbook_of_another_program_is_read(self) -> None:
        """Some programs write whole paths inside of the file, and Excel saves it as "Strict Open XML" when somebody wants that."""
        rows = {"Items": [["Item", "Rows"], ["Order", "46366"]]}
        around: Dict[str, Any] = {"comments": {"Items": {"A2": "Since May"}}, "shapes": {"Items": {3: "In a box"}}, "links": {"Items": {"A1": "https://acme.io/orders"}}, "looks": {"Items": {"B2": "14"}}}
        text, *others = [
            self.text_of(with_other_words(write_workbook(self.folder / "orders.xlsx", rows, **around), *changes))
            for changes in ((), STRICT, (('Target="../', 'Target="/xl/'), ('Target="worksheets/', 'Target="/xl/worksheets/')))
        ]
        self.assertEqual(others, [text, text])
        self.assertEqual(len(text), 5)

    def test_a_cell_with_a_yes_or_a_no_says_which(self) -> None:
        path = write_workbook(self.folder / "orders.xlsx", {"Items": [["Order", "YES"], ["Fax", "NO"]]})
        with_other_words(path, *((f't="inlineStr"><is><t>{word}</t></is>', f't="b"><v>{value}</v>') for word, value in (("YES", 1), ("NO", 0))))
        self.assertEqual(self.text_of(path), ["Items!R1 | Order | TRUE |", "Items!R2 | Fax | FALSE |"])

    def test_what_a_file_is_does_not_depend_on_its_name(self) -> None:
        book = write_workbook(self.folder / "orders.xlsx", {"Items": [["Order"]]})
        for name in ("orders", "orders.xltx", "orders.csv", "orders.md"):
            self.assertEqual(self.text_of(book.rename(self.folder / name)), ["Items!R1 | Order |"], name)
            book = self.folder / name
        self.assertEqual(self.text_of(self.file("export.xlsx", "<html><body><table><tr><td>Order</td></tr></table></body></html>"))[0], "L1 | Order |")

    def test_a_file_without_words_was_not_read(self) -> None:
        for path, reason in (
            (write_workbook(self.folder / "pictures.xlsx", {"Items": [[]]}, pictures=2), "(not read: 2 pictures)"),
            *((self.file(name, text), "no words") for name, text in (("empty.csv", " \n"), ("cells.csv", ",,\n,,\n"), ("empty.json", ""), ("only.md", "<!-- what to write here -->"))),
            (self.file("locked.xlsx", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600)), "password"),
        ):
            with self.subTest(path.name):
                contract = self.compile(path)
                self.assertEqual((contract["documents"], contract["sources"]), ([], []))
                (row,) = contract["unavailable_sources"]
                self.assertIn(reason, row["reason"])
        several = self.compile(*(self.file(name, f"<!-- {name} -->") for name in ("one.md", "two.md")))
        self.assertEqual(([Path(row["ref"]).name for row in several["unavailable_sources"]], several["sources"]), (["one.md", "two.md"], []), "they do not say the same")

    def test_a_quote_in_a_table_that_never_ends_does_not_hide_the_rest(self) -> None:
        text = self.text_of(self.file("orders.csv", 'Item,Rows\nOrder,"100\n' + "Mail,5\n" * 30000))
        self.assertEqual((text[0], text[1][:20], sum(line.count("Mail,5") for line in text)), ("R1 | Item | Rows |", "R2 | Order | 100 Mai", 30000))

    def test_the_address_behind_a_cell_is_there(self) -> None:
        page = f"{WIKI}/spaces/PAY/pages/901/Orders?a=1&b=2"
        path = write_workbook(self.folder / "orders.xlsx", {"Items": [["Item", "Required", "See"], ["Order number", "yes", "Design"]]}, links={"Items": {"C2": page}})
        contract = self.compile(path)
        self.assertEqual(contract["documents"][0]["text"][-1], f"Items!R2 [link on C2] {page}")
        self.assertEqual([u["ref"] for u in contract["unavailable_sources"]], [page])


WIKI = "https://acme.atlassian.net/wiki"


class MissingPartTests(DocumentTestCase):
    def test_what_has_no_text_is_counted(self) -> None:
        contract = self.compile(texts=["A flow:\n\n![flow[1].png]()\n\n![mail](https://acme.io/mail.png)", "Only words, as the bank wants it."])
        self.assertEqual([s.get("missing") for s in contract["sources"]], [["2 pictures"], None])

    def test_what_a_page_links_only_by_its_title_is_named(self) -> None:
        page = '<ac:link><ri:page ri:content-title="[PAY] Refunds"/></ac:link>'
        storage = f'<p>詳細は{page}と{page}を参照 and <ac:link><ri:attachment ri:filename="rules.xlsx"/><ac:link-body>the rules</ac:link-body></ac:link></p>'
        contract = self.compile(self.file("page.json", {"id": "9", "title": "Rules", "body": {"storage": {"value": storage}}, "comments": []}), texts=["See [the design](https://acme.io/a), rows[0]() and `[a]()`"])
        self.assertEqual([s.get("missing") for s in contract["sources"]], [["what it links only by a name: [PAY] Refunds, the rules: rules.xlsx"], None])

    def test_a_huge_document_is_cut_with_a_count(self) -> None:
        line = "The bank sends the file of the day."
        with mock.patch.object(si, "MOST_DOCUMENT_CHARS", 10 * len(line)):
            contract = self.compile(texts=["\n".join([line] * 25)])
        self.assertEqual(len(contract["documents"][0]["text"]), 10)
        self.assertEqual(contract["sources"][0]["missing"], ["15 more lines"])

    def test_only_a_document_of_the_change_itself_has_to_state_requirements(self) -> None:
        for relevance, named in ((100, ["Inline Spec #1", "Page 900 (900)"]), (55, ["Inline Spec #1"])):
            with self.subTest(relevance):
                (warning,) = self.compile(texts=["The bank sends a file.", "- AC-1: one mail"], pages=["The bank sends a mail."], relevance=relevance)["warnings"]
                self.assertTrue(warning.startswith(f"no requirement was recognised in {', '.join(f'`{name}`' for name in named)}"), warning)

    def test_the_same_text_in_two_documents_is_there_once_and_both_are_named(self) -> None:
        contract = self.compile(texts=["- AC-1: one mail", "- AC-1: one mail"])
        self.assertEqual(len(contract["documents"]), 1)
        self.assertEqual([(s["title"], s["status"], s["note"]) for s in contract["sources"]], [
            ("Inline Spec #1", "parsed", "1 line(s)"), ("Inline Spec #2", "parsed", "the same text as `Inline Spec #1`"),
        ])


class DamagedFileTests(DocumentTestCase):
    """What is wrong with one file, or with one part of it, stays there: the rest and the other documents are read."""

    def pack(self, name: str, parts: Dict[str, bytes]) -> Path:
        """Save a zip file with these parts, or replace them in the one that is there."""
        path = self.folder / name
        given: Dict[str, bytes] = {}
        if path.exists():
            with zipfile.ZipFile(path) as old:
                given = {part: old.read(part) for part in old.namelist()}
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as new:
            for part, data in {**given, **parts}.items():
                new.writestr(part, data)
        return path

    def workbook(self, name: str, parts: Dict[str, bytes]) -> Path:
        rows = [["Item", "Remarks"], ["Name", "Shown in the list"]]
        write_workbook(self.folder / name, {"One": rows, "Two": rows}, comments={"One": {"B2": "Since May"}, "Two": {"B2": "Since June"}})
        return self.pack(name, parts)

    def with_a_damaged_block(self, path: Path, part: str) -> Path:
        raw = path.read_bytes()
        at = raw.index(part.encode()) + len(part)
        path.write_bytes(raw[:at] + b"\xff\xff\xff" + raw[at + 3:])
        return path

    def test_a_damaged_part_of_a_workbook_is_named_and_the_rest_is_read(self) -> None:
        one = ["One!R1 | Item | Remarks |", "One!R2 | Name | Shown in the list |"]
        two = [line.replace("One!", "Two!") for line in one]
        may, june = "One!R2 [comment on B2] Since May", "Two!R2 [comment on B2] Since June"
        for name, part, text in (
            ("the sheet `Two`", "worksheets/sheet2.xml", [*one, may]),
            ("the comments of the sheet `One`", "comments1.xml", [*one, *two, june]),
            ("the drawing of the sheet `One`", "drawings/drawing1.xml", [*one, may, *two, june]),
            ("what the sheet `One` refers to", "worksheets/_rels/sheet1.xml.rels", [*one, *two, june]),
        ):
            with self.subTest(name):
                contract = self.compile(self.workbook("rules.xlsx", {f"xl/{part}": b"<broken"}), self.file("mail.txt", "One mail"))
                self.assertEqual([d["text"] for d in contract["documents"]], [text, ["L1 One mail"]])
                (missing,) = contract["sources"][0]["missing"]
                self.assertTrue(missing.startswith(f"{name}, because it is damaged"), missing)
                self.assertEqual(contract["unavailable_sources"], [])

    def test_what_a_workbook_has_no_words_for_is_counted(self) -> None:
        relations = b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="worksheet1" Target="worksheets/sheet1.xml"/></Relationships>'
        path = self.workbook("rules.xlsx", {"xl/_rels/workbook.xml.rels": relations, "xl/charts/chart1.xml": b"<c/>", "xl/diagrams/data1.xml": b"<d/>"})
        self.assertEqual(self.compile(path)["sources"][0]["missing"], ["the sheet `Two`, because the file has no data of it", "1 chart", "1 diagram"])

    def test_a_file_that_nobody_can_open_is_one_unread_document(self) -> None:
        body = b"<w:document/>" * 50
        contract = {"schema": "review-kit.spec.v1", "requirements": 5}
        for path in (
            self.workbook("rules.xlsx", {"xl/workbook.xml": b"<broken"}), self.pack("other.xlsx", {"a.xml": b"<a/>"}), self.file("cut.xlsx", b"PK\x03\x04" + bytes(100)),
            self.with_a_damaged_block(self.workbook("block.xlsx", {}), "xl/workbook.xml"), self.with_a_damaged_block(self.pack("block.docx", {"word/document.xml": body}), "word/document.xml"),
            self.pack("broken.docx", {"word/document.xml": b"<w:broken"}), self.file("contract.json", contract), self.folder / "gone.md",
        ):
            with self.subTest(path.name):
                contract = self.compile(path, self.file("mail.txt", "One mail"))
                self.assertEqual([(s["title"], s["status"]) for s in contract["sources"]], [("mail.txt", "parsed_empty")])
                self.assertEqual([d["text"] for d in contract["documents"]], [["L1 One mail"]], "nothing of the other file is in here")
                self.assertEqual([(u["type"], u["ref"], bool(u["reason"]), "from" in u) for u in contract["unavailable_sources"]], [("file", str(path), True, False)])

    def test_what_was_read_until_a_file_broke_stays(self) -> None:
        with mock.patch.object(si.SpecAccumulator, "add_requirement", side_effect=TypeError("a new form")):
            contract = self.compile(self.file("limit.md", "AC-1: One limit"), self.file("mail.txt", "One mail"))
        self.assertEqual([d["text"] for d in contract["documents"]], [["L1 AC-1: One limit"], ["L1 One mail"]])
        self.assertTrue(contract["sources"][0]["missing"][0].startswith("the rest of it: "), contract["sources"][0])
        self.assertEqual(contract["unavailable_sources"], [])

    def test_a_saved_answer_that_nobody_can_read_has_the_address_of_its_document(self) -> None:
        with mock.patch.object(si, "page_to_markdown", side_effect=TypeError("a new form")):
            (row,) = self.compile(pages=["One mail"])["unavailable_sources"]
        self.assertEqual((row["type"], row["ref"], "a new form" in row["reason"]), ("confluence", f"{WIKI}/pages/900", True))


class UnreadDocumentTests(DocumentTestCase):
    """A document that somebody links is read, or it stands in `unavailable_sources` once."""

    def unread(self, *files: Path, **more: Any) -> List[Tuple[str, str]]:
        return [(u["type"], u["ref"]) for u in self.compile(*files, **more)["unavailable_sources"]]

    def test_a_document_is_listed_once_under_all_its_addresses(self) -> None:
        page, design = f"{WIKI}/spaces/PAY/pages/901/Orders", "https://www.figma.com/design/AbCdEf123456/App?node-id=1-2"
        text = f"See {page}, {WIKI}/pages/viewpage.action?pageId=901, {design} and https://figma.com/file/AbCdEf123456/App?node-id=1%3A2&t=x."
        self.assertEqual(self.unread(texts=[text]), [("confluence", page), ("figma", design)])

    def test_what_was_read_is_not_listed_under_another_address(self) -> None:
        link = f"See {WIKI}/pages/viewpage.action?pageId=900"
        self.assertEqual(self.unread(texts=[link], pages=["The rows."]), [], "linked before it was read")
        self.assertEqual(self.unread(pages=["The rows.", link]), [], "linked after it was read")

    def test_a_ticket_that_was_read_does_not_hide_a_page_with_its_key(self) -> None:
        page = f"{WIKI}/spaces/PAY/pages/901/PAY-7+Orders"
        ticket = self.file("ticket.json", {"key": "PAY-7", "summary": "Preview", "description": f"See {page} and https://acme.atlassian.net/browse/PAY-7"})
        self.assertEqual(self.unread(ticket), [("confluence", page)])

    def test_a_page_of_another_site_is_another_page(self) -> None:
        other = "https://other.atlassian.net/wiki/spaces/PAY/pages/900/Orders"
        self.assertEqual(self.unread(pages=["The rows.", f"See {other} and {WIKI}/pages/900"]), [("confluence", other)])

    def test_a_row_says_the_title_and_whether_the_change_itself_links_it(self) -> None:
        page = f"{WIKI}/spaces/PAY/pages/950/Export"
        link = f"See [Order export]({page})."
        for name, texts, pages, relevance, mark in (
            ("a given text links it", [link], [], 0, None), ("a page that a search found", [], [link], 55, "background"), ("both", [link], [link], 55, None),
            ("the page of the ticket, which may link the whole wiki", [], [link], 100, "background"),
        ):
            with self.subTest(name):
                contract = self.compile(texts=texts, pages=pages, relevance=relevance)
                self.assertEqual([(u["ref"], u.get("title"), u.get("from")) for u in contract["unavailable_sources"]], [(page, "Order export", mark)])
                self.assertEqual(any(page in line for line in rk.spec_warnings(contract)), mark is None)

    def investigated(self, *texts: str, **found: Any) -> Dict[str, Any]:
        return si.ingest_specs(spec_id="t", doc_paths=[], inline_texts=texts, slice_data=None, rules=RULES, discover_external=False, investigation_data=found)

    def test_a_file_on_google_drive_that_an_older_version_only_noted_is_listed(self) -> None:
        sheet = "https://docs.google.com/spreadsheets/d/1AbCdEfGhIjKlMnOpQrStUv/edit"
        (row,) = self.investigated(google_drive_links=[{"url": sheet, "title": "Limits"}])["unavailable_sources"]
        self.assertEqual((row["ref"], row["title"], row.get("from")), (sheet, "Limits", None))

    def test_a_ticket_that_the_investigation_only_found_is_listed(self) -> None:
        contract = self.investigated(jira_context={
            "primary_issues": [{"key": "PAY-7", "url": "https://acme.atlassian.net/browse/PAY-7", "cached_path": str(self.folder / "gone.json")}],
            "linked_issues": [{"key": "PAY-8", "summary": "Mails", "url": "https://acme.atlassian.net/browse/PAY-8"}],
        }, pr_signals={"jira_keys": ["PAY-7", "PAY-9"]})
        self.assertEqual(contract["jira_keys"], ["PAY-7", "PAY-9"])
        self.assertEqual([(Path(u["ref"]).name, u.get("title"), u.get("from")) for u in contract["unavailable_sources"]], [("PAY-7", None, None), ("PAY-8", "Mails", "background")])

    def test_what_a_ticket_around_the_change_links_is_around_it_too(self) -> None:
        page = f"{WIKI}/spaces/PAY/pages/950/Export"
        path = str(self.file("ticket.json", {"key": "PAY-8", "summary": "Mails", "description": f"See {page}", "comments": []}))
        for where, mark in (("primary_issues", None), ("linked_issues", "background")):
            with self.subTest(where):
                contract = self.investigated(jira_context={where: [{"key": "PAY-8", "url": "https://acme.atlassian.net/browse/PAY-8", "cached_path": path}]})
                self.assertEqual([(u["ref"], u.get("from")) for u in contract["unavailable_sources"]], [(page, mark)])

    def test_how_a_document_was_found_has_the_state_that_it_has_now(self) -> None:
        self.file("page-900.json", {"id": "900", "title": "Orders", "markdown": "The rows.", "comments": []})
        pages = [{"page_id": n, "url": f"{WIKI}/spaces/PAY/pages/{n}/x", "title": "Orders", "relevance_score": 55} for n in ("900", "901")]
        contract = si.ingest_specs(
            spec_id="t", doc_paths=[self.folder / "page-900.json"], inline_texts=[f"See {WIKI}/pages/901"], slice_data=None, rules=RULES, discover_external=False,
            investigation_data={"site": "acme.atlassian.net", "confluence_pages": pages, "unavailable_sources": [{"type": "confluence", "ref": f"{WIKI}/pages/901", "reason": "HTTP 403"}]},
        )
        self.assertEqual([(row["ref"], row["status"]) for row in contract["discovery_lineage"]], [(pages[0]["url"], "parsed"), (f"{WIKI}/pages/901", "discovered")])
        self.assertEqual([u["ref"] for u in contract["unavailable_sources"]], [f"{WIKI}/pages/901"])

    def test_an_issue_that_the_investigation_did_not_read_is_listed_once(self) -> None:
        contract = self.investigated("See https://github.com/acme/shop/issues/70.", unavailable_sources=[{"type": "github-issue", "ref": "Acme/shop#70", "reason": "HTTP 401"}])
        self.assertEqual([(u["ref"], u["reason"]) for u in contract["unavailable_sources"]], [("https://github.com/acme/shop/issues/70", "HTTP 401")])

    def test_what_nothing_here_can_open_is_listed_too(self) -> None:
        change = {"prs": [{"id": "shop#5", "owner": "Acme", "repo": "shop", "title": "Preview", "body": "See https://www.notion.so/acme/Orders-1f and https://github.com/acme/docs/blob/main/orders.md."}]}
        self.assertEqual(self.unread(change=change), [("document", "https://www.notion.so/acme/Orders-1f"), ("github", "https://github.com/acme/docs/blob/main/orders.md")])


    def test_a_link_that_nothing_here_knows_is_a_quiet_row(self) -> None:
        page = "https://rules.acme.io/orders"
        text = f"See [Rules]({page}), {page}#limits, https://acme.io, https://localhost:3000/orders, https://github.com/acme/shop/commit/ab12 and https://example.com/a."
        (row,) = self.compile(texts=[text])["unavailable_sources"]
        self.assertEqual((row["type"], row["ref"], row["title"], row["from"]), ("web", page, "Rules", "background"))
        self.assertEqual(self.unread(pages=[text]), [], "a page of a wiki links half of the web")

    def test_a_link_without_the_site_is_a_link_too(self) -> None:
        ticket = self.file("ticket.json", {"key": "PAY-7", "summary": "Preview", "description": "See [the mail](/browse/PAY-8)"})
        contract = self.compile(ticket, pages=["See [the rules](/wiki/pages/901)"])
        self.assertEqual([u["ref"] for u in contract["unavailable_sources"]], [f"{WIKI}/pages/901"])
        rules = {**RULES, "trackers": {"atlassian": {"site": "acme"}}}
        contract = si.ingest_specs(spec_id="t", doc_paths=[ticket], slice_data=None, rules=rules, discover_external=False)
        self.assertEqual([u["ref"] for u in contract["unavailable_sources"]], ["https://acme.atlassian.net/browse/PAY-8"])

    def test_another_pull_request_is_a_quiet_row(self) -> None:
        other, own = "https://github.com/acme/api/pull/12", "https://github.com/acme/shop/pull/5"
        pr = {"id": "shop#5", "owner": "acme", "repo": "shop", "number": 5, "title": "Preview", "body": f"With [the API]({other}/files), after {own}#discussion_r1"}
        (row,) = self.compile(change={"prs": [pr]})["unavailable_sources"]
        self.assertEqual((row["type"], row["ref"], row["title"], row["from"]), ("github_pr", f"{other}/files", "the API", "background"))
        self.assertIn("--pr", row["reason"])
        self.assertEqual(self.unread(pages=[f"Done with {other}"]), [], "a page names many of them")

    def test_a_file_that_a_document_links_is_listed_when_it_is_there(self) -> None:
        limits = self.file("limits.csv", "Row,Limit\nOrders,100\n")
        links = "[the limits](limits.csv)", "[the old ones](old/limits.csv)", "[the code](orders.py)"
        html = '<p>See <a href="limits.csv">the limits</a>, <a href="old/limits.csv">the old ones</a> and <a href="orders.py">the code</a>.</p>'
        self.file("orders.py", "rows = 1")
        page = write_workbook(self.folder / "rules.xlsx", {"Rules": [["Rule"], ["Limit"], ["Old limit"]]}, links={"Rules": {"A2": "limits.csv", "A3": "old/limits.csv"}})
        for rules in (self.file("rules.md", f"# Rules\n\nSee {', '.join(links)}."), self.file("rules.html", html), page):
            with self.subTest(rules.name):
                contract = self.compile(rules)
                (row,) = contract["unavailable_sources"]
                self.assertEqual((row["type"], row["ref"], row.get("from")), ("file", str(limits.resolve()), None))
                self.assertIn("--doc", row["reason"])
                self.assertEqual(contract["sources"][0].get("missing"), ["what it links only by a name: old/limits.csv"])
                self.assertEqual(self.compile(self.file("long.md", f"[Limits]({'a' * 280}.md)"))["unavailable_sources"], [], "no file has such a name")
                self.assertEqual(self.compile(rules, limits, texts=["The [limits](limits.csv)"])["sources"][-1]["missing"], ["what it links only by a name: limits.csv"], "a text is no file")
                for files in ((rules, limits), (limits, rules)):
                    self.assertEqual(self.compile(*files)["unavailable_sources"], [], "somebody gave it too")


class IsThereASpecTests(DocumentTestCase):
    """`has_spec` decides whether the business lens runs."""

    PROSE = "The screen shows the orders of the day, and the newest one stands on top. " * 5

    def test_a_text_about_the_change_is_a_spec_without_a_recognised_requirement(self) -> None:
        patch = "@@ -1 +1,4 @@ func QueryPreviewRows()\n package preview\n+func loadPreview() {}\n+var rowSource = sampleRows\n+type SampleReader struct{}"
        change = {**CHANGE, "logic_files": [{"filename": "preview/query.go", "patch": patch}]}
        about_the_code = f"{self.PROSE}It is the work of `loadPreview`, `rowSource` and `SampleReader`."
        for name, text, relevance, expected in (
            ("a ticket in prose", self.PROSE, 100, True), ("only a title", "The screen is fast.", 100, False),
            ("a page that a search found", self.PROSE, 55, False), ("one that names the new code", about_the_code, 55, True),
        ):
            with self.subTest(name):
                contract = self.compile(pages=[text], relevance=relevance, change=change)
                self.assertEqual([contract[key] for key in rk.SPEC_LISTS], [[]] * len(rk.SPEC_LISTS))
                self.assertEqual(rk.has_spec(contract), expected)
                for listed in ("documents", "sources"):
                    self.assertEqual(contract[listed][0].get("names_the_code"), True if text is about_the_code else None, listed)

    def test_what_the_author_writes_in_the_pull_request_is_no_spec(self) -> None:
        change = {"prs": [{"id": "shop#5", "title": "Preview", "body": f"## Requirements\n\n- [ ] The preview must have 100 rows\n\n{self.PROSE}"}]}
        contract = self.compile(change=change)
        self.assertEqual((len(contract["requirements"]), rk.has_spec(contract)), (1, False))


class OwnerTests(DocumentTestCase):
    """Two documents can state the same. The requirement belongs to the one that is closest to the change, whichever was read first."""

    CRITERIA = "## Acceptance Criteria\n\n- AC1: The refund list shows at most 100 rows.\n- AC2: Only an admin may open the refund list.\n"
    CHANGE = {"prs": [{"id": "shop#5", "title": "PAY-7 Refund list", "url": "https://github.com/acme/shop/pull/5"}]}

    def ticket(self, description: str) -> Path:
        return self.file("ticket.json", {"key": "PAY-7", "summary": "Refund list", "description": description, "comments": []})

    def test_a_statement_belongs_to_the_ticket_that_has_it(self) -> None:
        spec = self.file("spec.md", f"# Spec\n\n{self.CRITERIA}- AC3: Each row has the date of the refund.\n\n## Acceptance Criteria\n\n- AC1: The refund list shows at most 100 rows.\n")
        said = {"prs": [{**self.CHANGE["prs"][0], "body": self.CRITERIA}]}
        for files in ((spec, self.ticket(self.CRITERIA)), (self.ticket(self.CRITERIA), spec)):
            contract = self.compile(*files, pages=[self.CRITERIA], relevance=50, change=said)
            types = [source["type"] for source in contract["sources"]]
            with self.subTest(types):
                stated = {r["id"]: [(types[place["source"]], place["source_ref"]) for place in (r, *r.get("also_in", ()))] for r in contract["requirements"]}
                self.assertEqual(stated, {
                    "AC1": [("jira", "jira:PAY-7#L5"), ("markdown", "md:spec.md#L5"), ("confluence", "confluence:900#L5")],
                    "AC2": [("jira", "jira:PAY-7#L6"), ("markdown", "md:spec.md#L6"), ("confluence", "confluence:900#L6")], "AC3": [("markdown", "md:spec.md#L7")],
                })
                self.assertEqual([r["rank"] for r in contract["requirements"]], [1, 2, 3])

    def test_what_the_ticket_states_keeps_its_place_when_another_document_has_it_too(self) -> None:
        rows = "".join(f"- The bank report {n} must have a date\n" for n in range(100))
        contract = self.compile(self.file("spec.md", f"## Specification\n\n{rows}"), self.ticket("## Specification\n\n- The bank report 98 must have a date\n"), change=self.CHANGE)
        (stated,) = [r for r in contract["requirements"] if "report 98 " in r["statement"]]
        self.assertEqual((stated["source_ref"], stated["rank"], len(contract["requirements"])), ("jira:PAY-7#L5", 1, 61))
        self.assertEqual([(s["title"], s.get("requirements_kept"), s.get("requirements_stated")) for s in contract["sources"]], [("spec.md", 61, 100), ("Jira PAY-7: Refund list", None, None)])

    def test_an_id_keeps_a_requirement_only_in_a_document_of_the_change(self) -> None:
        criteria = "## Acceptance Criteria\n\n" + "".join(f"- AC{n}: The bank report {n} must have a date\n" for n in range(80))
        for relevance, kept in ((100, 80), (50, 15)):
            with self.subTest(relevance):
                self.assertEqual(len(self.compile(pages=[criteria], relevance=relevance, change=self.CHANGE)["requirements"]), kept)

    def test_a_file_can_be_the_ticket(self) -> None:
        text = "# Refund list\n\nIt shows the refunds."
        for name, content, ticket in (
            ("PAY-7.md", text, "PAY-7"), ("pay-7.txt", text, "PAY-7"), ("[PAY-7] Refund list.html", "<p>It shows the refunds.</p>", "PAY-7"), ("PAY-7_refunds.md", text, "PAY-7"),
            ("export.md", "# PAY-7 Refund list\n\nIt shows the refunds.", "PAY-7"), ("export.txt", "\n**[PAY-7]** Refund list", "PAY-7"), ("export.md", "Ticket: PAY-7\n\nIt shows the refunds.", "PAY-7"),
            ("export.html", "<title>[PAY-7] Refund list - Jira</title><p>It shows the refunds.</p>", "PAY-7"),
            ("design.md", "# Design for PAY-7\n\nIt shows the refunds.", None), ("mails.md", "# Mails\n\nPAY-7 Refund list", None), ("PAY-70.md", text, None), ("PAY-8.md", text, None), ("XPAY-7.md", text, None),
            ("PAY-7.csv", "Item,Required\nOrder,yes\n", None), ("figma-items.json", {"screen": "PAY-7 Refund list", "items": [{"label": "Order"}]}, None),
        ):
            with self.subTest(name, content=content):
                (source,) = self.compile(self.file(name, content), change=self.CHANGE)["sources"]
                self.assertEqual(source.get("ticket"), ticket)


    def test_a_file_is_no_ticket_when_the_ticket_is_there(self) -> None:
        """Then it is a document like the others, which may describe more than the change."""
        files = [self.file("PAY-7_screens.md", self.CRITERIA), self.file("PAY-8.md", "# Mails\n\nOne mail")]
        change = {"prs": [{**self.CHANGE["prs"][0], "title": "PAY-7 PAY-8 Refund list"}]}
        for given, expected in ((files, ["PAY-7", "PAY-8"]), ([*files, self.ticket("As the file says")], [None, "PAY-8", None])):
            with self.subTest(len(given)):
                self.assertEqual([source.get("ticket") for source in self.compile(*given, change=change)["sources"]], expected)

    def test_what_may_be_no_ticket_is_one_only_without_another(self) -> None:
        for title, expected in (("SCR-012 Refund list", "SCR-012"), ("PAY-7 SCR-012 Refund list", None)):
            with self.subTest(title):
                (source,) = self.compile(self.file("SCR-012.md", self.CRITERIA), change={"prs": [{**self.CHANGE["prs"][0], "title": title}]})["sources"]
                self.assertEqual(source.get("ticket"), expected)

    def test_a_copy_of_the_ticket_is_as_close_as_the_ticket(self) -> None:
        """The text stays with the file that was read first."""
        first = self.compile(self.ticket(self.CRITERIA), change=self.CHANGE)["documents"][0]["text"]
        copy = self.file("export.md", "\n".join(line.partition(" ")[2] for line in first))
        for files in ((copy, self.ticket(self.CRITERIA)), (self.file("PAY-7.md", "\n\n" + self.CRITERIA), self.file("other.md", self.CRITERIA)), (self.file("other.md", self.CRITERIA), self.file("PAY-7.md", "\n\n" + self.CRITERIA))):
            with self.subTest([path.name for path in files]):
                contract = self.compile(*files, change=self.CHANGE)
                self.assertEqual((len(contract["documents"]), {r["source"] for r in contract["requirements"]}, rk.is_ticket(contract["sources"][0])), (1, {0}, True), contract["sources"])

    def test_what_the_author_writes_counts_last(self) -> None:
        """Also when it was read first, because an earlier contract has it: the author must not take a statement from the document that asks for it."""
        said = {"prs": [{**self.CHANGE["prs"][0], "body": self.CRITERIA}]}
        contract = self.compile(self.file("contract.json", self.compile(change=said)), pages=[self.CRITERIA], relevance=50, change=said)
        self.assertEqual([(r["id"], r["source_ref"], r.get("also_in")) for r in contract["requirements"]], [("AC1", "confluence:900#L5", None), ("AC2", "confluence:900#L6", None)])

    def test_two_versions_of_a_ticket_are_both_read(self) -> None:
        """What somebody saved before, and what the site says now, have one address."""
        saved = {"key": "PAY-7", "url": "https://acme.atlassian.net/browse/PAY-7", "summary": "Refund list", "comments": []}
        contract = self.compile(*(self.file(f"{n}.json", {**saved, "description": f"At most {n} rows"}) for n in (5, 100)))
        self.assertEqual([[line for line in d["text"] if "rows" in line] for d in contract["documents"]], [["L3 At most 5 rows", "L3 At most 100 rows"]])


class ContractAgainTests(DocumentTestCase):
    """A contract that somebody gives with `--doc` says the same as its documents did."""

    CHANGE = {**CHANGE, "prs": [{**OwnerTests.CHANGE["prs"][0], "body": "- [ ] The author says that every refund is listed\n\n" + OwnerTests.CRITERIA}]}
    LISTS = ("documents", "requirements", "field_mappings", "ui_states", "business_rules", "limits_in_prose", "names_not_in_diff", "unavailable_sources", "warnings", "jira_keys")

    def documents(self) -> List[Path]:
        rules = (
            "# Rules\n\nThe export must finish\nwithin 5 minutes\n\nIt writes `bank_rows.csv`\n\n~~At most 9 mails.~~\n\n## Specification\n\n- A refund must have <= 500 rows\n"
            + "".join(f"- The bank report {n} must have a date\n" for n in range(70))
        )
        design = {"screen": "Checkout", "source": "figma://abc/1:2", "items": [{"label": "Order number", "type": "input", "required": True, "node": "1:3"}], "states": [{"name": "error", "note": "Declined after 7 minutes", "node": "1:4"}]}
        items = [["Item", "Required", "Table", "Column"], ["Refund ID", "yes", "refunds", "id"], ["Total", "must be <= 500", "refunds", "total"]]
        return [
            self.file("spec.md", f"{OwnerTests.CRITERIA}\n[Export]({WIKI}/pages/901) and ![a flow](flow.png)"), self.file("ticket.json", {"key": "PAY-7", "summary": "Refund list", "description": OwnerTests.CRITERIA, "comments": []}),
            self.file("rules.md", rules), self.file("prose.md", "It shows the refunds of `refund_rows.csv`."), self.file("figma-items.json", design), write_workbook(self.folder / "items.xlsx", {"Items": items}), self.file("banks.csv", "Bank,File\nA,converted.csv\n"),
        ]

    def shown(self, contract: Dict[str, Any], first: int = 0) -> Dict[str, Any]:
        """What a contract says, without the documents before `first` and without what depends on where they lie."""
        shown = json.loads(json.dumps({name: contract[name] for name in self.LISTS}))
        for row in [*shown["documents"], *shown["requirements"]]:
            for place in (row, *row.get("also_in", ())):
                place["source"] -= first
        return {**shown, "sources": [{key: value for key, value in source.items() if key not in ("ref", "url", "note")} for source in contract["sources"][first:]]}

    def test_it_is_the_same_the_second_time(self) -> None:
        page = "# Mails\n\nThe mail `refund_mail.html` goes out once.\n\n- The mail must go out within 3 days"
        first = self.compile(*self.documents(), texts=["Two mails"], pages=[page], relevance=50, change=self.CHANGE)
        for name in self.LISTS:
            self.assertTrue(first[name], name)
        again = self.compile(self.file("contract.json", first), change=self.CHANGE)
        self.assertEqual([(s["type"], s["title"]) for s in again["sources"][:1]], [("spec_json", "contract.json")])
        self.assertTrue(any("same_as" in rule for rule in first["business_rules"]))
        expected, found = self.shown(first), self.shown(again, 1)
        for name in expected:
            with self.subTest(name):
                self.assertEqual(found[name], expected[name])
        for source, copy in zip(first["sources"], again["sources"][1:]):
            self.assertTrue(copy["note"].startswith(source["note"]), copy)

    def test_a_long_sheet_keeps_the_header_of_its_table(self) -> None:
        rows = [["Orders of the bank"], [], ["Item", "Required"], *([f"Order {n}", "yes, and it is written with a long text " * 5] for n in range(100))]
        first = self.compile(write_workbook(self.folder / "items.xlsx", {"Items": rows}))
        self.assertEqual([part.get("above") for part in first["documents"][0]["parts"]][:2], [None, [1]])
        self.assertEqual(self.shown(self.compile(self.file("contract.json", first)), 1)["documents"], self.shown(first)["documents"])

    def test_what_is_read_beside_it_is_there_once(self) -> None:
        first = self.compile(*self.documents(), change=self.CHANGE)
        files, contract = self.documents()[:4], self.file("contract.json", first)
        for given in ((contract, *files), (*files, contract), (contract, self.file("contract-2.json", first))):
            with self.subTest([path.name for path in given]):
                again = self.compile(*given, change=self.CHANGE)
                texts = [document["text"] for document in again["documents"]]
                self.assertEqual(([text for n, text in enumerate(texts) if text in texts[:n]], len(again["requirements"]) >= len(first["requirements"])), ([], True))
                self.assertEqual({r["id"]: r.get("also_in") and [place["source_ref"] for place in r["also_in"]] for r in again["requirements"][:3]}, {"AC1": ["md:spec.md#L3"], "AC2": ["md:spec.md#L4"], "BIZ-01": None})
                self.assertEqual({rk.is_ticket(again["sources"][r["source"]]) for r in again["requirements"][:2]}, {True})
                self.assertEqual([len(again[name]) for name in ("field_mappings", "ui_states", "business_rules")], [len(first[name]) for name in ("field_mappings", "ui_states", "business_rules")])

    def test_what_somebody_wrote_by_hand_belongs_to_the_file(self) -> None:
        row = {"title": "Refund", "source_ref": "wiki/Refunds"}
        rows = [{**row, "id": f"AC{n}", "statement": f"Rule {n} of the bank", **more} for n, more in enumerate(({}, {"source": 7}, {"source": "x"}, {"source": None}, {"source": [0]}, {"source": 1}), 1)]
        contract = self.compile(self.file("mine.json", {"schema": "review-kit.spec.v1", "sources": ["wiki", {"type": "jira", "title": "PAY-7"}, {}], "requirements": rows}))
        self.assertEqual([(s["type"], s["title"], s["status"]) for s in contract["sources"]], [("spec_json", "mine.json", "parsed"), ("spec_json", "mine.json", "parsed"), ("jira", "PAY-7", "parsed"), ("spec_json", "mine.json", "parsed")])
        self.assertEqual(({r["id"]: r["source"] for r in contract["requirements"]}, contract["unavailable_sources"]), ({"AC1": 0, "AC2": 0, "AC3": 0, "AC4": 0, "AC5": 0, "AC6": 2}, []))

    def test_what_was_read_until_it_broke_stays(self) -> None:
        rows = [{"id": "AC1", "title": "Refund", "statement": "Rule 1 of the bank"}, {"id": "AC2", "title": 5, "statement": "Rule 2 of the bank"}]
        contract = self.compile(self.file("mine.json", {"schema": "review-kit.spec.v1", "requirements": rows}))
        self.assertEqual(([(r["id"], r["source"]) for r in contract["requirements"]], contract["unavailable_sources"]), ([("AC1", 0)], []))
        self.assertTrue(contract["sources"][0]["missing"][0].startswith("the rest of it: "), contract["sources"])

    def test_no_text_in_it_is_lost(self) -> None:
        """Also when somebody wrote it by hand, and its texts name no source, a wrong one or one twice."""
        texts = [{"title": f"Page {n}", "src": f"wiki:{n}#", "text": [f"L1 Rule {n} of the bank"], **more} for n, more in enumerate(({"source": 0}, {"source": 0}, {"source": 5}, {"source": "x"}, {}), 1)]
        contract = self.compile(self.file("mine.json", {"schema": "review-kit.spec.v1", "sources": [{"type": "confluence", "title": "Page 1"}], "documents": texts}))
        self.assertEqual([(d["title"], d["text"]) for d in contract["documents"]], [(f"Page {n}", [f"L1 Rule {n} of the bank"]) for n in range(1, 6)])
        self.assertEqual([s["type"] for s in contract["sources"]], ["spec_json", "confluence", "confluence", "spec_json", "spec_json", "spec_json"])

    def test_a_document_counts_as_read_when_its_text_is_there(self) -> None:
        """The contracts of version 3.6 have only what was recognised in the documents."""
        address = "https://acme.atlassian.net/browse/PAY-7"
        first = self.compile(self.file("ticket.json", {"key": "PAY-7", "url": address, "summary": "Refund list", "description": OwnerTests.CRITERIA, "comments": []}), change=self.CHANGE)
        for name, given, expected in (("with texts", first, []), ("without", {**first, "documents": []}, [address])):
            with self.subTest(name):
                again = self.compile(self.file("contract.json", given), texts=[f"See {address}"], change=self.CHANGE)
                self.assertEqual([row["ref"] for row in again["unavailable_sources"] if "PAY-7" in row["ref"]], expected)
                self.assertEqual([r["id"] for r in again["requirements"]][:2], ["AC1", "AC2"])

    def test_the_address_of_a_copy_counts_as_read_too(self) -> None:
        page = self.compile(pages=[OwnerTests.CRITERIA])
        text = "\n\n".join(line.partition(" ")[2] for line in page["documents"][0]["text"])
        for first in (self.compile(self.file("old.md", text), pages=[OwnerTests.CRITERIA]), page):
            again = self.compile(self.file("old.md", text), self.file("contract.json", first), texts=[f"See {WIKI}/pages/900"])
            with self.subTest([s["title"] for s in first["sources"]]):
                self.assertEqual((again["unavailable_sources"], len(again["documents"])), ([], 2), again["sources"])

    def test_a_contract_of_before_names_no_source_for_a_requirement(self) -> None:
        first = self.compile(*self.documents(), change=self.CHANGE)
        before = {**first, "requirements": [{key: value for key, value in row.items() if key not in ("source", "also_in")} for row in first["requirements"]]}
        again = self.compile(self.file("contract.json", before), change=self.CHANGE)
        self.assertEqual([r["source"] - 1 for r in again["requirements"]], [r["source"] for r in first["requirements"]])

    def test_another_pull_request_in_it_is_not_read(self) -> None:
        """The contract has what its author asks for, and nothing else of it."""
        first = self.compile(self.file("mail.txt", "Two mails"), change=self.CHANGE)
        again = self.compile(self.file("contract.json", first), texts=["See https://github.com/acme/shop/pull/5"], change={"prs": [{"id": "shop#6", "title": "PAY-9 Mails", "body": "One mail"}]})
        self.assertEqual([(s["type"], s["title"]) for s in again["sources"]], [("spec_json", "contract.json"), ("markdown", "mail.txt"), ("pr_body", "PR shop#5"), ("inline_text", "Inline Spec #1"), ("pr_body", "PR shop#6")])
        self.assertIn("https://github.com/acme/shop/pull/5", [row["ref"] for row in again["unavailable_sources"]])


class SpecFolderTests(DocumentTestCase):
    """`ssot.local_spec_dirs` and `ssot.external_sources` of the profile."""

    def discover(self, files: Dict[str, Any], *, title: str = "PAY-7 Preview", body: str = "", said: Optional[Dict[str, Any]] = None, pattern: str = "", given: Sequence[str] = (), pages: Sequence[Dict[str, Any]] = (), **ssot: Any) -> Dict[str, Any]:
        for name, content in files.items():
            (self.folder / name).parent.mkdir(parents=True, exist_ok=True)
            self.file(name, content)
        rules = {**RULES, "ssot": ssot or {"local_spec_dirs": ["specs"]}, "signals": {"ticket_key_pattern": pattern}}
        change = {"prs": [{"id": "shop#5", "title": title, "body": body, **(said or {})}]}
        return si.ingest_specs(
            spec_id="t", doc_paths=[self.folder / name for name in given], slice_data=change, rules=rules, discover_external=True, workspace_root=self.folder,
            investigation_data={"site": "acme.atlassian.net", "confluence_pages": list(pages)} if pages else None,
        )

    def found(self, contract: Dict[str, Any]) -> List[Tuple[str, Optional[str]]]:
        return [(d["title"], d.get("from")) for d in contract["documents"]]

    def not_read(self, contract: Dict[str, Any]) -> List[Dict[str, Any]]:
        """What is listed about files and links. The ticket itself is listed too, because nobody asks Jira here."""
        return [row for row in contract["unavailable_sources"] if row["type"] != "jira"]

    def test_a_list_of_errors_in_the_folder_is_no_ticket(self) -> None:
        contract = self.discover({"specs/PAY-7/errors.json": [{"key": "ERR-1001", "description": "Too late", "httpStatus": 409}]})
        self.assertEqual(self.found(contract), [("PAY-7/errors.json", None)])

    def test_a_file_that_somebody_gave_is_not_read_again_in_the_folder(self) -> None:
        contract = self.discover({"specs/PAY-7/limits.csv": "name,limit\norders,5\n", "specs/PAY-7/a.md": "One mail"}, given=["specs/PAY-7/limits.csv", "specs/PAY-7/a.md"])
        self.assertEqual([(d["title"], " ".join(d["text"]).count("orders")) for d in contract["documents"]], [("limits.csv", 1), ("a.md", 0)])

    def test_the_folder_of_a_ticket_that_the_branch_names_in_small_letters(self) -> None:
        files = {"specs/PAY-7/notes.md": "One mail", "specs/others.md": "Two mails"}
        self.assertEqual(self.found(self.discover(files, title="Orders", said={"head": "feature/pay-7-orders"}, pattern=r"\b(PAY-\d+)\b")), [("PAY-7/notes.md", None)])

    def test_the_ticket_is_no_gap_when_a_file_is_about_it(self) -> None:
        for files, ssot, listed in (
            ({"specs/PAY-7.md": "one"}, {}, []), ({"specs/PAY-7/notes.md": "one"}, {}, []), ({"specs/PAY-7.pdf": b"%PDF-1.7"}, {}, []), ({"specs/orders.md": "# Orders\n\nTicket: PAY-7"}, {}, ["background"]),
            ({"specs/orders.md": "# Orders\n\n" + "The bank sends a file.\n" * 40 + "\nSee PAY-7.\n"}, {}, [None]), ({"specs/PAY-70.md": "one"}, {}, [None]), ({}, {}, [None]),
            ({"docs/sources.md": "## PAY-7\n\n- https://tool.acme.io/orders"}, {"external_sources": "docs/sources.md"}, ["background"]),
        ):
            with self.subTest(files=files):
                shutil.rmtree(self.folder / "specs", ignore_errors=True)
                rows = [row for row in self.discover(files, **ssot)["unavailable_sources"] if row["type"] == "jira"]
                self.assertEqual([row.get("from") for row in rows], listed)
        for name, text, listed in (("PAY-7.md", "one", []), ("orders.md", "For PAY-7", ["background"]), ("orders.md", "For PAY-70", [None])):
            with self.subTest(name, text=text):
                contract = self.compile(self.file(name, text), change={"prs": [{"id": "shop#5", "title": "PAY-7 Preview"}]})
                self.assertEqual([row.get("from") for row in contract["unavailable_sources"]], listed)

    def test_an_old_file_takes_nothing_from_the_page_of_the_ticket(self) -> None:
        """A file that only mentions the ticket is background, and the kit reads the folder first. The page can have the same text or the same statements."""
        text = "## Specification\n\n" + "".join(f"- The bank report {n} must have a date\n" for n in range(20)) + "\nSee PAY-7. The preview reads at most 500 rows."
        copy, same = f"# Page 900\n\n{text}", f"# Old\n\n{text}"
        for name, content, relevance, titles, kept in (
            ("a copy", copy, 100, [("old.md", None)], 20), ("the same statements", same, 100, [("old.md", "background"), ("Page 900 (900)", None)], 20), ("a copy around the change", copy, 50, [("old.md", "background")], 15),
        ):
            with self.subTest(name):
                page = self.file("page.json", {"id": "900", "title": "Page 900", "markdown": text, "comments": []})
                listed = [{"page_id": "900", "url": "https://acme.atlassian.net/wiki/pages/900", "relevance_score": relevance, "fetched": True, "cached_path": str(page)}]
                contract = self.discover({"specs/old.md": content}, pages=listed)
                self.assertEqual((self.found(contract), len(contract["requirements"])), (titles, kept))
                mark = "background" if relevance < 100 else None
                self.assertEqual({contract["sources"][r["source"]].get("from") for r in contract["requirements"]}, {mark})
                self.assertEqual({row.get("from") for row in contract["limits_in_prose"]}, {mark})

    def test_a_contract_around_the_change_has_only_documents_around_it(self) -> None:
        old = self.compile(self.file("mails.json", {"key": "PAY-1", "summary": "Mails", "description": "## Specification\n\n- The mail must go out once", "comments": []}))
        old["unavailable_sources"] = [{"type": "confluence", "ref": f"{WIKI}/pages/901", "reason": "HTTP 403"}]
        contract = self.discover({"specs/PAY-7.md": "See [the mails](old.json)", "specs/old.json": old})
        self.assertEqual([(s["type"], s.get("from")) for s in contract["sources"]], [("slice_spec", None), ("spec_json", "background"), ("jira", "background")])
        self.assertEqual([(row["ref"], row.get("from")) for row in self.not_read(contract)], [(f"{WIKI}/pages/901", "background")], "nobody has to read it for this change")

    def test_a_file_in_the_folder_can_be_the_ticket(self) -> None:
        """Its own name says that, and not the name of the folder."""
        contract = self.discover({"specs/PAY-7.md": "One mail", "specs/PAY-7/notes.md": "Two mails"})
        self.assertEqual({s["title"]: s.get("ticket") for s in contract["sources"]}, {"PAY-7.md": "PAY-7", "PAY-7/notes.md": None})

    def test_the_files_of_the_ticket_are_found_in_every_folder_below(self) -> None:
        contract = self.discover({
            "specs/PAY-7.md": "one", "specs/pay/PAY-7/notes.txt": "two", "specs/pay/PAY-7/rows.csv": "File,Rows\npreview.csv,100", "specs/pay/title.md": "# PAY-7 Preview\n\nthree",
            "specs/pay/PAY-70.md": "other", "specs/.git/PAY-7.md": "copy", "specs/node_modules/PAY-7.md": "copy",
        })
        self.assertEqual(self.found(contract), [("PAY-7.md", None), ("pay/PAY-7/notes.txt", None), ("pay/PAY-7/rows.csv", None), ("pay/title.md", None)])
        self.assertEqual(contract["documents"][1]["src"], "slice:pay/PAY-7/notes.txt#")
        self.assertEqual(self.not_read(contract), [])

    def test_what_a_file_of_the_ticket_links_in_the_folder_is_read(self) -> None:
        contract = self.discover({
            "specs/PAY-7.md": "# Preview\n\nSee [the limits](data/limits.md), [the flow](flow.pdf) and [the secret](../secret.txt)", "specs/data/limits.md": "The [banks](banks.csv)", "specs/data/banks.csv": "Bank,Limit\nA,1",
            "specs/data/other.md": "Something else", "specs/flow.pdf": b"%PDF-1.7", "secret.txt": "a word",
        })
        self.assertEqual(self.found(contract), [("PAY-7.md", None), ("data/limits.md", "background"), ("data/banks.csv", "background")])
        rows = {Path(u["ref"]).name: u["reason"] for u in self.not_read(contract)}
        self.assertEqual(list(rows), ["flow.pdf", "secret.txt"])
        self.assertIn("PDF", rows["flow.pdf"])
        self.assertIn("--doc", rows["secret.txt"], "it is outside the folder that the profile names")

    def test_the_ticket_may_be_named_anywhere_in_the_change(self) -> None:
        for where, said in (("a comment", {"comments": [{"body": "for PAY-7"}]}), ("a remark in the code", {"review_comments": [{"body": "see PAY-7"}]}), ("a commit", {"commit_messages": ["PAY-7 limit"]}), ("the branch", {"head": "PAY-7-limit"})):
            with self.subTest(where):
                self.assertEqual(self.found(self.discover({"specs/PAY-7.md": "one"}, title="Preview", said=said)), [("PAY-7.md", None)])

    def test_the_profile_says_what_a_ticket_is(self) -> None:
        contract = self.discover({"specs/pay_7.md": "# pay_7\n\nThe mail comes with pay_8."}, title="pay_7 Preview", pattern=r"\b(pay_\d+)\b")
        self.assertEqual((self.found(contract), contract["jira_keys"]), ([("pay_7.md", None)], ["pay_7", "pay_8"]))

    def test_a_file_that_names_the_ticket_further_down_is_background(self) -> None:
        self.assertEqual(self.found(self.discover({"specs/orders.md": "# Orders\n\n" + "The bank sends a file.\n" * 40 + "\nSee PAY-7.\n"})), [("orders.md", "background")])

    def test_a_file_about_another_ticket_that_the_author_names_is_background(self) -> None:
        contract = self.discover({"specs/PAY-3.md": "- AC-1: one mail", "specs/PAY-7.md": "- AC-2: two mails"}, body="The mail comes with PAY-3.")
        self.assertEqual(self.found(contract), [("PAY-3.md", "background"), ("PAY-7.md", None)])

    def test_a_workbook_is_found_by_what_is_in_it(self) -> None:
        (self.folder / "specs").mkdir()
        write_workbook(self.folder / "specs/orders.xlsx", {"Items": [["PAY-7"], ["Item", "Required"], ["Order number", "yes"]]})
        write_workbook(self.folder / "specs/other.xlsx", {"Items": [["PAY-70"], ["Item", "Required"], ["Order number", "yes"]]})
        self.assertEqual([title for title, _ in self.found(self.discover({}))], ["orders.xlsx"])

    def test_a_key_in_several_pieces_is_found(self) -> None:
        """Word cuts a word into pieces where somebody corrected it, and Excel where its look changes."""
        (self.folder / "specs").mkdir()
        run = "<w:r><w:rPr><w:b/></w:rPr><w:t>{}</w:t></w:r><w:proofErr w:type='spellEnd'/>"
        for name, *pieces in (("one.docx", "PAY-", "7"), ("other.docx", "PAY-7", "0")):
            with zipfile.ZipFile(self.folder / "specs" / name, "w") as z:
                z.writestr("word/document.xml", f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{"<w:p/>" * 500}<w:p>{"".join(map(run.format, pieces))}</w:p><w:p><w:r><w:t>8 rows</w:t></w:r></w:p></w:body></w:document>')
        write_workbook(self.folder / "specs/two.xlsx", {"Items": [["<r><t>PAY</t></r><r><rPr><b/></rPr><t>-7</t></r>", "Rows"], ["Order", "9"]]})
        self.assertEqual(self.found(self.discover({})), [("one.docx", None), ("two.xlsx", None)])

    def test_a_folder_without_a_word_about_the_ticket_is_said(self) -> None:
        files = {"specs/orders.md": "The bank sends a file.", "specs/pay/PAY-70.md": "other", "specs/flow.pdf": b"%PDF-1.7"}
        (row,) = self.not_read(self.discover(files))
        self.assertEqual((row["from"], row["reason"]), ("background", "nobody can see here whether they are about this change: flow.pdf; no ticket of this change is named in orders.md, pay/PAY-70.md"))
        self.assertEqual([u["reason"].partition(":")[0] for u in self.not_read(self.discover({**files, "specs/PAY-7.md": "one"}))], ["nobody can see here whether they are about this change"])

    def test_a_folder_with_only_pictures_has_nothing_to_say(self) -> None:
        self.assertEqual(self.not_read(self.discover({"specs/flow.png": b"\x89PNG\x00"})), [])

    def test_a_file_that_cannot_be_read_is_listed(self) -> None:
        contract = self.discover({"specs/PAY-7-flow.pdf": b"%PDF-1.7", "specs/PAY-70-flow.pdf": b"%PDF-1.7", "specs/orders/flow.pdf": b"%PDF-1.7", "specs/flow.png": b"\x89PNG\x00"})
        rows = [(Path(u["ref"]).name, u.get("from")) for u in self.not_read(contract)]
        self.assertEqual(rows, [("PAY-7-flow.pdf", None), ("specs", "background")])
        self.assertIn("PDF", self.not_read(contract)[0]["reason"])
        self.assertTrue(self.not_read(contract)[1]["reason"].endswith(": orders/flow.pdf"), "nobody knows what it is about")
        contract = self.discover({"specs/FLOW-2.pdf": b"%PDF-1.7"}, pattern=r"\bPAY-\d+\b")
        self.assertTrue(self.not_read(contract)[1]["reason"].endswith(": FLOW-2.pdf, orders/flow.pdf"), "this project has no such ticket")

    def test_letters_that_may_be_wrong_are_said(self) -> None:
        odd = ["the right letters, if some look odd: nothing in the file says its encoding, so save it as UTF-8"]
        for name, content, said in (
            ("a.csv", "Feld;Größe\nPreis;5 €".encode("cp1252"), odd), ("b.md", "Don’t pay twice".encode("cp1252"), odd), ("c.json", '{"rule": "Größe 5"}'.encode("cp1252"), odd), ("d.md", "订单数量 5000".encode("gbk"), odd),
            ("e.csv", "Feld;Größe".encode(), None), ("f.csv", "項目,上限の数".encode("cp932"), None), ("g.md", "上限は100件です。".encode("euc_jp"), None), ("h.csv", "Feld;Größe".encode("utf-16"), None),
        ):
            with self.subTest(name):
                contract = self.compile(self.file(name, content))
                self.assertEqual(contract["sources"][-1].get("missing"), said)

    def test_a_file_of_any_kind_without_words_is_listed(self) -> None:
        files = {"specs/PAY-7.md": "one", "specs/flow.rtf": b"{\\rtf1 PAY-7}", "specs/letter.msg": b"\xd0\xcf\x11\xe0PAY-7", "specs/plan.pages": b"PK\x03\x04PAY-7"}
        media = {f"specs/images/{name}": b"\x00\x01" for name in ("flow.PNG", "tour.mp4", "photo.jpeg", "Thumbs.db")}  # the texts of a folder use them
        (row,) = self.not_read(self.discover({**files, **media}))
        self.assertTrue(row["reason"].endswith(": flow.rtf, letter.msg, plan.pages"), row["reason"])

    def test_a_place_in_the_profile_that_is_not_there_is_listed(self) -> None:
        for ssot, name in (({"local_spec_dirs": ["specs"]}, "local_spec_dirs"), ({"external_sources": "docs/sources.md"}, "external_sources")):
            with self.subTest(name):
                (row,) = self.not_read(self.discover({}, **ssot))
                self.assertEqual((name in row["reason"], row["reason"].endswith("and there is none"), row.get("from")), (True, True, None))

    def test_a_folder_where_nobody_looked_is_said(self) -> None:
        contract = self.discover({"specs/orders.md": "The bank sends a file."}, title="Read the preview rows")
        self.assertEqual([(u["ref"], u["reason"], u["from"]) for u in self.not_read(contract)], [(str(self.folder.resolve() / "specs"), "nobody looked in it: the change names no ticket", "background")])

    def test_every_link_in_the_list_of_the_project_is_a_document(self) -> None:
        contract = self.discover({"docs/sources.md": "## PAY-7 Preview\n\n- [Old tool](https://tool.acme.io/orders)\n\n## PAY-70\n\n- https://tool.acme.io/other\n"}, external_sources="docs/sources.md")
        self.assertEqual([(u["type"], u["ref"], u["title"]) for u in self.not_read(contract)], [("external_link", "https://tool.acme.io/orders", "Old tool")])

    def test_the_list_of_the_project_may_have_any_form(self) -> None:
        a, b, c = (f"https://tool.acme.io/{name}" for name in "abc")
        for text in (
            f"# PAY-7\n\n- {a}\n\n# PAY-8\n\n- {b}", f"### PAY-7: Orders\n{a}\n#### Mails\nno link\n### PAY-8\n{b}", f"PAY-7 Orders\n===\n\n{a}\n\nPAY-8\n===\n{b}", f"**PAY-7**\n\n- {a}\n\n**PAY-8**\n\n- {b}",
            f"# Documents\n\n| Ticket | Link |\n|---|---|\n| PAY-7 | {a} |\n| PAY-8 | {b} |", f"# Documents\n\n| Orders | [PAY-7](https://acme.atlassian.net/browse/PAY-7) | [a]({a}) |\n| Mails | PAY-8 | {b} |", f"- PAY-7: {a}\n- PAY-8: {b}", f"- PAY-7\n  - {a}\n- PAY-8\n  - {b}",
            f"- PAY-7\n  - MAIL-4 first: {a}\n- PAY-8\n  - {b}", f"{a} is for PAY-7\n{b} is for PAY-8", f"[PAY-7](https://acme.atlassian.net/browse/PAY-7) Orders\n---\n\n{a}\n\nMails\n---\n\n{b}", f"- PAY-7: {a}\n---\n- PAY-8: {b}", f"## PAY-7\n\n- [Orders, see PAY-8 too]({a})\n\n## Others\n\n{b}", f"## PAY-7\r\n\r\n{a}\r\n\r\n## Others\r\n\r\n{b}",
        ):
            with self.subTest(text):
                rows = self.not_read(self.discover({"docs/sources.md": text}, external_sources="docs/sources.md"))
                self.assertEqual([(u["ref"], u.get("from")) for u in rows if u["type"] == "external_link"], [(a, None)])
        both = f"## PAY-7\n\n{a}\n\n### Mails\n\n{b}\n\n| PAY-8 | {c} |"
        self.assertEqual([u["ref"] for u in self.not_read(self.discover({"docs/sources.md": both}, external_sources=["docs/sources.md"]))], [a, b, c], "all below the heading of the ticket")

        for text in (f"## PAY-7\n- {a}\n- {b}\n---\n## PAY-8\n- {b}", f"## PAY-7\n1. {a}\n2. {b}\n---\n## PAY-8\n{b}", f"## PAY-7\n{a}\n{b}\n---\n## PAY-8\n{b}", f"## PAY-7\n> {a}\n> {b}\n---\n## PAY-8\n{b}", f"## PAY-7\n| {a} |\n| {b} |\n---\n\n## PAY-8\n{b}"):
            with self.subTest(text):
                self.assertEqual([u["ref"] for u in self.not_read(self.discover({"docs/sources.md": text}, external_sources="docs/sources.md"))], [a, b], "the line is the end of a part")
        for text in (f"PAY-7 Orders\n===\n\nAfter MAIL-4\n\n{a}\n\nOthers\n---\n\n{b}\n\n---\n\n{c}\n\nMails\n===\nhttps://tool.acme.io/d", f"PAY-7\n---\nAfter MAIL-4\n\n{a}\n\n---\n\n{b}\n\n{c}\n\nMails\n---\nhttps://tool.acme.io/d"):
            self.assertEqual([u["ref"] for u in self.not_read(self.discover({"docs/sources.md": text}, external_sources="docs/sources.md"))], [a, b, c], text)
        for text in (f"- PAY-7: {a}\n\n# Others\n\n{b}", f"- PAY-8\n  - PAY-7: {a}\n- PAY-8\n  - {b}", f"- https://acme.atlassian.net/browse/PAY-7\n  - {a}"):
            self.assertEqual([u["ref"] for u in self.not_read(self.discover({"docs/sources.md": text}, external_sources="docs/sources.md"))], [a], text)

    def test_the_list_of_the_project_names_other_tickets_of_the_change_too(self) -> None:
        text = "## PAY-8\n\nhttps://acme.atlassian.net/wiki/x/1\n\n### PAY-7\n\nhttps://tool.acme.io/a, https://acme.atlassian.net/browse/PAY-7, https://acme.atlassian.net/browse/PAY-9"
        rows = self.discover({"docs/sources.md": text}, body="After PAY-8", external_sources="docs/sources.md")["unavailable_sources"]
        self.assertEqual([(u["type"], u["ref"].rpartition("/")[2], u.get("from")) for u in rows if "sources.md]" in u["reason"]], [("confluence", "1", "background"), ("external_link", "a", None), ("jira", "PAY-9", None)])

    def test_a_list_of_the_project_that_nobody_can_read(self) -> None:
        for name, content, reason in (("a.md", b"PK\x03\x04\x00", "it has no text that can be read here"), ("b.md", "", "the file is empty"), ("c.pdf", b"%PDF-1.7", "a PDF cannot be read here")):
            (row,) = self.not_read(self.discover({name: content}, external_sources=name))
            self.assertEqual((Path(row["ref"]).name, row.get("from")), (name, None))
            self.assertIn(f"`ssot.external_sources` in the profile names this file: {reason}", row["reason"])
        (row,) = self.not_read(self.discover({"a.html": "<html><body><table><tr><td>PAY-7</td><td><a href='https://tool.acme.io/a'>a</a></td></tr></table></body></html>"}, external_sources="a.html"))
        self.assertEqual(row["ref"], "https://tool.acme.io/a")
        self.assertEqual(self.not_read(self.discover({"a.md": "## PAY-7\n\nNothing yet"}, external_sources="a.md")), [], "it is about the ticket")

    def test_a_list_of_the_project_that_helps_nobody_is_said(self) -> None:
        for title, reason in (("PAY-7 Preview", "no ticket of this change is named in it"), ("Read the preview rows", "nobody looked in it: the change names no ticket")):
            (row,) = self.not_read(self.discover({"docs/sources.md": "## PAY-8\n\nhttps://tool.acme.io/a"}, title=title, external_sources="docs/sources.md"))
            self.assertEqual((Path(row["ref"]).name, row["reason"], row["from"]), ("sources.md", reason, "background"))

    def test_only_what_tools_put_into_a_folder_is_left_out(self) -> None:
        files = {f"specs/{folder}/PAY-7-{folder}.md": f"All of {folder}" for folder in ("vendor", "build", "dist", ".drafts", "node_modules")}
        self.assertEqual([title for title, _ in self.found(self.discover(files))], ["build/PAY-7-build.md", "dist/PAY-7-dist.md", "vendor/PAY-7-vendor.md"])
        self.assertEqual(self.found(self.discover({"specs/package.json": "{}"})), [], "next to a project they are what its tools make")

    def test_a_folder_that_is_a_link(self) -> None:
        self.discover({"shared/PAY-7-shared.md": "one", "specs/PAY-7.md": "two"})
        with tempfile.TemporaryDirectory() as elsewhere:
            Path(elsewhere, "PAY-7-private.md").write_text("three", encoding="utf-8")
            for name, target in (("shared", self.folder / "shared"), ("again", self.folder / "specs"), ("other", Path(elsewhere))):
                (self.folder / "specs" / name).symlink_to(target, target_is_directory=True)
            contract = self.discover({}, local_spec_dirs="specs")
        self.assertEqual([title for title, _ in self.found(contract)], ["PAY-7.md", "shared/PAY-7-shared.md"])
        (row,) = self.not_read(contract)
        self.assertEqual((row["from"], row["reason"]), ("background", "nobody looked in other: it leads out of the workspace; name that folder itself in `ssot.local_spec_dirs`"))

    def test_folders_that_lead_into_each_other_are_read_once(self) -> None:
        self.discover({"specs/pay/PAY-7.md": "one"})
        for place, target in (("specs/pay/all", "specs/pay"), ("specs/pay/up", "specs"), ("specs/same", "specs/pay")):
            (self.folder / place).symlink_to(self.folder / target, target_is_directory=True)
        self.assertEqual([title for title, _ in self.found(self.discover({}))], ["pay/PAY-7.md"])

    def test_a_folder_outside_of_the_workspace_that_the_profile_names_itself(self) -> None:
        with tempfile.TemporaryDirectory() as elsewhere:
            Path(elsewhere, "pay").mkdir()
            Path(elsewhere, "pay", "PAY-7.md").write_text("one", encoding="utf-8")
            contract = self.discover({}, local_spec_dirs=[elsewhere])
        self.assertEqual((self.found(contract), self.not_read(contract)), ([("pay/PAY-7.md", None)], []))

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "root may enter every folder")
    def test_a_folder_that_nobody_may_enter_is_said(self) -> None:
        self.discover({"specs/PAY-7.md": "one", "specs/pay/PAY-7-limits.md": "two"})
        closed = self.folder / "specs" / "pay"
        closed.chmod(0)
        self.addCleanup(closed.chmod, 0o700)
        contract = self.discover({})
        self.assertEqual([(u["reason"], u["from"]) for u in self.not_read(contract)], [("nobody could look in pay (Permission denied)", "background")])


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
            (self.compile(write_workbook(self.folder / "reports.xlsx", {"Items": [["Orders"], ["Item", "When"], *([f"Report {n}", "in the night, by the bank"] for n in range(60)), ["Preview", "at once"]]}), change=CHANGE),
             ["Items!R2 | Item | When |"]),
        ):
            best = self.parts(contract)[0]
            self.assertIn("| Preview | at once |", best["text"][-1].partition(" ")[2] + " |")
            self.assertEqual(best["above"], above)

    def test_a_long_document_does_not_push_out_a_short_one(self) -> None:
        ticket, page = "One mail for each order.", "## Preview\n\n" + "The preview rows are sent.\n\n" * 200
        first = [part["document"] for part in self.parts(self.compile(texts=[ticket, page], change=CHANGE))[:2]]
        self.assertEqual(sorted(first), ["Inline Spec #1", "Inline Spec #2"])


if __name__ == "__main__":
    unittest.main()
