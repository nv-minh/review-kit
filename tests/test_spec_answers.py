#!/usr/bin/env python3
"""What the results of `rk-biz` name. What is taken for something else looks compared, and nobody looks at it again."""

from __future__ import annotations

import unittest
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pipeline_support  # noqa: F401  (puts the repo on sys.path)

from core import rk_common as rk
from core.spec_answers import SpecAnswers

FIGMA = "https://www.figma.com/design"


def spec_of(*documents: Tuple[str, Sequence[str]], urls: Sequence[str] = (), **stated: List[Dict[str, Any]]) -> Dict[str, Any]:
    """A contract with these documents: the address of each, and the places in it."""
    return {
        "sources": [{"type": src.partition(":")[0], "title": f"Document {n}", "ref": f"/run/{n}", "url": url} for n, ((src, _), url) in enumerate(zip(documents, [*urls, *[""] * len(documents)]))],
        "documents": [{"source": n, "title": f"Document {n}", "src": src, "text": [f"{place} Some words." for place in places], "parts": []} for n, (src, places) in enumerate(documents)],
        **stated,
    }


def not_named(spec: Dict[str, Any], source_ref: str = "", **output: Any) -> List[int]:
    rows = [{"source": "orders", "status": "MATCH", "source_ref": source_ref}] if source_ref else []
    return sorted(SpecAnswers(spec, [{"lens": "rk-biz", "data_sources": rows, **output}]).not_named())


class NotNamedTests(unittest.TestCase):
    def test_a_layer_names_only_the_designs_that_have_it(self) -> None:
        """All designs in one file of Figma have the name of the file as their address."""
        designs = ("figma:Shop:", ("1:1", "1:2", "9:9")), ("figma:Shop:", ("2:1", "2:2", "9:9")), ("md:rules.md#", ("L1",))
        spec = spec_of(*designs, ui_states=[{"id": f"UI-0{n}", "label": "Total", "source_ref": f"figma:Shop:{n}:2"} for n in (1, 2)])
        for place, left in {"figma:Shop:1:2": [1, 2], "figma:Shop:2:1, md:rules.md#L1": [0], "figma:Shop:9:9": [2], "figma:Shop:2:20": [0, 1, 2], "figma:Shop": [0, 1, 2], "Figma:shop:2:2": [0, 2]}.items():
            with self.subTest(place):
                self.assertEqual(not_named(spec, place), left)
        self.assertEqual(not_named(spec, spec_coverage=[{"req_id": "UI-02", "status": "MATCH"}]), [0, 2], "the row comes from the second design")
        self.assertEqual(not_named(spec, not_about_this_change=[{"why": "The mail.", "documents": ["figma:Shop:1:1"]}]), [1, 2])

    def test_a_layer_that_two_files_have_names_neither(self) -> None:
        """The first page of each file is `0:1`."""
        spec = spec_of(("figma:Shop:", ("0:1", "5:5")), ("figma:Mails:", ("0:1", "6:6")), urls=[f"{FIGMA}/AbCdEf123456/Shop?node-id=0-1", f"{FIGMA}/GhIjKl123456/Mails?node-id=0-1"])
        self.assertEqual(not_named(spec, "the design, node 0:1"), [0, 1])
        self.assertEqual(not_named(spec, "figma:Shop:0:1"), [1])
        self.assertEqual(not_named(spec, f"{FIGMA}/GhIjKl123456/Mails?node-id=0-1"), [0])

    def test_a_longer_name_does_not_name_the_shorter_one(self) -> None:
        spec = spec_of(("md:spec.md#", ("L1",)), ("md:refund-spec.md#", ("L1",)), ("xlsx:Rules.xlsx:", ("Limits!R1",)), ("xlsx:New Rules.xlsx:", ("Limits!R1",)))
        for place, left in {
            "md:refund-spec.md#L1": [0, 2, 3], "refund-spec.md:1": [0, 2, 3], "xlsx:New Rules.xlsx:Limits!R1": [0, 1, 2], "docs/spec.md:1": [1, 2, 3],
            "md:refund-spec.md#L1, md:spec.md#L1": [2, 3], "Rules.xlsx and New Rules.xlsx": [0, 1],
        }.items():
            with self.subTest(place):
                self.assertEqual(not_named(spec, place), left)

    def test_the_id_of_a_row_names_the_document_that_states_it(self) -> None:
        rows = [{"id": "REQ-1", "source_ref": "md:buyer.md#L1"}, {"id": "REQ-1.2", "source_ref": "md:admin.md#L1"}, {"id": "REQ-9", "source_ref": "md:mails.md#L9000"}]
        spec = spec_of(("md:buyer.md#", ("L1",)), ("md:admin.md#", ("L1",)), ("md:mails.md#", ("L1",)), requirements=rows)
        for req_id, left in {"REQ-1": [1, 2], "REQ-01": [1, 2], "REQ-1.2": [0, 2], "REQ-12": [0, 1, 2], "REQ-9": [0, 1]}.items():
            with self.subTest(req_id):
                self.assertEqual(not_named(spec, spec_coverage=[{"req_id": req_id, "status": "MATCH"}]), left, "also when the line is not kept, because the document is too long")

    def test_a_range_of_ids_names_the_documents_between(self) -> None:
        spec = spec_of(*((f"md:{name}.md#", ("L1",)) for name in "abc"), requirements=[{"id": f"REQ-{n}", "source_ref": f"md:{name}.md#L1"} for n, name in enumerate("abc", 1)])
        for name in ("REQ-1–REQ-3", "REQ-1-REQ-3"):
            self.assertEqual(not_named(spec, not_about_this_change=[{"why": "The mail.", "requirements": [name]}]), [])
            self.assertEqual(not_named(spec, human_must_check=[f"The mails: {name} are about them."]), [])

    def test_a_sentence_names_a_document_by_its_address_and_by_an_id_with_a_number(self) -> None:
        spec = spec_of(("md:a.md#", ("L1",)), ("md:b.md#", ("L1",)), requirements=[{"id": "Limit", "source_ref": "md:a.md#L1"}, {"id": "REQ-7", "source_ref": "md:b.md#L1"}])
        for text, left in {"see md:a.md, line 1": [1], "the limit of req 7": [0], "the limit": [0, 1], "Document 0 says so": [0, 1]}.items():
            with self.subTest(text):
                self.assertEqual(not_named(spec, human_must_check=[text]), left)
        self.assertEqual(not_named(spec, spec_coverage=[{"req_id": "Limit", "status": "MATCH"}]), [1], "a cell for ids has nothing else in it")
        self.assertEqual(not_named(spec, not_about_this_change=[{"why": "The mail.", "requirements": ["Limit"]}]), [1])

    def test_a_requirement_names_all_documents_that_state_it(self) -> None:
        """It belongs to the closest one, and the lens gets each requirement once."""
        rows = [{"id": "AC1", "source": 0, "source_ref": "jira:PAY-7#L5", "also_in": [{"source": 1, "source_ref": "confluence:900#L3"}]}]
        spec = spec_of(("jira:PAY-7#", ("L5",)), ("confluence:900#", ("L3",)), ("confluence:901#", ("L3",)), requirements=rows)
        self.assertEqual(not_named(spec, spec_coverage=[{"req_id": "AC1", "status": "MATCH"}]), [2])

    def test_several_references_are_read_one_by_one(self) -> None:
        spec = spec_of(("md:a.md#", ("L1",)), ("md:b.md#", ("L1",)), ("md:c.md#", ("L1",)))
        self.assertEqual(not_named(spec, data_sources=[{"source": "orders", "source_ref": ["Document 0#L1", "Document 1"]}]), [2])

    def test_documents_without_a_source_are_no_error(self) -> None:
        self.assertEqual(not_named({"documents": [{"src": "md:a.md#", "title": "a.md", "text": ["L1 Some words."]}]}), [])


# A ticket, a page that has its key in the title, one with three fields, and one that only a search found
TICKET = spec_of(("jira:PAY-7#", ("L5", "L6")), ("confluence:900#", ("L3", "L4")), ("confluence:901#", ("L5", "L7", "L13")), ("confluence:902#", ("L1",)))
for n, (title, more) in enumerate((("Jira PAY-7: Refund list", {}), ("PAY-7 Mails (900)", {}), ("Refund (901)", {}), ("Prices (902)", {"from": "background"}))):
    TICKET["sources"][n].update(title=title, **more)
    TICKET["documents"][n].update(title=title, **more)


class AsideTests(unittest.TestCase):
    """What is set aside is not compared, so only the whole name of a document sets it aside. In doubt a point stays open."""

    def aside(self, *names: str) -> List[int]:
        return sorted(SpecAnswers(TICKET, [{"not_about_this_change": [{"why": "The mail.", "documents": list(names)}]}]).aside)

    def test_only_the_document_that_is_named_is_set_aside(self) -> None:
        for name, documents in {
            "PAY-7 Mails (900)": [1], "PAY-7 Mails": [1], "confluence:900": [1], "PAY-7": [0], "Jira PAY-7: Refund list": [0], "Refund (901)": [2], "Refund (901), PAY-7 Mails (900)": [1, 2],
            "Refund (901), section Mails": [], "Refund (901)#Mails": [], "Refund (901) - Mails": [], "confluence:901#L13": [], "Mails": [], "": [],
        }.items():
            with self.subTest(name):
                self.assertEqual(self.aside(name), documents)
        self.assertEqual(self.aside("Refund (901)", "confluence:900"), [1, 2])
        self.assertEqual((self.aside("- Refund"), not_named(TICKET, not_about_this_change=[{"why": "The mail.", "documents": ["- Refund"]}])), ([2], [0, 1]))

    def test_a_document_is_its_place_in_the_sources(self) -> None:
        """Not each source has a text, and the board marks the sources."""
        spec = spec_of(("confluence:900#", ("L1",)), ("confluence:901#", ("L1",)), ("confluence:902#", ("L1",)))
        del spec["documents"][0]
        self.assertEqual(sorted(SpecAnswers(spec, [{"not_about_this_change": [{"why": "The mail.", "documents": ["confluence:901"]}]}]).aside), [1])
        self.assertEqual(not_named(spec, "confluence:901#L1"), [2])

    def test_the_first_reason_counts(self) -> None:
        rows = [{"why": "The mail.", "documents": ["confluence:900"], "requirements": ["AC1"]}, {"why": "", "documents": ["PAY-7 Mails"], "requirements": ["ac 1"]}]
        answers = SpecAnswers({**TICKET, "requirements": [{"id": "AC1", "source_ref": "confluence:900#L3"}]}, [{"not_about_this_change": rows}])
        self.assertEqual((list(answers.aside.values()), list(answers.requirements_aside.values())), (["The mail."], ["The mail."]))

    def test_a_ticket_is_one_wherever_it_was_read(self) -> None:
        kinds = {"jira:PAY-7#": {}, "gh:acme/shop#70#": {"type": "github_issue"}, "md:PAY-8.md#": {"ticket": "PAY-8"}, "md:rules.md#": {}, "jira:PAY-9#": {"from": "background"}}
        spec = spec_of(*((src, ("L1",)) for src in kinds))
        for source, document, more in zip(spec["sources"], spec["documents"], kinds.values()):
            source.update(more)
            document.update({key: value for key, value in more.items() if key == "from"})
        answers = SpecAnswers(spec, [{"not_about_this_change": [{"why": "The mail.", "documents": list(kinds)}]}])
        self.assertEqual([src for src in kinds if answers.is_asked_by_the_ticket(f"{src}L1")], list(kinds)[:3])
        self.assertEqual((answers.tickets_aside(), len(answers.aside)), (["Document 0", "Document 1", "Document 2"], 5))

    def test_what_is_about_a_part_of_a_document_names_it(self) -> None:
        for name in ("Refund (901), section Mails", "Refund, section Mails", "confluence:901#L13"):
            self.assertEqual(not_named(TICKET, not_about_this_change=[{"why": "The mail.", "documents": [name]}]), [0, 1])

    def test_a_page_with_the_key_of_the_ticket_in_its_title_is_not_the_ticket(self) -> None:
        self.assertEqual(not_named(TICKET, "PAY-7 Mails (900)"), [0, 2])
        self.assertEqual(not_named(TICKET, "PAY-7"), [1, 2])
        answers = SpecAnswers(TICKET, [])
        for place, is_asked in {
            "jira:PAY-7#L5": True, "PAY-7": True, "Jira PAY-7: Refund list": True, "see PAY-7, AC2": True, "confluence:900#L3, PAY-7": True,
            "PAY-7 Mails (900)": False, "PAY-7 Mails#L3": False, "confluence:900#L3": False, "PAY-70": False, "Refund": False, "": False, None: False,
        }.items():
            with self.subTest(place):
                self.assertEqual(answers.is_asked_by_the_ticket(place), is_asked)


class RequirementTests(unittest.TestCase):
    """Which requirements a row or a list means. A requirement that is taken for an answered one is not looked at again."""

    def test_an_id_has_one_form_however_it_is_written(self) -> None:
        forms = {"REQ-01": "req1", " req 1 ": "req1", "REQ1": "req1", "REQ #1": "req1", "ＲＥＱ－０１": "req1", "REQ-PAY-01": "req-pay1", "AC10": "ac10", "1.02": "1.2", "Limit": "limit", None: "", 7: "7"}
        self.assertEqual({name: rk.plain_req_id(name) for name in forms}, forms)

    def means(self, text: Any, *ids: str) -> List[str]:
        spec = {"requirements": [{"id": name, "source_ref": "jira:PAY-7#L5"} for name in ids]}
        return [row["id"] for row in SpecAnswers(spec, []).requirements_in(text)]

    def test_the_ids_at_the_front_count(self) -> None:
        ids = ("AC1", "AC2", "AC5", "AC9", "REQ-02", "REQ-03", "REQ-1.2", "REQ-11", "REQ-120", "SEC-03a")
        for text, meant in {
            **dict.fromkeys(("AC1", "ac1", "AC-1", "AC 01", "`AC1`", "**AC1**", "[AC1]", "ＡＣ１", "AC1 (rows)", "AC1 (see AC2)", "AC1（AC2）", "AC1: at most 100 rows, unlike AC2", "AC1 – rows of AC2", "AC1 – 100 rows", "AC1 to 5 rows", "AC1 – 5 rows, AC2", "PAY-7 AC1", "PAY-7-AC1", "PAY-7: AC1", "Jira PAY-7, AC1", "AC1 (AC2, AC5)"), ["AC1"]),
            **dict.fromkeys(("REQ-02, REQ-03", "REQ-2/REQ-3", "REQ-02 and REQ-03", "REQ-02 và REQ-03", "REQ-02 + REQ-03", "REQ-02; REQ-03", "REQ-02、REQ-03", "REQ-02\nREQ-03", "REQ-02 REQ-03", "REQ-02 - REQ-03", "REQ-02–REQ-03", "REQ-02, and REQ-03", "REQ-02 (rows), REQ-03 (admin)", "REQ-02（行）、REQ-03（管理者）"), ["REQ-02", "REQ-03"]),
            **dict.fromkeys(("AC1-AC5", "AC1–AC5", "AC1 – AC5", "AC1..AC5", "AC1 to AC5", "AC1 đến AC5", "AC1〜AC5", "AC1–5", "AC1..5", "AC1 to 5", "AC1–5: the list", "AC1–AC8", "AC01 – AC05", "AC1–AC5 rows"), ["AC1", "AC2", "AC5"]),
            **dict.fromkeys(("AC1–AC2, REQ-11", "AC1–2, REQ-11"), ["AC1", "AC2", "REQ-11"]), "REQ-02..REQ-120": ["REQ-02", "REQ-03", "REQ-11", "REQ-120"], "AC5–AC1": ["AC5", "AC1"], "AC2, AC1": ["AC2", "AC1"],
            "REQ-1.2": ["REQ-1.2"], "SEC-3a": ["SEC-03a"], "REQ-120": ["REQ-120"],
            **dict.fromkeys(("REQ-1", "REQ-1.21", "REQ-12", "REQ-110", "AC1.2", "AC1-5", "AC10", "AC", "XAC1", "NEW-AC1", "BIZ-1", "PAY-7", "(AC1)", "The list shows at most 100 rows", "1", "", None, 5), []),
        }.items():
            with self.subTest(text):
                self.assertEqual(self.means(text, *ids), meant)

    def test_the_longest_id_counts(self) -> None:
        self.assertEqual(self.means("AC1/b", "AC1", "AC1/b"), ["AC1/b"])

    def test_two_ids_that_look_alike_need_the_exact_one(self) -> None:
        for text, meant in {"REQ-1": ["REQ-1"], "REQ-01": ["REQ-01"], "req-01 (rows)": ["REQ-01"], "REQ-01, REQ-1": ["REQ-1", "REQ-01"], "REQ-001": [], "REQ 1": [], "REQ-1 (not REQ-01)": ["REQ-1"], "REQ-1–REQ-3": ["REQ-1", "REQ-02", "REQ-3"]}.items():
            with self.subTest(text):
                self.assertEqual(self.means(text, "REQ-1", "REQ-01", "REQ-02", "REQ-3"), meant)


def field(name: str, place: str, target: str = "") -> Dict[str, Any]:
    table, _, column = target.rpartition(".")
    return {"id": f"MAP-{place.rpartition('L')[2]}", "screen_item": name, "db_table": table, "db_column": column, "db_path": target, "source_ref": place}


class FieldTests(unittest.TestCase):
    """Nobody reads 500 fields one by one, so a count says how many no result compares. A field that looks compared is in no count."""

    LIST = [field("Refund ID", "confluence:900#L7", "refunds.id"), field("Status", "confluence:900#L8", "refunds.status"), field("Total", "confluence:900#L9", "refunds.total")]
    DETAIL = [field("Status", "confluence:901#L17", "refund_details.status"), field("Total", "confluence:901#L18", "refund_details.total"), field("Reason", "confluence:901#L19", "refund_details.reason")]

    def left_out(self, *rows: Dict[str, Any], fields: Optional[List[Dict[str, Any]]] = None, **output: Any) -> List[str]:
        spec = spec_of(("confluence:900#", [f"L{n}" for n in range(1, 13)]), ("confluence:901#", [f"L{n}" for n in range(1, 23)]), field_mappings=fields or [*self.LIST, *self.DETAIL])
        return SpecAnswers(spec, [{"lens": "rk-biz", "field_mapping_checks": list(rows), **output}]).fields_left_out()

    def test_a_row_compares_the_fields_that_it_names(self) -> None:
        detail = ["Status (refund_details.status)", "Total (refund_details.total)", "Reason"]
        self.assertEqual(self.left_out(), ["Refund ID", "Status (refunds.status)", "Total (refunds.total)", *detail])
        for what, rows in {
            "by table and column": [{"field": "Refund ID", "db_target": "refunds.id"}, {"field": "Status", "db_target": "refunds.status"}, {"field": "Total", "db_target": "`refunds.total`"}],
            "by the column in `field`": [{"field": "refunds.id"}, {"field": "refunds.status"}, {"screen_item": "refunds.total"}],
            "by place": [{"field": "The id", "source_ref": "confluence:900#L7"}, {"field": "Status", "source_ref": "Document 0#L8"}, {"field": "Total", "source_ref": "confluence:900!R9"}],
            "by a range": [{"field": "The columns of the list", "source_ref": "confluence:900#L7-L9"}],
            "by a range in a document that has only a title": [{"field": "The columns of the list", "source_ref": "Document 0, lines 7-9"}],
            "by several places": [{"field": "The columns of the list", "source_ref": "confluence:900#L7, L8, L9"}],
            "several in one row": [{"field": "Refund ID, Status, Total", "db_target": "refunds.id, refunds.status, refunds.total"}],
            "by id": [{"field": "MAP-7"}, {"map_id": "MAP-08"}, {"field": "The total (MAP-9)"}],
            "by a range of ids": [{"field": "MAP-07 – MAP-09"}],
            "by a range of ids in another field": [{"map_id": "MAP-07 – MAP-08"}, {"screen_item": "MAP-08..09"}],
        }.items():
            with self.subTest(what):
                self.assertEqual(self.left_out(*rows), detail)

    def test_a_name_that_two_fields_have_compares_neither(self) -> None:
        self.assertEqual(self.left_out({"field": "Status"}, {"field": "total"}, {"field": "reason"}), ["Refund ID", "Status (refunds.status)", "Total (refunds.total)", "Status (refund_details.status)", "Total (refund_details.total)"])
        again = [*self.LIST, field("State", "confluence:901#L20", "refunds.status")]
        self.assertEqual(self.left_out({"field": "Status"}, fields=again), ["Refund ID", "Total"], "two documents say the same about one column")
        no_columns = [field("Status", "confluence:900#L8"), field("Status", "confluence:901#L17"), field("Buyer", "confluence:901#L18")]
        self.assertEqual(self.left_out({"field": "Status"}, {"field": "Buyer"}, fields=no_columns), ["Status (confluence:900#L8)", "Status (confluence:901#L17)"])
        no_tables = [field("State", "confluence:900#L8", "status"), field("Phase", "confluence:901#L17", "status")]
        self.assertEqual(self.left_out({"field": "State"}, fields=no_tables), ["Phase"], "nobody knows whether it is the same column")

    def test_a_name_is_read_as_it_stands(self) -> None:
        fields = [field("Date / time", "confluence:900#L7"), field("", "confluence:900#L8", "refunds.status"), field("Note", "confluence:900#L9")]
        self.assertEqual(self.left_out({"field": "Date / time"}, fields=fields), ["refunds.status", "Note"])
        self.assertEqual(self.left_out({"field": "", "db_target": None}, fields=[*self.LIST, fields[2]]), ["Refund ID", "Status", "Total", "Note"], "an empty cell is no name")

    def test_what_is_said_about_a_whole_document_compares_no_field(self) -> None:
        everything = [*(f["screen_item"] for f in self.LIST[:1]), "Status (refunds.status)", "Total (refunds.total)"]
        for output in (
            {"data_sources": [{"source": "refunds", "source_ref": "confluence:900#L6-L12"}]}, {"data_sources": [{"source": "refunds", "source_ref": "confluence:900"}]}, {"human_must_check": ["Look at confluence:900#L1-L12"]},
        ):
            with self.subTest(output):
                self.assertEqual(self.left_out(fields=self.LIST, **output), ["Refund ID", "Status", "Total"])
        self.assertEqual(self.left_out({"field": "All", "source_ref": "confluence:900"}, {"field": "", "db_target": None}), [*everything, "Status (refund_details.status)", "Total (refund_details.total)", "Reason"])
        self.assertEqual(self.left_out(fields=self.LIST, business_truth_table=[{"case": "A total of 0", "source_ref": "confluence:900#L9"}]), ["Refund ID", "Status"], "but a case about its line does")

    def test_a_sheet_is_named_with_the_rows_that_are_compared(self) -> None:
        book = "xlsx:Screens.xlsx:"
        fields = [field("Buyer", f"{book}Orders!R2"), field("Total", f"{book}Orders!R3"), field("Mail", f"{book}Mails!R2")]
        spec = spec_of((book, ("Orders!R1", "Orders!R2", "Orders!R3", "Mails!R1", "Mails!R2")), field_mappings=fields)
        for source_ref, left in {f"{book}Orders": 3, f"{book}Orders!R2": 2, f"{book}Orders!R2-R3": 1, f"{book}Orders!R1, Mails!R2": 2}.items():
            with self.subTest(source_ref):
                self.assertEqual(len(SpecAnswers(spec, [{"field_mapping_checks": [{"field": "All", "source_ref": source_ref}]}]).fields_left_out()), left)
        self.assertEqual(len(SpecAnswers(spec, [{"data_sources": [{"source": "orders", "source_ref": f"{book}Orders"}]}]).fields_left_out()), 3)

    def test_the_fields_of_a_ticket_count_even_when_it_is_set_aside(self) -> None:
        spec = {**TICKET, "field_mappings": [field("Buyer", "jira:PAY-7#L5"), field("Mail", "confluence:900#L3")]}
        self.assertEqual(SpecAnswers(spec, [{"not_about_this_change": [{"why": "Other.", "documents": ["PAY-7", "confluence:900"]}]}]).fields_left_out(), ["Buyer"])

    def test_a_section_that_is_set_aside_leaves_the_other_fields(self) -> None:
        for name, left in {"Document 0": 3, "Document 0, section Mails": 6, "confluence:900#L13": 6}.items():
            with self.subTest(name):
                self.assertEqual(len(self.left_out(not_about_this_change=[{"why": "The mail.", "documents": [name]}])), left)


if __name__ == "__main__":
    unittest.main()
