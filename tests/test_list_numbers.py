#!/usr/bin/env python3
"""Word counts the paragraphs of a list itself, and its file has only how. A document says "see AC-2", and nothing in it is called so."""

from __future__ import annotations

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import document_text as dt  # noqa: E402
from core.list_numbers import number_as  # noqa: E402

NS = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"'


def level(n: int, text: str, form: str = "decimal", more: str = "") -> str:
    return f'<w:lvl w:ilvl="{n}"><w:numFmt w:val="{form}"/><w:lvlText w:val="{text}"/>{more}</w:lvl>'


def plan(name: str, *levels: str) -> str:
    return f'<w:abstractNum w:abstractNumId="{name}">{"".join(levels)}</w:abstractNum>'


def use(number: int, name: str, more: str = "") -> str:
    return f'<w:num w:numId="{number}"><w:abstractNumId w:val="{name}"/>{more}</w:num>'


def style(name: str, inside: str = "", kind: str = "paragraph") -> str:
    return f'<w:style w:type="{kind}" w:styleId="{name}"><w:name w:val="{name}"/>{inside}</w:style>'


def in_list(number: object, depth: Optional[int] = None) -> str:
    return "<w:numPr>" + ("" if depth is None else f'<w:ilvl w:val="{depth}"/>') + f'<w:numId w:val="{number}"/></w:numPr>'


def p(text: str, number: object = None, depth: Optional[int] = 0, look: str = "", more: str = "") -> str:
    named = f'<w:pStyle w:val="{look}"/>' if look else ""
    return f'<w:p><w:pPr>{named}{in_list(number, depth) if number is not None else ""}{more}</w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>'


class ListNumberTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "spec.docx"

    def lines(self, body: str, numbering: str = "", styles: str = "") -> List[str]:
        with zipfile.ZipFile(self.path, "w") as z:
            z.writestr("word/document.xml", f"<w:document {NS}><w:body>{body}</w:body></w:document>")
            for name, content in (("numbering", numbering), ("styles", styles)):
                if content:
                    z.writestr(f"word/{name}.xml", f"<w:{name} {NS}>{content}</w:{name}>")
        return [line for line in dt.read_file(self.path).splitlines() if line]

    CHAPTERS = plan("0", level(0, "%1."), level(1, "%1.%2"), level(2, "(%3)", "lowerLetter"))

    def test_each_paragraph_of_a_list_has_its_number(self) -> None:
        body = p("Scope", 1) + p("Buyers", 1, 1) + p("Sellers", 1, 1) + p("small", 1, 2) + p("large", 1, 2) + p("Limits", 1) + p("Rows", 1, 1) + p("text") + p("Mails", 1)
        self.assertEqual(self.lines(body, self.CHAPTERS + use(1, "0")), ["1. Scope", "   - 1.1 Buyers", "   - 1.2 Sellers", "      - (a) small", "      - (b) large", "2. Limits", "   - 2.1 Rows", "text", "3. Mails"])

    def test_a_criterion_has_the_name_that_others_call_it_by(self) -> None:
        body = p("The buyer sees the order", 1) + p("The refund is refused after 14 days", 1)
        self.assertEqual(self.lines(body, plan("0", level(0, "AC-%1")) + use(1, "0")), ["- AC-1 The buyer sees the order", "- AC-2 The refund is refused after 14 days"])

    def test_a_heading_has_its_number(self) -> None:
        styles = style("Heading1", f"<w:pPr>{in_list(1)}</w:pPr>") + style("Heading2", f"<w:pPr>{in_list(1, 1)}</w:pPr>") + style("Own", '<w:basedOn w:val="Heading2"/>') + style("Rule", f"<w:pPr>{in_list(1)}</w:pPr>")
        numbering = plan("0", level(0, "%1", more='<w:pStyle w:val="Heading1"/>'), level(1, "%1.%2"), level(2, "%1.%2.%3", more='<w:pStyle w:val="Rule"/>')) + use(1, "0")
        body = p("Refunds", look="Heading1") + p("Limits", look="Heading2") + p("One mail", look="Rule") + p("Mails", look="Own") + p("Notes", 0, look="Heading1") + p("Rows", look="Heading1")
        self.assertEqual(self.lines(body, numbering, styles), ["# 1 Refunds", "## 1.1 Limits", "      - 1.1.1 One mail", "   - 1.2 Mails", "# Notes", "# 2 Rows"])

    def test_what_a_paragraph_says_itself_comes_before_its_style(self) -> None:
        styles = f'<w:style w:styleId="2a"><w:name w:val="heading 2"/><w:pPr>{in_list(1)}</w:pPr></w:style>'
        numbering = self.CHAPTERS + plan("1", level(0, "R%1"), level(1, "R%1-%2")) + use(1, "0") + use(2, "1")
        only_a_level = '<w:numPr><w:ilvl w:val="1"/></w:numPr>'
        body = p("a", look="2a") + p("b", 2, 0, look="2a") + p("c", look="2a", more=only_a_level) + p("d", look="2a", more="<w:rPr><w:b/></w:rPr>") + p("e", 0, look="2a") + p("f", 0)
        self.assertEqual(self.lines(body, numbering, styles), ["## 1. a", "## R1 b", "## 1.1 c", "## 2. d", "## e", "f"])

    def test_two_lists_of_one_plan_go_on_unless_the_second_starts_anew(self) -> None:
        starts = '<w:lvlOverride w:ilvl="0"><w:startOverride w:val="5"/></w:lvlOverride>'
        other = f'<w:lvlOverride w:ilvl="0">{level(0, "R%1")}</w:lvlOverride>'
        numbering = self.CHAPTERS + use(1, "0") + use(2, "0") + use(3, "0", starts) + use(4, "0", other)
        body = p("a", 1) + p("b", 2) + p("c", 3) + p("d", 3) + p("e", 1) + p("f", 4)
        self.assertEqual(self.lines(body, numbering), ["1. a", "2. b", "5. c", "6. d", "7. e", "- R8 f"])

    def test_where_a_level_starts_and_starts_again(self) -> None:
        for more, last in (("", "- 4.1 e"), ('<w:lvlRestart w:val="0"/>', "- 4.3 e")):
            numbering = plan("0", level(0, "%1.", more='<w:start w:val="3"/>'), level(1, "%1.%2", more=more)) + use(1, "0")
            self.assertEqual(self.lines(p("a", 1) + p("b", 1, 1) + p("c", 1, 1) + p("d", 1) + p("e", 1, 1), numbering), ["3. a", "   - 3.1 b", "   - 3.2 c", "4. d", f"   {last}"])

    def test_a_level_that_only_starts_again_below_the_first_one(self) -> None:
        numbering = plan("0", level(0, "%1."), level(1, "%2)"), level(2, "%3", more='<w:lvlRestart w:val="1"/>')) + use(1, "0")
        body = p("a", 1) + p("b", 1, 1) + p("c", 1, 2) + p("d", 1, 1) + p("e", 1, 2) + p("f", 1) + p("g", 1, 2)
        self.assertEqual([line.strip() for line in self.lines(body, numbering)], ["1. a", "1) b", "- 1 c", "2) d", "- 2 e", "2. f", "- 1 g"])

    def test_a_level_without_a_form_has_digits(self) -> None:
        self.assertEqual(self.lines(p("a", 1), plan("0", '<w:lvl w:ilvl="0"><w:lvlText w:val="%1."/></w:lvl>') + use(1, "0")), ["1. a"])

    def test_a_level_without_the_one_above_it(self) -> None:
        self.assertEqual(self.lines(p("a", 1, 1) + p("b", 1, 1) + p("c", 1), self.CHAPTERS + use(1, "0")), ["   - 0.1 a", "   - 0.2 b", "1. c"])

    def test_an_empty_paragraph_counts_and_a_removed_one_does_not(self) -> None:
        body = p("a", 1) + p("", 1) + p("c", 1) + p("old", 1, more="<w:rPr><w:del/></w:rPr>").replace("<w:r><w:t>old</w:t></w:r>", "<w:del><w:r><w:delText>old</w:delText></w:r></w:del>") + p("d", 1)
        self.assertEqual(self.lines(body, self.CHAPTERS + use(1, "0")), ["1. a", "3. c", "4. d"])

    def test_a_list_that_only_has_signs(self) -> None:
        numbering = plan("0", level(0, "\uf0b7", "bullet"), level(1, "", "none"), level(2, "Note:", "none")) + use(1, "0")
        self.assertEqual(self.lines(p("a", 1) + p("b", 1, 1) + p("c", 1, 2) + p("d", 7) + p("e", 1, 5), numbering), ["- a", "   - b", "      - Note: c", "- d", "               - e"])

    def test_a_list_whose_look_is_a_style(self) -> None:
        numbering = '<w:abstractNum w:abstractNumId="0"><w:numStyleLink w:val="Rules"/></w:abstractNum>' + plan("1", level(0, "R-%1")) + use(1, "0") + use(2, "1")
        self.assertEqual(self.lines(p("a", 1) + p("b", 1), numbering, style("Rules", f"<w:pPr>{in_list(2)}</w:pPr>", "numbering")), ["- R-1 a", "- R-2 b"])
        around = '<w:abstractNum w:abstractNumId="0"><w:numStyleLink w:val="Rules"/></w:abstractNum>' + use(1, "0")
        self.assertEqual(self.lines(p("a", 1), around, style("Rules", f"<w:pPr>{in_list(1)}</w:pPr>", "numbering")), ["- a"], "a link to itself")

    def test_styles_that_are_based_on_each_other(self) -> None:
        self.assertEqual(self.lines(p("a", look="A"), "", style("A", '<w:basedOn w:val="B"/>') + style("B", '<w:basedOn w:val="A"/>')), ["a"])

    def test_a_number_in_the_letters_of_its_list(self) -> None:
        rows: Sequence[Tuple[str, int, str]] = (
            ("decimal", 12, "12"), ("decimalZero", 7, "07"), ("decimalZero", 12, "12"), ("upperRoman", 1994, "MCMXCIV"), ("lowerRoman", 4, "iv"), ("upperLetter", 2, "B"), ("lowerLetter", 26, "z"), ("upperLetter", 28, "BB"),
            ("ordinal", 1, "1st"), ("ordinal", 2, "2nd"), ("ordinal", 3, "3rd"), ("ordinal", 11, "11th"), ("ordinal", 22, "22nd"), ("decimalEnclosedCircle", 1, "①"), ("decimalEnclosedCircle", 21, "㉑"), ("decimalEnclosedCircle", 51, "51"),
            ("decimalEnclosedParen", 2, "⑵"), ("decimalEnclosedFullstop", 3, "⒊"), ("decimalFullWidth", 12, "１２"), ("aiueoFullWidth", 1, "ア"), ("aiueoFullWidth", 46, "ン"), ("aiueo", 6, "ｶ"), ("irohaFullWidth", 3, "ハ"), ("iroha", 1, "ｲ"),
            ("japaneseCounting", 1, "一"), ("japaneseCounting", 10, "十"), ("japaneseCounting", 21, "二十一"), ("chineseCountingThousand", 305, "三百五"), ("ideographDigital", 10, "一〇"), ("ideographTraditional", 2, "乙"),
            ("cardinalText", 3, "3"), ("upperRoman", 0, "0"), ("upperLetter", 0, "0"), ("decimalEnclosedCircle", 0, "0"), ("japaneseCounting", 0, "〇"), ("custom:001, 002, 003, ...", 7, "007"), ("custom:001, 002, 003, ...", 1234, "1234"), ("custom:?", 7, "7"),
        )
        for form, number, shown in rows:
            with self.subTest(form, number=number):
                self.assertEqual(number_as(number, form), shown)

    def test_a_number_with_zeros_before_it(self) -> None:
        both = '<mc:AlternateContent><mc:Choice><w:numFmt w:val="custom" w:format="001, 002, 003, ..."/></mc:Choice><mc:Fallback><w:numFmt w:val="decimal"/></mc:Fallback></mc:AlternateContent>'
        numbering = f'<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0">{both}<w:lvlText w:val="REQ-%1:"/></w:lvl></w:abstractNum>' + use(1, "0")
        self.assertEqual(self.lines(p("a", 1) + p("b", 1), numbering), ["- REQ-001: a", "- REQ-002: b"])

    def test_the_numbers_of_the_levels_above_in_digits(self) -> None:
        for more, shown in (("", "- II.1 b"), ("<w:isLgl/>", "- 2.1 b")):
            numbering = plan("0", level(0, "%1.", "upperRoman", '<w:start w:val="2"/>'), level(1, "%1.%2", more=more)) + use(1, "0")
            self.assertEqual(self.lines(p("a", 1) + p("b", 1, 1), numbering), ["- II. a", f"   {shown}"])

    def test_what_nobody_expects_in_a_plan(self) -> None:
        for numbering in (use(1, "9"), "<w:num/><w:abstractNum/>", plan("0", '<w:lvl w:ilvl="x"/>', "<w:lvl/>") + use(1, "0"), plan("0", level(0, "%1.", more='<w:start w:val="many"/>')) + use(1, "0")):
            with self.subTest(numbering):
                self.assertIn(self.lines(p("a", 1), numbering), (["- a"], ["1. a"]))

    def test_a_row_that_starts_in_a_later_column(self) -> None:
        def row(*cells: str, more: str = "") -> str:
            return f'<w:tr>{more}{"".join(f"<w:tc>{p(cell)}</w:tc>" for cell in cells)}</w:tr>'

        table = f'<w:tbl>{row("Role", "Refund", "Cancel")}{row("yes", "no", more="<w:trPr><w:gridBefore w:val=" + chr(34) + "1" + chr(34) + "/></w:trPr>")}</w:tbl>'
        self.assertEqual(self.lines(table), ["| Role | Refund | Cancel |", "|---|---|---|", "|  | yes | no |"])

    def test_a_cell_that_goes_down_over_several_rows(self) -> None:
        def cell(text: str, look: str = "") -> str:
            return f"<w:tc><w:tcPr>{look}</w:tcPr>{p(text)}</w:tc>"

        begins, goes_on = '<w:vMerge w:val="restart"/>', "<w:vMerge/>"
        rows = (("Role", "Limit"), ("Admin", "100", begins), ("", "200", goes_on), ("Buyer", "5", begins), ("", "7", ""))
        table = "<w:tbl>" + "".join(f"<w:tr>{cell(who, *look)}{cell(limit)}</w:tr>" for who, limit, *look in rows) + "</w:tbl>"
        self.assertEqual(self.lines(table)[2:], ["| Admin | 100 |", "| Admin | 200 |", "| Buyer | 5 |", "|  | 7 |"])


if __name__ == "__main__":
    unittest.main()
