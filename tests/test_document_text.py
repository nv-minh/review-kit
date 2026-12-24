#!/usr/bin/env python3
"""Every kind of document becomes text. What cannot become text keeps a mark in its place, or a reason why it was not read."""

from __future__ import annotations

import json
import quopri
import re
import sys
import tempfile
import time
import unicodedata
import unittest
import zipfile
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, List

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import document_text as dt  # noqa: E402
from pipeline_support import STRICT, with_other_words  # noqa: E402

PAGE = "https://acme.atlassian.net/wiki/spaces/PAY/pages/900/x"


def words(value: str, *marks: str, href: str = "") -> Dict[str, Any]:
    linked = [{"type": "link", "attrs": {"href": href}}] if href else []
    return {"type": "text", "text": value, "marks": [*({"type": mark} for mark in marks), *linked]}


def block(kind: str, *content: Any, **attrs: Any) -> Dict[str, Any]:
    return {"type": kind, "attrs": attrs, "content": [words(c) if isinstance(c, str) else c for c in content]}


def par(*content: Any) -> Dict[str, Any]:
    return block("paragraph", *content)


class AtlassianFormatTests(unittest.TestCase):
    def test_every_block_and_every_mark_keeps_its_text(self) -> None:
        for node, expected in (
            (par("Reads ", words("preview.csv", "code"), " and ", words("full.csv", "strike")), "Reads `preview.csv` and ~~full.csv~~"),
            (par(words("Acceptance ", "strong"), words("Criteria", "strong", "em")), "**Acceptance Criteria**"),
            (par("At most ", words("100", "strong"), " rows"), "At most 100 rows"),
            (par(words("the design", href=PAGE), " or ", words(PAGE, href=PAGE)), f"[the design]({PAGE}) or {PAGE}"),
            (par("Who: ", block("mention", text="@Ann"), " on ", block("date", timestamp="1767225600000"), ", ", block("status", text="Open")), "Who: @Ann on 2026-01-01, Open"),
            (par("A", {"type": "hardBreak"}, "B ", block("emoji", shortName=":ok:")), "A\nB :ok:"),
            (par(block("inlineCard", url=PAGE)), PAGE),
            (block("blockCard", url=PAGE), PAGE),
            (block("embedCard", url=PAGE), PAGE),
            (block("inlineCard", data={"url": PAGE, "name": "Design"}), PAGE),
            (block("panel", par("Never delete rows"), panelType="warning"), "Never delete rows"),
            (block("blockquote", par("As the bank says")), "As the bank says"),
            (block("expand", par("Rows of last year"), title="Old rows"), "**Old rows**\n\nRows of last year"),
            (block("nestedExpand", par("a"), title=""), "a"),
            (block("codeBlock", "SELECT 1", language="sql"), "```sql\nSELECT 1\n```"),
            (block("decisionList", block("decisionItem", "Use UTC", state="DECIDED")), "- Use UTC"),
            (block("layoutSection", block("layoutColumn", par("left")), block("layoutColumn", par("right"))), "left\n\nright"),
            (block("bodiedExtension", par("inside"), extensionKey="excerpt"), "inside"),
            (block("someNewBlock", par("text of a new block"), localId="1"), "text of a new block"),
            (block("bodiedExtension", par("words in it"), par("and more"), extensionKey="excerpt", text="excerpt"), "words in it\n\nand more"), (block("someNewSign", text="beta"), "beta"),
            (block("inlineCard", data={}), ""),
            ({"type": "heading", "content": [words("Without a level")]}, "## Without a level"), (block("heading", "Rows", level=3), "### Rows"), (block("heading", level=1), ""),
            (par("Is ", block("emoji", text="✓", shortName=":check:"), " and ", block("status", text="")), "Is ✓ and"), (block("someNewBlock", par("a"), title="Rules"), "**Rules**\n\na"),
            (block("codeBlock", "SELECT 2"), "```\nSELECT 2\n```"),
            (block("inlineCard", data={"name": "Design"}), "Design"),
            (block("bulletList", block("listItem", par("a")), block("listItem", par(" ")), block("listItem", par("b"))), "- a\n- b"),
            (par(words("  ", "strong")), ""), (par(block("date")), ""),
        ):
            with self.subTest(expected):
                self.assertEqual(dt.adf_to_markdown({"type": "doc", "content": [node]}).strip(), expected)

    def test_what_is_no_text_leaves_a_mark(self) -> None:
        macro = {"macroParams": {"diagramName": {"value": "refund flow"}, "simple": {"value": "0"}}}
        for node, expected in (
            (block("mediaSingle", block("media", type="file", id="1", alt="flow.png"), block("caption", "How a refund goes")), "![flow.png]()\n\nHow a refund goes"),
            (block("mediaGroup", block("media", type="file", id="1"), block("media", type="external", url="https://acme.io/a.png")), "![file]()\n\n![file](https://acme.io/a.png)"),
            (block("extension", extensionKey="drawio", parameters=macro), "![drawio: refund flow, 0]()"),
            (block("extension", extensionKey="chart", parameters={"macroParams": {"a": {"value": None}, "b": None, "data": "x" * 201, "name": "rows"}}), f"![chart: {'x' * 200}…, rows]()"),
            (block("media", type="external", url="https://acme.io/a,b;c.png"), "![file](https://acme.io/a,b;c.png)"),
            (block("syncBlock", resourceId="1"), "![syncBlock]()"),
            (block("extension", extensionKey="ab-1/static/flow", text="Flow chart", parameters=macro), "![Flow chart: refund flow, 0]()"), (block("extension", extensionKey="flow", text="Flow chart"), "![Flow chart]()"),
            (block("extension", extensionKey="chart", parameters={"macroParams": {"key": {"value": "A1"}}}), "![chart: A1]()"), ({"type": "someNewBlock"}, "![someNewBlock]()"),
            (block("multiBodiedExtension", block("extensionFrame"), extensionKey="tabs"), "![tabs]()"),
            (block("extension", extensionKey="toc", text="Table of Contents", parameters={}), ""),
            (block("rule", localId="1"), ""),
            (block("taskList", block("taskItem", localId="1", state="TODO"), localId="2"), ""),
            (block("panel", block("paragraph", localId="1"), panelType="info"), ""),
        ):
            with self.subTest(expected):
                text = dt.adf_to_markdown(node).strip()
                self.assertEqual(text, expected)
                self.assertEqual(dt.count_pictures(text), expected.count("!["))

    def test_a_macro_keeps_the_titles_and_the_address_that_only_its_parameters_have(self) -> None:
        def given(**values: str) -> Dict[str, Any]:
            return {"macroParams": {name: {"value": value} for name, value in values.items()}}

        frames = [block("extensionFrame", par("100 rows")), block("extensionFrame", par("500 rows"))]
        for node, expected in (
            (block("bodiedExtension", par("Rows of last year"), extensionKey="expand", parameters=given(title="Old rows")), "**Old rows**\n\nRows of last year"),
            (block("multiBodiedExtension", *frames, extensionKey="native-tabs", parameters={"tabs": [{"title": "Test"}, {"title": "Live"}]}), "**Test**\n\n100 rows\n\n**Live**\n\n500 rows"),
            (block("multiBodiedExtension", *frames, extensionKey="other"), "100 rows\n\n500 rows"),
            (block("extension", extensionKey="native-embed:database", parameters=given(url=PAGE)), f"![native-embed:database]({PAGE})"),
            (block("inlineExtension", extensionKey="jira", parameters=given(key="PAY-7", server="System Jira")), "PAY-7"),
        ):
            with self.subTest(expected):
                self.assertEqual(dt.adf_to_markdown(node), expected)

    def test_a_table_keeps_what_its_cells_hold(self) -> None:
        def row(kind: str, *cells: Any) -> Dict[str, Any]:
            return block("tableRow", *(block(kind, *cell) for cell in cells))

        items = block("bulletList", block("listItem", par("csv")), block("listItem", par("tsv")))
        table = block("table", row("tableHeader", [par("Format")], [par("Rows")]), row("tableCell", [items], [par("a|b"), block("panel", par("max 100"))]))
        self.assertEqual(dt.adf_to_markdown(table), "| Format | Rows |\n|---|---|\n| - csv - tsv | a\\|b max 100 |")
        merged = block("table", block("tableRow", block("tableHeader", par("State"), colspan=2), {"type": "tableHeader", "content": [par("Rows")]}), row("tableCell", [par("a")], [par("b")], [par("1")]))
        self.assertEqual(dt.adf_to_markdown(merged).splitlines()[0], "| State | State | Rows |")

    def test_a_list_keeps_its_numbers_and_the_lists_inside(self) -> None:
        inner = block("bulletList", block("listItem", par("two")))
        steps = block("orderedList", block("listItem", par("one"), inner), block("listItem", par("three")), order=3)
        self.assertEqual(dt.adf_to_markdown(steps), "3. one\n   - two\n4. three")

    def test_a_task_keeps_its_words_together(self) -> None:
        task = block("taskItem", "pre", words("view.csv", "code"), state="DONE")
        longer = block("blockTaskItem", par("one"), par("two"), state="TODO")
        self.assertEqual(dt.adf_to_markdown(block("taskList", task, block("taskList", longer))), "- [x] pre`view.csv`\n  - [ ] one two")

    def test_a_text_that_is_no_document_stays_as_it_is(self) -> None:
        self.assertEqual([dt.adf_to_markdown(value) for value in ("plain", None, 7, [])], ["plain", "", "7", ""])


class TicketTests(unittest.TestCase):
    ISSUE: Dict[str, Any] = {
        "key": "PAY-7", "names": {"customfield_1": "Acceptance criteria", "customfield_2": "Rank", "customfield_3": "Team", "customfield_5": "Design", "customfield_8": "Sprint", "customfield_9": "Version"},
        "fields": {
            "summary": "Preview", "description": block("doc", par("One mail.")), "environment": "Only in Japan\nand on phones",
            "customfield_1": block("doc", block("bulletList", block("listItem", par("Every order has a receipt")))),
            "customfield_2": "0|i0001f:", "customfield_3": {"value": "Backend", "child": {"value": "Orders"}}, "customfield_4": 3.0, "customfield_5": PAGE, "customfield_6": None,
            "customfield_8": "Sprint 12", "customfield_9": "1.10", "customfield_10": {"displayName": "Cy", "name": "cy"}, "workratio": 40,
            "labels": ["export", "mail"], "components": [{"name": "Preview", "self": "https://acme.atlassian.net/rest/1"}], "priority": {"name": "High", "iconUrl": "https://acme.io/a"},
            "status": {"name": "Open"}, "assignee": {"displayName": "Bo"}, "created": "2026-01-01T09:00:00.000+0900", "customfield_7": "2026-01-01T09:00:00.000+0900",
            "subtasks": [{"key": "PAY-20", "fields": {"summary": "The mail", "status": {"name": "Done"}}}],
            "parent": {"key": "PAY-1", "fields": {"summary": "Orders"}},
            "issuelinks": [
                {"type": {"inward": "is blocked by", "outward": "blocks"}, "outwardIssue": {"key": "PAY-8", "fields": {"summary": "The bank"}}},
                {"type": {"inward": "is blocked by", "outward": "blocks"}, "inwardIssue": {"key": "PAY-9"}},
            ],
            "attachment": [{"filename": "flow.pdf"}, {"filename": "rows.xlsx"}],
            "comment": {"total": 3, "comments": [{"author": {"displayName": "Ann"}, "body": block("doc", par("Not the old file"))}]},
        },
    }

    def test_a_ticket_has_all_that_people_wrote_in_it(self) -> None:
        text, missing = dt.ticket_to_markdown(self.ISSUE)
        self.assertEqual(text, "\n".join((
            "# PAY-7: Preview", "", "One mail.", "",
            "## Environment", "", "Only in Japan\nand on phones", "",
            "## Acceptance criteria", "", "- Every order has a receipt", "",
            "## Fields", "", "- Team: Backend, Orders", "- customfield_4: 3", f"- Design: {PAGE}", "- Version: 1.10", "- customfield_7: 2026-01-01T09:00:00.000+0900", "- Labels: export, mail", "- Components: Preview", "- Priority: High", "- Status: Open", "",
            "## Tickets around it", "", "- parent PAY-1: Orders", "- sub-task PAY-20: The mail (Done)", "- blocks PAY-8: The bank", "- is blocked by PAY-9", "",
            "## Attachments", "", "- flow.pdf", "- rows.xlsx", "",
            "## Jira Comments", "", "- [Ann] Not the old file",
        )))
        self.assertEqual(missing, ["2 attachments", "2 comments"])

    def test_a_number_a_day_or_a_yes_is_the_value_of_a_field_too(self) -> None:
        fields = {"customfield_1": 500.0, "customfield_2": "2026-12-30T09:00:00.000+0900", "customfield_3": True, "customfield_4": 0.5, "customfield_5": 1234567, "customfield_6": {"displayName": "Ann"}, "customfield_7": [1, 2]}
        names = {"customfield_1": "Most rows", "customfield_2": "Goes live", "customfield_3": "Needs a migration", "customfield_4": "Share", "customfield_5": "Orders", "customfield_6": "Approver", "customfield_7": "Plants"}
        expected = ["- Most rows: 500", "- Goes live: 2026-12-30T09:00:00.000+0900", "- Needs a migration: true", "- Share: 0.5", "- Orders: 1234567", "- Plants: 1, 2"]
        for issue in ({"fields": fields, "names": names}, {"fields": {"customFields": {names[key]: value for key, value in fields.items()}}}):
            self.assertEqual([line for line in dt.ticket_to_markdown({"key": "PAY-7", **issue})[0].splitlines() if line.startswith("- ")], expected)
        without_names = [f"- {key}{line[line.index(': '):]}" for key, line in zip([key for key in fields if key != "customfield_6"], expected)]
        self.assertEqual(dt.ticket_to_markdown({"key": "PAY-7", "fields": {**fields, "team_size": 3}})[0].splitlines()[4:], [*without_names, "- Team_size: 3"])

    def test_what_a_plugin_keeps_in_a_field_is_no_text(self) -> None:
        document = json.dumps(block("doc", par("Every order has a receipt")))
        for value, line in ((document, "- Rules: Every order has a receipt"), ('{"cachedValue": {"errors": []}}', None), ("{pullrequest={state=OPEN}}", None), ("0|i0001f:", None), ({"hasLink": False}, None),
            ({"hasEpicLinkFieldDependency": False, "showField": False, "nonEditableReason": {"reason": "PLUGIN_LICENSE_ERROR", "message": "The Parent Link is only available to some"}}, None),
            ("{one} mail", "- Rules: {one} mail"), ('{"amount": 5000, "currency": "JPY"}', "- Rules: amount: 5000; currency: JPY"), ("{status: active}", "- Rules: {status: active}"),
            ("{0} 件まで {name}", "- Rules: {0} 件まで {name}"), ("3|csv", "- Rules: 3|csv"), ("{}", None)):
            with self.subTest(value):
                text, _ = dt.ticket_to_markdown({"key": "PAY-7", "names": {"customfield_1": "Rules"}, "fields": {"customfield_1": value}})
                self.assertEqual([row for row in text.splitlines() if row.startswith("- ")], [line] if line else [])

    def test_the_name_that_a_team_gave_to_a_field_never_hides_it(self) -> None:
        """An answer has a `url` and a `type` of its own, and those say nothing about the work."""
        value = f"see {PAGE}"
        for name in ("URL", "Link", "Format", "Type", "Errors", "Security", "Project", "Progress", "Development", "Rank", "Status", "History", "Description", "Comments", "Data"):
            for form, fields in (
                ("names beside the fields", {"customfield_1": value}), ("a list", {"customFields": [{"id": "customfield_1", "name": name, "value": value}]}), ("by name", {"customFields": {name: value}}),
                ("the name in the field", {"customfield_1": {"name": name, "value": value}}), ("between the others", {name: value}),
            ):
                with self.subTest(name=name, form=form):
                    names = {"customfield_1": name} if form == "names beside the fields" else {}
                    text = dt.ticket_to_markdown({"key": "PAY-7", "names": names, "fields": {"summary": "Preview", "url": "https://acme.io", "type": "Story", **fields}})[0]
                    self.assertEqual([row for row in text.splitlines()[1:] if row], ["## Fields", f"- {name}: {value}"])

    def test_a_short_ticket_is_only_its_title_and_text(self) -> None:
        for issue in ({"key": "PAY-7", "summary": "Preview", "description": "One mail."}, {"key": "PAY-7", "fields": {"summary": "Preview", "description": "One mail.", "labels": []}}):
            self.assertEqual(dt.ticket_to_markdown(issue), ("# PAY-7: Preview\n\nOne mail.", []))

    def test_the_forms_that_other_tools_return(self) -> None:
        for issue, line in (
            ({"fields": {"customFields": {"Acceptance criteria": "One mail"}}}, "- Acceptance criteria: One mail"),
            ({"fields": {"customFields": [{"name": "Acceptance criteria", "value": "One mail"}]}}, "- Acceptance criteria: One mail"),
            ({"fields": {"severity": {"name": "High", "value": "S1"}}}, "- Severity: S1"),
            ({"comments": [{"author": "Ann", "body": "Not the old file"}]}, "- [Ann] Not the old file"),
            ({"comments": [{"text": "Not the old file"}]}, "- [comment] Not the old file"),
            ({"comments": [{"body": "<p>Not the <strong>old</strong> file</p>"}]}, "- [comment] Not the old file"),
            ({"fields": {"description": "<p>One <code>mail</code></p><ul><li>a</li></ul>"}}, "One `mail`"),
            ({"fields": {"customfield_1": "<p>One</p><p>mail</p>", "names": {}}}, "## customfield_1"),
            ({"fields": {"comment": {"comments": [{"author": None, "body": "Not the old file"}]}}}, "- [comment] Not the old file"),
            ({"remoteLinks": [{"object": {"url": PAGE, "title": "The design"}}]}, f"- [The design]({PAGE})"),
            ({"remote_links": [{"title": "no address"}, {"url": PAGE, "title": "The design"}]}, f"- [The design]({PAGE})"),
            ({"fields": {"names": [], "issuetype": {"name": "Bug"}, "Team": "Backend"}}, "- Team: Backend"),
            ({"fields": {}, "remoteLinks": [{"url": PAGE, "title": ""}]}, f"- {PAGE}"), ({"fields": {"remoteLinks": [{"url": PAGE, "title": "A"}]}}, f"- [A]({PAGE})"),
            ({"names": {"assignee": "担当者", "environment": "環境"}, "fields": {"assignee": {"name": "Ann"}, "environment": "Japan"}}, "- 環境: Japan"),
            ({"attachments": [{"name": "flow.pdf"}]}, "- flow.pdf"), ({"fields": {"attachments": [{"title": "flow.pdf"}]}}, "- flow.pdf"), ({"fields": {"attachment": [{"id": "1"}]}}, "- a file"),
            ({"fields": {"issueLinks": ["PAY-8"], "subTasks": [{"key": "PAY-20", "summary": "The mail"}]}}, "- sub-task PAY-20: The mail"),
        ):
            with self.subTest(line):
                text = dt.ticket_to_markdown({"key": "PAY-7", **issue})[0].splitlines()
                self.assertIn(line, text)
                self.assertNotIn("- 担当者: Ann", text)

    def test_an_answer_that_tells_of_comments_in_two_places(self) -> None:
        one, two = {"body": "One"}, {"body": "Two"}
        for issue, said, missing in (
            ({"comments": [], "fields": {"comment": {"comments": [one], "total": 1}}}, ["- [comment] One"], []),
            ({"comments": {"comments": [one, two], "total": 2}, "fields": {"comment": {"comments": [one], "total": 2}}}, ["- [comment] One", "- [comment] Two"], []),
            ({"comments": [], "commentCount": 3}, [], ["3 comments"]),
            ({"fields": {"comment_count": 3, "comments": [one]}}, ["- [comment] One"], ["2 comments"]),
            ({"fields": {"commentCount": 1, "comments": [one]}}, ["- [comment] One"], []),
        ):
            with self.subTest(issue):
                text, unheard = dt.ticket_to_markdown({"key": "PAY-7", **issue})
                self.assertEqual(([line for line in text.splitlines() if line.startswith("- ")], unheard), (said, missing))

    def test_an_empty_text_does_not_hide_another_one(self) -> None:
        for page, text in (({"markdown": "", "body": "One"}, "One"), ({"body": "", "html": "<p>One</p>"}, "One"), ({"body": ""}, "")):
            self.assertEqual(dt.page_to_markdown(page), text)

    def test_a_comment_that_not_everybody_may_read_says_so(self) -> None:
        for about, name in (({"visibility": {"type": "role", "value": "Developers"}}, "Ann, only for Developers"), ({"jsdPublic": False}, "Ann, internal"), ({"visibility": None, "jsdPublic": True}, "Ann")):
            with self.subTest(name):
                self.assertIn(f"- [{name}] One", dt.ticket_to_markdown({"key": "PAY-7", "comments": [{"author": "Ann", "body": "One", **about}]})[0].splitlines())


class PageFormatTests(unittest.TestCase):
    """Confluence's storage format, and any other HTML."""

    def folder(self) -> str:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        return folder.name

    def test_every_block_keeps_its_text(self) -> None:
        def macro(name: str, body: str, **parameters: str) -> str:
            given = "".join(f'<ac:parameter ac:name="{key}">{value}</ac:parameter>' for key, value in parameters.items())
            return f'<ac:structured-macro ac:name="{name}">{given}{body}</ac:structured-macro>'

        def rich(body: str) -> str:
            return f"<ac:rich-text-body>{body}</ac:rich-text-body>"

        for markup, expected in (
            ("<p>Rows &lt; 100 &amp; <code>preview.csv</code>, not <del>full.csv</del></p>", "Rows < 100 & `preview.csv`, not ~~full.csv~~"),
            ("<h2>Files <em>now</em></h2><p>One<br/>two</p>", "## Files now\n\nOne\ntwo"),
            ("<p><strong>Acceptance</strong> <strong>Criteria</strong></p>", "**Acceptance Criteria**"),
            ("<ul><li>a<ol><li>b</li><li>c</li></ol></li><li><p>d</p></li></ul>", "- a\n   1. b\n   2. c\n- d"),
            ("<table><tbody><tr><th>State</th><th><p>Text</p></th></tr><tr><td>Open</td><td><ul><li>a|b</li><li>c</li></ul></td></tr></tbody></table>",
             "| State | Text |\n|---|---|\n| Open | - a\\|b - c |"),
            (macro("code", "<ac:plain-text-body><![CDATA[if a > b && c:\n  SELECT]]></ac:plain-text-body>", language="sql"), "```sql\nif a > b && c:\n  SELECT\n```"),
            (macro("info", rich("<p>Never delete rows</p>")), "Never delete rows"),
            (macro("expand", rich("<p>Rows of last year</p>"), title="Old rows"), "**Old rows**\n\nRows of last year"),
            ("<p>It is " + macro("status", "", colour="Green", title="OPEN") + "</p>", "It is OPEN"),
            ("<p>See " + macro("jira", "", server="System Jira", key="PAY-7") + "</p>", "See PAY-7"),
            ('<p><a href="https://acme.io/a?b=1&amp;c=2">the sheet</a></p>', "[the sheet](https://acme.io/a?b=1&c=2)"),
            ('<p><ac:link><ri:page ri:content-title="Refunds"/></ac:link></p>', "[Refunds]()"),
            ('<p><ac:link><ri:page ri:content-title="Refunds"/><ac:plain-text-link-body><![CDATA[here]]></ac:plain-text-link-body></ac:link></p>', "[here: Refunds]()"),
            ('<p><ac:link>\n<ri:shortcut ri:key="jira" ri:parameter="PAY-7"/>\n</ac:link> in <ac:link><ri:space ri:space-key="PAY"/></ac:link></p>', "[jira PAY-7]() in [PAY]()"),
            ('<ac:image ac:alt="flow"><ri:attachment ri:filename="1.png"/></ac:image>', "![flow]()"), ('<ac:image><ri:url ri:value="https://acme.io/1.png"/></ac:image>', "![ac:image](https://acme.io/1.png)"),
            (macro("mermaid", "<ac:plain-text-body>A --> B</ac:plain-text-body>"), "```mermaid\nA --> B\n```"), (macro("chart", "", key="A1", title="Orders"), "![chart: A1, Orders]()"),
            ('<p>Until <time datetime="2026-01-02"/></p>', "Until 2026-01-02"),
            ("<ac:task-list><ac:task><ac:task-id>1</ac:task-id><ac:task-status>complete</ac:task-status><ac:task-body><span>Ask the bank</span></ac:task-body></ac:task>"
             "<ac:task><ac:task-status>incomplete</ac:task-status><ac:task-body>Write it</ac:task-body></ac:task></ac:task-list>", "- [x] Ask the bank\n- [ ] Write it"),
            ('<ac:adf-extension><ac:adf-node type="panel"><ac:adf-attribute key="panel-type">note</ac:adf-attribute><ac:adf-content><p>Once</p></ac:adf-content></ac:adf-node>'
             "<ac:adf-fallback><p>Once</p></ac:adf-fallback></ac:adf-extension>", "Once"),
            ('<ac:structured-macro ac:name="toc"/><p>what a table of contents repeats</p>', "what a table of contents repeats"),
            ("<style>p {}</style><script>x()</script><!-- hidden --><p>shown</p>", "shown"),
            ("<p>an <b>open tag<p>never ends", "an open tag\n\nnever ends"),
            ("<p>Ask R&D", "Ask R&D"), ("<del><pre>old</pre></del>", "```\n~~old~~\n```"), ("<pre>a<br>b</pre>", "```\na\nb\n```"),
            ("<![CDATA[a < b]]> and c", "a < b and c"), ("<pre>.old {text-decoration: line-through}</pre><p class='old'>kept</p>", "```\n.old {text-decoration: line-through}\n```\n\nkept"),
            ("<table> <tr> <td>a</td> <td>b</td> <img alt='flow' src='https://acme.io/f'> </tr> </table>", "| a | b | ![flow](https://acme.io/f) |\n|---|---|---|"),
            ("<table><tr><td>a<table><tr><td>b</td></tr></table></td><td>c</td></tr></table>", "| a \\| b \\| \\|---\\| | c |\n|---|---|"),
            ("<table><caption>Rows of <a href='https://acme.io/a'>a day</a></caption><tr><td>a</td></tr></table>", "Rows of [a day](https://acme.io/a)\n\n| a |\n|---|"), ("<table><tr><td>a<td>b<tr><td>c</table>", "| a | b |\n|---|---|\n| c |"),
            ("<ol start='3'><li>three</li><li> </li><li>five</li></ol>", "3. three\n5. five"), ("<ol type='a'><li>one</li><li value='4'>four</li><li>five</li></ol>", "a. one\nd. four\ne. five"),
            ("<ol reversed><li>two</li>\n<ul><li>a</li></ul><li>one</li></ol>", "2. two\n   - a\n1. one"), ("<ol reversed start='9'><li>nine</li><li>eight</li></ol>", "9. nine\n8. eight"),
            ("<ol type='I'><li>one</li><ol><li>inside</li></ol><li>two</li></ol>", "I. one\n   1. inside\nII. two"),
            ("<p>Until <time>2 Jan</time></p>", "Until 2 Jan"),
            ("<p><a href='#rows'>above</a>, <a>below</a></p>", "above, below"),
            ("<code><p>a</p><p>b</p></code>", "a\n\nb"),
            ("<svg><text>Order <tspan>saved</tspan></text></svg>", "Order saved"),
            ('<p>Yes</p><div xmlns="http://www.w3.org/1999/xhtml"></div>', "Yes"),
            ('<p><ac:emoticon ac:name="tick" ac:emoji-shortname=":check:" ac:emoji-fallback="✓"/> <ac:emoticon ac:name="cross" ac:emoji-shortname=":x:"/> <ac:emoticon ac:name="warning"/></p>', "✓ :x: :warning:"),
            ('<p><ac:link><ri:user ri:account-id="1"/></ac:link> and <ac:link><ri:user ri:account-id="2"/><ac:link-body>Ann</ac:link-body></ac:link></p>', "@user and Ann"),
            ('<p><ac:link ac:anchor="rows"><ac:link-body>the rows</ac:link-body></ac:link></p>', "the rows"),
            ("<p>See " + macro("jira", "", jqlQuery="project = PAY") + "</p>", "See ![jira: project = PAY]()"),
            (macro("info", ""), "![info]()"), (macro("info", rich("")), ""),
        ):
            with self.subTest(expected):
                self.assertEqual(dt.html_to_markdown(markup), expected)

    def test_the_html_of_the_tools_of_atlassian_keeps_what_only_its_attributes_say(self) -> None:
        def macro(kind: str, key: str, inside: str = "", **parameters: Any) -> str:
            return f"""<div data-type="{kind}" data-extension-key="{key}" data-parameters='{json.dumps(parameters)}'>{inside}</div>"""

        def given(**values: str) -> Dict[str, Any]:
            return {"macroParams": {name.strip("_"): {"value": value} for name, value in values.items()}}

        board = "https://acme.atlassian.net/wiki/spaces/PAY/whiteboard/931"
        for markup, expected in (
            (f'<p>See <a href="{PAGE}" data-card-appearance="inline"></a> first</p>', f"See {PAGE} first"),
            (f'<a href="{PAGE}" data-card-appearance="block"></a>', PAGE),
            ('<p>Not <a name="rows"></a>this<a href="#rows"></a></p>', "Not this"),
            ('<ul data-type="task-list"><li data-type="task-item"><input type="checkbox" checked>Ask the bank</li><li data-type="task-item"><input type="checkbox"> Write it</li></ul>', "- [x] Ask the bank\n- [ ] Write it"),
            ('<table><tr><th>Field</th><th>Needed</th></tr><tr><td>Name</td><td><span data-type="emoji" data-shortname=":o:"></span></td></tr></table>', "| Field | Needed |\n|---|---|\n| Name | :o: |"),
            ('<p><span data-type="status" data-color="green">Done</span> <span data-type="mention" data-user-id="1">@Ann</span> <span data-type="emoji" data-shortname=":x:">❌</span></p>', "Done @Ann ❌"),
            ('<div data-type="panel-info"><p>Never delete rows</p></div><div data-type="panel-info"></div>', "Never delete rows"),
            ('<figure data-type="media-single"><div data-type="media" data-id="1" data-alt="flow.png"></div><figcaption>The flow</figcaption></figure>', "![flow.png]()\n\nThe flow"),
            ('<div data-type="sync-block" data-resource-id="ab-1"></div>', "![sync-block]()"),
            (macro("extension", "toc", **given(maxLevel="3")), ""),
            (macro("extension", "include", **given(_="Refund rules")), "![include: Refund rules]()"),
            (macro("extension", "jira", **given(key="PAY-7")), "PAY-7"),
            (macro("extension", "jira", **given(jqlQuery="project = PAY")), "![jira: project = PAY]()"),
            (macro("extension", "native-embed:whiteboard", **given(url=board)), f"![native-embed:whiteboard]({board})"),
            (macro("extension", "drawio", text="flow"), "![drawio]()"),
            (macro("bodied-extension", "details", "<p>Owner: Ann</p>", **given(label="about")), "Owner: Ann"),
            (macro("bodied-extension", "expand", "<p>Rows of last year</p>", **given(title="Old rows")), "**Old rows**\n\nRows of last year"),
            (macro("multi-bodied-extension", "native-tabs", '<div data-type="extension-frame"><p>100 rows</p></div><div data-type="extension-frame"><p>500 rows</p></div>', tabs=[{"title": "Test"}, {"title": "Live"}]),
             "**Test**\n\n100 rows\n\n**Live**\n\n500 rows"),
            ('<p>At <span data-type="inline-extension" data-extension-key="page-info" data-parameters="not json"></span></p>', "At ![page-info]()"),
            ('<div data-type="extension"></div><div data-type="media"></div>', "![macro]()\n\n![file]()"), (f'<div data-type="embed-card" data-url="{PAGE}"></div>', PAGE),
        ):
            with self.subTest(expected):
                self.assertEqual(dt.html_to_markdown(markup), expected)

    def test_a_merged_cell_may_cover_any_number_of_rows(self) -> None:
        rows = "".join(f"<tr><td>item {n}</td><td>limit {n}</td></tr>" for n in range(1, 130))
        for height in ("130", "0"):
            text = dt.html_to_markdown(f'<table><tr><td rowspan="{height}">Refund</td><td>item 0</td><td>limit 0</td></tr>{rows}</table>')
            self.assertEqual(text.splitlines()[-1], "| Refund | item 129 | limit 129 |", height)
        long = "One mail to the buyer. " * 20
        lines = dt.html_to_markdown(f'<table><tr><td rowspan="3">{long}</td><td>a</td></tr><tr><td>b</td></tr><tr><td>c</td></tr></table>').splitlines()
        self.assertEqual((lines[0], lines[2]), (f"| {long.strip()} | a |", f"| {long[:200]}… | b |"))

    def test_a_merged_cell_fills_each_place_that_it_covers(self) -> None:
        markup = (
            '<table><tr><th>State</th><th colspan="2">Text</th></tr><tr><td rowspan="2">Open</td><td>a</td><td rowspan="3">b</td></tr>'
            "<tr><td>c</td></tr><tr><td>Done</td><td>d</td></tr></table>"
        )
        self.assertEqual(dt.html_to_markdown(markup).splitlines()[2:], ["| Open | a | b |", "| Open | c | b |", "| Done | d | b |"])
        self.assertEqual(dt.html_to_markdown(markup).splitlines()[:2], ["| State | Text | Text |", "|---|---|---|"])

    def test_what_is_no_text_leaves_a_mark(self) -> None:
        for markup, expected in (
            ('<ac:image><ri:attachment ri:filename="flow.png"/></ac:image>', "![flow.png]()"),
            ('<p><img src="https://acme.io/a.png" alt="flow"/></p>', "![flow](https://acme.io/a.png)"),
            ('<ac:structured-macro ac:name="drawio"><ac:parameter ac:name="diagramName">refund flow</ac:parameter></ac:structured-macro>', "![drawio: refund flow]()"),
            ('<ac:image><ri:attachment ri:filename="flow.png"/><ac:caption><p>Only paid ones</p></ac:caption></ac:image>', "![flow.png]()\n\nOnly paid ones"),
            ('<object data="https://acme.io/a.svg">Order saved</object>', "![object](https://acme.io/a.svg)\n\nOrder saved"), ('<video><source src="https://acme.io/a.mp4"></video>', "![video](https://acme.io/a.mp4)"),
            ("<canvas></canvas>", "![canvas]()"), ('<audio src="https://acme.io/a.mp3"></audio>', "![audio](https://acme.io/a.mp3)"),
            ("<table><caption>Rows</caption><tr><td><img alt='a'></td></tr></table>", "Rows\n\n| ![a]() |\n|---|"),
        ):
            with self.subTest(expected):
                text = dt.html_to_markdown(markup)
                self.assertEqual((text, dt.count_pictures(text)), (expected, 1))

    def test_a_page_is_read_in_each_form_that_a_tool_returns(self) -> None:
        storage, adf = "<h2>Files</h2><p>one</p>", {"type": "doc", "content": [block("heading", "Files", level=2), par("one")]}
        saved = Path(self.folder()) / "page.md"
        saved.write_text("## Files\n\none", encoding="utf-8")
        for page in (
            {"markdown": "## Files\n\none"},
            {"body": "## Files\n\none"},
            {"body": {"value": "## Files\n\none", "representation": "markdown"}},
            {"body": {"type": "markdown", "value": "## Files\n\none"}},
            {"body": {"outputFile": str(saved)}},
            {"body": storage},
            {"markdown": storage},  # a saved copy of an older version
            {"body": {"storage": {"value": storage, "representation": "storage"}}},
            {"body": {"view": {"value": storage}}},
            {"body": {"atlas_doc_format": {"value": json.dumps(adf)}}},
            {"body": adf},
            {"body": json.dumps(adf)},
        ):
            with self.subTest(page):
                self.assertEqual(dt.page_to_markdown(page), "## Files\n\none")
        self.assertEqual(dt.page_to_markdown({"body": None}), "")
        self.assertIn("new_format", dt.page_to_markdown({"body": {"new_format": {"text": "one"}}}), "an unknown form is shown as it is")

    def test_html_is_known_also_when_its_text_looks_like_markdown(self) -> None:
        markup = """<section data-type="layout-two-equal">
  <div data-type="column">
    <p>
      1. Open the file
    </p>
    <pre><code>- a

# b</code></pre>
  </div>
</section>"""
        for page in ({"markdown": markup}, {"body": {"value": markup}}):
            self.assertEqual(dt.page_to_markdown(page), "1. Open the file\n\n```\n- a\n\n# b\n```")
        for said in ({"format": "html"}, {"representation": "storage"}, {"type": "html"}, {"contentFormat": "html"}):
            self.assertEqual(dt.page_to_markdown({"body": {"value": "<p>a</p>\n\n- b <b>c</b>", **said}}), "a\n\n- b c", said)

    def test_a_tag_in_a_text_does_not_make_it_html(self) -> None:
        for text in ("Use `<p>` here.\n\n- one\n- two", "<details>\n\n## Files\n\n- one\n</details>", "a < b", "<100 rows>\n- one", '<p align="center">x</p>\n\n| a | b |\n|---|---|'):
            with self.subTest(text):
                self.assertEqual(dt.page_to_markdown({"markdown": text}), text)

    def test_a_large_page_is_read_quickly(self) -> None:
        for name, markup in {
            "tables": "<table><tr><td><p>a</p></td></tr></table>" * 5000,
            "open tags": "<table><tr><td><ul><li>" * 3000,
            "a code block": "<pre>" + "a < b\n" * 20000,
            "open data": "<![CDATA[" * 20000,
        }.items():
            with self.subTest(name):
                start = time.process_time()
                dt.html_to_markdown(markup)
                self.assertLess(time.process_time() - start, 3)


class SameValueTests(unittest.TestCase):
    """A value is the same in the text as in the document. A tag has no space of its own, and a power is no digit."""

    def test_in_html(self) -> None:
        for markup, expected in (
            ("<p>At most <span>50 </span>100<b> rows</b></p>", "At most 50 100 rows"),
            ("<p><b>Limit<br></b>100<i> </i>rows<span></span>, a<del> 50 </del>b</p>", "Limit\n100 rows, a ~~50~~ b"),
            (f"<p>See <a href='{PAGE}'>the page </a>and<code> a.csv </code>now</p>", f"See [the page]({PAGE}) and `a.csv` now"),
            ("<p>10<sup>6</sup> rows<sup> *1 </sup>of H<sub>2</sub>O</p>", "10^6 rows ^*1 of H2O"),
            ("<p>Rows: <select><option>50<option selected>100</select> <input value='Save'> <input type='hidden' value='x'><input placeholder='Name'> <input type='radio' checked>all</p>", "Rows:\n\n- 50\n- 100\n\nSave Name [x] all"),
        ):
            with self.subTest(markup):
                self.assertEqual(dt.html_to_markdown(markup), expected)

    def test_in_the_format_of_atlassian(self) -> None:
        power = {"type": "text", "text": "6", "marks": [{"type": "subsup", "attrs": {"type": "sup"}}]}
        low = {"type": "text", "text": "2", "marks": [{"type": "subsup", "attrs": {"type": "sub"}}]}
        text = block("paragraph", words("50 ", "strike"), "100 of 10", power, words(" rows ", "code"), "H", low, "O ", words("the page ", href=PAGE), "now")
        self.assertEqual(dt.adf_to_markdown(text), f"~~50~~ 100 of 10^6 `rows` H2O [the page]({PAGE}) now")

    def test_in_code(self) -> None:
        """A backslash that a converter wrote before a sign is no part of the text. In code it is one."""
        text = "`^\\d+\\.\\d{2}$` and \\_id\\_, `a\\_b\n| `x\\|y\\.` | a\\.b\\|c |\n```\na\\_b\n```\n\\# no heading, a\\_b"
        self.assertEqual(dt.without_escapes(text), "`^\\d+\\.\\d{2}$` and _id_, `a_b\n| `x\\|y\\.` | a.b\\|c |\n```\na\\_b\n```\n\\# no heading, a_b")


class EveryWordTests(unittest.TestCase):
    """Whatever stands around a word, and also where it does not belong, the word is in the text."""

    def test_no_tag_takes_words_away(self) -> None:
        tags = (
            "a abbr address article aside audio b bdi bdo blockquote button canvas caption center cite code data datalist dd del details dfn dialog dir div dl dt em fieldset figcaption figure font footer form "
            "h1 h2 h3 h4 h5 h6 header hgroup i iframe ins kbd label legend li main map mark menu meter nav object ol optgroup option output p picture pre progress q ruby rt s samp search section select slot small span "
            "strike strong sub summary sup svg table tbody td text textarea tfoot th thead time title tr tspan tt u ul var video "
            "ac:adf-content ac:adf-extension ac:adf-node ac:image/ac:caption ac:inline-comment-marker ac:layout ac:layout-cell ac:layout-section ac:link/ac:link-body ac:placeholder ac:rich-text-body ac:structured-macro "
            "ac:structured-macro/ac:rich-text-body ac:task-list ac:task-list/ac:task/ac:task-body table/tr table/tbody table/tbody/tr/td table/tr/form no-such-tag"
        ).split()
        around = [("".join(f"<{name}>" for name in tag.split("/")), "".join(f"</{name}>" for name in reversed(tag.split("/")))) for tag in tags]
        inside = "".join(f"{start}(in {tag}){end}(behind {tag})" for tag, (start, end) in zip(tags, around))
        for outer, (start, end) in zip(tags, around):
            text = dt.html_to_markdown(f"{start}(first){inside}{end}(last)")
            self.assertEqual([said for said in re.findall(r"\([^()]*\)", f"(first){inside}(last)") if said not in text], [], f"in <{outer}>")

    def test_no_node_takes_words_away(self) -> None:
        kinds = (
            "doc paragraph heading bulletList orderedList listItem taskList taskItem blockTaskItem decisionList decisionItem table tableRow tableCell tableHeader panel expand nestedExpand blockquote codeBlock mediaSingle "
            "mediaGroup caption layoutSection layoutColumn bodiedExtension multiBodiedExtension extensionFrame bodiedSyncBlock noSuchNode"
        ).split()
        for outer in kinds:
            about = {"extensionKey": "details"} if "Extension" in outer else {}
            text = dt.adf_to_markdown(block(outer, "(first)", *(block(kind, f"(in {kind})") for kind in kinds), par("(last)"), **about))
            self.assertEqual([said for said in ("(first)", *(f"(in {kind})" for kind in kinds), "(last)") if said not in text], [], f"in {outer}")


class FileTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def file(self, name: str, content: bytes) -> Path:
        path = self.folder / name
        path.write_bytes(content)
        return path

    def word_file(self, body: str, **parts: str) -> Path:
        ns = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"'
        path = self.folder / "spec.docx"
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", f"<w:document {ns}><w:body>{body}</w:body></w:document>")
            for name, content in parts.items():
                z.writestr(f"word/{name}.xml", f"<w:{name} {ns}>{content}</w:{name}>")
        return path

    def test_a_word_file_keeps_headings_lists_tables_and_comments(self) -> None:
        def p(text: str, style: str = "", extra: str = "") -> str:
            named = f'<w:pStyle w:val="{style}"/>' if style else ""
            return f"<w:p><w:pPr>{named}{extra}</w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>"

        cells = "".join(f"<w:tr>{''.join(f'<w:tc>{p(c)}</w:tc>' for c in row)}</w:tr>" for row in (("File", "Rows"), ("a|b", "100")))
        changed = "<w:p><w:r><w:t>At most </w:t></w:r><w:del><w:r><w:delText>50</w:delText></w:r></w:del><w:ins><w:r><w:t>100</w:t></w:r></w:ins><w:r><w:br/><w:t>rows</w:t><w:tab/><w:t>a day</w:t></w:r></w:p>"
        box = "<mc:AlternateContent><mc:Choice><w:txbxContent>{0}</w:txbxContent></mc:Choice><mc:Fallback><w:txbxContent>{0}</w:txbxContent></mc:Fallback></mc:AlternateContent>".format(p("In a box"))
        picture = '<w:p><w:r><w:drawing><wp:docPr id="1" name="Picture 1" descr="refund flow"/></w:drawing></w:r></w:p>'
        path = self.word_file(
            p("Refunds", "Heading1") + p("Files", "2") + changed + p("one", extra="<w:numPr/>") + f"<w:tbl>{cells}</w:tbl>" + f"<w:p><w:r>{box}</w:r></w:p>" + picture,
            comments=f'<w:comment w:author="Ann">{p("Ask the bank")}</w:comment>', endnotes=f'<w:endnote>{p("Until June")}</w:endnote>', footnotes=f'<w:footnote w:type="separator">{p("")}</w:footnote><w:footnote>{p("Since May")}</w:footnote>',
        )
        self.assertEqual(
            dt.read_file(path),
            "# Refunds\n\n## Files\n\nAt most 100\nrows\ta day\n\n- one\n\n| File | Rows |\n|---|---|\n| a\\|b | 100 |\n\nIn a box\n\n![refund flow]()\n\n## Comments\n\n- [Ann] Ask the bank\n\n## Notes\n\n- Since May\n- Until June",
        )

    def test_a_list_and_a_picture_in_a_word_file(self) -> None:
        def item(text: str, look: str) -> str:
            return f"<w:p><w:pPr><w:numPr>{look}</w:numPr></w:pPr><w:r><w:t>{text}</w:t></w:r></w:p>"

        items = item("one", '<w:ilvl w:val="0"/>') + item("two", '<w:ilvl w:val="1"/>') + item("three", "<w:ilvl/>")
        pictures = "".join(f'<w:p><w:r><w:drawing><wp:docPr id="1" name="Picture 1" {about}/></w:drawing></w:r></w:p>' for about in ("", 'title="Refund flow"'))
        self.assertEqual(dt.read_file(self.word_file(items + pictures)), "- one\n   - two\n- three\n\n![Picture 1]()\n\n![Refund flow]()")

    def test_a_word_file_that_was_saved_as_strict_is_read(self) -> None:
        body = '<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t>Refunds</w:t></w:r></w:p><w:tbl><w:tr><w:tc><w:p><w:r><w:t>One mail</w:t></w:r></w:p></w:tc></w:tr></w:tbl>'
        self.assertEqual(dt.read_file(with_other_words(self.word_file(body), *STRICT)), "# Refunds\n\n| One mail |\n|---|")

    def test_nothing_in_a_word_file_takes_words_away(self) -> None:
        """Word puts controls, marks of a change and the like around each part of a text, also around the rows of a table."""
        said = "<w:r><w:t>inside</w:t></w:r>"
        cell, other = f"<w:tc><w:p>{said}</w:p></w:tc>", "<w:tc><w:p><w:r><w:t>beside</w:t></w:r></w:p></w:tc>"
        for name in ("sdt/w:sdtContent", "customXml", "smartTag", "ins", "moveTo", "bdo", "dir", "hyperlink", "fldSimple", "noSuchTag"):
            start, end = f"<w:{name.replace('/', '><')}>", "".join(f"</{part}>" for part in reversed(f"w:{name}".split("/")))
            for place, body in {
                "text": f"<w:p>{start}{said}{end}</w:p>", "paragraph": f"{start}<w:p>{said}</w:p>{end}", "table": f"{start}<w:tbl><w:tr>{cell}{other}</w:tr></w:tbl>{end}", "row": f"<w:tbl>{start}<w:tr>{cell}{other}</w:tr>{end}</w:tbl>",
                "cell": f"<w:tbl><w:tr>{start}{cell}{end}{other}</w:tr></w:tbl>", "in a cell": f"<w:tbl><w:tr><w:tc>{start}<w:p>{said}</w:p>{end}</w:tc></w:tr></w:tbl>",
            }.items():
                with self.subTest(name, place=place):
                    text = dt.read_file(self.word_file(body))
                    self.assertEqual((text.count("inside"), "| inside | beside |" in text), (1, "beside" in body))
        twice = "<mc:AlternateContent><mc:Choice>{0}</mc:Choice><mc:Fallback>{0}</mc:Fallback></mc:AlternateContent>".format(f"<w:p>{said}</w:p>")
        self.assertEqual(dt.read_file(self.word_file(f"{twice}<w:del><w:p><w:r><w:t>Old</w:t></w:r></w:p></w:del>")), "inside", "the same for older programs, and what was deleted")

    def test_a_table_in_a_cell_of_a_word_file_stays_in_that_cell(self) -> None:
        def row(*cells: str) -> str:
            return f"<w:tr>{''.join(f'<w:tc>{c}</w:tc>' for c in cells)}</w:tr>"

        def p(text: str) -> str:
            return f"<w:p><w:r><w:t>{text}</w:t></w:r></w:p>"

        table = f"<w:tbl>{row(p('State'), p('Rows'))}{row(p('Open') + '<w:tbl>' + row(p('a'), p('b')) + '</w:tbl>', p('100'))}</w:tbl>"
        self.assertEqual(dt.read_file(self.word_file(table)).splitlines()[2:], ["| Open \\| a \\| b \\| \\|---\\|---\\| | 100 |"])
        merged = f"<w:tbl>{row(p('State'), '<w:tcPr><w:gridSpan w:val=' + chr(34) + '2' + chr(34) + '/></w:tcPr>' + p('Text'), p('Rows'))}{row(p('Open'), p('a'), p('b'), p('100'))}</w:tbl>"
        self.assertEqual(dt.read_file(self.word_file(merged)).splitlines()[::2], ["| State | Text | Text | Rows |", "| Open | a | b | 100 |"], "the rows below keep their heading")

    def test_a_number_that_word_counts_is_what_stands_in_the_cell(self) -> None:
        def row(name: str, number: str = "1", merged: str = "") -> str:
            counted = f'<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="{number}"/></w:numPr></w:pPr></w:p>'
            return f"<w:tr><w:tc>{merged}{counted}</w:tc><w:tc><w:p><w:r><w:t>{name}</w:t></w:r></w:p></w:tc></w:tr>"

        plans = "".join(f'<w:abstractNum w:abstractNumId="{n}"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="{form}"/><w:lvlText w:val="{look}"/></w:lvl></w:abstractNum>' for n, form, look in ((1, "decimal", "No.%1"), (2, "bullet", "•")))
        numbering = plans + "".join(f'<w:num w:numId="{n}"><w:abstractNumId w:val="{n}"/></w:num>' for n in (1, 2))
        self.assertEqual(dt.read_file(self.word_file(f"<w:tbl>{row('name')}{row('kana')}{row('tel', '2')}</w:tbl>", numbering=numbering)).splitlines()[::2], ["| No.1 | name |", "| No.2 | kana |"])
        merged = "<w:tcPr><w:vMerge w:val='restart'/></w:tcPr>", "<w:tcPr><w:vMerge/></w:tcPr>"
        self.assertEqual(dt.read_file(self.word_file(f"<w:tbl>{row('name', merged=merged[0])}{row('kana', merged=merged[1])}</w:tbl>", numbering=numbering)).splitlines()[::2], ["| No.1 | name |", "| No.1 | kana |"])

    def test_the_text_of_a_merged_cell_is_there_when_no_cell_begins_it(self) -> None:
        def cell(text: str, merged: str = "") -> str:
            return f"<w:tc><w:tcPr>{merged}</w:tcPr><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:tc>"

        table = f"<w:tbl><w:tr>{cell('State', '<w:vMerge/>')}{cell('a')}</w:tr><w:tr>{cell('', '<w:vMerge/>')}{cell('b')}</w:tr></w:tbl>"
        self.assertEqual(dt.read_file(self.word_file(table)).splitlines()[::2], ["| State | a |", "| State | b |"])
        table = f"<w:tbl><w:tr>{cell('State')}{cell('a')}</w:tr><w:tr>{cell('')}{cell('b')}</w:tr></w:tbl>"
        self.assertEqual(dt.read_file(self.word_file(table)).splitlines()[::2], ["| State | a |", "|  | b |"], "an empty cell of its own")

    def test_signs_in_a_word_file_that_are_no_letters_are_read(self) -> None:
        def sign(char: str, font: str = "Wingdings") -> str:
            return f'<w:tc><w:p><w:r><w:sym w:font="{font}" w:char="{char}"/></w:r></w:p></w:tc>'

        table = f"<w:tbl><w:tr>{''.join(map(sign, ('F0FC', 'FB', 'F0FE', 'F0A8', 'F0E0', 'F0AB')))}{sign('2713', 'Arial')}</w:tr></w:tbl>"
        self.assertEqual(dt.read_file(self.word_file(table)).splitlines()[0], "| ✓ | ✗ | ☑ | ☐ | → | ![Wingdings F0AB]() | ✓ |")
        self.assertEqual(dt.read_file(self.word_file("<w:p><w:r><w:t>A</w:t><w:noBreakHyphen/><w:t>01</w:t></w:r></w:p>")), "A-01")

    def test_an_equation_in_a_word_file_keeps_its_value(self) -> None:
        def part(kind: str, *inside: str) -> str:
            return f'<m:{kind} xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">{"".join(inside)}</m:{kind}>'

        def number(text: str) -> str:
            return part("r", part("t", text))

        power = part("sSup", part("e", number("10")), part("sup", number("6")))
        half = part("f", part("num", number("1")), part("den", number("2")))
        self.assertEqual(dt.read_file(self.word_file(f"<w:p>{part('oMath', power)}<w:r><w:t xml:space='preserve'> rows, </w:t></w:r>{part('oMath', half)}</w:p>")), "10^6 rows, 1/2")
        share = part("f", part("num", number("a+b")), part("den", number("c-1")))
        formula = part("oMath", number("f"), part("d", part("e", number("x"))), number("="), share, part("d", part("e")), part("rad", part("deg"), part("e", number("x+1"))))
        self.assertEqual(dt.read_file(self.word_file(f"<w:p>{formula}</w:p>")), "f(x)=(a+b)/(c-1)√(x+1)", "without the brackets it is another value")

        def look(kind: str, **signs: str) -> str:
            return part(kind, *(f'<m:{name} m:val="{sign}"/>' for name, sign in signs.items()))

        def rows(*texts: str) -> List[str]:
            return [part("e", number(text)) for text in texts]

        for formula, expected in (
            (part("d", look("dPr", begChr="⌊", endChr="⌋"), *rows("price×0.1")), "⌊price×0.1⌋"), (part("d", look("dPr", begChr="⌈"), *rows("a")), "⌈a)"), (part("d", *rows("a", "b")), "(a|b)"), (part("d", look("dPr", sepChr=","), *rows("a", "b")), "(a,b)"),
            (part("nary", look("naryPr", chr="∑"), part("sub", number("i=1")), part("sup", number("n")), *rows("x")), "∑_(i=1)^n x"), (part("nary", part("sub"), part("sup"), *rows("x")), "∫ x"), (part("sSub", *rows("x"), part("sub", number("1"))), "x1"),
            (part("d", look("dPr", begChr="{", endChr=""), part("e", part("eqArr", *rows("100 if a", "0")))), "{100 if a; 0"), (part("m", part("mr", *rows("1", "2")), part("mr", *rows("3", "4"))), "1, 2; 3, 4"),
        ):
            with self.subTest(expected):
                self.assertEqual(dt.read_file(self.word_file(f"<w:p>{part('oMath', formula)}</w:p>")), expected)

    def test_a_word_file_keeps_the_addresses_of_its_links(self) -> None:
        office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        body = (
            f'<w:p><w:r><w:t xml:space="preserve">See </w:t></w:r><w:hyperlink xmlns:r="{office}" r:id="rId4"><w:r><w:t>the </w:t></w:r><w:r><w:t>design</w:t></w:r></w:hyperlink>'
            f'<w:hyperlink xmlns:r="{office}" w:anchor="files"><w:r><w:t>, files</w:t></w:r></w:hyperlink></w:p>'
            '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> HYPERLINK "https://acme.io/old" \\o "tip" </w:instrText></w:r><w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>old</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r><w:r><w:t>.</w:t></w:r></w:p>'
        )
        body += f'<w:p><w:hyperlink xmlns:r="{office}" r:id="gone"><w:r><w:t>gone</w:t></w:r></w:hyperlink></w:p>'
        body += '<w:p><w:r><w:t>see </w:t><w:fldChar w:fldCharType="begin"/><w:instrText> REF _Ref1 \\h </w:instrText><w:instrText/><w:fldChar w:fldCharType="separate"/><w:t>table 1</w:t><w:fldChar w:fldCharType="end"/></w:r></w:p>'
        body += """<w:p><w:fldSimple w:instr=' HYPERLINK "https://acme.io/new" '><w:r><w:t>new</w:t></w:r></w:fldSimple></w:p>"""
        note = f'<w:footnote><w:p><w:hyperlink xmlns:r="{office}" r:id="rId4"><w:r><w:t>rules</w:t></w:r></w:hyperlink></w:p></w:footnote>'
        path = self.word_file(body, footnotes=note)
        with zipfile.ZipFile(path, "a") as z:
            for name, address in (("document", PAGE), ("footnotes", "https://acme.io/rules")):
                z.writestr(f"word/_rels/{name}.xml.rels", f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId4" Type="{office}/hyperlink" Target="{address}"/></Relationships>')
        self.assertEqual(dt.read_file(path), f"See [the design]({PAGE}), files\n\n[old](https://acme.io/old).\n\ngone\n\nsee table 1\n\n[new](https://acme.io/new)\n\n## Notes\n\n- [rules](https://acme.io/rules)")

    def test_a_text_file_in_any_encoding_of_the_people_who_write_specs(self) -> None:
        text = "# 払い戻し\n\n上限は100件です。\n"
        for encoding in ("utf-8", "utf-8-sig", "utf-16", "cp932", "euc_jp", "iso2022_jp"):
            with self.subTest(encoding):
                self.assertEqual(dt.read_file(self.file("spec.md", text.encode(encoding))), text)
        self.assertEqual(dt.read_file(self.file("cut.md", (text * 9).encode()[:-5])), (text * 9)[:-3] + "\ufffd", "one broken letter does not make the others unreadable")
        self.assertEqual(dt.read_file(self.file("mail.txt", b"\x1b$B>e8B\x1b(B 100 \x1b$B-!7o\x1b(B")), "上限 100 ①件")
        self.assertEqual(dt.read_file(self.file("spec.md", "naïve café".encode())), "naïve café", "these bytes are Japanese for a Windows, too")
        for text, encoding in (("naïve café", "latin-1"), ("振込,ﾌﾘｺﾐ", "cp932"), ("ﾌﾘｺﾐ,100", "cp932"), ("項目,必須", "euc_jp"), ("上限は500ドル、30日以内です。", "euc_jp"), ("在庫は", "euc_jp"), ("データ", "euc_jp"), ("項目,必須", "cp932")):
            with self.subTest(text, encoding=encoding):
                self.assertEqual(dt.read_file(self.file("spec.txt", text.encode(encoding))), text)

    def test_a_text_that_does_not_say_its_encoding(self) -> None:
        """An Excel or an editor of an older Windows saves such files. The bytes of `é` and the letter behind it are often one Japanese letter."""
        def vietnamese(text: str) -> bytes:
            """In code page 1258 the tone stands behind its letter."""
            apart = (unicodedata.normalize("NFD", letter) for letter in text)
            tones = str.maketrans("", "", "\u0300\u0301\u0303\u0309\u0323")
            return "".join(unicodedata.normalize("NFC", letter.translate(tones)) + "".join(sign for sign in letter if ord(sign) in tones) for letter in apart).encode("cp1258")

        for text, raw in (
            *((text, text.encode("cp1252")) for text in ("Don’t pay twice", "Délai;Rémy;5", "Größe;Straße;5 €", "não;ação;España", "“Pay now” – it’s the limit…", "Può essere più lungo, così", "Ärger;Öl", "DÉLAI")),
            *((text, vietnamese(text)) for text in ("Mục;Giới hạn\nĐơn hàng;500\nHoàn tiền;14 ngày", "Số lượng tối đa là 100 đơn hàng", "HOÀN TIỀN")),
        ):
            with self.subTest(text):
                path = self.file("spec.txt", raw)
                self.assertEqual((dt.read_file(path), dt.doubt_about_letters(raw)), (text, dt.LETTERS))
        for text, encoding, doubt in (
            ("件数,ﾌﾘｺﾐ,x軸", "cp932", ""), ("x軸の数", "cp932", ""), ("ﾌﾘｺﾐ,100", "cp932", dt.LETTERS), ("項目,必須", "cp932", ""), ("項目,必須", "euc_jp", dt.LETTERS), ("上限は100", "euc_jp", ""), ("Größe", "utf-8", ""), ("Größe", "utf-16", ""), ("plain", "ascii", ""), ("上限", "iso2022_jp", ""),
        ):
            with self.subTest(text, encoding=encoding):
                raw = text.encode(encoding)
                self.assertEqual((dt.read_file(self.file("spec.txt", raw)), dt.doubt_about_letters(raw)), (text, doubt))
        for raw in (b"PK\x03\x04\xf6", b"\xd0\xcf\x11\xe0\xf6", b"%PDF-1.7\n\xf6", b"\x89PNG\x00\xf6", b"MIME-Version: 1.0\nReceived: " + b"x" * 1100 + b"\nContent-Type: text/plain; charset=latin1\n\nGr\xf6\xdfe"):
            self.assertEqual(dt.doubt_about_letters(raw), "", raw)

    def test_a_page_that_says_its_encoding(self) -> None:
        for encoding, head, text in (
            ("gbk", '<meta charset="gb2312">', "订单数量"), ("cp1251", "<meta http-equiv='Content-Type' content='text/html; charset=windows-1251'>", "Лимит"), ("cp1252", "<meta charset=iso-8859-1>", "5 €"),
            ("cp932", '<meta charset="Shift_JIS">', "①項目"), ("cp932", '<meta charset="x-sjis">', "項目"), ("cp932", '<meta charset="utf-8">', "項目の数"), ("cp1252", '<meta charset="none-such">', "Größe"),
        ):
            with self.subTest(head):
                raw = f"<html><head>{head}</head><body><p>{text}</p></body></html>".encode(encoding)
                self.assertEqual((dt.read_file(self.file("a.html", raw)), dt.doubt_about_letters(raw)), (text, dt.LETTERS if "none" in head else ""))

    def test_what_a_file_is_does_not_depend_on_its_name(self) -> None:
        for name, content in (("spec.md", "BM25 ranks the rows"), ("spec.docx", "Only words"), ("zip.md", "A Word file has a part word/document.xml"), ("mail.md", "# The head of a mail\nMIME-Version: 1.0\n\nOne rule")):
            self.assertEqual(dt.read_file(self.file(name, content.encode())), content)
        word = self.word_file("<w:p><w:r><w:t>One rule</w:t></w:r></w:p>")
        self.assertEqual(dt.read_file(word.rename(self.folder / "spec")), "One rule")

    def test_an_html_file_is_no_source_code(self) -> None:
        self.assertEqual(dt.read_file(self.file("spec.html", b"<html><head><title>Refunds</title></head><body><h1>Refunds</h1><p>100 rows</p></body></html>")), "# Refunds\n\n100 rows")

    def test_a_page_in_the_form_of_a_mail_is_read(self) -> None:
        """Confluence exports a page "to Word" like this, and a browser saves one as `.mht`. Its words are encoded."""
        page = "<html><head><title>x</title></head><body><h1>払い戻し</h1><p>上限は100件です。</p><p><img src='flow.png'></p></body></html>"
        encoded = quopri.encodestring(page.encode()).decode()
        parts = f"------=_1\nContent-Type: text/html; charset=UTF-8\nContent-Transfer-Encoding: quoted-printable\n\n{encoded}\n------=_1\nContent-Type: image/png\nContent-Location: flow.png\n\niVBORw0K\n------=_1--\n"
        head = "Date: Thu, 10 Dec 2026 08:12:33 +0000 (UTC)\nMessage-ID: <1@acme>\nSubject: Exported From Confluence\nMIME-Version: 1.0\nContent-Type: multipart/related;\n boundary=\"----=_1\"\n\n"
        for name in ("Refunds.doc", "Refunds.mht", "Refunds"):
            with self.subTest(name):
                text = dt.read_file(self.file(name, (head + parts).encode()))
                self.assertEqual(text.partition("\n\n")[2], "# 払い戻し\n\n上限は100件です。\n\n![img](flow.png)")

    def test_nothing_in_a_mail_stops_the_reading(self) -> None:
        for subject, shown in (("=?UTF-8?B?5rOo5paH5LuVx?=", "=?UTF-8?B?5rOo5paH5LuVx?="), ("Re: =?x-unknown?B?5rOo5paH?= 7", "Re: 注文 7"), ("=?ISO-2022-JP?B?GyRCLSEbKEI=?=", "①"), ("=?iso-8859-2?Q?=A3=F3d=BC?=", "Łódź")):
            with self.subTest(subject):
                self.assertEqual(dt.read_file(self.file("a.eml", f"Subject: {subject}\nMIME-Version: 1.0\n\nAt most 100.".encode())), f"Subject: {shown}\n\nAt most 100.")

    def test_the_signs_that_a_windows_adds_to_a_japanese_mail_are_read(self) -> None:
        said = b"PAY-7 \x1b$B-!>e8B$O\x1b(B100\x1b$B7o!#|b\x1b(B"
        for name, text in (("a.txt", said), ("a.eml", b"MIME-Version: 1.0\nContent-Type: text/plain; charset=ISO-2022-JP\n\n" + said)):
            with self.subTest(name):
                self.assertEqual(dt.read_file(self.file(name, text)), "PAY-7 ①上限は100件。髙")
        self.assertEqual(dt.decode(b"\x1b(IL^\x1b(B 1\x1b$B7o\x1b(J\n\x1b$B7o"), "ﾌﾞ 1件\n件")
        self.assertEqual(dt.decode("\x1b[1m上限\x1b[0m 100".encode()), "\x1b[1m上限\x1b[0m 100", "a log with colours has the same first sign")
        signs = [bytes((row, cell)) for row in range(0x21, 0x7F) for cell in range(0x21, 0x7F)]
        known = [sign for sign in signs if "\ufffd" not in (b"\x1b$B" + sign + b"\x1b(B").decode("iso2022_jp", errors="replace")]
        text = b"\x1b$B" + b"".join(known) + b"\x1b(B"
        self.assertEqual((len(known), dt.decode(text)), (6879, text.decode("iso2022_jp")), "all others are the same as before")

    def test_a_mail_is_read(self) -> None:
        mail = EmailMessage()
        mail["Subject"], mail["From"], mail["Date"] = "払い戻しの上限", "Ann <ann@acme.io>", "Thu, 10 Dec 2026 08:12:33 +0000"
        mail.set_content("上限は100件です。\n")
        self.assertEqual(dt.read_file(self.file("a.eml", mail.as_bytes())), "Subject: 払い戻しの上限\nFrom: Ann <ann@acme.io>\nDate: Thu, 10 Dec 2026 08:12:33 +0000\n\n上限は100件です。")
        for encoding, claimed in (("utf-8", "us-ascii"), ("cp932", "x-unknown"), ("iso2022_jp", "")):
            with self.subTest(encoding, claimed=claimed):
                head = f"Mime-Version: 1.0\r\nContent-Type: text/plain{'; charset=' + claimed if claimed else ''}\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
                self.assertEqual(dt.read_file(self.file("claims.eml", head.encode() + "上限は100件です。".encode(encoding))), "上限は100件です。")
        self.assertEqual(dt.read_file(self.file("plain.eml", b"MIME-Version: 1.0\n\nKeep <orders> as they are")), "Keep <orders> as they are")
        mail.add_alternative("<p>上限は<b>100</b>件です。</p>", subtype="html")
        self.assertTrue(dt.read_file(self.file("b.eml", mail.as_bytes())).endswith("+0000\n\n上限は100件です。"), "the same text twice")
        other = EmailMessage()
        other["Subject"] = "Old"
        other.set_content("At most 50.", charset="iso-2022-jp")
        mail.add_attachment(b"PK\x03\x04", maintype="application", subtype="zip", filename="注文.xlsx")
        mail.add_attachment("払い戻し".encode("cp932"), maintype="text", subtype="plain", filename="notes.txt")
        mail.add_attachment(other)
        self.assertEqual(dt.read_file(self.file("c.eml", mail.as_bytes())).partition("+0000\n\n")[2], "上限は100件です。\n\n![注文.xlsx]()\n\n## notes.txt\n\n払い戻し\n\nSubject: Old\n\nAt most 50.")
        page = EmailMessage()
        page.set_content("<p>See the limits <img src='cid:1'></p>", subtype="html")
        page.add_related(b"\x89PNG", maintype="image", subtype="png", cid="<1>")
        page.add_related("Item,Rows\nOrder,100\n".encode(), maintype="text", subtype="csv", filename="limits.csv")
        page.add_related("body {color: red}", subtype="css", filename="a.css")
        page.add_related("<p>The second sheet</p>", subtype="html")
        page.add_related(b"%PDF-1.7", maintype="application", subtype="pdf", filename="rules.pdf")
        self.assertEqual(dt.read_file(self.file("f.eml", page.as_bytes())), "See the limits ![img](cid:1)\n\n## limits.csv\n\nItem,Rows\nOrder,100\n\nThe second sheet\n\n![rules.pdf]()")
        saved = (
            "MIME-Version: 1.0\nContent-Type: multipart/related; boundary=x\n\n--x\nContent-Type: application/xhtml+xml\n\n<html><body><p>One</p></body></html>\n--x\nContent-Type: text/xml\nContent-Location: filelist.xml\n\n"
            "<xml><File HRef='a.css'/></xml>\n--x\nContent-Type: multipart/alternative; boundary=y\n\n--y\nContent-Type: text/plain\n\nTwo\n--y--\n--x--\n"
        )
        self.assertEqual(dt.read_file(self.file("g.mht", saved.encode())), "One\n\nTwo", "the list of the files that Word and Excel save with a page says nothing")
        parts = "".join(f"--x\nContent-Type: {kind}\nContent-Transfer-Encoding: base64\n\n{said}\n" for kind, said in (("text/plain", "T25l"), ("text/plain", ""), ("image/png", "iVBORw0KGgoAAAAN")))
        self.assertEqual(dt.read_file(self.file("d.eml", f"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=x\n\n{parts}--x--\n".encode())), "One\n\n![image/png]()")

    def test_a_picture_that_is_written_into_a_text_takes_no_room(self) -> None:
        """Google Docs exports a document like this. Such a picture is longer than all the words."""
        data = "iVBORw0KGgoAAAANSUhEUgAA" * 200
        uri, wrapped = f"data:image/png;base64,{data}==", f"data:image/png;base64,{data[:76]}\n{data[:76]}\n"
        for name, text, expected in (
            ("a.md", f"One\n\n![a]({uri})\n\nTwo", "One\n\n![a](data:image/png)\n\nTwo"),
            ("b.md", f"One\n\n![][image1]\n\nTwo\n\n[image1]: <{uri}>", "One\n\n![][image1]\n\nTwo\n\n[image1]: <data:image/png>"),
            ("c.html", f"<html><body><p>One</p><img alt='a' src='{uri}'><img alt='b' src='{wrapped}'><p>Two</p></body></html>", "One\n\n![a](data:image/png)![b](data:image/png)\n\nTwo"),
            ("d.md", f"One\n\n![a](data:image/svg+xml;charset=utf-8,{'%3Cpath' * 30})。上限は100件です。", "One\n\n![a](data:image/svg+xml)。上限は100件です。"),
            ("d.html", """<html><body><p>One</p><img alt='a' src="data:image/svg+xml,%3Csvg xmlns='x' d='M (1 2)'%3E"></body></html>""", "One\n\n![a](data:image/svg+xml)"),
            ("e.json", f'{{"cells": ["One", "{data}", "Two"]}}', '{"cells": ["One", "![data]()", "Two"]}'),
            ("f.json", '{"content": "%s\\nAA==\\n", "rows": 100}' % "\\n".join([data[:76]] * 9), '{"content": "![data]()\\n", "rows": 100}'),
        ):
            with self.subTest(name):
                self.assertEqual(dt.read_file(self.file(name, text.encode())), expected)
                self.assertGreater(dt.count_pictures(expected), 0)
        long = f"https://acme.io/{'orders/' * 100} and {'a-b_c.' * 100}, the metadata:text/csv,utf-8\n" + "\n".join(["0a1b" * 16] * 20)
        self.assertEqual(dt.read_file(self.file("g.md", long.encode())), long, "these are words")

    def test_a_diagram_with_words_is_read(self) -> None:
        picture = b"<?xml version='1.0'?>\n<svg xmlns='http://www.w3.org/2000/svg'><style>.a{fill:red}</style><path d='M 10 10 L 20 20'/><g><text x='1'>Order saved</text></g><foreignObject><div>Mail sent</div></foreignObject></svg>"
        self.assertEqual(dt.read_file(self.file("flow.svg", picture)), "![flow.svg]()\n\nOrder saved\n\nMail sent")
        lines = b"<svg><text><tspan x='0'>At most</tspan><tspan x='0' dy='1em'>50 rows</tspan></text><text>a day</text></svg>"
        self.assertEqual(dt.read_file(self.file("flow", lines)).splitlines()[2:], ["At most", "50 rows", "", "a day"])

    def test_a_power_in_a_word_file_is_no_digit(self) -> None:
        power = '<w:r><w:rPr><w:vertAlign w:val="superscript"/></w:rPr><w:t>6</w:t></w:r>'
        self.assertEqual(dt.read_file(self.word_file(f"<w:p><w:r><w:t>10</w:t></w:r>{power}</w:p>")), "10^6")

    def test_what_is_struck_out_does_not_look_valid(self) -> None:
        def run(text: str, *looks: str) -> str:
            return f'<w:r><w:rPr>{"".join(looks)}</w:rPr><w:t xml:space="preserve">{text}</w:t></w:r>'

        body = f'<w:p>{run("At most ")}{run("5", "<w:b/>", "<w:strike/>")}{run("0 ", "<w:dstrike w:val=" + chr(34) + "true" + chr(34) + "/>")}{run("100", "<w:strike w:val=" + chr(34) + "0" + chr(34) + "/>")}</w:p>'
        self.assertEqual(dt.read_file(self.word_file(body)), "At most ~~50~~ 100")
        for markup, expected in (
            ('<p>At most <span style="color: red; text-decoration: line-through">50</span> 100</p>', "At most ~~50~~ 100"),
            ('<p style="text-decoration:line-through;">At most 50</p><p>At most 100</p>', "~~At most 50~~\n\nAt most 100"),
            ("<del><p>At most 50</p><ul><li>a day</li></ul></del>", "~~At most 50~~\n\n- ~~a day~~"),
            ("<style>h1{color:red} .c1, .c2{text-decoration:line-through}.c3{color:red}</style><p class='a c2'>Old</p><p class='c3'>New</p>", "~~Old~~\n\nNew"),
            ("<table><tr><td style='text-decoration:line-through'>Old</td><td>New</td></tr></table><ul><li style='text-decoration:line-through'>a <del>b</del></li></ul>", "| ~~Old~~ | New |\n|---|---|\n\n- ~~a b~~"),
            ("<del>| a | b\\|c |<br>|---|---|<br># Old<br><br>1. one<br>- [x] two</del>", "| ~~a~~ | ~~b\\|c~~ |\n|---|---|\n# ~~Old~~\n\n1. ~~one~~\n- [x] ~~two~~"),
        ):
            with self.subTest(markup):
                self.assertEqual(dt.html_to_markdown(markup), expected)
        for text, expected in (
            ("At most ~~50~~ 100, ~~a day~~\n- ~~once~~", "At most 100, \n- "),
            ("~~At most\n50~~ rows\n\n~~a day\n\ntwo~~", "\nrows\n\n~~a day\n\ntwo~~"),
            ("~~~\nx ~~y~~\n~~~\n~~z~~", "~~~\nx ~~y~~\n~~~\n"),
            ("takes ~~ 5 min ~~ and ~~~a~~~", "takes ~~ 5 min ~~ and ~~~a~~~"),
        ):
            with self.subTest(text):
                self.assertEqual(dt.still_valid(text), expected)

    def test_text_that_was_moved_away_is_read_once(self) -> None:
        moved = "<w:p><w:moveFrom><w:r><w:t>One rule</w:t></w:r></w:moveFrom></w:p><w:p><w:moveTo><w:r><w:t>One rule</w:t></w:r></w:moveTo></w:p>"
        self.assertEqual(dt.read_file(self.word_file(moved)), "One rule")

    def test_a_text_that_another_tool_put_into_a_word_file_is_read(self) -> None:
        office = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        path = self.word_file(f'<w:p><w:r><w:t>Before</w:t></w:r></w:p><w:altChunk xmlns:r="{office}" r:id="a"/><w:altChunk xmlns:r="{office}" r:id="b"/><w:altChunk xmlns:r="{office}" r:id="gone"/>')
        with zipfile.ZipFile(path, "a") as z:
            z.writestr("word/_rels/document.xml.rels", '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="a" Target="page.mht"/><Relationship Id="b" Target="/word/old.rtf"/></Relationships>')
            z.writestr("word/page.mht", "MIME-Version: 1.0\nContent-Type: text/html\n\n<p>One rule</p>")
            z.writestr("word/old.rtf", "{\\rtf1 x}")
        self.assertEqual(dt.read_file(path), "Before\n\nOne rule\n\n![old.rtf]()\n\n![word]()")

    def test_what_stands_above_and_below_each_page_is_read(self) -> None:
        said = '<w:p><w:r><w:t>{}</w:t></w:r></w:p>'
        path = self.word_file(said.format("One rule"), header1=said.format("Only for the web shop"), header2=said.format("Only for the web shop"), footer1=said.format("1"))
        self.assertEqual(dt.read_file(path), "One rule\n\n## Headers and footers\n\n- Only for the web shop")

    def test_a_file_without_text_says_why(self) -> None:
        for name, content, reason in (
            ("spec.pdf", b"%PDF-1.7\n1 0 obj", "PDF"),
            ("spec.md", b"%PDF-1.7\n1 0 obj", "PDF"),
            ("flow.png", b"\x89PNG\r\n\x1a\n\x00\x00", "picture"),
            ("spec.pptx", b"PK\x03\x04\x14\x00\x00\x00", "no text"), ("orders.md", b"SQLite format 3\x00", "no text"),
            ("spec.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1\x00\x00", "password"),
            ("spec.docx", b"PK\x03\x04 broken", "Word"),
            ("empty.md", b" \n", "empty"),
            ("old.rtf", b"{\\rtf1\\ansi At most \\'82\\'a0}", "Rich Text"),
            ("app.html", b"<html><body><div id='root'></div><script src='app.js'></script></body></html>", "no words"),
            ("flow.svg", b"<svg><path d='M 1 1'/></svg>", "no words"),
        ):
            with self.subTest(name=name, reason=reason), self.assertRaises(dt.Unreadable) as caught:
                dt.read_file(self.file(name, content))
            self.assertIn(reason, str(caught.exception))
        for path, why in ((self.word_file("<w:altChunk/>"), "some tools put the whole text into another part of the file"), (with_other_words(self.word_file(""), ("w:body", "w:other")), "a file without a text")):
            with self.subTest(why), self.assertRaises(dt.Unreadable) as caught:
                dt.read_file(path)
            self.assertIn("no words", str(caught.exception))


class LineTests(unittest.TestCase):
    """The lines of a document as a lens reads them: each with its place, and none so long that a tool cuts it."""

    def lines(self, text: str, **kw: Any) -> List[str]:
        return [f"{place} {line}" for place, line in dt.numbered_lines(text, **kw)]

    def test_empty_lines_are_left_out_and_the_others_keep_their_number(self) -> None:
        self.assertEqual(self.lines("# A\n\n  - b\n\n\nc  \n"), ["L1 # A", "L3   - b", "L6 c"])

    def test_a_long_line_goes_on_in_the_next(self) -> None:
        long = "One sentence. " * 30
        shown = dt.numbered_lines(f"a\n{long}\n{'漢' * 250}", longest=100)
        self.assertEqual({place for place, _ in shown}, {"L1", "L2", "L3"})
        self.assertLessEqual(max(len(line) for _, line in shown), 100)
        self.assertEqual(" ".join(line for place, line in shown if place == "L2").split(), long.split())
        self.assertEqual("".join(line for place, line in shown if place == "L3"), "漢" * 250)
        self.assertTrue(all(line.endswith("sentence.") for place, line in shown if place == "L2"), "a line ends with a word")

    def test_markdown_signs_of_a_converter_are_undone_outside_of_code(self) -> None:
        self.assertEqual(dt.without_escapes("file\\_name \\| a\n```\nre\\_name\n```\n"), "file_name | a\n```\nre\\_name\n```\n")
        self.assertEqual(dt.without_escapes("~~~\n```\na\\_b\n~~~\nc\\_d\n````\n```\ne\\_f\n````\ng\\_h"), "~~~\n```\na\\_b\n~~~\nc_d\n````\n```\ne\\_f\n````\ng_h")

    def test_a_name_that_somebody_pasted_with_a_backslash_is_a_name(self) -> None:
        """Many people write Markdown somewhere else and paste it into a page. A search for the name has to find it there."""
        page = "<p>ORDER\\_EXPORT reads <code>a\\_b</code>, [0-9]+\\.[0-9] and \\\\nas\\_share.</p><pre>c\\_d</pre><table><tr><td>order\\_id|受領数\\_全体</td><td>1|2</td></tr></table>"
        text, code, table = dt.html_to_markdown(page).split("\n\n")
        self.assertEqual(text, "ORDER_EXPORT reads `a\\_b`, [0-9]+\\.[0-9] and \\\\nas\\_share.", "no other backslash is one of Markdown for sure")
        self.assertIn("c\\_d", code)
        self.assertEqual(table, "| order_id\\|受領数_全体 | 1\\|2 |\n|---|---|")

    def parts(self, *lines: str, headers: Any = (), sheet: str = "") -> List[Any]:
        places = [(f"{sheet}{n}", line) for n, line in enumerate(lines, 1)]
        return [(part["first"], part["count"], part.get("above", [])) for part in dt.cut_into_parts(places, headers)]

    def test_a_long_section_is_cut_and_each_part_has_what_stands_above_it(self) -> None:
        most = dt.PART_CHARS
        row, words = "| a | b |" + "x" * (most // 4), "w" * (most // 2)
        self.assertEqual(self.parts("# A", "short", "# B", "short"), [(0, 4, [])], "short sections stay together")
        self.assertEqual(self.parts("# A", "w" * (most // 4), "# B", "short"), [(0, 2, []), (2, 2, [])], "a section that is long enough is a part")
        self.assertEqual(self.parts("# A", words, words, "the end"), [(0, 3, []), (3, 1, [0])])
        self.assertEqual(self.parts("w" * (most - 1), "a", "b"), [(0, 2, []), (2, 1, [])])
        self.assertEqual(self.parts("| h |", "|" + "x" * most, "words"), [(0, 2, []), (2, 1, [])], "the header of a table says nothing about the words behind it")
        self.assertEqual(self.parts("| h |", words, words, "| k |", words, words, "| l |"), [(0, 3, []), (3, 3, []), (6, 1, [])], "a table has only its own header")
        self.assertEqual(self.parts("# A", "| h | i |", *[row] * 5, "words", "| k | l |", words, words, "x"), [(0, 6, []), (6, 5, [0, 1]), (11, 1, [0])])

    def test_each_sheet_of_a_workbook_is_a_part_with_its_header(self) -> None:
        lines = [("A!R1", "| Rows |"), ("A!R2", "| 1 |"), ("B!R1", "note"), ("B!R2", "| Mail |"), ("B!R3", "|" + "x" * dt.PART_CHARS), ("B!R4", "| 2 |")]
        parts = dt.cut_into_parts(lines, {"A!R1", "B!R2"})
        self.assertEqual([(part["first"], part["count"], part.get("above")) for part in parts], [(0, 2, None), (2, 3, None), (5, 1, [3])])


class AnswerTests(unittest.TestCase):
    """`twg`, the MCP servers and the REST API wrap the same ticket and the same page in different ways."""

    TICKET = {"key": "PAY-7", "fields": {"summary": "Limit", "issuelinks": [{"outwardIssue": {"key": "PAY-8", "fields": {"summary": "Mail"}}}]}}

    def test_a_ticket_is_found_whatever_is_around_it(self) -> None:
        unknown = {"key": "GPT-4", "error": {"message": "Issue does not exist"}}
        for answer in (self.TICKET, [self.TICKET], {"data": [self.TICKET, unknown]}, {"issues": {"nodes": [self.TICKET]}}, {"issue": self.TICKET, "url": "x"}):
            self.assertEqual([t["key"] for t in dt.tickets_in(answer)], ["PAY-7"], answer)
        for other in ({"error": "no access"}, None, {"properties": {"key": {"type": "string"}, "summary": {"type": "string"}}}, {"key": "primary", "summary": "The first one"}):
            self.assertEqual(dt.tickets_in(other), [], other)

    def test_the_tickets_around_a_ticket_are_found_in_each_form(self) -> None:
        kind, about = {"inward": "is blocked by", "outward": "blocks"}, {"key": "PAY-8", "fields": {"summary": "Mail", "status": {"name": "Open"}}}
        for issue, expected in (
            ({"fields": {"issuelinks": [{"type": kind, "outwardIssue": about}]}}, ("blocks", "PAY-8", "Mail", "Open")),
            ({"fields": {"issuelinks": [{"type": kind, "inwardIssue": about}]}}, ("is blocked by", "PAY-8", "Mail", "Open")),
            ({"issueLinks": [{"type": "blocks", "issue": {"key": "PAY-8", "summary": "Mail"}}]}, ("blocks", "PAY-8", "Mail", "")),
            ({"issueLinks": [{"type": "blocks", "key": "PAY-8", "summary": "Mail"}]}, ("blocks", "PAY-8", "Mail", "")),
            ({"issueLinks": [{"type": kind, "key": "PAY-8", "summary": "Mail"}]}, ("linked", "PAY-8", "Mail", "")),
            ({"issueLinks": ["PAY-8"]}, ("linked", "PAY-8", "", "")),
            ({"fields": {"subtasks": [about]}}, ("sub-task", "PAY-8", "Mail", "Open")),
            ({"parent": {"key": "PAY-8"}}, ("parent", "PAY-8", "", "")),
        ):
            self.assertEqual([tuple(t) for t in dt.related_tickets(issue)], [expected], issue)

    def test_comments_that_were_asked_for_on_their_own_belong_to_the_ticket(self) -> None:
        said = [{"author": {"displayName": "Kim"}, "body": "The limit is 500"}]
        for comments, missing in ((said, []), ({"comments": said, "total": 3}, ["2 comments"]), ({"data": {"results": said, "nextCursor": "x"}}, ["the comments after the first 1"])):
            (ticket,) = dt.tickets_in({"issue": self.TICKET, "comments": comments})
            text, left_out = dt.ticket_to_markdown(ticket)
            self.assertIn("- [Kim] The limit is 500", text)
            self.assertEqual(left_out, missing)

    def test_a_page_is_found_whatever_is_around_it(self) -> None:
        whole = {"id": "9", "title": "Rules", "body": {"value": "Text"}}
        for answer in (whole, {"data": whole}, {"content": [whole]}, {"metadata": {"id": "9", "title": "Rules"}, "body": {"format": "markdown", "value": "Text"}}):
            (page,) = dt.pages_in(answer)
            self.assertEqual((page["id"], page["title"], dt.page_to_markdown(page)), ("9", "Rules", "Text"), answer)
        self.assertEqual([p["id"] for p in dt.pages_in({"results": [whole, {**whole, "id": "10"}]})], ["9", "10"])

    def test_a_tag_that_somebody_wrote_about_stays_a_word(self) -> None:
        said = "<table> has no rows"
        self.assertEqual(dt.rich_text(block("doc", par(said))), said)
        for page in ({"format": dt.KEPT, "markdown": said}, {"body": block("doc", par(said))}, {"body": {"atlas_doc_format": {"value": json.dumps(block("doc", par(said)))}}}):
            self.assertEqual(dt.page_to_markdown(page), said, page)
        self.assertEqual(dt.page_to_markdown({"body": {"format": "storage", "value": "One\nTwo"}}), "One\nTwo", "no tags, so it is no HTML")

    def test_an_answer_without_the_text_is_no_page(self) -> None:
        summary = {"id": "9", "title": "Rules", "summary": {"excerpt": "Te..."}, "comments": [{"body": "Good"}]}
        in_a_file = {"id": "9", "title": "Rules", "body": {"outputFile": "/nowhere/page.md"}}
        self.assertEqual((dt.pages_in({"data": summary}), dt.pages_in(in_a_file)), ([], []))
        self.assertEqual(dt.page_to_markdown({"body": {**in_a_file["body"], "value": "Text"}}), "Text")
        (page,) = dt.pages_in({"id": "9", "body": {"outputFile": __file__}})
        self.assertIn("class AnswerTests", dt.page_to_markdown(page))
        self.assertEqual(len(dt.pages_in({"id": "9", "markdown": ""})), 1, "a page may be empty")

    def test_the_comments_of_a_page_belong_to_its_text(self) -> None:
        said = [{"author": {"displayName": "Kim"}, "body": {"storage": {"value": "<p>100 rows are enough</p>"}}}, {"author": "Lee", "body": "Agreed"}]
        self.assertEqual(dt.spoken_in([{"authorName": "Kim", "body": "Good"}, {"author": "Lee", "body": " "}]), ["- [Kim] Good"])
        for comments in (said, {"results": said}):
            self.assertEqual(dt.page_to_markdown({"markdown": "Text", "comments": comments}), "Text\n\n## Comments\n\n- [Kim] 100 rows are enough\n- [Lee] Agreed")
        self.assertEqual(dt.page_to_markdown({"markdown": "Text", "comments": 2}), "Text")
        thread = [{"author": "Kim", "body": "Is it 100?", "inlineOriginalSelection": "100\n rows", "resolutionStatus": "Resolved", "replies": [{"author": "Lee", "body": "500"}]}, {"body": "Yes", "parentId": "1", "resolutionStatus": "open"}]
        self.assertEqual(dt.page_to_markdown({"markdown": "", "comments": thread}).splitlines()[4:], ['- [Kim, about "100 rows", resolved] Is it 100?', "- [Lee, in reply] 500", "- [comment, in reply] Yes"])

    def test_what_an_answer_says_about_the_rest_of_a_page_is_named(self) -> None:
        for page, missing in (
            ({"markdown": "Text"}, []),
            ({"markdown": "Text", "comments": 2}, ["2 comments"]),
            ({"markdown": "Text", "comments": {"results": [{"body": "Good"}], "nextCursor": "x"}}, ["the comments after the first 1"]),
            ({"markdown": "Text", "comments": {"results": [{"body": "Good"}], "isLast": False}}, ["the comments after the first 1"]),
            ({"markdown": "Text", "comments": {"results": [{"body": "Good"}], "_links": {"next": "/rest"}}}, ["the comments after the first 1"]),
            ({"markdown": "Text", "comments": {"results": [{"body": "Good"}], "isLast": True, "_links": {"self": "/rest"}}}, []),
            ({"markdown": "Text", "missing": "the end"}, ["the end"]),
            ({"body": {"value": "Text", "lossyConversion": True}, "missing": ["a table"]}, ["a table", dt.LOST_IN_MARKDOWN]),
        ):
            with self.subTest(page):
                self.assertEqual(dt.what_a_page_lacks(page), missing)


if __name__ == "__main__":
    unittest.main()
