#!/usr/bin/env python3
"""Nothing that a document says gets lost on its way to the lenses without a word about it.

One change, with every kind of document that the kit knows, goes through the real `rk prepare`. Every part of every document
has a word that nothing else has. A new kind of document, or a new block of an editor, belongs in here too.
"""

from __future__ import annotations

import contextlib
import io
import json
import re
import shlex
import unittest
import zipfile
from base64 import b64encode
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

from pipeline_support import FakeGitHub, FakeMcp, FakeTwg, PipelineTestCase, comment, write_workbook

from core import context_investigator, context_pack, findings_verifier, rk_common as rk, spec_ingest, spec_pack  # noqa: E402  (pipeline_support puts the repo on sys.path)

SITE = "acme.atlassian.net"
FIGMA = "AbCdEf1234567890AbCdEf"
ORDER_PATCH = "@@ -0,0 +1,2 @@\n+def order_view(order):\n+    return order"
LIMITS = json.loads((Path(rk.__file__).resolve().parent.parent / "profiles/default/profile.json").read_text(encoding="utf-8"))["discovery_limits"]


def page_url(page_id: int) -> str:
    return f"https://{SITE}/wiki/spaces/PAY/pages/{page_id}/x"


def design_url(node: int) -> str:
    return f"https://www.figma.com/design/{FIGMA}/Shop?node-id=1-{node}"


def block(kind: str, *content: Any, **attrs: Any) -> Dict[str, Any]:
    """A block of the document format of Atlassian. A string stands for a text."""
    return {"type": kind, "attrs": attrs, "content": [{"type": "text", "text": part} if isinstance(part, str) else part for part in content]}


class NothingIsLostTests(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.github, self.twg = FakeGitHub(), FakeTwg()
        self.words: Dict[str, str] = {}  # each word -> the document that has it, by the end of its address
        # Nobody knows of a document when the one that names it was not read. That one is named then, or the search that nobody made.
        self.named_by = {
            **dict.fromkeys(("906", "908", "916"), ("pages about",)), "911": ("900", "pages below"), "912": ("901", "pages below"), "913": ("PAY-1",),
            **dict.fromkeys(("PAY-1", "PAY-8", "PAY-9", "PAY-20", "WEB-3", "901", "902", "903"), ("PAY-7",)),
            **dict.fromkeys(("910", "914", "whiteboard/931", "x/AbCdEf", "Orders-932", "orders-933.docx"), ("900",)), "files.acme.io/orders": ("orders.xlsx",),
        }
        self.design_items: Dict[str, Dict[str, Any]] = {}
        self.stated: Dict[str, int] = {}  # how many requirements each document has
        # Nobody can read these here. They have to be named all the same.
        self.unreadable = {"PAY-20", "flow.pdf", "whiteboard/931", "x/AbCdEf", "Orders-932", "orders-933.docx", "d/AbCdEfGhIjKlMnOp/edit", "tool.acme.io/orders", "files.acme.io/orders"}
        self.docs = [self.tmp / "docs" / name for name in ("api.json", "api.yaml", "export.doc", "flow.pdf", "flow.svg", "letter.eml", "orders.csv", "orders.docx", "orders.html", "orders.txt", "orders.xlsx", "pictures.md")]
        self.add_tickets()
        self.add_pages()
        self.add_designs()
        self.add_files()
        self.pr = self.add_change()

    # --- the documents ------------------------------------------------------

    def word(self, document: str) -> str:
        """A word that only this part of this document has."""
        letters = "".join(chr(ord("a") + int(digit)) for digit in f"{len(self.words):03}")
        self.words[f"kanari{letters}"] = document
        return f"kanari{letters}"

    def say(self, document: str) -> str:
        return f"When the buyer goes back, the {self.word(document)} screen shows the last order again."

    def rule(self, document: str) -> str:
        return f"The system must keep the {self.word(document)} order when the buyer goes back."

    def add_tickets(self) -> None:
        def add(key: str, description: Any, **fields: Any) -> None:
            self.twg.add_issue(key, f"Orders {self.word(key)}", description, **fields)
            self.twg.issues[key]["comments"] = [{"author": {"displayName": "Ann"}, "body": block("paragraph", self.say(key))} for _ in range(2)]

        def text(kind: str, said: str = "") -> Dict[str, Any]:
            return block(kind, block("paragraph", said or self.say("PAY-7")))

        word = self.word
        description = block(
            "doc",
            text("panel"), text("blockquote"), block("heading", f"Flow of the {word('PAY-7')}"), block("paragraph", "The colours are those of WEB-3"),
            block("bulletList", block("listItem", block("paragraph", self.say("PAY-7")), block("bulletList", text("listItem")))),
            block("taskList", block("taskItem", self.say("PAY-7"))), block("decisionList", block("decisionItem", self.say("PAY-7"))),
            block("expand", block("paragraph", self.say("PAY-7")), title=f"Details {word('PAY-7')}"), block("codeBlock", f'{{"state": "{word("PAY-7")}"}}'),
            block("table", block("tableRow", text("tableHeader", "State"), text("tableHeader", "What happens")), block("tableRow", text("tableCell", word("PAY-7")), text("tableCell"))),
            block("paragraph", "Who: ", block("mention", text=f"@{word('PAY-7')}"), block("status", text=word("PAY-7")), block("inlineCard", url=page_url(901))),
            block("blockCard", url=page_url(902)), block("embedCard", url=page_url(903)), block("mediaSingle", block("media", alt=f"{word('PAY-7')}.png")),
            block("heading", "Acceptance Criteria"), block("bulletList", *(text("listItem", self.rule("PAY-7")) for _ in range(3))),
        )
        add(
            "PAY-7", description, parent={"key": "PAY-1"}, labels=[word("PAY-7")], customfield_10042=self.say("PAY-7"),
            issuelinks=[{"outwardIssue": {"key": key, "fields": {"summary": word("PAY-7")}}} for key in ("PAY-8", "PAY-9")],
            subtasks=[{"key": "PAY-20", "fields": {"summary": word("PAY-7")}}], attachment=[{"filename": f"{word('PAY-7')}.xlsx", "content": f"https://{SITE}/secure/attachment/1/x.xlsx"}],
        )
        for key in ("PAY-1", "PAY-8", "PAY-9", "PAY-30", "MAIL-4", "WEB-3"):
            add(key, "\n\n".join([self.say(key), page_url(913) if key == "PAY-1" else "", "## Acceptance Criteria", *(f"- {self.rule(key)}" for _ in range(2))]))

    def add_pages(self) -> None:
        def markdown(page: str) -> str:
            say, word = self.say, self.word
            return "\n\n".join([
                say(page), f"## Flow of the {word(page)}", f"- {say(page)}", f"1. {say(page)}", f"> {say(page)}", f"```sql\nSELECT {word(page)} FROM orders\n```", f"```mermaid\nA --> {word(page)}\n```",
                f"| State | What happens |\n|---|---|\n| Open {word(page)} | {say(page)} |", f"| Key | Value |\n|---|---|\n| Default page | {word(page)} |", f"![{word(page)}](attachments/flow.png)",
                f"## Acceptance Criteria\n\n- {self.rule(page)}\n- {self.rule(page)}\n\n{say(page)}", f"## Out of scope\n\n- {say(page)}", f"## Change history\n\n- {say(page)}",
                f"<details><summary>More {word(page)}</summary>\n\n{say(page)}\n\n</details>", f"Short {word(page)}",
                f"The file `orders.csv` has up to {page} MB.", f"The answer comes within {page} seconds. Its rows come from `order_rows` and `matchRow`.",
            ])

        def storage(page: str) -> str:
            say, word = self.say, self.word
            return "".join([
                f"<p>{say(page)}</p><h2>Flow {word(page)}</h2><ul><li>{say(page)}</li></ul>", f'<ac:structured-macro ac:name="code"><ac:plain-text-body><![CDATA[SELECT {word(page)}]]></ac:plain-text-body></ac:structured-macro>',
                f'<ac:structured-macro ac:name="expand"><ac:parameter ac:name="title">{word(page)}</ac:parameter><ac:rich-text-body><p>{say(page)}</p></ac:rich-text-body></ac:structured-macro>',
                f"<table><tbody><tr><th>State</th><th>What happens</th></tr><tr><td>Open</td><td>{say(page)}</td></tr></tbody></table>",
                f'<ac:link><ri:page ri:content-title="{word(page)}"/></ac:link><ac:image><ri:attachment ri:filename="{word(page)}.png"/></ac:image>',
            ])

        others = f"{page_url(910)} {page_url(914)} https://{SITE}/wiki/x/AbCdEf https://{SITE}/wiki/spaces/PAY/whiteboard/931 https://www.notion.so/Orders-932 https://acme.sharepoint.com/orders-933.docx"
        self.twg.add_page("900", "Orders", f"{markdown('900')}\n\n{others}")
        self.twg.add_page("905", "Storage", "")
        self.twg.pages["905"] = {"id": "905", "title": "Storage", "body": {"storage": {"value": storage("905")}}}
        self.twg.add_page("906", "Orders of PAY-7", markdown("906"))
        for page in ("901", "902", "903", "907", "908", "910", "911", "912", "913", "916"):
            self.twg.add_page(page, f"SCR-012 {self.word(page)}", f"{self.say(page)}\n\n## Acceptance Criteria\n\n- {self.rule(page)}\n- {self.rule(page)}")
        self.twg.add_page("914", "Orders in HTML", "", html=self.html_of_the_tools("914"))
        before = set(self.words)
        for page in ("900", "906", "914"):
            self.twg.comments[page] = [
                {"author": {"displayName": "Ann"}, "inlineOriginalSelection": self.word(page), "body": {"value": self.say(page)}, "replies": [{"author": {"displayName": "Bo"}, "body": {"value": self.say(page)}}]},
                {"author": {"displayName": "Bo"}, "resolutionStatus": "resolved", "body": {"value": self.say(page)}},
            ]
        self.not_in_an_mcp = set(self.words) - before  # no tool gives what people wrote on the pages
        self.twg.found["PAY-7"] = [{"source": "confluence", "url": page_url(906), "title": "Orders of PAY-7", "snippet": "PAY-7"}]
        self.twg.found["SCR-012"] = [{"content": {"id": "908", "title": "SCR-012 orders"}, "excerpt": ""}, {"content": {"id": "916", "title": "Layout"}, "excerpt": "of the SCR-012"}]
        self.twg.children = {"900": [{"id": "911", "title": "Orders, part 2", "type": "page"}], "901": [{"id": "912", "title": "Orders, part 3", "type": "page"}]}

    def html_of_the_tools(self, page: str) -> str:
        """The form in which the tools of Atlassian return a page. Some of its words are only in attributes."""
        say, word = self.say, self.word

        def macro(kind: str, name: str, inside: str = "", **parameters: str) -> str:
            given = json.dumps({"macroParams": {key: {"value": value} for key, value in parameters.items()}}).replace('"', "&quot;")
            return f'<div data-type="{kind}" data-extension-key="{name}" data-parameters="{given}">{inside}</div>\n'

        return "".join([
            f'<section data-type="layout-two-equal">\n  <div data-type="column">\n    <p>\n      1. {say(page)}\n    </p>\n  </div>\n</section>\n',
            f'<div data-type="panel-warning"><p>{say(page)}</p></div>\n<p>Name <span data-type="status">{word(page)}</span> <span data-type="mention">@{word(page)}</span></p>\n',
            f'<ul data-type="task-list"><li data-type="task-item"><input type="checkbox" checked>{say(page)}</li></ul>\n<ul data-type="decision-list"><li>{say(page)}</li></ul>\n',
            f"<details><summary>{word(page)}</summary><p>{say(page)}</p></details>\n<pre><code>- {word(page)}\n\n# {word(page)}</code></pre>\n",
            f'<div data-type="media-single"><div data-type="media" data-alt="{word(page)}.png"></div></div>\n',
            macro("bodied-extension", "expand", f"<p>{say(page)}</p>", title=word(page)), macro("extension", "jira", key="PAY-30"), macro("extension", "roadmap"),
            f"<table><tbody><tr><th><p>State</p></th><th><p>What happens</p></th></tr><tr><td><p>Open</p></td><td><p>{say(page)}</p></td></tr></tbody></table>",
        ])

    def add_designs(self) -> None:
        for node in (2, 3, 4):
            texts = [{"id": f"{node}:{n}", "type": "TEXT", "name": "t", "characters": f"Label {self.word(f'node-id=1-{node}')}"} for n in range(3)]
            state = {"id": f"{node}:9", "type": "FRAME", "name": f"Empty {self.word(f'node-id=1-{node}')}", "children": []}
            before = set(self.words)
            texts[0]["annotations"] = [{"label": self.say(f"node-id=1-{node}")}]
            if node == 4:  # of the third design an agent gets only an outline
                self.not_in_an_mcp |= set(self.words) - before
            tree = {"nodes": {f"1:{node}": {"document": {"id": f"1:{node}", "type": "FRAME", "name": "Orders", "children": [*texts, state]}}}}
            said = [{"message": f"{'Please note this. ' * 30}{self.word(f'node-id=1-{node}')}", "user": {"handle": "ux"}}]
            items = context_investigator.extract_figma_tree_to_items(tree, file_key=FIGMA, node_id=f"1:{node}", screen="Orders", figma_url=design_url(node), comments=said)
            items.pop("missing", None)  # as a person writes them down
            self.design_items[f"figma-items-{FIGMA}_1_{node}.json"] = items

    def add_files(self) -> None:
        say, word = self.say, self.word
        self.write("docs/api.json", json.dumps({"openapi": "3.0.0", "paths": {"/orders": {"get": {"description": say("api.json")}}}}))
        self.write("docs/api.yaml", f"paths:\n  /orders:\n    get:\n      description: {word('api.yaml')}\n")
        self.write("docs/flow.pdf", "%PDF-1.7")
        self.write("docs/orders.csv", f"Item,Required,Remarks\nName,yes,{word('orders.csv')}\n")
        self.write("docs/orders.html", f"<html><body><p>{say('orders.html')}</p></body></html>")
        self.write("docs/orders.txt", f"{say('orders.txt')}\n")
        for name, kind in (("export.doc", "html"), ("letter.eml", "plain")):  # a page that Confluence exported "to Word", and a mail
            self.write(f"docs/{name}", f"Subject: {word(name)}\nMIME-Version: 1.0\nContent-Type: text/{kind}; charset=UTF-8\nContent-Transfer-Encoding: base64\n\n{b64encode(f'<p>払い戻し {say(name)}</p>'.encode()).decode()}\n")
        self.write("docs/flow.svg", f"<svg><path d='M 1 1'/><g><text>{word('flow.svg')}</text></g></svg>")
        picture = "iVBORw0KGgoAAAANSUhEUgAA" * 4000  # longer than what there is room for
        self.write("docs/pictures.md", f"![][one]\n\n{say('pictures.md')}\n\n[one]: <data:image/png;base64,{picture}>\n")
        self.write("specs/PAY-7-orders.md", f"# Orders\n\n{say('PAY-7-orders.md')}\n")
        self.write("sources.md", "## PAY-7 Orders\n\n- [Old tool](https://tool.acme.io/orders)\n")
        with zipfile.ZipFile(self.tmp / "docs/orders.docx", "w") as file:
            words = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
            file.writestr("word/document.xml", f'<w:document xmlns:w="{words}"><w:body><w:p><w:r><w:t>{say("orders.docx")}</w:t></w:r></w:p></w:body></w:document>')
        book = "orders.xlsx"
        write_workbook(
            self.tmp / "docs/orders.xlsx",
            {"Items": [["Item", "Required", "Remarks"], ["Name", "yes", say(book)]], "Notes": [[say(book)]], "Rules": [["Key", "Value"], ["Default", word(book)]]},
            comments={"Items": {"A2": say(book)}}, shapes={"Notes": {3: say(book)}}, allowed={"Items": {"B2:B9": f'"yes,{word(book)}"'}}, links={"Rules": {"A2": f"https://files.acme.io/orders?of={word(book)}"}},
        )

    def add_change(self) -> str:
        pr = "pull/5"
        for issue in ("70", "71"):
            self.github.add_issue("acme/shop", int(issue), f"Orders {self.word(issue)}", f"{self.say(issue)}\n\n- {self.say(issue)}", comments=[comment("pm", "OWNER", self.say(issue)) for _ in range(3)])
        body = [self.say(pr), "Closes #70", "The screen is SCR-012, and the mail is that of MAIL-4", page_url(900), page_url(905), *(design_url(node) for node in (2, 3, 4)), "https://docs.google.com/spreadsheets/d/AbCdEfGhIjKlMnOp/edit"]
        return self.github.add_pr(
            "acme/shop", 5, [{"filename": "svc/order_view.py", "patch": ORDER_PATCH}], title="PAY-7 Orders", body="\n\n".join(body), linked=[("acme/shop", 71)],
            comments=[comment("dev", "MEMBER", f"Comment {n}") for n in range(3)], reviews=[comment("dev", "MEMBER", f"See {page_url(907)}")], commits=["Read it again, see PAY-30"],
        )

    # --- the review ---------------------------------------------------------

    def review(self, run: str = "run", has_twg: bool = True, **discovery_limits: int) -> None:
        """`rk prepare`, for a person with `twg` who has saved the designs, or for an agent that can ask an MCP for both."""
        self.write_profile(
            "acme", trackers={"atlassian": {"enabled": True, "site": SITE}}, ssot={"local_spec_dirs": ["specs"], "external_sources": "sources.md"}, discovery_limits=discovery_limits,
        )
        for name, items in self.design_items.items() if has_twg else ():
            self.write(f"{run}/specs/{name}", json.dumps(items))
        with self.github.installed(), self.twg.installed() if has_twg else contextlib.nullcontext():
            self.prepare(run, prs=[self.pr], profile="acme", docs=self.docs, workspace_root=self.tmp)

    def compile(self, run: str) -> None:
        """Run the commands that skills/rk-orchestrator has for an agent that saved the answers of its MCP. They repeat nothing that `rk prepare` was given."""
        skill = (rk.KIT_ROOT / "skills/rk-orchestrator/SKILL.md").read_text(encoding="utf-8")
        commands = skill.partition("**MCP Handoff Check:**")[2].partition("```sh\n")[2].partition("```")[0].replace("$RUN", str(self.tmp / run))
        steps = {"investigate": context_investigator.main, "spec": spec_ingest.main, "pack": context_pack.main}
        with contextlib.redirect_stdout(io.StringIO()), self.github.installed():
            for _, step, *arguments in map(shlex.split, filter(str.strip, commands.splitlines())):
                steps[step](arguments)

    @staticmethod
    def about(document: str, rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """The rows of a list of documents that are about this one."""
        return [row for row in rows if re.search(rf"(?<![\w-]){re.escape(document)}(?![\w-])", str(row.get("url") or row["ref"])) and row["type"] != "search"]

    def check(self, run: str = "run") -> Dict[str, int]:
        """Whatever is not there has to be named or counted. Return how much that is."""
        contract, pack, spec = (self.artifact(name, run) for name in ("spec-contract.json", "llm-pack.json", "spec-pack.json"))
        omitted = spec.get("omitted") or {}
        read, unread = contract["sources"], contract["unavailable_sources"]
        (pr,) = pack["prs"]
        text = {self.pr: str(pr["body"]), **{read[d["source"]]["ref"]: "\n".join(d["text"]) for d in contract["documents"]}}
        board = findings_verifier.verify_and_assemble(
            slice_data=self.artifact("slice.json", run), probe_data=self.artifact("probe.json", run), rules=rk.load_rules(profile="acme"), spec_data=contract, lens_outputs=[],
        )

        not_searched = [row["ref"] for row in unread if row["type"] == "search"]
        for document in {*self.words.values(), *self.unreadable}:
            places = [len(self.about(document, rows)) for rows in ([*read, *unread], board["spec_sources"])]
            nobody_knows = any(ref.startswith(by) for by in self.named_by.get(document, ()) for ref in not_searched) or any(
                not self.about(by, read) for by in self.named_by.get(document, ()) if not by.startswith("pages")
            )
            if places != [0, 0] or not nobody_knows:
                self.assertEqual(places, [1, 1], f"{document} has one place in the ledger and one on the page")
        for word, document in self.words.items():
            for row in self.about(document, read):
                self.assertTrue(word in text[row["ref"]] or "more line" in str(row.get("missing")), f"{word} of {document} is not in the contract")

        self.assertEqual(sorted(d["title"] for d in spec["documents"]), sorted(source["title"] for source in read if source["type"] != "pr_body"))
        shown = [d for d in spec["documents"] if "file" in d]
        in_files = [(self.tmp / run / "spec-texts" / d["file"]).read_text(encoding="utf-8").splitlines()[2:] for d in shown]
        self.assertEqual(sorted(in_files), sorted(d["text"] for d in contract["documents"]), "there is a file with all of each document")
        for part, whole in zip(shown, in_files):
            lines = [line for line in part.get("text") or [] if not line.startswith("... (+")]
            self.assertEqual((part["lines"], len(lines) + part.get("lines_left_out", 0), set(lines) - set(whole)), (len(whole), len(whole), set()), part["title"])

        self.assertEqual(sorted(r["id"] for r in spec.get("requirements") or []), sorted(r["id"] for r in contract["requirements"]))
        told = {r["source_ref"] for r in contract["requirements"]}
        for name in spec_pack.MOST_ROWS:
            stated = [row for row in contract.get(name) or [] if name != "business_rules" or row["source_ref"] not in told]
            self.assertEqual(len(spec.get(name) or []) + omitted.get(name, 0), len(stated), name)
        self.assertEqual(len(pack["spec"].get("limits_in_prose") or []) + pack["spec"].get("limits_in_prose_omitted", 0), len(contract["limits_in_prose"]))
        named = sum(len(group["documents"]) for group in spec["unavailable_sources"]) + omitted.get("unavailable_sources", 0)
        self.assertEqual((named, spec["unavailable_count"]), (len(unread), len(unread)))
        self.assertEqual(len(pr["comments"]) + pr.get("comments_left_out", 0), 3)

        kept = [sum(r.get("source") == n for r in contract["requirements"]) for n in range(len(read))]
        for n, source in enumerate(read):
            stated = source.get("requirements_stated") or kept[n]
            self.assertEqual(stated, self.stated.setdefault(source["ref"].replace(f"/{run}/", "/"), stated), f"{source['title']} says how many requirements it has, also when they are not all here")
        return {
            "unread": len(unread), "missing": sum(len(source.get("missing") or ()) for source in read), "requirements": len(contract["requirements"]),
            "lines": sum(part.get("lines_left_out", 0) for part in shown), "in lists": sum(omitted.values()), "comments": pr.get("comments_left_out", 0),
        }

    # --- the tests ----------------------------------------------------------

    def test_every_part_of_every_document_reaches_the_lenses(self) -> None:
        self.review()
        self.check()
        texts = self.all_that_a_lens_can_read()
        self.assertEqual({word: document for word, document in self.words.items() if word not in texts}, {})
        unread = [row for row in self.artifact("spec-contract.json")["unavailable_sources"] if not any(self.about(document, [row]) for document in self.unreadable)]
        self.assertEqual([(row["type"], row["ref"][: len("pages below")]) for row in unread], [("search", "pages below")], "nothing else is unread")

    def test_an_agent_with_an_mcp_brings_the_same_documents(self) -> None:
        self.words = {word: document for word, document in self.words.items() if word not in self.not_in_an_mcp}
        (self.tmp / "home/.gemini/antigravity/mcp/figma_figma").mkdir(parents=True)
        for run in ("newer", "older"):
            with self.subTest(f"{run} server"):
                agent = FakeMcp(self.twg, list(self.design_items.values()), is_old=run == "older")
                self.review(run, has_twg=False)
                self.check(run)
                rounds = 0
                while agent.save_answers(self.artifact("investigation.json", run)["mcp_handoff_queries"]):
                    rounds += 1
                    self.compile(run)
                    self.check(run)
                self.assertEqual(rounds, 3)
                texts = self.all_that_a_lens_can_read(run)
                self.assertEqual({document for word, document in self.words.items() if word not in texts}, {"911", "912"}, "only `twg` can look for the pages below a page")
                searches = [row["ref"] for row in self.artifact("spec-contract.json", run)["unavailable_sources"] if row["type"] == "search"]
                self.assertEqual([" ".join(ref.split()[:2]) for ref in searches], ["pages below", "comments on"])
                self.assertEqual([request["save_as"] for request in self.artifact("investigation.json", run)["mcp_handoff_queries"] if agent.can_answer(request) and not request.get("asked_before")], [])

    def test_what_is_over_a_limit_of_the_profile_is_named(self) -> None:
        self.review()
        everything = self.check()
        strict = {**dict.fromkeys(LIMITS, 1), "min_relevance_score": 100}
        for name, limits in [*((name, {name: most}) for name, most in strict.items()), ("all", strict)]:
            with self.subTest(name):
                self.review(name, **limits)
                self.assertNotEqual(self.check(name), everything, "nothing in these documents is over this limit")

    def test_what_is_over_a_limit_of_the_kit_is_counted(self) -> None:
        lists = mock.patch.dict(spec_pack.MOST_ROWS, dict.fromkeys(spec_pack.MOST_ROWS, 1))
        with lists, mock.patch.multiple(spec_pack, MAX_UNREAD=1, MOST_LIMITS=1), mock.patch.object(context_pack, "MAX_COMMENTS_CHARS", 1):
            self.review()
            left_out = self.check()
        omitted = self.artifact("spec-pack.json")["omitted"]
        self.assertEqual((set(spec_pack.MOST_ROWS) - set(omitted), left_out["comments"]), (set(), 2), "nothing in these documents is over this limit")
        self.assertIn("limits_in_prose_omitted", self.artifact("llm-pack.json")["spec"])
        with mock.patch.object(spec_ingest, "MOST_DOCUMENT_CHARS", 300):
            self.review("short")
            self.assertGreater(self.check("short")["missing"], left_out["missing"])


if __name__ == "__main__":
    unittest.main()
