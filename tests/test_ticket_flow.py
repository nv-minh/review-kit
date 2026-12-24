#!/usr/bin/env python3
"""From the ticket a PR names to the spec the review uses: Jira, Confluence, GitHub Issues and local spec folders."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import unittest
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from pipeline_support import FakeGitHub, FakeTwg, PipelineTestCase, comment, new_file, only_binaries

from core import cli, context_investigator, context_pack, findings_verifier, rk_common as rk, spec_ingest  # noqa: E402  (pipeline_support puts the repo on sys.path)
from core.doc_links import read_link  # noqa: E402

SITE = "acme.atlassian.net"
PAY_PATCH = "@@ -0,0 +1,2 @@\n+def pay(amount):\n+    return amount"


def ticket_url(key: str) -> str:
    return f"https://{SITE}/browse/{key}"


def page_url(page_id: int) -> str:
    return f"https://{SITE}/wiki/spaces/PAY/pages/{page_id}/x"


def limit_spec(usd: int) -> str:
    return f"## Acceptance Criteria\n\n- The system must reject any payment above {usd} USD.\n"


def listed(topic: str, count: int, *more: str) -> str:
    """A specification with `count` requirements on a topic, and then `more`."""
    rows = [f"{topic} step {n} keeps the order of the list" for n in range(1, count + 1)]
    return "## Specification\n\n" + "".join(f"- {row}\n" for row in [*rows, *more])


class TicketTestCase(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.gh, self.twg = FakeGitHub(), FakeTwg()
        self.limit()
        self.receipt: Dict[str, Any] = {}

    def limit(self, **discovery_limits: int) -> None:
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE}}, discovery_limits=discovery_limits)

    def review(
        self, *, title: str = "Limit payments", body: str = "", twg: bool = False, path: str = "svc/pay.py", patch: str = PAY_PATCH, said: Optional[Dict[str, Any]] = None, **kw: Any
    ) -> None:
        """Prepare the review of a pull request. `said` is what people wrote elsewhere: its `comments`, `reviews`, `commits` and `linked` issues."""
        url = self.gh.add_pr("acme/shop", 5, [{"filename": path, "patch": patch}], title=title, body=body, **(said or {}))
        kw.setdefault("profile", "acme")
        with self.gh.installed(), self.twg.installed() if twg else contextlib.nullcontext():
            self.receipt, _ = self.prepare(prs=[url], **kw)

    def contract(self) -> Dict[str, Any]:
        path = self.tmp / "run/spec-contract.json"
        return self.artifact(path.name) if path.is_file() else {"requirements": [], "documents": [], "unavailable_sources": []}

    def requirements(self) -> str:
        return " | ".join(r["statement"] for r in self.contract()["requirements"])

    def unread(self) -> Dict[str, str]:
        return {u["ref"]: u["reason"] for u in self.contract()["unavailable_sources"] if "from" not in u}

    def unread_around(self) -> Dict[str, str]:
        """What was not read either, but is no gap: the change itself does not link it."""
        return {u["ref"]: u["reason"] for u in self.contract()["unavailable_sources"] if "from" in u}

    def texts(self) -> Dict[str, str]:
        return {d["title"]: "\n".join(d["text"]) for d in self.contract()["documents"]}

    def own_documents(self) -> List[str]:
        return sorted(d["title"] for d in self.contract()["documents"] if "from" not in d)

    def warnings(self) -> List[str]:
        return self.receipt.get("warnings") or []

    def pending(self) -> int:
        return self.receipt["pending_mcp_handoffs"]["atlassian_mcp_calls"]

    def handoffs(self) -> List[Dict[str, Any]]:
        return self.artifact("investigation.json")["mcp_handoff_queries"]


class DocumentsOfTheChangeTests(TicketTestCase):
    """A pull request can bring documents itself. The lenses see their new lines in the diff."""

    BLOB = "https://github.com/acme/shop/blob"

    def bring(self, *files: Dict[str, Any], body: str = "", **kw: Any) -> None:
        url = self.gh.add_pr("acme/shop", 5, [{"filename": "svc/pay.py", "patch": PAY_PATCH}, *files], title="Limit payments", body=body)
        with self.gh.installed():
            self.prepare(prs=[url], profile="acme", **kw)

    def test_a_document_that_a_diff_cannot_show_is_named(self) -> None:
        names = ("docs/orders.docx", "docs/\u4ed5\u69d8.xlsx", "docs/flow.png", "testdata/orders.xlsx")
        rules = {"filename": "docs/rules.csv", "patch": "@@ -9,1 +9,1 @@\n-Mail,1\n+Mail,2"}
        self.bring(*({"filename": name, "status": "added"} for name in names), {"filename": "docs/old.pdf", "status": "removed"}, rules)
        why = "the pull request changes it, and a diff does not show what is in it; pass the file with `--doc`"
        self.assertEqual((self.unread(), self.unread_around()), ({}, {f"{self.BLOB}/{5:040d}/docs/{name}": why for name in ("orders.docx", "%E4%BB%95%E6%A7%98.xlsx")}))

    def test_a_document_belongs_to_the_pull_request_that_brings_it(self) -> None:
        prs = [self.gh.add_pr(f"acme/{repo}", n, [{"filename": f"docs/{repo}.docx", "status": "added"}], title="Limit payments") for n, repo in ((5, "shop"), (6, "api"))]
        with self.gh.installed():
            self.prepare(prs=prs, profile="acme")
        self.assertEqual(list(self.unread_around()), [f"https://github.com/acme/{repo}/blob/{n:040d}/docs/{repo}.docx" for n, repo in ((5, "shop"), (6, "api"))])

    def test_it_is_not_named_when_somebody_gives_the_file(self) -> None:
        self.bring({"filename": "docs/orders.csv", "status": "added"}, docs=[self.write("clone/docs/orders.csv", "Item,Required\nName,yes\n")])
        self.assertEqual(self.unread_around(), {})

    def test_what_a_new_line_of_code_links_is_named(self) -> None:
        sheet, note = "https://docs.google.com/spreadsheets/d/AbCdEfGh/edit", "https://www.notion.so/acme/Orders-1f"
        self.bring({"filename": "svc/orders.py", "patch": f"@@ -1,1 +1,1 @@\n-# {note}x\n+# {sheet} {note}"})
        self.assertEqual((self.unread(), sorted(self.unread_around())), ({}, [sheet, note]))

    def test_a_document_that_a_new_one_links_by_its_place_is_named(self) -> None:
        links = "See [rules](../rules.md), [mails](mails.md), [all](/README.md), [out](../../../x.md) and [code](../../svc/pay.py)"
        added = [{"filename": f"docs/pay/{name}.md", "status": "added", "patch": f"@@ -0,0 +1,1 @@\n+{text}"} for name, text in (("orders", links), ("mails", "One mail."))]
        self.bring(*added)
        self.assertEqual((self.unread(), list(self.unread_around())), ({}, [f"{self.BLOB}/{5:040d}/{name}" for name in ("docs/rules.md", "README.md")]))

    def test_a_link_to_a_new_document_of_the_change_is_no_gap(self) -> None:
        new, changed = f"{self.BLOB}/feature/docs/orders.md", f"{self.BLOB}/main/docs/rules.md"
        self.bring(
            {"filename": "docs/orders.md", "status": "added", "patch": "@@ -0,0 +1,1 @@\n+The order."}, {"filename": "docs/rules.md", "patch": "@@ -9,1 +9,1 @@\n-One.\n+Two."}, body=f"See {new} and {changed}",
        )
        self.assertEqual(list(self.unread()), [changed], "of a changed document the diff shows only some lines")


class JiraTicketTests(TicketTestCase):
    def test_the_ticket_named_in_the_title_is_the_spec(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        self.review(title="PAY-7 Limit payments", twg=True)
        self.assertIn("above 500 USD", self.requirements())
        self.assertIn("rk-biz", self.receipt["routing"]["active_lenses"])
        self.assertEqual((self.pending(), self.unread(), self.warnings()), (0, {}, []))

    def test_a_ticket_twg_cannot_return_is_reported(self) -> None:
        self.review(title="PAY-7 Limit payments", twg=True)
        self.assertEqual(self.unread(), {ticket_url("PAY-7"): "PAY-7 does not exist"}, "in the words of the row that stands for the ticket")
        self.assertTrue(any("PAY-7" in w for w in self.warnings()), self.warnings())

    def test_a_word_that_looks_like_a_key_does_not_lose_the_ticket(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        self.review(title="PAY-7 Limit payments made by GPT-4", twg=True)
        self.assertIn("above 500 USD", self.requirements())
        self.assertEqual(list(self.unread()), [ticket_url("GPT-4")])
        self.assertEqual([i["key"] for i in self.contract()["jira_context"]["primary_issues"]], ["PAY-7"])

    def test_a_screen_in_the_title_is_no_ticket_that_nobody_read(self) -> None:
        refused = "twg was refused (HTTP 403)"
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        for word in ("SCR-012", "API-12"):
            for name, body, error, gaps in (
                ("the description names the ticket", "For PAY-7", "", []),
                ("Jira knows no such ticket", "", "", []),
                ("nobody could ask Jira", "", refused, [ticket_url(word)]),
                ("nobody could ask, and the description names the ticket", "For PAY-7", refused, [ticket_url("PAY-7")]),
            ):
                with self.subTest(name, word=word):
                    self.twg.error = error
                    for old in (self.tmp / "run/specs").glob("*.json"):
                        old.unlink()
                    self.review(title=f"{word} Orders", body=body, twg=True)
                    self.assertEqual([ref for ref in self.unread() if "/browse/" in ref], gaps)
                    self.assertIn(error or f"{word} does not exist", {**self.unread(), **self.unread_around()}[ticket_url(word)], "it is listed all the same")

    def test_commits_for_the_ticket_are_not_foreign_when_the_title_names_a_screen(self) -> None:
        for title, foreign in (("SCR-012 Orders", 0), ("PAY-3 Orders", 5)):
            with self.subTest(title):
                self.review(title=title, body="For PAY-7", said={"commits": [f"PAY-7 part {n}" for n in range(5)]})
                self.assertEqual(self.artifact("slice.json")["prs"][0]["foreign_commit_count"], foreign)

    def test_partial_results_of_the_real_command_are_kept(self) -> None:
        for code, expected in ((0, {"data": [1]}), (3, {"data": [1]}), (1, None)):
            with self.subTest(exit_code=code):
                script = self.write("bin/twg", f"#!/bin/sh\necho '{{\"data\": [1]}}'\necho 'GPT-4: not found' >&2\nexit {code}\n")
                script.chmod(0o755)
                with only_binaries({"twg": str(script)}):
                    data, error = rk.twg_run_json(["jira", "workitem", "get", "PAY-7", "GPT-4"])
                self.assertEqual(data, expected)
                self.assertEqual("not found" in (error or ""), code != 0)

    def test_what_an_answer_says_about_its_missing_parts_is_an_error_too(self) -> None:
        for answer, said in (
            ({"data": [1]}, None),
            ({"data": [1], "resultInfo": {"partial": False, "skipped": [], "warnings": []}}, None),
            ({"data": [1], "resultInfo": {"partial": True}}, "twg returned partial results"),
            ({"data": {"results": [1], "resultInfo": {"skipped": [{"source": "google-drive", "reason": "not connected"}]}}}, "twg returned partial results: google-drive, not connected"),
            ({"data": [1], "meta": {"partial": True, "failures": [{"app": "confluence", "error": {"code": 504, "message": "timed out"}}]}}, "twg returned partial results: confluence, timed out"),
            ({"data": [1], "warnings": ["Old results may be missing"]}, "twg warns: Old results may be missing"),
        ):
            with self.subTest(answer):
                self.assertEqual(rk.read_twg_answer(0, json.dumps(answer)), (answer, said))
        for answer, said in (({"data": [1]}, ""), ({"data": [1], "skipped": ["google-drive"]}, ": google-drive")):
            self.assertEqual(rk.read_twg_answer(3, json.dumps(answer), "PAY-8 timed out"), (answer, f"twg returned partial results{said}: PAY-8 timed out"))

    def test_twg_is_asked_for_the_whole_answer_also_in_the_shell_of_an_agent(self) -> None:
        saved = self.write("answer.json", json.dumps({"data": ["from the file"]}))
        script = self.write("bin/twg", f"""#!/bin/sh
if [ -n "$TWG_AGENT_DEFAULTS" ]; then echo 'stdout: "{saved}"'; elif read -r line; then echo 'it asked'; else echo '{{"data": ["whole"]}}'; fi
""")
        script.chmod(0o755)
        for shell in ({}, {"TWG_AGENT_DEFAULTS": "1"}):
            with self.subTest(shell), mock.patch.dict(os.environ, shell), only_binaries({"twg": str(script)}):
                self.assertEqual(rk.twg_run_json(["jira"]), ({"data": ["whole"]}, None), "a summary is for a reader with little room, and nobody is there to answer a question")

    def test_a_long_answer_is_read_from_the_file_that_twg_names(self) -> None:
        """Versions before 1.4.3 print a summary whenever an agent runs them."""
        saved = self.write("an answer.json", json.dumps({"data": [1]}))
        summaries = [f"The output is too long.\nfiles:\n  {said}\n" for said in (f'stdout: "{saved}"', f"stdout: '{saved}'", f"stdout: {saved}", f"stdout={saved}")]
        for summary in summaries:
            with self.subTest(summary):
                self.assertEqual(rk.read_twg_answer(0, summary), ({"data": [1]}, None))
        saved.unlink()
        for said in (*summaries, "It is too long."):
            data, why = rk.read_twg_answer(0, said)
            self.assertEqual((data, str(why)[:29]), (None, "could not locate JSON payload"))
        self.assertEqual(rk.read_twg_answer(1, "Not logged\n in"), (None, "twg exited 1: Not logged in"))

    def test_the_reason_twg_gives_is_shown(self) -> None:
        self.twg.error = "twg exited 1: not logged in"
        self.review(title="PAY-7 Limit payments", twg=True)
        self.assertIn("not logged in", self.unread().get(ticket_url("PAY-7"), ""))
        self.assertTrue(any("not logged in" in w for w in self.warnings()), self.warnings())

    def test_without_twg_the_ticket_is_a_pending_handoff(self) -> None:
        self.review(title="PAY-7 Limit payments")
        self.assertEqual(self.pending(), 3, "the ticket, its comments, and the search for pages that name it")
        self.assertEqual([h["save_as"] for h in self.handoffs()][:2], [str(self.tmp / f"run/specs/twg-jira-PAY-7{part}.json") for part in ("", "-comments")])
        self.assertEqual(list(self.unread()), [ticket_url("PAY-7"), "pages about PAY-7"])

    def test_tickets_over_the_limit_are_reported(self) -> None:
        for n in range(1, 7):
            self.twg.add_issue(f"PAY-{n}", "Limit", limit_spec(n))
        self.limit(max_jira_issues=4)
        self.review(title="PAY-1 PAY-2 PAY-3 PAY-4 PAY-5 PAY-6 Limits", twg=True)
        self.assertEqual(list(self.unread()), [ticket_url("PAY-5"), ticket_url("PAY-6")])


class McpHandoffTests(TicketTestCase):
    """The flow in skills/rk-spec: save what the Atlassian MCP answers, run `rk investigate` again, then `rk spec`."""

    def save_and_compile(self, answers: Dict[str, Dict[str, Any]], *more: str) -> None:
        run = self.tmp / "run"
        for name, answer in answers.items():
            (run / "specs" / name).write_text(json.dumps(answer), encoding="utf-8")
        common = ["--slice", str(run / "slice.json"), "--profile", "acme"]
        with contextlib.redirect_stdout(io.StringIO()):
            context_investigator.main([*common, "--cache-dir", str(run / "specs"), "--out", str(run / "investigation.json")])
            spec_ingest.main([*common, "--investigation", str(run / "investigation.json"), "--out", str(run / "spec-contract.json"), *more])

    def test_a_saved_ticket_is_used(self) -> None:
        self.review(title="PAY-7 Limit payments")
        search = Path(self.handoffs()[2]["save_as"]).name
        ticket = {"key": "PAY-7", "fields": {"summary": "Limit", "description": limit_spec(500)}}
        self.save_and_compile({"twg-jira-PAY-7.json": {"issue": ticket, "comments": [{"author": "Kim", "body": "Not for refunds"}]}, search: {"results": []}})
        self.assertIn("above 500 USD", self.requirements())
        self.assertIn("Not for refunds", " ".join(self.texts().values()))
        self.assertEqual((self.handoffs(), self.unread()), ([], {}))

    def test_an_answer_that_did_not_help_is_not_asked_for_as_if_it_were_new(self) -> None:
        self.review(title="PAY-7 Limit payments")
        self.assertEqual([h.get("asked_before") for h in self.handoffs()], [None, None, None])
        self.save_and_compile({"twg-jira-PAY-7.json": {"errorMessages": ["Issue does not exist or you do not have permission to see it."]}})
        asked = {Path(h["save_as"]).name: h.get("asked_before") for h in self.handoffs()}
        self.assertEqual((asked.pop("twg-jira-PAY-7.json"), set(asked.values())), (True, {None}))

    def test_what_rk_prepare_was_given_stays_when_the_spec_is_compiled_again(self) -> None:
        document, folder = self.write("given.md", "# Limits\n\n- AC-1: one mail"), self.write("work/specs/PAY-7.md", "- AC-2: two mails").parent
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE}}, ssot={"local_spec_dirs": ["specs"]})
        self.review(title="PAY-7 Limit payments", docs=[document], workspace_root=folder.parent)
        titles = [d["title"] for d in self.contract()["documents"]]
        self.assertEqual(titles, ["given.md", "PAY-7.md"])
        for more in ([], ["--doc", str(document)]):
            with self.subTest(more):
                self.save_and_compile({}, "--discover-external", *more)
                self.assertEqual([d["title"] for d in self.contract()["documents"]], titles)

    def test_a_saved_linked_page_is_used(self) -> None:
        self.review(body=f"Spec: https://{SITE}/wiki/spaces/PAY/pages/123/Limits")
        self.assertEqual([h["save_as"] for h in self.handoffs()], [str(self.tmp / "run/specs/twg-confluence-123.json")])
        self.save_and_compile({"twg-confluence-123.json": {"id": "123", "title": "Limits", "body": limit_spec(500)}})
        self.assertIn("above 500 USD", self.requirements())
        self.assertEqual((self.handoffs(), self.unread()), ([], {}))

    def test_a_page_the_agent_found_by_searching_is_used(self) -> None:
        self.review(title="PAY-7 Limit payments")
        self.save_and_compile({"twg-confluence-456.json": {"id": "456", "title": "Limits", "body": limit_spec(500)}})
        self.assertIn("above 500 USD", self.requirements())

    def test_a_design_is_only_cut_when_another_document_links_it(self) -> None:
        design = "https://www.figma.com/design/AbCdEf1234567890AbCdEf/Shop?node-id=1-2"
        items = [{"label": f"Label {n}", "node": f"1:{n}", "type": "text", "required": True} for n in range(60)]
        saved = {"figma-items-pay.json": {"status": "ok", "screen": "Pay", "source": "figma://AbCdEf1234567890AbCdEf/1:2", "items": items}}

        def ticket(key: str, text: str, *linked: str) -> Dict[str, Any]:
            return {f"twg-jira-{key}.json": {"key": key, "fields": {"summary": "Pay", "description": text, "issuelinks": [{"outwardIssue": {"key": k}} for k in linked]}}}

        def page(page_id: str, text: str) -> Dict[str, Any]:
            return {f"twg-confluence-{page_id}.json": {"id": page_id, "title": "Pay", "body": text}}

        for name, documents, kept in (
            ("the ticket", ticket("PAY-7", design), 60),
            ("a page of the ticket", {**ticket("PAY-7", page_url(900)), **page("900", design)}, 60),
            ("another ticket and a page of this one", {**ticket("PAY-7", page_url(900), "PAY-8"), **ticket("PAY-8", design), **page("900", design)}, 60),
            ("another ticket", {**ticket("PAY-7", "Pay", "PAY-8"), **ticket("PAY-8", design)}, 45),
            ("a page of another ticket", {**ticket("PAY-7", "Pay", "PAY-8"), **ticket("PAY-8", page_url(100)), **page("100", design)}, 45),
        ):
            with self.subTest(name):
                for old in (self.tmp / "run/specs").glob("*.json"):
                    old.unlink()
                self.review(title="PAY-7 Limit payments")
                self.save_and_compile({**documents, **saved})
                self.assertEqual(len(self.contract()["requirements"]), kept)

    def test_a_saved_page_of_another_ticket_does_not_count_as_a_page_of_this_one(self) -> None:
        self.review(title="PAY-7 Limit payments")
        own = {"summary": "Limit", "description": page_url(900), "issuelinks": [{"outwardIssue": {"key": "PAY-8"}}]}
        self.save_and_compile({
            "twg-jira-PAY-7.json": {"key": "PAY-7", "fields": own},
            "twg-jira-PAY-8.json": {"key": "PAY-8", "fields": {"summary": "Mail", "description": page_url(100)}},
            **{f"twg-confluence-{n}.json": {"id": str(n), "title": f"Page {n}", "body": limit_spec(n)} for n in (100, 456, 900)},
        })
        pages = self.artifact("investigation.json")["confluence_pages"]
        self.assertEqual([p["page_id"] for p in pages], ["900", "456", "100"], "the page of the ticket, the page that the agent found, the page of the other ticket")
        self.assertTrue(all(p["fetched"] for p in pages))


class TooMuchToReadTests(TicketTestCase):
    """The page that describes the change reaches the lenses, however much there is to read around its ticket."""

    DESIGN = ("The preview shows the first 100 rows of `preview.csv`", "`full.csv` is only for the export job", "An upload may have up to 2 GB")

    def setUp(self) -> None:
        super().setUp()
        self.twg.add_issue(
            "PAY-7", "Preview", listed("Upload", 60) + f"\nDesign: {page_url(900)}\n",
            parent={"key": "PAY-1"}, issuelinks=[{"outwardIssue": {"key": key}} for key in ("PAY-8", "PAY-9")],
        )
        for key, topic, page in (("PAY-1", "Epic", 300), ("PAY-8", "Billing", 100), ("PAY-9", "Mail", 200)):
            self.twg.add_issue(key, topic, listed(topic, 40) + f"\nSee {page_url(page)}\n")
            self.twg.add_page(str(page), f"{topic} of last year", listed(f"Old {topic}", 80))
        self.twg.add_page("900", "Preview design", listed("Layout", 20, *self.DESIGN))

    def places(self) -> Dict[str, Dict[str, int]]:
        """How many requirements of each document are in the contract, and how many the lenses get."""
        lists = {"contract": self.contract()["requirements"], "pack": self.artifact("spec-pack.json")["requirements"]}
        return {name: dict(Counter((r.get("source_ref") or r.get("src")).split("#")[0] for r in rows)) for name, rows in lists.items()}

    def test_the_ticket_and_its_page_are_whole_and_the_documents_around_share_the_other_places(self) -> None:
        self.review(title="PAY-7 Preview", twg=True)
        places = self.places()
        self.assertEqual(places["pack"], places["contract"], "a lens gets all requirements that are kept")
        self.assertEqual((places["pack"].pop("jira:PAY-7"), places["pack"].pop("confluence:900"), sum(places["pack"].values())), (60, 23, 60 - 23))
        pack = {d["title"]: (d.get("requirements_kept"), d.get("requirements_stated")) for d in self.artifact("spec-pack.json")["documents"]}
        self.assertEqual((pack["Jira PAY-7: Preview"], pack["Preview design (900)"]), ((None, None), (None, None)))
        self.assertEqual(pack["Jira PAY-8: Billing"], (places["pack"]["jira:PAY-8"], 40), "and it sees what is missing")
        links = {s["title"]: s.get("url") for s in self.contract()["sources"]}
        self.assertEqual((links["Jira PAY-7: Preview"], links["Preview design (900)"]), (ticket_url("PAY-7"), page_url(900)))
        for line in self.DESIGN:
            self.assertIn(line.replace("`", ""), json.dumps(self.artifact("spec-pack.json")).replace("`", ""))
        self.assertEqual(self.warnings(), [], "that other tickets and old pages are cut is nothing to act on")
        cut = {s["title"]: (s["requirements_kept"], s["requirements_stated"]) for s in self.contract()["sources"] if "requirements_kept" in s}
        old_pages = {f"{topic} of last year ({page})": 80 for topic, page in (("Billing", 100), ("Mail", 200), ("Epic", 300))}
        self.assertEqual({title: stated for title, (_, stated) in cut.items()}, {"Jira PAY-1: Epic": 40, "Jira PAY-8: Billing": 40, "Jira PAY-9: Mail": 40, **old_pages})
        self.assertEqual(sum(kept for kept, _ in cut.values()), 60 - 23)

    def test_the_lenses_get_the_files_that_only_the_design_names(self) -> None:
        self.twg.add_page("300", "Epic of last year", "The report reads `report.csv`")
        self.review(title="PAY-7 Preview", twg=True)
        names = self.artifact("spec-pack.json")["names_not_in_diff"]
        self.assertEqual([(n["name"], n["kind"], n["src"].split("#")[0]) for n in names], [(name, "file", "confluence:900") for name in ("preview.csv", "full.csv")])
        self.assertIn("The preview shows the first 100 rows of `preview.csv`", names[0]["text"])

    def test_a_design_that_only_a_search_found_is_compared_too(self) -> None:
        """The ticket links no page. The design names the ticket, so the search for its key finds it."""
        self.twg.add_issue("PAY-7", "Preview", limit_spec(500))
        self.twg.found['"PAY-7"'] = [{"source": "confluence", "url": page_url(456), "title": "Export design", "snippet": "Preview, see PAY-7"}]
        self.twg.add_page("456", "Export design", "## Files\n\nThe preview tab reads `preview.csv`.\n\nThe preview file has at most 1,000 rows.\n")
        self.review(title="PAY-7 Preview", twg=True)
        self.assertEqual([(p["page_id"], p["relevance_score"]) for p in self.artifact("investigation.json")["confluence_pages"]], [("456", 55)])
        self.assertEqual(self.artifact("spec-pack.json")["names_not_in_diff"], [
            {"name": "preview.csv", "kind": "file", "text": "[Files] The preview tab reads `preview.csv`.", "src": "confluence:456#L5", "from": "background"},
        ])
        self.assertIn({"text": "[Files] The preview file has at most 1,000 rows.", "src": "confluence:456#L7", "from": "background"}, self.artifact("llm-pack.json")["spec"]["limits_in_prose"])

    def test_a_design_in_prose_is_a_spec_too(self) -> None:
        """It states no requirement, but the business lens has to compare the files that the change reads with it."""
        self.twg.add_issue("PAY-7", "Preview", f"Design: {page_url(900)}")
        prose = "The screen shows the orders of the day, and the newest one stands on top. " * 5
        for text, lens_runs in (("The screen is fast.", False), ("The preview screen reads `preview.csv`.", True), ("A customer told us 2 days ago.", False), (prose, True)):
            with self.subTest(text):
                self.twg.add_page("900", "Preview design", text)
                self.review(title="PAY-7 Preview", twg=True, ci_mode=True)
                self.assertEqual(self.contract()["requirements"], [])
                self.assertEqual(("rk-biz" in self.receipt["routing"]["active_lenses"], self.receipt["routing"]["tier"] == "quick"), (lens_runs, not lens_runs))
                self.assertEqual(self.artifact("review.json")["review_tier"], self.receipt["routing"]["tier"])

    def test_a_limit_reaches_the_lenses_when_its_requirement_does_not(self) -> None:
        criteria = "".join(f"- AC-{n}: Step {n} keeps the order of the list\n" for n in range(1, 101))
        self.twg.add_issue("PAY-7", "Preview", f"Design: {page_url(900)}")
        self.twg.add_page("900", "Preview design", f"## Specification\n\n{criteria}- The gateway stops a request after 25 seconds\n- An upload may have up to 2 GB\n")
        self.review(title="PAY-7 Preview", twg=True)
        self.assertEqual({r["id"][:3] for r in self.artifact("spec-pack.json")["requirements"]}, {"AC-"}, "criteria with an ID take all places")
        self.assertEqual([n["text"] for n in self.artifact("llm-pack.json")["spec"]["limits_in_prose"]], ["[Specification] An upload may have up to 2 GB", "[Specification] The gateway stops a request after 25 seconds"])

    def test_a_long_page_of_the_ticket_is_only_cut_when_the_places_run_out(self) -> None:
        self.twg.add_issue("PAY-7", "Preview", f"Design: {page_url(900)}")
        self.twg.add_page("900", "Preview design", listed("Layout", 57))
        self.review(title="PAY-7 Preview", twg=True)
        self.assertEqual(self.places(), {name: {"confluence:900": 57} for name in ("contract", "pack")})
        self.assertEqual(self.warnings(), ["no requirement was recognised in `Jira PAY-7: Preview` (parsed_empty): the lenses read the text, but the RTM has no row for it"])

    def test_of_an_epic_the_lines_that_are_about_the_change_stay(self) -> None:
        self.twg.add_issue("PAY-1", "Epic", listed("Epic", 40, "A pay link expires after its amount changes"))
        self.review(title="PAY-7 Preview", twg=True)
        self.assertLessEqual(self.places()["contract"]["jira:PAY-1"], 15)
        self.assertIn("A pay link expires after its amount changes", self.requirements())


class GitHubIssueTests(TicketTestCase):
    def test_an_issue_github_refuses_does_not_look_like_no_spec(self) -> None:
        self.gh.errors["/repos/acme/shop/issues/70"] = "Bad credentials (HTTP 401)"
        self.review(body="Fixes #70", ci_mode=True)
        self.assertIn("HTTP 401", self.unread().get("acme/shop#70", ""))
        self.assertTrue(any("acme/shop#70" in w and "HTTP 401" in w for w in self.warnings()), self.warnings())
        board = self.artifact("review.json")
        self.assertIn("acme/shop#70", board["scorecards"]["business_accuracy"]["summary"])
        self.assertIn("acme/shop#70", " ".join(board["verdict"]["human_must_check"]))
        self.assertIn("acme/shop#70", json.dumps(self.artifact("spec-pack.json")["unavailable_sources"]))

    def test_an_unread_issue_counts_once_in_the_ledger(self) -> None:
        self.gh.errors["/repos/acme/shop/issues/70"] = "Bad credentials (HTTP 401)"
        with mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "1"}):
            self.review(body="Fixes #70", audit_log=True, audit_dir=self.tmp / "audit")
        events = [json.loads(line) for f in (self.tmp / "audit").rglob("*.jsonl") for line in f.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([e["payload"]["spec_sources_unavailable"] for e in events if e["event_type"] == "prepare_completed"], [1])

    def test_an_issue_without_requirements_is_named(self) -> None:
        self.gh.add_issue("acme/shop", 70, "Crash", "It crashes when I click Pay.")
        self.review(body="Fixes #70", ci_mode=True)
        self.assertIn("acme/shop#70", " ".join(self.artifact("review.json")["verdict"]["human_must_check"]))
        self.assertTrue(any("acme/shop#70" in w for w in self.warnings()), self.warnings())
        for n in range(71, 75):
            self.gh.add_issue("acme/shop", n, f"Crash {n}", "It crashes when I click Pay.")
        self.review(body=" ".join(f"Fixes #{n}." for n in range(70, 75)), ci_mode=True)
        self.assertRegex(self.artifact("review.json")["scorecards"]["business_accuracy"]["summary"], r"#72: Crash 72, \+2\.")

    def test_criteria_pasted_into_the_pr_still_come_from_the_issue(self) -> None:
        self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(500))
        self.review(body="Fixes #70\n\n" + limit_spec(500))
        self.assertTrue(self.contract()["requirements"][0]["source_ref"].startswith("gh:acme/shop#70"))
        self.assertIn("rk-biz", self.receipt["routing"]["active_lenses"])

    def test_the_limit_per_document_is_not_shared_by_all_issues(self) -> None:
        for n in (70, 71):
            self.gh.add_issue("acme/shop", n, f"Part {n}", "## Requirements\n" + "".join(f"- Report {n}.{i} is sent by email\n" for i in range(40)))
        self.review(body="Fixes #70, fixes #71")
        self.assertEqual((len(self.contract()["requirements"]), self.warnings()), (80, []))

    def test_an_issue_that_is_only_mentioned_is_not_the_spec(self) -> None:
        self.gh.add_issue("acme/shop", 70, "Preview", listed("Preview", 100) + f"\nDesign: {page_url(900)}\n")
        self.gh.add_issue("acme/shop", 12, "Old billing work", listed("Billing", 60, "Reads `billing.csv`") + f"\nDesign: {page_url(100)}\n")
        for page, count in (("900", 5), ("100", 20)):
            self.twg.add_page(page, f"Page {page}", listed(f"Page {page}", count))

        def kept(body: str) -> Dict[str, int]:
            self.review(body=body, twg=True)
            return dict(Counter(r["source_ref"].split("#L")[0] for r in self.contract()["requirements"]))

        self.assertEqual(kept("Fixes #70. Same style as in #12."), {"gh:acme/shop#70": 80, "gh:acme/shop#12": 15, "confluence:900": 5, "confluence:100": 15})
        self.assertEqual(self.warnings(), ["`GitHub Issue acme/shop#70: Preview`: only 80 of its 100 requirements are kept (a ticket has at most 80)"])
        self.assertEqual(self.contract()["names_not_in_diff"], [])
        both = kept("See #70 and #12.")
        self.assertEqual((both["gh:acme/shop#12"] > 15, [n["name"] for n in self.contract()["names_not_in_diff"]]), (True, ["billing.csv"]), "without a closing word nobody can say which one is the spec")

    def test_examples_in_a_pr_template_are_not_looked_up(self) -> None:
        design = "https://www.figma.com/design/AbCdEf1234567890AbCdEf/Shop"
        self.gh.add_issue("acme/shop", 70, "Payment limit", f"<!-- Link the design, e.g. {design} -->\n" + limit_spec(500))
        self.review(body=f"<!-- Link the ticket: Fixes #1, PROJ-123 or {design} -->\nFixes #70", twg=True)
        self.assertEqual((self.unread(), self.warnings()), ({}, []))
        self.assertEqual([c for c in self.gh.calls if "/issues/1" in c], [])
        self.assertNotIn("PROJ", json.dumps(self.twg.calls))
        self.assertNotIn("Link the ticket", json.dumps(self.artifact("llm-pack.json")))

    def test_unread_comments_are_reported(self) -> None:
        self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(500))
        self.gh.errors["/repos/acme/shop/issues/70/comments"] = "API rate limit exceeded (HTTP 403)"
        self.review(body="Fixes #70")
        self.assertIn("above 500 USD", self.requirements())
        self.assertIn("HTTP 403", self.unread().get("acme/shop#70 comments", ""))

    def test_an_issue_that_does_not_exist_is_reported_only_when_the_pr_claims_to_close_it(self) -> None:
        self.review(body="Fixes #999")
        self.assertIn("acme/shop#999", self.unread())
        self.review(body="This is our #1 priority")
        self.assertEqual(self.warnings(), [])

    def test_issues_over_the_limit_are_reported(self) -> None:
        for n in range(71, 77):
            self.gh.add_issue("acme/shop", n, "Limit", limit_spec(n))
        self.limit(max_github_issues=4)
        self.review(body=" ".join(f"Fixes #{n}." for n in range(71, 77)))
        self.assertEqual(list(self.unread()), ["acme/shop#75", "acme/shop#76"])

    def test_all_that_people_with_access_said_is_read(self) -> None:
        said = [comment("lead", "MEMBER", f"Decision {n}.") for n in range(130)]
        others = [comment("stranger", "NONE", "Pay me"), comment("ci[bot]", "NONE", "Coverage 80%"), comment("pm", "NONE", "I also mean refunds")]
        self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(500), comments=[*said, *others])
        self.review(body="Fixes #70")
        (text,) = [text for title, text in self.texts().items() if "#70" in title]
        self.assertEqual([n for n in range(130) if f"Decision {n}." not in text], [])
        self.assertEqual(("Pay me" in text, "I also mean refunds" in text), (False, True), "whoever wrote the issue may explain it")
        self.assertEqual(self.contract()["sources"][0]["missing"], ["1 comment by people without access to the repository"])

    def test_issues_that_the_issue_names_are_read_too(self) -> None:
        link = "https://github.com/acme/shop/issues/13"
        self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(500) + f"\nPart of #12, replaces {link}. Our #1 wish.\n")
        self.gh.add_issue("acme/shop", 12, "Payments", "Every payment has a receipt.")
        self.gh.add_issue("acme/shop", 13, "Old limit", "The old limit was 100 USD.")
        self.review(body="Fixes #70")
        self.assertEqual([title.split(":")[0] for title in self.texts() if "Issue" in title], [f"GitHub Issue acme/shop#{n}" for n in (70, 13, 12)])
        self.assertEqual((self.unread(), self.unread_around(), self.warnings()), ({}, {}, []))
        self.limit(max_github_issues=1)
        self.review(body="Fixes #70")
        self.assertEqual(self.unread(), {"acme/shop#13": "over the limit max_github_issues=1"})
        self.assertEqual(self.unread_around(), {"acme/shop#12, acme/shop#1": "only mentioned, and over the limit max_github_issues=1"})

    def test_a_link_to_another_pull_request_is_not_a_missing_spec(self) -> None:
        self.gh.add_pr("acme/shop", 4, [])
        self.review(body="Follow-up of #4. Fixes #4")
        self.assertEqual((self.unread(), self.warnings()), ({}, []))

    def test_requirements_in_the_pr_body_do_not_replace_an_unread_issue(self) -> None:
        self.gh.errors["/repos/acme/shop/issues/70"] = "Bad credentials (HTTP 401)"
        self.review(body="Fixes #70\n\n## Requirements\n\n- The system must accept every payment amount.\n")
        self.assertNotIn("rk-biz", self.receipt["routing"]["active_lenses"])


class PullRequestTextTests(TicketTestCase):
    """The description and the comments of the pull request link documents, and people write rules there."""

    def test_every_comment_is_kept_whole(self) -> None:
        said = [comment("lead", "MEMBER", f"Rule {n}: " + "x" * 1500) for n in range(120)]
        others = [comment("stranger", "NONE", "Pay me"), comment("ci[bot]", "NONE", "Coverage 80%")]
        self.review(said={"comments": [*said, *others]})
        (pr,) = self.artifact("slice.json")["prs"]
        self.assertEqual(([c["body"] for c in pr["comments"]], pr["comments_left_out"]), ([c["body"] for c in said], 1))
        (pr,) = self.artifact("llm-pack.json")["prs"]
        self.assertEqual(len(pr["comments"]) + pr["comments_left_out"], 121)

    def test_what_github_does_not_show_is_named(self) -> None:
        parts = {
            "/repos/acme/shop/issues/5/comments": "comments", "/repos/acme/shop/pulls/5/comments": "review comments", "/repos/acme/shop/pulls/5/reviews": "reviews",
            "/repos/acme/shop/pulls/5/commits": "commit messages", "graphql": "linked issues",
        }
        for refused in (*([path] for path in parts), list(parts)):
            with self.subTest(refused):
                self.gh.errors = dict.fromkeys(refused, "API rate limit exceeded (HTTP 403)")
                self.review()
                self.assertEqual(self.unread(), {f"acme/shop#5 {parts[path]}": "gh: API rate limit exceeded (HTTP 403)" for path in refused})

    def test_what_only_a_commit_names_is_the_spec_when_nothing_else_names_one(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        self.gh.add_issue("acme/shop", 70, "Refund limit", limit_spec(900))
        self.review(said={"commits": [*(f"Step {n} (#{n})" for n in range(120)), "Reject large payments\n\nFor PAY-7.\nCloses #70"]}, twg=True)
        self.assertEqual(self.own_documents(), ["GitHub Issue acme/shop#70: Refund limit", "Jira PAY-7: Payment limit"])
        self.assertEqual((self.unread(), self.unread_around()), ({}, {}), "`(#45)` in a commit message is a pull request")

    def test_a_ticket_in_the_title_is_the_own_one_and_that_of_a_commit_is_around_it(self) -> None:
        for key in ("PAY-7", "PAY-8"):
            self.twg.add_issue(key, "Limit", limit_spec(int(key[-1])))
        self.review(title="PAY-7 Limit payments", said={"commits": ["PAY-8 Limit refunds"]}, twg=True)
        self.assertEqual((self.own_documents(), sorted(self.texts())), (["Jira PAY-7: Limit"], ["Jira PAY-7: Limit", "Jira PAY-8: Limit"]))
        self.assertEqual([s["title"] for s in self.contract()["sources"] if s.get("from") == "background"], ["Jira PAY-8: Limit"])

    def test_each_pull_request_has_its_own_ticket(self) -> None:
        urls = []
        for number, given in ((5, {"title": "PAY-7 Limit"}), (6, {"title": "Limit", "body": "For PAY-8."})):
            self.twg.add_issue(f"PAY-{number + 2}", "Limit", limit_spec(number))
            urls.append(self.gh.add_pr("acme/shop", number, [{"filename": "svc/pay.py", "patch": PAY_PATCH}], **given))  # type: ignore[arg-type]
        with self.gh.installed(), self.twg.installed():
            self.prepare(prs=urls, profile="acme")
        self.assertEqual(self.own_documents(), ["Jira PAY-7: Limit", "Jira PAY-8: Limit"])

    def test_an_issue_that_only_the_sidebar_links_is_the_spec(self) -> None:
        self.gh.add_issue("acme/plans", 70, "Payment limit", limit_spec(500))
        self.review(said={"linked": [("acme/plans", 70)]})
        self.assertEqual(self.own_documents(), ["GitHub Issue acme/plans#70: Payment limit"])

    def test_a_page_that_a_reviewer_names_is_read(self) -> None:
        for number in (900, 901):
            self.twg.add_page(str(number), f"Page {number}", limit_spec(number))
        self.review(said={"reviews": [comment("lead", "MEMBER", f"See {page_url(900)}"), comment("stranger", "NONE", page_url(901))]}, twg=True)
        self.assertEqual((self.own_documents(), self.unread()), (["Page 900 (900)"], {}))

    def test_every_ticket_of_a_long_list_is_read_or_named(self) -> None:
        self.limit(max_jira_issues=15)
        for n in range(1, 41):
            self.twg.add_issue(f"PAY-{n}", "Limit", f"Rule {n}.")
        self.review(body="\n".join(f"- PAY-{n}" for n in range(1, 41)), twg=True)
        self.assertEqual((len(self.texts()), len(self.unread())), (15, 25))

    def test_every_screen_and_operation_of_the_change_is_searched(self) -> None:
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE, "space_key": "PAY"}}, discovery_limits={"max_search_queries": 99})
        names = [name for n in range(100, 130) for name in (f"SCR-{n}", f"CreateOrder{n}")]
        self.review(path="api/orders.proto", patch=f"@@ -0,0 +1,{len(names)} @@" + "".join(f"\n+// {name}" if "-" in name else f"\n+rpc {name}(Order)" for name in names), twg=True)
        asked = " ".join(self.twg.query(call) for call in self.twg.calls)
        self.assertEqual([name for name in names if name not in asked], [])

    def test_a_ticket_names_its_screens_as_the_project_writes_them(self) -> None:
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE, "space_key": "PAY"}}, signals={"screen_id_patterns": [r"\bA-\d{2}\b"]})
        for sign, issue in (("ticket", ""), ("issue", "Fixes #70")):
            text = "The list A-12 and the mail A-18, not the old SCR-011"
            self.twg.add_issue("PAY-7", "Orders", "text" if issue else text)
            self.gh.add_issue("acme/shop", 70, "Orders", text)
            with self.subTest(sign):
                self.review(title="PAY-7 A-12 Orders", body=issue, twg=True)
                self.assertEqual(self.artifact("investigation.json")["pr_signals"]["screen_ids"], ["A-12", "A-18"])

    def test_what_the_pull_request_strikes_out_is_no_part_of_the_spec(self) -> None:
        """Many a template has lines that the author strikes out, because they do not apply."""
        old_design, design = (f"https://www.figma.com/design/Ab12Cd34Ef56/Shop?node-id=1-{n}" for n in (4, 5))
        self.limit(max_figma_nodes=1, max_confluence_pages=1)
        for number in (44, 45):
            self.twg.add_page(str(number), f"Page {number}", "text")
        body = f"- ~~Old list: {old_design}~~\n- List: {design}\n- ~~Old rules: {page_url(44)}~~\n- Rules: {page_url(45)}"
        self.review(body=body, twg=True)
        found = self.artifact("investigation.json")
        self.assertEqual([(t["normalized_node_id"], t["title"]) for t in found["figma_targets"]], [("1:5", "Shop: List")])
        self.assertEqual([p["page_id"] for p in found["confluence_pages"] if p["fetched"]], ["45"])
        self.assertEqual((list(self.unread()), list(self.unread_around())), ([design], [old_design, page_url(44)]))
        self.limit()
        self.review(body=body, twg=True)
        self.assertEqual([t["title"] for t in self.artifact("investigation.json")["figma_targets"]], ["Shop: List", "Shop: Old list"], "nobody loses it when there is room")

    def test_a_document_that_nothing_here_can_open_is_named(self) -> None:
        self.write_profile("plain")
        link = "https://www.notion.so/acme/Orders-1"
        for given in ({"body": f"Spec: {link}"}, {"said": {"comments": [comment("lead", "MEMBER", f"Spec: {link}")]}}):
            for profile in ("acme", "plain"):
                with self.subTest(given=list(given), profile=profile):
                    self.review(profile=profile, **given)  # type: ignore[arg-type]
                    self.assertEqual(list(self.unread()), [link])
        self.review(profile="plain", body="No link here.")
        self.assertFalse((self.tmp / "run/spec-contract.json").is_file(), "nothing was found, so there is nothing to say")

    def test_every_linked_page_is_read_or_named(self) -> None:
        for n in range(900, 960):
            self.twg.add_page(str(n), f"Page {n}", f"Rule {n}.")
        self.review(body="\n".join(page_url(n) for n in range(900, 960)), twg=True)
        self.assertEqual((len([t for t in self.texts() if t.startswith("Page")]), len(self.unread())), (30, 30))


class BoardTests(TicketTestCase):
    """What the page can tell a person about the documents: which ones the review is made of, and what nobody read."""

    PROSE = "When the buyer goes back to the list, the screen shows the last order again and keeps its filter. " * 4
    MET = {"req_id": "BIZ-01", "requirement": "The limit", "status": "MATCH", "source_ref": "jira:PAY-7#L3"}

    def board(self, *rows: Dict[str, Any], **output: Any) -> Dict[str, Any]:
        """The board after `rk-biz` reported these rows; without any, the lens did not run."""
        lens = {"schema": "review-kit.lens.v1", "lens": "rk-biz", "findings": [], "spec_coverage": list(rows), "data_sources": [], "input_limits": [], **output}
        return findings_verifier.verify_and_assemble(
            slice_data=self.artifact("slice.json"), probe_data=self.artifact("probe.json"), rules=rk.load_rules(profile="acme"),
            spec_data=self.contract(), lens_outputs=[lens] if rows or output else [],
        )

    def test_a_linked_document_that_nobody_read_is_the_first_thing_to_check(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        self.review(title="PAY-7 Limit payments", body=f"Design: {page_url(900)}", twg=True)
        board = self.board(self.MET, human_must_check=[f"Check {n}" for n in range(9)])
        self.assertEqual(board["scorecards"]["business_accuracy"]["status"], "PASS")
        self.assertEqual((board["verdict"]["status"], "1 tài liệu" in board["verdict"]["headline"]), ("APPROVE_WITH_NOTES", True), board["verdict"])
        self.assertIn(page_url(900), board["verdict"]["human_must_check"][0])
        self.twg.add_page("900", "Design", limit_spec(500))
        self.review(title="PAY-7 Limit payments", body=f"Design: {page_url(900)}", twg=True)
        self.assertEqual(self.board(self.MET)["verdict"]["status"], "LOOKS_GOOD")

    def test_a_document_in_prose_waits_for_the_comparison(self) -> None:
        self.twg.add_issue("PAY-7", "Order list", self.PROSE)
        self.review(title="PAY-7 Order list", body="It shows the orders.", twg=True)
        for board in (self.board(), self.board(human_must_check=[])):
            card = board["scorecards"]["business_accuracy"]
            self.assertEqual((card["status"], card["score"], "`rk-biz`" in card["summary"]), ("PENDING_AUDIT", None, True), card)
            self.assertEqual((card["spec_sources_count"], "1 tài liệu" in card["summary"]), (1, True), "the description is no document of its own")
            self.assertIn(card["summary"], board["verdict"]["human_must_check"])
        self.assertEqual(self.board(self.MET)["scorecards"]["business_accuracy"]["status"], "PASS")

    def test_every_document_is_there_with_its_title_and_state(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500) + f"\n[Order export]({page_url(901)}), [Old tool](https://tool.acme.io/orders)")
        self.twg.add_page("902", "Orders of PAY-7", "The bank sends a file.")
        self.twg.found["PAY-7"] = [{"source": "confluence", "url": page_url(n), "title": f"Orders of PAY-7, part {n}", "snippet": "PAY-7"} for n in (902, 903)]
        self.review(title="PAY-7 Limit payments", twg=True)
        rows = {row["title"]: (row["status"], row.get("from")) for row in self.board()["spec_sources"] if row["type"] != "pr_body"}
        self.assertEqual(rows, {
            "Jira PAY-7: Payment limit": ("parsed", None), "Orders of PAY-7 (902)": ("parsed_empty", "background"),
            "Order export": ("unavailable", None), "Orders of PAY-7, part 903": ("unavailable", "background"), "Old tool": ("unavailable", "background"),
            f"pages below {page_url(901)}": ("unavailable", "background"), f"pages below {page_url(903)}": ("unavailable", "background"),
        })

    def marked(self, *rows: Dict[str, Any], **output: Any) -> List[str]:
        """The documents that no result names, by the page and by the warning for the agent."""
        board = self.board(*rows, **output)
        titles = [s["title"] for s in board["spec_sources"] if s.get("not_named")]
        warned = [w for w in board.get("warnings") or [] if "Lens rk-biz: no result names" in w]
        self.assertEqual((len(warned), [title for title in titles if title not in warned[0]]), (min(len(titles), 1), []), "one warning names them all")
        return titles

    def test_a_document_that_no_result_names_is_marked(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500) + f"\n[Order export]({page_url(901)})")
        self.twg.add_page("901", "Order export", self.PROSE)
        self.twg.add_page("902", "Lunch", "The menu of PAY-7.")
        self.twg.found["PAY-7"] = [{"source": "confluence", "url": page_url(902), "title": "Lunch", "snippet": "PAY-7"}]
        self.review(title="PAY-7 Limit payments", twg=True)
        self.assertEqual(self.marked(self.MET), ["Order export (901)"], "the ticket is named by its requirement, and the page about lunch is not of the change")
        for source_ref, expected in (("confluence:901#L2", []), ("ORDER EXPORT, the first part", []), (page_url(901), []), ("at most 901 orders", ["Order export (901)"])):
            with self.subTest(source_ref):
                self.assertEqual(self.marked(self.MET, data_sources=[{"source": "orders", "status": "MATCH", "source_ref": source_ref}]), expected)
        (stated,) = self.contract()["requirements"]
        self.assertEqual((stated["id"], self.marked({"req_id": "BIZ-1", "status": "MATCH"})), ("BIZ-01", ["Order export (901)"]))
        self.assertEqual(self.marked(data_sources=[]), ["Jira PAY-7: Payment limit", "Order export (901)"])
        asked = [d["title"] for d in self.artifact("spec-pack.json")["documents"] if d.get("compare")]
        self.assertEqual(sorted(asked), ["Jira PAY-7: Payment limit", "Order export (901)"], "the lens can see before it writes what `rk verify` will ask for")
        aside = [{"why": "It is about the export.", "documents": ["Order export (901)"]}]
        self.assertEqual(self.marked(self.MET, not_about_this_change=aside), [], "that it is about something else is an answer")
        self.assertEqual(self.marked(), [], "the lens did not run")

    def test_a_title_names_a_document_only_where_documents_are_named(self) -> None:
        """A page called `Refund` is not meant by each text with that word, and two pages can have one title."""
        self.twg.add_issue("PAY-7", "Refund list", limit_spec(500) + "".join(f"\nSee {page_url(n)}" for n in (901, 902, 903)))
        for number, title in ((901, "Refund"), (902, "Rules"), (903, "Rules")):
            self.twg.add_page(str(number), title, f"{self.PROSE} Part {number}.")
        self.review(title="PAY-7 Refund list", twg=True)
        pages = ["Refund (901)", "Rules (902)", "Rules (903)"]
        self.assertEqual(self.marked(self.MET, data_sources=[{"source": "refund", "status": "MATCH", "note": "The rules of a refund."}]), pages)
        places = {
            "Refund, L3": pages[:1], "rules (902) L3": pages[1:2], "Rules(902)": pages[1:2], "the page (903)": pages[2:], "confluence:902#L3; Refund": pages[:2],
            "Rules L3": [], "Refunds": [], "Refund list!R5": [], "Order export, section Refund": [],
        }
        for place, named in places.items():
            with self.subTest(place):
                self.assertEqual(self.marked(self.MET, data_sources=[{"source": "orders", "status": "MATCH", "source_ref": place}]), [page for page in pages if page not in named])
        for documents, named in ((["refund", "Rules (902)"], pages[:2]), (["Rules"], []), (["All about a refund"], []), (["confluence:903"], pages[2:])):
            with self.subTest(documents):
                self.assertEqual(self.marked(self.MET, not_about_this_change=[{"why": "The mail.", "documents": documents}]), [page for page in pages if page not in named])

    def test_the_page_can_say_why_a_document_is_set_aside(self) -> None:
        self.twg.add_issue("PAY-7", "Refund list", limit_spec(500) + f"\nSee {page_url(901)} and {page_url(902)}")
        for number, title in ((901, "Refund mail"), (902, "Refund rules")):
            self.twg.add_page(str(number), title, self.PROSE)
        self.review(title="PAY-7 Refund list", twg=True)
        board = self.board(self.MET, not_about_this_change=[{"why": "It is about the mail.", "documents": ["Refund mail (901)"]}, {"documents": ["Refund rules (902)"]}])
        self.assertEqual({s["title"]: s["not_about"] for s in board["spec_sources"] if "not_about" in s}, {"Refund mail (901)": "It is about the mail.", "Refund rules (902)": "rk-biz không nêu lý do"})

    def test_what_the_ticket_asks_cannot_be_set_aside(self) -> None:
        """A page describes many screens, so `rk-biz` says which of them are about something else. A ticket describes this change."""
        criteria = "## Acceptance Criteria\n\n- AC1: The refund list shows at most 100 rows.\n- AC2: A buyer must not see the refunds of others.\n"
        self.twg.add_issue("PAY-7", "Refund list", f"{criteria}\nDesign: {page_url(901)}")
        self.twg.add_page("901", "Refunds", "## Requirements\n\n- REQ-5: The refund dialog must ask for a reason.\n")
        self.review(title="PAY-7 Refund list", twg=True)

        def rows(*written: Dict[str, Any], **output: Any) -> Tuple[Dict[str, Tuple[str, str]], str]:
            board = self.board({"req_id": "AC1", "status": "MATCH"}, *written, **output)
            return {r["req_id"]: (r["status"], r["note"]) for r in board["spec_coverage"][1:]}, board["verdict"]["status"]

        why = "It is about another screen."
        expected = {"AC2": ("UNVERIFIABLE", why), "REQ-5": ("OUT_OF_SCOPE", why)}, "APPROVE_WITH_NOTES"
        self.assertEqual(rows(not_about_this_change=[{"why": why, "requirements": ["AC2", "REQ-5"]}]), expected)
        self.assertEqual(rows(*({"req_id": req_id, "status": "OUT_OF_SCOPE", "note": why} for req_id in ("AC2", "REQ-5"))), expected, "also when the lens writes the row itself")
        board = self.board(not_about_this_change=[{"why": why, "requirements": ["AC1", "AC2", "REQ-5"]}])
        card = board["scorecards"]["business_accuracy"]
        self.assertEqual((board["verdict"]["status"], card["status"], card["score"], card["unverified_reqs"]), ("APPROVE_WITH_NOTES", "PENDING_AUDIT", None, 2))
        self.assertNotIn("chạy", card["summary"], "it did run")

    def test_a_ticket_that_is_set_aside_as_a_whole_is_an_open_point(self) -> None:
        self.twg.add_issue("PAY-7", "Refund list", self.PROSE)
        self.twg.add_page("901", "Refund mail", self.PROSE)
        self.review(title="PAY-7 Refund list", body=page_url(901), twg=True)

        def verdict(document: str) -> Dict[str, Any]:
            return self.board({"req_id": "BIZ-1", "status": "MATCH"}, not_about_this_change=[{"why": "It is about the mail.", "documents": [document]}])["verdict"]

        for name in ("Jira PAY-7: Refund list", "PAY-7"):
            with self.subTest(name):
                self.assertEqual((verdict(name)["status"], "`Jira PAY-7: Refund list`" in verdict(name)["headline"]), ("APPROVE_WITH_NOTES", True))
        self.assertEqual(verdict("Refund mail (901)")["status"], "LOOKS_GOOD")
        nothing_else = self.board(not_about_this_change=[{"why": "It is about the mail.", "documents": ["PAY-7"]}])["verdict"]["headline"]
        self.assertEqual(("`Jira PAY-7: Refund list`" in nothing_else, "chưa được đối chiếu" in nothing_else), (True, False), "said once")

    def test_the_fields_that_no_result_names_are_counted(self) -> None:
        """A workbook has hundreds of fields, so they do not get a row each. But who reads the page has to know that nobody compared them."""
        fields = "| Screen item | Table | Column | Required |\n|---|---|---|---|\n| Order | orders | order_id | yes |\n| Refund amount | refunds | amount_cents | yes |\n| Reason | refunds | reason | no |\n"
        self.twg.add_issue("PAY-7", "Refund list", limit_spec(500) + f"\nDesign: {page_url(901)}")
        self.twg.add_page("901", "Refund columns", f"## Mapping\n\n{fields}")
        self.twg.add_page("902", "Lunch", f"The menu of PAY-7.\n\n{fields.replace('Order', 'Soup')}")
        self.twg.found["PAY-7"] = [{"source": "confluence", "url": page_url(902), "title": "Lunch", "snippet": "PAY-7"}]
        self.review(title="PAY-7 Refund list", twg=True)
        first = self.contract()["field_mappings"][0]
        self.assertEqual((first["id"], first["screen_item"], first["source_ref"]), ("MAP-01", "Order", "confluence:901#L7"))

        def left(*checks: Dict[str, Any], **output: Any) -> List[Tuple[str, str, str]]:
            board = self.board(self.MET, field_mapping_checks=list(checks), **output)
            self.assertEqual(board["verdict"]["status"], "LOOKS_GOOD", "it is a note, and no open point")
            return [(r["screen_item"], r["status"], r["note"]) for r in board["field_mapping_checks"][len(checks):]]

        said = "{} trường của spec không có trong kết quả của rk-biz".format
        self.assertEqual(left(), [(said(3), "UNVERIFIABLE", "Refund amount, Order, Reason")], "the closest to the change first")
        for check in ({"field": "`order`"}, *({"field": "The number", "source_ref": f"confluence:901{line}"} for line in ("#L7", "#R7", "!R7")), {"field": "The number", "db_target": "orders.order_id"}, {"field": "order_id"}, {"field": "The number", "map_id": "MAP-1"}):
            with self.subTest(check):
                self.assertEqual(left({"status": "MATCH", **check}), [(said(2), "UNVERIFIABLE", "Refund amount, Reason")])
        self.assertEqual(left({"status": "MATCH", "field": "The number", "source_ref": "confluence:901#L70"})[0][0], said(3))
        self.assertEqual(left(not_about_this_change=[{"why": "The mail.", "documents": ["Refund columns (901)"]}]), [])
        self.assertEqual(len(self.board()["field_mapping_checks"]), 6, "without the lens each of them waits")

    def test_a_design_that_only_a_search_found_is_marked_too(self) -> None:
        self.twg.add_page("902", "Lunch", "The menu of PAY-7.")
        self.twg.add_page("903", "Preview", "`loadPreview` reads each `rowSource` with a `SampleReader`.")
        self.twg.found["PAY-7"] = [{"source": "confluence", "url": page_url(n), "title": title, "snippet": "PAY-7"} for n, title in ((902, "Lunch"), (903, "Preview"))]
        self.review(title="PAY-7 Preview", twg=True, path="svc/preview.py", patch="@@ -0,0 +1,3 @@\n+def loadPreview(): ...\n+rowSource = 1\n+class SampleReader: ...")
        self.assertEqual(self.marked(data_sources=[]), ["Preview (903)"], "it names the new code")

    def test_the_log_counts_only_the_gaps_in_the_spec_of_the_change(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500) + f"\nSee {page_url(901)} and https://tool.acme.io/orders")
        with mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "1"}):
            self.review(title="PAY-7 Limit payments", twg=True, ci_mode=True, audit_log=True, audit_dir=self.tmp / "audit")
        events = [json.loads(line)["payload"] for f in (self.tmp / "audit").rglob("*.jsonl") for line in f.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([e["spec_sources_unavailable"] for e in events], [1, 1])
        self.assertEqual([e["spec_sources_loaded"] for e in events if "spec_sources_loaded" in e], [1], "only the ticket was read")

    def test_an_old_copy_of_a_document_is_marked(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(400))
        self.twg.add_page("901", "Order export", limit_spec(300))
        for error in ("", "twg exited 1: not logged in"):
            self.twg.error = error
            self.gh.errors = {"/repos/acme/shop/issues/70": "Server Error (HTTP 502)"} if error else {}
            self.review(title="PAY-7 Limit payments", body=f"Fixes #70, see {page_url(901)}", twg=True)
        missing = {s["title"].split(":")[0]: " ".join(s.get("missing") or []) for s in self.board()["spec_sources"] if s["type"] != "pr_body"}
        self.assertEqual({title: ("earlier run" in said, reason in said) for (title, said), reason in zip(sorted(missing.items()), ("HTTP 502", "not logged in", "not logged in"))},
                         {"GitHub Issue acme/shop#70": (True, True), "Jira PAY-7": (True, True), "Order export (901)": (True, True)})


class SecondRunTests(TicketTestCase):
    """The README tells people to review a new push in the same run folder."""

    def test_an_edited_issue_is_read_again(self) -> None:
        for usd in (100, 500):
            self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(usd))
            self.review(body="Fixes #70")
        self.assertIn("above 500 USD", self.requirements())
        self.assertNotIn("above 100 USD", self.requirements())

    def test_edited_jira_and_confluence_texts_are_read_again(self) -> None:
        for usd in (100, 500):
            self.twg.add_issue("PAY-7", "Payment limit", limit_spec(usd))
            self.twg.add_page("123", "Refunds", f"## Requirements\n\n- Refunds above {usd} USD must be approved.\n")
            self.review(title="PAY-7 Limit payments", body=f"https://{SITE}/wiki/spaces/PAY/pages/123", twg=True)
        self.assertIn("payment above 500 USD", self.requirements())
        self.assertIn("Refunds above 500 USD", self.requirements())
        self.assertNotIn("100 USD", self.requirements())

    def test_the_earlier_copy_is_used_with_a_warning_when_it_cannot_be_read_again(self) -> None:
        self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(500))
        self.twg.add_issue("PAY-7", "Refund limit", "## Requirements\n\n- Refunds above 500 USD must be approved.\n")
        self.review(title="PAY-7 Limit payments", body="Fixes #70", twg=True)
        self.gh.errors["/repos/acme/shop/issues/70"] = "Server Error (HTTP 502)"
        self.twg.error = "twg exited 1: not logged in"
        self.review(title="PAY-7 Limit payments", body="Fixes #70", twg=True)
        self.assertIn("payment above 500 USD", self.requirements())
        self.assertIn("Refunds above 500 USD", self.requirements())
        for name, reason in (("acme/shop#70", "HTTP 502"), ("PAY-7", "not logged in")):
            self.assertTrue(any(name in w and reason in w and "earlier" in w for w in self.warnings()), self.warnings())


    def test_what_the_first_run_was_given_is_not_forgotten(self) -> None:
        first, other = self.write("first.md", "- AC-1: one mail"), self.write("other.md", "- AC-2: two mails")
        folder = self.write("work/specs/PAY-7.md", "- AC-3: three mails").parent.parent
        self.write_profile("acme", ssot={"local_spec_dirs": ["specs"]})
        title = "PAY-7 Limit payments"
        self.review(title=title, docs=[first], workspace_root=folder)
        for given, documents in (([], ["first.md", "PAY-7.md"]), ([other], ["other.md", "PAY-7.md"]), ([], ["other.md", "PAY-7.md"])):
            with self.subTest(given):
                self.review(title=title, docs=given)
                self.assertEqual([d["title"] for d in self.contract()["documents"]], documents)
        with self.gh.installed():
            self.prepare(prs=[self.gh.add_pr("acme/shop", 6, [{"filename": "a.py", "patch": PAY_PATCH}], title=title)], profile="acme")
        self.assertEqual(self.artifact("slice.json")["given"], {}, "another pull request in the same folder")
        diff = self.write("change.diff", "--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,1 @@\n+a = 1\n")
        for given, kept in (([first], 1), ([], 0)):
            self.prepare(local_diff=diff, profile="acme", docs=given)
            self.assertEqual(len(self.artifact("slice.json")["given"].get("docs", [])), kept, "nobody knows whether two files with a diff are about the same change")


class StepAgainTests(TicketTestCase):
    """An agent runs one step again and does not name what the steps before it wrote."""

    def setUp(self) -> None:
        super().setUp()
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE}}, ssot={"local_spec_dirs": ["specs"]})
        self.twg.add_issue("PAY-7", "Limit", "- AC-1: one mail")
        folder = self.write("work/specs/PAY-7.md", "- AC-2: two mails").parent.parent
        self.review(title="PAY-7 Limit payments", twg=True, docs=[self.write("given.md", "- AC-3: three mails")], workspace_root=folder)

    def again(self, step: Any, out: str, *more: str) -> Dict[str, Any]:
        run = self.tmp / "run"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            step.main(["--slice", str(run / "slice.json"), "--profile", "acme", "--out", str(run / out), *more])
        return self.artifact(out)

    def test_no_document_is_lost(self) -> None:
        documents = ["given.md", "PAY-7.md", "Jira PAY-7: Limit"]
        self.assertEqual([d["title"] for d in self.again(spec_ingest, "spec-contract.json")["documents"]], documents)
        pack = self.again(context_pack, "llm-pack.json")
        self.assertEqual((sorted(d["title"] for d in self.artifact("spec-pack.json")["documents"]), "rk-biz" in pack["routing"]["active_lenses"]), (sorted(documents), True))
        board = self.again(findings_verifier, "review.json", "--probe", str(self.tmp / "run/probe.json"), "--no-audit-log")
        self.assertEqual(board["scorecards"]["business_accuracy"]["status"], "PENDING_AUDIT")

    def test_what_is_named_comes_first(self) -> None:
        other = self.write("other/specs/PAY-7.md", f"See {page_url(3)}").parent.parent
        with self.twg.installed():
            found = self.again(context_investigator, "investigation.json", f"--workspace={other}")["confluence_pages"]
        self.assertEqual([page["page_id"] for page in found], ["3"])
        empty = {**self.contract(), "requirements": [], "documents": [], "sources": []}
        named = str(self.write("named.json", json.dumps(empty)))
        self.again(context_pack, "llm-pack.json", "--spec", named)
        self.assertNotIn("documents", self.artifact("spec-pack.json"))
        old = {**self.artifact("investigation.json"), "unavailable_sources": [{"type": "confluence", "ref": page_url(1), "reason": "old"}]}
        self.write("run/investigation.json", json.dumps(old))
        for how, is_old in (([], True), (["--investigate"], False), (["--fetch-atlassian"], False)):
            with self.subTest(how), self.twg.installed():
                rows = self.again(spec_ingest, "spec-contract.json", *how)["unavailable_sources"]
                self.assertEqual(page_url(1) in [row["ref"] for row in rows], is_old)

    def test_every_step_knows_the_folders_that_the_first_one_was_given(self) -> None:
        """A lens reads the code there. Without the folder of the clone, it would check the change against nothing but the diff."""
        schema = "type Query {\n  shop: Shop\n}\n"
        repo = self.make_repo("my-clone", {"api/schema.graphqls": schema})
        self.git(repo, "remote", "add", "origin", "https://github.com/acme/shop.git")
        self.git(repo, "checkout", "-q", "-b", "orders")
        self.commit(repo, {"api/schema.graphqls": schema.replace("}", "  listOrders(first: Int): [Order!]!\n}")}, "PAY-7 Orders")
        self.make_repo("work/web", {"src/orders.ts": "listOrders()\n"})
        self.write_profile("acme", repos=[{"name": "shop"}, {"name": "web"}], consumer_map={"graphql": ["web"]})
        self.prepare("local", git_range="main..HEAD", repo_path=repo, workspace_root=self.tmp / "work", profile="acme", sca="off")
        run = self.tmp / "local"

        def said() -> Dict[str, Any]:
            probe, pack = (json.loads((run / name).read_text(encoding="utf-8")) for name in ("probe.json", "llm-pack.json"))
            return {"clones": pack["clones"], **{key: probe[key] for key in ("cross_repo_consumers", "consumers_not_searched")}}

        first = said()
        self.assertEqual(([Path(clone["path"]).name for clone in first["clones"]], first["cross_repo_consumers"][0]["symbol"]), (["my-clone", "web"], "listOrders"))
        for command in (["probe", str(run / "slice.json")], ["pack", "--slice", str(run / "slice.json"), "--probe", str(run / "probe.json")]):
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main([*command, "--profile", "acme", "--out", str(run / {"probe": "probe.json", "pack": "llm-pack.json"}[command[0]])]), 0)
        self.assertEqual(said(), first)
        shutil.rmtree(repo)
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main([*command, "--profile", "acme", "--out", str(run / "llm-pack.json")])
        self.assertEqual([clone["repo"] for clone in said()["clones"]], ["web"], "nobody can read what is no longer there")

    def test_only_the_files_of_one_run_belong_together(self) -> None:
        by_hand = {key: value for key, value in self.artifact("slice.json").items() if key != "given"}
        self.write("run/slice.json", json.dumps(by_hand))
        self.assertNotIn("spec", self.again(context_pack, "llm-pack.json"))


class FigmaTests(PipelineTestCase):
    """The design a PR links to is read through Figma's REST API with a token, or by the agent through the MCP."""

    URL = "https://www.figma.com/design/AbCdEf1234567890AbCdEf/Shop?node-id=1-2"

    def investigate(self, label: Any, *, token: str = "t", **kw: Any) -> Dict[str, Any]:
        """`label` is the text on the button in the design, or None when Figma refuses the request."""

        def fetch(endpoint: str, _token: str) -> Any:
            if label is None:
                return None, "Figma REST HTTP 403"
            button = {"id": "1:2", "type": "TEXT", "name": "cta", "characters": label}
            return {"nodes": {"1:2": {"document": button}}} if "/nodes" in endpoint else {}, None

        return context_investigator.investigate_context(
            slice_data=None, rules=rk.load_rules(profile="default"), explicit_figma_urls=[self.URL],
            cache_dir=self.tmp / "specs", figma_fetcher=fetch, figma_token=token, **kw,
        )

    def labels(self, inv: Dict[str, Any]) -> List[str]:
        path = inv["figma_targets"][0]["items_json_path"]
        return [i["label"] for i in json.loads(Path(path).read_text(encoding="utf-8"))["items"]] if path else []

    def stale(self, inv: Dict[str, Any]) -> List[str]:
        return [e["target"] for e in inv["discovery_log"] if e.get("status") == "stale"]

    def test_an_edited_design_is_read_again(self) -> None:
        self.investigate("Pay now")
        self.write("specs/figma-items-AbCdEf1234567890AbCdEf_1_2-1_20.json", json.dumps({"status": "ok", "items": [{"label": "Pay now"}]}))
        inv = self.investigate("Buy now", refresh=True)
        self.assertEqual((self.labels(inv), self.stale(inv)), (["Buy now"], []))
        self.assertEqual([Path(name).name for name in inv["figma_targets"][0]["saved_files"]], ["figma-items-AbCdEf1234567890AbCdEf_1_2.json"], "a part of it that an agent had saved is old too")

    def test_the_earlier_copy_is_used_and_marked_when_figma_refuses(self) -> None:
        self.investigate("Pay now")
        inv = self.investigate(None, refresh=True)
        self.assertEqual((self.labels(inv), self.stale(inv)), (["Pay now"], [self.URL]))

    def test_a_file_the_user_wrote_wins(self) -> None:
        items = {"status": "ok", "source": "figma://AbCdEf1234567890AbCdEf/1:2", "items": [{"label": "Checkout"}], "states": []}
        self.write("specs/figma-items-checkout.json", json.dumps(items))
        inv = self.investigate("Buy now", refresh=True)
        self.assertEqual((self.labels(inv), self.stale(inv)), (["Checkout"], []))


class LocalReviewTests(TicketTestCase):
    def test_tickets_named_in_commits_are_reported_as_not_read(self) -> None:
        repo = self.make_repo("shop", {"a.py": "A = 1\n"})
        self.git(repo, "remote", "add", "origin", "https://github.com/acme/shop.git")
        self.git(repo, "checkout", "-q", "-b", "limit")
        self.commit(repo, {"a.py": "A = 2\n"}, "feat: limit payments, fixes #70 (#45)")
        with self.gh.installed():
            self.receipt, _ = self.prepare(git_range="main..HEAD", repo_path=repo, profile="acme", sca="off")
        self.assertEqual(self.gh.calls, [])
        self.assertEqual(list(self.unread()), ["acme/shop#70"])
        self.assertTrue(any("acme/shop#70" in w for w in self.warnings()), self.warnings())

    def test_every_commit_is_looked_at_to_its_end(self) -> None:
        repo = self.make_repo("shop", {"a.py": "A = 0\n"})
        self.git(repo, "checkout", "-q", "-b", "limit")
        for n in range(1, 12):
            self.git(repo, "commit", "-q", "--allow-empty", "-m", f"Step {n}" + ("\n\nFor PAY-7." if n == 1 else ""))
        self.commit(repo, {"a.py": "A = 1\n"}, "Step 12")
        self.receipt, _ = self.prepare(git_range="main..HEAD", repo_path=repo, profile="acme", sca="off")
        self.assertEqual(list(self.unread()), [ticket_url("PAY-7")])
        (pr,) = self.artifact("llm-pack.json")["prs"]
        body = pr["body"] if isinstance(pr["body"], list) else pr["body"].split("\n")
        self.assertEqual((body[0], body[-1], len(body), pr["commit_count"]), ("- Step 12", "- and 2 more", 11, 12))

    def test_the_review_of_a_branch_is_not_about_the_one_that_is_checked_out(self) -> None:
        repo = self.make_repo("shop", {"a.py": "A = 0\n"})
        self.git(repo, "checkout", "-q", "-b", "feature/PAY-7-limit")
        self.commit(repo, {"a.py": "A = 1\n"}, "Limit payments")
        head = self.git(repo, "rev-parse", "HEAD").strip()
        self.git(repo, "checkout", "-q", "-b", "feature/PAY-9-refunds", "main")
        clone = {"repo": "shop", "path": str(repo.resolve()), "pr": "shop#local"}
        self.prepare(git_range="main..feature/PAY-7-limit", repo_path=repo, profile="acme", sca="off")
        self.assertEqual(self.artifact("slice.json")["prs"][0]["jira_keys"], ["PAY-7"])
        self.assertEqual(self.artifact("llm-pack.json")["clones"], [{**clone, "commit": head}])
        (repo / "a.py").write_text("A = 2\n", encoding="utf-8")
        self.prepare(git_range="main", repo_path=repo, profile="acme", sca="off")
        self.assertEqual(self.artifact("llm-pack.json")["clones"], [clone], "no commit has this change, so a lens reads the files")

    def test_nobody_guesses_which_branch_a_commit_is_about(self) -> None:
        repo = self.make_repo("shop", {"a.py": "A = 0\n"})
        self.git(repo, "checkout", "-q", "-b", "feature/PAY-7-limit")
        self.commit(repo, {"a.py": "A = 1\n"}, "Limit payments")
        self.git(repo, "checkout", "-q", "--detach")
        for n in range(1, 6):
            self.receipt, _ = self.prepare(git_range="main..HEAD", repo_path=repo, profile="acme", sca="off")
            said = [w for w in self.warnings() if "branches" in w]
            if n == 1:
                self.assertEqual((said, list(self.unread())), ([], [ticket_url("PAY-7")]))
            else:
                names = {2: "`backup/PAY-1`, `feature/PAY-7-limit`", 5: "`backup/PAY-1`, `backup/PAY-2`, `backup/PAY-3`, `backup/PAY-4`, +1"}
                self.assertEqual((len(said), list(self.unread())), (1, []))
                self.assertIn(names.get(n, ""), said[0])
                self.assertIn("--git-range", said[0])
            self.git(repo, "branch", f"backup/PAY-{n}")

    def test_a_commit_that_only_the_other_branch_has_is_not_part_of_the_change(self) -> None:
        repo = self.make_repo("shop", {"a.py": "A = 0\n"})
        self.git(repo, "checkout", "-q", "-b", "limit")
        self.commit(repo, {"a.py": "A = 1\n"}, "PAY-7 Limit payments")
        self.git(repo, "checkout", "-q", "main")
        self.commit(repo, {"b.py": "B = 1\n"}, "PAY-9 Refunds")
        self.git(repo, "checkout", "-q", "limit")
        for git_range in ("main...HEAD", "main..HEAD", "main...", "HEAD~1"):
            with self.subTest(git_range):
                self.prepare(git_range=git_range, repo_path=repo, profile="acme", sca="off")
                self.assertEqual(self.artifact("slice.json")["prs"][0]["jira_keys"], ["PAY-7"])


class LocalSpecFolderTests(TicketTestCase):
    def test_a_spec_file_named_after_the_ticket_is_used(self) -> None:
        self.write_profile("files", ssot={"local_spec_dirs": ["docs/specs"]})
        self.write("docs/specs/PAY-7-limit.md", "# Limit\n\n" + limit_spec(500))
        self.write("docs/specs/PAY-70-other.md", "# Other\n\n" + limit_spec(900))
        self.review(title="PAY-7 Limit payments", profile="files", workspace_root=self.tmp)
        self.assertIn("above 500 USD", self.requirements())
        self.assertNotIn("above 900 USD", self.requirements())

    def test_what_a_spec_file_links_is_read_though_nobody_gave_a_file(self) -> None:
        self.write_profile("files", ssot={"local_spec_dirs": ["docs/specs"]}, trackers={"atlassian": {"enabled": True, "site": SITE}})
        self.write("docs/specs/PAY-7-limit.md", f"# Limit\n\nSee {page_url(123)}")
        self.twg.add_page("123", "Limits", limit_spec(500))
        self.review(title="PAY-7 Limit payments", profile="files", workspace_root=self.tmp, twg=True)
        self.assertIn("above 500 USD", self.requirements())

    def test_links_listed_for_another_ticket_are_ignored(self) -> None:
        self.write_profile("files", ssot={"external_sources": "docs/sources.md"}, trackers={"atlassian": {"enabled": True, "site": SITE}})
        self.write("docs/sources.md", f"## PAY-70 Refunds\n\n- https://{SITE}/wiki/spaces/PAY/pages/123\n")
        self.twg.add_page("123", "Refunds", limit_spec(900))
        self.review(title="PAY-7 Limit payments", profile="files", workspace_root=self.tmp, twg=True)
        self.assertEqual(self.requirements(), "")


class SpecCommandTests(TicketTestCase):
    """`rk spec` on its own, without `rk prepare`."""

    def spec(self, *args: str, has_twg: bool = True) -> str:
        self.write("run/keep", "")
        with contextlib.redirect_stderr(io.StringIO()) as stderr, self.twg.installed() if has_twg else only_binaries({}):
            code = spec_ingest.main(["--profile", "acme", "--out", str(self.tmp / "run/spec-contract.json"), *args])
        self.assertEqual(code, 0)
        return stderr.getvalue()

    def test_every_ticket_that_could_not_be_fetched_is_named(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        keys = [f"--jira-key=PAY-{n}" for n in range(3, 10)]
        self.spec("--fetch-atlassian", *keys)
        self.assertIn("above 500 USD", self.requirements())
        self.assertEqual(list(self.unread()), [ticket_url(f"PAY-{n}") for n in (3, 4, 5, 6, 8, 9)])
        self.twg.error = "twg exited 77: not logged in"
        self.spec("--fetch-atlassian", *keys)
        self.assertEqual(list(self.unread()), [ticket_url(f"PAY-{n}") for n in range(3, 10)])

    def test_a_ticket_or_a_page_that_nobody_can_read_does_not_stop_the_command(self) -> None:
        deep: Dict[str, Any] = {"type": "text", "text": "x"}
        for _ in range(3000):
            deep = {"type": "blockquote", "content": [deep]}
        for key in ("PAY-7", "PAY-8"):
            self.twg.add_issue(key, "Limit", "One mail")
        for n in (901, 902, 903):
            self.twg.add_page(str(n), f"Page {n}", "Once a day.")
        odd = {"PAY-7": {"data": [{"key": "PAY-7", "fields": {"summary": "Limit", "description": deep}}, self.twg.issues["PAY-8"]]}, "901": {"data": {"id": "901", "title": "Page 901", "body": {"atlas_doc_format": {"value": deep}}}}, "902": {"data": [[deep] * 2]}}
        real = self.twg.run
        self.twg.run = lambda args, **more: next(((answer, None) for name, answer in odd.items() if name in args and "comments" not in args), None) or real(args, **more)  # type: ignore[method-assign]
        self.spec("--fetch-atlassian", "--jira-key=PAY-7", "--jira-key=PAY-8", *(f"--confluence-id={n}" for n in (901, 902, 903)))
        self.assertEqual([d["title"] for d in self.contract()["documents"]], ["Jira PAY-8: Limit", "Page 903 (903)"])
        self.assertEqual({name.rpartition("/")[2]: "RecursionError" in why for name, why in self.unread().items()}, {"PAY-7": True, "901": True, "902": True})

    def test_a_page_of_another_site_is_not_the_page_with_its_number_here(self) -> None:
        self.twg.add_page("901", "Checkout", "The name is needed.")
        other = "https://other.atlassian.net/wiki/spaces/PAY/pages/901/Fax"
        self.spec("--fetch-atlassian", "--doc", str(self.write("notes.md", f"# Notes\n\nSee {other}")))
        self.assertEqual(([d["title"] for d in self.contract()["documents"]], list(self.unread())), (["notes.md"], [other]))

    def test_what_somebody_asked_for_is_named_when_nobody_looks_it_up(self) -> None:
        for how in ((), ("--fetch-atlassian",), ("--investigate",)):
            with self.subTest(how):
                self.spec(*how, "--jira-key=PAY-7", "--confluence-id=901", "--confluence-id=orders", has_twg=False)
                rows = [read_link(name).key or name for name in self.unread() if not name.startswith("pages about")]
                self.assertEqual(sorted(rows), ["901", "PAY-7", "orders"] if "--investigate" not in how else ["confluence:901", "jira:PAY-7", "orders"])
        ticket = self.write("ticket.json", json.dumps({"key": "PAY-7", "summary": "Limit", "description": "One mail", "comments": []}))
        self.spec("--jira-key=PAY-7", "--doc", str(ticket), has_twg=False)
        self.assertEqual(self.unread(), {}, "somebody gave it")

    def test_the_files_of_a_ticket_that_somebody_asked_for_are_read(self) -> None:
        self.write_profile("acme", ssot={"local_spec_dirs": ["specs"]})
        self.write("work/specs/PAY-7.md", "- AC-2: two mails")
        self.spec("--jira-key=PAY-7", "--discover-external", f"--workspace={self.tmp / 'work'}", has_twg=False)
        self.assertEqual([(d["title"], d.get("from")) for d in self.contract()["documents"]], [("PAY-7.md", None)])

    def test_a_page_and_a_ticket_are_asked_for_in_the_same_way_as_by_prepare(self) -> None:
        self.twg.add_page("901", "Checkout", "The name is needed.", html='<p>The name is <span data-type="status">OPTIONAL</span></p>')
        self.twg.comments["901"] = [{"author": {"displayName": "Ann"}, "body": {"value": "Since May"}}]
        self.spec("--fetch-atlassian", "--jira-key=PAY-7", "--confluence-id=901")
        self.assertIn("PAY-7 does not exist", self.unread()[ticket_url("PAY-7")])
        (document,) = self.contract()["documents"]
        self.assertEqual([line.split(" ", 1)[1] for line in document["text"]], ["# Checkout", "The name is OPTIONAL", "## Comments", "- [Ann] Since May"])
        self.twg.formats = ["md"]
        self.spec("--fetch-atlassian", "--confluence-id=901")
        self.assertEqual(self.contract()["sources"][0]["missing"], ["what Markdown has no form for, such as status marks and macros"])

    def test_a_key_may_be_typed_in_small_letters(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        for how in ("--fetch-atlassian", "--investigate"):
            with self.subTest(how):
                self.spec(how, "--jira-key= pay-7")
                self.assertEqual(([d["title"] for d in self.contract()["documents"]], self.unread()), (["Jira PAY-7: Payment limit"], {}))

    def test_what_was_fetched_is_there_when_nobody_can_fetch_it_again(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", limit_spec(500))
        self.twg.add_page("901", "Checkout", "The name is needed.")
        asked = ("--jira-key=PAY-7", "--confluence-id=901")
        self.spec("--fetch-atlassian", *asked)
        self.spec("--investigate", *asked, has_twg=False)
        self.assertEqual([d["title"] for d in self.contract()["documents"]], ["Jira PAY-7: Payment limit", "Checkout (901)"])

    def test_comments_that_nobody_could_read_are_said_once(self) -> None:
        for n in (901, 902):
            self.twg.add_page(str(n), f"Page {n}", "Once a day.")
        self.twg.comments_error = "unknown command"
        missed = {"comments on Page 901, Page 902": "nobody read them: twg exited 2: unknown command"}
        for how in ("--fetch-atlassian", "--investigate"):  # the second one uses the copies of the first
            self.spec(how, "--confluence-id=901", "--confluence-id=902")
            self.assertEqual((self.unread(), self.unread_around()), ({}, missed))

    def test_what_the_answer_says_about_the_rest_of_a_ticket_is_kept(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "One mail")
        self.twg.left_out["PAY-7"] = {"warnings": ["only the first 50 comments"]}
        self.spec("--fetch-atlassian", "--jira-key=PAY-7", "--jira-key=PAY-8")
        self.assertNotIn("missing", self.contract()["sources"][0], "it may be about the other ticket, which has a row of its own")
        for how in ("--fetch-atlassian", "--investigate"):
            self.spec(how, "--jira-key=PAY-7")
            self.assertEqual(self.contract()["sources"][0].get("missing"), ["twg warns: only the first 50 comments"], how)

    def test_the_texts_are_in_the_contract_without_a_folder_for_copies(self) -> None:
        self.twg.add_issue("PAY-7", "Payment limit", f"See {page_url(123)}. " + limit_spec(500))
        self.twg.add_page("123", "Limits", "Every payment has a receipt.")
        with contextlib.redirect_stdout(io.StringIO()) as printed, contextlib.redirect_stderr(io.StringIO()), self.twg.installed():
            spec_ingest.main(["--profile", "acme", "--investigate", "--jira-key=PAY-7"])
        texts = " ".join(line for document in json.loads(printed.getvalue())["documents"] for line in document["text"])
        self.assertIn("above 500 USD", texts)
        self.assertIn("Every payment has a receipt", texts)

    def test_every_ticket_and_page_that_was_asked_for_is_read_or_named(self) -> None:
        self.limit(max_jira_issues=2, max_confluence_pages=2)
        for n in (1, 3, 4):
            self.twg.add_issue(f"PAY-{n}", f"Ticket {n}", f"Rule {n} of the shop.")
            self.twg.add_page(str(900 + n), f"Page {n}", f"Rule {n} of the bank.")
        for how in ("--fetch-atlassian", "--investigate"):
            for why, read in (({}, [1, 3]), (dict.fromkeys(("PAY-2", "902"), "HTTP 403: Forbidden"), [1])):
                self.twg.why_not = why
                self.spec(how, *(f"--jira-key=PAY-{n}" for n in range(1, 5)), *(f"--confluence-id={900 + n}" for n in range(1, 5)))
                self.assertEqual([d["title"] for d in self.contract()["documents"]], [*(f"Jira PAY-{n}: Ticket {n}" for n in read), *(f"Page {n} (90{n})" for n in read)], how)
                unread = {int(name[-1]): "over the limit" in why for name, why in self.unread().items()}
                self.assertEqual(unread, {n: n != 2 for n in range(2, 5) if n not in read}, how)
                self.assertEqual(len(self.unread()), 2 * len(unread), "of both kinds")

    def test_what_is_missing_from_the_contract_is_printed(self) -> None:
        doc = self.write("notes.md", "# Notes\n\nNothing decided yet.\n")
        printed = self.spec("--doc", str(doc), "--doc", str(self.tmp / "gone.md"))
        self.assertIn("notes.md", printed)
        self.assertIn("gone.md", printed)

    def test_a_pattern_stands_for_all_documents_that_match(self) -> None:
        for name, limit in (("spec-a.md", 500), ("spec-b.md", 900)):
            self.write(name, limit_spec(limit))
        self.spec("--doc", str(self.tmp / "spec-*.md"))
        both = self.requirements()
        self.assertIn("above 500 USD", both)
        self.assertIn("above 900 USD", both)
        self.write("a.diff", new_file("src/a.py", "x = 1"))
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["prepare", "--local-diff", str(self.tmp / "a.diff"), "--doc", str(self.tmp / "spec-*.md"), "--out-dir", str(self.tmp / "run"), "--profile", "acme"])
        self.assertEqual(self.requirements(), both)


class WhichSiteTests(TicketTestCase):
    def test_a_page_on_another_site_is_not_looked_up_on_ours(self) -> None:
        self.twg.add_page("123", "Unrelated page with the same id", limit_spec(900))
        link = "https://other.atlassian.net/wiki/spaces/X/pages/123/Limits"
        self.review(body=f"Spec: {link}", twg=True)
        self.assertEqual(self.requirements(), "")
        self.assertIn(link, self.unread())

    def test_the_site_may_be_written_as_an_address_or_a_short_name(self) -> None:
        self.twg.add_page("123", "Limits", limit_spec(500))
        for site in (f"https://{SITE}/", "acme", "Acme.Atlassian.net"):
            with self.subTest(site=site):
                self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": site}})
                self.review(body=f"Spec: https://{SITE}/wiki/spaces/X/pages/123/Limits", twg=True, out=site.strip("/").split("/")[-1])
                self.assertEqual(self.receipt.get("warnings"), None)

    def test_atlassian_is_left_alone_when_the_project_does_not_use_it(self) -> None:
        self.write_profile("plain")
        for title, path in (("Checkout SCR-101", "src/pages/checkout/index.tsx"), ("Checkout", "src/graphql/CreatePayment.graphql")):
            for twg in (True, False):
                with self.subTest(path=path, twg=twg):
                    self.twg.calls.clear()
                    self.review(title=title, path=path, profile="plain", twg=twg)
                    self.assertEqual((self.twg.calls, self.pending()), ([], 0))

    def test_an_issue_is_named_when_the_profile_reads_none(self) -> None:
        self.write_profile("plain", trackers={"github_issues": {"enabled": False}})
        self.gh.add_issue("acme/shop", 70, "Payment limit", limit_spec(400))
        for body, name in (("Fixes #70, and not #12", "acme/shop#70"), ("See https://github.com/acme/shop/issues/70", "https://github.com/acme/shop/issues/70")):
            with self.subTest(body):
                self.review(body=body, profile="plain")
                self.assertEqual((self.unread(), self.unread_around()), ({name: "the profile has switched `trackers.github_issues` off"}, {}))

    def test_the_ticket_is_named_when_nobody_looks_it_up(self) -> None:
        rules = self.write("rules.md", "# Rules\n\nOne mail.")
        off = "nobody looked it up; set `site` and `enabled: true` in `trackers.atlassian` of the profile, or export the ticket and pass that with `--doc`"
        jira = {"enabled": True, "site": SITE}
        for trackers, how, why in (
            ({}, {}, off), ({"atlassian": {**jira, "enabled": False}}, {}, off), ({"atlassian": {"enabled": True}}, {}, off),
            ({"atlassian": jira}, {"no_investigate": True}, f"nobody looked it up; {spec_ingest.HOW_TO_READ['jira']}"),
        ):
            with self.subTest(trackers=trackers, how=how):
                self.write_profile("plain", trackers=trackers)
                self.review(title="PAY-7 Limit payments", body="As PAY-6", profile="plain", ci_mode=True, docs=[rules], twg=True, **how)
                self.assertEqual((self.unread(), self.unread_around(), list(self.texts())), ({"PAY-7": why}, {}, ["rules.md"]))
                board = self.artifact("review.json")
                self.assertEqual(board["verdict"]["status"], "APPROVE_WITH_NOTES")
                self.assertIn(f"PAY-7 ({why})", board["verdict"]["human_must_check"][0], "the way out stands at the end of the reason")
                self.assertEqual(self.artifact("spec-pack.json")["unavailable_sources"], [{"documents": ["PAY-7"], "reason": why}])
                self.assertEqual(self.warnings()[0], f"linked spec not read: PAY-7 ({why})")

    def test_a_name_that_may_be_no_ticket_is_no_gap_when_nobody_can_ask(self) -> None:
        for title, body, head, pattern, gaps, around in (
            ("Support GPT-4", "", "", "", [], ["GPT-4"]), ("Limit payments", "Ticket: PAY-7", "", "", [], ["PAY-7"]), ("SCR-012 Orders", "", "", "", [], ["SCR-012"]),
            ("feat(web): [PAY-7] Orders", "", "", "", ["PAY-7"], []), ("Orders", "", "feature/PAY-7-orders", "", ["PAY-7"], []),
            ("Orders (PAY-7)", "", "", r"\b(PAY-\d+)\b", ["PAY-7"], []), ("Orders", "", "", "", [], []),
        ):
            with self.subTest(title, head=head, body=body):
                self.write_profile("plain", signals={"ticket_key_pattern": pattern} if pattern else {})
                self.review(title=title, body=body, profile="plain", said={"head": head} if head else None)
                self.assertEqual((list(self.unread()), list(self.unread_around())), (gaps, around))

    def test_a_ticket_that_only_the_branch_names_in_small_letters(self) -> None:
        def review(head: str, **kw: Any) -> Tuple[List[str], Dict[str, str], Dict[str, str]]:
            shutil.rmtree(self.tmp / "run", ignore_errors=True)
            self.review(title="Orders", said={"head": head}, **kw)
            return sorted(self.texts()), self.unread(), self.unread_around()

        self.twg.add_issue("PAY-7", "Limit", "One mail", parent={"key": "PAY-1"})
        self.twg.add_issue("PAY-1", "All limits", "text")
        self.assertEqual(review("feature/pay-7-orders", twg=True), (["Jira PAY-1: All limits", "Jira PAY-7: Limit"], {}, {}))
        self.assertEqual(review("upgrade/node-20", twg=True), ([], {}, {}), "Jira does not know it, so it is no ticket")

        self.assertEqual(review("feature/pay-7-orders"), ([], {}, {"PAY-7": "only mentioned, and not read: `twg` is not installed"}))
        self.assertEqual({request["arguments"].get("issueIdOrKey") for request in self.handoffs()}, {"PAY-7"})
        self.write("run/specs/twg-jira-PAY-7.json", json.dumps({"key": "PAY-7", "fields": {"summary": "Limit", "description": "One mail"}}))
        self.review(title="Orders", said={"head": "feature/pay-7-orders"})
        self.assertEqual(self.own_documents(), ["Jira PAY-7: Limit"])

        documents, unread, around = review("feature/pay-7-orders", no_investigate=True)
        self.assertEqual((documents, unread, list(around)), ([], {}, ["PAY-7"]))

        self.write_profile("plain", signals={"ticket_key_pattern": r"\b(PAY-\d+)\b"})
        ((documents, unread, around), nothing) = review("feature/pay-7-orders", profile="plain"), review("upgrade/node-20", profile="plain")
        self.assertEqual((documents, unread, list(around), nothing), ([], {}, ["PAY-7"], ([], {}, {})))

    def test_a_ticket_that_somebody_gave_or_that_jira_was_asked_for_is_not_named_twice(self) -> None:
        self.write_profile("plain")
        ticket = self.write("ticket.json", json.dumps({"key": "PAY-7", "fields": {"summary": "Limit", "description": "One mail", "comment": {"total": 0, "comments": []}}}))
        self.review(title="PAY-7 Limit payments", profile="plain", docs=[ticket])
        self.assertEqual((self.unread(), self.unread_around()), ({}, {}))
        self.twg.add_issue("PAY-7", "Limit", "One mail")
        self.review(title="SCR-012 Limit payments", body="For PAY-7", twg=True)
        self.assertEqual((self.unread(), list(self.unread_around())), ({}, [ticket_url("SCR-012")]))

    def test_a_site_in_the_profile_is_enough(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "One mail")
        for given, read in (({"site": "acme"}, ["Jira PAY-7: Limit"]), ({"site": "acme", "enabled": False}, []), ({"enabled": True}, [])):
            with self.subTest(given):
                self.write_profile("plain", trackers={"atlassian": given})
                self.review(title="PAY-7 Limit payments", profile="plain", twg=True)
                self.assertEqual(list(self.texts()), read)
        self.write_profile("team", trackers={"atlassian": {"site": "acme", "enabled": False}})
        self.write_profile("plain", extends="team", trackers={"atlassian": {"space_key": "PAY"}})
        self.review(title="PAY-7 Limit payments", profile="plain", twg=True)
        self.assertEqual(self.texts(), {}, "the profile that this one extends says no")


if __name__ == "__main__":
    unittest.main()
