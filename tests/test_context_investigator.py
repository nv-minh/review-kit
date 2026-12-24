"""How an investigation finds and reads the tickets, pages and designs around a pull request."""

from __future__ import annotations

import itertools
import json
import unittest
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest import mock

from pipeline_support import FakeTwg, PipelineTestCase, write_workbook

from core import context_investigator as ci, rk_common as rk, spec_ingest  # noqa: E402  (pipeline_support puts the repo on sys.path)
from core.document_text import page_to_markdown  # noqa: E402
from packs.trackers import github_issues  # noqa: E402

SITE = "acme.atlassian.net"
FIGMA_KEY = "AbCdEf1234567890AbCdEf"


def page_url(page_id: int) -> str:
    return f"https://{SITE}/wiki/spaces/PAY/pages/{page_id}/x"


def design_url(node: str = "", key: str = FIGMA_KEY, kind: str = "design") -> str:
    return f"https://www.figma.com/{kind}/{key}/Shop" + (f"?node-id={node}" if node else "")


class InvestigationTestCase(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.twg = FakeTwg()

    def investigate(
        self,
        *,
        atlassian: Optional[Dict[str, Any]] = None,
        figma: Optional[Dict[str, Any]] = None,
        issue_tracker: Optional[Dict[str, Any]] = None,
        limits: Optional[Dict[str, int]] = None,
        twg: bool = True,
        files: Sequence[Dict[str, Any]] = (),
        options: Optional[Dict[str, Any]] = None,
        **signals: List[str],
    ) -> Dict[str, Any]:
        rules = rk.load_rules(profile="default")
        rules["trackers"] = {"atlassian": {"enabled": True, "site": SITE, "space_key": "PAY", **(atlassian or {})}, "figma": figma or {}, "github_issues": issue_tracker or {}}
        rules["discovery_limits"] = {**rules.get("discovery_limits", {}), **(limits or {})}
        return ci.investigate_context(
            slice_data={"review_id": "shop-5", "prs": [], "signals": signals, "logic_files": files},
            rules=rules,
            cache_dir=self.tmp / "specs",
            twg_runner=self.twg.run if twg else None,
            **(options or {}),
        )

    @staticmethod
    def compile(inv: Dict[str, Any], *docs: Path) -> Dict[str, Any]:
        """The contract of what an investigation found, and of the files that it was given."""
        return spec_ingest.ingest_specs(spec_id="t", doc_paths=docs, inline_texts=[], slice_data=None, rules=rk.load_rules(profile="default"), discover_external=False, investigation_data=inv)

    def add_page(self, page_id: int, title: str, text: str = "text", found_by: str = "") -> None:
        """A Confluence page, which every search whose query contains `found_by` finds."""
        self.twg.add_page(str(page_id), title, text)
        if found_by:
            self.twg.found.setdefault(found_by, []).append({"content": {"id": str(page_id), "title": title}, "excerpt": ""})

    def add_design(self, node: str, says: str) -> str:
        """Somebody saved it. The address of the design."""
        self.write(f"specs/figma-items-{FIGMA_KEY}_{node.replace('-', '_')}.json", json.dumps({"status": "ok", "items": [{"label": says}], "missing": []}))
        return design_url(node)

    def searches(self) -> List[str]:
        return [query for query in map(self.twg.query, self.twg.calls) if query]


def read_pages(inv: Dict[str, Any]) -> List[str]:
    return [p["page_id"] for p in inv["confluence_pages"] if p["fetched"]]


def unread(inv: Dict[str, Any]) -> Dict[str, str]:
    """What the change itself links or is about, and nobody read: a gap in its spec."""
    return {u["ref"]: u["reason"] for u in inv["unavailable_sources"] if "from" not in u}


def unread_around(inv: Dict[str, Any]) -> Dict[str, str]:
    """What was found and not read, but is no gap: only a search or another document leads there."""
    return {u.get("title") or u["ref"]: u["reason"] for u in inv["unavailable_sources"] if u.get("from") == "background"}


class LinkTests(InvestigationTestCase):
    """What the documents of a change link is read like what the pull request links itself."""

    def new_file(self, name: str, text: str) -> Dict[str, Any]:
        return {"filename": name, "patch": f"@@ -0,0 +1,1 @@\n+{text}"}

    def add_found_pages(self, *numbers: int) -> None:
        """Pages that a search for the ticket finds."""
        for n in numbers:
            self.add_page(n, f"PAY-7 part {n}")
        self.twg.found['"PAY-7"'] = [{"source": "confluence", "url": page_url(n), "title": f"PAY-7 part {n}"} for n in numbers]

    def test_what_belongs_to_the_change_has_its_place_before_the_others(self) -> None:
        self.add_found_pages(51, 52, 53)
        self.add_page(42, "Rules")
        design = self.add_design("1-2", f"The rules are in {page_url(42)}")
        inv = self.investigate(explicit_urls=[design], jira_keys=["PAY-7"], limits={"max_confluence_pages": 2})
        self.assertEqual(read_pages(inv), ["42", "51"], "a page that a design of the change links, then the best one of the search")
        self.assertEqual([(p["how_found"], p["hop"]) for p in inv["confluence_pages"][:1]], [(f"Embedded link in figma:{FIGMA_KEY}/1:2", 4)])

    def test_a_given_file_does_not_take_the_places_of_what_the_change_itself_links(self) -> None:
        """The file may be a workbook with all screens, and each of its rows says more than a bare link."""
        issue = {"owner": "acme", "repo": "shop", "number": 70, "key": "acme/shop#70", "url": "", "closing": True, "is_spec": True}
        limits = {"max_figma_nodes": 2, "max_confluence_pages": 2, "max_jira_issues": 3, "max_github_issues": 2}
        for n in (9, *range(50, 60)):
            self.add_page(n, f"Page {n}")
            self.twg.add_issue(f"MAIL-{n}", f"Mail {n}", "text")

        def what_is_read(place: str, link: str, by_hand: Dict[str, Any]) -> List[str]:
            says = {name: f"See {link}" if name == place else "text" for name in ("ticket", "issue")}
            self.twg.add_issue("PAY-7", "Orders", says["ticket"], issuelinks=[{"outwardIssue": {"key": "MAIL-9"}}] if place == "related ticket" else [])

            def fetch(owner: str, repo: str, number: int) -> Tuple[Dict[str, Any], None]:
                return {"title": "Orders", "body": says["issue"] if number == 70 else "text"}, None

            options = {"doc_paths": [self.tmp / "screens.xlsx"], "gh_issue_fetcher": fetch, "use_cache": False, **(by_hand if place == "by hand" else {})}
            inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], github_issues=[issue], explicit_urls=[link] if place == "pull request" else [], limits=limits, options=options)
            tickets = [ticket["key"] for rows in inv["jira_context"].values() for ticket in rows]
            return [*(design["url"] for design in inv["figma_targets"]), *read_pages(inv), *tickets, *(issue["key"] for issue in inv["github_issues"])]

        everywhere = ("pull request", "ticket", "issue")
        for url, name, by_hand, places in (
            (lambda n: design_url(f"1-{n}"), lambda n: design_url(f"1-{n}"), {"explicit_figma_urls": [design_url("1-9")]}, (*everywhere, "by hand")),
            (page_url, str, {"explicit_confluence_ids": ["9"]}, (*everywhere, "by hand")),
            (lambda n: f"https://{SITE}/browse/MAIL-{n}", lambda n: f"MAIL-{n}", {"explicit_jira_keys": ["MAIL-9"]}, (*everywhere, "related ticket", "by hand")),
            (lambda n: f"https://github.com/acme/shop/issues/{n}", lambda n: f"acme/shop#{n}", {}, everywhere),
        ):
            write_workbook(self.tmp / "screens.xlsx", {"Screens": [[f"SCR-012 Orders {n}", url(n)] for n in range(50, 60)]})
            for place in places:
                with self.subTest(name(9), place=place):
                    read = what_is_read(place, url(9), by_hand)
                    self.assertEqual((name(9) in read, name(59) in read), (True, False), read)

    def test_a_ticket_that_was_saved_as_a_file_links_like_the_ticket(self) -> None:
        write_workbook(self.tmp / "screens.xlsx", {"Screens": [[f"SCR-012 Orders {n}", design_url(f"5-{n}")] for n in range(9)]})
        named = ["PAY-7", "SCR-012"]  # both stand in the title of the pull request, and look like a ticket
        for name, text, first in (("PAY-7.md", "text", "1:9"), ("ticket.md", "# PAY-7: Orders", "1:9"), ("notes.md", "# Not for PAY-7", "5:0"), ("screen.md", "# SCR-012 Orders", "5:0")):
            with self.subTest(name):
                docs = [self.tmp / "screens.xlsx", self.write(name, f"{text}\n\nDesign: {design_url('1-9')}")]
                inv = self.investigate(primary_jira_keys=named, jira_keys=named, screen_ids=named[1:], options={"doc_paths": docs}, limits={"max_figma_nodes": 1})
                self.assertEqual([t["normalized_node_id"] for t in inv["figma_targets"]], [first])

    def test_a_design_of_the_change_has_its_place_before_the_others(self) -> None:
        self.add_page(42, "Rules", design_url("3-4"))
        design, files = self.add_design("1-2", page_url(42)), [self.new_file("svc/orders.py", f"# {design_url('5-6')}")]
        inv = self.investigate(explicit_urls=[design], files=files, limits={"max_figma_nodes": 2})
        self.assertEqual([t["normalized_node_id"] for t in inv["figma_targets"]], ["1:2", "3:4"])
        self.assertEqual(unread_around(inv), {"Shop": "over the limit max_figma_nodes=2"})

    def test_links_are_followed_to_the_end(self) -> None:
        for n in range(1, 8):
            self.add_page(n, f"Page {n}", self.add_design(f"{n}-1", page_url(n + 1)))
        self.add_page(8, "The last one")
        self.assertEqual(len(read_pages(self.investigate(explicit_urls=[page_url(1)], limits={"max_figma_nodes": 9}))), 8)

    def test_what_a_given_document_or_an_issue_of_the_change_names_is_read(self) -> None:
        for n in (1, 2, 3, 4):
            self.twg.add_issue(f"SHOP-{n}", "Limit", "text")
        given = self.write("SHOP-1/rules.md", f"# Rules for SHOP-2\n\n{'The rules. ' * 60}\n\nNot as in SHOP-3")

        def fetch(owner: str, repo: str, number: int) -> Tuple[Dict[str, Any], None]:
            return {"title": "Orders", "body": "As in SHOP-3" if number == 70 else "As in SHOP-4"}, None

        issues = [{"owner": "acme", "repo": "shop", "number": n, "key": f"acme/shop#{n}", "url": "", "closing": n == 70, "is_spec": n == 70} for n in (70, 71)]
        for signals, options, keys in (({}, {"doc_paths": [given]}, ["SHOP-1", "SHOP-2"]), ({"github_issues": issues}, {"gh_issue_fetcher": fetch}, ["SHOP-3"])):
            inv = self.investigate(options=options, **signals)
            self.assertEqual([t["key"] for t in inv["jira_context"]["linked_issues"]], keys)

    def test_a_link_of_the_change_to_atlassian_is_enough_to_ask_there(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "text")
        self.add_page(42, "Rules")
        code = [self.new_file("svc/orders.py", page_url(42))]
        for urls, files, tickets in (([page_url(42)], [], ["PAY-7"]), ([], code, []), ([], [], [])):
            inv = self.investigate(explicit_urls=urls, files=files, jira_keys=["PAY-7"], atlassian={"enabled": False})
            self.assertEqual([t["key"] for t in inv["jira_context"]["primary_issues"]], tickets)

    def test_a_page_that_is_found_late_is_opened_up_too(self) -> None:
        design = self.add_design("1-2", f"The rules are in {page_url(42)}")
        for n, title in ((41, "Checkout"), (42, "Rules"), (43, "Limits")):
            self.add_page(n, title)
        self.twg.children["42"] = [{"type": "page", "id": "43", "title": "Limits"}]
        links = [design, page_url(41)]
        self.assertEqual(read_pages(self.investigate(explicit_urls=links)), ["41", "42", "43"])
        inv = self.investigate(explicit_urls=links, limits={"max_tree_expansions": 1})
        self.assertEqual((read_pages(inv), unread_around(inv)), (["41", "42"], {"pages below Rules": "not looked for: over the limit max_tree_expansions=1"}))
        del self.twg.pages["41"]
        for why, read in (("page 41 not found", ["42", "43"]), ("HTTP 500", ["42"])):
            self.twg.why_not["41"] = why
            inv = self.investigate(explicit_urls=links, limits={"max_tree_expansions": 1}, options={"use_cache": False})
            self.assertEqual(read_pages(inv), read, "nothing is below a page that is gone")

    def test_a_page_or_a_ticket_may_link_others_without_the_site(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "See [the rules](/wiki/spaces/PAY/pages/41/Rules)")
        self.twg.add_issue("PAY-8", "Mail", "One mail")
        self.twg.add_page("41", "Rules", "text", html='<p>See <a href="/wiki/spaces/PAY/pages/42/Limits">the limits</a> and <a href="/browse/PAY-8">the mail</a></p>')
        self.add_page(42, "Limits")
        inv = self.investigate(jira_keys=["PAY-7"])
        self.assertEqual((read_pages(inv), [t["key"] for t in inv["jira_context"]["linked_issues"]]), (["41", "42"], ["PAY-8"]))
        given = self.write("given/page.json", json.dumps({"id": "40", "title": "Orders", "body": {"view": {"value": '<a href="/wiki/x/KQ">Rules</a>'}}}))
        inv = self.investigate(options={"doc_paths": [given]})
        self.assertEqual([(p["page_id"], p["how_found"], p["relevance_score"]) for p in inv["confluence_pages"][:1]], [("41", "Embedded link in confluence:40", 50)])

    def test_a_link_in_the_code_is_read_after_what_a_search_finds(self) -> None:
        self.add_found_pages(51)
        self.add_page(42, "Rules")
        files = [self.new_file("svc/orders.py", f"# {page_url(42)}")]
        for most, pages in ((2, ["51", "42"]), (1, ["51"])):
            inv = self.investigate(files=files, jira_keys=["PAY-7"], limits={"max_confluence_pages": most})
            self.assertEqual(read_pages(inv), pages)
        self.assertEqual(unread_around(inv), {page_url(42): "over the limit max_confluence_pages=1"})

    def test_a_link_in_the_code_does_not_say_which_site_is_ours(self) -> None:
        self.add_page(42, "Rules")
        for name in ("svc/orders.py", "docs/orders.md"):
            inv = self.investigate(files=[self.new_file(name, page_url(42))], atlassian={"enabled": False, "site": "", "space_key": ""})
            self.assertEqual((inv["site"], self.twg.calls), ("", []), name)

    def test_a_document_on_another_site_is_named_with_the_reason(self) -> None:
        def there(n: int) -> str:
            return f"https://other.atlassian.net/wiki/spaces/PAY/pages/{n}/x"

        self.twg.add_issue("PAY-7", "Limit", "text", issuelinks=[{"outwardIssue": {"key": "PAY-8"}}])
        self.twg.add_issue("PAY-8", "Mail", f"See {there(2)}")
        inv = self.investigate(jira_keys=["PAY-7"], explicit_urls=[there(1)])
        why = f"it is on other.atlassian.net, and this review reads {SITE}"
        self.assertEqual((unread(inv), unread_around(inv)), ({there(1): why}, {there(2): why}))
        self.add_page(41, "Checkout", f"See {there(3)}")
        inv = self.investigate(explicit_urls=[page_url(41)])
        self.assertEqual((unread(inv), unread_around(inv)), ({}, {there(3): why}), "a page links much that is not about the change")
        self.add_page(42, "Another page with the same number")
        self.assertEqual(read_pages(self.investigate(explicit_urls=["https://wiki.other.io/pages/viewpage.action?pageId=42"])), [])

    def test_the_site_is_the_one_that_somebody_names(self) -> None:
        self.add_page(42, "Rules")
        there = "https://wiki.acme.io/pages/viewpage.action?pageId=42"
        for in_the_profile, options, url in (("other", {"site": SITE}, page_url(42)), ("wiki.acme.io", {}, there), ("wiki.acme.io", {}, page_url(42))):  # an address of their own, and the other one of the same site
            with self.subTest(site=in_the_profile, url=url):
                self.assertEqual(read_pages(self.investigate(atlassian={"site": in_the_profile}, options=options, explicit_urls=[url])), ["42"])

    def test_a_ticket_that_only_a_found_page_links_is_not_looked_up(self) -> None:
        self.add_found_pages(51)
        self.twg.add_page("51", "PAY-7 part 51", f"Old: https://{SITE}/browse/PAY-3")
        for key in ("PAY-7", "PAY-3"):
            self.twg.add_issue(key, "Limit", "text")
        self.assertEqual(self.investigate(jira_keys=["PAY-7"])["jira_context"]["linked_issues"], [])

    def test_a_ticket_of_the_project_that_a_new_line_names_is_read(self) -> None:
        for key in ("PAY-8", "PAY-9", "SHOP-3"):
            self.twg.add_issue(key, "Limit", "text")
        files = [self.new_file("svc/orders.py", "# The limit of PAY-8, not of SHOP-3"), self.new_file("tests/test_orders.py", 'KEY = "PAY-9"')]
        for own, read in (("PAY-7", ["PAY-8"]), ("WEB-7", [])):
            inv = self.investigate(files=files, jira_keys=[own])
            self.assertEqual([t["key"] for t in inv["jira_context"]["linked_issues"]], read)

    def test_a_link_in_a_test_may_be_an_example(self) -> None:
        inv = self.investigate(files=[self.new_file("tests/test_orders.py", f'LINK = "{page_url(42)}"')])
        self.assertEqual(inv["confluence_pages"], [])

    def test_an_issue_that_a_document_links_is_read_within_the_limit(self) -> None:
        asked: List[str] = []

        def fetch(owner: str, repo: str, number: int) -> Tuple[Dict[str, Any], None]:
            asked.append(f"{owner}/{repo}#{number}")
            return {"title": f"Issue {number}", "body": "https://github.com/acme/shop/issues/99"}, None

        self.twg.add_issue("PAY-7", "Limit", " ".join(f"https://github.com/acme/shop/issues/{n}" for n in (71, 72, 71)))
        for most, read in ((8, ["acme/shop#71", "acme/shop#72"]), (1, ["acme/shop#71"])):
            asked.clear()
            inv = self.investigate(jira_keys=["PAY-7"], limits={"max_github_issues": most}, options={"gh_issue_fetcher": fetch, "refresh": True})
            self.assertEqual((asked, [issue["is_spec"] for issue in inv["github_issues"]]), (read, [False] * len(read)), "and not what such an issue links")
        self.assertEqual(unread_around(inv), {"acme/shop#72": "over the limit max_github_issues=1"})
        asked.clear()
        self.investigate(jira_keys=["PAY-7"], issue_tracker={"enabled": False}, options={"gh_issue_fetcher": fetch, "refresh": True})
        self.assertEqual(asked, [])


class FindPagesTests(InvestigationTestCase):
    FOLDERS = {"fe_prds": "100", "mapping_docs": "200", "api_docs": "300"}

    def test_a_page_that_comes_without_an_address_gets_one_that_opens(self) -> None:
        self.add_page(41, "Checkout")
        self.twg.children["41"] = [{"type": "page", "id": "42", "title": "Checkout details"}]
        for space, path in (("PAY", "spaces/PAY/pages/42"), ("", "pages/viewpage.action?pageId=42")):
            inv = self.investigate(atlassian={"space_key": space}, explicit_urls=[page_url(41)])
            self.assertEqual([p["url"] for p in inv["confluence_pages"] if p["page_id"] == "42"], [f"https://{SITE}/wiki/{path}"])
        self.twg.found["SCR-012"] = [{"content": {"id": "43", "title": "SCR-012", "_links": {"webui": "/spaces/WEB/pages/43/SCR-012"}}}]
        self.assertEqual([p["url"] for p in self.investigate(screen_ids=["SCR-012"])["confluence_pages"]], [f"https://{SITE}/wiki/spaces/WEB/pages/43/SCR-012"])
        self.twg.found["SCR-012"] = [{"pageId": "44", "title": "SCR-012 rules"}]
        self.assertEqual([p["url"] for p in self.investigate(screen_ids=["SCR-012"])["confluence_pages"]], [f"https://{SITE}/wiki/spaces/PAY/pages/44"])

    def test_a_page_keeps_the_address_that_a_document_gives_it(self) -> None:
        self.write("specs/twg-confluence-41.json", json.dumps({"id": "41", "title": "Rules", "body": "Orders."}))
        inv = self.investigate(twg=False, explicit_urls=[page_url(41)])
        self.assertEqual([p["url"] for p in inv["confluence_pages"]], [page_url(41)])
        self.write("specs/twg-confluence-42.json", json.dumps({"id": "42", "title": "More", "body": f"See {page_url(43)}"}))
        self.write("specs/twg-confluence-43.json", json.dumps({"id": "43", "title": "Less", "body": "Orders."}))
        inv = self.investigate(twg=False, explicit_urls=[page_url(41)])
        self.assertEqual({p["page_id"]: p["url"] for p in inv["confluence_pages"]}["43"], page_url(43), "it was saved, and then a page that was read links it")

    def test_a_screen_and_an_operation_are_searched_in_the_configured_folders(self) -> None:
        self.add_page(11, "SCR-012 checkout", found_by="ancestor = 100")
        self.add_page(12, "SCR-012 mapping", found_by="ancestor = 200")
        self.add_page(13, "CreatePayment API", found_by="ancestor = 300")
        self.add_page(14, "Holiday calendar", found_by="ancestor = 300")
        self.twg.add_issue("PAY-7", "Limit", "text")
        inv = self.investigate(atlassian={"folders": self.FOLDERS}, screen_ids=["SCR-012"], rpc_ops=["CreatePayment"], jira_keys=["PAY-7"])
        self.assertEqual(sorted(q.split(" AND ")[0] for q in self.searches() if q.startswith("ancestor")), ["ancestor = 100", "ancestor = 200", "ancestor = 300"])
        self.assertEqual({p["page_id"]: p["folder_kind"] for p in inv["confluence_pages"]}, {"11": "fe_prds", "12": "mapping_docs", "13": "api_docs", "14": "api_docs"})
        self.assertEqual(sorted(read_pages(inv)), ["11", "12", "13"], "an unrelated page is not worth reading")
        self.assertEqual((unread(inv), unread_around(inv)), ({}, {"Holiday calendar": "a search found it, but its title and the lines shown there name nothing of this change"}))

    def test_a_search_that_may_have_more_hits_says_so(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "text")
        for term, most, signals in (("SCR-012", 6, {"screen_ids": ["SCR-012"]}), ("PAY-7", 20, {"jira_keys": ["PAY-7"]})):
            for hits, said in ((most - 1, {}), (most + 1, {f"pages about {term}": f"there may be more than the first {most} hits of the search"})):
                with self.subTest(term, hits=hits):
                    pages = [{"source": "confluence", "id": str(n), "title": f"Rules {n}", "url": page_url(n)} for n in range(100, 100 + hits)]
                    self.twg.found = {f'"{term}"': pages}
                    inv = self.investigate(**signals)
                    self.assertEqual(({name: why for name, why in unread_around(inv).items() if name.startswith("pages about")}, unread(inv)), (said, {}))
                    self.assertEqual(len(inv["confluence_pages"]), min(hits, most))
                    (asked,) = [request for request in self.investigate(twg=False, **signals)["mcp_handoff_queries"] if "cql" in request["arguments"]]
                    saved = self.write(f"specs/{Path(asked['save_as']).name}", json.dumps({"results": self.twg.hits(asked["arguments"]["cql"], asked["arguments"]["limit"])}))
                    around = unread_around(self.investigate(twg=False, **signals))
                    saved.unlink()
                    self.assertEqual({name: why for name, why in around.items() if name.startswith("pages about")}, said, "through an MCP")

    def test_a_saved_search_that_goes_on_says_so(self) -> None:
        def around(**more: Any) -> Dict[str, str]:
            (asked,) = [request for request in self.investigate(twg=False, screen_ids=["SCR-012"])["mcp_handoff_queries"] if "cql" in request["arguments"]]
            saved = self.write(f"specs/{Path(asked['save_as']).name}", json.dumps({"results": [{"id": "901", "title": "Something"}, {"id": "902", "title": "Else"}], **more}))
            inv = self.investigate(twg=False, screen_ids=["SCR-012"])
            saved.unlink()
            return {name: why for name, why in unread_around(inv).items() if name.startswith("pages about")}

        self.assertEqual((around(), around(totalSize=2)), ({}, {}))
        for more in ({"_links": {"next": "/rest/api/search?cursor=abc"}}, {"totalSize": 43}, {"nextCursor": "abc"}, {"meta": {"totalCount": 43}}, {"pageInfo": {"hasNextPage": True}}):
            with self.subTest(more):
                self.assertEqual(around(**more), {"pages about SCR-012": "there may be more than the first 2 hits of the search"})

    def test_without_folders_the_whole_space_is_searched(self) -> None:
        self.add_page(11, "SCR-012 checkout", found_by='title ~ "SCR-012"')
        self.add_page(13, "CreatePayment API", found_by='title ~ "CreatePayment"')
        inv = self.investigate(screen_ids=["SCR-012"], rpc_ops=["CreatePayment"])
        self.assertTrue(all(q.startswith('space = "PAY"') for q in self.searches() if "title ~" in q), self.searches())
        self.assertEqual(sorted(read_pages(inv)), ["11", "13"])

    def test_without_a_space_the_whole_site_is_searched(self) -> None:
        for n, title in ((11, "SCR-012 checkout"), (13, "CreatePayment API"), (15, "支払い上限")):
            self.add_page(n, title, found_by=f'title ~ "{title.split(" ")[0]}"')
        for signals, pages in (({"screen_ids": ["SCR-012"], "rpc_ops": ["CreatePayment"]}, ["11", "13"]), ({"ui_labels_ja": ["支払い上限"]}, ["15"])):
            self.twg.calls.clear()
            self.assertEqual(sorted(read_pages(self.investigate(atlassian={"space_key": ""}, **signals))), pages)
            self.assertTrue(all(q.startswith("type = page AND (title ~") for q in self.searches() if "title ~" in q), self.searches())

    def test_a_screen_that_the_ticket_or_the_issue_names_is_searched(self) -> None:
        def fetch(owner: str, repo: str, number: int) -> Tuple[Dict[str, Any], None]:
            return {"title": "Orders", "body": "The screen SCR-013"}, None

        issue = {"owner": "acme", "repo": "shop", "number": 70, "key": "acme/shop#70", "url": "", "closing": True, "is_spec": True}
        self.twg.add_issue("PAY-7", "Limit", "The screen SCR-012", parent={"key": "PAY-1"})
        self.twg.add_issue("PAY-8", "Limit", "text", parent={"key": "PAY-1"})
        self.twg.add_issue("PAY-1", "Payments", "The screen SCR-099")
        for signals, screens in (
            ({"jira_keys": ["PAY-7"]}, ["SCR-012"]), ({"github_issues": [issue]}, ["SCR-013"]), ({"jira_keys": ["PAY-7"], "screen_ids": ["SCR-011"]}, ["SCR-011", "SCR-012"]),
            ({"jira_keys": ["PAY-8"]}, ["SCR-099"]), ({"jira_keys": ["PAY-8"], "screen_ids": ["SCR-011"]}, ["SCR-011"]),
        ):
            with self.subTest(signals):
                self.twg.calls.clear()
                inv = self.investigate(**signals, options={"gh_issue_fetcher": fetch})
                self.assertEqual(inv["pr_signals"]["screen_ids"], screens, "what is around the change only helps when nothing else names a screen")
                self.assertEqual([any(f'"{screen}"' in query for query in self.searches()) for screen in screens], [True] * len(screens))

    def test_a_page_is_worth_reading_for_the_lines_that_the_search_shows(self) -> None:
        self.add_page(11, "Checkout")
        for name in ("excerpt", "text"):
            self.twg.found["SCR-012"] = [{"content": {"id": "11", "title": "Checkout"}, name: "The screen SCR-012 shows"}]
            self.assertEqual(read_pages(self.investigate(screen_ids=["SCR-012"])), ["11"])

    def test_a_page_about_another_ticket_or_screen_is_not_about_this_one(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "text")
        for name, signals in (("PAY-7", {"jira_keys": ["PAY-7"]}), ("SCR-01", {"jira_keys": ["PAY-7"], "screen_ids": ["SCR-01"]})):
            rows = {41: (f"{name} rules", "s"), 42: (f"{name}2 rules", "s"), 43: ("Mails", f"for {name.lower()}の画面"), 44: ("Faxes", f"for {name}2")}
            self.twg.found['"PAY-7"'] = [{"source": "confluence", "url": page_url(n), "title": title, "snippet": snippet} for n, (title, snippet) in rows.items()]
            with self.subTest(name):
                scores = {p["page_id"]: p["relevance_score"] for p in self.investigate(**signals)["confluence_pages"]}
                self.assertEqual((scores["41"] > scores["42"], scores["43"] > scores["44"], scores["42"] == scores["44"]), (True, True, True), scores)

    def test_a_result_that_only_shows_a_link_is_a_page_of_this_site(self) -> None:
        self.add_page(11, "SCR-012 checkout")
        self.twg.found["SCR-012"] = [{"text": f"Old: https://other.atlassian.net/wiki/spaces/PAY/pages/12/x New: [SCR-012 checkout]({page_url(11)})"}]
        self.assertEqual([p["page_id"] for p in self.investigate(screen_ids=["SCR-012"])["confluence_pages"]], ["11"])

    def test_a_label_or_route_is_tried_when_too_little_was_found(self) -> None:
        self.add_page(15, "支払い上限", found_by='title ~ "支払い上限"')
        self.assertEqual(read_pages(self.investigate(ui_labels_ja=["支払い上限"])), ["15"])
        self.twg.calls.clear()
        self.investigate(ui_labels_ja=["支払い上限"], limits={"max_search_queries": 0})
        self.assertEqual([q for q in self.searches() if "title ~" in q], [])

    def test_every_screen_and_ticket_is_searched_as_far_as_the_limit_allows(self) -> None:
        for n in (1, 2, 3):
            self.add_page(10 + n, f"SCR-01{n} checkout", found_by=f'title ~ "SCR-01{n}"')
        self.add_page(17, "PAY-8 rules")
        self.twg.found['"PAY-8"'] = [{"source": "confluence", "url": page_url(17), "title": "PAY-8 rules"}]
        given = {"jira_keys": ["PAY-7", "PAY-8"], "screen_ids": ["SCR-011", "SCR-012", "SCR-013"]}
        inv = self.investigate(**given)
        self.assertEqual((sorted(read_pages(inv)), unread_around(inv)), (["11", "12", "13", "17"], {}))
        inv = self.investigate(**given, limits={"max_search_queries": 3})
        self.assertEqual(sorted(read_pages(inv)), ["11", "17"], "the tickets first, then the screens in their order")
        self.assertEqual(unread_around(inv), {"pages about SCR-012, SCR-013": "not searched for everywhere: over the limit max_search_queries=3"})

    def test_a_search_that_failed_is_a_gap(self) -> None:
        self.twg.error = "twg exited 1: not logged in"
        self.assertEqual(unread(self.investigate(screen_ids=["SCR-012"], rpc_ops=["CreatePayment"])), {"pages about SCR-012, CreatePayment": "the search failed: twg exited 1: not logged in"})

    def test_a_search_that_did_not_reach_everything_is_a_gap(self) -> None:
        self.add_page(11, "SCR-012 checkout", found_by="SCR-012")
        for about, why, ledger, other in (
            ({"partial": True}, "twg returned partial results", unread, unread_around),
            ({"partial": True, "skipped": ["confluence"]}, "twg returned partial results: confluence", unread, unread_around),
            ({"partial": True, "skipped": [{"source": "google-drive"}]}, "twg returned partial results: google-drive", unread_around, unread),
            ({"partial": True, "skipped": ["google-drive", "confluence"]}, "twg returned partial results: google-drive, confluence", unread, unread_around),
            ({"warnings": ["Old results may be missing"]}, "twg warns: Old results may be missing", unread_around, unread),
        ):
            self.twg.left_out["search"] = {"resultInfo": about}
            inv = self.investigate(screen_ids=["SCR-012"])
            self.assertEqual((read_pages(inv), ledger(inv), other(inv)), (["11"], {"pages about SCR-012": f"the search is not complete: {why}"}, {}))

    def test_searches_that_failed_for_different_reasons_are_said_apart(self) -> None:
        answer = self.twg.run
        self.twg.run = lambda args: (None, "HTTP 500") if "SCR-012" in " ".join(args) else (None, "HTTP 403") if "SCR-013" in " ".join(args) else answer(args)  # type: ignore[method-assign]
        inv = self.investigate(screen_ids=["SCR-012", "SCR-013", "SCR-014"], jira_keys=["PAY-7"])
        inv["unavailable_sources"] = [row for row in inv["unavailable_sources"] if row["type"] == "search"]
        self.assertEqual(unread(inv), {"pages about SCR-012": "the search failed: HTTP 500", "pages about SCR-013": "the search failed: HTTP 403"})

    def test_a_failed_search_for_the_ticket_is_a_gap(self) -> None:
        answer = self.twg.run
        self.twg.run = lambda args: (None, "HTTP 500") if "rovo" in args else answer(args)  # type: ignore[method-assign]
        self.assertEqual(unread(self.investigate(screen_ids=["SCR-012"])), {"tickets about SCR-012": "the search failed: HTTP 500"})

    def test_text_from_a_pull_request_cannot_change_a_query(self) -> None:
        self.investigate(screen_ids=['X" OR space = "HR'], rpc_ops=["Op) OR (1=1"], jira_keys=['PAY-7" --app all'])
        for query in self.searches():
            self.assertEqual(query.count('"') % 2, 0, query)
            self.assertNotIn('space = "HR"', query)
            self.assertNotIn("(1", query)

    def test_a_ticket_search_also_finds_drive_files_and_other_tickets(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "text")
        self.twg.add_issue("PAY-8", "Backend part", "text")
        self.add_page(16, "PAY-7 limits")
        self.twg.found['"PAY-7"'] = [
            {"source": "confluence", "url": page_url(16), "title": "PAY-7 limits", "snippet": "s"},
            {"source": "google-drive", "url": "https://docs.google.com/spreadsheets/d/1", "title": "Limits sheet", "snippet": "167 OK / 0 NG"},
            {"source": "google-drive", "url": "https://docs.google.com/spreadsheets/d/1", "title": "Limits sheet"},
            {"source": "jira", "url": f"https://{SITE}/browse/PAY-8", "title": "Backend part"},
        ]
        inv = self.investigate(jira_keys=["PAY-7"])
        self.assertEqual(read_pages(inv), ["16"])
        self.assertEqual([d["title"] for d in inv["google_drive_links"]], ["Limits sheet"])
        self.assertEqual([i["key"] for i in inv["jira_context"]["linked_issues"]], ["PAY-8"])
        reasons = {u["title"]: u["reason"] for u in self.compile(inv)["unavailable_sources"]}
        self.assertEqual(reasons, {"Limits sheet": spec_ingest.HOW_TO_READ["google_sheets"]}, "the words that a search found are no reason")

    def test_the_address_of_a_hit_says_what_it_is(self) -> None:
        """`twg` can call the place where it found something by another name, and it can find something else."""
        for key in ("PAY-7", "PAY-8"):
            self.twg.add_issue(key, "Limit", "text")
        self.add_page(16, "PAY-7 limits")
        self.add_page(18, "Notes")
        self.twg.found['"PAY-7"'] = [
            {"app": "Confluence", "url": page_url(16), "title": "PAY-7 limits"},
            {"app": "Confluence", "url": page_url(18), "title": "Notes", "text": "for PAY-7"},
            {"source": "drive", "url": "https://docs.google.com/spreadsheets/d/1", "title": "Limits sheet"},
            {"source": "jira-work-item", "url": f"https://{SITE}/browse/PAY-8", "title": "Backend part"},
            {"source": "jira", "url": "https://jira.acme.io/browse/PAY-7", "title": "The ticket itself"},
            *({"source": "jira", "url": f"https://{site}/jira/software/projects/PAY/boards/1", "title": "Board of PAY-7"} for site in (SITE, "other.atlassian.net")),
            {"source": "confluence", "url": "https://other.atlassian.net/wiki/spaces/PAY/pages/17/Rules", "title": "Other site"},
            {"source": "chat", "url": "https://acme.slack.com/archives/C1/p17", "title": "Talk about PAY-7"},
            {"source": "confluence", "title": "Notes on PAY-7"},
        ]
        inv = self.investigate(jira_keys=["PAY-7"])
        self.assertEqual((sorted(read_pages(inv)), [d["title"] for d in inv["google_drive_links"]], [i["key"] for i in inv["jira_context"]["linked_issues"]]), (["16", "18"], ["Limits sheet"], ["PAY-8"]))
        missed = unread_around(inv)
        self.assertEqual(list(missed), ["Other site", "Talk about PAY-7", "pages about PAY-7"], "a board is no document")
        self.assertIn("it is on other.atlassian.net", missed["Other site"])
        self.assertIn("does not read this kind of document", missed["Talk about PAY-7"])
        self.assertIn("has no address: confluence, Notes on PAY-7", missed["pages about PAY-7"])

    def test_a_hit_without_a_number_or_an_address_is_named(self) -> None:
        self.add_page(42, "SCR-012 rules")
        rows = [{"content": {"id": "42", "title": "SCR-012 rules"}}, {"content": {"title": "SCR-012 limits"}}, {"content": {"id": None}}]
        self.twg.found['~ "SCR-012"'] = rows
        inv = self.investigate(screen_ids=["SCR-012"])
        self.assertEqual((read_pages(inv), unread_around(inv)), (["42"], {"pages about SCR-012": "a hit of the search has no address: SCR-012 limits"}))
        self.twg.found['~ "SCR-012"'] = rows[2:]
        self.assertEqual(unread_around(self.investigate(screen_ids=["SCR-012"])), {}, "it says nothing at all")

    def test_a_search_for_tickets_that_finds_something_without_an_address_says_so(self) -> None:
        self.twg.add_issue("PAY-8", "Backend part", "text")
        self.twg.found['"SCR-012"'] = [{"source": "jira", "url": f"https://{SITE}/browse/PAY-8", "title": "Backend part"}, {"issue": "PAY-7", "title": "Checkout screen"}]
        self.assertEqual(unread_around(self.investigate(screen_ids=["SCR-012"]))["tickets about SCR-012"], "what the search found has no address: PAY-7, Checkout screen")

    def test_the_database_pages_of_a_changed_service_are_read(self) -> None:
        self.add_page(21, "Billing ERD")
        self.add_page(22, "Billing columns")
        self.add_page(23, "Search ERD")
        erds = {"billing": {"erd": "21", "columns": "22"}, "search": {"erd": "23"}}
        inv = self.investigate(atlassian={"service_erds": erds}, services=["billing", "unknown"])
        self.assertEqual(sorted(read_pages(inv)), ["21", "22"])

    def test_what_a_search_finds_and_nobody_can_read_is_listed(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "text")
        board = f"https://{SITE}/wiki/spaces/PAY/whiteboard/77"
        self.twg.found['"PAY-7"'] = [{"source": "confluence", "url": board, "title": "PAY-7 flow"}, {"source": "confluence", "url": page_url(16), "title": "PAY-7 limits"}]
        self.add_page(16, "PAY-7 limits")
        inv = self.investigate(jira_keys=["PAY-7"])
        (missed,) = inv["unavailable_sources"]
        self.assertEqual((missed["ref"], missed["title"], missed["from"]), (board, "PAY-7 flow", "background"))

    def test_without_twg_the_agent_gets_the_searches(self) -> None:
        def investigate() -> Dict[str, Any]:
            return self.investigate(twg=False, atlassian={"folders": self.FOLDERS}, screen_ids=["SCR-012"], ui_labels_ja=["支払い上限"])

        inv = investigate()
        asked = {h["arguments"]["cql"].split(" AND ")[0]: Path(h["save_as"]).name for h in inv["mcp_handoff_queries"]}
        self.assertEqual(list(asked), ["ancestor = 100", "ancestor = 200", 'space = "PAY"'])
        self.assertEqual(unread(inv), {"pages about SCR-012, 支払い上限": "nobody searched for them: `twg` is not installed"})

        found = [{"content": {"id": "11", "title": "SCR-012 checkout"}}, {"content": {"id": "14", "title": "Holiday calendar"}}]
        for query, name in asked.items():
            self.write(f"specs/{name}", json.dumps({"results": found if query == "ancestor = 100" else []}))
        inv = investigate()
        self.assertEqual([h["arguments"].get("contentId") for h in inv["mcp_handoff_queries"]], ["11"], "what the agent saved is used, and the page that fits is asked for")
        self.assertEqual((unread(inv), sorted(unread_around(inv)), unread_around(inv)["SCR-012 checkout"]), ({}, ["Holiday calendar", "SCR-012 checkout"], "`twg` is not installed"))

        self.write("specs/twg-confluence-11.json", json.dumps({"id": "11", "title": "SCR-012 checkout", "body": "text"}))
        inv = investigate()
        self.assertEqual((read_pages(inv), inv["mcp_handoff_queries"], list(unread_around(inv))), (["11"], [], ["pages below SCR-012 checkout", "Holiday calendar"]))


    def test_without_a_space_the_agent_searches_the_whole_site(self) -> None:
        inv = self.investigate(twg=False, atlassian={"space_key": ""}, jira_keys=["PAY-7"])
        self.assertEqual([h["arguments"]["cql"] for h in inv["mcp_handoff_queries"] if "cql" in h["arguments"]], ['type = page AND (title ~ "PAY-7" OR text ~ "PAY-7")'])


class TicketTests(InvestigationTestCase):
    def test_a_pull_request_without_a_ticket_finds_it_by_its_screen(self) -> None:
        keys = ["PAY-9", "PAY-10", "PAY-11"]
        for key in keys:
            self.twg.add_issue(key, "Checkout screen", "text")
        self.twg.found['"SCR-012"'] = [{"source": "jira", "url": f"https://{SITE}/browse/{key}", "title": "Checkout screen"} for key in keys]
        context = self.investigate(screen_ids=["SCR-012"])["jira_context"]
        self.assertEqual([[i["key"] for i in context[bucket]] for bucket in ("primary_issues", "linked_issues")], [keys[:2], keys[2:]])

    def test_a_ticket_that_a_person_names_is_read_whatever_its_key_looks_like(self) -> None:
        for given, key in (("API-12", "API-12"), (f"https://{SITE}/browse/PAY-7", "PAY-7"), (" pay-8", "PAY-8"), ("api-13", "API-13")):
            with self.subTest(given):
                self.twg.add_issue(key, "Limit", "text")
                inv = self.investigate(options={"explicit_jira_keys": [given]}, primary_jira_keys=["PAY-3"], jira_keys=["PAY-3"])
                self.assertEqual([t["key"] for t in inv["jira_context"]["primary_issues"]], [key])
                self.assertEqual((inv["pr_signals"]["jira_keys"], list(unread(inv))), ([key, "PAY-3"], [f"https://{SITE}/browse/PAY-3"]))

    def test_what_is_no_key_is_named_as_somebody_typed_it(self) -> None:
        self.assertEqual(rk.given_ticket_keys([" pay-7", "PAY-7 and PAY-8", "Refund, step 2", ""]), ["PAY-7", "PAY-8", "Refund, step 2"])

    def test_a_ticket_that_comes_back_under_its_new_key_was_read(self) -> None:
        self.twg.add_issue("WEB-3", "Limit", "text")
        self.twg.issues["PAY-7"] = self.twg.issues["WEB-3"]
        inv = self.investigate(primary_jira_keys=["PAY-7", "PAY-9"], jira_keys=["PAY-7", "PAY-9"])
        self.assertEqual([t["key"] for t in inv["jira_context"]["primary_issues"]], ["WEB-3"])
        self.assertEqual(unread(inv), {f"https://{SITE}/browse/PAY-9": "PAY-9 does not exist"})

    def test_what_somebody_asks_for_is_looked_up_or_named(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "text")
        self.add_page(901, "Orders")
        asked = {"explicit_jira_keys": ["PAY-7"], "explicit_confluence_ids": ["901", "orders"], "explicit_figma_urls": ["https://example.com/app"]}
        no_site = {"enabled": False, "site": ""}
        note = self.write("notes.md", f"# Notes\n\nSee https://{SITE}/browse/PAY-8")
        for name, atlassian, docs, found in (("the profile has the site", {}, [], True), ("a document shows the site", no_site, [note], True), ("nobody knows the site", no_site, [], False)):
            with self.subTest(name):
                inv = self.investigate(atlassian=atlassian, options={**asked, "doc_paths": docs})
                self.assertEqual(([t["key"] for t in inv["jira_context"]["primary_issues"]], read_pages(inv)), ((["PAY-7"], ["901"]) if found else ([], [])))
                gaps = {ref: why for ref, why in unread(inv).items() if not ref.endswith("PAY-8")}
                self.assertEqual(list(gaps), [*([] if found else ["PAY-7", "901"]), "orders", "https://example.com/app"])
                self.assertEqual(["--site" in why for why in gaps.values()], [*([] if found else [True, True]), False, False])

    def test_the_tickets_around_a_ticket_are_read_within_the_limit(self) -> None:
        links = [{"outwardIssue": {"key": "PAY-8"}}, {"inwardIssue": {"key": "PAY-9"}}, {"outwardIssue": {"key": "PAY-10", "fields": {"summary": "Mail"}}}]
        text = f"Same rules as PAY-3 and MAIL-4, hashed by GPT-5. Old: https://{SITE}/browse/PAY-2 and {page_url(41)}"
        self.twg.add_issue("PAY-7", "Limit", text, parent={"key": "PAY-1"}, subtasks=[{"key": "PAY-20"}], issuelinks=links, issuetype={"name": "Story"}, status={"name": "Open"})
        self.add_page(41, "Rules", f"All of it: https://{SITE}/browse/PAY-30")
        around = ["PAY-6", "PAY-20", "PAY-8", "PAY-9", "PAY-10", "PAY-2", "PAY-3", "MAIL-4", "PAY-30"]  # the last one is linked in a page of the ticket
        for key in ("PAY-1", *around):
            self.twg.add_issue(key, f"About {key}", "text")
        for limit, linked in ((11, around), (3, around[:1])):
            inv = self.investigate(primary_jira_keys=["PAY-7"], jira_keys=["PAY-7", "PAY-6"], limits={"max_jira_issues": limit})
            context = inv["jira_context"]
            self.assertEqual([(i["key"], i["issue_type"], i["status"], i["parent_key"]) for i in context["primary_issues"]], [("PAY-7", "Story", "Open", "PAY-1")])
            self.assertEqual([i["key"] for i in context["parent_epics"]], ["PAY-1"])
            self.assertEqual([i["key"] for i in context["linked_issues"]], linked)
            self.assertEqual(unread(inv), {})
            left_out = {"Mail" if key == "PAY-10" else f"https://{SITE}/browse/{key}": "over the limit max_jira_issues=3" for key in around[1:] if key != "MAIL-4"}
            left_out["MAIL-4, GPT-5"] = "only mentioned, and not read: over the limit max_jira_issues=3"
            self.assertEqual(unread_around(inv), {} if limit == 11 else left_out, "nobody misses what Jira does not know")

    def test_the_names_of_screens_do_not_take_the_places_of_the_linked_tickets(self) -> None:
        """With a screen in the title, each screen in the description looks like a ticket of the same project."""
        screens = [f"SCR-{n:03}" for n in range(12, 25)]
        self.twg.add_issue("PAY-7", "Orders", f"See https://{SITE}/browse/MAIL-4 and the rules of MAIL-5")
        for key in ("MAIL-4", "MAIL-5"):
            self.twg.add_issue(key, "Mail", "text")
        inv = self.investigate(primary_jira_keys=["PAY-7", "SCR-012"], jira_keys=["PAY-7", *screens], screen_ids=screens, limits={"max_jira_issues": 5})
        self.assertEqual([t["key"] for rows in inv["jira_context"].values() for t in rows], ["PAY-7", "MAIL-4", "MAIL-5"])

    def test_what_does_not_exist_gives_its_place_to_the_next_one(self) -> None:
        """As often as there are places, so that nobody waits for a long list of old links. What may still be read in another way keeps its place."""
        numbers = range(61, 71)

        def review(gone: Sequence[int], why: str = "HTTP 404: Not Found") -> Tuple[List[Any], Counter[str]]:
            self.twg = FakeTwg()
            self.twg.why_not = {name: why for n in gone for name in (f"MAIL-{n}", str(n))}
            links = [f"https://{SITE}/browse/MAIL-{n} {page_url(n)} https://github.com/acme/shop/issues/{n}" for n in numbers]
            self.twg.add_issue("PAY-7", "Orders", " ".join(links))
            for n in set(numbers) - set(gone):
                self.twg.add_issue(f"MAIL-{n}", "Mail", "text")
                self.add_page(n, f"Rules {n}")
            fetch = lambda _owner, _repo, n: (None, why) if n in gone else ({"title": "Mail", "body": "text"}, None)  # noqa: E731
            limits = {"max_jira_issues": 3, "max_confluence_pages": 2, "max_github_issues": 2}
            inv = self.investigate(jira_keys=["PAY-7"], limits=limits, options={"gh_issue_fetcher": fetch, "use_cache": False})
            read = [t["key"] for t in inv["jira_context"]["linked_issues"]], sorted(read_pages(inv)), [i["number"] for i in inv["github_issues"]]
            return list(read), Counter(u["type"] for u in inv["unavailable_sources"] if u["type"] != "search" and "over the limit" not in u["reason"])

        self.assertEqual(review([61, 62]), ([["MAIL-63", "MAIL-64"], ["63", "64"], [63, 64]], {"jira": 2, "confluence": 2, "github-issue": 2}))
        self.assertEqual(review(numbers), ([[], [], []], {"jira": 5, "confluence": 4, "github-issue": 4}))
        self.assertEqual(review([61, 62], "HTTP 403: Forbidden"), ([[], [], []], {"jira": 2, "confluence": 2, "github-issue": 2}))
        self.assertEqual(review([61, 62], "referenced number is a pull request, not an issue")[0][2], [63, 64])

    def test_a_ticket_of_another_project_that_a_text_only_mentions_is_not_lost(self) -> None:
        self.twg.add_issue("SHOP-1", "Orders", "Like MAIL-4, with GPT-5, on SCR-044")
        for key in ("PAY-7", "MAIL-4"):
            self.twg.add_issue(key, f"About {key}", "text")
        named = {"primary_jira_keys": ["SHOP-1"], "jira_keys": ["SHOP-1", "PAY-7", "SCR-012", "XY-9"]}

        def review(**more: Any) -> Tuple[List[str], Dict[str, str]]:
            inv = self.investigate(**named, **more)
            self.assertEqual(unread(inv), {})
            return [t["key"] for t in inv["jira_context"]["linked_issues"]], {ref: why.replace("only mentioned, and not read: ", "") for ref, why in unread_around(inv).items()}

        self.assertEqual(review(), (["PAY-7", "MAIL-4"], {"XY-9": "XY-9 does not exist"}), "the pull request names it, and it is no screen")
        for old in (self.tmp / "specs").glob("*.json"):
            old.unlink()
        self.assertEqual(review(limits={"max_jira_issues": 1}), ([], {"PAY-7, XY-9, MAIL-4, GPT-5": "over the limit max_jira_issues=1"}))
        answer = self.twg.run
        for error in ("HTTP 500", "twg execution failed: it timed out after 90 seconds"):
            self.twg.calls.clear()
            self.twg.run = lambda args, error=error: (self.twg.calls.append(args), (None, error))[1] if "workitem" in args and "SHOP-1" not in args else answer(args)  # type: ignore[method-assign,misc]
            self.assertEqual(review(), ([], {"PAY-7, XY-9, MAIL-4, GPT-5": error}))
            self.assertEqual(sum("MAIL-4" in call for call in self.twg.calls), 2 if "500" in error else 1, "once more on its own, unless that takes long")

    def test_without_twg_the_agent_gets_the_tickets_that_are_only_mentioned(self) -> None:
        def asked() -> Tuple[List[str], Dict[str, str]]:
            inv = self.investigate(twg=False, primary_jira_keys=["SHOP-1"], jira_keys=["SHOP-1", "PAY-7", "SCR-012", "XY-9"])
            names = [h["arguments"]["issueIdOrKey"] for h in inv["mcp_handoff_queries"] if h["tool"].endswith("getJiraIssue")]
            return names, {ref: why for ref, why in unread_around(inv).items() if not ref.startswith("pages")}

        mentioned = "only mentioned, and not read: `twg` is not installed"
        self.assertEqual(asked(), (["SHOP-1", "PAY-7", "XY-9"], {"PAY-7, XY-9": mentioned}))
        for key, text in (("SHOP-1", "Like MAIL-4"), ("PAY-7", "Rules")):
            self.write(f"specs/twg-jira-{key}.json", json.dumps({"key": key, "fields": {"summary": "s", "description": text, "comment": {"comments": [], "total": 0}}}))
        self.write("specs/twg-jira-XY-9.json", json.dumps({"error": True, "message": "Issue does not exist or you do not have permission to see it."}))
        names, missed = asked()
        self.assertEqual((names, missed["MAIL-4"], sorted(missed)), (["MAIL-4"], mentioned, ["MAIL-4", "XY-9"]), "Jira does not know XY-9, so nobody asks again")
        self.assertIn("Issue does not exist", missed["XY-9"])

    def test_a_ticket_around_that_cannot_be_read_is_listed(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", "Same rules as PAY-3", parent={"key": "PAY-1"}, issuelinks=[{"outwardIssue": {"key": "PAY-8"}}])
        inv = self.investigate(jira_keys=["PAY-7"])
        self.assertEqual((unread(inv), sorted(unread_around(inv))), ({}, [f"https://{SITE}/browse/PAY-{n}" for n in (1, 3, 8)]))
        self.assertEqual(sum("PAY-8" in call for call in self.twg.calls), 1, "it is not asked for twice")
        for n in (1, 3, 8):
            self.twg.add_issue(f"PAY-{n}", "Rules", "text")
        self.twg.calls.clear()
        self.assertEqual(unread_around(self.investigate(jira_keys=["PAY-7"])), {})
        self.assertEqual(sum("PAY-8" in call for call in self.twg.calls), 1, "one call for all tickets is enough")

    def test_without_twg_the_agent_gets_the_tickets_too(self) -> None:
        self.write("specs/twg-jira-PAY-7.json", json.dumps({"key": "PAY-7", "fields": {"summary": "Limit", "description": "As PAY-3, by GPT-5", "issuelinks": [{"outwardIssue": {"key": "PAY-8"}}]}}))
        asked = self.investigate(twg=False, jira_keys=["PAY-7"])["mcp_handoff_queries"]
        tools = [(h["tool"].rpartition("__")[2], h["arguments"].get("issueIdOrKey")) for h in asked]
        self.assertEqual(tools[:-1], [("listJiraIssueComments", "PAY-7"), *((tool, key) for key in ("PAY-8", "PAY-3", "GPT-5") for tool in ("getJiraIssue", "listJiraIssueComments"))])
        self.assertEqual(asked[-1]["arguments"]["cql"], 'space = "PAY" AND type = page AND (title ~ "PAY-7" OR text ~ "PAY-7")')

    def test_a_request_names_the_tool_of_an_older_server_too(self) -> None:
        asked = self.investigate(twg=False, jira_keys=["PAY-7"], explicit_urls=[page_url(11)])["mcp_handoff_queries"]
        older = {h["tool"].rpartition("__")[2]: h.get("older_server") for h in asked}
        site = {"cloudId": SITE}
        self.assertEqual(older["getJiraIssue"], {"tool": "mcp__atlassian__getJiraIssue", "arguments": {**site, "issueIdOrKey": "PAY-7", "fields": ["*all", "comment"]}})
        self.assertEqual(older["getConfluenceContent"], {"tool": "mcp__atlassian__getConfluencePage", "arguments": {**site, "pageId": "11", "contentFormat": "html"}})
        self.assertIsNone(older["listJiraIssueComments"], "there the ticket has its comments")
        (search,), (page,) = ([h["arguments"] for h in asked if name in h["arguments"]] for name in ("cql", "contentId"))
        self.assertEqual(older["searchConfluence"], {"tool": "mcp__atlassian__searchConfluenceUsingCql", "arguments": search})
        self.assertEqual((page["detail"], page["content_format"]), ("full", "html"), "Markdown has no form for a status, a panel or a macro")

    def test_links_anywhere_in_a_ticket_are_followed(self) -> None:
        for page_id in (31, 32, 33, 34):
            self.add_page(page_id, f"Page {page_id}")
        link = {"type": "text", "text": "limits", "marks": [{"type": "link", "attrs": {"href": page_url(31)}}]}
        card = {"type": "inlineCard", "attrs": {"url": page_url(32)}}
        document = {"type": "doc", "content": [{"type": "paragraph", "content": [link, {"type": "text", "text": "see SCR-044"}]}, card]}
        self.twg.add_issue("PAY-7", "Limit", document, comment={"comments": [{"body": f"also {page_url(33)}"}]})
        self.twg.issues["PAY-7"]["remoteLinks"] = [{"object": {"url": page_url(34)}}]
        self.add_page(35, "Page 35")
        self.twg.issues["PAY-7"].update(names={"customfield_1": "Design"})
        self.twg.issues["PAY-7"]["fields"]["customfield_1"] = page_url(35)
        inv = self.investigate(jira_keys=["PAY-7"])
        self.assertEqual(sorted(read_pages(inv)), ["31", "32", "33", "34", "35"])
        self.assertEqual(inv["pr_signals"]["screen_ids"], ["SCR-044"])


class ReadPagesTests(InvestigationTestCase):
    def test_a_page_is_read_under_any_of_its_addresses(self) -> None:
        self.add_page(983043, "Tiny")
        self.add_page(42, "Old address")
        links = [f"https://{SITE}/wiki/x/AwAP", f"https://{SITE}/wiki/pages/viewpage.action?pageId=42", f"https://{SITE}/wiki/spaces/PAY/pages/edit-v2/42?draftId=42"]
        self.assertEqual(read_pages(self.investigate(explicit_urls=links)), ["983043", "42"])

    def test_pages_below_and_behind_a_linked_page_are_read(self) -> None:
        self.add_page(41, "Checkout", f"[SCR-012 rules]({page_url(43)}) and [lunch menu]({page_url(44)}) and https://drive.google.com/file/d/2")
        self.add_page(42, "Checkout details")
        self.add_page(43, "SCR-012 rules")
        self.add_page(44, "Lunch menu")
        self.twg.children["41"] = [{"type": "page", "id": "42", "title": "Checkout details"}, {"type": "folder", "id": "45", "title": "Old"}, {"type": "whiteboard", "id": "46", "title": "Flow"}]
        for most, pages, missed in ((9, ["41", "42", "43", "44"], []), (3, ["41", "42", "43"], ["lunch menu"])):
            inv = self.investigate(explicit_urls=[page_url(41)], screen_ids=["SCR-012"], limits={"max_confluence_pages": most})
            self.assertEqual(sorted(read_pages(inv)), pages, "what names nothing of the change has the last place")
            self.assertEqual((unread(inv), list(unread_around(inv))), ({}, ["Flow", *missed]))
            self.assertIn("the kit does not read whiteboards", unread_around(inv)["Flow"])
            self.assertEqual([(d["url"], d["is_spec"]) for d in inv["google_drive_links"]], [("https://drive.google.com/file/d/2", True)])

    def test_a_page_below_of_a_kind_that_nobody_knows_is_tried(self) -> None:
        for n in (41, 42, 43):
            self.add_page(n, f"Checkout {n}")
        self.twg.children["41"] = [{"type": "livedoc", "id": "42"}, {"id": "43", "title": "Checkout 43"}, {"type": "slides", "id": "44", "title": "Talk"}, {"type": "folder", "id": "45", "title": "Old"}]
        inv = self.investigate(explicit_urls=[page_url(41)])
        self.assertEqual((sorted(read_pages(inv)), list(unread_around(inv))), (["41", "42", "43"], ["Talk"]))

    def test_a_page_below_is_found_in_whatever_form_its_number_has(self) -> None:
        for n in (41, 42, 43):
            self.add_page(n, f"Checkout {n}")
        rows = [{"id": "41", "title": "Checkout 41"}, {"pageId": 42, "title": "Checkout 42"}, {"id": "ari:cloud:confluence:c0f:page/43", "title": "Checkout 43"}]
        for more, missed in (([], {}), ([{"title": "Rules"}], {f"pages below {page_url(41)}": "the search is not complete: a page in the answer has no number: Rules"})):
            self.twg.children["41"] = [*rows, *more]
            inv = self.investigate(explicit_urls=[page_url(41)])
            self.assertEqual((sorted(read_pages(inv)), unread_around(inv)), (["41", "42", "43"], missed))

    def test_pages_below_that_nobody_looked_for_are_said(self) -> None:
        for n in (41, 42, 43):
            self.add_page(n, f"Checkout {n}")
        links = [page_url(n) for n in (41, 42, 43)]
        self.write("specs/twg-confluence-41.json", json.dumps({"id": "41", "title": "Checkout 41", "body": "text"}))
        inv = self.investigate(twg=False, explicit_urls=links)
        self.assertEqual(unread_around(inv), {"pages below Checkout 41": "not looked for: `twg` is not installed"}, "the other pages are gaps themselves")
        inv = self.investigate(explicit_urls=links, limits={"max_tree_expansions": 1})
        self.assertEqual(unread_around(inv), {"pages below Checkout 42, Checkout 43": "not looked for: over the limit max_tree_expansions=1"})
        inv = self.investigate(explicit_urls=[page_url(41), page_url(44)], limits={"max_tree_expansions": 1})
        self.assertEqual(list(unread_around(inv)), [f"pages below {page_url(44)}"], "nobody could read that page, so nobody knows its title")
        self.assertEqual(unread_around(self.investigate(explicit_urls=links)), {})

    def test_a_page_comes_before_the_pages_below_it(self) -> None:
        for n in range(51, 60):
            self.add_page(n, f"Part {n}")
        self.twg.found['"PAY-7"'] = [{"source": "confluence", "url": page_url(n), "title": f"Part {n}", "snippet": "for PAY-7"} for n in (51, 52)]
        self.twg.children["51"] = [{"type": "page", "id": str(n), "title": f"Part {n}"} for n in range(53, 59)] + [{"type": "page", "id": "59", "title": "SCR-012 rules"}]
        inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], limits={"max_confluence_pages": 4})
        self.assertEqual(read_pages(inv), ["59", "51", "52", "53"], "only one of the seven names something of the change")

    def test_the_pages_below_are_found_in_any_form_of_the_answer(self) -> None:
        for n in (41, 42, 43):
            self.add_page(n, f"Checkout {n}")
        answer, rows = self.twg.run, [{"id": "42", "title": "Checkout 42", "children": [{"id": 43, "title": "Checkout 43", "children": []}, "x"]}, {"id": None}, {"id": "41"}]
        for data in ({"data": {"id": "41", "ancestors": [{"id": "7"}], "descendants": rows}}, {"data": rows}, rows, {"data": {"results": rows}}):
            with self.subTest(str(data)[:40]), mock.patch.object(self.twg, "run", lambda args, data=data: (data, None) if "tree" in args else answer(args)):
                inv = self.investigate(explicit_urls=[page_url(41)])
                self.assertEqual((sorted(read_pages(inv)), unread_around(inv)), (["41", "42", "43"], {}))
        for data in ({"data": {"descendants": {"id": "42"}}}, {"data": "2 pages"}, {}):
            with self.subTest(str(data)), mock.patch.object(self.twg, "run", lambda args, data=data: (data, None) if "tree" in args else answer(args)):
                inv = self.investigate(explicit_urls=[page_url(41)])
                self.assertEqual(unread_around(inv), {f"pages below {page_url(41)}": "the search is not complete: the answer has no list of pages"})

    def test_a_short_answer_that_goes_on_says_so(self) -> None:
        self.add_page(41, "Checkout")
        self.add_page(42, "SCR-012 rules", found_by='~ "SCR-012"')
        self.twg.left_out = {"tree --target 41": {"_links": {"next": "/x"}}, "search": {"hasMore": True}}
        inv = self.investigate(explicit_urls=[page_url(41)], screen_ids=["SCR-012"])
        self.assertEqual((read_pages(inv), unread(inv)), (["41", "42"], {}))
        self.assertEqual(unread_around(inv), {
            f"pages below {page_url(41)}": "the search is not complete: the answer says that there are more", "pages about SCR-012": "there may be more than the first 1 hits of the search",
        })

    def test_a_list_of_the_pages_below_that_failed_is_said(self) -> None:
        self.add_page(41, "Checkout")
        answer = self.twg.run
        self.twg.run = lambda args: (None, "HTTP 500") if "tree" in args else answer(args)  # type: ignore[method-assign]
        self.assertEqual(unread_around(self.investigate(explicit_urls=[page_url(41)])), {f"pages below {page_url(41)}": "the search failed: HTTP 500"})

    def test_a_list_of_the_pages_below_that_is_not_complete_is_said(self) -> None:
        self.add_page(41, "Checkout")
        self.add_page(42, "Checkout details")
        self.twg.children["41"] = [{"type": "page", "id": "42", "title": "Checkout details"}]
        self.twg.left_out["tree"] = {"resultInfo": {"partial": True, "warnings": ["2 pages are hidden"]}}
        inv = self.investigate(explicit_urls=[page_url(41)])
        self.assertEqual((read_pages(inv), unread(inv)), (["41", "42"], {}))
        self.assertEqual(unread_around(inv), {f"pages below {page_url(41)}": "the search is not complete: twg returned partial results: 2 pages are hidden"})

    def test_an_answer_without_the_text_does_not_count_as_read(self) -> None:
        self.write("specs/twg-confluence-41.json", json.dumps({"data": {"id": "41", "title": "Checkout", "summary": {"excerpt": "The li..."}}}))
        inv = self.investigate(twg=False, explicit_urls=[page_url(41)])
        self.assertEqual((read_pages(inv), unread(inv)), ([], {page_url(41): "the answer has no text of it"}))
        self.assertEqual([(h["arguments"]["contentId"], h["arguments"]["detail"]) for h in inv["mcp_handoff_queries"]], [("41", "full")])

    def test_a_page_about_the_screen_comes_next_wherever_it_was_linked(self) -> None:
        self.add_page(41, "Index", " ".join(page_url(n) for n in range(51, 60)))
        for n in range(51, 60):
            self.add_page(n, f"Part {n}", f"[SCR-012 rules]({page_url(61)})" if n == 51 else "text")
        self.add_page(61, "SCR-012 rules")
        inv = self.investigate(explicit_urls=[page_url(41)], screen_ids=["SCR-012"], limits={"max_confluence_pages": 6})
        self.assertEqual(sorted(read_pages(inv)), ["41", "51", "52", "53", "54", "61"])

    def test_what_a_page_links_has_a_place_beside_all_that_the_searches_find(self) -> None:
        for n in range(51, 63):
            self.add_page(n, f"SCR-01{n % 2} part {n}", " ".join(page_url(m) for m in range(71, 81)), found_by=f'title ~ "SCR-01{n % 2}"')
        for n in range(71, 81):
            self.add_page(n, f"Part {n}")
        inv = self.investigate(screen_ids=["SCR-010", "SCR-011"])
        self.assertEqual((len(read_pages(inv)), [ref for ref in unread_around(inv) if not ref.startswith(("pages below", "pages about"))]), (12 + 10, []))

    def test_a_long_list_of_pages_takes_turns_with_a_short_one(self) -> None:
        for n in (*range(51, 57), *range(61, 67), 71):
            self.add_page(n, f"Part {n}")
        self.add_page(41, "Index", " ".join(page_url(n) for n in range(61, 67)))
        self.add_page(42, "Notes", page_url(71))
        self.twg.children["41"] = [{"type": "page", "id": str(n), "title": f"Part {n}"} for n in range(51, 57)]
        inv = self.investigate(explicit_urls=[page_url(41), page_url(42)], limits={"max_confluence_pages": 7})
        self.assertEqual(sorted(read_pages(inv)), ["41", "42", "51", "52", "61", "62", "71"], "two below, two that the page links, and the one that the other page links")

        self.twg.found['"PAY-7"'] = [{"source": "confluence", "url": page_url(42), "title": "Notes", "snippet": "for PAY-7"}]
        self.add_page(41, "SCR-012 index", " ".join(page_url(n) for n in range(61, 67)), found_by='title ~ "SCR-012"')
        inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], limits={"max_confluence_pages": 5})
        self.assertEqual({p["page_id"]: p["relevance_score"] for p in inv["confluence_pages"] if p["page_id"] in ("41", "42")}, {"41": 80, "42": 55})
        self.assertEqual(sorted(read_pages(inv)), ["41", "42", "51", "61", "71"], "the page that seems best has no right to all places")
        self.twg.children = {"42": self.twg.children["41"]}
        inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], limits={"max_confluence_pages": 3})
        self.assertEqual(sorted(read_pages(inv)), ["41", "42", "61"], "it has the first one")

    def test_links_are_followed_until_nothing_is_left(self) -> None:
        for n in range(41, 46):
            self.add_page(n, f"Part {n}", page_url(n + 1))
        inv = self.investigate(explicit_urls=[page_url(41)])
        self.assertEqual(sorted(read_pages(inv)), ["41", "42", "43", "44", "45"])
        (reason,) = unread_around(inv).values()
        self.assertIn("page 46 not found", reason)

    def test_a_page_that_the_own_page_links_comes_before_one_that_another_page_links(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", page_url(41), issuelinks=[{"outwardIssue": {"key": "PAY-8"}}])
        self.twg.add_issue("PAY-8", "Mail", page_url(42))
        self.add_page(41, "Rules", f"{page_url(43)} {page_url(45)}")
        self.add_page(42, "Mails", page_url(44))
        for n in (43, 44, 45, 46):
            self.add_page(n, "Details")
        self.twg.children["42"] = [{"type": "page", "id": str(n), "title": "Details"} for n in (45, 46)]
        inv = self.investigate(jira_keys=["PAY-7"], limits={"max_confluence_pages": 4})
        self.assertEqual((sorted(read_pages(inv)), len(unread_around(inv))), (["41", "42", "43", "45"], 2))

    def test_the_text_of_a_page_may_be_in_a_file_of_its_own(self) -> None:
        text = self.write("twg-output/page.md", f"Design: {design_url('1-2')}")
        self.twg.pages["41"] = {"pageId": "41", "title": "Checkout", "body": {"outputFile": str(text)}}
        self.twg.pages["42"] = {"pageId": "42", "title": "Storage", "body": {"storage": {"value": "stored text"}}}
        inv = self.investigate(explicit_urls=[page_url(41), page_url(42)])
        saved = {p["page_id"]: json.loads(Path(p["cached_path"]).read_text(encoding="utf-8"))["data"]["markdown"] for p in inv["confluence_pages"]}
        self.assertEqual(saved, {"41": f"Design: {design_url('1-2')}", "42": "stored text"})
        self.assertEqual([t["found_in"] for t in inv["figma_targets"]], ["confluence:41"])

    def saved(self, page_id: int) -> Dict[str, Any]:
        return json.loads((self.tmp / f"specs/twg-confluence-{page_id}.json").read_text(encoding="utf-8"))["data"]

    def test_a_page_is_read_in_the_form_that_has_all_of_it(self) -> None:
        self.twg.add_page("41", "Checkout", "The name is needed.", html='<p>The name is <span data-type="status">OPTIONAL</span></p>')
        for formats, text, missing in ((["html", "md"], "The name is OPTIONAL", []), (["md"], "The name is needed.", ["what Markdown has no form for, such as status marks and macros"])):
            self.twg.formats = formats
            self.assertEqual(read_pages(self.investigate(explicit_urls=[page_url(41)], options={"refresh": True})), ["41"])
            self.assertEqual((self.saved(41)["markdown"], self.saved(41)["missing"]), (text, missing))

    def test_the_comments_on_a_page_belong_to_it(self) -> None:
        self.add_page(41, "Checkout", "At most 500 rows.")
        self.add_page(42, "Refunds", "Once a day.")
        self.add_page(43, "Refunds of last year")
        ann, bo = {"displayName": "Ann"}, {"displayName": "Bo"}
        self.twg.comments["41"] = [
            {"author": ann, "inlineOriginalSelection": "500 rows", "body": {"value": f"Per day? See {page_url(43)}"}, "replies": [{"author": bo, "body": {"value": "Per file"}}]},
            {"author": bo, "resolutionStatus": "resolved", "body": {"value": "A typo"}},
        ]
        self.twg.comments["42"] = [{"author": ann, "body": {"value": f"Question {n}"}} for n in range(260)]
        self.assertEqual(read_pages(self.investigate(explicit_urls=[page_url(41), page_url(42)])), ["41", "42", "43"])
        said = f'- [Ann, about "500 rows"] Per day? See {page_url(43)}\n- [Bo, in reply] Per file\n- [Bo, resolved] A typo'
        self.assertEqual((self.saved(41)["markdown"], self.saved(41)["missing"]), (f"At most 500 rows.\n\n## Comments\n\n{said}", []))
        self.assertEqual((self.saved(42)["markdown"].count("Question"), self.saved(42)["missing"]), (250, ["the comments after the first 250"]))

    def test_what_an_answer_says_about_the_rest_of_a_page_is_kept(self) -> None:
        self.add_page(41, "Checkout")
        for command, said, missing in (
            ("content get", {"warnings": ["2 macros have no text"]}, ["twg warns: 2 macros have no text"]),
            ("comments list", {"resultInfo": {"partial": True}}, ["some comments: twg returned partial results"]),
        ):
            self.twg.left_out = {command: said}
            self.investigate(explicit_urls=[page_url(41)], options={"refresh": True})
            self.assertEqual((self.saved(41)["missing"], self.saved(41)["comments_missed"]), (missing, ""))

    def test_what_was_saved_can_be_left_aside(self) -> None:
        self.add_page(41, "Checkout", "The new text.")
        self.write("specs/twg-confluence-41.json", json.dumps({"id": "41", "title": "Checkout", "body": "The old text."}))
        for use_cache, text in ((True, "The old text."), (False, "The new text.")):
            self.investigate(explicit_urls=[page_url(41)], options={"use_cache": use_cache})
            self.assertEqual(self.saved(41)["markdown"], text)

    def test_a_saved_page_has_the_same_text_when_it_is_read_again(self) -> None:
        self.twg.add_page("41", "Tags", "", html="<p>&lt;table&gt; is a tag, and &lt;b&gt; is one</p>")
        for _ in range(2):
            self.investigate(explicit_urls=[page_url(41)])
            self.assertEqual((self.saved(41)["markdown"], page_to_markdown(self.saved(41))), ("<table> is a tag, and <b> is one",) * 2)

    def test_the_most_relevant_pages_are_read_first(self) -> None:
        self.add_page(41, "Linked in the pull request")
        self.add_page(42, "SCR-012 checkout", found_by='title ~ "SCR-012"')
        self.add_page(43, "Notes about SCR-012 and more", found_by='title ~ "SCR-012"')
        inv = self.investigate(explicit_urls=[page_url(41)], screen_ids=["SCR-012"], limits={"max_confluence_pages": 2})
        self.assertEqual(read_pages(inv), ["41", "42"])
        self.assertEqual(unread(inv), {}, "a page that only a search found is no gap in the spec")
        self.assertEqual(unread_around(inv), {"Notes about SCR-012 and more": "over the limit max_confluence_pages=2"})
        self.assertEqual(read_pages(self.investigate(explicit_urls=[page_url(41)], screen_ids=["SCR-012"], options={"max_pages_override": 1})), ["41"])

    def test_the_pages_of_the_ticket_are_read_before_the_pages_of_other_tickets(self) -> None:
        self.twg.add_issue("PAY-7", "Limit", page_url(49), parent={"key": "PAY-1"}, issuelinks=[{"outwardIssue": {"key": "PAY-8"}}])
        self.twg.add_issue("PAY-1", "Epic", page_url(42))
        self.twg.add_issue("PAY-8", "Mail", page_url(41))
        for page_id in (41, 42, 49):
            self.add_page(page_id, f"Page {page_id}")
        for most, expected in ((3, ["49", "42", "41"]), (1, ["49"])):
            inv = self.investigate(jira_keys=["PAY-7"], limits={"max_confluence_pages": most})
            self.assertEqual(read_pages(inv), expected)
            self.assertEqual(unread(inv), {}, "only a page that the ticket itself links is a gap in the spec")
            self.assertEqual(len(unread_around(inv)), 3 - most)

    def test_pages_that_count_alike_are_read_in_the_order_of_their_links(self) -> None:
        for page_id in (41, 42, 43):
            self.add_page(page_id, "Rules")
        self.twg.add_issue("PAY-7", "Limit", f"First {page_url(43)}, then {page_url(41)} and {page_url(42)}")
        inv = self.investigate(jira_keys=["PAY-7"], limits={"max_confluence_pages": 2})
        self.assertEqual((read_pages(inv), list(unread(inv))), (["43", "41"], [page_url(42)]))

    def test_a_linked_page_over_the_limit_is_reported(self) -> None:
        for page_id in (41, 42, 43):
            self.add_page(page_id, "Rules")
        inv = self.investigate(explicit_urls=[page_url(41), page_url(42), page_url(43)], limits={"max_confluence_pages": 2})
        self.assertEqual(unread(inv), {page_url(43): "over the limit max_confluence_pages=2"})


class ClosestFirstTests(InvestigationTestCase):
    """A limit should hit what is about something else. The titles, and the lines around the links, are compared with the code and the screen of the change."""

    CODE = ({"filename": "svc/orders/totals.go", "patch": "@@ -0,0 +1,2 @@\n+func (s *Server) LoadMonthlyTotals(ctx Context) error {\n+\treturn nil"},)

    def find(self, *pages: Tuple[int, str, str], text: str = "text") -> None:
        """What a search for the ticket finds: the number of each page, its title, and the line that the search shows."""
        for n, title, _ in pages:
            self.add_page(n, title, text)
        self.twg.found['"PAY-7"'] = [{"source": "confluence", "url": page_url(n), "title": title, "snippet": shown} for n, title, shown in pages]

    def test_a_page_with_a_function_of_the_change_in_its_title_is_read_first(self) -> None:
        self.find((51, "Release notes", ""), (52, "API page - loadMonthlyTotals", ""), (53, "Orders", "for PAY-7"))
        for most, pages in ((1, ["52"]), (2, ["52", "53"]), (9, ["52", "53", "51"])):
            inv = self.investigate(jira_keys=["PAY-7"], files=self.CODE, limits={"max_confluence_pages": most})
            self.assertEqual(read_pages(inv), pages, "and the last one is read too when there is room: a search for the ticket found it")

    def test_a_page_about_the_ticket_says_which_screen_the_change_is_about(self) -> None:
        self.twg.add_issue("PAY-7", "Orders", "text", issuelinks=[{"outwardIssue": {"key": "PAY-8"}}])
        self.twg.add_issue("PAY-8", "SCR-099 mails", "text")
        shown, in_the_text = ("for PAY-7", "text"), ("", "Ticket: PAY-7")
        for says, text in (shown, in_the_text):
            self.find((51, "Release notes", ""), (52, "SCR-012 mapping", says), (53, "[PRD] SCR-012", ""), text=text)
            inv = self.investigate(jira_keys=["PAY-7"])
            self.assertEqual(inv["pr_signals"]["screen_ids"], ["SCR-012"], "the screen of the linked ticket was only a guess")
            self.assertEqual({p["page_id"]: p["relevance_score"] for p in inv["confluence_pages"]}["53"], 80)
            for old in (self.tmp / "specs").glob("*.json"):
                old.unlink()

    def test_the_links_near_words_of_the_change_come_first(self) -> None:
        titles = {61: "Mails", 62: "Limits", 63: "Rows", 64: "Colours", 65: "Buyers"}
        for n, title in titles.items():
            self.add_page(n, title)
        self.add_page(41, "Index", "\n".join([
            f"- [Mails]({page_url(61)}) and [limits]({page_url(62)})", "## Monthly totals", f"- [Rows]({page_url(63)})", "## Others", f"- [Colours]({page_url(64)})", f"- The monthly totals for [buyers]({page_url(65)})",
        ]))
        inv = self.investigate(explicit_urls=[page_url(41)], files=self.CODE, limits={"max_confluence_pages": 3})
        self.assertEqual(sorted(read_pages(inv)), ["41", "63", "65"], "the heading counts, and the rest of the line")

    def test_a_link_that_is_struck_out_comes_last(self) -> None:
        write_workbook(self.tmp / "screens.xlsx", {"Designs": [["Old list", design_url("1-2")], ["List", design_url("1-3")]]}, looks={"Designs": {"A1": "strike", "B1": "strike"}})
        self.twg.add_issue("PAY-7", "Orders", f"- ~~[Old row]({design_url('1-4')})~~\n- [Row]({design_url('1-5')})")
        inv = self.investigate(jira_keys=["PAY-7"], options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits={"max_figma_nodes": 2})
        self.assertEqual({t["normalized_node_id"] for t in inv["figma_targets"]}, {"1:3", "1:5"})
        self.assertEqual((unread(inv), sorted(unread_around(inv))), ({}, ["Old list", "Old row"]), "and it is no gap in the spec")

    def test_an_issue_that_is_struck_out_comes_last(self) -> None:
        asked: List[int] = []

        def fetch(_owner: str, _repo: str, number: int) -> Tuple[Dict[str, Any], None]:
            asked.append(number)
            return {"title": f"Issue {number}", "body": "~~See #73~~\n\nSee #74" if number == 72 else "text"}, None

        issues = github_issues.extract_github_issue_refs({"prs": [{"owner": "acme", "repo": "shop", "number": 5, "body": "~~Fixes #71~~\n\nFixes #72\n\n~~#75~~"}]})
        self.twg.add_issue("PAY-7", "Orders", "https://github.com/acme/shop/issues/75 https://github.com/acme/shop/issues/76")
        for most, unread_ones in ((9, {}), (4, {"acme/shop#71, acme/shop#73": "only mentioned, and over the limit max_github_issues=4"})):
            asked.clear()
            inv = self.investigate(jira_keys=["PAY-7"], github_issues=issues, limits={"max_github_issues": most}, options={"gh_issue_fetcher": fetch, "refresh": True})
            self.assertEqual((asked, unread(inv), unread_around(inv)), ([72, 74, 75, 76, 71, 73][:most], {}, unread_ones))

    def test_what_the_ticket_strikes_out_does_not_come_first_in_a_given_file(self) -> None:
        write_workbook(self.tmp / "screens.xlsx", {"Designs": [["List", design_url("1-3"), page_url(43)], ["Old row", design_url("1-4"), page_url(44)]]})
        old = f"~~[Old row]({design_url('1-4')}) and [Old rules]({page_url(44)})~~"
        for number in (43, 44):
            self.add_page(number, f"Page {number}")
        self.twg.add_issue("PAY-7", "Orders", old)
        for exported in ([], [self.write("PAY-7.md", old)]):
            with self.subTest(exported=bool(exported)):
                inv = self.investigate(
                    primary_jira_keys=["PAY-7"], jira_keys=["PAY-7"], options={"doc_paths": [self.tmp / "screens.xlsx", *exported]}, limits={"max_figma_nodes": 1, "max_confluence_pages": 1},
                )
                self.assertEqual(([t["normalized_node_id"] for t in inv["figma_targets"]], read_pages(inv)), (["1:3"], ["43"]))
            self.twg.issues.clear()

    def test_the_places_for_pages_go_to_the_screen_of_the_change_too(self) -> None:
        rows = [[f"SCR-{n:03}", f"Screen {n}", page_url(500 + n)] for n in range(10, 20)]
        write_workbook(self.tmp / "screens.xlsx", {"Screens": [*rows, ["Common rules", "", page_url(700)]]})
        for n in (*range(510, 520), 700):
            self.add_page(n, f"Page {n}")
        limits, options = {"max_confluence_pages": 2}, {"doc_paths": [self.tmp / "screens.xlsx"]}
        inv = self.investigate(screen_ids=["SCR-017"], options=options, limits=limits)
        self.assertEqual(read_pages(inv), ["517", "700"], "the page of the screen, then the one that is linked for no screen")
        contract = self.compile(inv, self.tmp / "screens.xlsx")
        others = [ref for ref, why in unread_around(contract).items() if why.startswith("over the limit max_confluence_pages")]
        self.assertEqual((unread(inv), rk.unread_specs(contract), len(others)), ({}, [], 9), "the pages of other screens are no gaps")
        self.assertEqual(len(unread(self.investigate(options=options, limits=limits))), 9, "nobody knows the screen of the change")

    def test_a_page_says_by_its_title_which_screen_it_is_about(self) -> None:
        """Also when a row links it for another screen, and when only a search found it."""
        write_workbook(self.tmp / "screens.xlsx", {"Screens": [["Rules", page_url(41)], ["SCR-013 uses", page_url(42)]]})
        self.add_page(41, "Rules")
        self.add_page(42, "SCR-012 Orders", found_by='title ~ "SCR-012"')
        limits = {"max_confluence_pages": 1}
        self.assertEqual(read_pages(self.investigate(screen_ids=["SCR-012"], options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits=limits)), ["42"])
        self.add_page(51, "SCR-013 SendMail", found_by='title ~ "SendMail"')
        self.add_page(52, "SendMail", found_by='title ~ "SendMail"')
        self.assertEqual(read_pages(self.investigate(screen_ids=["SCR-099"], rpc_ops=["SendMail"], limits=limits)), ["52"])

    def test_the_places_for_tickets_that_a_page_links_go_to_the_screen_of_the_change(self) -> None:
        self.twg.add_issue("PAY-7", "Orders", page_url(41))
        self.add_page(41, "Orders", "\n\n".join(f"SCR-01{n}: https://{SITE}/browse/MAIL-{n}" for n in (4, 3, 2)))
        for n in (2, 3, 4):
            self.twg.add_issue(f"MAIL-{n}", "Mail", "text")
        inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], limits={"max_jira_issues": 2})
        self.assertEqual([t["key"] for rows in inv["jira_context"].values() for t in rows], ["PAY-7", "MAIL-2"])

    def test_an_issue_of_another_screen_that_nobody_can_read_is_no_gap(self) -> None:
        rows = [[name, f"https://github.com/acme/shop/issues/{number}"] for name, number in (("SCR-012", 71), ("SCR-013", 72), ("Rules", 73))]
        write_workbook(self.tmp / "screens.xlsx", {"Screens": rows})
        options = {"doc_paths": [self.tmp / "screens.xlsx"], "gh_issue_fetcher": lambda *_ref: (None, "HTTP 403: Forbidden")}
        inv = self.investigate(screen_ids=["SCR-012"], options=options)
        self.assertEqual((sorted(unread(inv)), list(unread_around(inv))), (["acme/shop#71", "acme/shop#73"], ["acme/shop#72"]))

    def test_a_design_for_no_screen_comes_before_those_for_other_screens(self) -> None:
        write_workbook(self.tmp / "screens.xlsx", {"SCR-013 Mail": [["Mail", design_url("13-1")], ["Order mail", design_url("13-2")]], "SCR-012 List": [["List", design_url("12-1")]]})
        self.add_page(41, "Refund list", f"Design: {design_url('9-9')}")
        self.twg.add_issue("PAY-7", "Orders", page_url(41))
        inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits={"max_figma_nodes": 2})
        self.assertEqual([t["normalized_node_id"] for t in inv["figma_targets"]], ["12:1", "9:9"], "the spec page of the ticket links it")
        book = self.write("other.md", f"Mail: {design_url('13-1')}")
        inv = self.investigate(screen_ids=["SCR-012"], options={"doc_paths": [self.tmp / "screens.xlsx", book]}, limits={"max_figma_nodes": 0})
        self.assertEqual(sorted(unread(inv)), [design_url("12-1"), design_url("13-1")], "one of two documents links it without a word about another screen")

    def test_a_part_of_the_screen_is_no_other_screen(self) -> None:
        """A dialog of `SCR-012` may be `SCR-012_1`, and the whole of `SCR-012_1` is `SCR-012`."""
        names = ["Colors", "SCR-013_1", "SCR-0121", "SCR-012-2", "SCR-012_1", "SCR-012"]
        write_workbook(self.tmp / "screens.xlsx", {"Screens": [[name, design_url(f"1-{n}")] for n, name in enumerate(names)]})
        for own, read, others in (
            ("SCR-012", ["SCR-012"], ["SCR-0121", "SCR-013_1"]),
            ("SCR-012", ["SCR-012", "SCR-012-2", "SCR-012_1"], ["SCR-0121", "SCR-013_1"]),
            ("SCR-012_1", ["SCR-012", "SCR-012_1"], ["SCR-012-2", "SCR-0121", "SCR-013_1"]),
            ("SCR-013", ["SCR-013_1"], ["SCR-012", "SCR-012-2", "SCR-0121", "SCR-012_1"]),
        ):
            with self.subTest(own, places=len(read)):
                inv = self.investigate(screen_ids=[own], options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits={"max_figma_nodes": len(read)})
                self.assertEqual(sorted(names[int(t["normalized_node_id"][2:])] for t in inv["figma_targets"]), read)
                self.assertEqual(sorted(unread_around(inv)), others, "they are for another screen")

    def test_the_title_of_a_page_says_for_which_screen_its_links_are(self) -> None:
        write_workbook(self.tmp / "screens.xlsx", {"Screens": [["Orders", design_url("1-1")], ["SCR-013", design_url("13-1")]]})
        self.twg.add_issue("PAY-7", "Orders", page_url(41))
        self.add_page(41, "[SCR-012] Orders", f"Figma: {design_url('12-1')}\n\nMail: {page_url(42)}")
        self.add_page(42, "[SCR-013] Mail", f"Figma: {design_url('13-1')}")
        note = self.write("SCR-013 notes.md", f"Figma: {design_url('13-2')}")
        inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], options={"doc_paths": [self.tmp / "screens.xlsx", note]}, limits={"max_figma_nodes": 1})
        self.assertEqual((read_pages(inv), [t["normalized_node_id"] for t in inv["figma_targets"]]), (["41", "42"], ["12:1"]))
        self.assertEqual(sorted(unread(inv)), [design_url("1-1"), design_url("13-2")], "somebody gave the file for this review, whatever its name is")

    def test_a_long_list_in_a_page_about_the_screen_does_not_push_out_a_short_one(self) -> None:
        self.twg.add_issue("PAY-7", "Orders", f"{page_url(41)} {page_url(42)}")
        self.add_page(41, "[SCR-012] Orders", " ".join(page_url(n) for n in range(51, 60)))
        self.add_page(42, "Mapping", page_url(61))
        for n in (*range(51, 60), 61):
            self.add_page(n, f"Part {n}")
        inv = self.investigate(jira_keys=["PAY-7"], screen_ids=["SCR-012"], limits={"max_confluence_pages": 5})
        self.assertEqual(sorted(read_pages(inv)), ["41", "42", "51", "52", "61"])

    def test_the_places_for_designs_go_to_the_screen_of_the_change(self) -> None:
        write_workbook(self.tmp / "screens.xlsx", {
            "SCR-011 List": [["List", design_url("11-1")], ["Empty list", design_url("11-2")], ["Row", "SCR-012", design_url("12-1")]],
            "SCR-012 Details": [["Close", "SCR-011"], ["Details", design_url("12-2")], ["Error", design_url("12-3")]],
            "SCR-013 Mail": [["Mail", design_url("13-1")]],
        }, links={"SCR-012 Details": {"A1": design_url("11-1")}})
        self.find((52, "SCR-012 mapping", "for PAY-7"))
        self.twg.add_issue("PAY-7", "Orders", "text")
        inv = self.investigate(jira_keys=["PAY-7"], options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits={"max_figma_nodes": 3})
        self.assertEqual([(t["normalized_node_id"], t["screen_hint"]) for t in inv["figma_targets"]], [("12:1", "SCR-012"), ("12:2", "SCR-012"), ("12:3", "SCR-012")])
        over = "over the limit max_figma_nodes=3"
        self.assertEqual((unread(inv), unread_around(inv)), ({}, {"List": over, "Empty list": over, "Mail": over}), "the designs of other screens are no gaps")
        contract = self.compile(inv, self.tmp / "screens.xlsx")
        names = ["Row SCR-012", "Details", "Error"]
        self.assertEqual([u["title"] for u in rk.unread_specs(contract)], names, "also when the file that links them is read once more")
        self.assertEqual([row["title"] for row in contract["discovery_lineage"] if row["source_type"] == "figma"], names, "the page has both lists")
        self.assertEqual(unread_around(contract), {"List": over, "Empty list": over, "Mail": over})
        inv = self.investigate(jira_keys=["PAY-7"], options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits={"max_figma_nodes": 2})
        contract = self.compile(inv, self.tmp / "screens.xlsx")
        self.assertIn(("Error", "over the limit max_figma_nodes=2"), [(u["title"], u["reason"]) for u in rk.unread_specs(contract)], "one of its own screen is a gap")
        inv = self.investigate(options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits={"max_figma_nodes": 5})
        self.assertEqual(unread(inv), {design_url("13-1"): "over the limit max_figma_nodes=5"}, "nobody knows the screen of the change")
        inv = self.investigate(screen_ids=["SCR-012"], explicit_urls=[design_url("13-1")], options={"doc_paths": [self.tmp / "screens.xlsx"]}, limits={"max_figma_nodes": 0})
        self.assertEqual({"13:1", "12:1"} & {ref.rpartition("=")[2].replace("-", ":") for ref in unread(inv)}, {"13:1", "12:1"}, "the pull request links this one itself, whatever the workbook says")

    def test_a_design_that_nobody_read_has_a_name_that_tells_it_from_the_others(self) -> None:
        """A sentence such as `See …` is no name, and neither is that of a file, which has many designs."""
        write_workbook(self.tmp / "screens.xlsx", {"List": [["Orders"], ["Mail"]]}, links={"List": {"A1": design_url("1-1")}})
        for text, name in (
            (f"See {design_url('1-2')}", "Shop: See"), (f"- 一覧画面：{design_url('1-2')}", "Shop: 一覧画面"), (f"[Error]({design_url('1-2')})", "Error"),
            (f"| SCR-012 | Orders | {design_url('1-2')} |", "SCR-012 Orders"), (f"See {design_url('1-2')}\n\n[Error]({design_url('1-2')})", "Error"),
            (design_url("1-2"), "Shop"), (f"{design_url('1-2')}\n\nSee {design_url('1-2')}", "Shop: See"), (f"See {design_url('1-2').replace('/Shop', '')}", None), ("text", "Orders"),
        ):
            self.twg.add_issue("PAY-7", "Orders", text)
            inv = self.investigate(jira_keys=["PAY-7"], options={"doc_paths": [self.tmp / "screens.xlsx"], "use_cache": False}, limits={"max_figma_nodes": 0})
            self.assertEqual([u.get("title") for u in inv["unavailable_sources"] if u["type"] == "figma"][0], name, text)


class DesignTests(InvestigationTestCase):
    """Designs are read with a token, or by the agent through the Figma MCP."""

    def mcp(self) -> Any:
        (self.tmp / "home/.gemini/antigravity/mcp/figma_figma").mkdir(parents=True)

    def tools(self, target: Dict[str, Any]) -> List[str]:
        return [call["tool"] for call in target["mcp_calls"]]

    def test_only_the_first_designs_are_planned_in_full(self) -> None:
        self.mcp()
        inv = self.investigate(limits={"max_figma_design_context_nodes": 1}, explicit_urls=[design_url("1-2"), design_url("3-4"), design_url()])
        self.assertEqual({t["status"] for t in inv["figma_targets"]}, {"pending_mcp"})
        self.assertEqual(
            [self.tools(t) for t in inv["figma_targets"]],
            [["get_design_context", "get_comments", "get_screenshot"], ["get_metadata", "get_comments", "get_screenshot"], ["get_metadata", "get_comments"]],
        )
        self.assertEqual([t["mcp_calls"][0]["arguments"].get("nodeId") for t in inv["figma_targets"]], ["1:2", "3:4", None])
        self.assertEqual(len(inv["mcp_handoff_queries"]), 8)

    def test_what_an_outline_of_a_design_does_not_have_is_said(self) -> None:
        def missing(**more: Any) -> List[Any]:
            for node in ("1:2", "3:4"):
                self.write(f"specs/figma-items-{FIGMA_KEY}_{node.replace(':', '_')}.json", json.dumps({"status": "ok", "items": [{"label": "Pay"}], "comments": [], **more}))
            inv = self.investigate(limits={"max_figma_design_context_nodes": 1}, explicit_urls=[design_url("1-2"), design_url("3-4")])
            return [t.get("missing") for t in inv["figma_targets"]]

        whole, (outline,) = missing()
        self.assertEqual((whole, "max_figma_design_context_nodes=1" in outline), (None, True), outline)
        self.assertEqual(missing(missing=[]), [None, None], "this one was read with a token, and says itself what it has not")

    def test_other_kinds_of_figma_files(self) -> None:
        self.mcp()
        expected = {
            "board": ["get_figjam", "get_screenshot", "get_comments"],
            "make": ["get_design_context", "get_comments"],
            "slides": ["get_comments"],
        }
        for kind, tools in expected.items():
            inv = self.investigate(explicit_urls=[design_url("1-2", kind=kind)])
            self.assertEqual(self.tools(inv["figma_targets"][0]), tools, kind)

    def test_a_design_over_the_limit_is_reported(self) -> None:
        inv = self.investigate(limits={"max_figma_nodes": 1}, explicit_urls=[design_url("1-2"), design_url("3-4"), design_url("3-4") + "&t=x"])
        self.assertEqual([t["normalized_node_id"] for t in inv["figma_targets"]], ["1:2"])
        self.assertEqual(inv["unavailable_sources"], [{"type": "figma", "ref": design_url("3-4"), "reason": "over the limit max_figma_nodes=1", "title": "Shop"}])

    def test_a_design_that_only_another_document_links_is_listed_over_the_limit_too(self) -> None:
        self.add_page(41, "Checkout", design_url("3-4"))
        inv = self.investigate(limits={"max_figma_nodes": 1}, explicit_urls=[design_url("1-2"), page_url(41)], figma={})
        self.assertEqual(unread(inv), {design_url("3-4"): "over the limit max_figma_nodes=1"}, "a page of the change links it")
        self.twg.add_issue("PAY-7", "Limit", design_url("1-2"), issuelinks=[{"outwardIssue": {"key": "PAY-8"}}])
        self.twg.add_issue("PAY-8", "Mail", design_url("5-6"))
        inv = self.investigate(limits={"max_figma_nodes": 1}, jira_keys=["PAY-7"])
        self.assertEqual((unread(inv), [u["ref"] for u in inv["unavailable_sources"]]), ({}, [design_url("5-6")]))

    def test_a_saved_design_that_a_found_page_links_is_one_of_this_change(self) -> None:
        self.add_page(41, "SCR-012 checkout", self.add_design("1-2", "Pay now"), found_by='title ~ "SCR-012"')
        inv = self.investigate(screen_ids=["SCR-012"], options={"refresh": True})
        self.assertEqual(([t["status"] for t in inv["figma_targets"]], unread_around(inv)), (["parsed"], {}))

    def test_a_node_number_next_to_a_known_file_name_is_a_link(self) -> None:
        self.add_page(41, "SCR-012 checkout", "ShopApp — node 14660-367710, and no node here: ShopApp")
        inv = self.investigate(explicit_urls=[page_url(41)], figma={"files": {"ShopApp": FIGMA_KEY}})
        self.assertEqual([(t["normalized_node_id"], t["screen_hint"]) for t in inv["figma_targets"]], [("14660:367710", "SCR-012")])
        self.add_page(42, "Checkout", "ShopAppの14660-367711を参照")
        inv = self.investigate(explicit_urls=[page_url(42)], figma={"files": {"ShopApp": FIGMA_KEY}})
        self.assertEqual([t["normalized_node_id"] for t in inv["figma_targets"]], ["14660:367711"])

    def test_a_token_reads_text_states_comments_and_the_picture(self) -> None:
        button = {"id": "1:3", "type": "TEXT", "name": "cta", "characters": "Pay\n now *"}
        hidden = {"id": "1:4", "type": "TEXT", "name": "old", "characters": "Old text", "visible": False}
        error = {"id": "1:5", "type": "FRAME", "name": "Error state", "children": [{"id": "1:6", "type": "TEXT", "name": "msg", "characters": "Limit reached"}]}
        root = {"id": "1:2", "type": "FRAME", "name": "Checkout button", "children": [button, hidden, error]}
        comments = [
            {"message": "Use the new red", "user": {"handle": "kim"}, "client_meta": {"node_id": "1:5"}},
            {"message": "done", "resolved_at": "2026-01-01"},
        ]
        asked: List[str] = []

        def fetch(endpoint: str, token: str) -> Tuple[Dict[str, Any], None]:
            asked.append(endpoint.split("?")[0].replace(FIGMA_KEY, "KEY"))
            if endpoint.startswith("images/"):
                return {"images": {"1:2": "https://figma/pic.png", "9:9": None}}, None
            return ({"comments": comments} if endpoint.endswith("/comments") else {"nodes": {"1:2": {"document": root}}}), None

        def download(url: str, target: Path) -> bool:
            target.parent.mkdir(exist_ok=True)
            target.write_bytes(b"png")
            return True

        options = {"figma_token": "t", "figma_fetcher": fetch, "image_downloader": download}
        inv = self.investigate(options=options, explicit_urls=[design_url("1-2"), design_url("9-9")])
        first = inv["figma_targets"][0]
        design = json.loads(Path(first["items_json_path"]).read_text(encoding="utf-8"))
        self.assertEqual([(i["label"], i["type"], i["required"], i["node"]) for i in design["items"]], [("Pay now *", "button", True, "1:3"), ("Limit reached", "message", None, "1:6")])
        self.assertEqual([(s["name"], s["node"]) for s in design["states"]], [("error", "1:5")])
        self.assertIn("Limit reached", design["states"][0]["note"])
        self.assertEqual(design["comments"], [{"author": "kim", "message": "Use the new red", "node": "1:5"}, {"author": "", "message": "done", "node": "1:2", "kind": "resolved comment"}])
        self.assertTrue(Path(first["screenshot_path"]).is_file())
        self.assertEqual([t["status"] for t in inv["figma_targets"]], ["parsed", "parsed"])
        self.assertEqual(asked.count("files/KEY/comments"), 1, "the comments of a file are read once")

    def read_with_a_token(self, url: str, root: Dict[str, Any], comments: Any = (), links: Any = (), **more: Any) -> Dict[str, Any]:
        """What is saved of a design. `comments` and `links` are those of its file, or why Figma does not give them. `more` is what it says about components."""

        def fetch(endpoint: str, token: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            for name, rows in (("comments", comments), ("dev_resources", links)):
                if endpoint.endswith(f"/{name}"):
                    return (None, rows) if isinstance(rows, str) else ({name: list(rows)}, None)
            return {"nodes": {"1:2": {"document": root, **more}}} if "/nodes" in endpoint else {"document": root, **more}, None

        for old in (self.tmp / "specs").glob("figma-*"):
            old.unlink()
        inv = self.investigate(options={"figma_token": "t", "figma_fetcher": fetch, "image_downloader": lambda *_: False}, explicit_urls=[url])
        saved: Dict[str, Any] = json.loads(Path(inv["figma_targets"][0]["items_json_path"]).read_text(encoding="utf-8"))
        return saved

    def test_all_words_of_a_design_are_kept(self) -> None:
        deep: Dict[str, Any] = {"id": "4:1", "type": "TEXT", "characters": "Deep label"}
        for _ in range(40):
            deep = {"type": "FRAME", "name": "box", "children": [deep]}
        labels = [{"id": f"2:{n}", "type": "TEXT", "characters": f"Label {n}"} for n in range(300)]
        states = [{"id": f"5:{n}", "type": "FRAME", "name": f"Error {n}"} for n in range(60)]
        note = {"id": "3:1", "type": "STICKY", "characters": "Ask the bank"}
        root = {"id": "1:2", "type": "FRAME", "children": [*labels, *states, note, {"type": "TEXT", "characters": "w " * 400}, deep]}
        design = self.read_with_a_token(design_url("1-2"), root, [{"message": "y" * 900}])
        said = [i["label"] for i in design["items"]]
        self.assertEqual((len(said), said[300:]), (303, ["Ask the bank", ("w " * 400).strip(), "Deep label"]))
        self.assertEqual((len(design["states"]), design["comments"][0]["message"], design["missing"]), (60, "y" * 900, []))

    def test_what_designers_write_for_developers_is_kept(self) -> None:
        pay = {"id": "1:3", "type": "FRAME", "name": "Pay", "devStatus": {"type": "READY_FOR_DEV", "description": "The button is new"}, "annotations": [{"label": "Only for\nguests", "properties": [{"type": "width"}]}, {"labelMarkdown": "**Not** for tips"}]}
        old = {"id": "1:4", "type": "FRAME", "name": "Old", "devStatus": {"type": "COMPLETED"}, "annotations": [{"properties": [{"type": "fills"}]}]}
        parts = {"7:1": {"name": "Card", "description": "Only one\non each screen", "documentationLinks": [{"uri": "https://acme.io/card"}]}, "7:2": {"name": "Icon", "description": ""}}
        for url in (design_url("1-2"), design_url()):
            design = self.read_with_a_token(url, {"id": "1:2", "type": "FRAME", "name": "Checkout", "children": [pay, old]}, components=parts, componentSets={"8:1": {"name": "Buttons", "description": "Red ones delete"}})
            self.assertEqual([(c["kind"], c["message"], c["node"]) for c in design["comments"]], [("annotation", "Only for guests", "1:3"), ("annotation", "**Not** for tips", "1:3"), ("ready for dev", "The button is new", "1:3")])
            self.assertEqual(design["notes"], {"component Card": "Only one on each screen, https://acme.io/card", "component Buttons": "Red ones delete"})
        self.assertNotIn("notes", self.read_with_a_token(design_url("1-2"), old))

    def test_a_text_of_a_design_says_what_is_struck_out_and_where_it_leads(self) -> None:
        def text(words: str, looks: Sequence[int] = (), lines: Sequence[str] = (), **style: Any) -> Dict[str, Any]:
            table = {"1": {"textDecoration": "STRIKETHROUGH"}, "2": {"hyperlink": {"type": "URL", "url": "https://acme.io/rules"}}, "3": {"fontVariantPosition": "SUPER"}, "4": {"hyperlink": {"type": "NODE", "nodeID": "1:9"}}}
            return {"id": "1:3", "type": "TEXT", "characters": words, "style": style, "characterStyleOverrides": list(looks), "styleOverrideTable": table, "lineTypes": list(lines)}

        for node, label in (
            (text("At most 50 100 rows", [0] * 8 + [1, 1]), "At most ~~50~~ 100 rows"), (text("Old rule\nNo files", textDecoration="STRIKETHROUGH"), "~~Old rule~~ ~~No files~~"),
            (text("😀 See the rules, or the next page", [0] * 7 + [2] * 9 + [0] * 5 + [4] * 13), "😀 See [the rules](https://acme.io/rules), or the next page"),
            (text("106 rows", [0, 0, 3]), "10^6 rows"), (text("Rules\nOnly CSV\n\nAt most 50 rows\n", lines=["NONE", "UNORDERED", "UNORDERED", "ORDERED"]), "Rules - Only CSV - At most 50 rows"),
            ({"id": "1:3", "type": "STICKY", "characters": "Ask the bank"}, "Ask the bank"),
        ):
            with self.subTest(label):
                self.assertEqual([item["label"] for item in self.read_with_a_token(design_url("1-2"), node)["items"]], [label])

    def test_a_board_says_what_leads_to_what(self) -> None:
        numbers = itertools.count(1)

        def line(start: Any, end: Any, words: str = "", caps: Tuple[str, str] = ("NONE", "LINE_ARROW")) -> Dict[str, Any]:
            ends = {"connectorStart": start, "connectorEnd": end, "connectorStartStrokeCap": caps[0], "connectorEndStrokeCap": caps[1]}
            return {"id": f"9:{next(numbers)}", "type": "CONNECTOR", "name": "Connector line", "characters": words, **ends}

        order, mail, refunds = ({"endpointNodeId": f"1:{n}"} for n in (3, 4, 5))
        boxes = [{"id": "1:3", "type": "STICKY", "characters": "Order saved"}, {"id": "1:4", "type": "SHAPE_WITH_TEXT", "characters": "Mail sent"}, {"id": "1:5", "type": "SECTION", "name": "Refunds", "children": []}]
        lines = [
            line(order, mail, "paid"), line(mail, refunds), line({"position": {"x": 1}}, mail), line(None, None),
            line(order, mail, "undo", ("TRIANGLE_ARROW", "NONE")), line(order, refunds, "", ("LINE_ARROW", "LINE_ARROW")), line(mail, order, "", ("NONE", "NONE")),
        ]
        cards = [{"id": "1:6", "type": "LINK_UNFURL", "name": "PAY-7: Refunds"}, {"id": "1:7", "type": "EMBED", "name": "Demo film"}]
        design = self.read_with_a_token(design_url("1-2"), {"id": "1:2", "type": "SECTION", "name": "Flow", "children": [*lines, *boxes, *cards]})
        self.assertEqual([i["label"] for i in design["items"] if i["type"] == "connector"], [
            "Order saved → Mail sent: paid", "Mail sent → Refunds", "? → Mail sent", "Order saved ← Mail sent: undo", "Order saved ↔ Refunds", "Mail sent — Order saved",
        ])
        self.assertEqual([(i["type"], i["label"]) for i in design["items"] if i["type"] != "connector"], [("sticky", "Order saved"), ("shape_with_text", "Mail sent"), ("link_unfurl", "PAY-7: Refunds"), ("embed", "Demo film")])

    def test_where_a_design_leads_to_is_kept(self) -> None:
        def on_click(**action: Any) -> List[Dict[str, Any]]:
            return [{"trigger": {"type": "ON_CLICK"}, "actions": [action, None]}, {"trigger": None}]

        buttons = [
            {"id": "1:3", "type": "TEXT", "name": "t", "characters": "Cancel", "interactions": on_click(type="NODE", destinationId="1:7", navigation="NAVIGATE")},
            {"id": "1:4", "type": "FRAME", "name": "Help", "interactions": on_click(type="NODE", destinationId="5:6", navigation="OVERLAY") + on_click(type="URL", url="https://acme.io/help")},
            {"id": "1:5", "type": "FRAME", "name": "Pay", "interactions": on_click(type="NODE", destinationId="1:6", navigation="CHANGE_TO") + on_click(type="BACK")},
            {"id": "1:7", "type": "FRAME", "name": "Cart"},
        ]
        links = [{"name": "Rules of the cart", "url": "https://acme.io/cart", "node_id": "1:7"}, {"name": "Another screen", "url": "https://acme.io/other", "node_id": "8:8"}]
        root = {"id": "1:2", "type": "FRAME", "name": "Checkout", "children": buttons}
        design = self.read_with_a_token(design_url("1-2"), root, links=links)
        self.assertEqual(design["notes"], {"Cancel (1:3) leads to": "Cart", "Help (1:4) leads to": "node 5:6, https://acme.io/help", "Cart (1:7) is linked to": "[Rules of the cart](https://acme.io/cart)"})
        self.assertEqual(self.read_with_a_token(design_url("1-2"), root, links="Figma REST HTTP 403")["missing"], ["the links that Dev Mode shows (Figma REST HTTP 403)"])

    def test_a_state_shows_only_words_that_hold(self) -> None:
        words = [{"id": "1:4", "type": "TEXT", "characters": "Old", "style": {"textDecoration": "STRIKETHROUGH"}}, {"id": "1:5", "type": "TEXT", "characters": "Hidden", "visible": False}, {"id": "1:6", "type": "TEXT", "characters": "Declined"}]
        design = self.read_with_a_token(design_url("1-2"), {"id": "1:2", "type": "FRAME", "name": "Error", "children": words})
        self.assertEqual([state["note"] for state in design["states"]], ["Figma frame/variant `Error` — copy: Declined"])

    def test_a_reply_stands_where_its_comment_does(self) -> None:
        def said(number: str, message: str, below: str = "", **more: Any) -> Dict[str, Any]:
            return {"id": number, "message": message, "parent_id": below, "client_meta": None if below else {"node_id": "1:3"}, "created_at": f"2026-01-0{number}", "resolved_at": None, "user": {"handle": "ux"}, **more}

        comments = [said("5", "No, 100", "1"), said("4", "Really 50?", "1"), said("3", "Fixed", "2"), said("2", "Too small", resolved_at="2026-01-04"), said("1", "At most 50"), said("6", "Lost", "9")]
        design = self.read_with_a_token(design_url("1-2"), {"id": "1:2", "type": "FRAME", "name": "Checkout"}, comments)
        self.assertEqual([(c["message"], c["node"]) for c in design["comments"]], [("At most 50", "1:3"), ("Really 50?", "1:3"), ("No, 100", "1:3"), ("Lost", "1:2")], "what is resolved is on a layer of another design")
        here = {"id": "1:2", "type": "FRAME", "name": "Checkout", "children": [{"id": "1:3", "type": "FRAME", "name": "Limits"}]}
        said_here = [(c["message"], c.get("kind")) for c in self.read_with_a_token(design_url("1-2"), here, comments)["comments"]]
        self.assertEqual(said_here, [("At most 50", None), ("Really 50?", None), ("No, 100", None), ("Lost", None), ("Too small", "resolved comment"), ("Fixed", "resolved comment")])

    def test_the_names_that_designers_give_are_kept(self) -> None:
        def layer(number: int, kind: str, name: str, *children: Dict[str, Any], **more: Any) -> Dict[str, Any]:
            return {"id": f"1:{number}", "type": kind, "name": name, "children": list(children), **more}

        looks = {"State": {"type": "VARIANT", "value": "Locked"}, "Small#1:0": {"type": "BOOLEAN", "value": True}, "Label#2:0": {"type": "TEXT", "value": "Pay"}, "Icon#3:0": {"type": "INSTANCE_SWAP", "value": "9:9"}, "Odd": 5}
        pay = {"id": "1:4", "type": "TEXT", "name": "label", "characters": "Pay"}
        screen = layer(3, "FRAME", "SCR-012 Refund, managers only", pay, layer(5, "INSTANCE", "Button", componentProperties=looks), layer(6, "INSTANCE", "Button", componentProperties=looks), layer(7, "INSTANCE", "Button", componentProperties=[]))
        automatic = [layer(20 + n, "FRAME", name) for n, name in enumerate(("Frame 12", "Group 3", "Vector", "vector 7", "Rectangle 1204", "Vector (Stroke)", "Mask group", "image 5", "", "12", "Component 1"))]
        automatic.append(layer(40, "INSTANCE", "Component 1", componentProperties={"State": {"type": "VARIANT", "value": "Off"}}))
        root = layer(2, "SECTION", "Refund flow", screen, layer(8, "FRAME", "Frame 1", layer(9, "RECTANGLE", "Photo of the card"), *automatic), layer(11, "FRAME", "Old rules", visible=False))
        design = self.read_with_a_token(design_url("1-2"), root)
        self.assertEqual([(row["type"], row["name"], row["node"]) for row in design["layers"]], [
            ("section", "Refund flow", "1:2"), ("frame", "SCR-012 Refund, managers only", "1:3"), ("instance", "Button (State: Locked, Small: true)", "1:5"), ("instance", "Button", "1:7"), ("rectangle", "Photo of the card", "1:9"),
            ("instance", "Component 1 (State: Off)", "1:40"),
        ])

    def test_what_was_not_read_of_a_design_is_said(self) -> None:
        design = self.read_with_a_token(design_url(), {"type": "DOCUMENT"}, "Figma REST HTTP 403")
        self.assertEqual(design["missing"], ["what is deeper than three levels in the file (link a frame of it)", "the comments (Figma REST HTTP 403)"])

    def test_what_happens_to_a_design_that_cannot_be_read(self) -> None:
        refused = {"figma_token": "t", "figma_fetcher": lambda endpoint, token: (None, "Figma REST HTTP 403")}
        gone = {"figma_token": "t", "figma_fetcher": lambda endpoint, token: ({"nodes": {"1:2": None}}, None)}
        for token_options, reason in ((refused, "HTTP 403"), (gone, "there is no layer 1:2 in the file"), ({"figma_token": ""}, "FIGMA_ACCESS_TOKEN")):
            target = self.investigate(options=token_options, explicit_urls=[design_url("1-2")])["figma_targets"][0]
            self.assertEqual(target["status"], "unavailable")
            self.assertIn(reason, target["reason"])

    def test_with_a_token_the_next_design_is_read_at_once_when_one_is_gone(self) -> None:
        def fetch(endpoint: str, token: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
            node = endpoint.rpartition("=")[2].replace("%3A", ":")
            return {"nodes": {node: None if node == "1:2" else {"document": {"id": node, "type": "TEXT", "name": "Pay", "characters": "Pay now"}}}}, None

        result = self.investigate(options={"figma_token": "t", "figma_fetcher": fetch}, limits={"max_figma_nodes": 1}, explicit_urls=[design_url("1-2"), design_url("1-3"), design_url("1-4")])
        self.assertEqual([(t["normalized_node_id"], t["status"]) for t in result["figma_targets"]], [("1:2", "unavailable"), ("1:3", "parsed")])
        self.assertEqual(unread(result)[design_url("1-4")], "over the limit max_figma_nodes=1")

    def test_an_answer_that_the_agent_saved_is_used(self) -> None:
        for status, expected in (("ok", "parsed"), ("unavailable", "unavailable")):
            saved = {"status": status, "source": f"figma://{FIGMA_KEY}/1:2", "items": [{"label": "Pay"}], "states": [], "reason": "no access"}
            self.write("specs/figma-items-checkout.json", json.dumps(saved))
            target = self.investigate(explicit_urls=[design_url("1-2")])["figma_targets"][0]
            self.assertEqual(target["status"], expected)
        self.assertEqual(target["reason"], "no access")


class RealFigmaRequestTests(PipelineTestCase):
    def test_the_token_goes_into_a_header_and_never_into_an_error(self) -> None:
        with mock.patch("urllib.request.urlopen", side_effect=OSError("network is down")) as opened:
            data, error = ci._default_figma_rest_fetch("/files/KEY", token="figd_secret")
        request = opened.call_args[0][0]
        self.assertEqual((request.full_url, request.get_header("X-figma-token")), ("https://api.figma.com/v1/files/KEY", "figd_secret"))
        self.assertIsNone(data)
        self.assertNotIn("figd_secret", str(error))


if __name__ == "__main__":
    unittest.main()
