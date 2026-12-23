"""How an investigation finds and reads the tickets, pages and designs around a pull request."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from pipeline_support import FakeTwg, PipelineTestCase

from core import context_investigator as ci, rk_common as rk  # noqa: E402  (pipeline_support puts the repo on sys.path)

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
        limits: Optional[Dict[str, int]] = None,
        twg: bool = True,
        options: Optional[Dict[str, Any]] = None,
        **signals: List[str],
    ) -> Dict[str, Any]:
        rules = rk.load_rules(profile="default")
        rules["trackers"] = {"atlassian": {"enabled": True, "site": SITE, "space_key": "PAY", **(atlassian or {})}, "figma": figma or {}}
        rules["discovery_limits"] = {**rules.get("discovery_limits", {}), **(limits or {})}
        return ci.investigate_context(
            slice_data={"review_id": "shop-5", "prs": [], "signals": signals},
            rules=rules,
            cache_dir=self.tmp / "specs",
            twg_runner=self.twg.run if twg else None,
            **(options or {}),
        )

    def add_page(self, page_id: int, title: str, text: str = "text", found_by: str = "") -> None:
        """A Confluence page, which every search whose query contains `found_by` finds."""
        self.twg.add_page(str(page_id), title, text)
        if found_by:
            self.twg.found.setdefault(found_by, []).append({"content": {"id": str(page_id), "title": title}, "excerpt": ""})

    def searches(self) -> List[str]:
        return [query for query in map(self.twg.query, self.twg.calls) if query]


def read_pages(inv: Dict[str, Any]) -> List[str]:
    return [p["page_id"] for p in inv["confluence_pages"] if p["fetched"]]


def unread(inv: Dict[str, Any]) -> Dict[str, str]:
    return {u["ref"]: u["reason"] for u in inv["unavailable_sources"]}


class FindPagesTests(InvestigationTestCase):
    FOLDERS = {"fe_prds": "100", "mapping_docs": "200", "api_docs": "300"}

    def test_a_screen_and_an_operation_are_searched_in_the_configured_folders(self) -> None:
        self.add_page(11, "SCR-012 checkout", found_by="ancestor = 100")
        self.add_page(12, "SCR-012 mapping", found_by="ancestor = 200")
        self.add_page(13, "CreatePayment API", found_by="ancestor = 300")
        self.add_page(14, "Holiday calendar", found_by="ancestor = 300")
        inv = self.investigate(atlassian={"folders": self.FOLDERS}, screen_ids=["SCR-012"], rpc_ops=["CreatePayment"], jira_keys=["PAY-7"])
        self.assertEqual(sorted(q.split(" AND ")[0] for q in self.searches() if q.startswith("ancestor")), ["ancestor = 100", "ancestor = 200", "ancestor = 300"])
        self.assertEqual({p["page_id"]: p["folder_kind"] for p in inv["confluence_pages"]}, {"11": "fe_prds", "12": "mapping_docs", "13": "api_docs", "14": "api_docs"})
        self.assertEqual(sorted(read_pages(inv)), ["11", "12", "13"], "an unrelated page is not worth reading")

    def test_without_folders_the_whole_space_is_searched(self) -> None:
        self.add_page(11, "SCR-012 checkout", found_by='title ~ "SCR-012"')
        self.add_page(13, "CreatePayment API", found_by='title ~ "CreatePayment"')
        inv = self.investigate(screen_ids=["SCR-012"], rpc_ops=["CreatePayment"])
        self.assertTrue(all(q.startswith('space = "PAY"') for q in self.searches() if "title ~" in q), self.searches())
        self.assertEqual(sorted(read_pages(inv)), ["11", "13"])

    def test_a_label_or_route_is_tried_when_too_little_was_found(self) -> None:
        self.add_page(15, "支払い上限", found_by='title ~ "支払い上限"')
        self.assertEqual(read_pages(self.investigate(ui_labels_ja=["支払い上限"])), ["15"])
        self.twg.calls.clear()
        self.investigate(ui_labels_ja=["支払い上限"], limits={"max_search_queries": 0})
        self.assertEqual([q for q in self.searches() if "title ~" in q], [])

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
            {"source": "google-drive", "url": "https://docs.google.com/spreadsheets/d/1", "title": "Limits sheet"},
            {"source": "google-drive", "url": "https://docs.google.com/spreadsheets/d/1", "title": "Limits sheet"},
            {"source": "jira", "url": f"https://{SITE}/browse/PAY-8", "title": "Backend part"},
        ]
        inv = self.investigate(jira_keys=["PAY-7"])
        self.assertEqual(read_pages(inv), ["16"])
        self.assertEqual([d["title"] for d in inv["google_drive_links"]], ["Limits sheet"])
        self.assertEqual([i["key"] for i in inv["jira_context"]["linked_issues"]], ["PAY-8"])

    def test_the_database_pages_of_a_changed_service_are_read(self) -> None:
        self.add_page(21, "Billing ERD")
        self.add_page(22, "Billing columns")
        self.add_page(23, "Search ERD")
        erds = {"billing": {"erd": "21", "columns": "22"}, "search": {"erd": "23"}}
        inv = self.investigate(atlassian={"service_erds": erds}, services=["billing", "unknown"])
        self.assertEqual(sorted(read_pages(inv)), ["21", "22"])

    def test_without_twg_the_agent_gets_the_searches(self) -> None:
        inv = self.investigate(twg=False, atlassian={"folders": self.FOLDERS}, screen_ids=["SCR-012"], ui_labels_ja=["支払い上限"])
        asked = [h["arguments"]["cql"] for h in inv["mcp_handoff_queries"] if h["tool"].endswith("searchConfluenceUsingCql")]
        self.assertEqual([q.split(" AND ")[0] for q in asked], ["ancestor = 100", "ancestor = 200", 'space = "PAY"'])


class TicketTests(InvestigationTestCase):
    def test_a_pull_request_without_a_ticket_finds_it_by_its_screen(self) -> None:
        self.twg.add_issue("PAY-9", "Checkout screen", "text")
        self.twg.found['"SCR-012"'] = [{"source": "jira", "url": f"https://{SITE}/browse/PAY-9", "title": "Checkout screen"}]
        inv = self.investigate(screen_ids=["SCR-012"])
        self.assertEqual([i["key"] for i in inv["jira_context"]["primary_issues"]], ["PAY-9"])

    def test_the_epic_and_linked_tickets_are_read_within_the_limit(self) -> None:
        links = [{"outwardIssue": {"key": "PAY-8"}}, {"inwardIssue": {"key": "PAY-9"}}, {"outwardIssue": {"key": "PAY-10"}}]
        self.twg.add_issue("PAY-7", "Limit", "text", parent={"key": "PAY-1"}, issuelinks=links, issuetype={"name": "Story"}, status={"name": "Open"})
        for key in ("PAY-1", "PAY-8", "PAY-9", "PAY-10"):
            self.twg.add_issue(key, f"About {key}", "text")
        for limit, linked in ((9, ["PAY-8", "PAY-9"]), (3, ["PAY-8"])):
            context = self.investigate(jira_keys=["PAY-7"], limits={"max_jira_issues": limit})["jira_context"]
            self.assertEqual([(i["key"], i["issue_type"], i["status"], i["parent_key"]) for i in context["primary_issues"]], [("PAY-7", "Story", "Open", "PAY-1")])
            self.assertEqual([i["key"] for i in context["parent_epics"]], ["PAY-1"])
            self.assertEqual([i["key"] for i in context["linked_issues"]], linked)

    def test_links_anywhere_in_a_ticket_are_followed(self) -> None:
        for page_id in (31, 32, 33, 34):
            self.add_page(page_id, f"Page {page_id}")
        link = {"type": "text", "text": "limits", "marks": [{"type": "link", "attrs": {"href": page_url(31)}}]}
        card = {"type": "inlineCard", "attrs": {"url": page_url(32)}}
        document = {"type": "doc", "content": [{"type": "paragraph", "content": [link, {"type": "text", "text": "see SCR-044"}]}, card]}
        self.twg.add_issue("PAY-7", "Limit", document, comment={"comments": [{"body": f"also {page_url(33)}"}]})
        self.twg.issues["PAY-7"]["remoteLinks"] = [{"object": {"url": page_url(34)}}]
        inv = self.investigate(jira_keys=["PAY-7"])
        self.assertEqual(sorted(read_pages(inv)), ["31", "32", "33", "34"])
        self.assertEqual(inv["pr_signals"]["screen_ids"], ["SCR-044"])


class ReadPagesTests(InvestigationTestCase):
    def test_pages_below_and_behind_a_linked_page_are_read(self) -> None:
        self.add_page(41, "Checkout", f"[SCR-012 rules]({page_url(43)}) and [lunch menu]({page_url(44)}) and https://drive.google.com/file/d/2")
        self.add_page(42, "Checkout details")
        self.add_page(43, "SCR-012 rules")
        self.add_page(44, "Lunch menu")
        self.twg.children["41"] = [{"type": "page", "id": "42", "title": "Checkout details"}, {"type": "folder", "id": "45", "title": "Old"}]
        inv = self.investigate(explicit_urls=[page_url(41)], screen_ids=["SCR-012"])
        self.assertEqual(sorted(read_pages(inv)), ["41", "42", "43"])
        self.assertEqual([d["url"] for d in inv["google_drive_links"]], ["https://drive.google.com/file/d/2"])

    def test_the_text_of_a_page_may_be_in_a_file_of_its_own(self) -> None:
        text = self.write("twg-output/page.md", f"Design: {design_url('1-2')}")
        self.twg.pages["41"] = {"pageId": "41", "title": "Checkout", "body": {"outputFile": str(text)}}
        self.twg.pages["42"] = {"pageId": "42", "title": "Storage", "body": {"storage": {"value": "stored text"}}}
        inv = self.investigate(explicit_urls=[page_url(41), page_url(42)])
        saved = {p["page_id"]: json.loads(Path(p["cached_path"]).read_text(encoding="utf-8"))["data"]["markdown"] for p in inv["confluence_pages"]}
        self.assertEqual(saved, {"41": f"Design: {design_url('1-2')}", "42": "stored text"})
        self.assertEqual([t["found_in"] for t in inv["figma_targets"]], ["confluence:41"])

    def test_the_most_relevant_pages_are_read_first(self) -> None:
        self.add_page(41, "Linked in the pull request")
        self.add_page(42, "SCR-012 checkout", found_by='title ~ "SCR-012"')
        self.add_page(43, "Notes about SCR-012 and more", found_by='title ~ "SCR-012"')
        inv = self.investigate(explicit_urls=[page_url(41)], screen_ids=["SCR-012"], limits={"max_confluence_pages": 2})
        self.assertEqual(read_pages(inv), ["41", "42"])
        self.assertEqual(unread(inv), {}, "a page that only a search found is no gap in the spec")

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
        self.assertEqual(inv["unavailable_sources"], [{"type": "figma", "ref": design_url("3-4"), "reason": "over the limit max_figma_nodes=1"}])

    def test_a_node_number_next_to_a_known_file_name_is_a_link(self) -> None:
        self.add_page(41, "SCR-012 checkout", "ShopApp — node 14660-367710, and no node here: ShopApp")
        inv = self.investigate(explicit_urls=[page_url(41)], figma={"files": {"ShopApp": FIGMA_KEY}})
        self.assertEqual([(t["normalized_node_id"], t["screen_hint"]) for t in inv["figma_targets"]], [("14660:367710", "SCR-012")])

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
        self.assertEqual(design["comments"], [{"author": "kim", "message": "Use the new red", "node": "1:5"}])
        self.assertTrue(Path(first["screenshot_path"]).is_file())
        self.assertEqual([t["status"] for t in inv["figma_targets"]], ["parsed", "parsed"])
        self.assertEqual(asked.count("files/KEY/comments"), 1, "the comments of a file are read once")

    def test_what_happens_to_a_design_that_cannot_be_read(self) -> None:
        options = {"figma_token": "t", "figma_fetcher": lambda endpoint, token: (None, "Figma REST HTTP 403")}
        for token_options, reason in ((options, "HTTP 403"), ({"figma_token": ""}, "FIGMA_ACCESS_TOKEN")):
            target = self.investigate(options=token_options, explicit_urls=[design_url("1-2")])["figma_targets"][0]
            self.assertEqual(target["status"], "unavailable")
            self.assertIn(reason, target["reason"])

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
