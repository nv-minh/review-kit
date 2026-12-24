"""Whether a document is read must not depend on where the link to it stands, or on who reads it: the kit itself, or an agent with an MCP.

Every kind of text that is about a change has a link here to every kind of document that somebody can read. Each of these documents has a word of its own.
"""

from __future__ import annotations

import contextlib
import io
import os
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from pipeline_support import FakeGitHub, FakeMcp, FakeTwg, PipelineTestCase, comment, write_workbook

from core import context_investigator, context_pack, spec_ingest  # noqa: E402  (pipeline_support puts the repo on sys.path)

SITE = "acme.atlassian.net"
FIGMA = "AbCdEf1234567890AbCdEf"
KINDS = ("page", "ticket", "design", "issue")
NO_LIMITS = dict.fromkeys(("max_jira_issues", "max_github_issues", "max_confluence_pages", "max_figma_nodes", "max_figma_design_context_nodes", "max_tree_expansions"), 500)


class LinksAreFollowedTests(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.github, self.twg = FakeGitHub(), FakeTwg()
        self.designs: Dict[str, Dict[str, Any]] = {}  # node -> what Figma has there
        self.words: Dict[str, Tuple[str, str]] = {}  # word -> the place of the link, and what it leads to

    def links(self, place: str) -> List[str]:
        """One link to a document of each kind. Nothing else leads to them."""
        links = []
        for kind in KINDS:
            number = 100 + len(self.words)
            word = f"kanari{''.join(chr(ord('a') + int(digit)) for digit in str(number))}"
            self.words[word] = place, kind
            says = f"The word is {word}."
            if kind == "page":
                self.twg.add_page(str(number), "Rules", says)
                links.append(f"https://{SITE}/wiki/spaces/PAY/pages/{number}/Rules")
            elif kind == "ticket":
                self.twg.add_issue(f"SHOP-{number}", "Rules", says)
                links.append(f"https://{SITE}/browse/SHOP-{number}")
            elif kind == "design":
                self.add_design(f"{number}:1", [{"id": f"{number}:2", "type": "TEXT", "characters": says}])
                links.append(self.design_url(f"{number}:1"))
            else:
                self.github.add_issue("acme/shop", number, "Rules", says)
                links.append(f"https://github.com/acme/shop/issues/{number}")
        return links

    def see(self, place: str) -> str:
        """In a language that has no spaces."""
        return f"詳細は{'と'.join(self.links(place))}を参照。"

    @staticmethod
    def design_url(node: str) -> str:
        return f"https://www.figma.com/design/{FIGMA}/Shop?node-id={node.replace(':', '-')}"

    def add_design(self, node: str, children: List[Dict[str, Any]]) -> None:
        self.designs[node] = {"id": node, "type": "FRAME", "name": "Orders", "children": children}

    def add_change(self) -> str:
        """A pull request with links in all that people wrote for it."""
        see = self.see
        self.twg.add_issue("PAY-7", "Orders", see("ticket"), comments=[{"author": {"displayName": "Ann"}, "body": see("comment on the ticket")}])
        self.twg.add_page("90", "Orders", see("page"))
        self.twg.comments["90"] = [{"author": {"displayName": "Bo"}, "body": {"value": see("comment on the page")}}]
        self.add_design("1:2", [{"id": "1:3", "type": "TEXT", "characters": see("label of the design"), "annotations": [{"label": see("annotation of the design")}]}])
        self.said_on_designs = [{"id": "1", "message": see("comment on the design"), "user": {"handle": "ux"}, "client_meta": {"node_id": "1:3"}}]
        self.github.add_issue("acme/shop", 70, "Orders", see("issue"), comments=[comment("pm", "OWNER", see("comment on the issue"))])
        self.write("team/PAY-7.md", f"# PAY-7\n\n{see('file in the spec folder')}\n")
        self.docs = [self.write("given/rules.md", f"# Rules\n\n{see('given file')}\n"), self.tmp / "given/rules.xlsx"]
        cells = {f"A{row}": url for row, url in enumerate(self.links("given workbook"), 2)}
        write_workbook(self.docs[1], {"Rules": [["Rule", "Value"], *(["Limit", "10"] for _ in cells)]}, links={"Rules": cells})
        patch = f"@@ -1,2 +1,3 @@\n def order():\n+    # {see('new line of code')}\n+    return 1\n-    return 0"
        return self.github.add_pr(
            "acme/shop", 5, [{"filename": "svc/orders.py", "patch": patch}, {"filename": "docs/orders.md", "status": "added", "patch": f"@@ -0,0 +1,1 @@\n+{see('new line of a document')}"}],
            title="PAY-7 Orders", body=f"{see('description')}\n\nCloses #70\n\nhttps://{SITE}/wiki/spaces/PAY/pages/90/Orders {self.design_url('1:2')}",
            comments=[comment("dev", "MEMBER", see("comment"))], reviews=[comment("dev", "MEMBER", see("remark next to the code"))], commits=[see("commit")],
        )

    def figma(self, endpoint: str, *, token: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """What the REST API of Figma answers."""
        for name, rows in (("comments", self.said_on_designs), ("dev_resources", [])):
            if endpoint.endswith(f"/{name}"):
                return {name: rows}, None
        node = endpoint.rpartition("ids=")[2].replace("%3A", ":")
        return ({"nodes": {node: {"document": self.designs[node]}}}, None) if node in self.designs else (None, "HTTP 404")

    def missing(self, run: str) -> Dict[str, List[str]]:
        """The places with a link to a document that the lenses do not get."""
        pack = (self.tmp / run / "llm-pack.json").read_text(encoding="utf-8")
        missing: Dict[str, List[str]] = {}
        for word, (place, kind) in self.words.items():
            if word not in pack:
                missing.setdefault(place, []).append(kind)
        return missing

    def write_the_profile(self, **limits: int) -> None:
        self.write_profile("acme", trackers={"atlassian": {"enabled": True, "site": SITE}}, ssot={"local_spec_dirs": ["team"]}, discovery_limits={**NO_LIMITS, "max_document_chars": 10**7, **limits})

    def test_a_link_is_followed_wherever_it_stands(self) -> None:
        self.write_the_profile()
        url = self.add_change()
        no_picture = mock.patch.object(context_investigator, "_default_download_binary", lambda *_: False)
        with self.github.installed(), self.twg.installed(), no_picture, mock.patch.object(context_investigator, "_default_figma_rest_fetch", self.figma), mock.patch.dict(os.environ, FIGMA_ACCESS_TOKEN="t"):
            self.prepare(prs=[url], profile="acme", docs=self.docs, workspace_root=self.tmp)
        self.assertEqual(self.missing("run"), {})
        self.assertEqual(self.artifact("spec-contract.json")["unavailable_sources"], [], "somebody looked for all of them")

    def test_an_agent_is_asked_for_the_same_documents(self) -> None:
        self.write_the_profile()
        url = self.add_change()
        (self.tmp / "home/.gemini/antigravity/mcp/figma_figma").mkdir(parents=True)
        designs = [
            context_investigator.extract_figma_tree_to_items({"nodes": {node: {"document": tree}}}, file_key=FIGMA, node_id=node, screen="Orders", figma_url=self.design_url(node), comments=self.said_on_designs)
            for node, tree in self.designs.items()
        ]
        agent, run = FakeMcp(self.twg, designs), str(self.tmp / "run")
        with self.github.installed(), contextlib.redirect_stdout(io.StringIO()):
            self.prepare(prs=[url], profile="acme", docs=self.docs, workspace_root=self.tmp)
            rounds = 0
            while agent.save_answers(self.artifact("investigation.json")["mcp_handoff_queries"]):
                rounds += 1
                context_investigator.main(["--slice", f"{run}/slice.json", "--out", f"{run}/investigation.json"])
                spec_ingest.main(["--slice", f"{run}/slice.json", "--investigation", f"{run}/investigation.json", "--discover-external", "--out", f"{run}/spec-contract.json"])
                context_pack.main(["--slice", f"{run}/slice.json", "--spec", f"{run}/spec-contract.json", "--investigation", f"{run}/investigation.json", "--out", f"{run}/llm-pack.json"])
        self.assertEqual((self.missing("run"), rounds), ({"comment on the page": list(KINDS)}, 2), "no tool of an MCP gives what people wrote on a page")
        self.assertEqual({row["type"] for row in self.artifact("spec-contract.json")["unavailable_sources"]}, {"search"}, "for pages below others, and for what people wrote on them")


if __name__ == "__main__":
    unittest.main()
