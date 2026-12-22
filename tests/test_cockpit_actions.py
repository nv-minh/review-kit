"""What a person sees and does in the cockpit, played by `cockpit_page.js`. Needs `node`."""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterator, Optional, Union

from core import render_board
from test_multi_pr import change, finding, pr, review

HERE = Path(__file__).parent


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class CockpitTestCase(unittest.TestCase):
    board: dict
    full: dict
    old: dict

    @classmethod
    def setUpClass(cls) -> None:
        entries = [(pr(1), change("svc/a.py", 10, "y = 1")), (pr(2), change("svc/a.py", 200, "k = 1") + change("svc/b.py", 10, "k = 1"))]
        cls.board = review(entries, [
            finding("svc/a.py", 11, id="F-1", title="First", severity="HIGH"),
            finding("svc/a.py", 201, id="F-2", title="Second", severity="MEDIUM"),
            finding("svc/b.py", 11, id="F-3", title="Third", severity="MEDIUM"),
        ])
        cls.full = json.loads((HERE / "board-full.json").read_text(encoding="utf-8"))  # every section has something in it
        cls.old = json.loads((HERE / "board-v3.4.1.json").read_text(encoding="utf-8"))

    def play(self, *scenarios: list, board: Optional[dict] = None, lavish: bool = True, storage: Union[dict, str, None] = None, hash: str = "", timeout: int = 60) -> list:
        """What the page shows and sends after the steps of each scenario; `cockpit_page.js` lists the steps."""
        job = {"html": render_board.render_html(board or self.board)[0], "scenarios": scenarios, "lavish": lavish, "storage": storage or {}, "hash": hash}
        run = subprocess.run(["node", str(HERE / "cockpit_page.js")], input=json.dumps(job), capture_output=True, encoding="utf-8", timeout=timeout)
        self.assertEqual(run.returncode, 0, run.stderr[-1500:])
        return json.loads(run.stdout)


class DecisionTests(CockpitTestCase):
    def check_decisions(self, *cases: tuple) -> None:
        """Each case: the steps, and the decisions that must be sent afterwards."""
        for (steps, expected), result in zip(cases, self.play(*(steps for steps, _ in cases))):
            self.assertEqual({item["id"]: item["disposition"] for item in result["items"]}, expected, steps)

    def test_a_key_decides_the_finding_that_is_open(self) -> None:
        j, d = ("key", "j"), ("key", "d")
        self.check_decisions(
            ([d], {}),                                             # the overview is open
            ([j, d], {"F-1": "dismiss"}),
            ([j, d, d], {"F-1": "dismiss", "F-2": "dismiss"}),     # a decision opens the next undecided finding
            ([j, j, ("search", "third"), d], {"F-2": "dismiss"}),  # a search does not change what is open
            ([("search", "third"), j, d], {"F-3": "dismiss"}),
            ([j, ("key", "d", "TEXTAREA")], {}),                   # typing is not deciding
            ([j, ("key", "s"), d], {}),                            # the send panel is open
        )

    def test_a_decision_goes_on_with_what_is_left(self) -> None:
        d, x = ("key", "d"), ("key", "x")
        found, rest, done = self.play(
            [("search", "second"), ("key", "j"), d],  # nothing is left in the search, but in the review
            [("key", "k"), d],                        # from the last finding on to the first
            [("key", "j"), x, x, x],
        )
        self.assertIn("Third", found["note"])
        self.assertEqual(len(found["rows"]), 3)
        self.assertIn("First", rest["note"])
        self.assertIn("3/3", done["header"])
        self.assertEqual(done["items"], [])  # skipped is decided, and nothing is sent for it

    def test_only_a_comment_or_an_edited_text_is_sent_as_note(self) -> None:
        j = ("key", "j")
        runs = self.play([j, ("key", "c")], [j, ("key", "d")], [j, ("key", "f")], [j, ("note", "Same as #12"), ("key", "d")])
        self.assertEqual([r["items"][0]["note"] for r in runs], ["please check", "", "", "Same as #12"])

    def test_blockers_are_suggested_for_a_comment_and_marked_as_undecided(self) -> None:
        result = self.play([])[0], self.play([], board=self.full)[0]
        self.assertEqual(result[0]["items"], [])
        self.assertEqual({i["id"]: i["disposition"] for i in result[1]["items"]}, {"S-01": "comment", "B-01": "comment"})
        self.assertIn("0/12", result[1]["header"])


class CodeTests(CockpitTestCase):
    def test_the_code_next_to_a_finding_is_its_line_in_its_pr(self) -> None:
        first, second = self.play([("key", "j")], [("key", "j"), ("key", "j")])
        self.assertEqual([first["hit"], second["hit"]], ["y = 1", "k = 1"])
        self.assertIn("app#1", first["code"])
        self.assertIn("app#2", second["code"])

    def test_a_removed_sql_comment_keeps_the_line_numbers(self) -> None:
        patch = "@@ -10,3 +10,4 @@\n SELECT 1;\n--- old comment\n+-- new comment\n+++ x;\n SELECT 2;\n"
        diff = f"diff --git a/db/q.sql b/db/q.sql\n--- a/db/q.sql\n+++ b/db/q.sql\n{patch}"
        board = review([(pr(1), diff)], [finding("db/q.sql", 11, id="F-1", title="First", severity="HIGH")])
        self.assertEqual(self.play([("key", "j")], board=board)[0]["lines"], [
            ["10", "10", "", "SELECT 1;"], ["11", "", "-", "-- old comment"], ["", "11", "+", "-- new comment"],
            ["", "12", "+", "++ x;"], ["12", "13", "", "SELECT 2;"],
        ])

    def test_a_finding_outside_the_stored_diff_shows_its_snippet(self) -> None:
        first, second, third = self.board["findings"]
        late = {**first, "line": 5000, "snippet": "@@ -5000,1 +5000,1 @@\n+late = 1"}
        generated = {**second, "file": "gen/api.ts", "line": 1, "snippet": "@@ -0,0 +1,1 @@\n+gen = 1"}
        package = {**third, "file": "requirements.txt", "line": 1, "snippet": "+ 1: django @ 2.2.0 (PyPI)"}  # not a diff
        j = ("key", "j")
        a, b, c = self.play([j], [j, j], [j, j, j], board={**self.board, "findings": [late, generated, package]})
        self.assertEqual([a["hit"], b["hit"]], ["late = 1", "gen = 1"])
        self.assertIn("django @ 2.2.0", c["code"])
        for result in (a, b, c):
            self.assertIn("Trích đoạn", result["code"])

    def test_text_of_a_pull_request_stays_text(self) -> None:
        evil = "<img src=x onerror=alert(1)>"
        bad = {**self.board["findings"][0], "title": evil, "file": evil, "snippet": "@@ -0,0 +11,1 @@\n+" + "/*" * 100_000}
        result = self.play([("key", "j")], board={**self.board, "title": evil, "findings": [bad]}, timeout=10)[0]
        self.assertIn(evil, result["note"])
        self.assertNotIn("IMG", result["tags"])

    def test_only_web_addresses_become_links(self) -> None:
        advisory = "https://osv.dev/vulnerability/GHSA-dj"
        finding = {**self.board["findings"][0], "why": f"SQL injection. Advisory: {advisory}. See javascript:alert(1)"}
        brief = {"ticket_key": "T-1", "ticket_url": "javascript:alert(2)", "epic": {"key": "E", "url": "data:text/html,x"}, "context_lineage": [{"title": "Doc", "ref": "file:///etc/passwd", "status": "parsed"}]}
        links = self.play([("key", "j")], [], board={**self.board, "findings": [finding], "ticket_brief": brief})
        self.assertIn(advisory, links[0]["links"])
        for link in links[0]["links"] + links[1]["links"]:
            self.assertRegex(link, "^https://")

    def test_a_finding_tells_how_sure_it_is(self) -> None:
        first, noisy = self.play([("key", "j")], [("search", "sql injection"), ("key", "j")], board=self.full)
        for text in ("96%", "CWE-862", "A01:2021"):
            self.assertIn(text, first["note"])
        self.assertNotIn("Hay báo sai", first["note"])
        self.assertIn("Hay báo sai62% trong 13 lần quyết trước", noisy["note"])


class ListTests(CockpitTestCase):
    def test_requirements_that_need_attention_come_first(self) -> None:
        def req(i: int, status: str, **more: object) -> dict:
            return {"req_id": f"REQ-{i}", "requirement": f"Requirement {i}", "status": status, **more}

        board = {**self.board, "spec_coverage": [req(1, "MATCH"), req(2, "PARTIAL"), req(3, "MISSING", finding_ids=["F-2"])]}
        result, back = self.play([("key", "2"), ("key", "j")], [("key", "j"), ("key", "j"), ("click", "REQ-3")], board=board)
        self.assertEqual(result["rows"], ["Requirement 3", "Requirement 2", "Requirement 1"])
        self.assertIn("Second", result["note"])  # the finding of this requirement, and its line
        self.assertEqual(result["hit"], "k = 1")
        self.assertIn("Requirement 3", back["note"])

    def test_the_code_next_to_a_requirement_is_its_evidence(self) -> None:
        cases = [{"case_label": "Two refunds", "status": "DRIFT", "evidence": "see b.py:11, not checked"}, {"case_label": "No refund", "status": "MATCH", "evidence": "web.py:3"}]
        two, none = self.play([("key", "2"), ("key", "j")], [("key", "2"), ("key", "k")], board={**self.board, "business_truth_table": cases})
        self.assertIn("svc/b.py", two["code"])
        self.assertEqual(two["hit"], "k = 1")
        self.assertIn("không có dòng code nào", none["code"])

    def test_files_follow_the_reading_order(self) -> None:
        def generated(name: str, suspect: bool) -> dict:
            return {"pr_id": "app#1", "repo": "app", "filename": name, "status": "modified", "additions": 1, "deletions": 0, "loc": 1,
                    "suspect_hand_edit": suspect, "suspect_reasons": ["line 3: TODO"] if suspect else []}

        board = {**self.board, "generated_files": [generated("a.lock", False), generated("api.gen.ts", True)]}
        r = ("key", "r")
        result, last, done = self.play([("key", "3"), ("key", "j"), r], [("key", "3"), ("key", "k"), ("key", "k")], [("key", "3"), ("key", "j"), r, r, r, r], board=board)
        self.assertEqual(result["rows"], ["a.py", "a.py", "b.py", "api.gen.ts", "a.lock"])
        for text in ("app#1", "Đã đọc", "Có thể đã sửa tay"):
            self.assertIn(text, result["list"])
        self.assertIn("app#2", result["code"])  # a file that is read opens the next one
        self.assertIn("line 3: TODO", last["note"])
        self.assertIn("Mở trên GitHub", last["code"])  # the board has no diff of a generated file
        self.assertIn("api.gen.ts", done["code"])  # nobody has to read a.lock

    def test_files_with_the_same_name_show_their_folder(self) -> None:
        board = review([(pr(1), change("web/cart/index.ts", 1, "a") + change("web/user/index.ts", 1, "b") + change("web/user/id.ts", 1, "c"))], [])
        result = self.play([("key", "3")], board=board)[0]
        self.assertCountEqual(result["rows"], ["cart/index.ts", "user/index.ts", "id.ts"])
        self.assertNotIn("app#1", result["list"])  # the only pull request


# The ticket and its pull requests; the verdict and its reason; the title of the Markdown copy
SAID_ANOTHER_WAY = {"title", "verdict.headline", "project_brand.name"}


def texts(node: object, path: str = "") -> Iterator[tuple]:
    """Every text of a board with more than one word, and where it stands there."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key not in ("patch_preview", "snippet"):
                yield from texts(value, f"{path}.{key}" if path else key)
    elif isinstance(node, list):
        for value in node:
            yield from texts(value, path)
    elif isinstance(node, str) and len(node.split()) > 1:
        yield path, " ".join(node.replace("`", "").split())


class OverviewTests(CockpitTestCase):
    def test_every_text_on_the_board_can_be_read(self) -> None:
        for board in (self.full, self.old):
            shown = self.play([("walk",)], board=board)[0]["walked"].replace("`", "")
            titles = [f["title"].replace("`", "") for f in board["findings"]]
            missing = {(path, text) for path, text in texts(board) if path not in SAID_ANOTHER_WAY and text not in shown and not any(t in text for t in titles)}
            self.assertEqual(sorted(missing), [])

    def test_the_overview_leaves_findings_to_the_list(self) -> None:
        home = self.play([], board=self.full)[0]["home"]
        self.assertIn("Tổng nhiều lần hoàn", home)
        self.assertNotIn("API hoàn tiền không kiểm tra quyền", home)

    def test_the_next_round_says_what_changed(self) -> None:
        home, new, old = self.play([], [("key", "j")], [("key", "j"), ("key", "j")], board=self.full)
        self.assertIn("1 đã hết, 3 còn lại, 9 mới", home["home"])
        self.assertIn("Không kiểm tra đơn có tồn tại", home["home"])
        self.assertIn("Mới ở vòng này", new["note"])
        self.assertIn("Còn từ vòng trước", old["note"])

    def test_only_an_embedded_picture_is_shown(self) -> None:
        def tags(uri: str) -> list:
            design = {"screen": "Dialog", "screenshot_data_uri": uri}
            return self.play([], board={**self.board, "ticket_brief": {"biz_summary": {"ui_figma_highlights": [design]}}})[0]["tags"]

        self.assertIn("IMG", tags("data:image/png;base64,iVBORw0KGgo="))
        for uri in ("https://example.com/x.png", "data:image/svg+xml;base64,PHN2Zz4=", "javascript:alert(1)"):
            self.assertNotIn("IMG", tags(uri))

    def test_a_closed_section_tells_that_something_in_it_needs_a_check(self) -> None:
        checked = {**self.full["blast_radius"], "platform_checks": [{"repo": "data", "status": "checked_additive"}], "sql_stub_pairs": []}
        to_check, clean = (self.play([], board=b)[0]["home"] for b in (self.full, {**self.full, "blast_radius": checked, "variant_matrix": []}))
        self.assertIn("4 mục cần kiểm tra", to_check)  # two repos, a stub and a kind of data
        self.assertNotIn("mục cần kiểm tra", clean)

    def test_a_question_opens_the_code_it_is_about(self) -> None:
        result = self.play([("click", "order.service.ts:89")], board=self.full)[0]
        self.assertIn("order.status === 'REFUNDED'", result["hit"])
        self.assertIn("Vì sao canCancel cho phép", result["note"])

    def test_a_board_with_little_data_opens(self) -> None:
        required = {"schema", "review_id", "generated_at", "title", "verdict", "prs", "summary", "impact_vector", "reading_tour", "findings"}
        boards = [self.board, {k: v for k, v in self.full.items() if k in required}, {**self.full, "reading_tour": [], "impact_vector": [], "summary": {}}]
        boards += [{k: v for k, v in self.full.items() if k != key} for key in self.full.keys() - required]
        with ThreadPoolExecutor(6) as pool:
            for result in pool.map(lambda board: self.play([("walk",)], board=board)[0], boards):
                self.assertEqual(result["empty"], [])

    def test_without_findings_the_overview_leads_to_the_files(self) -> None:
        opened, start, empty = self.play([("click", "Đọc 3 file")], [("key", "j")], [("click", "Finding 0")], board={**self.board, "findings": []})
        for result in (opened, start):
            self.assertIn("svc/a.py", result["code"])
            self.assertEqual(result["items"], [])
        self.assertNotIn("0/0", opened["header"])
        self.assertIn("Danh sách này trống", empty["list"])


class FocusTests(CockpitTestCase):
    def test_focus_stays_where_the_work_is(self) -> None:
        def focus(*steps: tuple) -> str:
            return self.play(list(steps))[0]["focus"]

        self.assertEqual(focus(("search", "sec")), "INPUT")
        self.assertEqual(focus(("key", "j"), ("click", "Comment")), "H2 Second")  # the next finding
        self.assertEqual(focus(("click", "First")), "H2 First")
        self.assertEqual(focus(("click", "File 3")), "BUTTON File 3")
        self.assertEqual(focus(("key", "3"), ("key", "j"), ("key", "r"), ("key", "k"), ("click", "Đã đọc")), "BUTTON Đánh dấu đã đọcr")
        self.assertEqual(focus(("key", "j")), "BODY")


class SendTests(CockpitTestCase):
    def test_the_panel_says_what_it_will_send(self) -> None:
        result = self.play([("key", "j"), ("key", "d")], board=self.full)[0]
        panel = result["panel"]
        self.assertIn("Gửi 2 quyết định", panel)  # one dismissed, one suggested and not looked at
        self.assertIn("Còn 11 finding bạn chưa quyết", panel)
        self.assertEqual(panel.count("gợi ý, bạn chưa xem"), 1)
        self.assertNotIn("--dry-run", panel)  # the agent runs it
        self.assertIn("ở dạng draft trên GitHub", panel)
        payload = result["payload"]
        self.assertEqual([payload[k] for k in ("schema", "review_id", "overall_action")], ["review-kit.decisions.v1", self.full["review_id"], "draft_pending_review"])
        first = {"id": "S-01", "severity": "BLOCKER", "repo": "orders-api", "pr_id": "orders-api#482", "file": "src/modules/refund/refund.controller.ts", "line": 11}
        self.assertEqual(payload["items"][0], {**first, "label": "API hoàn tiền không kiểm tra quyền", "disposition": "dismiss", "note": ""})

    def test_nothing_to_send(self) -> None:
        result = self.play([])[0]
        self.assertIsNone(result["payload"])
        self.assertIn("Chưa có gì để gửi", result["panel"])

    def test_without_lavish_the_button_downloads_the_decisions(self) -> None:
        result = self.play([("key", "j"), ("key", "d")], lavish=False)[0]
        self.assertEqual(result["downloaded"]["name"], self.board["review_id"] + "-decisions.json")
        self.assertEqual([i["id"] for i in result["downloaded"]["json"]["items"]], ["F-1"])
        self.assertIn("--dry-run", result["panel"])
        self.assertNotIn("ở dạng draft trên GitHub", result["panel"])  # a dismissal is no comment

    def test_the_review_can_be_copied(self) -> None:
        board = {**self.board, "findings": [{**self.board["findings"][0], "title": "a | b\nc"}]}
        markdown, data = self.play([("key", "s"), ("click", "Copy Markdown")], [("key", "j"), ("key", "d"), ("click", "Copy JSON")], board=board)
        self.assertIn("### Verified Findings (1)", markdown["copied"])
        self.assertIn("| **HIGH** | `CORRECTNESS` | `app/svc/a.py:11` | a \\| b c | please check |", markdown["copied"])
        self.assertEqual(json.loads(data["copied"]), data["payload"])

    def test_decisions_survive_a_reload(self) -> None:
        r = ("key", "r")
        typed = [("key", "j"), ("note", "why"), ("reload",), ("key", "d"), ("key", "s"), ("choose", "hold"), ("reload",)]
        result, files = self.play(typed, [("key", "3"), ("key", "j"), r, r, ("reload",)])
        self.assertEqual([(i["id"], i["disposition"], i["note"]) for i in result["items"]], [("F-1", "dismiss", "why")])
        self.assertEqual(result["payload"]["overall_action"], "hold")
        self.assertIn("1/3", result["header"])
        self.assertEqual(files["list"].count("Đã đọc"), 2)

    def test_saved_state_never_breaks_or_misleads_a_page(self) -> None:
        saved = self.play([("key", "j"), ("key", "d")])[0]["saved"]
        next_round = {**self.board, "generated_at": "2030-01-01T00:00:00Z"}
        self.assertEqual(self.play([], board=next_round, storage=saved)[0]["items"], [])
        broken = ["{", "[1]", "null", '{"decisions": [], "read": 7}', '{"decisions": {"F-1": {"act": "constructor", "done": true, "note": {}}}, "overall": "x"}']
        for text in broken:
            self.assertEqual(self.play([], storage={key: text for key in saved})[0]["items"], [], text)
        half = '{"decisions": {"F-1": {"act": "dismiss", "note": {}}}}'
        self.assertEqual([i["note"] for i in self.play([], storage={key: half for key in saved})[0]["items"]], [""])

    def test_a_page_that_cannot_save_says_so(self) -> None:
        d = [("key", "j"), ("key", "d")]
        self.assertIn("không cho lưu", self.play(d, storage="blocked")[0]["panel"])
        self.assertNotIn("không cho lưu", self.play(d)[0]["panel"])

    def test_the_address_opens_the_same_item(self) -> None:
        self.assertEqual(self.play([("key", "j")])[0]["hash"], "#finding/F-1")
        self.assertIn("Second", self.play([], hash="#finding/F-2")[0]["note"])
        self.assertIn("Third", self.play([("key", "j"), ("address", "#finding/F-3")])[0]["note"])  # typed into the page that is open
        for unknown in ("#finding/NOPE", "#offline", "#%", "#finding/%", "#finding/a%FF", "#constructor/x"):
            self.assertTrue(self.play([], hash=unknown)[0]["home"])


if __name__ == "__main__":
    unittest.main()
