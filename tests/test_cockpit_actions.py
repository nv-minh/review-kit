"""What a person sees and does in the cockpit, played by `cockpit_page.js`. Needs `node`."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Optional, Union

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
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)

    def play(self, *scenarios: list, board: Optional[dict] = None, lavish: bool = True, storage: Union[dict, str, None] = None, hash: str = "", timeout: int = 60) -> list:
        """What the page shows and sends after the steps of each scenario; `cockpit_page.js` lists the steps."""
        html = Path(self.tmp.name) / "cockpit.html"
        html.write_text(render_board.render_html(board or self.board)[0], encoding="utf-8")
        job = {"html": str(html), "scenarios": scenarios, "lavish": lavish, "storage": storage or {}, "hash": hash}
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

    def test_a_finding_tells_how_sure_it_is(self) -> None:
        note = self.play([("key", "j")], board=self.full)[0]["note"]
        for text in ("96%", "CWE-862", "A01:2021"):
            self.assertIn(text, note)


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
        result, last = self.play([("key", "3"), ("key", "j"), ("key", "r")], [("key", "3"), ("key", "k"), ("key", "k")], board=board)
        self.assertEqual(result["rows"], ["a.py", "a.py", "b.py", "api.gen.ts", "a.lock"])
        for text in ("app#1", "Đã đọc", "Có thể đã sửa tay"):
            self.assertIn(text, result["list"])
        self.assertIn("app#2", result["code"])  # a file that is read opens the next one
        self.assertIn("line 3: TODO", last["note"])
        self.assertIn("Mở trên GitHub", last["code"])  # the board has no diff of a generated file

    def test_files_with_the_same_name_show_their_folder(self) -> None:
        board = review([(pr(1), change("web/cart/index.ts", 1, "a") + change("web/user/index.ts", 1, "b") + change("web/user/id.ts", 1, "c"))], [])
        result = self.play([("key", "3")], board=board)[0]
        self.assertCountEqual(result["rows"], ["cart/index.ts", "user/index.ts", "id.ts"])
        self.assertNotIn("app#1", result["list"])  # the only pull request


if __name__ == "__main__":
    unittest.main()
