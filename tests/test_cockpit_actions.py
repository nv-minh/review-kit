"""What a person sees and does in the cockpit, played by `cockpit_page.js`. Needs `node`."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterator, Optional, Union

from core import exporters, render_board
from test_brief_sources import RIGHT, WRONG, board_of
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

    def play(self, *scenarios: list, board: Optional[dict] = None, storage: Union[dict, str, None] = None, timeout: int = 60, **more: object) -> list:
        """What the page shows and sends after the steps of each scenario; `cockpit_page.js` lists the steps and what else a job has."""
        job = {"html": render_board.render_html(board or self.board)[0], "scenarios": scenarios, "lavish": True, "storage": storage or {}, "hash": "", **more}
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
            ([j, ("key", "d", "TEXTAREA")], {"F-1": "comment"}),   # that is a letter of a comment
            *(([j, ("key", "d", None, {held: True})], {}) for held in ("metaKey", "ctrlKey", "altKey")),
            ([j, ("key", "s"), d], {}),                            # the send panel is open
        )

    def test_no_key_decides_behind_the_open_panel(self) -> None:
        result = self.play([("key", "j"), ("key", "s"), ("key", "d")])[0]
        self.assertIn("0/3", result["header"])
        self.assertIn("First", result["note"])

    def test_a_key_that_is_held_down_does_its_work_once(self) -> None:
        j = ("key", "j")
        decided, commented, moved, read = self.play([j, ("hold", "d", 7)], [j, ("hold", "e", 7)], [("hold", "j", 3)], [("key", "3"), j, ("hold", "r", 7)])
        self.assertEqual([i["id"] for i in decided["items"]], ["F-1"])
        self.assertEqual(commented["items"], [])  # `e` opens the comment, and does not write into it
        self.assertEqual(commented["focus"], "TEXTAREA")
        self.assertIn("Third", moved["note"])  # moving goes on
        self.assertEqual(read["list"].count("Đã đọc"), 1)

    def test_a_typed_comment_is_a_decision(self) -> None:
        j, typed = ("key", "j"), ("note", "please add a test")
        left, after_skip, dismissed = self.play([j, typed], [j, ("key", "x"), ("key", "k"), typed], [j, typed, ("key", "d")])
        self.assertEqual([[(i["id"], i["disposition"], i["note"]) for i in r["items"]] for r in (left, after_skip, dismissed)],
                         [[("F-1", "comment", "please add a test")]] * 2 + [[("F-1", "dismiss", "please add a test")]])
        self.assertIn("1/3", left["header"])
        self.assertIn("Comment", left["list"])
        self.assertEqual((left["focus"], left["typing"]), ("TEXTAREA", True))  # a new field would lose the caret and a half typed `ê`
        self.assertNotIn("bạn chưa xem", self.play([j, typed], board={**self.full, "findings": self.full["findings"][:1]})[0]["panel"])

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

    def test_a_line_that_nothing_has_leaves_the_diff_in_place(self) -> None:
        lost = {**self.board["findings"][0], "line": 300, "snippet": "@@ -40 +40 @@\n something = else"}  # the engine then takes the start of a hunk
        result = self.play([("key", "j")], board={**self.board, "findings": [lost]})[0]
        self.assertEqual([line[-1] for line in result["lines"]], ["x = 0", "y = 1"])
        self.assertEqual(result["hit"], "")
        self.assertIn("không có dòng 300", result["code"])
        self.assertNotIn("không có dòng", self.play([("key", "j")])[0]["code"])

    def test_a_finding_in_a_deleted_file_is_on_the_old_line(self) -> None:
        diff = "diff --git a/svc/old.py b/svc/old.py\ndeleted file mode 100644\n--- a/svc/old.py\n+++ /dev/null\n@@ -1,3 +0,0 @@\n-import os\n-KEEP = 1\n-DROP = 2\n"
        board = review([(pr(1), diff)], [finding("svc/old.py", 2, id="F-1", title="First", severity="CRITICAL")])
        self.assertEqual(self.play([("key", "j")], board=board)[0]["hit"], "KEEP = 1")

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

    def test_a_disproved_finding_comes_last_and_starts_with_the_reason(self) -> None:
        worst, *others = self.board["findings"]
        worst = {**worst, "severity": "CRITICAL", "challenge_note": "The caller checks it."}
        counted, disproved = {**self.board, "findings": [worst, *others]}, {**self.board, "findings": [{**worst, "disproved": True}, *others]}
        self.assertEqual([item["id"] for item in self.play([], board=counted)[0]["items"]], ["F-1"])  # the page suggests a comment
        result, copied = self.play([("key", "k")], [("key", "s"), ("click", "Copy Markdown")], board=disproved)
        self.assertEqual((result["items"], result["rows"]), ([], ["Second", "Third", "First"]))
        self.assertIn("Đã bị bác1First", result["list"])
        self.assertTrue(result["note"].startswith("Đã bị bácCritical"), result["note"])
        reason, _, details = result["note"].partition("Chi tiết kiểm chứng")
        self.assertIn("The caller checks it.", reason)
        self.assertNotIn("The caller checks it.", details)
        self.assertIn("| **CRITICAL** | `CORRECTNESS` | `app/svc/a.py:11` | First | Disproved: The caller checks it. |", copied["copied"])

    def test_a_locked_finding_shows_the_severity_that_the_judge_suggests(self) -> None:
        first, *others = self.board["findings"]
        board = {**self.board, "findings": [{**first, "severity": "CRITICAL", "judge_severity": "MEDIUM"}, *others]}
        opened, copied = self.play([("key", "j")], [("key", "s"), ("click", "Copy Markdown")], board=board)
        self.assertTrue(opened["note"].startswith("CriticalJudge đề xuất Medium"), opened["note"])
        self.assertNotIn("Judge đề xuất", self.play([("key", "j")])[0]["note"])
        for table in (copied["copied"], exporters.export_markdown(board)):
            self.assertIn("**CRITICAL** (judge: MEDIUM) |", table)


    def test_a_finding_that_was_joined_to_another_one_is_found_by_its_id(self) -> None:
        """A text of a lens says "the same as A-07", and the page has A-07 only inside another finding."""
        first, second, third = self.board["findings"]
        joined = [{"id": "A-07", "title": "In other words", "source": "rk-audit", "file": second["file"]}, {"title": "Of an older board", "source": "rk-sec"}]
        (found,) = self.play([("search", "a-07"), ("key", "j")], board={**self.board, "findings": [first, {**second, "merged_from": joined}, third]})
        self.assertEqual(found["rows"], ["Second"])
        self.assertIn("A-07 In other words (rk-audit); Of an older board (rk-sec)", found["note"])

    def test_a_defect_in_two_files_opens_both(self) -> None:
        first, second, _ = self.board["findings"]
        board = {**self.board, "findings": [first, {**second, "also_in": ["svc/b.py:11"]}]}
        j = ("key", "j")
        opened, sent, there, copied, searched = self.play(
            [j, j], [j, j, ("key", "c")], [j, j, ("click", "b.py:11")], [("key", "s"), ("click", "Copy Markdown")], [("search", "b.py")], board=board)
        self.assertIn("Cũng ở b.py:11", opened["note"])
        self.assertEqual(sent["items"][0]["note"], "please check\n\nAlso in `svc/b.py:11`.", "what is sent stands in the field")
        self.assertIn("svc/b.py", there["code"])
        self.assertEqual(there["hit"], "k = 1")
        self.assertIn("1 finding trong file nàySecond", there["note"], "the second file does not say that it is clean")
        for table in (copied["copied"], exporters.export_markdown(board)):
            self.assertIn("`app/svc/a.py:201`, `svc/b.py:11`", table)
        self.assertEqual(searched["rows"], ["Second"])
        self.assertNotIn("Cũng ở", self.play([("key", "j")])[0]["note"])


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

    def test_requirements_about_something_else_stand_apart(self) -> None:
        rows = [{"req_id": f"REQ-{n}", "requirement": f"Requirement {n}", "status": status, "note": "It is about the order list."} for n, status in enumerate(("OUT_OF_SCOPE", "MATCH", "DRIFT", "OUT_OF_SCOPE"), 1)]
        start, result = self.play([], [("key", "2"), ("click", "Requirement 4")], board={**self.board, "spec_coverage": rows})
        self.assertIn("1/2 khớp", start["home"])
        self.assertEqual(result["rows"], ["Requirement 3", "Requirement 2", "Requirement 1", "Requirement 4"])
        self.assertIn("Yêu cầu1/2 khớp", result["list"])
        self.assertIn("Không thuộc thay đổi này2", result["list"])
        self.assertIn("It is about the order list.", result["note"])
        self.assertNotIn("Nên hỏi author", result["note"])

    def test_the_code_next_to_a_requirement_is_its_evidence(self) -> None:
        cases = [{"case_label": "Two refunds", "status": "DRIFT", "evidence": "see b.py:11, not checked"}, {"case_label": "No refund", "status": "MATCH", "evidence": "web.py:3"}]
        two, none = self.play([("key", "2"), ("key", "j")], [("key", "2"), ("key", "k")], board={**self.board, "business_truth_table": cases})
        self.assertIn("svc/b.py", two["code"])
        self.assertEqual(two["hit"], "k = 1")
        self.assertIn("không có dòng code nào", none["code"])

    def test_the_data_and_the_largest_input_are_checks_too(self) -> None:
        sources = [{"source": "report.csv", "access": "read", "status": "MATCH"},
                   {"source": "all.csv", "access": "read", "status": "DRIFT", "spec_expected": "The export reads `report.csv`.", "source_ref": "Design", "code_evidence": "a.py:201", "finding_ids": ["F-2"]}]
        limits = [{"entry_point": "GET /export", "work": "It reads every row.", "code_evidence": "b.py:11", "largest_input": "2 GB (design)", "time_limit": "", "status": "UNVERIFIABLE"}]
        source, limit = self.play([("key", "2"), ("key", "j")], [("key", "2"), ("key", "k")], board={**self.board, "data_sources": sources, "input_limits": limits})
        self.assertEqual(source["rows"], ["all.csv", "report.csv", "GET /export"])
        self.assertIn("Nguồn dữ liệu1/2 khớp", source["list"])
        for text in ("Lệch", "The export reads report.csv.", "Design", "Second"):
            self.assertIn(text, source["note"])
        self.assertIn("Input lớn nhất so với giới hạn thời gian0/1 khớp", limit["list"])
        self.assertIn("Input lớn nhất2 GB (design)", limit["note"])
        self.assertIn("It reads every row.", limit["note"])
        self.assertEqual((source["hit"], limit["code"].startswith("svc/b.py")), ("k = 1", True))

    def test_a_limit_that_the_judge_disproved_says_why(self) -> None:
        limits = [{"entry_point": "GET /export", "status": "DISPROVED", "reason": "The gateway refuses uploads above 5 MB."}, {"entry_point": "GET /all", "status": "DRIFT"}]
        drift, disproved = self.play([("key", "2"), ("key", "j")], [("key", "2"), ("key", "k")], board={**self.board, "input_limits": limits})
        self.assertEqual(drift["rows"], ["GET /all", "GET /export"])
        self.assertIn("Input lớn nhất so với giới hạn thời gian1/2 khớp", drift["list"])
        for text in ("Đã bị bác", "Lý doThe gateway refuses uploads above 5 MB."):
            self.assertIn(text, disproved["note"])
        self.assertNotIn("Nên hỏi author", disproved["note"])
        self.assertIn("Nên hỏi author", drift["note"])

    def test_a_case_does_not_say_its_title_twice(self) -> None:
        cases = [{"rule_name": "Refund limit", "input_condition": "60 + 60 of 100", "status": "DRIFT"}, {"rule_name": "Receipt", "status": "MATCH"}]
        (result,) = self.play([("key", "2")], board={**self.board, "business_truth_table": cases})
        self.assertIn("60 + 60 of 100Refund limitLệch", result["list"])
        self.assertEqual(result["list"].count("Receipt"), 1)

    def test_a_field_opens_the_code_that_reads_it(self) -> None:
        fields = [{"screen_item": "Amount", "required_spec": "required", "code_mapping": "optional", "evidence": "b.py:11", "status": "DRIFT"}]
        (result,) = self.play([("key", "2"), ("key", "j")], board={**self.board, "field_mapping_checks": fields})
        self.assertEqual((result["rows"], result["hit"]), (["Amount"], "k = 1"))

    def test_evidence_opens_the_code_that_it_names(self) -> None:
        names = {
            "svc/a.py:201": ("app#2", "k = 1"),                 # two pull requests change this file: the one with this line
            "a.py:201": ("app#2", "k = 1"),
            "see data.py:9, then a.py:11": ("app#1", "y = 1"),  # `data.py` is another file
            "a.py:900, a.py:11": ("app#1", "y = 1"),            # the diff has the second one
            "b.py:11 and a.py:11": ("svc/b.py", "k = 1"),       # the first in the text, not in the list of files
            "app/svc/b.py:11-14": ("svc/b.py", "k = 1"),
            "lib/a.py:11": ("không có dòng code nào", ""),      # another folder
            "vc/a.py:11": ("không có dòng code nào", ""),
        }
        cases = [{"case_label": text, "status": "DRIFT", "evidence": text} for text in names]
        results = self.play(*([("key", "2"), ("click", text)] for text in names), board={**self.board, "business_truth_table": cases})
        for (text, (shown, hit)), result in zip(names.items(), results):
            with self.subTest(text):
                self.assertIn(shown, result["code"])
                self.assertEqual(result["hit"], hit)

    def test_a_file_shows_the_questions_about_it(self) -> None:
        questions = [{"question_vi": "Vì sao đổi?", "source_ref": "web/user/index.ts:11"}, {"question_vi": "Ai gọi?", "source_ref": "Spec §2", "file": "web/user/index.ts"}]
        questions += [{"question_vi": "Màn hình nào?", "source_ref": "web/user/index.tsx"}]
        board = review([(pr(1), change("web/cart/index.ts", 10, "a") + change("web/user/index.ts", 10, "b"))], [])
        cart, user = self.play(*([("key", "3"), ("click", name)] for name in ("cart/", "user/")), board={**board, "ticket_brief": {"reviewer_questions": questions}})
        for question in ("Vì sao đổi?", "Ai gọi?"):
            self.assertIn(question, user["note"])
            self.assertNotIn(question, cart["note"])
        self.assertNotIn("Màn hình nào?", user["note"])

    def test_a_requirement_that_nobody_checked_is_no_question_for_the_author(self) -> None:
        def note(business: str) -> str:
            board = {**self.board, "spec_coverage": [{"req_id": "REQ-1", "requirement": "Refund", "status": "UNVERIFIABLE"}], "scorecards": {"business_accuracy": {"status": business}}}
            return self.play([("key", "2"), ("key", "j")], board=board)[0]["note"]

        self.assertIn("Nên hỏi author", note("WARN"))
        self.assertNotIn("Nên hỏi author", note("PENDING_AUDIT"))

    def test_escape_ends_a_search(self) -> None:
        result = self.play([("search", "second"), ("key", "Escape", "INPUT")])[0]
        self.assertEqual(len(result["rows"]), 3)
        self.assertEqual(result["focus"], "BODY")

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

    def test_a_name_in_the_title_of_a_stop_is_code(self) -> None:
        tour = [{**self.board["reading_tour"][0], "title": "The `refunds` table"}]
        self.assertIn("The refunds table", self.play([("key", "3")], board={**self.board, "reading_tour": tour})[0]["list"])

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
        advice = "API hoàn tiền không kiểm tra quyền: thử bằng tài khoản của khách"  # names the finding, and says what to do
        self.assertIn(advice, self.play([], board={**self.full, "verdict": {**self.full["verdict"], "human_must_check": [advice]}})[0]["home"])

    def test_a_long_list_begins_with_a_few(self) -> None:
        checks, screens = [f"Check {n}." for n in range(1, 9)], [f"S-{n}" for n in range(1, 16)]
        page = self.play([], board={**self.board, "verdict": {**self.board["verdict"], "human_must_check": checks}, "ticket_brief": {"screens": screens}})[0]
        self.assertIn("Bạn cần tự kiểm tra" + "".join(checks[:5]), page["home"])
        self.assertIn("Cần tự kiểm tra thêm 3 mục" + "".join(checks[5:]), page["home"])
        self.assertIn("S-12, +3", page["home"])

    def test_a_folded_finding_can_be_opened(self) -> None:
        home = self.play([], board=self.full)[0]["home"]
        self.assertIn("3 nhận xét nhỏ khác", home)
        for text in ("Chữ của nút Refund", "Các nút khác của trang viết hoa", "Đổi thành kiểu của các nút khác", "Could we write this label", "+2"):
            self.assertIn(text, home)
        old = {**self.full, "low_omitted": [{"title": "Only a title", "repo": "orders-web", "file": "src/a.ts", "line": 3}], "low_omitted_count": 1}
        self.assertIn("Only a title a.ts:3", self.play([], board=old)[0]["home"].replace("`", ""), "a board of an older kit")

    def test_the_reason_of_the_verdict_is_whole(self) -> None:
        def home(status: str, headline: str) -> str:
            return self.play([], board={**self.board, "verdict": {**self.board["verdict"], "status": status, "headline": headline}})[0]["home"]

        unchecked = "Không thấy lỗi, nhưng chưa kiểm tra hết — OSV.dev không trả lời"
        self.assertIn(unchecked, home("APPROVE_WITH_NOTES", unchecked))
        self.assertNotIn("Chặn merge —", home("DO_NOT_MERGE", "Chặn merge — 1 BLOCKER"))  # this half is the verdict itself

    def test_a_document_is_listed_once_and_says_what_was_cut(self) -> None:
        url, page = "https://acme.example/browse/PAY-7", "https://acme.example/wiki/pages/9"
        read = [
            {"type": "jira", "title": "Jira PAY-7: Limit", "ref": "specs/twg-jira-PAY-7.json", "url": url, "status": "parsed", "requirements_kept": 40, "requirements_stated": 57},
            {"type": "confluence", "title": "Design", "ref": "confluence:9", "url": page, "status": "parsed"},
        ]
        lineage = [{"title": "PAY-7: Limit", "ref": url, "status": "parsed"}, {"title": "Design", "ref": page, "status": "parsed"}]
        for language, said in (("vi", "PAY-7: Limit (giữ 40/57 yêu cầu), Design"), ("en", "PAY-7: Limit (40 of 57 requirements kept), Design")):
            with self.subTest(language):
                home = self.play([], board={**self.board, "project_brand": {"ui_lang": language}, "spec_sources": read, "ticket_brief": {"context_lineage": lineage}})[0]["home"]
                self.assertIn(said, home)
                self.assertEqual((home.count("PAY-7"), home.count("Design")), (1, 1))

    def test_the_documents_of_the_change_have_names_and_the_others_a_number(self) -> None:
        def around(title: str, status: str) -> dict:
            return {"type": "confluence", "title": title, "ref": f"https://acme.example/wiki/{title}", "status": status, "from": "background"}

        own = [
            {"type": "jira", "title": "Ticket", "ref": "specs/twg-jira-PAY-7.json", "url": "https://acme.example/browse/PAY-7", "status": "parsed", "missing": ["3 pictures"]},
            {"type": "confluence", "title": "Design", "ref": "https://acme.example/wiki/9", "status": "unavailable", "note": "HTTP 403"},
        ]
        own += [{**around("Preview", "parsed"), "names_the_code": True, "not_named": True}]  # only a search found it, and it is the design
        own += [{**around(title, "parsed"), "names_the_code": True, "not_about": "They are about `send_mail`."} for title in ("Mail", "Bounce")]
        own += [{"type": "figma", "title": f"Screen {n}", "ref": f"https://www.figma.com/design/A/Shop?node-id=1-{n}", "status": "unavailable", "note": "over the limit max_figma_nodes=6"} for n in range(2)]
        others = [around(f"Epic{n}", "parsed") for n in range(3)] + [around(f"Wiki{n}", "unavailable") for n in range(2)]
        lineage = [{"title": "Design", "ref": "https://acme.example/wiki/9", "status": "parsed"}]  # the list of documents knows better
        for language, read, unread in (
            ("vi", "Ticket (một phần), Preview (AI không nhắc tới)2 tài liệu AI cho là của phần khácMail, Bounce: They are about send_mail.3 tài liệu xung quanhEpic0, Epic1, Epic2", "Design2 tài liệu vượt giới hạn của profileScreen 0, Screen 12 tài liệu xung quanhWiki0, Wiki1"),
            ("en", "Ticket (in part), Preview (no result names it)2 set aside by the AIMail, Bounce: They are about send_mail.3 around the changeEpic0, Epic1, Epic2", "Design2 over a limit of the profileScreen 0, Screen 12 around the changeWiki0, Wiki1"),
        ):
            with self.subTest(language):
                board = {**self.board, "project_brand": {"ui_lang": language}, "spec_sources": own + others, "ticket_brief": {"context_lineage": lineage}}
                page = self.play([], board=board)[0]
                self.assertIn(read, page["home"])
                self.assertIn(unread, page["home"])
                named = ["browse/PAY-7", "wiki/Preview", "wiki/Mail", "wiki/Bounce", "wiki/Epic0", "wiki/Epic1", "wiki/Epic2", "wiki/9", "wiki/Wiki0", "wiki/Wiki1"]
                self.assertEqual([url for url in page["links"] if "acme.example" in url], [f"https://acme.example/{path}" for path in named], "each one opens, also in a list that is closed at first")

    def test_a_long_name_of_a_document_is_cut(self) -> None:
        """One name with five lines hides the others."""
        path, words = "/srv/" + "docs/" * 20 + "rules.md", "Cart 🛒 " * 20
        documents = [{"type": "figma", "title": words, "ref": "https://www.figma.com/design/A/Shop", "status": "unavailable"}, {"type": "file", "title": path, "ref": path, "status": "unavailable"}]
        home = self.play([], board={**self.board, "spec_sources": documents})[0]["home"]
        self.assertIn(f"{words[:59]}…, …{path[-59:]}", home, "a title is known by its beginning, and a file by the end of its path")
        self.assertIn(path, home, "the tooltip has all of it")
        self.assertNotIn("undefined", self.play([], board={**self.board, "spec_sources": [{"type": "file", "status": "unavailable"}]})[0]["home"])

    def test_a_question_in_plain_text_is_shown(self) -> None:
        asked, nothing = {"topic": "Why is the amount check gone?", "question_vi": ""}, {"topic": "", "question_vi": ""}
        result = self.play([], board={**self.board, "ticket_brief": {"reviewer_questions": [asked, nothing]}})[0]
        self.assertIn("Why is the amount check gone?", result["home"])
        self.assertEqual(result["empty"], [])

    def test_the_table_of_keys_comes_into_view(self) -> None:
        self.assertIn("Quyết định finding đang mở", self.play([("key", "j"), ("key", "?")])[0]["scrolled"])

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
        checked = {**self.full["blast_radius"], "platform_checks": [{"repo": "data", "status": "checked_additive"}], "sql_stub_pairs": [], "safety_facts": [], "rollout": []}
        to_check, clean = (self.play([], board=b)[0]["home"] for b in (self.full, {**self.full, "blast_radius": checked, "variant_matrix": [], "ticket_brief": {}}))
        self.assertIn("Luồng nghiệp vụ và quy tắc 2 mục cần kiểm tra", to_check)  # a mail that the code does not send, and a rule that no spec confirms
        self.assertIn("Ảnh hưởng ngoài PR 6 mục cần kiểm tra", to_check)  # two repos, a stub, a kind of data, a fact without proof and a step that cannot be undone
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


class SourceTests(CockpitTestCase):
    """What an AI says about the change, with the sources and the doubts that `rk verify` has looked up."""

    MAIL = "diff --git a/svc/mail.py b/svc/mail.py\n--- a/svc/mail.py\n+++ b/svc/mail.py\n@@ -20,4 +30,3 @@\n a = 1\n-send(mail)\n-log(mail)\n+log(id)\n b = 2\n"
    GONE = "diff --git a/svc/gone.py b/svc/gone.py\ndeleted file mode 100644\n--- a/svc/gone.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-old = 1\n-old = 2\n"
    STEP = {"actor": "The customer", "action": "waits for `mail`", "response": "gets none", "change": "removed", "before": "a mail with the sum",
            "source_ref": "AC5, svc/mail.py:-21, svc/mail.py:31, svc/a.py:11-12, docs/mail.md:4"}

    def said(self, flow: tuple = (), rules: tuple = (), data: tuple = (), variants: tuple = (), **impact: object) -> dict:
        """The board of a small pull request about which an AI has written this."""
        board = review([(pr(1), change("svc/a.py", 10, "y = 1", "z = 2") + self.MAIL + self.GONE)], [])
        brief = {"biz_summary": {"user_flow": list(flow), "key_business_rules": list(rules)}, "tech_summary": {"data_flow": list(data)}}
        coverage = [{"req_id": "AC5", "requirement": "The customer gets a mail", "status": "MISSING"}]
        return {**board, "ticket_brief": brief, "blast_radius": impact, "variant_matrix": list(variants), "spec_coverage": coverage}

    def home(self, **said: object) -> str:
        return self.play([], board=self.said(**said))[0]["home"]

    def check_order(self, home: str, *texts: str) -> None:
        self.assertRegex(home, ".*".join(map(re.escape, texts)))

    def test_a_source_opens_its_line(self) -> None:
        steps = [self.STEP, *({"action": ref, "source_ref": ref} for ref in ("svc/gone.py:2", "svc/gone.py:-1", "svc/mail.py:-300", "svc/a.py#L12"))]
        lines = {"mail.py:-21": "send(mail)", ":31": "log(id)", "a.py:11-12": "y = 1", "gone.py:2": "old = 2", "gone.py:-1": "old = 1", "a.py#L12": "z = 2", "mail.py:-300": ""}
        *results, lost = self.play(*([("click", label)] for label in lines), board=self.said(flow=steps))
        self.assertEqual([r["hit"] for r in results], [line for line in lines.values() if line])
        self.assertIn("không có dòng 300", lost["code"])

    def test_a_source_opens_what_rk_verify_has_found(self) -> None:
        for spellings in (RIGHT, {ref: opens for ref, (_missing, opens) in WRONG.items()}):
            rows = self.play([("follow",)], board=board_of(spellings))[0]["followed"]
            self.assertEqual({ref: tuple(opened for _label, opened in row) for ref, row in zip(spellings, rows)}, spellings)

    def test_a_source_opens_its_requirement(self) -> None:
        opened, asked = self.play([("click", "AC5")], [("click", "mail.py:-22")], board={**self.said(flow=[self.STEP]), "ticket_brief": {
            "biz_summary": {"user_flow": [self.STEP]}, "reviewer_questions": [{"question_vi": "Ai gửi mail?", "source_ref": "AC5, svc/mail.py:-22"}]}})
        self.assertIn("The customer gets a mail", opened["note"])
        self.assertEqual(asked["hit"], "log(mail)")
        self.assertIn("Ai gửi mail?", asked["note"])

    def test_ids_that_differ_only_by_a_zero_are_two_requirements(self) -> None:
        coverage = [{"req_id": req_id, "requirement": text, "status": "MATCH"} for req_id, text in (("AC-1", "100 rows"), ("AC-01", "30 days"), ("AC-02", "A receipt"))]
        steps = [{"action": ref, "source_ref": ref} for ref in ("AC-1", "AC-01", "AC 2")]
        opened = self.play(*([("click", step["source_ref"])] for step in steps), board={**self.said(flow=steps), "spec_coverage": coverage})
        for result, text in zip(opened, ("100 rows", "30 days", "A receipt")):
            self.assertIn(text, result["note"])

    def test_the_overview_waits_while_a_source_is_open(self) -> None:
        back = self.play([("open", "Luồng nghiệp vụ"), ("scroll", 420), ("click", "mail.py:-21"), ("key", "j"), ("key", "o")], board=self.said(flow=[self.STEP]))[0]
        self.assertEqual((back["open"], back["top"], back["focus"]), (["Luồng nghiệp vụ và quy tắc"], 420, "BUTTON mail.py:-21"))

    def test_on_a_narrow_page_the_window_goes_back_to_its_place(self) -> None:
        back = self.play([("window", 900), ("click", "mail.py:-21"), ("window", 120), ("key", "o")], board=self.said(flow=[self.STEP]))[0]
        self.assertEqual(back["window"], 900)

    def test_the_keys_stay_open(self) -> None:
        opened, j, o = ("open", "Phím tắt"), ("key", "j"), ("key", "o")
        for result in self.play([opened, j, o], [("key", "?"), j, o], [opened, ("tab", 1), j, ("key", "d"), ("tab", 0)]):
            self.assertEqual(result["open"], ["Phím tắt"])

    def test_a_step_says_who_does_what_and_how_it_was(self) -> None:
        home = self.home(flow=[self.STEP, {"action": "calls us", "change": "same", "source_ref": "AC5"}])
        for text in ("The customer: waits for mail → gets none", "Trước đây: a mail with the sum", "bỏ", "calls us", self.STEP["source_ref"]):
            self.assertIn(text, home)
        self.assertNotIn("same", home)
        self.assertIn("`refund()`: writes a row".replace("`", ""), self.home(data=[{"step": "`refund()`", "detail": "writes a row"}]))

    def test_only_a_row_with_a_problem_has_a_mark(self) -> None:
        rows = [{"action": "a", "source_ref": "svc/a.py:11"}, {"action": "b", "source_ref": "AC9", "doubt": "not_found"}, {"action": "c", "doubt": "guess"}, {"action": "d", "change": "new", "source_ref": "AC5", "doubt": "not_in_code"}]
        home = self.home(flow=rows, data=[{**row, "step": "s"} for row in rows[:2]])
        self.assertEqual([home.count(mark) for mark in ("không tìm thấy nguồn", "suy đoán", "chưa thấy trong code")], [2, 1, 1])
        self.assertIn("Luồng nghiệp vụ và quy tắc 3 mục cần kiểm tra", home)
        self.assertIn("Thay đổi kỹ thuật 1 mục cần kiểm tra", home)

    def test_what_all_rows_have_in_common_is_said_once(self) -> None:
        home = self.home(flow=[{"action": action, "change": "removed", "doubt": "guess"} for action in ("a", "b", "c")])
        self.check_order(home, "Luồng", "bỏ suy đoán", "abc")
        self.assertEqual(home.count("suy đoán"), 1)

    def test_a_rule_that_no_spec_confirms_stands_apart(self) -> None:
        home = self.home(rules=[{"rule": "rule B", "source_ref": "svc/a.py:11", "doubt": "no_spec"}, {"rule": "rule A", "source_ref": "AC5"}, {"rule": "rule C", "doubt": "guess"}])
        self.check_order(home, "Quy tắc", "rule A", "Quy tắc chưa có spec xác nhận", "rule B", "rule C suy đoán")
        self.assertNotIn("no spec", home)

    def test_a_fact_without_proof_is_not_called_safe(self) -> None:
        home = self.home(safety_facts=[{"fact": "Nobody reads it.", "tier": "T4", "proof": "git grep lang: 0 hits"}, {"fact": "The app ignores it.", "tier": "T1", "proof": "", "doubt": "guess"}])
        self.check_order(home, "Chưa chứng minh", "The app ignores it.", "Đã kiểm là an toàn", "Nobody reads it.", "git grep lang: 0 hits")
        self.assertIn("Ảnh hưởng ngoài PR 1 mục cần kiểm tra", home)

    def test_the_release_tells_what_cannot_be_undone(self) -> None:
        drop = {"step": "Drop `total`", "why": "The old version reads it.", "undo": "Restore the backup.", "one_way": True, "source_ref": "svc/a.py:11"}
        deploy = {"step": "Deploy the API", "why": "", "undo": "", "one_way": False, "source_ref": "svc/a.py:12"}
        home = self.home(rollout=[drop, deploy])
        self.check_order(home, "Ảnh hưởng ngoài PR 1 mục cần kiểm tra", "Deploy và quay lại", "Drop total không hoàn tác được", "The old version reads it.", "Hoàn tác: Restore the backup.", "Deploy the API")
        self.assertEqual(home.count("không hoàn tác được"), 1)
        self.assertNotIn("Deploy và quay lại", self.home(safety_facts=[{"fact": "Nobody reads it.", "proof": "x"}]))

    def test_a_line_that_is_gone_says_so_when_you_point_at_it(self) -> None:
        home = self.home(flow=[self.STEP, {"action": "a", "source_ref": "svc/limit.py:11"}])
        self.assertIn("svc/mail.py, dòng 21 của file cũ", home)
        self.assertEqual(home.count("của file cũ"), 1)

    def test_a_source_outside_the_diff_says_that_nobody_looked_it_up(self) -> None:
        rows = [{"variant": ref, "status": "pass", "source_ref": ref} for ref in ("web:src/api.ts:4", "svc/a.py:11")]
        home = self.home(variants=[*rows, {"variant": "c", "status": "pass", "source_ref": "AC9", "doubt": "not_found"}])
        self.assertEqual(home.count("chưa tra được"), 1)
        self.assertIn("web:src/api.ts:4 Nằm ngoài diff nên chưa tra được", home)
        self.assertNotIn("chưa tra được", self.home(flow=[{"action": "a", "source_ref": "ORD-412.md"}]))

    def test_data_that_needs_a_look_comes_first(self) -> None:
        home = self.home(variants=[{"variant": "App", "status": "pass", "check": "ok"}, {"variant": "Old rows", "status": "impacted", "check": "NULL"}])
        self.check_order(home, "Old rows: bị ảnh hưởng. NULL", "App: đạt. ok")

    def test_where_nobody_looked_for_uses_is_said(self) -> None:
        use = {"consumer_repo": "web (local clone)", "kind": "graphql", "symbol": "listOrders", "hit_count": 9, "sample_hits": ["src/a.ts:1:a", "src/b.ts:4:b"]}
        home = self.home(cross_repo_consumers=[use], consumers_not_searched=[{"repo": "app", "names": ["listOrders", "+3"], "reason": "there is no clone of it"}])
        self.assertIn("src/b.ts:4:b, +7", home)
        self.check_order(home, "Ảnh hưởng ngoài PR 1 mục cần kiểm tra", "Chưa tìm được nơi dùng", "app: listOrders, +3. there is no clone of it")
        self.assertIn("+80", self.home(cross_repo_consumers=[use] * 100))

    def test_a_board_without_sources_has_no_marks(self) -> None:
        old, baseline = (self.play([], board=board)[0]["home"] for board in (self.old, self.board))
        for text in ("mục cần kiểm tra", "suy đoán", "Trước đây"):
            self.assertNotIn(text, old)
        for text in ("rk-brief", "Luồng"):  # without `rk-brief` nobody has written a flow, and the layers have their own list
            self.assertNotIn(text, baseline)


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
        again = [("key", "s"), ("click", "Tải decisions.json"), ("wait", 60), ("choose", "hold")]
        result = self.play([("key", "j"), ("key", "d"), *again], lavish=False)[0]
        first, second = result["downloads"]
        self.assertEqual([i["id"] for i in second["json"]["items"]], ["F-1"])
        self.assertEqual([first["json"]["overall_action"], second["json"]["overall_action"]], ["draft_pending_review", "hold"])
        self.assertNotIn("ở dạng draft trên GitHub", result["panel"])  # a dismissal is no comment
        # The browser would call a second file of the same name "… (1).json", and the command would read the first one
        self.assertNotEqual(first["name"], second["name"])
        self.assertTrue(second["name"].startswith(self.board["review_id"] + "-decisions-"))
        self.assertIn(f"rk action --review review.json --decisions ~/Downloads/{second['name']} --dry-run", result["sent"])
        self.assertNotIn(first["name"], result["sent"])
        self.assertNotIn("rk action", result["panel"])  # the command of the first file goes when the conclusion changes

    def test_a_new_conclusion_must_be_sent_again(self) -> None:
        result = self.play([("key", "j"), ("key", "d"), ("key", "s"), ("click", "Gửi cho agent"), ("choose", "hold")])[0]
        self.assertNotIn("Đã xếp hàng", result["panel"])
        self.assertIn("Đã xếp hàng", result["sent"])
        self.assertEqual(result["payload"]["overall_action"], "hold")

    def test_the_review_can_be_copied(self) -> None:
        board = {**self.board, "findings": [{**self.board["findings"][0], "title": "a | b\nc"}]}
        markdown, data = self.play([("key", "s"), ("click", "Copy Markdown")], [("key", "j"), ("key", "d"), ("click", "Copy JSON")], board=board)
        self.assertIn("### Verified Findings (1)", markdown["copied"])
        self.assertIn("| **HIGH** | `CORRECTNESS` | `app/svc/a.py:11` | a \\| b c | please check |", markdown["copied"])
        self.assertEqual(json.loads(data["copied"]), data["payload"])

    def test_copying_works_where_the_clipboard_is_blocked(self) -> None:
        """Lavish shows the page in a frame without the right to use the clipboard."""
        in_panel, question = self.play([("key", "j"), ("key", "d"), ("key", "s"), ("click", "Copy JSON")], [("click", "Copy")], board=self.full, clipboard=False)
        self.assertEqual(json.loads(in_panel["copied"]), in_panel["payload"])
        self.assertIn("Đã copy", in_panel["panel"])
        self.assertEqual(question["copied"], self.full["ticket_brief"]["reviewer_questions"][0]["draft_en"])

    def test_two_tabs_keep_the_decisions_of_both(self) -> None:
        j, d = ("key", "j"), ("key", "d")
        for silent in ([], [("asleep",)]):  # a tab that sleeps does not hear of the other one
            both = [("tab", 1), ("tab", 0), *silent, j, d, ("tab", 1), j, j, ("note", "why")]
            written, read = self.play([*both, ("reload",)], [*both, ("tab", 0)])
            self.assertEqual([(i["id"], i["disposition"]) for i in written["items"]], [("F-1", "dismiss"), ("F-2", "comment")])
            self.assertIn("1/3" if silent else "2/3", read["header"])

    def test_what_cannot_be_saved_stays_on_the_page(self) -> None:
        j, d = ("key", "j"), ("key", "d")
        result = self.play([j, d, ("full",), d, d])[0]
        self.assertEqual([i["id"] for i in result["items"]], ["F-1", "F-2", "F-3"])
        self.assertIn("không cho lưu", result["panel"])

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
