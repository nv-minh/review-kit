#!/usr/bin/env python3
"""Regression tests for `core.delta_tracker` (Round 2+ reconciliation) and review identity."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from pipeline_support import PipelineTestCase, new_file  # noqa: E402

from core import audit_report  # noqa: E402
from core import delta_tracker as dtm  # noqa: E402
from core import diff_slicer as ds  # noqa: E402
from core import findings_verifier as fv  # noqa: E402
from core import probe_runner  # noqa: E402
from core import rk_common as rk  # noqa: E402

TINY_DIFF = (
    "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,2 @@\n x = 1\n+y = 2\n"
)


def prev_board(*findings, review_id="api-12"):
    return {"review_id": review_id, "findings": list(findings)}


class ReconcileTests(unittest.TestCase):
    def test_unrelated_new_llm_finding_is_new_and_old_one_is_resolved(self):
        prev = prev_board(
            {"id": "F-01", "severity": "CRITICAL", "pass_name": "security", "repo": "api", "file": "svc/user.go",
             "line": 10, "title": "SQL injection in FindUser query"}
        )
        curr = [
            {"id": "F-01", "severity": "HIGH", "pass_name": "security", "repo": "api", "file": "svc/user.go",
             "line": 240, "title": "Missing tenant authorization check in DeleteUser"}
        ]
        annotated, resolved, summary = dtm.reconcile_findings_delta(
            curr, prev, delta_context={"delta_files": ["api:svc/user.go"]}, lens_outputs=[{"lens": "security"}]
        )
        self.assertEqual([f["delta_status"] for f in annotated], ["NEW"])
        self.assertEqual([r["title"] for r in resolved], ["SQL injection in FindUser query"])
        self.assertEqual(summary["new_count"], 1)
        self.assertEqual(summary["resolved_count"], 1)

    def test_numbered_migration_files_are_distinct_findings(self):
        a = {"id": "P-01", "rule_id": "REV-SQL-DESTRUCTIVE", "severity": "CRITICAL", "repo": "api", "origin": "tool",
             "file": "migrations/0001_init.sql", "line": 3, "title": "DROP TABLE in 0001"}
        b = dict(a, file="migrations/0002_drop_users.sql", line=9, title="DROP TABLE users in 0002")
        annotated, resolved, _ = dtm.reconcile_findings_delta([b], prev_board(a))
        self.assertEqual(annotated[0]["delta_status"], "NEW")
        self.assertEqual(len(resolved), 1)

    def test_same_finding_that_moved_lines_is_still_open(self):
        a = {"id": "F-01", "rule_id": "LLM-AUDIT", "severity": "HIGH", "repo": "api", "file": "x.go", "line": 10,
             "title": "Missing nil check on line 10"}
        b = dict(a, id="F-07", line=24, title="Missing nil check on line 24")
        annotated, resolved, _ = dtm.reconcile_findings_delta([b], prev_board(a))
        self.assertEqual(annotated[0]["delta_status"], "STILL_OPEN")
        self.assertEqual(resolved, [])

    def test_same_rule_nearby_line_is_still_open(self):
        a = {"id": "P-01", "rule_id": "REV-SQL-DESTRUCTIVE", "severity": "HIGH", "repo": "api", "file": "m.sql",
             "title": "Destructive statement DROP TABLE users"}
        b = dict(a, title="Destructive SQL statement")
        for before, now in ((3, 10), (3, 17), (17, 3)):
            with self.subTest(before=before, now=now):
                annotated, _, _ = dtm.reconcile_findings_delta([dict(b, line=now)], prev_board(dict(a, line=before)))
                self.assertEqual(annotated[0]["delta_status"], "STILL_OPEN")

    def test_two_pull_requests_that_change_one_file_have_findings_of_their_own(self):
        earlier = {"id": "P-1", "rule_id": "QLT-LOG", "origin": "tool", "source": "quality", "severity": "LOW", "repo": "api", "pr_id": "api#12", "file": "x.go", "line": 3, "title": "`user` is written to the log"}
        both = {"pr_deltas": [{"repo": "api", "pr_id": "api#12"}, {"repo": "api", "pr_id": "api#13"}]}
        annotated, resolved, _ = dtm.reconcile_findings_delta([dict(earlier, pr_id="api#13")], prev_board(earlier), delta_context=both)
        self.assertEqual(([f["delta_status"] for f in annotated], [f["pr_id"] for f in resolved]), (["NEW"], ["api#12"]))

    def test_a_card_of_two_pull_requests_with_the_same_code_stays_one(self):
        one = llm_finding(id="A-01", rule_id="A", title="What the first lens says")
        card = dict(one, merged_from=[rk.merged_part(dict(one, id="Q-01", rule_id="Q", pr_id="api#13", title="What the other one says"))])
        both = {"pr_deltas": [{"repo": "api", "pr_id": "api#12", "delta_files": []}, {"repo": "api", "pr_id": "api#13", "delta_files": []}]}
        annotated, resolved, _ = dtm.reconcile_findings_delta([card], prev_board(card), delta_context=both, lens_outputs=[{"lens": "audit"}])
        self.assertEqual(([(f["id"], f["delta_status"], [part["id"] for part in f["merged_from"]]) for f in annotated], resolved), ([("A-01", "STILL_OPEN", ["Q-01"])], []))
        only_the_other = {"pr_deltas": both["pr_deltas"][1:]}
        annotated, resolved, _ = dtm.reconcile_findings_delta([], prev_board(card), delta_context=only_the_other, lens_outputs=[{"lens": "audit"}])
        self.assertEqual(([(f["id"], f["pr_id"]) for f in annotated], resolved), ([("Q-01", "api#13")], []), "this round is only about the other one")

    def test_the_worst_of_what_is_left_of_a_card_is_on_top(self):
        first, small, bad = (llm_finding(id=n, rule_id=n, severity=severity, line=line, title=f"What {n} says") for n, severity, line in (("A-01", "HIGH", 2), ("Q-01", "LOW", 4), ("I-01", "MEDIUM", 6)))
        card = dict(first, merged_from=[rk.merged_part(small), rk.merged_part(bad)])
        annotated, resolved, _ = dtm.reconcile_findings_delta([], prev_board(card), is_rejected=lambda f: f["id"] == "A-01")
        self.assertEqual(([(f["id"], f["severity"], f["line"], [part["id"] for part in f["merged_from"]]) for f in annotated], resolved), ([("I-01", "MEDIUM", 6, ["Q-01"])], []))

    def test_two_different_llm_findings_near_each_other_are_not_conflated(self):
        a = {"id": "F-01", "severity": "HIGH", "pass_name": "audit", "repo": "api", "file": "x.go", "line": 10,
             "title": "Missing nil check on user lookup"}
        b = {"id": "F-01", "severity": "HIGH", "pass_name": "audit", "repo": "api", "file": "x.go", "line": 18,
             "title": "Race condition on cache refresh"}
        annotated, resolved, _ = dtm.reconcile_findings_delta(
            [b], prev_board(a), delta_context={"delta_files": ["api:x.go"]}, lens_outputs=[{"lens": "audit"}]
        )
        self.assertEqual(annotated[0]["delta_status"], "NEW")
        self.assertEqual(len(resolved), 1)

    def test_line_ranges_in_boards_do_not_crash(self):
        prev = prev_board({"id": "F-1", "file": "a.py", "line": "12-15", "title": "t", "repo": "r"})
        curr = [{"id": "F-2", "file": "a.py", "line": "12-15", "title": "t", "repo": "r", "severity": "LOW"}]
        annotated, resolved, _ = dtm.reconcile_findings_delta(curr, prev)
        self.assertEqual(annotated[0]["delta_status"], "STILL_OPEN")
        self.assertEqual(resolved, [])

    def test_line_ranges_in_prior_open_context_do_not_crash(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "review.json"
            path.write_text(
                json.dumps({"schema": "review-kit.board.v1", "review_id": "api-12",
                            "findings": [{"id": "F-1", "file": "a.py", "line": "7-9", "title": "t", "repo": "r"}],
                            "prs": []}),
                encoding="utf-8",
            )
            ctx = dtm.build_delta_context(path, {}, enable_remote_compare=False)
        self.assertEqual(ctx["prior_open_findings"][0]["line"], 7)

    def test_the_lenses_are_not_told_to_look_for_what_the_judge_disproved(self):
        found = {"severity": "HIGH", "category": "CORRECTNESS", "repo": "app", "file": "a.py", "line": 7}
        board = {"review_id": "r1", "prs": [], "findings": [{**found, "id": "F-1", "title": "Open"}, {**found, "id": "F-2", "title": "Wrong", "disproved": True}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "review.json"
            path.write_text(json.dumps(board), encoding="utf-8")
            ctx = dtm.build_delta_context(path, {}, enable_remote_compare=False)
        self.assertEqual(([f["id"] for f in ctx["prior_open_findings"]], ctx["prior_findings_count"]), (["F-1"], 1))

    def test_the_lenses_know_every_place_of_a_defect(self):
        here, near, there = (llm_finding(id=n, file=file, line=line, title=f"What {n} says") for n, file, line in (("A-01", "a.py", 7), ("Q-01", "a.py", 9), ("I-01", "b.py", 7)))
        less = llm_finding(id="Q-02", file="b.py", line=7, title="What Q-02 says", severity="LOW")
        old = {k: v for k, v in rk.merged_part(near).items() if k not in ("repo", "file")}  # 3.6.0 did not write where a part is
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "review.json"
            path.write_text(json.dumps({"review_id": "r1", "prs": [], "findings": [dict(here, merged_from=[old, *map(rk.merged_part, (less, there))])]}), encoding="utf-8")
            ctx = dtm.build_delta_context(path, {}, enable_remote_compare=False)
        self.assertEqual([(f["id"], f["file"], f["line"], f["title"]) for f in ctx["prior_open_findings"]],
                         [("A-01", "a.py", 7, here["title"]), ("A-01@a.py:9", "a.py", 9, near["title"]), ("A-01@b.py:7", "b.py", 7, there["title"])])

    def test_the_lenses_get_the_names_that_the_board_compares(self):
        """Also when the earlier commit is gone and only the slice knows that a file has another name now."""
        prior = llm_finding(id="A-01", pr_id="", merged_from=[rk.merged_part(llm_finding(id=name, file=file, repo=repo, pr_id="")) for name, file, repo in (("Q-01", "svc/old.go", "api"), ("I-01", "svc/user.go", "web"))])
        pr = {"owner": "acme", "repo": "api", "number": 12, "id": "api#12", "sha": "b" * 40}
        sliced = {"prs": [pr, dict(pr, repo="web", id="web#3", number=3)], "logic_files": [{"pr_id": "api#12", "repo": "api", "filename": "svc/new.go", "previous_filename": "svc/old.go"}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "review.json"
            path.write_text(json.dumps(prev_board(prior)), encoding="utf-8")
            sliced["delta_context"] = ctx = dtm.build_delta_context(path, sliced, enable_remote_compare=False)
        ids = [f["id"] for f in ctx["prior_open_findings"]]
        self.assertEqual(ids, ["A-01", "A-01@svc/new.go:2", "A-01@web/svc/user.go:2"])
        for n, fixed in enumerate(ids):
            left, resolved, _ = dtm.reconcile_findings_delta([], prev_board(prior), delta_context=ctx, slice_data=dict(sliced, generated_files=[{"repo": repo, "filename": "svc/user.go"} for repo in ("api", "web")]),
                                                             lens_outputs=[{"resolved_prior_findings": [fixed]}])
            self.assertEqual(([f["id"] for f in resolved], len(rk.findings_by_place(left[0]))), ([("A-01", "Q-01", "I-01")[n]], 2), fixed)

    def test_every_earlier_finding_and_commit_counts(self):
        old, new = "a" * 40, "b" * 40
        pr = {"owner": "acme", "repo": "api", "number": 12, "id": "api#12", "sha": new}
        findings = [{"id": f"F-{n}", "repo": "api", "file": "a.py", "line": n, "title": f"Problem {n}"} for n in range(1, 61)]
        answer = {"status": "ahead", "ahead_by": 300, "commits": [f"Step {n}" for n in range(250)], "files": []}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(rk, "gh_api_json", lambda *_: answer):
            path = Path(tmp) / "review.json"
            path.write_text(json.dumps({"review_id": "r1", "prs": [dict(pr, sha=old)], "findings": findings}), encoding="utf-8")
            ctx = dtm.build_delta_context(path, {"prs": [pr]})
        self.assertEqual((len(ctx["prior_open_findings"]), ctx["new_commit_count"]), (60, 300))  # `rk pack` cuts, and says how many

    def test_a_finding_with_the_same_words_goes_before_one_that_only_looks_like_it(self):
        earlier = {"id": "P-1", "rule_id": "QLT-LOG", "origin": "tool", "source": "quality", "severity": "LOW", "repo": "api", "file": "x.go", "line": 39, "title": "`user` is written to the log"}
        another = dict(earlier, id="P-2", severity="HIGH", line=38, title="`token` is written to the log")
        annotated, resolved, _ = dtm.reconcile_findings_delta([another, earlier], prev_board(earlier))
        self.assertEqual(([(f["id"], f["delta_status"]) for f in annotated], resolved), ([("P-2", "NEW"), ("P-1", "STILL_OPEN")], []))

    def test_a_rule_that_fires_on_every_line_is_compared_in_time(self):
        """A rule for a file of translations can name hundreds of keys, each in a finding of its own or all in one card."""
        rule = {"id": "P-1", "rule_id": "QLT-I18N", "origin": "tool", "source": "quality", "severity": "LOW", "repo": "api", "file": "i18n/ja.json"}
        words = ["".join(chr(97 + n // 26 ** i % 26) for i in range(2)) for n in range(600)]
        by_word = [dict(rule, line=n * 3, title=f"The key {word} has no text") for n, word in enumerate(words)]
        by_number = [dict(rule, line=n * 3, title=f"The key {n} has no text") for n in range(600)]
        cards = [dict(by_number[n], merged_from=by_number[n + 1:n + 60]) for n in range(0, 600, 60)]
        for earlier in (by_word, by_number, cards):
            start = time.process_time()
            annotated, resolved, _ = dtm.reconcile_findings_delta([dict(f, line=f["line"] + 1) for f in earlier], prev_board(*earlier))
            self.assertLess(time.process_time() - start, 1)
            self.assertEqual(({f["delta_status"] for f in annotated}, resolved), ({"STILL_OPEN"}, []))


class WhichFindingWasFixedTests(unittest.TestCase):
    def test_the_fixed_finding_is_the_one_reported_as_resolved(self):
        a = {"id": "Q-01", "rule_id": "QUAL-PY-DEBUGGER", "severity": "HIGH", "repo": "api", "file": "a.py", "line": 10,
             "title": "Debugger left in", "origin": "tool"}
        _, resolved, _ = dtm.reconcile_findings_delta([dict(a, line=20)], prev_board(a, dict(a, id="Q-02", line=20)))
        self.assertEqual([r["line"] for r in resolved], [10])


def llm_finding(**kw):
    return {"id": "F-01", "rule_id": "LLM-AUDIT", "origin": "llm", "source": "audit", "pass_name": "Audit", "severity": "HIGH",
            "category": "CORRECTNESS", "evidence_tier": "T3", "confidence": 80, "pr_id": "api#12", "repo": "api",
            "file": "svc/user.go", "line": 2, "title": "Missing nil check", "why": "w", "action": "a", **kw}


class RoundTwoTests(unittest.TestCase):
    """A finding that nobody reports again is resolved only if somebody looked again."""

    LENS = {"schema": "review-kit.lens.v1", "lens": "audit", "findings": []}

    def board(self, *priors, changed=(), renamed=None, lenses=(LENS,), security=None, dismissed=None, files=("svc/user.go", "svc/other.go", "requirements.txt"), judge_data=None):
        rules = rk.load_rules(profile="default")
        diff = "".join(
            f"diff --git a/{f} b/{f}\nnew file mode 100644\n--- /dev/null\n+++ b/{f}\n@@ -0,0 +1,3 @@\n+package svc\n+\n+const N = 1\n"
            for f in files
        )
        pr = {"owner": "acme", "repo": "api", "number": 12, "id": "api#12", "sha": "b" * 40, "title": "t"}
        sliced = ds.slice_diff_texts([(pr, diff)], rules)
        sliced["delta_context"] = {"pr_deltas": [{"pr_id": "api#12", "repo": "api", "renamed": renamed or {}}], "delta_files": [f"api:{f}" for f in changed],
                                   "delta_file_paths": list(changed)}
        with tempfile.TemporaryDirectory() as td:
            prev, dis = Path(td) / "review.json", Path(td) / "dismissed.jsonl"
            prev.write_text(json.dumps({"schema": "review-kit.board.v1", "review_id": "api-12", "findings": list(priors),
                                        "prs": [dict(pr, sha="a" * 40), dict(pr, number=99, id="api#99")]}), encoding="utf-8")
            dis.write_text(json.dumps(dismissed) + "\n" if dismissed else "", encoding="utf-8")
            return fv.verify_and_assemble(
                slice_data=sliced, probe_data=probe_runner.run_probes(sliced, rules, enable_local_repo_grep=False), rules=rules,
                lens_outputs=list(lenses), security_data=security, previous_review_path=prev, dismissed_path=dis, judge_data=judge_data,
            )

    def fate(self, prior, **kw):
        board = self.board(prior, **kw)
        for name, key in (("open", "findings"), ("resolved", "resolved_findings")):
            if prior["title"] in [f["title"] for f in board[key]]:
                return name
        return "neither"

    def test_a_finding_in_an_unchanged_file_is_still_open(self):
        board = self.board(llm_finding(), changed=["svc/other.go"])
        kept = [f for f in board["findings"] if f["title"] == "Missing nil check"]
        self.assertEqual([(f["severity"], f["delta_status"], f["verification_status"]) for f in kept], [("HIGH", "STILL_OPEN", "NEEDS_HUMAN_CHECK")])
        self.assertEqual(board["delta_summary"]["resolved_count"], 0)
        self.assertNotEqual(board["verdict"]["status"], "LOOKS_GOOD")

    def test_a_finding_is_resolved_when_its_file_changed_and_a_lens_looked_again(self):
        self.assertEqual(self.fate(llm_finding(), changed=["svc/user.go"]), "resolved")
        self.assertEqual(self.fate(llm_finding(), changed=["svc/user.go"], lenses=()), "open")

    def test_a_lens_can_confirm_a_fix_made_in_another_file(self):
        self.assertEqual(self.fate(llm_finding(), lenses=[dict(self.LENS, resolved_prior_findings=["F-01"])]), "resolved")

    def test_a_finding_whose_file_left_the_pull_request_is_resolved(self):
        self.assertEqual(self.fate(llm_finding(file="svc/gone.go"), lenses=()), "resolved")

    def test_findings_that_were_dismissed_or_belong_to_another_pr_do_not_come_back(self):
        self.assertEqual(self.fate(llm_finding(), dismissed=llm_finding()), "neither")
        self.assertEqual(self.fate(llm_finding(pr_id="api#99")), "neither")
        self.assertEqual(self.board(llm_finding(pr_id="api#99"))["delta_summary"]["prior_total"], 0)

    def test_a_scanner_finding_stays_open_until_that_scanner_runs_again(self):
        prior = llm_finding(origin="tool", source="security", scanner="semgrep", rule_id="SAST-SEMGREP-X", category="SECURITY")
        for status, fate in (("skipped_not_installed", "open"), ("ran", "resolved")):
            with self.subTest(status=status):
                self.assertEqual(self.fate(prior, security={"findings": [], "scanner_status": [{"scanner": "semgrep", "status": status}]}), fate)
        self.assertEqual(self.fate(prior, files=["svc/other.go"]), "resolved", "the file left the pull request")

    def test_a_vulnerable_dependency_stays_open_until_osv_is_asked_again(self):
        prior = llm_finding(origin="tool", source="security", scanner="osv", rule_id="SEC-DEP-VULN", category="SECURITY", file="requirements.txt",
                            dependency="PyPI|django|2.2.0", title="Vulnerable dependency `django@2.2.0` (GHSA-1)")
        for status, fate in (("skipped_disabled", "open"), ("skipped_offline", "open"), ("degraded_network", "open"),
                             ("ran", "resolved"), ("skipped_no_dep_changes", "resolved"), ("skipped_private_only", "resolved")):
            security = {"findings": [], "unchecked": ["a line was too long"], "scanner_status": [{"scanner": "osv-api", "status": status}]}
            self.assertEqual(self.fate(prior, security=security), fate, status)
            security["scanner_status"][0]["incomplete"] = True
            self.assertEqual(self.fate(prior, security=security), "open", status)
        self.assertEqual(self.fate(prior), "open", "no security scan")
        # The dependency on the next line is another problem, although the rule is the same.
        jinja = dict(prior, id="SEC-01", line=3, dependency="PyPI|jinja2|2.0", title="Vulnerable dependency `jinja2@2.0` (GHSA-2)")
        board = self.board(prior, security={"findings": [jinja], "scanner_status": [{"scanner": "osv-api", "status": "ran", "incomplete": True}]})
        self.assertEqual(sorted((f["dependency"], f["delta_status"]) for f in board["findings"] if f.get("dependency")),
                         [("PyPI|django|2.2.0", "STILL_OPEN"), ("PyPI|jinja2|2.0", "NEW")])

    def test_another_problem_nearby_does_not_replace_an_open_one(self):
        for rule in ("LLM-AUDIT", "SEC-IDOR-USER"):
            for old, new in (("Missing nil check on user lookup", "Race condition on cache refresh"),
                             ("Missing nil check on user lookup", "Missing tenant check on user delete"),
                             ("GetUser reads any user by id", "DeleteUser removes any user by id"),
                             ("SQL injection in `FindUser`", "SQL injection in `ListOrders`"),
                             ("Thiếu kiểm tra quyền khi xoá đơn hàng", "Thiếu kiểm tra nil khi đọc cấu hình")):
                prior, other = llm_finding(rule_id=rule, title=old), llm_finding(rule_id=rule, title=new, line=3)
                board = self.board(prior, lenses=[dict(self.LENS, findings=[other])])
                self.assertEqual({f["title"]: f["delta_status"] for f in board["findings"] if f["file"] == "svc/user.go"}, {old: "STILL_OPEN", new: "NEW"})
                # neither does one that the judge has dropped
                drop = {"schema": "review-kit.judge.v1", "verdicts": [{"finding_id": "F-01", "decision": "DROP", "challenge_note": "x"}]}
                board = self.board(prior, lenses=[dict(self.LENS, findings=[other])], judge_data=drop)
                self.assertIn(old, [f["title"] for f in board["findings"]], new)

    # What two lenses say about one problem, so that it is one card.
    AUDIT = llm_finding(id="A-01", rule_id="AUDIT-KEY", severity="MEDIUM", title="`matchColumn` is `ID` but the header of `rows.csv` is `id`, so the export is empty")
    IMPACT = llm_finding(id="I-01", rule_id="IMPACT-KEY", source="impact", category="IMPACT", title="`match_column` is `ID` but the header of `rows.csv` is `id`, so the whole export is empty")
    # The next problem of `rk-audit` gets the same rule name.
    OTHER = dict(AUDIT, title="`rows.csv` has no header for the export of `matchColumn`", severity="LOW")
    DROP = {"schema": "review-kit.judge.v1", "verdicts": [{"finding_id": "A-01", "decision": "DROP", "challenge_note": "The export maps it."}]}

    def round_two(self, *priors, audit=(), impact=(), **kw):
        """What became of findings: those on the board with what was merged into them, and those that are resolved."""
        lenses = [dict(self.LENS, findings=list(audit)), dict(self.LENS, lens="impact", findings=list(impact))]
        board = self.board(*priors, lenses=lenses, **kw)
        found = [f for f in board["findings"] if f["file"] == "svc/user.go"]
        self.assertEqual((board["delta_summary"]["still_open_count"], board["delta_summary"]["resolved_count"]),
                         (sum(f["delta_status"] == "STILL_OPEN" for f in found), len(board["resolved_findings"])))
        return [(f["id"], f["severity"], f["delta_status"], [part["id"] for part in f.get("merged_from", [])]) for f in found], [f["id"] for f in board["resolved_findings"]]

    def merged_card(self):
        card, = [f for f in self.board(lenses=[dict(self.LENS, findings=[self.AUDIT]), dict(self.LENS, lens="impact", findings=[self.IMPACT])])["findings"] if f["file"] == "svc/user.go"]
        self.assertEqual((card["id"], card["delta_status"], [part["id"] for part in card["merged_from"]]), ("I-01", "NEW", ["A-01"]))
        return card

    def test_a_merged_problem_stays_one_card(self):
        card, reworded = self.merged_card(), dict(self.AUDIT, title="The export is empty: `rows.csv` has the header `id`, not the `ID` of `matchColumn`")
        for changed in ((), ["svc/user.go"]):
            with self.subTest(changed=changed):
                self.assertEqual(self.round_two(card, audit=[self.AUDIT], impact=[self.IMPACT], changed=changed), ([("I-01", "HIGH", "STILL_OPEN", ["A-01"])], []))
                high = dict(reworded, severity="HIGH")
                self.assertEqual(self.round_two(card, audit=[high], changed=changed), ([("A-01", "HIGH", "STILL_OPEN", [] if changed else ["I-01"])], []))
        self.assertEqual(self.round_two(card), ([("I-01", "HIGH", "STILL_OPEN", ["A-01"])], []), "nobody looked again")
        self.assertEqual(self.round_two(card, changed=["svc/user.go"]), ([], ["I-01"]), "it is fixed")

    def test_what_was_two_cards_can_be_one_now(self):
        """The previous board can come from a release that did not merge them."""
        for changed in ((), ["svc/user.go"]):
            with self.subTest(changed=changed):
                found = self.round_two(self.AUDIT, self.IMPACT, audit=[self.AUDIT], impact=[self.IMPACT], changed=changed)
                self.assertEqual(found, ([("I-01", "HIGH", "STILL_OPEN", ["A-01"])], []))

    def test_a_dropped_part_does_not_close_the_rest_of_a_card(self):
        card = self.merged_card()
        for reason, kw in (("the judge", {"audit": [self.AUDIT], "judge_data": self.DROP}), ("the lens is not sure", {"audit": [dict(self.AUDIT, confidence=40)]})):
            with self.subTest(reason):
                self.assertEqual(self.round_two(card, **kw), ([("I-01", "HIGH", "STILL_OPEN", [])], []))

    def test_a_smaller_problem_does_not_take_the_place_of_a_card(self):
        self.assertEqual(self.round_two(self.merged_card(), audit=[self.OTHER]), ([("I-01", "HIGH", "STILL_OPEN", []), ("A-01", "LOW", "STILL_OPEN", [])], []))
        self.assertEqual(self.round_two(self.merged_card(), audit=[self.OTHER], changed=["svc/user.go"]), ([("A-01", "LOW", "STILL_OPEN", [])], ["I-01"]))

    def test_the_judge_closes_only_what_it_may_reject(self):
        for locked in ({"category": "BIZ", "source": "biz"}, {"origin": "tool", "source": "security", "scanner": "semgrep"}):
            with self.subTest(**locked):
                prior = dict(self.AUDIT, id="B-01", rule_id="OTHER-KEY", **locked)
                self.assertEqual(self.round_two(prior, audit=[self.AUDIT], judge_data=self.DROP), ([("B-01", "MEDIUM", "STILL_OPEN", [])], []))
        self.assertEqual(self.round_two(dict(self.AUDIT, line=100), audit=[self.AUDIT], judge_data=self.DROP), ([], []), "the same words at another line")
        self.assertEqual(self.round_two(dict(self.AUDIT, id="Q-01", rule_id="OTHER-KEY", source="quality"), audit=[self.AUDIT], judge_data=self.DROP), ([], []))

    def test_a_scanner_that_did_not_run_keeps_its_part_of_a_card(self):
        scanner = llm_finding(id="SEC-01", origin="tool", source="security", scanner="semgrep", rule_id="SAST-SQL", category="SECURITY", severity="CRITICAL", cwe="CWE-89", title="SQL built from user input")
        lens = llm_finding(id="S-01", source="sec", rule_id="SEC-SQLI", category="SECURITY", cwe="CWE-89", title="`name` reaches the query of `find`")
        def security(status, *found):
            return {"findings": list(found), "scanner_status": [{"scanner": "semgrep", "status": status}]}
        def cards(board):
            return [(f["id"], f["severity"], f["delta_status"], [part["id"] for part in f.get("merged_from", [])]) for f in board["findings"] if f["file"] == "svc/user.go"]
        by_lens = dict(self.LENS, lens="sec", findings=[lens])
        card, = [f for f in self.board(lenses=[by_lens], security=security("ran", scanner))["findings"] if f["file"] == "svc/user.go"]
        self.assertEqual((card["id"], [part["id"] for part in card["merged_from"]]), ("SEC-01", ["S-01"]))
        alone, both = ("SEC-01", "CRITICAL", "STILL_OPEN", []), ("SEC-01", "CRITICAL", "STILL_OPEN", ["S-01"])
        for by, found, untouched, after_a_change in (
            ("the lens sees it again", [lens], [alone, ("S-01", "HIGH", "STILL_OPEN", [])], [alone, ("S-01", "HIGH", "STILL_OPEN", [])]),
            ("the lens is not sure any more", [dict(lens, confidence=40)], [alone], [alone]),
            ("the lens does not see it", [], [both], [alone]),
        ):
            for changed, expected in (((), untouched), (["svc/user.go"], after_a_change)):
                with self.subTest(by, changed=changed):
                    board = self.board(card, lenses=[dict(by_lens, findings=found)], security=security("skipped_not_installed"), changed=changed)
                    self.assertEqual(cards(board), expected)
        board = self.board(card, lenses=[by_lens], security=security("ran"), changed=["svc/user.go"])
        self.assertEqual((cards(board), [f["id"] for f in board["resolved_findings"]]), ([("S-01", "HIGH", "STILL_OPEN", [])], ["SEC-01"]))

    def test_a_dismissed_card_does_not_come_back_with_the_title_of_a_part(self):
        self.assertEqual(self.round_two(self.merged_card(), dismissed=self.IMPACT), ([], []))

    def test_a_part_that_was_dismissed_leaves_the_rest_of_a_card_open(self):
        self.assertEqual(self.round_two(self.merged_card(), dismissed=self.AUDIT), ([("I-01", "HIGH", "STILL_OPEN", [])], []))

    def test_a_lens_that_confirms_a_fix_names_the_card(self):
        lens = dict(self.LENS, resolved_prior_findings=["I-01"])
        board = self.board(self.merged_card(), lenses=[lens])
        self.assertEqual(([f["id"] for f in board["findings"] if f["file"] == "svc/user.go"], [f["id"] for f in board["resolved_findings"]]), ([], ["I-01"]))

    # One defect in two files: the judge says that both lenses mean the same one.
    HERE = llm_finding(id="A-01", rule_id="AUDIT-LIMIT", title="The amount is not compared with the order")
    THERE = llm_finding(id="Q-01", rule_id="QUALITY-LIMIT", source="quality", file="svc/other.go", title="A refund has no upper limit", why="Q", draft_comment="Could we limit refunds?")

    def in_the_code(self, board, table="findings"):
        return [f for f in board[table] if f["file"].startswith("svc/")]

    def card_for_two_files(self):
        same = {"finding_id": "rk-quality:Q-01", "decision": "KEEP", "duplicate_of": "rk-audit:A-01"}
        lenses = [dict(self.LENS, findings=[self.HERE]), dict(self.LENS, lens="quality", findings=[self.THERE])]
        card, = self.in_the_code(self.board(lenses=lenses, judge_data={"schema": "review-kit.judge.v1", "verdicts": [same]}))
        self.assertEqual((card["id"], card["also_in"]), ("A-01", ["svc/other.go:2"]))
        return card

    def test_a_defect_in_two_files_is_fixed_in_each_of_them(self):
        card = self.card_for_two_files()
        for how, lens in (("a lens lists the first one", {"resolved_prior_findings": ["A-01"]}), ("nobody reports it again", {})):
            with self.subTest(how):
                board = self.board(card, lenses=[dict(self.LENS, **lens)], changed=["svc/user.go"])
                left, = self.in_the_code(board)
                self.assertEqual({k: left.get(k) for k in ("id", "file", "severity", "title", "why", "draft_comment", "delta_status", "also_in")},
                                 {**{k: self.THERE.get(k) for k in ("id", "file", "severity", "title", "why", "draft_comment")}, "delta_status": "STILL_OPEN", "also_in": None})
                self.assertIn("const N", left["snippet"], "it has the code of its own file")
                self.assertEqual([(f["id"], f["file"]) for f in board["resolved_findings"]], [("A-01", "svc/user.go")])
                self.assertEqual(board["verdict"]["status"], "APPROVE_WITH_NOTES")
        board = self.board(card, lenses=[dict(self.LENS, resolved_prior_findings=["A-01", "A-01@svc/other.go:2"])])
        self.assertEqual((self.in_the_code(board), [f["id"] for f in board["resolved_findings"]]), ([], ["A-01", "Q-01"]))

    def test_the_other_place_of_a_defect_is_known_in_every_later_round(self):
        board = self.board(self.card_for_two_files(), lenses=[dict(self.LENS, findings=[self.HERE])])
        card, = self.in_the_code(board)
        self.assertEqual((card["id"], card["delta_status"], card["also_in"]), ("A-01", "STILL_OPEN", ["svc/other.go:2"]), "nobody touched that file")
        renamed = {"renamed": {"svc/other.go": "svc/limits.go"}, "files": ["svc/user.go", "svc/limits.go"]}
        for place, more in (("svc/other.go", {}), ("svc/limits.go", renamed)):
            left, = self.in_the_code(self.board(card, changed=["svc/user.go"], **more))
            self.assertEqual((left["id"], left["file"], left["delta_status"]), ("Q-01", place, "STILL_OPEN"))

    def test_each_line_of_a_defect_is_fixed_by_itself(self):
        """The same words: only the line tells them apart. What is fixed near one that is as bad and still open is no fixed defect, and lines near each other are one."""
        def fate(*fixed, now=(), severity="HIGH", more=()):
            near, far = dict(self.HERE, id="Q-01", line=7, severity=severity), dict(self.HERE, id="I-01", line=300)
            card = dict(self.HERE, merged_from=[rk.merged_part(f) for f in (near, *more, far)])
            left, resolved, summary = dtm.reconcile_findings_delta(list(now), prev_board(card), lens_outputs=[dict(self.LENS, resolved_prior_findings=[f"A-01{at}" for at in fixed])])
            self.assertEqual((summary["still_open_count"], summary["resolved_count"]), (len(left), len(resolved)))
            return [[rk.place_of(place[0])[2] for place in rk.findings_by_place(f)] for f in left], [f["line"] for f in resolved]

        second, third = "@svc/user.go:7", "@svc/user.go:300"
        self.assertEqual(fate(), ([[2, 7, 300]], []))
        self.assertEqual(fate(""), ([[7, 300]], []))
        self.assertEqual(fate("", severity="LOW"), ([[300, 7]], [2]), "what is left there is not as bad")
        self.assertEqual(fate("", second), ([[300]], [2]))
        self.assertEqual(fate("", second, third), ([], [2, 300]))
        self.assertEqual(fate(second, third), ([[2]], [300]))
        self.assertEqual(fate("", second, third, now=[dict(self.HERE, id="Q-07", line=6)]), ([[6]], [300]), "it is still reported next to them")
        self.assertEqual(fate("", second, third, now=[dict(self.HERE, id="Q-07", line=106)]), ([[106]], [300]), "and 99 lines came in before it")
        self.assertEqual(fate(second, third, "@svc/user.go:297", more=[dict(self.HERE, id="I-02", line=297, severity="LOW")]), ([[2]], [300]), "the worst one stands for its neighbours")

    def test_a_finding_follows_its_file_to_another_name(self):
        for changed, fate in (((), "open"), (["svc/account.go"], "resolved")):
            board = self.board(llm_finding(), renamed={"svc/user.go": "svc/account.go"}, changed=changed, files=["svc/account.go"])
            found = board["findings" if fate == "open" else "resolved_findings"]
            self.assertIn(("Missing nil check", "svc/account.go"), [(f["title"], f["file"]) for f in found], changed)
        board = self.board(llm_finding(), renamed={"svc/user.go": "svc/account.go"}, files=["svc/account.go"],
                           lenses=[dict(self.LENS, findings=[llm_finding(file="svc/account.go")])])
        self.assertEqual([f["delta_status"] for f in board["findings"] if f["title"] == "Missing nil check"], ["STILL_OPEN"])

    def test_a_previous_board_can_be_written_by_hand(self):
        prior = {"id": "F-01", "repo": "api", "file": "svc/user.go", "title": "Missing nil check"}
        kept, = [f for f in self.board(prior)["findings"] if f["title"] == "Missing nil check"]
        self.assertEqual((kept["severity"], kept["line"], kept["delta_status"]), ("MEDIUM", 1, "STILL_OPEN"))

    def test_a_board_of_the_previous_release_keeps_its_open_findings(self):
        """`board-v3.4.1.json` was written by Review Kit 3.4.1: it has no `origin`, and model findings have no `pr_id`."""
        old = json.loads(Path(__file__).with_name("board-v3.4.1.json").read_text(encoding="utf-8"))
        files = ["svc/user.go", "requirements.txt", "tools/run.py"]
        board = self.board(*old["findings"], files=files, security={"findings": [], "scanner_status": [{"scanner": "osv-api", "status": "skipped_disabled"}]})
        self.assertEqual(sorted((f["rule_id"], f["repo"]) for f in board["findings"] if f.get("delta_status") == "STILL_OPEN"), [
            ("F-01", "api"), ("F-02", "api"), ("SAST-CODEQL-go/overflow", "api"), ("SEC-DEP-VULN", "api"), ("SEC-IDOR-USER", "api")])
        self.assertEqual(sorted(f["rule_id"] for f in board["resolved_findings"]), ["QUAL-GO-DOC", "QUAL-PY-DEBUGGER"])
        board = self.board(*old["findings"], files=files, changed=["svc/user.go"],
                           security={"findings": [], "scanner_status": [{"scanner": "osv-api", "status": "ran"}, {"scanner": "sarif-ingest", "tools": ["codeql"], "status": "ran"}]})
        self.assertEqual([f for f in board["findings"] if f.get("delta_status") == "STILL_OPEN"], [])

    def test_a_reworded_finding_is_one_finding_and_ids_stay_unique(self):
        reworded = llm_finding(title="User lookup may return nil", line=3)
        board = self.board(llm_finding(title="Missing nil check on user lookup"), lenses=[dict(self.LENS, findings=[reworded])])
        self.assertEqual([(f["title"], f["delta_status"]) for f in board["findings"] if f["file"] == "svc/user.go"], [("User lookup may return nil", "STILL_OPEN")])
        board = self.board(llm_finding(), lenses=[dict(self.LENS, findings=[llm_finding(file="svc/other.go", title="Another bug")])])
        ids = [f["id"] for f in board["findings"]]
        self.assertIn("Missing nil check", [f["title"] for f in board["findings"]])
        self.assertEqual(len(ids), len(set(ids)))


class ReusedRunFolderTests(PipelineTestCase):
    def setUp(self):
        super().setUp()
        self.repo = self.make_repo("api", {"README.md": "x\n"})
        self.git(self.repo, "checkout", "-q", "-b", "feat")
        self.push("a.py")
        receipt, code = self.review()
        self.assertEqual((receipt["delta_active"], code), (False, 0))
        board = self.artifact("review.json")
        board["findings"].append(llm_finding(file="a.py", pr_id="api#local"))
        self.write("run/review.json", json.dumps(board))
        self.write("run/judge-verdicts.json", "{}")
        self.push("b.py")

    def push(self, name):
        self.commit(self.repo, {name: "def f(x):\n    return x\n"})

    def review(self, **kw):
        kw = {"ci_mode": True, "fail_on": "high", **kw}
        return self.prepare(git_range="main..HEAD", repo_path=self.repo, auto_since=True, no_investigate=True, sca="off", **kw)

    def test_the_ledger_counts_a_round_once(self):
        audit_dir = self.tmp / "audit"
        with mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "1"}):
            receipt, _ = self.review(audit_log=True, audit_dir=audit_dir)
        events = [json.loads(line) for path in audit_dir.glob("*.jsonl") for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(receipt["delta_active"])
        self.assertEqual(sorted(e["event_type"] for e in events), ["prepare_completed", "review_verified"])
        self.assertEqual(audit_report._aggregate_core_kpis(events)["total_reviews"], 1)

    def test_a_second_round_compares_with_the_first(self):
        for attempt in ("second round", "second round, run again"):
            with self.subTest(attempt):
                receipt, code = self.review()
                self.assertEqual((receipt["delta_active"], code), (True, 1))
                self.assertIn(("Missing nil check", "STILL_OPEN"), [(f["title"], f["delta_status"]) for f in self.artifact("review.json")["findings"]])
        self.assertFalse((self.tmp / "run/judge-verdicts.json").exists(), "round 1's verdicts must not meet round 2's findings")

    def test_output_of_a_round_that_was_never_verified_is_set_aside_too(self):
        unverified = {"ci_mode": False, "fail_on": "none"}
        self.review(**unverified)
        self.write("run/lens-audit.json", "{}")
        self.push("c.py")
        receipt, _ = self.review(**unverified)
        self.assertFalse((self.tmp / "run/lens-audit.json").exists())
        self.assertTrue(receipt["delta_active"], "the last verified round is still there to compare with")

    def test_rk_slice_finds_the_earlier_round_as_well(self):
        out = self.tmp / "run/slice.json"
        with contextlib.redirect_stdout(io.StringIO()):
            ds.main(["--git-range", "main..HEAD", "--repo-path", str(self.repo), "--auto-since", "--out", str(out)])
        self.assertEqual(self.artifact("slice.json")["delta_context"]["prior_findings_count"], 1)


    def test_rk_verify_finds_the_earlier_board_when_the_run_folder_has_moved(self):
        self.review(ci_mode=False, fail_on="none")
        moved = (self.tmp / "run").rename(self.tmp / "archive")
        args = ["--no-audit-log", "--slice", f"{moved}/slice.json", "--probe", f"{moved}/probe.json", "--out", f"{moved}/review.json"]
        self.assertEqual(fv.main(args), 0)
        board = json.loads((moved / "review.json").read_text(encoding="utf-8"))
        self.assertIn(("Missing nil check", "STILL_OPEN"), [(f["title"], f["delta_status"]) for f in board["findings"]])
        (moved / "previous-round/review.json").unlink()
        with self.assertRaisesRegex(rk.ReviewKitError, "previous round .*run/previous-round/review.json.*--since-run"):
            fv.main(args)

    def test_a_renamed_file_keeps_its_finding(self):
        self.git(self.repo, "mv", "a.py", "renamed.py")
        self.commit(self.repo, {"b.py": "x = 1\n"})
        self.review()
        self.assertIn(("Missing nil check", "renamed.py", "STILL_OPEN"), [(f["title"], f["file"], f["delta_status"]) for f in self.artifact("review.json")["findings"]])
        self.assertEqual(self.artifact("slice.json")["delta_context"]["prior_open_findings"][0]["file"], "renamed.py")

    def test_results_for_another_diff_are_set_aside_although_the_commit_is_the_same(self):
        diffs = {n: self.write(f"{n}.diff", new_file("svc/a.py", f"def f{n}():\n    return {n}\n")) for n in (1, 2)}

        def stage(n):
            (self.repo / "staged.py").write_text(f"x = {n}\n", encoding="utf-8")
            self.git(self.repo, "add", "staged.py")
            self.prepare("staged", staged=True, repo_path=self.repo, no_investigate=True, sca="off")

        def read_diff(n):
            self.prepare("diff", local_diff=diffs[n], repo_name="api", no_investigate=True, sca="off")

        for name, review in (("staged", stage), ("diff", read_diff)):
            verdicts = self.tmp / name / "judge-verdicts.json"
            review(1)
            verdicts.write_text("{}", encoding="utf-8")
            review(1)
            self.assertTrue(verdicts.exists(), f"{name}: the same diff again")
            review(2)
            self.assertFalse(verdicts.exists(), f"{name}: another diff")
            self.assertTrue((self.tmp / name / "previous-round/judge-verdicts.json").exists())


class ChangedSinceTests(unittest.TestCase):
    """Which files differ between the commits of two rounds."""

    def delta(self, forward, backward=None):
        """`forward` is GitHub's comparison of the old commit with the new one, `backward` that of the new one with the old one."""
        old, new = "a" * 40, "b" * 40
        answers = {f"/repos/acme/api/compare/{old}...{new}": forward, f"/repos/acme/api/compare/{new}...{old}": backward}

        def api(path, *_):
            if answers[path] is None:
                raise rk.ReviewKitError("HTTP 404")
            return answers[path]

        pr = {"owner": "acme", "repo": "api", "number": 12, "id": "api#12", "sha": new}
        with tempfile.TemporaryDirectory() as td, mock.patch.object(rk, "gh_api_json", api):
            prev = Path(td) / "review.json"
            prev.write_text(json.dumps({"schema": "review-kit.board.v1", "findings": [], "prs": [dict(pr, sha=old)]}), encoding="utf-8")
            got, = dtm.build_delta_context(prev, {"prs": [pr]})["pr_deltas"]
        return got["delta_files"], got["renamed"]

    @staticmethod
    def file(name, sha="1", status="modified", **kw):
        return {"filename": name, "sha": sha, "status": status, "changes": 2, **kw}

    def test_a_file_that_was_only_renamed_has_not_changed(self):
        files = [self.file("b.go", status="renamed", previous_filename="a.go", changes=0), self.file("d.go", status="renamed", previous_filename="c.go"), self.file("e.go")]
        self.assertEqual(self.delta({"status": "ahead", "files": files}), (["d.go", "e.go"], {"a.go": "b.go", "c.go": "d.go"}))

    def test_after_a_force_push_only_files_with_another_content_have_changed(self):
        # GitHub compares each commit with their common ancestor, so it also lists the files that are equal in both.
        forward = [self.file("same.go"), self.file("edited.go", "2"), self.file("added.go", status="added"), self.file("gone.go", status="removed"),
                   self.file("moved.go", "7", status="renamed", previous_filename="old.go"), self.file("pure.go", status="renamed", previous_filename="p.go", changes=0)]
        backward = [self.file("same.go"), self.file("edited.go", "3"), self.file("reverted.go"), self.file("gone.go", status="removed"), self.file("old.go", "7")]
        self.assertEqual(self.delta({"status": "diverged", "files": forward}, {"status": "diverged", "files": backward}),
                         (["added.go", "edited.go", "reverted.go"], {"old.go": "moved.go", "p.go": "pure.go"}))
        self.assertEqual(self.delta({"status": "diverged", "files": forward})[0], [], "not known")
        self.assertEqual(self.delta({"status": "behind", "files": []}, {"status": "ahead", "files": backward[:1]})[0], ["same.go"], "commits were taken back")
        # GitHub lists 300 files at most: a file that is only in one list can be missing in the other.
        many = [self.file(f"main/{n}.go") for n in range(296)]
        self.assertEqual(self.delta({"status": "diverged", "files": forward[:4] + many}, {"status": "diverged", "files": backward})[0], ["edited.go"])


class PrMatchKeyTests(unittest.TestCase):
    def test_owner_is_part_of_the_key(self):
        a = dtm._pr_match_key({"owner": "acme", "repo": "api", "number": 12})
        b = dtm._pr_match_key({"owner": "evil-fork", "repo": "API", "number": 12})
        self.assertNotEqual(a, b)

    def test_same_owner_repo_matches_case_insensitively(self):
        a = dtm._pr_match_key({"owner": "Acme", "repo": "api", "number": 12})
        b = dtm._pr_match_key({"owner": "acme", "repo": "API", "number": 12})
        self.assertEqual(a, b)

    def test_boards_without_owner_still_match(self):
        self.assertTrue(
            dtm._pr_keys_match(
                dtm._pr_match_key({"repo": "api", "number": 12}),
                dtm._pr_match_key({"owner": "acme", "repo": "api", "number": 12}),
            )
        )
        self.assertFalse(
            dtm._pr_keys_match(
                dtm._pr_match_key({"owner": "other", "repo": "api", "number": 12}),
                dtm._pr_match_key({"owner": "acme", "repo": "api", "number": 12}),
            )
        )

    def test_find_previous_review_ignores_same_number_in_other_owner(self):
        rules, pr = rk.load_rules(profile="default"), {"owner": "evil-fork", "repo": "api", "number": 12, "id": "api#12", "sha": "aaa", "title": "t"}
        sliced = ds.slice_diff_texts([(dict(pr, url=rk.pr_url("evil-fork", "api", 12)), TINY_DIFF)], rules)
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            run = state / "runs" / "r1"
            run.mkdir(parents=True)
            board = fv.verify_and_assemble(slice_data=sliced, probe_data={"findings": []}, rules=rules)
            (run / "review.json").write_text(json.dumps(board), encoding="utf-8")
            cur = [{"owner": "acme", "repo": "api", "number": 12, "sha": "bbb"}]
            self.assertIsNone(dtm.find_previous_review(cur, state))
            cur_same = [{"owner": "evil-fork", "repo": "api", "number": 12, "sha": "bbb"}]
            self.assertIsNotNone(dtm.find_previous_review(cur_same, state))


class ReviewIdTests(unittest.TestCase):
    RULES = rk.load_rules(profile="default")

    def _slice(self, sha):
        meta = {"owner": "acme", "repo": "svc", "number": 7, "id": "svc#7", "sha": sha, "title": "t", "body": ""}
        return ds.slice_diff_texts([(meta, TINY_DIFF)], self.RULES)

    def test_review_id_differs_between_rounds(self):
        r1 = self._slice("aaaaaaa1111111")["review_id"]
        r2 = self._slice("bbbbbbb2222222")["review_id"]
        self.assertNotEqual(r1, r2)
        self.assertTrue(r1.startswith("svc-7"))
        self.assertIn("aaaaaaa", r1)

    def test_review_id_is_stable_for_same_sha_and_plain_without_sha(self):
        self.assertEqual(self._slice("aaaaaaa1111111")["review_id"], self._slice("aaaaaaa1111111")["review_id"])
        self.assertEqual(self._slice("")["review_id"], "svc-7")


if __name__ == "__main__":
    unittest.main()
