#!/usr/bin/env python3
"""Regression tests for `core.delta_tracker` (Round 2+ reconciliation) and review identity."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from pipeline_support import PipelineTestCase  # noqa: E402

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
        a = {"id": "P-01", "rule_id": "REV-SQL-DESTRUCTIVE", "severity": "CRITICAL", "repo": "api",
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
             "line": 3, "title": "Destructive statement DROP TABLE users"}
        b = dict(a, line=10, title="Destructive SQL statement")
        annotated, _, _ = dtm.reconcile_findings_delta([b], prev_board(a))
        self.assertEqual(annotated[0]["delta_status"], "STILL_OPEN")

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
            ctx = dtm.build_delta_context(path, [], enable_remote_compare=False)
        self.assertEqual(ctx["prior_open_findings"][0]["line"], 7)


class WhichFindingWasFixedTests(unittest.TestCase):
    def test_the_fixed_finding_is_the_one_reported_as_resolved(self):
        a = {"id": "Q-01", "rule_id": "QUAL-PY-DEBUGGER", "severity": "HIGH", "repo": "api", "file": "a.py", "line": 10,
             "title": "Debugger left in"}
        _, resolved, _ = dtm.reconcile_findings_delta([dict(a, line=20)], prev_board(a, dict(a, id="Q-02", line=20)))
        self.assertEqual([r["line"] for r in resolved], [10])


def llm_finding(**kw):
    return {"id": "F-01", "rule_id": "LLM-AUDIT", "origin": "llm", "source": "audit", "pass_name": "Audit", "severity": "HIGH",
            "category": "CORRECTNESS", "evidence_tier": "T3", "confidence": 80, "pr_id": "api#12", "repo": "api",
            "file": "svc/user.go", "line": 2, "title": "Missing nil check", "why": "w", "action": "a", **kw}


class RoundTwoTests(unittest.TestCase):
    """A finding that nobody reports again is resolved only if somebody looked again."""

    LENS = {"schema": "review-kit.lens.v1", "lens": "audit", "findings": []}

    def board(self, prior, *, changed=(), lenses=(LENS,), security=None, dismissed=None):
        rules = rk.load_rules(profile="default")
        diff = "".join(
            f"diff --git a/{f} b/{f}\nnew file mode 100644\n--- /dev/null\n+++ b/{f}\n@@ -0,0 +1,3 @@\n+package svc\n+\n+const N = 1\n"
            for f in ("svc/user.go", "svc/other.go")
        )
        pr = {"owner": "acme", "repo": "api", "number": 12, "id": "api#12", "sha": "b" * 40, "title": "t"}
        sliced = ds.slice_diff_texts([(pr, diff)], rules)
        sliced["delta_context"] = {"pr_deltas": [{"pr_id": "api#12", "repo": "api"}], "delta_files": [f"api:{f}" for f in changed],
                                   "delta_file_paths": list(changed)}
        with tempfile.TemporaryDirectory() as td:
            prev, dis = Path(td) / "review.json", Path(td) / "dismissed.jsonl"
            prev.write_text(json.dumps({"schema": "review-kit.board.v1", "review_id": "api-12", "findings": [prior],
                                        "prs": [dict(pr, sha="a" * 40), dict(pr, number=99, id="api#99")]}), encoding="utf-8")
            dis.write_text(json.dumps(dismissed) + "\n" if dismissed else "", encoding="utf-8")
            return fv.verify_and_assemble(
                slice_data=sliced, probe_data=probe_runner.run_probes(sliced, rules, enable_local_repo_grep=False), rules=rules,
                lens_outputs=list(lenses), security_data=security, previous_review_path=prev, dismissed_path=dis,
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

    def test_a_reworded_finding_is_one_finding_and_ids_stay_unique(self):
        reworded = llm_finding(title="User lookup may return nil", line=3)
        board = self.board(llm_finding(), lenses=[dict(self.LENS, findings=[reworded])])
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
