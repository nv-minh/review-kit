#!/usr/bin/env python3
"""Regression tests for `core.delta_tracker` (Round 2+ reconciliation) and review identity."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import delta_tracker as dtm  # noqa: E402
from core import diff_slicer as ds  # noqa: E402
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
        annotated, resolved, summary = dtm.reconcile_findings_delta(curr, prev)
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
        annotated, resolved, _ = dtm.reconcile_findings_delta([b], prev_board(a))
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
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            run = state / "runs" / "r1"
            run.mkdir(parents=True)
            (run / "review.json").write_text(
                json.dumps({"schema": "review-kit.board.v1", "review_id": "api-12",
                            "prs": [{"owner": "evil-fork", "repo": "api", "number": 12, "sha": "aaa"}],
                            "findings": []}),
                encoding="utf-8",
            )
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
