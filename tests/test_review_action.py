#!/usr/bin/env python3
"""Tests for `core.review_action.execute_plan` side effects and partial-failure reporting."""

from __future__ import annotations

import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import review_action as ra  # noqa: E402
from core import rk_common as rk  # noqa: E402


def _entry(repo, number):
    return {
        "owner": "acme",
        "repo": repo,
        "number": number,
        "payload": {"comments": [{"path": "a.py", "line": 1, "body": "x", "_finding_id": f"F-{repo}"}]},
        "_body_notes": [],
    }


def _plan(entries):
    return {
        "review_id": "r-1",
        "overall_action": "comment",
        "receipt": [{"id": f"F-{e['repo']}", "outcome": "pending"} for e in entries],
        "fix_items": [],
        "followup_items": [],
        "dismiss_items": [],
        "draft_reviews": entries,
    }


class ExecutePlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-action-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_dry_run_does_not_create_the_output_directory(self):
        out = self.tmp / "never-created"
        ra.execute_plan(_plan([_entry("api", 1)]), out_dir=out, feedback_dir=self.tmp / "fb", apply_local_outputs=False)
        self.assertFalse(out.exists())
        self.assertFalse((self.tmp / "fb").exists())

    def test_normal_run_still_creates_the_output_directory(self):
        out = self.tmp / "created"
        ra.execute_plan(_plan([_entry("api", 1)]), out_dir=out, feedback_dir=self.tmp / "fb")
        self.assertTrue(out.is_dir())

    def test_multi_pr_failure_reports_posted_failed_and_not_attempted(self):
        entries = [_entry("api", 1), _entry("web", 2), _entry("docs", 3)]

        def fake_submit(entry):
            if entry["repo"] == "web":
                raise rk.ReviewKitError("GitHub 500")
            return {"id": 1, "html_url": f"https://example.test/{entry['repo']}"}

        with mock.patch.object(ra, "submit_draft_pending_review", side_effect=fake_submit):
            res = ra.execute_plan(
                _plan(entries), out_dir=self.tmp / "o", feedback_dir=self.tmp / "fb", apply_draft_review=True
            )
        by_pr = {d["pr"]: d["status"] for d in res["draft_reviews"]}
        self.assertEqual(by_pr, {"api#1": "pending-draft-created", "web#2": "failed", "docs#3": "not-attempted"})
        err = res["draft_apply_error"]
        self.assertEqual(err["posted"], ["api#1"])
        self.assertEqual(err["failed"], "web#2")
        self.assertEqual(err["not_attempted"], ["docs#3"])
        self.assertIn("GitHub 500", err["error"])
        text = ra.describe_draft_apply_failure(err)
        for needle in ("api#1", "web#2", "docs#3", "PENDING"):
            self.assertIn(needle, text)

    def test_all_posted_has_no_error_key(self):
        with mock.patch.object(ra, "submit_draft_pending_review", return_value={"id": 1}):
            res = ra.execute_plan(
                _plan([_entry("api", 1)]), out_dir=self.tmp / "o", feedback_dir=self.tmp / "fb", apply_draft_review=True
            )
        self.assertNotIn("draft_apply_error", res)


if __name__ == "__main__":
    unittest.main()
