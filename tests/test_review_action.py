#!/usr/bin/env python3
"""Tests for `core.review_action.execute_plan` side effects and partial-failure reporting."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import audit_logger  # noqa: E402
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


class FakeGitHub:
    """Keeps one PENDING review per pull request and refuses a second one, as GitHub does."""

    def __init__(self):
        self.reviews = {}
        self.down = set()

    def __call__(self, endpoint, jq="", *, method="GET", input_obj=None, **_):
        repo, number, _, review_id = re.fullmatch(r"/repos/acme/(\w+)/pulls/(\d+)/reviews(/(\d+))?", endpoint).groups()
        if repo in self.down:
            raise rk.ReviewKitError("command failed (exit 1): gh api\nHTTP 502: Bad Gateway")
        if method == "GET":
            if review_id not in self.reviews.get(repo, {}):
                raise rk.ReviewKitError("command failed (exit 1): gh api\ngh: Not Found (HTTP 404)")
            return {"id": int(review_id), "state": "PENDING"}
        if self.reviews.get(repo):
            raise rk.ReviewKitError("command failed (exit 1): gh api\nHTTP 422: User can only have one pending review per pull request")
        self.reviews[repo] = {number + "00": input_obj}
        return {"id": int(number + "00"), "state": "PENDING", "html_url": f"https://github.test/{repo}/{number}"}


class DraftRetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-draft-retry-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.github = FakeGitHub()

    def apply(self, *repos, body="x", **kw):
        entries = [_entry(repo, number) for number, repo in enumerate(repos, start=1)]
        entries[0]["payload"]["comments"][0]["body"] = body
        with mock.patch.object(rk, "gh_api_json", self.github):
            res = ra.execute_plan(_plan(entries), out_dir=self.tmp / "run" / "new", feedback_dir=self.tmp / "fb", apply_draft_review=True, **kw)
        return res, [d["status"] for d in res["draft_reviews"]]

    def test_a_retry_goes_on_after_the_drafts_that_exist(self):
        self.github.down = {"web"}
        _, first = self.apply("api", "web", "docs")
        self.assertEqual(first, ["pending-draft-created", "failed", "not-attempted"])
        self.github.down = set()
        res, second = self.apply("api", "web", "docs")
        self.assertEqual(second, ["already-created", "pending-draft-created", "pending-draft-created"])
        self.assertNotIn("draft_apply_error", res)
        self.assertEqual({r["outcome"] for r in res["receipt"]}, {"github-pending-draft-created"})
        self.assertEqual(res["receipt"][0]["detail"], "https://github.test/api/1")

    def test_a_draft_that_was_deleted_on_github_is_created_again(self):
        self.apply("api")
        self.github.reviews.clear()
        self.assertEqual(self.apply("api")[1], ["pending-draft-created"])

    def test_changed_comments_are_not_taken_for_the_old_draft(self):
        self.apply("api", "web")
        res, statuses = self.apply("api", "web", body="reworded")
        self.assertEqual(statuses, ["failed", "not-attempted"])
        self.assertIn("https://github.test/api/1", res["draft_apply_error"]["error"])

    def test_an_unknown_state_is_a_failure_not_a_second_draft(self):
        self.apply("api")
        self.github.down = {"api"}
        res, statuses = self.apply("api")
        self.assertEqual(statuses, ["failed"])
        self.assertIn("502", res["draft_apply_error"]["error"])

    def test_the_report_of_a_second_failure_names_the_drafts_of_the_first_run(self):
        self.github.down = {"web"}
        self.apply("api", "web")
        res, _ = self.apply("api", "web")
        self.assertEqual(res["draft_apply_error"]["posted"], ["api#1"])

    def test_the_ledger_counts_a_retry_as_submitted(self):
        result = {"draft_reviews": [{"status": "already-created"}]}
        with mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "1"}):
            path = audit_logger.record_action_event({"review_id": "r-1"}, {"items": []}, result, audit_dir=self.tmp)
        self.assertTrue(json.loads(path.read_text(encoding="utf-8").splitlines()[-1])["payload"]["draft_review_submitted"])

    def test_a_damaged_record_is_ignored(self):
        self.apply("api")
        (self.tmp / "run" / "new" / "posted-drafts.json").write_text("[1, 2", encoding="utf-8")
        res, statuses = self.apply("api")
        self.assertEqual(statuses, ["failed"])
        self.assertIn("only one PENDING review", res["draft_apply_error"]["error"])


class ActionCommandTests(unittest.TestCase):
    """`rk action` as a person runs it."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-action-cmd-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.github = FakeGitHub()

    def action(self, findings, *args, items=None, **decided):
        prs = [{"id": f"api#{n}", "repo": "api", "number": n, "url": f"https://github.com/{owner}/api/pull/{n}"} for n, owner in ((7, "acme"),)]
        board = {"schema": "review-kit.board.v1", "review_id": "r-1", "prs": prs, "diff_lines": {"api#7": {"a.py": [[1, 9]]}}, "findings": findings}
        items = [{"id": f["id"], "disposition": "comment"} for f in findings] if items is None else items
        decisions = {"schema": "review-kit.decisions.v1", "review_id": "r-1", "items": items, **decided}
        for name, data in (("review.json", board), ("decisions.json", decisions)):
            (self.tmp / name).write_text(json.dumps(data), encoding="utf-8")
        argv = ["--review", str(self.tmp / "review.json"), "--decisions", str(self.tmp / "decisions.json"), "--profile", "default"]
        out, self.printed = io.StringIO(), io.StringIO()
        with mock.patch.object(rk, "gh_api_json", self.github), contextlib.redirect_stdout(out), contextlib.redirect_stderr(self.printed):
            code = ra.main([*argv, "--feedback-dir", str(self.tmp / "fb"), "--no-audit-log", *args])
        return code, json.loads(out.getvalue())

    def decide(self, *items, **decided):
        """Apply decisions about the finding F-1 as an agent writes them down. Returns the outcomes."""
        finding = {"id": "F-1", "rule_id": "R-1", "repo": "api", "file": "a.py", "line": 2, "title": "t", "action": "fix it"}
        code, res = self.action([finding], items=list(items), **decided)
        self.assertEqual(code, 0)
        return [r["outcome"] for r in res["receipt"]]

    def test_the_author_hears_about_every_file_of_a_defect(self):
        def texts(action, note=None, **place):
            one = {"id": "F-1", "rule_id": "R-1", "repo": "api", "file": "a.py", "line": 2, "title": "t", "action": action, "also_in": ["svc/limits.py:43", "a.py:300"], **place}
            items = [{"id": "F-1", "disposition": kind, **({"note": note} if note else {})} for kind in ("comment", "fix", "followup")]
            self.assertEqual(self.action([one], items=items)[0], 0)
            draft = json.loads((self.tmp / "draft-review-acme-api-7.json").read_text(encoding="utf-8"))
            return [draft["comments"][0]["body"], *((self.tmp / name).read_text(encoding="utf-8") for name in ("fix-handoff.md", "followups.md"))]

        comment, fix, ticket = texts("fix it")
        self.assertEqual(comment, "fix it\n\nAlso in `svc/limits.py:43`, `a.py:300`.")
        for text in (fix, ticket):
            self.assertIn("`svc/limits.py:43`, `a.py:300`", text)
        self.assertEqual(texts("`limits.py:43` has the same problem, see a.py:300")[0], "`limits.py:43` has the same problem, see a.py:300", "it says so already")
        self.assertEqual(texts("limits.py:430 and data.py:300")[0], "limits.py:430 and data.py:300\n\nAlso in `svc/limits.py:43`, `a.py:300`.", "those are other names")
        self.assertEqual(texts("上限を確認してください。")[0], "上限を確認してください。\n\n`svc/limits.py:43`, `a.py:300` も同じです。")
        self.assertEqual(texts("fix it", note="Typed by a person")[0], "Typed by a person")
        # Copies have the same name, so only the whole path says which of them is meant.
        twins, others = {"also_in": ["refunds/a.py:2"]}, {"also_in": ["orders/pay.py:12", "refunds/pay.py:12"]}
        for place, action, added in (
            (twins, "`a.py:2` has no limit.", "`refunds/a.py:2`"),
            (twins, "`a.py:2` has no limit, `refunds/a.py:2` neither.", ""),
            (twins, "`refunds/a.py:20` is another one.", "`refunds/a.py:2`"),
            ({"also_in": ["pay.py:12", "refunds/pay.py:12"]}, "See refunds/pay.py:12.", "`pay.py:12`"),
            (others, "See pay.py:12.", "`orders/pay.py:12`, `refunds/pay.py:12`"),
            (others, "See refunds/pay.py:12.", "`orders/pay.py:12`"),
        ):
            self.assertEqual(texts(action, **place)[0], action + (f"\n\nAlso in {added}." if added else ""))

    def test_null_and_other_spellings_are_understood(self):
        self.assertEqual(self.decide({"id": "F-1", "disposition": "Comment", "note": None, "line": None}), ["planned-draft-comment"])
        draft = json.loads((self.tmp / "draft-review-acme-api-7.json").read_text(encoding="utf-8"))
        self.assertEqual([(c["line"], c["body"]) for c in draft["comments"]], [(2, "fix it")])
        self.assertEqual(self.decide({"id": "F-1", "disposition": None}), ["ignored"])

    def test_a_finding_can_have_several_decisions(self):
        outcomes = self.decide({"id": "F-1", "disposition": "comment"}, {"id": "F-1", "disposition": "follow-up"}, {"id": "F-1", "disposition": "fix"})
        self.assertEqual(outcomes, ["planned-draft-comment", "written", "written"])
        self.assertIn("F-1", (self.tmp / "followups.md").read_text(encoding="utf-8"))

    def test_a_range_of_lines_begins_at_its_first_line(self):
        self.assertEqual(self.decide({"id": "F-1", "disposition": "fix", "line": "12-14"}), ["written"])
        self.assertIn("a.py:12`", (self.tmp / "fix-handoff.md").read_text(encoding="utf-8"))

    def test_what_cannot_be_applied_is_named(self):
        for disposition in ("comment", "fix", "followup", "dismiss"):
            self.assertEqual(self.decide({"id": "F-9", "disposition": disposition}), ["skipped"])
            self.assertIn(f"warning: F-9 ({disposition}) was skipped: this review has no finding", self.printed.getvalue())
        self.assertEqual(self.decide({"id": "F-1", "disposition": "post"}), ["skipped"])
        self.assertIn("comment, question, fix, followup, dismiss or none", self.printed.getvalue())
        self.assertEqual(self.decide({"disposition": "comment", "note": "Which finding?"}), ["skipped"])
        self.assertIn("items[0]", self.printed.getvalue())
        self.assertEqual([name for name in ("fix-handoff.md", "followups.md", "fb/dismissed.jsonl") if (self.tmp / name).exists()], [])

    def test_a_comment_that_names_its_place_needs_no_finding(self):
        self.assertEqual(self.decide({"id": "own", "disposition": "comment", "file": "a.py", "line": 5, "note": "Typo"}), ["planned-draft-comment"])

    def test_the_decisions_about_another_review_are_refused(self):
        with self.assertRaisesRegex(rk.ReviewKitError, "api-8.*r-1"):
            self.decide({"id": "F-1", "disposition": "comment"}, review_id="api-8")
        self.assertEqual(self.decide({"id": "F-1", "disposition": "comment"}, review_id=None), ["planned-draft-comment"])

    def test_a_malformed_file_is_named(self):
        for items, named in (({"F-1": "fix"}, "items must be a list"), (["F-1"], r"items\[0\] must be an object"), ([{"id": "F-1", "note": ["x"]}], r"items\[0\]\.note must be a text")):
            with self.assertRaisesRegex(rk.ReviewKitError, named):
                self.action([], items=items)

    def test_a_dry_run_never_sends(self):
        finding = {"id": "F-1", "repo": "api", "file": "a.py", "line": 2, "title": "t", "action": "fix it"}
        with self.assertRaises(rk.ReviewKitError):
            self.action([finding], "--dry-run", "--apply-draft-review")
        self.assertEqual(self.github.reviews, {})

    def test_no_empty_review_is_created(self):
        code, res = self.action([{"id": "F-1", "repo": "api", "file": "", "line": 2, "title": "t", "action": "fix it"}], "--apply-draft-review")
        self.assertEqual((code, self.github.reviews, res["draft_reviews"]), (0, {}, []))
        self.assertEqual(res["receipt"][0]["outcome"], "skipped")

    def test_previews_of_two_owners_do_not_overwrite_each_other(self):
        entries = [{**_entry("api", 7), "owner": owner} for owner in ("acme", "other")]
        res = ra.execute_plan(_plan(entries), out_dir=self.tmp / "o", feedback_dir=self.tmp / "fb")
        self.assertEqual(sorted(p.name for p in (self.tmp / "o").glob("draft-*")), ["draft-review-acme-api-7.json", "draft-review-other-api-7.json"])
        self.assertEqual(len([k for k in res["artifacts"] if k.startswith("draft_preview")]), 2)


if __name__ == "__main__":
    unittest.main()
