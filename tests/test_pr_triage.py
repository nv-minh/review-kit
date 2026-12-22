#!/usr/bin/env python3
"""Tests for `core.pr_triage` stack edges and `--check-conflicts` honesty."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from pipeline_support import PipelineTestCase  # noqa: E402

from core import cli  # noqa: E402
from core import pr_triage as tri  # noqa: E402
from core import rk_common as rk  # noqa: E402


def _pr(number, head, base="main", *, head_owner="acme", files=("a.py",), repo="api"):
    return {
        "owner": "acme",
        "repo": repo,
        "number": number,
        "title": f"pr {number}",
        "head": head,
        "base": base,
        "head_owner": head_owner,
        "sha": f"{number:040d}",
        "touched_files": list(files),
        "additions": 5,
        "deletions": 1,
    }


def _branch_edges(prs):
    graph = tri.build_stack_graph_and_rank(prs, {"repos": [], "owner": "acme"})
    return {(e["from"], e["to"]) for e in graph["edges"] if e["kind"] == "branch_stack"}


class StackEdgeTests(unittest.TestCase):
    def test_same_repo_branch_stack_is_detected(self):
        edges = _branch_edges([_pr(3, "feat-a"), _pr(4, "feat-b", base="feat-a")])
        self.assertEqual(edges, {("api#4", "api#3")})

    def test_fork_pr_from_main_is_not_the_stack_root(self):
        fork = _pr(1, "main", head_owner="someone-else")
        child = _pr(2, "feature", base="main")
        self.assertEqual(_branch_edges([fork, child]), set())

    def test_a_fork_that_was_deleted_is_not_the_stack_root(self):
        """GitHub names no repository for it, only the branch."""
        deleted, sibling = _pr(1, "main", head_owner=None), _pr(3, "main", base="release")
        deleted.update(head_repo=None, base_repo="acme/api")
        sibling.update(head_repo="acme/api-fork", base_repo="acme/api")  # a fork can also have the same owner
        child = _pr(2, "feature", base="main")
        child.update(head_repo="acme/api", base_repo="acme/api")
        self.assertEqual(_branch_edges([deleted, sibling, child]), set())
        child.update(number=4, head="main")
        self.assertEqual(_branch_edges([child, _pr(5, "x", base="main")]), {("api#5", "api#4")})

    def test_missing_head_owner_keeps_previous_behaviour(self):
        parent = _pr(3, "feat-a")
        child = _pr(4, "feat-b", base="feat-a")
        del parent["head_owner"]
        del child["head_owner"]
        self.assertEqual(_branch_edges([parent, child]), {("api#4", "api#3")})


class SameRepoNameTests(unittest.TestCase):
    """Two owners can have a repository of the same name, such as a project and its fork."""

    def setUp(self):
        self.prs = [_pr(1, "feat-a", files=("x.py",)), _pr(2, "feat-b", files=("x.py",)), _pr(1, "feat-c", base="feat-a", files=("x.py",))]
        self.prs[2].update(owner="partner", head_owner="partner")

    def test_every_pull_request_is_on_the_board(self):
        board = tri.build_stack_graph_and_rank(self.prs, {"repos": [], "owner": "acme"})
        self.assertEqual(sorted(p["id"] for p in board["prs"]), ["acme/api#1", "acme/api#2", "partner/api#1"])
        self.assertEqual(board["edges"], [])

    def test_only_pull_requests_of_one_repository_are_compared(self):
        conflicts = tri.detect_sibling_conflicts(self.prs)
        self.assertEqual([(c["pr_a"], c["pr_b"]) for c in conflicts], [("acme/api#1", "acme/api#2")])
        board = tri.build_stack_graph_and_rank(self.prs, {"repos": [], "owner": "acme"}, conflicts)
        self.assertEqual({p["id"]: p["conflict_peers"] for p in board["prs"]}, {"acme/api#1": 1, "acme/api#2": 1, "partner/api#1": 0})

    def test_each_repository_has_its_own_git_cache(self):
        with tempfile.TemporaryDirectory() as td:
            caches = {rk.ensure_bare_cache(Path(td), owner, "api") for owner in ("acme", "partner")}
            self.assertEqual(len(caches), 2)
            self.assertTrue(all((cache / "HEAD").is_file() for cache in caches))


class ConflictCheckTests(unittest.TestCase):
    def _run(self, fetch_rc, merge_rc, merge_out="", merge_err=""):
        prs = [_pr(1, "feat-a", files=("x.py",)), _pr(2, "feat-b", files=("x.py",))]

        def fake_git(bare, *args, **kw):
            if args[0] == "fetch":
                return subprocess.CompletedProcess(args, fetch_rc, "", "fatal: could not read")
            return subprocess.CompletedProcess(args, merge_rc, merge_out, merge_err)

        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(rk, "ensure_bare_cache", return_value=Path(td)), \
                mock.patch.object(rk, "git_run", side_effect=fake_git):
            return tri.detect_sibling_conflicts(prs, use_merge_tree=True, cache_dir=Path(td))

    def test_clean_merge_tree_is_reported_clean(self):
        res = self._run(0, 0, "deadbeef\n")
        self.assertEqual([c["mode"] for c in res], ["file-overlap-clean"])

    def test_conflict_is_reported_as_verified(self):
        res = self._run(0, 1, "deadbeef\nx.py\n\nCONFLICT (content): ...\n")
        self.assertEqual([c["mode"] for c in res], ["merge-tree"])
        self.assertEqual(res[0]["files"], ["x.py"])

    def test_merge_tree_error_is_unknown_not_clean(self):
        res = self.assertLenAndGet(self._run(0, 129, "", "error: unknown option `write-tree'"))
        self.assertEqual(res["mode"], "merge-tree-unknown")
        self.assertIn("write-tree", res["error"])
        self.assertGreater(res["count"], 0)

    def test_failed_fetch_is_unknown_not_clean(self):
        res = self.assertLenAndGet(self._run(128, 0, "deadbeef\n"))
        self.assertEqual(res["mode"], "merge-tree-unknown")
        self.assertIn("fetch", res["error"])

    def test_only_the_largest_overlaps_are_merged_and_the_rest_is_unknown(self):
        prs = [_pr(n, f"feat-{n}", files=("x.py",)) for n in range(1, 9)]
        prs[6]["touched_files"] = prs[7]["touched_files"] = ["x.py", "y.py"]
        merged = []

        def fake_git(bare, *args, **kw):
            if args[0] == "merge-tree":
                merged.append(tuple(ref.rsplit("/", 1)[1] for ref in args[3:]))
            return subprocess.CompletedProcess(args, 0, "deadbeef\n", "")

        with tempfile.TemporaryDirectory() as td, mock.patch.object(rk, "ensure_bare_cache", return_value=Path(td)), mock.patch.object(rk, "git_run", side_effect=fake_git):
            res = tri.detect_sibling_conflicts(prs, use_merge_tree=True, cache_dir=Path(td))
        self.assertEqual((len(merged), merged[0]), (25, ("7", "8")))
        unknown = [c for c in res if c["mode"] == "merge-tree-unknown"]
        self.assertEqual((len(res), len(unknown)), (28, 3), "all pairs are on the board")
        self.assertIn("not checked", unknown[0]["error"])

    def test_every_overlap_is_listed_without_the_merge_check(self):
        self.assertEqual(len(tri.detect_sibling_conflicts([_pr(n, f"feat-{n}") for n in range(1, 9)])), 28)

    def assertLenAndGet(self, res):
        self.assertEqual(len(res), 1)
        return res[0]


class ListingTests(unittest.TestCase):
    def listing(self, count, **kw):
        found = [{"number": n, "title": f"pr {n}", "author": "dev" if n % 2 else None, "head": f"b{n}", "base": "main", "labels": []} for n in range(count)]
        with mock.patch.object(rk, "gh_api_json", side_effect=lambda path, jq: found[: int(path.split("per_page=")[1].split("&")[0])]):
            prs, notes = tri.fetch_open_prs_for_repo("acme", "api", **kw)
        return len(prs), "".join(notes)

    def test_pull_requests_over_the_limit_are_mentioned(self):
        self.assertEqual(self.listing(15, limit=15), (15, ""))
        shown, err = self.listing(16, limit=15)
        self.assertEqual(shown, 15)
        self.assertIn("acme/api has more open pull requests than the 15 shown", err)
        self.assertIn("--limit", err)

    def test_the_limit_counts_after_the_filter(self):
        self.assertEqual(self.listing(40, limit=20, author="dev"), (20, ""))
        self.assertIn("than the 10 shown", self.listing(40, limit=10, author="dev")[1])

    def test_a_filter_that_did_not_see_every_pull_request_says_so(self):
        shown, err = self.listing(120, limit=60, author="dev")
        self.assertEqual(shown, 50)
        self.assertIn("only the 100 most recently updated pull requests of acme/api were searched", err)


class TriageCommandTests(PipelineTestCase):
    """`rk triage` from the list of open pull requests to the HTML page."""

    def setUp(self):
        super().setUp()
        self.pulls = {}
        self.answers = {}
        self.add(1, "feat-a", files=[("migrations/001.sql", 20), ("svc/a.py", 30), ("tests/test_a.py", 40), ("package-lock.json", 500)])
        self.add(2, "feat-b", base="feat-a", files=[("svc/a.py", 10)])
        self.add(3, "fix", files=[("svc/b.py", 5)])

    def add(self, number, head, *, base="main", files=(), checks=("success",), reviews=(), state="clean"):
        sha = f"{number:040d}"
        self.pulls[number] = {"number": number, "title": f"PAY-{number} change", "draft": False, "state": "open", "html_url": f"https://github.com/acme/api/pull/{number}",
                              "author": "dev", "base": base, "head": head, "head_owner": "acme", "sha": sha, "requested_reviewers": [], "labels": []}
        rows = [{"filename": name, "status": "modified", "additions": loc, "deletions": 0, "changes": loc} for name, loc in files]
        self.answers[f"pulls/{number}"] = {**self.pulls[number], "mergeable_state": state, "additions": sum(loc for _, loc in files), "deletions": 0, "changed_files": len(rows)}
        self.answers[f"pulls/{number}/files"] = rows
        self.answers[f"pulls/{number}/reviews"] = [{"login": login, "state": st} for login, st in reviews]
        self.answers[f"commits/{sha}/check-runs"] = [{"name": f"check {n}", "conclusion": c} for n, c in enumerate(checks)]

    def api(self, path, jq=None, **kw):
        if not path.startswith("/repos/acme/api/"):
            raise rk.ReviewKitError('command failed (exit 1): gh-axi api /repos/acme/web/pulls\nerror: "gh: Not Found (HTTP 404)"\ncode: NOT_FOUND')
        endpoint = path.split("?")[0].replace("/repos/acme/api/", "", 1)
        if endpoint == "pulls":
            return [dict(p) for p in self.pulls.values()]
        answer = self.answers[endpoint]
        if isinstance(answer, Exception):
            raise answer
        return dict(answer) if isinstance(answer, dict) else answer

    def triage(self, *args, code=0):
        out = self.tmp / "triage.json"
        self.printed = io.StringIO()
        with mock.patch.object(rk, "gh_api_json", self.api), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(self.printed):
            self.assertEqual(cli.main(["triage", *(args or ("--repos", "acme/api")), "--out", str(out)]), code)
        board = json.loads(out.read_text(encoding="utf-8")) if code == 0 else {"prs": []}
        return board, {p["number"]: p for p in board["prs"]}

    def test_a_stack_is_ranked_from_its_root(self):
        board, by_number = self.triage()
        self.assertEqual([p["number"] for p in board["prs"]], [1, 2, 3])
        root = by_number[1]
        self.assertEqual((root["risk_level"], root["dependents_count"], root["prod_loc"], root["test_loc"], root["generated_loc"]), ("CRITICAL", 1, 50, 40, 500))
        self.assertEqual((by_number[2]["depends_on"], by_number[3]["risk_level"]), (["api#1"], "LOW"))
        self.assertEqual((board["summary"]["total_prs"], board["summary"]["total_generated_loc"], board["conflicts"]), (3, 500, []))
        page = self.tmp / "triage.html"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["render", str(self.tmp / "triage.json"), "--out", str(page)]), 0)
        self.assertIn("PAY-1 change", page.read_text(encoding="utf-8"))

    def test_single_pull_requests_can_be_named(self):
        _, by_number = self.triage("--prs", "https://github.com/acme/api/pull/3", "acme/api#2")
        self.assertEqual(sorted(by_number), [2, 3])

    def test_what_github_does_not_show_is_named_and_the_rest_is_shown(self):
        for args, number in ((("--repos", "acme/web,acme/api"), 3), (("--prs", "acme/web#7", "acme/api#2", "acme/api#3"), 2)):
            board, by_number = self.triage(*args)
            self.assertEqual(len(by_number), number)
            (note,) = board["warnings"]
            self.assertRegex(note, r"^acme/web.* is not shown: .*HTTP 404")
            self.assertNotIn("\n", note)
            self.assertIn(f"warning: {note}", self.printed.getvalue())
        page = self.tmp / "triage.html"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["render", str(self.tmp / "triage.json"), "--out", str(page)]), 0)
        self.assertIn("acme/web#7 is not shown", page.read_text(encoding="utf-8"))

    def test_it_is_an_error_when_github_shows_nothing(self):
        for args in (("--repos", "acme/web"), ("--repos", "acme/web,acme/shop"), ("--prs", "acme/web#7", "acme/web#8")):
            self.triage(*args, code=2)
            self.assertIn("HTTP 404", self.printed.getvalue())

    def test_a_pull_request_without_its_details_stays_on_the_board(self):
        self.answers["pulls/3"] = rk.ReviewKitError("HTTP 502")
        pr = self.triage()[1][3]
        self.assertIn("size and merge state could not be read", " ".join(pr["risk_reasons"]))

    def test_a_merged_pull_request_has_no_merge_conflict(self):
        self.answers["pulls/3"].update(state="closed", merged=True, mergeable_state="dirty")
        self.assertEqual(self.triage("--prs", "acme/api#3")[1][3]["risk_level"], "LOW")
        self.answers["pulls/3"].update(state="open", merged=False)
        self.assertEqual(self.triage("--prs", "acme/api#3")[1][3]["risk_level"], "BLOCKER")

    def test_what_could_not_be_read_is_not_called_clean(self):
        failed = rk.ReviewKitError("HTTP 502")
        self.answers["pulls/3/files"] = self.answers[f"commits/{3:040d}/check-runs"] = failed
        self.answers["pulls/3"]["additions"] = 900
        pr = self.triage()[1][3]
        self.assertEqual((pr["prod_loc"], pr["risk_level"]), (900, "MEDIUM"))
        self.assertIn("could not be read", " ".join(pr["risk_reasons"]))
        self.assertNotIn("clean checks", " ".join(pr["risk_reasons"]))

    def test_checks_are_clean_only_when_they_have_passed(self):
        for checks, clean in ((["success", "skipped", "neutral"], True), (["success", "pending"], False), (["cancelled"], False), ([], False)):
            self.add(3, "fix", files=[("svc/b.py", 5)], checks=checks)
            pr = self.triage()[1][3]
            self.assertEqual(("clean checks" in pr["risk_reasons"][0], pr["risk_level"]), (clean, "LOW"), checks)

    def test_a_comment_does_not_replace_an_approval(self):
        self.add(3, "fix", files=[("svc/b.py", 5)], reviews=[("ann", "APPROVED"), ("ann", "COMMENTED"), ("bob", "COMMENTED"), ("cy", "APPROVED"), ("cy", "CHANGES_REQUESTED")])
        self.assertEqual(self.triage()[1][3]["human_reviews"], "APPROVED:1,CHANGES_REQUESTED:1,COMMENTED:1")


if __name__ == "__main__":
    unittest.main()
