#!/usr/bin/env python3
"""Tests for `core.pr_triage` stack edges and `--check-conflicts` honesty."""

from __future__ import annotations

import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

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
        found = [{"number": n, "title": f"pr {n}", "author": "dev" if n % 2 else "bot", "head": f"b{n}", "base": "main", "labels": []} for n in range(count)]
        err = io.StringIO()
        with mock.patch.object(rk, "gh_api_json", side_effect=lambda path, jq: found[: int(path.split("per_page=")[1].split("&")[0])]), contextlib.redirect_stderr(err):
            return len(tri.fetch_open_prs_for_repo("acme", "api", **kw)), err.getvalue()

    def test_pull_requests_over_the_limit_are_mentioned(self):
        self.assertEqual(self.listing(15, limit=15), (15, ""))
        shown, err = self.listing(16, limit=15)
        self.assertEqual(shown, 15)
        self.assertIn("warning: acme/api has more open pull requests than the 15 shown", err)
        self.assertIn("--limit", err)

    def test_the_limit_counts_after_the_filter(self):
        self.assertEqual(self.listing(40, limit=20, author="dev"), (20, ""))
        self.assertIn("than the 10 shown", self.listing(40, limit=10, author="dev")[1])

    def test_a_filter_that_did_not_see_every_pull_request_says_so(self):
        shown, err = self.listing(120, limit=60, author="dev")
        self.assertEqual(shown, 50)
        self.assertIn("only the 100 most recently updated pull requests of acme/api were searched", err)


if __name__ == "__main__":
    unittest.main()
