"""A review of several pull requests of one repository: which PR a finding and its comment belong to."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Optional
from unittest import mock

from core import delta_tracker, diff_slicer, findings_verifier as fv, probe_runner, review_action as ra, security_scanner
from security_test_support import RULES


def pr(number: int, **fields) -> dict:
    owner, repo = fields.get("owner", "acme"), fields.get("repo", "app")
    return {
        "id": f"{repo}#{number}", "owner": owner, "repo": repo, "number": number, "title": f"PR {number}", "author": "dev",
        "base": "main", "head": f"feature-{number}", "sha": str(number) * 8, "url": f"https://github.com/{owner}/{repo}/pull/{number}",
        **fields,
    }


def change(path: str, start: int, *added: str) -> str:
    """The diff that adds lines below the unchanged line `start`."""
    lines = "".join(f"+{line}\n" for line in added)
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -{start},1 +{start},{len(added) + 1} @@\n x = 0\n{lines}"


def finding(path: str, line: int, **fields) -> dict:
    return {
        "id": "A-01", "rule_id": "AUD-1", "severity": "HIGH", "category": "CORRECTNESS", "pass_name": "Correctness", "evidence_tier": "T4",
        "repo": "app", "file": path, "line": line, "title": "Wrong total", "why": "w", "action": "a", "confidence": 90, "draft_comment": "please check",
        **fields,
    }


def review(entries: list, findings: list, tool_findings: Optional[list] = (), previous: Optional[dict] = None) -> dict:
    """The board of these diffs. `tool_findings=None` keeps what the built-in rules find; `previous` is the board of the last round."""
    sliced = diff_slicer.slice_diff_texts(entries, RULES)
    probes = probe_runner.run_probes(sliced, RULES, enable_local_repo_grep=False)
    if tool_findings is not None:
        probes["findings"] = list(tool_findings)
    lens = {"schema": "review-kit.lens.v1", "lens": "audit", "findings": findings}
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "review.json"
        if previous:
            path.write_text(json.dumps(previous), encoding="utf-8")
            sliced["delta_context"] = delta_tracker.build_delta_context(path, sliced["prs"])
        return fv.verify_and_assemble(
            slice_data=sliced, probe_data=probes, rules=RULES, lens_outputs=[lens], previous_review_path=path if previous else None
        )


def comment_on_all(board: dict, **fields) -> dict:
    items = [{"id": f["id"], "disposition": "comment", **fields} for f in board["findings"]]
    return ra.build_action_plan(board, {"schema": "review-kit.decisions.v1", "review_id": board["review_id"], "items": items})


def comments(plan: dict) -> dict:
    """The lines with an inline comment, for each PR number."""
    return {d["number"]: [(c["path"], c["line"]) for c in d["payload"]["comments"]] for d in plan["draft_reviews"]}


class FindingToPullRequestTests(unittest.TestCase):
    def test_a_file_that_two_prs_change_keeps_the_lines_of_both(self) -> None:
        entries = [(pr(1), change("svc/a.py", 200, "y = 1", "z = 2")), (pr(2), change("svc/a.py", 10, "k = 1"))]
        for order in (entries, entries[::-1]):
            board = review(order, [finding("svc/a.py", 202), finding("svc/a.py", 11, id="A-02", title="Other")])
            found = {f["line"]: (f["severity"], f["pr_id"]) for f in board["findings"]}
            self.assertEqual(found, {202: ("HIGH", "app#1"), 11: ("HIGH", "app#2")})

    def test_the_snippet_shows_the_change_of_that_pr(self) -> None:
        entries = [(pr(1), change("svc/a.py", 10, "first = 1", "second = 2")), (pr(2), change("svc/a.py", 11, "other = 1"))]
        board = review(entries, [finding("svc/a.py", 12, pr_id="app#2")])
        self.assertEqual(board["findings"][0]["pr_id"], "app#2")
        self.assertIn("other = 1", board["findings"][0]["snippet"])

    def test_a_wrong_pr_from_a_lens_does_not_beat_the_changed_line(self) -> None:
        entries = [(pr(1), change("svc/a.py", 200, "y = 1")), (pr(2), change("svc/b.py", 10, "k = 1"))]
        for named in ("app#2", "app#99", "", None):
            board = review(entries, [finding("svc/a.py", 201, pr_id=named)])
            self.assertEqual([(f["pr_id"], f["severity"]) for f in board["findings"]], [("app#1", "HIGH")], named)

    def test_a_scanner_knows_its_pr(self) -> None:
        entries = [(pr(1), change("svc/a.py", 10, "y = 1")), (pr(2), change("svc/a.py", 10, "k = 1"))]
        board = review(entries, [], [finding("svc/a.py", 11, id="F-01", pr_id="app#2")])
        self.assertEqual([f["pr_id"] for f in board["findings"]], ["app#2"])

    def test_an_imported_scanner_result_is_kept_for_either_pr(self) -> None:
        entries = [(pr(1), change("svc/a.py", 200, "y = 1")), (pr(2), change("svc/a.py", 10, "k = 1"))]
        for line, expected in ((201, [("app#1", 201)]), (11, [("app#2", 11)]), (90, [])):
            place = {"physicalLocation": {"artifactLocation": {"uri": "svc/a.py"}, "region": {"startLine": line}}}
            result = {"ruleId": "r1", "level": "error", "message": {"text": "m"}, "locations": [place]}
            sarif = {"runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": [result]}]}
            found, _, _ = security_scanner.ingest_sarif_payload(sarif, diff_slicer.slice_diff_texts(entries, RULES))
            self.assertEqual([(f["pr_id"], f["line"]) for f in found], expected)

    def test_the_reading_tour_links_a_finding_only_to_its_pr(self) -> None:
        entries = [(pr(1), change("svc/a.py", 200, "y = 1")), (pr(2), change("svc/a.py", 10, "k = 1"))]
        board = review(entries, [finding("svc/a.py", 201), finding("svc/a.py", 11, id="A-02", title="Other")])
        self.assertEqual([sorted(stop["finding_ids"]) for stop in board["reading_tour"]], [["A-01", "A-02"]])

    def test_the_same_rule_in_two_prs_is_two_findings_unless_the_change_is_the_same(self) -> None:
        for second, expected in (("b = run(x)", ["app#1", "app#2"]), ("a = run(x)", ["app#1"])):
            entries = [(pr(1), change("svc/a.py", 10, "a = run(x)")), (pr(2), change("svc/a.py", 10, second))]
            scanned = [finding("svc/a.py", 11, id=f"F-0{n}", pr_id=f"app#{n}", snippet=f"+{line}") for n, line in ((1, "a = run(x)"), (2, second))]
            board = review(entries, [], scanned)
            self.assertEqual(sorted(f["pr_id"] for f in board["findings"]), expected, second)


class CommentToPullRequestTests(unittest.TestCase):
    def test_each_comment_goes_to_the_pr_that_changed_the_line(self) -> None:
        entries = [(pr(1), change("svc/a.py", 200, "y = 1", "z = 2")), (pr(2), change("svc/a.py", 10, "k = 1") + change("svc/b.py", 10, "k = 1"))]
        findings = [finding("svc/a.py", 201), finding("svc/a.py", 11, id="A-02", title="Other"), finding("svc/b.py", 11, id="A-03")]
        board = review(entries, findings)
        self.assertEqual(comments(comment_on_all(board)), {1: [("svc/a.py", 201)], 2: [("svc/a.py", 11), ("svc/b.py", 11)]})
        for f in board["findings"]:  # a board that an older version wrote
            f["pr_id"] = ""
        del board["diff_lines"]
        self.assertEqual(comments(comment_on_all(board)), {1: [("svc/a.py", 201)], 2: [("svc/a.py", 11), ("svc/b.py", 11)]})

    def test_a_line_below_the_shown_part_of_a_long_patch_gets_an_inline_comment(self) -> None:
        long = change("svc/a.py", 1, *[f"v{i} = {i}" for i in range(1100)])
        board = review([(pr(1), long + "@@ -2000,1 +2900,2 @@\n x = 0\n+last = 1\n")], [finding("svc/a.py", 2901)])
        self.assertTrue(board["reading_tour"][0]["files"][0]["patch_truncated"])
        self.assertEqual(comments(comment_on_all(board)), {1: [("svc/a.py", 2901)]})

    def test_the_board_keeps_a_long_diff_whole(self) -> None:
        long = [f"v{i} = {i}" for i in range(900)]
        board = review([(pr(1), change("svc/a.py", 1, *long) + change("tests/test_a.py", 1, *long))], [])
        self.assertEqual([f["patch_truncated"] for s in board["reading_tour"] for f in s["files"]], [False, False])

    def test_a_comment_that_github_would_refuse_goes_to_the_review_text(self) -> None:
        # One refused line makes GitHub refuse all comments of the review.
        marked = "diff --git a/api/x.pb.go b/api/x.pb.go\n--- a/api/x.pb.go\n+++ b/api/x.pb.go\n@@ -50,1 +50,2 @@\n x\n+// TODO: fixed by hand\n"
        entries = [(pr(1), marked + change("svc/a.py", 10, "y = 1"))]
        for path, line, inline in (("api/x.pb.go", 1, False), ("api/x.pb.go", 51, True), ("svc/a.py", 500, False), ("docs/gone.md", 1, False)):
            board = review(entries, [])
            board["findings"] = [finding(path, line, pr_id="app#1")]
            plan = comment_on_all(board)
            self.assertEqual(comments(plan), {1: [(path, line)] if inline else []}, path)
            self.assertEqual("please check" in plan["draft_reviews"][0]["payload"]["body"], not inline, path)

    def test_a_hand_edit_in_a_generated_file_gets_a_comment_at_its_line(self) -> None:
        marked = "diff --git a/api/x.pb.go b/api/x.pb.go\n--- a/api/x.pb.go\n+++ b/api/x.pb.go\n@@ -50,1 +50,2 @@\n x\n+// TODO: fixed by hand\n"
        board = review([(pr(1), marked)], [], tool_findings=None)
        self.assertEqual([(f["rule_id"], f["line"]) for f in board["findings"]], [("REV-GENERATED-EDIT", 51)])
        self.assertEqual(comments(comment_on_all(board)), {1: [("api/x.pb.go", 51)]})

    def test_a_comment_without_a_pr_says_what_to_do(self) -> None:
        entries = [(pr(1), change("svc/a.py", 10, "y = 1")), (pr(2), change("svc/b.py", 10, "k = 1"))]
        board = review(entries, [])
        board["findings"] = [finding("(cross-repo)", 1, pr_id="")]
        plan = comment_on_all(board)
        self.assertEqual(plan["draft_reviews"], [])
        self.assertIn("`pr_id`", plan["receipt"][0]["detail"])
        self.assertEqual([d["number"] for d in comment_on_all(board, pr_id="app#2")["draft_reviews"]], [2])


class SecondRoundTests(unittest.TestCase):
    """Two PRs of one repository change the same file, and each has an open finding of the same rule there."""

    FIRST = [(pr(1), change("svc/a.py", 10, "y = 1")), (pr(2), change("svc/a.py", 20, "k = 1"))]

    def second_round(self, entries: list, found: list, changed: dict) -> dict:
        """The PR ids of the open and of the resolved findings. `changed`: PR number -> files with new commits."""
        first = review(self.FIRST, [finding("svc/a.py", 11), finding("svc/a.py", 21, id="A-02")])
        self.assertEqual([f["pr_id"] for f in first["findings"]], ["app#1", "app#2"])

        def compare(owner: str, repo: str, old: str, new: str) -> dict:
            return {"status": "ahead", "commits": [], "files": [{"filename": name} for name in changed.get(int(new[0]), [])]}

        now = [(dict(p, sha=f"{p['number']}b" * 8), diff) for p, diff in entries]
        with mock.patch.object(delta_tracker, "fetch_pr_compare_delta", side_effect=compare):
            board = review(now, found, previous=first)
        self.assertEqual({f["delta_status"] for f in board["findings"]}, {"STILL_OPEN"})
        return {"open": [f["pr_id"] for f in board["findings"]], "resolved": [f["pr_id"] for f in board["resolved_findings"]]}

    def test_a_finding_that_moved_to_the_line_of_the_other_pr_is_not_taken_for_it(self) -> None:
        now = [(pr(1), change("svc/a.py", 40, "z = 1")), (pr(2), change("svc/a.py", 10, "k = 1"))]
        self.assertEqual(self.second_round(now, [finding("svc/a.py", 11)], {1: ["svc/a.py"], 2: ["svc/a.py"]}), {"open": ["app#2"], "resolved": ["app#1"]})

    def test_a_new_commit_in_one_pr_does_not_resolve_the_finding_of_the_other(self) -> None:
        self.assertEqual(self.second_round(self.FIRST, [], {2: ["svc/a.py"]}), {"open": ["app#1"], "resolved": ["app#2"]})

    def test_a_finding_is_resolved_when_its_pr_no_longer_changes_the_file(self) -> None:
        now = [(pr(1), change("svc/b.py", 10, "y = 1")), self.FIRST[1]]
        self.assertEqual(self.second_round(now, [], {}), {"open": ["app#2"], "resolved": ["app#1"]})


class ReviewIdTests(unittest.TestCase):
    def test_reviews_of_different_prs_or_commits_have_different_ids(self) -> None:
        def review_id(*prs: dict) -> str:
            return diff_slicer.slice_diff_texts([(p, change("svc/a.py", 10, "y = 1")) for p in prs], RULES)["review_id"]

        first = review_id(pr(1), pr(2))
        self.assertEqual(first, review_id(pr(2), pr(1)))
        others = {review_id(pr(3), pr(4)), review_id(pr(1), pr(2, sha="abcdef12")), review_id(pr(1, owner="other"), pr(2, owner="other"))}
        self.assertEqual(len(others - {first}), 3)
        self.assertRegex(first, r"^review-slice-2prs-[0-9a-f]{7}$")


if __name__ == "__main__":
    unittest.main()
