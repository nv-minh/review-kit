import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from packs.trackers import github_issues as gh  # noqa: E402


def pr(body="", title="", owner="acme", repo="api", number=5):
    return {"prs": [{"owner": owner, "repo": repo, "number": number, "title": title, "body": body, "head": "feat/x", "comments": []}]}


def keys(slice_data):
    return [r["key"] for r in gh.extract_github_issue_refs(slice_data)]


class GithubIssueExtraction(unittest.TestCase):
    def test_cross_repo_closing_reference_is_extracted(self):
        self.assertEqual(keys(pr("Closes other/lib#12")), ["other/lib#12"])

    def test_hash_reference_resolves_against_the_pr_repo(self):
        self.assertEqual(keys(pr("Fixes #70")), ["acme/api#70"])

    def test_path_like_tokens_do_not_crowd_out_a_real_closing_reference(self):
        body = "see docs/a#1 docs/b#2 docs/c#3 docs/d#4 docs/e#5 and Fixes #70"
        self.assertIn("acme/api#70", keys(pr(body)))

    def test_keyword_references_rank_before_bare_ones(self):
        body = "foo/bar#1 baz/qux#2 aaa/bbb#3 ccc/ddd#4 Closes eee/fff#9"
        self.assertEqual(keys(pr(body)), ["eee/fff#9", "foo/bar#1", "baz/qux#2", "aaa/bbb#3", "ccc/ddd#4"])

    def test_the_issue_that_a_pull_request_names_most_clearly_is_its_spec(self):
        def spec(*bodies):
            prs = [pr(body, number=n)["prs"][0] for n, body in enumerate(bodies, 5)]
            return sorted(r["number"] for r in gh.extract_github_issue_refs({"prs": prs}) if r["is_spec"])

        link = "https://github.com/acme/api/issues/"
        for bodies, expected in (
            (["Fixes #70. Same style as in #12."], [70]),
            ([f"Related: {link}12\nFixes #70"], [70]),
            ([f"Fixes {link}70, closes #71. See {link}12"], [70, 71]),
            ([f"Ticket: {link}70. The style is from #12."], [70]),
            (["See #70 and #12."], [12, 70]),
            (["Mentions #12 first. Fixes #12"], [12]),
            (["Fixes #70, see #12", "Second part of #71"], [70, 71]),
            (["Fixes #70, see #12", "Fixes #12"], [12, 70]),
        ):
            self.assertEqual(spec(*bodies), expected, bodies)

    def test_dot_segments_are_never_an_owner_or_repo(self):
        self.assertEqual(keys(pr("Fixes ../x#4 and foo/..#5 and ../../y#6")), [])

    def test_urls_inside_paths_are_not_cross_repo_issues(self):
        self.assertEqual(keys(pr("docs at https://example.com/foo/bar#12")), [])

    def test_long_tokens_stay_linear(self):
        for body in ("a" * 50000, "a/" * 25000, "a-" * 25000 + "#", ("x" * 100 + " ") * 500, "fixes " * 10000):
            t = time.process_time()
            gh.extract_github_issue_refs(pr(body))
            self.assertLess(time.process_time() - t, 1.0, body[:20])


class GithubIssueHydration(unittest.TestCase):
    def test_invalid_owner_or_repo_is_never_fetched(self):
        calls = []

        def fetch(owner, repo, number):
            calls.append((owner, repo, number))
            return {"title": "t", "state": "open", "html_url": "u", "body": "", "labels": [], "comments": []}, None

        refs = [
            {"owner": "..", "repo": "x", "number": 1},
            {"owner": "a/b", "repo": "c", "number": 2},
            {"owner": "ok", "repo": "..", "number": 3},
        ]
        with tempfile.TemporaryDirectory() as d:
            hydrated, log = gh.hydrate_github_issues(refs, cache_dir=Path(d), gh_fetcher=fetch)
        self.assertEqual(calls, [])
        self.assertEqual(hydrated, [])
        self.assertEqual([e["status"] for e in log], ["skipped"] * 3)

    def test_cache_entries_are_distinct_per_issue(self):
        titles = {("a", "b", 1): "one", ("a", "b_c", 1): "two"}

        def fetch(owner, repo, number):
            return {"title": titles[(owner, repo, number)], "state": "open", "html_url": "u", "body": "", "labels": [], "comments": []}, None

        refs = [{"owner": o, "repo": r, "number": n} for (o, r, n) in titles]
        with tempfile.TemporaryDirectory() as d:
            gh.hydrate_github_issues(refs, cache_dir=Path(d), gh_fetcher=fetch)
            hydrated, log = gh.hydrate_github_issues(refs, cache_dir=Path(d), gh_fetcher=lambda *a: (None, "must not refetch"))
            self.assertEqual(sorted(h["title"] for h in hydrated), ["one", "two"])
            self.assertEqual(len(list(Path(d).glob("gh-issue-*.json"))), 2)


if __name__ == "__main__":
    unittest.main()
