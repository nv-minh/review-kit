import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import rk_common as rk  # noqa: E402
from packs.trackers import github_issues as gh  # noqa: E402


def pr(body="", title="", owner="acme", repo="api", number=5):
    return {"prs": [{"owner": owner, "repo": repo, "number": number, "title": title, "body": body, "head": "feat/x", "comments": []}]}


def keys(slice_data):
    return [r["key"] for r in gh.extract_github_issue_refs(slice_data)]


class TicketKeys(unittest.TestCase):
    """Which words of a pull request are its tickets. One that is not recognised is never read, and nobody hears of it."""

    def own(self, title="", pattern="", **texts):
        profile = {"signals": {"ticket_key_pattern": pattern}} if pattern else None
        return rk.own_ticket_keys({"title": title, "comments": [{"body": texts.pop("comment", "")}], **texts}, profile)

    def test_every_form_that_jira_allows_is_a_key(self):
        template = r"\b([A-Z]{2,10}-\d+)\b"  # a profile that has it says nothing about its own keys
        for key in ("PAY-7", "P2P-34", "B2B-7", "A11Y-3", "WEB3-12"):
            for pattern in ("", template):
                with self.subTest(key, pattern=pattern):
                    self.assertEqual(self.own(f"{key} Add a limit", pattern), [key])
                    for head in (f"feature/{key}-2nd-limit", f"feature/{key}_2nd_limit", f"{key}_2", f"kim_{key}", f"kim/{key}_limit"):
                        self.assertEqual(self.own(head=head, pattern=pattern), [key], head)

    def test_a_number_behind_a_name_is_no_key(self):
        for title in ("FE2-3-1 Checkout", "FE2-3-1_2 Checkout", "Release Q4-2026", "UTF-8 names", "SHA-256 of a file", "Follow RFC-9110", "Rows of the AC-1 and REQ-2"):
            with self.subTest(title):
                self.assertEqual(self.own(title), [])

    def test_a_ticket_comes_before_what_may_be_a_screen(self):
        self.assertEqual(self.own("SCR-012 Show the last order", body="Ticket: PAY-7"), ["PAY-7", "SCR-012"])
        self.assertEqual(self.own("SCR-012 Show the last order", comment="for PAY-7"), ["PAY-7", "SCR-012"])
        self.assertEqual(self.own("PAY-7 Show the last order", body="On SCR-012"), ["PAY-7"])
        self.assertEqual(self.own("SCR-12 Show the last order", body="as SCR-11"), ["SCR-12"], "some projects have tickets with such a key")

    def test_a_common_name_is_a_ticket_only_where_a_ticket_stands(self):
        for title, head in (("API-12 Add a limit", ""), ("[API-12] Add a limit", ""), ("Add a limit", "feature/API-12_limit"), ("feat(web): API-12 Add a limit", ""), ("Add a limit", "feature/API-12-limit"), ("Add a limit", "API-12")):
            with self.subTest(title, head=head):
                self.assertEqual(self.own(title, head=head), ["API-12"])
                self.assertEqual(self.own(title, head=head, body="For PAY-7"), ["PAY-7", "API-12"])
        self.assertEqual(self.own("Add a limit to API-12", body="API-12 is slow"), [])

    def test_a_branch_in_small_letters_may_have_a_ticket(self):
        """Many tools make such a branch. A version or the number of a phase looks the same, so it is never sure."""
        jira = {"trackers": {"atlassian": {"enabled": True, "site": "acme.atlassian.net"}}}

        def possible(head, profile=jira, title="Orders", **texts):
            return rk.possible_ticket_keys({"title": title, "head": head, **texts}, profile)

        for head, keys in (
            ("feature/pay-7-orders", ["PAY-7"]), ("pay-7/orders", ["PAY-7"]), ("kim/Pay-7", ["PAY-7"]), ("p2p-34_orders", ["P2P-34"]), ("upgrade/node-20", ["NODE-20"]), ("HOTFIX_PAY-7", ["PAY-7"]),
            ("dependabot/npm/lodash-4.17.21", []), ("upgrade/go-1.22", []), ("feature/scr-012-orders", []), ("feature/api-2", []), ("feature/step-2", []), ("feature/orders", []), ("", []),
        ):
            with self.subTest(head):
                self.assertEqual(possible(head), keys)
        self.assertEqual(possible("feature/task_12", {"signals": {"ticket_key_pattern": r"\bTASK_\d+\b"}}), ["TASK_12"])
        for how, keys in (({}, []), ({"enabled": True}, ["PAY-7"]), ({"site": "acme"}, ["PAY-7"])):
            self.assertEqual(possible("feature/pay-7-orders", {"trackers": {"atlassian": how}}), keys, "only a project that says that it has tickets")
        self.assertEqual((possible("feature/pay-7-orders", title="MAIL-4 Orders"), possible("feature/MAIL-4-and-pay-7")), ([], []), "the ticket is there")
        self.assertEqual((possible("feature/pay-7-orders", title="SCR-012 Orders"), possible("feature/pay-7-orders", body="After MAIL-4")), (["PAY-7"], ["PAY-7"]))

    def test_the_profile_decides_what_a_ticket_is(self):
        self.assertEqual(self.own("Add a limit (API-12)", r"\b((?:API|SCR)-\d+)\b", body="PAY-7"), ["API-12"])
        self.assertEqual(self.own("SCR-012 Show the last order", r"\b((?:API|SCR)-\d+)\b", body="API-12"), ["SCR-012"])
        self.assertEqual(self.own("PAY-7 with UTF-800", r"\b([A-Z]+-\d+)\b"), ["PAY-7"])
        self.assertEqual(self.own("ABC-12 Add a limit", r"\b(PAY-\d+)\b", body="PAY-7"), ["PAY-7"])
        self.assertEqual(self.own("Add a limit (TASK_12)", r"\bTASK_\d+\b"), ["TASK_12"])

    def test_the_number_is_part_of_a_name_whatever_the_groups_of_a_pattern_are(self):
        """`(PAY|P2P)-\\d+` is a pattern that people write. Its group is only the first half of the ticket."""
        for pattern in (r"\b(PAY|P2P)-\d+\b", r"\b(PAY|P2P)-(\d+)\b", r"\b(?:(PAY-\d+)|(P2P-\d+))\b", r"\[(P2P-\d+)\]", r"\bP2P-\d+\b", r"\b((PAY|P2P)-(\d+))\b"):
            with self.subTest(pattern):
                self.assertEqual(self.own("[P2P-34] Add a limit", pattern), ["P2P-34"])
                screens = {"signals": {"screen_id_patterns": [pattern]}}
                self.assertEqual(rk.extract_screen_ids("[P2P-34] Add a limit", profile=screens), ["P2P-34"])

    def test_a_name_ends_where_a_japanese_word_begins(self):
        """Nobody writes a space between them, and for `\\b` such a word goes on."""
        for text in ("詳細はPAY-7を参照", "PAY-7の上限", "関連：PAY-7、他"):
            for pattern in ("", r"\b((?:PAY|API)-\d+)\b"):
                with self.subTest(text, pattern=pattern):
                    self.assertEqual(self.own("Add a limit", pattern, body=text), ["PAY-7"])
        for text in ("画面SCR-012を参照", "SCR-012の注文"):
            for patterns in ([], [r"\b(SCR-\w+)\b"]):
                with self.subTest(text, patterns=patterns):
                    self.assertEqual(rk.extract_screen_ids(text, profile={"signals": {"screen_id_patterns": patterns}}), ["SCR-012"])
        self.assertEqual(self.own("API-12の上限", body="API-13を参照"), ["API-12"], "a common name is a ticket where one stands")

    def test_an_underscore_beside_a_name_is_not_part_of_it(self):
        """Files, pages and branches have such names, and for `\\b` all of it is one word."""
        for text, screen in (
            ("SCR-012_注文一覧.xlsx", "SCR-012"), ("注文一覧_SCR-012", "SCR-012"), ("SCR-012_orders.tsx", "SCR-012"), ("web/SCR-012_2nd.tsx", "SCR-012"), ("FE2-3-1_orders", "FE2-3-1"), ("scr_012_orders.go", "SCR_012"),
            ("SCR-012_2", "SCR-012_2"), ("FE2-3-1_1", "FE2-3-1_1"), ("FE2-3-1_1_orders", "FE2-3-1_1"), ("misc_1_total", ""), ("get_sc_12", ""),
        ):
            for patterns in ([], [r"\b(SCR[-_]\d+(?:_\d+)?|FE\d+(?:-\d+)+(?:_\d+)?)\b"]):
                with self.subTest(text, patterns=patterns):
                    self.assertEqual(rk.extract_screen_ids(text, profile={"signals": {"screen_id_patterns": patterns}}), [screen] if screen else [])
        self.assertEqual(rk.extract_screen_ids("SCR_ORDER_01 and SCR_MAIL_02_new", profile={"signals": {"screen_id_patterns": [r"\bSCR_[A-Z]+_\d+\b"]}}), ["SCR_ORDER_01", "SCR_MAIL_02"])
        self.assertEqual(self.own("Orders", r"\b(PAY-\d+)\b", head="feature/PAY-7_orders"), ["PAY-7"])
        self.assertEqual((self.own(body="**_PAY-7_**"), self.own(body="See orders_PAY-7.md"), self.own(body="It reads `rows[MAX_LEN-1]`")), (["PAY-7"], ["PAY-7"], []))


class GithubIssueExtraction(unittest.TestCase):
    def test_cross_repo_closing_reference_is_extracted(self):
        self.assertEqual(keys(pr("Closes other/lib#12")), ["other/lib#12"])

    def test_hash_reference_resolves_against_the_pr_repo(self):
        self.assertEqual(keys(pr("Fixes #70")), ["acme/api#70"])

    def test_an_issue_is_found_whatever_stands_next_to_it(self):
        for text in ("課題は#70です", "（#70）", "関連：#70、他", "- **#70**: a limit", "|#70|", "#69,#70"):
            with self.subTest(text):
                self.assertIn("acme/api#70", keys(pr(text)))
        for text in ("修正Closes #70です", "Closes：#70", "対応はFixes acme/api#70です", "対応はFixes https://github.com/acme/api/issues/70です"):
            with self.subTest(text):
                self.assertEqual([(r["key"], r["closing"], r["is_spec"]) for r in gh.extract_github_issue_refs(pr(text))], [("acme/api#70", True, True)])
        found = gh.extract_github_issue_refs(pr("対応はFixes https://github.com/acme/api/issues/70です。https://github.com/acme/api/issues/71も参照"))
        self.assertEqual([(r["number"], r["is_spec"]) for r in found], [(70, True), (71, False)])
        for text in ("The colour `#333`", 'fill="#333"', "color:#333", "https://acme.example/app/#70", "&#70;", "a#70", "##70"):
            with self.subTest(text):
                self.assertEqual(keys(pr(text)), [])

    def test_an_issue_that_is_struck_out_is_no_spec(self):
        link = "https://github.com/acme/api/issues"
        found = gh.extract_github_issue_refs(pr(f"- ~~Fixes #12~~\n- ~~{link}/13~~\n- {link}/14, and ~~see #14~~\n- #16\n- ~~Closes acme/web#17~~"))
        self.assertEqual([(r["number"], r["closing"], r["is_spec"]) for r in found], [(14, True, True), *((n, False, False) for n in (16, 13, 17, 12))])
        self.assertEqual([(r["number"], r["is_spec"]) for r in gh.extract_github_issue_refs(pr("~~Fixes #12~~"))], [(12, False)], "also when there is no other")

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
