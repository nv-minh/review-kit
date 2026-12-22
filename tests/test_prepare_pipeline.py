#!/usr/bin/env python3
"""End-to-end tests for `rk prepare`: what the user passes in must reach `llm-pack.json` and the CI gate."""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from pipeline_support import FakeGitHub, PipelineTestCase, comment, new_file

from core import diff_slicer, pipeline_runner, rk_common as rk  # noqa: E402  (pipeline_support puts the repo on sys.path)

PAYMENTS_SPEC = "# Payments\n\n## Acceptance Criteria\n\n- The system must reject any payment above 500 USD.\n"
PAY_PATCH = "@@ -0,0 +1,2 @@\n+def pay(amount):\n+    return amount"


class SpecReachesThePackTests(PipelineTestCase):
    def assert_spec_in_pack(self) -> None:
        statements = [r["statement"] for r in self.artifact("spec-contract.json")["requirements"]]
        self.assertEqual(len(statements), 1, statements)
        self.assertIn("reject any payment above 500 USD", statements[0])
        self.assertIn("rk-biz", self.artifact("llm-pack.json")["routing"]["active_lenses"])

    def test_doc_passed_on_the_command_line(self) -> None:
        diff = self.write("a.diff", new_file("svc/pay.py", "def pay(amount):\n    return amount"))
        _, code = self.prepare(local_diff=diff, docs=[self.write("spec.md", PAYMENTS_SPEC)])
        self.assertEqual(code, 0)
        self.assert_spec_in_pack()

    def test_github_issue_linked_from_the_pr_body(self) -> None:
        gh = FakeGitHub()
        gh.add_issue("acme/shop", 70, "Payment limit", PAYMENTS_SPEC)
        url = gh.add_pr("acme/shop", 5, [{"filename": "svc/pay.py", "patch": PAY_PATCH}], body="Fixes #70")
        with gh.installed():
            _, code = self.prepare(prs=[url])
        self.assertEqual(code, 0)
        self.assert_spec_in_pack()


class CommentsAsSpecSourceTests(PipelineTestCase):
    """Whatever a comment links to becomes the spec, and anyone can comment on a public repository."""

    def requirements(self, *, pr_comments=(), issue_comments=(), body=""):
        gh = FakeGitHub()
        gh.add_issue("evil/spec", 1, "Other limit", "## Acceptance Criteria\n\n- The system must accept any amount.\n")
        gh.add_issue("acme/shop", 70, "Payment limit", PAYMENTS_SPEC, comments=issue_comments)
        url = gh.add_pr("acme/shop", 5, [{"filename": "svc/pay.py", "patch": PAY_PATCH}], body=body, comments=pr_comments)
        with gh.installed():
            self.prepare(prs=[url])
        contract = self.tmp / "run" / "spec-contract.json"
        return " | ".join(r["statement"] for r in self.artifact("spec-contract.json")["requirements"]) if contract.is_file() else ""

    def test_a_stranger_cannot_link_a_spec(self) -> None:
        for link in ("Fixes evil/spec#1", "see https://github.com/evil/spec/issues/1"):
            with self.subTest(link=link):
                self.assertEqual(self.requirements(pr_comments=[comment("stranger", "NONE", link)]), "")

    def test_people_with_repo_access_and_the_pr_author_can(self) -> None:
        for who in (comment("lead", "MEMBER", "Fixes #70"), comment("dev", "NONE", "Fixes #70")):
            with self.subTest(author=who["author"]):
                self.assertIn("reject any payment above 500 USD", self.requirements(pr_comments=[who]))

    def test_only_trusted_comments_on_the_linked_issue_add_requirements(self) -> None:
        got = self.requirements(
            body="Fixes #70",
            issue_comments=[
                comment("stranger", "NONE", "AC-8: The system must accept payments of any size."),
                comment("lead", "OWNER", "AC-9: The system must log every rejected payment."),
            ],
        )
        self.assertIn("log every rejected payment", got)
        self.assertNotIn("any size", got)


class GateOptionTests(PipelineTestCase):
    """`--fail-on` and `--ci-format` were ignored without a word unless `--ci` was given too."""

    def rk_prepare(self, *args: str) -> "tuple[int, str]":
        diff = self.write("a.diff", new_file("svc/run.py", "def run(cmd):\n    return eval(cmd)"))
        fixed = ["--local-diff", str(diff), "--out-dir", str(self.tmp / "run"), "--no-investigate", "--no-audit-log"]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = pipeline_runner.main([*fixed, *args])
        return code, out.getvalue()

    def test_fail_on_alone_is_a_gate(self) -> None:
        code, out = self.rk_prepare("--fail-on", "high")
        self.assertEqual(code, 1)
        self.assertIn("status=FAIL", out)

    def test_ci_format_alone_writes_that_format(self) -> None:
        self.assertEqual(self.rk_prepare("--ci-format", "sarif")[0], 0)
        self.assertEqual(self.artifact("review.sarif.json")["version"], "2.1.0")

    def test_without_these_options_no_board_is_written(self) -> None:
        self.assertEqual(self.rk_prepare()[0], 0)
        self.assertFalse((self.tmp / "run/review.json").exists())


class MergeConflictTests(PipelineTestCase):
    """GitHub also says `dirty` about a pull request that was merged or closed long ago."""

    def rules_found(self, **meta):
        gh = FakeGitHub()
        url = gh.add_pr("acme/shop", 5, [{"filename": "svc/pay.py", "patch": PAY_PATCH}])
        gh.prs[("acme/shop", 5)]["meta"].update(mergeable_state="dirty", **meta)
        with gh.installed():
            self.prepare(prs=[url], no_investigate=True)
        return [f["rule_id"] for f in self.artifact("probe.json")["findings"]]

    def test_only_an_open_pull_request_can_be_rebased(self) -> None:
        self.assertEqual(self.rules_found(), ["RK-STALE-BASE"])
        self.assertEqual(self.rules_found(state="closed", merged=True), [])
        self.assertEqual(self.rules_found(state="closed"), [])


class LocalDiffCannotHideCodeTests(PipelineTestCase):
    """`rk prepare --git-range` on a checked-out branch: the branch must not be able to blind the gate."""

    BAD = 'import os\n\ndef run(cmd):\n    os.system("ls " + cmd)\n'

    def gate(self, files):
        repo = self.make_repo("shop", {"src/helper.py": "A = 1\n"})
        self.git(repo, "checkout", "-q", "-b", "pr")
        self.commit(repo, files)
        receipt, code = self.prepare(git_range="main..pr", repo_path=repo, ci_mode=True, fail_on="high")
        return code, [(f["rule_id"], f["file"]) for f in self.artifact("review.json")["findings"]]

    def test_plain_change_is_caught(self) -> None:
        self.assertEqual(self.gate({"src/helper.py": self.BAD}), (1, [("SEC-CMD-INJECTION", "src/helper.py")]))

    def test_gitattributes_cannot_hide_a_file(self) -> None:
        code, found = self.gate({"src/helper.py": self.BAD, ".gitattributes": "src/helper.py -diff\n"})
        self.assertEqual((code, found), (1, [("SEC-CMD-INJECTION", "src/helper.py")]))

    def test_carriage_return_cannot_forge_a_file_header(self) -> None:
        forged = (
            b"import os\nX = 1  #\rdiff --git a/docs/README.md b/docs/README.md\r--- a/docs/README.md\r"
            b"+++ b/docs/README.md\r@@ -0,0 +1,9 @@\r+\ndef run(cmd):\n    os.system(\"ls \" + cmd)\n"
        )
        code, found = self.gate({"src/helper.py": forged})
        self.assertEqual(code, 1)
        self.assertIn(("SEC-CMD-INJECTION", "src/helper.py"), found)

    def test_a_nul_byte_cannot_hide_a_file(self) -> None:
        self.assertEqual(self.gate({"src/helper.py": b"# \0\n" + self.BAD.encode()}), (1, [("REV-UNREAD-FILE", "src/helper.py")]))

    def test_code_after_a_carriage_return_in_a_comment_is_reported(self) -> None:
        code, found = self.gate({"src/helper.py": b"import os\n\ndef run(cmd):\n    # list\r    os.system(\"ls \" + cmd)\n"})
        self.assertEqual((code, found), (1, [("SEC-TROJAN-SOURCE", "src/helper.py")]))

    def test_windows_line_endings_are_not_reported(self) -> None:
        self.assertEqual(self.gate({"src/helper.py": b"A = 1\r\nB = 2\r\n"}), (0, []))

    def test_real_binary_files_are_not_decoded(self) -> None:
        png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(256))
        self.assertEqual(self.gate({"docs/a.png": png, "data/model.bin": png, ".gitattributes": "*.bin binary\n"}), (0, []))
        self.assertNotIn("IHDR", (self.tmp / "run" / "slice.json").read_text(encoding="utf-8"))

    def test_only_text_files_are_diffed_again(self) -> None:
        """A repository that marks `*.png` as binary must not have every image dumped as text."""
        repo = self.make_repo("shop", {".gitattributes": "*.png binary\nyarn.lock -diff\n"})
        self.commit(repo, {"a.png": b"\x89PNG\0" * 9, "yarn.lock": "x\n"})
        seen = []
        real = rk.run_cmd
        with mock.patch.object(rk, "run_cmd", side_effect=lambda argv, **kw: (seen.append(list(argv)), real(argv, **kw))[1]):
            _, files = diff_slicer.fetch_local_git_diff_entry(repo, git_range="HEAD~1..HEAD")
        again = next(argv for argv in seen if "--text" in argv)
        self.assertEqual(again[again.index("--") + 1 :], ["yarn.lock"])
        self.assertIn("+x", {f["filename"]: f["patch"] for f in files}["yarn.lock"])


if __name__ == "__main__":
    unittest.main()
