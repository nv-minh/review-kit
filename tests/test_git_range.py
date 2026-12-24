#!/usr/bin/env python3
"""Tests for the read-only local git diff entry point (`--git-range` / `--staged`)."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import diff_slicer as ds  # noqa: E402
from core import rk_common as rk  # noqa: E402


def git(repo: Path, *args: str, extra_env=None) -> str:
    env = {
        "HOME": str(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "PATH": os.environ.get("PATH", ""),
    }
    env.update(extra_env or {})
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, check=True
    )
    return proc.stdout


class GitRangeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name).resolve() / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main")
        git(self.repo, "config", "commit.gpgsign", "false")
        (self.repo / "tracked.txt").write_text("original\n", encoding="utf-8")
        (self.repo / "keep.py").write_text("a = 1\n", encoding="utf-8")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-q", "-m", "base")
        (self.repo / "keep.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
        git(self.repo, "commit", "-q", "-am", "second")

    def fetch(self, **kw):
        return ds.fetch_local_git_diff_entry(self.repo, **kw)

    def test_the_repository_can_be_named_with_its_owner(self):
        git(self.repo, "remote", "add", "origin", "https://github.com/acme/api.git")
        for name, expected in ((None, ("acme", "api")), ("web", ("acme", "web")), ("partner/web", ("partner", "web"))):
            meta, _ = self.fetch(git_range="HEAD~1..HEAD", repo_override=name)
            self.assertEqual((meta["owner"], meta["repo"]), expected)

    def test_range_starting_with_dash_is_rejected_and_nothing_is_written(self):
        victim = self.repo / "tracked.txt"
        out = self.repo / "tracked.txt"
        with self.assertRaises(rk.ReviewKitError):
            self.fetch(git_range=f"--output={out}")
        self.assertEqual(victim.read_text(encoding="utf-8"), "original\n")

    def test_option_like_range_with_dotdot_is_rejected(self):
        with self.assertRaises(rk.ReviewKitError):
            self.fetch(git_range="--output=tracked.txt..HEAD")
        self.assertEqual((self.repo / "tracked.txt").read_text(encoding="utf-8"), "original\n")

    def test_a_review_is_about_the_end_of_its_range_or_about_what_is_in_the_folder(self):
        new, old = (git(self.repo, "rev-parse", name).strip() for name in ("HEAD", "HEAD~1"))
        git(self.repo, "branch", "old", old)
        for git_range, expected in (("old..HEAD", ("main", new)), ("old...", ("main", new)), ("HEAD..old", ("old", old)), (f"HEAD..{old}", ("old", old))):
            with self.subTest(git_range):
                meta, _ = self.fetch(git_range=git_range)
                self.assertEqual((meta["head"], meta["sha"]), expected)
                self.assertNotIn("uncommitted", meta)
        for given in ({"git_range": "old"}, {"staged": True}):
            with self.subTest(given):
                meta, _ = self.fetch(**given)
                self.assertEqual((meta["head"], meta["sha"], meta["uncommitted"]), ("main", new, True))

    def test_a_commit_id_is_on_the_branch_that_has_it(self):
        """The ticket and the earlier rounds of a review are found by the branch, and a commit id has no name."""
        git(self.repo, "checkout", "-q", "-b", "feature/PAY-7-refund")
        for n in (3, 4):
            (self.repo / "keep.py").write_text(f"a = {n}\n", encoding="utf-8")
            git(self.repo, "commit", "-q", "-am", f"commit {n}")
        tip, before = (git(self.repo, "rev-parse", name).strip() for name in ("HEAD", "HEAD~1"))
        git(self.repo, "update-ref", "refs/remotes/origin/feature/PAY-8-mail", tip)

        def branches(*ends):
            return [self.fetch(git_range=f"main..{end}")[0]["head"] for end in ends]

        own, other = "feature/PAY-7-refund", "feature/PAY-8-mail"
        self.assertEqual(branches("HEAD", tip, tip[:8], "HEAD~0", before, "HEAD~1"), [own] * 6, "it is checked out")
        self.assertEqual(branches("origin/feature/PAY-8-mail"), [other], "the name of the branch is the same with a remote")
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/feature/PAY-8-mail")
        git(self.repo, "checkout", "-q", "main")
        self.assertEqual(branches(tip, before), [own, "local"], "one ends there, and nobody can say on which branch the other commit was made")
        git(self.repo, "checkout", "-q", "--detach", tip)
        self.assertEqual(branches("HEAD"), [own], "a CI checks out a commit")

    def test_a_commit_that_several_branches_end_at_is_on_none_of_them(self):
        """The copy that somebody made before a rebase has a name too, and maybe that of another ticket."""
        def branch(*more):
            meta, _ = self.fetch(git_range="HEAD~1..HEAD")
            return (meta["head"], meta.get("branches_there"), *(meta[name] for name in more))

        own, copy = "feature/PAY-7-refund", "backup/PAY-1-refund"
        git(self.repo, "checkout", "-q", "-b", own)
        git(self.repo, "commit", "-q", "--allow-empty", "-m", "Refund")
        git(self.repo, "update-ref", f"refs/remotes/origin/{own}", "HEAD")
        git(self.repo, "symbolic-ref", "refs/remotes/origin/HEAD", f"refs/remotes/origin/{own}")
        git(self.repo, "checkout", "-q", "--detach")
        self.assertEqual(branch("jira_keys"), (own, None, ["PAY-7"]), "it is one branch, here and on the remote")
        git(self.repo, "update-ref", f"refs/remotes/origin/{copy}", "HEAD")
        self.assertEqual(branch("jira_keys"), ("local", [copy, own], []))
        self.assertEqual(self.fetch(git_range=f"HEAD~1..{own}")[0]["head"], own, "the range says it")
        git(self.repo, "checkout", "-q", own)
        self.assertEqual(branch("jira_keys"), (own, None, ["PAY-7"]), "this one is checked out")

    def test_normal_range_works(self):
        _meta, files = self.fetch(git_range="HEAD~1..HEAD")
        self.assertEqual([f["filename"] for f in files], ["keep.py"])
        self.assertEqual(files[0]["additions"], 1)

    def test_unknown_revision_is_a_clear_error(self):
        with self.assertRaises(rk.ReviewKitError):
            self.fetch(git_range="no-such-rev..HEAD")

    def test_noprefix_user_config_does_not_break_parsing(self):
        git(self.repo, "config", "diff.noprefix", "true")
        _meta, files = self.fetch(git_range="HEAD~1..HEAD")
        self.assertEqual([f["filename"] for f in files], ["keep.py"])

    def test_mnemonic_prefix_user_config_does_not_break_parsing(self):
        git(self.repo, "config", "diff.mnemonicPrefix", "true")
        (self.repo / "keep.py").write_text("a = 1\nb = 2\nc = 3\n", encoding="utf-8")
        git(self.repo, "add", "keep.py")
        _meta, files = self.fetch(staged=True)
        self.assertEqual([f["filename"] for f in files], ["keep.py"])
        self.assertEqual(files[0]["additions"], 1)

    def test_non_ascii_filename_with_default_quotepath(self):
        (self.repo / "café.py").write_text("x = 1\nos.system(input())\n", encoding="utf-8")
        git(self.repo, "add", ".")
        _meta, files = self.fetch(staged=True)
        self.assertEqual([f["filename"] for f in files], ["café.py"])
        self.assertIn("os.system", files[0]["patch"])

    def test_external_diff_driver_is_ignored(self):
        git(self.repo, "config", "diff.external", "/bin/false")
        _meta, files = self.fetch(git_range="HEAD~1..HEAD")
        self.assertEqual([f["filename"] for f in files], ["keep.py"])

    def test_non_utf8_content_does_not_crash(self):
        (self.repo / "latin.txt").write_bytes(b"caf\xe9\n")
        git(self.repo, "add", ".")
        _meta, files = self.fetch(staged=True)
        self.assertEqual([f["filename"] for f in files], ["latin.txt"])

    def test_non_empty_diff_that_parses_to_no_files_is_an_error(self):
        from unittest import mock

        fake = subprocess.CompletedProcess(["git"], 0, stdout="garbage that is not a diff\n", stderr="")
        real = rk.run_cmd

        def fake_run(argv, **kw):
            if "diff" in list(argv) and "--no-color" in list(argv):
                return fake
            return real(argv, **kw)

        with mock.patch.object(rk, "run_cmd", side_effect=fake_run):
            with self.assertRaises(rk.ReviewKitError):
                self.fetch(git_range="HEAD~1..HEAD")


if __name__ == "__main__":
    unittest.main()
