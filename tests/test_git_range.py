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
