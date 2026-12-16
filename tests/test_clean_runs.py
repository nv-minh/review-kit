#!/usr/bin/env python3
"""Tests for `core.clean_runs` run detection and retention ordering."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import clean_runs  # noqa: E402


def _mk_run(runs: Path, name: str, *, marker_age: int, marker="slice.json") -> Path:
    d = runs / name
    d.mkdir(parents=True)
    f = d / marker
    f.write_text("{}", encoding="utf-8")
    t = 1_700_000_000 - marker_age
    os.utime(f, (t, t))
    return d


class CleanRunsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-clean-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.runs = self.tmp / "runs"
        self.runs.mkdir()

    def test_directories_without_a_run_marker_are_never_candidates(self):
        _mk_run(self.runs, "run-a", marker_age=100)
        _mk_run(self.runs, "run-b", marker_age=50)
        stray = self.runs / "my-important-notes"
        stray.mkdir()
        (stray / "todo.txt").write_text("keep me", encoding="utf-8")
        res = clean_runs.apply_run_cleanup(self.runs, keep=0, apply=True)
        self.assertEqual(sorted(res["deleted"]), ["run-a", "run-b"])
        self.assertTrue((stray / "todo.txt").is_file())
        self.assertEqual(res["skipped_non_runs"], ["my-important-notes"])

    def test_age_comes_from_run_artifacts_not_directory_mtime(self):
        old = _mk_run(self.runs, "reused-dir", marker_age=10_000)
        _mk_run(self.runs, "fresh", marker_age=10)
        # Touching the directory (a stray file, a rename, a reused run dir) bumps its mtime.
        (old / "note.txt").write_text("x", encoding="utf-8")
        os.utime(old, None)
        res = clean_runs.apply_run_cleanup(self.runs, keep=1, apply=False)
        self.assertEqual([c["name"] for c in res["prune_candidates"]], ["reused-dir"])
        self.assertEqual(res["kept"], ["fresh"])

    def test_dry_run_deletes_nothing(self):
        _mk_run(self.runs, "run-a", marker_age=100)
        _mk_run(self.runs, "run-b", marker_age=50)
        res = clean_runs.apply_run_cleanup(self.runs, keep=1, apply=False)
        self.assertEqual(res["deleted"], [])
        self.assertTrue((self.runs / "run-a").is_dir())


if __name__ == "__main__":
    unittest.main()
