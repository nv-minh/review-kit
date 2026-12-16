#!/usr/bin/env python3
"""Profile resolution: a `profile_id` recorded by an earlier stage must resolve back to its profile."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import profile_loader as pl  # noqa: E402

RK = str(KIT_ROOT / "bin" / "rk")


def _env(tmp: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("REVIEW_KIT_")}
    (tmp / "home").mkdir(exist_ok=True)
    env.update(
        HOME=str(tmp / "home"),
        REVIEW_KIT_STATE_DIR=str(tmp / "state"),
        REVIEW_KIT_PROFILES_DIR=str(tmp / "profiles"),
        REVIEW_KIT_AUDIT_LOG="0",
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_SYSTEM="/dev/null",
        PYTHONDONTWRITEBYTECODE="1",
    )
    return env


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", *args],
        check=True,
        capture_output=True,
        env=dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null"),
    )


class ProfileIdResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.addCleanup(self._td.cleanup)
        self.env = _env(self.tmp)
        self.repo = self.tmp / "repo"
        (self.repo / "src").mkdir(parents=True)
        (self.repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
        _git(self.repo, "init", "-q")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-q", "-m", "base")
        self._saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("REVIEW_KIT_")}
        os.environ["REVIEW_KIT_PROFILES_DIR"] = str(self.tmp / "profiles")
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        for k in [k for k in os.environ if k.startswith("REVIEW_KIT_")]:
            del os.environ[k]
        os.environ.update(self._saved)

    def _rk(self, *args: str, cwd: Path) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", RK, *args], capture_output=True, text=True, env=self.env, cwd=str(cwd)
        )

    def test_profile_id_resolves_to_repo_profile_created_by_init(self) -> None:
        cp = self._rk("init", ".", "--id", "acme-pay", cwd=self.repo)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        prof = pl.resolve_profile("acme-pay", cwd=self.repo)
        self.assertEqual(prof["id"], "acme-pay")
        self.assertEqual(prof["_meta"]["resolved_via"], "cwd-repo-id")

    def test_id_resolved_repo_profile_is_still_untrusted(self) -> None:
        self._rk("init", ".", "--id", "acme-pay", cwd=self.repo)
        path = self.repo / ".review-kit" / "profile.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["custom_probes"] = ["./p.py"]
        path.write_text(json.dumps(data), encoding="utf-8")
        prof = pl.resolve_profile("acme-pay", cwd=self.repo)
        self.assertEqual(prof["custom_probes"], [])
        self.assertFalse(prof["_meta"]["trusted"])

    def test_profile_id_resolves_to_user_profile_with_different_dir_name(self) -> None:
        d = self.tmp / "profiles" / "some-dir"
        d.mkdir(parents=True)
        (d / "profile.json").write_text(
            json.dumps({"schema": "review-kit.profile.v1", "id": "team-x", "extends": "default"}),
            encoding="utf-8",
        )
        prof = pl.resolve_profile("team-x", cwd=self.tmp)
        self.assertEqual(prof["id"], "team-x")
        self.assertTrue(prof["_meta"]["trusted"])

    def test_unknown_profile_still_errors(self) -> None:
        with self.assertRaises(FileNotFoundError):
            pl.resolve_profile("nope-nope", cwd=self.tmp)

    def test_verify_after_init_in_repo_does_not_fail_with_profile_not_found(self) -> None:
        self._rk("init", ".", "--id", "acme-pay", cwd=self.repo)
        (self.repo / "src" / "app.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        slice_path = self.tmp / "slice.json"
        cp = self._rk("slice", "--staged", "--repo-path", str(self.repo), "--out", str(slice_path), cwd=self.repo)
        self.assertEqual(cp.returncode, 0, cp.stderr)
        self.assertEqual(json.loads(slice_path.read_text(encoding="utf-8"))["profile_id"], "acme-pay")
        probe = self.tmp / "probe.json"
        probe.write_text(json.dumps({"schema": "review-kit.probe.v1", "findings": []}), encoding="utf-8")
        cp = self._rk(
            "verify", "--slice", str(slice_path), "--probe", str(probe),
            "--out", str(self.tmp / "board.json"), "--no-audit-log", cwd=self.repo,
        )
        self.assertNotIn("not found", cp.stderr, cp.stderr)
        self.assertEqual(cp.returncode, 0, cp.stderr)

    def test_not_found_message_mentions_how_to_recover(self) -> None:
        with self.assertRaises(FileNotFoundError) as cm:
            pl.resolve_profile("acme-pay", cwd=self.tmp)
        self.assertIn("--profile <path>", str(cm.exception))


class WorkspaceProfileWarningTests(unittest.TestCase):
    def test_workspace_profile_above_git_root_is_reported_not_silently_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            (ws / ".review-kit").mkdir(parents=True)
            (ws / ".review-kit" / "profile.json").write_text(
                json.dumps({"schema": "review-kit.profile.v1", "id": "ws", "extends": "default"}),
                encoding="utf-8",
            )
            child = ws / "api"
            child.mkdir()
            _git(child, "init", "-q")
            saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("REVIEW_KIT_")}
            try:
                os.environ["REVIEW_KIT_PROFILES_DIR"] = str(Path(td) / "profiles")
                prof = pl.resolve_profile(cwd=child)
            finally:
                for k in [k for k in os.environ if k.startswith("REVIEW_KIT_")]:
                    del os.environ[k]
                os.environ.update(saved)
            self.assertEqual(prof["_meta"]["resolved_via"], "default-zero-config")
            self.assertTrue(any(str(ws) in w or "ws/.review-kit" in w for w in prof["_meta"]["warnings"]))


if __name__ == "__main__":
    unittest.main()
