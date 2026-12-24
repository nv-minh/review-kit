#!/usr/bin/env python3
"""Tests for `core.installer` stale-link handling and the `bin/rk` launcher layouts."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import venv
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import installer  # noqa: E402

_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc")


def _fake_kit(root: Path) -> Path:
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "rk").write_text("#!/usr/bin/env python3\n", encoding="utf-8")
    (root / "skills").mkdir()
    return root


class StaleLinkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-inst-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cli = self.tmp / "bin"
        self.cli.mkdir()
        self.old_kit = _fake_kit(self.tmp / "old" / "review-kit")
        self.new_kit = _fake_kit(self.tmp / "new" / "review-kit")
        (self.cli / "rk").symlink_to(self.old_kit / "bin" / "rk")
        shutil.rmtree(self.tmp / "old")  # the kit moved: the link is now dangling

    def _kwargs(self):
        return dict(
            cli_dir=self.cli,
            claude_dir=self.tmp / "claude",
            ag_plugins_dir=self.tmp / "ag",
            kit_root=self.new_kit,
        )

    def test_dangling_link_to_former_kit_is_unlinkable(self):
        self.assertTrue((self.cli / "rk").is_symlink())
        code, lines = installer.unlink_targets(["cli"], apply=True, **self._kwargs())
        self.assertEqual(code, 0)
        self.assertFalse((self.cli / "rk").is_symlink(), lines)

    def test_dangling_link_to_former_kit_is_relinked(self):
        code, lines = installer.link_targets(["cli"], apply=True, **self._kwargs())
        self.assertEqual(code, 0, lines)
        self.assertEqual((self.cli / "rk").resolve(), (self.new_kit / "bin" / "rk").resolve())

    def test_dangling_foreign_link_is_still_refused(self):
        (self.cli / "rk").unlink()
        (self.cli / "rk").symlink_to(self.tmp / "elsewhere" / "some-other-tool")
        code, lines = installer.link_targets(["cli"], apply=True, **self._kwargs())
        self.assertEqual(code, 2, lines)
        code, lines = installer.unlink_targets(["cli"], apply=True, **self._kwargs())
        self.assertTrue((self.cli / "rk").is_symlink(), "foreign link must survive unlink")


class LensAgentTests(unittest.TestCase):
    """Claude Code also gets the agent that runs one lens with only the tools it needs."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-inst-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.agent = self.tmp / "claude" / "agents" / "rk-lens.md"
        self.where = dict(cli_dir=self.tmp / "bin", claude_dir=self.tmp / "claude", ag_plugins_dir=self.tmp / "ag")

    def links(self):
        return [str(path.relative_to(self.tmp)) for path in self.tmp.rglob("*") if path.is_symlink()]

    def test_the_agent_is_linked_and_unlinked_with_the_skills(self):
        code, lines = installer.link_targets(["claude"], apply=True, **self.where)
        self.assertEqual((code, self.agent.is_symlink(), self.agent.resolve()), (0, True, KIT_ROOT / "agents" / "rk-lens.md"), lines)
        self.assertEqual({row["state"] for row in installer.inspect_target("claude", **self.where)}, {"linked"})
        installer.unlink_targets(["claude"], apply=True, **self.where)
        self.assertEqual(self.links(), [])

    def test_an_agent_that_the_user_wrote_stays(self):
        self.agent.parent.mkdir(parents=True)
        self.agent.write_text("mine", encoding="utf-8")
        self.assertEqual((installer.link_targets(["claude"], apply=True, **self.where)[0], self.links()), (2, []))
        installer.unlink_targets(["claude"], apply=True, **self.where)
        self.assertEqual(self.agent.read_text(encoding="utf-8"), "mine")


class LauncherLayoutTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-launch-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _env(self):
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
        env["HOME"] = str(self.tmp / "home")
        env["REVIEW_KIT_AUDIT_LOG"] = "0"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def _run(self, link: Path, *args: str):
        return subprocess.run(
            [sys.executable, "-B", str(link), *args],
            cwd=self.tmp,
            env=self._env(),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_symlinked_launcher_from_pip_style_venv_layout(self):
        prefix = self.tmp / "venv"
        venv.create(prefix, with_pip=False)
        site = next((prefix / "lib").glob("python*/site-packages"), None) or prefix / "Lib" / "site-packages"
        for pkg in ("core", "packs"):
            shutil.copytree(KIT_ROOT / pkg, site / pkg, ignore=_IGNORE)
        share = prefix / "share" / "review-kit"
        (share / "bin").mkdir(parents=True)
        shutil.copy(KIT_ROOT / "bin" / "rk", share / "bin" / "rk")
        link_dir = self.tmp / "local-bin"
        link_dir.mkdir()
        link = link_dir / "rk"
        link.symlink_to(share / "bin" / "rk")
        proc = self._run(link, "--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("review-kit", proc.stdout)

    def test_symlinked_launcher_from_plain_prefix_layout(self):
        prefix = self.tmp / "prefix"
        ver = f"python{sys.version_info.major}.{sys.version_info.minor}"
        site = prefix / "lib" / ver / "site-packages"
        for pkg in ("core", "packs"):
            shutil.copytree(KIT_ROOT / pkg, site / pkg, ignore=_IGNORE)
        share = prefix / "share" / "review-kit"
        (share / "bin").mkdir(parents=True)
        shutil.copy(KIT_ROOT / "bin" / "rk", share / "bin" / "rk")
        link = self.tmp / "rk-link"
        link.symlink_to(share / "bin" / "rk")
        proc = self._run(link, "--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_source_checkout_launcher_still_works(self):
        link = self.tmp / "rk-src"
        link.symlink_to(KIT_ROOT / "bin" / "rk")
        proc = self._run(link, "--version")
        self.assertEqual(proc.returncode, 0, proc.stderr)


if __name__ == "__main__":
    unittest.main()
