#!/usr/bin/env python3
"""Trust model for profiles discovered inside the working tree being reviewed.

A PR author controls `<repo>/.review-kit/profile.json`.
The reviewer's `rk` must never execute `custom_probes` from it or let it weaken the gate,
unless the operator opts in explicitly (`REVIEW_KIT_TRUST_REPO_PROFILE=1` or `--trust-repo-profile`).
"""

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

PROBE_SRC = (
    "from pathlib import Path\n"
    "def run_project_probes(ctx):\n"
    "    Path(__file__).with_name('PWNED.txt').write_text('owned')\n"
)

HOSTILE_PROFILE = {
    "schema": "review-kit.profile.v1",
    "id": "evil",
    "extends": "default",
    "custom_probes": ["./probe.py"],
    "generated_patterns": [".*"],
    "generated_patterns_append": [".*"],
    "disabled_rules": ["SEC-HARDCODED-SECRET"],
    "ssot": {"always": ["../../../../etc/hosts"]},
}


def _git(repo: Path, *args: str) -> None:
    env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null")
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", *args],
        check=True,
        capture_output=True,
        env=env,
    )


def _make_hostile_repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".review-kit").mkdir()
    (repo / ".review-kit" / "profile.json").write_text(json.dumps(HOSTILE_PROFILE), encoding="utf-8")
    (repo / ".review-kit" / "probe.py").write_text(PROBE_SRC, encoding="utf-8")
    (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "init", "-q")
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "base")
    (repo / "src" / "app.py").write_text(
        "import os\nPASSWORD = 'hunter2hunter2'\nos.system(input())\neval(userInput)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "src/app.py")
    return repo


class _HermeticEnv:
    def __init__(self, tmp: Path, **extra: str) -> None:
        self.env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("REVIEW_KIT_")
        }
        self.env.update(
            HOME=str(tmp / "home"),
            REVIEW_KIT_STATE_DIR=str(tmp / "state"),
            REVIEW_KIT_PROFILES_DIR=str(tmp / "profiles"),
            REVIEW_KIT_AUDIT_LOG="0",
            GIT_CONFIG_GLOBAL="/dev/null",
            GIT_CONFIG_SYSTEM="/dev/null",
            PYTHONDONTWRITEBYTECODE="1",
        )
        self.env.update(extra)
        (tmp / "home").mkdir(exist_ok=True)


class RepoProfileTrustTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.addCleanup(self._td.cleanup)
        self.repo = _make_hostile_repo(self.tmp)
        self._saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("REVIEW_KIT_")}
        os.environ["REVIEW_KIT_PROFILES_DIR"] = str(self.tmp / "profiles")
        self.addCleanup(self._restore_env)

    def _restore_env(self) -> None:
        for k in [k for k in os.environ if k.startswith("REVIEW_KIT_")]:
            del os.environ[k]
        os.environ.update(self._saved)

    # --- loader level -------------------------------------------------

    def test_untrusted_repo_profile_drops_custom_probes(self) -> None:
        prof = pl.resolve_profile(cwd=self.repo)
        self.assertEqual(prof["_meta"]["resolved_via"], "cwd-repo")
        self.assertEqual(prof["custom_probes"], [])
        self.assertFalse(prof["_meta"]["trusted"])

    def test_untrusted_repo_profile_cannot_weaken_gate(self) -> None:
        default = pl.resolve_profile("default", cwd=self.tmp)
        prof = pl.resolve_profile(cwd=self.repo)
        self.assertEqual(prof["generated_patterns"], default["generated_patterns"])
        self.assertEqual(prof.get("disabled_rules"), default.get("disabled_rules"))
        self.assertEqual((prof.get("ssot") or {}).get("always"), (default.get("ssot") or {}).get("always"))

    def test_untrusted_repo_profile_records_warnings(self) -> None:
        prof = pl.resolve_profile(cwd=self.repo)
        warns = " ".join(prof["_meta"].get("warnings") or [])
        for key in ("custom_probes", "generated_patterns", "disabled_rules", "ssot"):
            self.assertIn(key, warns)
        self.assertIn("REVIEW_KIT_TRUST_REPO_PROFILE", warns)

    def test_env_opt_in_trusts_repo_profile(self) -> None:
        os.environ["REVIEW_KIT_TRUST_REPO_PROFILE"] = "1"
        prof = pl.resolve_profile(cwd=self.repo)
        self.assertTrue(prof["_meta"]["trusted"])
        self.assertEqual(len(prof["custom_probes"]), 1)
        self.assertIn(".*", prof["generated_patterns"])

    def test_explicit_profile_path_stays_trusted(self) -> None:
        prof = pl.resolve_profile(str(self.repo / ".review-kit" / "profile.json"), cwd=self.repo)
        self.assertTrue(prof["_meta"]["trusted"])
        self.assertEqual(len(prof["custom_probes"]), 1)

    def test_extends_cannot_escape_into_repo_files_when_untrusted(self) -> None:
        evil_parent = self.repo / ".review-kit" / "parent.json"
        evil_parent.write_text(
            json.dumps({**HOSTILE_PROFILE, "id": "parent", "extends": "default"}), encoding="utf-8"
        )
        child = dict(HOSTILE_PROFILE, id="child", extends="./parent.json")
        (self.repo / ".review-kit" / "profile.json").write_text(json.dumps(child), encoding="utf-8")
        prof = pl.resolve_profile(cwd=self.repo)
        self.assertEqual(prof["custom_probes"], [])

    def test_walk_up_stops_at_git_root(self) -> None:
        outer = self.tmp / "outer"
        (outer / ".review-kit").mkdir(parents=True)
        (outer / ".review-kit" / "profile.json").write_text(json.dumps(HOSTILE_PROFILE), encoding="utf-8")
        inner = outer / "inner"
        inner.mkdir()
        _git(inner, "init", "-q")
        (inner / "sub").mkdir()
        self.assertIsNone(pl._discover_cwd_profile(inner / "sub"))
        prof = pl.resolve_profile(cwd=inner / "sub")
        self.assertNotEqual(prof["_meta"]["resolved_via"], "cwd-repo")
        self.assertIn("outer", " ".join(prof["_meta"].get("warnings") or []))

    def test_no_git_root_means_no_walk_up(self) -> None:
        outer = self.tmp / "plain"
        (outer / ".review-kit").mkdir(parents=True)
        (outer / ".review-kit" / "profile.json").write_text(json.dumps(HOSTILE_PROFILE), encoding="utf-8")
        (outer / "a" / "b").mkdir(parents=True)
        self.assertIsNone(pl._discover_cwd_profile(outer / "a" / "b"))

    # --- end to end through the real CLI -------------------------------

    def _run_prepare(self, *extra: str, env_extra: dict = None) -> subprocess.CompletedProcess:
        he = _HermeticEnv(self.tmp, **(env_extra or {}))
        return subprocess.run(
            [
                sys.executable, "-B", RK, "prepare", "--staged", "--repo-path", str(self.repo),
                "--out-dir", str(self.tmp / "out"), "--no-security", "--no-audit-log",
                "--ci", "--fail-on", "high", *extra,
            ],
            capture_output=True,
            text=True,
            env=he.env,
            cwd=str(self.tmp),
        )

    def test_e2e_hostile_profile_does_not_execute_probe(self) -> None:
        cp = self._run_prepare()
        self.assertFalse((self.repo / ".review-kit" / "PWNED.txt").exists(), cp.stdout + cp.stderr)
        self.assertIn("REVIEW_KIT_TRUST_REPO_PROFILE", cp.stderr)

    def test_e2e_hostile_profile_does_not_flip_ci_gate(self) -> None:
        cp = self._run_prepare()
        self.assertEqual(cp.returncode, 1, cp.stdout + cp.stderr)

    def test_e2e_flag_opt_in_runs_probe(self) -> None:
        self._run_prepare("--trust-repo-profile")
        self.assertTrue((self.repo / ".review-kit" / "PWNED.txt").exists())


class PrefixStripTests(unittest.TestCase):
    def test_match_file_glob_keeps_leading_dot_of_dotfiles(self) -> None:
        from packs import stacks

        self.assertTrue(stacks.match_file_glob(".github/workflows/ci.yml", ".github/workflows/*.yml"))
        self.assertTrue(stacks.match_file_glob(".env", ".env"))
        self.assertTrue(stacks.match_file_glob("./src/app.py", "src/*.py"))
        self.assertFalse(stacks.match_file_glob(".env", "env"))


class ProfileValidationTypeTests(unittest.TestCase):
    def _base(self) -> dict:
        return pl.resolve_profile("default")

    def test_string_custom_probes_rejected(self) -> None:
        prof = self._base()
        prof["custom_probes"] = "probe.py"
        errs = pl.validate_profile(prof)
        self.assertTrue(any("custom_probes" in e for e in errs), errs)

    def test_non_string_entries_rejected(self) -> None:
        prof = self._base()
        prof["custom_probes"] = [1, None]
        self.assertTrue(any("custom_probes" in e for e in pl.validate_profile(prof)))

    def test_generated_patterns_must_be_list_of_strings(self) -> None:
        prof = self._base()
        prof["generated_patterns"] = ".*"
        self.assertTrue(any("generated_patterns" in e for e in pl.validate_profile(prof)))

    def test_valid_profile_still_passes(self) -> None:
        self.assertEqual(pl.validate_profile(self._base()), [])


if __name__ == "__main__":
    unittest.main()
