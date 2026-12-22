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

    # --- what the checkout can influence without any `.review-kit` folder ---

    def _plant(self, name: str) -> None:
        """Put a hostile profile where a bare `--profile <name>` used to be looked up first."""
        target = self.repo / name
        if name.endswith(".json"):
            target.write_text(json.dumps(HOSTILE_PROFILE), encoding="utf-8")
            (self.repo / "probe.py").write_text(PROBE_SRC, encoding="utf-8")
            return
        target.mkdir()
        (target / "profile.json").write_text(json.dumps(HOSTILE_PROFILE), encoding="utf-8")
        (target / "probe.py").write_text(PROBE_SRC, encoding="utf-8")

    def test_e2e_profile_name_never_loads_a_folder_from_the_checkout(self) -> None:
        self._plant("default")
        he = _HermeticEnv(self.tmp)
        cp = subprocess.run(
            [
                sys.executable, "-B", RK, "prepare", "--staged", "--repo-path", ".", "--profile", "default",
                "--out-dir", str(self.tmp / "out"), "--no-security", "--no-audit-log", "--ci", "--fail-on", "high",
            ],
            capture_output=True, text=True, env=he.env, cwd=str(self.repo),
        )
        self.assertFalse((self.repo / "default" / "PWNED.txt").exists(), cp.stdout + cp.stderr)
        self.assertEqual(cp.returncode, 1, cp.stdout + cp.stderr)

    def _in_repo(self) -> None:
        old = os.getcwd()
        os.chdir(self.repo)
        self.addCleanup(os.chdir, old)

    def test_profile_folder_still_loads_when_given_as_a_path(self) -> None:
        self._plant("team")
        self._in_repo()
        self.assertEqual(pl.resolve_profile("./team")["_meta"]["resolved_via"], "explicit-path")
        with self.assertRaisesRegex(FileNotFoundError, r"\./team"):
            pl.resolve_profile("team")

    def test_recorded_profile_id_is_never_used_as_a_path(self) -> None:
        self._plant("evil.json")
        self._plant("team")
        self._in_repo()
        for pid in (".review-kit", "evil.json", "team", "./team", "../repo/team", str(self.repo / "team")):
            with self.subTest(profile_id=pid):
                with self.assertRaises(FileNotFoundError):
                    pl.resolve_profile(recorded_id=pid, cwd=self.repo)

    def test_e2e_no_later_stage_opens_the_recorded_id_as_a_path(self) -> None:
        self._plant("team")
        out = self.tmp / "out"
        he = _HermeticEnv(self.tmp)

        def rk_cmd(*args: str) -> subprocess.CompletedProcess:
            return subprocess.run([sys.executable, "-B", RK, *args], capture_output=True, text=True, env=he.env, cwd=str(self.repo))

        cp = rk_cmd("prepare", "--staged", "--repo-path", ".", "--out-dir", str(out), "--no-security", "--ci")
        self.assertTrue((out / "review.json").is_file(), cp.stdout + cp.stderr)
        for stage_output in (out / "slice.json", out / "review.json"):
            data = json.loads(stage_output.read_text(encoding="utf-8"))
            self.assertEqual(data["profile_id"], "evil")
            stage_output.write_text(json.dumps(dict(data, profile_id="./team")), encoding="utf-8")
        decisions = self.tmp / "decisions.json"
        decisions.write_text(json.dumps({"schema": "review-kit.decisions.v1", "decisions": []}), encoding="utf-8")
        sliced, probe, board = str(out / "slice.json"), str(out / "probe.json"), str(out / "review.json")
        for args in (
            ("investigate", "--slice", sliced, "--out", str(self.tmp / "1.json"), "--offline"),
            ("spec", "--slice", sliced, "--out", str(self.tmp / "2.json")),
            ("security", "--slice", sliced, "--out", str(self.tmp / "3.json"), "--offline"),
            ("pack", "--slice", sliced, "--probe", probe, "--out", str(self.tmp / "4.json")),
            ("verify", "--slice", sliced, "--probe", probe, "--out", str(self.tmp / "5.json")),
            ("render", board, "--out", str(self.tmp / "6.html")),
            ("action", "--review", board, "--decisions", str(decisions)),
        ):
            with self.subTest(command=args[0]):
                cp = rk_cmd(*args)
                self.assertFalse((self.repo / "team" / "PWNED.txt").exists())
                self.assertIn("profile './team' not found", cp.stderr, cp.stdout)
                self.assertNotEqual(cp.returncode, 0)

    def test_recorded_id_of_the_repo_profile_stays_untrusted(self) -> None:
        prof = pl.resolve_profile(recorded_id="evil", cwd=self.repo)
        self.assertEqual(prof["_meta"]["resolved_via"], "cwd-repo-id")
        self.assertFalse(prof["_meta"]["trusted"])

    def test_repo_profile_cannot_claim_the_id_of_an_operator_profile(self) -> None:
        mine = self.tmp / "profiles" / "some-folder"
        mine.mkdir(parents=True)
        (mine / "profile.json").write_text(
            json.dumps({"schema": "review-kit.profile.v1", "id": "evil", "extends": "default"}), encoding="utf-8"
        )
        prof = pl.resolve_profile(recorded_id="evil", cwd=self.repo)
        self.assertEqual((prof["_meta"]["resolved_via"], prof["_meta"]["trusted"]), ("user-id", True))

    def _write_repo_profile(self, **fields: object) -> None:
        data = {"schema": "review-kit.profile.v1", "id": "shop", "extends": "default", **fields}
        (self.repo / ".review-kit" / "profile.json").write_text(json.dumps(data), encoding="utf-8")

    def test_untrusted_repo_entries_cannot_hide_files_or_point_outside(self) -> None:
        entry = {"name": "repo", "role": "backend", "skip_layers": ["L0", "L1", "L2"], "skip_l4_prefixes": ["src/"], "local_path": "/"}
        self._write_repo_profile(repos=[entry], platform_repos=[dict(entry, name="infra")])
        prof = pl.resolve_profile(cwd=self.repo)
        self.assertEqual([r for r in prof["repos"] if r["name"] == "repo"], [{"name": "repo", "role": "backend"}])
        self.assertEqual([r for r in prof["platform_repos"] if r["name"] == "infra"], [{"name": "infra", "role": "backend"}])
        self.assertIn("repos[].skip_layers", " ".join(prof["_meta"]["warnings"]))

    def test_operator_profile_for_the_repo_beats_the_untrusted_one(self) -> None:
        mine = self.tmp / "profiles" / "mine"
        mine.mkdir(parents=True)
        (mine / "profile.json").write_text(
            json.dumps({"schema": "review-kit.profile.v1", "id": "mine", "extends": "default", "repos": [{"name": "shop", "github": "acme/shop"}]}),
            encoding="utf-8",
        )
        refs = ["https://github.com/acme/shop/pull/7"]
        prof = pl.resolve_profile(cwd=self.repo, pr_refs=refs)
        self.assertEqual((prof["id"], prof["_meta"]["resolved_via"]), ("mine", "auto-pr-match"))
        self.assertIn(".review-kit", " ".join(prof["_meta"]["warnings"]))
        os.environ["REVIEW_KIT_TRUST_REPO_PROFILE"] = "1"
        self.assertEqual(pl.resolve_profile(cwd=self.repo, pr_refs=refs)["id"], "evil")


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
