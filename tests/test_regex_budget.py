#!/usr/bin/env python3
"""Regex time budget: attacker-controlled lines must never stall the probes (ReDoS)."""

from __future__ import annotations

import time
import unittest

import security_test_support as sup
from core import probe_runner, regex_guard, rk_common as rk, sca_checker, secret_patterns
from packs.stacks import ProbeContext
from packs.stacks import security as sec_pack

BUDGET_SEC = 1.0  # of processor time, so that a busy machine does not fail a test
N = 20_000


def time_pack(files):
    sliced = sup.make_slice(files)
    ctx = ProbeContext(slice_data=sliced, profile=sup.RULES, enable_local_repo_grep=False)
    t0 = time.process_time()
    sec_pack.run_impact_probes(ctx)
    return time.process_time() - t0, ctx.findings


class PathologicalLineTests(unittest.TestCase):
    def assertFast(self, name, files):
        elapsed, _ = time_pack(files)
        self.assertLess(elapsed, BUDGET_SEC, f"{name}: security pack took {elapsed:.2f}s on a {N}-char line")

    def test_download_and_pipe_patterns(self):
        lines = {
            "url-no-pipe": "curl https://" + "a" * N,
            "many-urls": "wget " + "http://x " * (N // 9),
            "many-output-flags": "curl " + "-o " * (N // 3) + "x",
            "pipes": "curl http://x " + "| a" * (N // 3),
            "proc-subst": "sh <(curl " * (N // 10),
            "chmod-flood": "curl -o f http://x; " + "chmod " * (N // 6),
        }
        for name, text in lines.items():
            with self.subTest(name=name):
                self.assertFast(name, {"scripts/a.sh": [text]})
                self.assertFast(name, {".github/workflows/ci.yml": ["jobs:", "  a:", "    steps:", "      - run: " + text]})
                self.assertFast(name, {"Dockerfile": ["FROM alpine", "RUN " + text]})

    def test_logging_pii_patterns(self):
        for name, text in {
            "dotted": "log.Info(" + "a." * (N // 2),
            "commas": "logger.info(" + ", password" * (N // 10),
            "spaces": "log.Println(" + "x, " + " " * N + "password)",
        }.items():
            with self.subTest(name=name):
                self.assertFast(name, {"internal/a.go": [text]})
                self.assertFast(name, {"src/a.py": [text]})

    def test_credential_patterns(self):
        for name, text in {
            "api-key": 'api_key = "' + "A" * N,
            "password": 'password = "' + "a" * N,
            "conn-string": "postgres://" + "a" * N + ":",
            "prefix-flood": "STRIPE_" * (N // 7) + 'api_key = "x"',
            "kw-flood": "api_key " * (N // 8),
            "token-flood": "ghp_" * (N // 4),
        }.items():
            with self.subTest(name=name):
                self.assertFast(name, {"src/a.py": [text]})
                self.assertFast(name, {".env": [text]})

    def test_masking_a_long_line(self):
        """Masking runs on whole lines, not on the clipped text the heuristics see."""
        for unit in ("redis://a:", "https://a:", "Bearer  ", "-----BEGIN AAAA ", "-----BEGIN PRIVATE " + "KEY-----", "xoxb-----", "AKIA glpat- npm_ sk-ant- "):
            with self.subTest(unit=unit):
                t0 = time.process_time()
                secret_patterns.redact(unit * (200_000 // len(unit)))
                self.assertLess(time.process_time() - t0, BUDGET_SEC)

    def test_command_injection_patterns(self):
        for name, files in {
            "js-concat": {"src/a.js": ["execSync(" + "'a' + " * (N // 6)]},
            "js-exec-args": {"src/a.js": ["const { exec } = require('child_process');", "exec(" + "a," * (N // 2)]},
            "js-template": {"src/a.js": ["execSync(`" + "a" * N]},
            "go-command": {"src/a.go": ["exec.Command(" + '"a", ' * (N // 5)]},
            "py-system": {"src/a.py": ["os.system(" + "a+" * (N // 2)]},
            "py-fstring-flood": {"src/a.py": ["os.system(" * (N // 10)]},
            "ssrf-path": {"src/a.ts": ["fetch(" * (N // 6) + "req.query"]},
            "llm": {"src/a.py": ['"role": "system" ' + "{user_input} " * (N // 13)]},
        }.items():
            with self.subTest(name=name):
                self.assertFast(name, files)

    def test_lockfile_and_tls_patterns(self):
        sliced = {
            "logic_files": [],
            "lockfile_security_diffs": [
                {
                    "pr_id": "api#1",
                    "repo": "api",
                    "filename": "yarn.lock",
                    "added_lines": [{"line": 1, "text": 'resolved "http://' + "a" * N}, {"line": 2, "text": "resolved " * (N // 9)}],
                }
            ],
        }
        ctx = ProbeContext(slice_data=sliced, profile=sup.RULES, enable_local_repo_grep=False)
        t0 = time.process_time()
        sec_pack.run_impact_probes(ctx)
        self.assertLess(time.process_time() - t0, BUDGET_SEC)
        for name, text in {
            "verify-false": "requests.get(" + "x, " * (N // 3) + "verify=False)",
            "skip-verify": "InsecureSkipVerify" + " " * N + "= true",
        }.items():
            with self.subTest(name=name):
                self.assertFast(name, {"src/a.py": [text]})

    def test_manifest_patterns(self):
        names = ("pom.xml", "a.gradle", "a.versions.toml", "Cargo.toml", "pyproject.toml", "Gemfile", "a.gemspec", "composer.json", "a.csproj",
                 "mix.exs", "Package.swift", "Podfile", "pubspec.yaml", "setup.py", "environment.yml", "requirements.txt")
        units = ("id ", 'id("a") ', "[", "[a", '"a:', '"a[', '"a ', "<dependency> ", "<a.", "{ :a , ", "a = {", "a = ", "gem ", ".package ", "- a ", " a", "version ")
        for name in names:
            for unit in units:
                with self.subTest(file=name, unit=unit):
                    self.assertDependenciesFast(sup.make_slice({name: [unit * (N // len(unit))] * 5}))

    def test_lockfile_dependencies(self):
        units = ('"node_modules/', '"version": "1', "resolved ", "/-/a-1", "a@npm:", "'@a/b@1.0.0", "/a/1.0", "a v1.0.0 ", "a@", " ")
        for name in sorted(sca_checker.PARSED_LOCKFILES):
            for unit in units:
                for shape, lines in (("long lines", [unit * (N // len(unit))] * 5), ("a megabyte", [unit * (1_000_000 // len(unit))])):
                    with self.subTest(file=name, unit=unit, shape=shape):
                        added = [{"line": i + 1, "text": text} for i, text in enumerate(lines)]
                        self.assertDependenciesFast({"logic_files": [], "lockfile_security_diffs": [{"pr_id": "a#1", "repo": "a", "filename": name, "added_lines": added}]})

    def assertDependenciesFast(self, sliced):
        t0 = time.process_time()
        sca_checker.run_diff_sca(sliced, mode="offline")
        self.assertLess(time.process_time() - t0, BUDGET_SEC / 5)

    def test_minified_bundle_with_many_candidates(self):
        text = ";".join(f"a{i}.exec('x'+y)" for i in range(N // 20))
        self.assertFast("minified", {"dist/app.min.js": [text]})

    def test_overlong_line_is_still_scanned_for_provider_tokens(self):
        text = "x" * 50_000 + " " + sup.GH_TOKEN
        _, findings = time_pack({"src/bundle.js": [text]})
        self.assertIn("SEC-HARDCODED-SECRET", sup.rule_ids(findings))
        self.assertNotIn(sup.GH_TOKEN, str(findings))


class PathologicalHunkTests(unittest.TestCase):
    """The rules that read whole statements must stay fast on calls and strings that never end."""

    UNITS = {
        "app/a.py": ['subprocess.run(["sh", "-c", ', "requests.get(verify=False ", 'cur.execute(f"SELECT {a} " + ', '"%s" % (', "f'{a{", "'''", "logger.info(password, "],
        "src/a.ts": ["db.query(`SELECT ${a} ` + ", "`${`${", "exec(`${a}` + ", 'spawn("a", {shell: true ', "/* ", "const f = (a) => ", '<a target="_blank" '],
        "internal/a.go": ['fmt.Sprintf("SELECT %s", ', "func f(ctx context.Context) {", 'exec.Command("sh", "-c", ', 'AllowedOrigins: []string{"*" ', "for rows.Next() {", "`"],
        "db/a.sql": ["SELECT a FROM b LIMIT 5 ", "UPDATE a SET b = (", "ALTER TABLE a DROP COLUMN b, ", "/* ", "' "],
        "migrations/1.py": ['op.execute("DROP TABLE a" + ', "def downgrade():", "op.batch_alter_table("],
        ".github/workflows/a.yml": ["${{ ", "${{ github.event.issue.title ", "run: curl http://x -o a "],
        "deploy/a.yaml": ["securityContext: ", "NODE_TLS_REJECT_UNAUTHORIZED "],
        "main.tf": ["ingress { ", 'cidr_blocks = ["0.0.0.0/0"] '],
    }

    def assertFast(self, files):
        sliced = sup.make_slice(files)
        t0 = time.process_time()
        probe_runner.run_probes(sliced, sup.RULES, enable_local_repo_grep=False)
        probe_runner.run_quality_probes(sliced, sup.RULES)
        sec_pack.parts_not_read(sliced)
        self.assertLess(time.process_time() - t0, BUDGET_SEC)

    def test_a_line_of_a_megabyte(self):
        """Hidden characters, long gaps and comments are looked for in the whole line."""
        for text in ("/**/" * 250_000 + " " * 200 + "y", ("x" + " " * 160) * 6000 + "y", "x" * 4001 + ", " * 500_000 + "x(", '\\"' * 500_000 + " " * 200 + "y"):
            for filename in ("src/a.js", "web/__generated__/a.ts"):
                with self.subTest(file=filename, start=text[:8]):
                    self.assertFast({filename: [text]})

    def test_every_pack_stays_fast(self):
        for filename, units in self.UNITS.items():
            for unit in units:
                for shape, lines in (("many lines", [unit] * 400), ("long lines", [unit * (6000 // len(unit))] * 4)):
                    with self.subTest(file=filename, unit=unit, shape=shape):
                        self.assertFast({filename: lines})


class ScreenIdRegexTests(unittest.TestCase):
    def test_screen_id_regex_is_linear_on_digit_runs(self):
        for text in ("SC" + "1" * 26 + "x", "SCR-" + "1" * 5000 + "x", "UI" + "1_" * 3000 + "x", "SC" + "1-" * 4000):
            with self.subTest(length=len(text)):
                t0 = time.process_time()
                rk.DEFAULT_SCREEN_ID_RE.search(text)
                self.assertLess(time.process_time() - t0, 0.2)

    def test_screen_id_regex_still_matches_the_documented_shapes(self):
        rx = rk.DEFAULT_SCREEN_ID_RE
        cases = {
            "see SC001 for": "SC001",
            "SCR-12-3": "SCR-12-3",
            "ui_4_5_6!": "ui_4_5_6",
            "FE12-34_5": "FE12-34_5",
            "SC12345": "SC12345",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                m = rx.search(text)
                self.assertIsNotNone(m)
                self.assertEqual(m.group(1), expected)


class RegexGuardTests(unittest.TestCase):
    def test_clip_line_bounds_length(self):
        self.assertEqual(len(regex_guard.clip_line("a" * 10_000)), regex_guard.MAX_LINE_LEN)
        self.assertEqual(regex_guard.clip_line("short"), "short")
        self.assertEqual(regex_guard.clip_line("abcdef", 3), "abc")

    def test_clip_hunks_clips_added_and_removed_without_mutating_input(self):
        hunk = {"added": [{"line": 1, "text": "a" * 9000}, {"line": 2, "text": "ok"}], "removed": [{"line": 1, "text": "b" * 9000}], "raw_lines": ["@@", "+" + "a" * 9000]}
        out = regex_guard.clip_hunks([hunk])
        self.assertEqual(len(out[0]["added"][0]["text"]), regex_guard.MAX_LINE_LEN)
        self.assertEqual(len(out[0]["removed"][0]["text"]), regex_guard.MAX_LINE_LEN)
        self.assertEqual(out[0]["clipped_lines"], 2)
        self.assertEqual(len(hunk["added"][0]["text"]), 9000)
        self.assertEqual(out[0]["added"][1]["text"], "ok")

    def test_clip_hunks_returns_untouched_hunks_as_is(self):
        hunk = {"added": [{"line": 1, "text": "x"}], "removed": []}
        self.assertIs(regex_guard.clip_hunks([hunk])[0], hunk)

    def test_search_uses_bounded_prefix(self):
        import re

        rx = re.compile(r"needle")
        self.assertIsNone(regex_guard.search(rx, "x" * 5000 + "needle"))
        self.assertIsNotNone(regex_guard.search(rx, "needle" + "x" * 5000))


if __name__ == "__main__":
    unittest.main()
