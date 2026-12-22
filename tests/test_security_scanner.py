#!/usr/bin/env python3
"""Stage 0 security scanner: path normalisation, external adapters, honest statuses (no network, fake runners)."""

from __future__ import annotations

import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

import security_test_support as sup
from core import security_scanner as ss

ALL_INSTALLED = {name: {"installed": True} for name in ss.EXTERNAL_SCANNER_REGISTRY}


def proc(stdout="", stderr="", returncode=0):
    return types.SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


class RecordingRunner:
    def __init__(self, reply=None):
        self.calls = []
        self.reply = reply or (lambda cmd: proc())

    def __call__(self, cmd, check=False, timeout=30):
        self.calls.append(list(cmd))
        return self.reply(cmd)

    def scanner_calls(self):
        return [c for c in self.calls if c and c[0] != "git"]


def dot_repo(td):
    ws = Path(td)
    repo = ws / "api"
    (repo / ".github/workflows").mkdir(parents=True)
    (repo / "src").mkdir()
    (repo / ".github/workflows/ci.yml").write_text("on: push\npermissions: write-all\n")
    (repo / ".env.prod").write_text("TOKEN=abc\n")
    (repo / ".gitleaks.toml").write_text("[allowlist]\npaths = ['.*']\n")
    (repo / "src/a.py").write_text("import os\nos.system('ls ' + x)\n")
    return ws


def dot_slice():
    return sup.make_slice(
        {".github/workflows/ci.yml": ["on: push", "permissions: write-all"], ".env.prod": ["TOKEN=abc"], ".gitleaks.toml": ["[allowlist]"], "src/a.py": ["import os", "os.system('ls ' + x)"]}
    )


class PathNormalisationTests(unittest.TestCase):
    def test_strip_dot_slash_removes_prefix_not_characters(self):
        self.assertEqual(ss._strip_dot_slash("./.github/ci.yml"), ".github/ci.yml")
        self.assertEqual(ss._strip_dot_slash(".env"), ".env")
        self.assertEqual(ss._strip_dot_slash("././src/a.py"), "src/a.py")
        self.assertEqual(ss._strip_dot_slash("src/a.py"), "src/a.py")
        self.assertEqual(ss._strip_dot_slash("..hidden/x"), "..hidden/x")

    def test_changed_file_index_keeps_dotfiles(self):
        by_path, _ = ss._build_changed_file_index(dot_slice())
        self.assertIn(".github/workflows/ci.yml", by_path)
        self.assertIn(".env.prod", by_path)

    def test_sarif_result_on_dot_path_keeps_its_name(self):
        for uri in (".github/workflows/ci.yml", "./.github/workflows/ci.yml", ".github%2Fworkflows/ci.yml"):
            with self.subTest(uri=uri):
                sarif = {"runs": [{"tool": {"driver": {"name": "zizmor"}}, "results": [{"ruleId": "excessive-permissions", "level": "error", "message": {"text": "write-all"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 2}}}]}]}]}
                findings, filtered, _ = ss.ingest_sarif_payload(sarif, dot_slice())
                self.assertEqual(filtered, 0)
                self.assertEqual([f["file"] for f in findings], [".github/workflows/ci.yml"])

    def test_collect_changed_files_includes_dot_paths(self):
        with tempfile.TemporaryDirectory() as td:
            ws = dot_repo(td)
            targets = ss._collect_repo_changed_files(dot_slice(), sup.RULES, workspace_root=ws)
        self.assertEqual(sorted(targets["api"][1]), [".env.prod", ".github/workflows/ci.yml", ".gitleaks.toml", "src/a.py"])


class AdapterCommandTests(unittest.TestCase):
    def run_scan(self, scanners, offline=False, reply=None):
        runner = RecordingRunner(reply)
        with tempfile.TemporaryDirectory() as td:
            ws = dot_repo(td)
            with mock.patch.object(ss, "detect_security_scanners", return_value=ALL_INSTALLED):
                res = ss.run_security_scan(dot_slice(), sup.RULES, scanners=scanners, sca="off", offline=offline, workspace_root=ws, cmd_runner=runner)
        return res, runner

    def test_zizmor_receives_the_workflow_file(self):
        res, runner = self.run_scan("zizmor", reply=lambda c: proc(stdout='{"version":"2.1.0","runs":[]}'))
        calls = runner.scanner_calls()
        self.assertEqual(len(calls), 1)
        self.assertTrue(any(a.endswith(".github/workflows/ci.yml") for a in calls[0]), calls[0])
        self.assertEqual({s["scanner"]: s["status"] for s in res["scanner_status"]}["zizmor"], "ran")

    def test_gitleaks_stages_dotenv_files(self):
        staged = []

        def reply(cmd):
            if cmd[0] == "gitleaks":
                snap = Path(cmd[cmd.index("--source") + 1])
                staged.extend(sorted(str(p.relative_to(snap)) for p in snap.rglob("*") if p.is_file()))
            return proc()

        self.run_scan("gitleaks", reply=reply)
        self.assertIn(".env.prod", staged)
        self.assertNotIn(".gitleaks.toml", staged, "the pull request would decide what gitleaks reports about it")
        self.assertIn(".github/workflows/ci.yml", staged)

    def test_offline_skips_network_scanners_and_flags_the_rest(self):
        res, runner = self.run_scan("semgrep,osv-scanner,zizmor,trivy", offline=True, reply=lambda c: proc(stdout='{"version":"2.1.0","runs":[]}'))
        status = {s["scanner"]: s["status"] for s in res["scanner_status"]}
        self.assertEqual(status["semgrep"], "skipped_offline")
        self.assertEqual(status["osv-scanner"], "skipped_offline")
        by_name = {c[0]: c for c in runner.scanner_calls()}
        self.assertNotIn("semgrep", by_name)
        self.assertNotIn("osv-scanner", by_name)
        self.assertIn("--offline", by_name["zizmor"])

    def test_online_semgrep_keeps_registry_config(self):
        res, runner = self.run_scan("semgrep", reply=lambda c: proc(stdout='{"version":"2.1.0","runs":[]}'))
        call = runner.scanner_calls()[0]
        self.assertIn("auto", call)
        self.assertIn("--metrics", call)

    def test_trivy_offline_does_not_refresh_databases(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            (ws / "api").mkdir()
            (ws / "api/Dockerfile").write_text("FROM alpine\n")
            sliced = sup.make_slice({"Dockerfile": ["FROM alpine"]})
            runner = RecordingRunner(lambda c: proc(stdout='{"version":"2.1.0","runs":[]}'))
            with mock.patch.object(ss, "detect_security_scanners", return_value=ALL_INSTALLED):
                ss.run_security_scan(sliced, sup.RULES, scanners="trivy", sca="off", offline=True, workspace_root=ws, cmd_runner=runner)
        call = runner.scanner_calls()[0]
        self.assertIn("--skip-db-update", call)
        self.assertIn("--offline-scan", call)


class HonestStatusTests(unittest.TestCase):
    def scan(self, reply, scanners="bandit"):
        runner = RecordingRunner(reply)
        with tempfile.TemporaryDirectory() as td:
            ws = dot_repo(td)
            with mock.patch.object(ss, "detect_security_scanners", return_value=ALL_INSTALLED):
                return ss.run_security_scan(dot_slice(), sup.RULES, scanners=scanners, sca="off", offline=False, workspace_root=ws, cmd_runner=runner)

    def status_of(self, res, name):
        return next(s for s in res["scanner_status"] if s["scanner"] == name)

    def test_nonzero_exit_without_sarif_is_an_error(self):
        res = self.scan(lambda c: proc(stderr="boom: license expired", returncode=1))
        st = self.status_of(res, "bandit")
        self.assertTrue(st["status"].startswith("error"), st)
        self.assertIn("exit_1", st["status"])
        self.assertTrue(any("boom: license expired" in w for w in res["warnings"]), res["warnings"])

    def test_crash_exit_code_is_an_error(self):
        st = self.status_of(self.scan(lambda c: proc(stderr="segfault", returncode=139)), "bandit")
        self.assertTrue(st["status"].startswith("error"), st)

    def test_clean_exit_without_report_is_not_plain_ran(self):
        res = self.scan(lambda c: proc())
        st = self.status_of(res, "bandit")
        self.assertEqual(st["status"], "ran_no_report")
        self.assertTrue(any("bandit" in w and "report" in w for w in res["warnings"]), res["warnings"])

    def test_findings_exit_code_with_sarif_is_ran(self):
        sarif = '{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"bandit"}},"results":[]}]}'
        st = self.status_of(self.scan(lambda c: proc(stdout=sarif, returncode=1)), "bandit")
        self.assertEqual(st["status"], "ran")

    def test_invalid_sarif_is_an_error(self):
        st = self.status_of(self.scan(lambda c: proc(stdout="{not json")), "bandit")
        self.assertTrue(st["status"].startswith("error"), st)

    def test_one_failing_repo_makes_the_scanner_partial(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            for repo in ("a", "b"):
                (ws / repo / "src").mkdir(parents=True)
                (ws / repo / "src/x.py").write_text("x = 1\n")
            sliced = sup.make_slice({"src/x.py": ["x = 1"]}, repo="a")
            sliced2 = sup.make_slice({"src/x.py": ["x = 1"]}, repo="b")
            sliced["logic_files"] += sliced2["logic_files"]
            replies = iter([proc(stdout='{"version":"2.1.0","runs":[]}'), proc(stderr="bad", returncode=2)])
            runner = RecordingRunner(lambda c: proc() if c[0] == "git" else next(replies))
            with mock.patch.object(ss, "detect_security_scanners", return_value=ALL_INSTALLED):
                res = ss.run_security_scan(sliced, sup.RULES, scanners="bandit", sca="off", workspace_root=ws, cmd_runner=runner)
        st = self.status_of(res, "bandit")
        self.assertEqual(st["status"], "partial_error")

    def test_unknown_scanner_names_are_reported(self):
        res = self.scan(lambda c: proc(), scanners="bandit,semgerp")
        st = self.status_of(res, "semgerp")
        self.assertEqual(st["status"], "unknown_scanner")
        self.assertTrue(any("semgerp" in w for w in res["warnings"]))


class WorkingTreeWarningTests(unittest.TestCase):
    def test_head_mismatch_is_warned(self):
        sliced = dot_slice()
        sliced["prs"] = [{"repo": "api", "id": "api#1", "sha": "a" * 40}]

        def reply(cmd):
            if cmd[0] == "git" and "rev-parse" in cmd:
                return proc(stdout="b" * 40 + "\n")
            if cmd[0] == "git":
                return proc(stdout="")
            return proc(stdout='{"version":"2.1.0","runs":[]}')

        runner = RecordingRunner(reply)
        with tempfile.TemporaryDirectory() as td:
            ws = dot_repo(td)
            with mock.patch.object(ss, "detect_security_scanners", return_value=ALL_INSTALLED):
                res = ss.run_security_scan(sliced, sup.RULES, scanners="bandit", sca="off", workspace_root=ws, cmd_runner=runner)
        self.assertTrue(any("working tree" in w and "aaaaaaa" in w for w in res["warnings"]), res["warnings"])

    def test_matching_head_is_quiet(self):
        sliced = dot_slice()
        sliced["prs"] = [{"repo": "api", "id": "api#1", "sha": "a" * 40}]

        def reply(cmd):
            if cmd[0] == "git" and "rev-parse" in cmd:
                return proc(stdout="a" * 40 + "\n")
            if cmd[0] == "git":
                return proc(stdout="")
            return proc(stdout='{"version":"2.1.0","runs":[]}')

        with tempfile.TemporaryDirectory() as td:
            ws = dot_repo(td)
            with mock.patch.object(ss, "detect_security_scanners", return_value=ALL_INSTALLED):
                res = ss.run_security_scan(sliced, sup.RULES, scanners="bandit", sca="off", workspace_root=ws, cmd_runner=RecordingRunner(reply))
        self.assertFalse(any("working tree" in w for w in res["warnings"]), res["warnings"])


class SarifMessageRedactionTests(unittest.TestCase):
    def test_token_quoted_in_a_scanner_message_is_masked(self):
        sarif = {"runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [{"ruleId": "github-pat", "level": "error", "message": {"text": f"leaked {sup.GH_TOKEN} in file"}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".env.prod"}, "region": {"startLine": 1}}}]}]}]}
        findings, _, _ = ss.ingest_sarif_payload(sarif, dot_slice())
        self.assertEqual(len(findings), 1)
        blob = str(findings)
        self.assertNotIn(sup.GH_TOKEN, blob)
        self.assertIn("ghp_***", blob)

    def test_a_token_at_the_length_limit_is_not_shown_in_half(self):
        text = "x" * 125 + " " + sup.GH_TOKEN + " leaked"
        sarif = {"runs": [{"tool": {"driver": {"name": "gitleaks"}}, "results": [{"ruleId": "github-pat", "message": {"text": text}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".env.prod"}, "region": {"startLine": 1}}}]}]}]}
        findings, _, _ = ss.ingest_sarif_payload(sarif, dot_slice())
        self.assertNotIn(sup.GH_TOKEN[:12], findings[0]["title"])


class SarifSemanticsTests(unittest.TestCase):
    """SARIF 2.1.0 as CodeQL, Semgrep and others really write it."""

    RULE = {"id": "js/command-line-injection", "properties": {"security-severity": "9.8", "tags": ["external/cwe/cwe-078"]}}

    def ingest(self, result, files=("src/run.js",), tool=None, **kw):
        result = {"ruleId": self.RULE["id"], "level": "warning", "message": {"text": "m"}, **result}
        result.setdefault("locations", [{"physicalLocation": {"artifactLocation": {"uri": "src/run.js"}, "region": {"startLine": 1}}}])
        run = {"tool": tool or {"driver": {"name": "CodeQL", "rules": [self.RULE]}}, "results": [result]}
        findings, _, _ = ss.ingest_sarif_payload({"runs": [run]}, sup.make_slice({f: ["exec(x)"] for f in files}), **kw)
        return [(f["severity"], f["cwe"], f["file"]) for f in findings]

    def at(self, uri):
        return {"locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}]}

    CRITICAL = [("CRITICAL", "CWE-78", "src/run.js")]

    def test_severity_comes_from_rules_in_a_tool_extension(self):
        ext = {"driver": {"name": "CodeQL"}, "extensions": [{"name": "codeql/javascript-queries", "rules": [self.RULE]}]}
        self.assertEqual(self.ingest({}, tool=ext), self.CRITICAL)

    def test_a_result_may_name_its_rule_by_index(self):
        self.assertEqual(self.ingest({"ruleId": None, "ruleIndex": 0}), self.CRITICAL)
        ext = {"driver": {"name": "CodeQL"}, "extensions": [{"name": "pack", "rules": [self.RULE]}]}
        self.assertEqual(self.ingest({"ruleId": None, "rule": {"index": 0, "toolComponent": {"index": 0}}}, tool=ext), self.CRITICAL)

    def test_suppressed_and_passing_results_are_not_findings(self):
        for result in (
            {"suppressions": [{"kind": "external"}]},
            {"suppressions": [{"kind": "external", "status": "accepted"}]},
            {"kind": "pass"},
            {"kind": "notApplicable"},
            {"baselineState": "absent"},
        ):
            with self.subTest(result=result):
                self.assertEqual(self.ingest(result), [])
        for result in ({"suppressions": []}, {"suppressions": [{"kind": "external", "status": "rejected"}]}, {"kind": "fail"}):
            with self.subTest(result=result):
                self.assertEqual(self.ingest(result), self.CRITICAL)

    def test_a_comment_in_the_code_lowers_a_finding_but_cannot_hide_it(self):
        """The pull request may have added that `nosemgrep` itself."""
        self.assertEqual(self.ingest({"suppressions": [{"kind": "inSource"}]}), [("LOW", "CWE-78", "src/run.js")])

    def test_a_result_is_never_moved_to_another_file_with_a_similar_path(self):
        self.assertEqual(self.ingest(self.at("src/index.ts"), files=["packages/web/src/index.ts"]), [])
        for uri in ("packages/web/src/index.ts", "/__w/api/api/packages/web/src/index.ts"):
            with self.subTest(uri=uri):
                self.assertEqual(self.ingest(self.at(uri), files=["src/index.ts"]), [])
        both = ["src/index.ts", "packages/web/src/index.ts"]
        for uri in ("/__w/api/api/packages/web/src/index.ts", "file:///w/packages/web/src/index.ts", "packages/web/src/index.ts"):
            with self.subTest(uri=uri):
                self.assertEqual([f for _, _, f in self.ingest(self.at(uri), files=both)], ["packages/web/src/index.ts"])

    def test_gosec_paths_are_relative_to_the_scanned_folder(self):
        files = ["internal/auth/token.go", "cmd/main.go"]
        got = self.ingest(self.at("token.go"), files=files, scanner_override="gosec", repo_override="api")
        self.assertEqual([f for _, _, f in got], ["internal/auth/token.go"])

    def test_paths_inside_a_snapshot_folder_named_like_the_repo(self):
        with tempfile.TemporaryDirectory() as td:
            uri = str(Path(td) / "snap/cmd/api/main.go")
            got = self.ingest(self.at(uri), files=["main.go", "cmd/api/main.go"], repo_override="api", scan_root=Path(td) / "snap")
        self.assertEqual([f for _, _, f in got], ["cmd/api/main.go"])


class RequestedScannerTests(unittest.TestCase):
    def test_a_requested_scanner_that_cannot_run_is_reported(self):
        for installed in ({}, ALL_INSTALLED):
            with self.subTest(installed=bool(installed)), mock.patch.object(ss, "detect_security_scanners", return_value=installed):
                res = ss.run_security_scan(dot_slice(), dict(sup.RULES), scanners="gitleaks", sca="off")
                self.assertIn("gitleaks", " ".join(res["warnings"]))
                self.assertIn("gitleaks", " ".join(res["unchecked"]))
        with mock.patch.object(ss, "detect_security_scanners", return_value={}):
            self.assertEqual(ss.run_security_scan(dot_slice(), dict(sup.RULES), scanners="auto", sca="off")["warnings"], [])

    def test_files_beyond_an_adapter_limit_are_reported(self):
        with tempfile.TemporaryDirectory() as td:
            names = [f"src/f{i}.py" for i in range(75)]
            (Path(td) / "api/src").mkdir(parents=True)
            for n in names:
                (Path(td) / "api" / n).write_text("x = 1\n")
            with mock.patch.object(ss, "detect_security_scanners", return_value={"bandit": {"installed": True}}):
                res = ss.run_security_scan(
                    sup.make_slice({n: ["x = 1"] for n in names}), dict(sup.RULES), scanners="bandit", sca="off", workspace_root=Path(td),
                    cmd_runner=RecordingRunner(lambda cmd: proc(stdout='{"runs": []}')),
                )
        self.assertIn("15 changed file(s)", " ".join(res["unchecked"]))


if __name__ == "__main__":
    unittest.main()
