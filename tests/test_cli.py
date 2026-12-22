#!/usr/bin/env python3
"""Tests for `core.cli` exit-code contract and `rk prepare` warning visibility."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from pipeline_support import PipelineTestCase  # noqa: E402

from core import cli  # noqa: E402
from core import pipeline_runner  # noqa: E402
from core import rk_common as rk  # noqa: E402


def _fake_module(main):
    mod = types.ModuleType("rk_fake_cmd")
    mod.main = main
    return mod


def _run(argv, main):
    err = io.StringIO()
    with mock.patch.object(cli.importlib, "import_module", return_value=_fake_module(main)), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, err.getvalue()


class ExitCodeTests(unittest.TestCase):
    def test_gate_failure_exit_code_is_passed_through_as_one(self):
        code, _ = _run(["verify"], lambda argv: 1)
        self.assertEqual(code, 1)

    def test_tool_error_is_two_with_clean_message(self):
        def boom(argv):
            raise rk.ReviewKitError("bad input")

        code, err = _run(["verify"], boom)
        self.assertEqual(code, 2)
        self.assertIn("error: bad input", err)
        self.assertNotIn("Traceback", err)

    def test_unexpected_exception_is_two_without_traceback(self):
        def boom(argv):
            raise KeyError("line")

        code, err = _run(["verify"], boom)
        self.assertEqual(code, 2)
        self.assertIn("internal error", err)
        self.assertIn("KeyError", err)
        self.assertNotIn("Traceback", err)

    def test_debug_env_keeps_the_traceback(self):
        def boom(argv):
            raise KeyError("line")

        with mock.patch.dict("os.environ", {"REVIEW_KIT_DEBUG": "1"}):
            err = io.StringIO()
            with mock.patch.object(cli.importlib, "import_module", return_value=_fake_module(boom)):
                with contextlib.redirect_stderr(err):
                    with self.assertRaises(KeyError):
                        cli.main(["verify"])

    def test_keyboard_interrupt_is_130(self):
        def boom(argv):
            raise KeyboardInterrupt()

        code, _ = _run(["verify"], boom)
        self.assertEqual(code, 130)

    def test_unknown_command_is_two(self):
        code, _ = _run(["no-such-command"], lambda argv: 0)
        self.assertEqual(code, 2)


class PrepareWarningTests(unittest.TestCase):
    RECEIPT = {
        "warnings": ["scanner semgrep failed: exit 2"],
        "routing": {"tier": "standard", "active_lenses": []},
        "timings_ms": {"total": 1, "slice": 1, "investigate": 0, "probe": 0, "quality": 0, "parallel_stage": 0, "spec": 0, "pack": 0},
        "pending_mcp_handoffs": {"figma_mcp_calls": 0, "atlassian_mcp_calls": 0},
        "profile_id": "default",
        "languages": [],
        "artifacts": {"llm_pack": "x"},
        "llm_pack_est_tokens": 0,
        "static_findings_count": 0,
        "project_conventions_count": 0,
        "delta_active": False,
    }

    def _main(self, *extra):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(pipeline_runner, "run_prepare_pipeline", return_value=(dict(self.RECEIPT), 0)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = pipeline_runner.main(["--out", "out", "--local-diff", "x.diff", *extra])
        return code, out.getvalue(), err.getvalue()

    def test_warnings_reach_stderr_by_default(self):
        code, out, err = self._main()
        self.assertEqual(code, 0)
        self.assertIn("warning: scanner semgrep failed: exit 2", err)
        self.assertNotIn("scanner semgrep failed", out)

    def test_warnings_reach_stderr_with_json_and_keep_stdout_valid_json(self):
        import json

        code, out, err = self._main("--json")
        self.assertIn("warning: scanner semgrep failed: exit 2", err)
        self.assertEqual(json.loads(out)["warnings"], ["scanner semgrep failed: exit 2"])


class InputFileTests(PipelineTestCase):
    """Many input files are written by an AI lens or by hand: the message must say which one is wrong."""

    def rk(self, *args):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = cli.main(list(args))
        return code, err.getvalue()

    def test_a_file_that_cannot_be_used_is_named(self):
        good = str(self.write("slice.json", json.dumps({"schema": "review-kit.slice.v1", "review_id": "r", "title": "t", "prs": [], "logic_files": [], "reading_tour": [], "stats": {}})))
        bad = {
            str(self.write("broken.json", '{"schema": ')): "is not valid JSON",
            str(self.write("list.json", "[1, 2]")): "must be a JSON object",
            str(self.write("latin.json", "{}")): "is not valid JSON",
            str(self.tmp / "missing.json"): "not found",
            str(self.tmp): "not found",
        }
        (self.tmp / "latin.json").write_bytes(b'{"title": "caf\xe9"}')
        for path, reason in bad.items():
            for command in (
                ("probe", path), ("quality", path), ("render", path), ("export", path), ("security", "--slice", path), ("investigate", "--slice", path),
                ("spec", "--slice", path), ("spec", "--slice", good, "--investigation", path), ("pack", "--slice", path), ("pack", "--slice", good, "--probe", path),
                ("action", "--review", path, "--decisions", good), ("action", "--review", good, "--decisions", path), ("profile", "verify-draft", path),
                ("verify", "--slice", good, "--probe", good, "--lens", path), ("verify", "--slice", good, "--probe", good, "--judge", path),
                ("verify", "--slice", good, "--probe", good, "--since-run", path),
            ):
                with self.subTest(command=" ".join(command[:-1]), reason=reason):
                    code, err = self.rk(*command)
                    self.assertEqual((code, reason in err, Path(path).name in err), (2, True, True), err)
                    self.assertEqual(err.count("\n"), 1, err)


class ProfileCommandTests(PipelineTestCase):
    def rk(self, *args):
        """Exit code, stdout and stderr of a command."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(args))
            except SystemExit as stop:  # argparse
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def test_a_wrong_argument_is_refused(self):
        for args in (
            ["profile", "validate", "acme"],
            ["profile", "list", "--jsonn"],
            ["profile", "apply-draft", "draft.json", "--persoanl", "--apply"],
            ["profile", "apply-draft", "draft.json", "--out"],
            ["profile", "verify-draft", "draft.json", "--no-dryrun"],
            ["profile", "verify-draft"],
            ["profile", "metrics", "--feedback", "x", "y"],
            ["profile", "check"],
            ["doctor", "acme"],
        ):
            code, out, err = self.rk(*args)
            self.assertEqual((code, out), (2, ""), args)
            self.assertIn("usage: rk", err, args)

    def test_help_exits_with_zero(self):
        for args in (["profile"], ["profile", "--help"], ["profile", "apply-draft", "--help"], ["doctor", "--help"]):
            code, out, _ = self.rk(*args)
            self.assertEqual(code, 0, args)
            self.assertIn("usage: rk", out, args)

    def test_a_draft_that_cannot_be_read_is_an_error(self):
        self.write("bad.json", "{")
        for command in ("verify-draft", "apply-draft"):
            for name, reason in (("missing.json", "not found"), ("bad.json", "not valid JSON")):
                code, _, err = self.rk("profile", command, str(self.tmp / name))
                self.assertEqual(code, 2)
                self.assertIn(reason, err)

    def test_the_profiles_can_be_listed_shown_and_checked(self):
        self.write_profile("acme", brand={"name": "Acme"}, repos=[{"name": "api"}])
        code, out, _ = self.rk("profile", "list")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"acme +\[user *\] +brand=Acme +repos=api")
        rows = json.loads(self.rk("profile", "list", "--json")[1])
        self.assertEqual([row["repos"] for row in rows if row["id"] == "acme"], [["api"]])
        self.assertEqual(json.loads(self.rk("profile", "show", "--profile", "acme")[1])["id"], "acme")
        self.assertIn("OK: profile=acme", self.rk("profile", "validate", "--profile", "acme")[1])
        self.assertEqual(json.loads(self.rk("profile", "validate", "--profile", "acme", "--json")[1])["ok"], True)

    def test_a_pull_request_selects_its_profile(self):
        self.write_profile("acme", repos=[{"name": "api", "github": "acme/api"}])
        pull = "https://github.com/acme/api/pull/3"
        self.assertEqual(json.loads(self.rk("profile", "show", "--pr", pull)[1])["id"], "acme")

    def test_metrics_and_doctor_report_the_profile(self):
        self.write_profile("acme")
        self.write("state/feedback/acme/metrics.json", "{}")
        self.assertIn("no rule decisions recorded yet", self.rk("profile", "metrics", "--profile", "acme")[1])
        report = json.loads(self.rk("doctor", "--profile", "acme")[1])
        self.assertEqual((report["active_profile"]["id"], report["audit_ledger"]["enabled"]), ("acme", False))


if __name__ == "__main__":
    unittest.main()
