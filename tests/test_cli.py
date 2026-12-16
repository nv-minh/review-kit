#!/usr/bin/env python3
"""Tests for `core.cli` exit-code contract and `rk prepare` warning visibility."""

from __future__ import annotations

import contextlib
import io
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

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


if __name__ == "__main__":
    unittest.main()
