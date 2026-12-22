#!/usr/bin/env python3
"""The commands that run one step of a review: `rk slice`, `rk probe`, `rk quality`, `rk verify` and `rk render`."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from typing import Any, Dict, Tuple

from pipeline_support import PipelineTestCase, new_file

from core import cli  # noqa: E402  (pipeline_support puts the repo on sys.path)

QUERY = 'def find(db, x):\n    return db.execute(f"SELECT * FROM t WHERE id = {x}")'


class StepCommandTests(PipelineTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.write_profile("acme", brand={"name": "Acme", "short": "AC", "ui_lang": "en"})
        self.write("a.diff", new_file("svc/find.py", QUERY))
        self.run_ok("slice", "--local-diff", "a.diff", "--profile", "acme", "--out", "slice.json")

    def rk(self, *args: str) -> Tuple[int, str]:
        """Run a command; files are in the temp folder. Returns the exit code and what it printed."""
        printed = io.StringIO()
        argv = [str(self.tmp / arg) if "." in arg else arg for arg in args]
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            code = cli.main(argv)
        return code, printed.getvalue()

    def run_ok(self, *args: str) -> str:
        code, printed = self.rk(*args)
        self.assertEqual(code, 0, printed)
        return printed

    def result(self, name: str) -> Dict[str, Any]:
        return json.loads((self.tmp / name).read_text(encoding="utf-8"))

    def test_each_step_keeps_the_profile_of_the_slice(self) -> None:
        self.run_ok("probe", "slice.json", "--out", "probe.json")
        self.run_ok("quality", "slice.json", "--out", "quality.json")
        self.assertEqual([self.result(name)["profile_id"] for name in ("slice.json", "probe.json", "quality.json")], ["acme"] * 3)

    def test_without_out_the_result_is_printed(self) -> None:
        for command in ("probe", "quality"):
            self.assertEqual(json.loads(self.run_ok(command, "slice.json"))["profile_id"], "acme")

    def test_probe_can_write_a_board_that_renders(self) -> None:
        printed = self.run_ok("probe", "slice.json", "--emit-review", "review.json")
        self.assertIn("verdict=APPROVE_WITH_NOTES", printed)
        board = self.result("review.json")
        self.assertEqual([f["rule_id"] for f in board["findings"]], ["REV-SQL-INJECTION"])
        self.assertIn("1 HIGH", board["verdict"]["headline"])
        self.run_ok("render", "review.json", "--out", "review.html")
        self.assertIn("REV-SQL-INJECTION", (self.tmp / "review.html").read_text(encoding="utf-8"))

    def test_a_file_that_is_not_a_slice_is_refused(self) -> None:
        self.write("other.json", '{"schema": "review-kit.board.v1"}')
        for command in ("probe", "quality"):
            for name, reason in (("other.json", "unexpected slice schema"), ("missing.json", "not found")):
                code, printed = self.rk(command, name)
                self.assertEqual(code, 2)
                self.assertIn(reason, printed)

    def test_verify_refuses_a_previous_review_that_does_not_exist(self) -> None:
        self.run_ok("probe", "slice.json", "--out", "probe.json")
        code, printed = self.rk("verify", "--slice", "slice.json", "--probe", "probe.json", "--since-run", "typo.json", "--out", "r.json")
        self.assertEqual(code, 2, printed)
        self.assertIn("typo.json", printed)


if __name__ == "__main__":
    unittest.main()
