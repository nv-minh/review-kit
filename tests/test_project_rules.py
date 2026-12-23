#!/usr/bin/env python3
"""The rules that a project writes itself: `custom_rules` in its profile, and Python probes in `custom_probes`."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from typing import Any, List, Tuple

from pipeline_support import PipelineTestCase, new_file

from core import cli  # noqa: E402  (pipeline_support puts the repo on sys.path)

RULE = {"id": "ACME-NO-PRINT", "severity": "HIGH", "title": "Use the logger", "pattern": r"\bprint\("}
FINDING = 'ctx.add_finding(severity="HIGH", pass_name="Own", rule_id="ACME-OWN", repo="repo", filename="svc/find.py", line=2, title="Own rule", why="w", action="a")'


class ProjectRulesTestCase(PipelineTestCase):
    def rk(self, *args: str) -> Tuple[int, str]:
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            code = cli.main(list(args))
        return code, printed.getvalue()

    def review(self, code: int = 0, **profile: Any) -> str:
        """Review a file with a `print` on line 2 under the profile. Returns what `rk` printed."""
        self.write_profile("acme", **profile)
        diff = self.write("a.diff", new_file("svc/find.py", "def find(x):\n    print(x)\n    return x"))
        got, printed = self.rk("prepare", "--local-diff", str(diff), "--profile", "acme", "--ci", "--out-dir", str(self.tmp / "run"))
        self.assertEqual(got, code, printed)
        return printed

    def findings(self) -> List[Tuple[str, str]]:
        board = json.loads((self.tmp / "run/review.json").read_text(encoding="utf-8"))
        return [(f["rule_id"], f["severity"]) for f in board["findings"]]


class CustomRuleTests(ProjectRulesTestCase):
    def test_a_confidence_can_be_written_as_a_fraction(self) -> None:
        for confidence in (0.9, 90, None):
            self.review(custom_rules=[{**RULE, "confidence": confidence}])
            self.assertEqual(self.findings(), [("ACME-NO-PRINT", "HIGH")], confidence)

    def test_a_value_that_does_not_exist_is_refused(self) -> None:
        for field, value in (("severity", "Major"), ("evidence_tier", "high"), ("confidence", "high"), ("confidence", 900), ("track", "qualty")):
            printed = self.review(2, custom_rules=[{**RULE, field: value}])
            self.assertIn(f"custom_rules[0].{field}={value!r}", printed)
        self.review(custom_rules=[{**RULE, "severity": "high"}])
        self.assertEqual(self.findings(), [("ACME-NO-PRINT", "HIGH")])


class CustomProbeTests(ProjectRulesTestCase):
    def probe(self, body: str, code: int = 0) -> str:
        self.write("profiles/acme/probes.py", f"def run_project_probes(ctx):\n    {body}\n")
        return self.review(code, custom_probes=["probes.py"])

    def test_a_probe_reports_its_findings(self) -> None:
        self.probe(FINDING.replace('line=2', 'line=2, confidence=0.9'))
        self.assertEqual(self.findings(), [("ACME-OWN", "HIGH")])

    def test_a_probe_can_let_the_judge_disprove_its_finding(self) -> None:
        for argument, marked in (("", None), (", custom_rule=True", True)):
            self.probe(FINDING.replace("line=2", "line=2" + argument))
            (found,) = json.loads((self.tmp / "run/probe.json").read_text(encoding="utf-8"))["findings"]
            self.assertEqual(found.get("custom_rule"), marked)

    def test_an_error_in_a_probe_names_its_file_and_line(self) -> None:
        for body, reason in (
            ("ctx.slice_data['nothing']", "KeyError: 'nothing'"),
            ("return (", "SyntaxError"),
            (FINDING.replace("HIGH", "Major"), "unknown severity 'Major'"),
        ):
            printed = self.probe(body, 2)
            self.assertRegex(printed, r"error: custom probe \S+/profiles/acme/probes\.py:2 failed: ")
            self.assertIn(reason, printed)
            self.assertNotIn("bug in review-kit", printed)

    def test_a_probe_that_cannot_run_is_an_error(self) -> None:
        self.assertIn("probes.py", self.review(2, custom_probes=["probes.py"]))
        self.write("profiles/acme/probes.py", "def run_probes(ctx):\n    pass\n")
        self.assertIn("run_project_probes", self.review(2, custom_probes=["probes.py"]))
        self.write("profiles/acme/probes.py", "def run_project_quality_probes(ctx):\n    pass\n")
        self.review(custom_probes=["probes.py"])


if __name__ == "__main__":
    unittest.main()
