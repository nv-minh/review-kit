#!/usr/bin/env python3
"""The rules that a project writes itself: `custom_rules` in its profile, and Python probes in `custom_probes`."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from typing import Any, Dict, List, Tuple

from pipeline_support import PipelineTestCase, new_file

from core import cli  # noqa: E402  (pipeline_support puts the repo on sys.path)

RULE = {"id": "ACME-NO-PRINT", "severity": "HIGH", "title": "Use the logger", "pattern": r"\bprint\("}
OWN_FINDING = {"severity": "HIGH", "pass_name": "Own", "rule_id": "ACME-OWN", "repo": "repo", "filename": "svc/find.py", "line": 2, "title": "Own rule", "why": "w", "action": "a"}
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

    def test_a_finding_that_the_judge_disproved_does_not_count(self) -> None:
        self.probe(FINDING.replace("HIGH", "CRITICAL"))
        (found,) = self.reported()
        reason = "The caller already checks this."
        verdict = {"finding_id": found["id"], "lens": "probe.json", "decision": "DROP", "challenge_note": reason}
        judged = self.write("run/judge.json", json.dumps({"schema": "review-kit.judge.v1", "verdicts": [verdict]}))
        files = [arg for name in ("slice", "probe", "quality") for arg in (f"--{name}", str(self.tmp / f"run/{name}.json"))]
        board_file = self.tmp / "run/judged.json"
        code, printed = self.rk("verify", *files, "--judge", str(judged), "--profile", "acme", "--out", str(board_file))
        self.assertEqual(code, 0, printed)
        board = json.loads(board_file.read_text(encoding="utf-8"))
        card = next(f for f in board["findings"] if f["rule_id"] == "ACME-OWN")
        self.assertEqual((card.get("disproved"), card["severity"], card["challenge_note"]), (True, "CRITICAL", reason))
        self.assertEqual((board["verdict"]["highest_severity"], board["summary"]["disproved_count"]), ("CLEAN", 1))

    def test_which_findings_of_a_probe_the_judge_may_disprove(self) -> None:
        """Not when it seems to be about security or business. A path does not make it so, and a `category` from the template does not hide it."""
        for more, marked in (
            ({}, True),
            ({"category": "IMPACT"}, True),
            ({"why": "`internal/auth/session.go` changed, but internal/auth/session_stub.go did not."}, True),
            ({"why": "The stub in internal/auth/session_stub.go."}, True),
            ({"why": "Every route calls middleware/auth.RequireUser first."}, None),
            ({"title": "Missing call of security/session.Verify"}, None),
            ({"why": "A caller without authn/authz can read it."}, None),
            ({"title": "Check the permission first"}, None),
            ({"title": "Check the permission first", "category": "CORRECTNESS"}, None),
            ({"pass_name": "Business rules"}, None),
            ({"cwe": "CWE-862"}, None),
            ({"cwe": "CWE-862", "category": "CORRECTNESS"}, None),
            ({"owasp": "A01:2021", "category": "QUALITY"}, None),
            ({"custom_rule": False}, None),
            ({"title": "Close the session", "custom_rule": True}, True),
        ):
            with self.subTest(more):
                self.probe(f"ctx.add_finding(**{ {**OWN_FINDING, **more} !r})")
                (found,) = self.reported()
                self.assertEqual(found.get("custom_rule"), marked)

    def reported(self) -> List[Dict[str, Any]]:
        return json.loads((self.tmp / "run/probe.json").read_text(encoding="utf-8"))["findings"]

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
