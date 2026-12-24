#!/usr/bin/env python3
"""Tests for `core.eval_runner` strict gating and metric naming."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import eval_runner  # noqa: E402

CORE_CASES = KIT_ROOT / "evals" / "core-cases"


def _run(argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = eval_runner.main(argv)
    return code, out.getvalue()


class StrictGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rk-eval-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.cases = Path(self.tmp) / "cases"
        self.cases.mkdir()
        for name in sorted(os.listdir(CORE_CASES))[:6]:
            shutil.copy(CORE_CASES / name, self.cases / name)

    def test_strict_passes_when_all_cases_pass(self):
        code, _ = _run(["--cases", str(self.cases), "--profile", "default", "--strict"])
        self.assertEqual(code, 0)

    def test_strict_fails_when_a_single_case_fails_even_if_aggregate_is_high(self):
        first = sorted(self.cases.glob("*.json"))[0]
        data = json.loads(first.read_text(encoding="utf-8"))
        data["expected_rules"] = list(data["expected_rules"]) + ["NOPE-NEVER-EMITTED"]
        first.write_text(json.dumps(data), encoding="utf-8")
        code, out = _run(["--cases", str(self.cases), "--profile", "default", "--strict"])
        self.assertIn("[FAIL]", out)
        self.assertEqual(code, 1, "strict mode must fail when any case fails")

    def test_non_strict_still_exits_zero_on_failing_case(self):
        first = sorted(self.cases.glob("*.json"))[0]
        data = json.loads(first.read_text(encoding="utf-8"))
        data["expected_rules"] = list(data["expected_rules"]) + ["NOPE-NEVER-EMITTED"]
        first.write_text(json.dumps(data), encoding="utf-8")
        code, _ = _run(["--cases", str(self.cases), "--profile", "default"])
        self.assertEqual(code, 0)

    def test_another_verdict_comes_with_its_reason(self):
        """A new version can ask more of a review. Without the reason, nobody knows whether the kit or the case is wrong."""
        name = "case-03-clean-polyglot-fp-gauntlet.json"
        case = json.loads((KIT_ROOT / "evals" / "core-cases" / name).read_text(encoding="utf-8"))
        case["prs"][0]["meta"]["title"] = "feat: SHOP-1 refund list"
        case["spec_markdown"] = "# Refund list\n\n- Meeting notes\n"
        (self.cases / name).write_text(json.dumps(case), encoding="utf-8")
        result = eval_runner.evaluate_case(self.cases / name, eval_runner.rk.load_rules(profile="default"))
        self.assertEqual(len(result["extra_errors"]), 1)
        self.assertRegex(result["extra_errors"][0], r"^verdict mismatch: got APPROVE_WITH_NOTES \(.*1 tài liệu được liên kết chưa đọc được\), expected LOOKS_GOOD$")

    def test_metrics_name_false_discovery_rate_honestly(self):
        rules = eval_runner.rk.load_rules(profile="default")
        report = eval_runner.run_eval_suite(self.cases, rules)
        m = report["metrics"]
        self.assertIn("false_discovery_rate", m)
        self.assertNotIn("fpr", m)
        self.assertAlmostEqual(m["false_discovery_rate"], round(1 - m["precision"], 4), places=4)


def _shift_lines(findings):
    return [dict(f, line=int(f["line"]) + 1) for f in findings]


def _raise_severity(findings):
    return [dict(f, severity="LOW" if f["severity"] != "LOW" else "HIGH") for f in findings]


def _report_twice(findings):
    return [dict(f, id=f"{f['id']}-{n}", title=f"{f['title']} {n}", line=int(f["line"]) + n) for f in findings for n in (0, 1)]


class GoldenFindingsTests(unittest.TestCase):
    """The golden cases must notice a finding that is right about the rule but wrong about everything else."""

    CASE = CORE_CASES / "case-09-security-secrets-and-sqli.json"

    def _evaluate(self, mutate=None):
        rules = eval_runner.rk.load_rules(profile="default")
        real = eval_runner.findings_verifier.verify_and_assemble

        def patched(**kwargs):
            board = real(**kwargs)
            if mutate is not None:
                board["findings"] = mutate(board["findings"])
            return board

        with mock.patch.object(eval_runner.findings_verifier, "verify_and_assemble", patched):
            return eval_runner.evaluate_case(self.CASE, rules)

    def test_unchanged_findings_pass(self):
        self.assertTrue(eval_runner.case_passed(self._evaluate()))

    def test_wrong_line_severity_or_count_fails(self):
        for mutate in (_shift_lines, _raise_severity, _report_twice):
            with self.subTest(mutation=mutate.__name__):
                self.assertFalse(eval_runner.case_passed(self._evaluate(mutate)))

    def test_every_shipped_case_pins_its_findings(self):
        cases = sorted((KIT_ROOT / "evals").glob("*/*.json"))
        self.assertGreaterEqual(len(cases), 21)
        missing = [p.name for p in cases if "expected_findings" not in json.loads(p.read_text(encoding="utf-8"))]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
