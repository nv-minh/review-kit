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

    def test_metrics_name_false_discovery_rate_honestly(self):
        rules = eval_runner.rk.load_rules(profile="default")
        report = eval_runner.run_eval_suite(self.cases, rules)
        m = report["metrics"]
        self.assertIn("false_discovery_rate", m)
        self.assertNotIn("fpr", m)
        self.assertAlmostEqual(m["false_discovery_rate"], round(1 - m["precision"], 4), places=4)


if __name__ == "__main__":
    unittest.main()
