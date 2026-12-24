#!/usr/bin/env python3
"""`rk candidates`: what the judge has to check, without the tables of the lenses."""

from __future__ import annotations

import contextlib
import io
import json
from typing import Any, Dict, List

import unittest

from pipeline_support import PipelineTestCase

from core import cli, findings_verifier as fv  # noqa: E402  (pipeline_support puts the repo on sys.path)


def finding(fid: str, severity: str, category: str = "CORRECTNESS", **more: Any) -> Dict[str, Any]:
    texts = {"title": f"Title of {fid}", "why": f"Why {fid}", "action": "Fix it", "draft_comment": "Could you fix it?", "pass_name": "x", "evidence_tier": "T3"}
    return {"id": fid, "severity": severity, "category": category, "repo": "acme/shop", "file": "svc/mail.go", "line": 7, **texts, **more}


class CandidateTests(PipelineTestCase):
    def candidates(self, *, tier: str = "standard", probe: List[Dict[str, Any]] = [], **lenses: List[Dict[str, Any]]) -> Dict[str, Any]:  # noqa: B006
        files = {"llm-pack": {"routing": {"tier": tier}}, "probe": {"findings": probe}}
        files.update({f"lens-{name}": {"schema": "review-kit.lens.v1", "lens": name, "findings": found, "spec_coverage": [{"req_id": "AC1"}]} for name, found in lenses.items()})
        for name, data in files.items():
            self.write(f"run/{name}.json", json.dumps(data))
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
            self.assertEqual(cli.main(["candidates", str(self.tmp / "run")]), 0, printed.getvalue())
        self.printed = printed.getvalue().strip()
        return json.loads((self.tmp / "run/judge-candidates.json").read_text(encoding="utf-8"))

    def test_the_judge_gets_what_is_severe_and_the_names_of_the_rest(self) -> None:
        found = self.candidates(
            probe=[finding("F-01", "HIGH")], audit=[finding("F-01", "critical", rule_id="AUD-1"), finding("F-02", "MEDIUM")], sec=[finding("S-01", "MEDIUM", "SECURITY"), finding("S-02", "LOW", "SECURITY")],
        )
        self.assertEqual([f["finding_id"] for f in found["candidates"]], ["rk-audit:F-01", "probe.json:F-01", "rk-sec:S-01"], "the most severe first")
        self.assertEqual(found["others"], ["rk-audit:F-02 MEDIUM svc/mail.go:7 Title of F-02", "rk-sec:S-02 LOW svc/mail.go:7 Title of S-02"])
        first = found["candidates"][0]
        self.assertEqual((first["rule_id"], first["why"], first["severity"]), ("AUD-1", "Why F-01", "CRITICAL"))
        self.assertFalse({"draft_comment", "action", "pass_name"} & first.keys(), "they say nothing about whether it is true")
        self.assertIn("3 findings for the judge, and 2 others", self.printed)

    def test_on_the_deep_tier_a_medium_finding_is_severe_too(self) -> None:
        found = self.candidates(tier="deep", biz=[finding("B-01", "MEDIUM", "BIZ", req_ids=["AC1"]), finding("B-02", "LOW", "BIZ")])
        self.assertEqual([(f["finding_id"], f["req_ids"]) for f in found["candidates"]], [("rk-biz:B-01", ["AC1"])])

    def test_every_name_is_one_that_a_verdict_can_use(self) -> None:
        lenses = {name: [finding("F-01", "HIGH")] for name in ("audit", "quality", "sec")}
        found = self.candidates(probe=[finding("F-01", "HIGH")], **lenses)
        everything = fv.all_candidates({"findings": [finding("F-01", "HIGH")]}, None, None, [{"lens": name, "findings": f} for name, f in lenses.items()])
        judged = fv._match_judge_verdicts(everything, {"verdicts": [{"finding_id": f["finding_id"], "decision": "KEEP"} for f in found["candidates"]]})
        self.assertEqual((len(judged.verdicts), judged.warnings), (4, []))

    def test_without_a_severe_finding_nobody_starts_the_judge(self) -> None:
        self.assertEqual(self.candidates(quality=[finding("Q-01", "MEDIUM", "QUALITY")])["candidates"], [])
        self.assertIn("No finding needs the judge", self.printed)


if __name__ == "__main__":
    unittest.main()
