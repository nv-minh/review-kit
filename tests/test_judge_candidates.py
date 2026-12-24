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

    def test_a_field_of_the_lens_does_not_replace_the_name(self) -> None:
        """A verdict has to use that name, and two lenses can write the same `finding_id`."""
        found = self.candidates(audit=[{**finding("A-01", "HIGH"), "finding_id": "F-01"}], biz=[{**finding("B-01", "HIGH"), "finding_id": "F-01"}])
        self.assertEqual(sorted(f["finding_id"] for f in found["candidates"]), ["rk-audit:A-01", "rk-biz:B-01"])

    def test_the_judge_gets_what_is_severe_and_the_names_of_the_rest(self) -> None:
        found = self.candidates(
            probe=[finding("F-01", "high")], audit=[finding("F-01", "CRITICAL", rule_id="AUD-1"), finding("F-02", "MEDIUM")], sec=[finding("S-01", "MEDIUM", "SECURITY"), finding("S-02", "LOW", "SECURITY")],
        )
        self.assertEqual([f["finding_id"] for f in found["candidates"]], ["rk-audit:F-01", "probe.json:F-01", "rk-sec:S-01"], "the most severe first")
        self.assertEqual(found["others"], ["rk-audit:F-02 MEDIUM acme/shop svc/mail.go:7 Title of F-02", "rk-sec:S-02 LOW acme/shop svc/mail.go:7 Title of S-02"])
        first = found["candidates"][0]
        self.assertEqual((first["rule_id"], first["why"], first["severity"]), ("AUD-1", "Why F-01", "CRITICAL"))
        self.assertFalse({"draft_comment", "action", "pass_name"} & first.keys(), "they say nothing about whether it is true")
        self.assertIn("3 findings for the judge, and 2 others", self.printed)

    def test_the_judge_sees_the_severity_that_the_board_gives(self) -> None:
        self.write("run/lens-biz.json", json.dumps({"schema": "review-kit.lens.v1", "lens": "biz", "findings": [finding("B-01", "LOW", "BIZ")], "data_sources": [{"source": "all.csv", "status": "DRIFT", "finding_ids": ["B-01"]}]}))
        (first,) = self.candidates(tier="deep")["candidates"]
        self.assertEqual((first["finding_id"], first["severity"], first["challenge_note"]), ("rk-biz:B-01", "MEDIUM", fv.ANOTHER_SOURCE_NOTE))

    def test_what_a_lens_says_about_a_finding_is_not_lost(self) -> None:
        """The judge is told to check the attack, the document that is cited and the rule of the profile. It cannot, when nobody shows them."""
        said = {"exploit_scenario": "Anybody reads the orders of others.", "cwe": "CWE-639", "spec_refs": ["confluence:900#L24"], "custom_rule": True, "pinned": False, "not_known_yet": "x"}
        found = self.candidates(sec=[finding("S-01", "HIGH", "SECURITY", pr_id="shop#2", owasp="", req_ids=[], **said), finding("S-02", "LOW", "SECURITY", pr_id="shop#2")])
        (first,) = found["candidates"]
        self.assertEqual({key: first.get(key) for key in said}, said)
        self.assertEqual((first["pr_id"], found["others"]), ("shop#2", ["rk-sec:S-02 LOW shop#2 svc/mail.go:7 Title of S-02"]), "two pull requests can change the same file")
        self.assertFalse({"owasp", "req_ids", "id", "origin", "source"} & first.keys(), "empty, or told by the name")

    def test_on_the_deep_tier_a_medium_finding_is_severe_too(self) -> None:
        found = self.candidates(tier="deep", biz=[finding("B-01", "MEDIUM", "BIZ", req_ids=["AC1"]), finding("B-02", "LOW", "BIZ")])
        self.assertEqual([(f["finding_id"], f["req_ids"]) for f in found["candidates"]], [("rk-biz:B-01", ["AC1"])])

    def test_every_name_is_one_that_a_verdict_can_use(self) -> None:
        lenses = {name: [finding("F-01", "HIGH")] for name in ("audit", "quality", "sec")}
        found = self.candidates(probe=[finding("F-01", "HIGH")], **lenses)
        everything = fv.all_candidates({"findings": [finding("F-01", "HIGH")]}, None, None, [{"lens": name, "findings": f} for name, f in lenses.items()])
        judged = fv._match_judge_verdicts(everything, {"verdicts": [{"finding_id": f["finding_id"], "decision": "KEEP"} for f in found["candidates"]]})
        self.assertEqual((len(judged.verdicts), judged.warnings), (4, []))

    def test_a_file_that_rk_verify_refuses_does_not_reach_the_judge(self) -> None:
        """The work of the judge would be for nothing."""
        good = {"schema": "review-kit.lens.v1", "lens": "biz", "findings": [finding("B-01", "HIGH", "BIZ")]}
        empty = self.write("run/slice.json", "{}")
        for part, broken in (("data_sources", 5), ("findings", 5), ("findings", ["text"]), ("findings", [{**good["findings"][0], "severity": "Bad"}]), ("schema", "other")):
            with self.subTest(part, broken=str(broken)[:20]):
                lens, said = self.write("run/lens-biz.json", json.dumps({**good, part: broken})), []
                for command in (["candidates", str(lens.parent)], ["verify", "--slice", str(empty), "--probe", str(empty), "--lens", str(lens)]):
                    printed = io.StringIO()
                    with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(printed):
                        self.assertEqual(cli.main(command), 2, printed.getvalue())
                    said.append(printed.getvalue())
                self.assertRegex(said[1], rf"^error: invalid lens output \(.*lens-biz\.json\): .*{part}")
                self.assertEqual(said[0], said[1])

    def test_without_a_severe_finding_nobody_starts_the_judge(self) -> None:
        self.assertEqual(self.candidates(quality=[finding("Q-01", "MEDIUM", "QUALITY")])["candidates"], [])
        self.assertIn("No finding needs the judge", self.printed)


if __name__ == "__main__":
    unittest.main()
