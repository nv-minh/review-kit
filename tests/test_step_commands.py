#!/usr/bin/env python3
"""The commands that run one step of a review: `rk slice`, `rk probe`, `rk quality`, `rk verify` and `rk render`."""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from typing import Any, Dict, Tuple

from pipeline_support import PipelineTestCase, new_file

from core import cli, findings_verifier as fv, rk_common as rk  # noqa: E402  (pipeline_support puts the repo on sys.path)

QUERY = 'def find(db, x):\n    return db.execute(f"SELECT * FROM t WHERE id = {x}")'
LENS = json.loads((rk.KIT_ROOT / "schemas/contracts.md").read_text(encoding="utf-8").partition("```json\n")[2].partition("```")[0] or "{}")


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

    def verify_with(self, *lens: str) -> Tuple[int, str]:
        self.run_ok("probe", "slice.json", "--out", "probe.json")
        return self.rk("verify", "--slice", "slice.json", "--probe", "probe.json", "--lens", *lens, "--out", "review.json")

    def test_verify_reads_all_files_of_a_pattern(self) -> None:
        """The skills write the pattern in quotes, as every other path, so the shell does not replace it."""
        for name, title in (("a", "Nobody checks who asks"), ("b", "The result can be empty")):
            found = {**LENS["findings"][0], "id": "F-01", "file": "svc/find.py", "line": 2, "title": title, "why": title, "rule_id": ""}
            self.write(f"lens-{name}.json", json.dumps({**LENS, "lens": name, "findings": [found]}))
        for files in (["lens-*.json"], ["lens-a.json", "lens-b.json"]):
            code, printed = self.verify_with(*files)
            self.assertEqual((code, printed), (0, f"review board JSON written: {self.tmp / 'review.json'} (verdict=NEEDS_CHANGES, 3 HIGH)\n"), "whoever calls it knows that it is done")
            self.assertLessEqual({"Nobody checks who asks", "The result can be empty"}, {f["title"] for f in self.result("review.json")["findings"]}, files)
        code, printed = self.verify_with("lens-x*.json")
        self.assertEqual(code, 2)
        self.assertIn("lens-x*.json", printed)

    def test_the_lens_file_of_the_documentation_is_complete(self) -> None:
        self.write("b.diff", new_file("internal/order/refund.go", "package order\n\nfunc Refund(o Order, amount int64) error {\n\treturn pay.Refund(o.ID, amount)\n}"))
        self.run_ok("slice", "--local-diff", "b.diff", "--repo", "acme/orders", "--pr-number", "7", "--profile", "acme", "--out", "slice.json")
        (pr,) = self.result("slice.json")["prs"]
        self.assertEqual((pr["owner"], pr["repo"], pr["id"], pr["url"]), ("acme", "orders", "orders#7", "https://github.com/acme/orders/pull/7"))
        self.write("lens-audit.json", json.dumps(LENS))
        code, printed = self.verify_with("lens-audit.json")
        self.assertEqual(code, 0, printed)
        self.assertNotIn("warning", printed)
        (shown,) = self.result("review.json")["findings"]
        written = LENS["findings"][0]
        self.assertEqual({key: shown.get(key) for key in written}, {**written, "id": shown["id"]})

    def test_the_skills_name_the_fields_that_a_finding_needs(self) -> None:
        for name in ("audit", "biz", "impact", "quality", "sec"):
            output = (rk.KIT_ROOT / f"skills/rk-{name}/SKILL.md").read_text(encoding="utf-8").partition("## Output")[2]
            self.assertEqual([field for field in rk.FINDING_TEXTS if f"`{field}`" not in output], [], name)

    def test_the_skills_name_the_kinds_of_a_comment(self) -> None:
        """For another word, such as `issue`, `rk verify` refuses the whole file."""
        words = "`comment_kind: " + "|".join(f'"{kind}"' for kind in rk.COMMENT_KINDS) + "`"
        for name in ("audit", "quality", "sec"):
            self.assertIn(words, (rk.KIT_ROOT / f"skills/rk-{name}/SKILL.md").read_text(encoding="utf-8"), name)

    def test_the_skills_show_the_answers_that_verify_requires(self) -> None:
        for name, (answer, _) in fv.REQUIRED_ANSWERS.items():
            output = (rk.KIT_ROOT / f"skills/rk-{name}/SKILL.md").read_text(encoding="utf-8").partition("## Output")[2]
            rows = json.loads(output.partition("```json\n")[2].partition("```")[0])[answer]
            self.assertEqual([row["status"] for row in rows], ["DRIFT", "UNVERIFIABLE"], name)
            self.assertEqual([bool(row["finding_ids"]) for row in rows], [True, False], "what is wrong needs a finding")
            self.assertEqual(rows[0].keys(), rows[1].keys())
            self.assertEqual(rk.validate_lens_output({"schema": "review-kit.lens.v1", "lens": name, answer: rows}), [])

    def test_verify_refuses_a_previous_review_that_does_not_exist(self) -> None:
        self.run_ok("probe", "slice.json", "--out", "probe.json")
        code, printed = self.rk("verify", "--slice", "slice.json", "--probe", "probe.json", "--since-run", "typo.json", "--out", "r.json")
        self.assertEqual(code, 2, printed)
        self.assertIn("typo.json", printed)


if __name__ == "__main__":
    unittest.main()
