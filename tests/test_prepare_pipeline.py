#!/usr/bin/env python3
"""End-to-end tests for `rk prepare`: what the user passes in must reach `llm-pack.json` and the CI gate."""

from __future__ import annotations

import unittest

from pipeline_support import FakeGitHub, PipelineTestCase, new_file

PAYMENTS_SPEC = "# Payments\n\n## Acceptance Criteria\n\n- The system must reject any payment above 500 USD.\n"
PAY_PATCH = "@@ -0,0 +1,2 @@\n+def pay(amount):\n+    return amount"


class SpecReachesThePackTests(PipelineTestCase):
    def assert_spec_in_pack(self) -> None:
        statements = [r["statement"] for r in self.artifact("spec-contract.json")["requirements"]]
        self.assertEqual(len(statements), 1, statements)
        self.assertIn("reject any payment above 500 USD", statements[0])
        self.assertIn("rk-biz", self.artifact("llm-pack.json")["routing"]["active_lenses"])

    def test_doc_passed_on_the_command_line(self) -> None:
        diff = self.write("a.diff", new_file("svc/pay.py", "def pay(amount):\n    return amount"))
        _, code = self.prepare(local_diff=diff, docs=[self.write("spec.md", PAYMENTS_SPEC)])
        self.assertEqual(code, 0)
        self.assert_spec_in_pack()

    def test_github_issue_linked_from_the_pr_body(self) -> None:
        gh = FakeGitHub()
        gh.add_issue("acme/shop", 70, "Payment limit", PAYMENTS_SPEC)
        url = gh.add_pr("acme/shop", 5, [{"filename": "svc/pay.py", "patch": PAY_PATCH}], body="Fixes #70")
        with gh.installed():
            _, code = self.prepare(prs=[url])
        self.assertEqual(code, 0)
        self.assert_spec_in_pack()


if __name__ == "__main__":
    unittest.main()
