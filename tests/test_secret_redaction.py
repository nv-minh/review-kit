#!/usr/bin/env python3
"""A credential the scanner can recognise must never be written out again: not to the ledger, not in a snippet."""

from __future__ import annotations

import json
import unittest

import security_test_support as sup
from core import audit_logger, findings_verifier, regex_guard, rk_common as rk, secret_patterns
from packs.stacks import ProbeContext
from packs.stacks import sql

# Shaped like real tokens, assembled at runtime so scanners do not flag this file.
BODY = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0"
SAMPLES = {
    "AWS Access Key ID": [sup.AWS_KEY, "ASIA" + "Q3EGNYZ7WKL2PRT5"],
    "GitHub Token": [f"gh{kind}_{BODY[:36]}" for kind in "pousr"] + ["github_pat_" + BODY[:30]],
    "GitLab Token": ["glpat-" + BODY[:20]],
    "Slack Token": ["xoxb-" + "123456789012-abcdefABCDEF"],
    "Stripe Live Secret Key": [sup.STRIPE_KEY, "rk_" + "live_" + BODY[:24]],
    "Google API Key": ["AIza" + BODY[:35]],
    "OpenAI Project Key": ["sk-proj-" + BODY[:32]],
    "Anthropic API Key": ["sk-ant-" + "api03-" + BODY[:32]],
    "SendGrid API Key": ["SG." + BODY[:22] + "." + (BODY * 2)[:43]],
    "npm Access Token": [sup.NPM_TOKEN],
    "PyPI API Token": ["pypi-" + BODY[:40]],
    "Private Key PEM Block": ["-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"],
}


class LedgerRedactionTests(unittest.TestCase):
    def test_every_token_shape_the_scanner_knows_has_a_sample_here(self) -> None:
        self.assertEqual({label for label, _ in secret_patterns.SECRET_PATTERNS}, set(SAMPLES))

    def test_every_token_shape_is_scrubbed_from_the_ledger(self) -> None:
        for label, tokens in SAMPLES.items():
            for token in tokens:
                with self.subTest(label=label, token=token[:8]):
                    out = audit_logger.redact_sensitive_text(f"rotate {token} now", max_len=400)
                    self.assertNotIn(token.split("\n")[1] if "\n" in token else token[-12:], out)
                    self.assertTrue(out.startswith("rotate ") and out.endswith(" now"), out)

    def test_connection_string_passwords_and_bearer_tokens_are_scrubbed(self) -> None:
        out = audit_logger.redact_sensitive_text("postgres://svc:" + "Pr0dSecret99x" + "@db.acme.io/x and Bearer " + BODY, max_len=400)
        self.assertNotIn("Pr0dSecret99x", out)
        self.assertNotIn(BODY, out)
        self.assertIn("db.acme.io", out)

    def test_ordinary_text_is_untouched(self) -> None:
        for text in ("fix: npm_config lookup in sk-ant parser", "PROJ-12 add glpat docs", "Bearer auth is required"):
            self.assertEqual(audit_logger.redact_sensitive_text(text), text)


class SnippetRedactionTests(unittest.TestCase):
    def test_a_finding_next_to_a_token_does_not_republish_it(self) -> None:
        lines = [f'TOKEN = "{sup.GH_TOKEN}"', "def find(c, name):", "    c.execute(f\"SELECT id FROM users WHERE name = '{name}'\")"]
        ctx = ProbeContext(slice_data=sup.make_slice({"svc/db.py": lines}), profile=sup.RULES, enable_local_repo_grep=False)
        sql.run_impact_probes(ctx)
        self.assertEqual([f["rule_id"] for f in ctx.findings], ["REV-SQL-INJECTION"])
        self.assertIn("TOKEN", ctx.findings[0]["snippet"])
        self.assertNotIn(sup.GH_TOKEN, ctx.findings[0]["snippet"])

    def test_a_long_line_is_cut_without_leaving_half_a_token(self) -> None:
        for start in range(regex_guard.MAX_LINE_LEN - 41, regex_guard.MAX_LINE_LEN + 1, 8):
            with self.subTest(token_starts_at=start):
                line = "+" + "x" * (start - 2) + " " + sup.GH_TOKEN + " " + "y" * 9000
                snippet = rk.slice_hunk_snippet({"raw_lines": ["@@ -1 +1 @@", line], "new_start": 1, "old_start": 1}, 1)
                self.assertNotIn(sup.GH_TOKEN[:10], snippet)
                self.assertLessEqual(max(map(len, snippet.split("\n"))), regex_guard.MAX_LINE_LEN)

    def test_a_model_finding_that_quotes_a_token_does_not_republish_it(self) -> None:
        line = f'TOKEN = "{sup.GH_TOKEN}"'
        review = findings_verifier.verify_and_assemble(
            slice_data=sup.make_slice({"svc/auth.py": ["import os", line]}),
            probe_data={"schema": "review-kit.probe.v1", "findings": []},
            rules=sup.RULES,
            lens_outputs=[
                {
                    "lens": "audit",
                    "findings": [
                        {
                            "id": "A-1", "severity": "HIGH", "pass_name": "audit", "repo": "api", "file": "svc/auth.py", "line": 2, "evidence_tier": "T3",
                            "title": "Hard-coded token", "why": f"{sup.GH_TOKEN} is committed", "action": "Rotate it",
                            "draft_comment": f"Please rotate {sup.GH_TOKEN}", "snippet": f"+{line}", "confidence": 90,
                        }
                    ],
                }
            ],
        )
        self.assertNotIn(sup.GH_TOKEN, json.dumps(review["findings"]))
        found = review["findings"][0]
        self.assertIn("ghp_***", found["draft_comment"])
        self.assertNotIn("did not match the diff", found.get("challenge_note", ""))


if __name__ == "__main__":
    unittest.main()
