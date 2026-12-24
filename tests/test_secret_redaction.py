#!/usr/bin/env python3
"""A credential the scanner can recognise must never be written out again: not to the ledger, not in a snippet."""

from __future__ import annotations

import json
import unittest

import security_test_support as sup
from core import audit_logger, findings_verifier, regex_guard, render_board, rk_common as rk, secret_patterns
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
    "Private Key PEM Block": ["-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow" + BODY + "\n-----END RSA PRIVATE KEY-----"],
}


class LedgerRedactionTests(unittest.TestCase):
    def test_every_token_shape_the_scanner_knows_has_a_sample_here(self) -> None:
        self.assertEqual({label for label, _ in secret_patterns.SECRET_PATTERNS}, set(SAMPLES))

    def test_a_rule_about_passwords_is_no_password(self) -> None:
        """Documents say this about passwords, and a lens has to read it. A password has at least eight signs in a row that one can type."""
        for rule in (
            "password: 8〜64文字（英大文字A-Z、数字0-9必須）", "- Password：最低8文字、A-Z・0-9必須", "password: 8–64ký_tự", "password: 8〜64文字（A-Za-z0-9のみ）", "- password: 8〜64文字、A-Z,a-z,0-9を含む", "password: A-Z,a-z,0-9,!@#を含む",
            "password: required|min:8|max:64", "password: string,min=8,max=64", "password: min8,max64,alphanumeric", '{"password": "string,min=8,max=64"}', "passwordRule: [A-Za-z0-9]", "access_token: string,required,maxLength=2048",
            "refresh_token: HttpOnly;Secure;SameSite=Strict", "refresh_token: HttpOnly+Secure", "token: JWT/RS256/15min", "password: users.passwordHash", "authToken: sessionStorage/authToken", "password: パスワードpassword（A1不可）",
            "password: gte=8,lte=64", "token: Secure;Path=/;Max-Age=3600", "token: expires_in=3600", "token: AuthService、期限15分", "password: Aa1!Aa1!Aa1!x", "api_key: 550e8400-e29b-41d4-a716-446655440000", "The API uses the bearer authorization_code flow", "Authorization: Bearer access-token-of-the-login",
        ):
            with self.subTest(rule):
                self.assertEqual(secret_patterns.redact(rule), rule)
        for line, secret in (("password: Tr0ub4dor&3（初期値）", "Tr0ub4dor&3"), ("password: Tr0ub4dor&3", "Tr0ub4dor&3"), ("password: Abcd123!", "Abcd123!")):
            self.assertNotIn(secret, secret_patterns.redact(line))

    def test_words_that_look_like_a_rule_do_not_hide_a_password(self) -> None:
        for secret in ("Winter.2026", "Correct-Horse", "tiger-lily9", "aB3|xY7;kL9", "Summer#2026!Sun", "min:8|Tr0ub4dor&3", "Zx9,Qw3;Er5Ty7", "A-Zebra#2026", "Lily+shop+winter+Tokyo", "tiger=dragon=orange=admin2341", "hello;staple;login1782", "Monday,pay,summer,42", "Winter.Tokyo", "Max+Moritz+1985", "Max1985;Moritz", "Stringer;Maxwell7;Minton"):
            for line in (f"password: {secret}", f'password = "{secret}"', f"password: {secret}（初期値）", f"password: '初期値{secret}'"):
                with self.subTest(line):
                    self.assertNotIn(secret, secret_patterns.redact(line))

    def test_only_the_password_is_scrubbed_and_not_the_sentence(self) -> None:
        for line, expected in (
            ("password: Tr0ub4dor&3（初期値。初回に変更必須）", "password: Tr0u***（初期値。初回に変更必須）"), ("初期password: 'Tr0ub4dor&3、変更可'", "初期password: 'Tr0u***、変更可'"),
            ("password: abc12345、必須", "password: abc1***、必須"), ("password: pass1234（初期値）", "password: pass***（初期値）"), ("password: fLoNYZNTxqRB、必須", "password: fLoN***、必須"), ("token: order_name、8桁以上", "token: order_name、8桁以上"),
            ('{"db_password": "Tr0ub4dor&3", "admin_password": "Xk9vP2mLq8", "rows": 500}', '{"db_password": "Tr0u***", "admin_password": "Xk9v***", "rows": 500}'),
            (f'{{"password": "Tr0ub4dor&3", "api_key": "{BODY[:32]}"}}', f'{{"password": "Tr0u***", "api_key": "{BODY[:4]}***"}}'),
        ):
            with self.subTest(line):
                self.assertEqual(secret_patterns.redact(line), expected)

    def test_a_credential_between_japanese_words_is_scrubbed(self) -> None:
        """Japanese has no spaces between words, so `トークンは` stands directly before a token."""
        for label, tokens in SAMPLES.items():
            for token in tokens:
                with self.subTest(label=label, token=token[:8]):
                    out = secret_patterns.redact(f"トークンは{token}です")
                    self.assertNotIn(token.split("\n")[1] if "\n" in token else token[-12:], out)
                    self.assertTrue(out.startswith("トークンは") and out.endswith("です"), out)
        for line, secret in (
            ("DBのpassword: Tr0ub4dor&3", "Tr0ub4dor&3"), ("初期password: 'Tr0ub4dor&3、変更可'", "Tr0ub4dor&3"), ("接続先はpostgres://app:Tr0ub4dor3@db/xです", "Tr0ub4dor3"), ("URLはhttps://app:Tr0ub4dor3@acme.ioです", "Tr0ub4dor3"),
            (f"本番のapi_key: '{BODY[:32]}'", BODY[:32]), (f"api_key: {BODY[:32]}です", BODY[:32]), (f"ヘッダーはBearer {BODY[:32]}です", BODY[:32]),
        ):
            with self.subTest(line):
                self.assertNotIn(secret, secret_patterns.redact(line))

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

    def test_the_rest_of_a_key_above_a_finding_is_masked(self) -> None:
        body = [(BODY * 2)[i:i + 64] for i in range(12)]
        key = ["-----BEGIN " + "PRIVATE KEY-----", *body, "-----END " + "PRIVATE KEY-----"]
        lines = [*key, "def find(c, name):", "    c.execute(name)"]
        hunk = {"raw_lines": ["@@ -0,0 +1,16 @@", *("+" + line for line in lines)], "new_start": 1, "old_start": 0}
        for target, seen in ((16, "c.execute(name)"), (9, "")):  # two lines below the key, and inside of it
            snippet = rk.slice_hunk_snippet(hunk, target)
            self.assertIn(seen, snippet)
            self.assertTrue(snippet.startswith(f"@@ -0 +{target - 4} @@"), snippet[:40])
            self.assertEqual(len(snippet.split("\n")), 1 + min(4, 16 - target) + 5)
            for line in body:
                self.assertNotIn(line[:20], snippet)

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


class DiffRedactionTests(unittest.TestCase):
    """The review page shows the whole diff of a file, not only the lines around a finding."""

    FIRST, LAST = (f"-----{mark} RSA " + "PRIVATE KEY-----" for mark in ("BEGIN", "END"))

    def test_the_page_shows_no_credential_of_the_diff(self) -> None:
        secrets = [sup.GH_TOKEN, "Tr0ub4dor&3xK", "MIIEow" + BODY, BODY[::-1]]
        lines = [f'TOKEN = "{secrets[0]}"', f'password = "{secrets[1]}"', f"KEY = '''{self.FIRST}", *secrets[2:], f"{self.LAST}'''", "timeout = 30"]
        for path in ("svc/auth.py", "tests/test_auth.py"):
            board = findings_verifier.verify_and_assemble(
                slice_data=sup.make_slice({path: lines}), probe_data={"schema": "review-kit.probe.v1", "findings": []}, rules=sup.RULES, lens_outputs=[]
            )
            page = render_board.render_html(board)[0]
            self.assertIn("timeout = 30", page)
            for secret in secrets:
                with self.subTest(path, secret=secret[:6]):
                    self.assertNotIn(secret, page)

    def test_a_masked_key_keeps_the_lines_of_the_diff(self) -> None:
        diff = ["@@ -1,2 +1,6 @@", " import os", f"+KEY = '''{self.FIRST}", "+MIIEow" + BODY, f"+    {BODY}", "+q1w2E3==", f"+{self.LAST}'''", " x = 1"]
        self.assertEqual(
            secret_patterns.redact("\n".join(diff)).split("\n"),
            ["@@ -1,2 +1,6 @@", " import os", f"+KEY = '''{self.FIRST}", "+***", "+    ***", "+***", f"+{self.LAST}'''", " x = 1"],
        )

    def test_a_key_that_is_cut_off_ends_with_its_hunk(self) -> None:
        diff = ["@@ -1,1 +1,3 @@", f"+{self.FIRST}", "+MIIEow" + BODY, "@@ -90,2 +92,2 @@ def run():", "+    x = 1"]
        self.assertEqual(secret_patterns.redact("\n".join(diff)).split("\n"), [diff[0], diff[1], "+***", *diff[3:]])

    def test_code_that_only_names_the_mark_of_a_key_stays_readable(self) -> None:
        for code in (
            f'if "{self.FIRST}" in text:\n    return load(text)',
            f'const FIRST = "{self.FIRST}";\n\nexport function isKey(text) {{\n  return text.startsWith(FIRST);\n}}',
            f'FIRST = "{self.FIRST}"\nLAST = "{self.LAST}"\n',
            f'pem = "{self.FIRST}\\n" + body + "\\n{self.LAST}"',
        ):
            with self.subTest(code[:40]):
                self.assertEqual(secret_patterns.redact(code), code)

    def test_a_key_is_masked_however_a_file_writes_it(self) -> None:
        body = "MIIEow" + BODY
        for code in (
            f'KEY="{self.FIRST}\\n{body}\\n{self.LAST}\\n"',
            f'KEY = "{self.FIRST}\\n" +\n  "{body}\\n" +\n  "{self.LAST}\\n"',
            f"{self.FIRST}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,{BODY}\n\n{body}\n{self.LAST}",
            f"{self.FIRST}\n{body}",
            f"-{self.FIRST}\n-{body}\n-{self.LAST}",
            f"+# {self.FIRST}\n+# {body}\n+# {self.LAST}",
            f"+ * {self.FIRST}\n+ * {body}",
            f"key={self.FIRST}%0A{body}%0A{self.LAST}",
        ):
            with self.subTest(code[:40]):
                masked = secret_patterns.redact(code)
                self.assertNotIn(body, masked)
                self.assertNotIn(BODY, masked)
                self.assertEqual(masked.count("\n"), code.count("\n"))


if __name__ == "__main__":
    unittest.main()
