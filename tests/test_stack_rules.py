import unittest

from stack_helpers import rule_ids, run_diff, new_file_diff

from packs.stacks import extract_import_targets, match_file_glob


class FileGlob(unittest.TestCase):
    def test_dot_directories_and_dotfiles_match(self):
        self.assertTrue(match_file_glob(".github/workflows/ci.yml", ".github/workflows/*.yml"))
        self.assertTrue(match_file_glob(".env.production", ".env*"))
        self.assertTrue(match_file_glob("./.github/workflows/ci.yml", ".github/workflows/*.yml"))

    def test_globstar_matches_zero_or_more_directories(self):
        self.assertTrue(match_file_glob("src/a.ts", "src/**/*.ts"))
        self.assertTrue(match_file_glob("src/x/y/a.ts", "src/**/*.ts"))
        self.assertTrue(match_file_glob("a.ts", "**/*.ts"))
        self.assertTrue(match_file_glob(".hidden/a.go", "**/*.go"))

    def test_braces_and_non_matches(self):
        self.assertTrue(match_file_glob("src/a.tsx", "**/*.{ts,tsx}"))
        self.assertFalse(match_file_glob("src/a.py", "**/*.{ts,tsx}"))
        self.assertFalse(match_file_glob("github/workflows/ci.yml", ".github/workflows/*.yml"))


def _profile_with_rule(rule):
    return {"custom_rules": [rule]}


def _custom_findings(diff, rule):
    from core import diff_slicer, probe_runner, rk_common as rk, profile_loader as pl

    rules = pl._deep_merge(rk.load_rules(profile="default"), {"custom_rules": [rule]})
    meta = {"owner": "o", "repo": "r", "number": 1, "id": "r#1", "title": "t", "author": "a", "base": "main", "head": "h", "body": ""}
    sliced = diff_slicer.slice_diff_texts([(meta, diff)], rules)
    out = probe_runner.run_quality_probes(sliced, rules)["findings"] + probe_runner.run_probes(sliced, rules, enable_local_repo_grep=False)["findings"]
    return [f for f in out if f["rule_id"] == rule["id"]]


class CommentSkipping(unittest.TestCase):
    RULE = {"id": "PRJ-NO-FOO", "mode": "forbid", "pattern": r"\bfoo\(", "severity": "MEDIUM", "track": "quality"}

    def test_python_comment_is_skipped_but_c_style_prefix_is_code(self):
        d = new_file_diff("app/a.py", ["# foo(1)", "x = 1  # not a comment line", "foo(2)"])
        f = _custom_findings(d, self.RULE)
        self.assertEqual([x["line"] for x in f], [3])

    def test_go_and_ts_slash_comments_are_skipped(self):
        d = new_file_diff("app/a.go", ["package a", "// foo(1)", "/* foo(2) */", "func f() { foo(3) }"])
        self.assertEqual([x["line"] for x in _custom_findings(d, self.RULE)], [4])

    def test_python_dunder_and_star_lines_are_code(self):
        # `*args` unpacking and `--` decrement are code in Python/JS, not comment markers
        d = new_file_diff("app/a.py", ["*foo(1), = pair", "foo(2)"])
        self.assertEqual([x["line"] for x in _custom_findings(d, self.RULE)], [1])

    def test_sql_double_dash_is_a_comment_only_in_sql(self):
        rule = dict(self.RULE, pattern=r"\bDROP\b")
        sql = new_file_diff("db/a.sql", ["-- DROP TABLE x;", "DROP TABLE y;"])
        self.assertEqual([x["line"] for x in _custom_findings(sql, rule)], [2])
        js = new_file_diff("web/a.ts", ["--DROP", "DROP(1)"])
        self.assertEqual([x["line"] for x in _custom_findings(js, rule)], [1, ])

    def test_continuation_star_in_block_comment_is_skipped_in_ts(self):
        d = new_file_diff("web/a.ts", ["/**", " * foo(1)", " */", "foo(2)"])
        self.assertEqual([x["line"] for x in _custom_findings(d, self.RULE)], [4])


class ImportTargets(unittest.TestCase):
    def test_python_import_syntax_is_not_applied_to_ts(self):
        self.assertEqual(extract_import_targets("import React from 'react';", filename="web/a.ts"), ["react"])
        self.assertEqual(extract_import_targets("import foo from 'x'", filename="web/a.ts"), ["x"])
        # `import X` (python form) matches ordinary JS statements like `import Foo`-less lines only in python
        self.assertEqual(extract_import_targets("import fs", filename="web/a.ts"), [])
        self.assertEqual(extract_import_targets("import os", filename="app/a.py"), ["os"])
        self.assertEqual(extract_import_targets("from app.db import q", filename="app/a.py"), ["app.db"])

    def test_default_without_filename_is_unchanged(self):
        self.assertEqual(extract_import_targets("import os"), ["os"])


if __name__ == "__main__":
    unittest.main()
