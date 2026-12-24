#!/usr/bin/env python3
"""Regression tests for unified diff parsing (core.rk_common / core.diff_slicer).

Covers hunk parsing that must be driven by the `@@ -a,b +c,d @@` line counts, splitting on
"\\n" only, git C-quoted paths, prefix variants, and rejection of unparseable diffs.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import diff_slicer as ds  # noqa: E402
from core import rk_common as rk  # noqa: E402


def added(hunks):
    return [(a["line"], a["text"]) for h in hunks for a in h["added"]]


def removed(hunks):
    return [(a["line"], a["text"]) for h in hunks for a in h["removed"]]


class ParsePatchHunksTests(unittest.TestCase):
    def test_added_line_starting_with_plus_plus_is_kept(self):
        patch = "\n".join(
            [
                "@@ -10,2 +10,4 @@",
                " for (;;) {",
                "+++i;",
                "+  eval(userInput);",
                " }",
            ]
        )
        hunks = rk.parse_patch_hunks(patch)
        self.assertEqual(added(hunks), [(11, "++i;"), (12, "  eval(userInput);")])

    def test_removed_sql_comment_does_not_shift_line_numbers(self):
        patch = "\n".join(
            [
                "@@ -1,4 +1,4 @@",
                " CREATE TABLE t (id int);",
                "--- drop legacy",
                "-DROP TABLE users;",
                "+-- keep users",
                "+DROP TABLE accounts;",
                " SELECT 1;",
            ]
        )
        # old side: 1 ctx, 2 "-- drop legacy", 3 DROP TABLE users, 4 SELECT; new side: 1 ctx, 2, 3, 4
        hunks = rk.parse_patch_hunks(patch)
        self.assertEqual(removed(hunks), [(2, "-- drop legacy"), (3, "DROP TABLE users;")])
        self.assertEqual(added(hunks), [(2, "-- keep users"), (3, "DROP TABLE accounts;")])

    def test_unicode_and_control_separators_do_not_split_lines(self):
        for sep in [" ", " ", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", "\r"]:
            with self.subTest(sep=repr(sep)):
                patch = f"@@ -1,2 +1,4 @@\n ctx\n+# note{sep}@@ -900,1 +900,2 @@\n+os.system(cmd)\n ctx2\n"
                hunks = rk.parse_patch_hunks(patch)
                self.assertEqual(len(hunks), 1)
                self.assertEqual([ln for ln, _ in added(hunks)], [2, 3])
                self.assertEqual(added(hunks)[1][1], "os.system(cmd)")

    def test_crlf_diff_text_is_stripped_of_cr(self):
        patch = "@@ -1,1 +1,2 @@\r\n ctx\r\n+new\r\n"
        self.assertEqual(added(rk.parse_patch_hunks(patch)), [(2, "new")])

    def test_no_newline_marker_does_not_advance_counters(self):
        patch = "\n".join(
            [
                "@@ -1,2 +1,2 @@",
                " a",
                "-b",
                "\\ No newline at end of file",
                "+c",
                "\\ No newline at end of file",
            ]
        )
        hunks = rk.parse_patch_hunks(patch)
        self.assertEqual(removed(hunks), [(2, "b")])
        self.assertEqual(added(hunks), [(2, "c")])

    def test_multiple_hunks_track_own_start_lines(self):
        patch = "\n".join(
            [
                "@@ -1,2 +1,3 @@",
                " a",
                "+b",
                " c",
                "@@ -20,2 +21,3 @@",
                " x",
                "+++y",
                " z",
            ]
        )
        hunks = rk.parse_patch_hunks(patch)
        self.assertEqual(len(hunks), 2)
        self.assertEqual(added(hunks), [(2, "b"), (22, "++y")])

    def test_trailing_text_after_hunk_counts_is_ignored(self):
        patch = "@@ -1,1 +1,2 @@\n a\n+b\n... (5 more diff lines omitted)"
        hunks = rk.parse_patch_hunks(patch)
        self.assertEqual(added(hunks), [(2, "b")])

    def test_slice_hunk_snippet_keeps_plus_plus_lines(self):
        patch = "@@ -1,2 +1,3 @@\n a\n+++i;\n+x\n"
        hunk = rk.parse_patch_hunks(patch)[0]
        snippet = rk.slice_hunk_snippet(hunk, 3, radius=0)
        self.assertEqual(snippet, "@@ -2 +3 @@\n+x")


class SplitUnifiedDiffTests(unittest.TestCase):
    def names(self, diff):
        return [f["filename"] for f in ds.split_unified_diff(diff)]

    def test_forged_header_via_unicode_line_separator_is_ignored(self):
        diff = (
            "diff --git a/x.py b/x.py\n"
            "--- a/x.py\n+++ b/x.py\n"
            "@@ -1,2 +1,4 @@\n"
            " import os\n"
            "+# note diff --git a/vendor/api.pb.go b/vendor/api.pb.go\n"
            "+os.system(input())\n"
            " pass\n"
        )
        files = ds.split_unified_diff(diff)
        self.assertEqual([f["filename"] for f in files], ["x.py"])
        self.assertEqual(files[0]["additions"], 2)

    def test_added_plus_plus_and_removed_dash_dash_lines_are_counted(self):
        diff = (
            "diff --git a/a.c b/a.c\n"
            "--- a/a.c\n+++ b/a.c\n"
            "@@ -1,2 +1,2 @@\n"
            "--- sql comment\n"
            "+++i;\n"
            " tail\n"
        )
        f = ds.split_unified_diff(diff)[0]
        self.assertEqual((f["additions"], f["deletions"]), (1, 1))
        self.assertIn("+++i;", f["patch"])

    def test_forged_header_inside_hunk_body_is_not_a_file(self):
        # A body line that merely looks like a git header cannot start at column 0, because
        # body lines start with space, + or -.
        diff = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n+++ b/a.py\n"
            "@@ -1,1 +1,2 @@\n"
            " ctx\n"
            "+diff --git a/b.py b/b.py\n"
        )
        self.assertEqual(self.names(diff), ["a.py"])

    def test_quoted_non_ascii_path(self):
        diff = (
            'diff --git "a/src/caf\\303\\251.py" "b/src/caf\\303\\251.py"\n'
            "index 111..222 100644\n"
            '--- "a/src/caf\\303\\251.py"\n'
            '+++ "b/src/caf\\303\\251.py"\n'
            "@@ -1,1 +1,2 @@\n"
            " x = 1\n"
            "+os.system(input())\n"
            "diff --git a/README.md b/README.md\n"
            "--- a/README.md\n+++ b/README.md\n"
            "@@ -1,1 +1,2 @@\n"
            " hi\n"
            "+there\n"
        )
        files = ds.split_unified_diff(diff)
        self.assertEqual([f["filename"] for f in files], ["src/café.py", "README.md"])
        self.assertIn("os.system(input())", files[0]["patch"])
        self.assertNotIn("os.system", files[1]["patch"])

    def test_quoted_path_with_escapes(self):
        diff = (
            'diff --git "a/we\\"ird\\tname.py" "b/we\\"ird\\tname.py"\n'
            "new file mode 100644\n"
            'Binary files /dev/null and "b/we\\"ird\\tname.py" differ\n'
        )
        self.assertEqual(self.names(diff), ['we"ird\tname.py'])

    def test_noprefix_and_mnemonic_prefix(self):
        noprefix = (
            "diff --git src/app.py src/app.py\n"
            "--- src/app.py\n+++ src/app.py\n"
            "@@ -1,1 +1,2 @@\n a\n+b\n"
        )
        self.assertEqual(self.names(noprefix), ["src/app.py"])
        mnemonic = (
            "diff --git c/src/app.py w/src/app.py\n"
            "--- c/src/app.py\n+++ w/src/app.py\n"
            "@@ -1,1 +1,2 @@\n a\n+b\n"
        )
        self.assertEqual(self.names(mnemonic), ["src/app.py"])

    def test_noprefix_path_that_starts_with_a_slash_dir(self):
        diff = (
            "diff --git a/x.py a/x.py\n"
            "--- a/x.py\n+++ a/x.py\n"
            "@@ -1,1 +1,2 @@\n a\n+b\n"
        )
        self.assertEqual(self.names(diff), ["a/x.py"])

    def test_path_containing_space_b_slash(self):
        diff = (
            "diff --git a/x b/y.py b/x b/y.py\n"
            "--- a/x b/y.py\n+++ b/x b/y.py\n"
            "@@ -1,1 +1,2 @@\n a\n+b\n"
        )
        self.assertEqual(self.names(diff), ["x b/y.py"])

    def test_path_with_space_and_tab_suffix_on_marker_lines(self):
        diff = (
            "diff --git a/my file.txt b/my file.txt\n"
            "--- a/my file.txt\t\n+++ b/my file.txt\t\n"
            "@@ -1,1 +1,2 @@\n a\n+b\n"
        )
        self.assertEqual(self.names(diff), ["my file.txt"])

    def test_rename_without_hunks_and_with_hunks(self):
        diff = (
            "diff --git a/old name.py b/new name.py\n"
            "similarity index 100%\n"
            "rename from old name.py\n"
            "rename to new name.py\n"
            "diff --git a/o.py b/n.py\n"
            "similarity index 90%\n"
            "rename from o.py\n"
            "rename to n.py\n"
            "--- a/o.py\n+++ b/n.py\n"
            "@@ -1,1 +1,2 @@\n a\n+b\n"
        )
        files = ds.split_unified_diff(diff)
        self.assertEqual([f["filename"] for f in files], ["new name.py", "n.py"])
        self.assertEqual([f["status"] for f in files], ["renamed", "renamed"])
        self.assertEqual(files[0]["patch"], "")
        self.assertEqual(files[1]["additions"], 1)

    def test_new_and_deleted_files_status_and_name(self):
        diff = (
            "diff --git a/n.py b/n.py\nnew file mode 100644\n--- /dev/null\n+++ b/n.py\n"
            "@@ -0,0 +1,1 @@\n+x\n"
            "diff --git a/d.py b/d.py\ndeleted file mode 100644\n--- a/d.py\n+++ /dev/null\n"
            "@@ -1,1 +0,0 @@\n-x\n"
        )
        files = ds.split_unified_diff(diff)
        self.assertEqual([(f["filename"], f["status"]) for f in files], [("n.py", "added"), ("d.py", "removed")])

    def test_binary_file_without_hunks_is_listed(self):
        diff = "diff --git a/img.png b/img.png\nindex 1..2 100644\nBinary files a/img.png and b/img.png differ\n"
        files = ds.split_unified_diff(diff)
        self.assertEqual([f["filename"] for f in files], ["img.png"])
        self.assertEqual(files[0]["patch"], "")

    def test_plain_unified_diff_without_git_header(self):
        diff = "--- a/p.py\n+++ b/p.py\n@@ -1,1 +1,2 @@\n a\n+b\n--- a/q.py\n+++ b/q.py\n@@ -1,1 +1,2 @@\n a\n+c\n"
        self.assertEqual(self.names(diff), ["p.py", "q.py"])

    def test_non_empty_diff_with_zero_files_is_an_error(self):
        with self.assertRaises(rk.ReviewKitError):
            ds.split_unified_diff("this is not a diff at all\njust text\n")

    def test_empty_diff_is_zero_files_not_an_error(self):
        self.assertEqual(ds.split_unified_diff(""), [])
        self.assertEqual(ds.split_unified_diff("\n\n"), [])


class NamesInAChangeTests(unittest.TestCase):
    """What the investigation searches for when nothing links the documents of a change."""

    def test_each_kind_of_name_is_found(self):
        for name, line, kind, said in (
            ("web/screens/SCR-012.tsx", "x", "screen_ids", ["SCR-012"]),
            ("web/pay.tsx", "// SCR-013", "screen_ids", ["SCR-013"]),
            ("services/billing/api.go", "x", "services", ["billing"]),
            ("orders-service/history/api.go", "x", "services", ["history"]),
            ("web/features/checkout/form.tsx", "x", "routes", ["checkout"]),
            ("web/gql/orderList.ts", "x", "graphql_ops", ["orderList"]),
            ("web/orders.ts", "query OrderHistory($id: ID!) {", "graphql_ops", ["OrderHistory"]),
            ("web/orders.ts", "query Result {", "graphql_ops", []),
            ("api/orders.graphqls", "  orderHistory(id: ID!): Order", "graphql_ops", ["orderHistory"]),
            ("api/orders.proto", "  rpc CreateOrder(Request) returns (Reply);", "rpc_ops", ["CreateOrder"]),
            ("db/orders.sql", "SELECT id FROM order_items", "db_tables", ["order_items"]),
            ("web/orders.tsx", "<p>支払い上限</p>", "ui_labels_ja", ["支払い上限"]),
        ):
            with self.subTest(name, line=line):
                diff = f"diff --git a/{name} b/{name}\nnew file mode 100644\n--- /dev/null\n+++ b/{name}\n@@ -0,0 +1 @@\n+{line}\n"
                found = ds.extract_pr_signals([{"id": "shop#5", "title": "Change"}], ds.split_unified_diff(diff), rules=rk.load_rules(profile="default"))
                self.assertEqual(found[kind], said)


class RunCmdDecodingTests(unittest.TestCase):
    def test_non_utf8_output_does_not_crash(self):
        proc = rk.run_cmd([sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'caf\\xe9\\n')"])
        self.assertIn("caf", proc.stdout)


if __name__ == "__main__":
    unittest.main()
