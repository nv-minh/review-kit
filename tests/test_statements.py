"""How the rules read a diff hunk: as whole statements, string expressions and workflow scripts."""

from __future__ import annotations

import re
import unittest
from typing import List

from packs.stacks.statements import (
    argument_at,
    expression_with,
    is_harmless,
    statements,
    strings,
    workflow_script_lines,
)
from core.diff_slicer import parse_patch_hunks


def hunk(lines: str) -> dict:
    """A hunk from line 10 on; a line that starts with `+` is added, `-` is removed, others are unchanged."""
    raw = [line if line[:1] in ("+", "-") else " " + line for line in lines.split("\n")]
    old, new = (sum(1 for line in raw if line[0] in (" ", sign)) for sign in "-+")
    return parse_patch_hunks(f"@@ -10,{old} +10,{new} @@\n" + "\n".join(raw))[0]


def texts(lines: str, filename: str) -> List[str]:
    return [stmt.text for stmt in statements(hunk(lines), filename)]


class StatementTests(unittest.TestCase):
    def test_a_statement_ends_where_the_code_ends_it(self) -> None:
        for name, filename, code, count in [
            ("one per line", "a.py", "a = 1\nb = 2", 2),
            ("open square bracket", "a.py", "x = [\n    1,\n]\ng()", 2),
            ("open bracket", "a.py", "f(\n    a,\n)\ng()", 2),
            ("bracket in a string", "a.py", 'a = "("\nb = 2', 2),
            ("bracket in a comment", "a.go", "a() // (\nb()", 2),
            ("bracket in a block comment", "a.ts", "a() /* ( */\nb()", 2),
            ("string over lines", "a.py", 'q = """\nSELECT 1\n"""\nb = 2', 2),
            ("template over lines", "a.ts", "q = `\nSELECT (\n`\nb = 2", 2),
            ("escaped quote", "a.ts", "a = \"\\\"(\"\nb()", 2),
            ("escaped backslash", "a.ts", "a = \"\\\\\" + f(\n1)\nb()", 2),
            ("backslash at the end of a raw string", "a.go", "a = `\n\\`\nb()", 2),
            ("escaped backtick in a template", "a.ts", "a = `\n\\` (\n`\nb()", 2),
            ("comment between two calls", "a.ts", "a(); /* x */ b(\n1)\nc()", 2),
            ("quote inside a comment", "a.go", "a() // don't\nb()", 2),
            ("plus at the end", "a.ts", 'a = "x" +\n  "y"\nb()', 2),
            ("plus at the start", "a.ts", 'a = "x"\n  + "y"\nb()', 2),
            ("method on the next line", "a.ts", "a\n  .b()\n  .c()\nd()", 2),
            ("value on the next line", "a.go", "a :=\n\tb\nc()", 2),
            ("callback body", "a.ts", "app.get('/', (req, res) => {\n  a()\n  b()\n})", 4),
            ("function literal in go", "a.go", "run(func() {\n\ta()\n\tb()\n})", 4),
            ("object argument", "a.ts", "f({\n  a: 1,\n})\ng()", 2),
            ("backslash in shell", "a.sh", "curl x \\\n  -o y\nls", 2),
            ("bracket in shell", "a.sh", "a=$(ls\nb=1", 2),
            ("hash is no comment in go", "a.go", 'f("#", (\n1))\ng()', 2),
        ]:
            with self.subTest(name):
                self.assertEqual(len(texts(code, filename)), count, texts(code, filename))

    def test_comment_lines_and_removed_lines_are_left_out(self) -> None:
        self.assertEqual(texts("f(\n  # note\n-  old,\n+  new,\n)", "a.py"), ["f(\n  new,\n)"])
        self.assertEqual(texts("a()\n/* one\n   two( */\nb()", "a.ts"), ["a()", "b()"])
        self.assertEqual(texts("/* one */\na()\n/*\nexec(b)\n*/\nc()", "a.go"), ["a()", "c()"])

    def test_an_endless_statement_is_cut(self) -> None:
        found = statements(hunk("\n".join(["f(a,"] * 100)), "a.py")
        self.assertEqual([len(stmt.lines) for stmt in found], [40, 40, 20])
        self.assertTrue(all(len(stmt.text) < 17_000 for stmt in statements(hunk("\n".join(["f(" + "a" * 7000] * 5)), "a.py")))

    def test_a_hunk_that_only_kept_its_added_lines(self) -> None:
        (stmt,) = statements({"added": [{"line": 7, "text": "f(a)"}]}, "a.py")
        self.assertEqual((stmt.text, stmt.added_line()), ("f(a)", 7))

    def test_the_added_line_is_the_one_that_holds_the_text(self) -> None:
        (stmt,) = statements(hunk("f(\n+    one,\n    two,\n+    three,\n)"), "a.py")
        at = {word: (stmt.flat.index(word), stmt.flat.index(word) + len(word)) for word in ("one", "two", "three")}
        self.assertEqual([stmt.added_line(*at[word]) for word in ("one", "two", "three")], [11, 0, 13])
        self.assertEqual(stmt.added_line(), 11)
        self.assertEqual(stmt.added_line(at["two"][0], at["three"][1]), 13)
        first, second = "+ab", "+cd"
        (stmt,) = statements(hunk(f"f(\n{first}\n{second})"), "a.py")
        self.assertEqual([stmt.added_line(offset, offset + 1) for offset in (0, 3, 4, 6, 7)], [0, 11, 11, 12, 12])


class StringTests(unittest.TestCase):
    def values(self, text: str, language: str) -> List[List[str]]:
        """The first four characters of every value that may carry user text, for each string expression."""
        return [[text[v.offset :][:4] for v in expr.values] for expr in strings(text, language)]

    def test_values_in_a_string(self) -> None:
        for name, language, text, expected in [
            ("no value", "py", "'a' + 'b'", [[]]),
            ("f-string", "py", "f'a {name} b'", [["{nam"]]),
            ("double braces", "py", "f'a {{name}} b'", [[]]),
            ("plain string with braces", "py", "'a {name} b'", [[]]),
            ("strings side by side", "py", "('a '\n f'{name}')", [["{nam"]]),
            ("percent", "py", "'a %s' % name", [["%s' "]]),
            ("percent with a number", "py", "'a %d' % n", [[]]),
            ("percent over two strings", "py", "('a '\n 'b %s') % name", [["%s')"]]),
            ("format", "py", "'a {}'.format(name)", [["{}'."]]),
            ("format with constants", "py", "'a {}'.format(TABLE_NAME)", [[]]),
            ("joined value", "ts", "'a ' + name + ' b'", [["name"]]),
            ("joined constant", "ts", "'a ' + TABLE_NAME", [[]]),
            ("template", "ts", "`a ${name} b`", [["${na"]]),
            ("template in a template", "ts", "`a ${b ? `c ${name}` : ''}`", [["${b "]]),
            ("template with a choice", "ts", "`a ${b ? 'x' : 'y'}`", [[]]),
            ("raw string in go", "go", "`a ${name}`", [[]]),
            ("Sprintf", "go", 'fmt.Sprintf("a %s", name)', [["%s\","]]),
            ("Sprintf with a number", "go", 'fmt.Sprintf("a %d", n)', [[]]),
            ("Sprintf with a constant", "go", 'fmt.Sprintf("a %s", tableName)', [["%s\","]]),
            ("Sprintf with quoting", "go", 'fmt.Sprintf("a %s", pq.QuoteIdentifier(t))', [[]]),
            ("Sprintf with one raw value", "go", 'fmt.Sprintf("a %s %s", pq.QuoteIdentifier(t), n)', [["%s %", "%s\","]]),
            ("escaped quote", "ts", "'a \\' ' + b", [["b"]]),
            ("escaped quote, then more strings", "ts", "'a \\' ' + b + ' c' + d + 'e'", [["b + ", "d + "]]),
            ("no spaces", "ts", "'a'+b+'c'", [["b+'c"]]),
            ("three values in an f-string", "py", "f'{A_NAME} {{x}} {name} {last}'", [["{nam", "{las"]]),
            ("comments between values", "ts", "'a' + // x\n  b + // y\n  c", [["b + ", "c"]]),
            ("text after format", "py", "'a {}'.format(TABLE_NAME) + name", [["name"]]),
            ("percent without spaces", "py", "'a %s'%name", [["%s'%"]]),
            ("escaped backslash", "ts", "'a \\\\' + b", [["b"]]),
            ("backslash in a raw string", "go", 'x = `a\\` + b', [["b"]]),
            ("escaped backtick", "ts", "`a \\` ${b}`", [["${b}"]]),
            ("object in a template value", "ts", "`${f({a: 1})} ${b}`", [["${f(", "${b}"]]),
            ("comment before the value", "ts", "'a' + /* x + y */ b", [["b"]]),
            ("line comment before the value", "ts", "'a' + // x\n  b", [["b"]]),
            ("next argument is not part of format", "py", "f('a {}'.format(TABLE_NAME), name)", [[]]),
            ("percent with a tuple of constants", "py", "'a %s %s' % (TABLE_NAME, COLUMN_NAME)", [[]]),
            ("percent with a mixed tuple", "py", "'a %s' % (TABLE_NAME, name)", [["%s' "]]),
            ("strings in brackets", "py", "x = ('a ' 'b %s') % name", [["%s')"]]),
            ("percent of a call result", "py", "f('b %s') % name", [[]]),
            ("concat", "ts", "'a '.concat(name)", [[".con"]]),
            ("join of values", "py", "', '.join(names)", [[".joi"]]),
            ("join of placeholders", "py", "', '.join(['%s'] * n)", [[]]),
            ("other method", "py", "'A b'.lower()", [[]]),
            ("increment is no join", "ts", "'a' ++ b", [[]]),
            ("text in a comment", "ts", "a() // 'x' + y", []),
            ("two strings", "ts", "f('a', 'b' + c)", [[], ["c)"]]),
        ]:
            with self.subTest(name):
                self.assertEqual(self.values(text, language), expected)

    def test_a_value_inside_the_string_differs_from_one_beside_it(self) -> None:
        for language, text, inline in [("ts", "`a ${b}`", True), ("py", "f'a {b}'", True), ("go", 'Sprintf("a %s", b)', True), ("ts", "'a' + b", False), ("py", "'a %s' % b", False), ("ts", "'a'.concat(b)", False)]:
            ((value,),) = [expr.values for expr in strings(text, language)]
            self.assertEqual(value.inline, inline, text)

    def test_a_string_without_an_end_in_the_hunk(self) -> None:
        (expr,) = strings("q = `SELECT 1", "ts")
        self.assertFalse(expr.closed)
        self.assertEqual(expr.body, "SELECT 1")

    def test_the_body_maps_back_to_the_source(self) -> None:
        text = "x = 'abc' + 'def'"
        (expr,) = strings(text, "ts")
        self.assertEqual(expr.body, "abcdef")
        self.assertEqual([text[expr.source_offset(i)] for i in range(6)], list("abcdef"))

    def test_harmless_values(self) -> None:
        for value in ("TABLE_NAME", "self.TABLE", "config.TABLE_NAME", "12", "int(x)", "strconv.Itoa(n)", "quote_ident(x)", "db.escape(x)", "placeholders", '",".join(["%s"] * n)', "a ? 'ASC' : 'DESC'", "'ASC' if up else 'DESC'"):
            self.assertTrue(is_harmless(value), value)
        for value in ("name", "Table", "ID" + "x", "str(x)", "TABLE_NAME or name", "a ? b : 'DESC'", '",".join(names)', "request.args['ASC']", "x" * 400):
            self.assertFalse(is_harmless(value), value)

    def test_argument_of_a_call(self) -> None:
        text = 'exec("a, b", f(1, 2), {c: 3})'
        self.assertEqual([argument_at(text, text.index(start), "ts") for start in ('"a', "f(", "{c")], ['"a, b"', "f(1, 2)", "{c: 3}"])
        self.assertEqual(argument_at("exec(`a, ${b(')')}`, c)", 5, "ts"), "`a, ${b(')')}`")
        self.assertEqual(argument_at("exec(`a, $`, c)", 5, "go"), "`a, $`")
        self.assertEqual(argument_at('exec("a, b', 5, "ts"), '"a, b')


class WorkflowTests(unittest.TestCase):
    def script(self, lines: str) -> List[int]:
        return [number for number, _, _ in workflow_script_lines(hunk(lines))]

    def test_script_lines(self) -> None:
        for name, lines, expected in [
            ("one line", "jobs:\n  - run: ls\n    env:\n      A: 1", [11]),
            ("block", "  - run: |\n      ls\n      pwd\n    env:\n      A: 1", [10, 11, 12]),
            ("script of an action", "  - uses: a/b@v1\n    with:\n      script: |\n        go()\n      token: x", [12, 13]),
            ("starts inside a script", "      echo a\n      echo b\n  - name: next\n    if: x", [10, 11]),
            ("starts outside", "  name: a\n  env:\n    B: ${{ c }}", []),
            ("comments and empty lines", "  - run: |\n      ls\n\n      # note\n      pwd\n    name: b", [10, 11, 14]),
            ("two scripts", "  - run: ls\n  - run: pwd\n    shell: sh", [10, 11]),
            ("colon inside a script", "      echo a: b\n      ls\n  - name: b", [10, 11]),
            ("text that mentions run:", "  - name: how to run: it\n    if: x", []),
            ("key inside a script", "  - run: |\n      run: x\n      ls\n  - name: b", [10, 11, 12]),
        ]:
            with self.subTest(name):
                self.assertEqual(self.script(lines), expected)

    def test_expression_that_writes_a_field(self) -> None:
        title = re.compile(r"\bissue\.title\b")
        self.assertEqual(expression_with("echo ${{ issue.title }}", title), "${{ issue.title }}")
        self.assertEqual(expression_with("a ${{ x }} ${{ format('{0}', issue.title) }}", title), "${{ format('{0}', issue.title) }}")
        for text in ("${{ contains(issue.title, 'x') }}", "${{ issue.title == 'x' }}", "issue.title", "${{ x }} issue.title ${{ y }}", "${{ issue.title"):
            self.assertEqual(expression_with(text, title), "", text)


if __name__ == "__main__":
    unittest.main()
