import unittest

from stack_helpers import rule_ids, run_diff, scan

REL = ("GO-HTTP-BODY-LEAK", "GO-CONTEXT-TODO", "GO-DEFER-IN-LOOP", "GO-SQL-ROWS-ERR")


def go(lines, only=REL):
    return scan("internal/app/x.go", ["package app", ""] + lines, only=only)


class GoFunctionScanner(unittest.TestCase):
    def test_one_line_func_does_not_swallow_the_next_function(self):
        f = go(
            [
                'func name() string { return "x" }',
                "",
                "// Fetch gets.",
                "func Fetch(ctx context.Context, url string) error {",
                "\tresp, err := http.Get(url)",
                "\t_ = resp",
                "\tbg := context.Background()",
                "\t_ = bg",
                "\treturn err",
                "}",
            ]
        )
        by_rule = {x["rule_id"]: x for x in f}
        self.assertEqual(sorted(by_rule), ["GO-CONTEXT-TODO", "GO-HTTP-BODY-LEAK"])
        self.assertIn("`Fetch`", by_rule["GO-HTTP-BODY-LEAK"]["title"])
        self.assertEqual(by_rule["GO-HTTP-BODY-LEAK"]["line"], 7)
        self.assertEqual(by_rule["GO-CONTEXT-TODO"]["line"], 9)

    def test_generic_function_is_recognised(self):
        f = go(
            [
                "func Fetch[T any](ctx context.Context, url string) (T, error) {",
                "\tvar z T",
                "\tresp, err := http.Get(url)",
                "\t_ = resp",
                "\treturn z, err",
                "}",
            ]
        )
        self.assertEqual(rule_ids(f), ["GO-HTTP-BODY-LEAK"])
        self.assertIn("`Fetch`", f[0]["title"])
        self.assertEqual(f[0]["line"], 5)

    def test_generic_receiver_method_is_recognised(self):
        f = go(
            [
                "func (s *Stack[T]) Load(url string) error {",
                "\t_, err := http.Get(url)",
                "\treturn err",
                "}",
            ]
        )
        self.assertEqual(rule_ids(f), ["GO-HTTP-BODY-LEAK"])

    def test_multiline_signature_ctx_is_seen(self):
        f = go(
            [
                "func Save(",
                "\tctx context.Context,",
                "\tid string,",
                ") error {",
                "\treturn db.Exec(context.Background(), id)",
                "}",
            ]
        )
        self.assertEqual(rule_ids(f), ["GO-CONTEXT-TODO"])
        self.assertEqual(f[0]["line"], 7)

    def test_once_do_and_singleflight_are_not_http_calls(self):
        f = go(
            [
                "func Init() {",
                "\tonce.Do(func() {",
                "\t\tsetup()",
                "\t})",
                "\t_, _, _ = group.Do(key, load)",
                "}",
            ]
        )
        self.assertEqual(rule_ids(f), [])

    def test_http_client_do_without_close_is_flagged(self):
        f = go(["func Call(req *http.Request) error {", "\tresp, err := httpClient.Do(req)", "\t_ = resp", "\treturn err", "}"])
        self.assertEqual(rule_ids(f), ["GO-HTTP-BODY-LEAK"])

    def test_http_client_do_with_close_is_clean(self):
        f = go(["func Call(req *http.Request) error {", "\tresp, err := httpClient.Do(req)", "\tif err != nil {", "\t\treturn err", "\t}", "\tdefer resp.Body.Close()", "\treturn nil", "}"])
        self.assertEqual(rule_ids(f), [])

    def test_defer_inside_closure_in_loop_is_not_flagged(self):
        f = go(
            [
                "func Each(paths []string) error {",
                "\tfor _, p := range paths {",
                "\t\tif err := func() error {",
                "\t\t\tf, err := os.Open(p)",
                "\t\t\tif err != nil {",
                "\t\t\t\treturn err",
                "\t\t\t}",
                "\t\t\tdefer f.Close()",
                "\t\t\treturn process(f)",
                "\t\t}(); err != nil {",
                "\t\t\treturn err",
                "\t\t}",
                "\t}",
                "\treturn nil",
                "}",
            ]
        )
        self.assertEqual(rule_ids(f), [])

    def test_defer_directly_in_loop_is_flagged(self):
        f = go(
            [
                "func Each(paths []string) error {",
                "\tfor _, p := range paths {",
                "\t\tf, err := os.Open(p)",
                "\t\tif err != nil {",
                "\t\t\treturn err",
                "\t\t}",
                "\t\tdefer f.Close()",
                "\t}",
                "\treturn nil",
                "}",
            ]
        )
        self.assertEqual(rule_ids(f), ["GO-DEFER-IN-LOOP"])
        self.assertEqual(f[0]["line"], 9)

    def test_raw_string_braces_do_not_break_function_boundaries(self):
        f = go(
            [
                "func Tpl() string {",
                "\treturn `",
                "{{ if .X }}",
                "  {",
                "`",
                "}",
                "",
                "func Get(url string) error {",
                "\t_, err := http.Get(url)",
                "\treturn err",
                "}",
            ]
        )
        self.assertEqual(rule_ids(f), ["GO-HTTP-BODY-LEAK"])
        self.assertIn("`Get`", f[0]["title"])

    def test_line_numbers_follow_the_new_file_when_context_lines_interleave(self):
        diff = (
            "diff --git a/internal/app/f.go b/internal/app/f.go\n--- a/internal/app/f.go\n+++ b/internal/app/f.go\n"
            "@@ -1,2 +1,7 @@\n package app\n+func Fetch(url string) error {\n \tx := 1\n+\t_ = x\n"
            "+\t_, err := http.Get(url)\n+\treturn err\n+}\n"
        )
        findings, _ = run_diff(diff)
        leak = [f for f in findings if f["rule_id"] == "GO-HTTP-BODY-LEAK"]
        self.assertEqual(len(leak), 1)
        self.assertEqual(leak[0]["line"], 5)

    def test_http_leak_is_not_reported_as_proven(self):
        f = go(["func Call(url string) error {", "\t_, err := http.Get(url)", "\treturn err", "}"])
        self.assertNotEqual(f[0]["verification_status"], "PROVEN")


if __name__ == "__main__":
    unittest.main()
