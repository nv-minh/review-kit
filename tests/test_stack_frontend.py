import unittest

from stack_helpers import rule_ids, scan

UNSAFE = ("FE-UNSAFE-HTML",)


def flagged(line):
    return rule_ids(scan("src/components/view.tsx", ["export function f(el: HTMLElement, html: string) {", "  " + line, "}"], only=UNSAFE))


class FrontendUnsafeHtml(unittest.TestCase):
    def test_innerhtml_assignment_after_call_chain_is_flagged(self):
        self.assertEqual(flagged("document.getElementById('app').innerHTML = html;"), ["FE-UNSAFE-HTML"])

    def test_innerhtml_assignment_on_identifier_is_flagged(self):
        self.assertEqual(flagged("el.innerHTML = html;"), ["FE-UNSAFE-HTML"])
        self.assertEqual(flagged("el.innerHTML += html;"), ["FE-UNSAFE-HTML"])

    def test_innerhtml_comparison_is_not_flagged(self):
        self.assertEqual(flagged("if (el.innerHTML === '') return;"), [])
        self.assertEqual(flagged("const empty = el.innerHTML == '';"), [])

    def test_static_literal_assignment_is_not_flagged(self):
        self.assertEqual(flagged("el.innerHTML = '';"), [])

    def test_dangerously_set_inner_html_is_flagged(self):
        self.assertEqual(flagged("return <div dangerouslySetInnerHTML={{ __html: html }} />;"), ["FE-UNSAFE-HTML"])

    def test_eval_call_is_flagged_but_method_named_eval_is_not(self):
        self.assertEqual(flagged("eval(html);"), ["FE-UNSAFE-HTML"])
        self.assertEqual(flagged("const r = engine.eval(html);"), [])

    def test_textual_match_is_not_a_proven_blocker(self):
        f = scan("src/components/view.tsx", ["export const x = (el: HTMLElement, html: string) => { el.innerHTML = html; };"], only=UNSAFE)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "HIGH")
        self.assertNotEqual(f[0]["verification_status"], "PROVEN")
        self.assertLessEqual(f[0]["confidence"], 80)


if __name__ == "__main__":
    unittest.main()
