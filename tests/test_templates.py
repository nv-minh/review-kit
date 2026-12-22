#!/usr/bin/env python3
"""Static hardening checks for the HTML board templates under `assets/`."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ASSETS = Path(__file__).resolve().parent.parent / "assets"
TEMPLATES = ("cockpit-template.html", "triage-template.html", "audit-template.html")


def _csp(name: str) -> str:
    html = (ASSETS / name).read_text(encoding="utf-8")
    m = re.search(r'<meta\s+http-equiv="Content-Security-Policy"\s+content="([^"]+)"', html)
    assert m, f"{name} has no Content-Security-Policy meta tag"
    return m.group(1)


class TemplateCspTests(unittest.TestCase):
    def test_every_template_declares_a_restrictive_csp(self):
        for name in TEMPLATES:
            with self.subTest(template=name):
                csp = _csp(name)
                self.assertIn("default-src 'none'", csp)
                self.assertIn("base-uri 'none'", csp)
                self.assertIn("form-action 'none'", csp)
                self.assertNotIn("*", csp.replace("'unsafe-inline'", ""))

    def test_csp_meta_precedes_any_script(self):
        for name in TEMPLATES:
            with self.subTest(template=name):
                html = (ASSETS / name).read_text(encoding="utf-8")
                self.assertLess(html.index("Content-Security-Policy"), html.index("<script"))

    def test_a_click_in_lavish_works_instead_of_annotating(self):
        for name in TEMPLATES:
            with self.subTest(template=name):
                self.assertRegex((ASSETS / name).read_text(encoding="utf-8"), '<html [^>]*data-lavish-annotate="off"')

    def test_no_template_may_reach_the_network(self):
        for name in TEMPLATES:
            with self.subTest(template=name):
                self.assertNotIn("http", _csp(name))
                self.assertNotIn("import(", (ASSETS / name).read_text(encoding="utf-8"))

    def test_audit_template_never_assigns_untrusted_kpi_text_via_innerhtml(self):
        html = (ASSETS / "audit-template.html").read_text(encoding="utf-8")
        rhs = re.findall(r"\.innerHTML\s*=\s*([^;]+);", html)
        self.assertEqual([r.strip() for r in rhs if r.strip() != '""'], [])


def _contrast(a: str, b: str) -> float:
    def luminance(color: str) -> float:
        parts = [int(color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = [p / 12.92 if p <= 0.03928 else ((p + 0.055) / 1.055) ** 2.4 for p in parts]
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    dark, light = sorted((luminance(a), luminance(b)))
    return (light + 0.05) / (dark + 0.05)


def _mix(a: str, b: str, share: float) -> str:
    """`share` of colour a on colour b, as `color-mix(in srgb, ...)` does it."""
    return "#" + "".join(f"{round(int(a[i:i + 2], 16) * share + int(b[i:i + 2], 16) * (1 - share)):02x}" for i in (1, 3, 5))


class CockpitTemplateTests(unittest.TestCase):
    html = (ASSETS / "cockpit-template.html").read_text(encoding="utf-8")

    def test_texts_exist_in_both_languages(self):
        block = re.search(r"const TEXT = (\{.*?\n\s*\});", self.html, re.S)
        assert block, "the texts of the page must be in one table"
        texts = json.loads(block[1])
        self.assertEqual(texts["vi"].keys(), texts["en"].keys())
        for key, text in texts["vi"].items():
            self.assertEqual(sorted(re.findall(r"\{\d\}", text)), sorted(re.findall(r"\{\d\}", texts["en"][key])), key)
        self.assertNotRegex(self.html.replace(block[0], "") + json.dumps(texts["en"], ensure_ascii=False), "[À-ỹ]")

    def test_colours_are_readable_in_both_themes(self):
        themes = re.findall(r"^(:root|\[data-theme=\"dark\"\]) \{(.*?)\}", self.html, re.S | re.M)
        self.assertEqual(len(themes), 2)
        severities = ["BLOCKER", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
        light: dict = {}
        for name, block in themes:
            theme = {**light, **dict(re.findall(r"--([\w-]+):\s*(#[0-9a-f]{6})", block))}
            light = light or theme
            rows = {f"row marked with {s}": _mix(theme[s], theme["page"], 0.17) for s in [*severities, "ink-2"]}
            pairs = [(text, theme[text], ground, theme[ground]) for text in ["ink", "ink-2", "pen", *severities] for ground in ("page", "rail", "pen-soft")]
            for text in ("ink", "kw", "str", "com", "num"):
                pairs += [(text, theme[text], ground, color) for ground, color in [*((g, theme[g]) for g in ("page", "add", "del")), *rows.items()]]
            for text, color, ground, behind in [*pairs, ("pen-ink", theme["pen-ink"], "pen", theme["pen"])]:
                self.assertGreaterEqual(_contrast(color, behind), 4.5, f"{text} on {ground} in {name}")
        rest = self.html
        for _, block in themes:
            rest = rest.replace(block, "")
        self.assertNotRegex(rest, r"#[0-9a-fA-F]{6}\b|rgba?\(", "a colour outside of the two themes")


if __name__ == "__main__":
    unittest.main()
