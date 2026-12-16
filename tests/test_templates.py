#!/usr/bin/env python3
"""Static hardening checks for the HTML board templates under `assets/`."""

from __future__ import annotations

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

    def test_only_cockpit_may_reach_the_network_and_only_esm_sh(self):
        for name in ("triage-template.html", "audit-template.html"):
            with self.subTest(template=name):
                self.assertNotIn("http", _csp(name))
        cockpit = _csp("cockpit-template.html")
        hosts = set(re.findall(r"https?://[^\s;]+", cockpit))
        self.assertEqual(hosts, {"https://esm.sh"})

    def test_cockpit_remote_diff_import_is_optional_and_falls_back(self):
        html = (ASSETS / "cockpit-template.html").read_text(encoding="utf-8")
        self.assertIn('import("https://esm.sh/', html)
        self.assertIn(".catch(function () { return null; })", html)
        self.assertRegex(html, r"offline")

    def test_audit_template_never_assigns_untrusted_kpi_text_via_innerhtml(self):
        html = (ASSETS / "audit-template.html").read_text(encoding="utf-8")
        rhs = re.findall(r"\.innerHTML\s*=\s*([^;]+);", html)
        self.assertEqual([r.strip() for r in rhs if r.strip() != '""'], [])


if __name__ == "__main__":
    unittest.main()
