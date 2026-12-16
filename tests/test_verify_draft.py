#!/usr/bin/env python3
"""Tests for `rk profile verify-draft` Gate 2 (path grounding) and the ReDoS guard."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import cli  # noqa: E402
from core import onboard_scanner as ob  # noqa: E402
from core import profile_loader as pl  # noqa: E402


class Gate2GroundingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-verify-draft-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        (self.ws / "docs").mkdir()
        (self.ws / "docs" / "ARCH.md").write_text("# arch\n", encoding="utf-8")
        (self.tmp / "outside.md").write_text("# secret\n", encoding="utf-8")

    def _verify(self, draft, workspace=True):
        return ob.verify_profile_draft(
            {"extends": "default", **draft},
            workspace_root=self.ws if workspace else None,
            dry_run_rules=False,
        )

    def test_missing_workspace_is_reported_as_skipped_not_pass(self):
        rep = self._verify({"ssot": {"always": ["does/not/exist.md"]}}, workspace=False)
        self.assertEqual(rep["gates"]["grounding"], "SKIPPED")
        self.assertTrue(any("SKIPPED" in w and "Gate 2" in w for w in rep["warnings"]), rep["warnings"])

    def test_existing_file_inside_workspace_passes(self):
        rep = self._verify({"ssot": {"always": ["docs/ARCH.md"]}})
        self.assertEqual(rep["gates"]["grounding"], "PASS")
        self.assertEqual([e for e in rep["errors"] if "ssot" in e], [])

    def test_missing_file_inside_workspace_fails(self):
        rep = self._verify({"ssot": {"always": ["docs/NOPE.md"]}})
        self.assertEqual(rep["gates"]["grounding"], "FAIL")
        self.assertTrue(any("not found on disk" in e for e in rep["errors"]))

    def test_absolute_path_outside_workspace_is_rejected_even_if_it_exists(self):
        rep = self._verify({"ssot": {"always": ["/etc/hosts"]}})
        self.assertFalse(rep["ok"])
        self.assertTrue(any("outside the workspace" in e for e in rep["errors"]), rep["errors"])

    def test_dotdot_escape_is_rejected_even_if_it_exists(self):
        rep = self._verify({"ssot": {"always": ["../outside.md"]}})
        self.assertTrue(any("outside the workspace" in e for e in rep["errors"]), rep["errors"])

    def test_symlink_escape_is_rejected(self):
        (self.ws / "docs" / "link.md").symlink_to(self.tmp / "outside.md")
        rep = self._verify({"ssot": {"always": ["docs/link.md"]}})
        self.assertTrue(any("outside the workspace" in e for e in rep["errors"]), rep["errors"])

    def test_topology_evidence_outside_workspace_is_rejected(self):
        draft = {
            "repos": [{"name": "a", "local_path": "."}, {"name": "b", "local_path": "."}],
            "topology": {"edges": [{"from": "a", "to": "b", "kind": "package_dep", "evidence": ["/etc/hosts"]}]},
        }
        rep = self._verify(draft)
        self.assertTrue(any("outside the workspace" in e for e in rep["errors"]), rep["errors"])


class ApplyDraftWriteOrderTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="rk-apply-draft-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        self.draft = self.tmp / "draft.json"
        self.draft.write_text(json.dumps({"id": "demo", "extends": "default"}), encoding="utf-8")
        self.dest = self.tmp / "out" / "profile.json"

    def _apply(self):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            code = cli.main(["profile", "apply-draft", str(self.draft), "--workspace", str(self.ws), "--out", str(self.dest), "--apply"])
        return code, err.getvalue()

    def test_valid_draft_is_written(self):
        code, err = self._apply()
        self.assertEqual(code, 0, err)
        self.assertTrue(self.dest.is_file())
        self.assertEqual([p.name for p in self.dest.parent.iterdir()], ["profile.json"])

    def test_invalid_result_never_reaches_the_destination(self):
        with mock.patch.object(pl, "validate_profile", side_effect=lambda prof, *a, **k: ["boom: invalid"] if (prof.get("_meta") or {}).get("resolved_via") == "explicit-path" else []):
            code, err = self._apply()
        self.assertEqual(code, 1, err)
        self.assertIn("boom: invalid", err)
        self.assertFalse(self.dest.exists(), "invalid profile must not be left at the destination")
        self.assertEqual(list(self.dest.parent.glob("*")) if self.dest.parent.exists() else [], [])

    def test_refresh_keeps_previous_profile_when_new_one_is_invalid(self):
        self.dest.parent.mkdir(parents=True)
        self.dest.write_text(json.dumps({"id": "demo", "extends": "default", "brand": {"name": "keep-me"}}), encoding="utf-8")
        before = self.dest.read_text(encoding="utf-8")
        err = io.StringIO()
        with mock.patch.object(pl, "validate_profile", side_effect=lambda prof, *a, **k: ["boom: invalid"] if (prof.get("_meta") or {}).get("resolved_via") == "explicit-path" else []):
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                code = cli.main(["profile", "apply-draft", str(self.draft), "--workspace", str(self.ws), "--out", str(self.dest), "--apply", "--refresh"])
        self.assertEqual(code, 1, err.getvalue())
        self.assertEqual(self.dest.read_text(encoding="utf-8"), before)


class RedosGuardTests(unittest.TestCase):
    def test_nested_quantifier_with_optional_tail_is_rejected(self):
        for pat in (r"(\w+\s?)+$", r"(a+)+$", r"(\w+)*x", r"([a-z]+\d*)+$", r"(?:\w+\s*)+;", r"(x+x?)+y"):
            with self.subTest(pattern=pat):
                self.assertIsNotNone(pl.check_regex_safety(pat))

    def test_ordinary_patterns_stay_allowed(self):
        for pat in (r"\w+\s?", r"(\w+,)+", r"[a-z]+(?:_[a-z]+)*", r"\bfmt\.Println\(", r"(?:foo|bar)\d+", r"^\s*import\s+\w+"):
            with self.subTest(pattern=pat):
                self.assertIsNone(pl.check_regex_safety(pat))

    def test_guard_itself_is_fast_on_hostile_patterns(self):
        start = time.perf_counter()
        pl.check_regex_safety(r"(\w+\s?)+$" * 20)
        self.assertLess(time.perf_counter() - start, 1.0)


if __name__ == "__main__":
    unittest.main()
