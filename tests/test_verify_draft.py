#!/usr/bin/env python3
"""Tests for `rk profile verify-draft` (path grounding, rule dry run), `apply-draft --refresh` and the ReDoS guard."""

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


class RefreshKeepsWhatThePersonWroteTests(unittest.TestCase):
    """A refresh adds what the scan found. It does not remove or reset anything in the existing profile."""

    WEB_CALLS_API = {"from": "web", "to": "api", "kind": "http_rpc_call", "evidence": ["web/client.ts"], "trigger_layers": ["L1"]}

    def refresh(self, existing, **draft):
        return ob.apply_profile_draft({"id": "demo", **draft}, existing={"id": "demo", "extends": "default", **existing}, refresh=True)

    def test_fields_of_a_repo_are_kept_and_its_new_place_is_used(self):
        mine = {"name": "api", "github": "acme/api", "local_path": "old/api", "role": "be-bff", "default_branch": "develop", "stack_order": 1, "skip_layers": ["L4"]}
        found = {"name": "api", "github": "me/api", "local_path": "api", "role": "backend", "default_branch": "main", "stack_order": 1, "languages": ["go"]}
        self.assertEqual(self.refresh({"repos": [mine]}, repos=[found])["repos"], [{**mine, "local_path": "api", "languages": ["go"]}])

    def test_a_renamed_folder_is_still_the_same_repo(self):
        mine = {"name": "API", "github": "acme/backend", "local_path": "api", "role": "be-bff"}
        found = {"name": "backend", "github": "Acme/Backend", "local_path": "backend", "role": "backend"}
        self.assertEqual([(r["name"], r["local_path"], r["role"]) for r in self.refresh({"repos": [mine]}, repos=[found])["repos"]], [("API", "backend", "be-bff")])

    def test_a_repo_that_this_scan_did_not_see_is_kept(self):
        existing = [{"name": "docs", "github": "acme/docs", "stack_order": 1}, {"name": "api", "github": "acme/api", "stack_order": 2}]
        found = [{"name": "api", "github": "acme/api", "stack_order": 1}, {"name": "web", "github": "acme/web", "stack_order": 2}]
        repos = self.refresh({"repos": existing}, repos=found)["repos"]
        self.assertEqual([(r["name"], r["stack_order"]) for r in repos], [("docs", 1), ("api", 2), ("web", 3)])

    def test_topology_that_this_scan_did_not_see_is_kept(self):
        repos = [{"name": "web", "github": "acme/web", "stack_order": 1}, {"name": "api", "github": "acme/api", "stack_order": 2}]
        found = [
            {"from": "web", "to": "api", "kind": "http_rpc_call", "evidence": ["web/api.ts"], "trigger_layers": ["L1", "L3"], "confidence": "likely"},
            {"from": "web", "to": "api", "kind": "graphql_client", "evidence": ["web/codegen.ts"]},
        ]
        merged = self.refresh({"repos": repos, "topology": {"edges": [self.WEB_CALLS_API]}}, repos=repos, topology={"discovery_mode": "deterministic-init", "edges": found})
        self.assertEqual(merged["topology"]["edges"], [{**self.WEB_CALLS_API, "evidence": ["web/api.ts"], "confidence": "likely"}, found[1]])
        merged = self.refresh({"repos": repos, "topology": {"edges": [self.WEB_CALLS_API]}}, repos=repos, topology={"edges": found[1:]})
        self.assertEqual(merged["topology"]["edges"], [self.WEB_CALLS_API, found[1]])
        for nothing in ({"edges": []}, {"discovery_mode": "ai-onboard"}):
            self.assertEqual(self.refresh({"repos": repos, "topology": {"edges": [self.WEB_CALLS_API]}}, topology=nothing)["topology"]["edges"], [self.WEB_CALLS_API])
        # The order follows all the edges: `api` has to be reviewed before `web`, which calls it.
        self.assertEqual([(r["name"], r["stack_order"]) for r in merged["repos"]], [("api", 1), ("web", 2)])

    def test_stack_settings_are_kept(self):
        merged = self.refresh(
            {"stacks_config": {"graphql": {"check_user_errors": True}}},
            stacks_config={"graphql": {"client": "auto", "check_user_errors": False}, "proto_grpc": {"proto_repo": "proto"}},
        )
        self.assertEqual(merged["stacks_config"], {"graphql": {"client": "auto", "check_user_errors": True}, "proto_grpc": {"proto_repo": "proto"}})

    def test_spec_folders_and_layers_that_the_draft_adds_are_not_lost(self):
        merged = self.refresh(
            {"ssot": {"always": ["REVIEW.md"], "local_spec_dirs": ["specs"]}},
            ssot={"always": ["AGENTS.md"], "local_spec_dirs": ["specs", "rfcs"]},
            layers=[{"id": "L0", "patterns_append": ["contracts/"]}],
            generated_patterns_append=["gen/"],
        )
        self.assertEqual((merged["ssot"]["always"], merged["ssot"]["local_spec_dirs"]), (["REVIEW.md", "AGENTS.md"], ["specs", "rfcs"]))
        self.assertEqual((merged["layers"], merged["generated_patterns_append"]), ([{"id": "L0", "patterns_append": ["contracts/"]}], ["gen/"]))

    def test_the_command_names_what_the_scan_did_not_find(self):
        tmp = Path(tempfile.mkdtemp(prefix="rk-refresh-")).resolve()
        self.addCleanup(shutil.rmtree, tmp, True)
        (tmp / "ws" / "api" / ".git").mkdir(parents=True)
        dest = tmp / "profile.json"
        repos = [{"name": n, "github": f"acme/{n}", "local_path": n} for n in ("api", "docs")]
        existing = {"schema": "review-kit.profile.v1", "id": "demo", "extends": "default", "repos": repos, "topology": {"edges": [self.WEB_CALLS_API]}}
        draft = tmp / "draft.json"
        draft.write_text(json.dumps({"id": "demo", "extends": "default", "repos": repos[:1]}), encoding="utf-8")
        for command in (["init", str(tmp / "ws")], ["profile", "apply-draft", str(draft), "--workspace", str(tmp / "ws"), "--apply"]):
            with self.subTest(command=command[0]):
                dest.write_text(json.dumps(existing), encoding="utf-8")
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    code = cli.main([*command, "--out", str(dest), "--refresh"])
                self.assertEqual(code, 0, out.getvalue())
                self.assertIn("kept, but not found by this scan: repo docs; topology web -> api (http_rpc_call)", out.getvalue())
                self.assertEqual([r["name"] for r in json.loads(dest.read_text(encoding="utf-8"))["repos"]], ["api", "docs"])


class RuleDryRunTests(unittest.TestCase):
    def setUp(self):
        self.ws = Path(tempfile.mkdtemp(prefix="rk-dry-run-")).resolve()
        self.addCleanup(shutil.rmtree, self.ws, True)

    def dry_run(self, rule, files, **kw):
        for name, text in files.items():
            (self.ws / name).parent.mkdir(parents=True, exist_ok=True)
            (self.ws / name).write_text(text, encoding="utf-8")
        repos = [{"name": n, "local_path": n} for n in sorted({name.split("/")[0] for name in files})]
        draft = {"extends": "default", "id": "demo", "repos": repos, "proposed_rules": [{"id": "R-1", "severity": "HIGH", "title": "t", **rule}]}
        report = ob.verify_profile_draft(draft, workspace_root=self.ws, **kw)
        return report, report["rule_dry_run"][0]

    def test_a_rule_that_the_guard_rejected_is_not_run(self):
        for rule in ({"pattern": r"(\w+\s?)+$"}, {"mode": "import_boundary", "forbidden_imports": [r"re:(\w+\s?)+$"]}):
            with self.subTest(rule=rule):
                report, result = self.dry_run(rule, {"api/a.go": 'import "aaa bbb"\n'})
                self.assertFalse(report["ok"])
                self.assertEqual((result["status"], result["files_scanned"]), ("NOT_RUN", 0))
                self.assertIn("ReDoS", result["error"])

    def test_every_repo_is_scanned(self):
        files = {f"api/f{i}.go": "package api\n" for i in range(5)}
        _, result = self.dry_run({"pattern": r"fmt\.Println"}, {**files, "web/main.go": "fmt.Println()\n"}, max_dry_run_files=3)
        self.assertEqual((result["status"], result["hit_files"], result["files_scanned"]), ("REVIEW", 1, 4))


class RedosGuardTests(unittest.TestCase):
    def test_nested_quantifier_with_optional_tail_is_rejected(self):
        for pat in (r"(\w+\s?)+$", r"(a+)+$", r"(\w+)*x", r"([a-z]+\d*)+$", r"(?:\w+\s*)+;", r"(x+x?)+y"):
            with self.subTest(pattern=pat):
                self.assertIsNotNone(pl.check_regex_safety(pat))

    def test_a_loop_that_matches_a_text_in_two_ways_is_rejected(self):
        for pat in (
            r"(\w|\w\w)+$", r"(.|\s)*x", r"(\d{1,3})+$", r"(\d{2,3})+$", r"(a|ab|b)+$", r"(?:\w+\.|this\.)+$", r"(a?b?)*$", r"((a|b)*c?)*$",
            r"(?:\s*foo\s*)*$", r"(?i:(?:a|AA)+)$", r"(?s)(?:.|\n)*x", r"x(?=(a|aa)+$)", r"(?:ế|\w\w)+$", r"(?:x{5,9})+$", r"(?:[^x]|\n)+$", r"(?:(a)|\1|b)+$",
        ):
            with self.subTest(pattern=pat):
                self.assertIsNotNone(pl.check_regex_safety(pat))

    def test_ordinary_patterns_stay_allowed(self):
        for pat in (
            r"\w+\s?", r"(\w+,)+", r"[a-z]+(?:_[a-z]+)*", r"\bfmt\.Println\(", r"(?:foo|bar)\d+", r"^\s*import\s+\w+",
            r"(?:foo|for)+$", r"(?:[A-Z]|[A-Z][a-z]+)+$", r"(\d{3})+$", r"(?:\d{1,3}\.)+$", r"(?:\s|\n)*x", r"(?:.|\n)*x", r"(?:(?!foo).)*x",
            r"""(?:"[^"]*"|'[^']*'|[^"'])*$""", r"(?:/[^/]+)+/?$", r"(?:\w+\s+)*x", r"(?:[a-z]\d|[a-z]_)+$", r"a?a?a?b", r"(?:ab|a){1,3}c", r"(a+)\1b", r"(?:é|\w)+$", r"(?:\w{40})+$", r"(?:(?:\d{1,3}\.){3}\d{1,3},)+$",
            r"(?:(?>\w+)\s)+$", r"(?:\w++\s?)+$",  # Python 3.11
        ):
            with self.subTest(pattern=pat):
                self.assertIsNone(pl.check_regex_safety(pat))

    def test_guard_itself_is_fast_on_hostile_patterns(self):
        words = "|".join(f"a{i}b" for i in range(110))
        for pat in (r"(\w+\s?)+$" * 20, f"({words})+$", "(" * 100 + "a" + "{1,2})" * 60 + ")" * 40, "(" * 240 + "a" + ")" * 240 + "+", "(?:a?" * 80 + ")*" * 80):
            with self.subTest(pattern=pat[:20]):
                start = time.process_time()
                pl.check_regex_safety(pat)
                self.assertLess(time.process_time() - start, 0.5)


if __name__ == "__main__":
    unittest.main()
