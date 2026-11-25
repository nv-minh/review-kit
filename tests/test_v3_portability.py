#!/usr/bin/env python3
"""Comprehensive v3 portability, zero-config, tracker, init-wizard, and installer tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

import install  # noqa: E402
from core import (  # noqa: E402
    context_investigator,
    context_pack,
    diff_slicer,
    findings_verifier,
    init_wizard,
    pr_triage,
    probe_runner,
    profile_loader,
    render_board,
    rk_common as rk,
    spec_ingest,
)


class PortabilityV3Tests(unittest.TestCase):
    def test_5_level_profile_resolution_and_auto_match(self) -> None:
        # Auto-match built-in example-microservices profile by PR URL
        p_ex = rk.load_rules(pr_refs=["https://github.com/acme-cloud/acme-web/pull/222"])
        self.assertEqual(p_ex["id"], "example-microservices")
        self.assertEqual(p_ex["_meta"]["resolved_via"], "auto-pr-match")

        # Unknown repo falls back to zero-config default profile and infers owner
        p_def = rk.load_rules(pr_refs=["https://github.com/acme-corp/billing-api/pull/42"])
        self.assertEqual(p_def["id"], "default")
        self.assertEqual(p_def["_meta"]["resolved_via"], "default-zero-config")
        self.assertEqual(p_def["owner"], "acme-corp")

        # CWD repo `.review-kit/profile.json` wins over auto-match
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "demo-repo"
            (repo_dir / ".git").mkdir(parents=True)
            (repo_dir / ".review-kit").mkdir(parents=True)
            (repo_dir / ".review-kit" / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "review-kit.profile.v1",
                        "id": "demo-local",
                        "extends": "default",
                        "brand": {"name": "Demo App", "short": "DEMO"},
                        "owner": "demo-org",
                    }
                ),
                encoding="utf-8",
            )
            p_cwd = rk.load_rules(cwd=repo_dir)
            self.assertEqual(p_cwd["id"], "demo-local")
            self.assertEqual(p_cwd["_meta"]["resolved_via"], "cwd-repo")
            self.assertEqual(p_cwd["brand"]["short"], "DEMO")
            # Inherited default layers intact
            self.assertGreaterEqual(len(p_cwd["layers"]), 9)

        # User profile dir (`REVIEW_KIT_PROFILES_DIR`) auto-matches PR URL
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "acme"
            pdir.mkdir()
            (pdir / "profile.json").write_text(
                json.dumps(
                    {
                        "schema": "review-kit.profile.v1",
                        "id": "acme",
                        "extends": "default",
                        "owner": "acme-corp",
                        "repos": [{"name": "billing-api", "github": "acme-corp/billing-api", "role": "backend"}],
                    }
                ),
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"REVIEW_KIT_PROFILES_DIR": td}):
                p_user = rk.load_rules(pr_refs=["acme-corp/billing-api#99"])
                self.assertEqual(p_user["id"], "acme")
                self.assertEqual(p_user["_meta"]["resolved_via"], "auto-pr-match")

    def test_legacy_rules_v1_compat(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            legacy_path = Path(td) / "legacy-rules.json"
            legacy_path.write_text(
                json.dumps(
                    {
                        "schema": "mint-review-rules.v1",
                        "owner": "acme-legacy",
                        "confluence_registry": {
                            "site": "acme.atlassian.net",
                            "space_key": "ENG",
                            "folders": {"api_docs": "1001"},
                        },
                        "ssot": {
                            "review_policy": "docs/REVIEW.md",
                            "go_standards": "docs/go.md",
                        },
                        "repos": [
                            {"name": "core-api", "github": "acme-legacy/core-api", "role": "backend"}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            prof = rk.load_rules(path=legacy_path)
            self.assertEqual(prof["schema"], "review-kit.profile.v1")
            self.assertEqual(prof["owner"], "acme-legacy")
            self.assertTrue(prof["trackers"]["atlassian"]["enabled"])
            self.assertEqual(prof["trackers"]["atlassian"]["site"], "acme.atlassian.net")
            self.assertIn("docs/REVIEW.md", prof["ssot"]["always"])
            self.assertIn("docs/go.md", prof["ssot"]["by_language"]["go"])

    def test_declarative_custom_rules_engine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pfile = Path(td) / "profile.json"
            pfile.write_text(
                json.dumps(
                    {
                        "schema": "review-kit.profile.v1",
                        "id": "acme-rules",
                        "extends": "default",
                        "custom_rules": [
                            {
                                "id": "ACME-NO-LEGACY-SDK",
                                "severity": "HIGH",
                                "category": "QUALITY",
                                "file_glob": "**/*.{ts,tsx}",
                                "pattern": "from ['\"]@acme/legacy-sdk['\"]",
                                "exclude_pattern": "^\\s*import\\s+type\\b",
                                "title": "Deprecated legacy SDK import",
                                "why": "Use @acme/sdk-v2 instead.",
                                "action": "Switch import to @acme/sdk-v2.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            prof = rk.load_rules(profile=str(pfile))
            diff = (
                "diff --git a/src/hooks/usePay.ts b/src/hooks/usePay.ts\n"
                "new file mode 100644\n--- /dev/null\n+++ b/src/hooks/usePay.ts\n"
                "@@ -0,0 +1,4 @@\n"
                "+import type { Foo } from '@acme/legacy-sdk';\n"
                "+import { pay } from '@acme/legacy-sdk';\n"
                "+export const run = () => pay();\n"
            )
            sliced = diff_slicer.slice_diff_texts(
                [({"owner": "acme", "repo": "web", "number": 7, "id": "web#7", "title": "feat: pay", "author": "dev"}, diff)],
                prof,
            )
            qual = probe_runner.run_quality_probes(sliced, prof)
            hits = [f for f in qual["findings"] if f["rule_id"] == "ACME-NO-LEGACY-SDK"]
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["line"], 2)  # type-only import on line 1 skipped!

    def test_github_issues_tracker_end_to_end_without_jira(self) -> None:
        prof = rk.load_rules(profile="default")
        diff = (
            "diff --git a/app/api/invoices.py b/app/api/invoices.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/app/api/invoices.py\n"
            "@@ -0,0 +1,5 @@\n"
            "+def export_csv(limit: int = 100) -> list:\n"
            "+    return []\n"
        )
        sliced = diff_slicer.slice_diff_texts(
            [
                (
                    {
                        "owner": "acme-corp",
                        "repo": "billing-api",
                        "number": 42,
                        "id": "billing-api#42",
                        "title": "feat: CSV export for invoices (#18)",
                        "body": "Fixes #18\nImplements CSV export.",
                        "author": "alice",
                    },
                    diff,
                )
            ],
            prof,
            perspective="peer",
            reviewer_login="reviewer",
        )
        self.assertEqual(len(sliced["signals"]["github_issues"]), 1)
        self.assertEqual(sliced["signals"]["github_issues"][0]["number"], 18)

        def fake_gh_fetch(owner: str, repo: str, number: int):
            self.assertEqual((owner, repo, number), ("acme-corp", "billing-api", 18))
            return (
                {
                    "number": 18,
                    "title": "Allow exporting paid invoices to CSV",
                    "state": "open",
                    "html_url": "https://github.com/acme-corp/billing-api/issues/18",
                    "user": "pm-jane",
                    "labels": ["enhancement"],
                    "body": "## Acceptance Criteria\n- [ ] AC-1: Export must filter only paid invoices.\n- [ ] AC-2: Max 1000 rows per download.\n",
                    "comments": [{"author": "tech-lead", "body": "Please enforce UTF-8 BOM for Excel."}],
                },
                None,
            )

        with tempfile.TemporaryDirectory() as td:
            inv = context_investigator.investigate_context(
                slice_data=sliced,
                rules=prof,
                cache_dir=Path(td),
                offline=True,
                gh_issue_fetcher=fake_gh_fetch,
            )
            self.assertEqual(inv["summary"]["github_issues_hydrated"], 1)
            self.assertEqual(inv["summary"]["jira_hydrated"], 0)
            self.assertEqual(inv["site"], "")  # No Jira site leaked!

            spec = spec_ingest.ingest_specs(
                spec_id="billing-api-42",
                doc_paths=[],
                inline_texts=[],
                slice_data=sliced,
                rules=prof,
                discover_external=False,
                investigation_data=inv,
            )
            self.assertGreaterEqual(len(spec["requirements"]), 2)
            self.assertTrue(any(s["type"] == "github_issue" for s in spec["sources"]))

            probed = probe_runner.run_probes(sliced, prof, enable_local_repo_grep=False)
            qual = probe_runner.run_quality_probes(sliced, prof)
            pack = context_pack.build_llm_pack(
                slice_data=sliced, rules=prof, probe_data=probed, quality_data=qual, spec_data=spec
            )
            self.assertEqual(pack["schema"], "review-kit.llm-pack.v1")
            self.assertIn("rk-biz", pack["routing"]["active_lenses"])
            self.assertIn("python", pack["languages"])
            self.assertEqual(pack["recommended_ssot_docs"], [])  # Zero Mint docs leaked!

            board = findings_verifier.verify_and_assemble(
                slice_data=sliced, probe_data=probed, rules=prof, quality_data=qual, spec_data=spec
            )
            tb = board["ticket_brief"]
            self.assertEqual(tb["ticket_key"], "acme-corp/billing-api#18")
            self.assertEqual(tb["ticket_url"], "https://github.com/acme-corp/billing-api/issues/18")
            self.assertNotIn("acme-cloud", json.dumps(board).lower())

            # Cockpit renders cleanly with zero legacy brand strings
            html, fname = render_board.render_html(board, rules=prof)
            self.assertTrue(fname.endswith("-cockpit.html"))
            self.assertNotIn("Mint PR Review Cockpit", html)
            self.assertNotIn("mint-review-decisions", html)

    def test_init_wizard_multi_repo_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "acme-ws"
            api = ws / "billing-api"
            web = ws / "billing-web"
            for rdir, remote in (
                (api, "git@github.com:acme-corp/billing-api.git"),
                (web, "https://github.com/acme-corp/billing-web.git"),
            ):
                rdir.mkdir(parents=True)
                subprocess.run(["git", "-C", str(rdir), "init", "-q"], check=True)
                subprocess.run(["git", "-C", str(rdir), "remote", "add", "origin", remote], check=True)
            (api / "pyproject.toml").write_text("[project]\nname='billing'\n", encoding="utf-8")
            (api / "REVIEW.md").write_text("# Review Guide\n", encoding="utf-8")
            (web / "package.json").write_text('{"dependencies":{"next":"15.0.0","react":"19.0.0"}}', encoding="utf-8")
            (web / "next.config.mjs").write_text("export default {};\n", encoding="utf-8")

            prof = init_wizard.generate_profile_for_path(ws, brand_name="Acme Billing")
            self.assertEqual(prof["schema"], "review-kit.profile.v1")
            self.assertEqual(prof["owner"], "acme-corp")
            self.assertEqual(len(prof["repos"]), 2)
            roles = {r["name"]: r["role"] for r in prof["repos"]}
            self.assertEqual(roles["billing-api"], "backend")
            self.assertEqual(roles["billing-web"], "frontend")
            self.assertIn("billing-api/REVIEW.md", prof["ssot"]["always"])
            self.assertEqual(prof["trackers"]["figma"]["client_frameworks"], "react,nextjs")

            # Write & reload through profile_loader to confirm inheritance validates cleanly
            out_p = ws / ".review-kit" / "profile.json"
            out_p.parent.mkdir(parents=True)
            out_p.write_text(json.dumps(prof), encoding="utf-8")
            loaded = rk.load_rules(profile=str(out_p))
            self.assertEqual(loaded["id"], prof["id"])
            self.assertEqual(profile_loader.validate_profile(loaded), [])

    def test_multi_harness_installer_all_targets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cli_dir = base / "bin"
            claude_dir = base / "claude"
            ag_dir = base / "ag-plugins"
            proj_dir = base / "my-proj"
            proj_dir.mkdir()

            # Dry-run creates nothing
            code, lines = install.link_targets(
                ["cli", "claude", "antigravity", "project"],
                apply=False,
                cli_dir=cli_dir,
                claude_dir=claude_dir,
                ag_plugins_dir=ag_dir,
                project_dir=proj_dir,
            )
            self.assertEqual(code, 0)
            self.assertFalse((cli_dir / "rk").exists())
            self.assertFalse((ag_dir / "review-kit" / "plugin.json").exists())

            # Apply links everything cleanly
            code, _ = install.link_targets(
                ["cli", "claude", "antigravity", "project"],
                apply=True,
                cli_dir=cli_dir,
                claude_dir=claude_dir,
                ag_plugins_dir=ag_dir,
                project_dir=proj_dir,
            )
            self.assertEqual(code, 0)
            self.assertTrue((cli_dir / "rk").is_symlink())
            self.assertTrue((claude_dir / "skills" / "rk-orchestrator").is_symlink())
            self.assertTrue((ag_dir / "review-kit" / "plugin.json").is_file())
            self.assertTrue((ag_dir / "review-kit" / "skills" / "rk-orchestrator").is_symlink())
            self.assertTrue((proj_dir / ".agents" / "skills" / "rk-triage").is_symlink())

            # Unlink removes all owned links cleanly
            code, _ = install.unlink_targets(
                ["cli", "claude", "antigravity", "project"],
                apply=True,
                cli_dir=cli_dir,
                claude_dir=claude_dir,
                ag_plugins_dir=ag_dir,
                project_dir=proj_dir,
            )
            self.assertEqual(code, 0)
            self.assertFalse((cli_dir / "rk").exists())
            self.assertFalse((ag_dir / "review-kit" / "plugin.json").exists())
            self.assertFalse((claude_dir / "skills" / "rk-orchestrator").exists())

    def test_dynamic_triage_dag_stack_order_and_brand(self) -> None:
        prof = rk.load_rules(profile="default")
        prof["brand"] = {"name": "Acme Payments", "short": "ACME", "ui_lang": "vi"}
        prs = [
            {"owner": "acme", "repo": "payments-api", "number": 10, "title": "feat: api", "author": "a", "base": "main", "head": "f1", "additions": 100, "deletions": 10},
            {"owner": "acme", "repo": "payments-web", "number": 11, "title": "feat: web", "author": "b", "base": "main", "head": "f2", "additions": 50, "deletions": 5},
        ]
        board = pr_triage.build_stack_graph_and_rank(prs, prof)
        self.assertEqual(board["schema"], "review-kit.triage.v1")
        self.assertEqual(board["stack_order"], ["payments-api", "payments-web"])
        self.assertEqual(board["project_brand"]["short"], "ACME")
        html, fname = render_board.render_html(board, rules=prof)
        self.assertIn("payments-api", html)
        self.assertNotIn("acme-backend", html)
        self.assertNotIn("acme-web", html)


if __name__ == "__main__":
    unittest.main()
