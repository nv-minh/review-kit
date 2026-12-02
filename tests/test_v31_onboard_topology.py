#!/usr/bin/env python3
"""Unit & integration tests for Review Kit v3.1 AI Onboarding & Cross-Repo Topology."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import cli, context_pack, init_wizard, onboard_scanner, pr_triage, probe_runner, profile_loader, rk_common as rk


def _git_init_and_commit(repo_dir: Path, remote_url: str) -> None:
    subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test User"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "remote", "add", "origin", remote_url], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", "init"], check=True)


def _create_4repo_workspace(ws: Path) -> None:
    proto = ws / "acme-proto"
    be = ws / "acme-backend"
    fe = ws / "acme-frontend"
    infra = ws / "acme-infra"
    for d in (proto, be, fe, infra):
        d.mkdir(parents=True, exist_ok=True)

    # 1. Contract / protobuf repo
    (proto / "buf.yaml").write_text("version: v1\n", encoding="utf-8")
    (proto / "go.mod").write_text("module github.com/acme-corp/acme-proto\n\ngo 1.22\n", encoding="utf-8")
    (proto / "billing" / "v1").mkdir(parents=True)
    (proto / "billing" / "v1" / "billing.proto").write_text(
        'syntax = "proto3";\nservice BillingService { rpc CreateInvoice(Req) returns (Res); }\n',
        encoding="utf-8",
    )

    # 2. Backend Go + GraphQL repo depending on acme-proto
    (be / "REVIEW.md").write_text("# Backend Review Policy\n- Never use fmt.Println in handlers.\n", encoding="utf-8")
    (be / "go.mod").write_text(
        "module github.com/acme-corp/acme-backend\n\n"
        "require (\n"
        "\tgithub.com/acme-corp/acme-proto v0.4.2\n"
        ")\n",
        encoding="utf-8",
    )
    (be / "graph").mkdir()
    (be / "graph" / "schema.graphql").write_text("type Query { invoice(id: ID!): String }\n", encoding="utf-8")
    (be / "internal" / "billing").mkdir(parents=True)
    (be / "internal" / "billing" / "handler.go").write_text(
        "package billing\n\nfunc CreateInvoice() error {\n\t// CreateInvoice caller\n\treturn nil\n}\n",
        encoding="utf-8",
    )
    (be / "internal" / "billing" / "legacy.go").write_text(
        'package billing\nimport "fmt"\nfunc debugLog() { fmt.Println("debug") }\n',
        encoding="utf-8",
    )

    # 3. Frontend Next.js + urql repo consuming BE GraphQL
    (fe / "package.json").write_text(
        json.dumps(
            {
                "name": "@acme/web",
                "dependencies": {"next": "15.0.0", "react": "19.0.0", "urql": "4.0.0", "graphql": "16.8.0"},
                "scripts": {"codegen": "graphql-codegen"},
            }
        ),
        encoding="utf-8",
    )
    (fe / "codegen.ts").write_text(
        'export default { schema: "../acme-backend/graph/schema.graphql", documents: "src/**/*.tsx" };\n',
        encoding="utf-8",
    )
    (fe / "src" / "components").mkdir(parents=True)
    for i in range(18):
        (fe / "src" / "components" / f"Item{i}.tsx").write_text(
            f'export function Item{i}() {{ return <div className="box">{i}</div>; }}\n',
            encoding="utf-8",
        )

    # 4. Infra Helm repo deploying BE & FE
    (infra / "charts" / "acme").mkdir(parents=True)
    (infra / "charts" / "acme" / "Chart.yaml").write_text("apiVersion: v2\nname: acme\nversion: 0.1.0\n", encoding="utf-8")
    (infra / "charts" / "acme" / "values.yaml").write_text(
        "services:\n  backend:\n    image: ghcr.io/acme-corp/acme-backend:latest\n"
        "  frontend:\n    image: ghcr.io/acme-corp/acme-frontend:latest\n",
        encoding="utf-8",
    )

    _git_init_and_commit(proto, "git@github.com:acme-corp/acme-proto.git")
    _git_init_and_commit(be, "git@github.com:acme-corp/acme-backend.git")
    _git_init_and_commit(fe, "git@github.com:acme-corp/acme-frontend.git")
    _git_init_and_commit(infra, "git@github.com:acme-corp/acme-infra.git")


class OnboardAndTopologyV31Tests(unittest.TestCase):
    def test_onboard_pack_detects_4_repo_topology_and_stack_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "acme-workspace"
            _create_4repo_workspace(ws)

            pack = onboard_scanner.build_onboard_pack(ws)
            self.assertEqual(pack["schema"], "review-kit.onboard-pack.v1")
            self.assertEqual(pack["repo_count"], 4)
            self.assertEqual(pack["primary_owner"], "acme-corp")

            edge_triples = {
                (e["from"], e["to"], e["kind"]) for e in pack["deterministic_candidate_edges"]
            }
            self.assertIn(("acme-backend", "acme-proto", "proto_module"), edge_triples)
            self.assertIn(("acme-frontend", "acme-backend", "graphql_client"), edge_triples)
            self.assertIn(("acme-infra", "acme-backend", "deploy_helm"), edge_triples)
            self.assertIn(("acme-infra", "acme-frontend", "deploy_helm"), edge_triples)

            # Topological stack order: proto < backend < frontend < infra
            order = pack["suggested_stack_order"]
            self.assertLess(order["acme-proto"], order["acme-backend"])
            self.assertLess(order["acme-backend"], order["acme-frontend"])
            self.assertLess(order["acme-backend"], order["acme-infra"])
            self.assertEqual(pack["cycle_repos"], [])

            # Auto-derived stacks_config
            sc = pack["suggested_stacks_config"]
            self.assertEqual(sc["proto_grpc"]["proto_module"], "github.com/acme-corp/acme-proto")
            self.assertEqual(sc["proto_grpc"]["proto_repo"], "acme-proto")
            self.assertEqual(sc["graphql"]["client"], "urql")

    def test_verify_draft_blocks_hallucinated_paths_and_flags_noisy_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "acme-workspace"
            _create_4repo_workspace(ws)
            draft = init_wizard.generate_profile_for_path(ws, brand_name="Acme")

            # 1. Inject hallucinated SSOT path, bad evidence file, and invalid regex -> MUST FAIL
            bad_draft = json.loads(json.dumps(draft))
            bad_draft["ssot"]["always"].append("acme-backend/NON_EXISTENT.md")
            bad_draft["topology"]["edges"][0]["evidence"].append("acme-backend/FAKE_FILE.go:12")
            bad_draft["proposed_rules"] = [
                {
                    "id": "ACME-BAD-REGEX",
                    "severity": "MEDIUM",
                    "pattern": "[unclosed(",
                    "title": "Broken regex",
                }
            ]
            bad_report = onboard_scanner.verify_profile_draft(bad_draft, workspace_root=ws)
            self.assertFalse(bad_report["ok"])
            joined = "\n".join(bad_report["errors"])
            self.assertIn("NON_EXISTENT.md", joined)
            self.assertIn("FAKE_FILE.go:12", joined)
            self.assertIn("invalid regex", joined)

            # 2. Valid draft with 3 proposed rules: CLEAN (0 hits), REVIEW (1 hit), NOISY (>15 hits)
            draft["proposed_rules"] = [
                {
                    "id": "ACME-CLEAN-RULE",
                    "severity": "HIGH",
                    "file_glob": "**/*.go",
                    "pattern": r"panic\(",
                    "title": "Avoid panic in Go",
                },
                {
                    "id": "ACME-NO-FMT-PRINTLN",
                    "severity": "MEDIUM",
                    "file_glob": "**/*.go",
                    "pattern": r"\bfmt\.Println\(",
                    "title": "Use structured logger instead of fmt.Println",
                },
                {
                    "id": "ACME-TOO-NOISY-DIV",
                    "severity": "LOW",
                    "file_glob": "**/*.tsx",
                    "pattern": r"<div\b",
                    "title": "Way too broad rule",
                },
            ]
            good_report = onboard_scanner.verify_profile_draft(draft, workspace_root=ws)
            self.assertTrue(good_report["ok"], good_report["errors"])
            by_id = {r["id"]: r for r in good_report["rule_dry_run"]}
            self.assertEqual(by_id["ACME-CLEAN-RULE"]["status"], "CLEAN")
            self.assertEqual(by_id["ACME-CLEAN-RULE"]["hit_files"], 0)
            self.assertEqual(by_id["ACME-NO-FMT-PRINTLN"]["status"], "REVIEW")
            self.assertEqual(by_id["ACME-NO-FMT-PRINTLN"]["hit_files"], 1)
            self.assertEqual(by_id["ACME-TOO-NOISY-DIV"]["status"], "NOISY_WARNING")
            self.assertGreater(by_id["ACME-TOO-NOISY-DIV"]["hit_files"], 15)

    def test_apply_draft_refresh_preserves_user_trackers_and_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "acme-workspace"
            _create_4repo_workspace(ws)
            draft = init_wizard.generate_profile_for_path(ws, brand_name="Acme")
            draft["proposed_rules"] = [
                {
                    "id": "ACME-KEEP-ME",
                    "severity": "HIGH",
                    "file_glob": "**/*.go",
                    "pattern": r"\bfmt\.Println\(",
                    "title": "No fmt.Println",
                    "status": "proposed",
                },
                {
                    "id": "ACME-SKIP-ME",
                    "severity": "LOW",
                    "file_glob": "**/*.tsx",
                    "pattern": r"<div",
                    "title": "Too noisy",
                },
            ]
            draft["questions"] = ["Do you use Jira?"]

            existing = {
                "schema": "review-kit.profile.v1",
                "id": "acme-workspace",
                "extends": "default",
                "brand": {"name": "Custom Brand", "short": "CB", "ui_lang": "en", "comment_lang": "ja"},
                "trackers": {
                    "github_issues": {"enabled": True},
                    "atlassian": {"enabled": True, "site": "acme.atlassian.net", "space_key": "ENG"},
                    "figma": {"enabled": True, "files": {"main": "https://figma.com/design/abc"}},
                },
                "custom_probes": ["probes.py"],
                "custom_rules": [
                    {"id": "EXISTING-USER-RULE", "severity": "HIGH", "pattern": "TODO_LEGACY", "title": "Keep old rule"}
                ],
                "ssot": {"always": ["acme-backend/CUSTOM_DOC.md"], "by_language": {}},
            }

            merged = onboard_scanner.apply_profile_draft(
                draft,
                existing=existing,
                refresh=True,
                accept_rule_ids=["ACME-KEEP-ME"],
            )
            self.assertNotIn("proposed_rules", merged)
            self.assertNotIn("questions", merged)
            # Preserved user-curated sections
            self.assertEqual(merged["brand"]["name"], "Custom Brand")
            self.assertEqual(merged["trackers"]["atlassian"]["site"], "acme.atlassian.net")
            self.assertEqual(merged["trackers"]["figma"]["files"]["main"], "https://figma.com/design/abc")
            self.assertEqual(merged["custom_probes"], ["probes.py"])
            self.assertIn("acme-backend/CUSTOM_DOC.md", merged["ssot"]["always"])
            self.assertIn("acme-backend/REVIEW.md", merged["ssot"]["always"])
            # Rules merged cleanly: existing + accepted only
            rule_ids = [r["id"] for r in merged["custom_rules"]]
            self.assertEqual(rule_ids, ["EXISTING-USER-RULE", "ACME-KEEP-ME"])
            # Topology refreshed
            self.assertGreaterEqual(len(merged["topology"]["edges"]), 4)

    def test_topology_wired_into_probe_triage_and_llm_pack(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "acme-workspace"
            _create_4repo_workspace(ws)
            prof_raw = init_wizard.generate_profile_for_path(ws, brand_name="Acme")
            prof_path = ws / ".review-kit" / "profile.json"
            prof_path.parent.mkdir(parents=True)
            prof_path.write_text(json.dumps(prof_raw), encoding="utf-8")
            prof = rk.load_rules(profile=str(prof_path))

            # 1. Probe runner uses topology.edges for both cross-repo callers AND downstream infra platform_checks
            slice_data = {
                "schema": "review-kit.slice.v1",
                "profile_id": prof["id"],
                "review_id": "acme-multi",
                "title": "Add CreateInvoice + migration",
                "prs": [
                    {"id": "acme-proto#5", "repo": "acme-proto", "number": 5, "owner": "acme-corp"},
                    {"id": "acme-backend#10", "repo": "acme-backend", "number": 10, "owner": "acme-corp"},
                ],
                "stats": {
                    "pr_count": 2,
                    "prod_loc": 40,
                    "real_loc": 40,
                    "logic_files": 2,
                    "layer_file_counts": {"L0": 1, "L1": 1},
                },
                "logic_files": [
                    {
                        "repo": "acme-proto",
                        "pr_id": "acme-proto#5",
                        "filename": "billing/v1/billing.proto",
                        "layer_id": "L1",
                        "patch": "@@ -1,2 +1,3 @@\n service BillingService {\n+  rpc CreateInvoice(Req) returns (Res);\n }\n",
                    },
                    {
                        "repo": "acme-backend",
                        "pr_id": "acme-backend#10",
                        "filename": "migrations/001_invoices.sql",
                        "layer_id": "L0",
                        "patch": "@@ -0,0 +1,2 @@\n+CREATE TABLE invoices (id BIGINT PRIMARY KEY);\n",
                    },
                ],
            }
            probed = probe_runner.run_probes(slice_data, prof, workspace_root=ws, enable_local_repo_grep=True)
            consumer_repos = [c["consumer_repo"] for c in probed["cross_repo_consumers"]]
            self.assertTrue(
                any("acme-backend" in cr for cr in consumer_repos),
                f"Expected acme-backend consumer trace via topology, got {consumer_repos}",
            )
            pchecks = probed["platform_checks"]
            self.assertTrue(
                any(pc.get("repo") == "acme-infra" and pc.get("source_repo") == "acme-backend" for pc in pchecks),
                f"Expected topology-driven downstream acme-infra platform check, got {pchecks}",
            )

            # 2. context_pack includes filtered workspace_topology
            pack = context_pack.build_llm_pack(slice_data=slice_data, rules=prof, probe_data=probed)
            self.assertIn("workspace_topology", pack)
            self.assertTrue(any(e["from"] == "acme-backend" and e["to"] == "acme-proto" for e in pack["workspace_topology"]))

            # 3. pr_triage builds ticket-linked topology_dep DAG edges and ranks upstream first
            prs = [
                {
                    "owner": "acme-corp",
                    "repo": "acme-frontend",
                    "number": 20,
                    "title": "[BILL-42] Invoice UI",
                    "head": "feat/bill-42-ui",
                    "base": "main",
                    "additions": 80,
                    "deletions": 10,
                },
                {
                    "owner": "acme-corp",
                    "repo": "acme-backend",
                    "number": 10,
                    "title": "[BILL-42] Invoice API",
                    "head": "feat/bill-42-api",
                    "base": "main",
                    "additions": 120,
                    "deletions": 5,
                },
                {
                    "owner": "acme-corp",
                    "repo": "acme-proto",
                    "number": 5,
                    "title": "[BILL-42] Invoice proto",
                    "head": "feat/bill-42-proto",
                    "base": "main",
                    "additions": 25,
                    "deletions": 0,
                },
            ]
            triage = pr_triage.build_stack_graph_and_rank(prs, prof)
            ranked_ids = [p["id"] for p in triage["prs"]]
            self.assertEqual(ranked_ids, ["acme-proto#5", "acme-backend#10", "acme-frontend#20"])
            topo_dag_edges = {(e["from"], e["to"], e["kind"]) for e in triage["edges"]}
            self.assertIn(("acme-backend#10", "acme-proto#5", "topology_dep"), topo_dag_edges)
            self.assertIn(("acme-frontend#20", "acme-backend#10", "topology_dep"), topo_dag_edges)

    def test_cli_scan_pack_verify_and_apply_draft_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "acme-workspace"
            _create_4repo_workspace(ws)
            pack_out = Path(td) / "onboard-pack.json"
            draft_path = Path(td) / "profile-draft.json"
            dest_prof = ws / ".review-kit" / "profile.json"

            # 1. CLI --scan-pack
            rc = cli.main(["init", str(ws), "--scan-pack", "--out", str(pack_out)])
            self.assertEqual(rc, 0)
            self.assertTrue(pack_out.is_file())
            pack_data = json.loads(pack_out.read_text(encoding="utf-8"))
            self.assertEqual(pack_data["schema"], "review-kit.onboard-pack.v1")

            # 2. Write AI draft and run CLI verify-draft + apply-draft
            draft = init_wizard.generate_profile_for_path(ws, brand_name="Acme CLI")
            draft["proposed_rules"] = [
                {
                    "id": "ACME-NO-FMT-PRINTLN",
                    "severity": "MEDIUM",
                    "file_glob": "**/*.go",
                    "pattern": r"\bfmt\.Println\(",
                    "title": "Avoid fmt.Println",
                }
            ]
            draft_path.write_text(json.dumps(draft, indent=2), encoding="utf-8")

            rc_v = cli.main(["profile", "verify-draft", str(draft_path), "--workspace", str(ws)])
            self.assertEqual(rc_v, 0)

            # Dry-run apply does not write
            rc_dry = cli.main(["profile", "apply-draft", str(draft_path), "--workspace", str(ws), "--out", str(dest_prof)])
            self.assertEqual(rc_dry, 0)
            self.assertFalse(dest_prof.exists())

            # Real --apply writes & validates cleanly
            rc_apply = cli.main(
                [
                    "profile",
                    "apply-draft",
                    str(draft_path),
                    "--workspace",
                    str(ws),
                    "--out",
                    str(dest_prof),
                    "--accept-rules",
                    "ACME-NO-FMT-PRINTLN",
                    "--apply",
                ]
            )
            self.assertEqual(rc_apply, 0)
            self.assertTrue(dest_prof.is_file())
            written = json.loads(dest_prof.read_text(encoding="utf-8"))
            self.assertEqual([r["id"] for r in written["custom_rules"]], ["ACME-NO-FMT-PRINTLN"])
            self.assertEqual(profile_loader.validate_profile(rk.load_rules(profile=str(dest_prof))), [])


if __name__ == "__main__":
    unittest.main()
