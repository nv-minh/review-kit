#!/usr/bin/env python3
"""Unit & integration tests for Review Kit v3.2 optimizations & capabilities.

Covers:
  1. Pillar A: v3.1 platform_checks.plane & data_risk_score fixes, ReDoS guard,
     and one-shot concurrent `rk prepare` Stage 0 pipeline + `--ci --fail-on`.
  2. Pillar B: Read-only local Git slicing (`--git-range`, `--staged`),
     Round 2+ Incremental Delta Re-Review (`NEW`/`STILL_OPEN`/`RESOLVED` +
     >=50% Round-2 llm-pack token reduction), and Markdown + SARIF 2.1.0 exporters.
  3. Pillar C: 4 declarative rule modes (`forbid`, `require_in_file`, `import_boundary`,
     `naming`), `coding_conventions[]` disk exemplar verification, `style_signals`
     mining (linter configs + idioms + exemplars), and language/layer filtering in llm-pack.
  4. Pillar D: Tricorder `metrics.json` feedback loop (`rk profile metrics`, noisy
     rule tagging, opt-in auto-downgrade, and strict immunity for protected rules).
  5. Pillar E: Cockpit HTML rendering (Workspace Topology SVG hook, Dark theme,
     `/` search input, Copy Markdown, Delta banner, zero residual Mint copy).
"""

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

from core import cli
from core import context_pack as cp
from core import delta_tracker as dt_mod
from core import diff_slicer as ds
from core import exporters
from core import findings_verifier as fv
from core import onboard_scanner as ob
from core import pipeline_runner as prun
from core import probe_runner as pr_mod
from core import profile_loader as pl
from core import render_board as rb
from core import review_action as ra
from core import rk_common as rk


def _git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(cwd), *args],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _init_temp_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-b", "main")
    _git(repo_dir, "config", "user.name", "Test Bot")
    _git(repo_dir, "config", "user.email", "bot@example.com")


class OptimizationV32Tests(unittest.TestCase):
    def test_redos_guard_blocks_catastrophic_regex_and_allows_real_profiles(self) -> None:
        self.assertIsNotNone(pl.check_regex_safety(r"(a+)+$"))
        self.assertIsNotNone(pl.check_regex_safety(r"(\w+)+foo"))
        self.assertIsNotNone(pl.check_regex_safety(r".*.*bar"))
        self.assertIsNotNone(pl.check_regex_safety("a" * 505))
        self.assertIsNone(pl.check_regex_safety(r"\b(?:fmt\.Println|log\.Print)\s*\("))

        bad_prof = pl.resolve_profile("default")
        bad_prof["custom_rules"] = [
            {
                "id": "BAD-REDOS",
                "severity": "MEDIUM",
                "pattern": r"(a+)+$",
                "title": "Unsafe catastrophic regex",
            }
        ]
        errs = pl.validate_profile(bad_prof)
        self.assertTrue(any("ReDoS guard" in e for e in errs), errs)

        # Ensure built-in default and example-microservices profiles pass validation cleanly
        self.assertEqual(pl.validate_profile(pl.resolve_profile("default")), [])
        self.assertEqual(pl.validate_profile(pl.resolve_profile("example-microservices")), [])

    def test_local_git_range_staged_and_one_shot_prepare_ci(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "demo-api"
            _init_temp_git_repo(repo)
            (repo / "README.md").write_text("# Demo API\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: init")

            # Add a branch commit with a real Python defect for --git-range
            (repo / "app").mkdir(parents=True, exist_ok=True)
            (repo / "app" / "handler.py").write_text(
                "def run_job(items=[]):\n"
                "    breakpoint()\n"
                "    return eval(items[0])\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat: add handler")

            run_dir = root / "run1"
            receipt, code = prun.run_prepare_pipeline(
                out_dir=run_dir,
                git_range="HEAD~1..HEAD",
                repo_path=repo,
                no_investigate=True,
                ci_mode=True,
                ci_format="sarif",
                fail_on="high",
                audit_log=False,
            )
            self.assertEqual(code, 1)  # PY-UNSAFE-EXEC (CRITICAL) & QUAL-PY-DEBUGGER (HIGH) fail gate
            self.assertTrue((run_dir / "slice.json").is_file())
            self.assertTrue((run_dir / "probe.json").is_file())
            self.assertTrue((run_dir / "quality.json").is_file())
            self.assertTrue((run_dir / "llm-pack.json").is_file())
            self.assertTrue((run_dir / "review.json").is_file())
            self.assertTrue((run_dir / "review.sarif.json").is_file())
            self.assertTrue(receipt["ci"]["gate_failed"])

            sarif = json.loads((run_dir / "review.sarif.json").read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 2)
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("PY-UNSAFE-EXEC", rule_ids)

            # Test --staged mode on a clean staged helper
            (repo / "app" / "clean.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            _git(repo, "add", "app/clean.py")
            run_dir2 = root / "run2"
            receipt2, code2 = prun.run_prepare_pipeline(
                out_dir=run_dir2,
                staged=True,
                repo_path=repo,
                no_investigate=True,
                ci_mode=True,
                ci_format="markdown",
                fail_on="high",
                audit_log=False,
            )
            self.assertEqual(code2, 0)
            self.assertFalse(receipt2["ci"]["gate_failed"])
            md = (run_dir2 / "review-summary.md").read_text(encoding="utf-8")
            self.assertIn("LOOKS_GOOD", md)

    def test_delta_re_review_reconciliation_and_llm_pack_token_savings(self) -> None:
        rules = rk.load_rules(profile="default")
        # Build a multi-file PR with 4 large files; Round 2 only edits 1 file
        big_body_lines = "\n".join(f"+func helper_{i}() int {{ return {i} }}" for i in range(60))
        files_r1_diff = []
        for idx in range(1, 5):
            extra = "\n+\t_ = eval(cmd)\n" if idx == 1 else ""
            ext = "py" if idx == 1 else "go"
            if ext == "py":
                files_r1_diff.append(
                    "diff --git a/app/file1.py b/app/file1.py\n"
                    "new file mode 100644\n--- /dev/null\n+++ b/app/file1.py\n"
                    "@@ -0,0 +1,5 @@\n"
                    "+def run(cmd, items=[]):\n"
                    "+    breakpoint()\n"
                    "+    return eval(cmd)\n"
                )
            else:
                files_r1_diff.append(
                    f"diff --git a/pkg/mod{idx}.go b/pkg/mod{idx}.go\n"
                    f"new file mode 100644\n--- /dev/null\n+++ b/pkg/mod{idx}.go\n"
                    f"@@ -0,0 +1,62 @@\n+package pkg\n{big_body_lines}\n"
                )
        diff_r1 = "\n".join(files_r1_diff)
        meta_r1 = {"owner": "acme", "repo": "svc", "number": 10, "id": "svc#10", "sha": "sha_r1", "title": "feat: r1"}
        s1 = ds.slice_diff_texts([(meta_r1, diff_r1)], rules)
        p1 = pr_mod.run_probes(s1, rules, enable_local_repo_grep=False)
        q1 = pr_mod.run_quality_probes(s1, rules)
        b1 = fv.verify_and_assemble(slice_data=s1, probe_data=p1, quality_data=q1, rules=rules)

        # Round 2: removes breakpoint(), keeps mutable default, adds bare except; only app/file1.py changed in delta
        files_r2_diff = [
            "diff --git a/app/file1.py b/app/file1.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/app/file1.py\n"
            "@@ -0,0 +1,6 @@\n"
            "+def run(cmd, items=[]):\n"
            "+    try:\n"
            "+        return len(items)\n"
            "+    except:\n"
            "+        return 0\n"
        ] + files_r1_diff[1:]
        diff_r2 = "\n".join(files_r2_diff)
        meta_r2 = {"owner": "acme", "repo": "svc", "number": 10, "id": "svc#10", "sha": "sha_r2", "title": "feat: r1"}

        with tempfile.TemporaryDirectory() as td:
            prev_path = Path(td) / "review-r1.json"
            prev_path.write_text(json.dumps(b1, ensure_ascii=False), encoding="utf-8")

            s2_full = ds.slice_diff_texts([(meta_r2, diff_r2)], rules)
            pack_full = cp.build_llm_pack(slice_data=s2_full, rules=rules)
            full_bytes = len(json.dumps(pack_full, separators=(",", ":")))

            s2_delta = ds.slice_diff_texts([(meta_r2, diff_r2)], rules)
            s2_delta["delta_context"] = dt_mod.build_delta_context(
                prev_path,
                s2_delta["prs"],
                enable_remote_compare=False,
                explicit_delta_files=["app/file1.py"],
            )
            p2 = pr_mod.run_probes(s2_delta, rules, enable_local_repo_grep=False)
            q2 = pr_mod.run_quality_probes(s2_delta, rules)
            pack_delta = cp.build_llm_pack(slice_data=s2_delta, rules=rules, probe_data=p2, quality_data=q2)
            delta_bytes = len(json.dumps(pack_delta, separators=(",", ":")))

            # Delta llm-pack must omit the 3 unchanged Go files -> >= 50% smaller than full pack
            self.assertEqual(pack_delta["pack_budget"].get("delta_unchanged_omitted"), 3)
            self.assertLess(delta_bytes, full_bytes * 0.50)

            b2 = fv.verify_and_assemble(
                slice_data=s2_delta,
                probe_data=p2,
                quality_data=q2,
                rules=rules,
                previous_review_path=prev_path,
            )
            ds_sum = b2["delta_summary"]
            self.assertEqual(ds_sum["resolved_count"], 2)  # PY-UNSAFE-EXEC & QUAL-PY-DEBUGGER fixed
            self.assertEqual(ds_sum["still_open_count"], 1)  # QUAL-PY-MUTABLE-DEFAULT still open
            self.assertEqual(ds_sum["new_count"], 1)  # QUAL-PY-BARE-EXCEPT newly introduced
            by_rule = {f["rule_id"]: f["delta_status"] for f in b2["findings"]}
            self.assertEqual(by_rule["QUAL-PY-MUTABLE-DEFAULT"], "STILL_OPEN")
            self.assertEqual(by_rule["QUAL-PY-BARE-EXCEPT"], "NEW")

    def test_style_signals_mining_and_4_mode_rule_draft_verification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "workspace"
            be = ws / "acme-api"
            _init_temp_git_repo(be)
            (be / "go.mod").write_text("module github.com/acme/acme-api\n\ngo 1.22\n", encoding="utf-8")
            (be / ".golangci.yml").write_text(
                "linters:\n  enable:\n    - errorlint\n    - depguard\n    - funlen\n",
                encoding="utf-8",
            )
            (be / "internal" / "handler").mkdir(parents=True)
            (be / "internal" / "usecase").mkdir(parents=True)
            # Write clean medium-sized exemplar file (~50 lines)
            exemplar_lines = [
                "package handler",
                "",
                'import ("fmt"; "log/slog"; "github.com/acme/acme-api/internal/usecase")',
                "",
                "// CreateOrder handles incoming create requests.",
                "func CreateOrder(id string) error {",
                "    slog.Info(\"creating order\", \"id\", id)",
                "    if err := authz.Check(id); err != nil {",
                '        return fmt.Errorf("authz failed: %w", err)',
                "    }",
            ] + [f"    _ = usecase.Step{i}(id)" for i in range(38)] + ["    return nil", "}"]
            (be / "internal" / "handler" / "create_order.go").write_text("\n".join(exemplar_lines) + "\n", encoding="utf-8")
            (be / "internal" / "handler" / "bad_layer.go").write_text(
                'package handler\nimport "github.com/acme/acme-api/internal/repository"\nfunc DeleteOrder() { _ = repository.Drop() }\n',
                encoding="utf-8",
            )
            _git(be, "add", ".")
            _git(be, "commit", "-m", "feat: add sample handlers")

            pack = ob.build_onboard_pack(ws)
            self.assertEqual(len(pack["detected_repos"]), 1)
            ss = pack["detected_repos"][0]["style_signals"]
            self.assertTrue(any("errorlint" in h["highlights"] for h in ss["linter_rules"]))
            self.assertTrue(any("go:fmt.Errorf(%w)" in p for p in ss["observed_patterns"]))
            self.assertTrue(any(e["path"].endswith("create_order.go") for e in ss["exemplar_candidates"]))

            # Verify coding_conventions exemplar disk grounding + 4-mode dry-run
            draft = {
                "schema": "review-kit.profile.v1",
                "extends": "default",
                "id": "acme-style",
                "workspace_root": str(ws),
                "repos": [{"name": "acme-api", "local_path": "acme-api", "role": "backend"}],
                "coding_conventions": [
                    {
                        "id": "CONV-GO-HANDLER",
                        "title": "Thin handler calling usecase",
                        "languages": ["go"],
                        "layers": ["L5"],
                        "good_pattern": "Handlers check authz and delegate to usecase.",
                        "exemplars": ["acme-api/internal/handler/create_order.go"],
                    }
                ],
                "proposed_rules": [
                    {
                        "id": "ACME-NO-REPO-IN-HANDLER",
                        "mode": "import_boundary",
                        "track": "quality",
                        "severity": "HIGH",
                        "file_glob": "internal/handler/*.go",
                        "forbidden_imports": ["internal/repository"],
                        "title": "Handler must not import {match}",
                    },
                    {
                        "id": "ACME-REQUIRE-AUTHZ",
                        "mode": "require_in_file",
                        "track": "impact",
                        "severity": "HIGH",
                        "file_glob": "internal/handler/*.go",
                        "trigger_pattern": r"func\s+(?:Create|Delete)[A-Za-z0-9_]+\(",
                        "must_contain_pattern": r"authz\.Check\(",
                        "title": "Mutating handler missing authz.Check",
                    },
                ],
            }
            rep = ob.verify_profile_draft(draft, workspace_root=ws)
            self.assertTrue(rep["ok"], rep["errors"])
            by_id = {r["id"]: r for r in rep["rule_dry_run"]}
            self.assertEqual(by_id["ACME-NO-REPO-IN-HANDLER"]["hit_files"], 1)
            self.assertEqual(by_id["ACME-REQUIRE-AUTHZ"]["hit_files"], 1)

            # Hallucinated exemplar must fail Gate 2
            draft_bad = json.loads(json.dumps(draft))
            draft_bad["coding_conventions"][0]["exemplars"] = ["acme-api/does/not/exist.go"]
            rep_bad = ob.verify_profile_draft(draft_bad, workspace_root=ws)
            self.assertFalse(rep_bad["ok"])
            self.assertTrue(any("exemplar not found on disk" in e for e in rep_bad["errors"]))

    def test_tricorder_metrics_feedback_loop_and_protected_immunity(self) -> None:
        rules = rk.load_rules(profile="default")
        rules["quality_thresholds"]["auto_downgrade_noisy_rules"] = True

        diff = (
            "diff --git a/app/mod.py b/app/mod.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/app/mod.py\n"
            "@@ -0,0 +1,5 @@\n"
            "+def run(x, items=[]):\n"
            "+    return eval(x)\n"
        )
        s = ds.slice_diff_texts([({"repo": "api", "number": 5, "id": "api#5", "title": "t"}, diff)], rules)
        p = pr_mod.run_probes(s, rules, enable_local_repo_grep=False)
        q = pr_mod.run_quality_probes(s, rules)

        with tempfile.TemporaryDirectory() as td:
            fdir = Path(td)
            # Record noisy metrics for both a QUALITY rule and a SECURITY rule
            metrics_payload = {
                "schema": "review-kit.rule-metrics.v1",
                "recorded_reviews": ["r1", "r2", "r3"],
                "by_rule": {
                    "QUAL-PY-MUTABLE-DEFAULT": {
                        "shown": 4, "accepted": 1, "dismissed": 3, "decided": 4,
                        "dismiss_rate": 0.75, "health_status": "noisy",
                    },
                    "PY-UNSAFE-EXEC": {
                        "shown": 4, "accepted": 0, "dismissed": 4, "decided": 4,
                        "dismiss_rate": 1.0, "health_status": "noisy",
                    },
                },
            }
            mpath = fdir / "metrics.json"
            mpath.write_text(json.dumps(metrics_payload), encoding="utf-8")

            summary = ra.summarize_rule_health(ra.load_rule_metrics(fdir), profile=rules)
            self.assertEqual(summary["noisy_count"], 2)
            self.assertEqual(len(summary["tuning_hints"]), 2)

            board = fv.verify_and_assemble(
                slice_data=s,
                probe_data=p,
                quality_data=q,
                rules=rules,
                dismissed_path=fdir / "dismissed.jsonl",
                metrics_path=mpath,
            )
            by_rule = {f["rule_id"]: f for f in board["findings"]}
            # Non-protected QUALITY rule gets tagged noisy & auto-downgraded to LOW
            self.assertEqual(by_rule["QUAL-PY-MUTABLE-DEFAULT"]["rule_health"]["status"], "noisy")
            self.assertEqual(by_rule["QUAL-PY-MUTABLE-DEFAULT"]["severity"], "LOW")
            # Protected SECURITY rule MUST keep the severity the probe gave it and NOT be weakened by rule health
            probe_sev = next(f["severity"] for f in p["findings"] if f["rule_id"] == "PY-UNSAFE-EXEC")
            self.assertIn(probe_sev, ("BLOCKER", "CRITICAL", "HIGH"))
            self.assertEqual(by_rule["PY-UNSAFE-EXEC"]["severity"], probe_sev)
            self.assertNotIn("rule_health", by_rule["PY-UNSAFE-EXEC"])

            # Verify CLI `rk profile metrics --json` works cleanly
            rc = cli.main(["profile", "metrics", "--profile", "default", "--feedback-dir", str(fdir), "--json"])
            self.assertEqual(rc, 0)

    def test_cockpit_html_v32_ux_features_and_zero_mint_copy(self) -> None:
        rules = rk.load_rules(profile="default")
        rules["repos"] = [
            {"name": "proto", "role": "contract", "stack_order": 1},
            {"name": "api", "role": "backend", "stack_order": 2},
            {"name": "infra", "role": "infra", "stack_order": 3},
        ]
        rules["topology"] = {
            "edges": [
                {"from": "api", "to": "proto", "kind": "proto_module", "mechanism": "go.mod"},
                {"from": "infra", "to": "api", "kind": "deploy_helm", "mechanism": "values.yaml", "trigger_layers": ["L2"]},
            ]
        }
        diff = (
            "diff --git a/auth/middleware.py b/auth/middleware.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/auth/middleware.py\n"
            "@@ -0,0 +1,3 @@\n"
            "+def check(x):\n"
            "+    return eval(x)\n"
        )
        s = ds.slice_diff_texts([({"repo": "api", "number": 12, "id": "api#12", "title": "feat: auth"}, diff)], rules)
        p = pr_mod.run_probes(s, rules, enable_local_repo_grep=False)
        q = pr_mod.run_quality_probes(s, rules)
        board = fv.verify_and_assemble(slice_data=s, probe_data=p, quality_data=q, rules=rules)

        # Verify v3.1 bug fix: platform_checks has `plane` populated & workspace_topology populated
        pcs = board["blast_radius"]["platform_checks"]
        self.assertTrue(pcs and pcs[0]["plane"] == "deploy/deploy_helm")
        topo = board["blast_radius"]["workspace_topology"]
        self.assertEqual(len(topo["edges"]), 2)

        html, _ = rb.render_html(board, rules=rules)
        for required_marker in (
            'id="c-theme-btn"',
            'id="c-search-input"',
            'id="c-copy-md-btn"',
            'id="c-delta-banner"',
            'id="c-kbd-modal"',
            "renderTopologySvg",
            "check_downstream",
            '[data-theme="dark"]',
        ):
            self.assertIn(required_marker, html)
        self.assertNotIn("REVIEW.md §8", html)
        self.assertNotIn("Lesson L4", html)


if __name__ == "__main__":
    unittest.main()
