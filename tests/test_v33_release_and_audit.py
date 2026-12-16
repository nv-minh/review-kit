#!/usr/bin/env python3
"""Release-readiness regression tests for Review Kit v3.3.0.

Covers:
  1. Single-repo vs multi-repo SARIF 2.1.0 artifactLocation.uri fix
  2. Round-2+ Delta `--auto-since` branch isolation for local diffs (`number == 0`)
  3. `brand.ui_lang` English vs Vietnamese verdict localization
  4. `disabled_rules[]` (global & per-stack) + `import_boundary` `re:` ReDoS validation
  5. `rk profile apply-draft` bad JSON handling + `core.installer` unlink on outdated manifest
  6. `rk prepare` graceful degradation when `investigate` hits a transient error
  7. `rk action` GitHub HTTP 422 pending-review friendly guidance + atomic state writes
  8. Full Monthly Audit Ledger (`core.audit_logger` + `core.audit_report` + HTML Dashboard)
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

KIT_ROOT = Path(__file__).resolve().parent.parent
if str(KIT_ROOT) not in sys.path:
    sys.path.insert(0, str(KIT_ROOT))

from core import (  # noqa: E402
    audit_logger as al,
    audit_report as ar,
    cli,
    delta_tracker as dt_mod,
    diff_slicer as ds,
    exporters,
    findings_verifier as fv,
    installer,
    pipeline_runner as prun,
    probe_runner as pr,
    profile_loader as pl,
    render_board as rb,
    review_action as ra,
    rk_common as rk,
)


class ReleaseAndAuditV33Tests(unittest.TestCase):
    def test_sarif_single_repo_uses_relative_uri_and_multi_repo_prefixes(self) -> None:
        single_board = {
            "schema": "review-kit.board.v1",
            "review_id": "single-1",
            "prs": [{"id": "api#1", "repo": "api", "number": 1}],
            "findings": [
                {
                    "id": "F-1",
                    "rule_id": "PY-UNSAFE-EXEC",
                    "severity": "BLOCKER",
                    "category": "SECURITY",
                    "repo": "api",
                    "file": "app/main.py",
                    "line": 10,
                    "title": "Unsafe eval",
                }
            ],
        }
        sarif_single = exporters.export_sarif(single_board)
        uri_single = sarif_single["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri_single, "app/main.py")

        sarif_prefixed = exporters.export_sarif(single_board, prefix_repo=True)
        uri_prefixed = sarif_prefixed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri_prefixed, "api/app/main.py")

        multi_board = dict(single_board)
        multi_board["prs"] = [
            {"id": "api#1", "repo": "api", "number": 1},
            {"id": "web#2", "repo": "web", "number": 2},
        ]
        sarif_multi = exporters.export_sarif(multi_board)
        uri_multi = sarif_multi["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertEqual(uri_multi, "api/app/main.py")

    def test_delta_auto_since_isolates_unrelated_local_branches(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            run_a = state / "runs" / "run-branch-a"
            run_a.mkdir(parents=True)
            (run_a / "review.json").write_text(
                json.dumps(
                    {
                        "schema": "review-kit.board.v1",
                        "review_id": "local-a",
                        "prs": [{"id": "demo#local", "repo": "demo", "number": 0, "head": "feat/branch-a", "sha": "1111"}],
                        "findings": [],
                    }
                ),
                encoding="utf-8",
            )
            # Different local branch must NOT match branch-a
            miss = dt_mod.find_previous_review(
                [{"repo": "demo", "number": 0, "head": "feat/branch-b", "sha": "2222"}],
                state,
            )
            self.assertIsNone(miss)

            # Generic "local" head must NOT auto-match
            miss_generic = dt_mod.find_previous_review(
                [{"repo": "demo", "number": 0, "head": "local", "sha": "2222"}],
                state,
            )
            self.assertIsNone(miss_generic)

            # Same local branch with newer SHA SHOULD match
            hit = dt_mod.find_previous_review(
                [{"repo": "demo", "number": 0, "head": "feat/branch-a", "sha": "3333"}],
                state,
            )
            self.assertEqual(hit, run_a / "review.json")

    def test_ui_lang_english_verdict_and_disabled_rules(self) -> None:
        prof = rk.load_rules(profile="default")
        prof["brand"] = {"name": "Acme", "short": "ACME", "ui_lang": "en", "comment_lang": "en"}
        diff = (
            "diff --git a/app/client.py b/app/client.py\n"
            "new file mode 100644\n--- /dev/null\n+++ b/app/client.py\n"
            "@@ -0,0 +1,4 @@\n"
            "+import requests\n"
            "+def ping(u):\n"
            "+    return requests.get(u)\n"
        )
        sliced = ds.slice_diff_texts(
            [({"owner": "acme", "repo": "api", "number": 1, "id": "api#1", "title": "ping", "author": "dev"}, diff)],
            prof,
        )
        probed = pr.run_probes(sliced, prof, enable_local_repo_grep=False)
        board = fv.verify_and_assemble(slice_data=sliced, probe_data=probed, rules=prof)
        self.assertEqual(board["verdict"]["status"], "APPROVE_WITH_NOTES")
        self.assertIn("No blockers/criticals", board["verdict"]["headline"])
        self.assertNotIn("Không có", board["verdict"]["headline"])
        self.assertTrue(any(f["rule_id"] == "PY-REQUESTS-NO-TIMEOUT" for f in board["findings"]))

        # Disabling PY-REQUESTS-NO-TIMEOUT via stacks_config suppresses it cleanly
        prof_dis = pl._deep_merge(prof, {"stacks_config": {"python": {"disabled_rules": ["PY-REQUESTS-NO-TIMEOUT"]}}})
        probed_dis = pr.run_probes(sliced, prof_dis, enable_local_repo_grep=False)
        self.assertFalse(any(f["rule_id"] == "PY-REQUESTS-NO-TIMEOUT" for f in probed_dis["findings"]))

    def test_import_boundary_regex_validation_and_apply_draft_bad_json(self) -> None:
        bad_prof = rk.load_rules(profile="default")
        bad_prof["custom_rules"] = [
            {
                "id": "BAD-IMP-REDOS",
                "mode": "import_boundary",
                "severity": "HIGH",
                "title": "Bad regex import spec",
                "forbidden_imports": ["re:(a+)+$"],
            }
        ]
        errs = pl.validate_profile(bad_prof)
        self.assertTrue(any("ReDoS guard" in e for e in errs), errs)

        with tempfile.TemporaryDirectory() as td:
            bad_json = Path(td) / "broken.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            rc = cli.main(["profile", "apply-draft", str(bad_json)])
            self.assertEqual(rc, 2)  # tool/input error, distinct from a gate failure (1)

    def test_installer_unlink_removes_outdated_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cli_dir = base / "bin"
            claude_dir = base / "claude"
            ag_dir = base / "ag"
            code, _ = installer.link_targets(
                ["antigravity"], apply=True, cli_dir=cli_dir, claude_dir=claude_dir, ag_plugins_dir=ag_dir
            )
            self.assertEqual(code, 0)
            manifest = ag_dir / "review-kit" / "plugin.json"
            # Simulate an older installed version -> state becomes outdated-manifest
            data = json.loads(manifest.read_text(encoding="utf-8"))
            data["version"] = "3.0.0"
            manifest.write_text(json.dumps(data), encoding="utf-8")
            rows = installer.inspect_target(
                "antigravity", cli_dir=cli_dir, claude_dir=claude_dir, ag_plugins_dir=ag_dir
            )
            self.assertEqual(rows[0]["state"], "outdated-manifest")
            ucode, _ = installer.unlink_targets(
                ["antigravity"], apply=True, cli_dir=cli_dir, claude_dir=claude_dir, ag_plugins_dir=ag_dir
            )
            self.assertEqual(ucode, 0)
            self.assertFalse(manifest.exists())

    def test_prepare_gracefully_degrades_on_investigate_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            diff_file = root / "sample.diff"
            diff_file.write_text(
                "diff --git a/app/a.py b/app/a.py\nnew file mode 100644\n--- /dev/null\n+++ b/app/a.py\n"
                "@@ -0,0 +1,2 @@\n+def add(a, b):\n+    return a + b\n",
                encoding="utf-8",
            )
            out_dir = root / "run"
            with mock.patch("core.context_investigator.investigate_context", side_effect=rk.ReviewKitError("network timeout")):
                receipt, code = prun.run_prepare_pipeline(
                    out_dir=out_dir,
                    local_diff=diff_file,
                    repo_name="demo",
                    no_investigate=False,
                    audit_log=False,
                )
            self.assertEqual(code, 0)
            self.assertTrue(any("investigate degraded gracefully" in w for w in receipt.get("warnings", [])))
            inv = json.loads((out_dir / "investigation.json").read_text(encoding="utf-8"))
            self.assertEqual(inv["degraded_error"], "network timeout")

    def test_review_action_http422_pending_review_friendly_hint(self) -> None:
        entry = {
            "owner": "acme",
            "repo": "api",
            "number": 77,
            "payload": {"comments": [{"path": "a.py", "line": 1, "side": "RIGHT", "body": "fix"}], "body": ""},
        }
        with mock.patch(
            "core.rk_common.gh_api_json",
            side_effect=rk.ReviewKitError("HTTP 422: User can only have one pending review per pull request"),
        ):
            with self.assertRaises(rk.ReviewKitError) as ctx:
                ra.submit_draft_pending_review(entry)
            self.assertIn("Submit or delete your existing pending review", str(ctx.exception))

    def test_monthly_audit_ledger_aggregation_redaction_and_dashboard_html(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adir = Path(td) / "audit"
            with mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "1", "REVIEW_KIT_AUDIT_DIR": str(adir)}):
                # 1. Previous month baseline (2026-11)
                al.record_audit_event(
                    "review_verified",
                    profile_id="example-microservices",
                    review_id="pr-100",
                    ts="2026-11-20T10:00:00Z",
                    payload={
                        "repos": ["acme-backend"],
                        "verdict_status": "APPROVE_WITH_NOTES",
                        "code_quality_score": 82,
                        "code_quality_grade": "B",
                        "biz_accuracy_status": "NO_SPEC",
                        "prod_loc": 200,
                        "noise_stripped_pct": 15.0,
                        "est_review_minutes": 6.0,
                        "severity_counts": {"BLOCKER": 0, "CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0},
                        "findings": [{"rule_id": "QUAL-GO-ERR-EQ", "severity": "HIGH", "category": "QUALITY", "repo": "acme-backend", "file": "a.go", "source": "deterministic-probe"}],
                        "suppressed": [],
                    },
                    audit_dir=adir,
                )
                # 2. Target month (2026-12): prepare + verify + action + manual note + duplicate idempotency check
                al.record_audit_event(
                    "prepare_completed",
                    profile_id="example-microservices",
                    review_id="pr-201",
                    ts="2026-12-05T08:00:00Z",
                    payload={
                        "source_mode": "github_pr",
                        "repos": ["acme-backend"],
                        "delta_active": True,
                        "prod_loc": 320,
                        "generated_loc": 680,
                        "noise_stripped_pct": 68.0,
                        "est_review_minutes": 9.0,
                        "llm_pack_est_tokens": 2400,
                        "pending_mcp_figma": 1,
                        "pending_mcp_atlassian": 0,
                        "timings_ms": {"total": 260},
                    },
                    audit_dir=adir,
                )
                verify_payload = {
                    "repos": ["acme-backend"],
                    "verdict_status": "DO_NOT_MERGE",
                    "code_quality_score": 88,
                    "code_quality_grade": "B",
                    "biz_accuracy_score": 92,
                    "biz_accuracy_status": "SCORED",
                    "prod_loc": 320,
                    "generated_loc": 680,
                    "noise_stripped_pct": 68.0,
                    "est_review_minutes": 9.0,
                    "judge_used": True,
                    "delta_active": True,
                    "delta_summary": {"resolved_count": 2, "still_open_count": 1, "new_count": 1, "prior_total": 3},
                    "severity_counts": {"BLOCKER": 1, "CRITICAL": 0, "HIGH": 2, "MEDIUM": 0, "LOW": 0},
                    "findings": [
                        {"rule_id": "SEC-HARDCODED-SECRET", "severity": "BLOCKER", "category": "SECURITY", "repo": "acme-backend", "file": "cfg.go", "source": "deterministic-probe"},
                        {"rule_id": "ACME-GO-LAYER-BOUNDARY", "severity": "HIGH", "category": "QUALITY", "repo": "acme-backend", "file": "handler.go", "source": "deterministic-probe"},
                        {"rule_id": "QUAL-GO-DOC", "severity": "LOW", "category": "QUALITY", "repo": "acme-backend", "file": "handler.go", "source": "deterministic-probe"},
                    ],
                    "suppressed": [
                        {"rule_id": "LLM-NOISE", "category": "QUALITY", "drop_reason": "disproved_by_judge"},
                        {"rule_id": "LLM-GHOST", "category": "QUALITY", "drop_reason": "hallucinated_path"},
                    ],
                }
                # Write twice with same review_id & stage_key -> must deduplicate cleanly!
                al.record_audit_event("review_verified", profile_id="example-microservices", review_id="pr-201", ts="2026-12-05T08:05:00Z", payload=verify_payload, audit_dir=adir)
                al.record_audit_event("review_verified", profile_id="example-microservices", review_id="pr-201", ts="2026-12-05T08:06:00Z", payload=verify_payload, audit_dir=adir)

                # Action with noisy dismissals on QUAL-GO-DOC (3 dismissed -> noisy!) and accepted BLOCKER
                al.record_audit_event(
                    "decision_applied",
                    profile_id="example-microservices",
                    review_id="pr-201",
                    ts="2026-12-05T08:15:00Z",
                    payload={
                        "overall_action": "request_changes",
                        "draft_review_submitted": True,
                        "counts_by_disposition": {"comment": 2, "question": 0, "fix": 0, "followup": 0, "dismiss": 3, "ignored": 0},
                        "rule_outcomes": [
                            {"rule_id": "SEC-HARDCODED-SECRET", "category": "SECURITY", "severity": "BLOCKER", "disposition": "comment"},
                            {"rule_id": "ACME-GO-LAYER-BOUNDARY", "category": "QUALITY", "severity": "HIGH", "disposition": "comment"},
                            {"rule_id": "QUAL-GO-DOC", "category": "QUALITY", "severity": "LOW", "disposition": "dismiss", "dismiss_reason": "Internal helper package"},
                            {"rule_id": "QUAL-GO-DOC", "category": "QUALITY", "severity": "LOW", "disposition": "dismiss", "dismiss_reason": "Internal helper package"},
                            {"rule_id": "QUAL-GO-DOC", "category": "QUALITY", "severity": "LOW", "disposition": "dismiss", "dismiss_reason": "Internal helper package"},
                        ],
                    },
                    audit_dir=adir,
                )

                # Manual note with embedded fake secret -> must be redacted!
                note_path = al.record_manual_note(
                    kind="missed-bug",
                    text="Missed nil check on token AKIA1234567890ABCDEF in auth middleware",
                    profile_id="example-microservices",
                    repo="acme-backend",
                    audit_dir=adir,
                    ts="2026-12-10T12:00:00Z",
                )
                self.assertIsNotNone(note_path)
                raw_log = note_path.read_text(encoding="utf-8")
                self.assertNotIn("AKIA1234567890ABCDEF", raw_log)
                self.assertIn("[REDACTED]", raw_log)

                # Aggregate & validate report
                cur_ev, prev_ev, win, prev_win = ar.load_window_events(
                    adir, month="2026-12", profile_id="example-microservices"
                )
                self.assertEqual(win, "2026-12")
                self.assertEqual(prev_win, "2026-11")
                self.assertEqual(len(cur_ev), 4)  # deduped verify!

                prof_ex = rk.load_rules(profile="example-microservices")
                report = ar.build_audit_report(
                    cur_ev, prev_events=prev_ev, window_label=win, prev_label=prev_win,
                    profile_id="example-microservices", profile_obj=prof_ex
                )
                self.assertEqual(report["schema"], "review-kit.audit-report.v1")
                self.assertEqual(report["kpis"]["total_reviews"], 1)
                self.assertEqual(report["kpis"]["blocker_crit_catches"], 1)
                self.assertEqual(report["kpis"]["avg_code_quality_score"], 88.0)
                self.assertEqual(report["mom_deltas"]["avg_code_quality_score"], 6.0)
                self.assertEqual(report["firewall_and_discovery"]["judge_dropped_fps"], 1)
                self.assertEqual(report["firewall_and_discovery"]["hallucinated_paths_blocked"], 1)
                # Zero-hit custom rules detected for ACME-FE-I18N-NAV & ACME-FE-DS-BARREL
                self.assertIn("ACME-FE-I18N-NAV", report["zero_hit_custom_rules"])
                self.assertNotIn("ACME-GO-LAYER-BOUNDARY", report["zero_hit_custom_rules"])
                # Noisy rule + missed-bug appear as P0 in action_plan
                p0_titles = [a["title"] for a in report["action_plan"] if a["priority"] == "P0"]
                self.assertTrue(any("QUAL-GO-DOC" in t for t in p0_titles))
                self.assertTrue(any("missed-bug" in t for t in p0_titles))

                # Formatters (text, markdown, HTML via render_board & direct)
                txt = ar.format_audit_text(report)
                self.assertIn("Review Kit Monthly Audit", txt)
                md = ar.format_audit_markdown(report)
                self.assertIn("## 6. Next-Month Improvement Action Plan", md)
                html, fname = rb.render_html(report)
                self.assertEqual(fname, "review-audit-2026-12.html")
                self.assertIn("Monthly Audit", html)
                self.assertIn("QUAL-GO-DOC", html)

                # Redact-titles mode strips repo names
                red_rep = ar.build_audit_report(cur_ev, window_label=win, redact_titles=True)
                self.assertEqual(red_rep["repo_hotspots"][0]["repo"], "repo-redacted")

            # Opt-out isolation check (`REVIEW_KIT_AUDIT_LOG=0`)
            with mock.patch.dict(os.environ, {"REVIEW_KIT_AUDIT_LOG": "0"}):
                self.assertIsNone(
                    al.record_audit_event("prepare_completed", profile_id="default", review_id="noop", payload={}, audit_dir=adir)
                )


if __name__ == "__main__":
    unittest.main()
