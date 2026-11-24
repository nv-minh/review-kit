#!/usr/bin/env python3
"""Unified CLI router for Review Kit v3 (`rk <command> [args...]`)."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from core import profile_loader as pl
from core import rk_common as rk

SUBCOMMANDS: Dict[str, Tuple[str, str]] = {
    "prepare": ("core.pipeline_runner", "One-shot concurrent Stage 0 pipeline (slice + parallel investigate/probe/quality + spec + llm-pack)"),
    "slice": ("core.diff_slicer", "Slice PR or local Git diff(s) into architectural layers and Guided Reading Tour"),
    "investigate": ("core.context_investigator", "Run bounded multi-hop ticket/doc/Figma context discovery"),
    "spec": ("core.spec_ingest", "Compile business specs (Markdown/Excel/CSV/GitHub/Atlassian/Figma) into spec contract"),
    "probe": ("core.impact_probe", "Run zero-token universal + stack + project impact probes"),
    "quality": ("core.quality_probe", "Run zero-token code quality, golden pattern & AI-slop probes"),
    "security": ("core.security_scanner", "Run diff-scoped SCA (OSV.dev), optional external SAST/Secrets scanners & SARIF 2.1.0 ingestion"),
    "pack": ("core.context_pack", "Compile compact token-budgeted llm-pack JSON for LLM lenses"),
    "verify": ("core.findings_verifier", "Run 5-gate verification firewall, Delta reconciliation & Dual-Scorecard assembly"),
    "render": ("core.render_board", "Render review or triage board into interactive HTML, Markdown, or SARIF"),
    "export": ("core.exporters", "Export review board to GitHub Markdown or SARIF 2.1.0 with optional CI fail-on gate"),
    "action": ("core.review_action", "Process review decisions into safe GitHub Pending Draft reviews & telemetry"),
    "audit": ("core.audit_report", "Inspect monthly audit logs, log missed-bug notes, and generate retrospective reports"),
    "triage": ("core.pr_triage", "Scan open PRs, build stack DAG, and prioritize review order"),
    "eval": ("core.eval_runner", "Run golden regression evaluation suite"),
    "clean": ("core.clean_runs", "Prune old review run directories (dry-run by default)"),
    "init": ("core.init_wizard", "Auto-detect local repo(s) and generate a Review Kit profile or onboard scan-pack"),
    "install": ("core.installer", "Install or inspect CLI & multi-harness skill/plugin links"),
}


def _print_help() -> None:
    print("Review Kit v3 (`rk`) — Portable Multi-Project Code & Business Review Ecosystem\n")
    print("Usage:")
    print("  rk <command> [args...]")
    print("  rk profile <list|show|validate|metrics|verify-draft|apply-draft> [options]")
    print("  rk doctor [--profile <name|path>]\n")
    print("Commands:")
    for cmd, (_, desc) in SUBCOMMANDS.items():
        print(f"  {cmd:14s} {desc}")
    print(f"  {'profile':14s} Inspect, validate, check rule metrics, or apply project profiles & drafts")
    print(f"  {'doctor':14s} Check environment, transports, rule health, state dirs, and profiles")


def _handle_profile_verify_draft(rest: Sequence[str]) -> int:
    from core import onboard_scanner as ob

    draft_path: Optional[str] = None
    ws_arg: Optional[str] = None
    dry_run_rules = True
    as_json = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--workspace" and i + 1 < len(rest):
            ws_arg = rest[i + 1]
            i += 2
        elif tok == "--no-dry-run":
            dry_run_rules = False
            i += 1
        elif tok == "--json":
            as_json = True
            i += 1
        elif not tok.startswith("-") and draft_path is None:
            draft_path = tok
            i += 1
        else:
            i += 1

    if not draft_path:
        sys.stderr.write("error: verify-draft requires <draft.json> path\n")
        return 2
    p = Path(draft_path).expanduser()
    if not p.is_file():
        sys.stderr.write(f"error: draft file not found: {p}\n")
        return 1
    try:
        draft = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        sys.stderr.write(f"error: invalid JSON in {p}: {exc}\n")
        return 1

    report = ob.verify_profile_draft(
        draft,
        workspace_root=Path(ws_arg) if ws_arg else None,
        dry_run_rules=dry_run_rules,
    )
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 1

    st = report.get("stats") or {}
    status_label = "PASS" if report["ok"] else "FAIL"
    print(
        f"Profile Draft Verification: {status_label} "
        f"(repos={st.get('repos', 0)}, edges={st.get('topology_edges', 0)}, "
        f"conventions={st.get('coding_conventions', 0)}, "
        f"custom_rules={st.get('custom_rules', 0)}, proposed_rules={st.get('proposed_rules', 0)})"
    )
    if report.get("topology_order"):
        ordered = [k for k, _ in sorted(report["topology_order"].items(), key=lambda kv: kv[1])]
        print(f"  Topological stack_order: {' -> '.join(ordered)}")
    for err in report.get("errors") or []:
        print(f"  [ERROR] {err}")
    for warn in report.get("warnings") or []:
        print(f"  [WARN]  {warn}")
    for sug in report.get("suggestions") or []:
        print(f"  [HINT]  {sug}")
    if report.get("rule_dry_run"):
        print("  Declarative Rule Dry-Run:")
        for r in report["rule_dry_run"]:
            mode_tag = f", {r['mode']}" if r.get("mode") and r["mode"] != "forbid" else ""
            print(
                f"    - [{r['status']:13s}] {r['id']} ({r['section']}{mode_tag}, {r['severity']}) "
                f"scanned={r['files_scanned']} hit_files={r['hit_files']} hits={r['total_hits']}"
            )
            for s in (r.get("samples") or [])[:2]:
                print(f"        sample: {s}")
    return 0 if report["ok"] else 1
