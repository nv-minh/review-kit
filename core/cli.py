#!/usr/bin/env python3
"""Unified CLI router for Review Kit v3 (`rk <command> [args...]`)."""

from __future__ import annotations

import importlib
import json
import os
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from core import profile_loader as pl
from core import rk_common as rk

EXIT_GATE_FAILED = 1
EXIT_TOOL_ERROR = 2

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
    print("  rk doctor [--profile <name|path>]")
    print("  rk --trust-repo-profile <command> ...   honor the full <repo>/.review-kit/profile.json (custom_probes, ssot, ...)")
    print("                                          default: that file is untrusted; also REVIEW_KIT_TRUST_REPO_PROFILE=1\n")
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
        return EXIT_TOOL_ERROR
    try:
        draft = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        sys.stderr.write(f"error: invalid JSON in {p}: {exc}\n")
        return EXIT_TOOL_ERROR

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
    grounding = (report.get("gates") or {}).get("grounding")
    if grounding:
        print(f"  Gate 2 (path grounding): {grounding}")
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


def _handle_profile_apply_draft(rest: Sequence[str]) -> int:
    from core import onboard_scanner as ob

    draft_path: Optional[str] = None
    ws_arg: Optional[str] = None
    out_arg: Optional[str] = None
    personal = False
    refresh = False
    force = False
    apply_write = False
    accept_all_proposed = False
    accept_rules: List[str] = []

    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--workspace" and i + 1 < len(rest):
            ws_arg = rest[i + 1]
            i += 2
        elif tok == "--out" and i + 1 < len(rest):
            out_arg = rest[i + 1]
            i += 2
        elif tok == "--accept-rules" and i + 1 < len(rest):
            accept_rules.extend(x.strip() for x in rest[i + 1].split(",") if x.strip())
            i += 2
        elif tok == "--accept-all-proposed":
            accept_all_proposed = True
            i += 1
        elif tok == "--personal":
            personal = True
            i += 1
        elif tok == "--refresh":
            refresh = True
            i += 1
        elif tok == "--force":
            force = True
            i += 1
        elif tok == "--apply":
            apply_write = True
            i += 1
        elif not tok.startswith("-") and draft_path is None:
            draft_path = tok
            i += 1
        else:
            i += 1

    if not draft_path:
        sys.stderr.write("error: apply-draft requires <draft.json> path\n")
        return 2
    p = Path(draft_path).expanduser()
    if not p.is_file():
        sys.stderr.write(f"error: draft file not found: {p}\n")
        return EXIT_TOOL_ERROR
    try:
        draft = json.loads(p.read_text(encoding="utf-8"))
    except Exception as exc:
        sys.stderr.write(f"error: invalid JSON in {p}: {exc}\n")
        return EXIT_TOOL_ERROR

    # Fail-closed gate before applying
    report = ob.verify_profile_draft(
        draft,
        workspace_root=Path(ws_arg) if ws_arg else None,
        dry_run_rules=False,
    )
    if not report["ok"]:
        sys.stderr.write("error: draft failed verification; fix errors before apply-draft:\n")
        for err in report["errors"]:
            sys.stderr.write(f"  - {err}\n")
        return 1

    pid = str(draft.get("id") or "project")
    ws_resolved = Path(ws_arg).expanduser().resolve() if ws_arg else pl.get_workspace_root(draft)
    if out_arg:
        dest = Path(out_arg).expanduser()
    elif personal:
        dest = pl.get_user_profiles_dir() / pid / "profile.json"
    elif ws_resolved is not None:
        dest = ws_resolved / ".review-kit" / "profile.json"
    else:
        dest = Path.cwd() / ".review-kit" / "profile.json"

    existing = None
    if dest.is_file():
        if not (refresh or force):
            sys.stderr.write(
                f"error: target profile already exists at {dest} (pass --refresh to merge safely or --force to overwrite)\n"
            )
            return 1
        if refresh:
            try:
                existing = json.loads(dest.read_text(encoding="utf-8"))
            except Exception as exc:
                sys.stderr.write(f"error: invalid JSON in existing profile {dest}: {exc}\n")
                return 1

    final_prof = ob.apply_profile_draft(
        draft,
        existing=existing,
        refresh=refresh,
        accept_rule_ids=accept_rules,
        accept_all_proposed=accept_all_proposed,
    )
    out_text = json.dumps(final_prof, ensure_ascii=False, indent=2) + "\n"
    kept = ob.not_found_again(draft, final_prof) if existing else ""
    edges_n = len((final_prof.get("topology") or {}).get("edges") or [])
    convs_n = len(final_prof.get("coding_conventions") or [])
    if not apply_write:
        print(
            f"[DRY-RUN] Would write {dest} "
            f"(mode={'refresh' if existing else 'create'}, repos={len(final_prof.get('repos') or [])}, "
            f"topology_edges={edges_n}, conventions={convs_n}, custom_rules={len(final_prof.get('custom_rules') or [])}). "
            "Pass --apply to persist."
        )
        if kept:
            print(f"  {kept}")
        return 0

    # Validate a staged copy first: an invalid profile must never replace (or become) the real one.
    staged = dest.parent / f".{dest.name}.rk-staged"
    rk.atomic_write_text(staged, out_text)
    try:
        try:
            loaded = rk.load_rules(profile=str(staged))
            val_errs = pl.validate_profile(loaded)
        except rk.ReviewKitError as exc:
            val_errs = [str(exc)]
        if val_errs:
            sys.stderr.write("error: profile validation failed; nothing was written:\n" + "\n".join(val_errs) + "\n")
            return 1
        os.replace(staged, dest)
    finally:
        if staged.exists():
            staged.unlink()
    from core import audit_logger as al

    al.record_onboard_event(
        str(final_prof.get("id") or "project"),
        dest,
        final_prof,
        mode="refresh" if existing else "create",
    )
    print(
        f"profile {'refreshed' if existing else 'applied'}: {dest} "
        f"(id={final_prof.get('id')}, repos={len(final_prof.get('repos') or [])}, "
        f"topology_edges={edges_n}, conventions={convs_n}, custom_rules={len(final_prof.get('custom_rules') or [])})"
    )
    if kept:
        print(f"  {kept}")
    return 0


def _handle_profile_metrics(rest: Sequence[str]) -> int:
    from core import review_action as ra

    prof_arg: Optional[str] = None
    feedback_arg: Optional[str] = None
    as_json = False
    i = 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--profile" and i + 1 < len(rest):
            prof_arg = rest[i + 1]
            i += 2
        elif tok == "--feedback-dir" and i + 1 < len(rest):
            feedback_arg = rest[i + 1]
            i += 2
        elif tok == "--json":
            as_json = True
            i += 1
        else:
            i += 1

    prof = rk.load_rules(profile=prof_arg)
    fdir = Path(feedback_arg).expanduser() if feedback_arg else rk.get_profile_state_dir(prof)
    metrics = ra.load_rule_metrics(fdir)
    summary = ra.summarize_rule_health(metrics, profile=prof)
    summary["profile_id"] = str(prof.get("id") or "default")
    summary["metrics_path"] = str(fdir / "metrics.json")

    if as_json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    print(
        f"Rule Health Telemetry — profile={summary['profile_id']} "
        f"(reviews={summary['recorded_reviews']}, rules={summary['total_rules']}, "
        f"noisy={summary['noisy_count']}, watch={summary['watch_count']})"
    )
    print(f"  source: {summary['metrics_path']}")
    if not summary["rules"]:
        print("  (no rule decisions recorded yet — submit decisions via `rk action` to populate metrics)")
        return 0
    print(f"  {'STATUS':8s} {'RULE_ID':28s} {'SHOWN':>5s} {'ACC':>4s} {'DIS':>4s} {'DISMISS%':>8s}")
    for row in summary["rules"]:
        pct = f"{int(round(row['dismiss_rate'] * 100))}%"
        print(
            f"  {row['health_status'].upper():8s} {row['rule_id'][:28]:28s} "
            f"{row['shown']:5d} {row['accepted']:4d} {row['dismissed']:4d} {pct:>8s}"
        )
    if summary["tuning_hints"]:
        print("  Tuning Suggestions:")
        for hint in summary["tuning_hints"]:
            print(f"    - {hint}")
    return 0


def _handle_profile_cmd(argv: Sequence[str]) -> int:
    if not argv or argv[0] in ("-h", "--help"):
        print(
            "Usage:\n"
            "  rk profile <list|show|validate|metrics> [--profile <name|path>] [--pr <ref>] [--json]\n"
            "  rk profile verify-draft <draft.json> [--workspace <dir>] [--no-dry-run] [--json]\n"
            "  rk profile apply-draft <draft.json> [--workspace <dir>] [--out <path>|--personal] "
            "[--refresh] [--accept-rules id1,id2] [--accept-all-proposed] [--apply]"
        )
        return 0
    action = argv[0]
    rest = list(argv[1:])
    if action == "verify-draft":
        return _handle_profile_verify_draft(rest)
    if action == "apply-draft":
        return _handle_profile_apply_draft(rest)
    if action == "metrics":
        return _handle_profile_metrics(rest)
    prof_arg: Optional[str] = None
    pr_refs: List[str] = []
    i = 0
    while i < len(rest):
        if rest[i] == "--profile" and i + 1 < len(rest):
            prof_arg = rest[i + 1]
            i += 2
        elif rest[i] == "--pr" and i + 1 < len(rest):
            pr_refs.append(rest[i + 1])
            i += 2
        else:
            i += 1

    if action == "list":
        rows = pl.list_available_profiles()
        print(f"Profiles ({len(rows)}):")
        for r in rows:
            repos_str = ", ".join(r["repos"][:5]) if r["repos"] else "(zero-config / any repo)"
            print(f"  {r['id']:18s} [{r['scope']:7s}]  brand={r['brand']}  repos={repos_str}")
            print(f"    path: {r['path']}")
        return 0

    prof = rk.load_rules(profile=prof_arg, pr_refs=pr_refs)
    if action == "show":
        print(json.dumps(prof, ensure_ascii=False, indent=2))
        return 0
    if action == "validate":
        errs = pl.validate_profile(prof)
        if errs:
            for e in errs:
                sys.stderr.write(f"error: {e}\n")
            return 1
        meta = prof.get("_meta") or {}
        edges_n = len((prof.get("topology") or {}).get("edges") or [])
        convs_n = len(prof.get("coding_conventions") or [])
        print(
            f"OK: profile={prof.get('id')} via={meta.get('resolved_via')} "
            f"source={meta.get('source_path')} repos={len(prof.get('repos') or [])} "
            f"topology_edges={edges_n} conventions={convs_n} "
            f"custom_rules={len(prof.get('custom_rules') or [])} "
            f"custom_probes={len(prof.get('custom_probes') or [])}"
        )
        return 0

    sys.stderr.write(
        f"error: unknown profile subcommand {action!r} "
        "(expected list|show|validate|metrics|verify-draft|apply-draft)\n"
    )
    return 2


def _handle_doctor_cmd(argv: Sequence[str]) -> int:
    from core import audit_logger as al
    from core import audit_report as ar
    from core import review_action as ra
    from core import security_scanner as sec_mod

    prof_arg: Optional[str] = None
    for i, tok in enumerate(argv):
        if tok == "--profile" and i + 1 < len(argv):
            prof_arg = argv[i + 1]
    prof = rk.load_rules(profile=prof_arg)
    transports = rk.detect_transports(profile=prof)
    meta = prof.get("_meta") or {}
    fdir = rk.get_profile_state_dir(prof)
    rh = ra.summarize_rule_health(ra.load_rule_metrics(fdir), profile=prof)
    adir = al.get_audit_dir()
    audit_months = ar.list_audit_months(adir)
    report = {
        "kit_root": str(rk.KIT_ROOT),
        "state_dir": str(pl.get_state_dir()),
        "user_profiles_dir": str(pl.get_user_profiles_dir()),
        "active_profile": {
            "id": prof.get("id"),
            "brand": (prof.get("brand") or {}).get("name"),
            "resolved_via": meta.get("resolved_via"),
            "source_path": meta.get("source_path"),
            "workspace_root": str(pl.get_workspace_root(prof) or ""),
            "topology_edges": len((prof.get("topology") or {}).get("edges") or []),
            "coding_conventions": len(prof.get("coding_conventions") or []),
        },
        "rule_health": {
            "recorded_reviews": rh["recorded_reviews"],
            "noisy_rules": rh["noisy_count"],
            "watch_rules": rh["watch_count"],
        },
        "audit_ledger": {
            "enabled": al.is_audit_enabled(),
            "dir": str(adir),
            "months_recorded": len(audit_months),
            "latest_month": audit_months[-1][0] if audit_months else "",
        },
        "profiles": [r["id"] for r in pl.list_available_profiles()],
        "transports": {
            k: {"active": v.get("active"), "kind": v.get("kind")}
            for k, v in transports.items()
        },
        "security_scanners": sec_mod.detect_security_scanners(),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def _main_impl(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        _print_help()
        return 0
    if "--trust-repo-profile" in args:
        # Global opt-in: honor the full `<repo>/.review-kit/profile.json` (custom_probes, ssot, trackers, ...).
        args = [a for a in args if a != "--trust-repo-profile"]
        os.environ[pl.TRUST_ENV] = "1"
        if not args:
            _print_help()
            return 0
    cmd = args[0]
    rest = args[1:]
    if cmd == "--version":
        from core import __version__
        print(f"review-kit {__version__}")
        return 0
    if cmd == "profile":
        try:
            return _handle_profile_cmd(rest)
        except rk.ReviewKitError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return EXIT_TOOL_ERROR
    if cmd == "doctor":
        try:
            return _handle_doctor_cmd(rest)
        except rk.ReviewKitError as exc:
            sys.stderr.write(f"error: {exc}\n")
            return EXIT_TOOL_ERROR
    if cmd not in SUBCOMMANDS:
        sys.stderr.write(f"error: unknown command {cmd!r}. Run `rk --help` for usage.\n")
        return 2

    mod_name = SUBCOMMANDS[cmd][0]
    mod = importlib.import_module(mod_name)
    try:
        return int(mod.main(rest) or 0)
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_TOOL_ERROR


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point with a stable exit-code contract.

    0 = success, 1 = a deliberate gate/verdict failure (`--fail-on`, `--strict`, CI gate),
    2 = tool or usage error (bad input, unexpected internal error), 130 = interrupted.
    Set `REVIEW_KIT_DEBUG=1` to get the full traceback for internal errors.
    """
    try:
        return _main_impl(argv)
    except KeyboardInterrupt:
        sys.stderr.write("interrupted\n")
        return 130
    except Exception as exc:  # noqa: BLE001 - last-resort boundary: never show a raw traceback to CLI users
        if os.environ.get("REVIEW_KIT_DEBUG", "").strip() not in ("", "0"):
            raise
        sys.stderr.write(
            f"internal error: {type(exc).__name__}: {exc}\n"
            "  This is a bug in review-kit, not a review result. Re-run with REVIEW_KIT_DEBUG=1 for the traceback.\n"
        )
        return EXIT_TOOL_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
