#!/usr/bin/env python3
"""One-Shot Concurrent Stage 0 Pipeline Runner (`rk prepare`).

Replaces 6 sequential CLI subprocess invocations (`slice -> investigate -> spec ->
probe -> quality -> pack`) with a single in-process Python execution:
  1. Slice GitHub PR(s), `--local-diff`, `--git-range`, or `--staged` (+ optional Delta Re-Review)
  2. Run `investigate`, `probe`, and `quality` CONCURRENTLY in a ThreadPoolExecutor
  3. Compile `spec-contract.json` from discovered docs / `--doc` files and report any pending
     MCP handoff actions (Figma MCP / Atlassian MCP)
  4. Compile token-budgeted `llm-pack.json` (Delta-prioritized + filtered `project_conventions[]`)
  5. Optional `--ci` mode: run deterministic `verify` + export Markdown/SARIF + enforce `--fail-on`

Python 3.9+ standard library only. Strictly read-only on target repositories.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import shlex
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import audit_logger as al
from core import context_investigator as ci
from core import context_pack as cp
from core import delta_tracker as dt_mod
from core import diff_slicer as ds
from core import exporters
from core import findings_verifier as fv
from core import probe_runner as pr_mod
from core import profile_loader as pl
from core import rk_common as rk
from core import security_scanner as sec_mod
from core import spec_ingest as si
from core import spec_pack


def run_prepare_pipeline(
    *,
    out_dir: Path,
    prs: Sequence[str] = (),
    local_diff: Optional[Path] = None,
    git_range: Optional[str] = None,
    staged: bool = False,
    repo_path: Optional[Path] = None,
    repo_name: str = "",
    title: Optional[str] = None,
    pr_number: int = 0,
    perspective: str = "auto",
    profile: Optional[str] = None,
    rules_path: Optional[Path] = None,
    workspace_root: Optional[Path] = None,
    since_run: Optional[Path] = None,
    auto_since: bool = False,
    no_investigate: bool = False,
    offline: bool = False,
    docs: Sequence[Path] = (),
    enable_local_grep: bool = True,
    sarif_paths: Sequence[Path] = (),
    scanners: str = "",
    sca: str = "",
    no_security: bool = False,
    ci_mode: bool = False,
    ci_format: str = "markdown",
    fail_on: str = "none",
    audit_log: bool = True,
    audit_dir: Optional[Path] = None,
) -> Tuple[Dict[str, Any], int]:
    """Execute full Stage 0 pipeline in one process and return `(receipt_dict, exit_code)`.

    `fail_on` needs the verified board, so any value but `none` switches `ci_mode` on.
    """
    ci_mode = ci_mode or fail_on != "none"
    t_total_start = time.monotonic()
    timings_ms: Dict[str, int] = {}

    out_dir = out_dir.expanduser().resolve()
    specs_dir = out_dir / "specs"
    out_dir.mkdir(parents=True, exist_ok=True)
    specs_dir.mkdir(parents=True, exist_ok=True)

    resolved_repo_path = (
        repo_path.expanduser().resolve()
        if repo_path
        else (Path.cwd().resolve() if (git_range or staged) else None)
    )
    rules = rk.load_rules(
        rules_path,
        profile=profile,
        pr_refs=prs or (),
        cwd=resolved_repo_path,
    )
    default_owner = str(rules.get("owner") or "")
    # Local reviews do not fetch tickets. They do look up changed dependencies, like a PR review does,
    # because `--git-range ... --fail-on high` is a documented CI gate; a diff file stays offline unless `--sca` asks.
    is_offline = bool(offline or local_diff or git_range or staged)
    sca_offline = offline or (local_diff is not None and sca != "osv-api")

    # 1. Slice
    t0 = time.monotonic()
    entries: List[Tuple[Dict[str, Any], List[Dict[str, Any]]]] = []
    if local_diff is not None:
        if not local_diff.is_file():
            raise rk.ReviewKitError(f"local diff file not found: {local_diff}")
        entries.append(ds.read_local_diff_entry(local_diff, owner=default_owner, repo=repo_name or "repo", number=pr_number, title=title, rules=rules))
    elif git_range or staged:
        assert resolved_repo_path is not None
        entry = ds.fetch_local_git_diff_entry(
            resolved_repo_path,
            git_range=git_range,
            staged=staged,
            repo_override=repo_name or None,
            title=title,
            rules=rules,
        )
        entries.append(entry)
        rules.setdefault("_meta", {})["checkouts"] = {entry[0]["repo"]: str(ds.git_toplevel(resolved_repo_path))}
    elif prs:
        parsed_refs = [rk.parse_pr_ref(ref, default_owner=default_owner) for ref in prs]
        if len(parsed_refs) == 1:
            o, r, n = parsed_refs[0]
            entries.append(ds.fetch_pr_with_files(o, r, n, rules=rules))
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(parsed_refs))) as pool:
                futs = [pool.submit(ds.fetch_pr_with_files, o, r, n, rules=rules) for o, r, n in parsed_refs]
                for fut in futs:
                    entries.append(fut.result())
    else:
        raise rk.ReviewKitError("provide --prs <url...>, --local-diff <path>, --git-range <rev1..rev2>, or --staged")

    slice_data = ds.slice_entries(
        entries,
        rules,
        perspective=perspective,
        reviewer_login="" if is_offline else None,
    )
    if title:
        slice_data["title"] = title

    earlier_round = dt_mod.set_aside_earlier_round(out_dir, slice_data.get("prs") or [])
    prev_rev_path = since_run.expanduser() if since_run else None
    if earlier_round and prev_rev_path and prev_rev_path.resolve() == (out_dir / "review.json").resolve():
        prev_rev_path = earlier_round
    if prev_rev_path is None and auto_since:
        prev_rev_path = earlier_round or dt_mod.find_previous_review(
            slice_data.get("prs") or [],
            pl.get_state_dir(),
            exclude_run_dir=out_dir,
        )
    if prev_rev_path is not None:
        slice_data["delta_context"] = dt_mod.build_delta_context(
            prev_rev_path,
            slice_data,
            repo_path=resolved_repo_path,
            enable_remote_compare=not is_offline,
        )

    # Nobody has to say it again: neither for the next round in this folder, nor when an agent runs `rk investigate` and `rk spec` after it.
    before = dt_mod.given_before(out_dir, slice_data.get("prs") or [])
    docs = docs or [Path(doc) for doc in before.get("docs") or ()]
    workspace_root = workspace_root or (Path(before["workspace"]) if before.get("workspace") else None)
    given = {
        "docs": [str(Path(doc).expanduser().resolve()) for doc in docs],
        "workspace": str(workspace_root.expanduser().resolve()) if workspace_root else "",
        "checkouts": (rules.get("_meta") or {}).get("checkouts"),
    }
    slice_data["given"] = {name: value for name, value in given.items() if value}

    slice_path = out_dir / "slice.json"
    slice_path.write_text(json.dumps(slice_data, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    timings_ms["slice"] = int((time.monotonic() - t0) * 1000)

    # 2. Concurrent investigate + probe + quality
    t1 = time.monotonic()
    ws = workspace_root

    def _run_probe() -> Tuple[Dict[str, Any], int]:
        st = time.monotonic()
        res = pr_mod.run_probes(
            slice_data,
            rules,
            workspace_root=ws,
            enable_local_repo_grep=enable_local_grep,
        )
        return res, int((time.monotonic() - st) * 1000)

    def _run_quality() -> Tuple[Dict[str, Any], int]:
        st = time.monotonic()
        res = pr_mod.run_quality_probes(slice_data, rules, workspace_root=ws)
        return res, int((time.monotonic() - st) * 1000)

    def _run_investigate() -> Tuple[Optional[Dict[str, Any]], int, str]:
        if no_investigate:
            return None, 0, ""
        st = time.monotonic()
        try:
            res = ci.investigate_context(
                slice_data=slice_data,
                rules=rules,
                cache_dir=specs_dir,
                offline=is_offline,
                refresh=True,
                workspace_root=ws,
            )
            return res, int((time.monotonic() - st) * 1000), ""
        except Exception as exc:  # without its documents a review says less, but it says what it lacks
            is_known = isinstance(exc, (rk.ReviewKitError, OSError))
            if rk.is_debugging() and not is_known:
                raise
            err_msg = str(exc) if is_known else f"an error in review-kit: {type(exc).__name__}: {exc}"
            degraded: Dict[str, Any] = {
                "schema": "review-kit.investigation.v1",
                "profile_id": str(rules.get("id") or "default"),
                "review_id": slice_data.get("review_id", ""),
                "degraded_error": err_msg,
                "unavailable_sources": [
                    {"type": "investigator", "ref": "tickets, documents and designs of this PR", "reason": err_msg}
                ],
            }
            return degraded, int((time.monotonic() - st) * 1000), err_msg

    def _run_security() -> Tuple[Optional[Dict[str, Any]], int]:
        if no_security:
            return None, 0
        st = time.monotonic()
        res = sec_mod.run_security_scan(
            slice_data,
            rules,
            sarif_paths=sarif_paths,
            scanners=scanners,
            sca=sca,
            offline=is_offline,
            sca_offline=sca_offline,
            workspace_root=ws,
        )
        return res, int((time.monotonic() - st) * 1000)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        f_probe = pool.submit(_run_probe)
        f_qual = pool.submit(_run_quality)
        f_inv = pool.submit(_run_investigate)
        f_sec = pool.submit(_run_security)
        probe_data, timings_ms["probe"] = f_probe.result()
        quality_data, timings_ms["quality"] = f_qual.result()
        inv_data, timings_ms["investigate"], inv_warning = f_inv.result()
        security_data, timings_ms["security"] = f_sec.result()

    timings_ms["parallel_stage"] = int((time.monotonic() - t1) * 1000)

    probe_path = out_dir / "probe.json"
    quality_path = out_dir / "quality.json"
    probe_path.write_text(json.dumps(probe_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    quality_path.write_text(json.dumps(quality_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    artifacts: Dict[str, str] = {
        "slice": str(slice_path),
        "probe": str(probe_path),
        "quality": str(quality_path),
    }
    if security_data is not None:
        sec_path = out_dir / "security.json"
        sec_path.write_text(json.dumps(security_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        artifacts["security"] = str(sec_path)

    inv_path: Optional[Path] = None
    pending_mcp_handoffs: Dict[str, int] = {"figma_mcp_calls": 0, "atlassian_mcp_calls": 0}
    if inv_data is not None:
        inv_path = out_dir / "investigation.json"
        inv_path.write_text(json.dumps(inv_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        artifacts["investigation"] = str(inv_path)
        for query in inv_data.get("mcp_handoff_queries") or []:
            pending_mcp_handoffs[f"{query.get('capability')}_mcp_calls"] += 1

    # 3. Spec compilation
    t2 = time.monotonic()
    keys = [key for pr in slice_data.get("prs", []) for key in rk.own_ticket_keys(pr, rules)]
    contract = si.ingest_specs(
        spec_id=keys[0] if keys else str(slice_data.get("review_id") or "spec-contract"),
        doc_paths=list(docs),
        slice_data=slice_data,
        rules=rules,
        discover_external=True,
        investigation_data=inv_data,
        cache_dir=specs_dir,
        workspace_root=ws,
    )
    spec_path = out_dir / "spec-contract.json"
    found_a_document = contract["unavailable_sources"] or any(s["type"] != "pr_body" for s in contract["sources"])
    spec_data: Optional[Dict[str, Any]] = contract if found_a_document else None  # without one there is nothing to compare the change with
    if spec_data is None:
        spec_path.unlink(missing_ok=True)
    else:
        spec_path.write_text(json.dumps(spec_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        artifacts["spec"] = str(spec_path)
    timings_ms["spec"] = int((time.monotonic() - t2) * 1000)

    # 4. Compact LLM Pack
    t3 = time.monotonic()
    pack_path = out_dir / "llm-pack.json"
    pack, pack_text, spec_text = cp.write_packs(
        pack_path,
        slice_data=slice_data,
        rules=rules,
        probe_data=probe_data,
        quality_data=quality_data,
        security_data=security_data,
        spec_data=spec_data,
        investigation_data=inv_data,
    )
    artifacts["llm_pack"] = str(pack_path)
    if spec_text:
        artifacts["spec_pack"] = str(out_dir / spec_pack.FILE)
    timings_ms["pack"] = int((time.monotonic() - t3) * 1000)

    exit_code = 0
    ci_result: Optional[Dict[str, Any]] = None
    ci_board: Optional[Dict[str, Any]] = None
    if ci_mode:
        t4 = time.monotonic()
        dismissed_path = rk.get_profile_state_dir(rules) / "dismissed.jsonl"
        board = fv.verify_and_assemble(
            slice_data=slice_data,
            probe_data=probe_data,
            rules=rules,
            quality_data=quality_data,
            security_data=security_data,
            spec_data=spec_data,
            tier="auto",
            perspective=perspective,
            dismissed_path=dismissed_path,
            previous_review_path=prev_rev_path,
        )
        ci_board = board
        rev_path = out_dir / "review.json"
        rev_path.write_text(json.dumps(board, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        artifacts["review"] = str(rev_path)

        if ci_format == "sarif":
            exp_path = out_dir / "review.sarif.json"
            exp_path.write_text(json.dumps(exporters.export_sarif(board), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            artifacts["sarif"] = str(exp_path)
        else:
            exp_path = out_dir / "review-summary.md"
            exp_path.write_text(exporters.export_markdown(board), encoding="utf-8")
            artifacts["markdown"] = str(exp_path)

        failed, hit_cnt = exporters.check_fail_on_gate(board, fail_on)
        if failed:
            exit_code = 1
        ci_result = {
            "verdict": (board.get("verdict") or {}).get("status"),
            "findings": len(board.get("findings") or []),
            "fail_on": fail_on,
            "gate_failed": failed,
            "gate_hits": hit_cnt,
        }
        timings_ms["verify_and_export"] = int((time.monotonic() - t4) * 1000)

    timings_ms["total"] = int((time.monotonic() - t_total_start) * 1000)

    receipt: Dict[str, Any] = {
        "schema": "review-kit.prepare.v1",
        "profile_id": str(rules.get("id") or "default"),
        "review_id": slice_data.get("review_id", ""),
        "out_dir": str(out_dir),
        "artifacts": artifacts,
        "routing": pack["routing"],
        "languages": pack["languages"],
        "project_conventions_count": len(pack.get("project_conventions") or []),
        "llm_pack_bytes": len(pack_text),
        "llm_pack_est_tokens": rk.estimated_tokens(pack_text),
        "spec_pack_est_tokens": rk.estimated_tokens(spec_text),
        "static_findings_count": len(pack.get("static_findings") or []),
        "security_surface": pack.get("security_surface") or {},
        "delta_active": bool(slice_data.get("delta_context")),
        "pending_mcp_handoffs": pending_mcp_handoffs,
        "timings_ms": timings_ms,
    }
    warnings_list: List[str] = []
    if inv_warning:
        warnings_list.append(f"investigate degraded gracefully: {inv_warning}")
    for pr in slice_data["prs"]:
        if pr.get("branches_there"):
            names = ", ".join(rk.first_of([f"`{name}`" for name in pr["branches_there"]], 4))
            warnings_list.append(f"several branches end at the commit of this review: {names}. It takes no ticket from these names, and does not look for its earlier rounds. Check out the branch that it is about, or end `--git-range` with its name")
    warnings_list.extend(rk.spec_warnings(spec_data))
    if pack.get("ssot_docs_not_found"):
        names = ", ".join(f"`{doc}`" for doc in pack["ssot_docs_not_found"])
        warnings_list.append(f"`ssot` in the profile names {names}, but there is no such file: the lenses review without these rules")
    for clone in pack.get("clones") or []:
        if clone.get("commit_not_here"):
            missing, wanted = f"`{clone['commit_not_here']}`, which the `go.mod` of the change names", "--tags origin"
            if clone.get("pr"):
                missing, wanted = "the commit of the pull request", f"origin pull/{clone['pr'].rpartition('#')[2]}/head"
            fetch = f"git -C {shlex.quote(clone['path'])} fetch {wanted}"
            warnings_list.append(f"the clone of `{clone['repo']}` does not have {missing}, so the lenses read other code around the change. Run `{fetch}`, and then this command again")
    for e in (inv_data or {}).get("discovery_log") or []:
        if e.get("status") == "stale":
            warnings_list.append(f"{e['target']} could not be read again ({e['note']}); using the copy saved by an earlier run")
    if security_data and security_data.get("warnings"):
        warnings_list.extend(str(w) for w in security_data["warnings"])
    warnings_list.extend(str(w) for w in (rules.get("_meta") or {}).get("warnings") or [])
    warnings_list.extend((ci_board or {}).get("warnings") or [])
    if warnings_list:
        receipt["warnings"] = warnings_list
    if ci_result is not None:
        receipt["ci"] = ci_result
    if audit_log:
        src_mode = (
            "local_diff"
            if local_diff is not None
            else ("staged" if staged else ("git_range" if git_range else "github_pr"))
        )
        al.record_prepare_event(
            receipt,
            slice_data,
            spec_data=spec_data,
            inv_data=inv_data,
            source_mode=src_mode,
            audit_dir=audit_dir,
        )
        if ci_board is not None:
            al.record_verify_event(ci_board, audit_dir=audit_dir)
    return receipt, exit_code


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Run full Stage 0 pipeline concurrently in one process (slice + parallel investigate/probe/quality + spec + llm-pack)."
    )
    ap.add_argument("--prs", "--pr", dest="prs", nargs="*", default=[], help="GitHub PR URLs or owner/repo#num refs")
    ap.add_argument("--local-diff", help="Offline unified diff file")
    ap.add_argument("--git-range", help="Read-only local git diff range (e.g. main..HEAD)")
    ap.add_argument("--staged", action="store_true", help="Read-only local staged diff (`git diff --cached`)")
    ap.add_argument("--repo-path", help="Local git repo path for --git-range / --staged (default: cwd)")
    ap.add_argument("--repo", default="", help="Repository of a --local-diff or --git-range, such as api or acme/api")
    ap.add_argument("--title", help="Optional override review title")
    ap.add_argument("--pr-number", type=int, default=0, help="Optional PR number for --local-diff")
    ap.add_argument("--perspective", choices=["auto", "peer", "self"], default="auto")
    ap.add_argument("--out-dir", "--out", dest="out_dir", required=True, help="Run artifact directory (e.g. $REVIEW_KIT_STATE_DIR/runs/<id>)")
    ap.add_argument("--since-run", help="Prior review.json path for Round 2+ incremental delta mode")
    ap.add_argument("--auto-since", action="store_true", help="Auto-detect latest prior review.json for the same PR(s)")
    ap.add_argument("--doc", action="extend", nargs="+", default=[], help="Local spec documents (.md/.xlsx/.csv/.json), or a pattern such as 'specs/*.md'")
    ap.add_argument("--no-investigate", action="store_true", help="Skip external ticket/doc/Figma discovery")
    ap.add_argument("--offline", action="store_true", help="Do not fetch tickets, documents or designs, and do not look dependencies up on OSV.dev")
    ap.add_argument("--no-local-grep", action="store_true", help="Disable local clone cross-repo grep")
    ap.add_argument("--sarif", action="append", default=[], help="External SARIF 2.1.0 report to ingest & diff-scope (repeatable)")
    ap.add_argument("--scanners", default="", help="External security scanners: auto|builtin|none|semgrep,gitleaks,trivy,...")
    ap.add_argument("--sca", default="", choices=["", "auto", "osv-api", "off", "none"], help="Diff-scoped dependency SCA mode")
    ap.add_argument("--no-security", action="store_true", help="Skip Stage 0 Layer 2 security/SCA scan")
    ap.add_argument("--ci", action="store_true", help="Zero-token CI mode: also verify board and export Markdown/SARIF")
    ap.add_argument("--ci-format", choices=["markdown", "sarif"], help="Export format (default: markdown); implies --ci")
    ap.add_argument(
        "--fail-on",
        choices=["none", "blocker", "critical", "high", "medium", "low"],
        default="none",
        help="Exit 1 if findings meet or exceed this severity; implies --ci",
    )
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--workspace", help="Optional local workspace root")
    ap.add_argument("--no-audit-log", action="store_true", help="Skip appending to monthly audit ledger")
    ap.add_argument("--json", action="store_true", help="Print full JSON receipt")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    receipt, code = run_prepare_pipeline(
        out_dir=Path(args.out_dir),
        prs=args.prs,
        local_diff=Path(args.local_diff) if args.local_diff else None,
        git_range=args.git_range,
        staged=args.staged,
        repo_path=Path(args.repo_path) if args.repo_path else None,
        repo_name=args.repo,
        title=args.title,
        pr_number=args.pr_number,
        perspective=args.perspective,
        profile=args.profile,
        rules_path=Path(args.rules) if args.rules else None,
        workspace_root=Path(args.workspace) if args.workspace else None,
        since_run=Path(args.since_run) if args.since_run else None,
        auto_since=args.auto_since,
        no_investigate=args.no_investigate,
        offline=args.offline,
        docs=[Path(d) for d in rk.expand_files(args.doc)],
        enable_local_grep=not args.no_local_grep,
        sarif_paths=[Path(s) for s in args.sarif],
        scanners=args.scanners,
        sca=args.sca,
        no_security=args.no_security,
        ci_mode=args.ci or bool(args.ci_format),
        ci_format=args.ci_format or "markdown",
        fail_on=args.fail_on,
        audit_log=not args.no_audit_log,
    )
    for w in receipt.get("warnings") or []:
        sys.stderr.write(f"warning: {w}\n")
    if args.json:
        print(json.dumps(receipt, ensure_ascii=False, indent=2))
    else:
        rt = receipt["routing"]
        tm = receipt["timings_ms"]
        mcp = receipt["pending_mcp_handoffs"]
        ss = receipt.get("security_surface") or {}
        spec_path = receipt["artifacts"].get("spec_pack")
        spec_line = f"  spec-pack: {spec_path} (~{receipt['spec_pack_est_tokens']:,} tok, read by rk-biz and rk-brief)\n" if spec_path else ""
        print(
            f"prepare OK ({tm['total']}ms | profile={receipt['profile_id']} tier={rt['tier']} "
            f"langs={receipt['languages']} lenses={rt['active_lenses']})\n"
            f"  llm-pack: {receipt['artifacts']['llm_pack']} (~{receipt['llm_pack_est_tokens']:,} tok, "
            f"static_findings={receipt['static_findings_count']}, conventions={receipt['project_conventions_count']}, "
            f"delta={receipt['delta_active']})\n"
            f"{spec_line}"
            f"  security: score={ss.get('score', 0)} triggers={ss.get('triggers', [])} "
            f"scanners={ss.get('scanners_ran', [])} static_sec={ss.get('static_security_findings', 0)}\n"
            f"  timings: slice={tm['slice']}ms parallel(inv={tm['investigate']}ms,probe={tm['probe']}ms,qual={tm['quality']}ms,sec={tm.get('security', 0)}ms)={tm['parallel_stage']}ms "
            f"spec={tm['spec']}ms pack={tm['pack']}ms"
        )
        if mcp["figma_mcp_calls"] or mcp["atlassian_mcp_calls"]:
            print(
                f"  pending MCP handoffs: figma={mcp['figma_mcp_calls']}, atlassian={mcp['atlassian_mcp_calls']} "
                f"(see {receipt['artifacts'].get('investigation', '')})"
            )
        if rt.get("stale_base_early_stop"):
            print("  [EARLY-STOP] STALE_BASE detected — rebase before deep review!")
        if receipt.get("ci"):
            c = receipt["ci"]
            print(
                f"  CI gate: verdict={c['verdict']} findings={c['findings']} "
                f"fail_on={c['fail_on']} status={'FAIL' if c['gate_failed'] else 'PASS'}"
            )
    return code


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
