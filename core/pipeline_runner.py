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
    """Execute full Stage 0 pipeline in one process and return `(receipt_dict, exit_code)`."""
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
    is_offline = bool(offline or local_diff or git_range or staged)

    # 1. Slice
    t0 = time.monotonic()
    entries: List[Tuple[Dict[str, Any], List[Dict[str, Any]]]] = []
    if local_diff is not None:
        if not local_diff.is_file():
            raise rk.ReviewKitError(f"local diff file not found: {local_diff}")
        rlabel = repo_name or "repo"
        files = ds.split_unified_diff(local_diff.read_text(encoding="utf-8", errors="replace"))
        pr_meta = {
            "owner": default_owner,
            "repo": rlabel,
            "number": pr_number,
            "id": f"{rlabel}#{pr_number}" if pr_number else f"{rlabel}#local",
            "title": title or f"Local diff ({local_diff.name})",
            "body": "",
            "author": "local",
            "base": "main",
            "head": "local",
            "sha": "",
            "url": rk.pr_url(default_owner, rlabel, pr_number) if pr_number else "",
            "draft": False,
            "state": "open",
            "mergeable_state": "unknown",
            "jira_keys": rk.extract_jira_keys(title or local_diff.name, profile=rules),
        }
        entries.append((pr_meta, files))
    elif git_range or staged:
        assert resolved_repo_path is not None
        entries.append(
            ds.fetch_local_git_diff_entry(
                resolved_repo_path,
                git_range=git_range,
                staged=staged,
                repo_override=repo_name or None,
                title=title,
                rules=rules,
            )
        )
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

    prev_rev_path = since_run.expanduser() if since_run else None
    if prev_rev_path is None and auto_since:
        prev_rev_path = dt_mod.find_previous_review(
            slice_data.get("prs") or [],
            pl.get_state_dir(),
            exclude_run_dir=out_dir,
        )
    if prev_rev_path is not None:
        slice_data["delta_context"] = dt_mod.build_delta_context(
            prev_rev_path,
            slice_data.get("prs") or [],
            repo_path=resolved_repo_path,
            enable_remote_compare=not is_offline,
        )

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
                workspace_root=ws,
            )
            return res, int((time.monotonic() - st) * 1000), ""
        except (rk.ReviewKitError, OSError) as exc:
            err_msg = str(exc)
            degraded: Dict[str, Any] = {
                "schema": "review-kit.investigation.v1",
                "profile_id": str(rules.get("id") or "default"),
                "review_id": slice_data.get("review_id", ""),
                "degraded_error": err_msg,
                "jira_issues": [],
                "github_issues": [],
                "confluence_pages": [],
                "figma_targets": [],
                "local_docs": [],
                "figma_mcp_calls": [],
                "atlassian_mcp_calls": [],
                "context_lineage": [],
                "unavailable_sources": [{"type": "investigator", "ref": "context_investigator", "reason": err_msg}],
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
        pending_mcp_handoffs["figma_mcp_calls"] = len(inv_data.get("figma_mcp_calls") or [])
        pending_mcp_handoffs["atlassian_mcp_calls"] = len(inv_data.get("atlassian_mcp_calls") or [])

    # 3. Spec compilation (whenever investigation found docs or explicit --doc supplied)
    t2 = time.monotonic()
    spec_data: Optional[Dict[str, Any]] = None
    has_spec_inputs = bool(docs) or bool(
        inv_data
        and (
            inv_data.get("jira_issues")
            or inv_data.get("github_issues")
            or inv_data.get("confluence_pages")
            or inv_data.get("figma_targets")
            or inv_data.get("local_docs")
        )
    )
    if has_spec_inputs:
        keys: List[str] = []
        for p in slice_data.get("prs", []):
            keys.extend(rk.extract_jira_keys(p.get("title"), p.get("head"), profile=rules))
        spec_id = keys[0] if keys else str(slice_data.get("review_id") or "spec-contract")
        spec_data = si.ingest_specs(
            spec_id=spec_id,
            doc_paths=list(docs),
            slice_data=slice_data,
            rules=rules,
            discover_external=True,
            investigation_data=inv_data,
            cache_dir=specs_dir,
            workspace_root=ws,
        )
        spec_path = out_dir / "spec-contract.json"
        spec_path.write_text(json.dumps(spec_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        artifacts["spec"] = str(spec_path)
    timings_ms["spec"] = int((time.monotonic() - t2) * 1000)

    # 4. Compact LLM Pack
    t3 = time.monotonic()
    pack = cp.build_llm_pack(
        slice_data=slice_data,
        rules=rules,
        probe_data=probe_data,
        quality_data=quality_data,
        security_data=security_data,
        spec_data=spec_data,
        investigation_data=inv_data,
    )
    pack_text = json.dumps(pack, ensure_ascii=False, separators=(",", ":"))
    pack_path = out_dir / "llm-pack.json"
    pack_path.write_text(pack_text + "\n", encoding="utf-8")
    artifacts["llm_pack"] = str(pack_path)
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
        "llm_pack_est_tokens": round(len(pack_text) / 3.8),
        "static_findings_count": len(pack.get("static_findings") or []),
        "security_surface": pack.get("security_surface") or {},
        "delta_active": bool(slice_data.get("delta_context")),
        "pending_mcp_handoffs": pending_mcp_handoffs,
        "timings_ms": timings_ms,
    }
    warnings_list: List[str] = []
    if inv_warning:
        warnings_list.append(f"investigate degraded gracefully: {inv_warning}")
    if security_data and security_data.get("warnings"):
        warnings_list.extend(str(w) for w in security_data["warnings"])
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
