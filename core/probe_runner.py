#!/usr/bin/env python3
"""Unified Deterministic Probe Runner for Review Kit v3.

Orchestrates:
  1. Universal core probes (`packs.stacks.universal`)
  2. Active stack packs (`sql`, `go`, `ts_react`, `proto_grpc`, `graphql`, `python`)
  3. Profile declarative JSON rules (`profile.custom_rules[]`)
  4. Optional project Python probes (`profile.custom_probes[]`)
  5. Cross-repo consumer tracing (in-slice + batched local git grep using profile `consumer_map` / `repos`)
  6. 4-axis Impact Vector + dynamic Architecture Flow Heatmap + Baseline Board Synthesizer

Python 3.9+ standard library only. Strictly read-only on project repos.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core import profile_loader as pl
from core import rk_common as rk
from packs.stacks import (
    ProbeContext,
    batch_read_only_grep,
    detect_active_stacks,
    run_declarative_rules,
    run_project_probe_plugins,
)
from packs.stacks import go as stack_go
from packs.stacks import graphql as stack_graphql
from packs.stacks import infra as stack_infra
from packs.stacks import proto_grpc as stack_proto
from packs.stacks import python as stack_python
from packs.stacks import security as stack_security
from packs.stacks import sql as stack_sql
from packs.stacks import ts_react as stack_ts
from packs.stacks import universal as stack_universal

STACK_MODULES = {
    "universal": stack_universal,
    "security": stack_security,
    "sql": stack_sql,
    "go": stack_go,
    "ts_react": stack_ts,
    "proto_grpc": stack_proto,
    "graphql": stack_graphql,
    "python": stack_python,
    "infra": stack_infra,
}


def _trace_cross_repo_consumers(ctx: ProbeContext) -> None:
    if not ctx.changed_symbols:
        return
    seen_sym: Set[Tuple[str, str]] = set()
    unique_syms: List[Tuple[str, str, str, str]] = []
    for kind, sym, src_repo, src_file in ctx.changed_symbols[:16]:
        if (kind, sym) in seen_sym:
            continue
        seen_sym.add((kind, sym))
        unique_syms.append((kind, sym, src_repo, src_file))

    # 1. In-slice cross-repo / cross-PR links
    for kind, sym, src_repo, src_file in unique_syms:
        in_slice_by_repo: Dict[str, List[str]] = defaultdict(list)
        for lf in ctx.logic_files:
            if lf.get("repo") == src_repo and lf.get("filename") == src_file:
                continue
            if lf.get("layer_id") == "L7":
                continue
            hay = lf.get("patch") or lf.get("patch_preview") or ""
            if not hay and lf.get("hunks"):
                hay = "\n".join(a.get("text", "") for h in lf["hunks"] for a in h.get("added", []))
            if sym in hay:
                in_slice_by_repo[str(lf.get("repo") or "")].append(f"{lf.get('pr_id', '')}:{lf.get('filename', '')}")
        for crepo, hits in in_slice_by_repo.items():
            ctx.cross_repo_consumers.append(
                {
                    "symbol": sym,
                    "kind": kind,
                    "source_file": src_file,
                    "consumer_repo": f"{crepo} (in-slice)",
                    "hit_count": len(hits),
                    "sample_hits": hits[:4],
                }
            )

    if not ctx.enable_local_repo_grep:
        return

    # 2. Batched local clone grep driven by profile `consumer_map` (or role inference)
    consumer_map = ctx.profile.get("consumer_map") or {}
    repos_cfg = [r for r in (ctx.profile.get("repos") or []) if isinstance(r, dict)]
    platform_cfg = [r for r in (ctx.profile.get("platform_repos") or []) if isinstance(r, dict)]

    def _targets_for_kind(kind: str, src_repo: str) -> List[str]:
        targets: List[str] = []
        # 1. Explicit consumer_map takes priority
        if kind in consumer_map and isinstance(consumer_map[kind], list):
            targets.extend(str(x) for x in consumer_map[kind])
        # 2. Topology-discovered downstream consumers (from -> to == src_repo)
        topo_kinds = (
            ("proto_module", "http_rpc_call", "package_dep")
            if kind == "rpc"
            else (("graphql_client", "openapi_client", "package_dep") if kind == "graphql" else ("shared_db", "deploy_helm", "deploy_terraform"))
        )
        for edge in pl.get_downstream_repos(ctx.profile, src_repo, kinds=topo_kinds):
            efrom = str(edge.get("from") or "").strip()
            if efrom and efrom not in targets:
                targets.append(efrom)
        if targets:
            return list(dict.fromkeys(targets))
        # 3. Fallback role inference
        if kind == "rpc":
            targets = [str(r["name"]) for r in repos_cfg if str(r.get("role", "")).lower() in ("backend", "be", "be-bff")]
        elif kind == "graphql":
            targets = [str(r["name"]) for r in repos_cfg if str(r.get("role", "")).lower() in ("frontend", "fe", "backend", "be-bff")]
        elif kind == "table":
            targets = [str(r["name"]) for r in repos_cfg if str(r.get("role", "")).lower() in ("backend", "be", "be-bff", "infra")]
            targets.extend(str(p["name"]) for p in platform_cfg if "L0" in (p.get("trigger_layers") or []))
        if not targets and src_repo:
            targets = [src_repo]
        return list(dict.fromkeys(targets))

    syms_by_target: Dict[str, List[Tuple[str, str, str]]] = defaultdict(list)
    for kind, sym, src_repo, src_file in unique_syms:
        for target_repo in _targets_for_kind(kind, src_repo):
            syms_by_target[target_repo].append((kind, sym, src_file))

    targets_to_grep: List[Tuple[str, Path, List[Tuple[str, str, str]]]] = []
    for target_repo, entries in syms_by_target.items():
        tpath = ctx.resolve_repo_path(target_repo)
        if tpath is None or not tpath.is_dir():
            continue
        targets_to_grep.append((target_repo, tpath, entries))

    def _run_grep_one(item: Tuple[str, Path, List[Tuple[str, str, str]]]) -> Tuple[str, List[Tuple[str, str, str]], Dict[str, List[str]]]:
        t_repo, t_path, t_entries = item
        hits = batch_read_only_grep(
            t_path, [sym for _, sym, _ in t_entries], max_hits_per_sym=5
        )
        return t_repo, t_entries, hits

    if len(targets_to_grep) <= 1:
        grep_results = [_run_grep_one(it) for it in targets_to_grep]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(targets_to_grep))) as pool:
            grep_results = list(pool.map(_run_grep_one, targets_to_grep))

    for target_repo, entries, batch_hits in grep_results:
        for kind, sym, src_file in entries:
            hits = batch_hits.get(sym, [])
            if hits:
                ctx.cross_repo_consumers.append(
                    {
                        "symbol": sym,
                        "kind": kind,
                        "source_file": src_file,
                        "consumer_repo": f"{target_repo} (main)",
                        "hit_count": len(hits),
                        "sample_hits": hits[:4],
                    }
                )


def _build_generic_architecture_flow(
    slice_data: Dict[str, Any],
    findings: List[Dict[str, Any]],
    platform_checks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    stats = slice_data.get("stats", {})
    lc = stats.get("layer_file_counts", {})
    logic_files = slice_data.get("logic_files", [])

    def max_sev_for(pred) -> str:
        sevs = [f["severity"] for f in findings if pred(f)]
        return rk.severity_max(sevs) if sevs else "CLEAN"

    file_layer = {(f.get("repo", ""), f.get("filename", "")): f.get("layer_id", "") for f in logic_files}

    def in_layers(f: Dict[str, Any], lids: Set[str]) -> bool:
        return file_layer.get((f.get("repo", ""), f.get("file", "")), "") in lids

    return [
        {
            "id": "db",
            "label": "DB & Data",
            "sub": f"{lc.get('L0', 0)} migration · {lc.get('L4', 0)} repo/SQL",
            "touched": bool(lc.get("L0", 0) or lc.get("L4", 0)),
            "severity": max_sev_for(lambda f: in_layers(f, {"L0", "L4"})),
        },
        {
            "id": "contracts",
            "label": "Contracts",
            "sub": f"{lc.get('L1', 0)} API/schema/pkg file(s)",
            "touched": bool(lc.get("L1", 0)),
            "severity": max_sev_for(lambda f: in_layers(f, {"L1"})),
        },
        {
            "id": "domain",
            "label": "Core Domain",
            "sub": f"{lc.get('L3', 0)} service/domain file(s)",
            "touched": bool(lc.get("L3", 0)),
            "severity": max_sev_for(lambda f: in_layers(f, {"L3"})),
        },
        {
            "id": "transport",
            "label": "API / Transport",
            "sub": f"{lc.get('L5', 0)} handler/route file(s)",
            "touched": bool(lc.get("L5", 0)),
            "severity": max_sev_for(lambda f: in_layers(f, {"L5"})),
        },
        {
            "id": "ui",
            "label": "Frontend / UI",
            "sub": f"{lc.get('L6', 0)} UI/component file(s)",
            "touched": bool(lc.get("L6", 0)),
            "severity": max_sev_for(lambda f: in_layers(f, {"L6"})),
        },
        {
            "id": "infra",
            "label": "Authz & Infra",
            "sub": f"{lc.get('L2', 0)} security/infra · {len(platform_checks)} check(s)",
            "touched": bool(lc.get("L2", 0) or platform_checks),
            "severity": max_sev_for(
                lambda f: in_layers(f, {"L2"}) or f.get("pass_name") == "Cross-repo platform impact"
            ),
        },
    ]


def run_probes(
    slice_data: Dict[str, Any],
    rules: Dict[str, Any],
    *,
    workspace_root: Optional[Path] = None,
    fm_home: Optional[Path] = None,
    enable_local_repo_grep: bool = True,
) -> Dict[str, Any]:
    """Run all active impact probes (universal + stack packs + declarative + project plugins)."""
    ws = workspace_root or fm_home
    ctx = ProbeContext(
        slice_data=slice_data,
        profile=rules,
        workspace_root=ws,
        enable_local_repo_grep=enable_local_repo_grep,
        id_prefix="P",
    )

    active_stacks = detect_active_stacks(slice_data, rules)
    for sname, mod in STACK_MODULES.items():
        if sname in active_stacks and hasattr(mod, "run_impact_probes"):
            mod.run_impact_probes(ctx)

    run_declarative_rules(ctx, track="impact")
    run_project_probe_plugins(ctx, track="impact")
    _trace_cross_repo_consumers(ctx)

    # Topology-driven downstream deploy/infra reminders (when PR touches a trigger layer)
    existing_platform_targets = {
        str(pc.get("repo") or pc.get("target_repo") or "").lower()
        for pc in ctx.platform_checks
        if isinstance(pc, dict)
    }
    touched_repo_layers: Dict[str, Set[str]] = defaultdict(set)
    for lf in ctx.logic_files:
        lid = str(lf.get("layer_id") or "")
        rname = str(lf.get("repo") or "")
        if rname and lid and lid not in ("L7", "L8"):
            touched_repo_layers[rname].add(lid)
    for src_repo, lids in touched_repo_layers.items():
        for lid in sorted(lids):
            for edge in pl.get_downstream_repos(
                ctx.profile,
                src_repo,
                layer_id=lid,
                kinds=("deploy_helm", "deploy_terraform", "ci_trigger"),
            ):
                down = str(edge.get("from") or "").strip()
                if not down or down.lower() in existing_platform_targets:
                    continue
                existing_platform_targets.add(down.lower())
                ekind = str(edge.get("kind") or "deploy")
                ctx.platform_checks.append(
                    {
                        "plane": f"deploy/{ekind}",
                        "repo": down,
                        "source_repo": src_repo,
                        "layer_id": lid,
                        "kind": ekind,
                        "status": "CHECK_DOWNSTREAM",
                        "detail": (
                            f"{src_repo} touched {lid}; verify downstream {ekind} "
                            f"in {down} ({edge.get('mechanism') or 'topology edge'})."
                        ),
                        "evidence": list(edge.get("evidence") or [])[:2],
                    }
                )

    ctx.findings.sort(
        key=lambda x: (
            rk.SEVERITY_RANK.get(x["severity"], 9),
            x["repo"],
            x["file"],
            int(x.get("line", 0)),
        )
    )

    stats = slice_data.get("stats", {})
    layer_counts = stats.get("layer_file_counts", {})
    prod_loc = int(stats.get("prod_loc", stats.get("real_loc", 0)))
    test_loc = int(stats.get("test_loc", 0))
    non_test_files = max(0, int(stats.get("logic_files", 0)) - int(layer_counts.get("L7", 0)))

    blast_score = min(
        100,
        len(ctx.cross_repo_consumers) * 18
        + layer_counts.get("L1", 0) * 18
        + layer_counts.get("L0", 0) * 28
        + min(25, non_test_files * 2),
    )
    cross_repo_score = min(
        100,
        (stats.get("pr_count", 1) - 1) * 25
        + len(ctx.platform_checks) * 25
        + (25 if layer_counts.get("L0", 0) else 0)
        + (15 if layer_counts.get("L1", 0) else 0),
    )
    stub_missing = sum(
        1 for p in ctx.sql_stub_pairs if p.get("parity_status") == "stub_not_updated"
    )
    def _is_data_risk_finding(f: Dict[str, Any]) -> bool:
        rid = str(f.get("rule_id") or "").upper()
        cat = str(f.get("category") or "").upper()
        if rid in ("MINT-L4", "MINT-L5", "REV-LIKE-ESCAPE", "REV-PAGINATION", "REV-SQL-DESTRUCTIVE"):
            return True
        if rid.startswith(("REV-SQL-", "REV-PLATFORM-", "PROTO-PIN-")):
            return True
        return cat == "SECURITY"

    data_risk_score = min(
        100,
        (35 if ctx.requires_variant_matrix else 0)
        + stub_missing * 25
        + min(15, len(ctx.sql_stub_pairs) * 5)
        + sum(
            25 if f["severity"] in ("BLOCKER", "CRITICAL") else 12
            for f in ctx.findings
            if _is_data_risk_finding(f)
        ),
    )
    complexity_score = min(
        100,
        int(prod_loc / 22)
        + sum(18 if f["severity"] in ("BLOCKER", "CRITICAL") else 6 for f in ctx.findings),
    )

    def _risk_band(score: int) -> str:
        if score >= 75:
            return "HIGH_RISK"
        if score >= 45:
            return "ELEVATED"
        if score >= 20:
            return "MODERATE"
        return "LOW"

    platform_names = [
        str(p.get("name"))
        for p in (rules.get("platform_repos") or [])
        if isinstance(p, dict) and p.get("name")
    ]
    platform_hint = f" ({' / '.join(platform_names[:2])})" if platform_names else ""

    impact_vector = [
        {
            "id": "blast_radius",
            "label": "Blast Radius (Callers & Consumers)",
            "score": blast_score,
            "level": _risk_band(blast_score),
            "detail": f"{len(ctx.cross_repo_consumers)} cross-repo consumer(s); {non_test_files} prod file(s)",
        },
        {
            "id": "cross_repo",
            "label": "Cross-Repo & Platform Ripple",
            "score": cross_repo_score,
            "level": _risk_band(cross_repo_score),
            "detail": f"{stats.get('pr_count', 1)} PR(s); {len(ctx.platform_checks)} platform check(s){platform_hint}",
        },
        {
            "id": "data_risk",
            "label": "Data & Business Rule Risk",
            "score": data_risk_score,
            "level": _risk_band(data_risk_score),
            "detail": (
                f"Variant Matrix REQUIRED ({len(ctx.variant_triggers)} file trigger(s)); {len(ctx.sql_stub_pairs)} SQL/stub pair(s)"
                if ctx.requires_variant_matrix
                else f"No data-variant trigger detected; {len(ctx.sql_stub_pairs)} SQL/stub pair(s)"
            ),
        },
        {
            "id": "cognitive_load",
            "label": "Production Diff Complexity",
            "score": complexity_score,
            "level": _risk_band(complexity_score),
            "detail": f"{prod_loc} prod LOC (+{test_loc} test, {stats.get('generated_loc', 0)} gen stripped) · ~{stats.get('est_review_minutes', 0)}m",
        },
    ]

    flow_builder = ctx.extra_signals.get("architecture_flow_builder")
    if callable(flow_builder):
        flow_nodes = flow_builder(slice_data, ctx.findings, ctx.platform_checks)
    else:
        flow_nodes = _build_generic_architecture_flow(slice_data, ctx.findings, ctx.platform_checks)

    variant_matrix = list(ctx.extra_signals.get("variant_matrix") or [])

    # Build PR-focused workspace topology slice (touched repos + 1-hop neighbors) for Cockpit SVG
    raw_edges = [
        e for e in ((rules.get("topology") or {}).get("edges") or [])
        if isinstance(e, dict) and e.get("from") and e.get("to")
    ]
    touched_repos = {
        str(p.get("repo") or "").strip().lower()
        for p in (slice_data.get("prs") or [])
        if isinstance(p, dict) and p.get("repo")
    }
    topo_edges_out: List[Dict[str, Any]] = []
    topo_node_names: Set[str] = set()
    for e in raw_edges:
        ef = str(e.get("from") or "").strip()
        et = str(e.get("to") or "").strip()
        if not touched_repos or ef.lower() in touched_repos or et.lower() in touched_repos:
            topo_edges_out.append(
                {
                    "from": ef,
                    "to": et,
                    "kind": str(e.get("kind") or "other"),
                    "mechanism": str(e.get("mechanism") or "")[:120],
                    "trigger_layers": list(e.get("trigger_layers") or []),
                    "touched": ef.lower() in touched_repos or et.lower() in touched_repos,
                }
            )
            topo_node_names.add(ef)
            topo_node_names.add(et)
    repos_by_name = {
        str(r.get("name") or "").strip(): r
        for r in (rules.get("repos") or [])
        if isinstance(r, dict) and r.get("name")
    }
    order_map, _ = pl.compute_topological_stack_order(rules.get("repos") or [], raw_edges)
    topo_nodes_out: List[Dict[str, Any]] = []
    for nname in sorted(
        topo_node_names,
        key=lambda x: (order_map.get(x, 99), x.lower()),
    ):
        rmeta = repos_by_name.get(nname) or {}
        r_sevs = [
            f["severity"]
            for f in ctx.findings
            if str(f.get("repo") or "").strip().lower() == nname.lower()
        ]
        topo_nodes_out.append(
            {
                "name": nname,
                "role": str(rmeta.get("role") or "repo"),
                "stack_order": int(order_map.get(nname, rmeta.get("stack_order") or 99)),
                "touched": nname.lower() in touched_repos,
                "severity": rk.severity_max(r_sevs) if r_sevs else "CLEAN",
            }
        )
    workspace_topology = (
        {"nodes": topo_nodes_out, "edges": topo_edges_out}
        if topo_edges_out
        else {}
    )

    return {
        "schema": "review-kit.impact-probe.v1",
        "review_id": slice_data["review_id"],
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile_id": str(rules.get("id") or "default"),
        "active_stacks": sorted(active_stacks),
        "findings": ctx.findings,
        "impact_vector": impact_vector,
        "architecture_flow": flow_nodes,
        "requires_variant_matrix": ctx.requires_variant_matrix,
        "variant_triggers": ctx.variant_triggers,
        "variant_matrix": variant_matrix,
        "sql_stub_pairs": ctx.sql_stub_pairs,
        "platform_checks": ctx.platform_checks,
        "cross_repo_consumers": ctx.cross_repo_consumers,
        "workspace_topology": workspace_topology,
    }


def run_quality_probes(
    slice_data: Dict[str, Any],
    rules: Dict[str, Any],
    *,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run all active deterministic quality probes (universal + stack packs + declarative + project plugins)."""
    ctx = ProbeContext(
        slice_data=slice_data,
        profile=rules,
        workspace_root=workspace_root,
        enable_local_repo_grep=False,
        id_prefix="Q",
    )

    active_stacks = detect_active_stacks(slice_data, rules)
    for sname, mod in STACK_MODULES.items():
        if sname in active_stacks and hasattr(mod, "run_quality_probes"):
            mod.run_quality_probes(ctx)

    run_declarative_rules(ctx, track="quality")
    run_project_probe_plugins(ctx, track="quality")

    ctx.findings.sort(
        key=lambda x: (
            rk.SEVERITY_RANK.get(x["severity"], 9),
            x["repo"],
            x["file"],
            int(x.get("line", 0)),
        )
    )

    return {
        "schema": "review-kit.lens.v1",
        "lens": "quality-deterministic",
        "review_id": slice_data.get("review_id", ""),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile_id": str(rules.get("id") or "default"),
        "active_stacks": sorted(active_stacks),
        "findings": ctx.findings,
        "summary": {
            "total": len(ctx.findings),
            "by_rule": _count_by(ctx.findings, "rule_id"),
        },
    }


def _count_by(items: Sequence[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = defaultdict(int)
    for item in items:
        out[str(item.get(key) or "UNKNOWN")] += 1
    return dict(sorted(out.items()))


def synthesize_review_board(
    slice_data: Dict[str, Any],
    probe_data: Dict[str, Any],
    rules: Dict[str, Any],
) -> Dict[str, Any]:
    """Assemble a schema-valid `review-kit.board.v1` baseline from slice + probe data."""
    low_cap = int(rules.get("low_cap", 5))
    all_findings = list(probe_data.get("findings", []))

    kept_findings: List[Dict[str, Any]] = []
    low_seen = 0
    low_omitted = 0
    for f in all_findings:
        if f["severity"] == "LOW":
            if low_seen < low_cap:
                kept_findings.append(f)
                low_seen += 1
            else:
                low_omitted += 1
        else:
            kept_findings.append(f)

    counts = {s: 0 for s in rk.SEVERITY_ORDER}
    for f in all_findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    prod_loc_total = int(slice_data.get("stats", {}).get("prod_loc", slice_data.get("stats", {}).get("real_loc", 0)))
    highest = rk.severity_max([f["severity"] for f in all_findings]) if all_findings else "CLEAN"
    if counts["BLOCKER"] > 0:
        v_status = "DO_NOT_MERGE"
        v_headline = f"Chặn merge — phát hiện {counts['BLOCKER']} BLOCKER cần xử lý trước"
    elif counts["CRITICAL"] > 0:
        v_status = "NEEDS_CHANGES"
        v_headline = f"Cần sửa — {counts['CRITICAL']} CRITICAL & {counts['HIGH']} HIGH cần xác minh"
    elif counts["HIGH"] > 0:
        v_status = "APPROVE_WITH_NOTES"
        v_headline = f"Không có Blocker/Critical — còn {counts['HIGH']} HIGH cần kiểm tra"
    elif prod_loc_total >= 300:
        v_status = "APPROVE_WITH_NOTES"
        if counts["MEDIUM"] > 0:
            v_headline = f"Không có Blocker/Critical/High ({counts['MEDIUM']} MEDIUM) — cần đọc Reading Tour / chạy AI Audit cho {prod_loc_total:,} prod LOC"
        else:
            v_headline = f"Sạch kiểm tra tĩnh (0 lỗi tự động) — cần đọc Reading Tour / chạy AI Audit cho {prod_loc_total:,} prod LOC"
    else:
        v_status = "LOOKS_GOOD"
        v_headline = "Sạch kiểm tra tĩnh — thay đổi nhỏ, sẵn sàng duyệt nhanh"

    findings_by_file: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for f in kept_findings:
        findings_by_file[(f["repo"], f["file"])].append(f)

    reading_tour: List[Dict[str, Any]] = []
    for stop in slice_data.get("reading_tour", []):
        stop_copy = dict(stop)
        stop_findings: List[Dict[str, Any]] = []
        for sf in stop_copy.get("files", []):
            stop_findings.extend(findings_by_file.get((sf["repo"], sf["filename"]), []))
        stop_copy["finding_ids"] = [x["id"] for x in stop_findings]
        stop_copy["highest_severity"] = (
            rk.severity_max([x["severity"] for x in stop_findings]) if stop_findings else "CLEAN"
        )
        checks = list(stop_copy.get("focus_checks", []))
        for x in stop_findings[:3]:
            checks.append(f"[{x['severity']}] {x['title']} ({x['file'].split('/')[-1]}:{x['line']})")
        if not checks:
            checks.append(stop_copy.get("why_read", "Review logic correctness and edge cases."))
        stop_copy["focus_checks"] = checks
        reading_tour.append(stop_copy)

    human_must_check: List[str] = []
    priority_findings = [
        f for f in kept_findings if f["severity"] in ("BLOCKER", "CRITICAL", "HIGH")
    ]
    for f in priority_findings[:3]:
        human_must_check.append(
            f"[{f['severity']} · {f['evidence_tier']}] {f['title']} — `{f['file']}:{f['line']}`"
        )
    if probe_data.get("requires_variant_matrix"):
        human_must_check.append(
            "Kiểm tra Variant Matrix cho các biến thể dữ liệu / soft-deleted / cross-entity."
        )
    if len(human_must_check) < 3:
        for stop in reading_tour:
            if stop["layer_id"] in ("L0", "L1", "L2") and len(human_must_check) < 3:
                human_must_check.append(
                    f"Bắt đầu từ Chặng {stop['stop_no']} (`{stop['layer_id']}` · `{stop['scope']}`): {stop['why_read']}"
                )
    if not human_must_check:
        human_must_check.append(
            "Đọc lần lượt theo Reading Tour từ Chặng 1 (Contract / Core Logic) trước khi duyệt phần Test & UI."
        )

    brand = dict(rules.get("brand") or {"name": "PR Review Kit", "short": "RK", "ui_lang": "vi"})
    return {
        "schema": "review-kit.board.v1",
        "review_id": slice_data["review_id"],
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": slice_data["title"],
        "profile_id": str(rules.get("id") or "default"),
        "project_brand": brand,
        "mode": "deterministic-baseline",
        "verdict": {
            "status": v_status,
            "highest_severity": highest,
            "headline": v_headline,
            "human_must_check": human_must_check[:5],
        },
        "prs": [
            {
                "id": p["id"],
                "repo": p["repo"],
                "number": p["number"],
                "url": p.get("url", ""),
                "title": p.get("title", ""),
                "author": p.get("author", ""),
                "base": p.get("base", ""),
                "head": p.get("head", ""),
                "sha": p.get("sha", ""),
                "jira_keys": p.get("jira_keys", []),
                "real_loc": p.get("real_loc", 0),
                "generated_loc": p.get("generated_loc", 0),
                "noise_pct": p.get("noise_pct", 0.0),
            }
            for p in slice_data.get("prs", [])
        ],
        "summary": {
            **slice_data.get("stats", {}),
            "severity_counts": counts,
            "low_omitted_count": low_omitted,
            "total_findings": len(all_findings),
        },
        "impact_vector": probe_data.get("impact_vector", []),
        "architecture_flow": probe_data.get("architecture_flow", []),
        "reading_tour": reading_tour,
        "generated_files": slice_data.get("generated_files", []),
        "findings": kept_findings,
        "low_omitted_count": low_omitted,
        "blast_radius": {
            "cross_repo_consumers": probe_data.get("cross_repo_consumers", []),
            "platform_checks": probe_data.get("platform_checks", []),
            "sql_stub_pairs": probe_data.get("sql_stub_pairs", []),
            "codebase_memory_traces": [],
            "safety_facts": [],
            "workspace_topology": probe_data.get("workspace_topology") or {},
        },
        "variant_matrix": probe_data.get("variant_matrix", []),
        "spec_coverage": [],
    }
