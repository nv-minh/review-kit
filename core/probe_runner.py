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
