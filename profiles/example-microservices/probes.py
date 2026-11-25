#!/usr/bin/env python3
"""Example multi-repo microservices structural probe plugin (`example-microservices`).

Demonstrates how a project can extend Review Kit with domain-specific Python probes
while keeping the core engine 100% project-agnostic:
  - ACME-TENANT-AUTHZ: ensures tenant-scoped Go handlers call a tenant access guard
  - ACME-REPO-STUB-PARITY: checks SQL repository vs in-memory stub parity
  - Custom Architecture Flow Heatmap for PostgreSQL -> Protobuf -> gRPC -> BFF -> Web -> Platform
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

from core import rk_common as rk
from packs.stacks import ProbeContext

GO_HANDLER_FUNC_RE = re.compile(
    r"func\s+\([^)]+\)\s+([A-Z][A-Za-z0-9_]+)\s*\([^)]*(ctx|context\.Context)"
)
TENANT_PARAM_RE = re.compile(r"\b(tenant_?id|tenantId|TenantID|TenantId|GetTenantId)\b", re.IGNORECASE)
TENANT_AUTHZ_RE = re.compile(
    r"\b(VerifyTenantAccess|CheckTenantAccess|EnsureTenantAccess|AuthorizeTenant)\b"
)


def _build_acme_architecture_flow(
    slice_data: Dict[str, Any],
    findings: List[Dict[str, Any]],
    platform_checks: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    stats = slice_data.get("stats", {})
    lc = stats.get("layer_file_counts", {})
    repos_present = {f["repo"] for f in slice_data.get("logic_files", [])}

    def max_sev_for(pred) -> str:
        sevs = [f["severity"] for f in findings if pred(f)]
        return rk.severity_max(sevs) if sevs else "CLEAN"

    return [
        {
            "id": "db",
            "label": "PostgreSQL",
            "sub": f"{lc.get('L0', 0)} migration · {lc.get('L4', 0)} repo/SQL",
            "touched": bool(lc.get("L0", 0) or lc.get("L4", 0)),
            "severity": max_sev_for(
                lambda f: f["rule_id"] in ("REV-PLATFORM-ANALYTICS", "REV-PAGINATION", "REV-LIKE-ESCAPE", "REV-SQL-INJECTION")
                or f["file"].endswith(".sql")
            ),
        },
        {
            "id": "proto",
            "label": "Protobuf",
            "sub": f"{lc.get('L1', 0)} contract/pin file(s)",
            "touched": bool("acme-proto" in repos_present or lc.get("L1", 0)),
            "severity": max_sev_for(lambda f: f["repo"] == "acme-proto" or f["rule_id"].startswith("PROTO-PIN")),
        },
        {
            "id": "backend",
            "label": "Go Services & BFF",
            "sub": f"{lc.get('L3', 0)} domain · {lc.get('L5', 0)} transport",
            "touched": "acme-backend" in repos_present,
            "severity": max_sev_for(lambda f: f["repo"] == "acme-backend"),
        },
        {
            "id": "web",
            "label": "Acme Web",
            "sub": "Next.js UI & GraphQL hooks",
            "touched": "acme-web" in repos_present,
            "severity": max_sev_for(lambda f: f["repo"] == "acme-web"),
        },
        {
            "id": "platform",
            "label": "Infra / Data",
            "sub": f"{len(platform_checks)} coupling check(s)",
            "touched": bool(platform_checks or "acme-infra" in repos_present),
            "severity": max_sev_for(lambda f: f["pass_name"] == "Cross-repo platform impact"),
        },
    ]


def run_project_probes(ctx: ProbeContext) -> None:
    """Run example domain-specific structural probes."""
    ctx.extra_signals["architecture_flow_builder"] = _build_acme_architecture_flow

    for f in ctx.logic_files:
        repo = str(f.get("repo", ""))
        fname = str(f.get("filename", ""))
        lid = str(f.get("layer_id", ""))
        pr_id = str(f.get("pr_id", ""))
        if lid in ("L7", "L8") or repo != "acme-backend":
            continue
        if lid not in ("L3", "L5") or not fname.endswith(".go") or fname.endswith("_test.go"):
            continue
        hunks = ctx.get_file_hunks(f)
        if not hunks:
            continue
        all_added = "\n".join(a["text"] for h in hunks for a in h.get("added", []))
        if TENANT_PARAM_RE.search(all_added) and not TENANT_AUTHZ_RE.search(all_added):
            for h in hunks:
                for a in h.get("added", []):
                    fm = GO_HANDLER_FUNC_RE.search(a["text"])
                    if fm:
                        fn_name = fm.group(1)
                        if re.match(r"^(New|Map|To|From|Build|Convert|Parse|Format)", fn_name):
                            continue
                        ctx.add_finding(
                            severity="CRITICAL",
                            pass_name="Security",
                            rule_id="ACME-TENANT-AUTHZ",
                            category="SECURITY",
                            repo=repo,
                            filename=fname,
                            line=int(a["line"]),
                            pr_id=pr_id,
                            title=f"Verify tenant resource authz (`VerifyTenantAccess`) in `{fn_name}`",
                            why="Handler accepts a `tenant_id` parameter without a visible tenant authorization guard in the diff.",
                            action=f"Verify `{fn_name}` enforces tenant ownership before reading or mutating records.",
                            evidence_tier="T2",
                            snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                            draft_comment=f"Does `{fn_name}` verify tenant access (e.g. `VerifyTenantAccess`) before reading/writing this tenant's data?",
                        )
                        break
