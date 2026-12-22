#!/usr/bin/env python3
"""Protobuf & gRPC deterministic stack pack.

Covers:
  - PROTO-PIN-UNRELEASED (alias MINT-L1): unreleased Go module pseudo-version pin for configured proto module
  - PROTO-PIN-DRIFT (alias MINT-L1-DRIFT): mismatched proto pins across services or stale behind proto PR HEAD
  - Extracts `.proto` `rpc` symbols for cross-repo consumer tracing
"""

from __future__ import annotations

import re

from packs.stacks import ProbeContext

PROTO_RPC_RE = re.compile(r"\brpc\s+([A-Z][A-Za-z0-9_]+)\s*\(")


def run_impact_probes(ctx: ProbeContext) -> None:
    cfg = ctx.stack_config("proto_grpc")
    proto_module = str(cfg.get("proto_module") or "").strip()
    proto_repo = str(cfg.get("proto_repo") or "protobuf").strip()

    pseudo_re = (
        re.compile(
            re.escape(proto_module) + r"\s+(v\d+\.\d+\.\d+-(?:0\.)?\d{8,14}-([0-9a-f]{7,40}))"
        )
        if proto_module
        else None
    )

    for f in ctx.logic_files:
        repo = str(f.get("repo", ""))
        fname = str(f.get("filename", ""))
        lid = str(f.get("layer_id", ""))
        pr_id = str(f.get("pr_id", ""))
        if lid == "L8":
            continue
        hunks = ctx.get_file_hunks(f)
        if not hunks:
            continue

        if pseudo_re is not None and fname.endswith("go.mod"):
            for h in hunks:
                for a in h.get("added", []):
                    m = pseudo_re.search(a["text"])
                    if m:
                        full_ver = m.group(1)
                        pin_sha = m.group(2)
                        snip = ctx.slice_hunk_snippet(h, int(a["line"]))
                        ctx.observed_proto_pins.append(
                            {
                                "pr_id": pr_id,
                                "repo": repo,
                                "file": fname,
                                "line": int(a["line"]),
                                "version": full_ver,
                                "sha": pin_sha,
                                "snippet": snip,
                            }
                        )
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="API contract",
                            rule_id="PROTO-PIN-UNRELEASED",
                            category="IMPACT",
                            repo=repo,
                            filename=fname,
                            line=int(a["line"]),
                            pr_id=pr_id,
                            title=f"Unreleased protobuf pseudo-version pin (`{full_ver[:36]}`)",
                            why="`go.mod` pins an unreleased protobuf commit, which can break consumer CI until repinned to a released git tag.",
                            action="Confirm the protobuf PR merge order and repin `go.mod` to the released tag before merging.",
                            snippet=snip,
                            draft_comment="go.mod currently pins an unreleased protobuf commit. Let's repin to the released tag once the protobuf PR merges.",
                        )

        if fname.endswith(".proto"):
            added, removed = (
                {name for h in hunks for row in h.get(side, []) for name in PROTO_RPC_RE.findall(row["text"])}
                for side in ("added", "removed")
            )
            # A removed or renamed RPC breaks its callers, so these come first.
            for rpc in sorted(removed - added) + sorted(added):
                ctx.changed_symbols.append(("rpc", rpc, repo, fname))

    # Cross-service protobuf pin drift / stale pin behind protobuf PR HEAD
    proto_prs = [p for p in ctx.slice_data.get("prs", []) if p.get("repo") == proto_repo and p.get("sha")]
    unique_pin_shas = sorted({p["sha"][:8] for p in ctx.observed_proto_pins})
    if len(unique_pin_shas) > 1:
        first_pin = ctx.observed_proto_pins[0]
        summary_pins = ", ".join(f"`{p['file']}` -> `{p['sha'][:8]}`" for p in ctx.observed_proto_pins[:4])
        ctx.add_finding(
            severity="CRITICAL",
            pass_name="API contract",
            rule_id="PROTO-PIN-DRIFT",
            category="IMPACT",
            repo=first_pin["repo"],
            filename=first_pin["file"],
            line=first_pin["line"],
            pr_id=first_pin["pr_id"],
            title=f"Mismatched protobuf pins across services ({', '.join(unique_pin_shas)})",
            why=f"Services in this slice pin different protobuf commits ({summary_pins}). One service is stale and can break wire/schema compatibility.",
            action="Align all `go.mod` protobuf pins to the latest protobuf commit (or released tag) before merging.",
            evidence_tier="T4",
            snippet=first_pin["snippet"],
            draft_comment=f"Protobuf pins differ across `go.mod` files in this stack ({', '.join(unique_pin_shas)}). Let's align them to the same commit/tag.",
        )
    elif proto_prs and ctx.observed_proto_pins:
        proto_head = str(proto_prs[0]["sha"])[:8]
        stale_pins = [p for p in ctx.observed_proto_pins if not p["sha"].startswith(proto_head)]
        if stale_pins:
            sp = stale_pins[0]
            ctx.add_finding(
                severity="CRITICAL",
                pass_name="API contract",
                rule_id="PROTO-PIN-DRIFT",
                category="IMPACT",
                repo=sp["repo"],
                filename=sp["file"],
                line=sp["line"],
                pr_id=sp["pr_id"],
                title=f"Stale protobuf pin `{sp['sha'][:8]}` behind `{proto_prs[0]['id']}` head `{proto_head}`",
                why=f"`{sp['file']}` pins protobuf commit `{sp['sha'][:8]}`, which lags behind `{proto_prs[0]['id']}` HEAD `{proto_head}`.",
                action=f"Update `{sp['file']}` to pin `{proto_head}` (or the released tag once merged).",
                evidence_tier="T4",
                snippet=sp["snippet"],
                draft_comment=f"`{sp['file']}` pins `{sp['sha'][:8]}` which is behind `{proto_prs[0]['id']}` HEAD `{proto_head}` — should we bump the pin?",
            )
