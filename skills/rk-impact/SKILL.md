---
name: rk-impact
description: "Cross-repo blast-radius, contract/schema ripple, caller tracing, and platform dependency analyst."
user-invocable: false
---

# rk-impact

Analyze cross-layer and cross-repo blast radius whenever `llm-pack.routing.active_lenses` includes `rk-impact` (`L0`/`L1`/`L2` changes, multi-PR/multi-repo slices, data-variant triggers, or platform checks).

## Input

1. Read `$RUN/llm-pack.json` (`prod_diffs`, `impact_signals`, `workspace_topology`, `static_findings`, `recommended_ssot_docs`).
2. Read ONLY architecture/topology docs listed in `recommended_ssot_docs` (skip if none). If `workspace_topology` lists downstream repos (`from -> to == PR repo`) whose `trigger_layers` overlap touched layers, explicitly verify contract/schema/deploy impact on those downstream repos.
3. For changed public symbols (RPCs, GraphQL ops, REST routes, DB tables, shared types), trace callers read-only via `codebase-memory-mcp` (preferred) or `git -C <repo-abs-path> grep -n -F <symbol>`.

## Checks

- **Schema & Migration Rollout (`L0`):** backward compatibility during zero-downtime deploy, missing indexes, default/NOT NULL backfill safety, downstream analytics/consumer impact.
- **API & Wire Contracts (`L1`):** breaking field renames/deletions, enum evolution, version pins, consumer parity across backend/BFF/frontend.
- **Security / Infra / Delivery (`L2`):** authz middleware bypass, new env vars/secrets missing from deployment manifests/Helm/Terraform, CI workflow permissions.
- **Data-Variant & Parity Traps:** soft-delete filters, pagination stability, in-memory stub / mock parity, cross-entity scope leakage.

## Output (`$RUN/lens-impact.json` — `review-kit.lens.v1`)

Emit valid `review-kit.lens.v1` (`lens: "impact"`) with grounded `findings[]` (exact `repo`, `file`, `line` in diff, `severity`, `category: "IMPACT"|"SECURITY"|"CORRECTNESS"`, `evidence_tier`, `confidence`, `draft_comment`), plus optional `codebase_memory_traces[]` and `safety_facts[]`.

Every finding needs `id` (for example `I-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.
