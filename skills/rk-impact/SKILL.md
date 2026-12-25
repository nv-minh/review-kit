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
3. For changed public symbols (RPCs, GraphQL ops, REST routes, DB tables, shared types), trace callers read-only via `codebase-memory-mcp` (preferred) or `git -C <path> grep -n -F <symbol> <commit>`. `clones` in the pack has the `path` of each repository on this machine, and the `commit` to read: the change, or in another repository the version that the change is built with, else the default branch at that time. Where there is no `commit`, leave it out and read the files in the folder.

## Checks

- **Schema & Migration Rollout (`L0`):** backward compatibility during zero-downtime deploy, missing indexes, default/NOT NULL backfill safety, downstream analytics/consumer impact.
- **API & Wire Contracts (`L1`):** breaking field renames/deletions, enum evolution, version pins, consumer parity across backend/BFF/frontend.
- **Security / Infra / Delivery (`L2`):** authz middleware bypass, new env vars/secrets missing from deployment manifests/Helm/Terraform, CI workflow permissions.
- **Data-Variant & Parity Traps:** soft-delete filters, pagination stability, in-memory stub / mock parity, cross-entity scope leakage.

Follow each change to where a search for its name stops: the JSON key that a client reads, the column in raw SQL, the name in a string, the flag in a config.

## Output (`$RUN/lens-impact.json` — `review-kit.lens.v1`)

Emit valid `review-kit.lens.v1` (`lens: "impact"`) with grounded `findings[]` (exact `repo`, `file`, `line` in diff, `severity`, `category: "IMPACT"|"SECURITY"|"CORRECTNESS"`, `evidence_tier`, `confidence`, `draft_comment`), and optional `codebase_memory_traces[]`.

Every finding needs `id` (for example `I-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.
`rule_id` names the kind of defect, the same in every review: `IMPACT-OLD-CLIENT`.

`severity` says how bad it is when the finding is true. A doubt lowers only the `confidence` (0–100). `rk verify` drops a finding below 50.

- `BLOCKER`: data is lost or leaks, or the service stops.
- `CRITICAL`: what the change is for does not work.
- `HIGH`: in normal use, somebody gets a wrong result or an error.
- `MEDIUM`: this happens only in a rare case, somebody waits too long, a test cannot find the error that it is for, or the code does something else than a document says, also when another document agrees with the code.
- `LOW`: nobody gets a wrong result, for example style, a missing test or a text.

The file also has these three lists, max 6 rows each. The page shows them next to the findings. A `source_ref` is `path:line`; a removed line has its old number with a minus, `path:-12`; outside the diff the path begins with the repo: `shop-web/src/api/me.ts:4`.

- `safety_facts`: the reasons why nothing else breaks. Each `fact` is a sentence that has to be true for that: "No other repo reads `users.lang`." Search for the opposite. When you find it, write a finding and leave the fact out. When you find nothing, the `proof` is `path:line`, or the command and what it printed. When you could not check it, write `"tier": "T1"` and `"proof": ""`; the page lists it as not proven.
- `variant_matrix`: the kinds of existing data and callers that the change treats differently: old rows, NULL, another currency or tenant, deleted rows, a client of the last version; the riskiest first. `status` is `pass` (`check` says why), `impacted` (`check` says what breaks) or `verify` (`check` says how to find out).
- `rollout`: what happens in production when this pull request is released as it is, in order: each migration, each service, and each other repo that has to change at that moment. `undo` says how to go back after the step. `one_way` is `true` when going back loses data. A better order is advice, and belongs in the `action` of a finding. `[]` when the pull request has no migration, contract, setting or job.

```json
{
  "schema": "review-kit.lens.v1",
  "lens": "impact",
  "findings": [],
  "safety_facts": [
    {"fact": "No other repo reads `users.lang`.", "tier": "T4", "proof": "git grep -n -F lang in shop-web and shop-jobs: 0 hits"},
    {"fact": "The mobile app ignores fields that it does not know.", "tier": "T1", "proof": ""}
  ],
  "variant_matrix": [
    {"variant": "Users from before 2024 (`lang` is NULL)", "scope": "users", "status": "impacted", "check": "The migration writes NULL into a NOT NULL column.", "source_ref": "db/migrations/0051_locale.sql:2"},
    {"variant": "App of the last version", "scope": "GET /me", "status": "pass", "check": "The answer still has `lang`.", "source_ref": "src/me/me.controller.ts:18"}
  ],
  "rollout": [
    {"step": "Migration 0051 copies `users.lang` to `users.locale` and drops `users.lang`", "why": "The new code reads `users.locale`.", "undo": "The old values are gone; only a backup has them.", "one_way": true, "source_ref": "db/migrations/0051_locale.sql:4"},
    {"step": "shop-api is deployed", "why": "The old version fails from the migration until now.", "undo": "The last version needs `users.lang` back first.", "one_way": false, "source_ref": "src/user/user.entity.ts:12"}
  ]
}
```
