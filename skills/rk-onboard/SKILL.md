---
name: rk-onboard
description: "AI-assisted project onboarding: scans a single repo or multi-repo workspace, discovers cross-repo topology links and project conventions, dry-runs proposed rules, and generates or refreshes a verified review-kit profile.json."
---

# rk-onboard

Onboard a new repository or multi-repo workspace (e.g. `protobuf` + `BE` + `FE` + `infra`) into Review Kit — or safely `--refresh` an existing `profile.json` — by combining a zero-token workspace scan with targeted AI architecture inspection and deterministic verification.

## Hard Rules

- **Strictly read-only on target repos:** never modify target repo source code; only write the final profile after user approval via `rk profile apply-draft ... --apply`.
- **Evidence-only topology:** every edge in `topology.edges[]` MUST cite real file path(s) in `evidence[]` that exist on disk. Never guess links.
- **No blind auto-activated rules:** place AI-suggested regex conventions in `proposed_rules[]` (NOT directly in `custom_rules[]`) so `rk profile verify-draft` dry-runs them against the real codebase first and the user explicitly chooses which IDs to activate.

## Workflow

### Step 0 — Zero-Token Workspace Scan (`0` LLM tokens)

```sh
RUN="${REVIEW_KIT_STATE_DIR:-$HOME/.local/state/review-kit}/runs/onboard-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN"
rk init --scan-pack <WORKSPACE_PATH> --out "$RUN/onboard-pack.json"
```

### Step 1 — Targeted AI Inspection (Token-Disciplined)

1. Read `$RUN/onboard-pack.json` (contains repo remotes, depth-2 directory trees, manifest excerpts, deterministic `candidate_edges[]`, docs, linter configs, and `style_signals` — mined linter highlights, observed house-style fingerprints, and 2–4 clean `exemplar_candidates[]` per repo).
2. Read **only 4–12 high-signal files** needed to confirm implicit cross-repo links and **good project coding patterns**:
   - Team docs listed in `doc_files` (`REVIEW.md`, `AGENTS.md`, `CLAUDE.md`, architecture/standards docs).
   - Cross-repo link files: `codegen.*`, GraphQL/OpenAPI client setup, gRPC/HTTP client wrappers, `Makefile`, Helm `values*.yaml` / Terraform / `.github/workflows/*.yml`.
   - 2–4 representative `style_signals.exemplar_candidates[]` + key linter configs (`.eslintrc*`, `.golangci.yml`, `biome.json`, `ruff.toml`) to capture real house idioms (layer flow, error handling, hooks/state, testing).
3. Never recursively browse whole source trees; rely on `onboard-pack.json` and targeted reads.

### Step 2 — Clarify Non-Code Preferences (Max 3 Short Questions)

Ask only what cannot be observed from code (skip if the user already answered):
1. Save target: shared in-repo (`<repo>/.review-kit/profile.json`) or personal (`~/.config/review-kit/profiles/<id>/profile.json`, keeps client/upstream repos untouched)?
2. Optional external trackers: Atlassian (Jira/Confluence site URL) or Figma file links?
3. Preferred Cockpit UI language (`vi`/`en`) and Draft PR comment language (`en`/`vi`/`ja`)?

### Step 3 — Synthesize `$RUN/profile-draft.json`

Write a clean `review-kit.profile.v1` JSON extending `"default"`:
- `repos[]`: accurate `name`, `github`, `local_path`, `role`, `languages`, `default_branch`.
- `topology`: `{ "discovered_at": "<UTC ISO>", "discovery_mode": "ai-onboard", "edges": [...] }`
  - Edge schema: `{ "from": "<downstream>", "to": "<upstream>", "kind": "<proto_module|graphql_client|openapi_client|http_rpc_call|package_dep|shared_db|event_pubsub|deploy_helm|deploy_terraform|ci_trigger|other>", "mechanism": "<concise proof>", "evidence": ["<rel-path>"], "trigger_layers": ["L0"|"L1"|"L2"|"L5"], "confidence": "proven"|"likely" }`.
- `stacks_config`: populate `proto_grpc` (`proto_module`, `proto_repo`), `graphql` (`client`, `check_user_errors`, `check_refetch_policy`), `go` thresholds if applicable.
- `ssot`: populate `always` and `by_language` (`go`, `ts`, `python`, `proto`, `sql`, `infra`) using **only verified existing paths**.
- `layers` (`patterns_append`) and `generated_patterns_append` for project-specific contract/generated directories.
- `coding_conventions[]`: **5–12 high-signal golden house patterns** observed in the codebase/docs (non-formatter idioms like handler→usecase→repo layering, error wrapping, state hooks, testing style), each with disk-verified `exemplars[]`:
  - Schema: `{ "id": "CONV-...", "title": "...", "languages": ["go"], "repos": ["backend"], "layers": ["L3","L5"], "good_pattern": "...", "anti_pattern": "...", "exemplars": ["<rel-path>"], "source": "codebase-exemplar", "severity": "MEDIUM" }`.
- `proposed_rules[]`: optional high-precision deterministic JSON rules using any of 4 modes (ReDoS-guarded & dry-run before activation):
  - `mode: "forbid"` (`pattern`, optional `exclude_pattern` / `allow_capture_tokens`)
  - `mode: "require_in_file"` (`trigger_pattern` + `must_contain_pattern` — enforces positive house invariants)
  - `mode: "import_boundary"` (`file_glob` + `forbidden_imports[]` or `allowed_imports[]` — enforces layer boundaries)
  - `mode: "naming"` (`file_glob` + `filename_regex` — enforces naming style on newly added files)

### Step 4 — 4-Gate Verification & Rule Dry-Run Firewall

```sh
rk profile verify-draft "$RUN/profile-draft.json" --workspace <WORKSPACE_PATH>
```

- If `FAIL` (invalid/ReDoS regex, nonexistent repo/SSOT/exemplar/evidence path), fix `$RUN/profile-draft.json` and re-run until `PASS`.
- Present a concise review summary to the user:
  1. **Cross-Repo Topology Graph & Topological `stack_order`** (with evidence files).
  2. **Detected `stacks_config`, `ssot`, and Golden `coding_conventions[]`** (with verified exemplar paths).
  3. **Proposed Rules Dry-Run Table** (`id`, `mode`, `severity`, `hit_files`, `status`: `CLEAN` / `REVIEW` / `NOISY_WARNING` / `NOT_RUN` (invalid rule), sample hits) — ask which rule IDs (if any) to activate.

### Step 5 — Safe Apply & Validate

```sh
# Dry-run preview first
rk profile apply-draft "$RUN/profile-draft.json" --workspace <WORKSPACE_PATH> \
  [--personal | --out <DEST>] [--refresh] [--accept-rules ID1,ID2]

# After user confirmation, persist and validate
rk profile apply-draft "$RUN/profile-draft.json" --workspace <WORKSPACE_PATH> \
  [--personal | --out <DEST>] [--refresh] [--accept-rules ID1,ID2] --apply
rk profile validate --profile <PROFILE_ID_OR_PATH>
```
