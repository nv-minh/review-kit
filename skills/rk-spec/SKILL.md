---
name: rk-spec
description: "Run multi-hop GitHub Issues/Jira/Confluence/Drive/Figma discovery, execute budgeted Figma/Atlassian MCP handoffs, and compile review-kit.spec.v1."
user-invocable: false
---

# rk-spec

Discover and normalize authoritative business & UI specifications into `$RUN/spec-contract.json` (`review-kit.spec.v1`) **before** `rk-brief` or `rk-biz` runs.

## Step 1 — Zero-Token Multi-Hop Discovery

```sh
rk investigate --slice "$RUN/slice.json" --cache-dir "$RUN/specs" --out "$RUN/investigation.json"
```

Auto-hydrates (within profile budgets):
- **Hop 1a:** Linked **GitHub Issues** (`#123`, `Fixes #123`, issue URLs) via `gh-axi`/`gh`.
- **Hop 1b:** **Jira** ticket + Parent Epic + linked sibling tickets (when Atlassian tracker enabled or `atlassian.net` URL found).
- **Hop 2–3:** **Confluence** search & tree expansion + embedded link chasing (Confluence, Figma, Google Drive).
- **Hop 4:** **Figma** targets with token-budgeted MCP call plans (`max_figma_design_context_nodes=2` default).

## Step 2 — Budgeted MCP Handoffs (Only When Pending)

Inspect `investigation.json -> figma_targets[]` (`status == "pending_mcp"`) and `mcp_handoff_queries[]`:

1. **Figma MCP (`figma_figma` / `mcp__figma__*`):**
   - **Mandatory prerequisite:** Load `figma-design-to-code/SKILL.md` before any `get_design_context` call.
   - Execute ONLY the exact calls listed in `target.mcp_calls[]`:
     - Top-2 primary nodes: `get_design_context` + `get_comments` + `get_screenshot` *(do NOT call `get_variable_defs` unless CSS/token drift is specifically suspected)*.
     - 3rd+ secondary nodes: lightweight `get_metadata` XML + `get_comments` + `get_screenshot`.
   - Save extracted data per node into `$RUN/specs/figma-items-<safe_id>.json` (`{"status":"ok","screen":...,"source":"figma://<fileKey>/<nodeId>","figma_url":...,"screenshot":"<local-png>","items":[...],"states":[...],"comments":[...]}`).
2. **Atlassian MCP (only if `twg` unavailable & `mcp_handoff_queries[]` has `atlassian` items):**
   - Execute the queries that have a `save_as` (one ticket or page each), then up to 4 searches. Save each JSON answer unchanged to its `save_as` path.
   - A search has no `save_as`: read the pages you pick from its results and save each one as `$RUN/specs/twg-confluence-<pageId>.json`.
3. **Re-run `rk investigate` once** if new Figma/Atlassian snapshots were saved (it reads them from `--cache-dir`), then compile:

```sh
rk spec --slice "$RUN/slice.json" --investigation "$RUN/investigation.json" --discover-external \
  [--doc "$RUN/specs/figma-items-*.json"] [--doc <local-spec.xlsx|.md|.csv>] \
  --out "$RUN/spec-contract.json"
```

## Hard Rules

- **Say which spec is missing.** `rk investigate` lists what it could not read in `unavailable_sources[]`; the board names it instead of claiming that no spec is linked.
- **Never fabricate specs.** If an external doc/Figma/Google Sheet cannot be read, keep it in `unavailable_sources[]` with an honest reason.
- Never pass raw Figma JSX or raw Confluence dumps to downstream lenses — always compile through `rk spec` → `rk pack`.
