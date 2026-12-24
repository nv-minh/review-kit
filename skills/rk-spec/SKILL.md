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
- **Hop 1a:** Linked **GitHub Issues** (`#123`, `Fixes #123`, issue URLs, the sidebar) via `gh-axi`/`gh`.
- **Hop 1b:** **Jira** ticket + Parent Epic + sub-tasks and linked tickets, with their comments (when Atlassian tracker enabled or `atlassian.net` URL found).
- **Hop 2–3:** **Confluence** search & tree expansion + embedded link chasing (Confluence, Figma, Google Drive), with the comments of the pages.
- **Hop 4:** **Figma** targets with token-budgeted MCP call plans (`max_figma_design_context_nodes=2` default).

## Step 2 — Budgeted MCP Handoffs (Only When Pending)

`investigation.json -> mcp_handoff_queries[]` lists every call that `rk` cannot make itself: tickets, their comments, pages, searches and designs. The rest of that file is long, so read only this list: `jq -c '.mcp_handoff_queries[]' "$RUN/investigation.json"`. For each query:

1. **Call `tool` with its `arguments`.** The queries are the budget: make these calls and no others.
   - Your Atlassian server can have another name than `mcp__atlassian__`. When it has no such tool, make the call in `older_server`.
   - A Figma query has `requires_skill`: load that skill first (`figma-design-to-code/SKILL.md` before any `get_design_context` call).
2. **Save the answer unchanged to `save_as`.** `rk` reads JSON, HTML, Markdown, the code of a design and its outline. What you shorten or extract is lost for the review.
   - The call failed: save `{"error": "<what the tool said>"}`. Its words alone look like a document. The review then names the reason, and asks for the next document when this one no longer exists.
   - A design is too large for one answer: call the tool for each part of it, and save each answer as `<save_as without .json>-<nodeId>.json`.
   - `get_screenshot`: save the picture itself.
3. **Run `rk investigate` again** (the command of Step 1). It reads what you saved, and may ask for the documents that these answers link. Repeat until every query that is left has `"asked_before": true`, at most three times.

## Step 3 — Compile

```sh
rk spec --slice "$RUN/slice.json" --investigation "$RUN/investigation.json" --discover-external --out "$RUN/spec-contract.json"
```

It knows the files that `rk prepare --doc` was given. Add `--doc <file>` for another one.

## Hard Rules

- **Say which spec is missing.** `rk investigate` lists what it could not read in `unavailable_sources[]`; the board names it instead of claiming that no spec is linked.
- **Never fabricate specs.** If an external doc/Figma/Google Sheet cannot be read, keep it in `unavailable_sources[]` with an honest reason. Never write what you think a document says into a file that `rk` reads.
- Never pass raw Figma JSX or raw Confluence dumps to downstream lenses — always compile through `rk spec` → `rk pack`.
