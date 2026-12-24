---
name: rk-orchestrator
description: "Coordinate multi-project PR and peer-PR reviews (v3): runs zero-token slicing, 4-hop GitHub/Jira/Confluence/Figma discovery, compact llm-pack compilation, adaptive specialist lenses, adversarial Judge firewall, and Review Cockpit."
user-invocable: true
---

# rk-orchestrator

Coordinate high-precision, token-efficient reviews for **any GitHub repository** — own PRs or zero-context teammate Peer PRs — auditing both **Code Quality** and **Business Accuracy** against linked GitHub Issues, Jira, Confluence, Figma, or local specs.

## Hard Rules

- **Strictly read-only on target repositories.** Never edit project files; use `git -C <abs-path>` (never plain `cd`).
- **Auto-resolved profiles:** `rk` automatically matches the right project profile from the PR `owner/repo` (or `<repo>/.review-kit/profile.json`), and falls back cleanly to the Zero-Config Default Profile for new repos. Pass `--profile <name|path>` to override.
- **Compact context first:** Always compile `$RUN/llm-pack.json` via `rk pack` and pass it to LLM lenses instead of raw `slice.json` (~91–96% diff token savings).
- **Mandatory Firewall:** Every candidate finding passes `rk verify` (and `rk-judge` whenever `>=1` candidate meets tier threshold) before Cockpit rendering.
- **Peer-PR tone & draft safety:** When `review_perspective == "peer"`, draft polite 1–2 sentence English comments citing exact code/spec evidence (`comment_kind`: `blocking|question|suggestion|nit`); GitHub reviews are strictly **Pending/Draft** (never set `event`).

## Transports (MCP · AXI · CLI)

- **GitHub:** `gh-axi` → `gh` CLI. **Issues/Specs:** GitHub Issues (built-in) · Atlassian (`twg` CLI → Atlassian MCP) · local files (`.md`/`.html`/`.docx`/`.xlsx`/`.csv`/`.json`/...). **Figma:** REST API (`FIGMA_ACCESS_TOKEN`) → Figma MCP (`figma_figma` / `mcp__figma__*`) → what somebody saved in `$RUN/specs/figma-*.json`. **Code Graph:** `codebase-memory-mcp` → `git -C` grep. **Board:** `lavish-axi` → portable HTML.

## 4-Stage Pipeline

### Stage 0 — One-Shot Concurrent Slice, Discovery, Probes & LLM Pack

```sh
RUN="${REVIEW_KIT_STATE_DIR:-$HOME/.local/state/review-kit}/runs/<review-id>"

# Fast path: single process runs slice -> parallel(investigate, probe, quality, security/SCA) -> spec -> llm-pack
# Add `--auto-since` (or `--since-run <prev/review.json>`) for Round 2+ Delta Re-Review (-60-85% tokens)
# Add `--sarif <path>` to ingest & diff-scope CodeQL / Semgrep / Trivy / Snyk CI SARIF reports
# Or use `--git-range main..HEAD --repo-path <abs-path>` / `--staged` for pre-PR local branch review
rk prepare --prs <pr-url-1> [<pr-url-2> ...] --out-dir "$RUN" --auto-since
```

- **MCP Handoff Check:** If `rk prepare` reports `pending MCP handoffs` (`figma > 0` or `atlassian > 0`), make the calls in `investigation.json -> mcp_handoff_queries[]` per `rk-spec`, save each answer unchanged to its `save_as` path, then refresh `investigation.json` + `spec-contract.json` + `llm-pack.json`. What was read may link more documents: repeat until every query that is left has `"asked_before": true`, at most three times.
  ```sh
  rk investigate --slice "$RUN/slice.json" --cache-dir "$RUN/specs" --out "$RUN/investigation.json"
  rk spec --slice "$RUN/slice.json" --investigation "$RUN/investigation.json" --discover-external --out "$RUN/spec-contract.json"
  rk pack --slice "$RUN/slice.json" --probe "$RUN/probe.json" --quality "$RUN/quality.json" --security "$RUN/security.json" --spec "$RUN/spec-contract.json" --out "$RUN/llm-pack.json"
  ```
- **Early-Stop Check:** If `llm-pack.routing.stale_base_early_stop` is `true` (`BLOCKER` `RK-STALE-BASE` / `MINT-STALE-BASE`), surface it immediately so the reviewer avoids wasting time on un-rebased commits.
- **Delta Re-Review:** When `llm-pack.delta_context` is present, instruct active lenses to focus on `delta_changed: true` files and to check `prior_open_findings[]`: report the ones that are still there with their old `title`, and list the ids of the ones that are fixed in `resolved_prior_findings: ["<id>"]` (top level of the lens JSON). An AI finding whose own file did not change stays `STILL_OPEN` unless a lens lists it there.

### Stage 1 & 2 — Adaptive Fan-Out (Follow `llm-pack.routing`)

Read `llm-pack.routing.tier`, `active_lenses[]`, `security_surface`, and `recommended_ssot_docs[]` (do **not** spawn skipped lenses or load irrelevant language SSOT docs):

| Tier | Trigger | Active Clean-Context Passes | Judge Gate |
|---|---|---|---|
| **`quick`** | `prod_loc < 150`, single repo, no `L0`/`L2`/variant/spec/probe/security triggers | `rk-brief` (if `peer`) + light `rk-audit` (if `peer` or quality hits) + `rk-sec` *(only if security surface triggered)* | Deterministic (or `rk-judge` if `MEDIUM+` `SECURITY`) |
| **`standard`** | `150 <= prod_loc < 800` or spec present | Parallel (2–5 passes): **`rk-brief`** *(includes Reading Tour polish + Human Must-Check)*, **`rk-biz`** *(isolated, skipped on `NO_SPEC`)*, **language-gated `rk-audit` + `rk-quality`**, **`rk-sec`** *(only if `security_surface.triggers` non-empty)*, **`rk-impact`** *(only if `L0`/`L1`/`L2`/cross-repo/variant/SQL-stub)* | `rk-judge` ONLY if `>=1` `HIGH+` (or `MEDIUM+` `SECURITY`) candidate |
| **`deep`** | `prod_loc >= 800`, `>=2` PRs/repos, or `L0`/`L2`/critical probe/security hits | Full clean separation: **`rk-brief`** *(+ tour polish)*, **`rk-biz`**, **`rk-quality`**, **`rk-audit`**, **`rk-sec`** *(if security surface triggered)*, **`rk-impact`** | `rk-judge` ONLY if `>=1` `MEDIUM+` candidate |

### Stage 3 — Adversarial Verification Firewall & Assembly

1. When qualifying candidates exist, run **`rk-judge`** in a **fresh context** over `$RUN/llm-pack.json` + candidate findings (`probe.json`, `quality.json`, `security.json`, `lens-*.json`) → `$RUN/judge-verdicts.json` (including Security Exploitability & Sanitizer Proof).
2. Assemble verified Dual-Scorecard board + `ticket-brief.md`:

```sh
rk verify \
  --slice "$RUN/slice.json" --probe "$RUN/probe.json" --quality "$RUN/quality.json" \
  [--security "$RUN/security.json"] [--spec "$RUN/spec-contract.json"] \
  [--brief "$RUN/ticket-brief.json"] --brief-md "$RUN/ticket-brief.md" \
  [--lens "$RUN/lens-*.json"] [--judge "$RUN/judge-verdicts.json"] \
  --tier auto --out "$RUN/review.json"
```

3. When `rk verify` prints one of these warnings, correct the file and run it again:
   - `Judge verdict ... was not applied`: the `lens` / `finding_id` in `judge-verdicts.json`.
   - `Lens biz: ... is missing` or `Lens audit: ... is missing`: the lens left out its required answer. Run that lens again for this list and add it to its file.
   - `Lens biz: no result names ...`: run that lens once more for these documents, and add the rows and findings to its file. The warning stays when a document says nothing about this change.
   - `... names a source that does not exist`: the `source_ref` of that row, in `ticket-brief.json` for `Brief:` or in `lens-impact.json` for `Lens impact:`. Look the place up again, and delete a row that nothing supports.

### Stage 4 — Render Cockpit & Handle Decisions

Hand `$RUN/review.json` to **`rk-cockpit`** to render, open in `lavish-axi` (or browser), deliver the concise digest, and safely process returned decisions via `rk action`.

### Monthly Continuous Improvement (`rk audit`)

Lifecycle metrics from `rk prepare`, `rk verify`, `rk action`, and `rk profile apply-draft` are automatically recorded to local monthly ledgers (`$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl`; opt-out via `REVIEW_KIT_AUDIT_LOG=0` or `--no-audit-log`). Use:

```sh
rk audit summary --month YYYY-MM --format html --open   # Interactive Monthly Audit Dashboard
rk audit note --kind missed-bug --repo <repo> --text "What slipped past review"
```
