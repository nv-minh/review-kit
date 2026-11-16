---
name: rk-map
description: "Standalone Guided Reading Tour & Human Must-Check generator when reviewing a diff without running the full Ticket Brief."
user-invocable: true
---

# rk-map

Standalone lightweight cognitive navigation pass over `$RUN/llm-pack.json` (used when the reviewer only wants a Guided Reading Order without a full `rk-brief`). During orchestrated `rk-orchestrator` runs, this pass is absorbed into `rk-brief` to save an entire LLM turn.

## Input & Output

- **Input:** `$RUN/llm-pack.json` (`reading_tour_outline`, `prod_diffs`, `static_findings`).
- **Output:** `review-kit.lens.v1` JSON (`lens: "map"`) with:
  - `findings: []`
  - `reading_tour_patches`: `[{"stop_id":"STOP-01", "title":"...", "focus_checks":["..."]}]` (ordered from contracts/schema `L0`/`L1` → authz/infra `L2` → domain `L3` → data `L4` → API `L5` → UI `L6` → tests `L7`).
  - `human_must_check`: 3–5 concrete high-signal things the human reviewer must verify personally.
