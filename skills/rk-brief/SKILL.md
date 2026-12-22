---
name: rk-brief
description: "Synthesize a zero-context Ticket Onboarding Brief (Biz + Tech + Author Intent vs Diff + Figma highlights + Reviewer Questions) and Reading Tour polish."
user-invocable: false
---

# rk-brief

Give a reviewer who has **never seen this ticket before** complete business & technical orientation in 60 seconds, while also polishing the Guided Reading Tour and Human Must-Check list (folding standalone `rk-map` work into one pass during orchestrated runs).

## Input (Token-Budgeted)

Read **ONLY** `$RUN/llm-pack.json` (never raw `slice.json` or raw Confluence dumps).

## Output Schema (`$RUN/ticket-brief.json` — `review-kit.brief.v1`)

Write valid JSON with:
- `schema`: `"review-kit.brief.v1"`
- `perspective`: `"peer"` or `"self"` (from `llm-pack.review_perspective`)
- `one_liner`: 1 concise sentence summarizing what the ticket/PR changes and why.
- `biz_summary`:
  - `problem_and_goal`: plain-language business goal & problem solved.
  - `user_actor`: who triggers/sees this change.
  - `user_flow`: 3–6 ordered steps describing the end-to-end user or system flow.
  - `key_business_rules`: `[{"rule":"...", "source_ref":"..."}]` (max 6, grounded in `spec_digest`).
  - `in_scope` / `out_of_scope`: concise bullet lists.
  - `ui_figma_highlights`: for each Figma node in `spec_digest.figma_targets`, summarize labels/states verified vs. diff *(preserve exact `node` and `url` so verified local `screenshot_path` merges cleanly)*.
- `tech_summary`:
  - `what_changed`: architectural summary (layers touched, prod vs test LOC).
  - `data_flow`: `[{"step":"...", "detail":"..."}]` across touched layers.
  - `key_surfaces`: `[{"kind":"...", "detail":"..."}]` (API, DB tables, services, UI modules).
  - `author_intent_vs_diff`: `{"status":"ALIGNED|DRIFT_DETECTED|SPARSE_PR_DESC", "pr_claimed":"...", "diff_actual":"...", "risk_callouts":[...]}`. Without your `status` the board says `NOT_COMPARED`.
- `reviewer_questions`: top 3–5 clarifying questions for the author:
  - `{"priority":"HIGH|MEDIUM|LOW", "topic":"...", "question_vi":"...", "draft_en":"Polite 1–2 sentence English question citing file/spec.", "source_ref":"...", "file":"...", "line":1}`
- `reading_tour_patches`: optional concise title/focus_checks upgrades per `STOP-XX` (`[{"stop_id":"STOP-01","title":"...","focus_checks":["..."]}]`).
- `human_must_check`: 3–5 concrete top-priority human verification bullets.

## Hard Rules

- Write narrative summaries in the profile's `ui_lang` (default Vietnamese, preserving exact UI labels and code identifiers); write `draft_en` questions in polite, constructive English.
- Never invent requirements, Figma details, or code behavior absent from `$RUN/llm-pack.json`.
