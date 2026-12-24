---
name: rk-brief
description: "Synthesize a zero-context Ticket Onboarding Brief (Biz + Tech + Author Intent vs Diff + Figma highlights + Reviewer Questions) and Reading Tour polish."
user-invocable: false
---

# rk-brief

Give a reviewer who has **never seen this ticket before** complete business & technical orientation in 60 seconds, while also polishing the Guided Reading Tour and Human Must-Check list (folding standalone `rk-map` work into one pass during orchestrated runs).

## Input (Token-Budgeted)

Read **ONLY** these two files (never raw `slice.json` or raw Confluence dumps):

1. `$RUN/llm-pack.json`: the pull requests and their diffs.
2. `$RUN/spec-pack.json`, when it is there: what the documents say. What is closest to the change comes first, and `from: "background"` marks a document that is not one of the pull request itself. For more about one name, use `rk find "$RUN" <name>`.

The code that the diff does not show is the work of the other lenses: do not search it.

## Sources

Each step and each rule has a `source_ref`. `rk verify` looks it up, and the page links to it. It is one of these, or several with a comma between them:

- the `id` of a row in `spec-pack.json`: `AC2`
- a line that `prod_diffs` shows: `src/cart/cart.service.ts:42`. After `@@ -20,6 +31,9 @@`, the first line below is line 31 of the new file. A removed line has its number in the old file, here from 20, with the minus of that header: `src/cart/cart.service.ts:-21`. When the pack has more than one pull request, the `pr` of the file comes first: `shop-api#31:src/cart/cart.service.ts:42`.
- the `id` of a pull request, for what only its description says: `shop-api#31`

When the pack shows no source, write `""`. The page then marks the row as a guess, and the reviewer knows what to ask.

## Output Schema (`$RUN/ticket-brief.json` — `review-kit.brief.v1`)

Write valid JSON with:
- `schema`: `"review-kit.brief.v1"`
- `perspective`: `"peer"` or `"self"` (from `llm-pack.review_perspective`)
- `one_liner`: 1 concise sentence summarizing what the ticket/PR changes and why.
- `biz_summary`:
  - `problem_and_goal`: plain-language business goal & problem solved.
  - `user_actor`: who triggers/sees this change.
  - `user_flow`: 3–6 steps in order, as the code of this pull request does it. All fields are required:
    - `actor`, `action`, `response`: who does what, and what they get.
    - `change`: `new`, `changed`, `removed` or `same`, compared with the code before. What the pull request takes away is a step too.
    - `before`: for `changed` and `removed`, how it was, with the old value. Else `""`.
    - `source_ref`
  - `key_business_rules`: max 6 `{"rule":"...", "source_ref":"..."}`. A rule says what a person may do, until when or up to which amount, and what happens otherwise. It is one sentence, "When …, …", with its numbers. Name the spec and the line that applies it. A limit, a role or a state that only the code has is a rule too: name the line. How the code does its work, such as the retries of a job, belongs in `data_flow`.
  - `in_scope` / `out_of_scope`: what the ticket itself puts in and out of scope. `[]` when it says nothing about that.
  - `ui_figma_highlights`: only the designs in `spec-pack.figma_targets` that show what this change does: `[{"screen":"...", "node":"...", "url":"...", "note":"..."}]`. `node` and `url` are exactly as there. `note` is one sentence: what the design shows, and whether the diff does it. The page lists the other designs by itself.
- `tech_summary`:
  - `what_changed`: 2–4 sentences: how it worked, how it works now, and why.
  - `data_flow`: 3–6 steps from the entry to the last write. `step` is the function, table or queue by its name in the code, `detail` is what goes in or out. `change`, `before` and `source_ref` are as in `user_flow`.
  - `key_surfaces`: `[{"kind":"...", "detail":"..."}]` (API, DB tables, services, UI modules).
  - `author_intent_vs_diff`: `{"status":"ALIGNED|DRIFT_DETECTED|SPARSE_PR_DESC", "pr_claimed":"...", "diff_actual":"...", "risk_callouts":[...]}`. Without your `status` the board says `NOT_COMPARED`.
- `reviewer_questions`: top 3–5 clarifying questions for the author. What the spec asks for and the diff does not show belongs here:
  - `{"priority":"HIGH|MEDIUM|LOW", "topic":"...", "question_vi":"...", "draft_en":"Polite 1–2 sentence English question citing file/spec.", "source_ref":"...", "file":"...", "line":1}`
- `reading_tour_patches`: optional concise title/focus_checks upgrades per `STOP-XX` (`[{"stop_id":"STOP-01","title":"...","focus_checks":["..."]}]`).
- `human_must_check`: 3–5 concrete top-priority human verification bullets.

### Example of the steps and rules

```json
{
  "user_flow": [
    {"actor": "Customer", "action": "enters a coupon at checkout", "response": "sees the new total at once", "change": "changed", "before": "the total changed after the payment", "source_ref": "AC1, src/cart/cart.service.ts:42"},
    {"actor": "Shop owner", "action": "gets the daily mail about used coupons", "response": "no mail any more", "change": "removed", "before": "a job sent it at 8:00", "source_ref": "src/jobs/coupon-mail.job.ts:-12"}
  ],
  "key_business_rules": [
    {"rule": "When a coupon is older than 30 days, it is refused.", "source_ref": "AC3, src/cart/coupon.policy.ts:18"},
    {"rule": "When the cart is below 10 EUR, a coupon is refused.", "source_ref": "src/cart/coupon.policy.ts:21"}
  ],
  "data_flow": [
    {"step": "`CartService.applyCoupon`", "detail": "writes `carts.discount_cents` and the total in one transaction", "change": "changed", "before": "wrote `carts.discount` in percent", "source_ref": "src/cart/cart.service.ts:42, src/cart/cart.service.ts:-31"}
  ]
}
```

## Hard Rules

- Write narrative summaries in the profile's `ui_lang` (default Vietnamese, preserving exact UI labels and code identifiers); write `draft_en` questions in polite, constructive English.
- Never invent requirements, Figma details, or code behavior absent from these two files.
