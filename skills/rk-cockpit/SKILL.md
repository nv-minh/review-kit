---
name: rk-cockpit
description: "Render verified Review Cockpit HTML, open in Lavish/browser, deliver concise executive digest, and safely process reviewer decisions via rk action."
user-invocable: false
---

# rk-cockpit

Render the verified `review-kit.board.v1` JSON into the interactive **PR Review Cockpit** (one frame: findings, requirements and files on the left, the code in the middle, the decision on the right), deliver the executive summary, and handle submitted decisions safely.

## Render & Open

```sh
rk render "$RUN/review.json" --open
```

- Uses `lavish-axi` when available; otherwise outputs a self-contained portable HTML file (`file://...`) openable in any browser.
- `#finding/<id>` at the end of the address opens that finding, for example `<review_id>-cockpit.html#finding/SEC-01`. Use it to link the findings of the digest. It works for the HTML file, not for a Lavish address.
- Inside Lavish the page cannot save decisions. Do not render or reopen it while the reviewer is still deciding: they would have to start again.
- Without Lavish the reviewer downloads `<review_id>-decisions-<time>.json` from the page. Ask for that file, or look in the download folder and take the newest one.
- Never claim a Lavish session is actively monitored unless a poll/watcher is actually running.

## Executive Chat Digest

Do not open `review.json`: it is long, and this prints what the digest needs.

```sh
rk export "$RUN/review.json" --format markdown
```

Report concisely:
1. **Verdict + Dual Scorecards** (`Code Quality` grade + `Business Accuracy` grade or `NO_SPEC` / `PENDING_AUDIT`) + clickable Cockpit link + `ticket-brief.md` link.
2. **Ticket Brief 1-liner** (especially for `peer` PRs: Biz goal + Tech scope + Author Intent vs Diff status).
3. **Top BLOCKER / CRITICAL / HIGH findings** (exact `file:line`, 1-line why) + top **Reviewer Questions** for the author.
4. **Unavailable specs** (if any — honest list, never hidden).

## Handling Returned Decisions (`rk action`)

When the reviewer submits `review-kit.decisions.v1` (from Lavish or downloaded JSON):

```sh
# 1. Dry-run preview first
rk action --review "$RUN/review.json" --decisions "$RUN/decisions.json" --dry-run

# 2. Apply local artifacts (fix-handoff.md, followups.md, peer-review-summary.md, dismissed.jsonl, metrics.json, monthly audit log)
#    Add `--apply-draft-review` ONLY if the reviewer explicitly asked to create a GitHub PENDING (DRAFT) review
rk action --review "$RUN/review.json" --decisions "$RUN/decisions.json" [--apply-draft-review]
```

- **Draft Safety:** `rk action` NEVER sets `event` on GitHub PR reviews (strictly Pending/Draft) and prints an item-by-item receipt accounting for every submitted finding ID.
- **Retry:** if one PR fails, run the same command again. Drafts that already exist are kept, and only the missing ones are created.
