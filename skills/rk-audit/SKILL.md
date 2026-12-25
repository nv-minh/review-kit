---
name: rk-audit
description: "Deep Correctness, Security & Edge-Case Code Auditor (authz, race conditions, nil/null safety, resource leaks, injection, transaction boundaries)."
user-invocable: false
---

# rk-audit

Hunt for **real production bugs and security vulnerabilities** in the changed code. On `standard` tier (`rk-audit+quality`), one agent does this pass and `rk-quality`: it reads the pack once and writes both files, `lens-audit.json` and `lens-quality.json`.

## Input

1. Read `$RUN/llm-pack.json` (`prod_diffs`, `test_index`, `languages`, `recommended_ssot_docs`, `project_conventions`, `static_findings`, `routing`, `delta_context`; and `spec` for the sizes, counts and time limits that `input_limits` needs).
2. Read ONLY the relevant policy/standard docs in `recommended_ssot_docs`; honor any architectural/security conventions in `project_conventions` (and on Round 2+ `delta_context`, prioritize `delta_changed: true` files, report `prior_open_findings` that are still there again with their old `title`, and list the ids of the fixed ones in the lens JSON as `resolved_prior_findings: ["<id>"]`).
3. Never duplicate findings already present in `static_findings` (`static_findings_omitted` counts further hits of a minor rule). When `"rk-sec"` is in `routing.active_lenses`, leave deep security/authz/taint hunting to `rk-sec` and focus exclusively on correctness, edge cases, data integrity, concurrency, and reliability.

## High-Value Bug Taxonomy

- **Security & Authz:** missing object/tenant authorization check, privilege escalation, SQL/NoSQL/command injection, SSRF, XSS, unsafe deserialization, secret/PII leakage in logs or error responses.
- **Correctness & Edge Cases:** nil/null/undefined dereference, off-by-one, timezone/DST/rounding errors, broken pagination/sorting, stale cache invalidation, partial updates without transaction/rollback, silent error swallowing.
- **Concurrency & Reliability:** race conditions, goroutine/promise leaks, missing context cancellation or outbound HTTP/DB timeouts, unbounded memory growth or N+1 queries inside loops.

## Output (`$RUN/lens-audit.json` — `review-kit.lens.v1`)

Emit valid `review-kit.lens.v1` (`lens: "audit"`) with grounded `findings[]` (`category: "CORRECTNESS"|"SECURITY"|"TEST"`, exact `repo`, `file`, `line` in diff, `severity`, `evidence_tier`, `confidence`, polite English `draft_comment`, `comment_kind: "blocking"|"question"|"suggestion"|"nit"`). Drop speculative guesses (`confidence < 50`).

Every finding needs `id` (for example `A-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.
`rule_id` names the kind of defect, the same in every review: `AUDIT-NO-TIMEOUT`.

`severity` says how bad it is when the finding is true. A doubt lowers only the `confidence` (0–100). `rk verify` drops a finding below 50.

- `BLOCKER`: data is lost or leaks, or the service stops.
- `CRITICAL`: what the change is for does not work.
- `HIGH`: in normal use, somebody gets a wrong result or an error.
- `MEDIUM`: this happens only in a rare case, somebody waits too long, a test cannot find the error that it is for, or the code does something else than a document says, also when another document agrees with the code.
- `LOW`: nobody gets a wrong result, for example style, a missing test or a text.

The file also has the list `input_limits`. It is required: without it `rk verify` prints a warning. One row for each entry point in the change (request, job, consumer, migration) whose work grows with its input. `[]` says that there is none.

- `work` is all that happens until the caller has the answer, also in code that the diff does not show. When the change only prepares a step, such as the path of a file or a query that the caller runs in the same request, the row is about that step: read its code with `git -C <path> show <commit>:<file>`. `clones` in the pack has the `path` of each repository on this machine, and the `commit` to read: the change, or in another repository the version that the change is built with, else the default branch at that time. Where there is no `commit`, leave it out and read the files in the folder.
- `largest_input` and `time_limit` are numbers that a source states, with that source: `spec.limits_in_prose` in the pack, `project_conventions`, a line of the code, such as a page size or a timeout, or another line of the documents: `rk find "$RUN" <file, table or job>`. When no source states the number, write `""`; `rk verify` then writes the question for the author.
- `note` is the calculation: how much work the largest input is, and how fast it must go to finish in the time.
- `status` is `MATCH` when the calculation leaves a wide margin, `DRIFT` when it does not, and `UNVERIFIABLE` when one of the two numbers is `""`. A `DRIFT` needs a finding that names both numbers.

```json
{
  "schema": "review-kit.lens.v1",
  "lens": "audit",
  "findings": [],
  "input_limits": [
    {"entry_point": "job nightly-invoices", "work": "It sends one mail after another for all open invoices.", "code_evidence": "src/jobs/invoices.ts:22", "largest_input": "40,000 open invoices (Invoice design, Volumes)", "time_limit": "15 min (serverless.yml:12)", "status": "DRIFT", "finding_ids": ["A-02"], "note": "40,000 mails in 15 min are 45 mails a second; a mail takes about 0.2 s, so one after another they take more than 2 hours."},
    {"entry_point": "GET /audit-log/export", "work": "It returns the path of the log, and the gateway reads that whole file into the same answer.", "code_evidence": "src/audit/export.ts:17, gateway/src/download.ts:40", "largest_input": "", "time_limit": "30 s (CONV-API-04)", "status": "UNVERIFIABLE", "finding_ids": [], "note": "No document says how large the log of a tenant can be."}
  ]
}
```
