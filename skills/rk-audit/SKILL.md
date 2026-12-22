---
name: rk-audit
description: "Deep Correctness, Security & Edge-Case Code Auditor (authz, race conditions, nil/null safety, resource leaks, injection, transaction boundaries)."
user-invocable: false
---

# rk-audit

Hunt for **real production bugs and security vulnerabilities** in the changed code. On `standard` tier (`rk-audit+quality`), combine with `rk-quality` checks in one language-gated pass.

## Input

1. Read `$RUN/llm-pack.json` (`prod_diffs`, `test_index`, `languages`, `recommended_ssot_docs`, `project_conventions`, `static_findings`, `routing`, `delta_context`).
2. Read ONLY the relevant policy/standard docs in `recommended_ssot_docs`; honor any architectural/security conventions in `project_conventions` (and on Round 2+ `delta_context`, prioritize `delta_changed: true` files, report `prior_open_findings` that are still there again with their old `title`, and list the ids of the fixed ones in the lens JSON as `resolved_prior_findings: ["<id>"]`).
3. Never duplicate findings already present in `static_findings` (`static_findings_omitted` counts further hits of a minor rule). When `"rk-sec"` is in `routing.active_lenses`, leave deep security/authz/taint hunting to `rk-sec` and focus exclusively on correctness, edge cases, data integrity, concurrency, and reliability.

## High-Value Bug Taxonomy

- **Security & Authz:** missing object/tenant authorization check, privilege escalation, SQL/NoSQL/command injection, SSRF, XSS, unsafe deserialization, secret/PII leakage in logs or error responses.
- **Correctness & Edge Cases:** nil/null/undefined dereference, off-by-one, timezone/DST/rounding errors, broken pagination/sorting, stale cache invalidation, partial updates without transaction/rollback, silent error swallowing.
- **Concurrency & Reliability:** race conditions, goroutine/promise leaks, missing context cancellation or outbound HTTP/DB timeouts, unbounded memory growth or N+1 queries inside loops.

## Output (`$RUN/lens-audit.json` — `review-kit.lens.v1`)

Emit valid `review-kit.lens.v1` (`lens: "audit"`) with grounded `findings[]` (`category: "CORRECTNESS"|"SECURITY"|"TEST"`, exact `repo`, `file`, `line` in diff, `severity`, `evidence_tier`, `confidence`, polite English `draft_comment`, `comment_kind`). Drop speculative guesses (`confidence < 50`).

Every finding needs `id` (for example `A-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.
