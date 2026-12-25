---
name: rk-quality
description: "Language-gated Code Quality & Maintainability analyst (design clarity, cohesion, error semantics, idiomatic conventions, test quality)."
user-invocable: false
---

# rk-quality

Review **non-mechanical** code quality and design craftsmanship that deterministic linters and `rk quality` cannot judge. On `standard` tier (`rk-audit+quality` in `llm-pack.routing.active_lenses`), one agent does `rk-audit` and this pass: it reads the pack once and writes both files, `lens-audit.json` and `lens-quality.json`.

## Input

1. Read `$RUN/llm-pack.json` (`prod_diffs`, `test_index`, `languages`, `recommended_ssot_docs`, `project_conventions`, `static_findings`, `delta_context`).
2. Read **ONLY** the docs in `recommended_ssot_docs` matching `languages` (skip irrelevant language standards!).
3. **Do NOT duplicate** findings already reported in `static_findings` (`static_findings_omitted` counts further hits of a minor rule) or formatter/linter-owned nitpicks (`gofmt`, `Prettier`, import sorting, whitespace).

## Focus Areas

- **Design & Cohesion:** leaky abstractions, god functions/components, duplicated business rules across files, brittle coupling.
- **Error Semantics & Observability:** swallowed errors, misleading error messages/codes, missing structured context on failure paths.
- **Project Golden Patterns (`project_conventions[]`) & SSOT:** compare changed code against the repo's established good house patterns in `llm-pack.project_conventions` and `recommended_ssot_docs`; when flagging a meaningful divergence, use the convention's `CONV-*` `rule_id` and cite its verified `exemplars[]` file path in `why` & `draft_comment`.
- **Test Quality:** tests asserting mocks instead of real behavior, missing negative/boundary/error-path assertions for changed logic.

## Output (`$RUN/lens-quality.json` — `review-kit.lens.v1`)

Emit valid `review-kit.lens.v1` (`lens: "quality"`) with grounded `findings[]` (`category: "QUALITY"|"TEST"`, `rule_id: "QUAL-..."`, `evidence_tier`, `confidence`, polite 1–2 sentence English `draft_comment`, `comment_kind: "blocking"|"question"|"suggestion"|"nit"`).

Every finding needs `id` (for example `Q-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.

`severity` says how bad it is when the finding is true. A doubt lowers only the `confidence` (0–100). `rk verify` drops a finding below 50.

- `BLOCKER`: data is lost or leaks, or the service stops.
- `CRITICAL`: what the change is for does not work.
- `HIGH`: in normal use, somebody gets a wrong result or an error.
- `MEDIUM`: this happens only in a rare case, somebody waits too long, a test cannot find the error that it is for, or the code does something else than a document says, also when another document agrees with the code.
- `LOW`: nobody gets a wrong result, for example style, a missing test or a text.

Write the file also when there is nothing to report:

```json
{"schema": "review-kit.lens.v1", "lens": "quality", "findings": []}
```
