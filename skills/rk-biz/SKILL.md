---
name: rk-biz
description: "Strictly isolated Business Accuracy Verifier: audits prod diff & tests against compiled specs (GitHub Issue/Jira/Confluence/Figma/.xlsx) via Bidirectional RTM, Business Truth Table, and Field Mapping."
user-invocable: false
---

# rk-biz

Run in a **strictly isolated clean context** whenever `llm-pack.spec_digest` has parsed requirements, rules, field mappings, or UI/Figma states. Skip completely on `NO_SPEC`.

## Input

Read **ONLY** `$RUN/llm-pack.json` (`spec_digest`, `prod_diffs`, `test_index`, `prs`). When `spec_digest.omitted` is present, the digest shows only the first entries of the lists it names: read the rest of those lists in `$RUN/spec-contract.json`. Do NOT copy findings from `rk-audit` or `rk-quality` — verify business accuracy independently.

## Verification Protocol

1. **Bidirectional RTM (`spec_coverage[]`):**
   - **Forward (Spec → Code):** For every `REQ-*` in `spec_digest.requirements`, classify as `MATCH`, `DRIFT`, `MISSING`, `PARTIAL`, `UNTESTED`, or `UNVERIFIABLE`, citing exact `file:line` (`code_evidence`) and test function name from `test_index` (`test_evidence`). Use the `id` from the digest as `req_id`; the board shows a requirement without a row as `UNVERIFIABLE`.
   - **Reverse (Code → Spec):** Flag undocumented behavior changes or unrequested mutations as `SCOPE_CREEP`.
2. **Business Truth Table (`business_truth_table[]`):**
   - Audit every boundary condition, permission rule, enum/status transition, null/empty/deleted behavior, and formula in `spec_digest.business_rules`.
3. **Field-to-DB / UI Mapping (`field_mapping_checks[]`):**
   - Verify required/optional flags, max lengths, validation errors, display labels, and UI/Figma states (`empty`, `loading`, `error`, `disabled`, `modal`).
4. **Emit `BIZ` Findings (`findings[]`):**
   - For every `MISSING`, `DRIFT`, `PARTIAL`, or `SCOPE_CREEP` defect, emit a grounded finding (`rule_id: "BIZ-..."`, `category: "BIZ"`, `req_ids: ["REQ-01"]`, exact diff `file`/`line`, polite English `draft_comment` citing the spec source).

## Output (`$RUN/lens-biz.json` — `review-kit.lens.v1`)

Emit valid `review-kit.lens.v1` (`lens: "biz"`) containing `findings[]`, `spec_coverage[]`, `business_truth_table[]`, and `field_mapping_checks[]`.

Every finding needs `id` (for example `B-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.
