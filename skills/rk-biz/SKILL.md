---
name: rk-biz
description: "Strictly isolated Business Accuracy Verifier: audits prod diff & tests against compiled specs (GitHub Issue/Jira/Confluence/Figma/.xlsx) via Bidirectional RTM, Business Truth Table, and Field Mapping."
user-invocable: false
---

# rk-biz

Run in a **strictly isolated clean context** whenever `llm-pack.spec_digest` has requirements, rules, field mappings, UI/Figma states, or a document that is only prose. Skip completely on `NO_SPEC`.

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
4. **Data Sources (`data_sources[]`):**
   - One row for every file, table, bucket, queue or external API that the changed code reads or writes, with what the spec says that this step uses. `MATCH`: the spec names the same one. `DRIFT`: the spec names another one for this step. `UNVERIFIABLE`: the spec names none.
   - `spec_digest.names_not_in_diff` has the files and tables that the spec names and no new line has. Find the step of the code that each sentence is about: when that step uses another source, its row is a `DRIFT`.
5. **Emit `BIZ` Findings (`findings[]`):**
   - For every `MISSING`, `DRIFT`, `PARTIAL`, or `SCOPE_CREEP` defect, emit a grounded finding (`rule_id: "BIZ-..."`, `category: "BIZ"`, `req_ids: ["REQ-01"]`, exact diff `file`/`line`, polite English `draft_comment` citing the spec source).

## Output (`$RUN/lens-biz.json` — `review-kit.lens.v1`)

Emit valid `review-kit.lens.v1` (`lens: "biz"`) containing `findings[]`, `spec_coverage[]`, `business_truth_table[]`, `field_mapping_checks[]`, and `data_sources[]`.

Every finding needs `id` (for example `B-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.

`data_sources` is required: without it `rk verify` prints a warning. `[]` says that the change reads and writes nothing.

```json
{
  "data_sources": [
    {"source": "orders", "access": "read", "code_evidence": "src/report/monthly.ts:31", "spec_expected": "The report counts the rows of `order_snapshots`.", "source_ref": "Report design, Data", "status": "DRIFT", "finding_ids": ["B-01"], "note": "`orders` also has orders that were changed after the end of the month."},
    {"source": "report_runs", "access": "write", "code_evidence": "src/report/monthly.ts:58", "spec_expected": "", "source_ref": "", "status": "UNVERIFIABLE", "finding_ids": [], "note": "The spec does not say where a run is stored."}
  ]
}
```
