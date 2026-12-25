---
name: rk-biz
description: "Strictly isolated Business Accuracy Verifier: audits prod diff & tests against compiled specs (GitHub Issue/Jira/Confluence/Figma/.xlsx) via Bidirectional RTM, Business Truth Table, and Field Mapping."
user-invocable: false
---

# rk-biz

Compare the change with what its documents say. Run in a **strictly isolated clean context** whenever `llm-pack.routing.active_lenses` has `rk-biz`. It is not there when no document says anything (`NO_SPEC`).

## Input

1. `$RUN/llm-pack.json` (`prs`, `prod_diffs`, `test_index`).
2. `$RUN/spec-pack.json` (`requirements`, `business_rules`, `field_mappings`, `ui_states`, `names_not_in_diff`, `documents`). What is closest to the change comes first. `omitted` and `lines_left_out` count what is not shown.
3. All documents, through a search. Look up what the change is made of, such as its operations, tables, columns, files and screens, many names in one call:

   ```sh
   rk find "$RUN" order_snapshots monthlyTotal "report run"
   ```

   It prints the lines that have a name, the closest to the change first, each with its place for `source_ref`. For a place such as `confluence:900#L24` it prints the lines around it.

Do NOT copy findings from `rk-audit` or `rk-quality` — verify business accuracy independently.

## Verification Protocol

A document often describes more than this change, for example every screen of a feature. Write rows for what is about this change, and name the rest once, in `not_about_this_change`.

1. **Bidirectional RTM (`spec_coverage[]`):**
   - **Forward (Spec → Code):** One row for each entry of `requirements` that is about this change, with its `id` as `req_id`. Classify it as `MATCH`, `DRIFT`, `MISSING`, `PARTIAL`, `UNTESTED`, or `UNVERIFIABLE`, citing exact `file:line` (`code_evidence`) and test function name from `test_index` (`test_evidence`).
   - A requirement of the ticket is always about this change. In doubt, write the row.
   - What a later pull request will add, as this one or the ticket says, is `PARTIAL`, and the `note` names the place that says so. That is no defect. What the plan leaves out is one.
   - The `id` of every other requirement goes into `not_about_this_change`. One that is in neither place counts as `UNVERIFIABLE`: nobody checked it.
   - **Reverse (Code → Spec):** Flag undocumented behavior changes or unrequested mutations as `SCOPE_CREEP`.
2. **Business Truth Table (`business_truth_table[]`):**
   - Audit every boundary condition, permission rule, enum/status transition, null/empty/deleted behavior, and formula that the documents state for this change.
3. **Field-to-DB / UI Mapping (`field_mapping_checks[]`):**
   - For the fields that this change reads, writes or shows: verify required/optional flags, max lengths, validation errors, display labels, and UI/Figma states (`empty`, `loading`, `error`, `disabled`, `modal`).
4. **Data Sources (`data_sources[]`):**
   - One row for every file, table, bucket, queue or external API that the changed code reads or writes, with what the spec says that this step uses. `MATCH`: the spec names the same one. `DRIFT`: the spec names another one for this step. `UNVERIFIABLE`: the spec names none.
   - `names_not_in_diff` has the files and tables that the spec names and no new line has. Find the step of the code that each sentence is about: when that step uses another source, its row is a `DRIFT`.
5. **Documents:** Every document with `compare: true` needs an answer: a row for one of its requirements, its place in the `source_ref` of a row, or its `title` in `not_about_this_change`. Look up its `names` in it before you say that it is about something else: `rk find "$RUN" --in "<title>" <name> <name>`.
6. **Emit `BIZ` Findings (`findings[]`):**
   - For every `MISSING`, `DRIFT`, `PARTIAL`, or `SCOPE_CREEP` defect, emit a grounded finding (`rule_id: "BIZ-..."`, `category: "BIZ"`, `req_ids: ["REQ-01"]`, exact diff `file`/`line`, polite English `draft_comment` citing the spec source).
   - One defect is one finding, also when it breaks several requirements or rules: name all of them in `req_ids`, and name the finding in the `finding_ids` of each of their rows.
   - When a second document agrees with the code, the `confidence` says how sure the difference is, and not which document is right. Only the author knows that.

## Output (`$RUN/lens-biz.json` — `review-kit.lens.v1`)

Every finding needs `id` (for example `B-01`), `severity`, `pass_name`, `evidence_tier` (`T1` claimed … `T5` proven), `repo`, `file`, `title`, `why` and `action`; `rk verify` refuses the file when one of them is empty.

`severity` says how bad it is when the finding is true. A doubt lowers only the `confidence` (0–100). `rk verify` drops a finding below 50.

- `BLOCKER`: data is lost or leaks, or the service stops.
- `CRITICAL`: what the change is for does not work.
- `HIGH`: in normal use, somebody gets a wrong result or an error.
- `MEDIUM`: this happens only in a rare case, somebody waits too long, a test cannot find the error that it is for, or the code does something else than a document says, also when another document agrees with the code.
- `LOW`: nobody gets a wrong result, for example style, a missing test or a text.

`data_sources` is required: without it `rk verify` prints a warning. `[]` says that the change reads and writes nothing.

The rows have exactly these fields. Write a `note` only for what the other fields do not say.

```json
{
  "schema": "review-kit.lens.v1",
  "lens": "biz",
  "findings": [],
  "spec_coverage": [
    {"req_id": "REQ-02", "status": "DRIFT", "code_evidence": "src/report/monthly.ts:31", "test_evidence": "monthly.test.ts: counts all orders", "finding_ids": ["B-01"], "note": ""}
  ],
  "business_truth_table": [
    {"case": "An order changes after the end of the month", "rule": "Closed months", "condition": "changed_at > month_end", "expected": "The report does not change.", "actual": "The report counts the new amount.", "code_evidence": "src/report/monthly.ts:31", "source_ref": "confluence:900#L24", "status": "DRIFT", "finding_ids": ["B-01"]}
  ],
  "field_mapping_checks": [
    {"field": "Total", "db_target": "order_snapshots.total_cents", "expected": "Whole cents, required", "actual": "Reads `orders.total`, a decimal", "code_evidence": "src/report/monthly.ts:35", "source_ref": "confluence:900#R7", "status": "DRIFT", "finding_ids": ["B-01"], "note": ""}
  ],
  "data_sources": [
    {"source": "orders", "access": "read", "code_evidence": "src/report/monthly.ts:31", "spec_expected": "The report counts the rows of `order_snapshots`.", "source_ref": "confluence:900#L22", "status": "DRIFT", "finding_ids": ["B-01"], "note": "`orders` also has orders that were changed after the end of the month."},
    {"source": "report_runs", "access": "write", "code_evidence": "src/report/monthly.ts:58", "spec_expected": "", "source_ref": "", "status": "UNVERIFIABLE", "finding_ids": [], "note": "The spec does not say where a run is stored."}
  ],
  "not_about_this_change": [
    {"why": "They describe the order list. This change is the monthly report.", "requirements": ["REQ-04", "REQ-05"], "documents": ["Order list (901)"]}
  ]
}
```
