# Review Kit v3 Data Contracts

All artifacts emitted by Review Kit v3 use neutral `review-kit.*.v1` schemas.
Validators in `core/rk_common.py` also accept legacy `mint-*.v1` schema names
for full backward compatibility.

| Schema (`v3 canonical`) | Legacy Alias | Producer | Purpose |
|---|---|---|---|
| `review-kit.profile.v1` | `mint-review-rules.v1` | `profiles/*/profile.json`, `rk init`, `rk-onboard` | Project `topology.edges[]`, `coding_conventions[]`, 4-mode `custom_rules[]`, repos, stacks, trackers, SSOT |
| `review-kit.onboard-pack.v1` | *(new in v3.1)* | `rk init --scan-pack` | Zero-token workspace manifests, depth-2 tree, `style_signals` (linters + exemplars) & deterministic candidate edges |
| `review-kit.prepare.v1` | *(new in v3.2)* | `rk prepare` | One-shot concurrent Stage 0 receipt (artifacts, timings, routing, pending MCP handoffs, optional CI gate) |
| `review-kit.delta.v1` | *(new in v3.2)* | `rk slice --since-run` / `--auto-since` | Round 2+ incremental delta context (`prev_sha..curr_sha`, `delta_files`, `prior_open_findings`) |
| `review-kit.slice.v1` | `mint-diff-slice.v1` | `rk slice` | Compact unified patches (`L0`–`L8`), Reading Tour, everything that people wrote about the PR, PR/issue/screen signals, optional `delta_context` |
| `review-kit.investigation.v1` | `mint-context-investigation.v1` | `rk investigate` | Multi-hop GitHub Issues, Jira, Confluence, Drive, Figma discovery + MCP plans |
| `review-kit.spec.v1` | `mint-spec-contract.v1` | `rk spec` | Texts of the documents, documents that nobody read, normalized requirements (`REQ-*`), business rules, field mappings, UI states, data files and tables that only the documents name, limits in sentences |
| `review-kit.impact-probe.v1` | `mint-impact-probe.v1` | `rk probe` | Zero-token universal + security + stack + project probes, Impact Vector, Architecture Flow, uses in other repositories (`cross_repo_consumers`) and the repositories that nobody searched for them (`consumers_not_searched`) |
| `review-kit.security.v1` | *(new in v3.4)* | `rk security` | Diff-scoped OSV.dev SCA findings, optional external SAST/Secrets/IaC scanner hits, normalized SARIF 2.1.0 ingestion & `scanner_status[]` |
| `review-kit.lens.v1` | `mint-lens-output.v1` | `rk quality`, `rk-*` LLM lenses (`rk-sec`, ...) | Specialist findings (optional `cwe`, `owasp`, `scanner`, `exploit_scenario`, `corroborated_by`), RTM coverage, truth table, data sources, largest inputs, kinds of data, safety facts, rollout, tour patches |
| `review-kit.llm-pack.v1` | `mint-llm-pack.v1` | `rk pack` | Token-budgeted LLM context pack that every lens reads (`prod_diffs`, `test_index`, `routing`, `security_surface`, `clones`, `spec` with the limits that the documents state, `recommended_ssot_docs`) |
| `review-kit.spec-pack.v1` | *(new in v3.7)* | `rk pack` | What the documents say, for the lenses that compare the change with them: requirements, the passages closest to the change, and a list of all documents |
| `review-kit.candidates.v1` | *(new in v3.7)* | `rk candidates` | What `rk-judge` checks: `candidates[]`, each with the `finding_id` that its verdict uses, and `others[]`, one line for each less severe finding |
| `review-kit.brief.v1` | `mint-ticket-brief.v1` | `rk-brief`, `rk verify` | Zero-context Ticket Onboarding Brief (Biz + Tech + Intent vs Diff + Questions) |
| `review-kit.judge.v1` | `mint-judge-verdicts.v1` | `rk-judge` | Adversarial `KEEP` / `DROP` / `DOWNGRADE` verdicts per finding ID (`lens`-scoped; `new_severity`; cannot drop or re-grade tool-origin or protected findings; a disproved finding of a `custom_rules[]` rule stays, but does not count) |
| `review-kit.board.v1` | `mint-review-board.v1` | `rk verify` | Verified Dual-Scorecard Review Cockpit payload (`project_brand`, findings, RTM, tour) |
| `review-kit.triage.v1` | `mint-triage-board.v1` | `rk triage` | Ranked PR stack DAG (`stack_order`, edges, conflicts, LOC breakdown) |
| `review-kit.decisions.v1` | `mint-review-decisions.v1` | Cockpit HTML | Submitted reviewer actions (`comment`, `question`, `fix`, `followup`, `dismiss`) |
| `review-kit.rule-metrics.v1` | `mint-rule-metrics.v1` | `rk action` | Idempotent per-rule dismiss-rate health telemetry (Tricorder pattern) |
| `review-kit.audit-event.v1` | *(new in v3.3)* | `rk prepare`, `verify`, `action`, `audit note` | Privacy-safe append-only monthly ledger event (`audit/events-YYYY-MM.jsonl`) |
| `review-kit.audit-report.v1` | *(new in v3.3)* | `rk audit summary` | Monthly retrospective KPIs, MoM deltas, rule precision leaderboard, hotspots & action plan |

## A complete lens file

`rk verify --lens` refuses a file with an empty `id`, `severity`, `pass_name`, `evidence_tier`, `repo`, `file`, `title`, `why` or `action`.
The other fields of a finding are optional.
`repo`, `file` and `line` name the place as the slice does; `line` is a line of the new file inside the diff.

```json
{
  "schema": "review-kit.lens.v1",
  "lens": "audit",
  "findings": [
    {
      "id": "A-01",
      "severity": "HIGH",
      "category": "CORRECTNESS",
      "pass_name": "Correctness",
      "rule_id": "AUDIT-REFUND-LIMIT",
      "evidence_tier": "T3",
      "confidence": 85,
      "repo": "orders",
      "file": "internal/order/refund.go",
      "line": 4,
      "title": "A refund can be higher than the order",
      "why": "`amount` comes from the request and is passed on without a comparison with `o.Total`.",
      "action": "Refuse an amount above `o.Total` before the call of `pay.Refund`.",
      "comment_kind": "blocking",
      "draft_comment": "Could we compare `amount` with `o.Total` here? At the moment a refund can be higher than the order."
    }
  ],
  "input_limits": [
    {
      "entry_point": "POST /orders/{id}/refunds",
      "work": "It writes one row for each line of the order.",
      "code_evidence": "internal/order/refund.go:4",
      "largest_input": "200 lines in an order (AC3)",
      "time_limit": "",
      "status": "UNVERIFIABLE",
      "finding_ids": [],
      "note": "No document says after how long the request is stopped."
    }
  ]
}
```

- `severity` is `BLOCKER`, `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`; `category` is `BIZ`, `CORRECTNESS`, `SECURITY`, `IMPACT`, `QUALITY` or `TEST`.
- `evidence_tier` goes from `T1` (only claimed) to `T5` (a test or command that ran shows it). `T3` means that the code in the diff shows it, and `T4` that a rule found it.
- `confidence` is a number from 0 to 100, and `comment_kind` is `blocking`, `question`, `suggestion` or `nit`.

## The two answers that every review needs

| List | Lens | One row for each | Fields |
|---|---|---|---|
| `data_sources[]` | `rk-biz` | file, table, bucket, queue or external API that the changed code reads or writes | `source`, `access`, `code_evidence`, `spec_expected`, `source_ref`, `status`, `finding_ids`, `note` |
| `input_limits[]` | `rk-audit` | entry point whose work grows with its input | `entry_point`, `work`, `code_evidence`, `largest_input`, `time_limit`, `status`, `finding_ids`, `note` |

- `rk verify` prints a warning when the lens ran and its list is missing. An empty list is an answer: there is nothing to compare.
- `status` is `MATCH`, `DRIFT` or `UNVERIFIABLE`. In `data_sources`, `DRIFT` says that the spec names another source for this step. In `input_limits`, it says that the largest input does not finish in time.
- `access` is `read`, `write` or both. A row with another `access`, such as `not read`, does not say that the change uses the source.
- A `note` is for the reviewer. The author does not read it, so it answers no question: `rk verify` still asks the author about the other source of a `DRIFT`, and about a file that only the documents name. This question is `HIGH` and comes first. It does not ask when the author reads that name in a finding of at least `HIGH`. A question of `rk-brief` with that name becomes the first one.
- A `DRIFT` can also mean that the spec names the same source and another way to use it, such as a filter. Then the question is `MEDIUM`, and there is none when the row has a finding on the board. Rows with the same finding share one question.
- On the board, `dropped_finding_ids` of a row names its findings that are not there.
- A `DRIFT` in `data_sources` costs 10 points of the business score. The severity of the finding decides about the verdict. Without a finding, the row is still an open point: the verdict is `APPROVE_WITH_NOTES`.
- When the judge drops all findings of a `DRIFT` row in `input_limits`, `rk verify` changes its status to `DISPROVED` and writes the note of the judge as `reason`.
- `largest_input` and `time_limit` are empty when no document and no line of code states the number. `rk verify` then adds a question for the author to `ticket_brief.reviewer_questions[]`. Entry points that lack the same number share one question.

## The other tables of `rk-biz`

The board has its own names for the fields of these two tables. `rk verify` also accepts the short names and changes them.

| Table | On the board | Short names |
|---|---|---|
| `business_truth_table[]` | `case_label`, `rule_name`, `input_condition`, `spec_expected`, `code_actual`, `evidence` | `case`, `scenario` or `boundary`; `rule`, `condition`, `expected`, `actual`, `code_evidence` |
| `field_mapping_checks[]` | `screen_item`, `db_target`, `required_spec`, `code_mapping`, `evidence` | `field`, `expected`, `actual`, `code_evidence` |

A row of `spec_coverage[]` needs only a `req_id`, the `id` of the requirement in the spec: `rk verify` adds its words (`requirement`) and its place (`source_ref`).

- `REQ-2`, `req 02` and `PAY-7 REQ-02 (rows)` mean `REQ-02`. When the spec has both `REQ-2` and `REQ-02`, only the exact one counts. One row can have several (`REQ-02, REQ-03`) or a range (`REQ-02–REQ-05`).
- A row with another id answers no requirement. When some have no answer, `rk verify` prints a warning with both.
- The `status` in all five tables is one of `MATCH`, `DRIFT`, `MISSING`, `PARTIAL`, `SCOPE_CREEP`, `UNTESTED`, `UNVERIFIABLE` and `OUT_OF_SCOPE`. Any other one, or none, becomes `UNVERIFIABLE`, with a warning.

A document often describes more than one screen or operation. `rk-biz` writes a row for each requirement that is about the change, and names the others in one list:

```json
{
  "not_about_this_change": [
    {"why": "They describe the order list. This change is the refund dialog.", "requirements": ["REQ-04", "REQ-05"], "documents": ["Order list (900)"]}
  ]
}
```

- `rk verify` adds a row with the status `OUT_OF_SCOPE` for each of these requirements, with the reason as its `note`. They are not part of the business score, and no open point.
- What a ticket of the change asks cannot be set aside. Such a requirement stays `UNVERIFIABLE`, with the reason, also when the lens writes the row itself. When the lens sets the whole ticket aside, the verdict is `APPROVE_WITH_NOTES` at most.
- The same holds when nothing at all was compared with the documents, because `rk-biz` did not run, answered nothing about them, or set all of them aside. Only documents in the background may all be about something else: then the review has no spec (`NO_SPEC`).
- Only the whole name of a document sets it aside. `Refund (900), section Mails` is a part of one: its fields are still counted.
- A requirement that is in no row and in no list becomes `UNVERIFIABLE`: nobody checked it.
- Fields are only counted. When no result compares some fields of the documents, the last row of `field_mapping_checks[]` says how many, and names 25 of them, the closest to the change first. A row compares the fields that it names by id, by column (`refunds.total`), by their lines (`confluence:900#L7-L9`), or by a name that only one column has.
- A document with `compare: true` in `spec-pack.json` needs an answer too. `rk verify` prints a warning when no row names it and this list does not either. Its address (`confluence:900`), its link, `(900)` and the id of a requirement in it name a document anywhere, and `figma:Shop:1:2` names each design that has this layer. Its title does so only in `documents` and at the beginning of a `source_ref`. A name that two documents have names none of them.

## How the business score is made

- It starts with the requirements about the change: `MATCH` counts 1, `UNTESTED` 0.7, `PARTIAL` 0.5, the others 0. `UNVERIFIABLE` and `SCOPE_CREEP` are left out.
- Each defect lowers it once. A finding and the rows that name it in `finding_ids` are one defect, which costs as much as the worst of them: 22 for a requirement that is `MISSING`, 18 for `DRIFT`, 8 for `SCOPE_CREEP`, 10 for a row of another table, and for the finding half of what its severity costs in the code. Rows that name the same finding are one defect also when that finding was dropped. A row without a finding is a defect of its own.
- A severity costs what the judge says, also when it may not change it. The best grade that a severe finding leaves does not change: C with a `CRITICAL` one, and D with a `BLOCKER`.
- A spec without a requirement, such as a ticket in prose, gets a score from the rows of the other tables that name a place in it. Otherwise it waits for the comparison (`PENDING_AUDIT`).

## What the spec contract says about its documents

Every document that was found is in exactly one of two lists: `sources[]` when somebody read it, or `unavailable_sources[]`.

| Field of `review-kit.spec.v1` | Meaning |
|---|---|
| `documents[]` | The text of a document that was read, without credentials: `source` (its place in `sources[]`), `title`, `src`, `from`, `text`, `parts` |
| `documents[].text[]` | One line of the document after its place: `L12` is line 12, `R5` is row 5 of a CSV file, `Order list!R5` is that of a sheet, and `1:2` is a layer of a design. `src` and the place together are a source that a finding can name, and each `source_ref` of the contract is made of them. Two files with one name have their folders in `src` (`md:admin/spec.md#`). The designs in one file of Figma share it, and have different layers. The first 400,000 characters of a document are here. |
| `documents[].parts[]` | Where the text can be cut: `first` and `count` are lines of `text`, `above` are the headings that belong to them, and the part with `rank` 1 goes last. A part of a document in the background without a word of the change has no `rank`. |
| `documents[].names` | The names of the new code that the document has, and how often each one is in it. The rarest come first. |
| `sources[].missing[]` | What nobody could read of a document that was read, such as a picture, an attachment, or comments |
| `unavailable_sources[]` | What was found and not read: `type`, `ref`, `reason`, `title`, `from`. A search that failed or was cut is a row too (`type: "search"`), and so is an address that the kit does not know (`type: "web"`), another pull request (`type: "github_pr"`), and a file that a document links by its place (`type: "file"`). |
| `requirements[].rank` | The order in which requirements stay when there are too many. `1` goes last. `business_rules[]`, `field_mappings[]` and `ui_states[]` have a `rank` too when they share a word with the change. |
| `requirements[].source` | The place of its document in `sources[]`. The first one is `0`. When several documents state it in the same words, this is the closest to the change: the ticket, then the other documents of the pull request, then those around it. |
| `requirements[].also_in[]` | The others of these documents, each with its `source` and `source_ref` |
| `sources[].ticket` | The key of the ticket that this file has, when nobody read the ticket itself. The name of the file or its first line begins with the key. |
| `sources[].url` | The link of the document |
| `sources[].requirements_kept`, `requirements_stated` | How many requirements of the document stayed, and how many it states. They are there only when some were left out. |
| `names_not_in_diff[]` | A data file or a table that a document names and no new line of the diff has: `name`, `kind` (`file` or `table`), the sentence as `text`, `source_ref`, `from`. Of several sentences, one in a document of the pull request comes first, and then one in a page with `names_the_code`. After that, a sentence comes before code and diagrams, and then the one that is closest to the change. `more[]` has up to two others. |
| `limits_in_prose[]` | A sentence with a size, a number or a time, such as "up to 2 GB": `text`, `source_ref`, `from`. Sizes, short times, large numbers and all others take turns, of each kind the closest to the change first, and at most 120 stay. How long people work on the ticket, such as "ETA: 10h", comes last: it is no limit of the code. |
| `from` in all these lists | `background` when the document is not one of the pull request itself, such as an epic or a page that a search found. It may be old or about something else. A document with `names_the_code` in the background counts nevertheless. |

A document in the background counts when it has at least three names of the new code, such as `order_id` or `loadOrder`. Columns that every table has, such as `created_at`, are none of them. In other documents, only the sentences count that have a word of the title, or of the path or the function that the change is in. A word that says nothing, such as "all", `service` or the name of the product, is not enough. A document of the pull request counts double when `rk` compares how close two texts are to the change.

## Where a lens finds the code around the change

`clones[]` in `llm-pack.json` has a row for each repository of the review and of the profile that is on this machine: `repo` and `path`, and `pr` for the repositories of the change. The files in a clone can be those of another branch, so a row of the change also has one of these:

- `commit` is the head of the pull request, or the end of the `--git-range`. `git show <commit>:<file>` reads it.
- `commit_not_here` is that commit when the clone does not have it. `rk` does not fetch it, because it only reads in your repositories. `rk prepare` prints the command.

There is neither for `--staged` and for a range without an end, because that change is no commit. A lens then reads the files in the folder.

In another repository, `commit` is the version that the change is built with: the commit or the tag in the `go.mod` that most of the changed files belong to. The profile must have the `github` name of that repository. Without such a version, `commit` is the default branch, as it was when the pull request was last updated. When the clone does not have the version, `commit` is the default branch too, and `commit_not_here` is the version, such as `v1.4.0`. `rk prepare` prints the command that gets it.

## What the lenses get of the documents

`rk pack` writes three things into the folder of the run:

- `llm-pack.json`, for every lens. It has no text of the documents. `spec.limits_in_prose` has the first 12 sentences with a limit, `spec.pack` and `spec.texts` are the names of the other two.
- `spec-pack.json`, for the lenses that compare the change with the documents (`rk-biz` and `rk-brief`):
  - `requirements[]`: all requirements of the contract, each with its `criteria` when the contract has some.
  - `business_rules[]`, `field_mappings[]`, `ui_states[]`, `names_not_in_diff[]`: at most 25, 25, 20 and 12 rows. Of a longer list, only those with a `rank` are here. `omitted` counts the others. A rule that is also a requirement (`same_as` in the contract) is only in `requirements`.
  - `documents[]`: every document that was read, the one that says the most about the change first, with its `file`, its number of `lines`, `compare: true` when it is of the change itself or names its new code, and the `names` of the new code that it has. `text` has the parts that are closest to the change, up to 24,000 characters of all documents together (`max_document_chars` in the profile). `... (+12 lines)` stands for lines that are left out, and `lines_left_out` counts them. `sections` lists the headings or the sheets of a document of the pull request that is not here as a whole.
  - `unavailable_sources[]`: the first 30 documents that nobody read, by reason. `unavailable_count` counts all of them.
- `spec-texts/`: each document as a whole, one file for each. The second line says how to cite it, and every other line begins with its place.

`rk find <run> <name>` searches all documents for a name of the code, and shows the lines that are closest to the change, each with its place. Every lens can use it. For a place it shows what stands there. `core/document_places.py` reads how a text points at a document: by its address, its link, its title, `(900)` or the name of a file, each with lines, sheets, cells or layers behind it, and several with a comma. What can mean two documents means none.

Without `--out`, `rk pack` prints all in one, with the spec pack under `spec`.

On the board, `spec_sources[]` has both lists. A document that was read has `not_named: true` when no result of `rk-biz` names it, and the reason in `not_about` when the lens sets it aside. A review in which a document of the pull request itself was not read is `APPROVE_WITH_NOTES` at most.

## What `rk investigate` asks an agent

Each entry of `mcp_handoff_queries[]` in `investigation.json` is one call of an MCP that `rk` cannot do itself.

| Field | Meaning |
|---|---|
| `tool`, `arguments` | The call. `capability` is `atlassian` or `figma`. |
| `older_server` | The same call for an Atlassian server of before 2026: `tool`, `arguments` |
| `save_as` | The file for the answer. `rk` reads the answer as the tool gave it: JSON, Markdown, the code of a design, or the outline of one. |
| `asked_before` | This file exists already, and what it says does not help. `unavailable_sources[]` has the reason. |
| `hop`, `reason` | Why the document is needed |

## What the slice says about each pull request

| Field of `prs[]` | Meaning |
|---|---|
| `body`, `comments[]` | The description and the comments |
| `review_comments[]`, `commit_messages[]`, `linked_issues[]` | Remarks next to the code, the text of the commits, and the issues linked in the sidebar. `rk` looks for tickets and links in them. |
| `comments_left_out` | How many comments are by people without access to the repository. Nobody uses these. |
| `not_read` | Which of these texts GitHub did not return, and why |

`given` in the slice has the files of `--doc`, the folder of `--workspace` and that of `--repo-path`, so that each later command still knows them.

## A finding that the judge disproved

A finding of a `custom_rules[]` rule or of a file in `custom_probes[]` has `custom_rule: true`, unless it seems to be about security or business. The `category` of a rule in `custom_rules[]` decides that, unless the rule has a `cwe` or `owasp`. A probe can set `custom_rule` itself. When the judge answers `DROP` with a `challenge_note`, `rk verify` writes `disproved: true` on it.
Such a finding stays in `findings[]`, last in the list, with the note. It does not count in `scorecards`, in `verdict`, and by severity and category in `summary`; `summary.disproved_count` says how many there are. `--fail-on` still sees it.
This is not possible for a `BLOCKER`, a finding about security or business, or a rule with a protected prefix.

## One card for several findings

Findings about one problem share one entry of `findings[]`. Its `merged_from[]` holds the others, each with all its fields. In the next round, `rk verify` compares each of them by itself with the new findings. What was merged is not taken for fixed when only the other finding is gone.

`also_in[]` names the other lines of the problem, such as `src/limits.py:43`, first those in the file of the card. `rk verify` makes it from `merged_from[]`. The page, the exports, the comment for the author and `fix-handoff.md` name each of them, and the reading tour each file. In the next round each line is fixed by itself: `prior_open_findings[]` has an entry for each of them, with an id such as `A-01@src/limits.py:43` for the others. `resolved_findings[]` does not list a line that is at most five lines away from one of the same card that is as severe and still open.

Two lenses give one problem two rule names. Their findings share a card when they are at most five lines apart in one file, and one title says all that the other says, with the same names and numbers. In doubt both stay, and a finding about security or business is never merged by its title.

Only the judge can tell that two findings with other words, or in two files, are one defect. Its verdict on the one has `duplicate_of`, the name of the other as `<lens>:<id>`:

- They become one card with the worst severity of them. The headline, the counts and each score count the card once. A defect that `rk-biz` and another lens report lowers both scores.
- A `DROP` or a low `confidence` with `duplicate_of` disproves nothing: the finding shares the fate of the one that it names, and of the last one in a row of duplicates. The order of the verdicts does not matter.
- Two reports of one defect confirm each other. Its `confidence` is that of the surer one, so none of them is dropped for its own low `confidence`.
- When no finding has the name in `duplicate_of`, the finding stays and `rk verify` prints a warning. `none`, `N/A` or `-` name nothing.
- A protected finding stays the card itself. Two protected ones, or two of a scanner, share a card only when they are in one file, and `rk verify` prints a warning when it does not follow the judge.
- Findings of two pull requests keep a card each, because each author gets a comment.

The judge cannot lower the severity of a protected finding or one of a scanner. The severity that it suggests is in `judge_severity`, and the page shows it next to the other one. The scores count the suggested one, and the verdict the other one.

`low_omitted_count` counts the `LOW` findings over the limit, and `low_omitted[]` names up to 20 of them: `title`, `repo`, `file`, `line`.

## What an AI says about the change, and where it comes from

`rk-brief` writes steps and rules into `ticket-brief.json`. `rk-impact` writes facts, kinds of data and the steps of the release into `lens-impact.json`.
Each skill has an example. A plain text instead of a row still works: it becomes the `action`, `rule`, `step` or `fact`. Only `variant_matrix` has to be a list of objects.

| Row | Place | Fields |
|---|---|---|
| A step of the flow | `biz_summary.user_flow[]` | `actor`, `action`, `response`, `change`, `before`, `source_ref` |
| A rule | `biz_summary.key_business_rules[]` | `rule`, `source_ref` |
| A step of the data | `tech_summary.data_flow[]` | `step`, `detail`, `change`, `before`, `source_ref` |
| A kind of data | `variant_matrix[]` | `variant`, `scope`, `status`, `check`, `source_ref` |
| A step of the release | `rollout[]` | `step`, `why`, `undo`, `one_way`, `source_ref` |
| A reason why nothing else breaks | `safety_facts[]` | `fact`, `tier`, `proof` |

- `change` is `new`, `changed`, `removed` or `same`, compared with the code before. `rk verify` prints a warning for another word. `before` says how it was.
- `status` is `pass`, `impacted` or `verify`. `one_way` is `true` when the step cannot be undone without losing data. Every text but a plain no counts as `true`.

A `source_ref` is one of these, or several with a comma between them:

- the id of something in the spec: `AC2`
- a line that the diff shows: `src/cart/cart.service.ts:42`. `src/cart/cart.service.ts:-42` is line 42 of the old file, for code that is gone. In a review of several pull requests, the id of the pull request comes first: `shop-api#31:src/cart/cart.service.ts:42`.
- the id of a pull request, for what only its description says: `shop-api#31`
- in `lens-impact.json` also a place outside the diff: `shop-web/src/api/me.ts:4`. `rk verify` does not look that up.

`rk verify` looks the sources up and writes `doubt` on each row of `review.json` that a person has to check:

| `doubt` | Meaning |
|---|---|
| `not_found` | It names a source that does not exist. `rk verify` prints a warning that says why, so that the agent can correct it. In `lens-impact.json` that can only be an id that the spec does not have. |
| `guess` | It names no source. A safety fact is a guess without a `proof`, or with tier `T1` or `T2`. |
| `not_in_code` | The step is `new`, `changed` or `removed`, and names no line of the diff. |
| `no_spec` | Only the code or the author says this rule; no spec confirms it. |

A row without `doubt` names a source that exists. Whether the source says the same is for the reviewer to read.
