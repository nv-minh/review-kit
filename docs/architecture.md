# Architecture Deep Dive

Review Kit v3 separates **portable review infrastructure** from **language/framework conventions** and **project-specific domain rules**, so teams maintain one engine and reuse it across any number of repositories without forking.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="diagrams/architecture-overview-dark.png">
    <img src="diagrams/architecture-overview-light.png" alt="All projects use one copy of Review Kit: skills for the AI, the engine and 9 rule packs. It reads a pull request and its spec, and returns a review page, a draft review and a CI report. A project adds only its own rules." width="700">
  </picture>
</p>

## 1. Three-Layer Separation

| Layer | Location | Owned By | Examples |
|---|---|---|---|
| **Core Engine** | `core/` | Review Kit (shared) | Diff slicing (`L0`–`L8`), 4-hop discovery, spec compiler, `llm-pack`, 5-gate firewall, Dual Scorecards, Review Cockpit, Pending Draft actions |
| **Pluggable Packs** | `packs/stacks/`, `packs/trackers/` | Review Kit (reusable across projects) | `universal`, `security`, `sql`, `go`, `ts_react`, `python`, `infra`, `proto_grpc`, `graphql` · `github_issues` (Atlassian, Figma and local documents are read by `core/context_investigator.py` and `core/spec_ingest.py`) |
| **Project Profile** | `<repo>/.review-kit/` or `~/.config/review-kit/profiles/<id>/` | Project / Team | Repo list & `stack_order`, SSOT doc pointers, Confluence/Figma registries, declarative `custom_rules[]`, structural `probes.py` |

## 2. Four-Stage Review Pipeline

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="diagrams/review-pipeline-dark.png">
    <img src="diagrams/review-pipeline-light.png" alt="Who does what in the stages 0 to 4: rk prepares two short files without AI, up to 6 AI reviewers and a judge work with them, rk checks the findings with 5 gates, and you decide what goes into the draft review." width="700">
  </picture>
</p>

### Stage 0 — Zero-Token Deterministic Preparation (`0` LLM tokens)
1. **`rk slice` (`core/diff_slicer.py`):** Fetches PR metadata, commits, comments, reviews, linked issues, and non-generated diffs concurrently (`ThreadPoolExecutor`). Asks again, in smaller pages, for files that GitHub's file list names without their lines, and falls back to the full diff. Keeps generated code (`L8`) away from the lenses, classifies every file into semantic risk layers `L0`–`L8`, stores each unified patch once (lazy hunk parsing), builds the Guided Reading Tour, and extracts PR/issue/screen/symbol signals from everything that people wrote about the PR.
2. **`rk investigate` (`core/context_investigator.py`):** Runs bounded multi-hop discovery:
   - **Links** are followed wherever they stand, also in designs, in the files of `--doc` and in the new lines of the code. The documents of the change itself are read first, then those around it, and each round looks at the links of the one before.
   - **Hop 1a:** Hydrates linked GitHub Issues (`#123`, `Fixes #123`, issue URLs, the sidebar) via `packs/trackers/github_issues.py`. The issue that the PR closes is its spec; one that it only mentions is background.
   - **Hop 1b:** Hydrates Jira ticket + Parent Epic + sub-tasks and linked tickets, with their comments, when Atlassian is enabled or linked.
   - **Hop 2–3:** Concurrent Confluence CQL / Rovo search and child tree expansion with relevance scoring and link chasing. Pages come with their comments.
   - **Hop 4:** Multi-transport Figma discovery (budgeted MCP call plans reserving `get_design_context` for top-2 primary nodes, REST API fallback, or what an agent has saved before).
   - **Without `twg` or a Figma token,** it lists what an agent has to ask its MCP. The answers are read in whatever form they were saved (`core/tool_answers.py`).
3. **`rk spec` (`core/spec_ingest.py`):** Turns every document into text (`core/document_text.py`) and normalizes its requirements into `review-kit.spec.v1` with noise filtering, fenced-code safety, and requirement caps:
   - **One ledger:** a document that was found is either read, or listed with the reason why not. What a document lacks, such as a picture, stands next to it. All addresses of a document count as one (`core/doc_links.py`).
   - **Places:** the ticket of the PR is kept whole. Everything else is compared with the change: words of its title, paths and functions, and names of its new code. What is closest gets a place, wherever it comes from, and the contract says how many requirements were left out.
   - **Names:** data files and tables that a document names and no new line of the diff has, each with its sentence, also from plain text and from the part that was cut.
4. **`rk probe` & `rk quality` (`core/probe_runner.py`):** Auto-activates matching Stack Packs, evaluates profile declarative JSON rules, executes optional `probes.py` structural hooks, runs batched cross-repo `git -C ... grep` consumer tracing (and names the repos that have no clone to search), and builds the 4-axis Impact Vector.
5. **`rk pack` (`core/context_pack.py`):** Compiles all Stage 0 outputs into one compact, token-budgeted `review-kit.llm-pack.v1` with the diffs of `L0–L6` and of the documents, settings and templates of the change (a file with a HIGH+ finding gets its lines first, and a long file shows the code around its findings), `L7` test function & `@AC-*` index only, language-gated `recommended_ssot_docs[]`, and adaptive `routing`. `clones[]` says where the code of each repository is on this machine and which commit is the change, so that no lens looks for it or reads another branch. Next to each list that is cut stands how much is left out, because a list that just ends looks complete. The documents go into files of their own (`core/spec_pack.py`), because only two lenses need them: `spec-pack.json` has the requirements and the passages closest to the change, and `spec-texts/` has each document as a whole for a search.

`tests/test_nothing_is_lost.py` puts one word into every part of every kind of document, and runs this stage with each limit at its smallest value. A word has to reach the lenses, or the document that lost it has to be named.

### Stage 1 & 2 — Adaptive Clean-Context Lenses
Lenses read `$RUN/llm-pack.json` and the language-matched SSOT docs. Only `rk-biz` and `rk-brief`, which compare the change with the documents, also read `$RUN/spec-pack.json`:
- **`quick` tier** (`prod_loc < 150`, single repo, no `L0`/`L2`/spec/probe triggers): minimal `rk-brief` (peer) + light `rk-audit`.
- **`standard` tier** (`150 <= prod_loc < 800` or spec present): parallel `rk-brief` *(absorbs tour polish)*, isolated `rk-biz` *(skipped on `NO_SPEC`)*, combined language-gated `rk-audit+quality`, conditional `rk-impact`.
- **`deep` tier** (`prod_loc >= 800`, multi-repo/PR, or `L0`/`L2`/critical probe hits): full separation across all 5 lenses.

What an agent reads stays in its context, and each later step pays for it again. A file that five agents read in 20 steps each costs a hundred times its size, most of it at the lower price of a cache. So each reader gets only what it needs:
- **`rk find` (`core/find_in_documents.py`)** looks up a name of the code in all documents, however it is written, and shows the closest lines with their places. Nobody has to open the contract or a whole document for one detail.
- **`rk-biz` writes rows only for what is about the change.** It names all other requirements and documents once, in `not_about_this_change[]`, with the reason. The page shows them apart. What the ticket asks stays open in any case, and one row counts the fields that no result names (`core/spec_answers.py`).
- **`agents/rk-lens.md`** is an agent for Claude Code that starts with only the tools of a lens. A general agent starts with the descriptions of all tools and skills on the machine, and with the instructions of the project.

Two answers are required, whatever else a lens finds. `rk verify` warns when one is missing:
- **`rk-biz` → `data_sources[]`:** does the change read and write the files, tables and APIs that the spec names for this step?
- **`rk-audit` → `input_limits[]`:** does the largest input finish before the time limit? When nobody states one of the two numbers, `rk verify` writes the question for the author.

### Stage 3 — Adversarial Verification Firewall & Dual Scorecards
1. **`rk-judge`:** Runs in a fresh, isolated context on qualifying `HIGH+` (standard) or `MEDIUM+` (deep) candidates, issuing `KEEP`, `DROP`, or `DOWNGRADE` verdicts backed by exact code/spec proof. `rk candidates` (`core/judge_candidates.py`) writes these findings into one list, with one line for each other finding, so that the Judge can also say which of them are one defect.
2. **`rk verify` (`core/findings_verifier.py`):** Enforces 5 deterministic gates:
   - **Gate 1 — Diff & Line Grounding:** Drops hallucinated file paths; downgrades lines outside the diff.
   - **Gate 2 — Generated & Linter Exclusion:** Suppresses `L8` and formatter-owned nitpicks (`gofmt`, `Prettier`, etc.).
   - **Gate 3 — Historical Dismissal Suppression:** Auto-suppresses repeated dismissed fingerprints while strictly protecting `BLOCKER`, `SECURITY`, `BIZ`, and profile-protected rule prefixes.
   - **Gate 4 — Judge Integration & Root-Cause Deduplication:** Merges Judge verdicts and deduplicates overlapping findings within a 5-line sliding window while preserving distinct `BIZ` requirements. Two lenses that report one problem each give it a rule name of their own: their findings become one card when one title says all that the other says, with the same names and numbers. Findings about security or business are never merged by their titles, and in doubt both stay. The next round compares everything on a card by itself with the new findings. The Judge cannot remove findings of tools. When it disproves one of a `custom_rules[]` rule or of a project probe with a reason, the finding stays visible and in `--fail-on`, but no longer counts in the scores and the verdict.
   - **Gate 5 — Dual Scorecards & Verdict:** Independently grades **Code Quality (`A`–`F`)** and **Business Accuracy (`A`–`F`, `NO_SPEC`, or `PENDING_AUDIT`)**, plus baseline-or-merged `ticket_brief`.
3. **Sources (`core/source_refs.py`):** `rk verify` looks up where the steps and rules of `rk-brief` come from: in the spec, in the lines of the diff, and among the pull requests. A source that does not exist is a warning for the agent. A row without a source is marked as a guess, and a rule that only the code has as unconfirmed. `rk-impact` also reads code outside the diff. There, `rk verify` finds only a row without a source and an id that the spec does not have. See [schemas/contracts.md](../schemas/contracts.md#what-an-ai-says-about-the-change-and-where-it-comes-from).

### Stage 4 — Interactive Cockpit & Safe Draft Actions
1. **`rk render` (`core/render_board.py`):** Fail-closed schema validation, magic-byte & path-root verified Figma thumbnail inlining, and XSS URL/data-URI guards. The page (`assets/cockpit-template.html`) has no dependency, no build step and no network access. It draws only what is open: the list, the diff of one file, and one finding, requirement or file.
2. **`rk action` (`core/review_action.py`):** Processes reviewer decisions (`comment`, `question`, `fix`, `followup`, `dismiss`) into local handoff artifacts, idempotent Tricorder rule health metrics (`metrics.json`), and **strictly Pending/Draft** GitHub PR reviews (never sets `event`, with an HTTP 422 guard routing out-of-diff comments to the review top-level body).

## 3. Token Economy & Performance

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="diagrams/token-economy-dark.png">
    <img src="diagrams/token-economy-light.png" alt="The raw diff and specs of two pull requests, about 1.32M and 416k tokens, are longer than a context window of 200k tokens. llm-pack.json takes 45.6k and 36.1k tokens, because it leaves out generated code and shortens tests. What the specs say has a file of its own, for two of the reviewers." width="700">
  </picture>
</p>

## 4. Data Contracts

All JSON schemas are versioned under `review-kit.*.v1` with backward-compatible aliases for `mint-*.v1`. See [schemas/contracts.md](../schemas/contracts.md).
