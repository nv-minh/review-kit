# CLI Reference (`rk`)

All commands are invoked through the unified `rk` entry point (`~/.local/bin/rk` or `python3 bin/rk`).

## Command Matrix

| Command | Purpose | Key Flags |
|---|---|---|
| `rk doctor` | Inspect Python runtime, state/profile paths, active profile, rule health telemetry, security scanners & transports | `--profile <name\|path>` |
| `rk profile list\|show\|validate\|metrics\|verify-draft\|apply-draft` | Inspect/validate profiles, view Tricorder rule health metrics, or verify & safely apply/refresh AI onboarding drafts | `--profile`, `--pr`, `--workspace`, `--no-dry-run`, `--json`, `--out`, `--personal`, `--refresh`, `--accept-rules`, `--apply` |
| `rk init [path]` | Auto-scan a local git repo or multi-repo workspace to generate/refresh `profile.json` or emit `onboard-pack.json` (with `style_signals` + exemplars) | `--scan-pack`, `--refresh`, `--personal`, `--id`, `--brand`, `--ui-lang`, `--comment-lang`, `--atlassian-site`, `--dry-run`, `--force`, `--out` |
| `rk prepare` | One-shot concurrent Stage 0 pipeline (`slice` → parallel `investigate`+`probe`+`quality`+`security` → `spec` → `llm-pack`, plus optional zero-token `--ci`) | `--prs` (`--pr`), `--local-diff`, `--git-range`, `--staged`, `--repo-path`, `--since-run`, `--auto-since`, `--doc <path>`, `--no-investigate`, `--offline`, `--sarif`, `--scanners`, `--sca`, `--no-security`, `--out-dir` (`--out`), `--ci`, `--ci-format`, `--fail-on`, `--json` |
| `rk triage` | Scan open PRs across profile or explicit repos, build stack DAG, detect conflicts & prioritize order | `--repos <owner/repo,...>`, `--prs <url...>`, `--author`, `--query`, `--limit`, `--check-conflicts`, `--no-files`, `--no-checks`, `--profile`, `--out` |
| `rk slice` | Slice PR(s), read-only local git range/staged diff, or unified diff into `L0`–`L8`, Guided Reading Tour, and optional Round 2+ Delta context | `--prs <url...>`, `--local-diff <file>`, `--git-range <rev1..rev2>`, `--staged`, `--repo-path`, `--since-run`, `--auto-since`, `--perspective`, `--profile`, `--out` |
| `rk investigate` | Run 4-hop GitHub Issues / Jira / Confluence / Drive / Figma discovery & build budgeted MCP plans | `--slice`, `--cache-dir`, `--site`, `--jira-key`, `--confluence-id`, `--figma-url`, `--no-cache`, `--offline`, `--include-figma-vars`, `--profile`, `--out` |
| `rk spec` | Compile tickets, pages, designs and files into `review-kit.spec.v1`: their texts, their requirements, and what nobody could read | `--slice`, `--investigation`, `--doc <path>`, `--text <str>`, `--discover-external`, `--fetch-atlassian`, `--profile`, `--out` |
| `rk probe <slice.json>` | Run zero-token universal + security + active stack packs + declarative + project impact probes (parallel cross-repo grep; names the repos that have no clone here, because nobody searched them) | `--profile`, `--workspace`, `--no-local-grep`, `--emit-review <board.json>`, `--out` |
| `rk quality <slice.json>` | Run zero-token code quality, 4-mode declarative rules & cross-language AI-slop probes | `--profile`, `--workspace`, `--out` |
| `rk security` | Run diff-scoped OSV.dev SCA, optional external scanners (`semgrep`/`gitleaks`/`trivy`/`osv-scanner`/`gosec`/`bandit`/`zizmor`), and universal SARIF 2.1.0 ingestion | `--slice`, `--sarif <file>`, `--scanners`, `--sca`, `--offline`, `--include-unchanged-sarif`, `--timeout`, `--profile`, `--out` |
| `rk pack` | Compile compact, token-budgeted `review-kit.llm-pack.v1` JSON (Delta-prioritized + `security_surface` + filtered `project_conventions[]`), and next to it `spec-pack.json` and `spec-texts/` with what the documents say | `--slice`, `--probe`, `--quality`, `--security`, `--spec`, `--investigation`, `--max-prod-lines`, `--max-total-lines`, `--profile`, `--out` |
| `rk find <run> <name>...` | Show the lines in all documents of a run that have a name of the code, however it is written (`order_id`, `orderId`, `Order ID`), the closest to the change first and each with its place to cite. For a place such as `confluence:900#L24`, or a range such as `confluence:900#L24-L30`, it shows what stands around it. The lenses use it instead of reading long documents | `--in <document>` only documents with this text in their title or address, `--most <N>` lines for each name (8), `--around <N>` lines before and after a place (6) |
| `rk candidates <run>` | Write `judge-candidates.json`: the findings of the lenses and scanners that are severe enough for `rk-judge` on this tier, each with the name that a verdict uses, and all others as one line each. It says when nobody has to start the judge | |
| `rk verify` | Execute the 5-gate Verification Firewall, cross-scanner CWE dedup, Tricorder rule-health tagging, Round 2+ Delta reconciliation & Dual-Scorecard assembly | `--slice`, `--probe`, `--quality`, `--security`, `--spec`, `--brief`, `--brief-md`, `--since-run`, `--metrics`, `--fail-on`, `--lens`, `--judge`, `--tier`, `--out` |
| `rk render <board.json>` | Validate board JSON and render interactive HTML Cockpit/Triage, Markdown, or SARIF 2.1.0 | `--format html\|markdown\|sarif`, `--out <path>`, `--open`, `--reopen`, `--fail-on`, `--profile` |
| `rk export <board.json>` | Export a verified review board to GitHub-Flavored Markdown or SARIF 2.1.0 with optional CI exit-code gate | `--format markdown\|sarif`, `--prefix-repo`, `--out <path>`, `--fail-on none\|blocker\|critical\|high\|medium\|low` |
| `rk action` | Convert submitted `review-kit.decisions.v1` into handoff docs, rule metrics & safe GitHub Pending Draft reviews | `--review`, `--decisions`, `--out-dir`, `--dry-run`, `--apply-draft-review`, `--comment-lang`, `--no-audit-log`, `--profile` |
| `rk audit summary\|export\|note\|status` | Audit monthly review volume, token efficiency, rule precision/noise, firewall health, missed-bug notes & action plan | `--month YYYY-MM`, `--last <N>[d]`, `--all`, `--profile`, `--format text\|markdown\|json\|html`, `--out`, `--open`, `--redact-titles`, `--kind`, `--text` |
| `rk eval` | Run golden regression eval suite with Precision / Recall / F1 / F2 / false-discovery-rate scoring; `--strict` fails on any failing case | `--profile`, `--cases <dir>`, `--strict`, `--min-precision`, `--min-recall`, `--out` |
| `rk clean` | Prune old run directories under `$REVIEW_KIT_STATE_DIR/runs` (dry-run by default) | `--runs-dir`, `--keep N`, `--protect <name>`, `--apply` |
| `rk install status\|link\|unlink` | Manage CLI, Claude Code, Antigravity Plugin, and project `.agents/skills/` links. Claude Code also gets the agent `rk-lens`, which runs one lens with only the tools it needs | `--target cli\|claude\|antigravity\|project\|all`, `--project-dir`, `--apply` |

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success (or the CI gate passed) |
| `1` | A deliberate gate failure: `--fail-on` threshold hit, `rk eval --strict` with any failing case, a draft that fails verification |
| `2` | Tool or usage error: bad input, missing file, invalid JSON, or an unexpected internal error (set `REVIEW_KIT_DEBUG=1` for the traceback) |
| `130` | Interrupted (Ctrl-C) |

Pipeline warnings (degraded investigation, scanner failures, judge verdicts that match no finding, profile warnings) are printed to stderr as `warning: ...` by default.

Every command refuses an argument that it does not know, and names an input file that is missing or not valid JSON.

`rk prepare --fail-on <severity>` and `--ci-format <format>` imply `--ci`.

## Tickets and Documents

### What is read

- `rk prepare` looks for tickets, issues and links in everything that people wrote about a pull request: title, branch, description, comments, remarks next to the code, and commits. The ticket of the change is the one in the title or the branch. Without one there, it is the one in the description, then in a comment, then in a commit.
- A ticket comes with its comments, its epic, its sub-tasks and the tickets that it names. A page comes with its comments, the pages that it links and the pages below it.
- Links are followed wherever they stand: in what people wrote about the pull request, in tickets, issues, pages and designs, in the files of `--doc`, and in the new lines of the code. The documents of the change itself come first when a limit is reached. Links in a test are only listed, because they may be examples.
- Pages that nothing links are searched for: with the key of the ticket (its first 20 hits), and with each screen and operation that the change names (the first 6 hits). Of what a search finds, the pages about the change are read, and the list of unread documents says when a search may have more hits. [`trackers.atlassian`](profiles.md#10-where-tickets-documents-and-team-rules-are-trackers-signals-ssot) says where to search.
- A file that a file of `--doc` links by its place, such as `../limits.md`, is only named, so that no document decides which files of your machine a lens reads. Pass it with `--doc` too. In a folder of `ssot.local_spec_dirs`, the files that the one about the ticket links are read.
- When a pull request names several GitHub issues, its spec is the one that it closes (`Fixes #70`), or else the one that it links, also in the sidebar. An issue that it only mentions is background, like an epic.
- Files come from `--doc` and from [`ssot.local_spec_dirs`](profiles.md#10-where-tickets-documents-and-team-rules-are-trackers-signals-ssot). These are read: Markdown, HTML, plain text, JSON, YAML, `.xlsx`, `.csv`, `.docx`, SVG, saved mails (`.eml`, `.mht`) and pages that Confluence exports "to Word". PDF, RTF, PowerPoint, pictures, and the old `.doc` and `.xls` are only named.
- Save a text as UTF-8. The Japanese encodings are recognised, and so is the one that a web page names itself. Any other one is a guess, and the page says that some letters of the document may be wrong.
- `rk prepare` reads linked tickets, pages and designs again on every run. When one cannot be read again, it uses the copy an earlier run saved in `<out-dir>/specs/` and prints a warning.
- `rk prepare --offline` fetches no tickets, documents or designs and does not look up dependencies on OSV.dev. Local reviews never fetch tickets, but `--git-range` and `--staged` send package names and versions to OSV.dev unless you pass `--offline` or `--sca off`.

### What the lenses get

- **The text of every document that was read,** with the place of each line, as a file in `spec-texts/`. A lens searches there for the names of the code that it checks.
- **What is closest to the change,** in `spec-pack.json`: the requirements, rules and field mappings, and up to 24,000 characters of the documents. A line such as `... (+12 lines)` stands for what is only in the file. Only `rk-biz` and `rk-brief` read this pack. The limits are in [`discovery_limits`](profiles.md#9-how-much-of-the-tickets-and-documents-is-read-discovery_limits).
- **The sentences with a limit,** such as "up to 2 GB" or "within 25 seconds". These are in the pack that every lens reads.
- **Every document that was found and not read,** with the reason (`unavailable_sources`). The page lists it too. When the pull request or its ticket links it, `rk prepare` prints a warning, and the review is not ready to approve.
- **What a document lacks,** such as a picture, an attachment or a comment that could not be loaded (`missing`). The page says "read in part" next to it.
- Words that people struck out have `~~` around them. They are no requirement.

### What counts as a requirement

- A line counts as a requirement when it starts with an ID such as `AC-1:` or `AC1:`. A list item counts when it has such an ID, or when it is below a heading such as Acceptance Criteria, Requirements, Validation or Business Rules, in English, Vietnamese or Japanese. A bold line and `Acceptance criteria:` above a list count as headings too, and sub-headings belong to the section above them. Given/When/Then scenarios and tables are read anywhere; scenarios also in a `gherkin` code block. Other code blocks are skipped.
- What the author writes in the PR description is compared with the ticket, but it is never the only spec: it does not activate the business lens.
- When the documents state more requirements than fit, the ticket keeps up to 80. The other documents of the pull request and those around it take turns, each with what is closest to the change first: lines with rare words of the diff, with names of the new code, or with a limit such as "2 GB". A criterion with an ID in a document of the pull request is never left out of `spec-contract.json`.
- `rk prepare` prints a warning when it had to leave out requirements of a document of the pull request itself. The page says "15 of 45 requirements kept" next to each such document.
- `rk prepare` also names the documents in which it recognised no requirement. The lenses read their text, but the list of requirements has no row for them.
- The whole text of every document that was read is searched for two more things: data files and tables that the diff does not name (`names_not_in_diff`), and sentences with a limit (`limits_in_prose`). Such a name starts the business lens, also when no document states a requirement. A limit alone does not.
- An epic, or a page that only a search found, may be about something else. In both lists its sentences are marked with `"from": "background"`, and they count only when they have a word of the title, or of the path or the function that the change is in, or when the document has at least three names of the new code, such as `order_id`.

### When an agent has to help

Without `twg`, the command line tool of Atlassian, and for a Figma design without `FIGMA_ACCESS_TOKEN`, an agent reads the documents through an MCP. `investigation.json` lists what it has to ask (`mcp_handoff_queries`).

1. The agent calls each `tool` with its `arguments`, and saves the answer as it is under the name in `save_as`. When a call fails, it saves `{"error": "<what the tool said>"}` there. When the server has no such tool, `older_server` has the call for a server of before 2026.
2. `rk investigate`, `rk spec` and `rk pack` run again. In a run folder of `rk prepare` they still know the files of `--doc`, the folders of `--workspace` and `--repo-path`, and what the steps before them wrote, also when the command names none of it. The same goes for `rk verify`.
3. What was read now may link more, so `rk investigate` may ask again. Three rounds are enough for tickets, their pages and designs. A request with `"asked_before": true` has an answer already, and that answer does not help; the list of unread documents says why.

`rk investigate` reads the copies in `--cache-dir` first. `--no-cache` ignores them.

## Review Rounds

`--auto-since` compares with the newest earlier review of the same PR or branch at another commit, `--since-run <review.json>` with the one you name.

- You can keep one `--out-dir` per PR. When it holds a review of another commit or diff, `rk prepare` and `rk slice` first move its `review.json`, `lens-*.json`, `judge-verdicts.json`, `ticket-brief.json`, `decisions.json` and `posted-drafts.json` into `previous-round/`, because finding ids repeat in every round. The next round still uses the files of `--doc` and the folder of `--workspace`, until you name others.
- An AI finding that is not reported again is `RESOLVED` only when its file changed and a lens ran, when the file left the PR, or when a lens lists its id in `resolved_prior_findings`. A defect at several lines is `RESOLVED` at each of them by itself. A file that was only renamed, or that is the same after a force-push, has not changed. Otherwise it stays in the list as `STILL_OPEN` with `NEEDS_HUMAN_CHECK`, and counts for `--fail-on`. A finding of an external scanner stays open until that scanner runs again.
- A finding you dismissed is not carried over.

## What a Verdict Says

| Verdict | When |
|---|---|
| `DO_NOT_MERGE` | A BLOCKER finding |
| `NEEDS_CHANGES` | A CRITICAL finding, two or more HIGH findings, or a missing requirement |
| `APPROVE_WITH_NOTES` | One HIGH finding or any MEDIUM finding. Also a review without findings in which something is open: a document of the pull request that nobody could read or that the change was not compared with, a lookup or scanner that was skipped or failed, a requirement that is unverified, only partly met or met differently, or 300 or more production lines that no AI lens has read |
| `LOOKS_GOOD` | None of these. The headline names what was checked: code quality and the business side, code quality alone, or only the static rules |

`rk-judge` may not lower the severity of a scanner finding or of a protected one, such as a business finding. The verdict and the limit of a grade count such a finding as it is, and the headline says when the judge rates it lower. The points of the scores follow the judge.

`severity` says how bad it is when the finding is true. A doubt lowers only the `confidence` (0–100). `rk verify` drops a finding below 50.

- `BLOCKER`: data is lost or leaks, or the service stops.
- `CRITICAL`: what the change is for does not work.
- `HIGH`: in normal use, somebody gets a wrong result or an error.
- `MEDIUM`: this happens only in a rare case, somebody waits too long, a test cannot find the error that it is for, or the code does something else than a document says, also when another document agrees with the code.
- `LOW`: nobody gets a wrong result, for example style, a missing test or a text.

A finding of your own `custom_rules` or `custom_probes` that `rk-judge` disproved counts for none of these. It stays on the page, and `--fail-on` still stops on it. See [Profiles](profiles.md#4-zero-code-declarative-rules-custom_rules--4-modes).

`rk verify` prints a warning when a lens left out its required answer: `data_sources` of `rk-biz`, or `input_limits` of `rk-audit`. The verdict does not depend on it.

It also prints a warning when no result of `rk-biz` names a document of the pull request, and the page marks this document: maybe nobody compared the change with it.

Two documents can name two files for one step, and `rk-biz` can then write `MATCH` for the one that the code uses. So the page asks the author about a data file of `names_not_in_diff`, before all other questions, when two things are true:

- The change uses another data file: `rk-biz` has a row for one in `data_sources`.
- Every part of the name is about the change, such as `preview.csv` for a pull request about the preview. `refunds_preview.csv`, `preview_20261225.csv` and the document `3-1.Preview.xlsx` have a part that is about something else.

It does not ask when the author already reads this name in a finding of at least `HIGH`, or when `rk-biz` has a row for the file as a source that the change uses. When `rk-brief` has a question with this name, that one comes first. What a lens only notes answers nothing.

`rk verify` names each finding that it dropped because of a low `confidence`. The page has them too, below the findings that count. When the judge calls two findings one defect, it is as sure as the surer one.

`rk probe --emit-review` sends its findings through the same gates as `rk verify`, but without a lens or a spec.

## Triage

`rk triage` shows the open PRs of a repository that were updated last, 15 by default. It prints a warning when there are more than `--limit`, or more than the 100 that it searches for `--author` and `--query`.

- `--check-conflicts` test-merges PRs that change the same files, in its own bare clone and never in yours. For each repository it merges the 25 pairs with the largest overlap and lists the others as `merge-tree-unknown`.
- When the files, checks or reviews of a PR could not be read, its `risk_reasons` say so.

## Draft Reviews on GitHub

`rk action --apply-draft-review` creates one pending review per PR. GitHub allows only one per user and PR, and refuses a review with a comment on a line that the diff does not show, so such comments go to the text of the review.

- When a PR fails, the command stops and exits with 2. Fix the cause and run the same command again: `posted-drafts.json` in the output folder records the drafts that were created, and they are not sent twice.
- If you changed the decisions in between, submit or delete the draft on GitHub first. Review Kit never deletes or replaces it.
- When several PRs of one repository change the same file, a comment goes to the PR that changes its line. An item can name the PR in `pr_id`.

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `REVIEW_KIT_PROFILE` | *(unset)* | Override default profile name or path |
| `REVIEW_KIT_STATE_DIR` | `~/.local/state/review-kit` | Runs, boards, bare git cache, and per-profile `dismissed.jsonl` / `metrics.json` |
| `REVIEW_KIT_PROFILES_DIR` | `~/.config/review-kit/profiles` | Personal project profiles directory |
| `REVIEW_KIT_BOARD_DIR` | `$REVIEW_KIT_STATE_DIR/boards` | Default HTML output directory for `rk render` |
| `REVIEW_KIT_WORKSPACE` | *(profile `workspace_root`)* | Override local workspace root for read-only repo greps & SSOT docs |
| `REVIEW_KIT_GH_TRANSPORT` | `auto` | Force `axi` (`gh-axi`) or `cli` (`gh`) for GitHub API calls |
| `REVIEW_KIT_AUDIT_LOG` | `1` | Set to `0`/`false`/`off` to disable local append-only monthly audit logging |
| `REVIEW_KIT_AUDIT_DIR` | `$REVIEW_KIT_STATE_DIR/audit` | Override directory storing `events-YYYY-MM.jsonl` monthly ledgers |
| `FIGMA_ACCESS_TOKEN` | *(unset)* | Optional. With it the kit reads designs itself, through the REST API, and no agent has to ask the Figma MCP. The token needs the scopes `file_content:read`, `file_comments:read` and `file_dev_resources:read`. Without one of them the design is read, and the page says what is missing |
