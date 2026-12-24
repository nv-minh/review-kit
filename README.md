<div align="center">

# Review Kit (`rk`)

**Portable, token-engineered Code Review, Peer-PR Onboarding & Business-Accuracy Verification Ecosystem**

[![Version](https://img.shields.io/badge/version-3.6.0-0ea5e9?style=flat-square)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.9%2B-3b82f6?style=flat-square)](pyproject.toml)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-10b981?style=flat-square)](pyproject.toml)
[![Golden Evals](https://img.shields.io/badge/golden%20evals-100%25%20F1-10b981?style=flat-square)](#testing--golden-evals)
[![License: MIT](https://img.shields.io/badge/license-MIT-6366f1?style=flat-square)](LICENSE)

**English** · [Tiếng Việt](README.vi.md)

[Quick Start](#quick-start) · [Architecture](#architecture-overview) · [4-Stage Pipeline](#4-stage-review-pipeline) · [Token Economy](#measured-token-economy) · [CLI Reference](docs/cli-reference.md) · [Profiles Guide](docs/profiles.md)

</div>

---

Large PRs break normal code reviews: reviewers drown in thousands of diff lines, switch tabs across GitHub Issues, Jira, Confluence, and Figma just to understand *what* a ticket is supposed to do, and naive LLM reviewers overflow context windows while spamming false positives.

**Review Kit v3** solves this with a **deterministic-first, zero-dependency core engine** paired with **pluggable Stack Packs**, **4-hop Spec & UI discovery**, **clean-context specialist lenses**, an **Adversarial Judge + 5-Gate Verification Firewall**, and a **self-contained Interactive Review Cockpit** — reusable across **any GitHub repository without forking**.

---

## Architecture Overview

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/architecture-overview-dark.png">
    <img src="docs/diagrams/architecture-overview-light.png" alt="All projects use one copy of Review Kit: skills for the AI, the engine and 9 rule packs. It reads a pull request and its spec, and returns a review page, a draft review and a CI report. A project adds only its own rules." width="700">
  </picture>
</p>

> *Diagram source: [architecture-overview.excalidraw](docs/diagrams/architecture-overview.excalidraw) · [SVG](docs/diagrams/architecture-overview.svg) · [Architecture Deep Dive](docs/architecture.md)*

### Key Capabilities

| Capability | What It Does |
|---|---|
| **One Core, Any Repo** | Separates portable review engine (`core/`) from language packs (`packs/`) and thin project profiles (`profile.json`). Zero copy-pasting across projects. |
| **Zero-Config Default** | Paste any GitHub PR URL and run immediately — auto-detects languages, `L0`–`L8` risk layers, GitHub Issues, `REVIEW.md`/`AGENTS.md`, and stack probes. |
| **4-Hop Spec & Figma Onboarding** | Automatically resolves GitHub Issues, Jira tickets/epics, Confluence pages, and Figma screens (via budgeted MCP, REST, or local cache) into a zero-context **Ticket Onboarding Brief** + **Guided Reading Tour**. |
| **No Document Lost in Silence** | The AI reads the text of the tickets, pages, designs and files, and not only an extract. What nobody could read, or what had no room, is named with the reason: for the AI and on the review page. |
| **Dual Independent Scorecards** | Grades **Code Quality (`A`–`F`)** and **Business Accuracy (`A`–`F`, `NO_SPEC`, or `PENDING_AUDIT`)** independently using Bidirectional RTM and Truth Tables. |
| **Up to 91%–96.5% Token Reduction** *(one-off measurement)* | One-shot `rk prepare` strips `L8` noise, runs `investigate`+`probe`+`quality` in parallel, indexes `L7` tests, and compiles two short files: `llm-pack.json` for every lens, and `spec-pack.json` for the two that compare the change with the documents. Round 2+ `--auto-since` Delta Re-Review cuts follow-up tokens another **60–85%**. The percentages come from two internal PRs and are not reproducible from this repository; your savings depend on diff size, generated-file share and spec volume. |
| **Golden Patterns & 4 Rule Modes** | Mines linter configs & real repo `exemplars[]` into `coding_conventions[]` (~150 tok filtered by lang/layer) plus 4 ReDoS-guarded JSON rule modes (`forbid`, `require_in_file`, `import_boundary`, `naming`). |
| **Adversarial Verification Firewall** | Fresh-context `rk-judge` + 5 deterministic gates + Tricorder `metrics.json` rule-health loop (`rk profile metrics`) eliminate hallucinations, out-of-diff lines, linter nitpicks, and chronically noisy rules. |
| **4-Layer Hybrid Security** | Built-in OWASP/CWE/Secrets/Supply-Chain & L8 Lockfile diff probes + zero-install OSV.dev diff-scoped SCA + optional external SAST/Secrets scanners & universal SARIF 2.1.0 ingestion (`rk security`) + adaptive `rk-sec` IDOR/Authz lens + `rk-judge` Exploitability Proof. |
| **Interactive Cockpit, MD & SARIF** | Single-file HTML Cockpit in one frame: the list of findings, the code at the line of the open finding, and the decision next to it (`j`/`k` to move, `/` to search, light and dark). Plus GitHub-ready SARIF 2.1.0 (`security-severity` + `external/cwe/cwe-*`) and `--fail-on` CI gates. |
| **Monthly Audit & Continuous Improvement** | Local-only append-only monthly ledger (`audit/events-YYYY-MM.jsonl`), `rk audit summary --format html --open` dashboard, `rk audit note` (missed-bug tracking), and prioritized monthly action plans. |
| **Multi-Harness Native** | Ships as a standalone CLI (`rk`), Claude Code skills and a lean agent for the lenses (`~/.claude/skills/rk-*`, `~/.claude/agents/rk-lens.md`), Antigravity Plugin (`~/.gemini/config/plugins/review-kit/`), and Codex / repo `.agents/skills/`. |

---

## Quick Start

### 1. Install (Multi-Harness)

Review Kit requires only **Python 3.9+ standard library** (zero `pip` runtime dependencies).

```sh
git clone https://github.com/nv-minh/review-kit.git ~/Documents/review-kit
cd ~/Documents/review-kit

# Preview symlinks for CLI (~/.local/bin/rk), Claude Code, and Antigravity Plugin
python3 install.py link --target all

# Apply installation
python3 install.py link --target all --apply

# Verify environment, transports, and active profiles
rk doctor
rk profile list
```

<details>
<summary>Alternative installation methods (pip editable / Codex project skills)</summary>

```sh
# Editable Python package install (exposes `rk` on your venv PATH)
pip install -e .

# Link skills directly into a repository for Codex / workspace-scoped agents
python3 install.py link --target project --project-dir /path/to/repo --apply
```

</details>

### 2. Review Any GitHub PR Immediately (Zero Config)

Works out of the box on **any public or private GitHub repository** accessible via `gh-axi` or `gh`:

```sh
RUN="${REVIEW_KIT_STATE_DIR:-$HOME/.local/state/review-kit}/runs/pr-42"

# Stage 0 — One-Shot Concurrent Preparation (0 LLM tokens; add --auto-since for Round 2+ Delta; --sarif to ingest CI SAST/CodeQL)
rk prepare --prs https://github.com/org/repo/pull/42 --out-dir "$RUN" --auto-since

# Or review a local branch / staged changes before opening a PR (strictly read-only `git -C`):
# rk prepare --git-range main..HEAD --repo-path /path/to/repo --out-dir "$RUN" --ci --ci-format sarif --fail-on high

# Stage 3–4 — Verify, Render Interactive Cockpit, or Export Markdown / SARIF 2.1.0
rk verify --slice "$RUN/slice.json" --probe "$RUN/probe.json" --quality "$RUN/quality.json" --security "$RUN/security.json" --brief-md "$RUN/ticket-brief.md" --out "$RUN/review.json"
rk render "$RUN/review.json" --open
rk export "$RUN/review.json" --format sarif --out "$RUN/review.sarif.json" --fail-on high
```

When using **Claude Code**, **Antigravity**, or **Codex**, simply invoke `rk-orchestrator` with a PR URL (or `rk-triage` to rank all open PRs across your repos) — the agent executes Stage 0, runs adaptive isolated lenses (`rk-brief`, `rk-biz`, `rk-audit`, `rk-quality`, `rk-sec`, `rk-impact`, `rk-judge`), verifies findings, and opens the Review Cockpit automatically.

### 3. Onboard a Project in 2 Minutes (`rk init` or AI `/rk-onboard`)

```sh
# Deterministic quick init (auto-detects repos, deterministic topology edges & stack_order)
rk init /path/to/my-repo                                      # shared in-repo (.review-kit/profile.json)
rk init /path/to/my-workspace --personal --brand "Acme"       # personal (~/.config/review-kit/profiles/<id>/)

# Or let your AI coding agent scan cross-repo calls, deploy links & docs with 4-gate dry-run verification:
#   Invoke `/rk-onboard /path/to/my-workspace` in Claude Code, Antigravity, or Codex
#   (uses `rk init --scan-pack` -> AI draft -> `rk profile verify-draft` -> `rk profile apply-draft --apply`)

# Validate the generated profile
rk profile validate --profile acme
```

---

## 4-Stage Review Pipeline

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/review-pipeline-dark.png">
    <img src="docs/diagrams/review-pipeline-light.png" alt="Who does what in the stages 0 to 4: rk prepares two short files without AI, up to 6 AI reviewers and a judge work with them, rk checks the findings with 5 gates, and you decide what goes into the draft review." width="700">
  </picture>
</p>

> *Diagram source: [review-pipeline.excalidraw](docs/diagrams/review-pipeline.excalidraw) · [SVG](docs/diagrams/review-pipeline.svg)*

1. **Stage 0 — Zero-Token Deterministic Engine (`0` LLM tokens):**
   - `rk slice` strips `L8` generated noise, classifies every file into semantic risk layers (`L0`–`L8`), builds a prioritized Guided Reading Tour, and extracts PR/issue/Figma signals.
   - `rk investigate` + `rk spec` perform bounded 4-hop discovery across GitHub Issues, Jira, Confluence, and Figma. They start from everything that people wrote about the PR, also comments and commits, and compile the texts of the documents and their requirements into `review-kit.spec.v1`. When there is too much, the ticket of the PR stays, and the other places go to what is closest to the change. Each document says how much of it was kept.
   - `rk spec` also lists the documents that nobody could read, and the data files and tables that the design names and the diff does not.
   - `rk probe` + `rk quality` run auto-activated Stack Packs, declarative JSON rules, and cross-repo caller checks (`git -C ... grep`).
   - `rk pack` compiles what every lens needs into one token-budgeted `llm-pack.json` with adaptive routing tier (`quick` / `standard` / `deep`). What the documents say goes into `spec-pack.json`.
2. **Stage 1–2 — Adaptive Clean-Context Specialist Lenses:**
   - Every lens reads `llm-pack.json` + language-matched SSOT docs. Only `rk-biz` and `rk-brief` also read `spec-pack.json`. Whoever needs one more detail of a document asks `rk find` for a name, and gets the closest lines.
   - What an AI reads is paid for again with every step it takes. In Claude Code each lens therefore runs in `rk-lens`, an agent that starts with only the tools a lens needs.
   - `rk-biz` runs in a strictly isolated clean context (never sees author-intent bias or code-quality noise) to produce a Bidirectional RTM & Business Truth Table.
   - Two questions need an answer: does the change read and write the data that the spec names (`rk-biz`, when there is a spec), and does the largest input finish before the time limit (`rk-audit`)? When a number is stated nowhere, the review page has the question for the author.
3. **Stage 3 — Adversarial Judge & 5-Gate Verification Firewall:**
   - `rk-judge` stress-tests qualifying `HIGH+` (or `MEDIUM+` in `deep` tier) findings in a fresh context (`KEEP` / `DROP` / `DOWNGRADE`). It gets a short list of them from `rk candidates`. It also says when two findings are one defect: they become one card, and count once. A finding of your own `custom_rules` or `custom_probes` that it disproves stays on the page with the reason, and no longer counts in the scores and the verdict.
   - `rk verify` enforces 5 deterministic gates: Diff/Line Grounding, L8/Linter Exclusion, Historical Dismissal Suppression *(protecting `BLOCKER`/`SECURITY`/`BIZ`)*, Root-Cause Deduplication, and Dual Scorecards.
   - It also looks up the source of every step and rule of `rk-brief`. A source that does not exist is a warning; a row without one is marked as a guess. `rk-impact` also names places outside the diff: `rk verify` cannot look those up, and the page says so.
4. **Stage 4 — Interactive Cockpit & Safe Draft Actions:**
   - `rk render` produces a single-file interactive HTML Cockpit (or Triage Radar). The page loads nothing from the network; a Content-Security-Policy enforces that.
   - The Cockpit opens with an overview: what the PR does, what to check yourself, what to ask the author. Then it shows one finding at a time: the code at its line, why it matters, and the decision. A decision opens the next finding.
   - The business flow, the rules, the technical change and the impact show where each line comes from. A click opens the code, also code that is gone, or the requirement. Only a line that needs a check carries a mark.
   - Decisions stay in the browser when you reload the file. Inside Lavish a page cannot save anything, and the panel says so. *Send review* lists what goes out, and hands it to the agent (Lavish) or downloads it as a JSON file.
   - `rk action` converts reviewer decisions into local handoffs, idempotent Tricorder rule metrics (`metrics.json`), dismissal memory (`dismissed.jsonl`), and **strictly Pending/Draft GitHub reviews**.

---

## Measured Token Economy

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/token-economy-dark.png">
    <img src="docs/diagrams/token-economy-light.png" alt="The raw diff and specs of two pull requests, about 1.32M and 416k tokens, are longer than a context window of 200k tokens. llm-pack.json takes 45.6k and 36.1k tokens, because it leaves out generated code and shortens tests. What the specs say has a file of its own, for two of the reviewers." width="700">
  </picture>
</p>

> *Diagram source: [token-economy.excalidraw](docs/diagrams/token-economy.excalidraw) · [SVG](docs/diagrams/token-economy.svg)*

`llm-pack.json` holds up to 140 diff lines of a production file and 1,800 in total, starting with the files that have a serious finding.
Of tests it holds only the names, up to 20 per file, and of the documents up to 12 sentences with a limit, such as a size or a time.
`rk pack --max-prod-lines` and `--max-total-lines` change the first two limits.

`spec-pack.json` holds the requirements, up to 25 business rules, 25 field mappings, 20 UI states and 12 names of data that the diff does not have.
Of the texts of the documents it holds up to 24,000 characters, the parts closest to the change first (`max_document_chars` in the profile).
Each document as a whole is in `spec-texts/` next to it, and `rk find` searches all of them.

> The benchmark figures below were measured once on two internal PRs and are not reproducible from this repository.
> At that time `llm-pack.json` also held the requirements, and there was no `spec-pack.json`. Treat them as an illustration, not a guarantee.
> Their tokens, here and in the picture, are the size divided by 3.8. The models of 2026 need about 1.6 times as many, before and after. `rk prepare` counts with the newer rate.

| Benchmark *(two internal PRs, one-off)* | Before (`raw slice + specs`) | After (`llm-pack.json`) | Improvement |
|---|---:|---:|---:|
| **FE Peer PR** *(37 files + Figma)* | 1,582 KB (`~416k` tok) | 137 KB (`36.1k` tok) | **-91.3% tokens** |
| **BE Service PR** *(170 files)* | 5,011 KB (`~1.32M` tok) | 173 KB (`45.6k` tok) | **-96.5% tokens** |
| **Spec Requirement Noise** | 155 spurious hits | 0 spurious hits | **-100% noise** |
| **Cross-Repo Probe Runtime** | Sequential per-symbol greps | Batched `git -C` grep | **-89% latency** |
| **Cockpit DOM Nodes** *(`tests/board-full.json`, reproducible)* | 1,951 nodes, 6,680 px high *(3.5.0)* | 530 nodes, one screen | **-73% DOM** |
| **Golden Regression Suites** | Core (16 cases) + Example (5 cases) | `TP=72, FP=0, FN=0` | **100% Precision · 100% Recall** |

---

## Built-in Stack Packs & Tracker Adapters

### Stack Packs (`packs/stacks/`)

Activated automatically based on touched file extensions (or pinned via `profile.stacks`; individual rules can be disabled via `disabled_rules[]`):

| Pack | File Types | Deterministic Checks Included |
|---|---|---|
| `universal` | All languages | Stale base branch, files that could not be read (`REV-UNREAD-FILE`), AI-slop & unticketed TODOs, `L8` generated hand-edits |
| `security` | All languages, config files, lockfiles, `.github/workflows` | Credentials and connection strings, command injection, SSRF, path traversal, XXE, weak crypto, switched-off TLS checks, open CORS, passwords in logs, prompt injection, hidden characters and code behind long white space, unsafe workflow triggers and downloads, lockfiles that point to other hosts, changes of the review configuration (`SEC-REVIEW-CONFIG`) |
| `sql` | `.sql`, migrations, `L4` | Destructive DDL in SQL and migration libraries (Alembic, Django, TypeORM, Knex, Sequelize, Rails), SQL injection also across lines (`REV-SQL-INJECTION`), `UPDATE`/`DELETE` without `WHERE`, unescaped `LIKE`/`ILIKE`, pagination stability |
| `go` | `.go` | `defer` in loop, HTTP body leak, missing `rows.Err()`, `context.Background()` in ctx funcs, `err ==` vs `errors.Is`, `funlen`/nesting, doc comments, error wrapping |
| `ts_react` | `.ts`, `.tsx`, `.js`, `.jsx` | `dangerouslySetInnerHTML`/`eval`, `target="_blank"` without `noopener`/`noreferrer`, empty `catch`, `useEffect` missing cleanup, `as any` escapes, console leaks, hex colors |
| `python` | `.py` | `eval`/`exec`/`pickle`/`yaml.load`/`shell=True`, `requests` without `timeout=`, bare/silent `except`, mutable defaults, debuggers, skipped tests |
| `infra` | `Dockerfile`, `.tf`, Helm, Kubernetes YAML in any folder, `.github/workflows` | `USER root` & `:latest` images, K8s `privileged: true`/`runAsUser: 0`, Terraform `0.0.0.0/0` admin/DB ports, GitHub Actions `${{ github.event.* }}` shell injection |
| `proto_grpc` | `.proto`, `go.mod` | Unreleased protobuf pseudo-version pins, cross-service proto pin drift, RPC consumer tracing |
| `graphql` | `.graphql`, `.gql`, FE hooks | Missing mutation error handling, `userErrors` checks, stale cache refetch policy |

### Tracker & Spec Adapters (`packs/trackers/` & `core/`)

| Adapter | Transport Cascade | Purpose |
|---|---|---|
| **GitHub Issues** | `gh-axi` → `gh` CLI | Default zero-config issue & linked PR hydration (`#123`, `Fixes #123`, URLs, the sidebar) |
| **Atlassian (Jira / Confluence)** | `twg` CLI / Rovo / MCP | Ticket, Parent Epic, sub-tasks, linked tickets, CQL & recursive Confluence page discovery, with comments. Whiteboards and databases are only named |
| **Figma** | `figma_figma` MCP → REST API → local cache | Budgeted screen metadata, screenshots, and `get_design_context` (capped at top-2 primary nodes) |
| **Local Docs** | Direct filesystem read | `.md`, `.html`, `.xlsx`, `.csv`, `.docx`, SVG, saved mails, `REVIEW.md`, `AGENTS.md`, `CLAUDE.md`, local RFC folders. PDF and pictures are only named |

A document that nobody can read is named with the reason, in the warnings and on the board.

---

## 5-Level Profile Auto-Resolution

Every `rk` command resolves the active profile deterministically without hardcoding repository paths in the core engine:

1. `--profile <name|path>` *(explicit CLI override; write a local folder as `./folder`)*
2. `$REVIEW_KIT_PROFILE` *(environment variable)*
3. Nearest `<git-root>/.review-kit/profile.json` *(in-repo team profile; while it is untrusted, your own profile for that repository goes first)*
4. Automatic PR `owner/repo` match across `~/.config/review-kit/profiles/` and built-in `profiles/`
5. Built-in Zero-Config Default (`profiles/default/profile.json`)

Project-specific rules can be declared in **pure JSON** (`custom_rules[]`) with zero Python, or extended via structural hooks (`probes.py`). See [docs/profiles.md](docs/profiles.md).

---

## Agent Skills (`skills/rk-*`)

| Skill | Role |
|---|---|
| `rk-onboard` | AI-assisted workspace onboarding: zero-token scan-pack, cross-repo `topology.edges[]` discovery, 4-gate rule dry-run & safe `--refresh` apply |
| `rk-orchestrator` | End-to-end PR & peer-PR review coordinator (Stage 0 → Adaptive Lenses → Judge → Cockpit) |
| `rk-triage` | Multi-repo open PR scanner, stack dependency DAG, conflict detector & Triage Radar |
| `rk-spec` | 4-hop GitHub Issues / Jira / Confluence / Figma discovery & `review-kit.spec.v1` compiler |
| `rk-brief` | Zero-context Ticket Onboarding Brief (Biz + Tech + Author Intent vs. Diff + Figma + Reading Tour), with the source of every step and rule |
| `rk-map` | Standalone Guided Reading Tour & Human Must-Check generator |
| `rk-biz` | Strictly isolated Business Accuracy verifier (Bidirectional RTM, Truth Table, Field Mapping) |
| `rk-audit` | Deep correctness, concurrency, data integrity & edge-case auditor |
| `rk-sec` | Security-surface-gated AppSec auditor: Trust Boundaries/STRIDE, sibling authz drift, IDOR/BOLA, mass assignment, TOCTOU & AI/LLM security |
| `rk-quality` | Language-gated code quality, cohesion, error semantics & test craftsmanship lens |
| `rk-impact` | Cross-repo blast-radius, contract/schema ripple & caller tracer, kinds of existing data, release order & undo |
| `rk-judge` | Adversarial clean-context Verifier-Judge & Security Exploitability Firewall (`KEEP` / `DROP` / `DOWNGRADE`) |
| `rk-cockpit` | Interactive Cockpit renderer, executive digest & safe `rk action` processor |

---

## Safety & Security Guarantees

- **Strictly Read-Only on Target Repos:** All git operations use `git -C <abs-path>`; Review Kit never edits, commits, checks out, or mutates target repositories.
- **Pending/Draft GitHub Reviews Only:** `rk action --apply-draft-review` **never** sets GitHub's `event` field (`APPROVE` / `REQUEST_CHANGES` / `COMMENT`). Every review is created as a private Pending Draft for final human submission, with an HTTP 422 guard routing out-of-diff comments to the top-level draft body.
- **Fail-Closed Rendering & Media Guards:** Validates schema contracts before rendering, blocks `javascript:`/`data:` XSS URLs, verifies image magic bytes (`PNG`/`JPEG`/`WEBP`) and allowed directory roots before inlining Figma previews.
- **Zero Runtime Supply-Chain Surface:** Pure Python 3.9+ standard library (`dependencies = []`).

---

## Monthly Audit & Continuous Improvement (`rk audit`)

Review Kit automatically records local-only, secret-scrubbed review lifecycle metrics to `$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl` (never storing source diffs; opt-out via `REVIEW_KIT_AUDIT_LOG=0` or `--no-audit-log`):

```sh
# 1. Inspect recorded months & ledger status
rk audit status

# 2. Log bugs that slipped past review (False Negatives) or new rule ideas anytime
rk audit note --kind missed-bug --repo payments-api --text "Missed nil check in gRPC interceptor"

# 3. Run your end-of-month audit retrospective (CLI, Markdown, JSON, or Interactive HTML Dashboard)
rk audit summary --month 2026-12 --format html --open
rk audit export --month 2026-12 --format markdown --redact-titles --out audit-2026-12.md
```

---

## Testing & Golden Evals

Run the full verification gate (bytecode check, profile validation, unit/integration suite, Core Zero-Config evals, and multi-repo Example evals):

```sh
make check
```

Or run individual targets:

```sh
make test          # unit & integration tests (security, audit, diff parsing, installer, portability)
make eval-core     # 16 Core Zero-Config golden eval cases (--strict: any failing case fails the run)
make eval-example  # 5 multi-repo reference profile eval cases (--strict, 100% F1)
make static        # ruff and mypy (pip install -r requirements-dev.txt)
make coverage      # tests with branch coverage and its minimum (same requirements)
make doctor        # Check transports, security scanners, audit ledger, rule health & profiles
```

---

## Repository Layout

```text
review-kit/
├── bin/rk                     # Unified CLI entry point
├── core/                      # Portable zero-dependency review engine
├── packs/
│   ├── stacks/                # 9 reusable Stack Packs (universal, security, sql, go, ts_react, python, infra, proto_grpc, graphql)
│   └── trackers/              # Pluggable tracker adapters (github_issues, ...)
├── profiles/
│   ├── default/               # Zero-config fallback profile
│   ├── _template/             # Starter profile.json + probes.py.example
│   └── example-microservices/ # Anonymized 4-repo reference profile + probes.py
├── skills/rk-*/               # 13 multi-harness agent skills (incl. adaptive rk-sec)
├── assets/                    # Single-file Cockpit, Triage Radar & Monthly Audit Dashboard HTML templates
├── schemas/contracts.md       # Versioned review-kit.*.v1 JSON contracts
├── evals/                     # Golden regression suites (core-cases + example-cases)
├── tests/                     # Unit & integration tests (unittest, no network, own HOME)
├── docs/                      # Architecture, Profiles, CLI reference & Excalidraw diagrams
├── install.py                 # Backward-compatible wrapper around core/installer.py
├── SECURITY.md                # Security guarantees & vulnerability disclosure policy
├── pyproject.toml             # PEP 621 zero-dependency packaging (with wheel data-files)
└── Makefile                   # One-command check, test, eval, doctor & install targets
```

---

## Documentation

- [Architecture Deep Dive](docs/architecture.md)
- [Project Profiles & Customization Guide](docs/profiles.md)
- [CLI Reference (`rk`)](docs/cli-reference.md)
- [Data Contracts (`review-kit.*.v1`)](schemas/contracts.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE)
