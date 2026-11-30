<div align="center">

# Review Kit (`rk`)

**Portable, token-engineered Code Review, Peer-PR Onboarding & Business-Accuracy Verification Ecosystem**

[![Version](https://img.shields.io/badge/version-3.4.0-0ea5e9?style=flat-square)](CHANGELOG.md)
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
    <img src="docs/diagrams/architecture-overview-light.png" alt="Review Kit v3 — Engine + Stack Packs + Project Profiles" width="920">
  </picture>
</p>

> *Diagram source: [architecture-overview.excalidraw](docs/diagrams/architecture-overview.excalidraw) · [SVG](docs/diagrams/architecture-overview.svg) · [Architecture Deep Dive](docs/architecture.md)*

### Key Capabilities

| Capability | What It Does |
|---|---|
| **One Core, Any Repo** | Separates portable review engine (`core/`) from language packs (`packs/`) and thin project profiles (`profile.json`). Zero copy-pasting across projects. |
| **Zero-Config Default** | Paste any GitHub PR URL and run immediately — auto-detects languages, `L0`–`L8` risk layers, GitHub Issues, `REVIEW.md`/`AGENTS.md`, and stack probes. |
| **4-Hop Spec & Figma Onboarding** | Automatically resolves GitHub Issues, Jira tickets/epics, Confluence PRDs/whiteboards, and Figma screens (via budgeted MCP, REST, or local cache) into a zero-context **Ticket Onboarding Brief** + **Guided Reading Tour**. |
| **Dual Independent Scorecards** | Grades **Code Quality (`A`–`F`)** and **Business Accuracy (`A`–`F`, `NO_SPEC`, or `PENDING_AUDIT`)** independently using Bidirectional RTM and Truth Tables. |
| **91%–96.5% Token Reduction** | One-shot `rk prepare` strips `L8` noise, runs `investigate`+`probe`+`quality` in parallel, indexes `L7` tests, and compiles one `llm-pack.json`. Round 2+ `--auto-since` Delta Re-Review cuts follow-up tokens another **60–85%**. |
| **Golden Patterns & 4 Rule Modes** | Mines linter configs & real repo `exemplars[]` into `coding_conventions[]` (~150 tok filtered by lang/layer) plus 4 ReDoS-guarded JSON rule modes (`forbid`, `require_in_file`, `import_boundary`, `naming`). |
| **Adversarial Verification Firewall** | Fresh-context `rk-judge` + 5 deterministic gates + Tricorder `metrics.json` rule-health loop (`rk profile metrics`) eliminate hallucinations, out-of-diff lines, linter nitpicks, and chronically noisy rules. |
| **4-Layer Hybrid Security** | Built-in OWASP/CWE/Secrets/Supply-Chain & L8 Lockfile diff probes + zero-install OSV.dev diff-scoped SCA + optional external SAST/Secrets scanners & universal SARIF 2.1.0 ingestion (`rk security`) + adaptive `rk-sec` IDOR/Authz lens + `rk-judge` Exploitability Proof. |
| **Interactive Cockpit, MD & SARIF** | Self-contained Warm Light / Slate Dark HTML Cockpit (Security Layers strip, CWE/OWASP/Exploit Scenario cards, Topology SVG, `/` search, `j/k` hotkeys, Delta badges) plus GitHub-ready SARIF 2.1.0 (`security-severity` + `external/cwe/cwe-*`) and `--fail-on` CI gates. |
| **Monthly Audit & Continuous Improvement** | Local-only append-only monthly ledger (`audit/events-YYYY-MM.jsonl`), `rk audit summary --format html --open` dashboard, `rk audit note` (missed-bug tracking), and prioritized monthly action plans. |
| **Multi-Harness Native** | Ships as a standalone CLI (`rk`), Claude Code skills (`~/.claude/skills/rk-*`), Antigravity Plugin (`~/.gemini/config/plugins/review-kit/`), and Codex / repo `.agents/skills/`. |

---

## Quick Start

### 1. Install (Multi-Harness)

Review Kit requires only **Python 3.9+ standard library** (zero `pip` runtime dependencies).

```sh
git clone https://github.com/<your-org>/review-kit.git ~/Documents/review-kit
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
rk export "$RUN/review.json" --format sarif --out "$RUN/review.sarif.json" --fail-on critical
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

