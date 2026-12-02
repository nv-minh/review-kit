# Changelog

All notable changes to Review Kit are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.1.0] - 2026-12-16

### Added
- **AI-Assisted Onboarding Skill (`skills/rk-onboard/SKILL.md`):** 12th multi-harness skill guiding Claude Code, Antigravity, or Codex to scan a repo or multi-repo workspace, map cross-repo calls/dependencies with file evidence, extract project conventions into `proposed_rules[]`, and apply a verified `profile.json`.
- **Zero-Token Workspace Onboard Pack (`core/onboard_scanner.py` + `rk init --scan-pack`):** Breadth-first read-only scanner emitting `review-kit.onboard-pack.v1` with depth-2 folder trees, direct manifest excerpts (`go.mod`, `package.json`, `pyproject.toml`, `buf.yaml`, `codegen.*`, `Makefile`, Helm/Terraform/workflows), SSOT/linter inventories, and deterministic cross-repo `candidate_edges[]`.
- **4-Gate Profile Draft Firewall (`rk profile verify-draft` & `rk profile apply-draft`):** Validates schema & regexes, verifies every repo/SSOT/evidence path exists on disk (blocks hallucinated paths), runs Kahn's topological sort on `topology.edges[]`, executes a bounded codebase dry-run on proposed rules (reporting `CLEAN` / `REVIEW` / `NOISY_WARNING` hit counts & samples), and supports non-destructive `--refresh` merges preserving user-curated `brand`, `trackers`, `custom_probes`, and existing rules.
- **Live `topology.edges[]` Wiring Across Engine:**
  - `core/probe_runner.py` uses `topology.edges[]` to target downstream consumers in cross-repo caller greps and emits downstream deploy/infra `platform_checks[]` when `trigger_layers` are touched.
  - `core/pr_triage.py` uses `topology.edges[]` for topological `stack_order` and ticket-linked cross-repo `topology_dep` DAG edges.
  - `core/context_pack.py` & `skills/rk-impact/SKILL.md` include a compact PR-filtered `workspace_topology` slice in `llm-pack.json`.
- **Installer Manifest Auto-Refresh (`install.py`):** Automatically detects and updates outdated Antigravity `plugin.json` manifests on `link --apply`.

## [3.0.0] - 2026-12-16

### Added
- **Standalone Project-Agnostic Core Engine:** Extracted into a dedicated repository with zero coupling to any single organization, workspace layout, or issue tracker.
- **Unified CLI (`rk`) & PEP 621 Packaging (`pyproject.toml`):** Single entry point (`rk slice | investigate | spec | probe | quality | pack | verify | render | action | triage | eval | clean | init | profile | doctor`).
- **5-Level Profile Auto-Resolution (`core/profile_loader.py`):** Supports `--profile`, `$REVIEW_KIT_PROFILE`, in-repo `<git-root>/.review-kit/profile.json`, automatic `owner/repo` matching across `~/.config/review-kit/profiles/`, and a **Zero-Config Default Profile** for any GitHub repository.
- **Pluggable Stack Packs (`packs/stacks/`):** Separated deterministic probes into 7 reusable packs (`universal`, `sql`, `go`, `ts_react`, `proto_grpc`, `graphql`, plus new **`python`** pack) and extended cross-language AI-slop / TODO comment checks across `//`, `/*`, `#`, and `--`.
- **Declarative JSON Rules & Python `probes.py` Hooks:** Projects can declare zero-code regex rules in `profile.json` or attach structural plugins without modifying core code.
- **Native GitHub Issues Tracker (`packs/trackers/github_issues.py`):** Extracts `#123` / `Fixes #123` / issue URLs and hydrates titles, bodies, and comments into Spec Contracts & Ticket Briefs without requiring Jira or Confluence.
- **Project Onboarding Wizard (`rk init`):** Scans local single-repo or multi-repo workspaces read-only to generate a valid `profile.json` in under 30 seconds.
- **Multi-Harness Installer (`install.py`):** Installs `rk` CLI (`~/.local/bin/rk`), 11 neutral `rk-*` skills for Claude Code (`~/.claude/skills/`), Antigravity Plugin (`~/.gemini/config/plugins/review-kit/`), and project `.agents/skills/` for Codex.
- **Brand-Agnostic Interactive HTML Boards:** Cockpit & Triage templates dynamically render `project_brand`, `stack_order` DAG columns, and conditional legends.
- **Reference Mint Profile (`profiles/mint/`):** Preserves 100% parity (8/8 strict golden evals) alongside new Core Zero-Config golden evals (3/3 strict).

## [2.3.0] - 2026-12-16

### Added
- Zero-token **`llm-pack`** compiler (`core/context_pack.py`), cutting LLM diff context by **91.3%–96.5%** via risk-prioritized `L0–L6` budgets, `L7` test function/AC indexing, and language-gated SSOT doc routing.
- Lazy diff DOM rendering in Review Cockpit (`-94%` initial DOM nodes, `-30%` HTML size).
- Safe dry-run-by-default run cleanup utility (`rk clean`).

### Fixed
- Concurrent GitHub API and multi-hop Confluence discovery via `ThreadPoolExecutor`.
- GitHub REST API HTTP 422 guard routing out-of-diff comments cleanly into Pending Draft top-level body.
- Idempotent Tricorder rule health metrics & dismissal logging.
- Path traversal and binary magic-byte (`PNG`/`JPEG`/`WEBP`) verification for inlined Figma screenshots, plus XSS URL/data-URI guards in HTML templates.
- Spec table column-role matching, Go brace counting inside strings/comments, and `PENDING_AUDIT` scorecard state.

## [2.2.0] - 2026-12-16

### Added
- Zero-context **Peer-PR Onboarding** (`rk-brief`): 4-hop autonomous context discovery (Jira + Epic + Confluence + Rovo + Google Drive + multi-transport Figma MCP/REST/local), Biz/Tech Ticket Onboarding Brief, Author Intent vs. Diff check, Reviewer Questions, and Pending Draft `question` actions.

## [2.0.0] - 2026-12-16

### Added
- Multi-stage **Code Quality + Spec-Grounded Business Accuracy** architecture: Bidirectional Requirements Traceability Matrix (RTM), Business Truth Table, Field-to-DB Mapping, clean-context Adversarial Verifier-Judge Firewall (`rk-judge`), Dual Scorecards, Golden Eval harness, and Rule Health telemetry.

## [1.0.0] - 2026-12-16

### Added
- Initial PR Stack Triage Radar, L0–L8 Diff Slicer, Guided Reading Tour, Deterministic Probes, Interactive Review Cockpit HTML, and safe Pending Draft review pipeline.
