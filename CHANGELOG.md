# Changelog

All notable changes to Review Kit are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
