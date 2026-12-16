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
| `review-kit.slice.v1` | `mint-diff-slice.v1` | `rk slice` | Compact unified patches (`L0`–`L8`), Reading Tour, PR/issue/screen signals, optional `delta_context` |
| `review-kit.investigation.v1` | `mint-context-investigation.v1` | `rk investigate` | Multi-hop GitHub Issues, Jira, Confluence, Drive, Figma discovery + MCP plans |
| `review-kit.spec.v1` | `mint-spec-contract.v1` | `rk spec` | Normalized requirements (`REQ-*`), business rules, field mappings, UI states |
| `review-kit.impact-probe.v1` | `mint-impact-probe.v1` | `rk probe` | Zero-token universal + security + stack + project probes, Impact Vector, Architecture Flow |
| `review-kit.security.v1` | *(new in v3.4)* | `rk security` | Diff-scoped OSV.dev SCA findings, optional external SAST/Secrets/IaC scanner hits, normalized SARIF 2.1.0 ingestion & `scanner_status[]` |
| `review-kit.lens.v1` | `mint-lens-output.v1` | `rk quality`, `rk-*` LLM lenses (`rk-sec`, ...) | Specialist findings (optional `cwe`, `owasp`, `scanner`, `exploit_scenario`, `corroborated_by`), RTM coverage, truth table, tour patches |
| `review-kit.llm-pack.v1` | `mint-llm-pack.v1` | `rk pack` | Token-budgeted LLM context pack (`prod_diffs`, `test_index`, `routing`, `security_surface`, `spec_digest`) |
| `review-kit.brief.v1` | `mint-ticket-brief.v1` | `rk-brief`, `rk verify` | Zero-context Ticket Onboarding Brief (Biz + Tech + Intent vs Diff + Questions) |
| `review-kit.judge.v1` | `mint-judge-verdicts.v1` | `rk-judge` | Adversarial `KEEP` / `DROP` / `DOWNGRADE` verdicts per finding ID (`lens`-scoped; `new_severity`; cannot drop or re-grade tool-origin or protected findings) |
| `review-kit.board.v1` | `mint-review-board.v1` | `rk verify` | Verified Dual-Scorecard Review Cockpit payload (`project_brand`, findings, RTM, tour) |
| `review-kit.triage.v1` | `mint-triage-board.v1` | `rk triage` | Ranked PR stack DAG (`stack_order`, edges, conflicts, LOC breakdown) |
| `review-kit.decisions.v1` | `mint-review-decisions.v1` | Cockpit HTML | Submitted reviewer actions (`comment`, `question`, `fix`, `followup`, `dismiss`) |
| `review-kit.rule-metrics.v1` | `mint-rule-metrics.v1` | `rk action` | Idempotent per-rule dismiss-rate health telemetry (Tricorder pattern) |
| `review-kit.audit-event.v1` | *(new in v3.3)* | `rk prepare`, `verify`, `action`, `audit note` | Privacy-safe append-only monthly ledger event (`audit/events-YYYY-MM.jsonl`) |
| `review-kit.audit-report.v1` | *(new in v3.3)* | `rk audit summary` | Monthly retrospective KPIs, MoM deltas, rule precision leaderboard, hotspots & action plan |
