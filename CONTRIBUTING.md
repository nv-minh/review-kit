# Contributing to Review Kit

Contributions are welcome — especially new **Stack Packs**, **Tracker Adapters**, **Golden Eval Cases**, and UI/UX refinements!

## Design Principles

1. **Zero third-party Python dependencies:** Everything under `core/`, `packs/`, and `install.py` must run on **Python 3.9+ standard library only**.
2. **Core stays 100% project-agnostic:** Never add company names, private repo names, hardcoded ticket prefixes, or local machine paths inside `core/`, `packs/`, `assets/`, or `skills/`. Project-specific conventions belong in a **Project Profile** (`profiles/<name>/` or `<repo>/.review-kit/`).
3. **Strictly read-only on target repositories:** Never run `cd` into git repositories (always `git -C <abs-path>`), never edit target repo files, and never publish GitHub PR reviews automatically (Pending/Draft only — never set `event`).
4. **Deterministic-First & High Precision:** Every deterministic probe must maintain **≥ 90% Precision & Recall** on the golden eval suite (target **100%**). Always pair a new positive probe test with a false-positive gauntlet fixture!

## How to Extend Review Kit

### 1. Add a Declarative Rule (Zero Python)
For pattern-based conventions (forbidden imports, deprecated SDKs, route wrapper constraints), add an entry to `custom_rules[]` in your project's `profile.json`. See [docs/profiles.md](docs/profiles.md).

### 2. Add a Reusable Stack Pack
1. Create `packs/stacks/<lang>.py` implementing `run_impact_probes(ctx)` and/or `run_quality_probes(ctx)`.
2. Register the module in `core/probe_runner.py` (`STACK_MODULES`) and add auto-detection in `packs/stacks/__init__.py` (`detect_active_stacks`).
3. Add both positive cases and clean false-positive gauntlet cases in `evals/core-cases/` and `tests/`.
   Each golden case lists every finding it expects in `expected_findings`, one `SEVERITY RULE-ID repo:file:line` string per finding, so a wrong line, severity or duplicate also fails `--strict`.

### 3. Add a Tracker Adapter
1. Create `packs/trackers/<tracker>.py` (e.g., Linear, Notion, GitLab Issues) following `packs/trackers/github_issues.py`.
2. Wire it into `core/context_investigator.py` and `core/spec_ingest.py` behind a `profile.trackers.<tracker>.enabled` toggle.
3. Add offline mock-fetcher tests in `tests/`.

## Running the Full Verification Gate

Before opening a pull request, run:

```sh
make check
```

This runs bytecode compilation, profile validation, all unit/integration tests, and both strict golden regression suites (`evals/core-cases` and `evals/example-cases`). It needs nothing but Python.

CI also runs a linter, a type checker and a minimum test coverage. To run them yourself (these tools need Python 3.10 or later):

```sh
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
make static coverage PYTHON=.venv/bin/python
```
