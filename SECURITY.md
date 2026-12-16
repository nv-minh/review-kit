# Security Policy

## Core Security Invariants

Review Kit is designed to operate safely on sensitive production codebases:

1. **Strictly Read-Only on Target Repositories:** Every git invocation uses `git -C <abs-path>` and read-only subcommands (`diff`, `log`, `grep`, `rev-parse`). Review Kit never edits, commits, checks out, or pushes target repositories.
2. **GitHub Pending / Draft Reviews Only:** `rk action --apply-draft-review` intentionally omits the `event` field (`APPROVE`, `REQUEST_CHANGES`, `COMMENT`) and fails closed if `event` is ever present. Draft comments remain private until a human reviewer submits them on GitHub.
3. **Zero External Runtime Dependencies:** Core engine, stack packs, exporters, and installer use Python 3.9+ standard library only (`dependencies = []`).
4. **Local-Only Monthly Audit Ledger:** Monthly audit events (`$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl`) are stored strictly on the local machine with zero network telemetry, never record raw source diffs or code snippets, and automatically scrub high-confidence credential patterns (`AKIA...`, `ghp_...`, `github_pat_...`, `xox...`, `sk_live_...`, `AIza...`, `Bearer ...`, PEM blocks). Disable anytime via `REVIEW_KIT_AUDIT_LOG=0` or `--no-audit-log`.
5. **Fail-Closed HTML & Regex Guards:**
   - All custom regex rules and `import_boundary` `re:` patterns pass a deterministic ReDoS guard (`check_regex_safety`).
   - The built-in probes are not covered by `check_regex_safety`.
   - Instead, the security pack never runs a heuristic regex on more than the first 4000 characters of a changed line (`core/regex_guard.py`).
   - Download-and-execute detection is written as linear steps, and `tests/test_regex_budget.py` asserts a one second budget on 20k-character hostile lines.
   - Provider-token patterns have a fixed literal prefix and no nested quantifiers, so they scan up to 256 KB of a line.
   - Findings never re-publish a detected credential: snippets show the first four characters followed by `***`.
   - Board rendering escapes embedded JSON safely for `<script type="application/json">`, blocks `javascript:` / unsafe URL schemes, and validates allowed directory roots (`os.sep` safe) plus image magic bytes (`PNG`/`JPEG`/`WEBP`) before inlining local screenshots.

## Trust model for profiles

A profile can run code (`custom_probes`), hide files from the gate (`generated_patterns`, `layers`, `disabled_rules`), widen file reads (`ssot.*`) and choose which tenant receives your tracker credentials (`trackers.*`).
So who wrote the profile decides how much of it Review Kit honors.

| Source | Trust |
|---|---|
| `--profile <path\|name>`, `--rules`, `$REVIEW_KIT_PROFILE` | trusted: the operator named it |
| `~/.config/review-kit/profiles/`, built-in `profiles/` | trusted |
| `<repo>/.review-kit/profile.json` found by cwd discovery | **untrusted by default** |

An untrusted repo profile lives in the tree under review, so the PR author controls it.
Only declarative fields are honored: `schema`, `id`, `extends` (named user or built-in profiles only), `brand`, `owner`, `repos`, `platform_repos`, `topology`, `consumer_map`, `coding_conventions`, `custom_rules`.
Every other field is dropped.
Each drop is printed to stderr and recorded in the receipt `warnings` and in the profile `_meta.warnings`.
`custom_probes` are never executed from an untrusted profile.

To honor the full profile for a repository you control, opt in explicitly:

- `rk --trust-repo-profile <command> ...`, or
- `REVIEW_KIT_TRUST_REPO_PROFILE=1`.

Do not set this in CI that reviews pull requests from forks or untrusted branches.
In that setup keep the profile outside the checkout and pass `--profile <path>`.

Discovery never walks above the git root.
A profile above it (for example a workspace-level one) is reported as a warning and is not applied automatically.

## Reporting a Vulnerability

If you discover a security issue (for example, an XSS bypass in HTML templates, path traversal, regex DoS bypass, or accidental credential exposure in logs), please open a private security advisory on GitHub or report it responsibly to the repository maintainers before disclosing publicly.
