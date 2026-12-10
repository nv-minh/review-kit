# Security Policy

## Core Security Invariants

Review Kit is designed to operate safely on sensitive production codebases:

1. **Strictly Read-Only on Target Repositories:** Every git invocation uses `git -C <abs-path>` and read-only subcommands (`diff`, `log`, `grep`, `rev-parse`). Review Kit never edits, commits, checks out, or pushes target repositories.
2. **GitHub Pending / Draft Reviews Only:** `rk action --apply-draft-review` intentionally omits the `event` field (`APPROVE`, `REQUEST_CHANGES`, `COMMENT`) and fails closed if `event` is ever present. Draft comments remain private until a human reviewer submits them on GitHub.
3. **Zero External Runtime Dependencies:** Core engine, stack packs, exporters, and installer use Python 3.9+ standard library only (`dependencies = []`).
4. **Local-Only Monthly Audit Ledger:** Monthly audit events (`$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl`) are stored strictly on the local machine with zero network telemetry, never record raw source diffs or code snippets, and automatically scrub high-confidence credential patterns (`AKIA...`, `ghp_...`, `github_pat_...`, `xox...`, `sk_live_...`, `AIza...`, `Bearer ...`, PEM blocks). Disable anytime via `REVIEW_KIT_AUDIT_LOG=0` or `--no-audit-log`.
5. **Fail-Closed HTML & Regex Guards:**
   - All custom regex rules and `import_boundary` `re:` patterns pass a deterministic ReDoS guard (`check_regex_safety`).
   - Board rendering escapes embedded JSON safely for `<script type="application/json">`, blocks `javascript:` / unsafe URL schemes, and validates allowed directory roots (`os.sep` safe) plus image magic bytes (`PNG`/`JPEG`/`WEBP`) before inlining local screenshots.

## Reporting a Vulnerability

If you discover a security issue (for example, an XSS bypass in HTML templates, path traversal, regex DoS bypass, or accidental credential exposure in logs), please open a private security advisory on GitHub or report it responsibly to the repository maintainers before disclosing publicly.
