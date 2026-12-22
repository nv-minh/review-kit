# Security Policy

## Core Security Invariants

Review Kit is designed to operate safely on sensitive production codebases:

1. **Strictly Read-Only on Target Repositories:** Every git invocation uses `git -C <abs-path>` and read-only subcommands (`diff`, `log`, `grep`, `rev-parse`). Review Kit never edits, commits, checks out, or pushes target repositories.
2. **GitHub Pending / Draft Reviews Only:** `rk action --apply-draft-review` intentionally omits the `event` field (`APPROVE`, `REQUEST_CHANGES`, `COMMENT`) and fails closed if `event` is ever present. Draft comments remain private until a human reviewer submits them on GitHub.
3. **Zero External Runtime Dependencies:** Core engine, stack packs, exporters, and installer use Python 3.9+ standard library only (`dependencies = []`).
4. **Local-Only Monthly Audit Ledger:** Monthly audit events (`$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl`) are stored strictly on the local machine with zero network telemetry, never record raw source diffs or code snippets, and automatically scrub every credential format the secret scanner recognises (one shared list in `core/secret_patterns.py`), `Bearer ...` tokens, passwords in connection strings and private keys. Disable anytime via `REVIEW_KIT_AUDIT_LOG=0` or `--no-audit-log`.
5. **Fail-Closed HTML & Regex Guards:**
   - All custom regex rules and `import_boundary` `re:` patterns pass a deterministic ReDoS guard (`check_regex_safety`).
     It refuses every loop that can match one text in several ways, such as `(a+)+` or `(\w|\w\w)+`, because the time of such a loop can double with every few characters.
     An expression that is only slow, for example `\w+\s*\w+\s*x`, passes.
   - The built-in probes are not covered by `check_regex_safety`.
   - Instead, the security pack never runs a heuristic regex on more than the first 4000 characters of a changed line (`core/regex_guard.py`).
   - Download-and-execute detection is written as linear steps, and `tests/test_regex_budget.py` asserts a one second budget on 20k-character hostile lines.
   - Provider-token patterns have a fixed literal prefix and no nested quantifiers, so they scan up to 256 KB of a line.
   - Findings never re-publish a detected credential, whichever rule, model lens or imported SARIF reported them: the text shows the first four characters followed by `***`. The diffs on the review page and in `review.json` are masked too. `slice.json` and `llm-pack.json` in the run folder hold the diff as it is.
   - Board rendering escapes embedded JSON safely for `<script type="application/json">`, blocks `javascript:` / unsafe URL schemes, and validates allowed directory roots (`os.sep` safe) plus image magic bytes (`PNG`/`JPEG`/`WEBP`) before inlining local screenshots.

## Trust model for profiles

A profile can run code (`custom_probes`), hide files from the gate (`generated_patterns`, `layers`, `disabled_rules`), widen file reads (`ssot.*`) and choose which tenant receives your tracker credentials (`trackers.*`).
So who wrote the profile decides how much of it Review Kit honors.

| Source | Trust |
|---|---|
| `--profile <path\|name>`, `--rules`, `$REVIEW_KIT_PROFILE` | trusted: the operator named it. A bare name never matches a folder in the current directory (write `./folder`) |
| `~/.config/review-kit/profiles/`, built-in `profiles/` | trusted |
| `<repo>/.review-kit/profile.json` found by cwd discovery | **untrusted by default** |

An untrusted repo profile lives in the tree under review, so the PR author controls it.
Only declarative fields are honored: `schema`, `id`, `extends` (named user or built-in profiles only), `brand`, `owner`, `repos`, `platform_repos`, `topology`, `consumer_map`, `coding_conventions`, `custom_rules`.
Inside `repos` and `platform_repos`, `skip_layers`, `skip_l4_prefixes` and `local_path` are dropped as well, because they hide files or point outside the checkout.
Every other field is dropped.
Each drop is printed to stderr and recorded in the receipt `warnings` and in the profile `_meta.warnings`.
`custom_probes` are never executed from an untrusted profile.
If one of your own profiles covers the repository of the PR, it is used instead of the untrusted one.
The `profile_id` that one stage records for the next is only compared with known profiles; it is never opened as a path.
A pull request that changes `.review-kit/` is reported (`SEC-REVIEW-CONFIG`), as HIGH when its review uses that profile.
When the profile is untrusted, the lenses do not get its conventions in that review.

To honor the full profile for a repository you control, opt in explicitly:

- `rk --trust-repo-profile <command> ...`, or
- `REVIEW_KIT_TRUST_REPO_PROFILE=1`.

Do not set this in CI that reviews pull requests from forks or untrusted branches.
In that setup keep the profile outside the checkout and pass `--profile <path>`.

Discovery never walks above the git root.
A profile above it (for example a workspace-level one) is reported as a warning and is not applied automatically.

## Other input the PR author controls

- **What is hidden from the diff.** `.gitattributes` in the branch cannot make a text file disappear (`-diff`, `binary`): in a local review such files are diffed again as text. A source file that the diff does not show, because of a NUL byte, UTF-16 or `.gitattributes` on GitHub, is reported as not read (`REV-UNREAD-FILE`). A carriage return cannot forge a diff header. One inside a source line is reported, and so is code that starts after 150 or more columns of white space (`SEC-TROJAN-SOURCE`).
- **What is called generated.** The path decides this, and the author chooses the path. So the rules for known tokens, hidden characters and dangerous calls read generated code too, up to 2 million characters per review. A new Go or Python file that no generator has signed is reviewed as ordinary code.
- **What is too long to read.** A line of code over 4,000 characters, and generated code over the limit, is named in the warnings. The verdict is then not LOOKS_GOOD.
- **Settings of the scanners.** gitleaks does not get the `.gitleaks.toml` or `.gitleaksignore` of the pull request. A change of these and of similar files is reported (`SEC-REVIEW-CONFIG`).
- **Who may supply the spec.** Tickets and requirements are taken from the PR title, body and branch, and from linked issues. Comments count only when GitHub says their author is an owner, member or collaborator of the repository, or when they come from the author of that PR or issue. Anyone else's comment is ignored.
- **What the pull request links to.** `rk` reads the issues, tickets, pages and designs that the description names, with the accounts of the person who runs the review. The author may not be allowed to see them, for example an issue of a private repository. Their text goes to `spec-contract.json`, `llm-pack.json` and the board, and a lens can quote it in a finding. When the author is a stranger, read the comments with that in mind before you send them, or pass `--no-investigate`. In CI, use a token that can read only this repository.

## Reporting a Vulnerability

If you discover a security issue (for example, an XSS bypass in HTML templates, path traversal, regex DoS bypass, or accidental credential exposure in logs), please open a private security advisory on GitHub or report it responsibly to the repository maintainers before disclosing publicly.
