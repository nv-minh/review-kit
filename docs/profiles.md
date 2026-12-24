# Project Profiles & Customization Guide

Review Kit uses a **5-level fail-closed profile resolution cascade** so you never need to fork or copy-paste the core engine for new repositories.

## 1. Profile Resolution Order

Every `rk` command resolves the active profile in this exact order:

1. **Explicit CLI flag:** `--profile <name|path>` (or legacy `--rules <path>`). A bare name or profile `id` is looked up among your profiles, the built-in ones and this repository's own, never as a folder in the current directory; write a local path as `./folder`
2. **Environment variable:** `$REVIEW_KIT_PROFILE`
3. **In-repo shared profile:** Nearest `<git-root>/.review-kit/profile.json` walking up from `cwd` (never above the git root). It is untrusted by default: only declarative fields apply and `custom_probes` never run. A pull request that changes it gets the finding `SEC-REVIEW-CONFIG`. Opt in with `--trust-repo-profile` or `REVIEW_KIT_TRUST_REPO_PROFILE=1` (see `SECURITY.md`). While it is untrusted, one of your own profiles that matches the PR (step 4) goes first
4. **Automatic PR `owner/repo` match:** Scans `~/.config/review-kit/profiles/*/profile.json` and built-in `profiles/*/profile.json` for a profile whose `repos[].github` matches the target PR URL
5. **Zero-Config Default Fallback:** Built-in `profiles/default/profile.json` (auto-infers `owner` from PR URL, activates stack packs by touched file extensions, enables GitHub Issues + Figma, and auto-discovers `REVIEW.md` / `AGENTS.md` / `CLAUDE.md` in local clones)

## 2. Quick Onboarding: Deterministic (`rk init`) or AI-Assisted (`/rk-onboard`)

### Option 1 — Instant Deterministic Onboarding (`rk init`)
Generate a minimal profile extending `default` (including deterministic cross-repo `topology.edges[]` and topological `stack_order`) in under 5 seconds:

```sh
# Team-shared profile committed inside the repository
rk init /path/to/my-repo

# Personal profile stored under ~/.config/review-kit/profiles/<id>/
# (keeps client or upstream repos completely untouched)
rk init /path/to/my-workspace --personal --brand "Acme Payments"

# Refresh later: adds new repos, links and docs, and updates where they are. Nothing that you wrote is reset or removed;
# repos and links that this scan did not find are kept and listed, so that you can delete what is really gone.
rk init /path/to/my-workspace --personal --refresh

# Validate and inspect active profiles
rk profile list
rk profile validate --profile acme-payments
```

### Option 2 — AI-Assisted Deep Workspace Onboarding (`/rk-onboard`)
For multi-repo workspaces with implicit links (GraphQL codegen, BFF→gRPC wrappers, Helm/Terraform deploy references, and conventions documented in `REVIEW.md`/`AGENTS.md`), invoke the **`rk-onboard`** skill in Claude Code, Antigravity, or Codex:

1. Runs zero-token `rk init --scan-pack <workspace> --out "$RUN/onboard-pack.json"`.
2. AI inspects the compact pack + a few targeted manifests/docs and writes `$RUN/profile-draft.json` with evidence-backed `topology.edges[]` and separated `proposed_rules[]`.
3. Runs the 4-gate deterministic verifier & codebase dry-run:
   ```sh
   rk profile verify-draft "$RUN/profile-draft.json" --workspace /path/to/my-workspace
   ```
   Flags nonexistent paths/evidence, invalid or slow regexes (`NOT_RUN`), and noisy rules (`NOISY_WARNING` when >15 files match) before anything is enabled.
4. Applies safely after your review (`--refresh` keeps everything in the existing profile and adds to it):
   ```sh
   rk profile apply-draft "$RUN/profile-draft.json" --workspace /path/to/my-workspace \
     --personal --refresh --accept-rules RULE-1,RULE-2 --apply
   ```

## 3. Minimal `profile.json` Structure

Because profiles inherit from `"extends": "default"`, you only declare what is unique to your project:

```json
{
  "schema": "review-kit.profile.v1",
  "id": "acme-payments",
  "extends": "default",
  "brand": {
    "name": "Acme Payments",
    "short": "ACME",
    "ui_lang": "vi",
    "comment_lang": "en",
    "default_actor": "Acme Operator"
  },
  "workspace_root": "~/Workspace/acme",
  "owner": "acme-corp",
  "repos": [
    {
      "name": "payments-api",
      "github": "acme-corp/payments-api",
      "local_path": "payments-api",
      "stack_order": 1,
      "role": "backend",
      "languages": ["go", "sql"],
      "default_branch": "main"
    },
    {
      "name": "payments-web",
      "github": "acme-corp/payments-web",
      "local_path": "payments-web",
      "stack_order": 2,
      "role": "frontend",
      "languages": ["ts"],
      "default_branch": "main"
    }
  ],
  "stacks": ["auto"],
  "ssot": {
    "always": ["payments-api/REVIEW.md"],
    "by_language": {
      "go": ["payments-api/docs/go-standards.md"],
      "ts": ["payments-web/docs/fe-conventions.md"]
    },
    "local_spec_dirs": ["payments-api/docs/rfcs"]
  },
  "trackers": {
    "github_issues": { "enabled": true },
    "atlassian": { "enabled": false, "site": "", "space_key": "", "folders": {} },
    "figma": {
      "enabled": true,
      "files": {},
      "client_frameworks": "react,nextjs",
      "client_languages": "typescript,css"
    }
  }
}
```

### Inheritance Merge Helpers
When extending `"default"`, you can augment lists without copying the entire default table:
- `layers`: merged by layer `id`; use `"patterns_append": [...]` inside a layer entry to add patterns cleanly.
- `generated_patterns_append`: appends extra `L8` generated file regexes.
- `protected_rule_prefixes_append`: appends rule prefixes exempt from historical dismissal auto-suppression.
- `rule_aliases`: maps canonical rule IDs (e.g. `RK-STALE-BASE`, `PROTO-PIN-UNRELEASED`) to project-specific legacy rule IDs.

## 4. Zero-Code Declarative Rules (`custom_rules[]`) — 4 Modes

Add project conventions directly in JSON without writing any Python.
A rule whose regex contains a loop that can match one text in several ways, such as `(\w+)+` or `(\w|\w\w)+`, is refused, because it could keep Review Kit busy forever (ReDoS).

`severity` is `BLOCKER`, `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`.
`confidence` is a number from 0 to 100 (90 when it is missing), and findings below 50 are not shown.

- **`mode: "forbid"`** *(default)* — flag added lines matching `pattern` (supports `exclude_pattern`, `allow_capture_tokens`, `require_absence_in_file`).
- **`mode: "require_in_file"`** — enforce positive house invariants: when an added line matches `trigger_pattern` (e.g., new mutating handler), verify `must_contain_pattern` exists in the changed hunks or file on disk (e.g., `authz.Check(`).
- **`mode: "import_boundary"`** — enforce architectural layering (`forbidden_imports[]` or `allowed_imports[]`, e.g., handlers must not directly import repositories).
- **`mode: "naming"`** — enforce naming style (`filename_regex`) on newly added files (e.g., `^use[A-Z][A-Za-z0-9]*\.ts$` inside `src/hooks/`).

```json
"custom_rules": [
  {
    "id": "ACME-HANDLER-NO-REPO",
    "mode": "import_boundary",
    "track": "quality",
    "severity": "HIGH",
    "file_glob": "internal/handler/*.go",
    "forbidden_imports": ["internal/repository"],
    "title": "Handler must call usecase instead of importing {match} directly"
  }
]
```

`rk-judge` also reads the findings of these rules. When it disproves one and gives a reason:

- The finding stays on the review page, last in the list, with the reason.
- It does not count in the scores, the verdict, the checks for you and the questions for the author. The headline says how many findings were left out.
- `--fail-on` still stops on it, because text in a pull request could talk an AI into dropping a finding. To open the gate, correct the pattern, for example with `exclude_pattern`.

A finding always counts when it is a `BLOCKER`, is about security or business, or has one of the `protected_rule_prefixes`.
The `category` of a rule says what it is about: `SECURITY`, `BIZ`, `CORRECTNESS`, `IMPACT`, `QUALITY` or `TEST`.
Without a `category`, a rule counts as one about security when its texts use a word such as "permission" or "token".
A rule with a `cwe` or `owasp` is always about security.

## 5. Project Golden Patterns (`coding_conventions[]`)

Capture established positive house style and idioms directly in `profile.json` — mined automatically from linter configs and real exemplar files during `rk-onboard`, and verified on disk by `rk profile verify-draft`:

```json
"coding_conventions": [
  {
    "id": "CONV-GO-LAYER",
    "title": "Thin handler -> usecase -> repository flow",
    "languages": ["go"],
    "repos": ["payments-api"],
    "layers": ["L3", "L5"],
    "good_pattern": "Handlers validate input, call a usecase interface, and map domain errors; SQL stays in repository.",
    "anti_pattern": "Direct DB queries or multi-step domain orchestration inside transport handlers.",
    "exemplars": ["payments-api/internal/handler/create_payment.go"],
    "severity": "MEDIUM"
  }
]
```

During reviews, `rk pack` filters `coding_conventions[]` strictly by touched `languages`, `repos`, and `layers`, injecting only relevant conventions (~120–250 tokens) into `llm-pack.json -> project_conventions[]` for `rk-quality`, `rk-audit`, and `rk-judge`.

### State your time limits here

`rk-audit` compares the largest input of each entry point with the time after which it is stopped. That time often stands in no ticket and no design. Then the review asks the author, in every pull request. State it once, and the lens uses it:

```json
{
  "id": "CONV-REQUEST-TIME",
  "title": "A request is stopped after 25 seconds",
  "repos": ["payments-api"],
  "good_pattern": "Every request ends within 25 seconds. Work that grows with the size of a file or a table runs in a job.",
  "severity": "HIGH"
}
```

The lenses get the first 120 characters of `title` and the first 260 of `good_pattern`, so put the number there.

## 6. Security Scanning & Supply-Chain Policy (`security`)

Configure built-in diff security probes, diff-scoped OSV.dev SCA, optional external scanners (`semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `gosec`, `bandit`, `zizmor`), and corporate package registries:

```json
{
  "security": {
    "enabled": true,
    "scanners": "auto",
    "sca": "auto",
    "allowed_registries": ["npm.internal.company.com"],
    "private_package_prefixes": ["github.com/acme-internal/", "@acme-internal/"],
    "exclude_fp_categories": ["theoretical_dos", "generic_rate_limit"]
  }
}
```

Detected secrets are always reported as `BLOCKER` findings.
There is no switch to relax that, and the former `fail_on_secret` key was never read by any code, so it has been removed.

## 7. Disabling Specific Built-In Rules (`disabled_rules[]`)

Any built-in or stack rule can be selectively turned off at the profile level or inside `stacks_config.<stack>`:

```json
{
  "disabled_rules": ["QUAL-GO-DOC"],
  "stacks_config": {
    "infra": {
      "disabled_rules": ["INFRA-DOCKER-LATEST"]
    }
  }
}
```

## 8. Structural Python Probes (`custom_probes[]`)

For cross-file or multi-line structural invariants (like tenant authorization checks, SQL-vs-stub parity, or cross-repo Helm chart verification), place a `probes.py` next to `profile.json` and list `"custom_probes": ["probes.py"]`.

When the file is missing or ends with an error, the review stops with exit code 2, and the message names the file and the line.

The findings of a probe are treated like those of [`custom_rules`](#4-zero-code-declarative-rules-custom_rules--4-modes): one that `rk-judge` disproves with a reason stays on the page and no longer counts, unless it is about security or business. In a probe, a word such as "permission" in the texts is enough for that, whatever the `category` says. The name of a source file does not count as such a word. To decide it yourself, pass `custom_rule` to `ctx.add_finding`: with `False`, the finding always counts.

See [profiles/_template/probes.py.example](../profiles/_template/probes.py.example) and the multi-repo reference profile at [profiles/example-microservices/probes.py](../profiles/example-microservices/probes.py).

## 9. How Much of the Tickets and Documents Is Read (`discovery_limits`)

These are the defaults. A profile only needs the ones that it changes.

| Key | Default | At most so many |
|---|---|---|
| `max_jira_issues` | 10 | Jira tickets: those of the pull request, then the epic, then sub-tasks and the tickets that these name, then those that another document or a new line of the code links |
| `max_github_issues` | 8 | GitHub issues: those that the pull request names, then the ones that its own issues name, then those that another document or a new line of the code links |
| `max_search_queries` | 12 | searches for pages |
| `max_tree_expansions` | 4 | pages whose child pages are looked up, two levels deep |
| `max_confluence_pages` | 30 | Confluence pages that are read |
| `max_figma_nodes` | 6 | Figma designs. One that somebody has saved does not count |
| `max_figma_design_context_nodes` | 2 | Figma designs that the agent reads in full. Of the others it gets an outline |
| `max_document_chars` | 24000 | characters of all documents together in `spec-pack.json`. Only `rk-biz` and `rk-brief` read them, and `spec-texts/` has each document as a whole |
| `max_total_spec_requirements` | 60 | requirements in `spec-contract.json`, besides those of the ticket and those with an ID |
| `max_reqs_per_primary_doc` | 45 | requirements of a page with a relevance of 80 to 99, or of a design that no document of the pull request links |
| `max_reqs_per_background_doc` | 15 | requirements of an epic, a linked ticket, an issue that is only mentioned, or any other page |

`min_relevance_score` (45) is the relevance, from 0 to 100, that a page needs to be read. A page with less is only read after all others, when another page links it or when it stands below one. Then the links of each page and the pages below it take turns, so a long list does not push out a short one.

The places go first to what the pull request, its ticket or its issue links itself, and to what you name on the command line. Then comes what is closest to the change. What the documents only link for other screens comes last, and is no gap in the spec when there is no place for it. What does not exist gives its place to the next one, but only as often as there are places.

What is over a limit is not lost in silence: the page and `spec-contract.json` name each document with the limit that stopped it, so you know which one to raise.

The documents of the pull request itself have a relevance of 100 and no limit of their own: its ticket or issue, the pages and designs that the ticket or the description links, and the files of `--doc`.
Up to 80 requirements of the ticket itself are kept, whatever `max_total_spec_requirements` says. All other places go to what is closest to the change, wherever it comes from: a page that only a search found can say more about the change than a workbook with all screens.
The [CLI Reference](cli-reference.md#tickets-and-documents) says what stays when the places run out.

## 10. Where Tickets, Documents and Team Rules Are (`trackers`, `signals`, `ssot`)

| Key | Meaning |
|---|---|
| `trackers.atlassian.site` | Your Atlassian site, such as `acme` or `acme.atlassian.net`. The tickets and pages of a change are looked up there, unless the profile also has `"enabled": false`. Without a site, the page names the ticket as not read. |
| `trackers.atlassian.space_key` | The Confluence space of the project, such as `PAY`. Pages about the screens and operations of a change are searched there. Without it, the whole site is searched. |
| `trackers.atlassian.folders` | The numbers of the pages below which such pages are: `fe_prds`, `mapping_docs` and `screen_testcases` for a screen, `api_docs` for an operation. Then only these are searched. |
| `signals.ticket_key_pattern` | A regex for the ticket keys of your project. Without one, `PAY-7` and `P2P-34` are tickets, and names such as `AC-1`, `UTF-8` or `API-12` are not. When your project has such a key, name it: `"\\b(API-\\d+)\\b"`. `\\w` and `\\b` know ASCII letters only, so the key may stand next to a Japanese word, and also next to an underscore, as in `PAY-7_orders`. |
| `ssot.local_spec_dirs` | Folders with specs. The folders below them are searched too, except hidden ones, `node_modules`, and `vendor`, `dist` and `build` next to a file such as `package.json`. |
| `ssot.external_sources` | A Markdown file with the links to the documents of each ticket: below a heading such as `## PAY-7`, in a table, or in a line that names the ticket. |
| `ssot.always`, `ssot.by_language` | Documents with the rules of the team. The lenses open them. |
| `ssot.auto_discover_repo_docs` | What such documents are called in a repository: `REVIEW.md`, `AGENTS.md`, `CLAUDE.md` and `CONTRIBUTING.md`. They are used when there is no document of `always` or `by_language`. |

- Paths are relative to `workspace_root`. `rk prepare` prints a warning for a path that does not exist.
- A file in `local_spec_dirs` belongs to the change when its path or its first 400 characters name the ticket. One that names it further down is background, like an epic.
- The page says so when no file of such a folder names the ticket, or when nobody can look into a file, for example a PDF without the ticket in its name.
