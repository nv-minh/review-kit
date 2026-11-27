# Project Profiles & Customization Guide

Review Kit uses a **5-level fail-closed profile resolution cascade** so you never need to fork or copy-paste the core engine for new repositories.

## 1. Profile Resolution Order

Every `rk` command resolves the active profile in this exact order:

1. **Explicit CLI flag:** `--profile <name|path>` (or legacy `--rules <path>`)
2. **Environment variable:** `$REVIEW_KIT_PROFILE`
3. **In-repo shared profile:** Nearest `<git-root>/.review-kit/profile.json` walking up from `cwd`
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

# Safely refresh repos/topology/ssot later without overwriting trackers or custom_rules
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
   Flags nonexistent paths/evidence, invalid regexes, and noisy rules (`NOISY_WARNING` when >15 files match) before anything is enabled.
4. Applies safely after your review (non-destructive `--refresh` preserves existing trackers & rules):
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

