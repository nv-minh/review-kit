---
name: rk-triage
description: "Scan open PRs across configured or explicit repos, build stack DAG & conflict map, rank review order, and open the PR Triage Radar."
user-invocable: true
---

# rk-triage

Scan open PRs for any project (auto-using the active profile's `repos[]` or explicit `--repos` / `--prs`), compute the stack dependency DAG (branch bases + optional contract pins), strip generated noise (`L8`), detect sibling overlaps/conflicts, and render the interactive **PR Triage Radar**.

## Command

```sh
RUN="${REVIEW_KIT_STATE_DIR:-$HOME/.local/state/review-kit}/runs/triage-$(date +%Y%m%d-%H%M)"
mkdir -p "$RUN"

# Option A: Use active profile repos (or --profile <name>)
rk triage [--profile <name>] [--author <login>] [--query <text>] [--check-conflicts] --out "$RUN/triage.json"

# Option B: Explicit repos or PR URLs (zero-config)
rk triage --repos owner/repo-a,owner/repo-b --out "$RUN/triage.json"
rk triage --prs <pr-url-1> <pr-url-2> --check-conflicts --out "$RUN/triage.json"

# Render and open
rk render "$RUN/triage.json" --open
```

## Output Summary Rules

- Report top-3 recommended PRs in topological order (stack roots first), flagging `BLOCKER`/`CRITICAL` risk items, merge conflicts, and real vs. generated LOC stripped.
- When the user picks PR(s) from the Triage Radar, invoke **`rk-orchestrator`** on the selected PR URLs.
