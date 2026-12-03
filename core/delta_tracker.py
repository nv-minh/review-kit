#!/usr/bin/env python3
"""Incremental Round 2+ Delta Re-Review Tracker (`review-kit.delta.v1`).

Compares a current PR / local-branch review against a prior Review Kit board:
  - Auto-discovers the most recent prior `review.json` for the same PR(s) with an older SHA
  - Fetches or computes the exact file/commit delta between `prev_sha..curr_sha` (read-only)
  - Reconciles findings across rounds into `NEW`, `STILL_OPEN`, and `RESOLVED`
    using fingerprint + line-shift tolerance (+-15 lines)

Python 3.9+ standard library only. Strictly read-only on target repositories.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core import rk_common as rk


def _pr_match_key(pr: Dict[str, Any]) -> Tuple[str, int, str]:
    repo = str(pr.get("repo") or "").strip().lower()
    num = int(pr.get("number") or 0)
    # For real PRs (num > 0), match by (repo, number); for local git diffs (num == 0), scope by branch name
    head = "" if num > 0 else str(pr.get("head") or "").strip().lower()
    return (repo, num, head)


def find_previous_review(
    current_prs: Sequence[Dict[str, Any]],
    state_dir: Path,
    *,
    exclude_run_dir: Optional[Path] = None,
) -> Optional[Path]:
    """Locate the newest prior `review.json` under `<state_dir>/runs/` matching `current_prs` with an older SHA."""
    runs_dir = state_dir / "runs"
    if not runs_dir.is_dir() or not current_prs:
        return None

    target_keys: Dict[Tuple[str, int, str], str] = {}
    for p in current_prs:
        if not isinstance(p, dict):
            continue
        k = _pr_match_key(p)
        # Never auto-match generic unlabeled local diffs across unrelated sessions
        if k[1] == 0 and k[2] in ("", "local", "head"):
            continue
        target_keys[k] = str(p.get("sha") or "").strip()
    if not target_keys:
        return None

    excl_res = exclude_run_dir.resolve() if exclude_run_dir is not None else None
    candidates: List[Tuple[float, Path]] = []
    try:
        for child in runs_dir.iterdir():
            if not child.is_dir():
                continue
            if excl_res is not None and child.resolve() == excl_res:
                continue
            rev_path = child / "review.json"
            if rev_path.is_file():
                try:
                    candidates.append((rev_path.stat().st_mtime, rev_path))
                except OSError:
                    continue
    except OSError:
        return None

    candidates.sort(key=lambda x: x[0], reverse=True)
    for _, rev_path in candidates[:80]:
        try:
            data = json.loads(rev_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict) or not rk._schema_matches(data.get("schema"), "board"):
            continue
        prev_prs = data.get("prs") or []
        for pp in prev_prs:
            if not isinstance(pp, dict):
                continue
            pk = _pr_match_key(pp)
            if pk not in target_keys:
                continue
            prev_sha = str(pp.get("sha") or "").strip()
            curr_sha = target_keys[pk]
            # Prefer a run with a different SHA (true Round 2+), or match when SHA is absent in offline runs
            if not curr_sha or not prev_sha or prev_sha != curr_sha:
                return rev_path
    return None


def fetch_pr_compare_delta(
    owner: str,
    repo: str,
    base_sha: str,
    head_sha: str,
) -> Dict[str, Any]:
    """Fetch read-only GitHub compare delta between `base_sha` and `head_sha`."""
    if not (owner and repo and base_sha and head_sha) or base_sha == head_sha:
        return {}
    try:
        resp = rk.gh_api_json(
            f"/repos/{owner}/{repo}/compare/{base_sha}...{head_sha}",
            "{"
            "status: (.status // \"\"),"
            "ahead_by: (.ahead_by // 0),"
            "commits: [(.commits // [])[] | (.commit.message | split(\"\\n\")[0])],"
            "files: [(.files // [])[] | {filename, status, additions, deletions}]"
            "}",
        )
    except rk.ReviewKitError:
        return {}
    if not isinstance(resp, dict):
        return {}
    return resp


def compute_local_git_delta(
    repo_path: Path,
    base_sha: str,
    head_sha: str,
) -> Dict[str, Any]:
    """Compute read-only local git delta via `git -C <repo_path>`."""
    if not (repo_path.is_dir() and base_sha and head_sha) or base_sha == head_sha:
        return {}
    try:
        names_proc = rk.run_cmd(
            ["git", "-C", str(repo_path), "diff", "--name-status", f"{base_sha}..{head_sha}"],
            check=False,
            timeout=30,
        )
        log_proc = rk.run_cmd(
            ["git", "-C", str(repo_path), "log", "--format=%s", f"{base_sha}..{head_sha}"],
            check=False,
            timeout=30,
        )
    except rk.ReviewKitError:
        return {}
    if names_proc.returncode != 0:
        return {}
    files: List[Dict[str, Any]] = []
    for raw in names_proc.stdout.splitlines():
        parts = raw.strip().split("\t")
        if len(parts) >= 2:
            st = parts[0][:1].upper()
            fn = parts[-1].strip()
            status = {"A": "added", "D": "removed", "R": "renamed"}.get(st, "modified")
            files.append({"filename": fn, "status": status})
    commits = [ln.strip() for ln in log_proc.stdout.splitlines() if ln.strip()] if log_proc.returncode == 0 else []
    return {"status": "local", "ahead_by": len(commits), "commits": commits[:30], "files": files}
