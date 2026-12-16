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


def _pr_match_key(pr: Dict[str, Any]) -> Tuple[str, str, int, str]:
    owner = str(pr.get("owner") or "").strip().lower()
    repo = str(pr.get("repo") or "").strip().lower()
    try:
        num = int(pr.get("number") or 0)
    except (TypeError, ValueError):
        num = 0
    # For real PRs (num > 0), match by (owner, repo, number); for local git diffs (num == 0), scope by branch name
    head = "" if num > 0 else str(pr.get("head") or "").strip().lower()
    return (owner, repo, num, head)


def _pr_keys_match(a: Tuple[str, str, int, str], b: Tuple[str, str, int, str]) -> bool:
    """Keys match when repo/number/head agree and owners agree (an unknown owner, as in older boards, is a wildcard)."""
    return a[1:] == b[1:] and (a[0] == b[0] or not a[0] or not b[0])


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

    target_keys: Dict[Tuple[str, str, int, str], str] = {}
    for p in current_prs:
        if not isinstance(p, dict):
            continue
        k = _pr_match_key(p)
        # Never auto-match generic unlabeled local diffs across unrelated sessions
        if k[2] == 0 and k[3] in ("", "local", "head"):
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
            matched_key = next((tk for tk in target_keys if _pr_keys_match(pk, tk)), None)
            if matched_key is None:
                continue
            prev_sha = str(pp.get("sha") or "").strip()
            curr_sha = target_keys[matched_key]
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
            ["git", "-C", str(repo_path), "diff", "--name-status", "-z", "--no-ext-diff", f"{base_sha}..{head_sha}"],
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
    # -z output: NUL-separated tokens, status then one path (two for rename/copy). Paths are
    # never C-quoted, so non-ASCII names survive verbatim.
    tokens = names_proc.stdout.split("\0")
    i = 0
    while i < len(tokens):
        st = tokens[i][:1].upper()
        i += 1
        if not st:
            continue
        npaths = 2 if st in ("R", "C") else 1
        paths = tokens[i:i + npaths]
        i += npaths
        if len(paths) != npaths or not paths[-1]:
            continue
        status = {"A": "added", "D": "removed", "R": "renamed"}.get(st, "modified")
        files.append({"filename": paths[-1], "status": status})
    commits = [ln.strip() for ln in log_proc.stdout.splitlines() if ln.strip()] if log_proc.returncode == 0 else []
    return {"status": "local", "ahead_by": len(commits), "commits": commits[:30], "files": files}


def build_delta_context(
    prev_review_path: Path,
    current_prs: Sequence[Dict[str, Any]],
    *,
    repo_path: Optional[Path] = None,
    enable_remote_compare: bool = True,
    explicit_delta_files: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build a compact `review-kit.delta.v1` context linking current slice to a previous board."""
    if not prev_review_path.is_file():
        raise rk.ReviewKitError(f"previous review board not found: {prev_review_path}")
    prev_board = json.loads(prev_review_path.read_text(encoding="utf-8"))
    if not isinstance(prev_board, dict):
        raise rk.ReviewKitError(f"invalid previous review board JSON: {prev_review_path}")

    prev_prs = [pp for pp in (prev_board.get("prs") or []) if isinstance(pp, dict)]

    def _prev_pr_for(key: Tuple[str, str, int, str]) -> Optional[Dict[str, Any]]:
        return next((pp for pp in prev_prs if _pr_keys_match(_pr_match_key(pp), key)), None)

    pr_deltas: List[Dict[str, Any]] = []
    delta_files_qualified: List[str] = []
    delta_file_paths: List[str] = []
    total_new_commits = 0

    for cp in current_prs:
        if not isinstance(cp, dict):
            continue
        key = _pr_match_key(cp)
        pp = _prev_pr_for(key)
        repo = str(cp.get("repo") or "")
        owner = str(cp.get("owner") or "")
        prev_sha = str((pp or {}).get("sha") or "").strip()
        curr_sha = str(cp.get("sha") or "").strip()

        comp: Dict[str, Any] = {}
        if explicit_delta_files is not None:
            comp = {
                "status": "explicit",
                "commits": [],
                "files": [{"filename": str(f), "status": "modified"} for f in explicit_delta_files],
            }
        elif prev_sha and curr_sha and prev_sha != curr_sha:
            if repo_path is not None and repo_path.is_dir():
                comp = compute_local_git_delta(repo_path, prev_sha, curr_sha)
            if not comp and enable_remote_compare and owner and repo:
                comp = fetch_pr_compare_delta(owner, repo, prev_sha, curr_sha)

        d_files = [
            str(item.get("filename") or "")
            for item in (comp.get("files") or [])
            if isinstance(item, dict) and item.get("filename")
        ]
        commits = [str(c)[:140] for c in (comp.get("commits") or [])[:25]]
        total_new_commits += len(commits)
        for fn in d_files:
            q = f"{repo}:{fn}" if repo else fn
            if q not in delta_files_qualified:
                delta_files_qualified.append(q)
            if fn not in delta_file_paths:
                delta_file_paths.append(fn)

        pr_deltas.append(
            {
                "pr_id": str(cp.get("id") or f"{repo}#{cp.get('number', 0)}"),
                "repo": repo,
                "prev_sha": prev_sha[:12],
                "curr_sha": curr_sha[:12],
                "compare_status": str(comp.get("status") or ("same_sha" if prev_sha and prev_sha == curr_sha else "unknown")),
                "new_commits": commits,
                "delta_files": d_files,
            }
        )

    prior_open = [
        {
            "id": str(f.get("id") or ""),
            "rule_id": str(f.get("rule_id") or ""),
            "severity": str(f.get("severity") or "MEDIUM"),
            "category": str(f.get("category") or "QUALITY"),
            "repo": str(f.get("repo") or ""),
            "file": str(f.get("file") or ""),
            "line": rk.coerce_line(f.get("line")),
            "title": str(f.get("title") or "")[:140],
        }
        for f in (prev_board.get("findings") or [])
        if isinstance(f, dict)
    ]

    return {
        "schema": "review-kit.delta.v1",
        "prev_review_path": str(prev_review_path.resolve()),
        "prev_review_id": str(prev_board.get("review_id") or ""),
        "prev_generated_at": str(prev_board.get("generated_at") or ""),
        "pr_deltas": pr_deltas,
        "delta_files": delta_files_qualified,
        "delta_file_paths": delta_file_paths,
        "new_commit_count": total_new_commits,
        "prior_findings_count": len(prior_open),
        "prior_open_findings": prior_open[:40],
    }


def _is_stable_rule(finding: Dict[str, Any]) -> bool:
    """A rule id identifies an issue class only if it is a real rule (not a synthetic `LLM-*` / per-run finding id)."""
    rid = str(finding.get("rule_id") or "").strip().upper()
    return bool(rid) and not rid.startswith("LLM-") and rid != str(finding.get("id") or "").strip().upper()


def _findings_match(curr: Dict[str, Any], prev: Dict[str, Any], *, line_tolerance: int = 15) -> bool:
    """Return True if two findings represent the same underlying issue across review rounds."""
    if rk.compute_finding_fingerprint(curr) == rk.compute_finding_fingerprint(prev):
        return True
    c_repo = str(curr.get("repo") or "").strip().lower()
    p_repo = str(prev.get("repo") or "").strip().lower()
    c_file = rk.normalize_repo_path(curr.get("file"))
    p_file = rk.normalize_repo_path(prev.get("file"))
    if c_repo != p_repo or c_file != p_file:
        return False
    c_rule = str(curr.get("rule_id") or "").strip().upper()
    p_rule = str(prev.get("rule_id") or "").strip().upper()
    c_line = rk.coerce_line(curr.get("line"))
    p_line = rk.coerce_line(prev.get("line"))
    if (
        c_rule
        and p_rule
        and c_rule == p_rule
        and _is_stable_rule(curr)
        and _is_stable_rule(prev)
        and abs(c_line - p_line) <= line_tolerance
    ):
        return True
    # Fallback when LLM finding lacks stable rule_id: same title prefix within tight proximity
    c_title = str(curr.get("title") or "").strip().lower()[:40]
    p_title = str(prev.get("title") or "").strip().lower()[:40]
    if c_title and c_title == p_title and abs(c_line - p_line) <= line_tolerance:
        return True
    return False


def reconcile_findings_delta(
    current_findings: Sequence[Dict[str, Any]],
    previous_board: Dict[str, Any],
    *,
    delta_context: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Classify current & previous findings into NEW, STILL_OPEN, and RESOLVED."""
    prev_findings = [
        f for f in (previous_board.get("findings") or []) if isinstance(f, dict)
    ]
    prev_review_id = str(previous_board.get("review_id") or "")
    matched_prev_idxs: Set[int] = set()

    annotated: List[Dict[str, Any]] = []
    new_count = 0
    still_open_count = 0

    for f in current_findings:
        item = dict(f)
        found_idx = -1
        for idx, pf in enumerate(prev_findings):
            if idx in matched_prev_idxs:
                continue
            if _findings_match(item, pf):
                found_idx = idx
                break
        if found_idx >= 0:
            matched_prev_idxs.add(found_idx)
            pf = prev_findings[found_idx]
            item["delta_status"] = "STILL_OPEN"
            item["first_seen_review_id"] = str(pf.get("first_seen_review_id") or prev_review_id)
            still_open_count += 1
        else:
            item["delta_status"] = "NEW"
            new_count += 1
        annotated.append(item)

    delta_file_set: Set[str] = set()
    if isinstance(delta_context, dict):
        for fn in delta_context.get("delta_file_paths") or []:
            delta_file_set.add(str(fn))
        for q in delta_context.get("delta_files") or []:
            delta_file_set.add(str(q))

    resolved: List[Dict[str, Any]] = []
    for idx, pf in enumerate(prev_findings):
        if idx in matched_prev_idxs:
            continue
        p_repo = str(pf.get("repo") or "")
        p_file = str(pf.get("file") or "")
        touched = (p_file in delta_file_set) or (f"{p_repo}:{p_file}" in delta_file_set)
        resolved.append(
            {
                "id": str(pf.get("id") or ""),
                "rule_id": str(pf.get("rule_id") or ""),
                "severity": str(pf.get("severity") or "MEDIUM"),
                "category": str(pf.get("category") or rk.infer_finding_category(pf)),
                "repo": p_repo,
                "file": p_file,
                "line": rk.coerce_line(pf.get("line")),
                "title": str(pf.get("title") or ""),
                "resolution_hint": "file_modified_in_delta" if touched else "not_reproduced",
                "first_seen_review_id": str(pf.get("first_seen_review_id") or prev_review_id),
            }
        )

    pr_deltas = (delta_context or {}).get("pr_deltas") or []
    first_delta = pr_deltas[0] if pr_deltas and isinstance(pr_deltas[0], dict) else {}
    summary: Dict[str, Any] = {
        "previous_review_id": prev_review_id,
        "previous_generated_at": str(previous_board.get("generated_at") or ""),
        "prev_sha": str(first_delta.get("prev_sha") or ""),
        "curr_sha": str(first_delta.get("curr_sha") or ""),
        "new_commits": int((delta_context or {}).get("new_commit_count") or 0),
        "delta_files_count": len((delta_context or {}).get("delta_file_paths") or []),
        "prior_total": len(prev_findings),
        "resolved_count": len(resolved),
        "still_open_count": still_open_count,
        "new_count": new_count,
    }
    return annotated, resolved, summary
