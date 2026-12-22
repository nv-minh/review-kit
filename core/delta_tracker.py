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
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from core import rk_common as rk


def _pr_match_key(pr: Dict[str, Any]) -> Tuple[str, str, int, str]:
    owner = rk.pr_owner(pr).strip().lower()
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


def _shas_by_pr(current_prs: Sequence[Dict[str, Any]]) -> Dict[Tuple[str, str, int, str], str]:
    out: Dict[Tuple[str, str, int, str], str] = {}
    for p in current_prs:
        if not isinstance(p, dict):
            continue
        k = _pr_match_key(p)
        # Never auto-match generic unlabeled local diffs across unrelated sessions
        if k[2] == 0 and k[3] in ("", "local", "head"):
            continue
        out[k] = str(p.get("sha") or "").strip()
    return out


def _is_earlier_round(rev_path: Path, shas: Dict[Tuple[str, str, int, str], str]) -> bool:
    """True when `rev_path` is a board (or slice) of one of these PRs at another commit, or at an unknown one."""
    try:
        data = json.loads(rev_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict) or not any(rk._schema_matches(data.get("schema"), kind) for kind in ("board", "slice")):
        return False
    for pp in data.get("prs") or []:
        if not isinstance(pp, dict):
            continue
        key = _pr_match_key(pp)
        matched_key = next((k for k in shas if _pr_keys_match(key, k)), None)
        if matched_key is None:
            continue
        prev_sha = str(pp.get("sha") or "").strip()
        if not shas[matched_key] or not prev_sha or prev_sha != shas[matched_key]:
            return True
    return False


# What later commands read back from a run folder. Finding ids repeat in every round, so a verdict or a
# decision about round 1's F-01 must never meet round 2's F-01.
ROUND_FILES = ("review.json", "lens-*.json", "judge-verdicts.json", "ticket-brief.json", "decisions.json", "posted-drafts.json")


def set_aside_earlier_round(run_dir: Path, current_prs: Sequence[Dict[str, Any]]) -> Optional[Path]:
    """Move an older round of these PRs from a reused run folder into `previous-round/`; return its board, if any.

    `slice.json` tells which commit the folder is about, also when that round was never verified.
    """
    shas, kept = _shas_by_pr(current_prs), run_dir / "previous-round"
    if any(_is_earlier_round(run_dir / name, shas) for name in ("slice.json", "review.json")):
        kept.mkdir(exist_ok=True)
        for pattern in ROUND_FILES:
            for path in run_dir.glob(pattern):
                path.replace(kept / path.name)
    board = kept / "review.json"
    return board if _is_earlier_round(board, shas) else None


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

    shas = _shas_by_pr(current_prs)
    if not shas:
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
    return next((path for _, path in candidates[:80] if _is_earlier_round(path, shas)), None)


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
            "pr_id": str(f.get("pr_id") or ""),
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
    # The verifier merges findings of one pass within five lines of each other: a reworded finding is the same one
    if c_rule and c_rule == p_rule and abs(c_line - p_line) <= 5:
        return True
    # Fallback when LLM finding lacks stable rule_id: same title prefix within tight proximity
    c_title = str(curr.get("title") or "").strip().lower()[:40]
    p_title = str(prev.get("title") or "").strip().lower()[:40]
    if c_title and c_title == p_title and abs(c_line - p_line) <= line_tolerance:
        return True
    return False


def _under_review(prior: Dict[str, Any], pr_deltas: Sequence[Dict[str, Any]]) -> bool:
    """False for a finding of a pull request that is not part of this round."""
    pr_id, repo = str(prior.get("pr_id") or ""), str(prior.get("repo") or "")
    ids = [(str(d.get("repo") or ""), str(d.get("pr_id") or "")) for d in pr_deltas if isinstance(d, dict)]
    if not ids or pr_id in [i for _, i in ids]:
        return True
    # a local branch and its pull request can be compared with each other
    return any(r == repo and (not pr_id or pr_id.endswith("#local") or i.endswith("#local")) for r, i in ids)


def _changed_since(prior: Dict[str, Any], delta_context: Dict[str, Any]) -> bool:
    """True when the file of an earlier finding has changed since then in the pull request of that finding."""
    path = f"{prior.get('repo') or ''}:{prior.get('file') or ''}"
    for d in delta_context.get("pr_deltas") or []:
        if d.get("pr_id") == prior.get("pr_id") and "delta_files" in d:
            return path in [f"{d.get('repo') or ''}:{name}" for name in d["delta_files"]]
    return path in (delta_context.get("delta_files") or [])


def _doubt_about_fix(
    prior: Dict[str, Any],
    pr_id: str,
    delta_context: Dict[str, Any],
    slice_data: Optional[Dict[str, Any]],
    lens_outputs: Sequence[Dict[str, Any]],
    security_data: Optional[Dict[str, Any]],
) -> str:
    """Why a finding that was not reported again may still be there; empty when its absence means it is fixed.

    `pr_id` is the pull request of the finding if it is part of this round, else empty.
    """
    if str(prior.get("origin") or ("tool" if _is_stable_rule(prior) else "llm")) == "tool":
        scanner = str(prior.get("scanner") or "")
        if prior.get("source") != "security" or not scanner:
            return ""  # the kit's own rules read the whole diff again in every round
        if scanner == "osv":
            return "not every dependency was checked in this round" if security_data is None or security_data.get("unchecked") else ""
        ran = [st for st in (security_data or {}).get("scanner_status") or [] if st.get("status") == "ran"]
        return "" if any(scanner in (st.get("scanner"), *(st.get("tools") or [])) for st in ran) else f"`{scanner}` did not run in this round"
    files = [f for key in ("logic_files", "generated_files") for f in (slice_data or {}).get(key) or [] if pr_id in ("", f.get("pr_id"))]
    if slice_data is not None and (prior.get("repo") or "", prior.get("file")) not in [(f.get("repo") or "", f.get("filename")) for f in files]:
        return ""  # the pull request no longer touches this file
    if any(str(prior.get("id")) in [str(i) for i in lo.get("resolved_prior_findings") or []] for lo in lens_outputs):
        return ""
    if not lens_outputs:
        return "no AI lens ran in this round"
    return "" if _changed_since(prior, delta_context) else "its file is not known to have changed since"


def reconcile_findings_delta(
    current_findings: Sequence[Dict[str, Any]],
    previous_board: Dict[str, Any],
    *,
    delta_context: Optional[Dict[str, Any]] = None,
    slice_data: Optional[Dict[str, Any]] = None,
    lens_outputs: Sequence[Dict[str, Any]] = (),
    security_data: Optional[Dict[str, Any]] = None,
    is_closed: Callable[[Dict[str, Any]], bool] = lambda finding: False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Classify current & previous findings into NEW, STILL_OPEN, and RESOLVED.

    An earlier finding that nobody reported again stays in the list as STILL_OPEN unless there is a reason to
    believe it was fixed. `is_closed` tells which earlier findings a reviewer or the judge has rejected.
    """
    prev_findings = [
        f for f in (previous_board.get("findings") or []) if isinstance(f, dict)
    ]
    prev_review_id = str(previous_board.get("review_id") or "")
    matched_prev_idxs: Set[int] = set()
    delta_context = delta_context or {}
    pr_deltas = [d for d in delta_context.get("pr_deltas") or [] if isinstance(d, dict)]
    round_prs = {str(d.get("pr_id") or "") for d in pr_deltas}

    def pr_in_round(prior: Dict[str, Any]) -> str:
        return str(prior["pr_id"]) if prior.get("pr_id") in round_prs else ""

    annotated: List[Dict[str, Any]] = []
    new_count = 0
    still_open_count = 0

    for f in current_findings:
        item = dict(f)
        found_idx = min(
            (
                i for i, pf in enumerate(prev_findings)
                if i not in matched_prev_idxs and _findings_match(item, pf) and pr_in_round(pf) in ("", item.get("pr_id") or pr_in_round(pf))
            ),
            key=lambda i: (
                rk.compute_finding_fingerprint(prev_findings[i]) != rk.compute_finding_fingerprint(item),
                abs(rk.coerce_line(prev_findings[i].get("line")) - rk.coerce_line(item.get("line"))),
            ),
            default=-1,
        )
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

    used_ids = {str(f.get("id")) for f in annotated}
    resolved: List[Dict[str, Any]] = []
    for idx, pf in enumerate(prev_findings):
        if idx in matched_prev_idxs or is_closed(pf) or not _under_review(pf, pr_deltas):
            continue
        doubt = _doubt_about_fix(pf, pr_in_round(pf), delta_context, slice_data, lens_outputs, security_data)
        if doubt:
            item = dict(pf)
            item["id"] = str(pf.get("id") or "F")
            while item["id"] in used_ids:
                item["id"] = f"PREV-{item['id']}"
            used_ids.add(item["id"])
            item["category"] = str(pf.get("category") or rk.infer_finding_category(pf))
            item["delta_status"] = "STILL_OPEN"
            item["first_seen_review_id"] = str(pf.get("first_seen_review_id") or prev_review_id)
            item["verification_status"] = "NEEDS_HUMAN_CHECK"
            item["challenge_note"] = f"Carried over from the previous round: not reported again, but {doubt}."
            annotated.append(item)
            still_open_count += 1
            continue
        resolved.append(
            {
                "id": str(pf.get("id") or ""),
                "rule_id": str(pf.get("rule_id") or ""),
                "severity": str(pf.get("severity") or "MEDIUM"),
                "category": str(pf.get("category") or rk.infer_finding_category(pf)),
                "pr_id": str(pf.get("pr_id") or ""),
                "repo": str(pf.get("repo") or ""),
                "file": str(pf.get("file") or ""),
                "line": rk.coerce_line(pf.get("line")),
                "title": str(pf.get("title") or ""),
                "resolution_hint": "file_modified_in_delta" if _changed_since(pf, delta_context) else "not_reproduced",
                "first_seen_review_id": str(pf.get("first_seen_review_id") or prev_review_id),
            }
        )

    first_delta = pr_deltas[0] if pr_deltas else {}
    summary: Dict[str, Any] = {
        "previous_review_id": prev_review_id,
        "previous_generated_at": str(previous_board.get("generated_at") or ""),
        "prev_sha": str(first_delta.get("prev_sha") or ""),
        "curr_sha": str(first_delta.get("curr_sha") or ""),
        "new_commits": int(delta_context.get("new_commit_count") or 0),
        "delta_files_count": len(delta_context.get("delta_file_paths") or []),
        "prior_total": still_open_count + len(resolved),
        "resolved_count": len(resolved),
        "still_open_count": still_open_count,
        "new_count": new_count,
    }
    return annotated, resolved, summary
