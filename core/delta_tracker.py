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

import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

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
    """True when `rev_path` is a board of one of these PRs at another commit, or at an unknown one."""
    data = rk.read_json_file(rev_path)
    if not isinstance(data, dict) or not rk._schema_matches(data.get("schema"), "board"):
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


def _reviewed_input(prs: Any) -> List[Tuple[Any, ...]]:
    """What a review is about: its pull requests with their commits, or the text of a local diff."""
    return sorted((*_pr_match_key(p), str(p.get("sha") or ""), str(p.get("diff_sha") or "")) for p in prs or [] if isinstance(p, dict))


def set_aside_earlier_round(run_dir: Path, current_prs: Sequence[Dict[str, Any]]) -> Optional[Path]:
    """Move the results of another review from a reused run folder into `previous-round/`.

    Returns its board if it is an earlier round of these PRs. `slice.json` tells what the folder is about, also
    when that round was never verified.
    """
    shas, kept = _shas_by_pr(current_prs), run_dir / "previous-round"
    old = rk.read_json_file(run_dir / "slice.json")
    if _reviewed_input(old.get("prs")) != _reviewed_input(current_prs) if isinstance(old, dict) else _is_earlier_round(run_dir / "review.json", shas):
        kept.mkdir(exist_ok=True)
        for pattern in ROUND_FILES:
            for path in run_dir.glob(pattern):
                path.replace(kept / path.name)
    board = kept / "review.json"
    return board if _is_earlier_round(board, shas) else None


def given_before(run_dir: Path, current_prs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """The documents and the workspace that an earlier run of this folder was given for the same pull requests."""
    old = rk.read_json_file(run_dir / "slice.json")
    old = old if isinstance(old, dict) else {}
    about = set(_shas_by_pr(current_prs))
    return old.get("given") or {} if about and about == set(_shas_by_pr(old.get("prs") or [])) else {}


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


GITHUB_COMPARE_MAX_FILES = 300  # GitHub lists no more than this, without saying so


def _github_compare(owner: str, repo: str, base_sha: str, head_sha: str) -> Dict[str, Any]:
    try:
        resp = rk.gh_api_json(
            f"/repos/{owner}/{repo}/compare/{base_sha}...{head_sha}",
            "{"
            "status: (.status // \"\"),"
            "ahead_by: (.ahead_by // 0),"
            "commits: [(.commits // [])[] | (.commit.message | split(\"\\n\")[0])],"
            "files: [(.files // [])[] | {filename, previous_filename, status, sha, changes}]"
            "}",
        )
    except rk.ReviewKitError:
        return {}
    return resp if isinstance(resp, dict) else {}


def fetch_pr_compare_delta(
    owner: str,
    repo: str,
    base_sha: str,
    head_sha: str,
) -> Dict[str, Any]:
    """GitHub's comparison of two commits: `files` differ in content, `renamed` maps old names to new ones."""
    if not (owner and repo and base_sha and head_sha) or base_sha == head_sha:
        return {}
    resp = _github_compare(owner, repo, base_sha, head_sha)
    if not resp:
        return {}
    new = {str(f["filename"]): f for f in resp.get("files") or []}
    renamed = {str(f["previous_filename"]): name for name, f in new.items() if f.get("status") == "renamed"}
    if resp.get("status") in ("ahead", "identical"):
        return {**resp, "files": [f for f in new.values() if f.get("status") != "renamed" or f.get("changes")], "renamed": renamed}

    # After a force-push GitHub compares the new commit with the common ancestor, not with the old commit. The
    # comparison the other way round tells what the old commit had: equal files have the same blob in both.
    back = _github_compare(owner, repo, head_sha, base_sha)
    if not back:
        return {**resp, "files": [], "renamed": renamed}  # nobody knows which files changed
    old = {str(f["filename"]): f for f in back.get("files") or []}
    renamed = {before: after for before, after in renamed.items() if after not in old}
    old_name = {after: before for before, after in renamed.items()}
    complete = max(len(new), len(old)) < GITHUB_COMPARE_MAX_FILES
    changed = []
    for name in sorted({*new, *old}):
        before, after = old.get(old_name.get(name, name)), new.get(name)
        if before and after:
            differs = _blob(before) != _blob(after)
        elif after:
            differs = complete and (name not in old_name or bool(after.get("changes")))
        else:
            differs = complete and name not in renamed
        if differs:
            changed.append({"filename": name, "status": str((after or {}).get("status") or "modified")})
    return {**resp, "files": changed, "renamed": renamed}


def _blob(f: Dict[str, Any]) -> str:
    return "" if f.get("status") == "removed" else str(f.get("sha") or "")


def compute_local_git_delta(
    repo_path: Path,
    base_sha: str,
    head_sha: str,
) -> Dict[str, Any]:
    """The same as `fetch_pr_compare_delta`, from a local repository."""
    if not (repo_path.is_dir() and base_sha and head_sha) or base_sha == head_sha:
        return {}
    try:
        names_proc = rk.run_cmd(
            ["git", "-C", str(repo_path), "diff", "--name-status", "-z", "--find-renames", "--no-ext-diff", f"{base_sha}..{head_sha}"],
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
    renamed: Dict[str, str] = {}
    # -z output: NUL-separated tokens, status then one path (two for rename/copy). Paths are
    # never C-quoted, so non-ASCII names survive verbatim.
    tokens = names_proc.stdout.split("\0")
    i = 0
    while i < len(tokens):
        letter = tokens[i]  # with the similarity for a rename: `R100` has the same content
        st = letter[:1].upper()
        i += 1
        if not st:
            continue
        npaths = 2 if st in ("R", "C") else 1
        paths = tokens[i:i + npaths]
        i += npaths
        if len(paths) != npaths or not paths[-1]:
            continue
        status = {"A": "added", "D": "removed", "R": "renamed"}.get(st, "modified")
        if st == "R":
            renamed[paths[0]] = paths[1]
        if letter != "R100":
            files.append({"filename": paths[-1], "status": status})
    commits = [ln.strip() for ln in log_proc.stdout.splitlines() if ln.strip()] if log_proc.returncode == 0 else []
    return {"status": "local", "ahead_by": len(commits), "commits": commits, "files": files, "renamed": renamed}


def build_delta_context(
    prev_review_path: Path,
    slice_data: Dict[str, Any],
    *,
    repo_path: Optional[Path] = None,
    enable_remote_compare: bool = True,
    explicit_delta_files: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build a compact `review-kit.delta.v1` context linking current slice to a previous board."""
    prev_board = rk.load_json_object(prev_review_path, "previous review board")

    prev_prs = [pp for pp in (prev_board.get("prs") or []) if isinstance(pp, dict)]

    def _prev_pr_for(key: Tuple[str, str, int, str]) -> Optional[Dict[str, Any]]:
        return next((pp for pp in prev_prs if _pr_keys_match(_pr_match_key(pp), key)), None)

    pr_deltas: List[Dict[str, Any]] = []
    delta_files_qualified: List[str] = []
    delta_file_paths: List[str] = []
    total_new_commits = 0

    for cp in slice_data.get("prs") or []:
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
        commits = [str(c)[:140] for c in comp.get("commits") or []]
        total_new_commits += int(comp.get("ahead_by") or len(commits))  # GitHub names 250 at most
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
                "new_commits": rk.first_of(commits, 25),
                "delta_files": d_files,
                "renamed": dict(comp.get("renamed") or {}),
            }
        )

    prior_open = [
        {
            "id": known_as,
            "rule_id": str(f.get("rule_id") or ""),
            "severity": str(f.get("severity") or "MEDIUM"),
            "category": str(f.get("category") or "QUALITY"),
            "pr_id": str(f.get("pr_id") or ""),
            "repo": str(f.get("repo") or ""),
            "file": str(f.get("file") or ""),
            "line": rk.coerce_line(f.get("line")),
            "title": str(f.get("title") or "")[:140],
        }
        for card in prev_board.get("findings") or [] if isinstance(card, dict) and not card.get("disproved")
        for known_as, (f, *_) in _places(_as_of_this_round(card, pr_deltas, slice_data))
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
        "prior_open_findings": prior_open,
    }


def _is_stable_rule(finding: Dict[str, Any]) -> bool:
    """A rule id identifies an issue class only if it is a real rule (not a synthetic `LLM-*` / per-run finding id)."""
    rid = str(finding.get("rule_id") or "").strip().upper()
    return bool(rid) and not rid.startswith("LLM-") and rid != str(finding.get("id") or "").strip().upper()


def _is_tool_finding(finding: Dict[str, Any]) -> bool:
    """Boards before 3.5.0 have no `origin`, but there every rule and scanner, and no lens, named its `source`."""
    if finding.get("origin"):
        return bool(finding["origin"] == "tool")
    return re.match(r"deterministic-probe$|static$|osv-api$|sarif:", str(finding.get("source") or "")) is not None


# For the previous board of a golden case, which a person writes.
PRIOR_DEFAULTS = {
    "severity": "MEDIUM", "confidence": 64, "evidence_tier": "T3", "rule_id": "", "line": 1, "title": "",
    "pass_name": "Previous round", "why": "Reported in the previous round.", "action": "Check whether it is fixed.",
}


def _as_of_this_round(prior: Dict[str, Any], pr_deltas: Sequence[Dict[str, Any]], slice_data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """An earlier finding with the names that its repository and its file have in this round.

    Findings of models had no `pr_id` before 3.5.0, and kept the name that the model used for the repository.
    """
    prs = [*pr_deltas, *((slice_data or {}).get("prs") or [])]
    pr_id, path = str(prior.get("pr_id") or ""), str(prior.get("file") or "")
    repo = rk.known_repo_label(str(prior.get("repo") or ""), [str(p.get("repo") or "") for p in prs])
    renames = [(d.get("pr_id"), d.get("repo"), old, new) for d in pr_deltas for old, new in (d.get("renamed") or {}).items()]
    renames += [
        (f.get("pr_id"), f.get("repo"), f["previous_filename"], f.get("filename"))
        for key in ("logic_files", "generated_files")
        for f in (slice_data or {}).get(key) or []
        if f.get("previous_filename")
    ]
    path = next((str(new) for in_pr, in_repo, old, new in renames if old == path and in_repo == repo and pr_id in ("", in_pr)), path)
    parts = [_as_of_this_round(part, pr_deltas, slice_data) if "file" in part else part for part in prior.get("merged_from") or () if isinstance(part, dict)]
    return {**PRIOR_DEFAULTS, **prior, "pr_id": pr_id, "repo": repo, "file": path, **({"merged_from": parts} if parts else {})}


def _findings_match(curr: Dict[str, Any], prev: Dict[str, Any]) -> bool:
    """True when findings of two rounds are the same problem.

    In doubt they are not: a match replaces the earlier finding, and one without a match stays on the board.
    """
    return rk.compute_finding_fingerprint(curr) == rk.compute_finding_fingerprint(prev) or _look_alike(curr, prev)


def _look_alike(curr: Dict[str, Any], prev: Dict[str, Any], *, line_tolerance: int = 15) -> bool:
    """Whether two findings are the same problem although their fingerprints differ."""
    c_repo = str(curr.get("repo") or "").strip().lower()
    p_repo = str(prev.get("repo") or "").strip().lower()
    c_file = rk.normalize_repo_path(curr.get("file"))
    p_file = rk.normalize_repo_path(prev.get("file"))
    if c_repo != p_repo or c_file != p_file:
        return False
    distance = abs(rk.coerce_line(curr.get("line")) - rk.coerce_line(prev.get("line")))
    c_title, p_title = (" ".join(str(f.get("title") or "").lower().split()) for f in (curr, prev))
    if distance > line_tolerance:
        return False
    if c_title and c_title == p_title:
        return True
    c_rule, p_rule = (str(f.get("rule_id") or "").strip().upper() for f in (curr, prev))
    if not c_rule or c_rule != p_rule:
        return False
    if _is_tool_finding(curr) and _is_tool_finding(prev):
        return rk.name_the_same_package(curr, prev)
    # A model uses other words in every round, and one rule id for different problems.
    return distance <= (line_tolerance if _is_stable_rule(curr) else 5) and rk.same_subject(c_title, p_title)


def _rank(finding: Dict[str, Any]) -> int:
    return 9 if finding.get("disproved") else rk.SEVERITY_RANK.get(str(finding.get("severity")), 9)


def _places(card: Dict[str, Any]) -> List[Tuple[str, List[Dict[str, Any]]]]:
    """The findings of a card by the line where they are, each line with the id by which the lenses know it: that of the card, or `A-01@src/limits.py:43`."""
    card_id = str(card.get("id") or "")
    here, *others = rk.findings_by_place(card)
    return [(card_id, here), *((f"{card_id}@{rk.place_name(place[0], card)}", place) for place in others)]


def _reports(card: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """The different findings of a card, by their place and their fingerprint: in one place, those that differ only in a line or a number count once."""
    found: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for known_as, findings in _places(card):
        for finding in findings:
            found.setdefault((known_as, rk.compute_finding_fingerprint(finding)), finding)
    return found


def _with_only(card: Dict[str, Any], reports: Iterable[Tuple[str, str]]) -> Dict[str, Any]:
    """The card with some of its reports. The worst of them is on top when the one of the card itself is gone."""
    left, everything = set(reports), [(known_as, finding) for known_as, findings in _places(card) for finding in findings]
    kept = [finding for known_as, finding in everything if (known_as, rk.compute_finding_fingerprint(finding)) in left]
    if len(kept) == len(everything):
        return dict(card)
    top = min(kept, key=lambda finding: (finding is not everything[0][1], _rank(finding)))
    parts = [rk.merged_part(finding) for finding in kept if finding is not top]
    return {**top, "merged_from": parts} if parts else top


def _clues(finding: Dict[str, Any], bands: Sequence[int] = (0,)) -> Set[Tuple[Any, ...]]:
    """What findings that match have in common, so that not every pair has to be compared.

    Their lines may differ by 15, so one of the two also has to look in the `bands` of 16 lines next to its own.
    """
    place = (str(finding.get("repo") or "").strip().lower(), rk.normalize_repo_path(finding.get("file")))
    rule, title = str(finding.get("rule_id") or "").strip().upper(), " ".join(str(finding.get("title") or "").lower().split())
    band = rk.coerce_line(finding.get("line")) // 16
    near = {(*place, *clue, band + step) for clue in (("rule", rule), ("title", title)) for step in bands}
    return {(rk.compute_finding_fingerprint(finding),), *near}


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
    known_as: str,
    pr_id: str,
    delta_context: Dict[str, Any],
    slice_data: Optional[Dict[str, Any]],
    lens_outputs: Sequence[Dict[str, Any]],
    security_data: Optional[Dict[str, Any]],
) -> str:
    """Why a finding that was not reported again may still be there; empty when its absence means it is fixed.

    `known_as` is its id for the lenses, see `_places`. `pr_id` is its pull request if that is part of this round, else empty.
    """
    files = [f for key in ("logic_files", "generated_files") for f in (slice_data or {}).get(key) or [] if pr_id in ("", f.get("pr_id"))]
    if slice_data is not None and (prior.get("repo") or "", prior.get("file")) not in [(f.get("repo") or "", f.get("filename")) for f in files]:
        return ""  # the pull request no longer touches this file
    if _is_tool_finding(prior):
        scanner = str(prior.get("scanner") or "")
        if not scanner or not re.match(r"security$|osv-api$|sarif:", str(prior.get("source") or "")):
            return ""  # the kit's own rules read the whole diff again in every round
        status = {name: str(st.get("status") or "") for st in (security_data or {}).get("scanner_status") or [] for name in (st.get("scanner"), *(st.get("tools") or []))}
        if scanner == "osv":
            if status.get("osv-api") not in ("ran", "skipped_no_dep_changes", "skipped_private_only"):
                return "the dependencies were not checked in this round"
            incomplete = any(st.get("incomplete") for st in (security_data or {}).get("scanner_status") or [])
            return "not every dependency was checked in this round" if incomplete else ""
        return "" if status.get(scanner) == "ran" else f"`{scanner}` did not run in this round"
    if any(known_as in rk.as_str_list(lo.get("resolved_prior_findings")) for lo in lens_outputs):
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
    is_dismissed: Callable[[Dict[str, Any]], bool] = lambda finding: False,
    is_rejected: Callable[[Dict[str, Any]], bool] = lambda finding: False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Classify current & previous findings into NEW, STILL_OPEN, and RESOLVED.

    An earlier finding that nobody reported again stays in the list as STILL_OPEN unless there is a reason to
    believe it was fixed. `is_dismissed` tells what a reviewer dismissed, and `is_rejected` what this round dropped.

    A card can have reports of several lenses and scanners, also in several files. Each one is compared by itself, because
    one of them can be fixed or dropped while another is still open. What is left of an earlier card stays with the finding
    that continues it, but never behind one that is less severe.
    """
    delta_context = delta_context or {}
    pr_deltas = [d for d in delta_context.get("pr_deltas") or [] if isinstance(d, dict)]
    cards = [_as_of_this_round(f, pr_deltas, slice_data) for f in previous_board.get("findings") or [] if isinstance(f, dict)]
    prev_review_id = str(previous_board.get("review_id") or "")
    round_prs = {str(d.get("pr_id") or "") for d in pr_deltas}

    def pr_in_round(prior: Dict[str, Any]) -> str:
        return str(prior["pr_id"]) if prior.get("pr_id") in round_prs else ""

    earlier = [(n, at, report) for n, card in enumerate(cards) for at, report in _reports(card).items()]
    by_clue: Dict[Tuple[Any, ...], List[int]] = defaultdict(list)
    for i, (_, _, report) in enumerate(earlier):
        for clue in _clues(report):
            by_clue[clue].append(i)
    line_of = [rk.coerce_line(report.get("line")) for _, _, report in earlier]
    matched: Set[int] = set()
    continued_by: Dict[int, List[Tuple[Dict[str, Any], Dict[str, Any]]]] = defaultdict(list)  # a report of the earlier card, and the finding that is there now

    def continues(item: Dict[str, Any], report: Dict[str, Any], fingerprint: str, clues: Iterable[Tuple[Any, ...]]) -> bool:
        """Whether the report of a current finding is an earlier one that no other report has taken."""
        line = rk.coerce_line(report.get("line"))
        found = min(
            (
                i for i in {i for clue in clues for i in by_clue.get(clue, ())} - matched
                if (earlier[i][1][1] == fingerprint or _look_alike(report, earlier[i][2])) and pr_in_round(earlier[i][2]) in ("", report.get("pr_id") or pr_in_round(earlier[i][2]))
            ),
            key=lambda i: (abs(line_of[i] - line), i),
            default=-1,
        )
        if found < 0:
            return False
        matched.add(found)
        n, _, before = earlier[found]
        continued_by[n].append((before, item))
        if item["delta_status"] == "NEW":
            item.update(delta_status="STILL_OPEN", first_seen_review_id=str(cards[n].get("first_seen_review_id") or prev_review_id))
        return True

    annotated = [{**f, "delta_status": "NEW"} for f in current_findings]
    # A finding with the words of an earlier one goes first, so that another one that only looks like it cannot take its place.
    others = [(item, report, fingerprint) for item in annotated for (_, fingerprint), report in _reports(item).items() if not continues(item, report, fingerprint, [(fingerprint,)])]
    for item, report, fingerprint in others:
        continues(item, report, fingerprint, _clues(report, (-1, 0, 1)))
    new_count = sum(item["delta_status"] == "NEW" for item in annotated)

    used_ids = {str(f.get("id")) for f in annotated}
    resolved: List[Dict[str, Any]] = []
    missing: Dict[int, Dict[Tuple[str, str], Dict[str, Any]]] = defaultdict(dict)
    for i, (n, at, report) in enumerate(earlier):
        if i not in matched and not (is_dismissed(cards[n]) or is_dismissed(report) or is_rejected(report)) and _under_review(report, pr_deltas):
            missing[n][at] = report
    for n, reports in missing.items():
        card = cards[n]
        doubts = {at: _doubt_about_fix(report, at[0], pr_in_round(report), delta_context, slice_data, lens_outputs, security_data) for at, report in reports.items()}
        still_there = [at for at, doubt in doubts.items() if doubt]
        open_now = min((item for _, item in continued_by[n]), key=_rank, default=None)
        if still_there:
            rest = _with_only(card, still_there)
            if open_now is not None and _rank(open_now) <= _rank(rest):
                open_now["merged_from"] = [*(open_now.get("merged_from") or ()), *(rk.merged_part(f) for _, findings in _places(rest) for f in findings)]
            else:
                rest["id"] = str(rest.get("id") or "F")
                while rest["id"] in used_ids:
                    rest["id"] = f"PREV-{rest['id']}"
                used_ids.add(rest["id"])
                rest["category"] = str(rest.get("category") or rk.infer_finding_category(rest))
                rest["delta_status"] = "STILL_OPEN"
                rest["first_seen_review_id"] = str(card.get("first_seen_review_id") or prev_review_id)
                rest["verification_status"] = "NEEDS_HUMAN_CHECK"
                rest["challenge_note"] = f"Carried over from the previous round: not reported again, but {doubts[still_there[0]]}."
                annotated.append(rest)
        # What is fixed near something as bad that is left, or that is in the list already, is no fixed defect of its own.
        around = [*continued_by[n], *((reports[at], reports[at]) for at in still_there)]
        for fixed in sorted((report for at, report in reports.items() if not doubts[at]), key=_rank):
            if any(rk.are_near(before, fixed) and _rank(now) <= _rank(fixed) for before, now in around):
                continue
            around.append((fixed, fixed))
            resolved.append(
                {
                    "id": str(fixed.get("id") or ""),
                    "rule_id": str(fixed.get("rule_id") or ""),
                    "severity": str(fixed.get("severity") or "MEDIUM"),
                    "category": str(fixed.get("category") or rk.infer_finding_category(fixed)),
                    "pr_id": str(fixed.get("pr_id") or ""),
                    "repo": str(fixed.get("repo") or ""),
                    "file": str(fixed.get("file") or ""),
                    "line": rk.coerce_line(fixed.get("line")),
                    "title": str(fixed.get("title") or ""),
                    "resolution_hint": "file_modified_in_delta" if _changed_since(fixed, delta_context) else "not_reproduced",
                    "first_seen_review_id": str(card.get("first_seen_review_id") or prev_review_id),
                }
            )
    still_open_count = len(annotated) - new_count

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
