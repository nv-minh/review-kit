#!/usr/bin/env python3
"""Native GitHub Issues tracker adapter for Review Kit v3.

Enables zero-config spec & ticket context discovery for projects that track
work in GitHub Issues (without Jira or Confluence):
  - Extracts `#123`, `Fixes #123`, `Closes owner/repo#123`, and issue URLs from PRs
  - Hydrates issue title, body, labels, state, and comments read-only via `gh-axi`/`gh`
  - Saves responses per `(owner, repo, number)` under `cache_dir`
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from core import rk_common as rk
from core.document_text import still_valid

# GitHub limits: owner is alphanumeric/hyphen up to 39 chars; repo is alphanumeric, `.`, `_`, `-` up to 100.
_OWNER_PAT = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}"
_REPO_PAT = r"[A-Za-z0-9._-]{1,100}"
GH_OWNER_RE = re.compile(_OWNER_PAT)
GH_REPO_RE = re.compile(_REPO_PAT)

GH_ISSUE_URL_RE = re.compile(
    r"https?://github\.com/(" + _OWNER_PAT + r")/(" + _REPO_PAT + r")/issues/(\d{1,9})"
)
# Cross-repo reference `owner/repo#N`. Every quantifier is bounded and the negative look-behind means a match can only
# start at the beginning of a token, so scanning is linear in the text length (the previous unbounded
# `[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+` start-at-every-offset form was quadratic). A path such as `docs/guide#3`
# inside a URL is skipped because it is preceded by `/`, `.` or `:`.
GH_CLOSING_CROSS_RE = re.compile(
    r"(?:\b(?P<kw>close[sd]?|fix(?:e[sd])?|resolve[sd]?|ref(?:s)?|issue|ticket)[ \t]{0,5}[:：]?[ \t]{0,5})?"
    r"(?<![A-Za-z0-9_./:@-])(?P<owner>" + _OWNER_PAT + r")/(?P<repo>" + _REPO_PAT + r")#(?P<num>\d{1,9})\b",
    re.IGNORECASE | re.ASCII,  # in Japanese no space stands before and after a name
)
# A bare `#70` also stands in `**#70**` and in a table. In quotes, behind a colon or a slash it is a colour or a part of an address.
GH_HASH_ISSUE_RE = re.compile(
    r"\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|ref(?:s)?|issue|ticket|see|part of)[ \t]{0,5}[:：]?[ \t]{0,5}#(\d{1,9})\b"
    r"|(?:^|[\s(\[*|,]|[^\x00-\x7f])#(\d{1,9})\b",
    re.IGNORECASE | re.ASCII,
)
# Keywords that mean "this PR closes/relates to that issue"; they outrank bare mentions when the cap is applied.
GH_CLOSING_KEYWORDS = ("close", "closes", "closed", "fix", "fixes", "fixed", "resolve", "resolves", "resolved")
CLOSES_WHAT_FOLLOWS_RE = re.compile(rf"\b(?:{'|'.join(GH_CLOSING_KEYWORDS)})[ \t]{{0,5}}[:：]?[ \t]{{0,5}}$", re.IGNORECASE | re.ASCII)
# How clearly a pull request names an issue
CLOSED, LINKED, MENTIONED, STRUCK_OUT = range(4)


def is_valid_issue_target(owner: str, repo: str) -> bool:
    """True for a real-looking `owner/repo` (never `.`/`..`, never containing path separators)."""
    if repo in (".", "..") or owner in (".", ".."):
        return False
    return bool(GH_OWNER_RE.fullmatch(owner) and GH_REPO_RE.fullmatch(repo))


MAX_TEXT_SCAN = 200_000  # characters of any one PR title/body/comment that are scanned for references


def extract_github_issue_refs(slice_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract unique GitHub issue references `(owner, repo, number)` from PR metadata, bodies, and comments.

    `closing` tells `Fixes #70` and issue links apart from a bare `#70`, which may not be about an issue at all.
    `is_spec` marks the issues that a pull request names most clearly: when it says `Fixes #70`, `#12` is only something to read. So is one that is `struck_out` everywhere.
    How many of them are fetched is up to `discovery_limits.max_github_issues`; the investigator names the others.
    In a commit message only `Fixes #70` and links count: a bare `#45` there is the pull request that the commit came with.
    """
    pr_self_nums: Set[Tuple[str, str, int]] = set()
    for p in slice_data.get("prs", []):
        o = str(p.get("owner") or "").strip()
        r = str(p.get("repo") or "").strip()
        n = int(p.get("number") or 0)
        if o and r and n:
            pr_self_nums.add((o.lower(), r.lower(), n))

    found: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    named: Dict[Tuple[str, str, int], int] = {}  # by one pull request, and how clearly

    def _add(owner: str, repo: str, number: int, source: str, priority: int) -> None:
        key = (owner.lower(), repo.lower(), int(number))
        if not owner or not repo or number <= 0 or not is_valid_issue_target(owner, repo):
            return
        if key in pr_self_nums:
            return
        named[key] = min(named.get(key, priority), priority)
        known = found.get(key)
        if known is not None:
            known["_priority"] = min(known["_priority"], priority)
            return
        found[key] = {
            "owner": owner,
            "repo": repo,
            "number": int(number),
            "key": f"{owner}/{repo}#{number}",
            "url": f"https://github.com/{owner}/{repo}/issues/{number}",
            "source": source,
            "is_spec": False,
            "_priority": priority,
            "_order": len(found),
        }

    for p in slice_data.get("prs", []):
        named.clear()
        p_owner = str(p.get("owner") or "").strip()
        p_repo = str(p.get("repo") or "").strip()
        for issue in p.get("linked_issues") or []:
            _add(str(issue["owner"]), str(issue["repo"]), int(issue["number"]), "pr_sidebar", CLOSED)
        texts = [(where, text[:MAX_TEXT_SCAN]) for where, text in rk.pr_texts(p)]
        valid = [(where, still_valid(text), CLOSED) for where, text in texts]
        for where, txt, clearest in [*valid, *((where, text, STRUCK_OUT) for where, text in texts if "~~" in text)]:
            src_label, in_commit = f"pr_{where}", where == "commit"
            for m in GH_ISSUE_URL_RE.finditer(txt):
                closes = bool(CLOSES_WHAT_FOLLOWS_RE.search(txt[max(0, m.start() - 20) : m.start()]))
                _add(m.group(1), m.group(2), int(m.group(3)), src_label, max(clearest, CLOSED if closes else LINKED))
            for m in GH_CLOSING_CROSS_RE.finditer(txt):
                closes = str(m.group("kw") or "").lower() in GH_CLOSING_KEYWORDS
                if closes or not in_commit:
                    _add(m.group("owner"), m.group("repo"), int(m.group("num")), src_label, max(clearest, CLOSED if closes else MENTIONED))
            if p_owner and p_repo:
                for m in GH_HASH_ISSUE_RE.finditer(txt):
                    raw_num = m.group(1) or m.group(2)
                    if raw_num:
                        # Group 1 is the keyword form (`Fixes #70`); group 2 is a bare `#70` mention.
                        kw_form = bool(m.group(1))
                        head = txt[m.start() : m.end()].lower().lstrip("([ \t\n")
                        closing = kw_form and head.startswith(GH_CLOSING_KEYWORDS)
                        if closing or not in_commit:
                            _add(p_owner, p_repo, int(raw_num), src_label, max(clearest, CLOSED if closing else MENTIONED))
        for key, how in named.items():
            if how == min(named.values()) and how != STRUCK_OUT:
                found[key]["is_spec"] = True

    ordered = sorted(found.values(), key=lambda e: (e["_priority"], e["_order"]))
    out: List[Dict[str, Any]] = []
    for e in ordered:
        out.append({**{k: v for k, v in e.items() if not k.startswith("_")}, "closing": e["_priority"] < MENTIONED, "struck_out": e["_priority"] == STRUCK_OUT})
    return out


def _reason(error: Any) -> str:
    """What the command said, without the `command failed (exit 1): gh api ...` line in front of it."""
    return " ".join(str(error or "failed to fetch GitHub issue").split("\n", 1)[-1].split())[:160]


def fetch_rows(endpoint: str, jq: str) -> Tuple[List[Any], str]:
    """All rows of a list on GitHub, the oldest first, or why GitHub does not show it."""
    try:
        return rk.gh_api_json(f"{endpoint}?per_page=100", jq, paginate=True) or [], ""
    except rk.ReviewKitError as exc:
        return [], _reason(exc)


LINKED_ISSUES_QUERY = (
    "query($owner:String!,$repo:String!,$number:Int!){repository(owner:$owner,name:$repo){pullRequest(number:$number){"
    "closingIssuesReferences(first:100){nodes{number repository{name owner{login}}}}}}}"
)
LINKED_ISSUES_JQ = "[.data.repository.pullRequest.closingIssuesReferences.nodes[] | select(.) | {owner: .repository.owner.login, repo: .repository.name, number}]"


def fetch_linked_issues(owner: str, repo: str, number: int) -> Tuple[List[Dict[str, Any]], str]:
    """The issues that a pull request closes, also those that somebody only chose in the sidebar, or why GitHub does not name them."""
    asked = {"query": LINKED_ISSUES_QUERY, "variables": {"owner": owner, "repo": repo, "number": number}}
    try:
        return rk.gh_api_json("graphql", LINKED_ISSUES_JQ, method="POST", input_obj=asked) or [], ""
    except rk.ReviewKitError as exc:
        return [], _reason(exc)


def hydrate_github_issues(
    issue_refs: Sequence[Dict[str, Any]],
    *,
    cache_dir: Optional[Path] = None,
    gh_fetcher: Optional[Callable[[str, str, int], Tuple[Optional[Dict[str, Any]], Optional[str]]]] = None,
    refresh: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fetch GitHub Issue details + comments (read-only), returning (hydrated_issues, discovery_log).

    A copy saved in `cache_dir` saves the request, or with `refresh` is only used when GitHub cannot be read.
    """
    hydrated: List[Dict[str, Any]] = []
    log: List[Dict[str, Any]] = []

    def _default_fetch(owner: str, repo: str, number: int) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        try:
            issue = rk.gh_api_json(
                f"/repos/{owner}/{repo}/issues/{number}",
                "{number, title, body, state, html_url, user: (.user.login // \"\"), labels: [.labels[].name], pull_request: (.pull_request != null)}",
                timeout=30,
            )
            if not isinstance(issue, dict):
                return None, f"GitHub API returned non-object for {owner}/{repo}#{number}"
            if issue.get("pull_request"):
                # Skip PRs referenced via `#123` (we only hydrate Issues as specs)
                return None, "referenced number is a pull request, not an issue"
            issue["body"] = rk.strip_html_comments(issue.get("body"))
            said, issue["comments_error"] = fetch_rows(f"/repos/{owner}/{repo}/issues/{number}/comments", rk.COMMENTS_JQ)
            issue["comments"], issue["comments_left_out"] = rk.trusted_comments(said, str(issue.get("user") or ""))
            return issue, None
        except rk.ReviewKitError as exc:
            return None, _reason(exc)

    fetcher = gh_fetcher or _default_fetch

    def _log(target: str, status: str, note: str) -> None:
        log.append({"hop": 1, "source": "github-issue", "target": target, "status": status, "note": note})

    for ref in issue_refs:
        owner = str(ref.get("owner") or "")
        repo = str(ref.get("repo") or "")
        num = int(ref.get("number") or 0)
        key = str(ref.get("key") or f"{owner}/{repo}#{num}")
        if num <= 0 or not is_valid_issue_target(owner, repo):
            _log(key, "skipped", "invalid GitHub owner/repo/number; not fetched")
            continue
        # Readable prefix plus a digest of the canonical (case-folded) identity, so two different issues can
        # never share a cache file even if sanitising would otherwise collapse their names.
        digest = hashlib.sha256(f"{owner.lower()}/{repo.lower()}#{num}".encode("utf-8")).hexdigest()[:12]
        readable = re.sub(r"[^a-zA-Z0-9._-]+", "_", f"{owner}_{repo}_{num}")[:80]
        cache_path = (cache_dir / f"gh-issue-{readable}-{digest}.json") if cache_dir else None

        saved = rk.read_json_file(cache_path) if cache_path else None
        if not (isinstance(saved, dict) and saved.get("title")):
            saved = None
        data: Optional[Dict[str, Any]] = None if refresh else saved
        err: Optional[str] = None
        status = "cache_hit"
        if data is None:
            data, err = fetcher(owner, repo, num)
            status = "fetched"
            if data is not None and cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            elif data is None and saved is not None:
                data, status = saved, "stale"

        if data is not None:
            hydrated.append(
                {
                    "key": key,
                    "owner": owner,
                    "repo": repo,
                    "number": num,
                    "title": str(data.get("title") or ""),
                    "state": str(data.get("state") or ""),
                    "url": str(data.get("html_url") or ref.get("url") or ""),
                    "author": str(data.get("user") or ""),
                    "labels": list(data.get("labels") or []),
                    "body": str(data.get("body") or ""),
                    "comments": list(data.get("comments") or []),
                    "comments_left_out": int(data.get("comments_left_out") or 0),
                    "is_spec": bool(ref.get("is_spec", True)),
                    "cache_path": str(cache_path) if cache_path else "",
                }
            )
            _log(key, status, _reason(err) if status == "stale" else str(data.get("title") or "")[:90])
            if data.get("comments_error"):
                _log(f"{key} comments", "unavailable", str(data["comments_error"]))
        else:
            # A bare `#12` that GitHub does not know is most likely not an issue number.
            not_an_issue = "pull request" in str(err) or (not ref.get("closing", True) and re.search(r"\b404\b", str(err)))
            _log(key, "skipped" if not_an_issue else "unavailable", _reason(err))

    return hydrated, log
