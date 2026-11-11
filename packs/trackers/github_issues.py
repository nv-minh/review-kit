#!/usr/bin/env python3
"""Native GitHub Issues tracker adapter for Review Kit v3.

Enables zero-config spec & ticket context discovery for projects that track
work in GitHub Issues (without Jira or Confluence):
  - Extracts `#123`, `Fixes #123`, `Closes owner/repo#123`, and issue URLs from PRs
  - Hydrates issue title, body, labels, state, and comments read-only via `gh-axi`/`gh`
  - Caches responses per `(owner, repo, number)` under `cache_dir`
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from core import rk_common as rk

GH_ISSUE_URL_RE = re.compile(
    r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/issues/(\d+)"
)
GH_CLOSING_CROSS_RE = re.compile(
    r"(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|ref(?:s)?|issue|ticket)?\s*([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#(\d+)\b",
    re.IGNORECASE,
)
GH_HASH_ISSUE_RE = re.compile(
    r"(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?|ref(?:s)?|issue|ticket|see|part of)\s*:?\s*#(\d+)\b"
    r"|(?:^|[\s(\[])#(\d+)\b",
    re.IGNORECASE,
)


def extract_github_issue_refs(
    slice_data: Dict[str, Any],
    *,
    max_issues: int = 4,
) -> List[Dict[str, Any]]:
    """Extract unique GitHub issue references `(owner, repo, number)` from PR metadata, bodies, and comments."""
    pr_self_nums: Set[Tuple[str, str, int]] = set()
    for p in slice_data.get("prs", []):
        o = str(p.get("owner") or "").strip()
        r = str(p.get("repo") or "").strip()
        n = int(p.get("number") or 0)
        if o and r and n:
            pr_self_nums.add((o.lower(), r.lower(), n))

    seen: Set[Tuple[str, str, int]] = set()
    out: List[Dict[str, Any]] = []

    def _add(owner: str, repo: str, number: int, source: str) -> None:
        key = (owner.lower(), repo.lower(), int(number))
        if not owner or not repo or number <= 0:
            return
        if key in pr_self_nums or key in seen:
            return
        seen.add(key)
        out.append(
            {
                "owner": owner,
                "repo": repo,
                "number": int(number),
                "key": f"{owner}/{repo}#{number}",
                "url": f"https://github.com/{owner}/{repo}/issues/{number}",
                "source": source,
            }
        )

    for p in slice_data.get("prs", []):
        p_owner = str(p.get("owner") or "").strip()
        p_repo = str(p.get("repo") or "").strip()
        texts = [
            ("pr_title", str(p.get("title") or "")),
            ("pr_body", str(p.get("body") or "")),
            ("pr_head", str(p.get("head") or "")),
        ]
        for c in (p.get("comments") or [])[:10]:
            texts.append(("pr_comment", str(c.get("body") or "")))

        for src_label, txt in texts:
            if not txt:
                continue
            for m in GH_ISSUE_URL_RE.finditer(txt):
                _add(m.group(1), m.group(2), int(m.group(3)), src_label)
            for m in GH_CLOSING_CROSS_RE.finditer(txt):
                _add(m.group(1), m.group(2), int(m.group(3)), src_label)
            if p_owner and p_repo:
                for m in GH_HASH_ISSUE_RE.finditer(txt):
                    raw_num = m.group(1) or m.group(2)
                    if raw_num:
                        _add(p_owner, p_repo, int(raw_num), src_label)

    return out[:max_issues]


def hydrate_github_issues(
    issue_refs: Sequence[Dict[str, Any]],
    *,
    cache_dir: Optional[Path] = None,
    gh_fetcher: Optional[Callable[[str, str, int], Tuple[Optional[Dict[str, Any]], Optional[str]]]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fetch GitHub Issue details + comments (read-only), returning (hydrated_issues, discovery_log)."""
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
            comments = []
            try:
                raw_c = rk.gh_api_json(
                    f"/repos/{owner}/{repo}/issues/{number}/comments?per_page=15",
                    "[.[] | {author: (.user.login // \"\"), body: (.body // \"\")}]",
                    timeout=20,
                )
                if isinstance(raw_c, list):
                    comments = raw_c
            except rk.ReviewKitError:
                comments = []
            issue["comments"] = comments
            return issue, None
        except rk.ReviewKitError as exc:
            return None, str(exc)

    fetcher = gh_fetcher or _default_fetch

    for ref in issue_refs:
        owner = str(ref.get("owner") or "")
        repo = str(ref.get("repo") or "")
        num = int(ref.get("number") or 0)
        key = str(ref.get("key") or f"{owner}/{repo}#{num}")
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", f"{owner}_{repo}_{num}")
        cache_path = (cache_dir / f"gh-issue-{safe_name}.json") if cache_dir else None

        data: Optional[Dict[str, Any]] = None
        err: Optional[str] = None
        from_cache = False

        if cache_path and cache_path.is_file():
            try:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                if isinstance(cached, dict) and cached.get("title"):
                    data = cached
                    from_cache = True
            except Exception:
                data = None

        if data is None:
            data, err = fetcher(owner, repo, num)
            if data is not None and cache_path:
                cache_path.parent.mkdir(parents=True, exist_ok=True)
                cache_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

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
                    "cache_path": str(cache_path) if cache_path else "",
                }
            )
            log.append(
                {
                    "hop": 1,
                    "source": "github-issue",
                    "target": key,
                    "status": "cache_hit" if from_cache else "fetched",
                    "note": str(data.get("title") or "")[:90],
                }
            )
        else:
            log.append(
                {
                    "hop": 1,
                    "source": "github-issue",
                    "target": key,
                    "status": "skipped" if (err and "pull request" in err) else "unavailable",
                    "note": str(err or "failed to fetch GitHub issue")[:160],
                }
            )

    return hydrated, log
