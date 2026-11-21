#!/usr/bin/env python3
"""PR Stack Triage & Priority Queue generator for Review Kit v3.

Scans open PRs across configured or explicit repos via `gh-axi`/`gh` (GET only),
builds the PR stack DAG (branch bases + optional proto pins), computes Real-LOC
vs Generated-LOC, optionally detects cross-PR conflicts via `git merge-tree` in
an isolated bare cache, and emits `review-kit.triage.v1`.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime as dt
import json
import re
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import profile_loader as pl
from core import rk_common as rk


PSEUDO_SHA_RE = re.compile(r"v\d+\.\d+\.\d+-(?:0\.)?\d{8,14}-([0-9a-f]{7,40})")


def fetch_open_prs_for_repo(
    owner: str,
    repo: str,
    *,
    limit: int = 20,
    author: Optional[str] = None,
    query: Optional[str] = None,
) -> List[Dict[str, Any]]:
    jq = (
        "map({"
        "number, title, draft, state, html_url,"
        "author: .user.login,"
        "base: .base.ref,"
        "head: .head.ref,"
        "sha: .head.sha,"
        "created_at, updated_at,"
        "requested_reviewers: [.requested_reviewers[].login],"
        "labels: [.labels[].name]"
        "})"
    )
    per_page = 100 if (author or query) else max(1, min(limit, 100))
    raw = rk.gh_api_json(
        f"/repos/{owner}/{repo}/pulls?state=open&per_page={per_page}&sort=updated&direction=desc",
        jq,
    )
    prs = raw if isinstance(raw, list) else []
    filtered: List[Dict[str, Any]] = []
    q_low = query.lower() if query else None
    for item in prs:
        if author and item.get("author", "").lower() != author.lower():
            continue
        if q_low:
            hay = " ".join(
                [
                    str(item.get("title", "")),
                    str(item.get("head", "")),
                    str(item.get("base", "")),
                    " ".join(item.get("labels", [])),
                ]
            ).lower()
            if q_low not in hay:
                continue
        item["owner"] = owner
        item["repo"] = repo
        filtered.append(item)
    return filtered[:limit]


def fetch_single_pr_summary(owner: str, repo: str, number: int) -> Dict[str, Any]:
    jq = (
        "{"
        "number, title, draft, state, merged, html_url,"
        "author: .user.login,"
        "base: .base.ref,"
        "head: .head.ref,"
        "sha: .head.sha,"
        "mergeable_state: (.mergeable_state // \"unknown\"),"
        "additions, deletions, changed_files,"
        "created_at, updated_at,"
        "requested_reviewers: [.requested_reviewers[].login],"
        "labels: [.labels[].name]"
        "}"
    )
    data = rk.gh_api_json(f"/repos/{owner}/{repo}/pulls/{number}", jq)
    if not isinstance(data, dict):
        raise rk.ReviewKitError(f"failed to fetch PR {owner}/{repo}#{number}")
    data["owner"] = owner
    data["repo"] = repo
    return data


def enrich_pr_live_details(
    pr: Dict[str, Any],
    rules: Dict[str, Any],
    *,
    with_files: bool = True,
    with_checks: bool = True,
) -> Dict[str, Any]:
    owner = pr["owner"]
    repo = pr["repo"]
    num = int(pr["number"])
    sha = pr["sha"]

    # Fetch detail fields if mergeable_state wasn't in list response
    if "mergeable_state" not in pr:
        det = rk.gh_api_json(
            f"/repos/{owner}/{repo}/pulls/{num}",
            "{mergeable_state: (.mergeable_state // \"unknown\"), additions, deletions, changed_files}",
        )
        if isinstance(det, dict):
            pr.update(det)

    checks_summary = "unknown"
    checks_failed: List[str] = []
    if with_checks and sha:
        try:
            runs = rk.gh_api_json(
                f"/repos/{owner}/{repo}/commits/{sha}/check-runs?per_page=100",
                "[.check_runs[] | {name, conclusion: (.conclusion // \"pending\")}]",
            )
            if isinstance(runs, list):
                counts: Dict[str, int] = defaultdict(int)
                for r in runs:
                    c = str(r.get("conclusion", "pending"))
                    counts[c] += 1
                    if c in ("failure", "timed_out", "action_required"):
                        checks_failed.append(str(r.get("name", "check")))
                checks_summary = (
                    ",".join(f"{k}:{v}" for k, v in sorted(counts.items()))
                    if counts
                    else "none"
                )
        except rk.ReviewKitError:
            checks_summary = "unavailable"

    human_reviews = "none"
    try:
        revs = rk.gh_api_json(
            f"/repos/{owner}/{repo}/pulls/{num}/reviews?per_page=100",
            "[.[] | select(.user.type != \"Bot\") | {login: .user.login, state}]",
        )
        if isinstance(revs, list):
            latest_by_user: Dict[str, str] = {}
            for r in revs:
                login = r.get("login", "")
                if login and login != pr.get("author"):
                    latest_by_user[login] = r.get("state", "")
            if latest_by_user:
                rc: Dict[str, int] = defaultdict(int)
                for st in latest_by_user.values():
                    rc[st] += 1
                human_reviews = ",".join(f"{k}:{v}" for k, v in sorted(rc.items()))
    except rk.ReviewKitError:
        human_reviews = "unavailable"

    real_loc = 0
    prod_loc = 0
    test_loc = 0
    gen_loc = 0
    layer_counts: Dict[str, int] = defaultdict(int)
    touched_files: List[str] = []
    logic_touched_files: List[str] = []
    proto_pins: Dict[str, str] = {}
    est_minutes = 0.0

    if with_files:
        try:
            files = rk.gh_api_json(
                f"/repos/{owner}/{repo}/pulls/{num}/files?per_page=100",
                "map({filename, status, additions, deletions, changes})",
                paginate=True,
            )
            if isinstance(files, list):
                for f in files:
                    fname = f.get("filename", "")
                    loc = int(f.get("additions", 0)) + int(f.get("deletions", 0))
                    touched_files.append(fname)
                    layer = rk.classify_file_layer(fname, rules, repo=repo)
                    lid = layer["id"]
                    layer_counts[lid] += 1
                    if lid == "L8":
                        gen_loc += loc
                    else:
                        real_loc += loc
                        logic_touched_files.append(fname)
                        if lid == "L7":
                            test_loc += loc
                        else:
                            prod_loc += loc
                        est_minutes += rk.estimate_review_minutes(layer, loc)

                # Extract protobuf pins from modified go.mod files when profile declares proto_module
                proto_cfg = (rules.get("stacks_config") or {}).get("proto_grpc") or {}
                proto_mod = str(proto_cfg.get("proto_module") or "").strip()
                if proto_mod:
                    proto_pin_rx = re.compile(re.escape(proto_mod) + r"\s+([^\s]+)")
                    gomods = [fn for fn in touched_files if fn.endswith("go.mod")]
                    for gm in gomods[:6]:
                        try:
                            b64_content = rk.gh_api_json(
                                f"/repos/{owner}/{repo}/contents/{gm}?ref={sha}",
                                ".content",
                            )
                            if isinstance(b64_content, str):
                                text = base64.b64decode(b64_content).decode(
                                    "utf-8", errors="replace"
                                )
                                m = proto_pin_rx.search(text)
                                if m:
                                    svc = re.sub(r"^[^/]+-service/", "", gm)
                                    svc = re.sub(r"/go\.mod$", "", svc)
                                    proto_pins[svc] = m.group(1)
                        except rk.ReviewKitError:
                            pass
        except rk.ReviewKitError:
            real_loc = int(pr.get("additions", 0)) + int(pr.get("deletions", 0))
            est_minutes = round(max(1.0, real_loc / 50.0), 1)
    else:
        real_loc = int(pr.get("additions", 0)) + int(pr.get("deletions", 0))
        est_minutes = round(max(1.0, real_loc / 50.0), 1)

    total_loc = real_loc + gen_loc
    noise_pct = round((gen_loc / total_loc) * 100.0, 1) if total_loc > 0 else 0.0

    pr["checks_summary"] = checks_summary
    pr["checks_failed"] = checks_failed
    pr["human_reviews"] = human_reviews
    pr["prod_loc"] = prod_loc if with_files else real_loc
    pr["test_loc"] = test_loc
    pr["real_loc"] = real_loc
    pr["generated_loc"] = gen_loc
    pr["total_loc"] = total_loc
    pr["noise_pct"] = noise_pct
    pr["layer_counts"] = dict(sorted(layer_counts.items()))
    pr["touched_files"] = touched_files
    pr["logic_touched_files"] = logic_touched_files
    pr["proto_pins"] = proto_pins
    pr["est_minutes"] = round(max(1.0, min(est_minutes, 90.0)), 1)
    return pr
