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
import functools
import json
import re
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import profile_loader as pl
from core import rk_common as rk


PSEUDO_SHA_RE = re.compile(r"v\d+\.\d+\.\d+-(?:0\.)?\d{8,14}-([0-9a-f]{7,40})")


# What a list of pull requests and a single one have in common, as a jq program.
_PR_FIELDS = (
    "number, title, draft, state, html_url, created_at, updated_at, author: .user.login, sha: .head.sha, "
    "base: .base.ref, base_repo: .base.repo.full_name, "
    "head: .head.ref, head_repo: .head.repo.full_name, head_owner: .head.repo.owner.login, "
    "requested_reviewers: [.requested_reviewers[].login], labels: [.labels[].name]"
)


def fetch_open_prs_for_repo(
    owner: str,
    repo: str,
    *,
    limit: int = 20,
    author: Optional[str] = None,
    query: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """The open pull requests, and a note when there are more than these."""
    per_page = 100 if (author or query) else max(1, min(limit + 1, 100))  # one more shows that there are more
    raw = rk.gh_api_json(
        f"/repos/{owner}/{repo}/pulls?state=open&per_page={per_page}&sort=updated&direction=desc",
        f"map({{{_PR_FIELDS}}})",
    )
    prs = raw if isinstance(raw, list) else []
    filtered: List[Dict[str, Any]] = []
    q_low = query.lower() if query else None
    for item in prs:
        if author and str(item.get("author") or "").lower() != author.lower():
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
    notes = []
    if len(filtered) > limit:
        notes = [f"{owner}/{repo} has more open pull requests than the {limit} shown; `--limit` shows more"]
    elif len(prs) == 100:
        notes = [f"only the 100 most recently updated pull requests of {owner}/{repo} were searched"]
    return filtered[:limit], notes


def fetch_single_pr_summary(owner: str, repo: str, number: int) -> Dict[str, Any]:
    data = rk.gh_api_json(
        f"/repos/{owner}/{repo}/pulls/{number}",
        f"{{{_PR_FIELDS}, merged, mergeable_state: (.mergeable_state // \"unknown\"), additions, deletions, changed_files}}",
    )
    if not isinstance(data, dict):
        raise rk.ReviewKitError(f"failed to fetch PR {owner}/{repo}#{number}")
    data["owner"] = owner
    data["repo"] = repo
    return data


def _read_each(calls: Dict[str, Tuple[Any, ...]], read: Callable[..., Any]) -> Tuple[List[Any], List[str]]:
    """What GitHub answers to each call, and a note for each one that failed. An error when it answers none of them."""
    answers: List[Any] = []
    notes: List[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for name, future in {name: pool.submit(read, *args) for name, args in calls.items()}.items():
            try:
                answers.append(future.result())
            except rk.ReviewKitError as exc:
                command, _, reply = str(exc).partition("\n")
                notes.append(f"{name} is not shown: {' '.join((reply or command).split())[:200]}")
    if not answers:
        raise rk.ReviewKitError("\n".join(notes))
    return answers, notes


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

    unread: List[str] = []
    # Fetch detail fields if mergeable_state wasn't in list response
    if "mergeable_state" not in pr:
        try:
            det = rk.gh_api_json(
                f"/repos/{owner}/{repo}/pulls/{num}",
                "{mergeable_state: (.mergeable_state // \"unknown\"), additions, deletions, changed_files}",
            )
            if isinstance(det, dict):
                pr.update(det)
        except rk.ReviewKitError:
            unread.append("size and merge state")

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
            unread.append("CI checks")

    human_reviews = "none"
    try:
        revs = rk.gh_api_json(
            f"/repos/{owner}/{repo}/pulls/{num}/reviews?per_page=100",
            "[.[] | select(.user.type != \"Bot\") | {login: .user.login, state}]",
        )
        if isinstance(revs, list):
            latest_by_user: Dict[str, str] = {}
            for r in revs:
                login, state = r.get("login", ""), r.get("state", "")
                if login and login != pr.get("author") and (state != "COMMENTED" or login not in latest_by_user):
                    latest_by_user[login] = state
            if latest_by_user:
                rc: Dict[str, int] = defaultdict(int)
                for st in latest_by_user.values():
                    rc[st] += 1
                human_reviews = ",".join(f"{k}:{v}" for k, v in sorted(rc.items()))
    except rk.ReviewKitError:
        human_reviews = "unavailable"
        unread.append("reviews")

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
            unread.append("changed files")
    if not with_files or "changed files" in unread:
        prod_loc = real_loc = int(pr.get("additions", 0)) + int(pr.get("deletions", 0))
        est_minutes = round(max(1.0, real_loc / 50.0), 1)

    total_loc = real_loc + gen_loc
    noise_pct = round((gen_loc / total_loc) * 100.0, 1) if total_loc > 0 else 0.0

    pr["checks_summary"] = checks_summary
    pr["checks_failed"] = checks_failed
    pr["human_reviews"] = human_reviews
    pr["unread"] = unread
    pr["prod_loc"] = prod_loc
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


def _is_fork_pr(pr: Dict[str, Any], default_owner: str = "") -> bool:
    """True when the head of the PR is in another repository: its name then says nothing about the branches of this one.

    GitHub names no head repository when the fork was deleted. A list without these names is judged by the owner.
    """
    if pr.get("base_repo"):
        return pr.get("head_repo") != pr["base_repo"]
    head_owner = str(pr.get("head_owner") or "").strip().lower()
    owner = str(pr.get("owner") or default_owner or "").strip().lower()
    return bool(head_owner) and bool(owner) and head_owner != owner


def _repo_key(pr: Dict[str, Any], default_owner: str = "") -> Tuple[str, str]:
    """The repository of a PR: two owners can have one of the same name."""
    return rk.pr_owner(pr, default_owner).lower(), str(pr["repo"])


def _set_ids(prs: List[Dict[str, Any]], default_owner: str = "") -> None:
    """Set `id` to `repo#number`, or to `owner/repo#number` when the list has several repositories of that name."""
    repos = {_repo_key(pr, default_owner) for pr in prs}
    for pr in prs:
        shared_name = sum(1 for _, name in repos if name == pr["repo"]) > 1
        pr["id"] = f"{rk.pr_owner(pr, default_owner)}/{pr['repo']}#{pr['number']}" if shared_name else f"{pr['repo']}#{pr['number']}"


def build_stack_graph_and_rank(
    prs: List[Dict[str, Any]],
    rules: Dict[str, Any],
    conflicts: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build cross-repo PR DAG, compute risk levels, and topologically rank review order.

    Pure deterministic function (easy to unit test with offline fixtures).
    """
    conflicts = conflicts or []
    topo_edges = [
        e for e in ((rules.get("topology") or {}).get("edges") or [])
        if isinstance(e, dict) and e.get("from") and e.get("to")
    ]
    topo_order_map: Dict[str, int] = {}
    if topo_edges:
        topo_order_map, _ = pl.compute_topological_stack_order(rules.get("repos") or [], topo_edges)
    repo_order = {
        r["name"]: int(r.get("stack_order") or topo_order_map.get(r["name"], 99))
        for r in rules.get("repos", [])
        if isinstance(r, dict) and r.get("name")
    }
    for rname, ord_val in topo_order_map.items():
        repo_order.setdefault(rname, ord_val)

    # Index PRs
    by_id: Dict[str, Dict[str, Any]] = {}
    by_repo_head: Dict[Tuple[Tuple[str, str], str], str] = {}
    proto_sha_to_id: Dict[str, str] = {}

    proto_repo = str(((rules.get("stacks_config") or {}).get("proto_grpc") or {}).get("proto_repo") or "protobuf")
    default_owner = str(rules.get("owner") or "")
    _set_ids(prs, default_owner)
    for pr in prs:
        pid = pr["id"]
        pr.setdefault("url", pr.get("html_url") or rk.pr_url(pr.get("owner", default_owner), pr["repo"], int(pr["number"])))
        pr.setdefault("jira_keys", rk.extract_jira_keys(pr.get("title"), pr.get("head"), profile=rules))
        pr.setdefault("real_loc", int(pr.get("additions", 0)) + int(pr.get("deletions", 0)))
        pr.setdefault("prod_loc", pr["real_loc"])
        pr.setdefault("test_loc", 0)
        pr.setdefault("generated_loc", 0)
        pr.setdefault("total_loc", pr["real_loc"] + pr["generated_loc"])
        pr.setdefault(
            "noise_pct",
            round((pr["generated_loc"] / pr["total_loc"]) * 100.0, 1)
            if pr["total_loc"] > 0
            else 0.0,
        )
        pr.setdefault("layer_counts", {})
        pr.setdefault("checks_summary", "unknown")
        pr.setdefault("checks_failed", [])
        pr.setdefault("unread", [])
        pr.setdefault("human_reviews", "none")
        pr.setdefault("mergeable_state", "unknown")
        pr.setdefault("proto_pins", {})
        pr.setdefault("est_minutes", round(max(1.0, pr["real_loc"] / 45.0), 1))
        by_id[pid] = pr
        if not _is_fork_pr(pr, default_owner):
            by_repo_head[(_repo_key(pr, default_owner), pr["head"])] = pid
        if pr["repo"] == proto_repo and pr.get("sha"):
            proto_sha_to_id[pr["sha"][:8]] = pid
            proto_sha_to_id[pr["sha"][:12]] = pid

    edges: List[Dict[str, Any]] = []
    depends_on: Dict[str, List[str]] = defaultdict(list)
    dependents: Dict[str, Set[str]] = defaultdict(set)

    # 1. Same-repo branch stacking edges
    for pid, pr in by_id.items():
        parent_id = by_repo_head.get((_repo_key(pr, default_owner), pr["base"]))
        if parent_id and parent_id != pid:
            edges.append({"from": pid, "to": parent_id, "kind": "branch_stack"})
            depends_on[pid].append(parent_id)
            dependents[parent_id].add(pid)

    # 2. Cross-repo protobuf pin edges (consumer repo -> proto contract PR)
    for pid, pr in by_id.items():
        if not pr.get("proto_pins"):
            continue
        for svc, ver in pr.get("proto_pins", {}).items():
            m = PSEUDO_SHA_RE.search(ver)
            if not m:
                continue
            pin_sha = m.group(1)
            target = proto_sha_to_id.get(pin_sha[:12]) or proto_sha_to_id.get(pin_sha[:8])
            if target and target not in depends_on[pid]:
                edges.append(
                    {"from": pid, "to": target, "kind": "proto_pin", "label": svc}
                )
                depends_on[pid].append(target)
                dependents[target].add(pid)

    # 3. Ticket-linked cross-repo topology edges (downstream PR -> upstream PR sharing ticket key)
    if topo_edges:
        topo_pair_kind: Dict[Tuple[str, str], str] = {}
        for te in topo_edges:
            topo_pair_kind[(str(te["from"]).lower(), str(te["to"]).lower())] = str(te.get("kind") or "topology")

        def _is_reachable(start: str, goal: str) -> bool:
            seen_r: Set[str] = set()
            dq = deque([start])
            while dq:
                cur = dq.popleft()
                if cur == goal:
                    return True
                if cur in seen_r:
                    continue
                seen_r.add(cur)
                for nxt in depends_on.get(cur, ()):
                    dq.append(nxt)
            return False

        all_pids = sorted(by_id.keys())
        for pid_a in all_pids:
            pr_a = by_id[pid_a]
            keys_a = set(pr_a.get("jira_keys") or [])
            if not keys_a:
                continue
            for pid_b in all_pids:
                if pid_a == pid_b:
                    continue
                pr_b = by_id[pid_b]
                ekind = topo_pair_kind.get((str(pr_a["repo"]).lower(), str(pr_b["repo"]).lower()))
                if not ekind:
                    continue
                shared = sorted(keys_a.intersection(pr_b.get("jira_keys") or []))
                if not shared:
                    continue
                if pid_b not in depends_on[pid_a] and not _is_reachable(pid_b, pid_a):
                    edges.append(
                        {"from": pid_a, "to": pid_b, "kind": "topology_dep", "label": f"{ekind} ({shared[0]})"}
                    )
                    depends_on[pid_a].append(pid_b)
                    dependents[pid_b].add(pid_a)

    # Count transitive dependents (blast radius on the PR stack!)
    def count_transitive_dependents(start: str) -> int:
        seen: Set[str] = set()
        q = deque(dependents.get(start, ()))
        while q:
            cur = q.popleft()
            if cur in seen:
                continue
            seen.add(cur)
            for nxt in dependents.get(cur, ()):
                if nxt not in seen:
                    q.append(nxt)
        return len(seen)

    verified_conflict_by_pr: Dict[str, int] = defaultdict(int)
    overlap_max_files_by_pr: Dict[str, int] = defaultdict(int)
    conflict_count_by_pr: Dict[str, int] = defaultdict(int)
    for c in conflicts:
        cnt = int(c.get("count", 0))
        if cnt <= 0:
            continue
        for peer in (c["pr_a"], c["pr_b"]):
            conflict_count_by_pr[peer] += 1
            if c.get("mode") == "merge-tree":
                verified_conflict_by_pr[peer] += 1
            else:
                overlap_max_files_by_pr[peer] = max(overlap_max_files_by_pr[peer], cnt)

    # Risk classification & scoring per PR
    for pid, pr in by_id.items():
        dep_cnt = count_transitive_dependents(pid)
        pr["depends_on"] = sorted(depends_on.get(pid, []))
        pr["dependents_count"] = dep_cnt
        pr["conflict_peers"] = conflict_count_by_pr.get(pid, 0)

        reasons: List[str] = []
        levels: List[str] = []
        score = 0

        if pr["mergeable_state"] == "dirty" and str(pr.get("state") or "open") == "open":
            levels.append("BLOCKER")
            reasons.append("Merge conflict with base branch (dirty)")
            score += 45

        if verified_conflict_by_pr.get(pid, 0) > 0:
            levels.append("CRITICAL")
            reasons.append(f"Verified merge conflict with {verified_conflict_by_pr[pid]} sibling PR(s)")
            score += 30
        elif pr["conflict_peers"] > 0:
            max_ov = overlap_max_files_by_pr.get(pid, 1)
            if max_ov >= 3:
                levels.append("HIGH")
                reasons.append(f"Logic file overlap ({max_ov} files) with {pr['conflict_peers']} sibling PR(s)")
                score += 18
            else:
                levels.append("MEDIUM")
                reasons.append(f"Shared file overlap ({max_ov} file) with {pr['conflict_peers']} sibling PR(s)")
                score += 8

        # Non-contract-test CI failures
        real_failures = [
            name for name in pr.get("checks_failed", [])
            if "contract test consumer" not in name.lower()
        ]
        ct_failures = [
            name for name in pr.get("checks_failed", [])
            if "contract test consumer" in name.lower()
        ]
        if real_failures:
            levels.append("BLOCKER")
            reasons.append(f"CI failing: {', '.join(real_failures[:2])}")
            score += 40
        elif ct_failures:
            levels.append("HIGH")
            reasons.append("Contract test consumer failing (check protobuf pin L1)")
            score += 18

        lc = pr.get("layer_counts", {})
        if lc.get("L0", 0) > 0:
            levels.append("CRITICAL")
            reasons.append(f"Touches DB migrations/schema ({lc['L0']} file)")
            score += 35
        if lc.get("L1", 0) > 0 and pr["repo"] == "protobuf":
            levels.append("HIGH")
            reasons.append("Modifies shared protobuf contract")
            score += 22
        if lc.get("L2", 0) > 0:
            levels.append("HIGH")
            reasons.append(f"Touches authz/infra/config ({lc['L2']} file)")
            score += 20

        # Pseudo-version protobuf pin
        unreleased_pins = [
            svc for svc, v in pr.get("proto_pins", {}).items()
            if PSEUDO_SHA_RE.search(v)
        ]
        if unreleased_pins:
            levels.append("HIGH")
            reasons.append(f"Unreleased proto pin in {', '.join(unreleased_pins[:2])} (L1)")
            score += 15

        if dep_cnt > 0:
            if dep_cnt >= 3:
                levels.append("CRITICAL")
            else:
                levels.append("HIGH")
            reasons.append(f"Blocks {dep_cnt} downstream PR(s) in stack")
            score += min(40, dep_cnt * 10)

        prod_loc = int(pr.get("prod_loc", pr["real_loc"]))
        if prod_loc >= 1200:
            levels.append("HIGH")
            reasons.append(f"Large production diff ({prod_loc} prod LOC)")
            score += 18
        elif prod_loc >= 400:
            levels.append("MEDIUM")
            reasons.append(f"Medium production diff ({prod_loc} prod LOC)")
            score += 10

        if not levels:
            levels.append("LOW" if pr["real_loc"] > 0 else "CLEAN")
            conclusions = {part.split(":")[0] for part in str(pr["checks_summary"]).split(",")}
            passed = "success" in conclusions and conclusions <= {"success", "neutral", "skipped"}
            reasons.append("Leaf PR, clean checks, bounded diff" if passed else "Leaf PR, bounded diff")
        if pr["unread"]:
            reasons.append(f"{', '.join(pr['unread'])} could not be read")

        pr["risk_level"] = rk.severity_max(levels)
        pr["risk_score"] = score
        pr["risk_reasons"] = reasons

    # Topological sort (Kahn's algorithm) so parents/roots ALWAYS rank before children!
    in_degree: Dict[str, int] = {pid: len(by_id[pid]["depends_on"]) for pid in by_id}

    def priority_key(pid: str) -> Tuple[int, int, int, int, int]:
        p = by_id[pid]
        return (
            repo_order.get(p["repo"], 99),
            -int(p["dependents_count"]),
            rk.SEVERITY_RANK.get(p["risk_level"], 9),
            -int(p["risk_score"]),
            int(p["number"]),
        )

    ready = sorted([pid for pid, deg in in_degree.items() if deg == 0], key=priority_key)
    ordered_ids: List[str] = []
    while ready:
        cur = ready.pop(0)
        ordered_ids.append(cur)
        for child in sorted(dependents.get(cur, ()), key=priority_key):
            in_degree[child] -= 1
            if in_degree[child] == 0:
                ready.append(child)
        ready.sort(key=priority_key)

    # Fallback for any cycle (shouldn't happen in git branches, but keep total)
    remaining = sorted([pid for pid in by_id if pid not in set(ordered_ids)], key=priority_key)
    ordered_ids.extend(remaining)

    ranked_prs: List[Dict[str, Any]] = []
    for idx, pid in enumerate(ordered_ids, start=1):
        p = dict(by_id[pid])
        p["review_rank"] = idx
        ploc = int(p.get("prod_loc", p["real_loc"]))
        tloc = int(p.get("test_loc", 0))
        loc_note = f"{ploc} prod LOC" + (f" (+{tloc} test)" if tloc else "")
        if p["dependents_count"] > 0 and not p["depends_on"]:
            why = f"Stack root blocking {p['dependents_count']} PR(s) · {loc_note}"
        elif p["depends_on"]:
            why = f"Review after {', '.join(p['depends_on'])} · {loc_note}"
        else:
            why = f"Standalone {p['repo']} PR · {loc_note}"
        if p["risk_reasons"]:
            why += f" · {p['risk_reasons'][0]}"
        p["review_why"] = why
        # Trim raw touched_files list to keep board payload compact
        p["file_count"] = len(p.get("touched_files", [])) or int(p.get("changed_files", 0))
        p.pop("touched_files", None)
        p.pop("logic_touched_files", None)
        ranked_prs.append(p)

    # Summary statistics
    sev_counts = {s: 0 for s in (*rk.SEVERITY_ORDER, "CLEAN")}
    total_real = 0
    total_prod = 0
    total_test = 0
    total_gen = 0
    total_mins = 0.0
    for p in ranked_prs:
        sev_counts[p["risk_level"]] = sev_counts.get(p["risk_level"], 0) + 1
        total_real += int(p["real_loc"])
        total_prod += int(p.get("prod_loc", p["real_loc"]))
        total_test += int(p.get("test_loc", 0))
        total_gen += int(p["generated_loc"])
        total_mins += float(p["est_minutes"])

    grand_loc = total_real + total_gen
    saved_pct = round((total_gen / grand_loc) * 100.0, 1) if grand_loc > 0 else 0.0

    brand = dict(rules.get("brand") or {"name": "PR Review Kit", "short": "RK", "ui_lang": "vi"})
    # Dynamic stack column order: profile repos sorted by stack_order + any additional PR repos
    configured_order = [
        str(r["name"])
        for r in sorted(rules.get("repos") or [], key=lambda x: int(x.get("stack_order", 99)))
        if isinstance(r, dict) and r.get("name")
    ]
    present_repos = list(dict.fromkeys(str(p.get("repo") or "") for p in ranked_prs if p.get("repo")))
    stack_order = [r for r in configured_order if r in present_repos] + [
        r for r in present_repos if r not in configured_order
    ]

    return {
        "schema": "review-kit.triage.v1",
        "profile_id": str(rules.get("id") or "default"),
        "project_brand": brand,
        "stack_order": stack_order,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": f"{brand.get('name', 'PR')} Triage Radar",
        "summary": {
            "total_prs": len(ranked_prs),
            "severity_counts": sev_counts,
            "conflict_pairs": sum(1 for c in conflicts if c.get("count", 0) > 0),
            "total_prod_loc": total_prod,
            "total_test_loc": total_test,
            "total_real_loc": total_real,
            "total_generated_loc": total_gen,
            "noise_stripped_pct": saved_pct,
            "est_total_minutes": round(total_mins, 1),
        },
        "prs": ranked_prs,
        "edges": edges,
        "conflicts": conflicts,
    }


# Test merges per repository; the pairs with the largest overlap come first.
MAX_MERGE_CHECKS = 25


def _unknown_conflict(repo: str, id_a: str, id_b: str, overlap: List[str], error: str) -> Dict[str, Any]:
    """Pair whose conflict state could not be verified: reported as an unverified overlap, never as clean."""
    return {
        "repo": repo,
        "pr_a": id_a,
        "pr_b": id_b,
        "mode": "merge-tree-unknown",
        "count": len(overlap),
        "files": overlap[:20],
        "error": error,
    }


def detect_sibling_conflicts(
    prs: List[Dict[str, Any]],
    *,
    use_merge_tree: bool = False,
    cache_dir: Optional[Path] = None,
) -> List[Dict[str, Any]]:
    """Detect conflicts or file overlaps between open PRs in the same repository."""
    _set_ids(prs)
    by_repo: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for pr in prs:
        by_repo[_repo_key(pr)].append(pr)

    # Identify direct parent-child links so we don't report a child conflicting with its own parent
    parent_pairs: Set[Tuple[str, str]] = set()
    by_repo_head = {(_repo_key(p), p["head"]): p["id"] for p in prs if not _is_fork_pr(p)}
    for p in prs:
        pid = p["id"]
        par = by_repo_head.get((_repo_key(p), p["base"]))
        if par:
            parent_pairs.add((pid, par))
            parent_pairs.add((par, pid))

    conflicts: List[Dict[str, Any]] = []
    for (owner, repo), group in by_repo.items():
        if len(group) < 2:
            continue
        # Candidate pairs: share at least one non-generated file and aren't direct parent/child
        candidate_pairs: List[Tuple[Dict[str, Any], Dict[str, Any], List[str]]] = []
        for i in range(len(group)):
            for j in range(i + 1, len(group)):
                a, b = group[i], group[j]
                if (a["id"], b["id"]) in parent_pairs:
                    continue
                files_a = set(a.get("logic_touched_files") or a.get("touched_files", []))
                files_b = set(b.get("logic_touched_files") or b.get("touched_files", []))
                overlap = sorted(files_a & files_b)
                if overlap:
                    candidate_pairs.append((a, b, overlap))

        if not candidate_pairs:
            continue
        candidate_pairs.sort(key=lambda pair: -len(pair[2]))
        merged_pairs = candidate_pairs[:MAX_MERGE_CHECKS]

        bare_dir: Optional[Path] = None
        fetch_error = ""
        if use_merge_tree and cache_dir:
            bare_dir = rk.ensure_bare_cache(cache_dir, owner, repo)
            url = f"https://github.com/{owner}/{repo}"
            needed_nums = sorted(
                {int(p["number"]) for a, b, _ in merged_pairs for p in (a, b)}
            )
            refspecs = [
                f"+refs/pull/{n}/head:refs/review-kit/{repo}/{n}" for n in needed_nums
            ]
            # Fetch in one call per repo. A failed fetch means every merge-tree result below would be
            # computed from stale or missing refs, so those pairs are reported as unknown, never as clean.
            fetch_proc = rk.git_run(bare_dir, "fetch", "-q", url, *refspecs, check=False, timeout=120)
            if fetch_proc.returncode != 0:
                fetch_error = (
                    f"git fetch failed (exit {fetch_proc.returncode}): "
                    f"{(fetch_proc.stderr or '').strip()[:160]}"
                )

        for n, (a, b, overlap) in enumerate(candidate_pairs):
            id_a, id_b = a["id"], b["id"]
            if bare_dir is not None and fetch_error:
                conflicts.append(_unknown_conflict(repo, id_a, id_b, overlap, fetch_error))
            elif bare_dir is not None and n >= MAX_MERGE_CHECKS:
                reason = f"not checked: only the {MAX_MERGE_CHECKS} pairs with the largest overlap are merged"
                conflicts.append(_unknown_conflict(repo, id_a, id_b, overlap, reason))
            elif bare_dir is not None:
                proc = rk.git_run(
                    bare_dir,
                    "merge-tree",
                    "--write-tree",
                    "--name-only",
                    f"refs/review-kit/{repo}/{a['number']}",
                    f"refs/review-kit/{repo}/{b['number']}",
                    check=False,
                )
                lines = [ln.strip() for ln in proc.stdout.splitlines()]
                # First line is tree OID; conflicted paths appear until blank line
                conflict_files: List[str] = []
                for ln in lines[1:]:
                    if not ln:
                        break
                    conflict_files.append(ln)
                if proc.returncode not in (0, 1):
                    # `git merge-tree --write-tree`: 0 = clean, 1 = conflicts, anything else = the tool failed
                    # (old git without --write-tree, corrupt cache, missing ref).
                    err_txt = (proc.stderr or proc.stdout or "").strip().splitlines()
                    detail = err_txt[0][:160] if err_txt else "no output"
                    conflicts.append(
                        _unknown_conflict(repo, id_a, id_b, overlap, f"git merge-tree failed (exit {proc.returncode}): {detail}")
                    )
                elif proc.returncode == 1:
                    conflicts.append(
                        {
                            "repo": repo,
                            "pr_a": id_a,
                            "pr_b": id_b,
                            "mode": "merge-tree",
                            "count": len(conflict_files) or 1,
                            "files": conflict_files[:20],
                        }
                    )
                elif overlap:
                    conflicts.append(
                        {
                            "repo": repo,
                            "pr_a": id_a,
                            "pr_b": id_b,
                            "mode": "file-overlap-clean",
                            "count": 0,
                            "overlap_count": len(overlap),
                            "files": overlap[:10],
                        }
                    )
            else:
                conflicts.append(
                    {
                        "repo": repo,
                        "pr_a": id_a,
                        "pr_b": id_b,
                        "mode": "file-overlap",
                        "count": len(overlap),
                        "files": overlap[:20],
                    }
                )
    return conflicts


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Build PR Stack DAG & Triage priority queue."
    )
    ap.add_argument(
        "--repos",
        default="",
        help="Comma-separated repo names or owner/repo specs to scan (defaults to active profile repos)",
    )
    ap.add_argument(
        "--prs",
        nargs="*",
        default=[],
        help="Explicit PR URLs or owner/repo#num refs (overrides --repos scan)",
    )
    ap.add_argument("--author", help="Filter open PRs by GitHub author login")
    ap.add_argument("--query", help="Filter open PRs by substring in title/branch/label")
    ap.add_argument("--limit", type=int, default=15, help="Max open PRs per repo (default: 15)")
    ap.add_argument("--title", default="", help="Optional title override for the triage board")
    ap.add_argument("--no-files", action="store_true", help="Skip per-PR file list fetch")
    ap.add_argument("--no-checks", action="store_true", help="Skip per-PR check-runs fetch")
    ap.add_argument("--check-conflicts", action="store_true", help="Run git merge-tree in isolated bare cache")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--out", help="Write JSON output to path (default: stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        pr_refs=args.prs or ([r.strip() for r in args.repos.split(",") if "/" in r]),
    )
    default_owner = str(rules.get("owner") or "")

    raw_prs: List[Dict[str, Any]]
    if args.prs:
        parsed_refs = [rk.parse_pr_ref(ref, default_owner=default_owner) for ref in args.prs]
        raw_prs, notes = _read_each({f"{o}/{r}#{n}": (o, r, n) for o, r, n in parsed_refs}, fetch_single_pr_summary)
    else:
        repo_specs: List[Tuple[str, str]] = []
        if args.repos.strip():
            for raw_r in args.repos.split(","):
                tok = raw_r.strip()
                if not tok:
                    continue
                if "/" in tok:
                    ro, rr = tok.split("/", 1)
                    repo_specs.append((ro, rr))
                else:
                    if not default_owner:
                        raise rk.ReviewKitError(f"repo {tok!r} requires owner/repo or profile.owner")
                    repo_specs.append((default_owner, tok))
        else:
            for r in rules.get("repos") or []:
                if not isinstance(r, dict):
                    continue
                if str(r.get("role", "")).lower() == "workflow":
                    continue
                gh = str(r.get("github") or "")
                if "/" in gh:
                    ro, rr = gh.split("/", 1)
                    repo_specs.append((ro, rr))
                elif default_owner and r.get("name"):
                    repo_specs.append((default_owner, str(r["name"])))
        if not repo_specs:
            raise rk.ReviewKitError("provide --prs <url...> or --repos <owner/repo,...> (or configure repos[] in profile)")
        read = functools.partial(fetch_open_prs_for_repo, limit=args.limit, author=args.author, query=args.query)
        listings, notes = _read_each({f"{ro}/{rr}": (ro, rr) for ro, rr in repo_specs}, read)
        raw_prs = [pr for prs, _ in listings for pr in prs]
        notes += [note for _, more in listings for note in more]
    for note in notes:
        sys.stderr.write(f"warning: {note}\n")

    enriched: List[Dict[str, Any]] = []
    if raw_prs:
        workers = max(1, min(6, len(raw_prs)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [
                pool.submit(
                    enrich_pr_live_details,
                    pr,
                    rules,
                    with_files=not args.no_files,
                    with_checks=not args.no_checks,
                )
                for pr in raw_prs
            ]
            for fut in futs:
                enriched.append(fut.result())

    conflicts = detect_sibling_conflicts(
        enriched,
        use_merge_tree=args.check_conflicts,
        cache_dir=rk.get_state_dir() / "cache" / "git",
    )

    board = build_stack_graph_and_rank(enriched, rules, conflicts=conflicts)
    board["warnings"] = notes
    if args.title:
        board["title"] = args.title

    errs = rk.validate_triage_payload(board)
    if errs:
        sys.stderr.write("triage schema validation failed:\n- " + "\n- ".join(errs) + "\n")
        return 2

    out_text = json.dumps(board, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text + "\n", encoding="utf-8")
        print(
            f"triage written: {out_path} ({board['summary']['total_prs']} PRs, "
            f"{board['summary']['total_real_loc']} real LOC / "
            f"{board['summary']['total_generated_loc']} generated LOC stripped)"
        )
    else:
        print(out_text)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
