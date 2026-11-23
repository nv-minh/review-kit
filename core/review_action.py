#!/usr/bin/env python3
"""Post-review action processor & closed learning loop for Review Kit v3.

Processes structured `review-kit.decisions.v1` decisions exported or queued
from the Review Cockpit:
  - `comment`: builds (and optionally submits as a GitHub PENDING/DRAFT review
               when `--apply-draft-review` is explicitly passed; NEVER auto-publishes
               an `event` to teammates).
  - `fix`: writes a clean revision handoff document (`fix-handoff.md`) for
           downstream implementation agents (never edits project repos directly).
  - `followup`: writes follow-up ticket drafts (`followups.md`).
  - `dismiss`: records false positives into `feedback/dismissed.jsonl` so
               recurring noise can be promoted into `review-bot-patterns.md`.

Always prints an item-by-item completion receipt accounting for every submitted ID.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk


def _index_review(review_data: Dict[str, Any]) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    prs_by_id: Dict[str, Dict[str, Any]] = {}
    for p in review_data.get("prs", []):
        prs_by_id[p["id"]] = p
    findings_by_id: Dict[str, Dict[str, Any]] = {}
    for f in review_data.get("findings", []):
        findings_by_id[f["id"]] = f
    return prs_by_id, findings_by_id


def _index_valid_diff_lines(review_data: Dict[str, Any]) -> Dict[Tuple[str, str], Set[int]]:
    """Collect valid RIGHT-side diff lines per (repo, file) from reading_tour patches to prevent GitHub HTTP 422."""
    valid: Dict[Tuple[str, str], Set[int]] = {}
    for stop in review_data.get("reading_tour") or []:
        if not isinstance(stop, dict):
            continue
        for f in stop.get("files") or []:
            if not isinstance(f, dict):
                continue
            repo = str(f.get("repo") or "")
            fname = str(f.get("filename") or "")
            patch = str(f.get("patch") or f.get("patch_preview") or "")
            if not fname or not patch:
                continue
            lines: Set[int] = valid.setdefault((repo, fname), set())
            for h in rk.parse_patch_hunks(patch):
                ns = int(h.get("new_start", 1))
                nc = int(h.get("new_count", 0))
                for ln in range(ns, ns + max(1, nc)):
                    lines.add(ln)
                for a in h.get("added", []):
                    lines.add(int(a["line"]))
    return valid


def _resolve_pr_for_item(
    item: Dict[str, Any],
    finding: Optional[Dict[str, Any]],
    prs_by_id: Dict[str, Dict[str, Any]],
    all_prs: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    pid = item.get("pr_id") or (finding or {}).get("pr_id")
    if pid and pid in prs_by_id:
        return prs_by_id[pid]
    repo = item.get("repo") or (finding or {}).get("repo")
    matches = [p for p in all_prs if p.get("repo") == repo]
    if len(matches) == 1:
        return matches[0]
    if len(all_prs) == 1:
        return all_prs[0]
    return None


def build_action_plan(
    review_data: Dict[str, Any],
    decisions_data: Dict[str, Any],
    *,
    default_owner: str = "",
) -> Dict[str, Any]:
    """Pure deterministic builder turning review + decisions into actionable artifacts."""
    if not rk._schema_matches(decisions_data.get("schema"), "decisions"):
        raise rk.ReviewKitError(
            f"unexpected decisions schema: {decisions_data.get('schema')!r}"
        )

    prs_by_id, findings_by_id = _index_review(review_data)
    valid_diff_lines = _index_valid_diff_lines(review_data)
    all_prs = review_data.get("prs", [])
    items = decisions_data.get("items", [])

    draft_reviews_by_pr: Dict[str, Dict[str, Any]] = {}
    fix_items: List[Dict[str, Any]] = []
    followup_items: List[Dict[str, Any]] = []
    dismiss_items: List[Dict[str, Any]] = []
    receipt: List[Dict[str, Any]] = []

    for item in items:
        fid = str(item.get("id", "")).strip()
        disp = str(item.get("disposition", "none")).strip()
        note = str(item.get("note", "")).strip()
        finding = findings_by_id.get(fid)

        if not fid:
            continue

        if disp in ("comment", "question"):
            pr = _resolve_pr_for_item(item, finding, prs_by_id, all_prs)
            if not pr or not pr.get("number"):
                receipt.append(
                    {
                        "id": fid,
                        "disposition": disp,
                        "outcome": "skipped",
                        "detail": "could not resolve target GitHub PR number",
                    }
                )
                continue
            pr_id = pr["id"]
            if pr_id not in draft_reviews_by_pr:
                owner = default_owner
                if pr.get("url"):
                    try:
                        owner, _, _ = rk.parse_pr_ref(pr["url"], default_owner=default_owner)
                    except rk.ReviewKitError:
                        pass
                draft_reviews_by_pr[pr_id] = {
                    "owner": owner,
                    "repo": pr["repo"],
                    "number": int(pr["number"]),
                    "url": pr.get("url", ""),
                    "payload": {
                        # Intentionally NO `event` key -> GitHub creates a PENDING (DRAFT) review
                        "commit_id": pr.get("sha", ""),
                        "body": "",
                        "comments": [],
                    },
                    "_body_notes": [],
                }
            comment_body = note or (finding or {}).get("draft_comment") or (finding or {}).get("action") or item.get("label", "")
            if disp == "question" and comment_body and not comment_body.lower().startswith(("question:", "quick question", "質問:")):
                comment_body = f"Question: {comment_body}"
            path = item.get("file") or (finding or {}).get("file", "")
            line = max(1, int(item.get("line") or (finding or {}).get("line") or 1))
            if not path:
                receipt.append(
                    {
                        "id": fid,
                        "disposition": disp,
                        "outcome": "skipped",
                        "detail": "missing file path for inline review comment",
                    }
                )
                continue

            # GitHub REST API 422 guard: PR-level findings or lines outside diff hunks go to review top-level `body`
            rid_upper = str((finding or {}).get("rule_id") or "").upper()
            file_valid_lines = valid_diff_lines.get((pr["repo"], path))
            is_non_diff_target = (
                path.startswith("(")
                or rid_upper in ("RK-STALE-BASE", "MINT-STALE-BASE")
                or (file_valid_lines is not None and line not in file_valid_lines)
            )
            if is_non_diff_target:
                loc_tag = f"`{path}:{line}`" if not path.startswith("(") else "PR-level"
                draft_reviews_by_pr[pr_id]["_body_notes"].append(
                    {"_finding_id": fid, "_kind": disp, "path": path, "line": line, "text": f"- **{loc_tag}**: {comment_body}"}
                )
                draft_reviews_by_pr[pr_id]["payload"]["body"] = "\n".join(
                    n["text"] for n in draft_reviews_by_pr[pr_id]["_body_notes"]
                )
                receipt.append(
                    {
                        "id": fid,
                        "disposition": disp,
                        "outcome": "planned-draft-body-note",
                        "detail": f"{pr_id} review body ({path}:{line} outside diff hunk)",
                    }
                )
                continue

            draft_reviews_by_pr[pr_id]["payload"]["comments"].append(
                {
                    "path": path,
                    "line": line,
                    "side": "RIGHT",
                    "body": comment_body,
                    "_finding_id": fid,
                    "_kind": disp,
                }
            )
            receipt.append(
                {
                    "id": fid,
                    "disposition": disp,
                    "outcome": "planned-draft-question" if disp == "question" else "planned-draft-comment",
                    "detail": f"{pr_id} {path}:{line}",
                }
            )

        elif disp == "fix":
            fix_items.append(
                {
                    "id": fid,
                    "severity": item.get("severity") or (finding or {}).get("severity", "HIGH"),
                    "repo": item.get("repo") or (finding or {}).get("repo", ""),
                    "file": item.get("file") or (finding or {}).get("file", ""),
                    "line": int(item.get("line") or (finding or {}).get("line") or 1),
                    "title": item.get("label") or (finding or {}).get("title", ""),
                    "instruction": note or (finding or {}).get("action", ""),
                }
            )
            receipt.append(
                {
                    "id": fid,
                    "disposition": disp,
                    "outcome": "planned-fix-handoff",
                    "detail": "added to fix-handoff.md",
                }
            )

        elif disp == "followup":
            followup_items.append(
                {
                    "id": fid,
                    "severity": item.get("severity") or (finding or {}).get("severity", "MEDIUM"),
                    "repo": item.get("repo") or (finding or {}).get("repo", ""),
                    "file": item.get("file") or (finding or {}).get("file", ""),
                    "title": item.get("label") or (finding or {}).get("title", ""),
                    "note": note or (finding or {}).get("action", ""),
                }
            )
            receipt.append(
                {
                    "id": fid,
                    "disposition": disp,
                    "outcome": "planned-followup",
                    "detail": "added to followups.md",
                }
            )

        elif disp == "dismiss":
            dismiss_items.append(
                {
                    "recorded_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "review_id": decisions_data.get("review_id", review_data.get("review_id", "")),
                    "finding_id": fid,
                    "rule_id": (finding or {}).get("rule_id", ""),
                    "pass_name": (finding or {}).get("pass_name", ""),
                    "repo": item.get("repo") or (finding or {}).get("repo", ""),
                    "file": item.get("file") or (finding or {}).get("file", ""),
                    "title": item.get("label") or (finding or {}).get("title", ""),
                    "reason": note or "Dismissed by reviewer as false positive / intentional",
                }
            )
            receipt.append(
                {
                    "id": fid,
                    "disposition": disp,
                    "outcome": "planned-dismiss-record",
                    "detail": "queued for feedback/dismissed.jsonl",
                }
            )
        else:
            receipt.append(
                {
                    "id": fid,
                    "disposition": disp,
                    "outcome": "ignored",
                    "detail": "no action requested",
                }
            )

    return {
        "review_id": decisions_data.get("review_id", review_data.get("review_id", "")),
        "overall_action": decisions_data.get("overall_action", "hold"),
        "draft_reviews": list(draft_reviews_by_pr.values()),
        "fix_items": fix_items,
        "followup_items": followup_items,
        "dismiss_items": dismiss_items,
        "receipt": receipt,
    }
