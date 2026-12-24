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
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk
from core.file_changes import index_changes


DISPOSITIONS = ("comment", "question", "fix", "followup", "dismiss", "none")
_ITEM_TEXTS = ("id", "disposition", "note", "label", "repo", "file", "pr_id")


def read_decisions(data: Dict[str, Any], review_data: Dict[str, Any]) -> Dict[str, Any]:
    """The decisions with every text in its usual form: the cockpit hands them to an agent, which writes the file."""
    errors = [] if rk._schema_matches(data.get("schema"), "decisions") else [f"unexpected schema {data.get('schema')!r}"]
    errors += rk._list_errors(data, "items", dict)
    items = []
    for n, item in enumerate((data.get("items") or []) if not errors else []):
        errors += [f"items[{n}].{name} must be a text" for name in _ITEM_TEXTS if isinstance(item.get(name), (dict, list))]
        texts = {name: str(item.get(name) or "").strip() for name in _ITEM_TEXTS}
        texts["id"] = texts["id"] or f"items[{n}]"
        texts["disposition"] = re.sub(r"[\s_-]", "", texts["disposition"].lower()) or "none"
        items.append({**item, **texts})
    decided, shown = str(data.get("review_id") or ""), str(review_data.get("review_id") or "")
    if decided and shown and decided != shown:
        errors.append(f"they are about the review {decided}, not about {shown}")
    if errors:
        raise rk.ReviewKitError("the decisions cannot be applied: " + "; ".join(errors))
    return {**data, "items": items}


def _commentable_lines(review_data: Dict[str, Any]) -> Dict[Tuple[str, str], Set[int]]:
    """The lines that can carry a comment, by PR id and file: GitHub refuses a review with a line outside the diff."""
    if isinstance(review_data.get("diff_lines"), dict):
        return {
            (pr_id, filename): {n for first, last in ranges for n in range(first, last + 1)}
            for pr_id, files in review_data["diff_lines"].items()
            for filename, ranges in files.items()
        }
    # A board of an older version: only the lines that its patch previews show.
    stops = [stop for stop in review_data.get("reading_tour") or [] if isinstance(stop, dict)]
    changes = index_changes(f for stop in stops for f in stop.get("files") or [])
    pr_ids = {p.get("repo"): str(p.get("id") or "") for p in review_data.get("prs") or []}
    return {(c.pr_id or pr_ids.get(repo, ""), filename): c.shown for (repo, filename), in_prs in changes.items() for c in in_prs}


def _resolve_pr_for_item(
    item: Dict[str, Any],
    finding: Dict[str, Any],
    all_prs: List[Dict[str, Any]],
    lines: Dict[Tuple[str, str], Set[int]],
) -> Optional[Dict[str, Any]]:
    """The PR that a comment belongs to: the named one, or the only one of its repo that changes the line or the file."""
    for named in (item.get("pr_id"), finding.get("pr_id")):
        for p in all_prs:
            if named and p.get("id") == named:
                return p
    repo, path = item.get("repo") or finding.get("repo"), str(item.get("file") or finding.get("file") or "")
    line = rk.coerce_line(item.get("line") or finding.get("line"))
    candidates = [p for p in all_prs if p.get("repo") == repo] or all_prs
    if len(candidates) > 1:
        changed = [p for p in candidates if (p.get("id"), path) in lines]
        candidates = [p for p in changed if line in lines[(p["id"], path)]] or changed
    return candidates[0] if candidates else None


def build_action_plan(
    review_data: Dict[str, Any],
    decisions_data: Dict[str, Any],
    *,
    default_owner: str = "",
) -> Dict[str, Any]:
    """Pure deterministic builder turning review + decisions (see `read_decisions`) into actionable artifacts."""
    findings_by_id = {f["id"]: f for f in review_data.get("findings", [])}
    commentable = _commentable_lines(review_data)
    all_prs = review_data.get("prs", [])
    items = decisions_data.get("items", [])

    draft_reviews_by_pr: Dict[str, Dict[str, Any]] = {}
    fix_items: List[Dict[str, Any]] = []
    followup_items: List[Dict[str, Any]] = []
    dismiss_items: List[Dict[str, Any]] = []
    receipt: List[Dict[str, Any]] = []

    for item in items:
        fid, disp, note = item["id"], item["disposition"], item.get("note", "")
        finding = findings_by_id.get(fid)

        problem = ""
        if disp not in DISPOSITIONS:
            problem = f"unknown disposition: use {', '.join(DISPOSITIONS[:-1])} or {DISPOSITIONS[-1]}"
        elif disp != "none" and not finding and (disp == "dismiss" or not (item.get("file") or item.get("label"))):
            problem = "this review has no finding with this id"
        if problem:
            receipt.append({"id": fid, "disposition": disp, "outcome": "skipped", "detail": problem})
        elif disp in ("comment", "question"):
            pr = _resolve_pr_for_item(item, finding or {}, all_prs, commentable)
            if not pr or not pr.get("number"):
                receipt.append(
                    {
                        "id": fid,
                        "disposition": disp,
                        "outcome": "skipped",
                        "detail": (
                            "this review has no pull request on GitHub to comment on"
                            if not any(p.get("number") for p in all_prs)
                            else "it is not clear which pull request this is about: add `pr_id`, such as "
                            f"`{all_prs[0]['id']}`, to the item in the decisions file"
                        ),
                    }
                )
                continue
            pr_id = pr["id"]
            if pr_id not in draft_reviews_by_pr:
                draft_reviews_by_pr[pr_id] = {
                    "owner": rk.pr_owner(pr, default_owner),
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
            comment_body = note or rk.comment_text(finding or {}) or item.get("label", "")
            if disp == "question" and comment_body and not comment_body.lower().startswith(("question:", "quick question", "質問:")):
                comment_body = f"Question: {comment_body}"
            path = item.get("file") or (finding or {}).get("file", "")
            line = rk.coerce_line(item.get("line") or (finding or {}).get("line"))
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
            is_non_diff_target = (
                rid_upper in ("RK-STALE-BASE", "MINT-STALE-BASE") or line not in commentable.get((pr_id, path), ())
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
                    "line": rk.coerce_line(item.get("line") or (finding or {}).get("line")),
                    "also_in": rk.as_str_list((finding or {}).get("also_in")),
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
                    "also_in": rk.as_str_list((finding or {}).get("also_in")),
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
                    "review_id": decisions_data.get("review_id") or review_data.get("review_id", ""),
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
        "review_id": decisions_data.get("review_id") or review_data.get("review_id", ""),
        "overall_action": decisions_data.get("overall_action", "hold"),
        "draft_reviews": [d for d in draft_reviews_by_pr.values() if d["payload"]["comments"] or d["payload"]["body"]],
        "fix_items": fix_items,
        "followup_items": followup_items,
        "dismiss_items": dismiss_items,
        "receipt": receipt,
    }


def _other_places(item: Dict[str, Any]) -> str:
    return "".join(f", `{place}`" for place in item.get("also_in") or ())


def render_fix_handoff_md(plan: Dict[str, Any]) -> str:
    lines = [
        f"# Revision Fix Handoff — {plan['review_id']}",
        "",
        "Selected findings to address in a revision task / worker steer:",
        "",
    ]
    for it in plan["fix_items"]:
        lines.append(
            f"- **[{it['severity']}] {it['id']}** — `{it['repo']}` `{it['file']}:{it['line']}`{_other_places(it)}"
        )
        lines.append(f"  - Issue: {it['title']}")
        lines.append(f"  - Action: {it['instruction']}")
    lines.append("")
    return "\n".join(lines)


def render_followups_md(plan: Dict[str, Any]) -> str:
    lines = [
        f"# Follow-up Ticket Drafts — {plan['review_id']}",
        "",
    ]
    for it in plan["followup_items"]:
        lines.append(
            f"- **[{it['severity']}] {it['id']}** (`{it['repo']}` · `{it['file']}`{_other_places(it)}): {it['title']}"
        )
        if it["note"]:
            lines.append(f"  - Note: {it['note']}")
    lines.append("")
    return "\n".join(lines)


def render_peer_review_summary_md(
    review_data: Dict[str, Any],
    plan: Dict[str, Any],
    *,
    comment_lang: str = "en",
) -> str:
    """Render a constructive, ready-to-review summary of inline peer comments (Pending Draft)."""
    tb = review_data.get("ticket_brief") or {}
    verdict = review_data.get("verdict") or {}
    findings_by_id = {f["id"]: f for f in review_data.get("findings", []) if isinstance(f, dict) and f.get("id")}
    header_title = (
        f"# ピアレビュー下書きサマリー — {plan['review_id']}"
        if comment_lang == "ja"
        else f"# Peer PR Review Draft Summary — {plan['review_id']}"
    )
    lines = [
        header_title,
        "",
        f"- **PR Author:** `@{tb.get('pr_author', 'author')}` · **Verdict:** `{verdict.get('status', '')}`",
        f"- **Comment Language:** `{comment_lang}` · **Delivery:** GitHub Pending Draft Review (not auto-published)",
        "",
    ]
    blocking_lines: List[str] = []
    question_lines: List[str] = []
    suggestion_lines: List[str] = []

    for dr in plan.get("draft_reviews", []):
        pr_lbl = f"{dr['repo']}#{dr['number']}"
        for c in dr["payload"].get("comments", []):
            fid = c.get("_finding_id", "")
            f = findings_by_id.get(fid, {})
            sev = str(f.get("severity") or "MEDIUM")
            kind = c.get("_kind", "comment")
            entry = f"- **[{sev}] `{pr_lbl}` `{c['path']}:{c['line']}`**: {c['body']}"
            if kind == "question":
                question_lines.append(entry)
            elif sev in ("BLOCKER", "CRITICAL"):
                blocking_lines.append(entry)
            else:
                suggestion_lines.append(entry)
        for bn in dr.get("_body_notes", []):
            fid = bn.get("_finding_id", "")
            f = findings_by_id.get(fid, {})
            sev = str(f.get("severity") or "MEDIUM")
            kind = bn.get("_kind", "comment")
            entry = f"- **[{sev}] `{pr_lbl}` (review body)**: {bn.get('text', '').lstrip('- ')}"
            if kind == "question":
                question_lines.append(entry)
            elif sev in ("BLOCKER", "CRITICAL"):
                blocking_lines.append(entry)
            else:
                suggestion_lines.append(entry)

    if blocking_lines:
        lines.extend(["## Must-Fix / Blocking", "", *blocking_lines, ""])
    if question_lines:
        lines.extend(["## Questions for Author", "", *question_lines, ""])
    if suggestion_lines:
        lines.extend(["## Suggestions & Notes", "", *suggestion_lines, ""])
    if not (blocking_lines or question_lines or suggestion_lines):
        lines.extend(["No inline review comments staged.", ""])
    return "\n".join(lines)


# The drafts that earlier runs created, so that a retry goes on after them.
POSTED_DRAFTS_FILE = "posted-drafts.json"


def _github_payload(entry: Dict[str, Any]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "comments": [
            {
                "path": c["path"],
                "line": c["line"],
                "side": c.get("side", "RIGHT"),
                "body": c["body"],
            }
            for c in entry["payload"]["comments"]
        ]
    }
    if entry["payload"].get("body"):
        payload["body"] = entry["payload"]["body"]
    if entry["payload"].get("commit_id"):
        payload["commit_id"] = entry["payload"]["commit_id"]
    return payload


def _reviews_endpoint(entry: Dict[str, Any]) -> str:
    return f"/repos/{entry['owner']}/{entry['repo']}/pulls/{entry['number']}/reviews"


def _still_on_github(entry: Dict[str, Any], draft_id: Any) -> bool:
    """False when somebody deleted the draft. Any other failure is raised: a second draft must not be risked."""
    try:
        return bool(rk.gh_api_json(f"{_reviews_endpoint(entry)}/{draft_id}", "{id, state}"))
    except rk.ReviewKitError as exc:
        if re.search(r"\b404\b", str(exc)):
            return False
        raise


def submit_draft_pending_review(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Create a GitHub PENDING (DRAFT) review via gh-axi api.

    Guarantees `event` is NOT present so no comment is published publicly
    until the reviewer manually clicks Submit Review on GitHub.
    """
    payload = _github_payload(entry)
    if "event" in payload:
        raise rk.ReviewKitError("safety invariant violated: pending draft review must not set event")

    try:
        resp = rk.gh_api_json(
            _reviews_endpoint(entry),
            "{id, state, html_url}",
            method="POST",
            input_obj=payload,
        )
    except rk.ReviewKitError as exc:
        msg = str(exc)
        if "422" in msg and "pending review" in msg.lower():
            raise rk.ReviewKitError(
                f"GitHub allows only one PENDING review per user on {entry['owner']}/{entry['repo']}#{entry['number']}. "
                "Submit or delete your existing pending review on GitHub first, then retry `--apply-draft-review` "
                "(your local draft preview JSON has been preserved)."
            ) from exc
        raise
    return resp if isinstance(resp, dict) else {"raw": resp}


def update_rule_metrics(
    review_data: Dict[str, Any],
    decisions_data: Dict[str, Any],
    *,
    feedback_dir: Path,
    rules: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Update Google-Tricorder-style Rule Health Telemetry in `feedback/metrics.json`."""
    thresholds = (rules or {}).get("quality_thresholds", {})
    noisy_rate = float(thresholds.get("noisy_rule_dismiss_rate", 0.35))
    min_samples = int(thresholds.get("noisy_rule_min_samples", 3))

    feedback_dir.mkdir(parents=True, exist_ok=True)
    metrics_path = feedback_dir / "metrics.json"
    if metrics_path.is_file():
        try:
            metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        except Exception:
            metrics = {}
    else:
        metrics = {}

    by_rule: Dict[str, Dict[str, Any]] = dict(metrics.get("by_rule", {}))
    by_category: Dict[str, Dict[str, Any]] = dict(metrics.get("by_category", {}))
    recorded_reviews: List[str] = list(metrics.get("recorded_reviews", []))

    review_id = str(decisions_data.get("review_id") or review_data.get("review_id") or "").strip()
    if review_id and review_id in recorded_reviews:
        return {
            "metrics_path": str(metrics_path),
            "noisy_rules": list(metrics.get("noisy_rules", [])),
            "already_recorded": True,
        }
    if review_id:
        recorded_reviews.append(review_id)
        recorded_reviews = recorded_reviews[-2000:]

    findings_by_id = {f["id"]: f for f in review_data.get("findings", []) if isinstance(f, dict) and f.get("id")}
    decisions_by_id = {
        it["id"]: it["disposition"] for it in decisions_data.get("items") or []
    }

    def bump(store: Dict[str, Dict[str, Any]], key: str, field: str) -> None:
        rec = store.setdefault(key, {"shown": 0, "accepted": 0, "dismissed": 0})
        rec[field] = int(rec.get(field, 0)) + 1

    for fid, f in findings_by_id.items():
        rid = str(f.get("rule_id") or f.get("pass_name") or "UNKNOWN")
        cat = rk.infer_finding_category(f)
        bump(by_rule, rid, "shown")
        bump(by_category, cat, "shown")
        disp = decisions_by_id.get(fid, "none")
        if disp in ("comment", "question", "fix", "followup"):
            bump(by_rule, rid, "accepted")
            bump(by_category, cat, "accepted")
        elif disp == "dismiss":
            bump(by_rule, rid, "dismissed")
            bump(by_category, cat, "dismissed")

    noisy_rules: List[Dict[str, Any]] = []
    for rid, rec in by_rule.items():
        decided = int(rec.get("accepted", 0)) + int(rec.get("dismissed", 0))
        rate = round(int(rec.get("dismissed", 0)) / decided, 3) if decided > 0 else 0.0
        rec["decided"] = decided
        rec["dismiss_rate"] = rate
        if decided >= min_samples and rate >= noisy_rate:
            rec["health_status"] = "noisy"
            noisy_rules.append({"rule_id": rid, "dismiss_rate": rate, "decided": decided})
        elif decided >= 2 and rate >= (noisy_rate * 0.7):
            rec["health_status"] = "watch"
        else:
            rec["health_status"] = "healthy"

    for rec in by_category.values():
        decided = int(rec.get("accepted", 0)) + int(rec.get("dismissed", 0))
        rec["decided"] = decided
        rec["dismiss_rate"] = round(int(rec.get("dismissed", 0)) / decided, 3) if decided > 0 else 0.0

    payload = {
        "schema": "review-kit.rule-metrics.v1",
        "updated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "noisy_threshold": {"dismiss_rate": noisy_rate, "min_samples": min_samples},
        "recorded_reviews": recorded_reviews,
        "noisy_rules": sorted(noisy_rules, key=lambda x: (-x["dismiss_rate"], x["rule_id"])),
        "by_rule": dict(sorted(by_rule.items())),
        "by_category": dict(sorted(by_category.items())),
    }
    rk.atomic_write_text(metrics_path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    return {"metrics_path": str(metrics_path), "noisy_rules": payload["noisy_rules"]}


def load_rule_metrics(feedback_dir: Optional[Path]) -> Dict[str, Any]:
    """Read-only loader for Tricorder `feedback/metrics.json` (returns empty dict if absent)."""
    if not feedback_dir:
        return {}
    mpath = feedback_dir / "metrics.json"
    if not mpath.is_file():
        return {}
    try:
        data = json.loads(mpath.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def summarize_rule_health(
    metrics: Dict[str, Any],
    profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a structured Rule Health Dashboard + concrete tuning hints from `metrics.json`."""
    by_rule = metrics["by_rule"] if isinstance(metrics.get("by_rule"), dict) else {}
    by_category = metrics["by_category"] if isinstance(metrics.get("by_category"), dict) else {}
    custom_rule_ids = {
        str(r.get("id") or "").upper()
        for r in ((profile or {}).get("custom_rules") or [])
        if isinstance(r, dict) and r.get("id")
    }
    rows: List[Dict[str, Any]] = []
    tuning_hints: List[str] = []
    noisy_count = 0
    watch_count = 0
    for rid, rec in sorted(by_rule.items()):
        if not isinstance(rec, dict):
            continue
        shown = int(rec.get("shown") or 0)
        acc = int(rec.get("accepted") or 0)
        dis = int(rec.get("dismissed") or 0)
        decided = int(rec.get("decided") or (acc + dis))
        rate = float(rec.get("dismiss_rate") or (round(dis / decided, 3) if decided > 0 else 0.0))
        precision = round(acc / decided, 3) if decided > 0 else None
        status = str(rec.get("health_status") or "healthy")
        if status == "noisy":
            noisy_count += 1
            origin = "custom_rule in profile.json" if rid.upper() in custom_rule_ids else "built-in / lens rule"
            tuning_hints.append(
                f"{rid} ({int(rate * 100)}% dismiss across {decided} decision(s), {origin}): "
                "narrow file_glob, add exclude_pattern, or lower severity."
            )
        elif status == "watch":
            watch_count += 1
        rows.append(
            {
                "rule_id": rid,
                "shown": shown,
                "accepted": acc,
                "dismissed": dis,
                "decided": decided,
                "dismiss_rate": rate,
                "precision": precision,
                "health_status": status,
                "is_custom_rule": rid.upper() in custom_rule_ids,
            }
        )
    rows.sort(key=lambda r: (0 if r["health_status"] == "noisy" else (1 if r["health_status"] == "watch" else 2), -r["dismiss_rate"], r["rule_id"]))
    return {
        "recorded_reviews": len(metrics.get("recorded_reviews") or []),
        "updated_at": str(metrics.get("updated_at") or ""),
        "noisy_threshold": metrics.get("noisy_threshold") or {},
        "noisy_count": noisy_count,
        "watch_count": watch_count,
        "total_rules": len(rows),
        "rules": rows,
        "by_category": by_category,
        "tuning_hints": tuning_hints,
    }


def _read_posted_drafts(path: Path) -> Dict[str, Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else {}


def execute_plan(
    plan: Dict[str, Any],
    *,
    out_dir: Path,
    feedback_dir: Path,
    apply_draft_review: bool = False,
    apply_local_outputs: bool = True,
    review_data: Optional[Dict[str, Any]] = None,
    decisions_data: Optional[Dict[str, Any]] = None,
    rules: Optional[Dict[str, Any]] = None,
    comment_lang: str = "en",
) -> Dict[str, Any]:
    """Execute safe local artifacts and (only if explicitly enabled) GitHub Pending Draft Reviews."""
    if apply_local_outputs:
        out_dir.mkdir(parents=True, exist_ok=True)
    rows = {(r["id"], r.get("disposition")): r for r in plan["receipt"]}  # a finding can have several decisions

    def done(fid: str, disposition: Optional[str], outcome: str, detail: str) -> None:
        if (fid, disposition) in rows:
            rows[fid, disposition].update(outcome=outcome, detail=detail)

    artifacts: Dict[str, str] = {}

    if apply_local_outputs and plan["fix_items"]:
        p = out_dir / "fix-handoff.md"
        p.write_text(render_fix_handoff_md(plan), encoding="utf-8")
        artifacts["fix_handoff"] = str(p)
        for it in plan["fix_items"]:
            done(it["id"], "fix", "written", str(p))

    if apply_local_outputs and plan["followup_items"]:
        p = out_dir / "followups.md"
        p.write_text(render_followups_md(plan), encoding="utf-8")
        artifacts["followups"] = str(p)
        for it in plan["followup_items"]:
            done(it["id"], "followup", "written", str(p))

    if apply_local_outputs and plan["dismiss_items"]:
        feedback_dir.mkdir(parents=True, exist_ok=True)
        jsonl_path = feedback_dir / "dismissed.jsonl"
        existing_dismiss_keys: Set[Tuple[str, str]] = set()
        if jsonl_path.is_file():
            for raw in jsonl_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if not raw.strip():
                    continue
                try:
                    old = json.loads(raw)
                    existing_dismiss_keys.add((str(old.get("review_id", "")), str(old.get("finding_id", ""))))
                except json.JSONDecodeError:
                    continue
        for rec in plan["dismiss_items"]:
            dkey = (str(rec.get("review_id", "")), str(rec.get("finding_id", "")))
            if dkey not in existing_dismiss_keys:
                rk.append_jsonl_safe(jsonl_path, rec)
                existing_dismiss_keys.add(dkey)
                outcome_str = "recorded"
            else:
                outcome_str = "already-recorded"
            done(rec["finding_id"], "dismiss", outcome_str, str(jsonl_path))
        artifacts["dismissed_jsonl"] = str(jsonl_path)

    draft_results: List[Dict[str, Any]] = []
    draft_failure: Optional[Dict[str, Any]] = None
    posted_path = out_dir / POSTED_DRAFTS_FILE
    posted: Dict[str, Dict[str, Any]] = _read_posted_drafts(posted_path) if apply_draft_review else {}
    for entry in plan["draft_reviews"]:
        pr_label = f"{entry['repo']}#{entry['number']}"
        if draft_failure is not None:
            # Stop at the first failure so the reviewer is never left guessing which PRs got a draft.
            draft_results.append({"pr": pr_label, "status": "not-attempted"})
            continue
        comments = [(c.get("_finding_id", ""), c.get("_kind")) for c in (*entry["payload"]["comments"], *entry.get("_body_notes", []))]
        if apply_draft_review:
            pr_key = f"{entry['owner']}/{pr_label}"
            earlier = posted.get(pr_key) or {}
            digest = hashlib.sha1(json.dumps(_github_payload(entry), sort_keys=True).encode("utf-8")).hexdigest()
            status = "pending-draft-created"
            try:
                if earlier.get("digest") == digest and _still_on_github(entry, earlier.get("id")):
                    res, status = earlier, "already-created"
                else:
                    res = submit_draft_pending_review(entry)
            except rk.ReviewKitError as exc:
                error = f"{exc} The draft of an earlier run: {earlier['html_url']}" if earlier.get("html_url") else str(exc)
                draft_failure = {"failed": pr_label, "error": error}
                draft_results.append({"pr": pr_label, "status": "failed", "error": error})
                continue
            if status == "pending-draft-created" and res.get("id"):
                posted[pr_key] = {"id": res["id"], "html_url": res.get("html_url") or "", "digest": digest}
                out_dir.mkdir(parents=True, exist_ok=True)
                rk.atomic_write_text(posted_path, json.dumps(posted, indent=2) + "\n")
            draft_results.append({"pr": pr_label, "status": status, "response": res})
            for fid, kind in comments:
                done(fid, kind, "github-pending-draft-created", res.get("html_url") or pr_label)
        else:
            # Write preview JSON locally for inspection
            if apply_local_outputs:
                preview_path = out_dir / f"draft-review-{entry['owner']}-{entry['repo']}-{entry['number']}.json"
                preview_path.write_text(
                    json.dumps(entry["payload"], ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
                artifacts[f"draft_preview_{entry['owner']}/{pr_label}"] = str(preview_path)
            draft_results.append(
                {
                    "pr": pr_label,
                    "status": "dry-run-only",
                    "comment_count": len(comments),
                }
            )

    if (
        apply_local_outputs
        and review_data is not None
        and (review_data.get("review_perspective") == "peer" or plan.get("draft_reviews"))
    ):
        ps_path = out_dir / "peer-review-summary.md"
        ps_path.write_text(
            render_peer_review_summary_md(review_data, plan, comment_lang=comment_lang),
            encoding="utf-8",
        )
        artifacts["peer_review_summary"] = str(ps_path)

    noisy_rules: List[Dict[str, Any]] = []
    if apply_local_outputs and review_data is not None and decisions_data is not None:
        mres = update_rule_metrics(
            review_data,
            decisions_data,
            feedback_dir=feedback_dir,
            rules=rules,
        )
        artifacts["rule_metrics"] = mres["metrics_path"]
        noisy_rules = mres["noisy_rules"]

    result: Dict[str, Any] = {
        "review_id": plan["review_id"],
        "overall_action": plan["overall_action"],
        "artifacts": artifacts,
        "draft_reviews": draft_results,
        "noisy_rules": noisy_rules,
        "receipt": list(rows.values()),
    }
    if draft_failure is not None:
        result["draft_apply_error"] = {
            "failed": draft_failure["failed"],
            "error": draft_failure["error"],
            "posted": [d["pr"] for d in draft_results if d["status"] in ("pending-draft-created", "already-created")],
            "not_attempted": [d["pr"] for d in draft_results if d["status"] == "not-attempted"],
        }
    return result


def describe_draft_apply_failure(err: Dict[str, Any]) -> str:
    """Human-readable partial-failure report for `--apply-draft-review` across several PRs."""
    posted = err.get("posted") or []
    not_attempted = err.get("not_attempted") or []
    lines = [f"--apply-draft-review stopped at {err.get('failed')}: {err.get('error')}"]
    lines.append(
        "  already created as PENDING drafts on GitHub (nothing is public yet; submit or delete them there): "
        + (", ".join(posted) if posted else "none")
    )
    lines.append(f"  failed: {err.get('failed')}")
    lines.append("  not attempted: " + (", ".join(not_attempted) if not_attempted else "none"))
    return "\n".join(lines)


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Process Review Cockpit decisions safely (dry-run by default)."
    )
    ap.add_argument("--review", required=True, help="Path to review-kit.board.v1 JSON")
    ap.add_argument("--decisions", required=True, help="Path to review-kit.decisions.v1 JSON")
    ap.add_argument("--out-dir", help="Directory for handoff artifacts (default: next to --decisions)")
    ap.add_argument("--dry-run", action="store_true", help="Do not write local files or call GitHub API")
    ap.add_argument(
        "--apply-draft-review",
        action="store_true",
        help="Submit `comment` / `question` items to GitHub as a PENDING (DRAFT) review (never auto-publishes)",
    )
    ap.add_argument("--comment-lang", choices=["en", "ja", "vi"], default="en", help="Language tag for peer-review-summary.md (default: en)")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--feedback-dir", help="Directory for dismissed.jsonl & metrics.json (default: profile state dir)")
    ap.add_argument("--no-audit-log", action="store_true", help="Skip appending to monthly audit ledger")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    review_path = Path(args.review)
    dec_path = Path(args.decisions)
    review_data = rk.load_json_object(review_path, "review JSON")
    dec_data = read_decisions(rk.load_json_object(dec_path, "decisions JSON"), review_data)
    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        recorded_id=review_data.get("profile_id"),
        pr_refs=review_data.get("prs") or (),
    )

    plan = build_action_plan(
        review_data,
        dec_data,
        default_owner=str(rules.get("owner") or ""),
    )

    if args.dry_run and args.apply_draft_review:
        raise rk.ReviewKitError("cannot combine --dry-run and --apply-draft-review")

    out_dir = Path(args.out_dir) if args.out_dir else dec_path.parent
    feedback_dir = Path(args.feedback_dir) if args.feedback_dir else rk.get_profile_state_dir(rules)
    result = execute_plan(
        plan,
        out_dir=out_dir,
        feedback_dir=feedback_dir,
        apply_draft_review=args.apply_draft_review,
        apply_local_outputs=not args.dry_run,
        review_data=review_data,
        decisions_data=dec_data,
        rules=rules,
        comment_lang=args.comment_lang,
    )
    if not args.dry_run and not args.no_audit_log:
        from core import audit_logger as al

        al.record_action_event(
            review_data,
            dec_data,
            result,
            profile_id=str(rules.get("id") or review_data.get("profile_id") or "default"),
        )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    for row in result["receipt"]:
        if row["outcome"] == "skipped":
            sys.stderr.write(f"warning: {row['id']} ({row['disposition']}) was skipped: {row['detail']}\n")
    if result.get("draft_apply_error"):
        sys.stderr.write(describe_draft_apply_failure(result["draft_apply_error"]) + "\n")
        return 2
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
