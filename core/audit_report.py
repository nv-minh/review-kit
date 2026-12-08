#!/usr/bin/env python3
"""Monthly Review Audit Aggregator, CLI (`rk audit`), & Retrospective Report Engine.

Reads append-only monthly ledgers (`$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl`)
and synthesizes actionable monthly reports in 4 formats:
  - Terminal text digest (`--format text`)
  - GitHub-Flavored Markdown retrospective (`--format markdown`)
  - Structured JSON (`--format json`, schema `review-kit.audit-report.v1`)
  - Self-contained interactive HTML Dashboard (`--format html [--open]`, Warm Paper Light / Slate Dark)

Subcommands:
  - `rk audit summary [--month YYYY-MM | --last <N>d | --all] [--profile <id>] [--format ...] [--out ...] [--open]`
  - `rk audit note --kind missed-bug|noisy-rule|new-rule-idea|ux-friction --text "..." [--profile <id>] [--repo <r>] [--rule <id>]`
  - `rk audit status [--profile <id>] [--json]`
  - `rk audit export ...` (convenience alias for `summary`)

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import __version__ as RK_VERSION
from core import audit_logger as al
from core import profile_loader as pl
from core import render_board as rb
from core import rk_common as rk

AUDIT_REPORT_SCHEMA = "review-kit.audit-report.v1"
MONTH_RE = re.compile(r"^\d{4}-\d{2}$")
EVENT_FILE_RE = re.compile(r"^events-(\d{4}-\d{2})\.jsonl$")


def _prev_month_str(month: str) -> str:
    y, m = int(month[:4]), int(month[5:7])
    if m == 1:
        return f"{y - 1:04d}-12"
    return f"{y:04d}-{m - 1:02d}"


def _parse_iso_dt(ts: str) -> Optional[dt.datetime]:
    s = str(ts or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed
    except ValueError:
        return None


def list_audit_months(audit_dir: Path) -> List[Tuple[str, Path]]:
    if not audit_dir.is_dir():
        return []
    found: List[Tuple[str, Path]] = []
    for child in sorted(audit_dir.iterdir()):
        if not child.is_file():
            continue
        m = EVENT_FILE_RE.match(child.name)
        if m:
            found.append((m.group(1), child))
    return found


def _read_jsonl_events(paths: Sequence[Path], *, profile_id: Optional[str] = None) -> List[Dict[str, Any]]:
    by_id: Dict[str, Dict[str, Any]] = {}
    order: List[str] = []
    pid_filter = str(profile_id or "").strip().lower()
    for p in paths:
        if not p.is_file():
            continue
        for raw in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(rec, dict) or not rec.get("event_type"):
                continue
            if pid_filter and str(rec.get("profile_id") or "").strip().lower() != pid_filter:
                continue
            eid = str(rec.get("event_id") or f"{rec.get('ts', '')}-{len(order)}")
            if eid not in by_id:
                order.append(eid)
            by_id[eid] = rec
    return [by_id[k] for k in order]


def load_window_events(
    audit_dir: Path,
    *,
    month: Optional[str] = None,
    last_days: Optional[int] = None,
    all_time: bool = False,
    profile_id: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str, str]:
    """Return `(events, prev_events, window_label, prev_label)`."""
    months = list_audit_months(audit_dir)
    by_month = dict(months)

    if all_time:
        return _read_jsonl_events([p for _, p in months], profile_id=profile_id), [], "all-time", ""

    if last_days is not None:
        days = max(1, int(last_days))
        now = dt.datetime.now(dt.timezone.utc)
        cutoff = now - dt.timedelta(days=days)
        prev_cutoff = now - dt.timedelta(days=days * 2)
        all_ev = _read_jsonl_events([p for _, p in months], profile_id=profile_id)
        cur_ev: List[Dict[str, Any]] = []
        prev_ev: List[Dict[str, Any]] = []
        for ev in all_ev:
            ets = _parse_iso_dt(str(ev.get("ts") or ""))
            if ets is None:
                continue
            if ets >= cutoff:
                cur_ev.append(ev)
            elif ets >= prev_cutoff:
                prev_ev.append(ev)
        return cur_ev, prev_ev, f"last-{days}d", f"prior-{days}d"

    target_month = month
    if not target_month:
        target_month = months[-1][0] if months else dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")
    if not MONTH_RE.match(target_month):
        raise rk.ReviewKitError(f"invalid --month format {target_month!r} (expected YYYY-MM)")
    prev_m = _prev_month_str(target_month)
    cur_ev = _read_jsonl_events([by_month[target_month]] if target_month in by_month else [], profile_id=profile_id)
    prev_ev = _read_jsonl_events([by_month[prev_m]] if prev_m in by_month else [], profile_id=profile_id)
    return cur_ev, prev_ev, target_month, prev_m


def _grade_from_avg(score: Optional[float]) -> str:
    if score is None:
        return "N/A"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def _aggregate_core_kpis(events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    prepares = [e for e in events if e.get("event_type") == "prepare_completed"]
    verifies = [e for e in events if e.get("event_type") == "review_verified"]
    actions = [e for e in events if e.get("event_type") == "decision_applied"]

    # Deduplicate review count by review_id across prepare/verify
    review_ids = {
        str(e.get("review_id") or f"anon-{idx}")
        for idx, e in enumerate(verifies or prepares)
    }
    total_reviews = len(review_ids)
    delta_reviews = sum(1 for e in (verifies or prepares) if (e.get("payload") or {}).get("delta_active"))
    delta_pct = round(delta_reviews * 100.0 / total_reviews, 1) if total_reviews else 0.0

    # Prefer verify events for LOC/scores, fall back to prepare when verify wasn't run
    ver_by_rid = {str(e.get("review_id") or ""): e for e in verifies}
    prep_by_rid = {str(e.get("review_id") or ""): e for e in prepares}

    total_prod_loc = 0
    total_gen_loc = 0
    noise_pcts: List[float] = []
    est_mins: List[float] = []
    for rid in review_ids:
        src = (ver_by_rid.get(rid) or prep_by_rid.get(rid) or {}).get("payload") or {}
        total_prod_loc += int(src.get("prod_loc") or 0)
        total_gen_loc += int(src.get("generated_loc") or 0)
        if src.get("noise_stripped_pct") is not None:
            noise_pcts.append(float(src.get("noise_stripped_pct") or 0.0))
        if src.get("est_review_minutes") is not None:
            est_mins.append(float(src.get("est_review_minutes") or 0.0))

    pack_tokens = [
        int((e.get("payload") or {}).get("llm_pack_est_tokens") or 0)
        for e in prepares
        if int((e.get("payload") or {}).get("llm_pack_est_tokens") or 0) > 0
    ]
    stage0_ms = [
        int(((e.get("payload") or {}).get("timings_ms") or {}).get("total") or 0)
        for e in prepares
        if int(((e.get("payload") or {}).get("timings_ms") or {}).get("total") or 0) > 0
    ]
    cq_scores = [
        float((e.get("payload") or {}).get("code_quality_score"))
        for e in verifies
        if (e.get("payload") or {}).get("code_quality_score") is not None
    ]
    biz_scores = [
        float((e.get("payload") or {}).get("biz_accuracy_score"))
        for e in verifies
        if (e.get("payload") or {}).get("biz_accuracy_score") is not None
    ]

    blocker_crit_catches = 0
    resolved_total = 0
    prior_total = 0
    for e in verifies:
        p = e.get("payload") or {}
        sevs = p.get("severity_counts") or {}
        blocker_crit_catches += int(sevs.get("BLOCKER") or 0) + int(sevs.get("CRITICAL") or 0)
        ds = p.get("delta_summary")
        if isinstance(ds, dict):
            resolved_total += int(ds.get("resolved_count") or 0)
            prior_total += int(ds.get("prior_total") or 0)

    total_accepted = 0
    total_dismissed = 0
    draft_submitted = 0
    for e in actions:
        p = e.get("payload") or {}
        c = p.get("counts_by_disposition") or {}
        total_accepted += int(c.get("comment") or 0) + int(c.get("question") or 0) + int(c.get("fix") or 0) + int(c.get("followup") or 0)
        total_dismissed += int(c.get("dismiss") or 0)
        if p.get("draft_review_submitted"):
            draft_submitted += 1
    decided_total = total_accepted + total_dismissed
    overall_precision = round(total_accepted * 100.0 / decided_total, 1) if decided_total else None

    avg_cq = round(sum(cq_scores) / len(cq_scores), 1) if cq_scores else None
    avg_biz = round(sum(biz_scores) / len(biz_scores), 1) if biz_scores else None

    return {
        "total_reviews": total_reviews,
        "prepare_runs": len(prepares),
        "verify_runs": len(verifies),
        "action_runs": len(actions),
        "delta_reviews": delta_reviews,
        "delta_pct": delta_pct,
        "total_prod_loc": total_prod_loc,
        "total_generated_loc": total_gen_loc,
        "avg_noise_stripped_pct": round(sum(noise_pcts) / len(noise_pcts), 1) if noise_pcts else 0.0,
        "avg_est_review_minutes": round(sum(est_mins) / len(est_mins), 1) if est_mins else 0.0,
        "avg_llm_pack_tokens": int(round(sum(pack_tokens) / len(pack_tokens))) if pack_tokens else 0,
        "avg_stage0_ms": int(round(sum(stage0_ms) / len(stage0_ms))) if stage0_ms else 0,
        "avg_code_quality_score": avg_cq,
        "avg_code_quality_grade": _grade_from_avg(avg_cq),
        "avg_biz_accuracy_score": avg_biz,
        "avg_biz_accuracy_grade": _grade_from_avg(avg_biz),
        "blocker_crit_catches": blocker_crit_catches,
        "delta_resolved_findings": resolved_total,
        "delta_resolution_rate_pct": round(resolved_total * 100.0 / prior_total, 1) if prior_total else None,
        "decisions_accepted": total_accepted,
        "decisions_dismissed": total_dismissed,
        "overall_precision_pct": overall_precision,
        "draft_reviews_submitted": draft_submitted,
    }


def _compute_delta(cur: Optional[float], prev: Optional[float]) -> Optional[float]:
    if cur is None or prev is None:
        return None
    return round(cur - prev, 1)
