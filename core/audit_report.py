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


def build_audit_report(
    events: Sequence[Dict[str, Any]],
    *,
    prev_events: Sequence[Dict[str, Any]] = (),
    window_label: str = "",
    prev_label: str = "",
    profile_id: str = "",
    profile_obj: Optional[Dict[str, Any]] = None,
    redact_titles: bool = False,
) -> Dict[str, Any]:
    """Compile a full `review-kit.audit-report.v1` monthly analytics & improvement report."""
    kpis = _aggregate_core_kpis(events)
    prev_kpis = _aggregate_core_kpis(prev_events) if prev_events else None

    mom_deltas: Dict[str, Optional[float]] = {}
    if prev_kpis and prev_kpis.get("total_reviews", 0) > 0:
        mom_deltas = {
            "total_reviews": _compute_delta(float(kpis["total_reviews"]), float(prev_kpis["total_reviews"])),
            "avg_code_quality_score": _compute_delta(kpis["avg_code_quality_score"], prev_kpis["avg_code_quality_score"]),
            "overall_precision_pct": _compute_delta(kpis["overall_precision_pct"], prev_kpis["overall_precision_pct"]),
            "avg_llm_pack_tokens": _compute_delta(float(kpis["avg_llm_pack_tokens"]), float(prev_kpis["avg_llm_pack_tokens"])),
            "delta_pct": _compute_delta(kpis["delta_pct"], prev_kpis["delta_pct"]),
            "blocker_crit_catches": _compute_delta(float(kpis["blocker_crit_catches"]), float(prev_kpis["blocker_crit_catches"])),
        }

    prepares = [e for e in events if e.get("event_type") == "prepare_completed"]
    verifies = [e for e in events if e.get("event_type") == "review_verified"]
    actions = [e for e in events if e.get("event_type") == "decision_applied"]
    notes_ev = [e for e in events if e.get("event_type") == "manual_feedback"]
    onboards = [e for e in events if e.get("event_type") == "onboard_applied"]

    verdict_counts: Counter = Counter()
    category_counts: Counter = Counter()
    severity_counts: Counter = Counter()
    source_modes: Counter = Counter()
    spec_status_counts: Counter = Counter()
    profiles_seen: Counter = Counter()

    # Firewall & spec telemetry
    judge_runs = 0
    judge_dropped = 0
    hallucinated_paths = 0
    auto_suppressed = 0
    total_suppressed = 0
    mcp_figma_total = 0
    mcp_atl_total = 0
    unavail_specs_total = 0
    investigate_degraded_count = 0

    # Rule-level & hotspot accumulators
    rule_stats: Dict[str, Dict[str, Any]] = {}
    repo_hotspots: Dict[str, Dict[str, int]] = defaultdict(lambda: {"reviews": 0, "high_plus": 0, "total_findings": 0})
    file_hotspots: Dict[str, Dict[str, Any]] = {}
    llm_rule_hits: Counter = Counter()
    sec_cwe_counts: Counter = Counter()
    sec_owasp_counts: Counter = Counter()
    sec_scanner_counts: Counter = Counter()
    sec_total_findings = 0
    sec_sca_vulns = 0
    sec_sarif_filtered = 0
    sec_ai_runs = 0

    def _rule_slot(rid: str) -> Dict[str, Any]:
        return rule_stats.setdefault(
            rid,
            {
                "rule_id": rid,
                "shown": 0,
                "accepted": 0,
                "dismissed": 0,
                "blocker_crit": 0,
                "categories": Counter(),
                "dismiss_reasons": Counter(),
            },
        )

    for e in prepares:
        p = e.get("payload") or {}
        profiles_seen[str(e.get("profile_id") or "default")] += 1
        source_modes[str(p.get("source_mode") or "github_pr")] += 1
        mcp_figma_total += int(p.get("pending_mcp_figma") or 0)
        mcp_atl_total += int(p.get("pending_mcp_atlassian") or 0)
        if p.get("investigate_degraded"):
            investigate_degraded_count += 1

    for e in verifies:
        p = e.get("payload") or {}
        profiles_seen[str(e.get("profile_id") or "default")] += 1
        verdict_counts[str(p.get("verdict_status") or "UNKNOWN")] += 1
        spec_status_counts[str(p.get("biz_accuracy_status") or "NO_SPEC")] += 1
        unavail_specs_total += int(p.get("spec_sources_unavailable") or 0)
        if p.get("judge_used"):
            judge_runs += 1
        sp_ev = p.get("security_posture") or {}
        if isinstance(sp_ev, dict):
            sec_sca_vulns += int(sp_ev.get("sca_vulns_count") or 0)
            sec_sarif_filtered += int(sp_ev.get("sarif_out_of_diff_filtered") or 0)
            if sp_ev.get("ai_sec_lens_ran"):
                sec_ai_runs += 1
        for rname in p.get("repos") or []:
            repo_hotspots[str(rname)]["reviews"] += 1

        for f in p.get("findings") or []:
            if not isinstance(f, dict):
                continue
            rid = str(f.get("rule_id") or "UNKNOWN")
            sev = str(f.get("severity") or "MEDIUM")
            cat = str(f.get("category") or "QUALITY")
            repo = str(f.get("repo") or "")
            fname = str(f.get("file") or "")
            severity_counts[sev] += 1
            category_counts[cat] += 1
            slot = _rule_slot(rid)
            slot["shown"] += 1
            slot["categories"][cat] += 1
            if sev in ("BLOCKER", "CRITICAL"):
                slot["blocker_crit"] += 1
            if cat == "SECURITY":
                sec_total_findings += 1
                if f.get("cwe"):
                    sec_cwe_counts[str(f["cwe"])] += 1
                if f.get("owasp"):
                    sec_owasp_counts[str(f["owasp"])] += 1
                sec_scanner_counts[str(f.get("scanner") or "builtin")] += 1
            if str(f.get("source") or "") not in ("deterministic-probe", "static", "osv-api") and not str(f.get("source") or "").startswith("sarif:"):
                llm_rule_hits[rid] += 1
            if repo:
                repo_hotspots[repo]["total_findings"] += 1
                if sev in ("BLOCKER", "CRITICAL", "HIGH"):
                    repo_hotspots[repo]["high_plus"] += 1
            if fname and not fname.startswith("("):
                fkey = f"{repo}/{fname}" if repo else fname
                fh = file_hotspots.setdefault(
                    fkey,
                    {"repo": repo, "file": fname, "high_plus": 0, "total": 0, "rules": Counter()},
                )
                fh["total"] += 1
                if sev in ("BLOCKER", "CRITICAL", "HIGH"):
                    fh["high_plus"] += 1
                fh["rules"][rid] += 1

        for s in p.get("suppressed") or []:
            if not isinstance(s, dict):
                continue
            total_suppressed += 1
            dr = str(s.get("drop_reason") or "")
            if dr == "disproved_by_judge":
                judge_dropped += 1
            elif dr == "hallucinated_path":
                hallucinated_paths += 1
            elif dr == "dismissed_pattern":
                auto_suppressed += 1

    for e in actions:
        p = e.get("payload") or {}
        for o in p.get("rule_outcomes") or []:
            if not isinstance(o, dict):
                continue
            rid = str(o.get("rule_id") or "UNKNOWN")
            disp = str(o.get("disposition") or "none")
            slot = _rule_slot(rid)
            if o.get("category"):
                slot["categories"][str(o["category"])] += 1
            if disp in ("comment", "question", "fix", "followup"):
                slot["accepted"] += 1
            elif disp == "dismiss":
                slot["dismissed"] += 1
                reason = str(o.get("dismiss_reason") or "").strip()
                if reason:
                    slot["dismiss_reasons"][reason] += 1

    # Custom rules declared on active profile (detect zero-hit custom rules!)
    custom_rule_ids: List[str] = []
    if isinstance(profile_obj, dict):
        for cr in profile_obj.get("custom_rules") or []:
            if isinstance(cr, dict) and cr.get("id"):
                custom_rule_ids.append(str(cr["id"]))
    custom_upper = {x.upper() for x in custom_rule_ids}
    thresholds = (profile_obj or {}).get("quality_thresholds") or {}
    noisy_rate = float(thresholds.get("noisy_rule_dismiss_rate", 0.35))
    min_samples = int(thresholds.get("noisy_rule_min_samples", 3))

    rule_rows: List[Dict[str, Any]] = []
    fired_upper = set()
    for rid, slot in rule_stats.items():
        fired_upper.add(rid.upper())
        acc = int(slot["accepted"])
        dis = int(slot["dismissed"])
        decided = acc + dis
        d_rate = round(dis / decided, 3) if decided > 0 else 0.0
        prec = round(acc * 100.0 / decided, 1) if decided > 0 else None
        if decided >= min_samples and d_rate >= noisy_rate:
            health = "noisy"
        elif decided >= 2 and d_rate >= (noisy_rate * 0.7):
            health = "watch"
        else:
            health = "healthy"
        top_cat = slot["categories"].most_common(1)[0][0] if slot["categories"] else "QUALITY"
        rule_rows.append(
            {
                "rule_id": rid,
                "category": top_cat,
                "shown": int(slot["shown"]),
                "accepted": acc,
                "dismissed": dis,
                "decided": decided,
                "precision_pct": prec,
                "dismiss_rate_pct": round(d_rate * 100.0, 1),
                "blocker_crit_catches": int(slot["blocker_crit"]),
                "health_status": health,
                "is_custom_rule": rid.upper() in custom_upper,
                "top_dismiss_reasons": [r for r, _ in slot["dismiss_reasons"].most_common(2)],
            }
        )

    rule_rows.sort(
        key=lambda r: (
            0 if r["health_status"] == "noisy" else (1 if r["health_status"] == "watch" else 2),
            -r["dismiss_rate_pct"],
            -r["shown"],
            r["rule_id"],
        )
    )
    zero_hit_custom = [cid for cid in custom_rule_ids if cid.upper() not in fired_upper]

    # Hotspots
    repo_rows = [
        {"repo": "repo-redacted" if redact_titles else k, **v}
        for k, v in sorted(repo_hotspots.items(), key=lambda kv: (-kv[1]["high_plus"], -kv[1]["total_findings"], kv[0]))
    ][:10]
    file_rows = [
        {
            "repo": "repo-redacted" if redact_titles else v["repo"],
            "file": v["file"],
            "high_plus": v["high_plus"],
            "total": v["total"],
            "top_rules": [rk_id for rk_id, _ in v["rules"].most_common(3)],
        }
        for _, v in sorted(file_hotspots.items(), key=lambda kv: (-kv[1]["high_plus"], -kv[1]["total"], kv[0]))
    ][:12]

    notes_list = [
        {
            "ts": str(e.get("ts") or ""),
            "profile_id": str(e.get("profile_id") or "default"),
            "review_id": "" if redact_titles else str(e.get("review_id") or ""),
            "kind": str((e.get("payload") or {}).get("kind") or "missed-bug"),
            "repo": "repo-redacted" if redact_titles else str((e.get("payload") or {}).get("repo") or ""),
            "rule_id": str((e.get("payload") or {}).get("rule_id") or ""),
            "text": str((e.get("payload") or {}).get("text") or ""),
        }
        for e in notes_ev
    ]

    # Synthesize concrete Next-Month Improvement Action Plan
    action_plan: List[Dict[str, str]] = []
    noisy_rows = [r for r in rule_rows if r["health_status"] == "noisy"]
    for nr in noisy_rows[:4]:
        reason_hint = f" Top dismiss reason: \"{nr['top_dismiss_reasons'][0]}\"." if nr["top_dismiss_reasons"] else ""
        action_plan.append(
            {
                "priority": "P0",
                "category": "noise-reduction",
                "title": f"Tune or narrow noisy rule `{nr['rule_id']}` ({nr['dismiss_rate_pct']}% dismiss across {nr['decided']} decisions)",
                "detail": f"Narrow `file_glob`, add `exclude_pattern`, lower severity, or add to `disabled_rules`.{reason_hint}",
            }
        )

    missed_bugs = [n for n in notes_list if n["kind"] == "missed-bug"]
    if missed_bugs:
        sample_txt = "; ".join(n["text"][:70] for n in missed_bugs[:2])
        action_plan.append(
            {
                "priority": "P0",
                "category": "recall-gap",
                "title": f"Close {len(missed_bugs)} logged missed-bug blind spot(s) with new deterministic rules or golden eval cases",
                "detail": f"Logged misses: {sample_txt}. Add declarative rule(s) in `profile.json` and regression cases in `evals/`.",
            }
        )

    if verifies:
        no_spec_cnt = int(spec_status_counts.get("NO_SPEC", 0))
        no_spec_pct = round(no_spec_cnt * 100.0 / len(verifies), 1)
        if len(verifies) >= 3 and no_spec_pct >= 50.0:
            action_plan.append(
                {
                    "priority": "P1",
                    "category": "spec-coverage",
                    "title": f"Improve business spec linking ({no_spec_pct}% of reviews ran with `NO_SPEC`)",
                    "detail": "Link ticket keys in PR titles/branches or configure `trackers.atlassian` / `ssot.local_spec_dirs` so `rk-biz` can verify requirements.",
                }
            )
    if unavail_specs_total > 0:
        action_plan.append(
            {
                "priority": "P1",
                "category": "transport-health",
                "title": f"Resolve {unavail_specs_total} unavailable external spec fetch(es)",
                "detail": "Run `rk doctor` to verify `twg`, Figma MCP / `FIGMA_ACCESS_TOKEN`, or `gh-axi` auth tokens.",
            }
        )
    if zero_hit_custom:
        action_plan.append(
            {
                "priority": "P2",
                "category": "rule-hygiene",
                "title": f"Review {len(zero_hit_custom)} zero-hit custom rule(s): {', '.join(zero_hit_custom[:4])}",
                "detail": "Verify regex/glob still matches current codebase paths via `rk profile verify-draft`, or retire obsolete rules.",
            }
        )
    for rid, cnt in llm_rule_hits.most_common(3):
        if cnt >= 4:
            action_plan.append(
                {
                    "priority": "P2",
                    "category": "automation",
                    "title": f"Consider promoting recurring LLM finding `{rid}` ({cnt} hits) to a zero-token deterministic rule",
                    "detail": "Converting repeated LLM findings into a `custom_rules[]` rule saves tokens and runs in `--ci` mode.",
                }
            )
    if not action_plan:
        action_plan.append(
            {
                "priority": "P2",
                "category": "steady-state",
                "title": "Healthy review signal — keep logging decisions (`rk action`) & missed bugs (`rk audit note`)",
                "detail": "No noisy rules or transport regressions detected in this window.",
            }
        )

    brand = dict((profile_obj or {}).get("brand") or {"name": "PR Review Kit", "short": "RK", "ui_lang": "en"})
    return {
        "schema": AUDIT_REPORT_SCHEMA,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "kit_version": RK_VERSION,
        "window": window_label,
        "previous_window": prev_label,
        "profile_filter": profile_id or "all",
        "profiles_seen": dict(profiles_seen),
        "project_brand": brand,
        "event_counts": {
            "total": len(events),
            "prepare": len(prepares),
            "verify": len(verifies),
            "action": len(actions),
            "manual_feedback": len(notes_ev),
            "onboard": len(onboards),
        },
        "kpis": kpis,
        "previous_kpis": prev_kpis,
        "mom_deltas": mom_deltas,
        "distributions": {
            "verdicts": dict(verdict_counts),
            "severities": dict(severity_counts),
            "categories": dict(category_counts),
            "source_modes": dict(source_modes),
            "spec_statuses": dict(spec_status_counts),
        },
        "firewall_and_discovery": {
            "judge_runs": judge_runs,
            "judge_dropped_fps": judge_dropped,
            "hallucinated_paths_blocked": hallucinated_paths,
            "tricorder_auto_suppressed": auto_suppressed,
            "total_suppressed": total_suppressed,
            "mcp_figma_handoffs": mcp_figma_total,
            "mcp_atlassian_handoffs": mcp_atl_total,
            "unavailable_specs": unavail_specs_total,
            "investigate_degraded_runs": investigate_degraded_count,
        },
        "security_summary": {
            "total_security_findings": sec_total_findings,
            "sca_vulns_count": sec_sca_vulns,
            "sarif_out_of_diff_filtered": sec_sarif_filtered,
            "ai_sec_runs": sec_ai_runs,
            "by_cwe": dict(sec_cwe_counts.most_common(15)),
            "by_owasp": dict(sec_owasp_counts.most_common(10)),
            "by_scanner": dict(sec_scanner_counts.most_common(10)),
        },
        "rules": rule_rows,
        "zero_hit_custom_rules": zero_hit_custom,
        "repo_hotspots": repo_rows,
        "file_hotspots": file_rows,
        "notes": notes_list,
        "action_plan": action_plan,
    }


def _fmt_delta(val: Optional[float], suffix: str = "") -> str:
    if val is None:
        return ""
    sign = "+" if val > 0 else ""
    v_str = f"{int(val)}" if float(val).is_integer() else f"{val:.1f}"
    return f" ({sign}{v_str}{suffix} vs prev)"
