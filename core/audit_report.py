#!/usr/bin/env python3
"""Monthly Review Audit Aggregator, CLI (`rk audit`), & Retrospective Report Engine.

Reads append-only monthly ledgers (`$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl`)
and synthesizes actionable monthly reports in 4 formats:
  - Terminal text digest (`--format text`)
  - GitHub-Flavored Markdown retrospective (`--format markdown`)
  - Structured JSON (`--format json`, schema `review-kit.audit-report.v1`)
  - Self-contained interactive HTML Dashboard (`--format html [--open]`, Warm Paper Light / Slate Dark)

Subcommands:
  - `rk audit summary [--month YYYY-MM | --last <N>[d] | --all] [--profile <id>] [--format ...] [--out ...] [--open]`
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
MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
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


def _review_key(e: Dict[str, Any], fallback: str) -> str:
    """Identity of one review round: `review_id` plus the round key when the event carries one."""
    rid = str(e.get("review_id") or "").strip() or fallback
    rkey = str((e.get("payload") or {}).get("round_key") or "")
    return f"{rid}#{rkey}" if rkey else rid


def _latest_per_review(events: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Collapse repeated events of one review round (e.g. verified in two modes) to the latest one."""
    out: Dict[str, Dict[str, Any]] = {}
    for idx, e in enumerate(events):
        key = _review_key(e, f"anon-{idx}")
        prev = out.get(key)
        if prev is None or str(e.get("ts") or "") >= str(prev.get("ts") or ""):
            out[key] = e
    return out


def _aggregate_core_kpis(events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    ver_by_rid = _latest_per_review([e for e in events if e.get("event_type") == "review_verified"])
    prep_by_rid = _latest_per_review([e for e in events if e.get("event_type") == "prepare_completed"])
    prepares = list(prep_by_rid.values())
    verifies = list(ver_by_rid.values())
    actions = [e for e in events if e.get("event_type") == "decision_applied"]

    # One review = one (review_id, round). A review that was only prepared still counts next to verified ones.
    review_ids = set(ver_by_rid) | set(prep_by_rid)
    total_reviews = len(review_ids)
    # Prefer verify events for LOC/scores/delta flag, fall back to prepare when verify wasn't run
    chosen = {rid: (ver_by_rid.get(rid) or prep_by_rid.get(rid) or {}) for rid in review_ids}
    delta_reviews = sum(1 for e in chosen.values() if (e.get("payload") or {}).get("delta_active"))
    delta_pct = round(delta_reviews * 100.0 / total_reviews, 1) if total_reviews else 0.0

    total_prod_loc = 0
    total_gen_loc = 0
    noise_pcts: List[float] = []
    est_mins: List[float] = []
    for rid in review_ids:
        src = chosen[rid].get("payload") or {}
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

    prepares = list(_latest_per_review([e for e in events if e.get("event_type") == "prepare_completed"]).values())
    verifies = list(_latest_per_review([e for e in events if e.get("event_type") == "review_verified"]).values())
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


def format_audit_text(report: Dict[str, Any]) -> str:
    k = report["kpis"]
    d = report.get("mom_deltas") or {}
    fw = report["firewall_and_discovery"]
    prec_str = f"{k['overall_precision_pct']}%" if k["overall_precision_pct"] is not None else "N/A"
    cq_val = k["avg_code_quality_score"] if k["avg_code_quality_score"] is not None else "—"
    biz_val = k["avg_biz_accuracy_score"] if k["avg_biz_accuracy_score"] is not None else "—"
    lines: List[str] = [
        f"Review Kit Monthly Audit — window={report['window']} | profile={report['profile_filter']} | events={report['event_counts']['total']}",
        "=" * 78,
        f"  Reviews:       {k['total_reviews']}{_fmt_delta(d.get('total_reviews'))} "
        f"(Round-2+ Delta: {k['delta_reviews']} / {k['delta_pct']}%) | Draft PRs: {k['draft_reviews_submitted']}",
        f"  Scope & Speed: {k['total_prod_loc']:,} prod LOC | {k['avg_noise_stripped_pct']}% noise stripped | "
        f"avg pack ~{k['avg_llm_pack_tokens']:,} tok{_fmt_delta(d.get('avg_llm_pack_tokens'))} | avg Stage-0 {k['avg_stage0_ms']}ms",
        f"  Quality:       Code Quality {cq_val}/100 ({k['avg_code_quality_grade']}) | "
        f"Biz Accuracy {biz_val}/100 ({k['avg_biz_accuracy_grade']}) | "
        f"BLOCKER+CRIT catches: {k['blocker_crit_catches']}",
        f"  Rule Signal:   accepted={k['decisions_accepted']} dismissed={k['decisions_dismissed']} "
        f"precision={prec_str}{_fmt_delta(d.get('overall_precision_pct'), '%')} | "
        f"Judge dropped {fw['judge_dropped_fps']} FPs | Hallucinations blocked {fw['hallucinated_paths_blocked']}",
    ]
    sec_s = report.get("security_summary") or {}
    if sec_s.get("total_security_findings") or sec_s.get("ai_sec_runs") or sec_s.get("sarif_out_of_diff_filtered"):
        top_cwes = ", ".join(f"{ck}×{cv}" for ck, cv in list((sec_s.get("by_cwe") or {}).items())[:5]) or "none"
        lines.append(
            f"  Security:      {sec_s.get('total_security_findings', 0)} SECURITY findings "
            f"(SCA={sec_s.get('sca_vulns_count', 0)}, rk-sec runs={sec_s.get('ai_sec_runs', 0)}, "
            f"SARIF diff-filtered={sec_s.get('sarif_out_of_diff_filtered', 0)}) | Top CWEs: {top_cwes}"
        )
    if report["rules"]:
        lines.append("\nTop Rules (Noisy first, then volume):")
        lines.append(f"  {'STATUS':8s} {'RULE_ID':28s} {'SHOWN':>5s} {'ACC':>4s} {'DIS':>4s} {'DISMISS%':>8s} {'B/C':>4s}")
        for r in report["rules"][:12]:
            lines.append(
                f"  {r['health_status'].upper():8s} {r['rule_id'][:28]:28s} "
                f"{r['shown']:5d} {r['accepted']:4d} {r['dismissed']:4d} "
                f"{r['dismiss_rate_pct']:7.1f}% {r['blocker_crit_catches']:4d}"
            )
    if report["zero_hit_custom_rules"]:
        lines.append(f"\nZero-Hit Custom Rules: {', '.join(report['zero_hit_custom_rules'])}")
    if report["notes"]:
        lines.append(f"\nLogged Notes / Missed Bugs ({len(report['notes'])}):")
        for n in report["notes"][:8]:
            tag = f" [{n['repo']}]" if n["repo"] else ""
            lines.append(f"  - ({n['kind']}){tag} {n['text']}")
    lines.append("\nNext-Month Action Plan:")
    for ap in report["action_plan"]:
        lines.append(f"  [{ap['priority']}] {ap['title']}")
        lines.append(f"       {ap['detail']}")
    return "\n".join(lines) + "\n"


def format_audit_markdown(report: Dict[str, Any]) -> str:
    k = report["kpis"]
    d = report.get("mom_deltas") or {}
    fw = report["firewall_and_discovery"]
    dist = report["distributions"]
    prec_str = f"{k['overall_precision_pct']}%" if k["overall_precision_pct"] is not None else "N/A"
    cq_val = k["avg_code_quality_score"] if k["avg_code_quality_score"] is not None else "—"
    biz_val = k["avg_biz_accuracy_score"] if k["avg_biz_accuracy_score"] is not None else "—"
    res_pct = f"{k['delta_resolution_rate_pct']}%" if k["delta_resolution_rate_pct"] is not None else "—"
    lines: List[str] = [
        f"# Review Kit Monthly Audit Report — `{report['window']}`",
        "",
        f"- **Profile Scope:** `{report['profile_filter']}` · **Events Processed:** `{report['event_counts']['total']}` · **Generated:** `{report['generated_at']}`",
        "",
        "## 1. Executive KPIs & Trends",
        "",
        "| Metric | Value | Notes / MoM Delta |",
        "|---|---|---|",
        f"| Total Reviews | **{k['total_reviews']}** | Round-2+ Delta: {k['delta_reviews']} ({k['delta_pct']}%){_fmt_delta(d.get('total_reviews'))} |",
        f"| Production LOC Reviewed | **{k['total_prod_loc']:,}** | Avg noise stripped: {k['avg_noise_stripped_pct']}% · Avg est: {k['avg_est_review_minutes']} min |",
        f"| Token & Stage-0 Efficiency | **~{k['avg_llm_pack_tokens']:,} tok** | Avg Stage-0 latency: `{k['avg_stage0_ms']} ms`{_fmt_delta(d.get('avg_llm_pack_tokens'), ' tok')} |",
        f"| Avg Code Quality / Biz Accuracy | **{cq_val}/100 (`{k['avg_code_quality_grade']}`)** | Biz Accuracy: **{biz_val}/100 (`{k['avg_biz_accuracy_grade']}`)** |",
        f"| High-Severity Catches | **{k['blocker_crit_catches']} BLOCKER+CRITICAL** | Round-2+ resolved: {k['delta_resolved_findings']} ({res_pct}) |",
        f"| Reviewer Decision Precision | **{prec_str}** | Accepted: {k['decisions_accepted']} · Dismissed: {k['decisions_dismissed']} · Draft PRs: {k['draft_reviews_submitted']} |",
        "",
        "## 2. Rule Precision & Signal-to-Noise Leaderboard",
        "",
    ]
    if not report["rules"]:
        lines.append("_No rule findings recorded in this window yet._")
    else:
        lines.append("| Status | Rule ID | Category | Shown | Accepted | Dismissed | Dismiss % | BLOCKER/CRIT | Top Dismiss Reason |")
        lines.append("|---|---|---|---:|---:|---:|---:|---:|---|")
        for r in report["rules"][:25]:
            reason = (r["top_dismiss_reasons"][0] if r["top_dismiss_reasons"] else "—").replace("|", "\\|")
            lines.append(
                f"| `{r['health_status'].upper()}` | `{r['rule_id']}` | `{r['category']}` | {r['shown']} | "
                f"{r['accepted']} | {r['dismissed']} | {r['dismiss_rate_pct']}% | {r['blocker_crit_catches']} | {reason} |"
            )
    if report["zero_hit_custom_rules"]:
        lines.extend(["", f"- **Zero-Hit Profile Custom Rules:** {', '.join(f'`{x}`' for x in report['zero_hit_custom_rules'])}"])

    lines.extend(
        [
            "",
            "## 3. AI Firewall & Spec Discovery Health",
            "",
            f"- **Judge Runs:** {fw['judge_runs']} · **FPs Dropped by Judge:** {fw['judge_dropped_fps']} · **Hallucinated Paths Blocked:** {fw['hallucinated_paths_blocked']} · **Tricorder Auto-Suppressed:** {fw['tricorder_auto_suppressed']}",
            f"- **Spec Coverage Statuses:** `{json.dumps(dist.get('spec_statuses') or {})}` · **Unavailable Specs:** {fw['unavailable_specs']} · **MCP Handoffs:** Figma={fw['mcp_figma_handoffs']}, Atlassian={fw['mcp_atlassian_handoffs']}",
            f"- **Verdicts:** `{json.dumps(dist.get('verdicts') or {})}`",
        ]
    )
    sec_s = report.get("security_summary") or {}
    if sec_s.get("total_security_findings") or sec_s.get("ai_sec_runs") or sec_s.get("sarif_out_of_diff_filtered"):
        lines.extend(
            [
                f"- **Security Posture:** {sec_s.get('total_security_findings', 0)} security finding(s) · SCA CVEs: {sec_s.get('sca_vulns_count', 0)} · `rk-sec` runs: {sec_s.get('ai_sec_runs', 0)} · SARIF out-of-diff filtered: {sec_s.get('sarif_out_of_diff_filtered', 0)}",
                f"- **Top CWEs:** `{json.dumps(sec_s.get('by_cwe') or {})}` · **Scanners:** `{json.dumps(sec_s.get('by_scanner') or {})}`",
            ]
        )

    if report["repo_hotspots"] or report["file_hotspots"]:
        lines.extend(["", "## 4. Risk Hotspots", ""])
        if report["repo_hotspots"]:
            lines.append("| Repo | Reviews | HIGH+ Findings | Total Findings |")
            lines.append("|---|---:|---:|---:|")
            for rh in report["repo_hotspots"][:6]:
                lines.append(f"| `{rh['repo']}` | {rh['reviews']} | **{rh['high_plus']}** | {rh['total_findings']} |")
        if report["file_hotspots"]:
            lines.extend(["", "**Top Files with Recurring Findings:**"])
            for fh in report["file_hotspots"][:6]:
                rlist = ", ".join(f"`{x}`" for x in fh["top_rules"])
                lines.append(f"- `{fh['repo']}/{fh['file']}` — **{fh['high_plus']} HIGH+** ({fh['total']} total; {rlist})")

    if report["notes"]:
        lines.extend(["", f"## 5. Logged Missed Bugs & Improvement Notes ({len(report['notes'])})", ""])
        for n in report["notes"]:
            meta = " · ".join(x for x in (n["repo"], n["rule_id"], n["ts"][:10]) if x)
            lines.append(f"- **`{n['kind']}`** ({meta}): {n['text']}")

    lines.extend(["", "## 6. Next-Month Improvement Action Plan", ""])
    for ap in report["action_plan"]:
        lines.append(f"- [ ] **[{ap['priority']} · {ap['category']}]** {ap['title']} — {ap['detail']}")
    lines.append("")
    return "\n".join(lines)


def render_audit_html(report: Dict[str, Any], *, assets_dir: Optional[Path] = None) -> Tuple[str, str]:
    """Embed `review-kit.audit-report.v1` JSON safely into `assets/audit-template.html`."""
    adir = assets_dir or (rk.KIT_ROOT / "assets")
    tpl_path = adir / "audit-template.html"
    if not tpl_path.is_file():
        raise rk.ReviewKitError(f"audit dashboard template not found: {tpl_path}")
    tpl = tpl_path.read_text(encoding="utf-8")
    slot = "<!-- REVIEW_KIT_AUDIT_DATA_SLOT -->"
    if slot not in tpl:
        raise rk.ReviewKitError(f"audit template missing data slot: {tpl_path}")
    # Include pre-rendered markdown for one-click Copy Retro MD button
    embed = dict(report)
    embed["_markdown_retro"] = format_audit_markdown(report)
    html = tpl.replace(slot, rk.safe_json_for_html_script(embed), 1)
    win = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(report.get("window") or "monthly")).strip("-")
    return html, f"review-audit-{win}.html"


def _handle_status(args: argparse.Namespace) -> int:
    adir = al.get_audit_dir(Path(args.audit_dir) if args.audit_dir else None)
    months = list_audit_months(adir)
    rows: List[Dict[str, Any]] = []
    total_events = 0
    total_bytes = 0
    latest_ts = ""
    for m, p in months:
        evs = _read_jsonl_events([p], profile_id=args.profile)
        sz = p.stat().st_size if p.is_file() else 0
        total_events += len(evs)
        total_bytes += sz
        m_latest = max((str(e.get("ts") or "") for e in evs), default="")
        if m_latest > latest_ts:
            latest_ts = m_latest
        rows.append({"month": m, "file": str(p), "events": len(evs), "bytes": sz, "latest_ts": m_latest})
    summary = {
        "audit_dir": str(adir),
        "logging_enabled": al.is_audit_enabled(),
        "months_recorded": len(rows),
        "total_events": total_events,
        "total_bytes": total_bytes,
        "latest_ts": latest_ts,
        "months": rows,
    }
    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    print(
        f"Review Kit Audit Ledger — dir={summary['audit_dir']} "
        f"(enabled={summary['logging_enabled']}, months={summary['months_recorded']}, events={summary['total_events']})"
    )
    if not rows:
        print("  (no audit events recorded yet — run `rk prepare`, `rk verify`, `rk action`, or `rk audit note`)")
        return 0
    for r in rows:
        print(f"  {r['month']}  events={r['events']:4d}  size={r['bytes']:6d} B  latest={r['latest_ts'] or '—'}")
    return 0


def _handle_note(args: argparse.Namespace) -> int:
    adir = al.get_audit_dir(Path(args.audit_dir) if args.audit_dir else None)
    dest = al.record_manual_note(
        kind=args.kind,
        text=args.text,
        profile_id=args.profile or "default",
        repo=args.repo or "",
        rule_id=args.rule or "",
        review_id=args.review_id or "",
        audit_dir=adir,
    )
    print(f"audit note recorded ({args.kind}): {dest}")
    return 0


def _handle_summary(args: argparse.Namespace) -> int:
    adir = al.get_audit_dir(Path(args.audit_dir) if args.audit_dir else None)
    events, prev_events, win_label, prev_label = load_window_events(
        adir,
        month=args.month,
        last_days=args.last,
        all_time=args.all,
        profile_id=args.profile,
    )
    prof_obj: Optional[Dict[str, Any]] = None
    if args.profile:
        try:
            prof_obj = rk.load_rules(profile=args.profile)
        except rk.ReviewKitError:
            prof_obj = None

    report = build_audit_report(
        events,
        prev_events=prev_events,
        window_label=win_label,
        prev_label=prev_label,
        profile_id=args.profile or "",
        profile_obj=prof_obj,
        redact_titles=args.redact_titles,
    )

    fmt = args.format
    if fmt == "json":
        out_text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    elif fmt == "markdown":
        out_text = format_audit_markdown(report)
    elif fmt == "html":
        out_text, default_name = render_audit_html(report)
        out_path = Path(args.out).expanduser() if args.out else (pl.get_state_dir() / "boards" / default_name)
        rk.atomic_write_text(out_path, out_text)
        print(f"audit dashboard (html): {out_path}")
        if args.open or args.reopen:
            lav = rb.open_in_lavish(out_path, reopen=args.reopen)
            if lav:
                print(lav)
        return 0
    else:
        out_text = format_audit_text(report)

    if args.out:
        out_path = Path(args.out).expanduser()
        rk.atomic_write_text(out_path, out_text)
        print(f"audit report ({fmt}): {out_path}")
    else:
        print(out_text, end="" if out_text.endswith("\n") else "\n")
    return 0


def _days_arg(raw: str) -> int:
    m = re.fullmatch(r"\s*(\d+)\s*d?\s*", str(raw), re.IGNORECASE)
    if not m or int(m.group(1)) < 1:
        raise argparse.ArgumentTypeError(f"invalid window {raw!r} (expected a positive number of days, e.g. 30 or 30d)")
    return int(m.group(1))


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="rk audit",
        description="Monthly Review Audit Ledger & Continuous-Improvement Reports.",
    )
    sub = ap.add_subparsers(dest="audit_cmd")

    def _add_summary_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--month", help="Target calendar month YYYY-MM (default: latest recorded month)")
        sp.add_argument("--last", type=_days_arg, help="Rolling window in days (e.g. --last 30 or --last 30d)")
        sp.add_argument("--all", action="store_true", help="Aggregate across all recorded months")
        sp.add_argument("--profile", help="Filter by profile ID (also enables zero-hit custom rule audit)")
        sp.add_argument("--format", choices=["text", "markdown", "json", "html"], default="text")
        sp.add_argument("--out", help="Destination output path")
        sp.add_argument("--open", action="store_true", help="Open HTML dashboard via lavish-axi / browser")
        sp.add_argument("--reopen", action="store_true", help="Reopen HTML dashboard in lavish-axi")
        sp.add_argument("--redact-titles", action="store_true", help="Redact PR titles and repo names for sharing")
        sp.add_argument("--audit-dir", help="Override audit ledger directory")

    sp_sum = sub.add_parser("summary", help="Generate monthly audit summary (text, markdown, json, or html)")
    _add_summary_args(sp_sum)

    sp_exp = sub.add_parser("export", help="Export monthly audit report (alias of summary)")
    _add_summary_args(sp_exp)

    sp_note = sub.add_parser("note", help="Log a missed bug (False Negative), noisy rule, or improvement idea")
    sp_note.add_argument("--kind", required=True, choices=list(al.VALID_NOTE_KINDS))
    sp_note.add_argument("--text", required=True, help="Concise description of the missed bug or improvement idea")
    sp_note.add_argument("--profile", default="default", help="Profile ID (default: default)")
    sp_note.add_argument("--repo", default="", help="Optional repository name")
    sp_note.add_argument("--rule", default="", help="Optional related rule ID")
    sp_note.add_argument("--review-id", default="", help="Optional review ID")
    sp_note.add_argument("--audit-dir", help="Override audit ledger directory")

    sp_st = sub.add_parser("status", help="Inspect recorded audit ledger months and event counts")
    sp_st.add_argument("--profile", help="Filter event counts by profile ID")
    sp_st.add_argument("--json", action="store_true", help="Print JSON status")
    sp_st.add_argument("--audit-dir", help="Override audit ledger directory")

    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw = list(argv or ())
    if not raw or raw[0] in ("-h", "--help"):
        parse_args(["--help"])
        return 0
    args = parse_args(raw)
    if args.audit_cmd in ("summary", "export"):
        return _handle_summary(args)
    if args.audit_cmd == "note":
        return _handle_note(args)
    if args.audit_cmd == "status":
        return _handle_status(args)
    parse_args(["--help"])
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
