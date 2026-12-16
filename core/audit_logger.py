#!/usr/bin/env python3
"""Privacy-Safe, Append-Only Monthly Audit Ledger for Review Kit (`review-kit.audit-event.v1`).

Persists compact structured lifecycle telemetry under `$REVIEW_KIT_STATE_DIR/audit/events-YYYY-MM.jsonl`
(isolated from `runs/`, so `rk clean` never removes monthly audit history):
  - `prepare_completed` (from `rk prepare`)
  - `review_verified`   (from `rk verify` / `rk prepare --ci`)
  - `decision_applied`  (from `rk action`, never on `--dry-run`)
  - `onboard_applied`   (from `rk profile apply-draft --apply`)
  - `manual_feedback`   (from `rk audit note` — captures False Negatives & blind spots)

Privacy & safety invariants:
  - Strictly local-only; zero network calls.
  - NEVER writes source code diffs, file snippets, or raw credentials.
  - Scrubs high-confidence secret patterns from free-text reasons/notes.
  - Non-fatal by default: audit write issues warn to stderr without breaking a review.
  - Disable anytime via `REVIEW_KIT_AUDIT_LOG=0` or `--no-audit-log`.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from core import profile_loader as pl
from core import rk_common as rk

AUDIT_EVENT_SCHEMA = "review-kit.audit-event.v1"
VALID_EVENT_TYPES = {
    "prepare_completed",
    "review_verified",
    "decision_applied",
    "onboard_applied",
    "manual_feedback",
}
VALID_NOTE_KINDS = ("missed-bug", "noisy-rule", "new-rule-idea", "ux-friction")

_REDACT_PATTERNS = (
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{12,}\b"),
    re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{16,}\b", re.IGNORECASE),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
)


def is_audit_enabled() -> bool:
    """Return True unless `REVIEW_KIT_AUDIT_LOG` explicitly disables local audit logging."""
    raw = str(os.environ.get("REVIEW_KIT_AUDIT_LOG", "1")).strip().lower()
    return raw not in ("0", "false", "off", "no")


def get_audit_dir(override: Optional[Path] = None) -> Path:
    if override is not None:
        return override.expanduser()
    env_dir = str(os.environ.get("REVIEW_KIT_AUDIT_DIR", "")).strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return pl.get_state_dir() / "audit"


def redact_sensitive_text(text: Any, *, max_len: int = 200) -> str:
    """Sanitize free-text strings before persisting to monthly JSONL logs."""
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    for rx in _REDACT_PATTERNS:
        s = rx.sub("[REDACTED]", s)
    if len(s) > max_len:
        s = s[: max_len - 1].rstrip() + "…"
    return s


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _month_from_iso(ts: str) -> str:
    m = re.match(r"^(\d{4}-\d{2})", str(ts or ""))
    if m:
        return m.group(1)
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")


def _compute_event_id(event_type: str, profile_id: str, review_id: str, stage_key: str, round_key: str = "") -> str:
    raw = f"{event_type}|{profile_id}|{review_id}|{stage_key}".encode("utf-8")
    if round_key:
        # Appended (not interleaved) so ids of events without a round key stay unchanged.
        raw += f"|{round_key}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def compute_round_key(prs: Sequence[Dict[str, Any]], previous_review_id: str = "") -> str:
    """Short, stable id for one review round: the PR head SHAs under review plus the previous round id.

    `review_id` alone (`<repo>-<n>`) repeats across rounds of one PR, so without this a Round 2
    event would overwrite Round 1 in the ledger.
    """
    parts = sorted(
        f"{p.get('id') or p.get('repo') or ''}@{p.get('sha') or p.get('head_sha') or ''}"
        for p in prs
        if isinstance(p, dict) and (p.get("sha") or p.get("head_sha"))
    )
    prev = str(previous_review_id or "").strip()
    if not parts and not prev:
        return ""
    return hashlib.sha256(("|".join(parts) + "#" + prev).encode("utf-8")).hexdigest()[:12]


def record_audit_event(
    event_type: str,
    *,
    profile_id: str,
    review_id: str,
    payload: Dict[str, Any],
    audit_dir: Optional[Path] = None,
    ts: Optional[str] = None,
    stage_key: str = "",
    strict: bool = False,
) -> Optional[Path]:
    """Append one structured `review-kit.audit-event.v1` record to `events-YYYY-MM.jsonl`."""
    if not is_audit_enabled():
        return None
    if event_type not in VALID_EVENT_TYPES:
        if strict:
            raise rk.ReviewKitError(f"unsupported audit event_type: {event_type!r}")
        return None

    iso_ts = ts or _utc_now_iso()
    month = _month_from_iso(iso_ts)
    pid = str(profile_id or "default").strip() or "default"
    rid = str(review_id or "").strip()
    round_key = str((payload or {}).get("round_key") or "")
    eid = _compute_event_id(
        event_type, pid, rid, stage_key or (iso_ts if event_type == "manual_feedback" else "v1"), round_key
    )

    record: Dict[str, Any] = {
        "schema": AUDIT_EVENT_SCHEMA,
        "event_id": eid,
        "ts": iso_ts,
        "month": month,
        "event_type": event_type,
        "profile_id": pid,
        "review_id": rid,
        "payload": payload,
    }
    adir = get_audit_dir(audit_dir)
    dest = adir / f"events-{month}.jsonl"
    try:
        rk.append_jsonl_safe(dest, record)
        return dest
    except Exception as exc:
        if strict:
            raise rk.ReviewKitError(f"failed to write audit log {dest}: {exc}") from exc
        sys.stderr.write(f"warning: audit log write skipped ({exc})\n")
        return None


def record_prepare_event(
    receipt: Dict[str, Any],
    slice_data: Dict[str, Any],
    *,
    spec_data: Optional[Dict[str, Any]] = None,
    inv_data: Optional[Dict[str, Any]] = None,
    source_mode: str = "github_pr",
    audit_dir: Optional[Path] = None,
    ts: Optional[str] = None,
) -> Optional[Path]:
    stats = slice_data.get("stats") or {}
    prs = [p for p in (slice_data.get("prs") or []) if isinstance(p, dict)]
    repos = sorted({str(p.get("repo") or "") for p in prs if p.get("repo")})
    pr_ids = [str(p.get("id") or "") for p in prs if p.get("id")]
    rt = receipt.get("routing") or {}
    mcp = receipt.get("pending_mcp_handoffs") or {}
    payload: Dict[str, Any] = {
        "source_mode": source_mode,
        "title": redact_sensitive_text(slice_data.get("title") or "", max_len=140),
        "prs": pr_ids[:10],
        "repos": repos,
        "languages": list(receipt.get("languages") or []),
        "tier": str(rt.get("tier") or "standard"),
        "perspective": str(slice_data.get("review_perspective") or "self"),
        "delta_active": bool(receipt.get("delta_active")),
        "prod_loc": int(stats.get("prod_loc", stats.get("real_loc", 0)) or 0),
        "test_loc": int(stats.get("test_loc", 0) or 0),
        "generated_loc": int(stats.get("generated_loc", 0) or 0),
        "noise_stripped_pct": float(stats.get("noise_stripped_pct", 0.0) or 0.0),
        "est_review_minutes": float(stats.get("est_review_minutes", 0.0) or 0.0),
        "llm_pack_est_tokens": int(receipt.get("llm_pack_est_tokens") or 0),
        "static_findings_count": int(receipt.get("static_findings_count") or 0),
        "conventions_injected": int(receipt.get("project_conventions_count") or 0),
        "pending_mcp_figma": int(mcp.get("figma_mcp_calls") or 0),
        "pending_mcp_atlassian": int(mcp.get("atlassian_mcp_calls") or 0),
        "spec_sources_found": len((spec_data or {}).get("sources") or []),
        "spec_sources_unavailable": len((spec_data or {}).get("unavailable_sources") or [])
        + len((inv_data or {}).get("unavailable_sources") or []),
        "investigate_degraded": bool((inv_data or {}).get("degraded_error")),
        "timings_ms": dict(receipt.get("timings_ms") or {}),
    }
    rkey = compute_round_key(prs)
    if rkey:
        payload["round_key"] = rkey
    return record_audit_event(
        "prepare_completed",
        profile_id=str(receipt.get("profile_id") or "default"),
        review_id=str(receipt.get("review_id") or slice_data.get("review_id") or ""),
        payload=payload,
        audit_dir=audit_dir,
        ts=ts,
        stage_key=str(source_mode),
    )


def record_verify_event(
    board: Dict[str, Any],
    *,
    lenses_used: Sequence[str] = (),
    judge_used: bool = False,
    audit_dir: Optional[Path] = None,
    ts: Optional[str] = None,
) -> Optional[Path]:
    sc = board.get("scorecards") or {}
    cq = sc.get("code_quality") or {}
    biz = sc.get("business_accuracy") or {}
    summ = board.get("summary") or {}
    verdict = board.get("verdict") or {}
    prs = [p for p in (board.get("prs") or []) if isinstance(p, dict)]
    repos = sorted({str(p.get("repo") or "") for p in prs if p.get("repo")})
    pr_ids = [str(p.get("id") or "") for p in prs if p.get("id")]

    findings_compact: List[Dict[str, Any]] = []
    for f in board.get("findings") or []:
        if not isinstance(f, dict):
            continue
        findings_compact.append(
            {
                "rule_id": str(f.get("rule_id") or f.get("pass_name") or "UNKNOWN"),
                "severity": str(f.get("severity") or "MEDIUM"),
                "category": str(f.get("category") or rk.infer_finding_category(f)),
                "repo": str(f.get("repo") or ""),
                "file": str(f.get("file") or ""),
                "source": str(f.get("source") or "unknown"),
                "cwe": str(f.get("cwe") or ""),
                "owasp": str(f.get("owasp") or ""),
                "scanner": str(f.get("scanner") or ""),
                "confidence": int(f.get("confidence") or 0),
                "evidence_tier": str(f.get("evidence_tier") or "T1"),
                "delta_status": str(f.get("delta_status") or ""),
            }
        )

    suppressed_compact: List[Dict[str, Any]] = []
    for s in board.get("suppressed_findings") or []:
        if not isinstance(s, dict):
            continue
        suppressed_compact.append(
            {
                "rule_id": str(s.get("rule_id") or "UNKNOWN"),
                "category": str(s.get("category") or "QUALITY"),
                "drop_reason": str(s.get("drop_reason") or "unknown"),
            }
        )

    delta_s = board.get("delta_summary") if isinstance(board.get("delta_summary"), dict) else None
    spec_sources = [x for x in (board.get("spec_sources") or []) if isinstance(x, dict)]
    unavail_specs = sum(1 for x in spec_sources if x.get("status") == "unavailable")
    payload: Dict[str, Any] = {
        "title": redact_sensitive_text(board.get("title") or "", max_len=140),
        "prs": pr_ids[:10],
        "repos": repos,
        "mode": str(board.get("mode") or "deterministic-baseline"),
        "tier": str(board.get("review_tier") or "standard"),
        "perspective": str(board.get("review_perspective") or "self"),
        "verdict_status": str(verdict.get("status") or "UNKNOWN"),
        "highest_severity": str(verdict.get("highest_severity") or "CLEAN"),
        "code_quality_score": cq.get("score"),
        "code_quality_grade": str(cq.get("grade") or ""),
        "biz_accuracy_score": biz.get("score"),
        "biz_accuracy_status": str(biz.get("status") or "NO_SPEC"),
        "prod_loc": int(summ.get("prod_loc", summ.get("real_loc", 0)) or 0),
        "generated_loc": int(summ.get("generated_loc", 0) or 0),
        "noise_stripped_pct": float(summ.get("noise_stripped_pct", 0.0) or 0.0),
        "est_review_minutes": float(summ.get("est_review_minutes", 0.0) or 0.0),
        "severity_counts": dict(summ.get("severity_counts") or {}),
        "category_counts": dict(summ.get("category_counts") or {}),
        "total_findings": int(summ.get("total_findings", len(findings_compact)) or 0),
        "suppressed_count": len(suppressed_compact),
        "findings": findings_compact[:120],
        "suppressed": suppressed_compact[:120],
        "lenses_used": sorted({str(x) for x in lenses_used if str(x)}),
        "judge_used": bool(judge_used or board.get("mode") == "verified-ai-review"),
        "spec_sources_loaded": len(spec_sources) - unavail_specs,
        "spec_sources_unavailable": unavail_specs,
        "delta_active": bool(delta_s),
        "security_posture": {
            "total_security_findings": int((board.get("security_posture") or {}).get("total_security_findings") or 0),
            "cwe_counts": dict((board.get("security_posture") or {}).get("cwe_counts") or {}),
            "owasp_counts": dict((board.get("security_posture") or {}).get("owasp_counts") or {}),
            "scanner_counts": dict((board.get("security_posture") or {}).get("scanner_counts") or {}),
            "sca_vulns_count": int((board.get("security_posture") or {}).get("sca_vulns_count") or 0),
            "sarif_out_of_diff_filtered": int((board.get("security_posture") or {}).get("sarif_out_of_diff_filtered") or 0),
            "ai_sec_lens_ran": bool((board.get("security_posture") or {}).get("ai_sec_lens_ran")),
        },
        "delta_summary": {
            "resolved_count": int((delta_s or {}).get("resolved_count") or 0),
            "still_open_count": int((delta_s or {}).get("still_open_count") or 0),
            "new_count": int((delta_s or {}).get("new_count") or 0),
            "prior_total": int((delta_s or {}).get("prior_total") or 0),
        }
        if delta_s
        else None,
    }
    rkey = compute_round_key(prs, str((delta_s or {}).get("previous_review_id") or ""))
    if rkey:
        payload["round_key"] = rkey
    return record_audit_event(
        "review_verified",
        profile_id=str(board.get("profile_id") or "default"),
        review_id=str(board.get("review_id") or ""),
        payload=payload,
        audit_dir=audit_dir,
        ts=ts,
        stage_key=str(board.get("mode") or "verify"),
    )


def record_action_event(
    review_data: Dict[str, Any],
    decisions_data: Dict[str, Any],
    action_result: Dict[str, Any],
    *,
    profile_id: str = "",
    audit_dir: Optional[Path] = None,
    ts: Optional[str] = None,
) -> Optional[Path]:
    findings_by_id = {
        str(f.get("id") or ""): f
        for f in (review_data.get("findings") or [])
        if isinstance(f, dict) and f.get("id")
    }
    disp_counts: Dict[str, int] = {
        "comment": 0,
        "question": 0,
        "fix": 0,
        "followup": 0,
        "dismiss": 0,
        "ignored": 0,
    }
    rule_outcomes: List[Dict[str, Any]] = []
    for item in decisions_data.get("items") or []:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        fid = str(item.get("id") or "").strip()
        disp = str(item.get("disposition") or "none").strip()
        f = findings_by_id.get(fid) or {}
        if disp in disp_counts:
            disp_counts[disp] += 1
        else:
            disp_counts["ignored"] += 1
        rec: Dict[str, Any] = {
            "rule_id": str(f.get("rule_id") or f.get("pass_name") or "UNKNOWN"),
            "category": str(f.get("category") or rk.infer_finding_category(f)),
            "severity": str(f.get("severity") or item.get("severity") or "MEDIUM"),
            "repo": str(f.get("repo") or item.get("repo") or ""),
            "disposition": disp,
        }
        if disp == "dismiss":
            rec["dismiss_reason"] = redact_sensitive_text(item.get("note") or "", max_len=160)
        rule_outcomes.append(rec)

    draft_submitted = any(
        d.get("status") == "pending-draft-created"
        for d in (action_result.get("draft_reviews") or [])
        if isinstance(d, dict)
    )
    payload: Dict[str, Any] = {
        "overall_action": str(decisions_data.get("overall_action") or "hold"),
        "draft_review_submitted": draft_submitted,
        "counts_by_disposition": disp_counts,
        "rule_outcomes": rule_outcomes[:150],
        "noisy_rules_triggered": [
            str(n.get("rule_id") or "")
            for n in (action_result.get("noisy_rules") or [])
            if isinstance(n, dict) and n.get("rule_id")
        ],
    }
    pid = str(profile_id or review_data.get("profile_id") or "default")
    rid = str(decisions_data.get("review_id") or review_data.get("review_id") or "")
    return record_audit_event(
        "decision_applied",
        profile_id=pid,
        review_id=rid,
        payload=payload,
        audit_dir=audit_dir,
        ts=ts,
        stage_key="action",
    )


def record_onboard_event(
    profile_id: str,
    dest_path: Path,
    final_prof: Dict[str, Any],
    *,
    mode: str = "create",
    audit_dir: Optional[Path] = None,
    ts: Optional[str] = None,
) -> Optional[Path]:
    payload: Dict[str, Any] = {
        "mode": mode,
        "dest": str(dest_path.name),
        "repos_count": len(final_prof.get("repos") or []),
        "topology_edges": len((final_prof.get("topology") or {}).get("edges") or []),
        "custom_rules": len(final_prof.get("custom_rules") or []),
        "coding_conventions": len(final_prof.get("coding_conventions") or []),
    }
    return record_audit_event(
        "onboard_applied",
        profile_id=profile_id,
        review_id=f"onboard-{profile_id}",
        payload=payload,
        audit_dir=audit_dir,
        ts=ts,
        stage_key=f"{mode}-{_utc_now_iso()}",
    )


def record_manual_note(
    *,
    kind: str,
    text: str,
    profile_id: str = "default",
    repo: str = "",
    rule_id: str = "",
    review_id: str = "",
    audit_dir: Optional[Path] = None,
    ts: Optional[str] = None,
) -> Optional[Path]:
    clean_kind = str(kind or "").strip().lower()
    if clean_kind not in VALID_NOTE_KINDS:
        raise rk.ReviewKitError(f"invalid note --kind {kind!r} (expected {'|'.join(VALID_NOTE_KINDS)})")
    clean_text = redact_sensitive_text(text, max_len=240)
    if not clean_text:
        raise rk.ReviewKitError("audit note --text must not be empty")
    iso_ts = ts or _utc_now_iso()
    payload: Dict[str, Any] = {
        "kind": clean_kind,
        "text": clean_text,
        "repo": str(repo or "").strip(),
        "rule_id": str(rule_id or "").strip().upper(),
    }
    return record_audit_event(
        "manual_feedback",
        profile_id=profile_id or "default",
        review_id=review_id,
        payload=payload,
        audit_dir=audit_dir,
        ts=iso_ts,
        stage_key=f"{clean_kind}-{iso_ts}-{hashlib.sha256(clean_text.encode('utf-8')).hexdigest()[:8]}",
        strict=True,
    )
