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


def _compute_event_id(event_type: str, profile_id: str, review_id: str, stage_key: str) -> str:
    raw = f"{event_type}|{profile_id}|{review_id}|{stage_key}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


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
    eid = _compute_event_id(event_type, pid, rid, stage_key or (iso_ts if event_type == "manual_feedback" else "v1"))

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
    return record_audit_event(
        "prepare_completed",
        profile_id=str(receipt.get("profile_id") or "default"),
        review_id=str(receipt.get("review_id") or slice_data.get("review_id") or ""),
        payload=payload,
        audit_dir=audit_dir,
        ts=ts,
        stage_key=str(source_mode),
    )
