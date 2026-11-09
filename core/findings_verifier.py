#!/usr/bin/env python3
"""Deterministic Verification Firewall, Aggregator & Dual-Scorecard Engine
for Review Kit v3.

Combines:
  - `slice.json` (`review-kit.slice.v1`)
  - `probe.json` (from `rk probe`)
  - `quality.json` (from `rk quality`, optional)
  - `spec-contract.json` (from `rk spec` / `rk-spec`, optional)
  - zero or more specialist lens outputs (`review-kit.lens.v1`)
  - optional adversarial judge verdicts (`review-kit.judge.v1`)

Enforces 5 deterministic gates before emitting a schema-valid `review-kit.board.v1`:
  1. Diff & Line Grounding Gate (drops hallucinated paths; downgrades untouched lines)
  2. Generated & Linter Exclusion Gate (protects reviewer from L8 / formatter noise)
  3. Historical Dismissal Suppression Gate (Google Tricorder pattern, with strict
     protection for BLOCKER, SECURITY, BIZ, authz, data-corruption & platform rules)
  4. Adversarial Judge Integration & Root-Cause Deduplication
  5. Dual Scorecard Computation (`code_quality` + `business_accuracy`) & Verdict

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import context_pack as cp
from core import cwe_catalog as cwe_cat
from core import rk_common as rk


LINTER_OWNED_RE = re.compile(
    r"\b(gofmt|goimports|gci|tagalign|prettier|whitespace|trailing\s+space|semicolon|import\s+order|indentation\s+style)\b",
    re.IGNORECASE,
)


def detect_review_tier(
    slice_data: Dict[str, Any],
    probe_data: Optional[Dict[str, Any]],
    spec_data: Optional[Dict[str, Any]],
    rules: Dict[str, Any],
) -> str:
    """Adaptive Complexity Router (quick / standard / deep) inspired by Claude Code Review."""
    thresholds = rules.get("quality_thresholds", {})
    quick_max = int(thresholds.get("quick_tier_max_prod_loc", 150))
    deep_min = int(thresholds.get("deep_tier_min_prod_loc", 800))

    stats = slice_data.get("stats", {})
    prod_loc = int(stats.get("prod_loc", stats.get("real_loc", 0)))
    layer_counts = stats.get("layer_file_counts", {})
    repos = {p.get("repo", "") for p in slice_data.get("prs", []) if p.get("repo")}
    pr_count = int(stats.get("pr_count", len(slice_data.get("prs", []))))

    p_findings = (probe_data or {}).get("findings", [])
    has_high_risk_trigger = (
        layer_counts.get("L0", 0) > 0
        or layer_counts.get("L2", 0) > 0
        or bool((probe_data or {}).get("requires_variant_matrix"))
        or bool((probe_data or {}).get("sql_stub_pairs"))
        or any(f.get("severity") in ("BLOCKER", "CRITICAL") for f in p_findings)
    )

    if prod_loc >= deep_min or len(repos) >= 2 or pr_count >= 2 or has_high_risk_trigger:
        return "deep"

    has_spec = bool(
        spec_data
        and (
            spec_data.get("requirements")
            or spec_data.get("field_mappings")
            or spec_data.get("business_rules")
            or spec_data.get("ui_states")
        )
    )
    if prod_loc < quick_max and not has_spec and not p_findings:
        return "quick"
    return "standard"


def _load_dismissed_counts(dismissed_path: Optional[Path]) -> Tuple[Dict[str, int], Dict[str, int]]:
    """Return (by_fingerprint_count, by_rule_repo_count) from feedback/dismissed.jsonl."""
    by_fp: Dict[str, int] = defaultdict(int)
    by_rule_repo: Dict[str, int] = defaultdict(int)
    if not dismissed_path or not dismissed_path.is_file():
        return by_fp, by_rule_repo
    for raw in dismissed_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        fp = rk.compute_finding_fingerprint(rec)
        by_fp[fp] += 1
        rid = str(rec.get("rule_id") or "").strip().upper()
        repo = str(rec.get("repo") or "").strip().lower()
        if rid:
            by_rule_repo[f"{rid}|{repo}"] += 1
    return by_fp, by_rule_repo


def _load_bot_patterns(bot_patterns_path: Optional[Path]) -> List[Dict[str, str]]:
    """Parse recurring/strong dismissal patterns from review-bot-patterns.md."""
    if not bot_patterns_path or not bot_patterns_path.is_file():
        return []
    text = bot_patterns_path.read_text(encoding="utf-8", errors="replace")
    patterns: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    for raw in text.splitlines():
        ln = raw.strip()
        if ln.startswith("### "):
            if cur and cur.get("confidence") in ("recurring", "strong"):
                patterns.append(cur)
            cur = {"name": ln[4:].strip()}
            continue
        if cur is not None and ln.startswith("- "):
            if ":" in ln:
                k, v = ln[2:].split(":", 1)
                cur[k.strip().lower().replace(" ", "_")] = v.strip()
    if cur and cur.get("confidence") in ("recurring", "strong"):
        patterns.append(cur)
    return patterns


def _is_protected_finding(finding: Dict[str, Any], rules: Dict[str, Any]) -> bool:
    """Hard safety barrier: never auto-suppress security, authz, biz, data-corruption, or BLOCKER findings."""
    prot = rules.get("protected_suppression", {})
    sev = str(finding.get("severity", "")).upper()
    cat = rk.infer_finding_category(finding)
    rid = str(finding.get("rule_id", "")).upper()

    if sev in prot.get("severities", ["BLOCKER"]):
        return True
    if cat in prot.get("categories", ["SECURITY", "BIZ"]):
        return True
    for pref in prot.get("rule_prefixes", []):
        if rid.startswith(str(pref).upper()):
            return True
    return False


def _build_slice_file_index(
    slice_data: Dict[str, Any],
) -> Tuple[Dict[Tuple[str, str], Set[int]], Set[Tuple[str, str]], Set[Tuple[str, str]]]:
    """Build lookup maps of (repo, file) -> added line numbers, suspect_generated, and L8 generated."""
    added_lines_map: Dict[Tuple[str, str], Set[int]] = {}
    for f in slice_data.get("logic_files", []):
        key = (f.get("repo", ""), f.get("filename", ""))
        lines: Set[int] = set()
        for h in rk.get_file_hunks(f):
            for a in h.get("added", []):
                lines.add(int(a["line"]))
            # Also include hunk new-side range for context lines inside modified hunks
            ns = int(h.get("new_start", 1))
            nc = int(h.get("new_count", 0))
            for ln in range(ns, ns + max(1, nc)):
                lines.add(ln)
        added_lines_map[key] = lines

    suspect_gen: Set[Tuple[str, str]] = {
        (g.get("repo", ""), g.get("filename", ""))
        for g in slice_data.get("suspect_generated", [])
    }
    all_gen: Set[Tuple[str, str]] = {
        (g.get("repo", ""), g.get("filename", ""))
        for g in slice_data.get("generated_files", [])
    }
    return added_lines_map, suspect_gen, all_gen


def _letter_grade(score: int, max_grade: str = "A") -> str:
    order = ["A", "B", "C", "D", "F"]
    if score >= 90:
        g = "A"
    elif score >= 80:
        g = "B"
    elif score >= 70:
        g = "C"
    elif score >= 55:
        g = "D"
    else:
        g = "F"
    if max_grade in order and order.index(g) < order.index(max_grade):
        return max_grade
    return g


MERGE_HYGIENE_RULES = {
    "RK-STALE-BASE",
    "MINT-STALE-BASE",
    "PROTO-PIN-UNRELEASED",
    "PROTO-PIN-DRIFT",
    "MINT-L1",
    "MINT-L1-DRIFT",
    "REV-GENERATED-EDIT",
}


def _build_hunks_index(slice_data: Dict[str, Any]) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    out: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for f in slice_data.get("logic_files", []):
        out[(str(f.get("repo", "")), str(f.get("filename", "")))] = list(rk.get_file_hunks(f))
    return out


def _hydrate_finding_snippet(
    finding: Dict[str, Any],
    hunks_by_file: Dict[Tuple[str, str], List[Dict[str, Any]]],
) -> None:
    """Auto-hydrate an exact 2-column diff snippet from slice.json for LLM findings missing snippets."""
    if finding.get("snippet"):
        return
    key = (str(finding.get("repo", "")), str(finding.get("file", "")))
    hunks = hunks_by_file.get(key)
    if not hunks:
        return
    target = int(finding.get("line", 1) or 1)
    best_hunk = hunks[0]
    best_dist = 10**9
    for h in hunks:
        ns = int(h.get("new_start", 1))
        nc = max(1, int(h.get("new_count", 1)))
        if ns <= target <= ns + nc:
            best_hunk = h
            break
        dist = min(abs(target - ns), abs(target - (ns + nc)))
        if dist < best_dist:
            best_dist = dist
            best_hunk = h
    finding["snippet"] = rk.slice_hunk_snippet(best_hunk, target, radius=4)


def compute_scorecards(
    findings: List[Dict[str, Any]],
    spec_data: Optional[Dict[str, Any]],
    spec_coverage: List[Dict[str, Any]],
    business_truth_table: List[Dict[str, Any]],
    field_mapping_checks: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compute Dual Scorecards: Code Quality (0..100, A..F), Business Accuracy (0..100, A..F or N/A),
    and separate Merge/Release Hygiene so branch/proto hygiene never unfairly drags Code Quality down."""
    sev_weights = {"BLOCKER": 35, "CRITICAL": 22, "HIGH": 11, "MEDIUM": 5, "LOW": 2}

    # --- 0. Separate Merge / Release Hygiene (branch rebase, unreleased proto pin, generated hand-edit) ---
    hygiene_findings = [
        f for f in findings if str(f.get("rule_id", "")).upper() in MERGE_HYGIENE_RULES
    ]
    hygiene_ids = {f.get("id") for f in hygiene_findings}
    if any(f["severity"] == "BLOCKER" for f in hygiene_findings):
        h_status = "BLOCKED"
    elif any(f["severity"] in ("CRITICAL", "HIGH") for f in hygiene_findings):
        h_status = "NEEDS_REPIN"
    elif hygiene_findings:
        h_status = "WARN"
    else:
        h_status = "CLEAN"
    h_summary = (
        f"{len(hygiene_findings)} mục branch/proto cần xử lý trước merge (không trừ oan điểm Code Quality)"
        if hygiene_findings
        else "Nhánh & protobuf pins sạch"
    )

    # --- 1. Code Quality Scorecard (non-BIZ, non-hygiene findings across 4 dimensions; capped per rule family) ---
    cq_findings = [
        f
        for f in findings
        if rk.infer_finding_category(f) != "BIZ" and f.get("id") not in hygiene_ids
    ]
    dim_buckets: Dict[str, List[Dict[str, Any]]] = {
        "Correctness & Data": [],
        "Security & Authz": [],
        "Architecture & Standards": [],
        "Test Adequacy": [],
    }
    for f in cq_findings:
        cat = rk.infer_finding_category(f)
        if cat == "SECURITY":
            dim_buckets["Security & Authz"].append(f)
        elif cat == "TEST":
            dim_buckets["Test Adequacy"].append(f)
        elif cat in ("QUALITY", "IMPACT"):
            dim_buckets["Architecture & Standards"].append(f)
        else:
            dim_buckets["Correctness & Data"].append(f)

    def _capped_penalty(bucket: List[Dict[str, Any]]) -> int:
        by_rule: Dict[str, List[int]] = defaultdict(list)
        for item in bucket:
            by_rule[str(item.get("rule_id", item.get("id", "R")))].append(
                sev_weights.get(item["severity"], 0)
            )
        total = 0
        for weights in by_rule.values():
            weights.sort(reverse=True)
            # First occurrence full weight; repeated occurrences of same rule capped at +50% of max weight
            total += weights[0] + min(weights[0] // 2, sum(weights[1:]))
        return total

    dimensions: List[Dict[str, Any]] = []
    for name, bucket in dim_buckets.items():
        penalty = _capped_penalty(bucket)
        dscore = max(0, 100 - penalty)
        dstatus = (
            "FAIL"
            if any(f["severity"] in ("BLOCKER", "CRITICAL") for f in bucket) or dscore < 65
            else ("WARN" if bucket else "PASS")
        )
        detail = (
            f"{len(bucket)} finding(s)"
            if bucket
            else "Sạch — không phát hiện vấn đề"
        )
        dimensions.append(
            {"name": name, "score": dscore, "status": dstatus, "detail": detail}
        )

    total_cq_penalty = _capped_penalty(cq_findings)
    cq_score = max(0, min(100, 100 - total_cq_penalty))
    cq_max_grade = "A"
    if any(f["severity"] == "BLOCKER" for f in cq_findings):
        cq_max_grade = "D"
    elif any(f["severity"] == "CRITICAL" for f in cq_findings):
        cq_max_grade = "C"
    cq_grade = _letter_grade(cq_score, max_grade=cq_max_grade)
    cq_status = "FAIL" if cq_grade in ("D", "F") else ("WARN" if cq_grade in ("B", "C") and cq_findings else "PASS")
    cq_summary = (
        f"Grade {cq_grade} ({cq_score}/100) · {len(cq_findings)} finding(s) về chất lượng/bảo mật/logic"
        if cq_findings
        else f"Grade {cq_grade} ({cq_score}/100) · Code sạch (không có lỗi chất lượng/bảo mật/logic)"
    )

    # --- 2. Business Accuracy Scorecard ---
    biz_findings = [f for f in findings if rk.infer_finding_category(f) == "BIZ"]
    sources = list((spec_data or {}).get("sources", []))
    parsed_sources = [s for s in sources if s.get("status") == "parsed"]
    has_spec_basis = bool(
        parsed_sources
        or spec_coverage
        or business_truth_table
        or field_mapping_checks
        or biz_findings
    )

    if not has_spec_basis:
        biz_card: Dict[str, Any] = {
            "grade": "N/A",
            "score": None,
            "status": "NO_SPEC",
            "summary": "Chưa nạp tài liệu spec đầu vào — chạy `rk spec` / `rk-spec` để đối chiếu nghiệp vụ.",
            "spec_sources_count": 0,
            "total_reqs": 0,
            "matched_reqs": 0,
            "drift_reqs": 0,
            "missing_reqs": 0,
            "partial_reqs": 0,
            "scope_creep_count": 0,
        }
    else:
        matched = drift = missing = partial = scope_creep = untested = 0
        for row in spec_coverage:
            st = str(row.get("status", "")).upper()
            if st in ("MATCH", "PASS", "COVERED"):
                matched += 1
            elif st == "DRIFT":
                drift += 1
            elif st in ("MISSING", "GAP"):
                missing += 1
            elif st == "PARTIAL":
                partial += 1
            elif st == "SCOPE_CREEP":
                scope_creep += 1
            elif st == "UNTESTED":
                untested += 1

        # Truth table & field mapping drifts also count into accuracy penalty
        tt_drifts = sum(
            1
            for r in business_truth_table
            if str(r.get("status", "")).upper() in ("DRIFT", "MISSING")
        )
        fm_drifts = sum(
            1
            for r in field_mapping_checks
            if str(r.get("status", "")).upper() in ("DRIFT", "MISSING")
        )

        total_reqs = len(spec_coverage) or len((spec_data or {}).get("requirements", []))
        unverifiable = sum(
            1 for r in spec_coverage if str(r.get("status", "")).upper() == "UNVERIFIABLE"
        )
        all_pending_audit = bool(
            spec_coverage
            and unverifiable == len(spec_coverage)
            and not biz_findings
            and tt_drifts == 0
            and fm_drifts == 0
        )
        if all_pending_audit:
            biz_card = {
                "grade": "N/A",
                "score": None,
                "status": "PENDING_AUDIT",
                "summary": f"Đã nạp {len(parsed_sources)} spec nguồn ({total_reqs} REQ) — chạy `rk-biz` để đối chiếu độ chính xác nghiệp vụ.",
                "spec_sources_count": len(parsed_sources),
                "total_reqs": total_reqs,
                "matched_reqs": 0,
                "drift_reqs": 0,
                "missing_reqs": 0,
                "partial_reqs": 0,
                "scope_creep_count": 0,
            }
        else:
            if spec_coverage:
                denom = max(1, len(spec_coverage) - scope_creep)
                coverage_ratio = (matched + 0.5 * partial + 0.7 * untested) / denom
                base_score = int(round(coverage_ratio * 100))
            else:
                base_score = 100

            biz_penalty = (
                drift * 18
                + missing * 22
                + scope_creep * 8
                + tt_drifts * 10
                + fm_drifts * 10
                + sum(sev_weights.get(f["severity"], 0) // 2 for f in biz_findings)
            )
            biz_score = max(0, min(100, min(base_score, 100 - biz_penalty)))
            biz_max_grade = "A"
            if any(f["severity"] == "BLOCKER" for f in biz_findings) or missing > 0:
                biz_max_grade = "D"
            elif any(f["severity"] == "CRITICAL" for f in biz_findings) or drift > 0:
                biz_max_grade = "C"
            biz_grade = _letter_grade(biz_score, max_grade=biz_max_grade)
            biz_status = (
                "FAIL"
                if biz_grade in ("D", "F")
                else ("WARN" if (drift or missing or partial or scope_creep or biz_findings) else "PASS")
            )
            biz_summary = (
                f"Grade {biz_grade} ({biz_score}/100) · {matched}/{total_reqs} REQ khớp"
                + (f" · {drift} DRIFT" if drift else "")
                + (f" · {missing} MISSING" if missing else "")
                + (f" · {scope_creep} scope creep" if scope_creep else "")
            )
            biz_card = {
                "grade": biz_grade,
                "score": biz_score,
                "status": biz_status,
                "summary": biz_summary,
                "spec_sources_count": len(parsed_sources),
                "total_reqs": total_reqs,
                "matched_reqs": matched,
                "drift_reqs": drift,
                "missing_reqs": missing,
                "partial_reqs": partial,
                "scope_creep_count": scope_creep,
            }

    return {
        "code_quality": {
            "grade": cq_grade,
            "score": cq_score,
            "status": cq_status,
            "summary": cq_summary,
            "dimensions": dimensions,
        },
        "business_accuracy": biz_card,
        "merge_hygiene": {
            "status": h_status,
            "count": len(hygiene_findings),
            "summary": h_summary,
        },
    }


def build_baseline_ticket_brief(
    *,
    slice_data: Dict[str, Any],
    probe_data: Dict[str, Any],
    spec_data: Optional[Dict[str, Any]],
    findings: List[Dict[str, Any]],
    perspective: str,
    rules: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministically build a grounded baseline `review-kit.brief.v1` (0 LLM tokens)."""
    prs = slice_data.get("prs", [])
    p0 = prs[0] if prs else {}
    signals = slice_data.get("signals") or {}
    stats = slice_data.get("stats") or {}
    prof = rules or {}
    brand = prof.get("brand") or {}
    atl_site = str(((prof.get("trackers") or {}).get("atlassian") or {}).get("site") or "").strip()

    pr_author = ", ".join(dict.fromkeys(str(p.get("author") or "") for p in prs if p.get("author"))) or "unknown"
    reviewer = str(slice_data.get("reviewer_login") or "")

    jira_ctx = (spec_data or {}).get("jira_context") or {}
    prim_issues = jira_ctx.get("primary_issues") or []
    epics = jira_ctx.get("parent_epics") or []
    j0 = prim_issues[0] if prim_issues else {}
    e0 = epics[0] if epics else {}
    gh_issues = (spec_data or {}).get("github_issues") or signals.get("github_issues") or []
    gh0 = gh_issues[0] if (gh_issues and isinstance(gh_issues[0], dict)) else {}

    jira_keys = list(signals.get("jira_keys") or (spec_data or {}).get("jira_keys") or [])
    if j0:
        ticket_key = str(j0.get("key") or "")
        ticket_title = str(j0.get("summary") or p0.get("title") or slice_data.get("title") or "")
        ticket_url = str(j0.get("url") or (f"https://{atl_site}/browse/{ticket_key}" if (ticket_key and atl_site) else ""))
    elif gh0:
        ticket_key = str(gh0.get("key") or (f"#{gh0.get('number')}" if gh0.get("number") else ""))
        ticket_title = str(gh0.get("title") or p0.get("title") or slice_data.get("title") or "")
        ticket_url = str(gh0.get("url") or "")
    elif jira_keys:
        ticket_key = str(jira_keys[0])
        ticket_title = str(p0.get("title") or slice_data.get("title") or "")
        ticket_url = f"https://{atl_site}/browse/{ticket_key}" if atl_site else ""
    else:
        ticket_key = ""
        ticket_title = str(p0.get("title") or slice_data.get("title") or "")
        ticket_url = str(p0.get("url") or "")

    epic = (
        {"key": str(e0.get("key") or ""), "title": str(e0.get("summary") or ""), "url": str(e0.get("url") or "")}
        if e0
        else None
    )

    screens: List[str] = list(signals.get("screen_ids") or [])
    for us in (spec_data or {}).get("ui_states") or []:
        sc_raw = str(us.get("screen") or "").strip()
        sc_ids = rk.extract_screen_ids(sc_raw, profile=prof)
        sc_name = sc_ids[0] if sc_ids else sc_raw
        if sc_name and sc_name not in screens and len(screens) < 10:
            screens.append(sc_name)

    prod_loc = int(stats.get("prod_loc", stats.get("real_loc", 0)))
    test_loc = int(stats.get("test_loc", 0))
    gen_loc = int(stats.get("generated_loc", 0))
    repos = list(dict.fromkeys(str(p.get("repo") or "") for p in prs if p.get("repo")))
    services = list(signals.get("services") or [])
    ops = list(signals.get("rpc_ops") or []) + list(signals.get("graphql_ops") or [])

    one_liner = (
        f"[{ticket_key}] {ticket_title}"
        if ticket_key and ticket_key not in ticket_title
        else (ticket_title or f"Thay đổi trên {', '.join(repos)} ({prod_loc:,} prod LOC)")
    )

    # Key business rules seeded from spec_data
    key_rules: List[Dict[str, str]] = []
    for br in ((spec_data or {}).get("business_rules") or [])[:6]:
        txt = f"{br.get('rule_name', '')}: {br.get('expected_outcome', '')}".strip(": ")
        if txt:
            key_rules.append({"rule": txt[:200], "source_ref": str(br.get("source_ref") or "")})
    if not key_rules:
        for rq in ((spec_data or {}).get("requirements") or [])[:5]:
            key_rules.append({"rule": str(rq.get("title") or rq.get("statement") or "")[:200], "source_ref": str(rq.get("source_ref") or "")})

    # Figma highlights seeded from figma_targets + ui_states
    ui_states = (spec_data or {}).get("ui_states") or []
    figma_highlights: List[Dict[str, Any]] = []
    for ft in (spec_data or {}).get("figma_targets") or []:
        nid = str(ft.get("normalized_node_id") or ft.get("node_id") or "")
        matched_ui = [
            u for u in ui_states
            if not nid or nid in str(u.get("figma_node") or "") or str(ft.get("screen_hint") or "") == str(u.get("screen") or "")
        ]
        labels_cnt = sum(1 for u in matched_ui if u.get("state_name") in ("label", "default", "structure"))
        states_found = list(dict.fromkeys(
            str(u.get("state_name") or "") for u in matched_ui
            if u.get("state_name") and u.get("state_name") not in ("label", "default", "structure")
        ))
        figma_highlights.append(
            {
                "screen": str(ft.get("screen_hint") or ft.get("file_name") or ft.get("file_key") or ""),
                "node": nid or "root",
                "url": str(ft.get("url") or ""),
                "status": str(ft.get("status") or "unavailable"),
                "labels_checked": labels_cnt,
                "states_checked": states_found,
                "screenshot_path": str(ft.get("screenshot_path") or ""),
                "note": str(ft.get("reason") or ""),
            }
        )

    # Data flow seeded from architecture_flow / reading_tour
    data_flow: List[Dict[str, str]] = []
    for nd in probe_data.get("architecture_flow") or []:
        if nd.get("touched"):
            data_flow.append({"step": str(nd.get("label") or nd.get("id") or ""), "detail": str(nd.get("sub") or "Touched")})
    if not data_flow:
        for st in (slice_data.get("reading_tour") or [])[:5]:
            data_flow.append({"step": str(st.get("layer_short") or st.get("layer_id") or ""), "detail": str(st.get("title") or "")})

    key_surfaces: List[Dict[str, str]] = []
    if ops:
        key_surfaces.append({"kind": "API / Contract", "detail": ", ".join(f"`{o}`" for o in ops[:6])})
    if services:
        key_surfaces.append({"kind": "Backend Service", "detail": ", ".join(f"`{s}`" for s in services[:4])})
    if signals.get("db_tables"):
        key_surfaces.append({"kind": "DB Tables", "detail": ", ".join(f"`{t}`" for t in signals["db_tables"][:6])})
    if signals.get("routes"):
        key_surfaces.append({"kind": "FE Routes / Modules", "detail": ", ".join(f"`{r}`" for r in signals["routes"][:6])})
    if not key_surfaces:
        key_surfaces.append({"kind": "Diff Scope", "detail": f"{stats.get('logic_files', 0)} logic file(s), {prod_loc:,} prod LOC, {test_loc:,} test LOC"})

    pr_body = str(p0.get("body") or "").strip()
    pr_claimed = re.sub(r"\s+", " ", pr_body)[:220] if pr_body else "(Mô tả PR trống hoặc rất ngắn — cần đối chiếu trực tiếp diff với Jira/Confluence)"
    biz_drifts = [f for f in findings if rk.infer_finding_category(f) == "BIZ"]
    if biz_drifts:
        intent_status = "DRIFT_DETECTED"
    elif len(pr_body) < 40:
        intent_status = "SPARSE_PR_DESC"
    else:
        intent_status = "ALIGNED"

    risk_callouts = [
        f"[{f['severity']}] {f['title']} (`{f['file']}:{f.get('line', 1)}`)"
        for f in findings
        if f.get("severity") in ("BLOCKER", "CRITICAL")
    ][:4]

    reviewer_questions: List[Dict[str, Any]] = []
    for f in findings:
        if rk.infer_finding_category(f) == "BIZ" or f.get("verification_status") == "NEEDS_HUMAN_CHECK":
            reviewer_questions.append(
                {
                    "priority": f["severity"],
                    "topic": f["title"][:90],
                    "question_vi": f.get("why", ""),
                    "draft_en": f.get("draft_comment") or f"Quick question on `{f['file']}:{f.get('line', 1)}`: {f['title']} — could you confirm the expected behavior against the spec?",
                    "source_ref": ", ".join(f.get("req_ids") or []) or f.get("rule_id", ""),
                    "file": f.get("file", ""),
                    "line": int(f.get("line", 1) or 1),
                }
            )
            if len(reviewer_questions) >= 5:
                break

    # Discovery lineage from spec_data (fallback to parsed sources)
    lineage = list((spec_data or {}).get("discovery_lineage") or [])
    if not lineage and spec_data:
        for src in spec_data.get("sources") or []:
            lineage.append(
                {
                    "hop": 1,
                    "source_type": str(src.get("type") or "doc"),
                    "title": str(src.get("title") or ""),
                    "ref": str(src.get("ref") or ""),
                    "how_found": str(src.get("note") or "Input spec"),
                    "status": str(src.get("status") or "parsed"),
                    "relevance": 90 if src.get("status") == "parsed" else 50,
                }
            )

    in_scope = [str(r.get("title") or "")[:120] for r in ((spec_data or {}).get("requirements") or [])[:5] if r.get("title")]
    if not in_scope:
        in_scope = [f"Thay đổi trên {', '.join(repos) or 'repo'} ({stats.get('logic_files', 0)} file logic)"]

    return {
        "schema": "review-kit.brief.v1",
        "perspective": perspective,
        "pr_author": pr_author,
        "reviewer": reviewer,
        "ticket_key": ticket_key,
        "ticket_title": ticket_title,
        "ticket_url": ticket_url,
        "epic": epic,
        "screens": screens,
        "one_liner": one_liner,
        "biz_summary": {
            "problem_and_goal": (
                f"Ticket `{ticket_key}`: {ticket_title}" if ticket_key else f"PR của @{pr_author}: {ticket_title}"
            ),
            "user_actor": str(brand.get("default_actor") or "End User / Operator"),
            "user_flow": (
                [f"Màn hình liên quan: {', '.join(screens)}"] if screens else ["Chạy `rk-brief` để tổng hợp luồng nghiệp vụ chi tiết từ spec/issue/Figma."]
            ),
            "key_business_rules": key_rules,
            "in_scope": in_scope,
            "out_of_scope": [],
            "ui_figma_highlights": figma_highlights,
        },
        "tech_summary": {
            "what_changed": f"Chạm {stats.get('logic_files', 0)} file logic ({prod_loc:,} prod LOC · {test_loc:,} test LOC · ẩn {gen_loc:,} gen LOC) trên {', '.join(repos) or 'repo'}.",
            "data_flow": data_flow,
            "key_surfaces": key_surfaces,
            "author_intent_vs_diff": {
                "status": intent_status,
                "pr_claimed": pr_claimed,
                "diff_actual": f"Diff chạm {len(data_flow)} tầng kiến trúc, có {len(findings)} finding(s) sau lọc nhiễu.",
                "risk_callouts": risk_callouts,
            },
        },
        "reviewer_questions": reviewer_questions,
        "context_lineage": lineage,
    }


def merge_ticket_brief(baseline: Dict[str, Any], llm_brief: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Overlay LLM-authored `review-kit.brief.v1` onto deterministic baseline while preserving verified lineage."""
    if not isinstance(llm_brief, dict):
        return baseline
    merged = dict(baseline)
    for top_k in ("ticket_key", "ticket_title", "ticket_url", "one_liner"):
        if llm_brief.get(top_k):
            merged[top_k] = llm_brief[top_k]
    if llm_brief.get("epic"):
        merged["epic"] = llm_brief["epic"]
    if llm_brief.get("screens"):
        merged["screens"] = list(dict.fromkeys(list(merged.get("screens") or []) + list(llm_brief["screens"])))

    if isinstance(llm_brief.get("biz_summary"), dict):
        bz = dict(baseline.get("biz_summary") or {})
        base_fgs = list(bz.get("ui_figma_highlights") or [])
        for k, v in llm_brief["biz_summary"].items():
            if v:
                bz[k] = v
        # Merge Figma highlights per (node, url) so LLM enrichment NEVER drops verified local screenshot_path
        llm_fgs = llm_brief["biz_summary"].get("ui_figma_highlights")
        if llm_fgs and base_fgs:
            base_by_node = {
                (str(x.get("node") or "").replace("-", ":"), str(x.get("url") or "")): x
                for x in base_fgs if isinstance(x, dict)
            }
            base_by_node_only = {
                str(x.get("node") or "").replace("-", ":"): x
                for x in base_fgs if isinstance(x, dict) and x.get("node")
            }
            merged_fgs: List[Dict[str, Any]] = []
            for fg in llm_fgs:
                if not isinstance(fg, dict):
                    continue
                n_norm = str(fg.get("node") or "").replace("-", ":")
                b_match = base_by_node.get((n_norm, str(fg.get("url") or ""))) or base_by_node_only.get(n_norm)
                if b_match:
                    item = dict(b_match)
                    for fk, fv in fg.items():
                        if fv not in (None, "", []):
                            item[fk] = fv
                    merged_fgs.append(item)
                else:
                    merged_fgs.append(fg)
            bz["ui_figma_highlights"] = merged_fgs
        elif not llm_fgs and base_fgs:
            bz["ui_figma_highlights"] = base_fgs
        merged["biz_summary"] = bz

    if isinstance(llm_brief.get("tech_summary"), dict):
        ts = dict(baseline.get("tech_summary") or {})
        for k, v in llm_brief["tech_summary"].items():
            if k == "author_intent_vs_diff" and isinstance(v, dict):
                aid = dict(ts.get("author_intent_vs_diff") or {})
                for ak, av in v.items():
                    if av:
                        aid[ak] = av
                ts["author_intent_vs_diff"] = aid
            elif v:
                ts[k] = v
        merged["tech_summary"] = ts

    if llm_brief.get("reviewer_questions"):
        merged["reviewer_questions"] = list(llm_brief["reviewer_questions"])
    # Always keep deterministic context_lineage as ground truth; append any extra verified notes
    if not merged.get("context_lineage") and llm_brief.get("context_lineage"):
        merged["context_lineage"] = list(llm_brief["context_lineage"])
    merged["schema"] = "review-kit.brief.v1"
    return merged


def render_ticket_brief_md(board: Dict[str, Any]) -> str:
    """Render a standalone readable Markdown onboarding brief (`ticket-brief.md`) for cold reviewers."""
    tb = board.get("ticket_brief") or {}
    bz = tb.get("biz_summary") or {}
    ts = tb.get("tech_summary") or {}
    aid = ts.get("author_intent_vs_diff") or {}
    verdict = board.get("verdict") or {}
    sc = board.get("scorecards") or {}
    cq = sc.get("code_quality") or {}
    ba = sc.get("business_accuracy") or {}

    lines = [
        f"# Ticket Review Brief — {tb.get('ticket_key') or board.get('review_id', '')}",
        "",
        f"- **Perspective:** `{tb.get('perspective', 'self').upper()}` · **Author:** `@{tb.get('pr_author', '?')}`"
        + (f" · **Reviewer:** `@{tb['reviewer']}`" if tb.get("reviewer") else ""),
        f"- **Verdict:** `{verdict.get('status', '')}` — {verdict.get('headline', '')}",
        f"- **Scorecard:** Code Quality `{cq.get('grade', 'N/A')} ({cq.get('score', '-')})` · Business Accuracy `{ba.get('grade', 'N/A')}`",
    ]
    if tb.get("ticket_url"):
        lines.append(f"- **Ticket:** [{tb.get('ticket_key')} — {tb.get('ticket_title')}]({tb['ticket_url']})")
    if tb.get("epic") and tb["epic"].get("key"):
        ep = tb["epic"]
        lines.append(f"- **Parent Epic:** {ep.get('key')} — {ep.get('title', '')}" + (f" ({ep['url']})" if ep.get("url") else ""))
    if tb.get("screens"):
        lines.append(f"- **Screens:** {', '.join(f'`{s}`' for s in tb['screens'])}")

    lines.extend([
        "",
        "## 1. Tóm tắt Nghiệp vụ (Business Brief)",
        "",
        f"**Tóm gọn:** {tb.get('one_liner', '')}",
        "",
        f"- **Bài toán & Mục tiêu:** {bz.get('problem_and_goal', '')}",
        f"- **Đối tượng sử dụng (Actor):** {bz.get('user_actor', '')}",
    ])
    if bz.get("user_flow"):
        lines.append("- **Luồng người dùng:**")
        for step in bz["user_flow"]:
            lines.append(f"  - {step}")
    if bz.get("key_business_rules"):
        lines.append("- **Quy tắc nghiệp vụ trọng yếu:**")
        for r in bz["key_business_rules"]:
            if isinstance(r, dict):
                ref = f" *(nguồn: `{r['source_ref']}`)*" if r.get("source_ref") else ""
                lines.append(f"  - {r.get('rule', '')}{ref}")
            else:
                lines.append(f"  - {r}")
    if bz.get("in_scope"):
        lines.append("- **In-scope:** " + " · ".join(bz["in_scope"]))
    if bz.get("out_of_scope"):
        lines.append("- **Out-of-scope:** " + " · ".join(bz["out_of_scope"]))

    if bz.get("ui_figma_highlights"):
        lines.extend(["", "### Figma & UI States"])
        for fg in bz["ui_figma_highlights"]:
            st = str(fg.get("status") or "unavailable").upper()
            lines.append(
                f"- **[{st}] {fg.get('screen', '')}** (`node {fg.get('node', 'root')}`): "
                f"{fg.get('labels_checked', 0)} labels, states={fg.get('states_checked') or []} — {fg.get('url', '')}"
            )

    lines.extend([
        "",
        "## 2. Tóm tắt Kỹ thuật (Technical Brief)",
        "",
        f"- **Thay đổi chính:** {ts.get('what_changed', '')}",
    ])
    if ts.get("data_flow"):
        flow_str = " → ".join(f"**{d.get('step', '')}** ({d.get('detail', '')})" for d in ts["data_flow"])
        lines.append(f"- **Data / Execution Flow:** {flow_str}")
    if ts.get("key_surfaces"):
        lines.append("- **Bề mặt kỹ thuật chính:**")
        for ks in ts["key_surfaces"]:
            lines.append(f"  - **{ks.get('kind', '')}:** {ks.get('detail', '')}")
    if aid:
        lines.extend([
            "",
            f"### Author Intent vs Diff (`{aid.get('status', 'ALIGNED')}`)",
            f"- **PR mô tả:** {aid.get('pr_claimed', '')}",
            f"- **Diff thực tế:** {aid.get('diff_actual', '')}",
        ])
        for rc in aid.get("risk_callouts") or []:
            lines.append(f"- **Risk Callout:** {rc}")

    if tb.get("reviewer_questions"):
        lines.extend(["", "## 3. Câu hỏi cần xác nhận với Author", ""])
        for idx, q in enumerate(tb["reviewer_questions"], start=1):
            lines.append(f"{idx}. **[{q.get('priority', 'MEDIUM')}] {q.get('topic', '')}**")
            if q.get("question_vi"):
                lines.append(f"   - *Ngữ cảnh (VI):* {q['question_vi']}")
            if q.get("draft_en"):
                lines.append(f"   - *Draft comment (EN):* `{q['draft_en']}`")

    if tb.get("context_lineage"):
        lines.extend(["", "## 4. Nguồn tài liệu đã điều tra (Context Lineage)", ""])
        lines.append("| Hop | Loại | Tài liệu | Cách tìm thấy | Trạng thái |")
        lines.append("|---|---|---|---|---|")
        for row in tb["context_lineage"]:
            ref = row.get("ref") or ""
            title = row.get("title") or ref
            link_cell = f"[{title}]({ref})" if ref.startswith("http") else title
            lines.append(
                f"| Hop {row.get('hop', 1)} | `{row.get('source_type', '')}` | {link_cell} | {row.get('how_found', '')} | `{row.get('status', '')}` |"
            )

    lines.append("")
    return "\n".join(lines)
