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
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import context_pack as cp
from core import cwe_catalog as cwe_cat
from core import rk_common as rk
from core import secret_patterns
from core.file_changes import FileChange, change_at, index_changes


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


def _pull_request_of(finding: Dict[str, Any], slice_data: Dict[str, Any], changes: Sequence[FileChange]) -> str:
    """The id of the pull request that a finding is about, or "" when it is about several.

    A scanner knows its pull request. A model names a file and a line, seldom the pull request.
    """
    prs = [p for p in slice_data.get("prs") or [] if isinstance(p, dict)]
    named = str(finding.get("pr_id") or "")
    if finding["origin"] == "tool" and any(p.get("id") == named for p in prs):
        return named
    change = change_at(changes, finding["line"], named)
    if change:
        return change.pr_id
    if any(p.get("id") == named for p in prs):
        return named
    generated = [g for g in slice_data.get("generated_files") or [] if (g.get("repo"), g.get("filename")) == (finding["repo"], finding["file"])]
    owners = [str(g.get("pr_id") or "") for g in generated] or [str(p.get("id") or "") for p in prs if len(prs) == 1]
    return owners[0] if owners else ""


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
    "REV-UNREAD-FILE",
}


def normalize_finding_path(path: Any, *, known: Iterable[str] = ()) -> str:
    """Normalize a finding path against the PR file set.

    Drops leading `./` prefixes (never a character set, so `.github/...` and `.env` survive) and a
    `a/` / `b/` git prefix only when the remainder is a file actually present in the diff.
    """
    known_set = known if isinstance(known, (set, frozenset)) else set(known)
    p = rk.normalize_repo_path(path)
    if p in known_set:
        return p
    for pref in ("a/", "b/"):
        if p.startswith(pref) and p[len(pref):] in known_set:
            return p[len(pref):]
    return p


def _llm_rule_id(finding: Dict[str, Any]) -> str:
    """Stable synthetic rule id for LLM findings that carry none (never the per-run finding id)."""
    slug = re.sub(r"[^A-Za-z0-9]+", "-", str(finding.get("pass_name") or "")).strip("-").upper()
    return f"LLM-{slug}" if slug else str(finding.get("id") or "RULE")


def _known_repo_label(label: str, known: Iterable[str]) -> str:
    """The slice's name for a repo that a lens wrote as `acme/api`, `API`, `api#12` or a URL."""
    names = list(known)
    if label in names:
        return label
    short = label.split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1].lower()
    return next((name for name in names if name.lower() == short), label)


def _lens_names(name: str) -> Set[str]:
    """`rk-audit`, `Audit`, `lens-audit.json` and `audit+quality` all name the lens `audit`."""
    parts = re.split(r"[^a-z]+", re.sub(r"\brk-|\blens-|\.json$", " ", name.lower()))
    return {"security" if part == "sec" else part for part in parts if part}


def _match_judge_verdicts(
    candidates: Sequence[Dict[str, Any]], judge_data: Optional[Dict[str, Any]]
) -> Tuple[Dict[int, Dict[str, Any]], List[str]]:
    """Pair verdicts with candidates by position. Returns `(verdict_by_index, warnings)`.

    A verdict applies only when it names exactly one finding: two lenses can both emit `F-01`.
    """
    by_index: Dict[int, Dict[str, Any]] = {}
    warnings: List[str] = []
    for verdict in (judge_data or {}).get("verdicts") or []:
        if not isinstance(verdict, dict):
            continue
        fid = str(verdict.get("finding_id") or "").strip()
        scope = str(verdict.get("lens") or verdict.get("source") or "").strip()
        if not scope and ":" in fid:
            scope, fid = (part.strip() for part in fid.split(":", 1))
        hits = [i for i, cand in enumerate(candidates) if str(cand.get("id") or "").strip().lower() == fid.lower()]
        if scope:
            # `rk-quality` and `lens-quality.json` are the lens, `quality.json` is the scanner, `quality` is either
            origins = {"llm"} if scope.lower().startswith(("rk-", "lens-")) else {"tool"} if scope.endswith(".json") else {"llm", "tool"}
            hits = [
                i for i in hits
                if candidates[i]["origin"] in origins and _lens_names(scope) & _lens_names(str(candidates[i]["source"]))
            ]
        if len(hits) == 1:
            by_index[hits[0]] = verdict
            continue
        label = f"{scope}:{fid}" if scope else fid
        if not hits:
            warnings.append(f"Judge verdict {verdict.get('decision')} for `{label}` was not applied: no finding has that id and lens.")
        else:
            sources = [(str(candidates[i]["source"]).lower(), candidates[i]["origin"]) for i in hits]
            options = ", ".join(f"`{src}.json:{fid}`" if origin == "tool" else f"`rk-{src.replace('rk-', '')}:{fid}`" for src, origin in sources)
            warnings.append(f"Judge verdict {verdict.get('decision')} for `{label}` was not applied: it could mean {options}.")
    return by_index, warnings


def _tour_patch_key(patch: Any) -> str:
    """Reading-tour patches are keyed by `stop_id` (canonical); legacy payloads used `id`."""
    if not isinstance(patch, dict):
        return ""
    return str(patch.get("stop_id") or patch.get("id") or "").strip()


def _as_str_list(value: Any) -> List[str]:
    if value is None or value == "":
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(x) for x in value if x not in (None, "")]
    return [str(value)]


def _snippet_matches_diff(snippet: str, hunks: Sequence[Dict[str, Any]]) -> bool:
    """True when at least half of the snippet's code lines occur in the file's diff (Gate 5 content check)."""
    raw_lines = [raw for h in hunks for raw in (h.get("raw_lines") or [])[1:]]
    # Masked like the snippet itself, so a finding about a credential still matches its line.
    code = secret_patterns.redact("\n".join(raw[1:] if raw[:1] in ("+", "-", " ") else raw for raw in raw_lines))
    known: Set[str] = {body.strip() for body in code.split("\n") if body.strip()}
    if not known:
        return True
    total = matched = 0
    for ln in str(snippet).splitlines():
        s = ln.strip()
        if not s or s.startswith("@@"):
            continue
        total += 1
        forms = {s}
        if ln[:1] in ("+", "-", " "):
            forms.add(ln[1:].strip())
        if forms & known:
            matched += 1
    return total == 0 or matched * 2 >= total


def _hydrate_finding_snippet(finding: Dict[str, Any], hunks: Sequence[Dict[str, Any]]) -> None:
    """Auto-hydrate an exact 2-column diff snippet from slice.json for LLM findings missing snippets."""
    if finding.get("snippet") or not hunks:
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
    # The PR description is the author's own claim, not an independent spec: it never earns a score by itself.
    parsed_sources = [
        s for s in sources if s.get("status") == "parsed" and str(s.get("type") or "") != "pr_body"
    ]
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
            elif biz_findings or tt_drifts or fm_drifts:
                base_score = 100  # nothing was matched against a spec; only the findings below can lower it
            else:
                base_score = None

            if base_score is None:
                biz_card = {
                    "grade": "N/A",
                    "score": None,
                    "status": "NO_SPEC",
                    "summary": "Không có spec độc lập hoặc dòng đối chiếu nào được đánh giá (mô tả PR không tính là spec) - chạy `rk spec` / `rk-biz`.",
                    "spec_sources_count": len(parsed_sources),
                    "total_reqs": total_reqs,
                    "matched_reqs": 0,
                    "drift_reqs": 0,
                    "missing_reqs": 0,
                    "partial_reqs": 0,
                    "scope_creep_count": 0,
                }
            else:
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


def _why_no_spec(slice_data: Dict[str, Any], spec_data: Optional[Dict[str, Any]], is_en: bool) -> str:
    """Tell "nobody linked a spec" apart from a spec that could not be read, or that states no requirement."""
    unread = rk.describe_unread_specs(spec_data)
    empty = [
        str(s.get("title") or s.get("ref") or "")
        for s in (spec_data or {}).get("sources") or []
        if s.get("status") == "parsed_empty" and s.get("type") != "pr_body"
    ]
    keys = (slice_data.get("signals") or {}).get("primary_jira_keys") or []
    if unread:
        return (
            f"A linked spec could not be read: {unread}. Fix the access or pass the spec with `--doc`, then run `rk prepare` again."
            if is_en
            else f"Có spec được liên kết nhưng không đọc được: {unread}. Sửa quyền truy cập hoặc truyền spec bằng `--doc`, rồi chạy lại `rk prepare`."
        )
    if empty:
        names = ", ".join(empty[:3])
        return (
            f"No requirement was found in {names}. Check its acceptance criteria, or pass the spec with `--doc`."
            if is_en
            else f"Không tìm thấy yêu cầu nào trong {names}. Kiểm tra lại phần acceptance criteria, hoặc truyền spec bằng `--doc`."
        )
    if keys:
        return (
            f"Ticket {keys[0]} was not read. Set `trackers.atlassian` in the profile, or pass the spec with `--doc`."
            if is_en
            else f"Chưa đọc ticket {keys[0]}. Khai báo `trackers.atlassian` trong profile, hoặc truyền spec bằng `--doc`."
        )
    return (
        "No business spec linked: attach a GitHub Issue / Confluence / Jira / .xlsx / Figma doc to enable `rk-biz` verification."
        if is_en
        else "Chưa có Spec đầu vào: đính kèm GitHub Issue / Confluence / Jira / .xlsx / Figma để chạy `rk-biz` đối chiếu độ chính xác nghiệp vụ."
    )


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


def _brief_text(value: Any) -> str:
    if isinstance(value, dict):
        for k in ("id", "name", "title", "key", "label", "screen"):
            if value.get(k):
                return str(value[k])
        return ""
    return "" if value is None else str(value)


def _normalize_llm_brief(llm_brief: Dict[str, Any]) -> Dict[str, Any]:
    """Coerce the loosely-typed shapes an LLM may emit (validator-passing) into the shapes the renderer expects."""
    nb = dict(llm_brief)
    epic = nb.get("epic")
    if isinstance(epic, str):
        nb["epic"] = {"key": epic.strip()} if epic.strip() else None
    elif epic is not None and not isinstance(epic, dict):
        nb["epic"] = None
    screens = nb.get("screens")
    if isinstance(screens, (str, dict)):
        screens = [screens]
    if isinstance(screens, list):
        nb["screens"] = [t for t in (_brief_text(x) for x in screens) if t]
    elif "screens" in nb:
        nb["screens"] = []
    if isinstance(nb.get("biz_summary"), dict):
        bz = dict(nb["biz_summary"])
        for k in ("user_flow", "in_scope", "out_of_scope", "key_business_rules", "ui_figma_highlights"):
            if k in bz and isinstance(bz[k], (str, dict)):
                bz[k] = [bz[k]]
            elif k in bz and not isinstance(bz[k], list):
                bz[k] = []
        for k in ("user_flow", "in_scope", "out_of_scope"):
            if isinstance(bz.get(k), list):
                bz[k] = [_brief_text(x) for x in bz[k] if _brief_text(x)]
        nb["biz_summary"] = bz
    if isinstance(nb.get("tech_summary"), dict):
        ts = dict(nb["tech_summary"])
        for k in ("data_flow", "key_surfaces"):
            if k in ts and not isinstance(ts[k], list):
                ts[k] = [ts[k]] if isinstance(ts[k], dict) else []
            if isinstance(ts.get(k), list):
                ts[k] = [x for x in ts[k] if isinstance(x, dict)]
        aid = ts.get("author_intent_vs_diff")
        if isinstance(aid, dict) and "risk_callouts" in aid and not isinstance(aid["risk_callouts"], list):
            aid = dict(aid)
            aid["risk_callouts"] = [str(aid["risk_callouts"])] if aid["risk_callouts"] else []
            ts["author_intent_vs_diff"] = aid
        nb["tech_summary"] = ts
    rq = nb.get("reviewer_questions")
    if isinstance(rq, (str, dict)):
        rq = [rq]
    if isinstance(rq, list):
        nb["reviewer_questions"] = [
            x if isinstance(x, dict) else {"priority": "MEDIUM", "topic": str(x), "question_vi": ""}
            for x in rq
            if x not in (None, "")
        ]
    elif "reviewer_questions" in nb:
        nb["reviewer_questions"] = []
    lineage = nb.get("context_lineage")
    if "context_lineage" in nb:
        nb["context_lineage"] = [x for x in lineage if isinstance(x, dict)] if isinstance(lineage, list) else []
    return nb


def merge_ticket_brief(baseline: Dict[str, Any], llm_brief: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Overlay LLM-authored `review-kit.brief.v1` onto deterministic baseline while preserving verified lineage."""
    if not isinstance(llm_brief, dict):
        return baseline
    llm_brief = _normalize_llm_brief(llm_brief)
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
    if isinstance(tb.get("epic"), dict) and tb["epic"].get("key"):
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


def verify_and_assemble(
    *,
    slice_data: Dict[str, Any],
    probe_data: Dict[str, Any],
    rules: Dict[str, Any],
    quality_data: Optional[Dict[str, Any]] = None,
    security_data: Optional[Dict[str, Any]] = None,
    spec_data: Optional[Dict[str, Any]] = None,
    lens_outputs: Sequence[Dict[str, Any]] = (),
    judge_data: Optional[Dict[str, Any]] = None,
    brief_data: Optional[Dict[str, Any]] = None,
    tier: str = "auto",
    perspective: str = "auto",
    dismissed_path: Optional[Path] = None,
    bot_patterns_path: Optional[Path] = None,
    metrics_path: Optional[Path] = None,
    previous_review_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Execute the 5-gate verification firewall and assemble `review-kit.board.v1`."""
    from core import delta_tracker as dt_mod

    thresholds = rules.get("quality_thresholds", {})
    drop_conf = int(thresholds.get("confidence_drop_threshold", 50))
    dismiss_min = int(thresholds.get("dismiss_auto_suppress_min_count", 2))
    auto_downgrade_noisy = bool(thresholds.get("auto_downgrade_noisy_rules", False))
    low_cap = int(rules.get("low_cap", 5))

    resolved_tier = (
        detect_review_tier(slice_data, probe_data, spec_data, rules)
        if tier == "auto"
        else tier
    )

    changes = index_changes(slice_data.get("logic_files") or [])
    suspect_gen = {(g.get("repo", ""), g.get("filename", "")) for g in slice_data.get("suspect_generated", [])}
    all_gen = {(g.get("repo", ""), g.get("filename", "")) for g in slice_data.get("generated_files", [])}
    lockfile_keys: Set[Tuple[str, str]] = {
        (str(lk.get("repo") or ""), str(lk.get("filename") or ""))
        for lk in (slice_data.get("lockfile_security_diffs") or [])
        if isinstance(lk, dict) and lk.get("filename")
    }
    by_fp, _ = _load_dismissed_counts(dismissed_path)
    bot_patterns = _load_bot_patterns(bot_patterns_path)

    # Read-only Tricorder rule health metrics (`metrics.json` next to `dismissed.jsonl` or explicit)
    resolved_metrics_path = metrics_path
    if resolved_metrics_path is None and dismissed_path is not None:
        cand_m = dismissed_path.parent / "metrics.json"
        if cand_m.is_file():
            resolved_metrics_path = cand_m
    rule_metrics_by_id: Dict[str, Dict[str, Any]] = {}
    if resolved_metrics_path is not None and resolved_metrics_path.is_file():
        try:
            mdata = json.loads(resolved_metrics_path.read_text(encoding="utf-8"))
            if isinstance(mdata, dict) and isinstance(mdata.get("by_rule"), dict):
                rule_metrics_by_id = {
                    str(k).upper(): v for k, v in mdata["by_rule"].items() if isinstance(v, dict)
                }
        except Exception:
            rule_metrics_by_id = {}

    # Gather all candidate findings, tagging provenance. `origin`/`source` are assigned HERE and can never
    # be supplied by LLM JSON: deterministic scanners are "tool", specialist lenses are "llm".
    raw_candidates: List[Dict[str, Any]] = []

    def _gather(items: Any, origin: str, source: str) -> None:
        for item in items or []:
            if isinstance(item, dict):
                cand = dict(item)
                cand["origin"] = origin
                cand["source"] = source
                raw_candidates.append(cand)

    _gather(probe_data.get("findings"), "tool", "probe")
    if quality_data:
        _gather(quality_data.get("findings"), "tool", "quality")
    if security_data:
        _gather(security_data.get("findings"), "tool", "security")
    for lens_idx, lo in enumerate(lens_outputs):
        _gather(lo.get("findings"), "llm", str(lo.get("lens") or f"lens-{lens_idx + 1}"))

    # Known diff files per repo, used to normalise path variants (`./x`, `b/x`)
    known_files_by_repo: Dict[str, Set[str]] = defaultdict(set)
    for repo_name, file_name in list(changes) + list(all_gen) + list(suspect_gen):
        known_files_by_repo[str(repo_name)].add(str(file_name))

    for cand in raw_candidates:
        # Model lenses and imported SARIF can quote the credential they report.
        cand.update({k: secret_patterns.redact(v) for k, v in cand.items() if isinstance(v, str)})
        cand["repo"] = str(cand.get("repo") or "")
        if cand["origin"] == "llm":
            cand["repo"] = _known_repo_label(cand["repo"], known_files_by_repo)
        cand["file"] = normalize_finding_path(cand.get("file"), known=known_files_by_repo.get(cand["repo"], set()))
        cand["line"] = rk.coerce_line(cand.get("line"))
        cand["pr_id"] = _pull_request_of(cand, slice_data, changes.get((cand["repo"], cand["file"]), ()))
        cand["req_ids"] = _as_str_list(cand.get("req_ids"))
        if str(cand.get("severity") or "").upper() in rk.SEVERITY_ORDER:
            cand["severity"] = str(cand["severity"]).upper()
        else:
            cand["severity"] = "MEDIUM"
        if cand.get("evidence_tier") not in rk.EVIDENCE_TIERS:
            cand["evidence_tier"] = "T3"
        if "confidence" in cand:
            try:
                cand["confidence"] = max(0, min(100, int(float(cand["confidence"]))))
            except (TypeError, ValueError):
                del cand["confidence"]

    verdict_by_index, warnings = _match_judge_verdicts(raw_candidates, judge_data)

    suppressed: List[Dict[str, Any]] = []
    surviving: List[Dict[str, Any]] = []

    def change_of(f: Dict[str, Any]) -> Optional[FileChange]:
        return next((c for c in changes.get((f["repo"], f["file"]), ()) if c.pr_id == f["pr_id"]), None)

    def new_code_at(f: Dict[str, Any]) -> str:
        change = change_of(f)
        return change.added.get(f["line"], "").strip() if change else ""

    def suppress(f: Dict[str, Any], reason: str, note: str = "") -> None:
        suppressed.append(
            {
                "id": f.get("id", ""),
                "rule_id": f.get("rule_id", ""),
                "category": rk.infer_finding_category(f),
                "severity": f.get("severity", "LOW"),
                "repo": f.get("repo", ""),
                "file": f.get("file", ""),
                "line": int(f.get("line", 1) or 1),
                "title": f.get("title", ""),
                "drop_reason": reason,
                "challenge_note": note or f.get("challenge_note", ""),
            }
        )

    for cand_index, f in enumerate(raw_candidates):
        f["category"] = rk.infer_finding_category(f)
        if not str(f.get("rule_id") or "").strip():
            f["rule_id"] = _llm_rule_id(f)
        if f["category"] == "SECURITY":
            cwe_cat.enrich_security_finding(f)
        f.setdefault("confidence", 85 if f.get("evidence_tier") in ("T4", "T5") else 75)
        f.setdefault(
            "verification_status",
            "PROVEN" if f["confidence"] >= 85 else ("LIKELY" if f["confidence"] >= 65 else "NEEDS_HUMAN_CHECK"),
        )
        key = (f.get("repo", ""), f.get("file", ""))
        rid = str(f.get("rule_id", ""))
        is_lockfile_sec = key in lockfile_keys and f["category"] == "SECURITY"
        # Only deterministic (tool-origin) findings may claim to live outside the diff; the flags an LLM
        # lens can write into its JSON (`external_file`, `REV-PLATFORM*`, `pass_name`) are not trusted.
        is_external = (
            is_lockfile_sec
            or f.get("file") in ("(cross-repo)", "(slice)")
            or (
                f["origin"] == "tool"
                and (
                    bool(f.get("external_file"))
                    or rid.startswith("REV-PLATFORM")
                    or f.get("pass_name") == "Cross-repo platform impact"
                    or f.get("file") == "go.mod"
                )
            )
        )

        # Gate 2: Generated file / Linter-owned exclusion (allow SECURITY supply-chain/SCA hits on L8 lockfiles)
        if (
            key in all_gen
            and key not in suspect_gen
            and rid not in ("REV-GENERATED-EDIT", "REV-UNREAD-FILE")
            and not is_lockfile_sec
            and f["category"] != "SECURITY"
        ):
            suppress(f, "generated_or_linter", "Target file is L8 generated code without hand-edit markers.")
            continue
        if (
            f["category"] == "QUALITY"
            and f["severity"] in ("LOW", "MEDIUM")
            and LINTER_OWNED_RE.search(f"{f.get('title', '')} {f.get('why', '')}")
            and not rid.startswith("QUAL-")
        ):
            suppress(f, "generated_or_linter", "Formatting/lint concern already owned by CI linters.")
            continue

        # Gate 1: Diff & Line Grounding
        change = change_of(f)
        if not is_external and key not in changes and key not in suspect_gen and key not in all_gen:
            if not any(x.get("filename") == f.get("file") for x in slice_data.get("logic_files", [])):
                suppress(f, "hallucinated_path", f"Path `{f.get('repo')}/{f.get('file')}` not present in PR diff.")
                continue
            # The path is under review, but in another repo than the finding says: its line cannot be checked.
            f["verification_status"] = "NEEDS_HUMAN_CHECK"
            f["confidence"] = min(int(f.get("confidence", 75)), 64)
            f["challenge_note"] = (
                f"{f.get('challenge_note', '')} Repo `{f.get('repo')}` is not part of this review, so the line was not checked."
            ).strip()
        elif change:
            changed_lines = change.shown
            target_ln = int(f.get("line", 1) or 1)
            if changed_lines and target_ln not in changed_lines:
                # Snap within +-3 lines if close
                nearest = min(changed_lines, key=lambda x: abs(x - target_ln))
                if abs(nearest - target_ln) <= 3:
                    f["line"] = nearest
                else:
                    # Evidence that points outside the changed hunks is never PROVEN, whatever the severity.
                    f["verification_status"] = "NEEDS_HUMAN_CHECK"
                    f["confidence"] = min(int(f.get("confidence", 75)), 64)
                    if rk.EVIDENCE_RANK.get(str(f.get("evidence_tier")), 0) > rk.EVIDENCE_RANK["T3"]:
                        f["evidence_tier"] = "T3"
                    if f["category"] != "BIZ" and f["severity"] not in ("BLOCKER", "CRITICAL"):
                        # REVIEW.md line rule: untouched adjacent lines capped at LOW
                        f["severity"] = "LOW"
                        note = f"Downgraded to LOW: line {target_ln} is outside changed hunks."
                    else:
                        note = (
                            f"Line {target_ln} is outside changed hunks: severity kept, "
                            "but the evidence is not proven (needs human check)."
                        )
                    f["challenge_note"] = ((f.get("challenge_note", "") + " ").strip() + " " + note).strip()

        # Gate 5 (content): an LLM-supplied snippet must actually come from this file's diff
        if f["origin"] == "llm" and f.get("snippet") and change and change.hunks:
            if not _snippet_matches_diff(str(f["snippet"]), change.hunks):
                f["snippet"] = ""
                f["verification_status"] = "NEEDS_HUMAN_CHECK"
                f["confidence"] = min(int(f.get("confidence", 75)), 64)
                f["challenge_note"] = (
                    (f.get("challenge_note", "") + " ").strip()
                    + " LLM-supplied snippet did not match the diff; replaced with the actual diff excerpt."
                ).strip()

        # Gate 3: Historical Dismissal Suppression (Tricorder feedback loop)
        if not _is_protected_finding(f, rules):
            fp = rk.compute_finding_fingerprint(f)
            fp_coarse = rk.compute_finding_fingerprint_coarse(f)
            dismissed_n = by_fp.get(fp, 0) + (by_fp.get(fp_coarse, 0) if fp_coarse != fp else 0)
            if dismissed_n >= dismiss_min:
                suppress(
                    f,
                    "dismissed_pattern",
                    f"Auto-suppressed: fingerprint dismissed {dismissed_n} time(s) in feedback/dismissed.jsonl.",
                )
                continue
            matched_bp = next(
                (
                    bp
                    for bp in bot_patterns
                    if bp.get("example_signal")
                    and bp["example_signal"].lower() in f"{f.get('title', '')} {f.get('why', '')}".lower()
                    and bp.get("repository", "all").lower() in ("all", str(f.get("repo", "")).lower())
                ),
                None,
            )
            if matched_bp:
                suppress(
                    f,
                    "dismissed_pattern",
                    f"Matched `{matched_bp['name']}` ({matched_bp['confidence']}) in review-bot-patterns.md.",
                )
                continue
            rm = rule_metrics_by_id.get(str(f.get("rule_id") or "").upper())
            if rm and rm.get("health_status") in ("noisy", "watch"):
                f["rule_health"] = {
                    "status": str(rm["health_status"]),
                    "dismiss_rate": float(rm.get("dismiss_rate") or 0.0),
                    "decided": int(rm.get("decided") or 0),
                }
                if (
                    auto_downgrade_noisy
                    and rm.get("health_status") == "noisy"
                    and f.get("category") in ("QUALITY", "CORRECTNESS", "TEST")
                    and f.get("severity") in ("MEDIUM", "HIGH")
                ):
                    f["severity"] = "LOW"
                    f["challenge_note"] = (
                        (f.get("challenge_note", "") + " ").strip()
                        + f"Auto-downgraded to LOW: rule marked noisy ({int(f['rule_health']['dismiss_rate'] * 100)}% dismiss across {f['rule_health']['decided']} decision(s))."
                    ).strip()

        # Gate 4a: Adversarial Judge Verdict.
        # Tool-origin (deterministic scanner) and protected findings are LOCKED: the judge may annotate them
        # and flag them for a human, but can never drop them, change their severity/tier, or raise confidence.
        jv = verdict_by_index.get(cand_index)
        if jv:
            decision = str(jv.get("decision", "KEEP")).upper()
            locked = f["origin"] == "tool" or _is_protected_finding(f, rules)
            if "confidence" in jv:
                try:
                    jconf = max(0, min(100, int(float(jv["confidence"]))))
                except (TypeError, ValueError):
                    jconf = int(f["confidence"])
                if locked:
                    f["confidence"] = max(drop_conf, min(int(f["confidence"]), jconf))
                else:
                    f["confidence"] = jconf
            if jv.get("challenge_note"):
                f["challenge_note"] = str(jv["challenge_note"])
            new_sev = jv.get("new_severity") or jv.get("adjusted_severity")
            if (
                not locked
                and new_sev in rk.SEVERITY_ORDER
                and rk.SEVERITY_RANK[new_sev] >= rk.SEVERITY_RANK.get(f["severity"], 9)
            ):
                f["severity"] = new_sev
            new_tier = jv.get("new_evidence_tier") or jv.get("adjusted_evidence_tier")
            if (
                not locked
                and new_tier in rk.EVIDENCE_TIERS
                and rk.EVIDENCE_RANK[new_tier] <= rk.EVIDENCE_RANK.get(str(f.get("evidence_tier")), 0)
            ):
                f["evidence_tier"] = new_tier
            if decision == "DROP" or jv.get("verification_status") == "DROPPED":
                if locked:
                    f["verification_status"] = "NEEDS_HUMAN_CHECK"
                    f["challenge_note"] = (
                        "Judge proposed DROP (not applied to tool-origin/protected findings): "
                        + str(jv.get("challenge_note") or "no reason given")
                    )
                    surviving.append(f)
                    continue
                suppress(
                    f,
                    str(jv.get("drop_reason") or "disproved_by_judge"),
                    str(jv.get("challenge_note") or "Disproved by adversarial judge."),
                )
                continue
            if int(f["confidence"]) < drop_conf:
                suppress(
                    f,
                    "low_confidence",
                    f"Confidence {f['confidence']}% below drop threshold ({drop_conf}%).",
                )
                continue
            if jv.get("verification_status") in rk.VERIFICATION_STATUSES:
                if not locked or jv["verification_status"] in ("LIKELY", "NEEDS_HUMAN_CHECK", "UNVERIFIED"):
                    f["verification_status"] = jv["verification_status"]
            if locked and decision == "DOWNGRADE":
                f["verification_status"] = "NEEDS_HUMAN_CHECK"
        elif int(f.get("confidence", 75)) < drop_conf:
            suppress(
                f,
                "low_confidence",
                f"Confidence {f['confidence']}% below drop threshold ({drop_conf}%).",
            )
            continue

        surviving.append(f)

    # Gate 4b: Root-cause Deduplication (sliding proximity <= 5 lines; collapses cross-scanner same-CWE SECURITY hits; never collapses distinct BIZ findings!)
    deduped: List[Dict[str, Any]] = []
    for f in surviving:
        rule_family = str(f.get("rule_id") or f.get("category") or "GEN").upper()
        f_repo = str(f.get("repo", ""))
        f_file = str(f.get("file", ""))
        f_line = int(f.get("line", 1) or 1)
        f_reqs = set(f.get("req_ids") or [])
        f_title = str(f.get("title") or "").strip().lower()
        f_cwe = str(f.get("cwe") or "")

        match_idx = -1
        for idx, existing in enumerate(deduped):
            e_rule = str(existing.get("rule_id") or existing.get("category") or "GEN").upper()
            e_cwe = str(existing.get("cwe") or "")
            same_loc = (
                str(existing.get("repo", "")) == f_repo
                and str(existing.get("file", "")) == f_file
                and abs(int(existing.get("line", 1) or 1) - f_line) <= 5
                # Two PRs have two versions of a file, but one can contain the commits of the other.
                and (existing["pr_id"] == f["pr_id"] or (bool(new_code_at(f)) and new_code_at(f) == new_code_at(existing)))
            )
            if not same_loc:
                continue
            same_sec_cwe = (
                f.get("category") == "SECURITY"
                and existing.get("category") == "SECURITY"
                and bool(f_cwe and e_cwe and f_cwe == e_cwe)
                and str(f.get("scanner") or "builtin") != str(existing.get("scanner") or "builtin")
            )
            if e_rule == rule_family or same_sec_cwe:
                # Never collapse two distinct BIZ findings that target different requirements/titles
                if f.get("category") == "BIZ" or existing.get("category") == "BIZ":
                    e_reqs = set(existing.get("req_ids") or [])
                    e_title = str(existing.get("title") or "").strip().lower()
                    if (f_reqs and e_reqs and not (f_reqs & e_reqs)) or (
                        not (f_reqs & e_reqs) and f_title and e_title and f_title[:36] != e_title[:36]
                    ):
                        continue
                match_idx = idx
                break

        if match_idx < 0:
            deduped.append(f)
            continue

        existing = deduped[match_idx]
        merged_reqs = list(dict.fromkeys(list(existing.get("req_ids", [])) + list(f.get("req_ids", []))))
        new_better = (
            rk.SEVERITY_RANK.get(f["severity"], 9),
            -rk.EVIDENCE_RANK.get(f["evidence_tier"], 0),
            -int(f.get("confidence", 0)),
        ) < (
            rk.SEVERITY_RANK.get(existing["severity"], 9),
            -rk.EVIDENCE_RANK.get(existing["evidence_tier"], 0),
            -int(existing.get("confidence", 0)),
        )
        winner = f if new_better else existing
        loser = existing if new_better else f
        winner["req_ids"] = merged_reqs
        winner["merged_from"] = (
            list(winner.get("merged_from") or [])
            + list(loser.get("merged_from") or [])
            + [
                {
                    "id": str(loser.get("id") or ""),
                    "rule_id": str(loser.get("rule_id") or ""),
                    "scanner": str(loser.get("scanner") or ""),
                    "origin": str(loser.get("origin") or ""),
                    "severity": str(loser.get("severity") or ""),
                    "line": int(loser.get("line", 1) or 1),
                    "title": str(loser.get("title") or ""),
                }
            ]
        )
        if winner.get("category") == "SECURITY":
            corr = list(
                dict.fromkeys(
                    x
                    for x in [
                        *(winner.get("corroborated_by") or []),
                        *(loser.get("corroborated_by") or []),
                        str(winner.get("scanner") or ""),
                        str(loser.get("scanner") or ""),
                    ]
                    if x
                )
            )
            if len(corr) > 1:
                winner["corroborated_by"] = corr
                winner["confidence"] = min(99, max(int(winner.get("confidence") or 85), 95))
            if not winner.get("exploit_scenario") and loser.get("exploit_scenario"):
                winner["exploit_scenario"] = loser["exploit_scenario"]
        deduped[match_idx] = winner

    all_verified = deduped
    for f in all_verified:
        change = change_of(f)
        _hydrate_finding_snippet(f, change.hunks if change else ())

    def importance(x: Dict[str, Any]) -> Tuple[Any, ...]:
        return (
            rk.SEVERITY_RANK.get(x["severity"], 9),
            0 if x["category"] == "BIZ" else 1,
            -int(x.get("confidence", 0)),
            x["repo"],
            x["file"],
            rk.coerce_line(x.get("line")),
        )

    all_verified.sort(key=importance)

    # Re-assign stable unique IDs if collisions exist across lenses
    used_ids: Set[str] = set()
    seq_fix = 1
    for f in all_verified:
        fid = str(f.get("id", "")).strip()
        if not fid or fid in used_ids:
            while f"F-{seq_fix:02d}" in used_ids:
                seq_fix += 1
            fid = f"F-{seq_fix:02d}"
            f["id"] = fid
        used_ids.add(fid)

    # Round 2+ Incremental Delta Reconciliation (if previous review board supplied or referenced in slice)
    delta_ctx = slice_data.get("delta_context") if isinstance(slice_data.get("delta_context"), dict) else None
    resolved_prev_path = previous_review_path
    if resolved_prev_path is None and delta_ctx and delta_ctx.get("prev_review_path"):
        cand_prev = Path(str(delta_ctx["prev_review_path"]))
        if cand_prev.is_file():
            resolved_prev_path = cand_prev

    resolved_findings: List[Dict[str, Any]] = []
    delta_summary: Optional[Dict[str, Any]] = None
    if resolved_prev_path is not None and resolved_prev_path.is_file():
        try:
            prev_board = json.loads(resolved_prev_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise rk.ReviewKitError(f"could not read the previous review {resolved_prev_path}: {exc}") from exc
        if isinstance(prev_board, dict):
            all_verified, resolved_findings, delta_summary = dt_mod.reconcile_findings_delta(
                all_verified,
                prev_board,
                delta_context=delta_ctx,
                slice_data=slice_data,
                lens_outputs=lens_outputs,
                security_data=security_data,
                is_closed=lambda pf: bool(by_fp.get(rk.compute_finding_fingerprint(pf)))
                or any(dt_mod._findings_match(pf, s) for s in suppressed),
            )
            all_verified.sort(key=importance)

    # Enforce LOW cap
    kept_findings: List[Dict[str, Any]] = []
    low_seen = 0
    low_omitted = 0
    for f in all_verified:
        if f["severity"] == "LOW":
            if low_seen < low_cap:
                kept_findings.append(f)
                low_seen += 1
            else:
                low_omitted += 1
        else:
            kept_findings.append(f)

    # Merge domain artifacts from specialist lenses
    spec_coverage: List[Dict[str, Any]] = []
    business_truth_table: List[Dict[str, Any]] = []
    field_mapping_checks: List[Dict[str, Any]] = []
    variant_matrix = list(probe_data.get("variant_matrix", []))
    tour_patches: Dict[str, Dict[str, Any]] = {}
    blast_radius = {
        "cross_repo_consumers": list(probe_data.get("cross_repo_consumers", [])),
        "platform_checks": list(probe_data.get("platform_checks", [])),
        "sql_stub_pairs": list(probe_data.get("sql_stub_pairs", [])),
        "codebase_memory_traces": [],
        "safety_facts": [],
        "workspace_topology": dict(probe_data.get("workspace_topology") or {}),
    }
    lens_must_check: List[str] = []

    for lo in lens_outputs:
        spec_coverage.extend(lo.get("spec_coverage", []))
        business_truth_table.extend(lo.get("business_truth_table", []))
        field_mapping_checks.extend(lo.get("field_mapping_checks", []))
        if lo.get("variant_matrix"):
            variant_matrix = list(lo["variant_matrix"])
        for tp in lo.get("reading_tour_patches") or []:
            sid = _tour_patch_key(tp)
            if sid:
                tour_patches[sid] = tp
        brp = lo.get("blast_radius_patches", {})
        if isinstance(brp, dict):
            for bk in ("codebase_memory_traces", "safety_facts"):
                if brp.get(bk):
                    blast_radius[bk].extend(brp[bk])
        for mc in lo.get("human_must_check", []):
            if mc not in lens_must_check:
                lens_must_check.append(mc)

    # Support reading_tour_patches & human_must_check emitted directly by rk-brief (saves 1 subagent pass)
    if isinstance(brief_data, dict):
        for tp in brief_data.get("reading_tour_patches") or []:
            sid = _tour_patch_key(tp)
            if sid and sid not in tour_patches:
                tour_patches[sid] = tp
        for mc in brief_data.get("human_must_check") or []:
            if mc and mc not in lens_must_check:
                lens_must_check.append(mc)

    brand = dict(rules.get("brand") or {"name": "PR Review Kit", "short": "RK", "ui_lang": "vi"})
    is_en = str(brand.get("ui_lang") or "vi").strip().lower().startswith("en")

    # Seed spec_coverage from spec-contract if spec exists but no biz lens populated rows yet
    if spec_data and not spec_coverage:
        for req in spec_data.get("requirements", []):
            spec_coverage.append(
                {
                    "req_id": req["id"],
                    "category": req.get("category", "functional"),
                    "requirement": f"{req['title']} — {req['statement']}" if req["title"] != req["statement"] else req["statement"],
                    "source_ref": req.get("source_ref", ""),
                    "status": "UNVERIFIABLE",
                    "code_evidence": "Run rk-biz to verify automatically" if is_en else "Chạy rk-biz để đối chiếu tự động",
                    "test_evidence": "—",
                    "finding_ids": [],
                    "note": f"Priority: {req.get('priority', 'MUST')}",
                }
            )
    if spec_data and not field_mapping_checks:
        for fm in spec_data.get("field_mappings", []):
            field_mapping_checks.append(
                {
                    "screen_item": fm.get("screen_item", ""),
                    "db_target": fm.get("db_path") or f"{fm.get('db_table', '')}.{fm.get('db_column', '')}".strip("."),
                    "required_spec": "MUST" if fm.get("required") is True else ("OPTIONAL" if fm.get("required") is False else "—"),
                    "code_mapping": "Pending rk-biz",
                    "status": "UNVERIFIABLE",
                    "note": fm.get("note", ""),
                }
            )

    # Gate 5: Compute Dual Scorecards & Verdict
    scorecards = compute_scorecards(
        all_verified,
        spec_data,
        spec_coverage,
        business_truth_table,
        field_mapping_checks,
    )

    counts = {s: 0 for s in rk.SEVERITY_ORDER}
    cat_counts = {c: 0 for c in rk.FINDING_CATEGORIES}
    for f in all_verified:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        cat_counts[f["category"]] = cat_counts.get(f["category"], 0) + 1

    prod_loc = int(slice_data.get("stats", {}).get("prod_loc", slice_data.get("stats", {}).get("real_loc", 0)))
    unchecked = [str(x) for x in (security_data or {}).get("unchecked") or []]
    highest = rk.severity_max([f["severity"] for f in all_verified]) if all_verified else "CLEAN"
    biz_card = scorecards["business_accuracy"]
    if biz_card["status"] == "NO_SPEC" and not biz_card["spec_sources_count"]:
        biz_card["summary"] = _why_no_spec(slice_data, spec_data, is_en)
    has_biz_blocker = (
        biz_card.get("missing_reqs", 0) > 0
        or any(f["category"] == "BIZ" and f["severity"] in ("BLOCKER", "CRITICAL") for f in all_verified)
    )

    if counts["BLOCKER"] > 0:
        v_status = "DO_NOT_MERGE"
        v_headline = (
            f"Do not merge — {counts['BLOCKER']} BLOCKER finding(s) must be resolved"
            if is_en
            else f"Chặn merge — {counts['BLOCKER']} BLOCKER cần xử lý dứt điểm"
        )
    elif counts["CRITICAL"] > 0 or has_biz_blocker:
        v_status = "NEEDS_CHANGES"
        if is_en:
            v_headline = (
                f"Changes requested — {counts['CRITICAL']} CRITICAL"
                + (f", {biz_card['missing_reqs']} missing REQ(s)" if biz_card.get("missing_reqs") else "")
                + (f", {biz_card['drift_reqs']} drifted REQ(s)" if biz_card.get("drift_reqs") else "")
            )
        else:
            v_headline = (
                f"Cần sửa — {counts['CRITICAL']} CRITICAL"
                + (f", {biz_card['missing_reqs']} REQ thiếu" if biz_card.get("missing_reqs") else "")
                + (f", {biz_card['drift_reqs']} REQ lệch nghiệp vụ" if biz_card.get("drift_reqs") else "")
            )
    elif counts["HIGH"] >= 2:
        v_status = "NEEDS_CHANGES"
        v_headline = (
            f"Changes requested — {counts['HIGH']} HIGH findings require resolution before merge"
            if is_en
            else f"Cần sửa — {counts['HIGH']} HIGH finding cần xác nhận trước khi merge"
        )
    elif counts["HIGH"] > 0 or counts["MEDIUM"] > 0:
        v_status = "APPROVE_WITH_NOTES"
        v_headline = (
            f"No blockers/criticals — {counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM note(s) to review"
            if is_en
            else f"Không có Blocker/Critical — còn {counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM cần lưu ý"
        )
    elif prod_loc >= 300 and not lens_outputs:
        v_status = "APPROVE_WITH_NOTES"
        v_headline = (
            f"Clean static baseline — walk the Reading Tour or run AI lenses for {prod_loc:,} prod LOC"
            if is_en
            else f"Sạch probe tĩnh — cần đọc Reading Tour / chạy full lens cho {prod_loc:,} prod LOC"
        )
    elif unchecked:
        v_status = "APPROVE_WITH_NOTES"
        v_headline = (
            f"Nothing found, but not everything was checked — {unchecked[0]}"
            if is_en
            else f"Không thấy lỗi, nhưng chưa kiểm tra hết — {unchecked[0]}"
        )
    else:
        v_status = "LOOKS_GOOD"
        v_headline = (
            "Clean on code quality & business checks — ready to approve"
            if is_en
            else "Sạch kiểm tra chất lượng & nghiệp vụ — sẵn sàng duyệt"
        )

    # Assemble Reading Tour with finding links & lens patches
    findings_by_file: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for f in kept_findings:
        findings_by_file[(f["repo"], f["file"])].append(f)

    reading_tour: List[Dict[str, Any]] = []
    for stop in slice_data.get("reading_tour", []):
        sc = dict(stop)
        patch = tour_patches.get(sc.get("id", ""))
        if patch:
            if patch.get("title"):
                sc["title"] = patch["title"]
            if patch.get("focus_checks"):
                sc["focus_checks"] = list(patch["focus_checks"])
        stop_findings: List[Dict[str, Any]] = []
        for sf in sc.get("files", []):
            in_file = findings_by_file.get((sf["repo"], sf["filename"]), [])
            stop_findings.extend(x for x in in_file if x["pr_id"] in ("", sf.get("pr_id")))
        sc["finding_ids"] = [x["id"] for x in stop_findings]
        sc["highest_severity"] = (
            rk.severity_max([x["severity"] for x in stop_findings]) if stop_findings else "CLEAN"
        )
        checks = list(sc.get("focus_checks", []))
        for x in stop_findings[:3]:
            note = f"[{x['severity']} · {x['category']}] {x['title']} ({x['file'].split('/')[-1]}:{x['line']})"
            if note not in checks:
                checks.append(note)
        if not checks:
            checks.append(sc.get("why_read", "Review logic correctness and edge cases."))
        sc["focus_checks"] = checks
        reading_tour.append(sc)

    human_must_check = list(lens_must_check)
    for f in [x for x in kept_findings if x["severity"] in ("BLOCKER", "CRITICAL", "HIGH")][:3]:
        item = f"[{f['severity']} · {f['category']} · {f['confidence']}%] {f['title']} — `{f['file']}:{f['line']}`"
        if item not in human_must_check:
            human_must_check.append(item)
    if biz_card["status"] == "NO_SPEC" and len(human_must_check) < 4:
        human_must_check.append(_why_no_spec(slice_data, spec_data, is_en))
    if not human_must_check:
        human_must_check.append(
            "Walk the Guided Reading Tour starting from Stop 1 (Contracts / Core Logic)."
            if is_en
            else "Đọc lần lượt theo Reading Tour từ Chặng 1 (Contract / Core Logic)."
        )

    mode = (
        "verified-ai-review"
        if (lens_outputs and judge_data)
        else ("full-ai-review" if lens_outputs else "deterministic-baseline")
    )

    spec_sources = list((spec_data or {}).get("sources", []))
    for u in (spec_data or {}).get("unavailable_sources", []):
        spec_sources.append(
            {
                "type": u.get("type", "link"),
                "title": u.get("ref", "")[:80],
                "ref": u.get("ref", ""),
                "status": "unavailable",
                "note": u.get("reason", ""),
            }
        )

    resolved_perspective = (
        perspective
        if perspective in rk.REVIEW_PERSPECTIVES
        else str(slice_data.get("review_perspective") or "self")
    )
    if resolved_perspective not in rk.REVIEW_PERSPECTIVES:
        resolved_perspective = "self"

    baseline_brief = build_baseline_ticket_brief(
        slice_data=slice_data,
        probe_data=probe_data,
        spec_data=spec_data,
        findings=kept_findings,
        perspective=resolved_perspective,
        rules=rules,
    )
    ticket_brief = merge_ticket_brief(baseline_brief, brief_data)

    sec_surface = cp.compute_security_surface(slice_data, probe_data, security_data)
    cwe_counts: Dict[str, int] = defaultdict(int)
    owasp_counts: Dict[str, int] = defaultdict(int)
    scanner_counts: Dict[str, int] = defaultdict(int)
    sca_vulns_count = 0
    for f in all_verified:
        if f.get("category") == "SECURITY":
            if f.get("cwe"):
                cwe_counts[str(f["cwe"])] += 1
            if f.get("owasp"):
                owasp_counts[str(f["owasp"])] += 1
            scanner_counts[str(f.get("scanner") or "builtin")] += 1
            if str(f.get("rule_id") or "").upper() == "SEC-DEP-VULN":
                sca_vulns_count += 1
    ai_sec_ran = any(
        isinstance(lo, dict) and str(lo.get("lens") or "").lower() in ("sec", "security", "rk-sec")
        for lo in lens_outputs
    )
    security_posture: Dict[str, Any] = {
        "surface_score": int(sec_surface.get("score") or 0),
        "triggers": list(sec_surface.get("triggers") or []),
        "scanners": list((security_data or {}).get("scanner_status") or [{"scanner": "builtin-diff-sec", "kind": "builtin", "status": "ran"}]),
        "total_security_findings": int(cat_counts.get("SECURITY", 0)),
        "cwe_counts": dict(sorted(cwe_counts.items())),
        "owasp_counts": dict(sorted(owasp_counts.items())),
        "scanner_counts": dict(sorted(scanner_counts.items())),
        "sca_vulns_count": sca_vulns_count,
        "sarif_out_of_diff_filtered": int((security_data or {}).get("sarif_out_of_diff_filtered") or 0),
        "ai_sec_lens_ran": ai_sec_ran,
        "exploit_judge_ran": bool(judge_data),
    }

    board = {
        "schema": "review-kit.board.v1",
        "profile_id": str(rules.get("id") or "default"),
        "project_brand": brand,
        "review_id": slice_data["review_id"],
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": slice_data["title"],
        "mode": mode,
        "review_tier": resolved_tier,
        "review_perspective": resolved_perspective,
        "ticket_brief": ticket_brief,
        "verdict": {
            "status": v_status,
            "highest_severity": highest,
            "headline": v_headline,
            "human_must_check": human_must_check[:5],
        },
        "scorecards": scorecards,
        "security_posture": security_posture,
        "prs": [
            {
                "id": p["id"],
                "repo": p["repo"],
                "number": p["number"],
                "url": p.get("url", ""),
                "title": p.get("title", ""),
                "author": p.get("author", ""),
                "base": p.get("base", ""),
                "head": p.get("head", ""),
                "sha": p.get("sha", ""),
                "jira_keys": p.get("jira_keys", []),
                "real_loc": p.get("real_loc", 0),
                "generated_loc": p.get("generated_loc", 0),
                "noise_pct": p.get("noise_pct", 0.0),
            }
            for p in slice_data.get("prs", [])
        ],
        "summary": {
            **slice_data.get("stats", {}),
            "severity_counts": counts,
            "category_counts": cat_counts,
            "low_omitted_count": low_omitted,
            "suppressed_count": len(suppressed),
            "total_findings": len(all_verified),
        },
        "impact_vector": probe_data.get("impact_vector", []),
        "architecture_flow": probe_data.get("architecture_flow", []),
        "reading_tour": reading_tour,
        "generated_files": slice_data.get("generated_files", []),
        "diff_lines": slice_data.get("diff_lines", {}),
        "findings": kept_findings,
        "suppressed_findings": suppressed,
        "low_omitted_count": low_omitted,
        "blast_radius": blast_radius,
        "variant_matrix": variant_matrix,
        "spec_sources": spec_sources,
        "spec_coverage": spec_coverage,
        "business_truth_table": business_truth_table,
        "field_mapping_checks": field_mapping_checks,
    }
    if warnings:
        board["warnings"] = warnings
    if delta_summary is not None:
        board["delta_summary"] = delta_summary
        board["resolved_findings"] = resolved_findings

    errs = rk.validate_review_payload(board, low_cap=low_cap)
    if errs:
        raise rk.ReviewKitError("verified review board failed validation:\n- " + "\n- ".join(errs))
    return board


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Run the 5-gate Verification Firewall and assemble a Dual-Scorecard review-kit.board.v1 JSON."
    )
    ap.add_argument("--slice", required=True, help="Path to review-kit.slice.v1 JSON")
    ap.add_argument("--probe", required=True, help="Path to rk probe output JSON")
    ap.add_argument("--quality", help="Optional path to rk quality output JSON")
    ap.add_argument("--security", help="Optional path to rk security output JSON")
    ap.add_argument("--spec", help="Optional path to review-kit.spec.v1 JSON")
    ap.add_argument("--lens", action="append", default=[], help="Path to specialist review-kit.lens.v1 JSON (repeatable)")
    ap.add_argument("--judge", help="Optional path to review-kit.judge.v1 JSON")
    ap.add_argument("--brief", help="Optional path to review-kit.brief.v1 JSON from rk-brief")
    ap.add_argument("--brief-md", help="Optional destination path for standalone Markdown ticket-brief.md")
    ap.add_argument("--since-run", help="Optional prior review.json path for Round 2+ delta reconciliation")
    ap.add_argument("--tier", choices=["auto", "quick", "standard", "deep"], default="auto")
    ap.add_argument("--perspective", choices=["auto", "peer", "self"], default="auto")
    ap.add_argument("--dismissed", help="Path to dismissed.jsonl (default: profile state dir)")
    ap.add_argument("--metrics", help="Path to feedback/metrics.json (default: next to dismissed.jsonl)")
    ap.add_argument("--bot-patterns", help="Path to review-bot-patterns.md (optional)")
    ap.add_argument(
        "--fail-on",
        choices=["none", "blocker", "critical", "high", "medium", "low"],
        default="none",
        help="Optional CI exit gate: exit 1 if any verified finding meets or exceeds this severity",
    )
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--workspace", help="Optional local workspace root")
    ap.add_argument("--no-audit-log", action="store_true", help="Skip appending to monthly audit ledger")
    ap.add_argument("--out", help="Destination review board JSON (defaults to stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    from core import exporters

    args = parse_args(argv)

    def load_json_opt(p: Optional[str], label: str) -> Optional[Dict[str, Any]]:
        if not p:
            return None
        path = Path(p)
        if not path.is_file():
            raise rk.ReviewKitError(f"{label} JSON not found: {path}")
        return json.loads(path.read_text(encoding="utf-8"))

    slice_data = load_json_opt(args.slice, "slice")
    probe_data = load_json_opt(args.probe, "probe")
    quality_data = load_json_opt(args.quality, "quality")
    security_data = load_json_opt(args.security, "security")
    spec_data = load_json_opt(args.spec, "spec")
    judge_data = load_json_opt(args.judge, "judge")
    brief_data = load_json_opt(args.brief, "brief")
    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        recorded_id=(slice_data or {}).get("profile_id"),
        pr_refs=(slice_data or {}).get("prs") or (),
    )
    if judge_data:
        jerrs = rk.validate_judge_verdicts(judge_data)
        if jerrs:
            raise rk.ReviewKitError("invalid judge verdicts: " + "; ".join(jerrs))
    if brief_data:
        berrs = rk.validate_ticket_brief(brief_data)
        if berrs:
            raise rk.ReviewKitError("invalid ticket brief: " + "; ".join(berrs))

    lenses: List[Dict[str, Any]] = []
    for lp in args.lens:
        ld = load_json_opt(lp, "lens")
        assert ld is not None
        lerrs = rk.validate_lens_output(ld)
        if lerrs:
            raise rk.ReviewKitError(f"invalid lens output ({lp}): " + "; ".join(lerrs))
        lenses.append(ld)

    dismissed_path = (
        Path(args.dismissed)
        if args.dismissed
        else (rk.get_profile_state_dir(rules) / "dismissed.jsonl")
    )
    metrics_path = Path(args.metrics) if args.metrics else None
    prev_rev_path = Path(args.since_run).expanduser() if args.since_run else None
    bot_rel = str((rules.get("ssot") or {}).get("bot_patterns") or "").strip()
    ws = Path(args.workspace) if args.workspace else None
    bot_path = (
        Path(args.bot_patterns)
        if args.bot_patterns
        else (rk.resolve_workspace_path(bot_rel, rules, workspace_root=ws) if bot_rel else None)
    )

    assert slice_data is not None and probe_data is not None
    board = verify_and_assemble(
        slice_data=slice_data,
        probe_data=probe_data,
        rules=rules,
        quality_data=quality_data,
        security_data=security_data,
        spec_data=spec_data,
        lens_outputs=lenses,
        judge_data=judge_data,
        brief_data=brief_data,
        tier=args.tier,
        perspective=args.perspective,
        dismissed_path=dismissed_path,
        bot_patterns_path=bot_path,
        metrics_path=metrics_path,
        previous_review_path=prev_rev_path,
    )
    for warning in board.get("warnings") or []:
        sys.stderr.write(f"warning: {warning}\n")
    if args.brief_md:
        bm_path = Path(args.brief_md)
        bm_path.parent.mkdir(parents=True, exist_ok=True)
        bm_path.write_text(render_ticket_brief_md(board), encoding="utf-8")
    out_text = json.dumps(board, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text + "\n", encoding="utf-8")
    else:
        print(out_text)

    if not args.no_audit_log:
        from core import audit_logger as al

        al.record_verify_event(
            board,
            lenses_used=[str(lo.get("lens") or "") for lo in lenses if isinstance(lo, dict)],
            judge_used=bool(judge_data),
        )

    if args.fail_on != "none":
        failed, cnt = exporters.check_fail_on_gate(board, args.fail_on)
        if failed:
            sys.stderr.write(
                f"CI gate FAILED: {cnt} finding(s) at or above severity {args.fail_on.upper()}\n"
            )
            return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
