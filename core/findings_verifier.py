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
