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
import functools
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import context_pack as cp
from core import cwe_catalog as cwe_cat
from core import rk_common as rk
from core import secret_patterns
from core import spec_ingest
from core.doc_links import design_key, read_link
from core.file_changes import FileChange, change_at, index_changes
from core.source_refs import Sources
from core.spec_answers import SpecAnswers, db_target


PATH_WITH_LINE_RE = re.compile(r"(.+?)(?::|#L)(\d{1,9})(?:[-:,]L?\d+)*")  # `svc/user.go:39`, `svc/user.go#L39-L41`
LINTER_OWNED_RE = re.compile(
    r"\b(gofmt|goimports|gci|tagalign|prettier|whitespace|trailing\s+space|semicolon|import\s+order|indentation\s+style)\b",
    re.IGNORECASE,
)


BOARD_PR_FIELDS: Dict[str, Any] = {
    "id": "", "repo": "", "number": 0, "url": "", "title": "", "author": "", "base": "", "head": "", "sha": "",
    "jira_keys": [], "real_loc": 0, "generated_loc": 0, "noise_pct": 0.0,
}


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

    if prod_loc < quick_max and not rk.has_spec(spec_data) and not p_findings:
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
    if str(path or "") in known_set:  # a real name can start with a space or contain a backslash
        return str(path)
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


def _lens_name(output: Dict[str, Any], number: int) -> str:
    return str(output.get("lens") or f"lens-{number}")


def _finding_name(origin: str, source: str, fid: Any) -> str:
    """How a judge verdict names a finding: `rk-audit:F-01` of a lens, `quality.json:F-01` of a scanner."""
    source = source.lower()
    return f"`{source}.json:{fid}`" if origin == "tool" else f"`rk-{source.replace('rk-', '')}:{fid}`"


def _lens_names(name: str) -> Set[str]:
    """`rk-audit`, `Audit`, `lens-audit.json` and `audit+quality` all name the lens `audit`."""
    parts = re.split(r"[^a-z]+", re.sub(r"\brk-|\blens-|\.json$", " ", name.lower()))
    return {"security" if part == "sec" else part for part in parts if part}


class _Judged(NamedTuple):
    """What the judge says, by the place of each candidate in the list."""

    verdicts: Dict[int, Dict[str, Any]]
    same_as: Dict[int, int]  # each duplicate, and the last finding in its row of duplicates: itself when nobody knows the one that it names
    warnings: List[str]


def _match_judge_verdicts(candidates: Sequence[Dict[str, Any]], judge_data: Optional[Dict[str, Any]]) -> _Judged:
    """Pair verdicts with candidates. One applies only when it names exactly one finding: two lenses can both emit `F-01`."""
    by_index: Dict[int, Dict[str, Any]] = {}
    warnings: List[str] = []
    ids = [str(cand.get("id") or "").strip().lower() for cand in candidates]

    def find(what: str, scope: str, fid: str) -> Optional[int]:
        """The finding with this name. Without one, or with several, there is a warning."""
        scope, fid = scope.strip(), fid.strip()
        if ":" in fid and fid.lower() not in ids:
            scope, fid = (part.strip() for part in fid.split(":", 1))
        hits = [i for i, name in enumerate(ids) if name == fid.lower()]
        if scope:
            # `rk-quality` and `lens-quality.json` are the lens, `quality.json` is the scanner, `quality` is either
            origins = {"llm"} if scope.lower().startswith(("rk-", "lens-")) else {"tool"} if scope.endswith(".json") else {"llm", "tool"}
            hits = [
                i for i in hits
                if candidates[i]["origin"] in origins and _lens_names(scope) & _lens_names(str(candidates[i]["source"]))
            ]
        if len(hits) == 1:
            return hits[0]
        options = ", ".join(_finding_name(candidates[i]["origin"], str(candidates[i]["source"]), fid) for i in hits)
        why = f"it could mean {options}" if hits else "no finding has that id and lens"
        warnings.append(f"Judge verdict {what} `{f'{scope}:{fid}' if scope else fid}` was not applied: {why}.")
        return None

    for verdict in (judge_data or {}).get("verdicts") or []:
        if isinstance(verdict, dict):
            at = find(f"{verdict.get('decision')} for", str(verdict.get("lens") or verdict.get("source") or ""), str(verdict.get("finding_id") or ""))
            if at is not None:
                by_index[at] = verdict
    named = {at: find("duplicate of", "", name) for at, verdict in sorted(by_index.items()) for name in rk.as_str_list(verdict.get("duplicate_of"))[:1] if not rk.says_nothing(name)}
    repeats = {at: main for at, main in named.items() if main is not None}

    def last_of(at: int) -> int:
        passed = {at}
        while repeats.get(at, at) not in passed:
            at = repeats[at]
            passed.add(at)
        return at

    return _Judged(by_index, {at: last_of(at) for at in named}, warnings)


def _is_drop(verdict: Dict[str, Any]) -> bool:
    return str(verdict.get("decision", "KEEP")).upper() == "DROP" or verdict.get("verification_status") == "DROPPED"


def _tour_patch_key(patch: Any) -> str:
    """Reading-tour patches are keyed by `stop_id` (canonical); legacy payloads used `id`."""
    if not isinstance(patch, dict):
        return ""
    return str(patch.get("stop_id") or patch.get("id") or "").strip()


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


SEVERITY_PENALTY = {"BLOCKER": 35, "CRITICAL": 22, "HIGH": 11, "MEDIUM": 5, "LOW": 2}
MATCHED = ("MATCH", "PASS", "COVERED")  # the status of a row in which the code does what the spec says
OUT_OF_SCOPE = "OUT_OF_SCOPE"  # the spec states it, and about something else than this change
STATUSES = (*rk.SPEC_STATUSES, *MATCHED[1:], "GAP")
MOST_FIELD_NAMES = 25  # of the fields that no result names
COST_OF_A_ROW = {"MISSING": 22, "GAP": 22, "DRIFT": 18, "SCOPE_CREEP": 8}
COST_OF_A_CHECK = {"MISSING": 10, "DRIFT": 10}


def _status(row: Dict[str, Any]) -> str:
    return str(row.get("status") or "").strip().upper()


def _read_status(said: Any) -> str:
    """The status that a lens means with `out of scope` or `MATCH (see note)`. Empty when it can be none of them, or two."""
    words = re.sub(r"[\s_-]+", "_", str(said or "").strip().upper())
    named = set(re.findall(rf"(?<![A-Z])(?:{'|'.join(STATUSES)})(?![A-Z])", words))
    return named.pop() if len(named) == 1 and words.startswith(tuple(named)) else ""


def _categories(card: Dict[str, Any]) -> List[str]:
    """The category of a card, and those of the findings that are merged into it: one defect can be about security and about the business."""
    return [rk.infer_finding_category(part) for part in (card, *(card.get("merged_from") or ()))]


def _cost_of_the_defects(
    findings: Sequence[Dict[str, Any]], biz_findings: Sequence[Dict[str, Any]], coverage: Sequence[Dict[str, Any]], checks: Sequence[Dict[str, Any]]
) -> int:
    """What the differences from the spec cost. A finding and the rows that name it are one defect, which costs as much as the worst of them."""
    known = {str(f.get("id")) for f in findings}
    finding_of = {rk.plain_req_id(req_id): str(f.get("id")) for f in biz_findings for req_id in rk.as_str_list(f.get("req_ids"))}
    costs: Dict[str, int] = defaultdict(int)
    for f in biz_findings:
        costs[str(f.get("id"))] = SEVERITY_PENALTY.get(_rated(f), 0) // 2
    for table, cost_of in ((coverage, COST_OF_A_ROW), (checks, COST_OF_A_CHECK)):
        for row in table:
            named = [*filter(known.__contains__, rk.as_str_list(row.get("finding_ids"))), finding_of.get(rk.plain_req_id(str(row.get("req_id") or "")))]
            named += [f"dropped {fid}" for fid in row.get("dropped_finding_ids") or []]
            defect = next(filter(None, named), None) or f"row {id(row)}"
            costs[defect] = max(costs[defect], cost_of.get(_status(row), 0))
    return sum(costs.values())


def _business_card(
    findings: Sequence[Dict[str, Any]],
    spec_data: Optional[Dict[str, Any]],
    spec_coverage: Sequence[Dict[str, Any]],
    business_truth_table: Sequence[Dict[str, Any]],
    field_mapping_checks: Sequence[Dict[str, Any]],
    answers: SpecAnswers,
) -> Dict[str, Any]:
    """How much of an independent spec the change meets. What nobody could verify does not lower the score, and what is about something else does not count."""
    biz_findings = [f for f in findings if "BIZ" in _categories(f)]
    documents = [s for s in (spec_data or {}).get("sources", []) if str(s.get("status")).startswith("parsed") and s.get("type") != "pr_body"]
    rows = [row for row in spec_coverage if _status(row) != OUT_OF_SCOPE]
    outside = len(spec_coverage) - len(rows)
    count = Counter(map(_status, rows))
    matched = sum(count[status] for status in MATCHED)
    missing = count["MISSING"] + count["GAP"]
    drift, partial, scope_creep, unverified = (count[s] for s in ("DRIFT", "PARTIAL", "SCOPE_CREEP", "UNVERIFIABLE"))
    checks = [*business_truth_table, *field_mapping_checks]
    checks_failed = sum(_status(row) in COST_OF_A_CHECK for row in checks)
    checks_met = 0 if rows else sum(_status(row) in MATCHED and answers.names_a_document(row.get("source_ref")) for row in checks)  # of a spec in prose
    total = len(rows) if spec_coverage else len((spec_data or {}).get("requirements", []))

    def card(status: str, summary: str, grade: str = "N/A", score: Optional[int] = None) -> Dict[str, Any]:
        return {
            "grade": grade,
            "score": score,
            "status": status,
            "summary": summary,
            "spec_sources_count": len(documents),
            "total_reqs": total,
            "matched_reqs": matched,
            "drift_reqs": drift,
            "missing_reqs": missing,
            "partial_reqs": partial,
            "unverified_reqs": unverified,
            "out_of_scope_reqs": outside,
            "scope_creep_count": scope_creep,
            "failed_checks": checks_failed,
        }

    if unverified == len(rows) and not (biz_findings or checks_failed or checks_met):
        is_aside = not rows and bool(outside or answers.aside) and not answers.not_named()
        if rows and answers.lens_ran or answers.has_own_spec() or rk.has_spec(spec_data) and not is_aside:
            stated = f" ({total} REQ)" if total else ""
            if is_aside:
                said = "nhưng `rk-biz` cho rằng không phần nào trong đó nói về thay đổi này."
            elif answers.lens_ran:
                said = "nhưng `rk-biz` chưa đối chiếu được yêu cầu nào với code."
            else:
                said = "chưa có yêu cầu nào được đối chiếu với code — chạy `rk-biz`."
            return card("PENDING_AUDIT", f"Đã đọc {len(documents)} tài liệu{stated}, {said}")
        # The PR description is the author's own claim, not an independent spec: it never earns a score by itself.
        total = 0
        nothing = f"Đã đọc {len(documents)} tài liệu, không phần nào trong đó nói về thay đổi này." if is_aside else "Chưa có tài liệu nào nói thay đổi này phải làm gì."
        return card("NO_SPEC", nothing)

    compared = len(rows) - scope_creep - unverified
    # When nothing was compared, only the findings below can lower the score.
    base = round((matched + 0.5 * partial + 0.7 * count["UNTESTED"]) / compared * 100) if compared else 100
    score = max(0, min(base, 100 - _cost_of_the_defects(findings, biz_findings, rows, checks)))
    severities = {f["severity"] for f in biz_findings}
    best = "D" if missing or "BLOCKER" in severities else "C" if drift or "CRITICAL" in severities else "A"
    grade = _letter_grade(score, max_grade=best)
    left_open = drift or missing or partial or scope_creep or unverified or checks_failed or biz_findings
    return card(
        "FAIL" if grade in ("D", "F") else "WARN" if left_open else "PASS",
        f"Grade {grade} ({score}/100)"
        + (f" · {matched}/{total} REQ khớp" if total else "")
        + (f" · {checks_met} mục khớp với spec" if checks_met else "")
        + (f" · {drift} DRIFT" if drift else "")
        + (f" · {missing} MISSING" if missing else "")
        + (f" · {scope_creep} scope creep" if scope_creep else "")
        + (f" · {checks_failed} mục khác với spec" if checks_failed else "")
        + (f" · {unverified} REQ chưa đối chiếu được" if unverified else "")
        + (f" · {outside} REQ của phần khác" if outside else ""),
        grade,
        score,
    )


def compute_scorecards(
    findings: List[Dict[str, Any]],
    spec_data: Optional[Dict[str, Any]],
    spec_coverage: List[Dict[str, Any]],
    business_truth_table: List[Dict[str, Any]],
    field_mapping_checks: List[Dict[str, Any]],
    answers: Optional[SpecAnswers] = None,
) -> Dict[str, Any]:
    """Compute Dual Scorecards: Code Quality (0..100, A..F), Business Accuracy (0..100, A..F or N/A),
    and separate Merge/Release Hygiene so branch/proto hygiene never unfairly drags Code Quality down."""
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
    def category_in_the_code(f: Dict[str, Any]) -> str:
        """The category that counts for the code. A defect that also another lens than `rk-biz` reports is one of the code too."""
        return next((category for category in _categories(f) if category != "BIZ"), "")

    cq_findings = [f for f in findings if category_in_the_code(f) and f.get("id") not in hygiene_ids]
    dim_buckets: Dict[str, List[Dict[str, Any]]] = {
        "Correctness & Data": [],
        "Security & Authz": [],
        "Architecture & Standards": [],
        "Test Adequacy": [],
    }
    for f in cq_findings:
        cat = category_in_the_code(f)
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
            by_rule[str(item.get("rule_id", item.get("id", "R")))].append(SEVERITY_PENALTY.get(_rated(item), 0))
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

    return {
        "code_quality": {
            "grade": cq_grade,
            "score": cq_score,
            "status": cq_status,
            "summary": cq_summary,
            "dimensions": dimensions,
        },
        "business_accuracy": _business_card(findings, spec_data, spec_coverage, business_truth_table, field_mapping_checks, answers or SpecAnswers(spec_data, [])),
        "merge_hygiene": {
            "status": h_status,
            "count": len(hygiene_findings),
            "summary": h_summary,
        },
    }


def _say_unread(spec_data: Optional[Dict[str, Any]], is_en: bool) -> str:
    unread = rk.describe_unread_specs(spec_data, by_title=True)
    return (
        f"Linked documents that nobody read: {unread}. Fix the access, raise the limit in the profile, or pass them with `--doc`, then run `rk prepare` again."
        if is_en
        else f"Tài liệu được liên kết mà chưa ai đọc: {unread}. Sửa quyền truy cập, nâng giới hạn trong profile, hoặc truyền chúng bằng `--doc`, rồi chạy lại `rk prepare`."
    )


def _why_no_spec(slice_data: Dict[str, Any], spec_data: Optional[Dict[str, Any]], is_en: bool) -> str:
    """Tell "nobody linked a spec" apart from a spec that could not be read, or that states no requirement."""
    empty = [
        str(s.get("title") or s.get("ref") or "")
        for s in (spec_data or {}).get("sources") or []
        if s.get("status") == "parsed_empty" and s.get("type") != "pr_body" and s.get("from") != "background"
    ]
    keys = (slice_data.get("signals") or {}).get("primary_jira_keys") or []
    if rk.unread_specs(spec_data):
        return _say_unread(spec_data, is_en)
    if empty:
        names = ", ".join(rk.first_of(empty, 3))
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
        if sc_name and sc_name not in screens:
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

    requirements = [(str(rq.get("title") or rq.get("statement") or ""), rq) for rq in (spec_data or {}).get("requirements") or []]
    rules_of_spec = [(f"{br.get('rule_name', '')}: {br.get('expected_outcome', '')}".strip(": "), br) for br in (spec_data or {}).get("business_rules") or []]
    stated = [{"rule": rk.shorten(said, 200), "source_ref": str(row.get("source_ref") or "")} for said, row in rules_of_spec if said]
    most = 6 if stated else 5
    stated = stated or [{"rule": rk.shorten(said, 200), "source_ref": str(row.get("source_ref") or "")} for said, row in requirements]
    # The last row says how many more there are, and where the next one stands.
    key_rules = [*stated[:most], *({"rule": f"+{len(stated) - most}", "source_ref": row["source_ref"]} for row in stated[most : most + 1])]

    # Figma highlights seeded from figma_targets + ui_states
    ui_states = (spec_data or {}).get("ui_states") or []
    figma_highlights: List[Dict[str, Any]] = []

    def is_of(row: Dict[str, Any], target: Dict[str, Any], node: str) -> bool:
        """Whether a design has a row. In a contract of an older kit no row says its design: the node or the screen does, and a whole file has all rows."""
        if row.get("design") is not None:
            return bool(row["design"] == design_key(str(target.get("url") or ""), target.get("items_json_path")))
        by_place = node in str(row.get("figma_node") or "") if node else bool(target.get("url"))
        return by_place or str(row.get("screen") or "") == str(target.get("screen_hint") or "")

    for ft in (spec_data or {}).get("figma_targets") or []:
        nid = str(ft.get("normalized_node_id") or ft.get("node_id") or "")
        matched_ui = [u for u in ui_states if is_of(u, ft, nid)]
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

    surfaces = {"API / Contract": ops, "Backend Service": services, "DB Tables": signals.get("db_tables"), "FE Routes / Modules": signals.get("routes")}
    key_surfaces = [{"kind": kind, "detail": ", ".join(rk.first_of([f"`{name}`" for name in names], 6))} for kind, names in surfaces.items() if names]
    if not key_surfaces:
        key_surfaces.append({"kind": "Diff Scope", "detail": f"{stats.get('logic_files', 0)} logic file(s), {prod_loc:,} prod LOC, {test_loc:,} test LOC"})

    pr_body = str(p0.get("body") or "").strip()
    pr_claimed = rk.shorten(re.sub(r"\s+", " ", pr_body), 220) if pr_body else "(Mô tả PR trống hoặc rất ngắn — cần đối chiếu trực tiếp diff với Jira/Confluence)"
    if any("BIZ" in _categories(f) for f in findings):
        intent_status = "DRIFT_DETECTED"
    elif len(pr_body) < 40:
        intent_status = "SPARSE_PR_DESC"
    else:
        # Only `rk-brief` compares the description with the diff.
        intent_status = "NOT_COMPARED"

    severe = [f"[{f['severity']}] {f['title']} (`{f['file']}:{f.get('line', 1)}`)" for f in findings if f.get("severity") in ("BLOCKER", "CRITICAL")]
    risk_callouts = rk.first_of(severe, 4)

    reviewer_questions: List[Dict[str, Any]] = []
    for f in findings:
        if "BIZ" in _categories(f) or f.get("verification_status") == "NEEDS_HUMAN_CHECK":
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

    layers = sum(1 for node in probe_data.get("architecture_flow") or [] if node.get("touched"))
    in_scope = rk.first_of([rk.shorten(row["title"], 120) for _, row in requirements if row.get("title")], 5)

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
            "user_flow": [],  # the steps of a flow are for `rk-brief` to find
            "key_business_rules": key_rules,
            "in_scope": in_scope,
            "out_of_scope": [],
            "ui_figma_highlights": figma_highlights,
        },
        "tech_summary": {
            "what_changed": f"Chạm {stats.get('logic_files', 0)} file logic ({prod_loc:,} prod LOC · {test_loc:,} test LOC · ẩn {gen_loc:,} gen LOC) trên {', '.join(repos) or 'repo'}.",
            "data_flow": [],
            "key_surfaces": key_surfaces,
            "author_intent_vs_diff": {
                "status": intent_status,
                "pr_claimed": pr_claimed,
                "diff_actual": f"Diff chạm {layers} tầng kiến trúc, có {len(findings)} finding(s) sau lọc nhiễu.",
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


def _field_text(value: Any) -> str:
    """What a model wrote into a field, as the one text that the contract asks for."""
    if isinstance(value, dict):
        value = _brief_text(value) or list(value.values())
    return ", ".join(rk.as_str_list(value)).strip()


def _one_line(text: Any) -> str:
    """A text of a model without line breaks and without characters that a terminal obeys."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text or "")).split())


def _table_rows(value: Any, field: str) -> List[Dict[str, Any]]:
    """The rows that a model wrote for a table of the page. A plain text becomes a row with this one field."""
    return [x if isinstance(x, dict) else {field: str(x)} for x in (value if isinstance(value, list) else [value]) if x]


BRIEF_CHANGES = {"new": "mới", "changed": "đổi", "removed": "bỏ", "same": "giữ nguyên"}


# What a row says besides its text. A field with any other name is taken for the text.
_ROW_FACTS = {"actor", "before", "change", "source_ref", "scope", "status", "tier", "proof", "undo", "one_way", "doubt"}


def _text_rows(value: Any, main: str, *details: str) -> List[Dict[str, Any]]:
    """The rows that a model wrote for a table of the page, all in plain text, and what each one is about in the field `main`.

    A model can call that field something else, or fill in only one of the `details`. Then no text is lost.
    """
    if isinstance(value, dict) and main not in value:
        lists = [v for k, v in value.items() if isinstance(v, list) and k not in _ROW_FACTS]
        value = lists[0] if len(lists) == 1 else value  # `{"steps": [...]}`
    rows = []
    for row in _table_rows(value, main):
        texts = {k: _field_text(v) if k == "source_ref" else secret_patterns.redact(_field_text(v)) for k, v in row.items()}
        if not texts.get(main) or texts[main].isdigit():  # `{"step": 1, "title": "Pays"}` is about `Pays`
            names = [k for k, text in texts.items() if text and not text.isdigit() and k not in _ROW_FACTS and k not in details]
            names = names or [k for k in details if texts.get(k)][:1]
            texts[main] = ": ".join(texts.pop(k) for k in names) or texts.get(main, "")
        if "change" in texts:
            texts["change"] = texts["change"].lower()
        if texts[main]:
            rows.append(texts)
    return rows


def _is_one_way(said: Any) -> bool:
    """Whether a step of the rollout cannot be undone. Anything but a plain no counts: such a step must not look harmless."""
    return not re.fullmatch(r"(?:false|no|không|0|none|null|n/a)?(?:\s*[,.;(–—-].*)?", str(said or "").strip().lower(), re.DOTALL)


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
        bz["user_flow"] = _text_rows(bz.get("user_flow"), "action", "response")
        bz["key_business_rules"] = _text_rows(bz.get("key_business_rules"), "rule")
        for k in ("in_scope", "out_of_scope", "ui_figma_highlights"):
            if k in bz and isinstance(bz[k], (str, dict)):
                bz[k] = [bz[k]]
            elif k in bz and not isinstance(bz[k], list):
                bz[k] = []
        for k in ("in_scope", "out_of_scope"):
            if isinstance(bz.get(k), list):
                bz[k] = [_brief_text(x) for x in bz[k] if _brief_text(x)]
        if "ui_figma_highlights" in bz:
            bz["ui_figma_highlights"] = [{**x, "note": x.get("note") or x.get("summary") or ""} for x in bz["ui_figma_highlights"] if isinstance(x, dict)]
        nb["biz_summary"] = bz
    if isinstance(nb.get("tech_summary"), dict):
        ts = dict(nb["tech_summary"])
        ts["data_flow"] = _text_rows(ts.get("data_flow"), "step", "detail")
        surfaces = ts.get("key_surfaces")
        ts["key_surfaces"] = [x for x in (surfaces if isinstance(surfaces, list) else [surfaces]) if isinstance(x, dict)]
        aid = ts.pop("author_intent_vs_diff", None)
        if isinstance(aid, dict):
            ts["author_intent_vs_diff"] = {**aid, "risk_callouts": rk.as_str_list(aid.get("risk_callouts"))}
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


def _file_and_node(design: Dict[str, Any]) -> Tuple[str, str]:
    """What makes a design one of its own: the first page of every file in Figma has the same node, and a link to a whole file has none."""
    link = read_link(str(design.get("url") or ""))
    file, _, node = link.name.partition("/") if link.kind == "figma" else ("", "", "")
    said = rk.normalize_figma_node_id(str(design.get("node") or ""))
    return file, node if said in ("", "root") else said


def _same_design(said: Dict[str, Any], designs: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The design that a row of the brief is about. Without its file or its node, the name of the screen has to tell."""
    file, node = _file_and_node(said)
    same = [design for design in designs if (file or _file_and_node(design)[0], node) == _file_and_node(design)] if file or node else list(designs)
    if len(same) > 1 or not (file or node):
        same = [design for design in same if design.get("screen") == said.get("screen")]
    return same[0] if len(same) == 1 else None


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
            if v or k in ("in_scope", "out_of_scope"):  # an empty list is an answer: `rk-brief` found nothing about the scope
                bz[k] = v
        # The brief has a sentence for some designs. What the kit knows of these stays, such as the picture, and the others are listed after them.
        said_of = [(fg, _same_design(fg, base_fgs)) for fg in llm_brief["biz_summary"].get("ui_figma_highlights") or []]
        named = [design for _, design in said_of]
        bz["ui_figma_highlights"] = [
            *({**(design or {}), **{key: value for key, value in fg.items() if value not in (None, "", [])}} for fg, design in said_of),
            *(design for design in base_fgs if not any(design is other for other in named)),
        ]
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


BRIEF_DOUBTS = {"not_found": "không tìm thấy nguồn", "guess": "suy đoán", "not_in_code": "chưa thấy trong code"}


def _md_row(bullet: str, text: str, row: Dict[str, Any]) -> List[str]:
    """A step or a rule: what changes, where it comes from, what is not certain, and how it was before."""
    text, ref, before, change = map(_one_line, (text, row.get("source_ref"), row.get("before"), row.get("change")))
    doubt, bare_ref = BRIEF_DOUBTS.get(str(row.get("doubt"))), ref.replace("`", "")
    notes = [BRIEF_CHANGES.get(change, change), ref and f"nguồn: `{bare_ref}`", doubt and f"**{doubt}**"]
    line = f"  {bullet} {text}" + (f" *({'; '.join(note for note in notes if note)})*" if any(notes) else "")
    return [line, f"{' ' * (len(bullet) + 3)}- Trước đây: {before}"] if before else [line]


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
        for n, step in enumerate(_table_rows(bz["user_flow"], "action"), 1):
            text = ": ".join(step[k] for k in ("actor", "action") if step.get(k)) + (f" → {step['response']}" if step.get("response") else "")
            lines.extend(_md_row(f"{n}.", text, step))
    rules = _table_rows(bz.get("key_business_rules") or [], "rule")
    for title, group in (
        ("Quy tắc nghiệp vụ trọng yếu", [r for r in rules if not r.get("doubt")]),
        ("Quy tắc chưa có spec xác nhận", [r for r in rules if r.get("doubt")]),
    ):
        if group:
            lines.append(f"- **{title}:**")
        for r in group:
            lines.extend(_md_row("-", r.get("rule", ""), r))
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
        lines.append("- **Data / Execution Flow:**")
        for n, step in enumerate(_table_rows(ts["data_flow"], "step"), 1):
            lines.extend(_md_row(f"{n}.", ": ".join(step[k] for k in ("step", "detail") if step.get(k)), step))
    if ts.get("key_surfaces"):
        lines.append("- **Bề mặt kỹ thuật chính:**")
        for ks in ts["key_surfaces"]:
            lines.append(f"  - **{ks.get('kind', '')}:** {ks.get('detail', '')}")
    if aid:
        lines.extend([
            "",
            f"### Author Intent vs Diff (`{aid.get('status', 'NOT_COMPARED')}`)",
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
            ref = str(row.get("ref") or "")
            title = row.get("title") or ref
            link_cell = f"[{title}]({ref})" if ref.startswith("http") else title
            lines.append(
                f"| Hop {row.get('hop', 1)} | `{row.get('source_type', '')}` | {link_cell} | {row.get('how_found', '')} | `{row.get('status', '')}` |"
            )

    lines.append("")
    return "\n".join(lines)


class _Firewall:
    """Decides which findings reach the board. `suppressed` holds the others, each with the reason."""

    def __init__(
        self,
        slice_data: Dict[str, Any],
        rules: Dict[str, Any],
        *,
        dismissed: Dict[str, int],
        bot_patterns: List[Dict[str, str]],
        rule_metrics: Dict[str, Dict[str, Any]],
    ) -> None:
        def files(name: str) -> Set[Tuple[str, str]]:
            return {(str(x.get("repo") or ""), str(x.get("filename") or "")) for x in slice_data.get(name) or [] if isinstance(x, dict)}

        self.slice_data, self.rules = slice_data, rules
        self.changes = index_changes(slice_data.get("logic_files") or [])
        self.generated, self.suspect = files("generated_files"), files("suspect_generated")
        self.lockfiles = files("lockfile_security_diffs")
        self.files_by_repo: Dict[str, Set[str]] = defaultdict(set)
        for repo, path in [*self.changes, *self.generated, *self.suspect]:
            self.files_by_repo[repo].add(path)
        self.dismissed, self.bot_patterns, self.rule_metrics = dismissed, bot_patterns, rule_metrics
        thresholds = rules.get("quality_thresholds", {})
        self.min_confidence = int(thresholds.get("confidence_drop_threshold", 50))
        self.min_dismissals = int(thresholds.get("dismiss_auto_suppress_min_count", 2))
        self.downgrade_noisy = bool(thresholds.get("auto_downgrade_noisy_rules", False))
        self.suppressed: List[Dict[str, Any]] = []
        self.rejected: List[Dict[str, Any]] = []  # the same findings with all their fields
        self.disproved: Dict[Tuple[str, str], str] = {}  # why the judge dropped a finding, by its lens and its id there
        self.warnings: List[str] = []  # findings of a lens that do not fit the diff: the lens may have named the wrong place
        self._card_of: Dict[int, Dict[str, Any]] = {}  # the card that a finding is on, by its `id()`

    def change_of(self, f: Dict[str, Any]) -> Optional[FileChange]:
        return next((c for c in self.changes.get((f["repo"], f["file"]), ()) if c.pr_id == f["pr_id"]), None)

    def normalize(self, f: Dict[str, Any]) -> None:
        """Bring what a scanner or a model wrote into the form that the gates expect."""
        # Model lenses and imported SARIF can quote the credential they report. The place stays as it is: a masked
        # path would not be found in the diff, and the author could hide a file by naming its folder like a token.
        f.update({k: secret_patterns.redact(v) for k, v in f.items() if isinstance(v, str) and k not in ("repo", "file")})
        for key in ("disproved", "judge_severity", "merged_from", "also_in"):
            f.pop(key, None)  # only the firewall says that, see `_judge` and `merge_same_cause`
        f["id"], f["repo"] = str(f.get("id") or "").strip(), str(f.get("repo") or "")
        if f["origin"] == "llm":
            f["repo"] = rk.known_repo_label(f["repo"], self.files_by_repo)
        known = self.files_by_repo.get(f["repo"]) or set().union(*self.files_by_repo.values())
        f["file"] = normalize_finding_path(f.get("file"), known=known)
        f["line"] = rk.coerce_line(f.get("line"), default=1 if f["origin"] == "tool" else 0)  # 0: the lens named no line
        place = PATH_WITH_LINE_RE.fullmatch(f["file"])
        if place and f["file"] not in known and place.group(1) in known:
            f["file"] = place.group(1)
            f["line"] = f["line"] or int(place.group(2))
        f["pr_id"] = _pull_request_of(f, self.slice_data, self.changes.get((f["repo"], f["file"]), ()))
        f["req_ids"] = rk.as_str_list(f.get("req_ids"))
        severity = str(f.get("severity") or "").upper()
        f["severity"] = severity if severity in rk.SEVERITY_ORDER else "MEDIUM"
        if f.get("evidence_tier") not in rk.EVIDENCE_TIERS:
            f["evidence_tier"] = "T3"
        confidence = rk.percent(f.get("confidence"))
        f["confidence"] = confidence if confidence is not None else 85 if f["evidence_tier"] in ("T4", "T5") else 75
        f.setdefault("verification_status", "PROVEN" if f["confidence"] >= 85 else "LIKELY" if f["confidence"] >= 65 else "NEEDS_HUMAN_CHECK")

    def admit_all(self, candidates: Sequence[Dict[str, Any]], judged: _Judged) -> List[Dict[str, Any]]:
        """The findings for the board. Duplicates come after the others, because each has the fate of the finding that it repeats.

        Its own verdict says that the defect is reported twice, not that it is not there. So a `DROP` or a low confidence only
        counts when the other finding is gone because of what the judge says about it. And two reports confirm each other: the
        defect is as sure as the surer one, so that the other is not dropped with all that belongs to it.
        """
        admitted: Dict[int, bool] = {}
        repeated_by: Dict[int, List[int]] = defaultdict(list)
        for at, main in judged.same_as.items():
            repeated_by[main].append(at)

        def is_disproved(at: int) -> bool:
            verdict = judged.verdicts.get(at) or {}
            confidence = rk.percent(verdict.get("confidence"))
            stays = at in judged.same_as or admitted[at] and not candidates[at].get("disproved")
            return not stays and (_is_drop(verdict) or confidence is not None and confidence < self.min_confidence)

        for at in sorted(range(len(candidates)), key=judged.same_as.__contains__):
            verdict, same = judged.verdicts.get(at) or {}, [at, *repeated_by[at]]
            if at in judged.same_as and not is_disproved(judged.same_as[at]):
                verdict = {**verdict, "confidence": None, **({"decision": "KEEP", "verification_status": None} if _is_drop(verdict) else {})}
                same.append(judged.same_as[at])
            candidates[at]["confidence"] = max(candidates[n]["confidence"] for n in same)
            admitted[at] = self.admit(candidates[at], verdict)
        return [f for at, f in enumerate(candidates) if admitted[at]]

    def admit(self, f: Dict[str, Any], verdict: Optional[Dict[str, Any]]) -> bool:
        """Run a finding through the gates, which correct it where needed. False when it must not reach the board."""
        f["category"] = rk.infer_finding_category(f)
        if not str(f.get("rule_id") or "").strip():
            f["rule_id"] = _llm_rule_id(f)
        if f["category"] == "SECURITY":
            cwe_cat.enrich_security_finding(f)
        problem = self._excluded(f) or self._ground_in_diff(f) or self._dismissed_before(f) or self._judge(f, verdict)
        if not problem:
            return True
        reason, note = problem
        self.rejected.append(f)
        self.suppressed.append(
            {
                "id": f.get("id", ""),
                "origin": f["origin"],
                "source": f["source"],
                "rule_id": f["rule_id"],
                "category": rk.infer_finding_category(f),
                "severity": f["severity"],
                "repo": f["repo"],
                "file": f["file"],
                "line": f["line"],
                "title": f.get("title", ""),
                "drop_reason": reason,
                "challenge_note": note,
            }
        )
        return False

    # Each gate may correct the finding, and returns `(reason, note)` when it must be dropped.

    def _excluded(self, f: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        """Generated files (security findings and unread files stay) and formatting remarks that a linter makes."""
        key = (f["repo"], f["file"])
        if (
            key in self.generated
            and key not in self.suspect
            and f["rule_id"] not in ("REV-GENERATED-EDIT", "REV-UNREAD-FILE")
            and f["category"] != "SECURITY"
        ):
            return "generated_or_linter", "Target file is L8 generated code without hand-edit markers."
        if (
            f["category"] == "QUALITY"
            and f["severity"] in ("LOW", "MEDIUM")
            and LINTER_OWNED_RE.search(f"{f.get('title', '')} {f.get('why', '')}")
            and not str(f["rule_id"]).startswith("QUAL-")
        ):
            return "generated_or_linter", "Formatting/lint concern already owned by CI linters."
        return None

    def _may_be_outside_the_diff(self, f: Dict[str, Any]) -> bool:
        """Only scanners may report something outside the diff: the flags that a lens can write are not trusted."""
        if f["file"] in ("(cross-repo)", "(slice)") or (f["category"] == "SECURITY" and (f["repo"], f["file"]) in self.lockfiles):
            return True
        return f["origin"] == "tool" and (
            bool(f.get("external_file"))
            or str(f["rule_id"]).startswith("REV-PLATFORM")
            or f.get("pass_name") == "Cross-repo platform impact"
            or f["file"] == "go.mod"
        )

    @staticmethod
    def _doubt(f: Dict[str, Any], note: str) -> None:
        """The evidence could not be checked against the diff."""
        f["verification_status"] = "NEEDS_HUMAN_CHECK"
        f["confidence"] = min(f["confidence"], 64)
        f["challenge_note"] = f"{f.get('challenge_note') or ''} {note}".strip()

    def _ground_in_diff(self, f: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        """The file must be under review, and the line and the quoted code must be part of its change."""
        key = (f["repo"], f["file"])
        change = self.change_of(f)
        if not self._may_be_outside_the_diff(f) and key not in self.changes and key not in self.suspect | self.generated:
            if not any(path == f["file"] for _repo, path in self.changes):
                note = f"Path `{f['repo']}/{f['file']}` not present in PR diff."
                self._warn(f, f["severity"], f"dropped: {note}")
                return "hallucinated_path", note
            # The path is under review, but in another repo than the finding says.
            self._doubt(f, f"Repo `{f['repo']}` is not part of this review, so the line was not checked.")
        if not f["line"]:
            f["line"] = min(change.added or change.shown or {1}) if change else 1
            self._doubt(f, "The lens named no line; this is the first changed one.")
        if change and change.shown and f["line"] not in change.shown:
            nearest = min(change.shown, key=lambda line: abs(line - f["line"]))
            if abs(nearest - f["line"]) <= 3:
                f["line"] = nearest
            else:
                self._mark_untouched_line(f)
        if f["origin"] == "llm" and f.get("snippet") and change and change.hunks:
            if not _snippet_matches_diff(str(f["snippet"]), change.hunks):
                f["snippet"] = ""
                self._doubt(f, "LLM-supplied snippet did not match the diff; replaced with the actual diff excerpt.")
        return None

    def _mark_untouched_line(self, f: Dict[str, Any]) -> None:
        """A finding far from the changed lines is never proven, and is LOW unless it is serious."""
        if rk.EVIDENCE_RANK[f["evidence_tier"]] > rk.EVIDENCE_RANK["T3"]:
            f["evidence_tier"] = "T3"
        if f["category"] == "BIZ" or f["severity"] in ("BLOCKER", "CRITICAL"):
            note = f"Line {f['line']} is outside changed hunks: severity kept, but the evidence is not proven (needs human check)."
        else:
            if f["severity"] != "LOW":
                self._warn(f, f["severity"], f"lowered to LOW: line {f['line']} is outside changed hunks.")
            f["severity"] = "LOW"
            note = f"Downgraded to LOW: line {f['line']} is outside changed hunks."
        self._doubt(f, note)

    def _warn(self, f: Dict[str, Any], severity: str, what: str) -> None:
        if f["origin"] == "llm":
            self.warnings.append(f"Finding {_finding_name('llm', str(f['source']), f.get('id'))} ({severity}) was {what}")

    def _dismissed_before(self, f: Dict[str, Any]) -> Optional[Tuple[str, str]]:
        """What the team dismissed several times, or wrote down as a false alarm, is not reported again."""
        if _is_protected_finding(f, self.rules):
            return None
        fingerprints = {rk.compute_finding_fingerprint(f), rk.compute_finding_fingerprint_coarse(f)}
        times = sum(self.dismissed.get(fp, 0) for fp in fingerprints)
        if times >= self.min_dismissals:
            return "dismissed_pattern", f"Auto-suppressed: fingerprint dismissed {times} time(s) in feedback/dismissed.jsonl."
        text = f"{f.get('title', '')} {f.get('why', '')}".lower()
        for pattern in self.bot_patterns:
            signal = pattern.get("example_signal", "").lower()
            if signal and signal in text and pattern.get("repository", "all").lower() in ("all", f["repo"].lower()):
                return "dismissed_pattern", f"Matched `{pattern['name']}` ({pattern['confidence']}) in review-bot-patterns.md."

        health = self.rule_metrics.get(str(f["rule_id"]).upper()) or {}
        if health.get("health_status") in ("noisy", "watch"):
            rate, decided = float(health.get("dismiss_rate") or 0.0), int(health.get("decided") or 0)
            f["rule_health"] = {"status": str(health["health_status"]), "dismiss_rate": rate, "decided": decided}
            if (
                self.downgrade_noisy
                and health["health_status"] == "noisy"
                and f["category"] in ("QUALITY", "CORRECTNESS", "TEST")
                and f["severity"] in ("MEDIUM", "HIGH")
            ):
                f["severity"] = "LOW"
                note = f"Auto-downgraded to LOW: rule marked noisy ({int(rate * 100)}% dismiss across {decided} decision(s))."
                f["challenge_note"] = f"{f.get('challenge_note') or ''} {note}".strip()
        return None

    def _is_locked(self, f: Dict[str, Any]) -> bool:
        return f["origin"] == "tool" or _is_protected_finding(f, self.rules)

    def _judge(self, f: Dict[str, Any], verdict: Optional[Dict[str, Any]]) -> Optional[Tuple[str, str]]:
        """Apply the judge's verdict, and drop findings that nobody is confident about.

        Findings of scanners and protected findings are locked: the judge can comment on them and ask for a human
        check, but can never drop them, change their severity or evidence, or raise their confidence. The board shows
        a lower severity that it suggests.
        A rule of the profile is only as good as its pattern: when the judge disproves such a finding, it stays on
        the board and in the gate of the CI, and no longer counts in the score and the verdict.
        """
        protected, locked = _is_protected_finding(f, self.rules), self._is_locked(f)
        verdict = verdict or {}
        confidence = rk.percent(verdict.get("confidence"))
        if confidence is not None:
            f["confidence"] = max(self.min_confidence, min(f["confidence"], confidence)) if locked else confidence
        reason = str(verdict.get("challenge_note") or "").strip()
        if reason:
            f["challenge_note"] = reason
        severity = verdict.get("new_severity") or verdict.get("adjusted_severity")
        if severity in rk.SEVERITY_ORDER and rk.SEVERITY_RANK[severity] > rk.SEVERITY_RANK[f["severity"]]:
            f["judge_severity" if locked else "severity"] = severity
        tier = verdict.get("new_evidence_tier") or verdict.get("adjusted_evidence_tier")
        if not locked and tier in rk.EVIDENCE_TIERS and rk.EVIDENCE_RANK[tier] <= rk.EVIDENCE_RANK[f["evidence_tier"]]:
            f["evidence_tier"] = tier

        decision, status = str(verdict.get("decision", "KEEP")).upper(), verdict.get("verification_status")
        if _is_drop(verdict):
            if not locked:
                note = reason or "Disproved by adversarial judge."
                self.disproved[(str(f["source"]), str(f.get("id")))] = note
                return str(verdict.get("drop_reason") or "disproved_by_judge"), note
            f["verification_status"] = "NEEDS_HUMAN_CHECK"
            if reason and f.get("custom_rule") and not protected:
                f["disproved"] = True
                return None
            f["challenge_note"] = f"Judge proposed DROP (not applied to tool-origin/protected findings): {reason or 'no reason given'}"
            return None
        if f["confidence"] < self.min_confidence:
            return "low_confidence", f"Confidence {f['confidence']}% below drop threshold ({self.min_confidence}%)."
        if status in rk.VERIFICATION_STATUSES and (not locked or status in ("LIKELY", "NEEDS_HUMAN_CHECK", "UNVERIFIED")):
            f["verification_status"] = status
        if locked and decision == "DOWNGRADE" and status != "PROVEN":
            f["verification_status"] = "NEEDS_HUMAN_CHECK"
        return None

    # --- findings with the same cause ---------------------------------------

    def merge_same_cause(self, findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """One card for each problem. A finding that is merged into another is hidden, so in doubt both stay."""
        by_file: Dict[Tuple[str, str], List[List[Dict[str, Any]]]] = {}
        for f in findings:
            by_file.setdefault((f["repo"], f["file"]), []).append([f])
        cards: List[Dict[str, Any]] = []
        for groups in by_file.values():
            # Reports about one line first: then a scanner's next line cannot take the place of its own report.
            for reach in (0, rk.NEAR):
                merged: List[List[Dict[str, Any]]] = []
                for group in groups:
                    home = next((known for known in merged if self._same_problem(known, group, reach)), None)
                    if home is None:
                        merged.append(group)
                    else:
                        home.extend(group)
                groups = merged
            cards.extend(self._one_card(group) for group in groups)
        return cards

    def _same_problem(self, known: Sequence[Dict[str, Any]], group: Sequence[Dict[str, Any]], reach: int) -> bool:
        pairs = [(a, b) for a in known for b in group]
        return any(self._same_cause(a, b, reach) for a, b in pairs) and all(
            self._same_cause(a, b, rk.NEAR) for a, b in pairs if _reporter(a) == _reporter(b)
        )

    def _one_card(self, group: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        card = functools.reduce(_merge_pair, group)
        self._card_of.update({id(f): card for f in group})
        return card

    def merge_duplicates(self, cards: Sequence[Dict[str, Any]], same_as: Sequence[Tuple[Dict[str, Any], Dict[str, Any]]]) -> List[Dict[str, Any]]:
        """One card for a defect that several lenses report in words of their own, as the judge says. Each pair is a finding and the main one.

        What the judge may not drop must not disappear in another card either. So a protected finding is the card itself,
        and two of them share one only when they are in the same file.
        """
        gone: Set[int] = set()
        for f, main in same_as:
            other, card = self._card_of.get(id(f)), self._card_of.get(id(main))
            if other is None or card is None or other is card or other["pr_id"] != card["pr_id"]:
                continue
            if self._is_locked(other) and self._is_locked(card) and (other["repo"], other["file"]) != (card["repo"], card["file"]):
                names = [_finding_name(x["origin"], str(x["source"]), str(x["id"])) for x in (f, main)]
                self.warnings.append(f"Both {names[0]} and {names[1]} stay: the judge calls them one defect, but they are protected and in two files.")
                continue
            proof = card.get("challenge_note")  # what the judge says of the other one is only that it is the same
            card, other = sorted((card, other), key=lambda x: (x["category"] != "SECURITY", not self._is_locked(x)))
            _merge_into(card, other)
            if proof:
                card["challenge_note"] = proof
            card["confidence"] = max(card["confidence"], other["confidence"])
            self._card_of.update({at: card for at, home in self._card_of.items() if home is other})
            gone.add(id(other))
        return [card for card in cards if id(card) not in gone]

    def _new_code_at(self, f: Dict[str, Any]) -> str:
        change = self.change_of(f)
        return change.added.get(f["line"], "").strip() if change else ""

    def _same_cause(self, a: Dict[str, Any], b: Dict[str, Any], reach: int) -> bool:
        """True when two findings in one file, at most `reach` lines apart, report the same problem."""
        if abs(a["line"] - b["line"]) > reach:
            return False
        if a["pr_id"] != b["pr_id"]:
            # Two PRs have two versions of a file, but one can contain the commits of the other.
            code = self._new_code_at(a)
            if not code or code != self._new_code_at(b):
                return False
        same_reporter, same_line = _reporter(a) == _reporter(b), a["line"] == b["line"]
        rule_a, rule_b = str(a["rule_id"]).upper(), str(b["rule_id"]).upper()
        same_weakness = (
            a["category"] == b["category"] == "SECURITY"
            and bool(a.get("cwe"))
            and str(a["cwe"]) == str(b.get("cwe") or "")
            and (same_line or not same_reporter)
            and (a["origin"] == b["origin"] == "tool" or same_line and not same_reporter)
        )
        if rule_a != rule_b and not same_weakness:
            # Every lens has rule names of its own. What is about security or business keeps its own card, also when another lens saw it.
            two_lenses = a["origin"] == b["origin"] == "llm" and not same_reporter
            return two_lenses and not {"SECURITY", "BIZ"} & {a["category"], b["category"]} and rk.same_statement(a.get("title"), b.get("title"))
        title_a, title_b = (" ".join(str(f.get("title") or "").lower().split()) for f in (a, b))
        if "BIZ" in (a["category"], b["category"]):
            # Business findings must also be about the same requirement; without one, the titles decide.
            if set(a["req_ids"]) & set(b["req_ids"]):
                return True
            return not (a["req_ids"] and b["req_ids"]) and (not title_a or not title_b or title_a[:36] == title_b[:36])
        if not rk.name_the_same_package(a, b):
            return False
        if title_a == title_b:
            return True
        if rule_a == rule_b and rule_a.startswith("LLM-"):
            return False  # no real rule: a lens has only the title to tell its findings apart
        # Two reporters use their own words. One reporter that uses other words on another line means something else.
        return same_line or not same_reporter


def _reporter(f: Dict[str, Any]) -> str:
    """Who reports a finding: a lens, a scanner or one of the kit's own checks."""
    return str(f["source"] if f["origin"] == "llm" else f.get("scanner") or f["source"])


def _merge_pair(known: Dict[str, Any], f: Dict[str, Any]) -> Dict[str, Any]:
    """Keep the worse of two findings with the same cause; it remembers the other one in `merged_from`."""

    def rank(x: Dict[str, Any]) -> Tuple[int, int, int]:
        return rk.SEVERITY_RANK[x["severity"]], -rk.EVIDENCE_RANK[x["evidence_tier"]], -int(x["confidence"])

    winner, loser = (f, known) if rank(f) < rank(known) else (known, f)
    return _merge_into(winner, loser)


def _rated(f: Dict[str, Any]) -> str:
    """The severity that the judge gives a finding, also when it may not change it."""
    return str(f.get("judge_severity") or f["severity"])


def _merge_into(winner: Dict[str, Any], loser: Dict[str, Any]) -> Dict[str, Any]:
    if not (winner.get("disproved") and loser.get("disproved")):
        winner.pop("disproved", None)
    rated = rk.severity_max([_rated(winner), _rated(loser)])
    winner["severity"] = rk.severity_max([winner["severity"], loser["severity"]])
    winner.pop("judge_severity", None)
    if rated != winner["severity"]:
        winner["judge_severity"] = rated
    winner["req_ids"] = list(dict.fromkeys([*winner["req_ids"], *loser["req_ids"]]))
    winner["merged_from"] = [*(winner.get("merged_from") or []), *(loser.get("merged_from") or []), rk.merged_part(loser)]
    if winner["category"] == "SECURITY":
        seen_by = [
            *(winner.get("corroborated_by") or []),
            *(loser.get("corroborated_by") or []),
            str(winner.get("scanner") or ""),
            str(loser.get("scanner") or ""),
        ]
        scanners = list(dict.fromkeys(name for name in seen_by if name))
        if len(scanners) > 1:
            winner["corroborated_by"] = scanners
            winner["confidence"] = min(99, max(int(winner["confidence"]), 95))
        if not winner.get("exploit_scenario") and loser.get("exploit_scenario"):
            winner["exploit_scenario"] = loser["exploit_scenario"]
    return winner


def _load_rule_metrics(metrics_path: Optional[Path], dismissed_path: Optional[Path]) -> Dict[str, Dict[str, Any]]:
    """How often the team dismisses each rule: `by_rule` of `metrics.json`, by default next to `dismissed.jsonl`."""
    if metrics_path is None and dismissed_path is not None:
        metrics_path = dismissed_path.parent / "metrics.json"
    data = rk.read_json_file(metrics_path) if metrics_path else None
    by_rule = data.get("by_rule") if isinstance(data, dict) else None
    return {str(k).upper(): v for k, v in by_rule.items() if isinstance(v, dict)} if isinstance(by_rule, dict) else {}


def _load_previous_board(path: Optional[Path], delta_context: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The board of the previous round: the given file, else the one that `rk prepare` compared the diff with."""
    if path is None and delta_context and delta_context.get("prev_review_path"):
        path = Path(str(delta_context["prev_review_path"]))
    if path is None or not path.is_file():
        return None
    return rk.load_json_object(path, "previous review board")


def _importance(f: Dict[str, Any]) -> Tuple[Any, ...]:
    """Sort key: the most important finding first, and what the judge disproved last. What can go wrong comes before how the code reads."""
    return (
        bool(f.get("disproved")),
        rk.SEVERITY_RANK.get(f["severity"], 9),
        rk.SEVERITY_RANK.get(_rated(f), 9),
        {"BIZ": 0, "QUALITY": 2, "TEST": 2}.get(f["category"], 1),
        -int(f.get("confidence", 0)),
        f["repo"],
        f["file"],
        rk.coerce_line(f.get("line")),
    )


def _give_unique_ids(findings: Sequence[Dict[str, Any]]) -> Dict[Tuple[str, str], str]:
    """Two lenses can both number their findings from `F-01`: the later ones get a free number.

    Returns where the findings of each lens are on the board: `(lens, its id)` and the id of the card.
    """
    used: Set[str] = set()
    number = 1
    cards: Dict[Tuple[str, str], str] = {}
    for f in findings:
        reported = [(str(part["source"]), str(part["id"])) for part in (f, *f.get("merged_from", ()))]
        if not f["id"] or f["id"] in used:
            while f"F-{number:02d}" in used:
                number += 1
            f["id"] = f"F-{number:02d}"
        used.add(f["id"])
        cards.update(dict.fromkeys(reported, f["id"]))
    return cards


def _is_proven(fact: Dict[str, Any]) -> bool:
    """T1 and T2 are what somebody says about the code. From T3 on, there is a line or a command that shows it."""
    return bool(str(fact.get("proof") or "").strip()) and str(fact.get("tier")) not in ("T1", "T2")


# What a lens has to answer in every review, and what nobody knows without the answer. An empty list is an answer.
REQUIRED_ANSWERS = {
    "biz": ("data_sources", "nobody compared the files and tables that the change reads and writes with the spec"),
    "audit": ("input_limits", "nobody checked whether the largest input finishes in time"),
}


# What to ask the author about a limit: when the largest input is unknown, when the time limit is unknown.
LIMIT_QUESTIONS = {
    (True, False): ("Input lớn nhất là bao nhiêu?", "How large can the input get?"),
    (False, True): ("Giới hạn thời gian là bao nhiêu?", "What is the time limit?"),
    (True, True): ("Input lớn nhất và giới hạn thời gian là bao nhiêu?", "How large can the input get, and what is the time limit?"),
    (False, False): ("Có chạy xong kịp không, và đã đo chưa?", "Does it finish in time, and has it been measured?"),
}


QUOTES_PER_QUESTION = 3
MAX_OMITTED_FINDINGS = 20
FOREIGN_LETTER_RE = re.compile(r"[^\W\d_a-zA-Z]")
LATIN_LETTER_WITH_A_MARK_RE = re.compile(r"[\u00c0-\u024f\u1e00-\u1eff]")  # Vietnamese, but not a Japanese document that somebody quotes
NAME_IN_TEXT_RE = re.compile(r"(?<![\w.-])(?=[\w.-]*[A-Za-z])(?:\w[\w-]*(?:[._]\w[\w-]*)+|(?<=`)\w[\w-]*(?=`))", re.ASCII)  # `orders`, order_items or preview.csv
# The `access` of a row that is in use is "read", "write" or "reference only; another service reads it later", but not "not read" or "n/a".
USES_RE = re.compile(r"(?<![a-z])(?:read|writ|đọc|ghi)", re.IGNORECASE)
NEGATION_RE = re.compile(r"(?<![\w-])(?:no|not|never|none|instead|without|không|chưa|thay)(?!\w)|n't", re.IGNORECASE)
ANOTHER_SOURCE_NOTE = "At least MEDIUM: a document names another source than the code uses."
# The part of an entry point that is the same in every language: "GET /orders", "gRPC OrderService.Export", "job nightly-mails" or "loadOrders".
ENTRY_NAME_RE = re.compile(
    r"(?<!\S)(?:(?:GET|HEAD|POST|PUT|PATCH|DELETE|g?RPC|mutation|query|subscription|job) )?"
    r"(?:/[A-Za-z0-9_.{}:/-]*|[A-Za-z][A-Za-z0-9]*(?:[./:_-]+[A-Za-z0-9]+)+|(?=[A-Za-z0-9]*?[a-z0-9][A-Z])[A-Za-z][A-Za-z0-9]*)(?![^\s,;(])"
)


def _number_in_english(text: str) -> str:
    """The number that a lens states, without its words in another language: "2 GB tổng dung lượng (schema.graphqls:8)" is "2 GB (schema.graphqls:8)"."""
    if not FOREIGN_LETTER_RE.search(text):
        return text
    place = re.search(r"\([^()]*\)$", text)
    stated = text[: place.start()] if place else text
    quantity = next((m for m in spec_ingest.QUANTITY_RE.finditer(stated) if m["size"] or m["time"] or m["count"] or m["scale"]), None)
    # Only the words between two numbers say which one is the limit: "3 file, mỗi file tối đa 2 GB".
    if not quantity or len(re.findall(r"\d+(?:[.,]\d+)*", stated)) > 1:
        return ""
    short = " ".join(m.group().strip() for m in (quantity, place) if m)
    return "" if FOREIGN_LETTER_RE.search(short) else short


def _questions_about_limits(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """What to ask the author when no source tells whether the largest input finishes in time.

    Entry points without the same number share one question, so that a large change does not ask the same thing again and again.
    A lens writes in the language of the reviewer. The draft is a comment for the pull request, so it keeps only what is in English.
    """
    gaps: Dict[Tuple[bool, bool], List[Tuple[str, str, str, str]]] = {}
    for row in rows:
        texts = [str(row.get(name) or "").strip().rstrip(".") for name in ("entry_point", "work", "code_evidence", "largest_input", "time_limit")]
        place, work, code, largest, limit = texts
        place = place.replace("`", "") or code
        if str(row.get("status")).upper() != "UNVERIFIABLE" or not place:
            continue
        numbers = [n for n in (("input lớn nhất", "Largest input", largest), ("giới hạn thời gian", "Time limit", limit)) if n[2]]
        vi = ", ".join([f"`{place}`", *(f"{name}: {number}" for name, _, number in numbers)])
        place_en, facts = place, [f"{work}."] if work else []
        if FOREIGN_LETTER_RE.search(" ".join(texts)):  # one text tells the language of all: "Xoay file theo trang" alone does not
            name = ENTRY_NAME_RE.search(place)
            place_en, facts = name.group() if name else code or place, []
        facts += [f"{name}: {_number_in_english(number)}." for _, name, number in numbers if _number_in_english(number)]
        en = f"`{place_en}`" + (f": {' '.join(facts)}" if facts else ".")
        gaps.setdefault((not largest, not limit), []).append((place, code, f"{vi}.", en))
    questions = []
    for gap, asked in gaps.items():
        places, codes, vi_texts, en_texts = zip(*asked)
        questions.append({
            "priority": "HIGH",
            "topic": ", ".join(places),
            "question_vi": " ".join([LIMIT_QUESTIONS[gap][0], *vi_texts]),
            "draft_en": " ".join([LIMIT_QUESTIONS[gap][1], *en_texts]),
            "source_ref": ", ".join(filter(None, codes)),
        })
    return questions


def _plain_name(name: str) -> str:
    """A name of data without what only some texts write: `{order_id}_preview.csv` is `preview.csv`, and `shop.orders` is `orders`."""
    name = name.strip("._-").lower()
    return name if spec_ingest.DATA_FILE_RE.fullmatch(name) else name.rpartition(".")[2]


def _names_in(rows: Any) -> Set[str]:
    return {_plain_name(name) for text in rk.texts_in(rows) for pattern in (NAME_IN_TEXT_RE, spec_ingest.DATA_FILE_RE) for name in pattern.findall(text)}


def _asks_for_a_correction(f: Dict[str, Any]) -> bool:
    return not f.get("disproved") and rk.SEVERITY_RANK[f["severity"]] <= rk.SEVERITY_RANK["HIGH"]


def _names_for_the_author(findings: Iterable[Dict[str, Any]], asked: Sequence[Dict[str, Any]]) -> Set[str]:
    """The names of data in the questions, and in the comments that ask for a correction.

    What a lens writes into a row, a note or its reasons stays in the review. A lens that finds a document wrong says so there, and nobody asks the author.
    """
    questions = [(q.get("topic"), q.get("draft_en") or q.get("question_vi")) for q in asked]
    return _names_in([questions, *((f["title"], rk.comment_text(f)) for f in findings if _asks_for_a_correction(f))])


def _files_in_use(rows: Iterable[Dict[str, Any]]) -> Set[str]:
    """What the change reads or writes, as the rows of `rk-biz` say: only the first file of "converted.csv (not preview.csv)", and of any `DRIFT`."""
    used: List[str] = []
    for row in rows:
        access = str(row.get("access") or "").replace("_", " ")
        if USES_RE.search(access) and not NEGATION_RE.search(access) and row["status"] not in ("MISSING", "GAP"):
            files = spec_ingest.DATA_FILE_RE.findall(NEGATION_RE.split(str(row.get("source") or ""), maxsplit=1)[0])
            used += files[:1] if row["status"] == "DRIFT" else files
    return set(map(_plain_name, used))


def _other_sources(row: Dict[str, Any], only_in_documents: Set[str]) -> Set[str]:
    """The files and tables that a document names in a `DRIFT`, and that the change does not use. Empty when only the way to use the right source differs."""
    if row["status"] != "DRIFT":
        return set()
    own, said = _names_in([row.get("source")]), _names_in([row.get("spec_expected")])
    if NEGATION_RE.search(str(row.get("access") or "")):
        own, said = set(), own | said
    return {name for name in said if name in only_in_documents or name not in own and spec_ingest.DATA_FILE_RE.fullmatch(name)}


def _questions_about_sources(
    rows: Sequence[Dict[str, Any]], findings: Sequence[Dict[str, Any]], asked: Sequence[Dict[str, Any]], only_in_documents: Set[str]
) -> List[Dict[str, Any]]:
    """What to ask the author about data that the code uses in another way than a document says. Each defect has a question of its own.

    When a document names another file or table, two documents can disagree, and only the author knows which one is right. A HIGH finding of the
    row asks for the correction already, when it names that file: a row can differ in two ways, and its finding can be about the other one.
    Any finding is enough about the way to use the right source, such as a filter.
    """
    by_defect: Dict[Any, List[Tuple[str, str, str, str, bool]]] = {}
    for at, row in enumerate(rows):
        source, said, place = (str(row.get(name) or "").strip() for name in ("source", "spec_expected", "source_ref"))
        if row["status"] != "DRIFT" or not source:
            continue
        its_own, others = [f for f in findings if f["id"] in row["finding_ids"]], _other_sources(row, only_in_documents)
        if others & _names_for_the_author(its_own, asked) if others else its_own:
            continue
        quote = f"“{said}”" if said else ""
        names = [name for name in dict.fromkeys(NAME_IN_TEXT_RE.findall(said)) if name.lower() not in source.lower()]
        in_english = ", ".join(f"`{name}`" for name in names) if LATIN_LETTER_WITH_A_MARK_RE.search(said) else quote
        defect = next((fid for fid in (*row["finding_ids"], *row.get("dropped_finding_ids", ()))), at)
        by_defect.setdefault(defect, []).append((source.replace("`", ""), quote, in_english, place, bool(others)))

    def listed(sources: Sequence[str], texts: Sequence[str]) -> str:
        return " ".join(f"`{source}`" + (f": {text}" if text and at < QUOTES_PER_QUESTION else "") for at, (source, text) in enumerate(zip(sources, texts)))

    questions = []
    for open_rows in by_defect.values():
        sources, quotes, drafts, places, is_another = zip(*open_rows)
        questions.append({
            "priority": "HIGH" if any(is_another) else "MEDIUM",
            "topic": ", ".join(sources),
            "question_vi": f"Tài liệu nói khác về dữ liệu mà thay đổi này dùng, có phải cố ý không? {listed(sources, quotes)}",
            "draft_en": f"The design says something else about the data that this change uses. Is that intended? {listed(sources, drafts)}",
            "source_ref": ", ".join(filter(None, places)),
        })
    return questions


def _other_files(slice_data: Dict[str, Any], named: Sequence[Dict[str, Any]], rows: Sequence[Dict[str, Any]], answers: SpecAnswers) -> List[Dict[str, Any]]:
    """The files that a document names for this change, which uses another one.

    `rk-biz` can see both files and still write `MATCH`, because a second document agrees with the code. Or it says in a note why the first one is
    wrong, or calls that document not about this change. All that is what a lens thinks. Only the author knows which document is right.
    It is the first question that the author reads, so it needs two signs. The lens has a row for each source of the change: without a file among
    them, the one of the document is for another step, such as the job that the change starts. And nothing in the name may be about something else.
    The files on a page around the change that names nothing of the new code are for something else too.
    """
    in_use = _files_in_use(rows)
    names = spec_ingest.files_for_the_change(spec_ingest.Change(slice_data), named) if in_use else []
    return [n for n in names if _plain_name(n["name"]) not in in_use and answers.is_about_the_change(n.get("source_ref"))]


def _questions_about_files(names: Sequence[Dict[str, Any]], for_the_author: Set[str]) -> List[Dict[str, Any]]:
    """What to ask the author about the files that only a document names. The author reads the name of some of them already."""
    open_names = [n for n in names if _plain_name(n["name"]) not in for_the_author]
    if not open_names:
        return []
    quotes = " ".join(f"`{n['name']}`" + (f": “{n.get('text')}”" if at < QUOTES_PER_QUESTION else "") for at, n in enumerate(open_names))
    return [{
        "priority": "HIGH",
        "topic": ", ".join(n["name"] for n in open_names),
        "question_vi": f"Thay đổi này có phải dùng file mà tài liệu nêu không? Code mới không nhắc tới {quotes}",
        "draft_en": f"Should this change use the file that the design names? The new code does not mention {quotes}",
        "source_ref": ", ".join(str(n.get("source_ref") or "") for n in open_names),
    }]


def _with_questions_about_the_data(
    asked: Sequence[Dict[str, Any]], findings: Sequence[Dict[str, Any]], slice_data: Dict[str, Any], spec_data: Optional[Dict[str, Any]], results: "_LensResults", answers: SpecAnswers
) -> List[Dict[str, Any]]:
    """The questions for the author, first those about another file or table. When the change reads the wrong one, all others can wait.

    The brief can have such a question too, and it does not know that this one is the most important.
    """
    named, rows = (spec_data or {}).get("names_not_in_diff") or [], results.data_sources
    only_in_documents = {_plain_name(str(n.get("name") or "")) for n in named}
    files = _other_files(slice_data, named, rows, answers)
    others = {_plain_name(n["name"]) for n in files}.union(*(_other_sources(row, only_in_documents) for row in rows))
    about_it: List[Dict[str, Any]] = []
    about_the_rest: List[Dict[str, Any]] = []
    for q in asked:
        (about_it if others & _names_for_the_author((), [q]) else about_the_rest).append(q)
    asked = [*({**q, "priority": "HIGH"} for q in about_it), *about_the_rest]
    asked = [*_questions_about_sources(rows, findings, asked, only_in_documents), *asked]
    return [*_questions_about_files(files, _names_for_the_author(findings, asked)), *asked]


# What lenses call the fields of a row, and what the board calls them.
ROW_FIELDS = {
    "spec_coverage": {"requirement_id": "req_id", "id": "req_id"},
    "business_truth_table": {
        "rule": "rule_name", "case": "case_label", "scenario": "case_label", "boundary": "case_label", "condition": "input_condition",
        "expected": "spec_expected", "actual": "code_actual", "code_evidence": "evidence",
    },
    "field_mapping_checks": {"field": "screen_item", "expected": "required_spec", "actual": "code_mapping", "code_evidence": "evidence"},
}


def _row_for_board(table: str, row: Dict[str, Any]) -> Dict[str, Any]:
    named = dict(row)
    for theirs, ours in ROW_FIELDS.get(table, {}).items():
        if theirs in named and ours not in named:
            named[ours] = named.pop(theirs)
    return named


class _LensResults:
    """What the lenses and `rk-brief` report besides findings.

    `cards` tells which card shows a finding of a lens, and `disproved` why the judge dropped one.
    """

    def __init__(
        self,
        probe_data: Dict[str, Any],
        lens_outputs: Sequence[Dict[str, Any]],
        brief_data: Optional[Dict[str, Any]],
        cards: Dict[Tuple[str, str], str],
        disproved: Dict[Tuple[str, str], str],
        sources: Sources,
    ) -> None:
        self.spec_coverage: List[Dict[str, Any]] = []
        self.business_truth_table: List[Dict[str, Any]] = []
        self.field_mapping_checks: List[Dict[str, Any]] = []
        self.data_sources: List[Dict[str, Any]] = []
        self.input_limits: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self.of_business_lens = [output for n, output in enumerate(lens_outputs, 1) if "biz" in _lens_names(_lens_name(output, n))]
        self.variant_matrix = list(probe_data.get("variant_matrix", []))
        self.tour_patches: Dict[str, Dict[str, Any]] = {}
        self.must_check: List[str] = []
        self.blast_radius: Dict[str, Any] = {
            "cross_repo_consumers": list(probe_data.get("cross_repo_consumers", [])),
            "consumers_not_searched": list(probe_data.get("consumers_not_searched", [])),
            "platform_checks": list(probe_data.get("platform_checks", [])),
            "sql_stub_pairs": list(probe_data.get("sql_stub_pairs", [])),
            "codebase_memory_traces": [],
            "safety_facts": [],
            "rollout": [],
            "workspace_topology": dict(probe_data.get("workspace_topology") or {}),
        }
        for n, output in enumerate(lens_outputs, 1):
            name = _lens_name(output, n)
            dropped = {str(f.get("id")) for f in output.get("findings") or [] if (name, str(f.get("id"))) not in cards}
            unknown: Dict[str, None] = {}
            for table in ("spec_coverage", "business_truth_table", "field_mapping_checks", "data_sources", "input_limits"):
                for row in output.get(table) or []:
                    named = rk.as_str_list(row.get("finding_ids"))
                    ids = [cards.get((name, fid), fid) for fid in named if fid not in dropped]
                    gone = [fid for fid in named if fid in dropped]
                    shown = {**_row_for_board(table, row), "finding_ids": list(dict.fromkeys(ids)), **({"dropped_finding_ids": gone} if gone else {})}
                    shown["status"] = _read_status(row.get("status")) or "UNVERIFIABLE"
                    if not _read_status(row.get("status")):
                        unknown[f"`{row['status']}` in `{table}`" if row.get("status") else f"none in `{table}`"] = None
                    # The judge cannot drop what `rk-biz` finds, so the rows of that lens stay as they are.
                    reasons = [disproved.get((name, fid), "") for fid in named] if table == "input_limits" else []
                    if reasons and all(reasons) and str(row.get("status")).upper() not in ("MATCH", "UNVERIFIABLE"):
                        shown.update(status="DISPROVED", reason=" ".join(dict.fromkeys(reasons)))
                    getattr(self, table).append(shown)
            if unknown:
                self.warnings.append(f"Lens {name}: a row has a status that `rk` does not know: {', '.join(rk.first_of(list(unknown), 5))}. It can be {', '.join(f'`{s}`' for s in rk.SPEC_STATUSES)}.")
            for lens, (field, gap) in REQUIRED_ANSWERS.items():
                if lens in _lens_names(name) and output.get(field) is None:
                    self.warnings.append(f"Lens {name}: `{field}` is missing, so {gap}. Write `[]` when there are none.")
            if output.get("variant_matrix"):
                self.variant_matrix = sources.mark(f"Lens {name}", _text_rows(output["variant_matrix"], "variant", "check"), "variant", may_be_outside=True)
            self.tour_patches.update(self._patches(output))
            for facts in (output, output.get("blast_radius_patches")):
                if isinstance(facts, dict):
                    self.blast_radius["codebase_memory_traces"] += _table_rows(facts.get("codebase_memory_traces"), "symbol")
                    safe = _text_rows(facts.get("safety_facts"), "fact")
                    self.blast_radius["safety_facts"] += [fact if _is_proven(fact) else {**fact, "doubt": "guess"} for fact in safe]
                    steps = [{**step, "one_way": _is_one_way(step.get("one_way"))} for step in _text_rows(facts.get("rollout"), "step", "why")]
                    self.blast_radius["rollout"] += sources.mark(f"Lens {name}", steps, "step", may_be_outside=True)
            self._add_must_check(rk.as_str_list(output.get("human_must_check")))
        if isinstance(brief_data, dict):
            self.tour_patches = {**self._patches(brief_data), **self.tour_patches}
            self._add_must_check(rk.as_str_list(brief_data.get("human_must_check")))

    @staticmethod
    def _patches(output: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        by_stop = {_tour_patch_key(patch): patch for patch in output.get("reading_tour_patches") or []}
        by_stop.pop("", None)
        return by_stop

    def _add_must_check(self, items: Iterable[str]) -> None:
        for item in items:
            if item and item not in self.must_check:
                self.must_check.append(item)

    def add_spec(self, spec_data: Dict[str, Any], answers: SpecAnswers, is_en: bool) -> None:
        """Show the requirements in the words of the spec, and what `rk-biz` did not report on, marked as not verified.

        What the lens calls not about this change is shown with its reason. For what the ticket asks that is no answer, so it stays open.
        """
        refused = "rk-biz says that this is not about the change" if is_en else "rk-biz cho rằng điều này không thuộc thay đổi"
        requirements = spec_data.get("requirements", [])

        def words_of(*reqs: Dict[str, Any]) -> Dict[str, str]:
            texts = [req["statement"] if req["title"] in req["statement"] else f"{req['title']} — {req['statement']}" for req in reqs]
            return {"requirement": "; ".join(rk.first_of(texts, 3)), "source_ref": ", ".join(dict.fromkeys(req.get("source_ref", "") for req in reqs))}

        unknown = dict.fromkeys(answers.unknown_ids)
        reported: Set[int] = set()  # by `id()`, as in `answers.requirements_aside`
        for row in self.spec_coverage:
            meant = answers.requirements_in(row.get("req_id"))
            places = [row.get("source_ref"), *(req.get("source_ref") for req in meant)]
            if meant:
                row.update({name: text for name, text in words_of(*meant).items() if not row.get(name)}, **({"req_id": meant[0]["id"]} if len(meant) == 1 else {}))
            if row["status"] == "SCOPE_CREEP":  # no document asks for that
                continue
            reported |= {id(req) for req in meant}
            unknown.update({} if meant else {str(row.get("req_id") or "").replace("`", ""): None})
            if row["status"] == OUT_OF_SCOPE and (answers.is_asked_by_the_ticket(*places) or not meant and not answers.names_a_document(row.get("source_ref"))):
                row.update(status="UNVERIFIABLE", code_evidence=row.get("code_evidence") or refused)

        open_ones = [req for req in requirements if id(req) not in reported]
        without = [f"`{req['id']}`" for req in open_ones if id(req) not in answers.requirements_aside]
        if unknown and without and self.of_business_lens:
            wrong = [f"the spec has no requirement {', '.join(rk.first_of([f'`{name}`' for name in unknown if name], 5))}"] if any(unknown) else []
            wrong += ["a row has no `req_id`"] if "" in unknown else []
            self.warnings.append(
                f"Lens {_lens_name(self.of_business_lens[0], 1)}: {', and '.join(wrong)}, and nothing is said about {', '.join(rk.first_of(without, 10))}. "
                "Write the `id` from `requirements` into `req_id`."
            )
        if self.spec_coverage or self.of_business_lens:
            hint = "Not in the results of rk-biz" if is_en else "Không có trong kết quả của rk-biz"
        else:
            hint = "Run rk-biz to verify automatically" if is_en else "Chạy rk-biz để đối chiếu tự động"
        for req in open_ones:
            why = answers.requirements_aside.get(id(req), "")
            is_open = not why or answers.is_asked_by_the_ticket(req.get("source_ref"))
            self.spec_coverage.append(
                {
                    "req_id": req["id"],
                    "category": req.get("category", "functional"),
                    **words_of(req),
                    "status": "UNVERIFIABLE" if is_open else OUT_OF_SCOPE,
                    "code_evidence": "" if not is_open else refused if why else hint,
                    "test_evidence": "—",
                    "finding_ids": [],
                    "note": why or f"Priority: {req.get('priority', 'MUST')}",
                }
            )
        left_out = answers.fields_left_out() if self.of_business_lens else []
        if left_out:
            said = "{} field(s) of the spec are not in the results of rk-biz" if is_en else "{} trường của spec không có trong kết quả của rk-biz"
            self.field_mapping_checks.append(
                {
                    "screen_item": said.format(len(left_out)),
                    "db_target": "",
                    "required_spec": "",
                    "code_mapping": "",
                    "status": "UNVERIFIABLE",
                    "note": ", ".join(rk.first_of(list(dict.fromkeys(left_out)), MOST_FIELD_NAMES)),
                }
            )
        if not self.field_mapping_checks and not self.of_business_lens:
            for fm in spec_data.get("field_mappings", []):
                self.field_mapping_checks.append(
                    {
                        "screen_item": fm.get("screen_item", ""),
                        "db_target": db_target(fm),
                        "required_spec": "MUST" if fm.get("required") is True else ("OPTIONAL" if fm.get("required") is False else "—"),
                        "code_mapping": "Pending rk-biz",
                        "status": "UNVERIFIABLE",
                        "note": fm.get("note", ""),
                    }
                )


def _decide_verdict(
    counts: Dict[str, int],
    biz_card: Dict[str, Any],
    *,
    biz_blocked: bool,
    prod_loc: int,
    lenses_ran: bool,
    unchecked: Sequence[str],
    is_en: bool,
) -> Tuple[str, str]:
    """The merge verdict and its headline."""

    def say(status: str, en: str, vi: str) -> Tuple[str, str]:
        return status, en if is_en else vi

    blocker, critical, high, medium = (counts[s] for s in ("BLOCKER", "CRITICAL", "HIGH", "MEDIUM"))
    if blocker:
        return say(
            "DO_NOT_MERGE",
            f"Do not merge — {blocker} BLOCKER finding(s) must be resolved",
            f"Chặn merge — {blocker} BLOCKER cần xử lý dứt điểm",
        )
    if critical or biz_blocked:
        numbers = (critical, biz_card.get("missing_reqs"), biz_card.get("drift_reqs"))
        en, vi = (
            ", ".join(f"{number} {name}" for number, name in zip(numbers, names) if number)
            for names in (("CRITICAL", "missing REQ(s)", "drifted REQ(s)"), ("CRITICAL", "REQ thiếu", "REQ lệch nghiệp vụ"))
        )
        return say("NEEDS_CHANGES", f"Changes requested — {en}", f"Cần sửa — {vi}")
    if high >= 2:
        return say(
            "NEEDS_CHANGES",
            f"Changes requested — {high} HIGH findings require resolution before merge",
            f"Cần sửa — {high} HIGH finding cần xác nhận trước khi merge",
        )
    if high or medium:
        return say(
            "APPROVE_WITH_NOTES",
            f"No blockers/criticals — {high} HIGH, {medium} MEDIUM note(s) to review",
            f"Không có Blocker/Critical — còn {high} HIGH, {medium} MEDIUM cần lưu ý",
        )
    if prod_loc >= 300 and not lenses_ran:
        return say(
            "APPROVE_WITH_NOTES",
            f"Clean static baseline — read the {prod_loc:,} prod LOC file by file, or run the AI lenses",
            f"Sạch probe tĩnh — cần đọc từng file của {prod_loc:,} prod LOC, hoặc chạy AI lens",
        )
    if unchecked:
        return say(
            "APPROVE_WITH_NOTES",
            f"Nothing found, but not everything was checked — {'; '.join(rk.first_of(unchecked, 2))}",
            f"Không thấy lỗi, nhưng chưa kiểm tra hết — {'; '.join(rk.first_of(unchecked, 2))}",
        )
    open_points = sum(biz_card.get(name, 0) for name in ("drift_reqs", "partial_reqs", "unverified_reqs", "scope_creep_count", "failed_checks"))
    if open_points and biz_card.get("score") is not None:
        return say(
            "APPROVE_WITH_NOTES",
            f"Nothing found, but {open_points} point(s) of the spec check are open",
            f"Không thấy lỗi, nhưng còn {open_points} điểm chưa khớp hoặc chưa đối chiếu được với spec",
        )
    if biz_card.get("score") is not None:
        return say(
            "LOOKS_GOOD",
            "Clean on code quality & business checks — ready to approve",
            "Sạch kiểm tra chất lượng & nghiệp vụ — sẵn sàng duyệt",
        )
    if lenses_ran:
        return say(
            "LOOKS_GOOD",
            "Clean on code quality — ready to approve; the business side was not checked",
            "Sạch kiểm tra chất lượng — sẵn sàng duyệt; chưa đối chiếu nghiệp vụ",
        )
    return say(
        "LOOKS_GOOD",
        "The static checks found nothing; no AI lens has looked at the code",
        "Sạch probe tĩnh; chưa có AI lens nào đọc code",
    )


def _link_reading_tour(
    stops: Sequence[Dict[str, Any]], patches: Dict[str, Dict[str, Any]], findings: Sequence[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """The stops of the reading tour with the texts of the lenses and the findings in their files."""
    by_file: Dict[Tuple[str, str], List[Tuple[Dict[str, Any], int]]] = defaultdict(list)  # a card, and its line in this file
    for f in findings:
        for report, *_ in rk.findings_by_place(f):
            repo, file, line = rk.place_of(report)
            by_file[(repo, file)].append((f, line))
    tour: List[Dict[str, Any]] = []
    for stop in stops:
        patch = patches.get(stop.get("id", ""), {})
        here: Dict[str, Tuple[Dict[str, Any], str]] = {}  # each card once, with the first place that it has in these files
        for changed in stop.get("files", []):
            for f, line in by_file.get((changed["repo"], changed["filename"]), []):
                if f["pr_id"] in ("", changed.get("pr_id")):
                    here.setdefault(f["id"], (f, f"{changed['filename'].split('/')[-1]}:{line}"))
        counted = [(f, place) for f, place in here.values() if not f.get("disproved")]
        checks = rk.as_str_list(patch.get("focus_checks")) or list(stop.get("focus_checks", []))
        for f, place in counted[:3]:
            note = f"[{f['severity']} · {f['category']}] {f['title']} ({place})"
            if note not in checks:
                checks.append(note)
        tour.append(
            {
                **stop,
                "title": patch.get("title") or stop.get("title"),
                "finding_ids": list(here),
                "highest_severity": rk.severity_max([f["severity"] for f, _ in counted]) if counted else "CLEAN",
                "focus_checks": checks or [stop.get("why_read", "Review logic correctness and edge cases.")],
            }
        )
    return tour


def _security_posture(
    findings: Sequence[Dict[str, Any]],
    surface: Dict[str, Any],
    security_data: Dict[str, Any],
    lens_outputs: Sequence[Dict[str, Any]],
    judged: bool,
) -> Dict[str, Any]:
    security = [f for f in findings if f["category"] == "SECURITY"]

    def count(values: Iterable[Any]) -> Dict[str, int]:
        return dict(sorted(Counter(str(v) for v in values if v).items()))

    return {
        "surface_score": int(surface.get("score") or 0),
        "triggers": list(surface.get("triggers") or []),
        "scanners": list(security_data.get("scanner_status") or [{"scanner": "builtin-diff-sec", "kind": "builtin", "status": "ran"}]),
        "total_security_findings": len(security),
        "cwe_counts": count(f.get("cwe") for f in security),
        "owasp_counts": count(f.get("owasp") for f in security),
        "scanner_counts": count(f.get("scanner") or "builtin" for f in security),
        "sca_vulns_count": sum(1 for f in security if str(f["rule_id"]).upper() == "SEC-DEP-VULN"),
        "sarif_out_of_diff_filtered": int(security_data.get("sarif_out_of_diff_filtered") or 0),
        "ai_sec_lens_ran": any(str(lo.get("lens") or "").lower() in ("sec", "security", "rk-sec") for lo in lens_outputs),
        "exploit_judge_ran": judged,
    }


def all_candidates(
    probe_data: Optional[Dict[str, Any]],
    quality_data: Optional[Dict[str, Any]],
    security_data: Optional[Dict[str, Any]],
    lens_outputs: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """What the scanners and the lenses report. `origin` and `source` are assigned here and can never be supplied by the JSON of a lens."""
    sources = [(probe_data, "tool", "probe"), (quality_data, "tool", "quality"), (security_data, "tool", "security")]
    sources += [(output, "llm", _lens_name(output, n)) for n, output in enumerate(lens_outputs, 1)]
    return [
        {**item, **({"severity": "MEDIUM", "challenge_note": ANOTHER_SOURCE_NOTE} if is_small and str(item.get("id")) in elsewhere else {}), "origin": origin, "source": source}
        for data, origin, source in sources
        for elsewhere in [_about_another_source(data or {})]
        for item in (data or {}).get("findings") or []
        if isinstance(item, dict)
        for is_small in [str(item.get("severity")).upper() == "LOW"]
    ]


def _about_another_source(output: Dict[str, Any]) -> Set[str]:
    """The findings of a lens about a file or a table for which a document names another one.

    When two documents disagree, a lens is not sure, and it likes to write LOW. But whoever gets the wrong data has no small problem.
    """
    rows = [row for row in output.get("data_sources") or [] if isinstance(row, dict) and _read_status(row.get("status")) == "DRIFT"]
    return {fid for row in rows for fid in rk.as_str_list(row.get("finding_ids"))}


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

    candidates = all_candidates(probe_data, quality_data, security_data, lens_outputs)
    dismissed, _ = _load_dismissed_counts(dismissed_path)
    firewall = _Firewall(
        slice_data,
        rules,
        dismissed=dismissed,
        bot_patterns=_load_bot_patterns(bot_patterns_path),
        rule_metrics=_load_rule_metrics(metrics_path, dismissed_path),
    )
    for candidate in candidates:
        firewall.normalize(candidate)
    judged = _match_judge_verdicts(candidates, judge_data)
    warnings = judged.warnings
    findings = firewall.merge_same_cause(firewall.admit_all(candidates, judged))
    findings = firewall.merge_duplicates(findings, [(candidates[at], candidates[main]) for at, main in judged.same_as.items()])
    findings.sort(key=_importance)
    cards = _give_unique_ids(findings)

    # Compare with the previous round, if there is one.
    delta_context = slice_data["delta_context"] if isinstance(slice_data.get("delta_context"), dict) else None
    previous = _load_previous_board(previous_review_path, delta_context)

    def is_locked(f: Dict[str, Any]) -> bool:
        return dt_mod._is_tool_finding(f) or _is_protected_finding(f, rules)

    resolved_findings: List[Dict[str, Any]] = []
    delta_summary: Optional[Dict[str, Any]] = None
    if previous is not None:
        findings, resolved_findings, delta_summary = dt_mod.reconcile_findings_delta(
            findings,
            previous,
            delta_context=delta_context,
            slice_data=slice_data,
            lens_outputs=lens_outputs,
            security_data=security_data,
            is_dismissed=lambda prior: bool(dismissed.get(rk.compute_finding_fingerprint(prior))),
            # What the judge may drop says nothing about an earlier finding that it may not drop.
            is_rejected=lambda prior: any(dt_mod._findings_match(prior, f) for f in firewall.rejected if is_locked(f) or not is_locked(prior)),
        )
        findings.sort(key=_importance)
    for f in findings:
        change = firewall.change_of(f)
        _hydrate_finding_snippet(f, change.hunks if change else ())
        f.pop("also_in", None)  # what an earlier round said
        f.update({name: places for name, places in {"also_in": rk.also_in(f)}.items() if places})

    low_cap = int(rules.get("low_cap", 5))
    low = [f for f in findings if f["severity"] == "LOW"]
    small = [f for f in low if rk.may_be_folded(f)]
    omitted = small[max(0, low_cap - len(low) + len(small)) :]
    omitted_ids = {f["id"] for f in omitted}
    shown = [f for f in findings if f["id"] not in omitted_ids]
    counted = [f for f in findings if not f.get("disproved")]

    brand = dict(rules.get("brand") or {"name": "PR Review Kit", "short": "RK", "ui_lang": "vi"})
    is_en = str(brand.get("ui_lang") or "vi").strip().lower().startswith("en")
    known_sources = Sources(slice_data, spec_data, firewall.changes)
    results = _LensResults(probe_data, lens_outputs, brief_data, cards, firewall.disproved, known_sources)
    answers = SpecAnswers(spec_data, results.of_business_lens, is_en)
    if spec_data:
        results.add_spec(spec_data, answers, is_en)
    scorecards = compute_scorecards(
        counted, spec_data, results.spec_coverage, results.business_truth_table, [*results.field_mapping_checks, *results.data_sources], answers
    )
    biz_card = scorecards["business_accuracy"]
    if biz_card["status"] == "NO_SPEC" and not (biz_card["out_of_scope_reqs"] or answers.aside):
        biz_card["summary"] = _why_no_spec(slice_data, spec_data, is_en)
    gaps = len(rk.unread_specs(spec_data))
    unchecked = [f"{gaps} linked document(s) could not be read" if is_en else f"{gaps} tài liệu được liên kết chưa đọc được"] if gaps else []
    unchecked += [f"rk-biz calls `{title}` not about this change" if is_en else f"rk-biz cho rằng `{title}` không thuộc thay đổi này" for title in answers.tickets_aside()]
    if lens_outputs and biz_card["status"] == "PENDING_AUDIT" and not answers.tickets_aside():
        unchecked.append("the change was not compared with its documents" if is_en else "thay đổi chưa được đối chiếu với tài liệu")

    stats = slice_data.get("stats", {})
    counts = {s: sum(1 for f in counted if f["severity"] == s) for s in rk.SEVERITY_ORDER}
    status, headline = _decide_verdict(
        counts,
        biz_card,
        biz_blocked=biz_card.get("missing_reqs", 0) > 0
        or any(f["category"] == "BIZ" and f["severity"] in ("BLOCKER", "CRITICAL") for f in counted),
        prod_loc=int(stats.get("prod_loc", stats.get("real_loc", 0))),
        lenses_ran=bool(lens_outputs),
        unchecked=unchecked + [str(x) for x in (security_data or {}).get("unchecked") or []],
        is_en=is_en,
    )
    lower = {s: sum(1 for f in counted if f["severity"] == s != _rated(f)) for s in ("BLOCKER", "CRITICAL", "HIGH")}
    if any(lower.values()):
        names = ", ".join(f"{number} {severity}" for severity, number in lower.items() if number)
        headline += f"; the judge rates {names} lower" if is_en else f"; judge xếp {names} thấp hơn"
    disproved = len(findings) - len(counted)
    if disproved:
        headline += f"; {disproved} disproved finding(s) not counted" if is_en else f"; {disproved} finding bị bác, không tính"

    # A document that nobody read comes first: what the lenses ask for is only about what they got.
    must_check = [*([_say_unread(spec_data, is_en)] if gaps else []), *results.must_check]
    for f in [x for x in counted if x["severity"] in ("BLOCKER", "CRITICAL", "HIGH")][:3]:
        item = f"[{f['severity']} · {f['category']} · {f['confidence']}%] {f['title']} — `{f['file']}:{f['line']}`"
        if item not in must_check:
            must_check.append(item)
    if biz_card["score"] is None and not biz_card["unverified_reqs"] and biz_card["summary"] not in must_check:
        must_check.insert(4, biz_card["summary"])  # the page and the summary begin with five of them
    if not must_check:
        must_check.append(
            "Read the files in the order of the list: contracts and core logic come first."
            if is_en
            else "Đọc các file theo thứ tự trong danh sách: contract và core logic đứng trước."
        )

    if perspective not in rk.REVIEW_PERSPECTIVES:
        perspective = str(slice_data.get("review_perspective") or "self")
    if perspective not in rk.REVIEW_PERSPECTIVES:
        perspective = "self"
    brief = build_baseline_ticket_brief(
        slice_data=slice_data, probe_data=probe_data, spec_data=spec_data, findings=[f for f in shown if not f.get("disproved")], perspective=perspective, rules=rules
    )
    brief = merge_ticket_brief(brief, brief_data)
    asked = _with_questions_about_the_data(brief["reviewer_questions"], findings, slice_data, spec_data, results, answers)
    asked += _questions_about_limits(results.input_limits)  # they can name a file, and do not ask about it
    brief["reviewer_questions"] = sorted(asked, key=lambda q: rk.SEVERITY_RANK.get(str(q.get("priority")).upper(), rk.SEVERITY_RANK["MEDIUM"]))
    for part, rows, name in (("biz_summary", "user_flow", "action"), ("biz_summary", "key_business_rules", "rule"), ("tech_summary", "data_flow", "step")):
        brief[part] = {**brief[part], rows: known_sources.mark("Brief", brief[part][rows], name)}
    unread = [
        {"type": u.get("type"), "title": u.get("title") or u.get("ref"), "ref": u.get("ref"), "status": "unavailable", "note": u.get("reason"), **({"from": u["from"]} if u.get("from") else {})}
        for u in (spec_data or {}).get("unavailable_sources") or []
    ]
    read = list((spec_data or {}).get("sources") or [])
    not_named = answers.not_named() if results.of_business_lens else set()
    answer_about: Dict[int, Dict[str, Any]] = {n: {"not_named": True} for n in not_named}
    answer_about.update({n: {"not_about": why} for n, why in answers.aside.items()})
    if not_named:
        titles = ", ".join(f"`{read[n]['title']}`" for n in sorted(not_named))
        results.warnings.append(
            f"Lens {_lens_name(results.of_business_lens[0], 1)}: no result names {titles}. Compare the change with their texts in `spec-texts`, or name them in `not_about_this_change`."
        )
    surface = cp.compute_security_surface(slice_data, probe_data, security_data)
    if not lens_outputs:
        mode = "deterministic-baseline"
    else:
        mode = "verified-ai-review" if judge_data else "full-ai-review"

    board = {
        "schema": "review-kit.board.v1",
        "profile_id": str(rules.get("id") or "default"),
        "project_brand": brand,
        "review_id": slice_data["review_id"],
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": slice_data["title"],
        "mode": mode,
        "review_tier": detect_review_tier(slice_data, probe_data, spec_data, rules) if tier == "auto" else tier,
        "review_perspective": perspective,
        "ticket_brief": brief,
        "verdict": {
            "status": status,
            "highest_severity": rk.severity_max([f["severity"] for f in counted]) if counted else "CLEAN",
            "headline": headline,
            "human_must_check": must_check,
        },
        "scorecards": scorecards,
        "security_posture": _security_posture(findings, surface, security_data or {}, lens_outputs, bool(judge_data)),
        "prs": [{field: p.get(field, default) for field, default in BOARD_PR_FIELDS.items()} for p in slice_data.get("prs", [])],
        "summary": {
            **stats,
            "severity_counts": counts,
            "category_counts": {c: sum(1 for f in counted if f["category"] == c) for c in rk.FINDING_CATEGORIES},
            "disproved_count": disproved,
            "low_omitted_count": len(omitted),
            "suppressed_count": len(firewall.suppressed),
            "total_findings": len(findings),
        },
        "impact_vector": probe_data.get("impact_vector", []),
        "architecture_flow": probe_data.get("architecture_flow", []),
        "reading_tour": _link_reading_tour(slice_data.get("reading_tour", []), results.tour_patches, shown),
        "generated_files": slice_data.get("generated_files", []),
        "diff_lines": slice_data.get("diff_lines", {}),
        "findings": shown,
        "suppressed_findings": firewall.suppressed,
        "low_omitted_count": len(omitted),
        "low_omitted": omitted[:MAX_OMITTED_FINDINGS],
        "blast_radius": results.blast_radius,
        "variant_matrix": results.variant_matrix,
        "spec_sources": [*({**source, **answer_about.get(n, {})} for n, source in enumerate(read)), *unread],
        "spec_coverage": results.spec_coverage,
        "business_truth_table": results.business_truth_table,
        "field_mapping_checks": results.field_mapping_checks,
        "data_sources": results.data_sources,
        "input_limits": results.input_limits,
    }
    warnings += firewall.warnings + results.warnings + known_sources.warnings
    if warnings:
        board["warnings"] = [_one_line(warning) for warning in warnings]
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
    ap.add_argument("--spec", help="Optional path to review-kit.spec.v1 JSON (default: the one that `rk prepare` left next to the slice)")
    ap.add_argument("--lens", action="extend", nargs="+", default=[], help="Specialist review-kit.lens.v1 JSON files, or a pattern such as 'lens-*.json' (repeatable)")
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


def written_board(board: Dict[str, Any], path: Path) -> str:
    """What a command says about the board that it has written."""
    counts = ", ".join(f"{number} {severity}" for severity, number in board["summary"]["severity_counts"].items() if number)
    unsure = [_finding_name(f["origin"], f["source"], f["id"]) for f in board.get("suppressed_findings") or [] if f["drop_reason"] == "low_confidence"]
    dropped = f"\ndropped, because nobody is sure enough of them: {', '.join(unsure)}" if unsure else ""
    return f"review board JSON written: {path} (verdict={board['verdict']['status']}, {counts or 'no findings'}){dropped}"


def read_lenses(paths: Sequence[Union[str, Path]]) -> List[Dict[str, Any]]:
    """The results of the lenses. A model wrote them."""
    lenses = [rk.load_json_object(path, "lens JSON") for path in paths]
    for path, lens in zip(paths, lenses):
        errors = rk.validate_lens_output(lens)
        if errors:
            raise rk.ReviewKitError(f"invalid lens output ({path}): " + "; ".join(errors))
    return lenses


def main(argv: Optional[Sequence[str]] = None) -> int:
    from core import exporters

    args = parse_args(argv)

    def load_json_opt(path: Optional[str], label: str) -> Optional[Dict[str, Any]]:
        return rk.load_json_object(path, f"{label} JSON") if path else None

    slice_data = load_json_opt(args.slice, "slice")
    probe_data = load_json_opt(args.probe, "probe")
    quality_data = load_json_opt(args.quality, "quality")
    security_data = load_json_opt(args.security, "security")
    spec_path = args.spec or rk.of_the_run("spec-contract.json", args.slice, slice_data)
    spec_data = load_json_opt(spec_path, "spec")
    judge_data = load_json_opt(args.judge, "judge")
    brief_data = load_json_opt(args.brief, "brief")
    rules = rk.rules_of_run(args, slice_data)
    lenses = read_lenses(rk.expand_files(args.lens))
    # These files can come from a model.
    for label, path, data, validate in (
        ("spec contract", spec_path, spec_data, rk.validate_spec_contract),
        ("judge verdicts", args.judge, judge_data, rk.validate_judge_verdicts),
        ("ticket brief", args.brief, brief_data, rk.validate_ticket_brief),
    ):
        errors = validate(data) if data is not None else []
        if errors:
            raise rk.ReviewKitError(f"invalid {label} ({path}): " + "; ".join(errors))

    dismissed_path = (
        Path(args.dismissed)
        if args.dismissed
        else (rk.get_profile_state_dir(rules) / "dismissed.jsonl")
    )
    metrics_path = Path(args.metrics) if args.metrics else None
    prev_rev_path = Path(args.since_run).expanduser() if args.since_run else None
    if prev_rev_path and not prev_rev_path.is_file():
        raise rk.ReviewKitError(f"previous review board not found: {prev_rev_path}")
    recorded = str(((slice_data or {}).get("delta_context") or {}).get("prev_review_path") or "")
    if recorded and not prev_rev_path and not Path(recorded).is_file():
        prev_rev_path = Path(args.slice).parent / "previous-round" / "review.json"  # the run folder may have moved
        if not prev_rev_path.is_file():
            raise rk.ReviewKitError(
                f"the board of the previous round is gone: {recorded}. Name its new place with --since-run, or run `rk prepare` again."
            )
    bot_rel = str((rules.get("ssot") or {}).get("bot_patterns") or "").strip()
    ws = rk.workspace_of_run(args, slice_data)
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
        print(written_board(board, out_path))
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
