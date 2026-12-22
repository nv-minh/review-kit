#!/usr/bin/env python3
"""Zero-Token LLM Context Pack Compiler (`review-kit.llm-pack.v1`) for Review Kit v3.

Compiles raw Stage 0 artifacts (`slice.json`, `probe.json`, `quality.json`,
`spec-contract.json`, `investigation.json`) into a single ultra-compact,
token-budgeted JSON pack designed for clean-context specialist LLM lenses:
  - Production diffs (L0..L6) prioritized by architectural risk layer (and Round 2+
    delta files first when reviewing incremental pushes)
  - L7 Test Index only (file paths, LOC, extracted Test/it/describe names & @AC tags)
    instead of megabytes of raw test fixture patches (~98% test token savings)
  - Language & lens routing hints (so irrelevant language standards are never loaded,
    and Judge / Biz / Impact passes are skipped automatically when not triggered)
  - Filtered `project_conventions[]` (golden house patterns matching touched langs/layers)
  - Compact spec digest & deterministic probe summary with null/empty keys pruned

Python 3.9+ standard library only. Strictly read-only on project repos.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk


TEST_FN_RE = re.compile(
    r"^\s*(?:"
    r"func\s+(Test[A-Za-z0-9_]+)\s*\("
    r"|(?:describe|it|test)(?:\.each)?\s*\(\s*['\"`]([^'\"`\n]{2,100})['\"`]"
    r"|(?:async\s+)?def\s+(test_[A-Za-z0-9_]+)\s*\("
    r"|@test\s+['\"]([^'\"\n]{2,100})['\"]"
    r")"
)
# Byte budgets: line counts alone let one minified/huge line balloon the pack.
MAX_PATCH_LINE_CHARS = 2000
MAX_TOTAL_DIFF_BYTES = 400_000

AC_TAG_RE = re.compile(r"@?(?:AC|REQ|BIZ)-\d+[A-Za-z0-9._-]*")

SEC_AUTH_CRYPTO_RE = re.compile(
    r"\b(?:jwt|oauth|oidc|bearer|rbac|authz|authn|permission|authorize|middleware|session|cookie|csrf|"
    r"cors|bcrypt|argon2|scrypt|hmac|tls|x509|crypto|decrypt|encrypt|signing|secret|password|tenant_?id|org_?id)\b",
    re.IGNORECASE,
)
SEC_EXEC_IO_RE = re.compile(
    r"\b(?:exec\.Command|child_process|execSync|subprocess|os\.system|os\.popen|eval\(|pickle\.|yaml\.load|"
    r"http\.Get|http\.NewRequest|fetch\(|axios\.|requests\.|httpx\.|os\.ReadFile|os\.Open|fs\.readFile|sendFile|xml\.|lxml)\b"
)
SEC_LLM_AGENT_RE = re.compile(
    r"\b(?:system_?prompt|systemInstruction|openai|anthropic|gemini|mcp_?tool|tool_?call|function_?call|langchain|llamaindex)\b",
    re.IGNORECASE,
)
DEP_MANIFEST_NAMES = {
    "package.json", "go.mod", "requirements.txt", "pyproject.toml", "cargo.toml", "gemfile", "pom.xml", "build.gradle",
}


def compute_security_surface(
    slice_data: Dict[str, Any],
    probe_data: Optional[Dict[str, Any]] = None,
    security_data: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministically score the PR's security attack surface to gate `rk-sec` cleanly."""
    triggers: List[str] = []
    score = 0

    def _add(tag: str, weight: int) -> None:
        nonlocal score
        if tag not in triggers:
            triggers.append(tag)
            score += weight

    stats = slice_data.get("stats", {})
    lc = stats.get("layer_file_counts", {})
    if lc.get("L2", 0) > 0:
        _add("L2_AUTH_INFRA", 35)
    if lc.get("L5", 0) > 0:
        _add("API_ENDPOINT", 20)
    if lc.get("L4", 0) > 0:
        _add("DB_QUERY", 15)
    if slice_data.get("lockfile_security_diffs"):
        _add("DEP_CHANGE", 15)

    for lf in slice_data.get("logic_files") or []:
        if not isinstance(lf, dict):
            continue
        lid = str(lf.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(lf.get("filename") or "")
        if lid == "L2" and str(lf.get("status") or "").lower() == "removed":
            _add("L2_AUTH_REMOVED", 30)
        base = Path(fname).name.lower()
        if base in DEP_MANIFEST_NAMES or (base.startswith("requirements") and base.endswith(".txt")):
            _add("DEP_CHANGE", 15)

        added_text = "\n".join(
            str(a.get("text") or "")
            for h in rk.get_file_hunks(lf)
            for a in h.get("added", [])
        )
        if not added_text:
            continue
        if SEC_AUTH_CRYPTO_RE.search(added_text):
            _add("AUTH_CRYPTO", 25)
        if SEC_EXEC_IO_RE.search(added_text):
            _add("EXEC_HTTP_IO", 20)
        if SEC_LLM_AGENT_RE.search(added_text):
            _add("LLM_AGENT", 20)

    p_sec = [f for f in ((probe_data or {}).get("findings") or []) if rk.infer_finding_category(f) == "SECURITY"]
    s_sec = list((security_data or {}).get("findings") or [])
    static_sec_count = len(p_sec) + len(s_sec)
    if static_sec_count > 0:
        _add("STATIC_SEC_HIT", 35)

    scanners_ran: List[str] = ["builtin-diff-sec"]
    for st in (security_data or {}).get("scanner_status") or []:
        if isinstance(st, dict) and str(st.get("status") or "").startswith("ran"):
            sname = str(st.get("scanner") or "")
            if sname and sname not in scanners_ran:
                scanners_ran.append(sname)

    return {
        "score": min(100, score),
        "triggers": triggers,
        "scanners_ran": scanners_ran,
        "static_security_findings": static_sec_count,
        "sarif_out_of_diff_filtered": int((security_data or {}).get("sarif_out_of_diff_filtered") or 0),
    }


def _prune_empty(obj: Any) -> Any:
    """Drop empty strings, None, and empty lists/dicts to minimize LLM token waste."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            pv = _prune_empty(v)
            if pv is None or pv == "" or pv == [] or pv == {}:
                continue
            out[k] = pv
        return out
    if isinstance(obj, list):
        return [_prune_empty(x) for x in obj if x is not None and x != ""]
    return obj


def _extract_test_index_entry(lf: Dict[str, Any]) -> Dict[str, Any]:
    """Extract compact test function / scenario index from an L7 test file."""
    tests: List[str] = []
    ac_tags: List[str] = []
    for h in rk.get_file_hunks(lf):
        for a in h.get("added", []):
            txt = str(a.get("text") or "")
            m = TEST_FN_RE.match(txt)
            if m:
                name = (m.group(1) or m.group(2) or m.group(3) or m.group(4) or "").strip()
                if name and name not in tests and len(tests) < 20:
                    tests.append(name[:90])
            for tag in AC_TAG_RE.findall(txt):
                if tag not in ac_tags and len(ac_tags) < 12:
                    ac_tags.append(tag)
    entry: Dict[str, Any] = {
        "pr": lf.get("pr_id", ""),
        "repo": lf.get("repo", ""),
        "file": lf.get("filename", ""),
        "loc": f"+{lf.get('additions', 0)}/-{lf.get('deletions', 0)}",
    }
    if tests:
        entry["tests"] = tests
    if ac_tags:
        entry["ac_tags"] = ac_tags
    return entry


def detect_languages_and_ssot(
    slice_data: Dict[str, Any],
    rules: Optional[Dict[str, Any]] = None,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Detect touched production languages and return ONLY the relevant SSOT docs from profile/repo."""
    langs: Set[str] = set()
    repos_touched: Set[str] = set()
    for lf in slice_data.get("logic_files", []):
        if lf.get("repo"):
            repos_touched.add(str(lf["repo"]))
        if lf.get("layer_id") == "L7":
            continue
        fn = str(lf.get("filename") or "").lower()
        if fn.endswith(".go"):
            langs.add("go")
        elif fn.endswith((".ts", ".tsx", ".js", ".jsx")):
            langs.add("ts")
        elif fn.endswith(".sql"):
            langs.add("sql")
        elif fn.endswith(".proto"):
            langs.add("proto")
        elif fn.endswith((".graphql", ".graphqls")):
            langs.add("graphql")
        elif fn.endswith((".tf", ".tfvars", ".yaml", ".yml")):
            langs.add("infra")
        elif fn.endswith(".py"):
            langs.add("python")
        elif fn.endswith((".java", ".kt")):
            langs.add("jvm")
        elif fn.endswith(".rs"):
            langs.add("rust")
        elif fn.endswith(".swift"):
            langs.add("swift")

    prof = rules or {}
    ssot = prof.get("ssot") or {}
    ssot_docs: List[str] = []

    def _add_doc(d: str) -> None:
        s = str(d or "").strip()
        if s and s not in ssot_docs:
            ssot_docs.append(s)

    for doc in ssot.get("always") or []:
        _add_doc(doc)
    by_lang = ssot.get("by_language") or {}
    for lg in sorted(langs):
        for doc in by_lang.get(lg) or []:
            _add_doc(doc)

    # Auto-discover standard repo docs (`REVIEW.md`, `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md`) when cloned locally
    auto_names = list(ssot.get("auto_discover_repo_docs") or [])
    if auto_names and not ssot_docs:
        for rname in sorted(repos_touched):
            rpath = rk.resolve_repo_local_path(prof, rname, workspace_root=workspace_root)
            if rpath is None:
                continue
            for doc_name in auto_names:
                cand = rpath / doc_name
                if cand.is_file():
                    _add_doc(str(cand))

    return {
        "languages": sorted(langs),
        "recommended_ssot_docs": ssot_docs,
    }


def _recommend_routing(
    slice_data: Dict[str, Any],
    probe_data: Optional[Dict[str, Any]],
    quality_data: Optional[Dict[str, Any]],
    spec_data: Optional[Dict[str, Any]],
    rules: Dict[str, Any],
    security_data: Optional[Dict[str, Any]] = None,
    security_surface: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute adaptive review tier and the exact minimal set of LLM lenses to run."""
    thresholds = rules.get("quality_thresholds", {})
    quick_max = int(thresholds.get("quick_tier_max_prod_loc", 150))
    deep_min = int(thresholds.get("deep_tier_min_prod_loc", 800))

    stats = slice_data.get("stats", {})
    prod_loc = int(stats.get("prod_loc", stats.get("real_loc", 0)))
    lc = stats.get("layer_file_counts", {})
    repos = {p.get("repo", "") for p in slice_data.get("prs", []) if p.get("repo")}
    pr_count = int(stats.get("pr_count", len(slice_data.get("prs", []))))
    perspective = str(slice_data.get("review_perspective") or "self")

    p_findings = list((probe_data or {}).get("findings", []))
    q_findings = list((quality_data or {}).get("findings", []))
    s_findings = list((security_data or {}).get("findings", []))
    all_static = p_findings + q_findings + s_findings
    sec_surf = security_surface if security_surface is not None else compute_security_surface(slice_data, probe_data, security_data)

    has_impact_trigger = bool(
        lc.get("L0", 0) > 0
        or lc.get("L1", 0) > 0
        or lc.get("L2", 0) > 0
        or len(repos) >= 2
        or pr_count >= 2
        or (probe_data or {}).get("requires_variant_matrix")
        or (probe_data or {}).get("sql_stub_pairs")
        or (probe_data or {}).get("platform_checks")
    )
    has_high_risk = bool(
        lc.get("L0", 0) > 0
        or lc.get("L2", 0) > 0
        or (probe_data or {}).get("requires_variant_matrix")
        or (probe_data or {}).get("sql_stub_pairs")
        or any(f.get("severity") in ("BLOCKER", "CRITICAL") for f in (p_findings + s_findings))
    )
    # Like the business scorecard: what the PR author wrote in the PR body is a claim, not a spec.
    spec = spec_data or {}
    stated = [r for k in ("requirements", "field_mappings", "business_rules", "ui_states") for r in spec.get(k) or []]
    has_spec = any(not str(r.get("source_ref") or "").startswith("pr:") for r in stated) or any(
        s.get("status") == "parsed" and s.get("type") != "pr_body" for s in spec.get("sources") or []
    )

    if prod_loc >= deep_min or len(repos) >= 2 or pr_count >= 2 or has_high_risk:
        tier = "deep"
    elif prod_loc < quick_max and not has_spec and not p_findings and not s_findings:
        tier = "quick"
    else:
        tier = "standard"

    active_lenses: List[str] = []
    skipped_lenses: Dict[str, str] = {}

    # 1. Brief (+ absorbed Reading Tour polish & Human Must-Check)
    if perspective == "peer" or tier in ("standard", "deep") or has_spec:
        active_lenses.append("rk-brief")
    else:
        skipped_lenses["rk-brief"] = "small self PR without external specs"
    skipped_lenses["rk-map"] = "absorbed into rk-brief during orchestrated runs (standalone still available)"

    # 2. Biz Accuracy (strictly isolated whenever specs exist)
    if has_spec:
        active_lenses.append("rk-biz")
    else:
        skipped_lenses["rk-biz"] = "NO_SPEC — no parsed business spec docs"

    # 3. Code Audit & Quality
    if tier == "quick":
        if perspective == "peer" or q_findings:
            active_lenses.append("rk-audit")
        else:
            skipped_lenses["rk-audit"] = "quick tier clean self PR"
        skipped_lenses["rk-quality"] = "quick tier covered by deterministic `rk quality`"
    elif tier == "standard":
        active_lenses.append("rk-audit+quality")
        skipped_lenses["rk-quality"] = "combined with language-gated rk-audit on standard tier"
    else:
        active_lenses.append("rk-quality")
        active_lenses.append("rk-audit")

    # 4. Impact (only when cross-repo / L0 / L1 / L2 / variant / SQL-stub triggers fire)
    if has_impact_trigger:
        active_lenses.append("rk-impact")
    else:
        skipped_lenses["rk-impact"] = "single-repo leaf PR without L0/L1/L2, variant, or SQL-stub triggers"

    # 5. Dedicated Security Lens (`rk-sec`) — strictly security-surface-gated (0 extra tokens on UI/docs/test PRs)
    sec_enabled = (rules.get("security") or {}).get("enabled", True) is not False
    if sec_enabled and sec_surf.get("triggers"):
        active_lenses.append("rk-sec")
    else:
        skipped_lenses["rk-sec"] = (
            "security disabled in profile" if not sec_enabled else "no security surface touched"
        )

    # 6. Judge (run when candidate findings meet threshold OR any MEDIUM+ SECURITY candidate exists)
    judge_threshold = "MEDIUM+" if tier == "deep" else "HIGH+ (or MEDIUM+ SECURITY)"
    static_qualifying = sum(
        1
        for f in all_static
        if (
            f.get("severity") in ("BLOCKER", "CRITICAL", "HIGH", "MEDIUM")
            if (tier == "deep" or rk.infer_finding_category(f) == "SECURITY")
            else f.get("severity") in ("BLOCKER", "CRITICAL", "HIGH")
        )
    )
    return {
        "tier": tier,
        "perspective": perspective,
        "active_lenses": active_lenses,
        "skipped_lenses": skipped_lenses,
        "judge_policy": (
            f"Run rk-judge on {judge_threshold} candidates ONLY if >=1 candidate qualifies "
            f"(static baseline currently has {static_qualifying} qualifying candidate(s))."
        ),
        "stale_base_early_stop": any(f.get("rule_id") in ("RK-STALE-BASE", "MINT-STALE-BASE") for f in p_findings),
    }


def filter_project_conventions(
    rules: Dict[str, Any],
    *,
    touched_languages: Sequence[str],
    touched_repos: Sequence[str],
    touched_layers: Sequence[str],
    max_items: int = 10,
) -> List[Dict[str, Any]]:
    """Filter `profile.coding_conventions[]` strictly by touched languages, repos, and layers."""
    raw_convs = rules.get("coding_conventions") or []
    if not isinstance(raw_convs, list) or not raw_convs:
        return []
    lang_set = {str(x).strip().lower() for x in touched_languages if str(x).strip()}
    repo_set = {str(x).strip().lower() for x in touched_repos if str(x).strip()}
    layer_set = {str(x).strip().upper() for x in touched_layers if str(x).strip()}

    matched: List[Dict[str, Any]] = []
    for conv in raw_convs:
        if not isinstance(conv, dict) or not conv.get("id") or not conv.get("good_pattern"):
            continue
        c_langs = {str(x).strip().lower() for x in (conv.get("languages") or []) if str(x).strip()}
        c_repos = {str(x).strip().lower() for x in (conv.get("repos") or []) if str(x).strip()}
        c_layers = {str(x).strip().upper() for x in (conv.get("layers") or []) if str(x).strip()}
        if c_langs and lang_set and not (c_langs & lang_set):
            continue
        if c_langs and not lang_set:
            continue
        if c_repos and repo_set and not (c_repos & repo_set):
            continue
        if c_layers and layer_set and not (c_layers & layer_set):
            continue
        matched.append(
            _prune_empty(
                {
                    "id": str(conv.get("id") or ""),
                    "title": str(conv.get("title") or "")[:120],
                    "severity": str(conv.get("severity") or "MEDIUM").upper(),
                    "good_pattern": str(conv.get("good_pattern") or "")[:260],
                    "anti_pattern": str(conv.get("anti_pattern") or "")[:200],
                    "exemplars": [str(e) for e in (conv.get("exemplars") or [])[:2]],
                }
            )
        )
        if len(matched) >= max_items:
            break
    return matched


def _requirements_by_priority(requirements: Any) -> List[Dict[str, Any]]:
    """Order requirements so independent spec sources outrank the PR description (`pr:` refs) under the cap."""
    reqs = [r for r in (requirements or []) if isinstance(r, dict)]
    return sorted(reqs, key=lambda r: 1 if str(r.get("source_ref") or "").startswith("pr:") else 0)


def build_llm_pack(
    *,
    slice_data: Dict[str, Any],
    rules: Dict[str, Any],
    probe_data: Optional[Dict[str, Any]] = None,
    quality_data: Optional[Dict[str, Any]] = None,
    security_data: Optional[Dict[str, Any]] = None,
    spec_data: Optional[Dict[str, Any]] = None,
    investigation_data: Optional[Dict[str, Any]] = None,
    max_prod_lines_per_file: int = 140,
    max_total_diff_lines: int = 1800,
) -> Dict[str, Any]:
    """Build a compact, token-budgeted `review-kit.llm-pack.v1` JSON for specialist LLM lenses."""
    logic_files = list(slice_data.get("logic_files", []))
    delta_ctx = slice_data.get("delta_context") if isinstance(slice_data.get("delta_context"), dict) else None
    delta_file_paths: Set[str] = set()
    delta_file_qual: Set[str] = set()
    prior_open_files: Set[str] = set()
    if delta_ctx:
        for fn in delta_ctx.get("delta_file_paths") or []:
            delta_file_paths.add(str(fn))
        for q in delta_ctx.get("delta_files") or []:
            delta_file_qual.add(str(q))
        for pf in delta_ctx.get("prior_open_findings") or []:
            if isinstance(pf, dict) and pf.get("file"):
                prior_open_files.add(str(pf["file"]))

    def _is_delta_file(lf: Dict[str, Any]) -> bool:
        if not delta_ctx or not (delta_file_paths or delta_file_qual):
            return False
        fn = str(lf.get("filename") or "")
        rp = str(lf.get("repo") or "")
        return fn in delta_file_paths or f"{rp}:{fn}" in delta_file_qual

    # On Round 2+ delta reviews, prioritize newly changed files first so unchanged files never starve delta hunks
    if delta_ctx and (delta_file_paths or delta_file_qual):
        logic_files.sort(
            key=lambda lf: (
                0 if _is_delta_file(lf) else (1 if str(lf.get("filename") or "") in prior_open_files else 2)
            )
        )

    prod_diffs: List[Dict[str, Any]] = []
    test_index: List[Dict[str, Any]] = []
    touched_layers: Set[str] = set()

    used_diff_lines = 0
    used_diff_bytes = 0
    truncated_files = 0
    delta_omitted_unchanged = 0
    for lf in logic_files:
        lid = str(lf.get("layer_id") or "L6")
        if lid == "L7":
            test_index.append(_extract_test_index_entry(lf))
            continue
        touched_layers.add(lid)

        # On Round 2+ delta runs, skip raw patch bodies for files unchanged since previous reviewed SHA
        # (unless the file still carries a prior open finding that lenses should verify).
        if delta_ctx and (delta_file_paths or delta_file_qual):
            is_d = _is_delta_file(lf)
            fn = str(lf.get("filename") or "")
            if not is_d and fn not in prior_open_files:
                delta_omitted_unchanged += 1
                prod_diffs.append(
                    {
                        "pr": lf.get("pr_id", ""),
                        "repo": lf.get("repo", ""),
                        "layer": lid,
                        "file": fn,
                        "status": lf.get("status", "modified"),
                        "loc": f"+{lf.get('additions', 0)}/-{lf.get('deletions', 0)}",
                        "unchanged_since_prev_round": True,
                        "patch_omitted": f"unchanged since prior review {delta_ctx.get('prev_review_id', '')}",
                    }
                )
                continue

        # Compact fully deleted files (`status == "removed"` and 0 additions) to avoid burning LLM context on `-` walls.
        # Keep a 24-line preview for high-risk L0/L1/L2 deletions (migrations, contracts, auth/infra); tombstone L3..L6.
        is_pure_removed = (
            str(lf.get("status") or "").lower() == "removed"
            and int(lf.get("additions", 0)) == 0
        )
        if is_pure_removed and lid not in ("L0", "L1", "L2"):
            prod_diffs.append(
                {
                    "pr": lf.get("pr_id", ""),
                    "repo": lf.get("repo", ""),
                    "layer": lid,
                    "file": lf.get("filename", ""),
                    "status": "removed",
                    "loc": f"+0/-{lf.get('deletions', 0)}",
                    "patch_omitted": "file fully deleted (inspect slice.json if full removed body is needed)",
                }
            )
            continue

        # Reconstruct unified patch from either compact `patch` or legacy `hunks`
        raw_patch = str(lf.get("patch") or "")
        if not raw_patch and lf.get("hunks"):
            raw_patch = "\n".join(
                ln for h in lf.get("hunks", []) for ln in h.get("raw_lines", [])
            )
        if not raw_patch:
            raw_patch = str(lf.get("patch_preview") or "")

        lines = rk.split_diff_lines(raw_patch)
        remaining = max(0, max_total_diff_lines - used_diff_lines)
        # Always reserve at least 24 lines for L0/L1/L2/L3 even on giant PRs
        floor_budget = 24 if lid in ("L0", "L1", "L2", "L3") else 0
        file_cap = 24 if is_pure_removed else max_prod_lines_per_file
        budget = min(file_cap, max(remaining, floor_budget))

        if budget <= 0:
            truncated_files += 1
            prod_diffs.append(
                {
                    "pr": lf.get("pr_id", ""),
                    "repo": lf.get("repo", ""),
                    "layer": lid,
                    "file": lf.get("filename", ""),
                    "status": lf.get("status", "modified"),
                    "loc": f"+{lf.get('additions', 0)}/-{lf.get('deletions', 0)}",
                    "patch_omitted": f"total diff budget ({max_total_diff_lines}L) reached; inspect via slice.json if needed",
                }
            )
            continue

        kept = []
        for raw_ln in lines[:budget]:
            if len(raw_ln) > MAX_PATCH_LINE_CHARS:
                raw_ln = raw_ln[:MAX_PATCH_LINE_CHARS] + f" ...[+{len(raw_ln) - MAX_PATCH_LINE_CHARS} chars truncated]"
            ln_bytes = len(raw_ln.encode("utf-8", errors="replace")) + 1
            if used_diff_bytes + ln_bytes > MAX_TOTAL_DIFF_BYTES:
                break
            used_diff_bytes += ln_bytes
            kept.append(raw_ln)
        omitted = max(0, len(lines) - len(kept))
        used_diff_lines += len(kept)
        if omitted:
            truncated_files += 1
        patch_out = "\n".join(kept) + (f"\n... (+{omitted}L omitted)" if omitted else "")
        diff_item: Dict[str, Any] = {
            "pr": lf.get("pr_id", ""),
            "repo": lf.get("repo", ""),
            "layer": lid,
            "file": lf.get("filename", ""),
            "status": lf.get("status", "modified"),
            "loc": f"+{lf.get('additions', 0)}/-{lf.get('deletions', 0)}",
            "patch": patch_out,
        }
        if delta_ctx and _is_delta_file(lf):
            diff_item["delta_changed"] = True
        prod_diffs.append(diff_item)

    compact_prs = [
        _prune_empty(
            {
                "id": p.get("id"),
                "repo": p.get("repo"),
                "number": p.get("number"),
                "url": p.get("url"),
                "title": p.get("title"),
                "author": p.get("author"),
                "base": p.get("base"),
                "head": p.get("head"),
                "mergeable_state": p.get("mergeable_state"),
                "jira_keys": p.get("jira_keys"),
                "prod_loc": p.get("prod_loc"),
                "test_loc": p.get("test_loc"),
                "generated_loc": p.get("generated_loc"),
                "foreign_commit_count": p.get("foreign_commit_count") or None,
                "commit_count": p.get("commit_count") or None,
                "foreign_jira_keys": p.get("foreign_jira_keys") or None,
                "body": str(p.get("body") or "").strip()[:1200],
                "comments": [
                    {"author": c.get("author", ""), "body": str(c.get("body", ""))[:300]}
                    for c in (p.get("comments") or [])[:5]
                ],
            }
        )
        for p in slice_data.get("prs", [])
    ]

    tour_outline = [
        {
            "id": st.get("id"),
            "stop_no": st.get("stop_no"),
            "layer": st.get("layer_id"),
            "title": st.get("title"),
            "loc": st.get("real_loc"),
            "files": [f.get("filename") for f in st.get("files", [])],
        }
        for st in slice_data.get("reading_tour", [])
    ]

    static_findings = [
        _prune_empty(
            {
                "id": f.get("id"),
                "rule_id": f.get("rule_id"),
                "category": f.get("category") or rk.infer_finding_category(f),
                "severity": f.get("severity"),
                "cwe": f.get("cwe"),
                "owasp": f.get("owasp"),
                "scanner": f.get("scanner"),
                "tier": f.get("evidence_tier"),
                "confidence": f.get("confidence"),
                "repo": f.get("repo"),
                "file": f.get("file"),
                "line": f.get("line"),
                "title": f.get("title"),
                "why": str(f.get("why") or "")[:240],
            }
        )
        for f in (
            list((probe_data or {}).get("findings", []))
            + list((quality_data or {}).get("findings", []))
            + list((security_data or {}).get("findings", []))
        )
    ]

    spec_digest: Optional[Dict[str, Any]] = None
    if spec_data:
        spec_digest = _prune_empty(
            {
                "spec_id": spec_data.get("spec_id"),
                "jira_keys": spec_data.get("jira_keys", [])[:8],
                "jira_context": spec_data.get("jira_context"),
                "sources": [
                    {"type": s.get("type"), "title": s.get("title"), "status": s.get("status")}
                    for s in spec_data.get("sources", [])
                ],
                "figma_targets": [
                    {
                        "screen": fg.get("screen_hint") or fg.get("file_name"),
                        "node": fg.get("normalized_node_id") or fg.get("node_id"),
                        "status": fg.get("status"),
                        "url": fg.get("url"),
                        "screenshot_path": fg.get("screenshot_path"),
                        "reason": fg.get("reason"),
                    }
                    for fg in spec_data.get("figma_targets", [])
                ],
                "requirements": [
                    _prune_empty(
                        {
                            "id": r.get("id"),
                            "cat": r.get("category"),
                            "pri": r.get("priority"),
                            "title": r.get("title"),
                            "stmt": r.get("statement") if r.get("statement") != r.get("title") else "",
                            "src": r.get("source_ref"),
                        }
                    )
                    for r in _requirements_by_priority(spec_data.get("requirements", []))[:80]
                ],
                "business_rules": [
                    _prune_empty(
                        {
                            "id": b.get("id"),
                            "name": b.get("rule_name"),
                            "cond": b.get("condition"),
                            "expect": b.get("expected_outcome"),
                            "src": b.get("source_ref"),
                        }
                    )
                    for b in spec_data.get("business_rules", [])[:60]
                ],
                "field_mappings": [
                    _prune_empty(
                        {
                            "id": m.get("id"),
                            "item": m.get("screen_item"),
                            "io": m.get("io"),
                            "req": m.get("required"),
                            "db": m.get("db_path") or f"{m.get('db_table', '')}.{m.get('db_column', '')}".strip("."),
                            "note": m.get("note"),
                            "src": m.get("source_ref"),
                        }
                    )
                    for m in spec_data.get("field_mappings", [])[:60]
                ],
                "ui_states": [
                    _prune_empty(
                        {
                            "id": u.get("id"),
                            "screen": u.get("screen"),
                            "label": u.get("label"),
                            "state": u.get("state_name"),
                            "expect": u.get("expected_behavior"),
                            "node": u.get("figma_node"),
                        }
                    )
                    for u in spec_data.get("ui_states", [])[:40]
                ],
                "unavailable_count": len(spec_data.get("unavailable_sources", [])),
                "unavailable": rk.describe_unread_specs(spec_data),
            }
        )

    lang_info = detect_languages_and_ssot(slice_data, rules=rules)
    security_surface = compute_security_surface(slice_data, probe_data, security_data)
    routing = _recommend_routing(
        slice_data,
        probe_data,
        quality_data,
        spec_data,
        rules,
        security_data=security_data,
        security_surface=security_surface,
    )

    # Include compact workspace topology slice filtered strictly to PR repos (~100-200 tok)
    pr_repo_names = {
        str(p.get("repo") or "").strip().lower()
        for p in (slice_data.get("prs") or [])
        if isinstance(p, dict) and p.get("repo")
    }
    raw_topo_edges = (rules.get("topology") or {}).get("edges") or []
    rel_topo_edges = [
        {
            "from": str(e.get("from") or ""),
            "to": str(e.get("to") or ""),
            "kind": str(e.get("kind") or "other"),
            "mechanism": str(e.get("mechanism") or "")[:120],
            "trigger_layers": list(e.get("trigger_layers") or []),
        }
        for e in raw_topo_edges
        if isinstance(e, dict)
        and (
            not pr_repo_names
            or str(e.get("from") or "").strip().lower() in pr_repo_names
            or str(e.get("to") or "").strip().lower() in pr_repo_names
        )
    ][:12]

    project_conventions = filter_project_conventions(
        rules,
        touched_languages=lang_info["languages"],
        touched_repos=sorted(pr_repo_names),
        touched_layers=sorted(touched_layers),
        max_items=10,
    )

    pack_budget: Dict[str, Any] = {
        "prod_files": len(prod_diffs),
        "test_files_indexed": len(test_index),
        "diff_lines_included": used_diff_lines,
        "files_truncated": truncated_files,
    }
    if delta_omitted_unchanged:
        pack_budget["delta_unchanged_omitted"] = delta_omitted_unchanged

    pack: Dict[str, Any] = {
        "schema": "review-kit.llm-pack.v1",
        "profile_id": str(rules.get("id") or "default"),
        "project_brand": dict(rules.get("brand") or {"name": "PR Review Kit", "short": "RK"}),
        "review_id": slice_data.get("review_id", ""),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "title": slice_data.get("title", ""),
        "review_perspective": slice_data.get("review_perspective", "self"),
        "reviewer_login": slice_data.get("reviewer_login", ""),
        "routing": routing,
        "security_surface": security_surface,
        "languages": lang_info["languages"],
        "recommended_ssot_docs": lang_info["recommended_ssot_docs"],
        "stats": slice_data.get("stats", {}),
        "signals": _prune_empty(slice_data.get("signals") or {}),
        "prs": compact_prs,
        "reading_tour_outline": tour_outline,
        "static_findings": static_findings,
        "impact_signals": _prune_empty(
            {
                "requires_variant_matrix": bool((probe_data or {}).get("requires_variant_matrix")),
                "variant_triggers": (probe_data or {}).get("variant_triggers", []),
                "sql_stub_pairs": (probe_data or {}).get("sql_stub_pairs", []),
                "platform_checks": (probe_data or {}).get("platform_checks", []),
                "cross_repo_consumers": (probe_data or {}).get("cross_repo_consumers", []),
            }
        ),
        "spec_digest": spec_digest,
        "prod_diffs": prod_diffs,
        "test_index": test_index,
        "pack_budget": pack_budget,
    }
    if project_conventions:
        pack["project_conventions"] = project_conventions
    if rel_topo_edges:
        pack["workspace_topology"] = rel_topo_edges
    if delta_ctx:
        pack["delta_context"] = _prune_empty(
            {
                "prev_review_id": delta_ctx.get("prev_review_id"),
                "new_commit_count": delta_ctx.get("new_commit_count"),
                "delta_files": (delta_ctx.get("delta_files") or [])[:40],
                "prior_open_findings": (delta_ctx.get("prior_open_findings") or [])[:25],
            }
        )
    if investigation_data and not spec_digest:
        pack["investigation_summary"] = investigation_data.get("summary", {})
    return pack


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Compile a compact, token-budgeted review-kit.llm-pack.v1 JSON for LLM review lenses."
    )
    ap.add_argument("--slice", required=True, help="Path to review-kit.slice.v1 JSON")
    ap.add_argument("--probe", help="Optional path to rk probe output JSON")
    ap.add_argument("--quality", help="Optional path to rk quality output JSON")
    ap.add_argument("--security", help="Optional path to rk security output JSON")
    ap.add_argument("--spec", help="Optional path to review-kit.spec.v1 JSON")
    ap.add_argument("--investigation", help="Optional path to review-kit.investigation.v1 JSON")
    ap.add_argument("--max-prod-lines", type=int, default=140, help="Max diff lines per prod file (default: 140)")
    ap.add_argument("--max-total-lines", type=int, default=1800, help="Total prod diff line budget (default: 1800)")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--out", help="Destination JSON file (default: stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)

    def _load_opt(p: Optional[str], label: str) -> Optional[Dict[str, Any]]:
        if not p:
            return None
        path = Path(p)
        if not path.is_file():
            raise rk.ReviewKitError(f"{label} JSON not found: {path}")
        return json.loads(path.read_text(encoding="utf-8"))

    slice_data = _load_opt(args.slice, "slice")
    assert slice_data is not None
    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        recorded_id=slice_data.get("profile_id"),
        pr_refs=slice_data.get("prs") or (),
    )
    pack = build_llm_pack(
        slice_data=slice_data,
        rules=rules,
        probe_data=_load_opt(args.probe, "probe"),
        quality_data=_load_opt(args.quality, "quality"),
        security_data=_load_opt(args.security, "security"),
        spec_data=_load_opt(args.spec, "spec"),
        investigation_data=_load_opt(args.investigation, "investigation"),
        max_prod_lines_per_file=args.max_prod_lines,
        max_total_diff_lines=args.max_total_lines,
    )
    out_text = json.dumps(pack, ensure_ascii=False, separators=(",", ":"))
    est_tok = round(len(out_text) / 3.8)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text + "\n", encoding="utf-8")
        rt = pack["routing"]
        pb = pack["pack_budget"]
        print(
            f"llm-pack written: {out_path} ({len(out_text):,} B, ~{est_tok:,} tok | "
            f"tier={rt['tier']}, langs={pack['languages']}, lenses={rt['active_lenses']}, "
            f"prod_files={pb['prod_files']}, test_indexed={pb['test_files_indexed']})"
        )
    else:
        print(out_text)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
