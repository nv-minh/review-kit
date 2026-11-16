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
    has_spec = bool(
        spec_data
        and (
            spec_data.get("requirements")
            or spec_data.get("field_mappings")
            or spec_data.get("business_rules")
            or spec_data.get("ui_states")
            or [s for s in (spec_data.get("sources") or []) if s.get("status") == "parsed"]
        )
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
