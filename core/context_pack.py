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
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import profile_loader as pl, rk_common as rk
from core.doc_links import read_link
from core.document_text import LONGEST_LINE, split_line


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
# Shown of every file in L0-L3 and of every file with a serious finding, however large the review is.
MIN_DIFF_LINES = 24
# With less than this around each finding, a long file shows fewer findings instead.
MIN_EXCERPT_LINES = 9
SERIOUS = ("BLOCKER", "CRITICAL", "HIGH")
# A MEDIUM or LOW rule is listed this often; the pack only counts the rest.
MAX_MINOR_FINDINGS_PER_RULE = 5
# Characters of a description, in which authors also paste a spec. One or two pull requests get the first number, and each of many the last.
MAX_DESCRIPTION_CHARS, MAX_DESCRIPTIONS_CHARS, MIN_DESCRIPTION_CHARS = 20_000, 40_000, 4000
MAX_COMMENTS_CHARS = 20_000  # of the comments of all pull requests
SPEC_DIGEST_LIMITS = {"requirements": 80, "business_rules": 60, "field_mappings": 60, "ui_states": 40, "names_not_in_diff": 12, "limits_in_prose": 8}
MAX_DOCUMENT_CHARS = 80_000  # of the texts of all documents, unless `discovery_limits.max_document_chars` says otherwise
MAX_UNREAD = 60
MAX_SIGNALS = 40  # of each kind
# The names of tests in all files, and in each of many files. A test that is not listed looks like one that is missing.
MAX_TESTS, MIN_TESTS_PER_FILE = 600, 20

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


def _first(name: str, rows: Sequence[Any], most: int) -> Dict[str, Any]:
    """The first `most` of `rows`, and how many are left out. Whoever reads a list must see that it goes on."""
    return {name: list(rows[:most]), **({f"{name}_omitted": len(rows) - most} if len(rows) > most else {})} if rows else {}


def _extract_test_index_entry(lf: Dict[str, Any], most: int) -> Dict[str, Any]:
    """Extract compact test function / scenario index from an L7 test file."""
    tests: Dict[str, None] = {}
    ac_tags: Dict[str, None] = {}
    for h in rk.get_file_hunks(lf):
        for a in h.get("added", []):
            txt = str(a.get("text") or "")
            m = TEST_FN_RE.match(txt)
            if m and (m[1] or m[2] or m[3] or m[4] or "").strip():
                tests[rk.shorten((m[1] or m[2] or m[3] or m[4]).strip(), 90)] = None
            ac_tags.update(dict.fromkeys(AC_TAG_RE.findall(txt)))
    return {
        "pr": lf.get("pr_id", ""),
        "repo": lf.get("repo", ""),
        "file": lf.get("filename", ""),
        "loc": f"+{lf.get('additions', 0)}/-{lf.get('deletions', 0)}",
        **_first("tests", list(tests), most),
        **_first("ac_tags", list(ac_tags), most),
    }


def detect_languages_and_ssot(
    slice_data: Dict[str, Any],
    rules: Optional[Dict[str, Any]] = None,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """The languages of the change, and the documents with the rules of the team for them: those that a lens can open, and those that are not there."""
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
    by_language = ssot.get("by_language") or {}
    named = [str(doc) for doc in [*(ssot.get("always") or []), *(doc for lang in sorted(langs) for doc in by_language.get(lang) or [])] if doc]
    paths = {doc: rk.resolve_workspace_path(doc, prof, workspace_root=workspace_root) for doc in named}
    docs = [str(path) for path in paths.values() if path.is_file()]  # whole paths: a lens can run in any folder
    not_found = [doc for doc, path in paths.items() if not path.is_file()]

    # Without a document of the profile, those that a repository has for everyone count.
    auto_names, not_searched = list(ssot.get("auto_discover_repo_docs") or []), []
    for repo in sorted(repos_touched) if auto_names and not docs else ():
        clone = rk.resolve_repo_local_path(prof, repo, workspace_root=workspace_root)
        if clone is None:
            not_searched.append(f"{', '.join(auto_names)} of {repo}: there is no clone of it here")
        else:
            docs += [str(clone / name) for name in auto_names if (clone / name).is_file()]

    return {"languages": sorted(langs), "recommended_ssot_docs": docs, "ssot_docs_not_found": not_found, "ssot_docs_not_searched": not_searched}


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
    has_spec = rk.has_spec(spec_data)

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
                    "title": rk.shorten(conv.get("title"), 200),
                    "severity": str(conv.get("severity") or "MEDIUM").upper(),
                    "good_pattern": rk.shorten(conv.get("good_pattern"), 600),
                    "anti_pattern": rk.shorten(conv.get("anti_pattern"), 400),
                    "exemplars": [str(e) for e in (conv.get("exemplars") or [])[:2]],
                }
            )
        )
    return matched


def _choose_requirements(requirements: Any, most: int) -> List[Dict[str, Any]]:
    """The requirements that `rk spec` ranks highest, in reading order. Without a rank, what the PR description says comes last."""
    reqs = [r for r in (requirements or []) if isinstance(r, dict)]
    reqs.sort(key=lambda r: str(r.get("source_ref") or "").startswith("pr:"))
    best = sorted(range(len(reqs)), key=lambda n: reqs[n]["rank"] if isinstance(reqs[n].get("rank"), int) else 0)[:most]
    return [reqs[n] for n in sorted(best)]


def _patch_positions(lines: Sequence[str]) -> List[Tuple[int, int]]:
    """The old and new line number at each line of a patch."""
    positions: List[Tuple[int, int]] = []
    old = new = 0
    for line in lines:
        header = rk.HUNK_HEADER_RE.match(line)
        if header:
            old, new = int(header.group(1)), int(header.group(3))
        positions.append((old, new))
        if header or line.startswith("\\"):
            continue
        if not line.startswith("+"):
            old += 1
        if not line.startswith("-"):
            new += 1
    return positions


def _choose_excerpts(lines: Sequence[str], positions: Sequence[Tuple[int, int]], marks: Sequence[int], budget: int) -> List[range]:
    """The parts of a patch to show: around the marked lines of the new file, or else its beginning."""
    if len(lines) <= budget:
        return [range(len(lines))]
    index_of = {
        position[1]: i for i, position in enumerate(positions) if lines[i][:1] not in ("-", "\\") and not rk.HUNK_HEADER_RE.match(lines[i])
    }
    centers = sorted([index_of[mark] for mark in marks if mark in index_of][: max(1, budget // MIN_EXCERPT_LINES)])
    if not centers:
        return [range(budget)]
    excerpts: List[range] = []
    for radius in range(budget):
        wider: List[range] = []
        for center in centers:
            first, end = max(0, center - radius), min(len(lines), center + radius + 1)
            if wider and first <= wider[-1].stop:
                wider[-1] = range(wider[-1].start, end)
            else:
                wider.append(range(first, end))
        if sum(map(len, wider)) > budget:
            break
        excerpts = wider
    return excerpts


class _DiffSection:
    """The changed files as the lenses see them: patches within the line budget, and an index of the tests."""

    def __init__(
        self,
        logic_files: Iterable[Dict[str, Any]],
        delta: Dict[str, Any],
        findings: Iterable[Dict[str, Any]],
        max_lines_per_file: int,
        max_lines: int,
    ) -> None:
        self.max_lines_per_file = max_lines_per_file
        self.max_lines = max_lines
        self.used_lines = self.used_bytes = self.truncated = self.unchanged = 0
        self.files: List[Dict[str, Any]] = []
        self.test_index: List[Dict[str, Any]] = []
        self.layers: Set[str] = set()
        self.delta_files = {str(name) for key in ("delta_file_paths", "delta_files") for name in delta.get(key) or []}
        self.open_files = {str(f["file"]) for f in delta.get("prior_open_findings") or [] if isinstance(f, dict) and f.get("file")}
        # The lines with a serious finding, for each file, the worst finding first.
        self.serious: Dict[Tuple[str, str], List[int]] = {}
        for f in sorted((f for f in findings if f.get("severity") in SERIOUS), key=lambda f: rk.SEVERITY_RANK[f["severity"]]):
            self.serious.setdefault((str(f.get("repo") or ""), str(f.get("file") or "")), []).append(int(f.get("line") or 0))

        waiting: List[Tuple[int, bool, Dict[str, Any], Dict[str, Any]]] = []
        # A new round starts with the files that changed, so that the others cannot use up the budget.
        in_order = sorted(logic_files, key=self._round)
        tests_per_file = max(MIN_TESTS_PER_FILE, MAX_TESTS // (sum(lf.get("layer_id") == "L7" for lf in in_order) or 1))
        for lf in in_order:
            layer = str(lf.get("layer_id") or "L6")
            if layer == "L7":
                listed = _extract_test_index_entry(lf, tests_per_file)
                if rk.is_test_file(str(lf.get("filename") or "")) or listed.get("tests"):
                    self.test_index.append(listed)
                    continue
            else:
                self.layers.add(layer)
            entry = {
                "pr": lf.get("pr_id", ""),
                "repo": lf.get("repo", ""),
                "layer": layer,
                "file": lf.get("filename", ""),
                "status": lf.get("status", "modified"),
                "loc": f"+{lf.get('additions', 0)}/-{lf.get('deletions', 0)}",
            }
            self.files.append(entry)
            serious = bool(self._marks(lf))
            if self._round(lf) == 2 and not serious:
                self.unchanged += 1
                entry["unchanged_since_prev_round"] = True
                entry["patch_omitted"] = f"unchanged since prior review {delta.get('prev_review_id', '')}"
            elif self._is_deleted(lf) and layer not in ("L0", "L1", "L2"):
                entry["patch_omitted"] = "file fully deleted (inspect slice.json if full removed body is needed)"
            else:
                waiting.append((self._round(lf), not serious, entry, lf))
        # Files with a serious finding get their lines first; the reading order stays as it is.
        for _, _, entry, lf in sorted(waiting, key=lambda item: item[:2]):
            self._add_patch(entry, lf)

    def _round(self, lf: Dict[str, Any]) -> int:
        """0: new or changed since the last round, 1: has an open finding of the last round, 2: neither."""
        name = str(lf.get("filename") or "")
        if not self.delta_files or name in self.delta_files or f"{lf.get('repo') or ''}:{name}" in self.delta_files:
            return 0
        return 1 if name in self.open_files else 2

    def _marks(self, lf: Dict[str, Any]) -> List[int]:
        return self.serious.get((str(lf.get("repo") or ""), str(lf.get("filename") or "")), [])

    @staticmethod
    def _is_deleted(lf: Dict[str, Any]) -> bool:
        return str(lf.get("status") or "").lower() == "removed" and int(lf.get("additions", 0)) == 0

    @staticmethod
    def _why_empty(lf: Dict[str, Any]) -> str:
        """Nobody can see from an empty patch whether nothing changed in a file, or nothing of it is shown."""
        if lf.get("not_shown") == "binary":
            return "a diff does not show what is in it: binary content"
        if lf.get("not_shown") or lf.get("loc"):
            return "GitHub sends no diff of it: too many changed lines"
        return f"only its name changed; it was {lf['previous_filename']}" if lf.get("previous_filename") else "no line of it changed"

    def _add_patch(self, entry: Dict[str, Any], lf: Dict[str, Any]) -> None:
        marks = self._marks(lf)
        floor = MIN_DIFF_LINES if marks or entry["layer"] in ("L0", "L1", "L2", "L3") else 0
        most = MIN_DIFF_LINES if self._is_deleted(lf) else self.max_lines_per_file
        budget = min(most, max(self.max_lines - self.used_lines, floor))
        if budget <= 0:
            self.truncated += 1
            entry["patch_omitted"] = f"total diff budget ({self.max_lines}L) reached; inspect via slice.json if needed"
            return
        hunk_lines = (line for hunk in lf.get("hunks") or [] for line in hunk.get("raw_lines", []))
        lines = rk.split_diff_lines(str(lf.get("patch") or "\n".join(hunk_lines) or lf.get("patch_preview") or ""))
        if not lines:
            entry["patch_omitted"] = self._why_empty(lf)
            return
        positions = _patch_positions(lines)
        out: List[str] = []
        seen = 0
        for excerpt in _choose_excerpts(lines, positions, marks, budget):
            shown = self._take(lines[excerpt.start : excerpt.stop])
            if not shown:
                break
            if excerpt.start > seen:
                out.append(f"... (+{excerpt.start - seen}L omitted)")
            if excerpt.start and not rk.HUNK_HEADER_RE.match(shown[0]):
                out.append("@@ -%d +%d @@" % positions[excerpt.start])
            out.extend(shown)
            seen = excerpt.start + len(shown)
        if seen < len(lines):
            out.append(f"... (+{len(lines) - seen}L omitted)")
        if any(line.startswith("... (+") for line in out):
            self.truncated += 1
        entry["patch"] = "\n".join(out)
        if self.delta_files and self._round(lf) == 0:
            entry["delta_changed"] = True

    def _take(self, lines: Sequence[str]) -> List[str]:
        """The first of `lines` that still fit into the byte budget; overlong lines are cut."""
        taken: List[str] = []
        for line in lines:
            if len(line) > MAX_PATCH_LINE_CHARS:
                line = line[:MAX_PATCH_LINE_CHARS] + f" ...[+{len(line) - MAX_PATCH_LINE_CHARS} chars truncated]"
            size = len(line.encode("utf-8", errors="replace")) + 1
            if self.used_bytes + size > MAX_TOTAL_DIFF_BYTES:
                break
            self.used_bytes += size
            taken.append(line)
        self.used_lines += len(taken)
        return taken

    def usage(self) -> Dict[str, Any]:
        usage = {
            "prod_files": sum(entry["layer"] != "L7" for entry in self.files),
            "test_files_indexed": len(self.test_index),
            "diff_lines_included": self.used_lines,
            "files_truncated": self.truncated,
        }
        if self.unchanged:
            usage["delta_unchanged_omitted"] = self.unchanged
        return usage


def _list_findings(findings: Iterable[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """The findings of the probes for the lenses, and how many of each minor rule are left out."""
    listed: List[Dict[str, Any]] = []
    minor: Dict[str, int] = {}
    for f in findings:
        if f.get("severity") not in SERIOUS:
            rule = str(f.get("rule_id") or "")
            minor[rule] = minor.get(rule, 0) + 1
            if minor[rule] > MAX_MINOR_FINDINGS_PER_RULE:
                continue
        listed.append(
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
                    "why": rk.shorten(f.get("why"), 400),
                }
            )
        )
    return listed, {rule: count - MAX_MINOR_FINDINGS_PER_RULE for rule, count in minor.items() if count > MAX_MINOR_FINDINGS_PER_RULE}


def _list_sources(spec_data: Dict[str, Any], chosen: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The documents of the spec. When the pack has not all requirements of one, it says how many."""
    here = Counter(r.get("source") for r in chosen)
    in_contract = Counter(r.get("source") for r in spec_data.get("requirements") or [] if isinstance(r, dict))
    listed = []
    for n, source in enumerate(spec_data.get("sources") or []):
        row = {k: source.get(k) for k in ("type", "title", "status", "requirements_kept", "requirements_stated")}
        stated = source.get("requirements_stated") or in_contract[n]
        if n in in_contract and here[n] < stated:
            row.update(requirements_kept=here[n], requirements_stated=stated)
        listed.append(row)
    return listed


def _description(body: str, limit: int) -> str:
    """What the author wrote, without the hidden hints of a template. When it is too long, it ends with a line or a word and says how much is missing."""
    *closed, rest = body.replace("\r\n", "\n").split("-->")
    visible = "".join(part.partition("<!--")[0] if "<!--" in part else f"{part}-->" for part in closed) + rest
    text = re.sub(r"\n{3,}", "\n\n", visible).strip()
    if len(text) <= limit:
        return text
    ends = (text.rfind(space, limit // 2, limit) for space in "\n ")
    kept = text[: next((end for end in ends if end > 0), limit)]
    return f"{kept}\n[{len(text[len(kept):].lstrip())} more characters in slice.json]"


def _newest_comments(pr: Dict[str, Any], room: int) -> Dict[str, Any]:
    """The last comments of a thread, in its order, as many as have room. The others are counted."""
    thread = [c for c in pr.get("comments") or [] if isinstance(c, dict)]
    shown: List[Dict[str, Any]] = []
    for comment in reversed(thread):
        body = _description(str(comment.get("body") or ""), MAX_DESCRIPTION_CHARS)
        room -= len(body)
        if room < 0 and shown:
            break
        shown.insert(0, {"author": comment.get("author", ""), "body": body})
    left_out = len(thread) - len(shown) + int(pr.get("comments_left_out") or 0)
    return {"comments": shown, "comments_left_out": left_out or None}


def _show_documents(spec_data: Dict[str, Any], room: int) -> List[Dict[str, Any]]:
    """The text of each document. When they have no room, the parts with the best rank, in reading order; `... (+N lines)` stands for the others."""
    documents, sources = spec_data.get("documents") or [], spec_data.get("sources") or []
    chosen: List[Set[int]] = [set() for _ in documents]
    for _, n, part in sorted(((part["rank"], n, part) for n, d in enumerate(documents) for part in d["parts"]), key=lambda row: row[0]):
        lines = {*part.get("above", []), *range(part["first"], part["first"] + part["count"])} - chosen[n]
        size = sum(len(documents[n]["text"][at]) for at in lines)
        if size <= room:  # a small part may still have a place where a large one has none
            chosen[n] |= lines
            room -= size
    rows = []
    for d, here in zip(documents, chosen):
        text: List[str] = []
        end = len(d["text"])
        for before, at in zip([-1, *sorted(here)], [*sorted(here), end]):
            gap = at - before - 1
            text += [f"... (+{gap} line{'s' if gap > 1 else ''})"] if gap else []
            text += [d["text"][at]] if at < end else []
        source = sources[d["source"]]
        rows.append({
            "title": d["title"], "type": source.get("type"), "src": d["src"], "from": d.get("from"), "names_the_code": d.get("names_the_code"),
            "text": text if here else [], "lines_left_out": end - len(here) or None, "missing": source.get("missing"),
        })
    return rows


def _list_unread(unread: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The documents that were found and not read, by reason. `from` stands where only a document around the change links them."""
    by_reason: Dict[Tuple[Any, str], List[str]] = {}
    for u in unread:
        ref = str(u.get("ref") or "")
        link = read_link(ref)
        name = rk.shorten(ref if link.kind in ("", "document", "github") else link.key, 200)
        by_reason.setdefault((u.get("from"), str(u.get("reason") or "")), []).append(f"{name} {u['title']}" if u.get("title") else name)
    return [{"reason": reason, "from": origin, "documents": names} for (origin, reason), names in by_reason.items()]


def _sentence(row: Dict[str, Any]) -> Dict[str, Any]:
    """A sentence of a document, where it stands, and whether the pull request does not link that document."""
    return {"text": row.get("text"), "src": row.get("source_ref"), "from": row.get("from")}


def _digest_spec(spec_data: Dict[str, Any], document_chars: int = MAX_DOCUMENT_CHARS) -> Dict[str, Any]:
    """The spec without empty fields; `omitted` counts what is over the limit of each list, and the documents that are not whole."""
    stated = {name: list(spec_data.get(name) or []) for name in SPEC_DIGEST_LIMITS}
    rows = {name: stated[name][:limit] for name, limit in SPEC_DIGEST_LIMITS.items()}
    rows["requirements"] = _choose_requirements(spec_data.get("requirements"), SPEC_DIGEST_LIMITS["requirements"])
    # A sentence that is one of these requirements is not told twice.
    said = "\n".join(str(r.get("statement") or "") for r in rows["requirements"])
    stated["limits_in_prose"] = [n for n in stated["limits_in_prose"] if re.sub(r"^\[.*?\] ", "", str(n.get("text") or "")) not in said]
    rows["limits_in_prose"] = stated["limits_in_prose"][: SPEC_DIGEST_LIMITS["limits_in_prose"]]
    unread = sorted(spec_data.get("unavailable_sources") or [], key=lambda u: u.get("from") == "background")
    documents = _show_documents(spec_data, document_chars)
    omitted = {name: len(stated[name]) - len(kept) for name, kept in rows.items()}
    omitted.update(documents=sum(bool(d["lines_left_out"]) for d in documents), unavailable_sources=len(unread[MAX_UNREAD:]))
    return _prune_empty(
        {
            "spec_id": spec_data.get("spec_id"),
            "jira_keys": spec_data.get("jira_keys", []),
            "jira_context": spec_data.get("jira_context"),
            "sources": _list_sources(spec_data, rows["requirements"]),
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
                {
                    "id": r.get("id"),
                    "cat": r.get("category"),
                    "pri": r.get("priority"),
                    "title": r.get("title"),
                    "stmt": r.get("statement") if r.get("statement") != r.get("title") else "",
                    "src": r.get("source_ref"),
                }
                for r in rows["requirements"]
            ],
            "business_rules": [
                {
                    "id": b.get("id"),
                    "name": b.get("rule_name"),
                    "cond": b.get("condition"),
                    "expect": b.get("expected_outcome"),
                    "src": b.get("source_ref"),
                }
                for b in rows["business_rules"]
            ],
            "field_mappings": [
                {
                    "id": m.get("id"),
                    "item": m.get("screen_item"),
                    "io": m.get("io"),
                    "req": m.get("required"),
                    "db": m.get("db_path") or f"{m.get('db_table', '')}.{m.get('db_column', '')}".strip("."),
                    "note": m.get("note"),
                    "src": m.get("source_ref"),
                }
                for m in rows["field_mappings"]
            ],
            "ui_states": [
                {
                    "id": u.get("id"),
                    "screen": u.get("screen"),
                    "label": u.get("label"),
                    "state": u.get("state_name"),
                    "expect": u.get("expected_behavior"),
                    "node": u.get("figma_node"),
                }
                for u in rows["ui_states"]
            ],
            "limits_in_prose": [_sentence(n) for n in rows["limits_in_prose"]],
            "names_not_in_diff": [
                {"name": n.get("name"), "kind": n.get("kind"), **_sentence(n), "more": [_sentence(m) for m in n.get("more") or []]}
                for n in rows["names_not_in_diff"]
            ],
            "documents": documents,
            "omitted": {name: count for name, count in omitted.items() if count},
            "unavailable_count": len(unread),
            "unavailable_sources": _list_unread(unread[:MAX_UNREAD]),
        }
    )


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
    delta_ctx = slice_data["delta_context"] if isinstance(slice_data.get("delta_context"), dict) else None
    static = [f for report in (probe_data, quality_data, security_data) for f in (report or {}).get("findings", [])]
    diffs = _DiffSection(slice_data.get("logic_files", []), delta_ctx or {}, static, max_prod_lines_per_file, max_total_diff_lines)
    static_findings, static_findings_omitted = _list_findings(static)

    prs = slice_data.get("prs") or []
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
                "body": _description(str(p.get("body") or ""), max(MIN_DESCRIPTION_CHARS, min(MAX_DESCRIPTION_CHARS, MAX_DESCRIPTIONS_CHARS // len(prs)))),
                **_newest_comments(p, MAX_COMMENTS_CHARS // len(prs)),
            }
        )
        for p in prs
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

    document_chars = int((rules.get("discovery_limits") or {}).get("max_document_chars", MAX_DOCUMENT_CHARS))
    spec_digest = _digest_spec(spec_data, document_chars) if spec_data else None

    workspace = (slice_data.get("given") or {}).get("workspace")  # what `rk prepare` was given for this review
    lang_info = detect_languages_and_ssot(slice_data, rules=rules, workspace_root=Path(workspace) if workspace else None)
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
            "mechanism": rk.shorten(e.get("mechanism"), 200),
            "trigger_layers": list(e.get("trigger_layers") or []),
        }
        for e in raw_topo_edges
        if isinstance(e, dict)
        and (
            not pr_repo_names
            or str(e.get("from") or "").strip().lower() in pr_repo_names
            or str(e.get("to") or "").strip().lower() in pr_repo_names
        )
    ]

    # What the author of the pull request writes about the house style must not guide the review of that pull request.
    own_rules = not (rules.get("_meta") or {}).get("trusted", True) and pl.changed_review_profile(slice_data)
    project_conventions = [] if own_rules else filter_project_conventions(
        rules,
        touched_languages=lang_info["languages"],
        touched_repos=sorted(pr_repo_names),
        touched_layers=sorted(diffs.layers),
    )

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
        "signals": {key: value for name, names in (slice_data.get("signals") or {}).items() for key, value in _first(name, names, MAX_SIGNALS).items()},
        "prs": compact_prs,
        "reading_tour_outline": tour_outline,
        "static_findings": static_findings,
        "impact_signals": _prune_empty(
            {
                "requires_variant_matrix": bool((probe_data or {}).get("requires_variant_matrix")),
                "variant_triggers": (probe_data or {}).get("variant_triggers", []),
                "sql_stub_pairs": (probe_data or {}).get("sql_stub_pairs", []),
                "platform_checks": (probe_data or {}).get("platform_checks", []),
                **_first("cross_repo_consumers", (probe_data or {}).get("cross_repo_consumers", []), 60),
                "consumers_not_searched": (probe_data or {}).get("consumers_not_searched", []),
            }
        ),
        "spec_digest": spec_digest,
        "prod_diffs": diffs.files,
        "test_index": diffs.test_index,
        "pack_budget": diffs.usage(),
    }
    pack.update({name: lang_info[name] for name in ("ssot_docs_not_found", "ssot_docs_not_searched") if lang_info[name]})
    if static_findings_omitted:
        pack["static_findings_omitted"] = static_findings_omitted
    pack.update(_first("project_conventions", project_conventions, 20))
    pack.update(_first("workspace_topology", rel_topo_edges, 30))
    if delta_ctx:
        pack["delta_context"] = _prune_empty(
            {
                "prev_review_id": delta_ctx.get("prev_review_id"),
                "new_commit_count": delta_ctx.get("new_commit_count"),
                **_first("delta_files", delta_ctx.get("delta_files") or [], 80),
                **_first("prior_open_findings", delta_ctx.get("prior_open_findings") or [], 50),
            }
        )
    if investigation_data and not spec_digest:
        pack["investigation_summary"] = investigation_data.get("summary", {})
    return pack


def _as_lines(value: Any) -> Any:
    """The same data, with a list of lines in the place of each text that is long or has several."""
    if isinstance(value, dict):
        return {key: item.split("\n") if key == "patch" else _as_lines(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_as_lines(item) for item in value]
    if isinstance(value, str) and ("\n" in value or len(value) > LONGEST_LINE):
        return [part for line in value.split("\n") for part in split_line(line) or [""]]
    return value


def _json_lines(value: Any) -> str:
    """JSON with a line break only where a line would get long."""
    flat = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(flat) <= LONGEST_LINE or not isinstance(value, (dict, list)):
        return flat
    if isinstance(value, dict):
        return "{\n" + ",\n".join(f"{json.dumps(key, ensure_ascii=False)}:{_json_lines(item)}" for key, item in value.items()) + "\n}"
    return "[\n" + ",\n".join(map(_json_lines, value)) + "\n]"


def pack_text(pack: Dict[str, Any]) -> str:
    """The pack as a lens reads it, without text that people cannot see: that could be an instruction to the lens.

    A tool that shows a file to a model cuts a long line, and shows a long file in pages of whole lines. So the lines are short.
    """
    return rk.TAG_CHARS_RE.sub("", _json_lines(_as_lines(pack)))


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Compile a compact, token-budgeted review-kit.llm-pack.v1 JSON for LLM review lenses."
    )
    ap.add_argument("--slice", required=True, help="Path to review-kit.slice.v1 JSON")
    ap.add_argument("--probe", help="Optional path to rk probe output JSON")
    ap.add_argument("--quality", help="Optional path to rk quality output JSON")
    ap.add_argument("--security", help="Optional path to rk security output JSON")
    ap.add_argument("--spec", help="Optional path to review-kit.spec.v1 JSON (default: the one that `rk prepare` left next to the slice)")
    ap.add_argument("--investigation", help="Optional path to review-kit.investigation.v1 JSON")
    ap.add_argument("--max-prod-lines", type=int, default=140, help="Max diff lines per prod file (default: 140)")
    ap.add_argument("--max-total-lines", type=int, default=1800, help="Total prod diff line budget (default: 1800)")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--out", help="Destination JSON file (default: stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)

    def _load_opt(path: Optional[str], label: str) -> Optional[Dict[str, Any]]:
        return rk.load_json_object(path, f"{label} JSON") if path else None

    slice_data = rk.load_json_object(args.slice, "slice JSON")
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
        spec_data=_load_opt(args.spec or rk.of_the_run("spec-contract.json", args.slice, slice_data), "spec"),
        investigation_data=_load_opt(args.investigation, "investigation"),
        max_prod_lines_per_file=args.max_prod_lines,
        max_total_diff_lines=args.max_total_lines,
    )
    out_text = pack_text(pack)
    est_tok = rk.estimated_tokens(out_text)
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
