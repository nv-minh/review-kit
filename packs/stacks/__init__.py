#!/usr/bin/env python3
"""Pluggable Stack Probe Registry, ProbeContext, and Declarative Rule Engine for Review Kit v3.

Separates deterministic static analysis into 3 clean layers:
  1. Universal Core (`universal`)
  2. Auto-activated or profile-declared Stack Packs (`sql`, `go`, `ts_react`, `proto_grpc`, `graphql`, `python`)
  3. Project Profile extensions: declarative JSON `custom_rules[]` + optional Python `custom_probes[]`

Python 3.9+ standard library only.
"""

from __future__ import annotations

import fnmatch
import importlib.util
import re
import traceback
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core import cwe_catalog as cwe_cat
from core import profile_loader as pl
from core import regex_guard
from core import rk_common as rk


def _expand_braces(pattern: str) -> List[str]:
    """Expand simple single-level `{a,b}` glob braces (e.g. `**/*.{ts,tsx}`)."""
    m = re.search(r"\{([^{}]+)\}", pattern)
    if not m:
        return [pattern]
    prefix = pattern[: m.start()]
    suffix = pattern[m.end() :]
    out: List[str] = []
    for part in m.group(1).split(","):
        out.extend(_expand_braces(prefix + part.strip() + suffix))
    return out


def _expand_globstar(pattern: str) -> List[str]:
    """Expand `**/` at start or middle (`/**/`) so zero-segment directories match like standard globstar."""
    out: List[str] = [pattern]
    idx = 0
    while idx < len(out):
        cur = out[idx]
        idx += 1
        if cur.startswith("**/"):
            alt = cur[3:]
            if alt not in out:
                out.append(alt)
        if "/**/" in cur:
            alt = cur.replace("/**/", "/", 1)
            if alt not in out:
                out.append(alt)
    return out


def match_file_glob(filename: str, glob_expr: str) -> bool:
    if not glob_expr:
        return True
    norm = filename[2:] if filename.startswith("./") else filename
    for expanded in _expand_braces(glob_expr):
        for cand in _expand_globstar(expanded):
            if fnmatch.fnmatch(norm, cand):
                return True
    return False


def read_only_grep(
    root: Path,
    symbol: str,
    *,
    max_hits: int = 8,
    globs: Optional[Sequence[str]] = None,
) -> List[str]:
    """Fast read-only fixed-string symbol search inside a local git clone (never uses `cd`)."""
    if not root.is_dir() or len(symbol) < 4:
        return []
    if (root / ".git").exists():
        cmd = ["git", "-C", str(root.resolve()), "grep", "-n", "-I", "-F", symbol]
        if globs:
            cmd.append("--")
            cmd.extend(globs)
        proc = rk.run_cmd(cmd, check=False, timeout=20)
        if proc.returncode in (0, 1):
            hits = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            return hits[:max_hits]
    return []


class ProbeContext:
    """Shared execution context passed to stack packs and project-specific probe plugins."""

    def __init__(
        self,
        *,
        slice_data: Dict[str, Any],
        profile: Dict[str, Any],
        workspace_root: Optional[Path] = None,
        enable_local_repo_grep: bool = True,
        id_prefix: str = "P",
    ) -> None:
        self.slice_data = slice_data
        self.profile = profile
        self.workspace_root = pl.get_workspace_root(profile, override=workspace_root)
        self.enable_local_repo_grep = enable_local_repo_grep
        self._id_prefix = id_prefix
        self._seq = 0
        self.runs_project_probe = False  # set while a file of `custom_probes` adds its findings

        self.findings: List[Dict[str, Any]] = []
        self.logic_files: List[Dict[str, Any]] = list(
            slice_data.get("logic_files") or slice_data.get("files") or []
        )
        self.touched_by_repo: Dict[str, Set[str]] = defaultdict(set)
        for f in self.logic_files:
            self.touched_by_repo[str(f.get("repo") or "")].add(str(f.get("filename") or ""))

        # Impact signals aggregated across packs & project probes
        self.requires_variant_matrix: bool = False
        self.variant_triggers: List[Dict[str, Any]] = []
        self.sql_stub_pairs: List[Dict[str, Any]] = []
        self.platform_checks: List[Dict[str, Any]] = []
        self.cross_repo_consumers: List[Dict[str, Any]] = []
        self.consumers_not_searched: List[Dict[str, Any]] = []
        self.changed_symbols: List[Tuple[str, str, str, str]] = []  # (kind, sym, repo, file)
        self.observed_proto_pins: List[Dict[str, Any]] = []
        self.extra_signals: Dict[str, Any] = {}

        disabled: Set[str] = set()
        for r in profile.get("disabled_rules") or []:
            if str(r or "").strip():
                disabled.add(str(r).strip().upper())
        for st_cfg in (profile.get("stacks_config") or {}).values():
            if isinstance(st_cfg, dict):
                for r in st_cfg.get("disabled_rules") or []:
                    if str(r or "").strip():
                        disabled.add(str(r).strip().upper())
        self._disabled_rules: Set[str] = disabled

    def is_rule_disabled(self, rule_id: str) -> bool:
        rid = str(rule_id or "").strip().upper()
        if not rid:
            return False
        aliased = self.alias_rule_id(rule_id).strip().upper()
        return rid in self._disabled_rules or aliased in self._disabled_rules

    def alias_rule_id(self, rule_id: str) -> str:
        aliases = self.profile.get("rule_aliases") or {}
        return str(aliases.get(rule_id) or rule_id)

    def stack_config(self, stack_name: str) -> Dict[str, Any]:
        return dict((self.profile.get("stacks_config") or {}).get(stack_name) or {})

    def get_file_hunks(self, fentry: Dict[str, Any]) -> List[Dict[str, Any]]:
        return rk.get_file_hunks(fentry)

    def slice_hunk_snippet(self, hunk: Dict[str, Any], target_line: int, radius: int = 4) -> str:
        return rk.slice_hunk_snippet(hunk, target_line, radius=radius)

    def read_only_grep(
        self,
        root: Path,
        symbol: str,
        *,
        max_hits: int = 8,
        globs: Optional[Sequence[str]] = None,
    ) -> List[str]:
        if not self.enable_local_repo_grep:
            return []
        return read_only_grep(root, symbol, max_hits=max_hits, globs=globs)

    def search_repo(self, repo_name: str, names: Sequence[str]) -> Tuple[Dict[str, List[str]], Dict[str, List[str]]]:
        """The lines of a local clone for each of `names`; and the names that nobody could look up, for each reason.

        No line at all reads as "nobody uses it", so the two are never mixed up.
        """
        found: Dict[str, List[str]] = {name: [] for name in names if len(name) >= 4}
        lines, why_not = self._lines_with(repo_name, list(found))
        if why_not:
            return {}, {why_not: list(names)}
        for line in lines:
            for name in found:
                if name in line:
                    found[name].append(rk.shorten(line.strip(), 200))
        short = [name for name in names if name not in found]
        return found, {"a name of less than four characters is not searched for": short} if short else {}

    def _lines_with(self, repo_name: str, names: Sequence[str]) -> Tuple[List[str], str]:
        """What `git grep` prints for `names` in a local clone, or why it could not look."""
        path = self.resolve_repo_path(repo_name)
        if not self.enable_local_repo_grep:
            return [], "the search in local clones is switched off"
        if path is None:
            return [], "there is no clone of it on this machine"
        if not (path / ".git").exists():
            return [], "it is not a git clone"
        if not names:
            return [], ""
        try:
            proc = rk.run_cmd(["git", "-C", str(path), "grep", "-n", "-I", "-F", *(part for name in names for part in ("-e", name))], check=False, timeout=30)
        except rk.ReviewKitError as exc:
            return [], f"the search failed: {exc}"
        if proc.returncode not in (0, 1):  # 1: no line has any of them
            return [], f"the search failed: {rk.shorten(proc.stderr.strip(), 200)}"
        return proc.stdout.splitlines(), ""

    def resolve_repo_path(self, repo_name: str) -> Optional[Path]:
        return pl.resolve_repo_local_path(self.profile, repo_name, workspace_root=self.workspace_root)

    def add_finding(
        self,
        *,
        severity: str,
        pass_name: str,
        rule_id: str,
        repo: str,
        filename: str,
        line: int,
        title: str,
        why: str,
        action: str,
        evidence_tier: str = "T4",
        snippet: str = "",
        draft_comment: str = "",
        pr_id: str = "",
        category: str = "",
        confidence: Optional[int] = None,
        verification_status: str = "",
        source: str = "deterministic-probe",
        req_ids: Optional[List[str]] = None,
        cwe: str = "",
        owasp: str = "",
        scanner: str = "",
        exploit_scenario: str = "",
        custom_rule: Optional[bool] = None,
    ) -> None:
        """Report a problem. `custom_rule` says whether the judge may disprove it.

        By default that is so for a finding of a project probe, unless it seems to be about security or business.
        """
        if self.is_rule_disabled(rule_id):
            return
        if str(severity).upper() not in rk.SEVERITY_ORDER:
            raise ValueError(f"unknown severity {severity!r}: use {', '.join(rk.SEVERITY_ORDER)}")
        self._seq += 1
        final_rule_id = self.alias_rule_id(rule_id)
        rec: Dict[str, Any] = {
            "id": f"{self._id_prefix}-{self._seq:02d}",
            "severity": str(severity).upper(),
            "pass_name": pass_name,
            "rule_id": final_rule_id,
            "evidence_tier": evidence_tier,
            "pr_id": pr_id,
            "repo": repo,
            "file": filename,
            "line": max(1, int(line)),
            "title": title,
            "why": why,
            "action": action,
            "snippet": snippet,
            "draft_comment": draft_comment or action,
            "source": source,
            "req_ids": list(req_ids or []),
        }
        if cwe:
            rec["cwe"] = cwe
        if owasp:
            rec["owasp"] = owasp
        if scanner:
            rec["scanner"] = scanner
        if exploit_scenario:
            rec["exploit_scenario"] = exploit_scenario
        if custom_rule is None and self.runs_project_probe:
            # The texts of a probe name files. The rule is not about security because a file is in `internal/auth/`.
            texts = {name: PATH_RE.sub(_other_than_a_file, text) for name, text in (("title", title), ("why", why), ("action", action))}
            custom_rule = not _seems_protected({**texts, "id": rule_id, "pass_name": pass_name, "cwe": cwe, "owasp": owasp})
        if custom_rule:
            rec["custom_rule"] = True
        rec["category"] = category or rk.infer_finding_category(rec)
        if rec["category"] == "SECURITY":
            cwe_cat.enrich_security_finding(rec)
        rec["confidence"] = rk.percent(confidence)
        if rec["confidence"] is None:
            rec["confidence"] = 90 if evidence_tier in ("T4", "T5") else (80 if evidence_tier == "T3" else 70)
        if verification_status:
            rec["verification_status"] = verification_status
        else:
            rec["verification_status"] = (
                "PROVEN" if rec["confidence"] >= 85 else ("LIKELY" if rec["confidence"] >= 65 else "NEEDS_HUMAN_CHECK")
            )
        self.findings.append(rec)


def detect_active_stacks(slice_data: Dict[str, Any], profile: Dict[str, Any]) -> Set[str]:
    """Determine which stack packs should run for this slice and profile."""
    declared = [str(s).strip().lower() for s in (profile.get("stacks") or ["auto"]) if str(s).strip()]
    active: Set[str] = {"universal"}
    sec_cfg = profile.get("security") or {}
    if sec_cfg.get("enabled", True) is not False:
        active.add("security")
    auto_mode = "auto" in declared or not declared
    for s in declared:
        if s != "auto":
            active.add(s)

    if not auto_mode:
        return active

    logic_files = slice_data.get("logic_files") or slice_data.get("files") or []
    proto_cfg = (profile.get("stacks_config") or {}).get("proto_grpc") or {}
    has_proto_module = bool(proto_cfg.get("proto_module"))

    for lf in logic_files:
        fname = str(lf.get("filename") or "").lower()
        lid = str(lf.get("layer_id") or "")
        if fname.endswith(".go"):
            active.add("go")
        if fname.endswith((".ts", ".tsx", ".js", ".jsx")):
            active.add("ts_react")
        if fname.endswith(".py"):
            active.add("python")
        if fname.endswith((".sql", ".go", ".py", ".ts", ".tsx", ".js", ".jsx")) or lid in ("L0", "L4"):
            active.add("sql")
        if fname.endswith(".proto") or (fname.endswith("go.mod") and has_proto_module):
            active.add("proto_grpc")
        if fname.endswith((".graphql", ".graphqls", ".gql")):
            active.add("graphql")
        if (
            lid == "L2"
            or Path(fname).name.startswith("dockerfile")
            or fname.endswith((".tf", ".tfvars"))
            or ".github/workflows/" in fname
            or (fname.endswith((".yml", ".yaml")) and lid not in ("L7", "L8"))
        ):
            active.add("infra")
        if fname.endswith((".ts", ".tsx", ".js", ".jsx")):
            patch = str(lf.get("patch") or lf.get("patch_preview") or "")
            if not patch and lf.get("hunks"):
                patch = "\n".join(a.get("text", "") for h in lf["hunks"] for a in h.get("added", []))
            if re.search(r"\b(use[A-Za-z0-9_]*Mutation|use[A-Za-z0-9_]*Query|reexecute[A-Za-z0-9_]*|refetch)\s*\(", patch):
                active.add("graphql")
    return active


IMPORT_LINE_PATTERNS = (
    re.compile(r"""\b(?:import|export)\s+[^;\n]*?\bfrom\s+['"]([^'"]+)['"]"""),
    re.compile(r"""\b(?:import|require)\s*\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""^\s*import\s+['"]([^'"]+)['"]"""),
    re.compile(r"""^\s*(?:[A-Za-z0-9_.]+\s+)?["](?!https?://)([^"\s]+/[^"\s]+)["]\s*(?://.*)?$"""),
    re.compile(r"""^\s*from\s+([A-Za-z0-9_.]+)\s+import\b"""),
    re.compile(r"""^\s*import\s+([A-Za-z0-9_.]+)\b"""),
)


_COMMENT_PREFIXES_BY_EXT: Dict[str, Tuple[str, ...]] = {
    **{ext: ("//", "/*") for ext in (".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".java", ".kt", ".kts", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".swift", ".rs", ".scala", ".dart", ".proto", ".graphql", ".graphqls", ".gql", ".vue", ".svelte")},
    **{ext: ("#",) for ext in (".py", ".pyi", ".rb", ".sh", ".bash", ".zsh", ".yml", ".yaml", ".toml", ".tf", ".tfvars", ".dockerfile", ".mk", ".r", ".ex", ".exs")},
    ".sql": ("--", "/*"),
    ".php": ("//", "/*", "#"),
    ".lua": ("--",),
    ".hs": ("--",),
}


def is_comment_line(stripped: str, filename: str) -> bool:
    """True when a stripped source line is a full-line comment in the language implied by `filename`.

    Prefixes are per language: `#` starts a comment in Python/shell/YAML but is a private field in
    JS and a preprocessor directive in C; `--` is a comment only in SQL/Lua/Haskell (it is a
    decrement operator elsewhere); a leading `*` only continues a block comment where `/* */` exists
    and only when followed by space, `/` or `*` (so `*args` or `*ptr = 1` stay code).
    Unknown extensions fall back to the common `//`, `/*`, `#` prefixes.
    A line with code after a closed comment, `/* x */ code`, is code.
    Only the part of the line that the rules read is looked at.
    """
    if not stripped:
        return False
    stripped = regex_guard.clip_line(stripped)
    name = Path(filename).name.lower()
    ext = Path(filename).suffix.lower()
    if name in ("dockerfile", "containerfile", "makefile") or name.startswith(("dockerfile.", "containerfile.")):
        ext = ".sh"
    prefixes = _COMMENT_PREFIXES_BY_EXT.get(ext)
    if prefixes is None:
        prefixes = ("//", "/*", "#")
    if "/*" in prefixes:
        while stripped.startswith(("/*", "* ", "*/", "**", "*\t")) or stripped == "*":
            end = stripped.find("*/", 2 if stripped.startswith("/*") else 0)
            stripped = stripped[end + 2 :].lstrip() if end >= 0 else ""
            if not stripped:
                return True
    return stripped.startswith(prefixes)


# Which IMPORT_LINE_PATTERNS apply to which language, by index. `import os` (Python) must not be
# read out of a TypeScript `import React from 'react'` line, and Go's bare quoted path must not be
# applied to Python or JS. Unknown extensions keep every pattern.
_IMPORT_PATTERNS_BY_EXT: Dict[str, Tuple[int, ...]] = {
    **{ext: (0, 1, 2) for ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte")},
    ".go": (2, 3),
    ".py": (4, 5),
    ".pyi": (4, 5),
}


def extract_import_targets(line: str, filename: str = "") -> List[str]:
    """Extract imported module/package paths from a JS/TS, Go, or Python source line.

    When `filename` is given, only that language's import syntax is applied.
    """
    found: List[str] = []
    idxs = _IMPORT_PATTERNS_BY_EXT.get(Path(filename).suffix.lower()) if filename else None
    patterns = [IMPORT_LINE_PATTERNS[i] for i in idxs] if idxs else IMPORT_LINE_PATTERNS
    for rx in patterns:
        for m in rx.finditer(line):
            val = str(m.group(1) or "").strip()
            if val and val not in found:
                found.append(val)
    return found


def _import_matches_spec(imp: str, spec: str) -> bool:
    """Match an imported path against a substring, glob, or `re:<regex>` spec."""
    s = str(spec or "").strip()
    if not s:
        return False
    if s.startswith("re:"):
        return bool(re.search(s[3:], imp))
    if any(ch in s for ch in ("*", "?", "[")):
        return fnmatch.fnmatch(imp, s)
    return imp == s or imp.startswith(s + "/") or (f"/{s}/" in imp) or imp.endswith(f"/{s}") or (s in imp)


# What a rule about security says in its texts; `author` is no such word.
SECURITY_WORDS_RE = re.compile(
    r"\b(?:secur\w*|auth|auth[nz]|authenticat\w*|authori[sz]\w*|unauth\w*|permissions?|privileges?|access control|rbac|tenants?|credentials?|passwords?|secrets?"
    r"|tokens?|sessions?|cookies?|csrf|cors|xss|ssrf|idor|injections?|encrypt\w*|vulnerab\w*|personal data|pii"
    r"|bảo mật|phân quyền|xác thực|quyền (?:truy cập|hạn)|mật khẩu)\b|セキュリティ|認証|認可|権限|脆弱|個人情報|暗号",
    re.IGNORECASE,
)


PATH_RE = re.compile(r"(?<![A-Za-z0-9_./@+-])[A-Za-z0-9_.@+-]*/[A-Za-z0-9_./@+-]*[A-Za-z0-9_]")


def _other_than_a_file(path: "re.Match[str]") -> str:
    """Nothing for `internal/auth/session.go`, but "authn/authz" and the Go name `middleware/auth.RequireUser` stay."""
    return " " if rk.is_source_file(path.group()) else path.group()


def _seems_protected(rule: Dict[str, Any]) -> bool:
    """Whether a rule of the profile seems to be about security or business: by its CWE, its id, its pass or its words."""
    guess = rk.infer_finding_category({"rule_id": rule.get("id"), "pass_name": rule.get("pass_name")})
    texts = " ".join(str(rule.get(field) or "") for field in ("id", "title", "why", "action"))
    return bool(rule.get("cwe") or rule.get("owasp") or guess in ("SECURITY", "BIZ") or SECURITY_WORDS_RE.search(texts))


def _may_be_disproved(rule: Dict[str, Any]) -> bool:
    """Whether the judge may disprove what a rule in `custom_rules` finds. Its `category` says it, unless it has a CWE."""
    if str(rule.get("category") or "").upper() in rk.FINDING_CATEGORIES:
        return not (rule.get("cwe") or rule.get("owasp"))
    return not _seems_protected(rule)


def _add_custom_finding(
    ctx: ProbeContext, rule: Dict[str, Any], fentry: Dict[str, Any], line_no: int, snippet: str, captured: str
) -> None:
    title = str(rule.get("title") or rule.get("id")).replace("{match}", captured)
    why = str(rule.get("why") or "Violates project custom rule.").replace("{match}", captured)
    action = str(rule.get("action") or "Update code to comply with project rule.").replace("{match}", captured)
    draft = str(rule.get("draft_comment") or action).replace("{match}", captured)
    ctx.add_finding(
        severity=str(rule.get("severity") or "MEDIUM"),
        pass_name=str(rule.get("pass_name") or "Project Conventions"),
        rule_id=str(rule["id"]),
        category=str(rule.get("category") or "QUALITY").upper(),
        evidence_tier=str(rule.get("evidence_tier") or "T3"),
        confidence=90 if rule.get("confidence") is None else rule["confidence"],
        repo=str(fentry.get("repo") or ""),
        filename=str(fentry.get("filename") or ""),
        line=int(line_no or 1),
        pr_id=str(fentry.get("pr_id") or ""),
        title=title,
        why=why,
        action=action,
        snippet=snippet,
        draft_comment=draft,
        custom_rule=_may_be_disproved(rule),
    )


def run_declarative_rules(ctx: ProbeContext, *, track: str = "quality") -> None:
    """Execute zero-code declarative JSON rules in `profile.custom_rules[]`.

    Supports 4 modes:
      - `forbid` (default): flag added lines matching `pattern`
      - `require_in_file`: when added line matches `trigger_pattern`, require `must_contain_pattern`
        in the file's added hunks (or on disk when local clone exists)
      - `import_boundary`: enforce `forbidden_imports[]` or `allowed_imports[]` on added imports
      - `naming`: enforce `filename_regex` on newly added files (or all touched if `include_existing`)
    """
    custom_rules = ctx.profile.get("custom_rules") or []
    if not custom_rules:
        return
    for rule in custom_rules:
        if not isinstance(rule, dict):
            continue
        rtrack = str(rule.get("track") or "quality").strip().lower()
        if rtrack != track:
            continue
        mode = str(rule.get("mode") or "forbid").strip().lower()
        file_glob = str(rule.get("file_glob") or "")
        file_regex = str(rule.get("file_regex") or "")
        file_rx = re.compile(file_regex) if file_regex else None
        repo_filter = [str(r).lower() for r in (rule.get("repos") or [])]
        allow_layers = set(rule.get("layer_ids") or [])
        exclude_layers = set(rule.get("exclude_layers") or ["L7", "L8"])
        skip_comments = bool(rule.get("skip_comments", True))
        ex_pat = str(rule.get("exclude_pattern") or "")
        ex_rx = re.compile(ex_pat) if ex_pat else None

        # Precompile mode-specific regexes once per rule instead of per file
        fn_rx = re.compile(str(rule.get("filename_regex") or "")) if (mode == "naming" and rule.get("filename_regex")) else None
        trig_rx = re.compile(str(rule.get("trigger_pattern") or "")) if (mode == "require_in_file" and rule.get("trigger_pattern")) else None
        must_rx = re.compile(str(rule.get("must_contain_pattern") or "")) if (mode == "require_in_file" and rule.get("must_contain_pattern")) else None
        forbid_rx = re.compile(str(rule.get("pattern") or "")) if (mode == "forbid" and rule.get("pattern")) else None
        req_abs_pat = str(rule.get("require_absence_in_file") or "")
        req_absence_rx = re.compile(req_abs_pat) if (mode == "forbid" and req_abs_pat) else None
        allow_tokens = set(rule.get("allow_capture_tokens") or [])
        forb_specs = [str(x) for x in (rule.get("forbidden_imports") or []) if str(x).strip()]
        allow_specs = [str(x) for x in (rule.get("allowed_imports") or []) if str(x).strip()]

        for fentry in ctx.logic_files:
            lid = str(fentry.get("layer_id") or "")
            if allow_layers and lid not in allow_layers:
                continue
            if not allow_layers and lid in exclude_layers:
                continue
            repo = str(fentry.get("repo") or "")
            if repo_filter and repo.lower() not in repo_filter:
                continue
            fname = str(fentry.get("filename") or "")
            if file_glob and not match_file_glob(fname, file_glob):
                continue
            if file_rx and not file_rx.search(fname):
                continue

            # Mode 4: naming convention on newly added files (or all if include_existing=True)
            if mode == "naming":
                if fn_rx is None:
                    continue
                include_existing = bool(rule.get("include_existing", False))
                status = str(fentry.get("status") or "modified").lower()
                if not include_existing and status != "added":
                    continue
                target_str = fname if bool(rule.get("match_full_path", False)) else Path(fname).name
                if not fn_rx.search(target_str):
                    hunks = ctx.get_file_hunks(fentry)
                    first_ln = int(hunks[0]["added"][0]["line"]) if (hunks and hunks[0].get("added")) else 1
                    snip = ctx.slice_hunk_snippet(hunks[0], first_ln) if hunks else f"+ {fname}"
                    _add_custom_finding(ctx, rule, fentry, first_ln, snip, target_str)
                continue

            hunks = ctx.get_file_hunks(fentry)
            if not hunks:
                continue

            # Mode 2: positive house-pattern requirement (`require_in_file`)
            if mode == "require_in_file":
                if trig_rx is None or must_rx is None:
                    continue
                all_added = "\n".join(str(a.get("text") or "") for h in hunks for a in h.get("added", []))
                if must_rx.search(all_added):
                    continue
                # Check full file on disk if local repo is available (avoids FPs when required pattern is outside hunk)
                if bool(rule.get("check_disk_file", True)):
                    rpath = ctx.resolve_repo_path(repo)
                    if rpath is not None:
                        fpath = rpath / fname
                        try:
                            if fpath.is_file() and fpath.stat().st_size <= 256_000:
                                if must_rx.search(fpath.read_text(encoding="utf-8", errors="replace")):
                                    continue
                        except OSError:
                            pass
                matched_req = False
                for h in hunks:
                    for a in h.get("added", []):
                        txt = str(a.get("text") or "")
                        stripped = txt.strip()
                        if skip_comments and is_comment_line(stripped, fname):
                            continue
                        if ex_rx and ex_rx.search(txt):
                            continue
                        m = trig_rx.search(txt)
                        if m:
                            cap = str(m.group(1) if m.lastindex else m.group(0))[:80]
                            _add_custom_finding(ctx, rule, fentry, int(a["line"]), ctx.slice_hunk_snippet(h, int(a["line"])), cap)
                            matched_req = True
                            break
                    if matched_req:
                        break
                continue

            # Mode 3: architectural layering guard (`import_boundary`)
            if mode == "import_boundary":
                if not forb_specs and not allow_specs:
                    continue
                matched_imp = False
                for h in hunks:
                    for a in h.get("added", []):
                        txt = str(a.get("text") or "")
                        stripped = txt.strip()
                        if skip_comments and is_comment_line(stripped, fname):
                            continue
                        if ex_rx and ex_rx.search(txt):
                            continue
                        for imp in extract_import_targets(txt, fname):
                            violated = False
                            if forb_specs and any(_import_matches_spec(imp, sp) for sp in forb_specs):
                                violated = True
                            elif allow_specs and not any(_import_matches_spec(imp, sp) for sp in allow_specs):
                                violated = True
                            if violated:
                                _add_custom_finding(ctx, rule, fentry, int(a["line"]), ctx.slice_hunk_snippet(h, int(a["line"])), imp)
                                matched_imp = True
                                break
                        if matched_imp:
                            break
                    if matched_imp:
                        break
                continue

            # Mode 1: classic `forbid` regex rule
            if forbid_rx is None:
                continue
            if req_absence_rx:
                all_added = "\n".join(str(a.get("text") or "") for h in hunks for a in h.get("added", []))
                if req_absence_rx.search(all_added):
                    continue

            matched = False
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a.get("text") or "")
                    stripped = txt.strip()
                    if skip_comments and is_comment_line(stripped, fname):
                        continue
                    if ex_rx and ex_rx.search(txt):
                        continue
                    m = forbid_rx.search(txt)
                    if not m:
                        continue
                    captured = ""
                    if allow_tokens:
                        raw_grp = (m.group(1) if m.lastindex else "") or str(rule.get("default_capture") or "")
                        disallowed = [
                            tok.strip()
                            for tok in raw_grp.split(",")
                            if tok.strip() and tok.strip() not in allow_tokens
                        ]
                        if not disallowed:
                            continue
                        captured = ", ".join(disallowed)
                    elif m.lastindex:
                        captured = str(m.group(1) or "")
                    _add_custom_finding(ctx, rule, fentry, int(a["line"]), ctx.slice_hunk_snippet(h, int(a["line"])), captured)
                    matched = True
                    break
                if matched:
                    break


def run_project_probe_plugins(ctx: ProbeContext, *, track: str = "impact") -> None:
    """Dynamically load and execute optional Python `custom_probes[]` listed by the active profile.

    Executes arbitrary code, so it only runs for a trusted profile (explicit, env, user dir, built-in,
    or a repo profile the operator opted into). Untrusted profiles never reach here with probes.
    """
    meta = ctx.profile.get("_meta") or {}
    probes = ctx.profile.get("custom_probes") or []
    if probes and meta.get("trusted") is False:
        return
    if not isinstance(probes, list):
        return
    for idx, name in enumerate(probes):
        path = Path(str(name))
        spec = importlib.util.spec_from_file_location(f"rk_project_probe_{idx}_{path.stem}", path)
        if not path.is_file() or not spec or not spec.loader:
            raise rk.ReviewKitError(f"custom probe {path} is not a Python file; the profile names it in `custom_probes`")
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
            by_track = {t: getattr(mod, fn, None) for t, fn in (("impact", "run_project_probes"), ("quality", "run_project_quality_probes"))}
            if not any(by_track.values()):
                raise ValueError("it defines neither `run_project_probes` nor `run_project_quality_probes`")
            run = by_track[track]
            if run:
                ctx.runs_project_probe = True
                run(ctx)
        except Exception as exc:
            lines = [frame.lineno for frame in traceback.extract_tb(exc.__traceback__) if frame.filename == str(path)]
            line = lines[-1] if lines else getattr(exc, "lineno", None)
            raise rk.ReviewKitError(f"custom probe {path}{f':{line}' if line else ''} failed: {type(exc).__name__}: {exc}") from exc
        finally:
            ctx.runs_project_probe = False
