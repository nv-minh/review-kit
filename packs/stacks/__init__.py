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
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from core import cwe_catalog as cwe_cat
from core import profile_loader as pl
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
    norm = filename.lstrip("./")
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


def batch_read_only_grep(
    root: Path,
    symbols: Sequence[str],
    *,
    max_hits_per_sym: int = 5,
) -> Dict[str, List[str]]:
    """Batch multiple fixed-string symbols into one `git grep` subprocess per target repo."""
    valid = [s for s in dict.fromkeys(symbols) if len(s) >= 4]
    out: Dict[str, List[str]] = {s: [] for s in valid}
    if not valid or not root.is_dir() or not (root / ".git").exists():
        return out
    cmd = ["git", "-C", str(root.resolve()), "grep", "-n", "-I", "-F"]
    for s in valid:
        cmd.extend(["-e", s])
    proc = rk.run_cmd(cmd, check=False, timeout=30)
    if proc.returncode not in (0, 1):
        return out
    for raw_ln in proc.stdout.splitlines():
        ln = raw_ln.strip()
        if not ln:
            continue
        for s in valid:
            if s in ln and len(out[s]) < max_hits_per_sym:
                out[s].append(ln)
    return out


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
    ) -> None:
        if self.is_rule_disabled(rule_id):
            return
        self._seq += 1
        final_rule_id = self.alias_rule_id(rule_id)
        rec: Dict[str, Any] = {
            "id": f"{self._id_prefix}-{self._seq:02d}",
            "severity": severity,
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
        rec["category"] = category or rk.infer_finding_category(rec)
        if rec["category"] == "SECURITY":
            cwe_cat.enrich_security_finding(rec)
        if confidence is not None:
            rec["confidence"] = int(confidence)
        else:
            rec["confidence"] = 90 if evidence_tier in ("T4", "T5") else (80 if evidence_tier == "T3" else 70)
        if verification_status:
            rec["verification_status"] = verification_status
        else:
            rec["verification_status"] = (
                "PROVEN" if rec["confidence"] >= 85 else ("LIKELY" if rec["confidence"] >= 65 else "NEEDS_HUMAN_CHECK")
            )
        self.findings.append(rec)
