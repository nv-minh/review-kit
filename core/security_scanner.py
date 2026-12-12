#!/usr/bin/env python3
"""Unified Stage 0 Security Scanner, External Tool Adapters & Universal SARIF 2.1.0 Ingester (`rk security`).

Combines:
  1. Diff-scoped Dependency SCA via Google OSV.dev (`core.sca_checker`)
  2. Optional read-only, diff-scoped External Scanner Adapters when installed in `$PATH`:
     `semgrep`, `gitleaks`, `osv-scanner`, `trivy`, `gosec`, `bandit`, `zizmor`
  3. Universal SARIF 2.1.0 Ingester (`--sarif <file>`) normalizing CodeQL, Semgrep,
     Trivy, Snyk, Gitleaks, Checkmarx, or SonarQube reports strictly to PR changed hunks
  4. Cross-scanner deduplication & corroboration tracking

Python 3.9+ standard library only. Strictly read-only on target repositories.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import cwe_catalog as cwe_cat
from core import profile_loader as pl
from core import rk_common as rk
from core import sca_checker

EXTERNAL_SCANNER_REGISTRY: Dict[str, Dict[str, str]] = {
    "semgrep": {
        "binary": "semgrep",
        "kind": "sast",
        "install_hint": "brew install semgrep  # or pipx install semgrep",
    },
    "gitleaks": {
        "binary": "gitleaks",
        "kind": "secrets",
        "install_hint": "brew install gitleaks",
    },
    "osv-scanner": {
        "binary": "osv-scanner",
        "kind": "sca",
        "install_hint": "brew install osv-scanner  # or go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest",
    },
    "trivy": {
        "binary": "trivy",
        "kind": "sca+iac+secrets",
        "install_hint": "brew install trivy",
    },
    "gosec": {
        "binary": "gosec",
        "kind": "sast-go",
        "install_hint": "go install github.com/securego/gosec/v2/cmd/gosec@latest",
    },
    "bandit": {
        "binary": "bandit",
        "kind": "sast-python",
        "install_hint": "pipx install bandit",
    },
    "zizmor": {
        "binary": "zizmor",
        "kind": "sast-gha",
        "install_hint": "brew install zizmor",
    },
}

SARIF_LEVEL_TO_SEV = {
    "error": "HIGH",
    "warning": "MEDIUM",
    "note": "LOW",
    "none": "LOW",
}


def detect_security_scanners() -> Dict[str, Dict[str, Any]]:
    """Inspect installed optional security CLI tools on the host (read-only)."""
    out: Dict[str, Dict[str, Any]] = {
        "builtin-diff-sec": {"installed": True, "kind": "builtin-sast+secrets+supply-chain", "path": "built-in"},
        "osv-api": {"installed": True, "kind": "builtin-sca", "path": "https://api.osv.dev/v1/querybatch"},
    }
    for name, meta in EXTERNAL_SCANNER_REGISTRY.items():
        bpath = shutil.which(meta["binary"])
        out[name] = {
            "installed": bool(bpath),
            "kind": meta["kind"],
            "path": bpath or "",
            "install_hint": meta["install_hint"],
        }
    return out


def _build_changed_file_index(
    slice_data: Dict[str, Any],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[Tuple[str, str], Set[int]], Set[Tuple[str, str]]]:
    """Return `(by_norm_path, changed_lines_by_key, lockfile_keys)` for strict diff-scoping."""
    by_path: Dict[str, Dict[str, Any]] = {}
    changed_lines: Dict[Tuple[str, str], Set[int]] = {}
    lockfile_keys: Set[Tuple[str, str]] = set()

    for lf in slice_data.get("logic_files") or []:
        if not isinstance(lf, dict):
            continue
        repo = str(lf.get("repo") or "")
        fname = str(lf.get("filename") or "").lstrip("./")
        key = (repo, fname)
        by_path[fname] = lf
        if repo:
            by_path[f"{repo}/{fname}"] = lf
        lines: Set[int] = set()
        for h in rk.get_file_hunks(lf):
            for a in h.get("added", []):
                lines.add(int(a["line"]))
            ns = int(h.get("new_start", 1))
            nc = max(1, int(h.get("new_count", 1)))
            for ln in range(ns, ns + nc):
                lines.add(ln)
        changed_lines[key] = lines

    for lk in slice_data.get("lockfile_security_diffs") or []:
        if not isinstance(lk, dict):
            continue
        repo = str(lk.get("repo") or "")
        fname = str(lk.get("filename") or "").lstrip("./")
        key = (repo, fname)
        lockfile_keys.add(key)
        by_path[fname] = lk
        if repo:
            by_path[f"{repo}/{fname}"] = lk
        changed_lines[key] = {int(x.get("line") or 1) for x in (lk.get("added_lines") or [])}

    return by_path, changed_lines, lockfile_keys


def _sarif_severity_from_rule_and_result(
    result: Dict[str, Any],
    rule_meta: Dict[str, Any],
) -> Tuple[str, str]:
    """Map SARIF `security-severity` (0..10) + `level` to `(rk_severity, score_str)`."""
    rprops = rule_meta.get("properties") or {}
    resprops = result.get("properties") or {}
    raw_score = resprops.get("security-severity") or rprops.get("security-severity")
    if raw_score is not None and str(raw_score).strip():
        try:
            num = float(raw_score)
            if num >= 9.0:
                return "CRITICAL", f"{num:.1f}"
            if num >= 7.0:
                return "HIGH", f"{num:.1f}"
            if num >= 4.0:
                return "MEDIUM", f"{num:.1f}"
            return "LOW", f"{num:.1f}"
        except (TypeError, ValueError):
            pass

    sev_hint = str(resprops.get("severity") or rprops.get("severity") or "").strip().upper()
    if sev_hint in ("CRITICAL", "BLOCKER"):
        return "CRITICAL", "9.0"
    if sev_hint in ("HIGH", "ERROR"):
        return "HIGH", "7.5"
    if sev_hint in ("MEDIUM", "MODERATE", "WARNING"):
        return "MEDIUM", "5.0"
    if sev_hint in ("LOW", "INFO", "NOTE"):
        return "LOW", "2.5"

    level = str(result.get("level") or (rule_meta.get("defaultConfiguration") or {}).get("level") or "warning").lower()
    rk_sev = SARIF_LEVEL_TO_SEV.get(level, "MEDIUM")
    return rk_sev, cwe_cat.SEVERITY_TO_SECURITY_SCORE.get(rk_sev, "5.0")


def _extract_cwe_and_owasp_from_sarif(result: Dict[str, Any], rule_meta: Dict[str, Any]) -> Tuple[str, str]:
    tags: List[str] = []
    for bag in (rule_meta.get("properties") or {}, result.get("properties") or {}):
        raw_tags = bag.get("tags") or []
        if isinstance(raw_tags, list):
            tags.extend(str(t) for t in raw_tags)
        for k in ("cwe", "cwes"):
            v = bag.get(k)
            if isinstance(v, list):
                tags.extend(str(x) for x in v)
            elif v:
                tags.append(str(v))
    for tx in result.get("taxa") or []:
        if isinstance(tx, dict) and tx.get("id"):
            tags.append(str(tx["id"]))

    cwe = ""
    owasp = ""
    for t in tags:
        if not cwe:
            cand = cwe_cat.normalize_cwe(t)
            if cand:
                cwe = cand
        if not owasp and "owasp" in t.lower():
            m = __import__("re").search(r"(A\d{2}:\d{4}|LLM\d{2}:\d{4})", t, __import__("re").IGNORECASE)
            if m:
                owasp = m.group(1).upper()
    if not cwe:
        desc = f"{rule_meta.get('id', '')} {(rule_meta.get('shortDescription') or {}).get('text', '')} {(result.get('message') or {}).get('text', '')}"
        cwe = cwe_cat.normalize_cwe(desc)
    if not owasp and cwe:
        owasp = cwe_cat.owasp_for_cwe(cwe)
    return cwe, owasp
