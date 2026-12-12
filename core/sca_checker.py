#!/usr/bin/env python3
"""Diff-Scoped Zero-Dependency Software Composition Analysis (SCA) via OSV.dev.

Extracts ONLY newly added or version-bumped dependencies from PR diffs across:
  - npm: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`
  - Go:  `go.mod`, `go.sum`
  - PyPI: `requirements*.txt`, `pyproject.toml`

Queries Google's free, zero-auth OSV.dev batch API (`POST https://api.osv.dev/v1/querybatch`)
using Python 3.9+ stdlib `urllib.request`, with:
  - Strict privacy: sends ONLY `(ecosystem, package_name, version)` — never source code.
  - 24-hour local cache under `$REVIEW_KIT_STATE_DIR/cache/osv-cache.json`.
  - Clean `--offline` bypass and non-fatal network timeout (8s default).
"""

from __future__ import annotations

import datetime as dt
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core import cwe_catalog as cwe_cat
from core import profile_loader as pl
from core import rk_common as rk

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TMPL = "https://api.osv.dev/v1/vulns/{vuln_id}"
DEFAULT_CACHE_TTL_SEC = 86400  # 24 hours

# Dependency extraction patterns
PKG_JSON_DEP_RE = re.compile(
    r"""^\s*"(@?[A-Za-z0-9._/-]+)"\s*:\s*"[~^=<>]*(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)"\s*,?\s*$"""
)
PKG_JSON_NON_DEP_KEYS = {
    "version", "node", "npm", "pnpm", "yarn", "bun", "engine", "engines", "os", "cpu",
}
PKG_LOCK_NODE_MOD_RE = re.compile(r'"node_modules/(@?[A-Za-z0-9._/-]+)"\s*:\s*\{')
PKG_LOCK_VER_RE = re.compile(r'"version"\s*:\s*"(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)"')
PNPM_LOCK_PKG_RE = re.compile(
    r"""^\s*['"]?/?(@?[A-Za-z0-9._/-]+)@(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)['"]?\s*:"""
)
YARN_LOCK_HEADER_RE = re.compile(r"""^["']?(@?[A-Za-z0-9._/-]+)@[^:\n]+["']?:""")
YARN_LOCK_VER_RE = re.compile(r"""^\s+version\s+["']?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)["']?""")

GO_MOD_REQ_RE = re.compile(
    r"""^\s*(?:require\s+)?([a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._~-]+)+)\s+(v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)"""
)
GO_SUM_LINE_RE = re.compile(
    r"""^\s*([a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._~-]+)+)\s+(v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)(?:/go\.mod)?\s+h1:"""
)

PY_REQ_LINE_RE = re.compile(
    r"""^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*(?:==|>=|~=|===)\s*([0-9]+(?:\.[0-9]+){1,3}(?:[a-zA-Z0-9._+-]*)?)"""
)
PYPROJECT_DEP_RE = re.compile(
    r"""["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([0-9]+(?:\.[0-9]+){1,3}(?:[a-zA-Z0-9._+-]*)?)"""
)


def extract_added_dependencies(slice_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract newly added or version-bumped dependencies from PR manifests and L8 lockfiles."""
    found: List[Dict[str, Any]] = []
    seen_keys: Dict[Tuple[str, str, str], int] = {}

    def _add(
        ecosystem: str,
        name: str,
        version: str,
        *,
        repo: str,
        filename: str,
        line: int,
        pr_id: str,
        is_lockfile: bool = False,
    ) -> None:
        eco = ecosystem.strip()
        pkg = name.strip()
        ver = version.strip()
        if not eco or not pkg or not ver:
            return
        if eco == "Go" and not ver.startswith("v"):
            ver = "v" + ver
        key = (eco, pkg.lower(), ver)
        rec = {
            "ecosystem": eco,
            "name": pkg,
            "version": ver,
            "repo": repo,
            "file": filename,
            "line": max(1, int(line)),
            "pr_id": pr_id,
            "is_lockfile": is_lockfile,
        }
        if key in seen_keys:
            # Prefer manifest location over lockfile location for cleaner PR comments
            prev_idx = seen_keys[key]
            if found[prev_idx]["is_lockfile"] and not is_lockfile:
                found[prev_idx] = rec
            return
        seen_keys[key] = len(found)
        found.append(rec)

    # 1. Manifest files in logic_files (`package.json`, `go.mod`, `requirements*.txt`, `pyproject.toml`)
    for lf in slice_data.get("logic_files") or []:
        if not isinstance(lf, dict):
            continue
        fname = str(lf.get("filename") or "")
        base = Path(fname).name.lower()
        repo = str(lf.get("repo") or "")
        pr_id = str(lf.get("pr_id") or "")
        hunks = rk.get_file_hunks(lf)
        if not hunks:
            continue

        if base == "package.json":
            for h in hunks:
                for a in h.get("added", []):
                    m = PKG_JSON_DEP_RE.match(str(a["text"]))
                    if m and m.group(1).lower() not in PKG_JSON_NON_DEP_KEYS:
                        _add("npm", m.group(1), m.group(2), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id)
        elif base == "go.mod":
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a["text"]).strip()
                    if txt.startswith("//") or txt.startswith("module ") or txt.startswith("go "):
                        continue
                    m = GO_MOD_REQ_RE.match(txt)
                    if m:
                        _add("Go", m.group(1), m.group(2), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id)
        elif base.startswith("requirements") and base.endswith(".txt"):
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a["text"]).strip()
                    if not txt or txt.startswith("#") or txt.startswith("-"):
                        continue
                    m = PY_REQ_LINE_RE.match(txt)
                    if m:
                        _add("PyPI", m.group(1), m.group(2), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id)
        elif base == "pyproject.toml":
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a["text"]).strip()
                    if not txt or txt.startswith("#"):
                        continue
                    for m in PYPROJECT_DEP_RE.finditer(txt):
                        _add("PyPI", m.group(1), m.group(2), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id)

    # 2. L8 Lockfile security diffs captured by diff_slicer
    for item in slice_data.get("lockfile_security_diffs") or []:
        if not isinstance(item, dict):
            continue
        fname = str(item.get("filename") or "")
        base = Path(fname).name.lower()
        repo = str(item.get("repo") or "")
        pr_id = str(item.get("pr_id") or "")
        lines = item.get("added_lines") or []

        if base == "package-lock.json":
            cur_pkg = ""
            cur_line = 1
            for entry in lines:
                ln = int(entry.get("line") or 1)
                txt = str(entry.get("text") or "")
                nm = PKG_LOCK_NODE_MOD_RE.search(txt)
                if nm:
                    cur_pkg = nm.group(1).split("node_modules/")[-1]
                    cur_line = ln
                    continue
                if cur_pkg:
                    vm = PKG_LOCK_VER_RE.search(txt)
                    if vm:
                        _add("npm", cur_pkg, vm.group(1), repo=repo, filename=fname, line=cur_line, pr_id=pr_id, is_lockfile=True)
                        cur_pkg = ""
        elif base == "pnpm-lock.yaml":
            for entry in lines:
                ln = int(entry.get("line") or 1)
                txt = str(entry.get("text") or "")
                pm = PNPM_LOCK_PKG_RE.match(txt)
                if pm:
                    _add("npm", pm.group(1), pm.group(2), repo=repo, filename=fname, line=ln, pr_id=pr_id, is_lockfile=True)
        elif base == "yarn.lock":
            cur_pkg = ""
            cur_line = 1
            for entry in lines:
                ln = int(entry.get("line") or 1)
                txt = str(entry.get("text") or "")
                hm = YARN_LOCK_HEADER_RE.match(txt)
                if hm:
                    cur_pkg = hm.group(1)
                    cur_line = ln
                    continue
                if cur_pkg:
                    vm = YARN_LOCK_VER_RE.match(txt)
                    if vm:
                        _add("npm", cur_pkg, vm.group(1), repo=repo, filename=fname, line=cur_line, pr_id=pr_id, is_lockfile=True)
                        cur_pkg = ""
        elif base == "go.sum":
            for entry in lines:
                ln = int(entry.get("line") or 1)
                txt = str(entry.get("text") or "")
                gm = GO_SUM_LINE_RE.match(txt)
                if gm:
                    _add("Go", gm.group(1), gm.group(2), repo=repo, filename=fname, line=ln, pr_id=pr_id, is_lockfile=True)

    return found[:250]


def _get_cache_path(cache_path: Optional[Path] = None) -> Path:
    if cache_path is not None:
        return cache_path
    return pl.get_state_dir() / "cache" / "osv-cache.json"


def _load_osv_cache(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        return {"queries": {}, "vulns": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("queries", {})
            data.setdefault("vulns", {})
            return data
    except Exception:
        pass
    return {"queries": {}, "vulns": {}}


def _save_osv_cache(path: Path, data: Dict[str, Any]) -> None:
    try:
        # Cap cache size cleanly to keep startup fast
        if len(data.get("queries", {})) > 2000:
            items = sorted(data["queries"].items(), key=lambda kv: float((kv[1] or {}).get("ts", 0)))[-1500:]
            data["queries"] = dict(items)
        if len(data.get("vulns", {})) > 1000:
            items = sorted(data["vulns"].items(), key=lambda kv: float((kv[1] or {}).get("ts", 0)))[-800:]
            data["vulns"] = dict(items)
        rk.atomic_write_text(path, json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n")
    except Exception:
        pass
