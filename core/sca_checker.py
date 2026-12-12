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


def _default_http_json(url: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 8.0) -> Any:
    headers = {"User-Agent": "review-kit/3.4", "Accept": "application/json"}
    data_bytes = None
    method = "GET"
    if payload is not None:
        method = "POST"
        headers["Content-Type"] = "application/json"
        data_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _map_osv_severity(vuln_detail: Dict[str, Any]) -> Tuple[str, str]:
    """Return `(rk_severity, numeric_score_str)` from an OSV vulnerability detail record."""
    db_spec = vuln_detail.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity") or "").strip().upper()
    if raw_sev == "CRITICAL":
        return "CRITICAL", "9.2"
    if raw_sev == "HIGH":
        return "HIGH", "7.8"
    if raw_sev in ("MODERATE", "MEDIUM"):
        return "MEDIUM", "5.5"
    if raw_sev == "LOW":
        return "LOW", "3.0"

    # Try CVSS numeric or vector hint
    for sev_item in vuln_detail.get("severity") or []:
        if not isinstance(sev_item, dict):
            continue
        score_raw = str(sev_item.get("score") or "")
        try:
            num = float(score_raw)
            if num >= 9.0:
                return "CRITICAL", f"{num:.1f}"
            if num >= 7.0:
                return "HIGH", f"{num:.1f}"
            if num >= 4.0:
                return "MEDIUM", f"{num:.1f}"
            return "LOW", f"{num:.1f}"
        except ValueError:
            pass
    return "HIGH", "7.5"


def _extract_fixed_version(vuln_detail: Dict[str, Any], pkg_name: str) -> str:
    for aff in vuln_detail.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        p = (aff.get("package") or {}).get("name") or ""
        if p and p.lower() != pkg_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed"):
                    return str(ev["fixed"])
    return ""


PRIVATE_HOST_SUFFIXES = (".internal", ".local", ".corp", ".lan", ".localhost", ".invalid")


def _is_private_package(dep: Dict[str, Any], private_prefixes: Sequence[str]) -> bool:
    """Return True if a dependency belongs to a private org namespace and must never be queried externally."""
    name = str(dep.get("name") or "").strip().lower()
    if not name:
        return False
    for raw_pref in private_prefixes or ():
        pref = str(raw_pref or "").strip().lower()
        if not pref:
            continue
        if name.startswith(pref) or name == pref.rstrip("/"):
            return True
    if dep.get("ecosystem") == "Go" and "/" in name:
        host = name.split("/", 1)[0]
        if any(host.endswith(suf) for suf in PRIVATE_HOST_SUFFIXES):
            return True
    return False


def run_diff_sca(
    slice_data: Dict[str, Any],
    *,
    mode: str = "auto",
    offline: bool = False,
    timeout: float = 8.0,
    cache_path: Optional[Path] = None,
    http_fn: Optional[Callable[..., Any]] = None,
    private_prefixes: Sequence[str] = (),
) -> Dict[str, Any]:
    """Check added/bumped dependencies in PR diff against OSV.dev and return findings + status."""
    norm_mode = str(mode or "auto").strip().lower()
    all_deps = extract_added_dependencies(slice_data)
    deps: List[Dict[str, Any]] = []
    private_skipped = 0
    for dep in all_deps:
        if _is_private_package(dep, private_prefixes):
            private_skipped += 1
        else:
            deps.append(dep)

    result: Dict[str, Any] = {
        "scanner": "osv-api",
        "dependencies_checked": len(deps),
        "private_skipped": private_skipped,
        "status": "ran",
        "findings": [],
        "warnings": [],
    }
    if norm_mode in ("off", "none"):
        result["status"] = "skipped_disabled"
        return result
    if not all_deps:
        result["status"] = "skipped_no_dep_changes"
        return result
    if not deps and private_skipped > 0:
        result["status"] = "skipped_private_only"
        return result
    if offline:
        result["status"] = "skipped_offline"
        return result

    fetch_json = http_fn or _default_http_json
    cpath = _get_cache_path(cache_path)
    cache = _load_osv_cache(cpath)
    now = time.time()
    cache_dirty = False

    # Separate cached vs uncached queries
    vuln_ids_by_dep: Dict[int, List[str]] = {}
    uncached_indices: List[int] = []
    for idx, dep in enumerate(deps):
        ckey = f"{dep['ecosystem']}|{dep['name'].lower()}|{dep['version']}"
        cached = (cache.get("queries") or {}).get(ckey)
        if isinstance(cached, dict) and (now - float(cached.get("ts", 0))) < DEFAULT_CACHE_TTL_SEC:
            vuln_ids_by_dep[idx] = list(cached.get("vuln_ids") or [])
        else:
            uncached_indices.append(idx)

    # Batch query OSV.dev in chunks of 100
    for chunk_start in range(0, len(uncached_indices), 100):
        chunk_idxs = uncached_indices[chunk_start : chunk_start + 100]
        queries = [
            {
                "version": deps[i]["version"],
                "package": {"name": deps[i]["name"], "ecosystem": deps[i]["ecosystem"]},
            }
            for i in chunk_idxs
        ]
        try:
            resp = fetch_json(OSV_QUERYBATCH_URL, {"queries": queries}, timeout=timeout)
            rows = (resp or {}).get("results") or []
            for pos, orig_idx in enumerate(chunk_idxs):
                row = rows[pos] if pos < len(rows) and isinstance(rows[pos], dict) else {}
                vids = [str(v.get("id")) for v in (row.get("vulns") or []) if isinstance(v, dict) and v.get("id")]
                vuln_ids_by_dep[orig_idx] = vids
                dep = deps[orig_idx]
                ckey = f"{dep['ecosystem']}|{dep['name'].lower()}|{dep['version']}"
                cache["queries"][ckey] = {"ts": now, "vuln_ids": vids}
                cache_dirty = True
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            result["status"] = "degraded_network"
            result["warnings"].append(f"OSV.dev SCA lookup skipped (network/timeout: {exc})")
            break

    # Hydrate detail records for unique matched vuln IDs (capped at 20 per PR)
    unique_vids: List[str] = []
    for vids in vuln_ids_by_dep.values():
        for vid in vids:
            if vid not in unique_vids and len(unique_vids) < 20:
                unique_vids.append(vid)

    vuln_details: Dict[str, Dict[str, Any]] = {}
    for vid in unique_vids:
        vcached = (cache.get("vulns") or {}).get(vid)
        if isinstance(vcached, dict) and (now - float(vcached.get("ts", 0))) < DEFAULT_CACHE_TTL_SEC:
            vuln_details[vid] = dict(vcached.get("detail") or {})
            continue
        try:
            detail = fetch_json(OSV_VULN_URL_TMPL.format(vuln_id=vid), None, timeout=timeout)
            if isinstance(detail, dict):
                vuln_details[vid] = detail
                cache["vulns"][vid] = {"ts": now, "detail": detail}
                cache_dirty = True
        except Exception:
            vuln_details[vid] = {"id": vid, "summary": f"Known advisory {vid}"}

    if cache_dirty:
        _save_osv_cache(cpath, cache)

    # Emit grounded findings
    seq = 0
    for idx, dep in enumerate(deps):
        vids = vuln_ids_by_dep.get(idx) or []
        if not vids:
            continue
        for vid in vids[:3]:
            seq += 1
            detail = vuln_details.get(vid) or {}
            sev, sec_score = _map_osv_severity(detail)
            summary = str(detail.get("summary") or f"Known vulnerability {vid}").strip()[:180]
            aliases = [str(a) for a in (detail.get("aliases") or []) if str(a).startswith("CVE-")]
            cve_tag = f" ({aliases[0]})" if aliases and not vid.startswith("CVE-") else ""
            fixed = _extract_fixed_version(detail, dep["name"])
            fix_hint = f"Upgrade `{dep['name']}` to `>= {fixed}`." if fixed else f"Upgrade `{dep['name']}` to a patched version or evaluate mitigations."
            adv_url = f"https://osv.dev/vulnerability/{vid}"

            # Try extracting specific CWE from OSV database_specific.cwe_ids
            raw_cwes = (detail.get("database_specific") or {}).get("cwe_ids") or []
            cwe = cwe_cat.normalize_cwe(raw_cwes[0]) if raw_cwes else "CWE-1395"

            finding: Dict[str, Any] = {
                "id": f"SCA-{seq:02d}",
                "severity": sev,
                "pass_name": "Security (Dependency SCA)",
                "rule_id": "SEC-DEP-VULN",
                "category": "SECURITY",
                "cwe": cwe or "CWE-1395",
                "owasp": "A06:2021",
                "scanner": "osv",
                "security_severity": sec_score,
                "evidence_tier": "T4",
                "confidence": 94,
                "verification_status": "PROVEN",
                "pr_id": dep["pr_id"],
                "repo": dep["repo"],
                "file": dep["file"],
                "line": dep["line"],
                "title": f"Vulnerable dependency `{dep['name']}@{dep['version']}` ({vid}{cve_tag})",
                "why": f"{summary}. Advisory: {adv_url}",
                "action": fix_hint,
                "exploit_scenario": f"Introducing vulnerable `{dep['ecosystem']}` package `{dep['name']}@{dep['version']}` exposes the application to {vid}{cve_tag}.",
                "snippet": f"+ {dep['line']}: {dep['name']} @ {dep['version']} ({dep['ecosystem']})",
                "draft_comment": f"This PR introduces `{dep['name']}@{dep['version']}`, which is affected by {vid}{cve_tag} ({adv_url}). {fix_hint}",
                "source": "osv-api",
                "req_ids": [],
            }
            cwe_cat.enrich_security_finding(finding)
            result["findings"].append(finding)

    return result
