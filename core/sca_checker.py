#!/usr/bin/env python3
"""Diff-Scoped Zero-Dependency Software Composition Analysis (SCA) via OSV.dev.

Extracts ONLY newly added or version-bumped dependencies from PR diffs across:
  - npm: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`
  - Go:  `go.mod`, `go.sum`
  - PyPI: `requirements*.txt`, `pyproject.toml`

Queries Google's free, zero-auth OSV.dev batch API (`POST https://api.osv.dev/v1/querybatch`)
using Python 3.9+ stdlib `urllib.request`, with:
  - Strict privacy: sends ONLY `(ecosystem, package_name, version)` - never source code.
  - 24-hour local cache under `$REVIEW_KIT_STATE_DIR/cache/osv-cache.json`.
  - Clean `--offline` bypass and non-fatal network timeout (8s default).
"""

from __future__ import annotations

import fnmatch
import itertools
import json
import math
import os
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core import __version__ as RK_VERSION
from core import cwe_catalog as cwe_cat
from core import profile_loader as pl
from core import regex_guard
from core import rk_common as rk

OSV_QUERYBATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TMPL = "https://api.osv.dev/v1/vulns/{vuln_id}"
DEFAULT_CACHE_TTL_SEC = 86400  # 24 hours
MAX_DEPENDENCIES = 1000         # dependencies queried per run; the remainder is reported, never dropped silently
MAX_ADVISORIES_PER_DEP = 10     # findings emitted per dependency
MAX_HYDRATED_ADVISORIES = 300   # advisory detail lookups per run
MAX_PARALLEL_REQUESTS = 8

# Lockfiles that `extract_all_added_dependencies` can read; packages in another one are reported as unchecked.
PARSED_LOCKFILES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.sum"}

_TOML_PACKAGE = r"""^\s*(?!(?:version|edition|rust-version|resolver|python_version|python_full_version)\b)[\w-]+\s*=\s*(?:["'][\^~=<>* ]*\d|\{.*\b(?:version|git)\b)"""
# Other formats: file name -> a line that adds or changes a package, and the headings below which every entry does.
UNPARSED_FORMATS: Tuple[Tuple[str, str, str], ...] = (
    (r"pom\.xml", r"<dependency>.+|<(?!java\.)[\w.-]+[.-]version>", r"^(?:dependency|plugin|parent|extension)$"),
    (r".+\.gradle(?:\.kts)?", r"""["'][\w.-]+:[\w.-]+(?::[^"']+)?["']|\bid\b[\s(]*["'][^"']+["']\)?\s+version\b|\w[vV]ersion\s*=\s*["']\d""", ""),
    (r".+\.versions\.toml", "", r"^(?:versions|libraries|plugins|)$"),
    (r"cargo\.toml", _TOML_PACKAGE, r"dependencies|^patch\b|^replace$"),
    (r"pipfile", _TOML_PACKAGE, r"packages$"),
    (r"pyproject\.toml", r"""^\s*(?!python\s*=)[\w.-]+\s*=\s*(?:["'][\^~]\d|\{\s*(?:version|git)\b)""", r"^tool\.poetry\..*dependencies$"),
    (r"gemfile|gems\.rb", r"""^\s*gem\b\s*\(?\s*["']""", ""),
    (r".+\.gemspec", r"\.add_(?:runtime_|development_)?dependency\b", ""),
    (r"composer\.json", r'''"[\w.-]+/[\w.-]+"\s*:\s*"''', ""),
    (r".+\.(?:cs|fs|vb)proj|directory\.(?:packages|build)\.props|packages\.config", r"<(?:(?:Global)?PackageReference|PackageVersion|package)\s", ""),
    (r"mix\.exs", r"""\{\s*:\w+\s*,\s*(?:["'~]|git:|github:)""", ""),
    (r"package\.swift", r"\.package\s*\(", ""),
    (r"podfile", r"""^\s*pod\s+["']""", ""),
    (r".+\.podspec", r"""\.dependency\s+["']""", ""),
    (r"pubspec\.yaml", r"""^\s{2,}(?!sdk\b|flutter\b)\w+:\s*["']?[\^<>=~]*\d""", ""),
    (r"setup\.(?:py|cfg)", r"""(?:["']|^\s+)[A-Za-z][\w.-]*(?:\[[^\]]*\])?\s*(?:[=<>!~]=|[<>])\s*\d""", ""),
    (r"(?:conda-)?env(?:ironment)?\.ya?ml", r"^\s*-\s+[\w.-]+\s*[=<>]", ""),
    (r"(?:composer|pipfile|podfile|mix|pubspec|pdm|bun|deno)\.lock|packages\.lock\.json|gradle\.lockfile|package\.resolved|npm-shrinkwrap\.json|pylock(?:\..+)?\.toml", r"\S", ""),
)
_HEADING_RE = re.compile(r"^\s*(?:\[{1,2}([^\[\]]+)\]{1,2}|<(/?\w+)>)\s*$")
_ENTRY_RE = re.compile(r"^\s*(?!python\s*=)[^#\s].*=|<(?:version|artifactId)>")
_REQUIREMENTS_FILE_RE = re.compile(r"(?:^|/)(?:requirements/[^/]+|[^/]*requirements[^/]*|constraints[^/]*)\.(?:txt|in)$", re.IGNORECASE)

# Dependency extraction patterns
PKG_JSON_DEP_RE = re.compile(
    r"""^\s*"(@?[A-Za-z0-9._/-]+)"\s*:\s*"([~^=<>]*)(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)"\s*,?\s*$"""
)
PKG_JSON_NON_DEP_KEYS = {
    "version", "node", "npm", "pnpm", "yarn", "bun", "engine", "engines", "os", "cpu",
}
PKG_LOCK_NODE_MOD_RE = re.compile(r'"node_modules/(@?[A-Za-z0-9._/-]+)"\s*:\s*\{')
PKG_LOCK_VER_RE = re.compile(r'"version"\s*:\s*"(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)"')
_PKG_NAME = r"@?[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)?"
_SEMVER = r"\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?"
# pnpm v6-v9 `/name@1.2.3:` / `name@1.2.3:` (optionally with a `(peer@x)` suffix) and pnpm v5 `/name/1.2.3:`.
PNPM_LOCK_PKG_RE = re.compile(rf"""^\s*['"]?/?({_PKG_NAME})@({_SEMVER})(?:\([^)]*\))*['"]?\s*:""")
PNPM_LOCK_V5_RE = re.compile(rf"""^\s*['"]?/({_PKG_NAME})/({_SEMVER})(?:_[^:\s'"]*)?['"]?\s*:""")
YARN_LOCK_HEADER_RE = re.compile(r"""^["']?(@?[A-Za-z0-9._/-]+)@[^:\n]+["']?:""")
# yarn v1 `version "1.2.3"` and yarn Berry `version: 1.2.3`
YARN_LOCK_VER_RE = re.compile(rf"""^\s+version:?\s+["']?({_SEMVER})["']?""")
YARN_BERRY_RESOLUTION_RE = re.compile(rf"""^\s+resolution:\s+["']?(@?[^@\s"']+)@npm:({_SEMVER})["']?""")
# `.../lodash/-/lodash-4.17.21.tgz` and `.../@babel/core/-/core-7.0.0.tgz`
NPM_TARBALL_RE = re.compile(r"""/((?:@[^/\s"']+/)?[^/\s"']+)/-/([^/\s"'#?]+)\.tgz""")

GO_MOD_REQ_RE = re.compile(
    r"""^\s*(?:require\s+)?([a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._~-]+)+)\s+(v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)"""
)
# `<module> <version>/go.mod h1:` lines are skipped: Go only read that module's go.mod, its code is not in the build.
GO_SUM_LINE_RE = re.compile(
    r"""^\s*([a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._~-]+)+)\s+(v\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)\s+h1:"""
)

PY_REQ_LINE_RE = re.compile(
    r"""^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*(===|==|>=|~=)\s*([0-9]+(?:\.[0-9]+){1,3}(?:[a-zA-Z0-9._+-]*)?)"""
)
PYPROJECT_DEP_RE = re.compile(
    r"""["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]+\])?\s*(==|>=|~=)\s*([0-9]+(?:\.[0-9]+){1,3}(?:[a-zA-Z0-9._+-]*)?)"""
)


def unparsed_manifests(slice_data: Dict[str, Any]) -> List[str]:
    """Changed files that name packages, in a format that nothing here can read."""
    out = [
        str(item.get("filename") or "")
        for item in slice_data.get("lockfile_security_diffs") or []
        if Path(str(item.get("filename") or "")).name.lower() not in PARSED_LOCKFILES
    ]
    for lf in slice_data.get("logic_files") or []:
        path = str(lf.get("filename") or "")
        base = Path(path).name.lower()
        known = next(((line, heading) for name, line, heading in UNPARSED_FORMATS if re.fullmatch(name, base)), None)
        if known and any(_names_a_package(h, *known) for h in rk.get_file_hunks(lf)):
            out.append(path)
    return list(dict.fromkeys(out))


def _names_a_package(hunk: Dict[str, Any], line_pattern: str, heading_pattern: str) -> bool:
    heading = ""
    for raw in (hunk.get("raw_lines") or [])[1:]:
        text = regex_guard.clip_line(raw[1:])
        m = _HEADING_RE.match(text) if heading_pattern else None
        if m and not raw.startswith("-"):
            heading = m.group(1) or m.group(2)
        elif raw.startswith("+"):
            below = heading_pattern and re.search(heading_pattern, heading) and _ENTRY_RE.search(text)
            if below or (line_pattern and re.search(line_pattern, text)):
                return True
    return False


def _tarball_dep(text: str) -> Optional[Tuple[str, str]]:
    """`(name, version)` from an npm registry tarball URL on a lockfile line, if present."""
    m = NPM_TARBALL_RE.search(text)
    if not m:
        return None
    name, fname = m.group(1), m.group(2)
    base = name.rsplit("/", 1)[-1]
    if not fname.startswith(base + "-"):
        return None
    version = fname[len(base) + 1:]
    return (name, version) if re.match(r"^\d+\.\d+\.\d+", version) else None


def extract_all_added_dependencies(slice_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract newly added or version-bumped dependencies from PR manifests and L8 lockfiles (uncapped).

    Each record carries `pinned`: False when the manifest only declares a range (`^1.2.3`, `>=1.2.3`, `~=1.2.3`),
    in which case `version` is the range minimum and the resolved version may differ.
    """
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
        pinned: bool = True,
        spec: str = "",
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
            "pinned": bool(pinned or is_lockfile),
            "spec": spec,
        }
        if key in seen_keys:
            # Prefer manifest location over lockfile location for cleaner PR comments;
            # the dependency counts as pinned if any source pins this exact version.
            prev_idx = seen_keys[key]
            prev = found[prev_idx]
            was_pinned = bool(prev.get("pinned"))
            if prev["is_lockfile"] and not is_lockfile:
                found[prev_idx] = rec
            found[prev_idx]["pinned"] = was_pinned or rec["pinned"]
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
        hunks = regex_guard.clip_hunks(rk.get_file_hunks(lf))
        if not hunks:
            continue

        if base == "package.json":
            for h in hunks:
                for a in h.get("added", []):
                    m = PKG_JSON_DEP_RE.match(str(a["text"]))
                    if m and m.group(1).lower() not in PKG_JSON_NON_DEP_KEYS:
                        op = m.group(2)
                        _add(
                            "npm", m.group(1), m.group(3), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id,
                            pinned=op in ("", "="), spec=f"{op}{m.group(3)}",
                        )
        elif base == "go.mod":
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a["text"]).strip()
                    if txt.startswith("//") or txt.startswith("module ") or txt.startswith("go "):
                        continue
                    m = GO_MOD_REQ_RE.match(txt)
                    if m:
                        _add("Go", m.group(1), m.group(2), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id)
        elif _REQUIREMENTS_FILE_RE.search(fname):
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a["text"]).strip()
                    if not txt or txt.startswith("#") or txt.startswith("-"):
                        continue
                    m = PY_REQ_LINE_RE.match(txt)
                    if m:
                        _add(
                            "PyPI", m.group(1), m.group(3), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id,
                            pinned=m.group(2) in ("==", "==="), spec=f"{m.group(2)}{m.group(3)}",
                        )
        elif base == "pyproject.toml":
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a["text"]).strip()
                    if not txt or txt.startswith("#"):
                        continue
                    for m in PYPROJECT_DEP_RE.finditer(txt):
                        _add(
                            "PyPI", m.group(1), m.group(3), repo=repo, filename=fname, line=int(a["line"]), pr_id=pr_id,
                            pinned=m.group(2) == "==", spec=f"{m.group(2)}{m.group(3)}",
                        )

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
                        continue
                # A version bump often leaves the `node_modules/<name>` header untouched, so it is not in the diff.
                # The registry tarball URL on the `resolved` line still names the package and version.
                td = _tarball_dep(txt)
                if td:
                    _add("npm", td[0], td[1], repo=repo, filename=fname, line=ln, pr_id=pr_id, is_lockfile=True)
        elif base == "pnpm-lock.yaml":
            for entry in lines:
                ln = int(entry.get("line") or 1)
                txt = str(entry.get("text") or "")
                pm = PNPM_LOCK_PKG_RE.match(txt) or PNPM_LOCK_V5_RE.match(txt)
                if pm:
                    _add("npm", pm.group(1), pm.group(2), repo=repo, filename=fname, line=ln, pr_id=pr_id, is_lockfile=True)
                    continue
                td = _tarball_dep(txt)
                if td:
                    _add("npm", td[0], td[1], repo=repo, filename=fname, line=ln, pr_id=pr_id, is_lockfile=True)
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
                rm = YARN_BERRY_RESOLUTION_RE.match(txt)
                if rm:
                    _add("npm", rm.group(1), rm.group(2), repo=repo, filename=fname, line=ln, pr_id=pr_id, is_lockfile=True)
                    cur_pkg = ""
                    continue
                td = _tarball_dep(txt)
                if td:
                    _add("npm", td[0], td[1], repo=repo, filename=fname, line=ln, pr_id=pr_id, is_lockfile=True)
                    cur_pkg = ""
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

    return found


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
            if not isinstance(data.get("queries"), dict):
                data["queries"] = {}
            if not isinstance(data.get("vulns"), dict):
                data["vulns"] = {}
            return data
    except Exception:
        pass
    return {"queries": {}, "vulns": {}}


def _entry_ts(entry: Any) -> float:
    """Timestamp of a cache entry; anything unreadable counts as the epoch (expired, first to be trimmed)."""
    try:
        return float((entry or {}).get("ts", 0))
    except (TypeError, ValueError, AttributeError):
        return 0.0


def _entry_fresh(entry: Any, now: float) -> bool:
    return isinstance(entry, dict) and 0 <= now - _entry_ts(entry) < DEFAULT_CACHE_TTL_SEC


def _save_osv_cache(path: Path, data: Dict[str, Any]) -> None:
    try:
        # Cap cache size cleanly to keep startup fast
        if len(data.get("queries", {})) > 2000:
            items = sorted(data["queries"].items(), key=lambda kv: _entry_ts(kv[1]))[-1500:]
            data["queries"] = dict(items)
        if len(data.get("vulns", {})) > 1000:
            items = sorted(data["vulns"].items(), key=lambda kv: _entry_ts(kv[1]))[-800:]
            data["vulns"] = dict(items)
        rk.atomic_write_text(path, json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n")
    except Exception:
        pass


def _default_http_json(url: str, payload: Optional[Dict[str, Any]] = None, timeout: float = 8.0) -> Any:
    headers = {"User-Agent": f"review-kit/{RK_VERSION}", "Accept": "application/json"}
    data_bytes = None
    method = "GET"
    if payload is not None:
        method = "POST"
        headers["Content-Type"] = "application/json"
        data_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    with rk.open_url(req, timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _fetch_all(fetch_json: Callable[..., Any], requests: Sequence[Tuple[str, Optional[Dict[str, Any]]]], timeout: float) -> List[Any]:
    """The answer to each request, or the exception. What has not started after three time-outs is given up."""
    deadline = time.monotonic() + 3 * timeout

    def run(request: Tuple[str, Optional[Dict[str, Any]]]) -> Any:
        if time.monotonic() >= deadline:
            return TimeoutError("timed out")
        try:
            return fetch_json(*request, timeout=timeout)
        except Exception as exc:
            return exc

    with ThreadPoolExecutor(max_workers=MAX_PARALLEL_REQUESTS) as pool:
        return list(pool.map(run, requests))


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------
_CVSS3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_CVSS3_AC = {"L": 0.77, "H": 0.44}
_CVSS3_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_CVSS3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_CVSS3_UI = {"N": 0.85, "R": 0.62}
_CVSS3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _cvss3_roundup(value: float) -> float:
    as_int = int(round(value * 100000))
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """CVSS v3.0/v3.1 base score from a vector string, or None when it is not a valid v3 vector."""
    m = re.match(r"^CVSS:3\.[01]/(.+)$", str(vector or "").strip())
    if not m:
        return None
    metrics: Dict[str, str] = {}
    for part in m.group(1).split("/"):
        if ":" in part:
            key, val = part.split(":", 1)
            metrics[key] = val
    try:
        changed = metrics["S"] == "C"
        if metrics["S"] not in ("U", "C"):
            return None
        pr = (_CVSS3_PR_CHANGED if changed else _CVSS3_PR_UNCHANGED)[metrics["PR"]]
        iss = 1 - (
            (1 - _CVSS3_CIA[metrics["C"]]) * (1 - _CVSS3_CIA[metrics["I"]]) * (1 - _CVSS3_CIA[metrics["A"]])
        )
        exploit = 8.22 * _CVSS3_AV[metrics["AV"]] * _CVSS3_AC[metrics["AC"]] * pr * _CVSS3_UI[metrics["UI"]]
    except KeyError:
        return None
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    total = 1.08 * (impact + exploit) if changed else impact + exploit
    return _cvss3_roundup(min(total, 10.0))


def _band(num: float) -> Tuple[str, str]:
    if num >= 9.0:
        return "CRITICAL", f"{num:.1f}"
    if num >= 7.0:
        return "HIGH", f"{num:.1f}"
    if num >= 4.0:
        return "MEDIUM", f"{num:.1f}"
    return "LOW", f"{num:.1f}"


def _map_osv_severity(vuln_detail: Dict[str, Any]) -> Tuple[str, str, bool]:
    """Return `(rk_severity, numeric_score_str, known)`; `known` is False when OSV gave nothing usable."""
    db_spec = vuln_detail.get("database_specific") or {}
    raw_sev = str(db_spec.get("severity") or "").strip().upper() if isinstance(db_spec, dict) else ""
    if raw_sev == "CRITICAL":
        return "CRITICAL", "9.2", True
    if raw_sev == "HIGH":
        return "HIGH", "7.8", True
    if raw_sev in ("MODERATE", "MEDIUM"):
        return "MEDIUM", "5.5", True
    if raw_sev == "LOW":
        return "LOW", "3.0", True

    for sev_item in vuln_detail.get("severity") or []:
        if not isinstance(sev_item, dict):
            continue
        score_raw = str(sev_item.get("score") or "").strip()
        vector_score = cvss3_base_score(score_raw)
        if vector_score is not None:
            return (*_band(vector_score), True)
        try:
            num = float(score_raw)
        except ValueError:
            continue
        return (*_band(num), True)
    # CVSS v2 / v4 vectors and missing data: do not invent HIGH.
    return "MEDIUM", "5.0", False


def _distinct_advisories(vuln_ids: Sequence[str], details: Dict[str, Dict[str, Any]]) -> List[str]:
    """The worst first, without ids that only rename a vulnerability already listed: GHSA, PYSEC, GO and CVE records alias each other."""
    severity = {vid: _map_osv_severity(details.get(vid) or {}) for vid in vuln_ids}
    known_severity_first = sorted(severity, key=lambda v: not severity[v][2])
    seen: set = set()
    out: List[str] = []
    for vid in known_severity_first:
        names = {vid, *(str(a) for a in (details.get(vid) or {}).get("aliases") or [])}
        if not names & seen:
            out.append(vid)
        seen |= names
    return sorted(out, key=lambda v: -1 if v.startswith("MAL-") else rk.SEVERITY_RANK.get(severity[v][0], 9))


# ---------------------------------------------------------------------------
# Fixed-version advice
# ---------------------------------------------------------------------------
def _norm_pkg_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name or "").strip().lower())


def _looks_like_commit(value: str) -> bool:
    v = value.strip().lower()
    return bool(re.fullmatch(r"[0-9a-f]{7,40}", v)) and (len(v) == 40 or bool(re.search(r"[a-f]", v)))


def _version_key(version: str) -> Tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", str(version or "").lstrip("vV")))


def _extract_fixed_version(vuln_detail: Dict[str, Any], pkg_name: str, installed: str = "") -> str:
    """Lowest released fix above `installed` for `pkg_name`; commit hashes and git ranges are never advice."""
    want = _norm_pkg_name(pkg_name)
    fixes: List[str] = []
    for aff in vuln_detail.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        p = (aff.get("package") or {}).get("name") or ""
        if p and _norm_pkg_name(p) != want:
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict) or str(rng.get("type") or "").upper() == "GIT":
                continue
            for ev in rng.get("events") or []:
                fixed = str(ev.get("fixed") or "").strip() if isinstance(ev, dict) else ""
                if fixed and not _looks_like_commit(fixed):
                    fixes.append(fixed)
    if not fixes:
        return ""
    if installed:
        above = [f for f in fixes if _version_key(f) > _version_key(installed)]
        return min(above, key=_version_key) if above else ""
    return min(fixes, key=_version_key)


# ---------------------------------------------------------------------------
# Private package filter
# ---------------------------------------------------------------------------
PRIVATE_HOST_SUFFIXES = (".internal", ".local", ".corp", ".lan", ".localhost", ".invalid")
# Names that announce themselves as non-public (`acme-internal-billing`, `@org/internal-tools`, `sdk-private`).
PRIVATE_NAME_MARKER_RE = re.compile(r"(?:^|[-_./@])(?:internal|private|corp)(?:$|[-_./])", re.IGNORECASE)


def _go_private_patterns() -> List[str]:
    return [p.strip() for p in os.environ.get("GOPRIVATE", "").split(",") if p.strip()]


def _go_private_match(name: str, pattern: str) -> bool:
    """`GOPRIVATE` semantics: the glob must match a whole-element prefix of the module path."""
    n_parts = pattern.count("/") + 1
    prefix = "/".join(name.split("/")[:n_parts])
    return fnmatch.fnmatchcase(prefix, pattern)


def _is_private_package(dep: Dict[str, Any], private_prefixes: Sequence[str]) -> bool:
    """Return True if a dependency looks private and must never be queried externally.

    Sources: configured prefixes (plain or glob), `GOPRIVATE`, private-looking Go hosts and name markers.
    """
    name = str(dep.get("name") or "").strip().lower()
    if not name:
        return False
    for raw_pref in private_prefixes or ():
        pref = str(raw_pref or "").strip().lower()
        if not pref:
            continue
        if any(ch in pref for ch in "*?["):
            if fnmatch.fnmatchcase(name, pref):
                return True
            continue
        if name.startswith(pref) or name == pref.rstrip("/"):
            return True
    if dep.get("ecosystem") == "Go" and "/" in name:
        host = name.split("/", 1)[0]
        if any(host.endswith(suf) for suf in PRIVATE_HOST_SUFFIXES):
            return True
        if any(_go_private_match(name, pat.lower()) for pat in _go_private_patterns()):
            return True
    return bool(PRIVATE_NAME_MARKER_RE.search(name))


# ---------------------------------------------------------------------------
# OSV lookup
# ---------------------------------------------------------------------------
def _query_key(dep: Dict[str, Any]) -> str:
    return f"{dep['ecosystem']}|{dep['name'].lower()}|{dep['version']}"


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
    """Check added/bumped dependencies in PR diff against OSV.dev and return findings + status.

    Nothing is dropped silently: whatever was not looked up is described in `warnings` and `unchecked`.
    """
    norm_mode = str(mode or "auto").strip().lower()
    all_deps = extract_all_added_dependencies(slice_data)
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
        "unchecked": [],
        "incomplete": False,
    }
    if norm_mode in ("off", "none"):
        result["status"] = "skipped_disabled"
        return result

    def not_checked(message: str, *, incomplete: bool = True) -> None:
        """`incomplete`: a dependency was read, or could have been, but not looked up."""
        result["warnings"].append(message)
        result["unchecked"].append(message)
        result["incomplete"] = result["incomplete"] or incomplete

    unparsed = unparsed_manifests(slice_data)
    if unparsed:
        names = ", ".join(f"`{path}`" for path in unparsed[:5]) + (f" and {len(unparsed) - 5} more" if len(unparsed) > 5 else "")
        not_checked(f"The packages in {names} were not checked for known vulnerabilities (format not supported).", incomplete=False)
    for item in slice_data.get("lockfile_security_diffs") or []:
        if item.get("truncated") and Path(str(item.get("filename") or "")).name.lower() in PARSED_LOCKFILES:
            not_checked(f"`{item['filename']}` is very large; only its first {len(item['added_lines'])} changed lines were read for dependencies.")
    if len(deps) > MAX_DEPENDENCIES:
        extra = len(deps) - MAX_DEPENDENCIES
        not_checked(f"{extra} dependencies beyond the {MAX_DEPENDENCIES}-dependency limit were not checked against OSV.dev.")
        deps = deps[:MAX_DEPENDENCIES]
        result["dependencies_checked"] = len(deps)
    if not all_deps:
        result["status"] = "skipped_no_dep_changes"
        return result
    if not deps and private_skipped > 0:
        result["status"] = "skipped_private_only"
        return result
    if offline:
        result["status"] = "skipped_offline"
        result["dependencies_checked"] = 0
        count = "1 changed dependency was" if len(deps) == 1 else f"{len(deps)} changed dependencies were"
        not_checked(f"{count} not checked for known vulnerabilities (offline).")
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
        cached = cache["queries"].get(_query_key(dep))
        ids = cached.get("vuln_ids") if isinstance(cached, dict) else None
        if _entry_fresh(cached, now) and isinstance(ids, list) and all(isinstance(i, str) for i in ids):
            vuln_ids_by_dep[idx] = list(ids)
        else:
            uncached_indices.append(idx)

    # Ask OSV.dev about 100 dependencies per request. Only a complete answer is cached.
    chunks = [uncached_indices[start : start + 100] for start in range(0, len(uncached_indices), 100)]
    queries = [
        {"queries": [{"version": deps[i]["version"], "package": {"name": deps[i]["name"], "ecosystem": deps[i]["ecosystem"]}} for i in chunk]}
        for chunk in chunks
    ]
    failed = incomplete = 0
    reason = ""
    for chunk, answer in zip(chunks, _fetch_all(fetch_json, [(OSV_QUERYBATCH_URL, query) for query in queries], timeout)):
        rows = answer.get("results") if isinstance(answer, dict) else None
        if not isinstance(rows, list):
            failed += len(chunk)
            reason = reason or (f"network/timeout: {answer}" if isinstance(answer, Exception) else "malformed response")
            continue
        for pos, orig_idx in enumerate(chunk):
            row = rows[pos] if pos < len(rows) else None
            if isinstance(row, dict):
                vids = [str(v.get("id")) for v in (row.get("vulns") or []) if isinstance(v, dict) and v.get("id")]
                vuln_ids_by_dep[orig_idx] = vids
            if not isinstance(row, dict) or row.get("next_page_token"):  # more than a thousand advisories come in pages
                incomplete += 1
                continue
            cache["queries"][_query_key(deps[orig_idx])] = {"ts": now, "vuln_ids": vids}
            cache_dirty = True
    if failed:
        not_checked(f"OSV.dev did not answer for {failed} of {len(uncached_indices)} dependencies ({reason}); they were not checked.")
    if incomplete:
        not_checked(f"OSV.dev returned an incomplete answer for {incomplete} of {len(uncached_indices)} dependencies.")
    if failed or incomplete:
        result["status"] = "degraded_network"
        result["dependencies_unchecked"] = failed + incomplete

    # Look up the severities before the worst advisories are chosen. When there are too many, every dependency gets its share.
    in_turn = itertools.zip_longest(*(vuln_ids_by_dep[idx] for idx in sorted(vuln_ids_by_dep)))
    unique_vids = list(dict.fromkeys(vid for row in in_turn for vid in row if vid))
    hydrate = unique_vids[:MAX_HYDRATED_ADVISORIES]
    if len(unique_vids) > len(hydrate):
        result["warnings"].append(
            f"{len(unique_vids) - len(hydrate)} advisories were not looked up (limit {MAX_HYDRATED_ADVISORIES}); their severity is unknown."
        )

    vuln_details: Dict[str, Dict[str, Any]] = {}
    for vid in hydrate:
        vcached = cache["vulns"].get(vid)
        if _entry_fresh(vcached, now) and isinstance(vcached.get("detail"), dict):
            vuln_details[vid] = dict(vcached["detail"])
    wanted = [vid for vid in hydrate if vid not in vuln_details]
    not_found: List[str] = []
    for vid, answer in zip(wanted, _fetch_all(fetch_json, [(OSV_VULN_URL_TMPL.format(vuln_id=vid), None) for vid in wanted], timeout)):
        if isinstance(answer, dict):
            vuln_details[vid] = answer
            cache["vulns"][vid] = {"ts": now, "detail": answer}
            cache_dirty = True
        else:
            vuln_details[vid] = {"id": vid, "summary": f"Known advisory {vid}"}
            not_found.append(vid)
            reason = str(answer) if isinstance(answer, Exception) else "malformed response"
    if len(not_found) == 1:
        result["warnings"].append(f"Advisory {not_found[0]} could not be looked up ({reason}); its severity is unknown.")
    elif not_found:
        result["warnings"].append(f"{len(not_found)} advisories could not be looked up ({reason}); their severity is unknown.")

    if cache_dirty:
        _save_osv_cache(cpath, cache)

    # Emit grounded findings
    seq = 0
    for idx, dep in enumerate(deps):
        advisories = _distinct_advisories(vuln_ids_by_dep.get(idx, []), vuln_details)
        if len(advisories) > MAX_ADVISORIES_PER_DEP:
            result["warnings"].append(
                f"{len(advisories) - MAX_ADVISORIES_PER_DEP} more advisories for `{dep['name']}@{dep['version']}` not reported "
                f"(limit {MAX_ADVISORIES_PER_DEP} per dependency, the worst first)."
            )
        for vid in advisories[:MAX_ADVISORIES_PER_DEP]:
            seq += 1
            detail = vuln_details.get(vid) or {}
            sev, sec_score, sev_known = _map_osv_severity(detail)
            summary = str(detail.get("summary") or f"Known vulnerability {vid}").strip()[:180]
            aliases = [str(a) for a in (detail.get("aliases") or []) if str(a).startswith("CVE-")]
            cve_tag = f" ({aliases[0]})" if aliases and not vid.startswith("CVE-") else ""
            fixed = _extract_fixed_version(detail, dep["name"], dep["version"])
            fix_hint = f"Upgrade `{dep['name']}` to `>= {fixed}`." if fixed else f"Upgrade `{dep['name']}` to a patched version or evaluate mitigations."
            if vid.startswith("MAL-"):  # OSV's records of malicious packages carry no severity
                sev, sec_score, sev_known = "BLOCKER", "10.0", True
                fix_hint = f"Remove `{dep['name']}`: this version is malware. Treat every machine that installed it as compromised."
            adv_url = f"https://osv.dev/vulnerability/{vid}"
            pinned = bool(dep.get("pinned", True))

            # Try extracting specific CWE from OSV database_specific.cwe_ids
            raw_cwes = (detail.get("database_specific") or {}).get("cwe_ids") or []
            cwe = cwe_cat.normalize_cwe(raw_cwes[0]) if raw_cwes else "CWE-1395"

            why = f"{summary}. Advisory: {adv_url}"
            if not sev_known:
                why += " OSV gave no usable severity, so MEDIUM is assumed."
            if not pinned:
                why = (
                    f"The manifest declares a version range (`{dep.get('spec') or dep['version']}`); the lowest version in it is affected, "
                    f"but the version that actually installs may differ, so check the lockfile. {why}"
                )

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
                "evidence_tier": "T4" if pinned else "T3",
                "confidence": 94 if pinned else 70,
                "verification_status": "PROVEN" if pinned else "LIKELY",
                "pr_id": dep["pr_id"],
                "repo": dep["repo"],
                "file": dep["file"],
                "line": dep["line"],
                "title": f"Vulnerable dependency `{dep['name']}@{dep['version']}` ({vid}{cve_tag})",
                "why": why,
                "action": fix_hint,
                "exploit_scenario": f"Introducing vulnerable `{dep['ecosystem']}` package `{dep['name']}@{dep['version']}` exposes the application to {vid}{cve_tag}.",
                "snippet": f"+ {dep['line']}: {dep['name']} @ {dep['version']} ({dep['ecosystem']})",
                "draft_comment": f"This PR introduces `{dep['name']}@{dep['version']}`, which is affected by {vid}{cve_tag} ({adv_url}). {fix_hint}",
                "source": "osv-api",
                "req_ids": [],
                "dependency": _query_key(dep),
                "advisory": vid,
                "pinned": pinned,
            }
            cwe_cat.enrich_security_finding(finding)
            result["findings"].append(finding)

    return result
