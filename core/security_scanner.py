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


def ingest_sarif_payload(
    sarif_data: Dict[str, Any],
    slice_data: Dict[str, Any],
    *,
    scanner_override: str = "",
    repo_override: str = "",
    include_unchanged: bool = False,
    id_start: int = 1,
) -> Tuple[List[Dict[str, Any]], int, List[str]]:
    """Parse one SARIF 2.1.0 JSON object, filter strictly to PR changed hunks, and normalize findings.

    Returns `(findings, out_of_diff_filtered_count, tools_seen)`.
    """
    if not isinstance(sarif_data, dict):
        return [], 0, []

    by_path, changed_lines, lockfile_keys = _build_changed_file_index(slice_data)
    default_repo = ""
    default_pr_id = ""
    prs = slice_data.get("prs") or []
    if prs and isinstance(prs[0], dict):
        default_repo = str(prs[0].get("repo") or "")
        default_pr_id = str(prs[0].get("id") or "")

    findings: List[Dict[str, Any]] = []
    filtered_out = 0
    tools_seen: List[str] = []
    seq = id_start - 1

    for run in sarif_data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(scanner_override or driver.get("name") or "sarif").strip().lower()
        tool_slug = "".join(ch if ch.isalnum() or ch in ("-", "_") else "-" for ch in tool_name).strip("-") or "sarif"
        if tool_slug not in tools_seen:
            tools_seen.append(tool_slug)

        rules_by_id: Dict[str, Dict[str, Any]] = {}
        for r in driver.get("rules") or []:
            if isinstance(r, dict) and r.get("id"):
                rules_by_id[str(r["id"])] = r

        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            raw_rid = str(res.get("ruleId") or "FINDING").strip()
            rule_meta = rules_by_id.get(raw_rid) or {}

            locs = res.get("locations") or []
            phys = (locs[0].get("physicalLocation") if locs and isinstance(locs[0], dict) else {}) or {}
            uri = str((phys.get("artifactLocation") or {}).get("uri") or "").strip()
            uri = uri.replace("file://", "").lstrip("./")
            line_no = max(1, int((phys.get("region") or {}).get("startLine") or 1))

            # Match URI against touched PR files
            matched_file = by_path.get(uri)
            if matched_file is None and repo_override:
                matched_file = by_path.get(f"{repo_override}/{uri}")
            if matched_file is None and "/" in uri:
                # Try stripping leading repo prefix or absolute path suffix match
                for cand_path, lf in by_path.items():
                    if uri.endswith("/" + cand_path) or cand_path.endswith("/" + uri):
                        matched_file = lf
                        break

            if matched_file is None:
                if not include_unchanged:
                    filtered_out += 1
                    continue
                f_repo = repo_override or default_repo
                f_file = uri or "(sarif)"
                f_pr_id = default_pr_id
            else:
                f_repo = str(matched_file.get("repo") or repo_override or default_repo)
                f_file = str(matched_file.get("filename") or uri).lstrip("./")
                f_pr_id = str(matched_file.get("pr_id") or default_pr_id)

                # Check hunk proximity (skip legacy lines untouched by PR diff unless lockfile/include_unchanged)
                key = (f_repo, f_file)
                if not include_unchanged and key not in lockfile_keys:
                    clines = changed_lines.get(key) or set()
                    if clines and line_no not in clines:
                        nearest = min(clines, key=lambda x: abs(x - line_no))
                        if abs(nearest - line_no) > 5:
                            filtered_out += 1
                            continue

            sev, sec_score = _sarif_severity_from_rule_and_result(res, rule_meta)
            cwe, owasp = _extract_cwe_and_owasp_from_sarif(res, rule_meta)
            msg = str((res.get("message") or {}).get("text") or "").strip()
            short_desc = str((rule_meta.get("shortDescription") or {}).get("text") or "").strip()
            full_desc = str((rule_meta.get("fullDescription") or {}).get("text") or "").strip()
            title = (short_desc or msg or raw_rid)[:140]
            why = (msg or full_desc or short_desc or f"Reported by {tool_slug} ({raw_rid}).")[:420]

            # Build normalized rule_id preserving SAST/SCA prefix protection
            clean_rid = raw_rid if raw_rid.upper().startswith(("SEC-", "SCA-", "SAST-", "INFRA-", "REV-")) else f"SAST-{tool_slug.upper()}-{raw_rid[:42]}"

            seq += 1
            rec: Dict[str, Any] = {
                "id": f"SEC-{seq:02d}",
                "severity": sev,
                "pass_name": f"Security ({tool_slug})",
                "rule_id": clean_rid,
                "category": "SECURITY",
                "cwe": cwe,
                "owasp": owasp,
                "scanner": tool_slug,
                "security_severity": sec_score,
                "evidence_tier": "T4",
                "confidence": 88,
                "verification_status": "LIKELY",
                "pr_id": f_pr_id,
                "repo": f_repo,
                "file": f_file,
                "line": line_no,
                "title": title,
                "why": why,
                "action": f"Verify exploitability of `{raw_rid}` reported by `{tool_slug}` and remediate on `{f_file}:{line_no}`.",
                "draft_comment": f"`{tool_slug}` flagged `{raw_rid}` here: {title}. Could we verify and remediate this security issue?",
                "source": f"sarif:{tool_slug}",
                "req_ids": [],
            }
            cwe_cat.enrich_security_finding(rec)
            findings.append(rec)

    return findings, filtered_out, tools_seen


def ingest_sarif_files(
    sarif_paths: Sequence[Path],
    slice_data: Dict[str, Any],
    *,
    include_unchanged: bool = False,
) -> Dict[str, Any]:
    """Read one or more SARIF 2.1.0 files and return normalized PR-scoped findings + stats."""
    all_findings: List[Dict[str, Any]] = []
    total_filtered = 0
    tools: List[str] = []
    warnings: List[str] = []

    for sp in sarif_paths:
        p = Path(sp).expanduser()
        if not p.is_file():
            warnings.append(f"SARIF file not found: {p}")
            continue
        try:
            payload = json.loads(p.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            warnings.append(f"Invalid SARIF JSON in {p}: {exc}")
            continue
        f_list, filt, t_seen = ingest_sarif_payload(
            payload,
            slice_data,
            include_unchanged=include_unchanged,
            id_start=len(all_findings) + 1,
        )
        all_findings.extend(f_list)
        total_filtered += filt
        for t in t_seen:
            if t not in tools:
                tools.append(t)

    return {
        "findings": all_findings,
        "out_of_diff_filtered": total_filtered,
        "tools": tools,
        "warnings": warnings,
    }


def _collect_repo_changed_files(
    slice_data: Dict[str, Any],
    rules: Dict[str, Any],
    workspace_root: Optional[Path] = None,
) -> Dict[str, Tuple[Path, List[str]]]:
    """Map touched repo name -> `(local_repo_root, [existing_rel_paths...])` strictly read-only."""
    files_by_repo: Dict[str, List[str]] = defaultdict(list)
    for lf in slice_data.get("logic_files") or []:
        if not isinstance(lf, dict):
            continue
        if lf.get("status") == "removed":
            continue
        r = str(lf.get("repo") or "").strip()
        fn = str(lf.get("filename") or "").lstrip("./")
        if r and fn and fn not in files_by_repo[r]:
            files_by_repo[r].append(fn)
    for lk in slice_data.get("lockfile_security_diffs") or []:
        if not isinstance(lk, dict):
            continue
        r = str(lk.get("repo") or "").strip()
        fn = str(lk.get("filename") or "").lstrip("./")
        if r and fn and fn not in files_by_repo[r]:
            files_by_repo[r].append(fn)

    out: Dict[str, Tuple[Path, List[str]]] = {}
    for rname, rels in files_by_repo.items():
        rpath = pl.resolve_repo_local_path(rules, rname, workspace_root=workspace_root)
        if rpath is None or not rpath.is_dir():
            continue
        existing = [rel for rel in rels if (rpath / rel).is_file()]
        if existing:
            out[rname] = (rpath.resolve(), existing)
    return out


def _run_external_scanner_for_repo(
    scanner_name: str,
    repo_name: str,
    repo_root: Path,
    changed_files: Sequence[str],
    slice_data: Dict[str, Any],
    *,
    timeout: int = 30,
    cmd_runner: Optional[Callable[..., Any]] = None,
) -> Tuple[List[Dict[str, Any]], int, str]:
    """Run one installed external scanner strictly read-only over changed files and parse SARIF."""
    runner = cmd_runner or rk.run_cmd
    with tempfile.TemporaryDirectory(prefix=f"rk-sec-{scanner_name}-") as tmpdir:
        tmp = Path(tmpdir)
        sarif_out = tmp / f"{scanner_name}.sarif"

        cmd: Optional[List[str]] = None
        if scanner_name == "semgrep":
            targets = [str(repo_root / f) for f in changed_files if not f.endswith((".lock", ".sum", ".md"))][:60]
            if not targets:
                return [], 0, "skipped_no_matching_files"
            cmd = ["semgrep", "scan", "--config", "auto", "--sarif", "--output", str(sarif_out), "--quiet", *targets]
        elif scanner_name == "bandit":
            targets = [str(repo_root / f) for f in changed_files if f.endswith(".py")][:60]
            if not targets:
                return [], 0, "skipped_no_matching_files"
            cmd = ["bandit", "-f", "sarif", "-o", str(sarif_out), "-q", *targets]
        elif scanner_name == "zizmor":
            targets = [str(repo_root / f) for f in changed_files if ".github/workflows/" in f.lower() and f.endswith((".yml", ".yaml"))][:20]
            if not targets:
                return [], 0, "skipped_no_matching_files"
            cmd = ["zizmor", "--format", "sarif", *targets]
        elif scanner_name == "gosec":
            go_dirs = sorted({str((repo_root / f).parent) for f in changed_files if f.endswith(".go") and not f.endswith("_test.go")})[:15]
            if not go_dirs:
                return [], 0, "skipped_no_matching_files"
            cmd = ["gosec", "-fmt", "sarif", "-out", str(sarif_out), "-quiet", *go_dirs]
        elif scanner_name == "gitleaks":
            # Stage ONLY changed files into read-only temp copy so gitleaks never touches target repo
            snap = tmp / "snap"
            staged = 0
            for rel in changed_files[:80]:
                src = repo_root / rel
                try:
                    if src.is_file() and src.stat().st_size <= 512_000:
                        dst = snap / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dst)
                        staged += 1
                except OSError:
                    continue
            if not staged:
                return [], 0, "skipped_no_matching_files"
            cmd = ["gitleaks", "detect", "--no-git", "--source", str(snap), "--report-format", "sarif", "--report-path", str(sarif_out), "--exit-code", "0"]
        elif scanner_name == "trivy":
            iac_or_dep = [
                rel for rel in changed_files
                if Path(rel).name.lower() in ("dockerfile", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.mod", "requirements.txt", "pyproject.toml")
                or rel.endswith((".tf", ".tfvars"))
                or "/k8s/" in rel.lower() or "/helm/" in rel.lower()
            ]
            if not iac_or_dep:
                return [], 0, "skipped_no_matching_files"
            snap = tmp / "trivy-snap"
            for rel in iac_or_dep[:40]:
                src = repo_root / rel
                try:
                    if src.is_file() and src.stat().st_size <= 2_000_000:
                        dst = snap / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dst)
                except OSError:
                    continue
            cmd = ["trivy", "fs", "--format", "sarif", "--output", str(sarif_out), "--scanners", "vuln,misconfig,secret", "--quiet", str(snap)]
        elif scanner_name == "osv-scanner":
            lockfiles = [
                rel for rel in changed_files
                if Path(rel).name.lower() in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.mod", "requirements.txt", "poetry.lock", "cargo.lock")
            ]
            if not lockfiles:
                return [], 0, "skipped_no_matching_files"
            cmd = ["osv-scanner", "scan", "--format", "sarif"]
            for lf in lockfiles[:10]:
                cmd.extend(["--lockfile", str(repo_root / lf)])
        else:
            return [], 0, "unsupported_scanner"

        try:
            proc = runner(cmd, check=False, timeout=timeout)
        except Exception as exc:
            return [], 0, f"error:{exc}"

        raw_sarif = ""
        if sarif_out.is_file():
            raw_sarif = sarif_out.read_text(encoding="utf-8", errors="replace")
        elif getattr(proc, "stdout", "").strip().startswith("{"):
            raw_sarif = proc.stdout

        if not raw_sarif.strip():
            rc = getattr(proc, "returncode", 0)
            if rc not in (0, 1):
                return [], 0, f"error:exit_{rc}"
            return [], 0, "ran"

        try:
            payload = json.loads(raw_sarif)
        except json.JSONDecodeError:
            return [], 0, "error:invalid_sarif"

        findings, filtered, _ = ingest_sarif_payload(
            payload,
            slice_data,
            scanner_override=scanner_name,
            repo_override=repo_name,
            include_unchanged=False,
        )
        return findings, filtered, "ran"
