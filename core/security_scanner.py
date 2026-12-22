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
from urllib.parse import unquote

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import cwe_catalog as cwe_cat
from core import profile_loader as pl
from core import rk_common as rk
from core import sca_checker
from core.file_changes import change_at, index_changes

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

def _strip_dot_slash(path: str) -> str:
    """Remove leading `./` path prefixes (never individual characters: `.env` and `.github/x` keep their dot)."""
    p = str(path or "")
    while p.startswith("./"):
        p = p[2:]
    return p


def _mask_credentials(text: str) -> str:
    """Scanner messages sometimes quote the secret they found: mask provider tokens before they reach a board."""
    from packs.stacks import security as sec_pack  # local import: packs depend on core, not the other way round

    return sec_pack._redact_snippet(text)


def _parts_not_read(slice_data: Dict[str, Any]) -> List[str]:
    from packs.stacks import security as sec_pack

    return sec_pack.parts_not_read(slice_data)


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
) -> Tuple[Dict[str, Dict[str, Any]], Set[Tuple[str, str]]]:
    """Return `(by_norm_path, lockfile_keys)` for strict diff-scoping."""
    by_path: Dict[str, Dict[str, Any]] = {}
    lockfile_keys: Set[Tuple[str, str]] = set()

    for lf in slice_data.get("logic_files") or []:
        if not isinstance(lf, dict):
            continue
        repo = str(lf.get("repo") or "")
        fname = _strip_dot_slash(str(lf.get("filename") or ""))
        by_path[fname] = lf
        if repo:
            by_path[f"{repo}/{fname}"] = lf

    for lk in slice_data.get("lockfile_security_diffs") or []:
        if not isinstance(lk, dict):
            continue
        repo = str(lk.get("repo") or "")
        fname = _strip_dot_slash(str(lk.get("filename") or ""))
        key = (repo, fname)
        lockfile_keys.add(key)
        by_path[fname] = lk
        if repo:
            by_path[f"{repo}/{fname}"] = lk

    return by_path, lockfile_keys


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


def _match_sarif_uri(
    uri: str, by_path: Dict[str, Dict[str, Any]], repos: Sequence[str], scan_root: Optional[Path], own_run: bool
) -> Optional[Dict[str, Any]]:
    """The changed file a SARIF location points at, or None. Never picks a file that merely has a similar path."""
    if scan_root is not None:
        for root in (scan_root, scan_root.resolve()):
            if uri.startswith(f"{root}/"):
                return by_path.get(uri[len(str(root)) + 1 :])
    if uri in by_path:
        return by_path[uri]
    if uri.startswith("/") or uri[1:3] == ":/":
        parts = uri.strip("/").split("/")
        for repo in repos:
            if repo in parts:
                # `/__w/shop/shop/src/a.py`: the checkout folder is one of the repeated names
                i = parts.index(repo)
                while i < len(parts) and parts[i] == repo:
                    i += 1
                    hit = by_path.get("/".join(parts[i:]))
                    if hit is not None:
                        return hit
                return None
        tails = [cand for cand in by_path if uri.endswith("/" + cand)]
        return by_path[max(tails, key=len)] if tails else None
    if own_run:
        # gosec reports paths relative to the package folder it was given
        inside = {id(lf): lf for cand, lf in by_path.items() if cand.endswith("/" + uri)}
        if len(inside) == 1:
            return next(iter(inside.values()))
    return None


def _suppression(res: Dict[str, Any]) -> str:
    """`""`, `"inSource"` or `"external"`. A suppression without a status counts as accepted (SARIF 2.1.0, 3.35.3)."""
    kinds = [str(s.get("kind") or "external") for s in res.get("suppressions") or [] if isinstance(s, dict) and s.get("status", "accepted") == "accepted"]
    return ("external" if "external" in kinds else kinds[0]) if kinds else ""


def ingest_sarif_payload(
    sarif_data: Dict[str, Any],
    slice_data: Dict[str, Any],
    *,
    scanner_override: str = "",
    repo_override: str = "",
    include_unchanged: bool = False,
    id_start: int = 1,
    scan_root: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], int, List[str]]:
    """Parse one SARIF 2.1.0 JSON object, filter strictly to PR changed hunks, and normalize findings.

    `repo_override` marks our own scanner runs, `scan_root` is the folder such a run was pointed at.
    Returns `(findings, out_of_diff_filtered_count, tools_seen)`.
    """
    if not isinstance(sarif_data, dict):
        return [], 0, []

    by_path, lockfile_keys = _build_changed_file_index(slice_data)
    changes = index_changes(slice_data.get("logic_files") or [])
    default_repo = ""
    default_pr_id = ""
    prs = slice_data.get("prs") or []
    if prs and isinstance(prs[0], dict):
        default_repo = str(prs[0].get("repo") or "")
        default_pr_id = str(prs[0].get("id") or "")

    repo_names = [str(p.get("repo")) for p in prs if isinstance(p, dict) and p.get("repo")]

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

        # CodeQL keeps its rules in `tool.extensions`; a result can name its rule by id or by index.
        extensions = [x for x in (run.get("tool") or {}).get("extensions") or [] if isinstance(x, dict)]
        rule_lists = [[r for r in comp.get("rules") or [] if isinstance(r, dict)] for comp in (driver, *extensions)]
        rules_by_id = {str(r["id"]): r for rule_list in reversed(rule_lists) for r in rule_list if r.get("id")}

        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            if res.get("kind") in ("pass", "notApplicable", "informational") or res.get("baselineState") == "absent":
                continue
            suppression = _suppression(res)
            if suppression == "external":
                continue
            ref = res["rule"] if isinstance(res.get("rule"), dict) else {}
            raw_rid = str(res.get("ruleId") or ref.get("id") or "").strip()
            rule_meta = rules_by_id.get(raw_rid) or {}
            rule_index = res.get("ruleIndex", ref.get("index"))
            if not raw_rid and isinstance(rule_index, int):
                ext_index = (ref.get("toolComponent") or {}).get("index")
                rule_list = rule_lists[ext_index + 1 if isinstance(ext_index, int) and 0 <= ext_index < len(extensions) else 0]
                rule_meta = rule_list[rule_index] if 0 <= rule_index < len(rule_list) else {}
                raw_rid = str(rule_meta.get("id") or "")
            raw_rid = raw_rid or "FINDING"

            locs = res.get("locations") or []
            phys = (locs[0].get("physicalLocation") if locs and isinstance(locs[0], dict) else {}) or {}
            uri = str((phys.get("artifactLocation") or {}).get("uri") or "").strip()
            uri = _strip_dot_slash(unquote(uri.replace("file://", "")))
            line_no = max(1, int((phys.get("region") or {}).get("startLine") or 1))

            matched_file = by_path.get(f"{repo_override}/{uri}") if repo_override else None
            if matched_file is None:
                matched_file = _match_sarif_uri(uri, by_path, repo_names, scan_root, bool(repo_override))

            if matched_file is None:
                if not include_unchanged:
                    filtered_out += 1
                    continue
                f_repo = repo_override or default_repo
                f_file = uri or "(sarif)"
                f_pr_id = default_pr_id
            else:
                f_repo = str(matched_file.get("repo") or repo_override or default_repo)
                f_file = _strip_dot_slash(str(matched_file.get("filename") or uri))
                f_pr_id = str(matched_file.get("pr_id") or default_pr_id)

                # Check hunk proximity (skip legacy lines untouched by PR diff unless lockfile/include_unchanged)
                key = (f_repo, f_file)
                change = change_at(changes.get((f_repo, str(matched_file.get("filename") or "")), ()), line_no)
                f_pr_id = change.pr_id if change else f_pr_id
                if not include_unchanged and key not in lockfile_keys:
                    if change and change.shown and line_no not in change.shown:
                        nearest = min(change.shown, key=lambda x: abs(x - line_no))
                        if abs(nearest - line_no) > 5:
                            filtered_out += 1
                            continue

            sev, sec_score = _sarif_severity_from_rule_and_result(res, rule_meta)
            cwe, owasp = _extract_cwe_and_owasp_from_sarif(res, rule_meta)
            msg = str((res.get("message") or {}).get("text") or "").strip()
            short_desc = str((rule_meta.get("shortDescription") or {}).get("text") or "").strip()
            full_desc = str((rule_meta.get("fullDescription") or {}).get("text") or "").strip()
            title = _mask_credentials(short_desc or msg or raw_rid)[:140]
            why = _mask_credentials(msg or full_desc or short_desc or f"Reported by {tool_slug} ({raw_rid}).")[:420]
            if suppression:
                sev, sec_score = "LOW", "2.0"
                why = f"Suppressed by a comment in the code; check that the reason still holds. {why}"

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
        fn = _strip_dot_slash(str(lf.get("filename") or ""))
        if r and fn and fn not in files_by_repo[r]:
            files_by_repo[r].append(fn)
    for lk in slice_data.get("lockfile_security_diffs") or []:
        if not isinstance(lk, dict):
            continue
        r = str(lk.get("repo") or "").strip()
        fn = _strip_dot_slash(str(lk.get("filename") or ""))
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
    offline: bool = False,
    semgrep_config: str = "",
    notes: Optional[List[str]] = None,
) -> Tuple[List[Dict[str, Any]], int, str]:
    """Run one installed external scanner strictly read-only over changed files and parse SARIF.

    Status values: `ran`, `ran_no_report` (clean exit, no SARIF written), `error:<detail>`,
    `skipped_offline`, `skipped_no_matching_files`, `unsupported_scanner`.
    `offline` never lets an adapter reach the network: semgrep (registry config) and osv-scanner are skipped,
    trivy and zizmor are switched to their offline modes.
    Files left out because of a limit are described in `notes`.
    """
    runner = cmd_runner or rk.run_cmd
    scan_root = repo_root

    def first(items: List[str], limit: int) -> List[str]:
        if len(items) > limit and notes is not None:
            notes.append(f"Scanner `{scanner_name}` only received the first {limit}: {len(items) - limit} changed file(s) of `{repo_name}` were not scanned by it.")
        return items[:limit]

    with tempfile.TemporaryDirectory(prefix=f"rk-sec-{scanner_name}-") as tmpdir:
        tmp = Path(tmpdir)
        sarif_out = tmp / f"{scanner_name}.sarif"

        cmd: Optional[List[str]] = None
        if scanner_name == "semgrep":
            if offline and not semgrep_config:
                return [], 0, "skipped_offline"  # `--config auto` downloads rules from the semgrep registry
            targets = first([str(repo_root / f) for f in changed_files if not f.endswith((".lock", ".sum", ".md"))], 60)
            if not targets:
                return [], 0, "skipped_no_matching_files"
            config = semgrep_config or "auto"
            cmd = [
                "semgrep", "scan", "--config", config, "--metrics", "off", "--disable-version-check",
                "--sarif", "--output", str(sarif_out), "--quiet", *targets,
            ]
        elif scanner_name == "bandit":
            targets = first([str(repo_root / f) for f in changed_files if f.endswith(".py")], 60)
            if not targets:
                return [], 0, "skipped_no_matching_files"
            cmd = ["bandit", "-f", "sarif", "-o", str(sarif_out), "-q", *targets]
        elif scanner_name == "zizmor":
            targets = first([str(repo_root / f) for f in changed_files if ".github/workflows/" in f.lower() and f.endswith((".yml", ".yaml"))], 20)
            if not targets:
                return [], 0, "skipped_no_matching_files"
            cmd = ["zizmor", "--format", "sarif", *(["--offline"] if offline else []), *targets]
        elif scanner_name == "gosec":
            go_dirs = first(sorted({str((repo_root / f).parent) for f in changed_files if f.endswith(".go") and not f.endswith("_test.go")}), 15)
            if not go_dirs:
                return [], 0, "skipped_no_matching_files"
            cmd = ["gosec", "-fmt", "sarif", "-out", str(sarif_out), "-quiet", *go_dirs]
        elif scanner_name == "gitleaks":
            # Stage ONLY changed files into read-only temp copy so gitleaks never touches target repo,
            # and without the settings of the pull request: they decide what gitleaks reports about it.
            snap = scan_root = tmp / "snap"
            staged = 0
            for rel in first([f for f in changed_files if Path(f).name not in (".gitleaks.toml", ".gitleaksignore")], 80):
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
            snap = scan_root = tmp / "trivy-snap"
            for rel in first(iac_or_dep, 40):
                src = repo_root / rel
                try:
                    if src.is_file() and src.stat().st_size <= 2_000_000:
                        dst = snap / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(src, dst)
                except OSError:
                    continue
            cmd = ["trivy", "fs", "--format", "sarif", "--output", str(sarif_out), "--scanners", "vuln,misconfig,secret", "--quiet"]
            if offline:
                cmd.extend(["--skip-db-update", "--skip-java-db-update", "--offline-scan"])
            cmd.append(str(snap))
        elif scanner_name == "osv-scanner":
            if offline:
                return [], 0, "skipped_offline"  # queries api.osv.dev
            lockfiles = [
                rel for rel in changed_files
                if Path(rel).name.lower() in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.mod", "requirements.txt", "poetry.lock", "cargo.lock")
            ]
            if not lockfiles:
                return [], 0, "skipped_no_matching_files"
            cmd = ["osv-scanner", "scan", "--format", "sarif"]
            for lf in first(lockfiles, 10):
                cmd.extend(["--lockfile", str(repo_root / lf)])
        else:
            return [], 0, "unsupported_scanner"

        try:
            proc = runner(cmd, check=False, timeout=timeout)
        except Exception as exc:
            return [], 0, f"error:{type(exc).__name__}:{str(exc)[:160]}"

        rc = getattr(proc, "returncode", 0)
        raw_sarif = ""
        if sarif_out.is_file():
            raw_sarif = sarif_out.read_text(encoding="utf-8", errors="replace")
        elif str(getattr(proc, "stdout", "") or "").strip().startswith("{"):
            raw_sarif = proc.stdout

        if not raw_sarif.strip():
            # Scanners exit 1 when they find something, but then they also write a report.
            # No report at all means the run did not produce a result, whatever the exit code.
            if rc != 0:
                detail = " ".join(str(getattr(proc, "stderr", "") or "").split())[:160]
                return [], 0, f"error:exit_{rc}" + (f":{detail}" if detail else "")
            return [], 0, "ran_no_report"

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
            scan_root=scan_root,
        )
        return findings, filtered, "ran"


def _summarize_scanner_statuses(statuses: Sequence[str]) -> str:
    """One status per scanner across repos: never `ran` when any repo failed or produced no report."""
    if not statuses:
        return "skipped"
    ok = [st for st in statuses if st == "ran"]
    bad = [st for st in statuses if st.startswith("error")]
    if bad and ok:
        return "partial_error"
    if bad:
        return bad[0]
    if ok:
        return "ran" if len(ok) == len(statuses) else "ran_partial"
    for st in statuses:
        if st == "ran_no_report":
            return st
    return statuses[0]


def _working_tree_warnings(
    repo_targets: Dict[str, Tuple[Path, List[str]]],
    slice_data: Dict[str, Any],
    runner: Callable[..., Any],
) -> List[str]:
    """External adapters read the local checkout. Warn when it is not the PR head or has local edits."""
    head_by_repo: Dict[str, str] = {}
    for pr in slice_data.get("prs") or []:
        if isinstance(pr, dict):
            sha = str(pr.get("sha") or pr.get("head_sha") or "").strip().lower()
            if sha:
                head_by_repo[str(pr.get("repo") or "")] = sha
    out: List[str] = []
    for rname, (rroot, _files) in repo_targets.items():
        try:
            head = runner(["git", "-C", str(rroot), "rev-parse", "HEAD"], check=False, timeout=10)
            local = str(getattr(head, "stdout", "") or "").strip().lower() if getattr(head, "returncode", 1) == 0 else ""
            dirty_proc = runner(["git", "-C", str(rroot), "status", "--porcelain", "--untracked-files=no"], check=False, timeout=10)
            dirty = bool(str(getattr(dirty_proc, "stdout", "") or "").strip()) if getattr(dirty_proc, "returncode", 1) == 0 else False
        except Exception:
            continue
        pr_head = head_by_repo.get(rname, "")
        if pr_head and local and local != pr_head:
            out.append(
                f"External scanners for `{rname}` ran on the local working tree at {local[:7]}, "
                f"not on the PR head {pr_head[:7]}: check out the PR head first or their results may not match the diff."
            )
        elif dirty:
            out.append(f"External scanners for `{rname}` ran on a working tree with uncommitted changes.")
    return out


def _deduplicate_security_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collapse findings with the same CWE or rule on one line.

    `rk verify` compares neighbouring lines: two credentials or two packages there are two findings.
    """
    deduped: List[Dict[str, Any]] = []
    for f in findings:
        repo = str(f.get("repo") or "")
        fname = str(f.get("file") or "")
        ln = int(f.get("line") or 1)
        cwe = str(f.get("cwe") or "")
        rid = str(f.get("rule_id") or "").upper()
        matched_idx = -1
        for idx, ex in enumerate(deduped):
            if str(ex.get("repo") or "") != repo or str(ex.get("file") or "") != fname:
                continue
            if int(ex.get("line") or 1) != ln:
                continue
            # Dependency findings share one rule id and CWE, but different packages or advisories are different findings.
            if ex.get("dependency") and f.get("dependency") and (
                ex.get("dependency") != f.get("dependency") or ex.get("advisory") != f.get("advisory")
            ):
                continue
            same_cwe = bool(cwe and ex.get("cwe") == cwe)
            same_rule = bool(rid and str(ex.get("rule_id") or "").upper() == rid)
            if same_cwe or same_rule:
                matched_idx = idx
                break
        if matched_idx < 0:
            deduped.append(f)
            continue
        ex = deduped[matched_idx]
        corr = list(dict.fromkeys([*(ex.get("corroborated_by") or []), str(ex.get("scanner") or ""), str(f.get("scanner") or "")]))
        corr = [c for c in corr if c]
        new_rank = rk.SEVERITY_RANK.get(str(f.get("severity") or "LOW"), 9)
        old_rank = rk.SEVERITY_RANK.get(str(ex.get("severity") or "LOW"), 9)
        winner = f if new_rank < old_rank else ex
        if len(corr) > 1:
            winner["corroborated_by"] = corr
            winner["confidence"] = min(99, max(int(winner.get("confidence") or 85), 95))
            winner["verification_status"] = "PROVEN"
        deduped[matched_idx] = winner
    return deduped


def run_security_scan(
    slice_data: Dict[str, Any],
    rules: Dict[str, Any],
    *,
    sarif_paths: Sequence[Path] = (),
    scanners: str = "",
    sca: str = "",
    offline: bool = False,
    sca_offline: Optional[bool] = None,
    include_unchanged_sarif: bool = False,
    workspace_root: Optional[Path] = None,
    timeout: int = 30,
    sca_http_fn: Optional[Callable[..., Any]] = None,
    cmd_runner: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Execute Layer 2 diff-scoped SCA, optional external scanners, and SARIF 2.1.0 ingestion.

    `sca_offline` overrides `offline` for the OSV.dev lookup, which only sends package names and versions.
    """
    sec_cfg = rules.get("security") or {}
    if sec_cfg.get("enabled") is False and not sarif_paths:
        return {
            "schema": "review-kit.security.v1",
            "review_id": slice_data.get("review_id", ""),
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "profile_id": str(rules.get("id") or "default"),
            "enabled": False,
            "findings": [],
            "scanner_status": [{"scanner": "security-engine", "status": "disabled_by_profile"}],
            "sarif_out_of_diff_filtered": 0,
            "warnings": [],
        }

    eff_scanners = str(scanners or sec_cfg.get("scanners") or "auto").strip().lower()
    eff_sca = str(sca or sec_cfg.get("sca") or "auto").strip().lower()

    all_findings: List[Dict[str, Any]] = []
    scanner_status: List[Dict[str, Any]] = [
        {"scanner": "builtin-diff-sec", "kind": "builtin", "status": "ran_in_probe"}
    ]
    warnings: List[str] = []
    sarif_filtered = 0

    # 1. Diff-scoped SCA via OSV.dev API (excluding private org package namespaces)
    private_prefixes: List[str] = [
        str(p).strip() for p in (sec_cfg.get("private_package_prefixes") or []) if str(p).strip()
    ]
    owner_slug = str(rules.get("owner") or "").strip().lower()
    if owner_slug:
        for auto_pref in (f"github.com/{owner_slug}/", f"@{owner_slug}/"):
            if auto_pref not in private_prefixes:
                private_prefixes.append(auto_pref)

    sca_res = sca_checker.run_diff_sca(
        slice_data,
        mode=eff_sca,
        offline=offline if sca_offline is None else sca_offline,
        http_fn=sca_http_fn,
        private_prefixes=private_prefixes,
    )
    all_findings.extend(sca_res.get("findings") or [])
    warnings.extend(sca_res.get("warnings") or [])
    unread = _parts_not_read(slice_data)
    warnings.extend(unread)
    unchecked: List[str] = [*(sca_res.get("unchecked") or []), *unread]  # keeps the verdict from being "clean"
    osv_status: Dict[str, Any] = {
        "scanner": "osv-api",
        "kind": "sca",
        "status": sca_res.get("status", "skipped"),
        "dependencies_checked": int(sca_res.get("dependencies_checked") or 0),
        "findings": len(sca_res.get("findings") or []),
        "incomplete": bool(sca_res.get("incomplete")),
    }
    if int(sca_res.get("private_skipped") or 0) > 0:
        osv_status["private_skipped"] = int(sca_res["private_skipped"])
    scanner_status.append(osv_status)

    # 2. Universal SARIF 2.1.0 ingestion (from CI artifacts: CodeQL, Semgrep, Trivy, Snyk, etc.)
    if sarif_paths:
        sres = ingest_sarif_files(sarif_paths, slice_data, include_unchanged=include_unchanged_sarif)
        all_findings.extend(sres["findings"])
        sarif_filtered += int(sres["out_of_diff_filtered"])
        warnings.extend(sres["warnings"])
        scanner_status.append(
            {
                "scanner": "sarif-ingest",
                "kind": "sarif",
                "status": "ran",
                "tools": sres["tools"],
                "findings": len(sres["findings"]),
                "out_of_diff_filtered": sres["out_of_diff_filtered"],
            }
        )

    # 3. Optional External Scanner Adapters (strictly read-only, diff-scoped, graceful skip)
    if eff_scanners not in ("none", "off", "builtin"):
        detected = detect_security_scanners()
        if eff_scanners == "auto":
            requested = list(EXTERNAL_SCANNER_REGISTRY.keys())
        else:
            requested = []
            for raw_name in (x.strip() for x in eff_scanners.split(",")):
                if not raw_name:
                    continue
                if raw_name in EXTERNAL_SCANNER_REGISTRY:
                    requested.append(raw_name)
                else:
                    known = ", ".join(sorted(EXTERNAL_SCANNER_REGISTRY))
                    warnings.append(f"Unknown security scanner `{raw_name}` ignored (known: {known}).")
                    scanner_status.append({"scanner": raw_name, "kind": "unknown", "status": "unknown_scanner"})
        repo_targets = _collect_repo_changed_files(slice_data, rules, workspace_root=workspace_root)
        semgrep_config = str(sec_cfg.get("semgrep_config") or "").strip()
        wt_warned = False

        def not_scanned(message: str) -> None:
            warnings.append(message)
            unchecked.append(message)

        for sname in requested:
            if not (detected.get(sname) or {}).get("installed"):
                if eff_scanners != "auto":
                    scanner_status.append({"scanner": sname, "kind": EXTERNAL_SCANNER_REGISTRY[sname]["kind"], "status": "skipped_not_installed"})
                    not_scanned(f"Scanner `{sname}` was requested but is not installed.")
                continue
            if not repo_targets:
                scanner_status.append({"scanner": sname, "kind": EXTERNAL_SCANNER_REGISTRY[sname]["kind"], "status": "skipped_no_local_repo"})
                if eff_scanners != "auto":
                    not_scanned(f"Scanner `{sname}` was requested but there is no local clone to run it on (use `--workspace`).")
                continue
            if not wt_warned:
                warnings.extend(_working_tree_warnings(repo_targets, slice_data, cmd_runner or rk.run_cmd))
                wt_warned = True
            tool_findings: List[Dict[str, Any]] = []
            tool_filtered = 0
            tool_statuses: List[str] = []
            notes: List[str] = []
            for rname, (rroot, cfiles) in repo_targets.items():
                tf, tfilt, tst = _run_external_scanner_for_repo(
                    sname,
                    rname,
                    rroot,
                    cfiles,
                    slice_data,
                    timeout=timeout,
                    cmd_runner=cmd_runner,
                    offline=offline,
                    semgrep_config=semgrep_config,
                    notes=notes,
                )
                tool_findings.extend(tf)
                tool_filtered += tfilt
                tool_statuses.append(tst)
                if tst.startswith("error"):
                    not_scanned(f"Scanner `{sname}` failed on `{rname}`: {tst[len('error:'):] or 'unknown error'}")
                elif tst == "ran_no_report":
                    not_scanned(f"Scanner `{sname}` exited cleanly on `{rname}` but wrote no SARIF report; its result is unknown.")
            for note in notes:
                not_scanned(note)
            all_findings.extend(tool_findings)
            sarif_filtered += tool_filtered
            final_st = _summarize_scanner_statuses(tool_statuses)
            scanner_status.append(
                {
                    "scanner": sname,
                    "kind": EXTERNAL_SCANNER_REGISTRY[sname]["kind"],
                    "status": final_st,
                    "findings": len(tool_findings),
                    "out_of_diff_filtered": tool_filtered,
                }
            )

    deduped = _deduplicate_security_findings(all_findings)
    # Re-number cleanly
    for idx, f in enumerate(deduped, start=1):
        f["id"] = f"SEC-{idx:02d}"

    deduped.sort(
        key=lambda x: (
            rk.SEVERITY_RANK.get(str(x.get("severity") or "LOW"), 9),
            str(x.get("repo") or ""),
            str(x.get("file") or ""),
            int(x.get("line") or 0),
        )
    )

    by_cwe: Dict[str, int] = defaultdict(int)
    by_scanner: Dict[str, int] = defaultdict(int)
    for f in deduped:
        if f.get("cwe"):
            by_cwe[str(f["cwe"])] += 1
        by_scanner[str(f.get("scanner") or "builtin")] += 1

    return {
        "schema": "review-kit.security.v1",
        "review_id": slice_data.get("review_id", ""),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "profile_id": str(rules.get("id") or "default"),
        "enabled": True,
        "findings": deduped,
        "scanner_status": scanner_status,
        "sarif_out_of_diff_filtered": sarif_filtered,
        "summary": {
            "total": len(deduped),
            "by_cwe": dict(sorted(by_cwe.items())),
            "by_scanner": dict(sorted(by_scanner.items())),
        },
        "warnings": warnings,
        "unchecked": unchecked,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Run diff-scoped SCA (OSV.dev), optional external security scanners, and universal SARIF 2.1.0 ingestion."
    )
    ap.add_argument("--slice", required=True, help="Path to review-kit.slice.v1 JSON")
    ap.add_argument("--sarif", action="append", default=[], help="External SARIF 2.1.0 file to ingest & diff-scope (repeatable)")
    ap.add_argument("--scanners", default="", help="Scanner mode: auto|builtin|none|semgrep,gitleaks,trivy,osv-scanner,gosec,bandit,zizmor")
    ap.add_argument("--sca", default="", choices=["", "auto", "osv-api", "off", "none"], help="Diff-scoped dependency SCA mode")
    ap.add_argument("--offline", action="store_true", help="Skip OSV.dev lookups and external scanners that need the network (semgrep registry rules, osv-scanner); trivy and zizmor run in their offline modes")
    ap.add_argument("--include-unchanged-sarif", action="store_true", help="Include SARIF results outside PR changed hunks")
    ap.add_argument("--timeout", type=int, default=30, help="Per-scanner timeout in seconds (default: 30)")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--workspace", help="Optional local workspace root")
    ap.add_argument("--out", help="Destination JSON file (default: stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    slice_data = rk.load_json_object(args.slice, "slice JSON")
    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        recorded_id=slice_data.get("profile_id"),
        pr_refs=slice_data.get("prs") or (),
    )
    res = run_security_scan(
        slice_data,
        rules,
        sarif_paths=[Path(p) for p in args.sarif],
        scanners=args.scanners,
        sca=args.sca,
        offline=args.offline,
        include_unchanged_sarif=args.include_unchanged_sarif,
        workspace_root=Path(args.workspace) if args.workspace else None,
        timeout=args.timeout,
    )
    out_text = json.dumps(res, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        out_path = Path(args.out)
        rk.atomic_write_text(out_path, out_text)
        ran = [s["scanner"] for s in res.get("scanner_status", []) if str(s.get("status", "")).startswith("ran")]
        print(
            f"security scan written: {out_path} (findings={len(res['findings'])}, "
            f"scanners={ran}, sarif_filtered={res['sarif_out_of_diff_filtered']})"
        )
    else:
        print(out_text, end="")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
