#!/usr/bin/env python3
"""Shared project-agnostic utilities, GitHub (gh-axi / gh) client, git wrapper,
profile helpers, and schema validators for Review Kit v3.

Python 3.9+ standard library only. Never invokes plain `cd` into a git repo
(always uses `git -C <abs-path>`).
"""

from __future__ import annotations

import base64
import functools
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qs, unquote

try:
    import fcntl  # type: ignore
except ImportError:
    fcntl = None  # Windows fallback

from core import profile_loader as pl

KIT_ROOT = pl.KIT_ROOT
DEFAULT_RULES_PATH = pl.BUILTIN_PROFILES_DIR / "default" / "profile.json"

SEVERITY_ORDER = ["BLOCKER", "CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
EVIDENCE_TIERS = ["T1", "T2", "T3", "T4", "T5"]
EVIDENCE_RANK = {name: idx for idx, name in enumerate(EVIDENCE_TIERS)}
FINDING_CATEGORIES = ["BIZ", "QUALITY", "IMPACT", "SECURITY", "CORRECTNESS", "TEST"]
VERIFICATION_STATUSES = [
    "PROVEN",
    "LIKELY",
    "NEEDS_HUMAN_CHECK",
    "UNVERIFIED",
    "DROPPED",
]
SPEC_STATUSES = [
    "MATCH",
    "DRIFT",
    "MISSING",
    "PARTIAL",
    "SCOPE_CREEP",
    "UNTESTED",
    "UNVERIFIABLE",
]
REVIEW_TIERS = ["quick", "standard", "deep"]
REVIEW_PERSPECTIVES = ["peer", "self"]
COMMENT_KINDS = ["blocking", "question", "suggestion", "nit"]
VALID_DISPOSITIONS = [
    "comment",
    "question",
    "fix",
    "dismiss",
    "followup",
    "verify",
    "none",
]

# Accepted schema names (neutral v3 canonical + v1/v2 backward-compatible aliases)
SCHEMA_ALIASES = {
    "slice": ("review-kit.slice.v1", "mint-diff-slice.v1"),
    "triage": ("review-kit.triage.v1", "mint-triage-board.v1"),
    "spec": ("review-kit.spec.v1", "mint-spec-contract.v1"),
    "lens": ("review-kit.lens.v1", "mint-lens-output.v1"),
    "judge": ("review-kit.judge.v1", "mint-judge-verdicts.v1"),
    "investigation": ("review-kit.investigation.v1", "mint-context-investigation.v1"),
    "brief": ("review-kit.brief.v1", "mint-ticket-brief.v1"),
    "board": ("review-kit.board.v1", "mint-review-board.v1"),
    "decisions": ("review-kit.decisions.v1", "mint-review-decisions.v1"),
    "llm_pack": ("review-kit.llm-pack.v1", "mint-llm-pack.v1"),
    "security": ("review-kit.security.v1",),
    "metrics": ("review-kit.rule-metrics.v1", "mint-rule-metrics.v1"),
    "audit_event": ("review-kit.audit-event.v1",),
    "audit_report": ("review-kit.audit-report.v1",),
}

PR_URL_RE = re.compile(
    r"https?://github\.com/([^/\s]+)/([^/\s]+)/pull/(\d+)"
)
PR_SHORT_RE = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)#(\d+)$")
JIRA_KEY_RE = re.compile(r"\b([A-Z]{2,10}-\d+)\b")
DEFAULT_SCREEN_ID_RE = re.compile(
    r"\b(SCR[-_]?\d+(?:[-_]?\d+)*|SC[-_]?\d+(?:[-_]?\d+)*|UI[-_]?\d+(?:[-_]?\d+)*|FE\d+(?:-\d+)+(?:_\d+)?)\b",
    re.IGNORECASE,
)
FIGMA_URL_RE = re.compile(
    r"https?://(?:www\.)?figma\.com/(design|file|proto|board|slides|make)/([0-9A-Za-z]{10,128})(?:/branch/([0-9A-Za-z]{10,128}))?(?:/([^?\s#)]+))?(?:\?([^\s#)]+))?",
    re.IGNORECASE,
)

_CACHED_GH_USER: Optional[str] = None


class ReviewKitError(RuntimeError):
    """Actionable fail-closed error raised by Review Kit tools."""


def load_rules(
    path: Optional[Path] = None,
    *,
    profile: Optional[str] = None,
    pr_refs: Sequence[Any] = (),
    cwd: Optional[Path] = None,
) -> Dict[str, Any]:
    """Load the active Review Kit profile (supports `--profile`, `--rules`, env, cwd, PR auto-match, default)."""
    try:
        prof = pl.resolve_profile(
            profile_arg=profile,
            rules_path=path,
            pr_refs=pr_refs,
            cwd=cwd,
        )
    except Exception as exc:
        raise ReviewKitError(str(exc)) from exc
    errs = pl.validate_profile(prof)
    if errs:
        raise ReviewKitError("invalid profile:\n- " + "\n- ".join(errs))
    return prof


def get_state_dir() -> Path:
    return pl.get_state_dir()


def get_profile_state_dir(profile: Dict[str, Any], state_dir: Optional[Path] = None) -> Path:
    return pl.get_profile_state_dir(profile, state_dir=state_dir)


def resolve_workspace_path(
    rel_or_abs: str,
    profile: Optional[Dict[str, Any]] = None,
    workspace_root: Optional[Path] = None,
) -> Path:
    return pl.resolve_workspace_path(rel_or_abs, profile or {}, workspace_root=workspace_root)


def resolve_home_path(
    rel_or_abs: str,
    workspace_root: Optional[Path] = None,
    profile: Optional[Dict[str, Any]] = None,
) -> Path:
    """Resolve a path relative to explicit workspace_root or profile workspace_root."""
    p = Path(str(rel_or_abs)).expanduser()
    if p.is_absolute():
        return p
    if workspace_root is not None:
        return Path(workspace_root).expanduser() / p
    return pl.resolve_workspace_path(rel_or_abs, profile or {})


def resolve_repo_local_path(
    profile: Dict[str, Any],
    repo_name: str,
    workspace_root: Optional[Path] = None,
) -> Optional[Path]:
    return pl.resolve_repo_local_path(profile, repo_name, workspace_root=workspace_root)


def parse_pr_ref(ref: str, default_owner: str = "") -> Tuple[str, str, int]:
    """Parse a GitHub PR URL, `owner/repo#123`, or `repo#123` (when default_owner set)."""
    s = ref.strip()
    m = PR_URL_RE.search(s)
    if m:
        return m.group(1), m.group(2), int(m.group(3))
    m = PR_SHORT_RE.match(s)
    if m:
        return m.group(1), m.group(2), int(m.group(3))
    if "#" in s and "/" not in s:
        repo_part, num_part = s.split("#", 1)
        if repo_part and num_part.isdigit():
            if not default_owner:
                raise ReviewKitError(
                    f"short PR reference {ref!r} requires owner (use owner/repo#123, full URL, or set profile.owner)"
                )
            return default_owner, repo_part, int(num_part)
    raise ReviewKitError(
        f"cannot parse PR reference {ref!r} (expected GitHub URL or owner/repo#123)"
    )


def pr_url(owner: str, repo: str, number: int) -> str:
    return f"https://github.com/{owner}/{repo}/pull/{number}"


NON_TICKET_PREFIXES = {
    "AC", "REQ", "BIZ", "NFR", "FR", "UI", "UTF", "ISO", "SHA", "MD", "HTTP",
    "HTTPS", "TLS", "SSL", "ERR", "RULE", "STOP", "STEP", "STAGE", "TEST",
    "CASE", "RFC", "CVE", "CWE", "PR", "ID", "SQL", "API", "GRPC", "CSS",
    "HTML", "JSON", "YAML", "XML", "GCP", "AWS", "IAM", "K8S", "SKU",
}


def extract_jira_keys(*texts: Optional[str], profile: Optional[Dict[str, Any]] = None) -> List[str]:
    pat = str(((profile or {}).get("signals") or {}).get("ticket_key_pattern") or "")
    rx = _compile_regex(pat) if pat else JIRA_KEY_RE
    seen: List[str] = []
    for text in texts:
        if not text:
            continue
        for match in rx.findall(text):
            val = match if isinstance(match, str) else match[0]
            prefix = val.split("-", 1)[0].upper() if "-" in val else ""
            if prefix in NON_TICKET_PREFIXES:
                continue
            if val and val not in seen:
                seen.append(val)
    return seen


def extract_screen_ids(*texts: Optional[str], profile: Optional[Dict[str, Any]] = None) -> List[str]:
    """Extract screen IDs using profile `signals.screen_id_patterns` (or generic defaults)."""
    patterns = list(((profile or {}).get("signals") or {}).get("screen_id_patterns") or [])
    regexes = [re.compile(p, re.IGNORECASE) for p in patterns] if patterns else [DEFAULT_SCREEN_ID_RE]
    seen: List[str] = []
    for text in texts:
        if not text:
            continue
        for rx in regexes:
            for match in rx.findall(text):
                val = match if isinstance(match, str) else match[0]
                norm = val.upper()
                if norm and norm not in seen:
                    seen.append(norm)
    return seen


def normalize_figma_node_id(raw_node: str) -> str:
    """Normalize a Figma URL `node-id` (e.g. `8710-262476` -> `8710:262476`)."""
    s = unquote(str(raw_node or "")).strip()
    if not s:
        return ""
    return re.sub(r"(\d+)-(\d+)", r"\1:\2", s)


def parse_figma_url(url: str) -> Optional[Dict[str, Any]]:
    """Parse Figma design/file/proto/board/slides/make/branch URLs into structured metadata."""
    clean_url = str(url or "").strip().rstrip(".,;)>]")
    m = FIGMA_URL_RE.search(clean_url)
    if not m:
        return None
    kind = m.group(1).lower()
    root_file_key = m.group(2)
    branch_key = m.group(3) or ""
    raw_name = m.group(4) or ""
    query_str = m.group(5) or ""

    effective_file_key = branch_key or root_file_key
    file_name = unquote(raw_name).replace("-", " ").strip() if raw_name else ""

    qs = parse_qs(query_str)
    raw_node = (qs.get("node-id") or qs.get("node_id") or [""])[0]
    norm_node = normalize_figma_node_id(raw_node)

    if kind in ("design", "file", "proto"):
        supported = (
            ["get_design_context", "get_comments", "get_variable_defs", "get_screenshot"]
            if norm_node
            else ["get_metadata", "get_comments"]
        )
    elif kind == "board":
        supported = ["get_figjam", "get_screenshot", "get_comments"]
    elif kind == "slides":
        supported = ["get_screenshot", "get_comments"]
    elif kind == "make":
        supported = ["get_design_context", "get_comments"]
        if not norm_node:
            norm_node = "0:1"
    else:
        supported = ["get_comments"]

    return {
        "url": clean_url,
        "kind": kind,
        "file_key": effective_file_key,
        "root_file_key": root_file_key,
        "branch_key": branch_key,
        "file_name": file_name,
        "node_id": raw_node,
        "normalized_node_id": norm_node,
        "supported_mcp_tools": supported,
    }
