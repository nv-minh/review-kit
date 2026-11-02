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


def run_cmd(
    argv: Sequence[str],
    *,
    input_text: Optional[str] = None,
    timeout: int = 120,
    check: bool = True,
) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(
            list(argv),
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ReviewKitError(f"required binary not found: {argv[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ReviewKitError(
            f"command timed out after {timeout}s: {' '.join(argv[:4])}"
        ) from exc

    if check and proc.returncode != 0:
        stderr = (proc.stderr or proc.stdout or "").strip()
        raise ReviewKitError(
            f"command failed (exit {proc.returncode}): {' '.join(argv[:5])}\n{stderr[:600]}"
        )
    return proc


def decode_gh_axi_b64_lines(stdout: str) -> List[Any]:
    """Decode one or more base64-encoded JSON payloads printed by `gh-axi api` or `gh api`."""
    results: List[Any] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("api_response:") or line.startswith("truncated:"):
            continue
        if line.startswith("body:"):
            line = line[len("body:") :].strip()
        if len(line) >= 2 and line[0] == '"' and line[-1] == '"':
            try:
                line = json.loads(line)
            except json.JSONDecodeError:
                line = line[1:-1]
        if not line:
            continue
        try:
            decoded = base64.b64decode(line).decode("utf-8")
            results.append(json.loads(decoded))
        except Exception as exc:
            raise ReviewKitError(
                f"failed to decode gh base64 JSON payload: {line[:120]!r}"
            ) from exc
    return results


def resolve_binary(name: str, extra_paths: Sequence[Path] = ()) -> Optional[str]:
    """Locate a CLI/AXI binary on PATH or standard user launcher paths."""
    found = shutil.which(name)
    if found:
        return found
    home = Path.home()
    candidates = [
        home / ".local" / "bin" / name,
        home / ".volta" / "bin" / name,
        Path("/opt/homebrew/bin") / name,
        *extra_paths,
    ]
    for p in candidates:
        if p.is_file() and os.access(str(p), os.X_OK):
            return str(p)
    return None


def detect_transports(
    profile: Optional[Dict[str, Any]] = None,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Dict[str, Any]]:
    """Inspect active MCP / AXI / CLI transports available in the current environment."""
    gh_axi = resolve_binary("gh-axi")
    gh_cli = resolve_binary("gh")
    twg_bin = resolve_binary("twg")
    acli_bin = resolve_binary("acli")
    lavish_bin = resolve_binary("lavish-axi")
    chrome_bin = resolve_binary("chrome-devtools-axi")
    cbm_bin = resolve_binary("codebase-memory-mcp")
    home = Path.home()
    figma_mcp_dir = home / ".gemini" / "antigravity" / "mcp" / "figma_figma"
    figma_plugin_dir = home / ".gemini" / "config" / "plugins" / "figma"

    # Scan cwd or configured profile repos for a repo-level `.mcp.json` declaring figma
    repo_has_figma_mcp = False
    mcp_candidates: List[Path] = [Path.cwd() / ".mcp.json"]
    if profile:
        ws = pl.get_workspace_root(profile, override=workspace_root)
        if ws is not None:
            mcp_candidates.append(ws / ".mcp.json")
        for r in profile.get("repos") or []:
            if isinstance(r, dict) and r.get("name"):
                rp = pl.resolve_repo_local_path(profile, str(r["name"]), workspace_root=workspace_root)
                if rp is not None:
                    mcp_candidates.append(rp / ".mcp.json")
    for cand in mcp_candidates:
        if cand.is_file():
            try:
                if "figma" in cand.read_text(encoding="utf-8", errors="replace").lower():
                    repo_has_figma_mcp = True
                    break
            except Exception:
                continue

    has_antigravity_figma_mcp = figma_mcp_dir.is_dir() or figma_plugin_dir.is_dir()
    has_figma_token = bool(os.environ.get("FIGMA_ACCESS_TOKEN") or os.environ.get("FIGMA_TOKEN"))
    if has_antigravity_figma_mcp:
        figma_active, figma_kind = "figma_figma", "mcp"
    elif repo_has_figma_mcp:
        figma_active, figma_kind = "mcp__figma", "mcp"
    elif has_figma_token:
        figma_active, figma_kind = "figma-rest-api", "cli"
    else:
        figma_active, figma_kind = "local-file", "file"

    return {
        "github": {
            "active": "gh-axi" if gh_axi else ("gh" if gh_cli else "none"),
            "kind": "axi" if gh_axi else ("cli" if gh_cli else "none"),
            "axi": gh_axi,
            "cli": gh_cli,
        },
        "atlassian": {
            "active": "twg" if twg_bin else ("acli" if acli_bin else "mcp-or-file"),
            "kind": "cli" if (twg_bin or acli_bin) else "mcp",
            "twg": twg_bin,
            "acli": acli_bin,
            "mcp_hint": "mcp__atlassian__getConfluencePage / mcp__atlassian__getJiraIssue",
        },
        "figma": {
            "active": figma_active,
            "kind": figma_kind,
            "antigravity_mcp": has_antigravity_figma_mcp,
            "repo_mcp_declared": repo_has_figma_mcp,
            "api_token_present": has_figma_token,
            "mcp_hint": "figma_figma (get_design_context / get_metadata / get_comments / get_screenshot) or mcp__figma__*",
        },
        "board": {
            "active": "lavish-axi" if lavish_bin else "html-file",
            "kind": "axi" if lavish_bin else "file",
            "axi": lavish_bin,
        },
        "browser": {
            "active": "chrome-devtools-axi" if chrome_bin else "none",
            "kind": "axi" if chrome_bin else "none",
            "axi": chrome_bin,
        },
        "code_graph": {
            "active": "codebase-memory-mcp" if cbm_bin else "git-grep",
            "kind": "mcp" if cbm_bin else "cli",
            "mcp_binary": cbm_bin,
        },
    }


def gh_current_user(*, force_refresh: bool = False) -> str:
    """Return the authenticated GitHub login via gh-axi/gh (cached; returns '' on offline/error)."""
    global _CACHED_GH_USER
    if _CACHED_GH_USER is not None and not force_refresh:
        return _CACHED_GH_USER
    try:
        res = gh_api_json("/user", "{login}", timeout=15)
        login = str((res or {}).get("login") or "").strip() if isinstance(res, dict) else ""
    except ReviewKitError:
        login = ""
    _CACHED_GH_USER = login
    return login


def _select_github_transport() -> Tuple[str, str]:
    pref = os.environ.get("REVIEW_KIT_GH_TRANSPORT", "auto").strip().lower()
    gh_axi = resolve_binary("gh-axi")
    gh_cli = resolve_binary("gh")
    if pref == "cli" and gh_cli:
        return "cli", gh_cli
    if pref == "axi" and gh_axi:
        return "axi", gh_axi
    if gh_axi:
        return "axi", gh_axi
    if gh_cli:
        return "cli", gh_cli
    raise ReviewKitError("neither `gh-axi` (AXI) nor `gh` (CLI) found on PATH")


def gh_api_json(
    endpoint: str,
    jq_expr: str = ".",
    *,
    method: str = "GET",
    paginate: bool = False,
    input_obj: Optional[Dict[str, Any]] = None,
    timeout: int = 120,
) -> Any:
    """Call GitHub API via `gh-axi` (AXI preferred) with lossless fallback to `gh` (CLI)."""
    kind, gh_bin = _select_github_transport()
    wrapped_jq = f"({jq_expr}) | tojson | @base64"
    stdin_text: Optional[str] = None
    if input_obj is not None:
        stdin_text = json.dumps(input_obj)

    if kind == "axi":
        argv: List[str] = [gh_bin, "api"]
        if method.upper() != "GET":
            argv.append(method.upper())
        argv.extend([endpoint, "--full", "--jq", wrapped_jq])
        if paginate:
            argv.append("--paginate")
        if input_obj is not None:
            argv.extend(["--input", "-"])
    else:
        argv = [gh_bin, "api", "-X", method.upper(), endpoint, "--jq", wrapped_jq]
        if paginate:
            argv.append("--paginate")
        if input_obj is not None:
            argv.extend(["--input", "-"])

    proc = run_cmd(argv, input_text=stdin_text, timeout=timeout, check=True)
    items = decode_gh_axi_b64_lines(proc.stdout)
    if not items:
        return [] if paginate else None
    if paginate:
        merged: List[Any] = []
        for page in items:
            if isinstance(page, list):
                merged.extend(page)
            else:
                merged.append(page)
        return merged
    return items[0]


def gh_pr_diff_full(owner: str, repo: str, number: int, timeout: int = 120) -> str:
    """Fetch complete unified PR diff text via `gh-axi` (AXI) or `gh` (CLI fallback)."""
    kind, gh_bin = _select_github_transport()
    if kind == "axi":
        proc = run_cmd(
            [gh_bin, "pr", "diff", str(number), "-R", f"{owner}/{repo}", "--full"],
            timeout=timeout,
            check=True,
        )
        for raw_line in proc.stdout.splitlines():
            stripped = raw_line.strip()
            if stripped.startswith("diff:"):
                val = stripped[len("diff:") :].strip()
                if val.startswith('"'):
                    return json.loads(val)
                return val
        return proc.stdout
    proc = run_cmd(
        [gh_bin, "pr", "diff", str(number), "-R", f"{owner}/{repo}"],
        timeout=timeout,
        check=True,
    )
    return proc.stdout


def twg_run_json(
    args: Sequence[str],
    *,
    timeout: int = 90,
) -> Tuple[Optional[Any], Optional[str]]:
    """Run Atlassian Teamwork Graph CLI (`twg`) in agent JSON mode and return (data, error)."""
    twg_bin = resolve_binary("twg")
    if not twg_bin:
        return None, "twg CLI not installed"
    env = dict(os.environ)
    env["TWG_AGENT_DEFAULTS"] = "1"
    try:
        proc = subprocess.run(
            [twg_bin, *args],
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=env,
        )
    except Exception as exc:
        return None, f"twg execution failed: {exc}"
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout or "").strip()[:300]
        return None, f"twg exited {proc.returncode}: {msg}"

    out = proc.stdout.strip()
    if not out:
        return None, "twg returned empty output"
    if out.startswith("{") or out.startswith("["):
        try:
            return json.loads(out), None
        except json.JSONDecodeError as exc:
            return None, f"invalid twg JSON: {exc}"
    m = re.search(r'^\s*stdout:\s*"([^"]+)"', out, re.MULTILINE)
    if m:
        p = Path(m.group(1))
        if p.is_file():
            try:
                return json.loads(p.read_text(encoding="utf-8")), None
            except Exception as exc:
                return None, f"failed reading twg stdout file {p}: {exc}"
    return None, f"could not locate JSON payload in twg output: {out[:160]}"
