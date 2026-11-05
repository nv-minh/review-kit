#!/usr/bin/env python3
"""Go deterministic stack pack (impact + quality probes).

Reusable across any Go repository:
  - Quality track:
      * QUAL-GO-FUNLEN (configurable max_func_lines / high_func_lines; string/comment-safe brace counter)
      * QUAL-GO-NESTING (configurable max_nesting)
      * QUAL-GO-ERR-EQ (err == / != instead of errors.Is)
      * QUAL-GO-DOC (exported non-trivial funcs without doc comments, consolidated per repo)
      * QUAL-GO-HTTP-LIT (raw HTTP status / method literals in transport layer)
      * QUAL-GO-SPEC-NAME (RFC/ticket numbers baked into identifier names)
  - Impact track (opt-in via `stacks_config.go.check_err_wrap`):
      * REV-ERR-WRAP (cross-layer `fmt.Errorf(...%w)` wrapping, consolidated per repo)
"""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core import profile_loader as pl
from packs.stacks import ProbeContext

GO_FUNC_DECL_RE = re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")
GO_ERR_EQ_RE = re.compile(r"\berr\s*(?:==|!=)\s*(?!nil\b)([A-Za-z_][A-Za-z0-9_.]*)")
GO_HTTP_LIT_RE = re.compile(
    r"(?:WriteHeader|Status|JSON|String)\s*\(\s*(200|201|204|400|401|403|404|409|422|500|502|503)\b"
    r"|\bMethod\s*==\s*\"(GET|POST|PUT|PATCH|DELETE)\""
)
DEFAULT_SPEC_NAME_PREFIXES = ("rfc", "jira", "ticket", "digital")
GO_CTRL_RE = re.compile(r"^\s*(?:if|for|switch|select)\b")
FMT_ERRORF_RE = re.compile(r"\bfmt\.Errorf\s*\(")
GO_HTTP_CALL_RE = re.compile(r"\b(?:http\.(?:Get|Post|PostForm|Head)|[A-Za-z0-9_]+\.Do)\s*\(")
GO_ROWS_NEXT_RE = re.compile(r"\bfor\s+[A-Za-z0-9_]*rows\.Next\s*\(\s*\)")
GO_CTX_TODO_RE = re.compile(r"\bcontext\.(?:Background|TODO)\s*\(\s*\)")
GO_DEFER_RES_RE = re.compile(r"^\s*defer\s+.*\.(?:Close|Unlock|RUnlock|Stop)\s*\(")


def strip_go_strings_and_comments(line: str) -> str:
    """Remove Go line comments, block comment fragments, and string/rune literals before brace counting."""
    out: List[str] = []
    i = 0
    n = len(line)
    in_quote: Optional[str] = None
    while i < n:
        ch = line[i]
        if in_quote:
            if in_quote != "`" and ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == "/" and i + 1 < n and line[i + 1] == "*":
            end = line.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def measure_go_funcs_in_hunks(ctx: ProbeContext, fentry: Dict[str, Any]) -> List[Tuple[str, int, int, str, Dict[str, Any]]]:
    """Measure non-comment line count and full added body of Go functions cleanly per hunk."""
    results: List[Tuple[str, int, int, str, Dict[str, Any]]] = []
    for hunk in ctx.get_file_hunks(fentry):
        cur_name: Optional[str] = None
        cur_line = 1
        brace_depth = 0
        started_body = False
        non_comment_lines = 0
        body_lines: List[str] = []

        for item in hunk.get("added", []):
            ln = int(item["line"])
            text = str(item["text"])
            stripped = text.strip()
            code_only = strip_go_strings_and_comments(text)
            if cur_name is None:
                m = GO_FUNC_DECL_RE.match(text)
                if m:
                    cur_name = m.group(1)
                    cur_line = ln
                    brace_depth = code_only.count("{") - code_only.count("}")
                    started_body = brace_depth > 0
                    non_comment_lines = 1
                    body_lines = [text]
                    if started_body and brace_depth <= 0:
                        results.append((cur_name, cur_line, non_comment_lines, "\n".join(body_lines), hunk))
                        cur_name = None
                continue

            body_lines.append(text)
            if stripped and not stripped.startswith("//"):
                non_comment_lines += 1
            brace_depth += code_only.count("{") - code_only.count("}")
            if brace_depth > 0:
                started_body = True
            if started_body and brace_depth <= 0:
                results.append((cur_name, cur_line, non_comment_lines, "\n".join(body_lines), hunk))
                cur_name = None
                started_body = False
    return results


def _measure_max_go_nesting(added: List[Tuple[int, str, Dict[str, Any]]]) -> Tuple[int, int, Optional[Dict[str, Any]]]:
    max_depth = 0
    max_line = 1
    max_hunk = None
    for ln, text, hunk in added:
        if not GO_CTRL_RE.match(text):
            continue
        tabs = len(text) - len(text.lstrip("\t"))
        if tabs == 0:
            spaces = len(text) - len(text.lstrip(" "))
            tabs = spaces // 4
        if tabs > max_depth:
            max_depth = tabs
            max_line = ln
            max_hunk = hunk
    return max_depth, max_line, max_hunk


def run_impact_probes(ctx: ProbeContext) -> None:
    cfg = ctx.stack_config("go")
    if not cfg.get("check_err_wrap", False):
        return

    leaf_rx_str = str(
        cfg.get("leaf_infra_wrapper_regex")
        or r"/infrastructure/(?:database/query|csvreader|gcs|storage|pubsub|http)/"
    )
    if pl.check_regex_safety(leaf_rx_str):
        leaf_rx_str = r"/infrastructure/(?:database/query|csvreader|gcs|storage|pubsub|http)/"
    try:
        leaf_rx = re.compile(leaf_rx_str)
    except re.error:
        leaf_rx = re.compile(r"/infrastructure/(?:database/query|csvreader|gcs|storage|pubsub|http)/")
    err_wrap_sites_by_repo: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for f in ctx.logic_files:
        lid = str(f.get("layer_id") or "")
        fname = str(f.get("filename") or "")
        repo = str(f.get("repo") or "")
        if lid in ("L7", "L8") or not fname.endswith(".go") or fname.endswith("_test.go"):
            continue
        if leaf_rx.search(fname):
            continue
        hunks = ctx.get_file_hunks(f)
        wrap_hits = [
            (h, int(a["line"]))
            for h in hunks
            for a in h.get("added", [])
            if FMT_ERRORF_RE.search(a["text"]) and "%w" in a["text"]
        ]
        if wrap_hits:
            h0, ln0 = wrap_hits[0]
            err_wrap_sites_by_repo[repo].append(
                {
                    "pr_id": str(f.get("pr_id") or ""),
                    "file": fname,
                    "line": ln0,
                    "count": len(wrap_hits),
                    "snippet": ctx.slice_hunk_snippet(h0, ln0),
                }
            )

    for repo_name, sites in err_wrap_sites_by_repo.items():
        total_sites = sum(s["count"] for s in sites)
        s0 = sites[0]
        file_list = ", ".join(f"`{s['file'].split('/')[-1]}:{s['line']}`" for s in sites[:5])
        extra = f" (+{len(sites) - 5} more files)" if len(sites) > 5 else ""
        ctx.add_finding(
            severity="MEDIUM",
            pass_name="Quality & standards",
            rule_id="REV-ERR-WRAP",
            category="QUALITY",
            repo=repo_name,
            filename=s0["file"],
            line=s0["line"],
            pr_id=s0["pr_id"],
            title=f"Check `fmt.Errorf(...%w)` cross-layer wrapping ({total_sites} site(s) in {len(sites)} file(s))",
            why=f"Avoid wrapping domain/infra errors across layers with raw `fmt.Errorf` when typed project error helpers are expected. Sites: {file_list}{extra}.",
            action="Spot-check these sites to confirm typed service errors are preserved across layer boundaries.",
            evidence_tier="T2",
            snippet=s0["snippet"],
            draft_comment="Should we return typed service errors instead of wrapping with `fmt.Errorf` at layer boundaries?",
        )
