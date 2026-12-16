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

# Optional receiver and optional type-parameter list (`func Map[T any](...)`, `func (s *Set[T]) Add(...)`).
GO_FUNC_DECL_RE = re.compile(r"^\s*func\s+(?:\([^)]+\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]\s*)?\(")
GO_FUNC_LITERAL_RE = re.compile(r"\bfunc\s*\(")
GO_ERR_EQ_RE = re.compile(r"\berr\s*(?:==|!=)\s*(?!nil\b)([A-Za-z_][A-Za-z0-9_.]*)")
GO_HTTP_LIT_RE = re.compile(
    r"(?:WriteHeader|Status|JSON|String)\s*\(\s*(200|201|204|400|401|403|404|409|422|500|502|503)\b"
    r"|\bMethod\s*==\s*\"(GET|POST|PUT|PATCH|DELETE)\""
)
DEFAULT_SPEC_NAME_PREFIXES = ("rfc", "jira", "ticket", "digital")
GO_CTRL_RE = re.compile(r"^\s*(?:if|for|switch|select)\b")
FMT_ERRORF_RE = re.compile(r"\bfmt\.Errorf\s*\(")
# `.Do(` only counts when its argument is a request (`client.Do(req)`); `once.Do(func...)`,
# `singleflight.Group.Do(key, fn)` and `retry.Do(...)` are unrelated to HTTP bodies.
GO_HTTP_CALL_RE = re.compile(
    r"\b(?:http\.(?:Get|Post|PostForm|Head)\s*\(|[A-Za-z0-9_]+\.Do\s*\(\s*[A-Za-z0-9_]*(?:[rR]eq|[rR]equest)[A-Za-z0-9_]*\s*\))"
)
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


def strip_go_code_stateful(line: str, in_raw: bool) -> Tuple[str, bool]:
    """Like `strip_go_strings_and_comments`, but carries an open multi-line raw string (backtick) across lines."""
    if in_raw:
        end = line.find("`")
        if end < 0:
            return "", True
        rest, still_raw = strip_go_code_stateful(line[end + 1 :], False)
        return rest, still_raw
    code = strip_go_strings_and_comments(line)
    # An odd number of backticks outside comments/quotes means a raw string opens on this line.
    scrubbed = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', "", line.split("//", 1)[0])
    return code, scrubbed.count("`") % 2 == 1


GoFunc = Tuple[str, int, int, str, Dict[str, Any], List[int]]


def measure_go_funcs_in_hunks(ctx: ProbeContext, fentry: Dict[str, Any]) -> List[GoFunc]:
    """Measure non-comment line count and full added body of Go functions per hunk.

    Each result is `(name, first_line, non_comment_lines, body_text, hunk, line_numbers)` where
    `line_numbers[i]` is the new-file line of `body_text.splitlines()[i]` (added lines of a hunk need
    not be contiguous, so offsets from `first_line` would misattribute findings).
    """
    results: List[GoFunc] = []
    for hunk in ctx.get_file_hunks(fentry):
        cur_name: Optional[str] = None
        cur_line = 1
        brace_depth = 0
        started_body = False
        non_comment_lines = 0
        body_lines: List[str] = []
        body_nos: List[int] = []
        in_raw = False

        def _finish() -> None:
            results.append((str(cur_name), cur_line, non_comment_lines, "\n".join(body_lines), hunk, list(body_nos)))

        for item in hunk.get("added", []):
            ln = int(item["line"])
            text = str(item["text"])
            stripped = text.strip()
            code_only, in_raw = strip_go_code_stateful(text, in_raw)
            if cur_name is None:
                if in_raw and not GO_FUNC_DECL_RE.match(text):
                    continue
                m = GO_FUNC_DECL_RE.match(text)
                if m:
                    cur_name = m.group(1)
                    cur_line = ln
                    brace_depth = code_only.count("{") - code_only.count("}")
                    started_body = "{" in code_only
                    non_comment_lines = 1
                    body_lines = [text]
                    body_nos = [ln]
                    if started_body and brace_depth <= 0:
                        # One-line function (`func f() int { return 1 }`): complete on its declaration line.
                        _finish()
                        cur_name = None
                        started_body = False
                continue

            body_lines.append(text)
            body_nos.append(ln)
            if stripped and not stripped.startswith("//"):
                non_comment_lines += 1
            brace_depth += code_only.count("{") - code_only.count("}")
            if "{" in code_only:
                started_body = True
            if started_body and brace_depth <= 0:
                _finish()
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


def run_quality_probes(ctx: ProbeContext) -> None:
    thresholds = ctx.profile.get("quality_thresholds") or {}
    cfg = ctx.stack_config("go")
    go_max_fn = int(cfg.get("max_func_lines", thresholds.get("go_max_func_lines", 70)))
    go_high_fn = int(cfg.get("high_func_lines", thresholds.get("go_high_func_lines", 120)))
    go_max_nest = int(cfg.get("max_nesting", thresholds.get("go_max_nesting", 4)))
    raw_spec_prefixes = cfg.get("spec_name_prefixes")
    spec_prefixes = (
        [re.escape(str(p).strip()) for p in raw_spec_prefixes if str(p).strip()]
        if isinstance(raw_spec_prefixes, list) and raw_spec_prefixes
        else [re.escape(p) for p in DEFAULT_SPEC_NAME_PREFIXES]
    )
    go_spec_name_re = re.compile(
        r"\b(?:func|const|var|type)\s+(?:\([^)]+\)\s*)?((?:"
        + "|".join(f"{p}\\d+" for p in spec_prefixes)
        + r")[A-Za-z0-9_]*)\b",
        re.IGNORECASE,
    )

    go_doc_missing_by_repo: Dict[str, List[Tuple[Dict[str, Any], str, int, Dict[str, Any]]]] = defaultdict(list)

    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(fentry.get("filename") or "")
        repo = str(fentry.get("repo") or "")
        if not fname.endswith(".go") or fname.endswith("_test.go"):
            continue

        added: List[Tuple[int, str, Dict[str, Any]]] = [
            (int(a["line"]), str(a["text"]), h)
            for h in ctx.get_file_hunks(fentry)
            for a in h.get("added", [])
        ]
        if not added:
            continue

        # 1. Function-scoped checks (QUAL-GO-FUNLEN + reliability rules)
        for fn_name, fn_line, fn_len, fn_body, fn_hunk, fn_nos in measure_go_funcs_in_hunks(ctx, fentry):
            if fn_len > go_max_fn:
                sev = "HIGH" if fn_len > go_high_fn else "MEDIUM"
                ctx.add_finding(
                    rule_id="QUAL-GO-FUNLEN",
                    severity=sev,
                    category="QUALITY",
                    pass_name="Quality & Standards (Go)",
                    evidence_tier="T3",
                    confidence=90,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=fn_line,
                    pr_id=str(fentry.get("pr_id") or ""),
                    title=f"Go function `{fn_name}` dài {fn_len} dòng (vượt ngưỡng {go_max_fn} dòng)",
                    why=f"Hàm vượt ngưỡng tối đa {go_max_fn} dòng (`funlen`), khó đọc và khó unit test độc lập.",
                    action=f"Tách các nhánh xử lý trong `{fn_name}` ra helper private nhỏ hơn theo trách nhiệm rõ ràng.",
                    draft_comment=f"`{fn_name}` is {fn_len} lines (limit is {go_max_fn}). Could we extract smaller helpers so it stays readable and passes `funlen`?",
                    snippet=ctx.slice_hunk_snippet(fn_hunk, fn_line),
                )

            body_lines = fn_body.splitlines()
            # Signature = everything up to the line that opens the body (multi-line parameter lists).
            sig_parts: List[str] = []
            for sig_line in body_lines[:12]:
                sig_parts.append(sig_line)
                if "{" in strip_go_strings_and_comments(sig_line):
                    break
            fn_sig = " ".join(p.strip() for p in sig_parts)

            def _ln_at(offset: int) -> int:
                return fn_nos[offset] if 0 <= offset < len(fn_nos) else fn_line

            # 1b. GO-DEFER-IN-LOOP: defer Close/Unlock inside a `for` loop
            # Scope stack of ("loop"|"func", brace depth before opening). A `defer` inside a function
            # literal runs when that literal returns, so only a defer whose innermost scope is a loop leaks.
            scopes: List[Tuple[str, int]] = []
            cur_depth = 0
            for offset, bline in enumerate(body_lines):
                code_only = strip_go_strings_and_comments(bline)
                if offset > 0 and GO_FUNC_LITERAL_RE.search(code_only):
                    scopes.append(("func", cur_depth))
                elif offset > 0 and re.match(r"^\s*for\b", code_only):
                    scopes.append(("loop", cur_depth))
                if scopes and scopes[-1][0] == "loop" and GO_DEFER_RES_RE.match(code_only):
                    hit_ln = _ln_at(offset)
                    ctx.add_finding(
                        rule_id="GO-DEFER-IN-LOOP",
                        severity="HIGH",
                        category="CORRECTNESS",
                        pass_name="Reliability (Go)",
                        evidence_tier="T3",
                        confidence=93,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=hit_ln,
                        pr_id=str(fentry.get("pr_id") or ""),
                        title=f"`defer` resource cleanup inside `for` loop in `{fn_name}`",
                        why="Deferred `Close()`/`Unlock()` inside a loop does not execute until the enclosing function returns, risking file-descriptor or mutex exhaustion.",
                        action="Close/unlock explicitly at the end of each iteration or extract the loop body into a helper function.",
                        draft_comment="Calling `defer ...Close()/Unlock()` inside a `for` loop delays cleanup until the outer function exits. Consider extracting the loop body into a helper or closing explicitly per iteration.",
                        snippet=ctx.slice_hunk_snippet(fn_hunk, hit_ln),
                    )
                    break
                cur_depth += code_only.count("{") - code_only.count("}")
                while scopes and cur_depth <= scopes[-1][1]:
                    scopes.pop()

            # 1c. GO-HTTP-BODY-LEAK: http.Get/Post/Do without Body.Close() (skip helpers returning *http.Response)
            if (
                GO_HTTP_CALL_RE.search(fn_body)
                and "*http.Response" not in fn_sig
                and "Body.Close" not in fn_body
            ):
                hit_off = next(
                    (idx for idx, bl in enumerate(body_lines) if GO_HTTP_CALL_RE.search(strip_go_strings_and_comments(bl))),
                    0,
                )
                hit_ln = _ln_at(hit_off)
                ctx.add_finding(
                    rule_id="GO-HTTP-BODY-LEAK",
                    severity="HIGH",
                    category="CORRECTNESS",
                    pass_name="Reliability (Go)",
                    evidence_tier="T3",
                    confidence=80,
                    verification_status="LIKELY",
                    repo=repo,
                    filename=fname,
                    line=hit_ln,
                    pr_id=str(fentry.get("pr_id") or ""),
                    title=f"HTTP response body not closed in `{fn_name}`",
                    why="Failing to call `defer resp.Body.Close()` prevents HTTP connection reuse and leaks sockets/file descriptors.",
                    action="Add `defer resp.Body.Close()` immediately after checking the request error.",
                    draft_comment="Should we add `defer resp.Body.Close()` right after checking `err != nil` so the HTTP connection isn't leaked?",
                    snippet=ctx.slice_hunk_snippet(fn_hunk, hit_ln),
                )

            # 1d. GO-SQL-ROWS-ERR: `for rows.Next()` without `rows.Err()`
            if GO_ROWS_NEXT_RE.search(fn_body) and not re.search(r"\b[A-Za-z0-9_]*rows\.Err\s*\(\s*\)", fn_body):
                hit_off = next(
                    (idx for idx, bl in enumerate(body_lines) if GO_ROWS_NEXT_RE.search(strip_go_strings_and_comments(bl))),
                    0,
                )
                hit_ln = _ln_at(hit_off)
                ctx.add_finding(
                    rule_id="GO-SQL-ROWS-ERR",
                    severity="HIGH",
                    category="CORRECTNESS",
                    pass_name="Reliability (Go)",
                    evidence_tier="T3",
                    confidence=92,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=hit_ln,
                    pr_id=str(fentry.get("pr_id") or ""),
                    title=f"`rows.Next()` loop missing `rows.Err()` check in `{fn_name}`",
                    why="A mid-stream DB or network error terminates `rows.Next()` cleanly; omitting `if err := rows.Err(); err != nil` silently returns partial results.",
                    action="Check `if err := rows.Err(); err != nil` after the scan loop.",
                    draft_comment="Please check `if err := rows.Err(); err != nil` after the `rows.Next()` loop so mid-stream scan errors aren't silently dropped.",
                    snippet=ctx.slice_hunk_snippet(fn_hunk, hit_ln),
                )

            # 1e. GO-CONTEXT-TODO: context.Background()/TODO() inside a function that already receives `ctx context.Context`
            if (
                fn_name not in ("main", "init")
                and re.search(r"\bctx\s+context\.Context\b", fn_sig)
                and GO_CTX_TODO_RE.search(fn_body)
            ):
                hit_off = next(
                    (idx for idx, bl in enumerate(body_lines) if GO_CTX_TODO_RE.search(strip_go_strings_and_comments(bl))),
                    0,
                )
                hit_ln = _ln_at(hit_off)
                ctx.add_finding(
                    rule_id="GO-CONTEXT-TODO",
                    severity="MEDIUM",
                    category="QUALITY",
                    pass_name="Quality & Standards (Go)",
                    evidence_tier="T3",
                    confidence=89,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=hit_ln,
                    pr_id=str(fentry.get("pr_id") or ""),
                    title=f"`context.Background()`/`context.TODO()` used inside `{fn_name}` despite `ctx` parameter",
                    why="Creating a detached root context inside a request-scoped function breaks cancellation, deadlines, and distributed tracing.",
                    action="Propagate the incoming `ctx` (or use `context.WithoutCancel(ctx)` explicitly if detached background work is intentional).",
                    draft_comment=f"`{fn_name}` already accepts `ctx` — can we propagate it instead of `context.Background()`/`TODO()` so cancellation and tracing stay intact?",
                    snippet=ctx.slice_hunk_snippet(fn_hunk, hit_ln),
                )

        # 2. QUAL-GO-NESTING
        depth, nest_line, nest_hunk = _measure_max_go_nesting(added)
        if depth >= go_max_nest and nest_hunk is not None:
            ctx.add_finding(
                rule_id="QUAL-GO-NESTING",
                severity="MEDIUM",
                category="QUALITY",
                pass_name="Quality & Standards (Go)",
                evidence_tier="T2",
                confidence=80,
                verification_status="LIKELY",
                repo=repo,
                filename=fname,
                line=nest_line,
                pr_id=str(fentry.get("pr_id") or ""),
                title=f"Độ lồng khối điều khiển sâu ({depth} tầng) trong `{Path(fname).name}`",
                why="Nên ưu tiên early return / guard clauses (`nestif`/`cyclop`) thay vì lồng `if`/`for` sâu.",
                action="Đảo điều kiện để return sớm hoặc tách nhánh trong vòng lặp thành hàm helper.",
                draft_comment="This block is nested several levels deep; inverting the guard condition with an early return or extracting a small helper would make the flow easier to follow.",
                snippet=ctx.slice_hunk_snippet(nest_hunk, nest_line),
            )

        # 3. QUAL-GO-ERR-EQ
        for ln, text, hunk in added:
            if text.strip().startswith("//"):
                continue
            m = GO_ERR_EQ_RE.search(text)
            if m and m.group(1) not in ("nil", "true", "false"):
                ctx.add_finding(
                    rule_id="QUAL-GO-ERR-EQ",
                    severity="HIGH",
                    category="QUALITY",
                    pass_name="Quality & Standards (Go)",
                    evidence_tier="T3",
                    confidence=92,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=ln,
                    pr_id=str(fentry.get("pr_id") or ""),
                    title=f"So sánh error bằng `==`/`!=` (`{m.group(1)}`) thay vì `errors.Is`",
                    why="So sánh trực tiếp `==` sẽ thất bại nếu error đã được wrap ở lớp dưới (`errorlint`).",
                    action=f"Đổi sang `errors.Is(err, {m.group(1)})` (hoặc `errors.As` nếu so kiểu).",
                    draft_comment=f"Prefer `errors.Is(err, {m.group(1)})` over direct `==`/`!=` comparison so wrapped errors still match and `errorlint` stays clean.",
                    snippet=ctx.slice_hunk_snippet(hunk, ln),
                )
                break

        # 4. QUAL-GO-DOC
        if not fname.endswith("_stub.go"):
            for h in ctx.get_file_hunks(fentry):
                raw = h.get("raw_lines", [])
                new_ln = int(h.get("new_start", 1))
                prev_raw = ""
                for rln in raw[1:]:
                    if rln.startswith("+"):
                        body = rln[1:]
                        fm = GO_FUNC_DECL_RE.match(body)
                        is_one_line_getter = ("{" in body and "}" in body and "return " in body)
                        if fm and fm.group(1)[0].isupper() and not is_one_line_getter:
                            prev_clean = prev_raw[1:].strip() if prev_raw[:1] in ("+", " ") else ""
                            if not prev_clean.startswith("//") and not prev_clean.endswith("*/"):
                                go_doc_missing_by_repo[repo].append((fentry, fm.group(1), new_ln, h))
                        new_ln += 1
                    elif not rln.startswith("-"):
                        new_ln += 1
                    if not rln.startswith("-"):
                        prev_raw = rln

        # 5. QUAL-GO-HTTP-LIT
        if lid == "L5":
            for ln, text, hunk in added:
                if text.strip().startswith("//"):
                    continue
                hm = GO_HTTP_LIT_RE.search(text)
                if hm:
                    lit = hm.group(1) or hm.group(2)
                    ctx.add_finding(
                        rule_id="QUAL-GO-HTTP-LIT",
                        severity="LOW",
                        category="QUALITY",
                        pass_name="Quality & Standards (Go)",
                        evidence_tier="T3",
                        confidence=88,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=str(fentry.get("pr_id") or ""),
                        title=f"Dùng HTTP literal `{lit}` thay vì hằng số `http.Status*` / `http.Method*`",
                        why="Dùng hằng số chuẩn `net/http` thay cho số/chuỗi magic (`usestdlibvars`).",
                        action="Thay bằng `http.Status...` hoặc `http.Method...`.",
                        draft_comment=f"Use the standard `net/http` constant instead of raw `{lit}` (`usestdlibvars`).",
                        snippet=ctx.slice_hunk_snippet(hunk, ln),
                    )
                    break

        # 6. QUAL-GO-SPEC-NAME
        for ln, text, hunk in added:
            if text.strip().startswith("//"):
                continue
            sm = go_spec_name_re.search(text)
            if sm:
                ctx.add_finding(
                    rule_id="QUAL-GO-SPEC-NAME",
                    severity="LOW",
                    category="QUALITY",
                    pass_name="Quality & Standards (Go)",
                    evidence_tier="T3",
                    confidence=86,
                    verification_status="PROVEN",
                    repo=repo,
                    filename=fname,
                    line=ln,
                    pr_id=str(fentry.get("pr_id") or ""),
                    title=f"Tên định danh `{sm.group(1)}` chứa mã RFC/ticket thay vì mô tả hành vi",
                    why="Tránh đưa số RFC/ticket vào tên hàm/hằng — hãy đặt mã đó trong comment và đặt tên theo ý định domain.",
                    action=f"Đổi tên `{sm.group(1)}` thành tên mô tả hành vi (verb-first) và chuyển mã RFC/ticket vào doc comment.",
                    draft_comment=f"Let's rename `{sm.group(1)}` to describe the behavior and keep the RFC/ticket reference in the comment.",
                    snippet=ctx.slice_hunk_snippet(hunk, ln),
                )
                break

    for _repo_name, items in go_doc_missing_by_repo.items():
        if not items:
            continue
        f0, fn0, ln0, h0 = items[0]
        fn_names = ", ".join(f"`{x[1]}`" for x in items[:5])
        extra = f" (+{len(items) - 5} more)" if len(items) > 5 else ""
        ctx.add_finding(
            rule_id="QUAL-GO-DOC",
            severity="LOW",
            category="QUALITY",
            pass_name="Quality & Standards (Go)",
            evidence_tier="T3",
            confidence=85,
            verification_status="PROVEN",
            repo=str(f0.get("repo") or ""),
            filename=str(f0.get("filename") or ""),
            line=ln0,
            pr_id=str(f0.get("pr_id") or ""),
            title=f"Thiếu doc comment chuẩn Go cho {len(items)} exported func ({fn_names}{extra})",
            why="Exported functions nên có Go doc comment ngắn bắt đầu bằng đúng tên hàm (`// FuncName ...`).",
            action=f"Thêm doc comment `// {fn0} ...` cho các hàm exported chưa có comment.",
            draft_comment=f"Add concise Go doc comments starting with the function name for exported functions ({fn_names}{extra}).",
            snippet=ctx.slice_hunk_snippet(h0, ln0),
        )
