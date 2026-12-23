#!/usr/bin/env python3
"""GraphQL deterministic stack pack (impact + quality probes).

Covers:
  - Impact track:
      * FE-MUTATION-ERROR: GraphQL mutation hook without visible error handling
      * Extracts `.graphql` / `.graphqls` operation names for cross-repo consumer tracing
  - Quality track (profile-configurable):
      * QUAL-FE-USER-ERRORS (when `stacks_config.graphql.check_user_errors` is true)
      * QUAL-FE-REFETCH-POLICY (when `stacks_config.graphql.check_refetch_policy` is true)
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple

from packs.stacks import ProbeContext

# MULTILINE is required: operations are matched against the joined added lines, and `^` must anchor at
# every line start, not only at the start of the whole block.
GQL_OP_RE = re.compile(r"^[ \t]*([a-z][A-Za-z0-9_]+)[ \t]*\([^)]{0,400}\)[ \t]*:", re.MULTILINE)
FE_MUTATION_RE = re.compile(r"\buse[A-Za-z0-9_]*Mutation\s*\(")
FE_ERR_HANDLING_RE = re.compile(
    r"\b(onError|catch\s*\(|error\b|toast|snackbar|enqueueSnackbar|Alert)\b",
    re.IGNORECASE,
)
FE_USER_ERRORS_RE = re.compile(
    r"\b(userErrors|extractGraphQlFieldErrors|buildFileErrorMessage|classify[A-Za-z]*Errors|graphQLErrors)\b"
    r"|\.(?:error|errors)\b.*\b(?:buildFileErrorMessage|classify|reason|message)\b"
)
FE_REFETCH_RE = re.compile(r"\b(reexecute[A-Za-z0-9_]*|refetch)\s*\(([^)]*)\)")


def run_impact_probes(ctx: ProbeContext) -> None:
    for f in ctx.logic_files:
        repo = str(f.get("repo", ""))
        fname = str(f.get("filename", ""))
        lid = str(f.get("layer_id", ""))
        pr_id = str(f.get("pr_id", ""))
        if lid in ("L7", "L8"):
            continue
        hunks = ctx.get_file_hunks(f)
        if not hunks:
            continue
        all_added, all_removed = ("\n".join(row["text"] for h in hunks for row in h.get(side, [])) for side in ("added", "removed"))

        if fname.endswith((".graphqls", ".graphql")):
            added, removed = (set(GQL_OP_RE.findall(text)) - {"type", "input", "enum", "scalar", "union", "interface"} for text in (all_added, all_removed))
            # A removed or renamed operation breaks its callers, so these come first.
            for op in sorted(removed - added) + sorted(added):
                ctx.changed_symbols.append(("graphql", op, repo, fname))

        if fname.lower().endswith((".ts", ".tsx", ".js", ".jsx")):
            if FE_MUTATION_RE.search(all_added) and not FE_ERR_HANDLING_RE.search(all_added):
                m_line = next(
                    (int(a["line"]) for h in hunks for a in h.get("added", []) if FE_MUTATION_RE.search(a["text"])),
                    1,
                )
                m_hunk = next(
                    (h for h in hunks if any(FE_MUTATION_RE.search(a["text"]) for a in h.get("added", []))),
                    hunks[0],
                )
                ctx.add_finding(
                    severity="HIGH",
                    pass_name="Correctness",
                    rule_id="FE-MUTATION-ERROR",
                    category="CORRECTNESS",
                    repo=repo,
                    filename=fname,
                    line=m_line,
                    pr_id=pr_id,
                    title="GraphQL mutation hook added without visible error handling in diff",
                    why="Mutations without `onError` / `try-catch` / user-facing error notification fail silently when the backend returns validation or server errors.",
                    action="Verify the mutation caller catches failures and surfaces an appropriate user-facing error message.",
                    evidence_tier="T2",
                    snippet=ctx.slice_hunk_snippet(m_hunk, m_line),
                    draft_comment="Does this mutation handle failure cases (e.g. `onError` or `try/catch` + error toast) so failures aren't silent?",
                )


def run_quality_probes(ctx: ProbeContext) -> None:
    cfg = ctx.stack_config("graphql")
    check_user_errors = bool(cfg.get("check_user_errors", False))
    check_refetch = bool(cfg.get("check_refetch_policy", False))
    if not (check_user_errors or check_refetch):
        return

    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(fentry.get("filename") or "")
        if not fname.lower().endswith((".ts", ".tsx", ".js", ".jsx")):
            continue
        if re.search(r"\.(test|spec)\.(ts|tsx|js|jsx)$", fname):
            continue

        added: List[Tuple[int, str, Dict]] = [
            (int(a["line"]), str(a["text"]), h)
            for h in ctx.get_file_hunks(fentry)
            for a in h.get("added", [])
        ]
        if not added:
            continue
        full_added_text = "\n".join(t for _, t, _ in added)

        if check_user_errors:
            if FE_MUTATION_RE.search(full_added_text) and not FE_USER_ERRORS_RE.search(full_added_text):
                if re.search(r"\b(execute[A-Z]|await\s+\w+\()", full_added_text):
                    first_ln, _, first_h = next(
                        ((ln, t, h) for ln, t, h in added if FE_MUTATION_RE.search(t)),
                        added[0],
                    )
                    ctx.add_finding(
                        rule_id="QUAL-FE-USER-ERRORS",
                        severity="HIGH",
                        category="QUALITY",
                        pass_name="Quality & Standards (GraphQL)",
                        evidence_tier="T2",
                        confidence=78,
                        verification_status="LIKELY",
                        repo=str(fentry.get("repo") or ""),
                        filename=fname,
                        line=first_ln,
                        pr_id=str(fentry.get("pr_id") or ""),
                        title="Mutation không thấy kiểm tra `userErrors` bên cạnh `result.error`",
                        why="BFF trả lỗi nghiệp vụ qua `result.data?.*.userErrors` với HTTP 200; chỉ check `result.error` sẽ nuốt lỗi nghiệp vụ im lặng.",
                        action="Kiểm tra cả `result.error` (network/GraphQL) lẫn `result.data?.<op>?.userErrors` và hiển thị lỗi cho người dùng.",
                        draft_comment="Make sure this mutation checks `result.data?.<op>?.userErrors` in addition to `result.error`, otherwise business validation failures can be silently ignored.",
                        snippet=ctx.slice_hunk_snippet(first_h, first_ln),
                    )

        if check_refetch:
            for ln, text, hunk in added:
                rm = FE_REFETCH_RE.search(text)
                if rm and "network-only" not in rm.group(2):
                    ctx.add_finding(
                        rule_id="QUAL-FE-REFETCH-POLICY",
                        severity="MEDIUM",
                        category="QUALITY",
                        pass_name="Quality & Standards (GraphQL)",
                        evidence_tier="T2",
                        confidence=80,
                        verification_status="LIKELY",
                        repo=str(fentry.get("repo") or ""),
                        filename=fname,
                        line=ln,
                        pr_id=str(fentry.get("pr_id") or ""),
                        title=f"Gọi `{rm.group(1)}(...)` thiếu `requestPolicy: 'network-only'`",
                        why="Refetch sau mutation cần `requestPolicy: 'network-only'` để GraphQL client không trả cache cũ.",
                        action=f"Truyền `{{ requestPolicy: 'network-only' }}` vào `{rm.group(1)}`.",
                        draft_comment=f"Pass `{{ requestPolicy: 'network-only' }}` to `{rm.group(1)}` so cached results aren't returned stale after mutation.",
                        snippet=ctx.slice_hunk_snippet(hunk, ln),
                    )
                    break
