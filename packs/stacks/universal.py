#!/usr/bin/env python3
"""Universal project- & language-agnostic deterministic probes.

Runs on every PR regardless of language or project profile:
  - Impact track:
      * RK-STALE-BASE (alias MINT-STALE-BASE): merge conflicts or foreign-ticket commit pollution
      * REV-GENERATED-EDIT: suspect manual edit inside generated file paths
      * REV-UNREAD-FILE: changed files GitHub sent without a patch, so no rule could look at them
  - Quality track:
      * QUAL-SLOP-COMMENT: AI self-references, narration comments, emojis, commented-out code
        across ALL common comment syntaxes (//, /*, #, --)
      * QUAL-TODO-UNTICKETED: TODO comments lacking a ticket reference
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

from packs.stacks import ProbeContext

SLOP_AI_SELF_RE = re.compile(
    r"\b(as an ai\b|as a language model|i['’]?ve (?:just )?updated|i have updated|i['’]?ll (?:now|go ahead)|here is the (?:updated|revised))\b",
    re.IGNORECASE,
)
SLOP_READER_RE = re.compile(
    r"\b(as you can see|note that\b|here we\b|now let['’]?s|let['’]?s (?:now|go ahead|start by)|feel free to)\b",
    re.IGNORECASE,
)
SLOP_COMMENTED_CODE_RE = re.compile(
    r"^(?:(?:const|let|var|func|function|def|class|import|from|export|return|await)\b[^\n]*[=({;:`\":]"
    r"|(?:if|for|while|switch)\s*\([^)]*\)\s*\{?)"
)
EMOJI_RE = re.compile(r"[\U0001F300-\U0001FAFF✅❌⚠️🔥🚀✨👍👎🎉💡]")
GENERIC_TODO_RE = re.compile(r"\bTODO\b(?!\s*\((?:[A-Z]{2,10}-\d+|#\d+)\))")

HASH_COMMENT_EXTS = (".py", ".rb", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".tf", ".tfvars")
SLASH_COMMENT_EXTS = (".go", ".ts", ".tsx", ".js", ".jsx", ".java", ".kt", ".rs", ".swift", ".c", ".cc", ".cpp", ".h", ".cs", ".dart")
DASH_COMMENT_EXTS = (".sql",)


def _extract_comment_text(code_line: str, filename: str) -> Optional[str]:
    if "code-style-ignore" in code_line:
        return None
    stripped = code_line.strip()
    low = filename.lower()

    if low.endswith(SLASH_COMMENT_EXTS):
        if stripped.startswith("//"):
            return stripped[2:].strip()
        if stripped.startswith("/*"):
            return stripped.strip("/* ").strip()
        idx = code_line.find("//")
        if idx > 0 and code_line[idx - 1] != ":":
            prefix = code_line[:idx]
            if prefix.count('"') % 2 == 0 and prefix.count("'") % 2 == 0:
                return code_line[idx + 2 :].strip()
        return None

    if low.endswith(HASH_COMMENT_EXTS):
        if stripped.startswith("#!"):
            return None
        if stripped.startswith("#"):
            return stripped[1:].strip()
        idx = code_line.find("#")
        if idx > 0:
            prefix = code_line[:idx]
            if prefix.count('"') % 2 == 0 and prefix.count("'") % 2 == 0:
                return code_line[idx + 1 :].strip()
        return None

    if low.endswith(DASH_COMMENT_EXTS):
        if stripped.startswith("--"):
            return stripped[2:].strip()
        return None

    return None


def run_impact_probes(ctx: ProbeContext) -> None:
    # 1. Stale-base / Dirty-branch / Foreign-ticket commit contamination (0-token BLOCKER)
    for pr in ctx.slice_data.get("prs", []):
        if str(pr.get("state") or "open") != "open":
            continue  # GitHub calls a merged branch `dirty` too, but nobody can rebase it any more
        mstate = str(pr.get("mergeable_state", "")).lower()
        c_cnt = int(pr.get("commit_count", 0) or 0)
        f_cnt = int(pr.get("foreign_commit_count", 0) or 0)
        f_ratio = float(pr.get("foreign_commit_ratio", 0.0) or 0.0)
        f_keys = list(pr.get("foreign_jira_keys") or [])
        is_dirty = mstate == "dirty"
        is_contaminated = c_cnt >= 5 and f_ratio >= 0.50 and bool(f_keys)
        if is_dirty or is_contaminated:
            reasons: List[str] = []
            if is_dirty:
                reasons.append("PR đang có merge conflict (`mergeable_state: dirty`)")
            if is_contaminated:
                reasons.append(
                    f"{f_cnt}/{c_cnt} commit ({int(f_ratio*100)}%) thuộc ticket khác ({', '.join(f_keys[:4])}) — khả năng cao nhánh chưa rebase sau khi PR cha merge"
                )
            first_file = next(
                (lf["filename"] for lf in ctx.logic_files if lf.get("pr_id") == pr.get("id")),
                "(pr-branch)",
            )
            ctx.add_finding(
                severity="BLOCKER",
                pass_name="Cross-repo mechanical",
                rule_id="RK-STALE-BASE",
                category="IMPACT",
                confidence=98,
                verification_status="PROVEN",
                repo=str(pr.get("repo", "")),
                filename=first_file,
                line=1,
                pr_id=str(pr.get("id", "")),
                title=f"PR `{pr.get('id', '')}` bị bẩn nhánh / chưa rebase ({' · '.join(reasons[:2])})",
                why=" + ".join(reasons) + ". Đọc diff trước khi rebase sẽ lãng phí thời gian trên hàng nghìn dòng thừa và có nguy cơ ghi đè/lùi phiên bản trên nhánh gốc.",
                action=f"Yêu cầu tác giả rebase nhánh `{pr.get('head', '')}` sạch lên `{pr.get('base', 'main')}` (chỉ giữ commit của ticket chính) rồi chạy lại review.",
                evidence_tier="T4",
                draft_comment=f"This PR currently has merge conflicts or carries {f_cnt}/{c_cnt} commits from other tickets ({', '.join(f_keys[:3])}). Could you rebase onto latest `{pr.get('base', 'main')}` first so we can review only this ticket's diff?",
            )

    # 2. Suspect hand-edited generated files
    for gen in ctx.slice_data.get("suspect_generated", []):
        ctx.add_finding(
            severity="HIGH",
            pass_name="Cross-repo mechanical",
            rule_id="REV-GENERATED-EDIT",
            repo=str(gen.get("repo", "")),
            filename=str(gen.get("filename", "")),
            line=int(gen.get("suspect_line") or 1),
            pr_id=str(gen.get("pr_id", "")),
            title="Generated file shows possible hand-edit",
            why="; ".join(gen.get("suspect_reasons", ["Suspicious manual change in generated path"])),
            action="Regenerate using the project code generator instead of editing generated files directly.",
            draft_comment="This generated file looks manually edited. Can we regenerate it with the repo generator instead?",
        )

    # 3. Changed files nothing could be checked in
    for pr in ctx.slice_data.get("prs", []):
        unread = [u for u in ctx.slice_data.get("unread_files") or [] if u.get("pr_id") == pr.get("id") and u.get("reason") != "generated"]
        not_listed = int(pr.get("files_not_listed") or 0)
        total = len(unread) + not_listed
        if not total:
            continue
        what = {"binary": "binary content", "submodule": "submodule"}
        names = [f"`{u['filename']}` ({what.get(str(u.get('reason'))) or (str(u['loc']) + ' lines' if u['loc'] else 'not shown')})" for u in unread[:10]]
        if len(unread) > 10:
            names.append(f"{len(unread) - 10} more")
        if not_listed:
            names.append(f"{not_listed} file(s) beyond the 3,000 GitHub lists")
        kinds = {str(u.get("reason") or "size") for u in unread} | ({"size"} if not_listed else set())
        texts = [text for kind, text in _UNREAD_TEXT.items() if kind in kinds]
        code_unread = not_listed or any(u.get("reason") != "submodule" and u.get("layer_id") not in ("L7", "L8") for u in unread)
        ctx.add_finding(
            severity="HIGH" if code_unread else "MEDIUM",
            pass_name="Cross-repo mechanical",
            rule_id="REV-UNREAD-FILE",
            category="IMPACT",
            confidence=98,
            verification_status="PROVEN",
            repo=str(pr.get("repo", "")),
            filename=str(unread[0]["filename"]) if unread else "(slice)",
            line=1,
            pr_id=str(pr.get("id", "")),
            title=f"{total} changed file(s) could not be read, so nothing in them was checked",
            why=f"{' '.join(why for why, _, _ in texts)} Not read: {', '.join(names)}.",
            action=" ".join(action for _, action, _ in texts),
            evidence_tier="T4",
            draft_comment=" ".join(comment for _, _, comment in texts),
        )


# reason -> (why, action, draft comment)
_UNREAD_TEXT = {
    "size": (
        "GitHub sends no patch for very large changes.",
        "Review the large files by hand, or run `rk prepare --git-range <base>..<head> --repo-path <clone>`, which reads every file.",
        "This PR is too large to be reviewed completely. Could it be split, or the large files be moved to a separate PR?",
    ),
    "binary": (
        "A diff does not show code or configuration with binary content (a NUL byte, UTF-16), or that `.gitattributes` calls binary.",
        "Look into `.gitattributes` and for NUL bytes in the file, and review it by hand.",
        "The diff does not show this file. It has a NUL byte or is UTF-16, or `.gitattributes` calls it binary. Could it be shown as text?",
    ),
    "submodule": (
        "For a submodule, a diff only shows the new commit, not what changed in it.",
        "Review the new commits of the submodule in its own repository.",
        "The submodule now points to another commit. Could you link the changes between the two commits?",
    ),
}


def run_quality_probes(ctx: ProbeContext) -> None:
    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(fentry.get("filename") or "")
        if not fname.lower().endswith(SLASH_COMMENT_EXTS + HASH_COMMENT_EXTS + DASH_COMMENT_EXTS):
            continue

        slop_hits: List[Tuple[int, str, Dict]] = []
        todo_hits: List[Tuple[int, Dict]] = []
        for h in ctx.get_file_hunks(fentry):
            for a in h.get("added", []):
                ln = int(a["line"])
                text = str(a["text"])
                cbody = _extract_comment_text(text, fname)
                if not cbody:
                    continue
                if SLOP_AI_SELF_RE.search(cbody):
                    slop_hits.append((ln, "AI self-reference in comment", h))
                elif SLOP_READER_RE.search(cbody):
                    slop_hits.append((ln, "reader-address narration comment", h))
                elif EMOJI_RE.search(cbody):
                    slop_hits.append((ln, "emoji in code comment", h))
                elif SLOP_COMMENTED_CODE_RE.match(cbody) and len(cbody) > 12:
                    slop_hits.append((ln, "commented-out code", h))
                elif GENERIC_TODO_RE.search(cbody) and "harness:pending" not in cbody:
                    todo_hits.append((ln, h))

        if slop_hits:
            ln0, reason0, h0 = slop_hits[0]
            ctx.add_finding(
                rule_id="QUAL-SLOP-COMMENT",
                severity="MEDIUM",
                category="QUALITY",
                pass_name="Quality & Standards",
                evidence_tier="T3",
                confidence=90,
                verification_status="PROVEN",
                repo=str(fentry.get("repo", "")),
                filename=fname,
                line=ln0,
                pr_id=str(fentry.get("pr_id", "")),
                title=f"Vi phạm quy chuẩn comment (`{reason0}`, {len(slop_hits)} dòng trong file)",
                why="Comment dạng AI narration, emoji trong code, hoặc code bị comment-out làm giảm khả năng bảo trì.",
                action="Xóa comment thừa/code bị comment-out hoặc viết lại ngắn gọn giải thích WHY bằng ngôn ngữ tự nhiên.",
                draft_comment=f"Clean up this comment ({reason0}) — remove commented-out code or keep comments focused on WHY.",
                snippet=ctx.slice_hunk_snippet(h0, ln0),
            )
        if todo_hits:
            ln0, h0 = todo_hits[0]
            ctx.add_finding(
                rule_id="QUAL-TODO-UNTICKETED",
                severity="LOW",
                category="QUALITY",
                pass_name="Quality & Standards",
                evidence_tier="T3",
                confidence=86,
                verification_status="PROVEN",
                repo=str(fentry.get("repo", "")),
                filename=fname,
                line=ln0,
                pr_id=str(fentry.get("pr_id", "")),
                title=f"Comment `TODO` không gắn mã ticket ({len(todo_hits)} dòng)",
                why="TODO không có mã ticket (ví dụ `TODO(PROJ-123)` hoặc `TODO(#123)`) rất dễ bị lãng quên trên nhánh chính.",
                action="Gắn mã ticket theo dõi vào TODO hoặc giải quyết luôn trong PR này.",
                draft_comment="Please link a tracking ticket/issue to this `TODO` (e.g. `TODO(KEY-123)` or `TODO(#123)`) or resolve it before merge.",
                snippet=ctx.slice_hunk_snippet(h0, ln0),
            )
