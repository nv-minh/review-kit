#!/usr/bin/env python3
"""TypeScript / JavaScript / React deterministic stack pack.

Covers:
  - Impact track:
      * FE-TEST-SKIP: forgotten `.only` / `.skip` in L7 tests
      * FE-UNSAFE-HTML: `dangerouslySetInnerHTML`, `.innerHTML =`, `eval(`, `new Function(`
      * FE-STORAGE: direct `sessionStorage`/`localStorage` usage (configurable via `stacks_config.ts_react.check_storage`)
      * FE-TYPE-ESCAPE: `@ts-ignore`, `@ts-nocheck`, `as any`, `eslint-disable` (consolidated)
      * FE-CONSOLE-DEBUG: stray `console.log` / `debugger` in prod code (consolidated)
  - Quality track:
      * QUAL-FE-HARDCODED-STYLE: hardcoded hex colors instead of theme tokens (configurable via `check_hex_colors`)
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple

from core import regex_guard
from packs.stacks import ProbeContext
from packs.stacks.statements import new_side

# `.innerHTML`/`.outerHTML` ASSIGNMENT only (a `=` that is not part of `==`/`===`/`=>`), `insertAdjacentHTML`,
# `document.write`, bare `eval(` (not `obj.eval(`) and `new Function(`. No leading `\b` before `\.`:
# a word boundary never exists between `)` and `.`, which hid `document.getElementById('x').innerHTML = y`.
FE_UNSAFE_HTML_RE = re.compile(
    r"\bdangerouslySetInnerHTML\b"
    r"|\.(?:inner|outer)HTML\s*\+?=(?![=>])"
    r"|\.insertAdjacentHTML\s*\("
    r"|\bdocument\.write(?:ln)?\s*\("
    r"|(?<![.\w$])eval\s*\("
    r"|\bnew\s+Function\s*\("
)
# `el.innerHTML = ''` / `el.innerHTML = "<b>static</b>"`: a plain literal with no interpolation is not a sink.
FE_STATIC_HTML_ASSIGN_RE = re.compile(
    r"""\.(?:inner|outer)HTML\s*=\s*(?:'[^'$\\]*'|"[^"$\\]*"|`[^`$\\]*`)\s*;?\s*(?://.*)?$"""
)
FE_STORAGE_RE = re.compile(r"\b(sessionStorage|localStorage)\.(setItem|getItem|removeItem)\b")
FE_TEST_SKIP_RE = re.compile(r"\b(it|test|describe)\.(only|skip)\s*\(")
FE_TYPE_ESCAPE_RE = re.compile(r"(@ts-ignore|@ts-nocheck|\bas\s+any\b|eslint-disable)")
FE_CONSOLE_RE = re.compile(r"\b(console\.log\s*\(|debugger\b)")
FE_HEX_COLOR_RE = re.compile(r"['\"]#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})['\"]")
FE_TARGET_BLANK_RE = re.compile(r"""\btarget\s*=\s*["']_blank["']""")
FE_SAFE_REL_RE = re.compile(r"\bno(?:opener|referrer)\b", re.IGNORECASE)
FE_MAX_TAG_LINES = 15
FE_EMPTY_CATCH_RE = re.compile(
    r"""\.catch\s*\(\s*(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)?\s*=>\s*\{\s*\}\s*\)"""
    r"""|\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}"""
)
TS_JS_EXTS = (".ts", ".tsx", ".js", ".jsx")
# Per-line scan cap: minified bundles must not make every regex pay for megabytes.
MAX_SCAN_LINE_LEN = regex_guard.MAX_LINE_LEN


def _has_safe_rel(lines: List[str], idx: int) -> bool:
    """True when the tag around line `idx` has `rel="noopener"` or `rel="noreferrer"`, which implies it."""
    first = idx
    while first > 0 and idx - first < FE_MAX_TAG_LINES and not re.search(r"<[A-Za-z]", lines[first]):
        first -= 1
    last = idx
    while last < len(lines) - 1 and last - idx < FE_MAX_TAG_LINES and not re.search(r"(?<!=)>\s*$|/>|</", lines[last]):
        last += 1
    return bool(FE_SAFE_REL_RE.search("\n".join(lines[first : last + 1])))


def run_impact_probes(ctx: ProbeContext) -> None:
    cfg = ctx.stack_config("ts_react")
    check_storage = bool(cfg.get("check_storage", True))

    fe_type_escapes: List[Dict[str, Any]] = []
    fe_console_hits: List[Dict[str, Any]] = []

    for f in ctx.logic_files:
        repo = str(f.get("repo", ""))
        fname = str(f.get("filename", ""))
        lid = str(f.get("layer_id", ""))
        pr_id = str(f.get("pr_id", ""))
        if lid == "L8" or not fname.lower().endswith(TS_JS_EXTS):
            continue
        hunks = ctx.get_file_hunks(f)
        if not hunks:
            continue

        if lid == "L7":
            for h in hunks:
                for a in h.get("added", []):
                    if FE_TEST_SKIP_RE.search(a["text"]) and "harness:pending" not in a["text"]:
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="Test adequacy",
                            rule_id="FE-TEST-SKIP",
                            category="TEST",
                            repo=repo,
                            filename=fname,
                            line=int(a["line"]),
                            pr_id=pr_id,
                            title=f"Skipped or focused test (`{a['text'].strip()[:44]}`)",
                            why="`.only` / `.skip` in tests silently drops coverage or breaks full suite runs.",
                            action="Remove `.only`/`.skip` before merge (or document with `// harness:pending`).",
                            evidence_tier="T4",
                            snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                            draft_comment="Looks like there is a `.skip`/`.only` left in this test. Can we re-enable it before merge?",
                        )
                        break
            continue

        # Production JS/TS/React files
        for h in hunks:
            for a in h.get("added", []):
                txt = str(a["text"])
                if txt.strip().startswith(("//", "/*", "*")):
                    continue
                txt = txt[:MAX_SCAN_LINE_LEN]
                if FE_UNSAFE_HTML_RE.search(txt) and not FE_STATIC_HTML_ASSIGN_RE.search(txt):
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security",
                        rule_id="FE-UNSAFE-HTML",
                        category="SECURITY",
                        confidence=75,
                        verification_status="LIKELY",
                        repo=repo,
                        filename=fname,
                        line=int(a["line"]),
                        pr_id=pr_id,
                        title="Unsafe HTML/eval sink in frontend code",
                        why="Direct `dangerouslySetInnerHTML`, `innerHTML`, or `eval` creates a direct XSS/CSP violation risk.",
                        action="Render via framework JSX or a vetted sanitizer and confirm CSP compliance.",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                        draft_comment="Can we avoid `dangerouslySetInnerHTML`/`innerHTML`/`eval` here to prevent XSS and keep CSP clean?",
                    )
                    break

        # FE-TARGET-BLANK: target="_blank" without rel="noopener..."
        found_blank = False
        for h in hunks:
            side = [line for line in new_side(h) if not line[1].strip().startswith(("//", "/*", "*"))]
            for idx_a, (ln, txt, was_added) in enumerate(side):
                if was_added and FE_TARGET_BLANK_RE.search(txt):
                    if not _has_safe_rel([text for _, text, _ in side], idx_a):
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="Security",
                            rule_id="FE-TARGET-BLANK",
                            category="SECURITY",
                            confidence=93,
                            verification_status="PROVEN",
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title='External link uses `target="_blank"` without `rel="noopener noreferrer"`',
                            why="Opening links in a new tab without `noopener` allows the destination page to access `window.opener` in legacy contexts and fails security audits.",
                            action='Add `rel="noopener noreferrer"` alongside `target="_blank"`.',
                            evidence_tier="T4",
                            snippet=ctx.slice_hunk_snippet(h, ln),
                            draft_comment='Let\'s add `rel="noopener noreferrer"` alongside `target="_blank"` to prevent tabnabbing.',
                        )
                        found_blank = True
                        break
            if found_blank:
                break

        # FE-EMPTY-CATCH: silent empty catch block
        found_empty_catch = False
        for h in hunks:
            for a in h.get("added", []):
                txt = str(a["text"])
                if txt.strip().startswith(("//", "/*", "*")):
                    continue
                if FE_EMPTY_CATCH_RE.search(txt):
                    ln = int(a["line"])
                    ctx.add_finding(
                        severity="MEDIUM",
                        pass_name="Correctness",
                        rule_id="FE-EMPTY-CATCH",
                        category="CORRECTNESS",
                        confidence=90,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=ln,
                        pr_id=pr_id,
                        title="Empty `catch` handler silently swallows errors",
                        why="Swallowing rejected promises or exceptions with an empty `{}` block hides failures from users and telemetry.",
                        action="Log/report the error, surface feedback to the user, or add an explicit comment explaining why ignoring it is safe.",
                        evidence_tier="T3",
                        snippet=ctx.slice_hunk_snippet(h, ln),
                        draft_comment="This empty `catch` silently swallows errors — should we log or handle the failure (or document why ignoring it is intentional)?",
                    )
                    found_empty_catch = True
                    break
            if found_empty_catch:
                break

        # FE-HOOK-CLEANUP: useEffect with addEventListener / setInterval missing cleanup
        for h in hunks:
            hunk_code = "\n".join(
                str(a["text"])
                for a in h.get("added", [])
                if not str(a["text"]).strip().startswith(("//", "/*", "*"))
            )
            if "useEffect(" in hunk_code:
                missing_pair = None
                if "addEventListener(" in hunk_code and "removeEventListener" not in hunk_code:
                    missing_pair = ("addEventListener", "removeEventListener")
                elif "setInterval(" in hunk_code and "clearInterval" not in hunk_code:
                    missing_pair = ("setInterval", "clearInterval")
                if missing_pair is not None:
                    reg_call, clean_call = missing_pair
                    hit_ln = next(
                        (int(a["line"]) for a in h.get("added", []) if f"{reg_call}(" in str(a["text"])),
                        int(h.get("new_start", 1)),
                    )
                    ctx.add_finding(
                        severity="MEDIUM",
                        pass_name="Correctness",
                        rule_id="FE-HOOK-CLEANUP",
                        category="CORRECTNESS",
                        confidence=86,
                        verification_status="LIKELY",
                        repo=repo,
                        filename=fname,
                        line=hit_ln,
                        pr_id=pr_id,
                        title=f"`useEffect` registers `{reg_call}` without `{clean_call}` cleanup",
                        why=f"Registering `{reg_call}` in `useEffect` without returning a `{clean_call}` cleanup leaks listeners/timers across unmounts and re-renders.",
                        action=f"Return a cleanup callback calling `{clean_call}` from the `useEffect` hook.",
                        evidence_tier="T2",
                        snippet=ctx.slice_hunk_snippet(h, hit_ln),
                        draft_comment=f"Should this `useEffect` return a cleanup function calling `{clean_call}` to avoid leaking on unmount?",
                    )
                    break

        if check_storage:
            for h in hunks:
                for a in h.get("added", []):
                    txt = str(a["text"])
                    if txt.strip().startswith(("//", "/*", "*")):
                        continue
                    if FE_STORAGE_RE.search(txt):
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="Quality & standards",
                            rule_id="FE-STORAGE",
                            category="QUALITY",
                            repo=repo,
                            filename=fname,
                            line=int(a["line"]),
                            pr_id=pr_id,
                            title="Direct browser `sessionStorage`/`localStorage` usage",
                            why="Ad-hoc `sessionStorage`/`localStorage` usage can leak state across tabs or accounts and bypass state management.",
                            action="Verify whether component state, URL params, or cache store should own this state instead.",
                            evidence_tier="T3",
                            snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                            draft_comment="Do we need `sessionStorage`/`localStorage` here, or can we keep this in component/cache state?",
                        )
                        break

        for h in hunks:
            for a in h.get("added", []):
                if FE_TYPE_ESCAPE_RE.search(a["text"]):
                    fe_type_escapes.append(
                        {
                            "pr_id": pr_id,
                            "repo": repo,
                            "file": fname,
                            "line": int(a["line"]),
                            "snippet": ctx.slice_hunk_snippet(h, int(a["line"])),
                        }
                    )
                    break

        for h in hunks:
            for a in h.get("added", []):
                txt = str(a["text"])
                if not txt.strip().startswith(("//", "/*", "*")) and FE_CONSOLE_RE.search(txt):
                    fe_console_hits.append(
                        {
                            "pr_id": pr_id,
                            "repo": repo,
                            "file": fname,
                            "line": int(a["line"]),
                            "snippet": ctx.slice_hunk_snippet(h, int(a["line"])),
                        }
                    )
                    break

    if fe_type_escapes:
        e0 = fe_type_escapes[0]
        flist = ", ".join(f"`{x['file'].split('/')[-1]}:{x['line']}`" for x in fe_type_escapes[:5])
        ctx.add_finding(
            severity="MEDIUM",
            pass_name="Quality & standards",
            rule_id="FE-TYPE-ESCAPE",
            category="QUALITY",
            repo=e0["repo"],
            filename=e0["file"],
            line=e0["line"],
            pr_id=e0["pr_id"],
            title=f"TypeScript/lint escape hatches found ({len(fe_type_escapes)} file(s))",
            why=f"Found `as any`, `@ts-ignore`, or `eslint-disable` in {flist}. Unjustified type escapes hide contract drift.",
            action="Confirm each escape hatch is necessary or replace with properly narrowed types.",
            evidence_tier="T4",
            snippet=e0["snippet"],
            draft_comment="Can we narrow these types instead of using `as any` / `@ts-ignore` / `eslint-disable`?",
        )

    if fe_console_hits:
        c0 = fe_console_hits[0]
        flist = ", ".join(f"`{x['file'].split('/')[-1]}:{x['line']}`" for x in fe_console_hits[:5])
        ctx.add_finding(
            severity="MEDIUM",
            pass_name="Quality & standards",
            rule_id="FE-CONSOLE-DEBUG",
            category="QUALITY",
            repo=c0["repo"],
            filename=c0["file"],
            line=c0["line"],
            pr_id=c0["pr_id"],
            title=f"Debug `console.log` / `debugger` left in production FE code ({len(fe_console_hits)} file(s))",
            why=f"Debug output left in production files ({flist}) can leak internal payloads or clutter browser logs.",
            action="Remove stray `console.log` / `debugger` statements before merging.",
            evidence_tier="T4",
            snippet=c0["snippet"],
            draft_comment="Looks like a debug `console.log`/`debugger` was left in — can we remove it?",
        )


def run_quality_probes(ctx: ProbeContext) -> None:
    cfg = ctx.stack_config("ts_react")
    if not cfg.get("check_hex_colors", True):
        return

    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(fentry.get("filename") or "")
        if not fname.lower().endswith(TS_JS_EXTS):
            continue
        if re.search(r"(theme|token|palette|colors)\.(ts|tsx|js|jsx)$", fname, re.IGNORECASE):
            continue
        if re.search(r"\.(test|spec)\.(ts|tsx|js|jsx)$", fname):
            continue

        hex_hits: List[Tuple[int, str, Dict]] = []
        for h in ctx.get_file_hunks(fentry):
            for a in h.get("added", []):
                t = str(a["text"])
                if t.strip().startswith("//"):
                    continue
                m = FE_HEX_COLOR_RE.search(t)
                if m and (
                    len(m.group(0)) >= 8
                    or re.search(r"\b(color|background|bg|border|fill|stroke|sx|style|shadow)\b", t, re.IGNORECASE)
                ):
                    hex_hits.append((int(a["line"]), t, h))
        if hex_hits:
            ln0, _, h0 = hex_hits[0]
            ctx.add_finding(
                rule_id="QUAL-FE-HARDCODED-STYLE",
                severity="LOW",
                category="QUALITY",
                pass_name="Quality & Standards (FE)",
                evidence_tier="T2",
                confidence=76,
                verification_status="LIKELY",
                repo=str(fentry.get("repo") or ""),
                filename=fname,
                line=ln0,
                pr_id=str(fentry.get("pr_id") or ""),
                title=f"Hardcode mã màu hex ({len(hex_hits)} vị trí) thay vì dùng design/theme tokens",
                why="Dùng theme tokens giúp hỗ trợ dark mode và giữ đồng bộ design system.",
                action="Thay các mã màu `#...` bằng theme token tương ứng.",
                draft_comment="Prefer theme/design tokens over hardcoded hex colors so themes stay consistent.",
                snippet=ctx.slice_hunk_snippet(h0, ln0),
            )
