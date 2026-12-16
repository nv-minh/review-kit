#!/usr/bin/env python3
"""Python deterministic stack pack (impact + quality probes).

Reusable starter pack for Python services, FastAPI/Django/Flask apps, and scripts:
  - Impact track:
      * PY-UNSAFE-EXEC: `eval(`, `exec(`, `pickle.loads(`, `yaml.load(` without SafeLoader, `shell=True`
      * PY-TEST-SKIP: `@pytest.mark.skip` / `@unittest.skip` without reason
  - Quality track:
      * QUAL-PY-BARE-EXCEPT: bare `except:` swallowing SystemExit / KeyboardInterrupt
      * QUAL-PY-MUTABLE-DEFAULT: mutable list/dict/set default argument in `def`
      * QUAL-PY-DEBUGGER: `breakpoint()` or `pdb.set_trace()` left in prod code
"""

from __future__ import annotations

import re

from core import regex_guard
from packs.stacks import ProbeContext

# Bare `eval(`/`exec(` only: `model.eval()` (torch), `session.exec(...)` (SQLModel) are method calls, not
# the builtins. Every alternative is a single linear pass; nothing here uses nested quantifiers.
PY_BARE_EXEC_RE = re.compile(r"(?<![.\w])(?:eval|exec)\s*\(")
PY_PICKLE_RE = re.compile(r"\b(?:c?[pP]ickle|marshal|dill|shelve)\.(?:loads?|open)\s*\(")
PY_YAML_LOAD_RE = re.compile(r"\byaml\.load\s*\(")
PY_YAML_SAFE_RE = re.compile(r"\b(?:Safe|CSafe|Base|CBase)Loader\b")
PY_SHELL_TRUE_RE = re.compile(r"\bshell\s*=\s*True\b")
PY_SUBPROCESS_OPEN_RE = re.compile(r"\b(?:subprocess\.[A-Za-z_]+|Popen|check_output|check_call)\s*\(")
MAX_SCAN_LINE_LEN = regex_guard.MAX_LINE_LEN


def py_unsafe_exec_kind(txt: str, *, prev_lines: tuple = ()) -> str:
    """Return a short label when the line contains unsafe dynamic execution, else ''.

    `prev_lines` are the preceding added lines of the same hunk, used to attribute a `shell=True`
    on a continuation line to an open `subprocess.*(` call.
    """
    txt = txt[:MAX_SCAN_LINE_LEN]
    if PY_BARE_EXEC_RE.search(txt):
        return "eval/exec"
    if PY_PICKLE_RE.search(txt):
        return "pickle"
    m = PY_YAML_LOAD_RE.search(txt)
    if m and not PY_YAML_SAFE_RE.search(txt, m.end()):
        return "yaml.load"
    if PY_SHELL_TRUE_RE.search(txt):
        if PY_SUBPROCESS_OPEN_RE.search(txt):
            return "shell=True"
        for prev in prev_lines:
            prev = prev[:MAX_SCAN_LINE_LEN]
            if PY_SUBPROCESS_OPEN_RE.search(prev) and prev.count("(") > prev.count(")"):
                return "shell=True"
    return ""


PY_TEST_SKIP_RE = re.compile(r"@(?:pytest\.mark\.skip|unittest\.skip)\s*(?:\(\s*\)|$)")
PY_BARE_EXCEPT_RE = re.compile(r"^\s*except\s*:")
PY_MUTABLE_DEFAULT_RE = re.compile(r"^\s*(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*=\s*(?:\[\s*\]|\{\s*\}|set\(\s*\))")
PY_DEBUGGER_RE = re.compile(r"\b(?:breakpoint\s*\(|pdb\.set_trace\s*\(|ipdb\.set_trace\s*\()")
PY_HTTP_CALL_RE = re.compile(
    r"\b(?:requests\.(?:get|post|put|patch|delete|head|options|request)|urllib\.request\.urlopen)\s*\("
)
PY_EXCEPT_HEADER_RE = re.compile(r"^(\s*)except\b[^:\n]*:\s*$")


def run_impact_probes(ctx: ProbeContext) -> None:
    for f in ctx.logic_files:
        repo = str(f.get("repo", ""))
        fname = str(f.get("filename", ""))
        lid = str(f.get("layer_id", ""))
        pr_id = str(f.get("pr_id", ""))
        if lid == "L8" or not fname.lower().endswith(".py"):
            continue
        hunks = ctx.get_file_hunks(f)
        if not hunks:
            continue

        if lid == "L7":
            for h in hunks:
                for a in h.get("added", []):
                    if PY_TEST_SKIP_RE.search(a["text"]):
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="Test adequacy",
                            rule_id="PY-TEST-SKIP",
                            category="TEST",
                            repo=repo,
                            filename=fname,
                            line=int(a["line"]),
                            pr_id=pr_id,
                            title="Skipped Python test without tracking reason",
                            why="Unconditional `@pytest.mark.skip` / `@unittest.skip` silently drops test coverage.",
                            action="Re-enable the test or document a tracking ticket in `reason=...`.",
                            evidence_tier="T4",
                            snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                            draft_comment="This test is unconditionally skipped — can we re-enable it or link a tracking issue in `reason=`?",
                        )
                        break
            continue

        for h in hunks:
            added_texts = [str(x["text"]) for x in h.get("added", [])]
            for idx_u, a in enumerate(h.get("added", [])):
                txt = str(a["text"])
                if txt.strip().startswith("#"):
                    continue
                if py_unsafe_exec_kind(txt, prev_lines=tuple(added_texts[max(0, idx_u - 6) : idx_u])):
                    ctx.add_finding(
                        severity="HIGH",
                        pass_name="Security",
                        rule_id="PY-UNSAFE-EXEC",
                        category="SECURITY",
                        confidence=78,
                        verification_status="LIKELY",
                        repo=repo,
                        filename=fname,
                        line=int(a["line"]),
                        pr_id=pr_id,
                        title="Unsafe dynamic execution / deserialization / shell=True in Python",
                        why="Direct `eval`/`exec`/`pickle.loads`/`yaml.load` (unsafe) or `subprocess(..., shell=True)` exposes code-execution or command-injection risk.",
                        action="Use safe alternatives (`ast.literal_eval`, `yaml.safe_load`, JSON, or list-arg subprocess without `shell=True`).",
                        evidence_tier="T4",
                        snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                        draft_comment="Can we replace this unsafe `eval`/`pickle`/`yaml.load`/`shell=True` call with a safe alternative?",
                    )
                    break

        # PY-REQUESTS-NO-TIMEOUT: outbound requests.* / urlopen without timeout=
        found_no_timeout = False
        for h in hunks:
            added_list = list(h.get("added", []))
            for idx_a, a in enumerate(added_list):
                txt = str(a["text"])
                if txt.strip().startswith("#"):
                    continue
                if PY_HTTP_CALL_RE.search(txt):
                    # Inspect the call span (up to 6 lines if multi-line call)
                    window = "\n".join(str(x["text"]) for x in added_list[idx_a : idx_a + 6])
                    if not re.search(r"\btimeout\s*=", window):
                        ln = int(a["line"])
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="Reliability",
                            rule_id="PY-REQUESTS-NO-TIMEOUT",
                            category="CORRECTNESS",
                            confidence=94,
                            verification_status="PROVEN",
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title="Outbound Python HTTP call missing explicit `timeout=`",
                            why="`requests.*` and `urllib.request.urlopen` wait indefinitely by default if the remote host stalls, exhausting worker threads.",
                            action="Pass an explicit `timeout=` (e.g. `timeout=10` or `timeout=(3, 10)`).",
                            evidence_tier="T4",
                            snippet=ctx.slice_hunk_snippet(h, ln),
                            draft_comment="Please pass an explicit `timeout=` to this HTTP call so workers cannot hang indefinitely on a slow upstream.",
                        )
                        found_no_timeout = True
                        break
            if found_no_timeout:
                break


def run_quality_probes(ctx: ProbeContext) -> None:
    for fentry in ctx.logic_files:
        lid = str(fentry.get("layer_id") or "")
        if lid in ("L7", "L8"):
            continue
        fname = str(fentry.get("filename") or "")
        if not fname.lower().endswith(".py"):
            continue

        hunks = ctx.get_file_hunks(fentry)
        repo = str(fentry.get("repo") or "")
        pr_id = str(fentry.get("pr_id") or "")

        for h in hunks:
            for a in h.get("added", []):
                txt = str(a["text"])
                if txt.strip().startswith("#"):
                    continue
                if PY_BARE_EXCEPT_RE.match(txt):
                    ctx.add_finding(
                        rule_id="QUAL-PY-BARE-EXCEPT",
                        severity="MEDIUM",
                        category="QUALITY",
                        pass_name="Quality & Standards (Python)",
                        evidence_tier="T3",
                        confidence=90,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=int(a["line"]),
                        pr_id=pr_id,
                        title="Bare `except:` catches SystemExit & KeyboardInterrupt",
                        why="Bare `except:` swallows unexpected system exceptions and hides real bugs.",
                        action="Catch specific exception types (or at minimum `except Exception:`).",
                        draft_comment="Avoid bare `except:` here — catch a specific exception type (or `except Exception:`).",
                        snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                    )
                    break

        for h in hunks:
            for a in h.get("added", []):
                txt = str(a["text"])
                if txt.strip().startswith("#"):
                    continue
                if PY_MUTABLE_DEFAULT_RE.match(txt):
                    ctx.add_finding(
                        rule_id="QUAL-PY-MUTABLE-DEFAULT",
                        severity="HIGH",
                        category="CORRECTNESS",
                        pass_name="Quality & Standards (Python)",
                        evidence_tier="T4",
                        confidence=95,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=int(a["line"]),
                        pr_id=pr_id,
                        title="Mutable default argument (`[]`/`{}`/`set()`) in Python function definition",
                        why="Mutable defaults are evaluated once at import time and shared across every call, causing subtle cross-request state leaks.",
                        action="Default to `None` and initialize inside the function body.",
                        draft_comment="Mutable default arguments are shared across calls in Python — let's default to `None` and initialize inside the function.",
                        snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                    )
                    break

        for h in hunks:
            for a in h.get("added", []):
                txt = str(a["text"])
                if txt.strip().startswith("#"):
                    continue
                if PY_DEBUGGER_RE.search(txt):
                    ctx.add_finding(
                        rule_id="QUAL-PY-DEBUGGER",
                        severity="HIGH",
                        category="QUALITY",
                        pass_name="Quality & Standards (Python)",
                        evidence_tier="T4",
                        confidence=96,
                        verification_status="PROVEN",
                        repo=repo,
                        filename=fname,
                        line=int(a["line"]),
                        pr_id=pr_id,
                        title="Interactive debugger (`breakpoint()` / `pdb`) left in production code",
                        why="Leftover debugger calls halt production workers or CI runs.",
                        action="Remove `breakpoint()` / `pdb.set_trace()` before merging.",
                        draft_comment="Looks like a debug `breakpoint()`/`pdb` call was left in — please remove it before merge.",
                        snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                    )
                    break

        # PY-SILENT-EXCEPT-PASS: `except ...:` immediately followed by uncommented `pass`
        found_silent = False
        for h in hunks:
            added_list = list(h.get("added", []))
            for idx_a, a in enumerate(added_list):
                txt = str(a["text"])
                m = PY_EXCEPT_HEADER_RE.match(txt)
                if not m:
                    continue
                if PY_BARE_EXCEPT_RE.match(txt):
                    continue  # already flagged by QUAL-PY-BARE-EXCEPT
                base_indent = len(m.group(1))
                for nxt in added_list[idx_a + 1 : idx_a + 3]:
                    ntxt = str(nxt["text"])
                    if not ntxt.strip():
                        continue
                    nindent = len(ntxt) - len(ntxt.lstrip(" "))
                    if nindent > base_indent and ntxt.strip() == "pass":
                        ln = int(a["line"])
                        ctx.add_finding(
                            rule_id="PY-SILENT-EXCEPT-PASS",
                            severity="MEDIUM",
                            category="CORRECTNESS",
                            pass_name="Quality & Standards (Python)",
                            evidence_tier="T3",
                            confidence=88,
                            verification_status="PROVEN",
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title="Silent `except ...: pass` swallows exception without logging or rationale",
                            why="Swallowing exceptions silently hides runtime failures and makes production incidents hard to diagnose.",
                            action="Log the exception, handle it explicitly, or add an inline comment explaining why ignoring it is safe.",
                            draft_comment="This `except ...: pass` silently ignores the error — can we log it or add a short comment explaining why it is safe to ignore?",
                            snippet=ctx.slice_hunk_snippet(h, ln),
                        )
                        found_silent = True
                    break
                if found_silent:
                    break
            if found_silent:
                break
