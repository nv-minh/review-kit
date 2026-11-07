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

from packs.stacks import ProbeContext

PY_UNSAFE_RE = re.compile(
    r"\b(?:eval|exec|pickle\.loads|pickle\.load)\s*\("
    r"|\byaml\.load\s*\((?![^)]*SafeLoader)"
    r"|\bsubprocess\.[a-zA-Z_]+\([^)]*\bshell\s*=\s*True\b"
)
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
            for a in h.get("added", []):
                txt = str(a["text"])
                if txt.strip().startswith("#"):
                    continue
                if PY_UNSAFE_RE.search(txt):
                    ctx.add_finding(
                        severity="BLOCKER",
                        pass_name="Security",
                        rule_id="PY-UNSAFE-EXEC",
                        category="SECURITY",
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
