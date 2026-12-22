"""Shared helpers for stack pack tests: build synthetic diffs and run the real probe pipeline."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core import diff_slicer, probe_runner, rk_common as rk  # noqa: E402


def new_file_diff(fname: str, lines: List[str]) -> str:
    body = "".join("+" + line + "\n" for line in lines)
    return (
        f"diff --git a/{fname} b/{fname}\nnew file mode 100644\n--- /dev/null\n"
        f"+++ b/{fname}\n@@ -0,0 +1,{len(lines)} @@\n{body}"
    )


def edit_diff(fname: str, lines: List[str], *, start: int = 10, func: str = "") -> str:
    """A change inside an existing file: lines that start with `+` are added, the others were there before."""
    added = sum(ln.startswith("+") for ln in lines)
    body = "".join((ln if ln.startswith("+") else " " + ln) + "\n" for ln in lines)
    return (
        f"diff --git a/{fname} b/{fname}\n--- a/{fname}\n+++ b/{fname}\n"
        f"@@ -{start},{len(lines) - added} +{start},{len(lines)} @@ {func}\n{body}"
    )


def run_diff(diff: str, *, profile: str = "default") -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    rules = rk.load_rules(profile=profile)
    meta = {
        "owner": "o", "repo": "r", "number": 1, "id": "r#1", "title": "t",
        "author": "a", "base": "main", "head": "h", "body": "",
    }
    sliced = diff_slicer.slice_diff_texts([(meta, diff)], rules)
    impact = probe_runner.run_probes(sliced, rules, enable_local_repo_grep=False)
    quality = probe_runner.run_quality_probes(sliced, rules)
    return list(impact["findings"]) + list(quality["findings"]), impact


def scan(fname: str, lines: List[str], *, only: Optional[Tuple[str, ...]] = None) -> List[Dict[str, Any]]:
    findings, _ = run_diff(new_file_diff(fname, lines))
    if only:
        findings = [f for f in findings if any(f["rule_id"].startswith(p) for p in only)]
    return findings


def rule_ids(findings: List[Dict[str, Any]]) -> List[str]:
    return [f["rule_id"] for f in findings]
