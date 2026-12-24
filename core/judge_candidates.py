#!/usr/bin/env python3
"""`rk candidates`: the findings that `rk-judge` has to check (`judge-candidates.json` in the folder of the run).

The files of the lenses are mostly tables that the judge does not need, and whoever reads a file pays for all of it. So this step picks the
findings that are severe enough for the tier, each with the name that a verdict has to use. The other findings are one line each: the judge
only looks there for a second report of the same defect.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from core import findings_verifier as fv
from core import rk_common as rk

FILE = "judge-candidates.json"
# How to fix it and what to write to the author say nothing about whether a finding is true, and the name of a candidate tells who reports it.
# Everything else goes to the judge, also a field that only one lens knows, such as `exploit_scenario` or `spec_refs`.
NOT_FOR_THE_JUDGE = {"id", "finding_id", "origin", "source", "action", "draft_comment", "comment_kind", "pass_name", "verification_status"}


def _shown(finding: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in finding.items() if key not in NOT_FOR_THE_JUDGE and value not in (None, "", [], {})}


def pick(run: Path) -> Dict[str, Any]:
    """The findings of a run in two lists: to check, and only to compare with."""
    pack, probe, quality, security = (
        rk.load_json_object(path, name) if path.is_file() else {} for name in ("llm-pack", "probe", "quality", "security") for path in [run / f"{name}.json"]
    )
    tier = str((pack.get("routing") or {}).get("tier") or "standard")
    lenses = [rk.load_json_object(path, "lens JSON") for path in sorted(run.glob("lens-*.json"))]
    found = [{**f, "severity": str(f.get("severity") or "MEDIUM").upper(), "category": rk.infer_finding_category(f)} for f in fv.all_candidates(probe, quality, security, lenses)]
    found.sort(key=lambda f: rk.SEVERITY_RANK.get(f["severity"], len(rk.SEVERITY_RANK)))
    named = [(fv._finding_name(f["origin"], str(f["source"]), f.get("id")).strip("`"), f) for f in found]
    return {
        "schema": "review-kit.candidates.v1",
        "tier": tier,
        "candidates": [{"finding_id": name, **_shown(f)} for name, f in named if rk.needs_judge(f, tier)],
        "others": [
            f"{name} {f['severity']} {f.get('pr_id') or f.get('repo')} {f.get('file')}:{f.get('line')} {f.get('title')}" for name, f in named if not rk.needs_judge(f, tier)
        ],
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="rk candidates", description=f"Write the findings that rk-judge has to check to `{FILE}` in the folder of the run")
    ap.add_argument("run", type=Path, help="Folder of the run, with the results of the lenses (`lens-*.json`)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    run = parse_args(argv).run
    if not run.is_dir():
        raise rk.ReviewKitError(f"there is no folder {run}")
    found = pick(run)
    out = run / FILE
    rk.atomic_write_text(out, json.dumps(found, ensure_ascii=False, indent=1) + "\n")
    count, others = len(found["candidates"]), len(found["others"])
    print(f"{count} finding{'s' * (count != 1)} for the judge, and {others} other{'s' * (others != 1)}: {out}" if count else f"No finding needs the judge ({others} of a lower severity).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
