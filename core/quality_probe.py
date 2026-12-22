#!/usr/bin/env python3
"""CLI wrapper for Review Kit v3 Quality Probes (delegates to `core.probe_runner`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import probe_runner as pr
from core import rk_common as rk

run_quality_probes = pr.run_quality_probes


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run deterministic Review Kit code-quality probes on a diff slice.")
    ap.add_argument("slice_json", help="Path to review-kit.slice.v1 JSON produced by `rk slice`")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile (path to rules/profile JSON)")
    ap.add_argument("--workspace", help="Optional local workspace root")
    ap.add_argument("--out", help="Write quality lens JSON to path (default: stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    slice_path = Path(args.slice_json)
    if not slice_path.is_file():
        raise rk.ReviewKitError(f"slice file not found: {slice_path}")
    slice_data = json.loads(slice_path.read_text(encoding="utf-8"))
    if not rk._schema_matches(slice_data.get("schema"), "slice"):
        raise rk.ReviewKitError(f"unexpected slice schema: {slice_data.get('schema')!r}")

    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        recorded_id=slice_data.get("profile_id"),
        pr_refs=slice_data.get("prs") or (),
    )
    res = pr.run_quality_probes(
        slice_data,
        rules,
        workspace_root=Path(args.workspace) if args.workspace else None,
    )
    errs = rk.validate_lens_output(res)
    if errs:
        raise rk.ReviewKitError("quality probe output failed validation:\n- " + "\n- ".join(errs))

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(res, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(
            f"quality-probe written: {out_path} ({len(res['findings'])} deterministic finding(s), "
            f"profile={res['profile_id']}, stacks={res['active_stacks']})"
        )
    else:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
