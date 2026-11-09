#!/usr/bin/env python3
"""CLI wrapper for Review Kit v3 Impact Probes (delegates to `core.probe_runner`)."""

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

run_probes = pr.run_probes
synthesize_review_board = pr.synthesize_review_board


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Run deterministic Review Kit impact probes on a diff slice.")
    ap.add_argument("slice_json", help="Path to review-kit.slice.v1 JSON produced by `rk slice`")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile (path to rules/profile JSON)")
    ap.add_argument("--workspace", help="Optional local workspace root containing git clones")
    ap.add_argument("--no-local-grep", action="store_true", help="Disable local clone read-only grep")
    ap.add_argument("--out", help="Write probe JSON to path (default: stdout unless --emit-review set)")
    ap.add_argument("--emit-review", help="Also synthesize a complete review-kit.board.v1 JSON")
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
        pr_refs=slice_data.get("prs") or (),
    )
    probe = pr.run_probes(
        slice_data,
        rules,
        workspace_root=Path(args.workspace) if args.workspace else None,
        enable_local_repo_grep=not args.no_local_grep,
    )

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(probe, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(
            f"probe written: {out_path} ({len(probe['findings'])} deterministic finding(s), "
            f"profile={probe['profile_id']}, stacks={probe['active_stacks']})"
        )

    if args.emit_review:
        board = pr.synthesize_review_board(slice_data, probe, rules)
        errs = rk.validate_review_payload(board, low_cap=int(rules.get("low_cap", 5)))
        if errs:
            sys.stderr.write("review board schema validation failed:\n- " + "\n- ".join(errs) + "\n")
            return 2
        rev_path = Path(args.emit_review)
        rev_path.parent.mkdir(parents=True, exist_ok=True)
        rev_path.write_text(json.dumps(board, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        sc = board["summary"]["severity_counts"]
        print(
            f"review board JSON written: {rev_path} "
            f"(verdict={board['verdict']['status']}, "
            f"BLOCKER={sc['BLOCKER']} CRIT={sc['CRITICAL']} HIGH={sc['HIGH']} "
            f"MED={sc['MEDIUM']} LOW={sc['LOW']})"
        )
    elif not args.out:
        print(json.dumps(probe, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
