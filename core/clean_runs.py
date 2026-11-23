#!/usr/bin/env python3
"""Safe retention cleaner for Review Kit run directories.

Dry-run by default: lists stale run subdirectories beyond `--keep N` (sorted by
modification time, newest kept) and deletes ONLY when `--apply` is passed.
Refuses to touch paths outside `runs_dir`.
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import profile_loader as pl


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        if p.is_file() and not p.is_symlink():
            try:
                total += p.stat().st_size
            except OSError:
                continue
    return total


def _fmt_bytes(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def plan_run_cleanup(
    runs_dir: Path,
    *,
    keep: int = 10,
    protect: Sequence[str] = (),
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if not runs_dir.is_dir():
        return [], []
    protected = {str(p).strip() for p in protect if str(p).strip()}
    entries: List[Dict[str, Any]] = []
    for child in runs_dir.iterdir():
        if not child.is_dir() or child.is_symlink():
            continue
        try:
            mtime = child.stat().st_mtime
        except OSError:
            mtime = 0.0
        entries.append(
            {
                "name": child.name,
                "path": child,
                "mtime": mtime,
                "bytes": _dir_size_bytes(child),
                "protected": child.name in protected,
            }
        )
    entries.sort(key=lambda x: (-x["mtime"], x["name"]))
    kept: List[Dict[str, Any]] = []
    prune: List[Dict[str, Any]] = []
    non_protected_kept = 0
    for e in entries:
        if e["protected"] or non_protected_kept < max(0, int(keep)):
            kept.append(e)
            if not e["protected"]:
                non_protected_kept += 1
        else:
            prune.append(e)
    return kept, prune


def apply_run_cleanup(
    runs_dir: Path,
    *,
    keep: int = 10,
    protect: Sequence[str] = (),
    apply: bool = False,
) -> Dict[str, Any]:
    runs_resolved = runs_dir.resolve()
    kept, prune = plan_run_cleanup(runs_resolved, keep=keep, protect=protect)
    deleted: List[str] = []
    reclaimed = 0
    for item in prune:
        p = item["path"].resolve()
        if p.parent != runs_resolved:
            raise RuntimeError(f"refusing to delete path outside runs_dir: {p}")
        reclaimed += item["bytes"]
        if apply:
            shutil.rmtree(p)
            deleted.append(item["name"])
    return {
        "runs_dir": str(runs_resolved),
        "keep": keep,
        "apply": apply,
        "kept": [k["name"] for k in kept],
        "prune_candidates": [{"name": x["name"], "bytes": x["bytes"]} for x in prune],
        "deleted": deleted,
        "reclaimed_bytes": reclaimed,
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="Clean old review-kit runs (dry-run by default; pass --apply to delete).")
    ap.add_argument("--runs-dir", default=str(pl.get_state_dir() / "runs"), help="Runs directory (default: $REVIEW_KIT_STATE_DIR/runs)")
    ap.add_argument("--keep", type=int, default=10, help="Number of newest runs to keep (default: 10)")
    ap.add_argument("--protect", action="append", default=[], help="Run directory name to always keep (repeatable)")
    ap.add_argument("--apply", action="store_true", help="Actually delete candidate run directories")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    res = apply_run_cleanup(Path(args.runs_dir), keep=args.keep, protect=args.protect, apply=args.apply)
    mode = "APPLIED" if args.apply else "DRY-RUN"
    print(
        f"[{mode}] runs_dir={res['runs_dir']} | kept={len(res['kept'])} | "
        f"prune={len(res['prune_candidates'])} ({_fmt_bytes(res['reclaimed_bytes'])})"
    )
    for item in res["prune_candidates"]:
        verb = "deleted" if args.apply else "would delete"
        print(f"  - {verb}: {item['name']} ({_fmt_bytes(item['bytes'])})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
