#!/usr/bin/env python3
"""Fail-closed Multi-Harness Installer for Review Kit v3.

Manages clean, reversible links across AI coding harnesses & shell PATH:
  - `--target cli`:         ~/.local/bin/rk -> <KIT_ROOT>/bin/rk
  - `--target claude`:      ~/.claude/skills/rk-* -> <KIT_ROOT>/skills/rk-*
  - `--target antigravity`: ~/.gemini/config/plugins/review-kit/ (plugin.json + symlinked skills/rk-*)
  - `--target project`:     <project-dir>/.agents/skills/rk-* -> <KIT_ROOT>/skills/rk-*
  - `--target all`:         cli + claude + antigravity

Dry-run by default; pass `--apply` to create/remove links.
Refuses to overwrite any foreign file or foreign symlink.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from core import profile_loader as pl

KIT_ROOT = pl.KIT_ROOT
SKILLS_ROOT = KIT_ROOT / "skills"
BIN_RK = KIT_ROOT / "bin" / "rk"

SKILLS = [
    "rk-onboard",
    "rk-triage",
    "rk-orchestrator",
    "rk-spec",
    "rk-brief",
    "rk-map",
    "rk-impact",
    "rk-biz",
    "rk-quality",
    "rk-audit",
    "rk-sec",
    "rk-judge",
    "rk-cockpit",
]


def _default_cli_dir() -> Path:
    return Path(os.environ.get("REVIEW_KIT_BIN_DIR", "~/.local/bin")).expanduser()


def _default_claude_dir() -> Path:
    return Path(os.environ.get("CLAUDE_CONFIG_DIR", "~/.claude")).expanduser()


def _default_antigravity_plugins_dir() -> Path:
    return Path(os.environ.get("ANTIGRAVITY_PLUGINS_DIR", "~/.gemini/config/plugins")).expanduser()


def _is_owned_symlink(target: Path, owned_root: Path) -> bool:
    if not target.is_symlink():
        return False
    try:
        resolved = target.resolve(strict=False)
        root_resolved = owned_root.resolve(strict=False)
        return resolved == root_resolved or str(resolved).startswith(str(root_resolved) + os.sep)
    except OSError:
        return False


def _inspect_link(name: str, src: Path, dst: Path, owned_root: Path) -> Dict[str, str]:
    if not src.exists():
        state = "missing-source"
    elif dst.is_symlink():
        if dst.resolve(strict=False) == src.resolve(strict=False):
            state = "linked"
        elif _is_owned_symlink(dst, owned_root):
            state = "linked-other-kit-path"
        else:
            state = "conflict-foreign-symlink"
    elif dst.exists():
        state = "conflict-existing-entry"
    else:
        state = "unlinked"
    return {"item": name, "state": state, "src": str(src), "dst": str(dst)}


def inspect_target(
    target: str,
    *,
    cli_dir: Path,
    claude_dir: Path,
    ag_plugins_dir: Path,
    project_dir: Optional[Path] = None,
    kit_root: Path = KIT_ROOT,
) -> List[Dict[str, str]]:
    skills_root = kit_root / "skills"
    bin_rk = kit_root / "bin" / "rk"
    rows: List[Dict[str, str]] = []

    if target == "cli":
        rows.append(_inspect_link("cli:rk", bin_rk, cli_dir / "rk", kit_root))
    elif target == "claude":
        dest = claude_dir / "skills"
        for s in SKILLS:
            rows.append(_inspect_link(f"claude:{s}", skills_root / s, dest / s, skills_root))
    elif target == "antigravity":
        pdir = ag_plugins_dir / "review-kit"
        manifest = pdir / "plugin.json"
        tpl = kit_root / "plugin.json.template"
        if manifest.is_file() and not manifest.is_symlink():
            try:
                raw = json.loads(manifest.read_text(encoding="utf-8"))
                expected = json.loads(tpl.read_text(encoding="utf-8")) if tpl.is_file() else {}
                if raw.get("name") != "review-kit":
                    mstate = "conflict-existing-entry"
                elif raw != expected:
                    mstate = "outdated-manifest"
                else:
                    mstate = "linked"
            except Exception:
                mstate = "conflict-existing-entry"
        elif manifest.is_symlink():
            mstate = "conflict-foreign-symlink"
        else:
            mstate = "unlinked"
        rows.append(
            {
                "item": "antigravity:plugin.json",
                "state": mstate,
                "src": str(kit_root / "plugin.json.template"),
                "dst": str(manifest),
            }
        )
        for s in SKILLS:
            rows.append(
                _inspect_link(
                    f"antigravity:{s}",
                    skills_root / s,
                    pdir / "skills" / s,
                    skills_root,
                )
            )
    elif target == "project":
        if project_dir is None:
            raise ValueError("--project-dir is required when --target includes 'project'")
        dest = project_dir / ".agents" / "skills"
        for s in SKILLS:
            rows.append(_inspect_link(f"project:{s}", skills_root / s, dest / s, skills_root))
    return rows


def expand_targets(raw_targets: str) -> List[str]:
    parts = [p.strip().lower() for p in raw_targets.split(",") if p.strip()]
    out: List[str] = []
    for p in parts:
        if p == "all":
            for t in ("cli", "claude", "antigravity"):
                if t not in out:
                    out.append(t)
        elif p in ("cli", "claude", "antigravity", "project"):
            if p not in out:
                out.append(p)
        else:
            raise ValueError(f"unsupported install target {p!r} (expected cli|claude|antigravity|project|all)")
    return out or ["cli", "claude", "antigravity"]
