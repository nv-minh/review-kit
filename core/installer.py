#!/usr/bin/env python3
"""Fail-closed Multi-Harness Installer for Review Kit v3.

Manages clean, reversible links across AI coding harnesses & shell PATH:
  - `--target cli`:         ~/.local/bin/rk -> <KIT_ROOT>/bin/rk
  - `--target claude`:      ~/.claude/skills/rk-* -> <KIT_ROOT>/skills/rk-*, ~/.claude/agents/rk-lens.md -> <KIT_ROOT>/agents/rk-lens.md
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
AGENTS = ["rk-lens"]  # what Claude Code starts for one lens. A general agent begins with all tools and all instructions of its user


def _default_cli_dir() -> Path:
    return Path(os.environ.get("REVIEW_KIT_BIN_DIR", "~/.local/bin")).expanduser()


def _default_claude_dir() -> Path:
    return Path(os.environ.get("CLAUDE_CONFIG_DIR", "~/.claude")).expanduser()


def _default_antigravity_plugins_dir() -> Path:
    return Path(os.environ.get("ANTIGRAVITY_PLUGINS_DIR", "~/.gemini/config/plugins")).expanduser()


def _link_target(link: Path) -> Optional[Path]:
    """One-hop, normalised symlink target. Never follows further links and works on dangling links."""
    try:
        raw = os.readlink(link)
    except OSError:
        return None
    p = Path(raw)
    if not p.is_absolute():
        p = link.parent / p
    return Path(os.path.normpath(str(p)))


def _under(path: Path, root: Path) -> bool:
    return path == root or str(path).startswith(str(root) + os.sep)


def _is_owned_symlink(target: Path, owned_root: Path) -> bool:
    if not target.is_symlink():
        return False
    hop = _link_target(target)
    if hop is not None and _under(hop, owned_root):
        return True
    try:
        resolved = target.resolve(strict=False)
        root_resolved = owned_root.resolve(strict=False)
        return _under(resolved, root_resolved)
    except OSError:
        return False


def _is_stale_owned_symlink(dst: Path, src: Path) -> bool:
    """A dangling link that used to point at this item in a kit checkout that has since moved.

    Only dangling links qualify, and only when the link target ends with the same
    `<parent>/<name>` as the item we would install (`bin/rk`, `skills/rk-*`).
    """
    if not dst.is_symlink() or dst.exists():
        return False
    hop = _link_target(dst)
    if hop is None or len(hop.parts) < 2:
        return False
    return hop.parts[-2:] == (src.parent.name, src.name)


def _inspect_link(name: str, src: Path, dst: Path, owned_root: Path) -> Dict[str, str]:
    if not src.exists():
        state = "missing-source"
    elif dst.is_symlink():
        if dst.resolve(strict=False) == src.resolve(strict=False):
            state = "linked"
        elif _is_owned_symlink(dst, owned_root):
            state = "linked-other-kit-path"
        elif _is_stale_owned_symlink(dst, src):
            state = "stale-link"
        else:
            state = "conflict-foreign-symlink"
    elif dst.exists():
        state = "conflict-existing-entry"
    else:
        state = "unlinked"
    return {"item": name, "state": state, "src": str(src), "dst": str(dst), "root": str(owned_root)}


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
        for folder, names in (("skills", SKILLS), ("agents", [f"{name}.md" for name in AGENTS])):
            rows += [_inspect_link(f"claude:{name}", kit_root / folder / name, claude_dir / folder / name, kit_root / folder) for name in names]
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


def link_targets(
    targets: Sequence[str],
    *,
    apply: bool = False,
    cli_dir: Path,
    claude_dir: Path,
    ag_plugins_dir: Path,
    project_dir: Optional[Path] = None,
    kit_root: Path = KIT_ROOT,
) -> Tuple[int, List[str]]:
    all_rows: List[Dict[str, str]] = []
    for t in targets:
        all_rows.extend(
            inspect_target(
                t,
                cli_dir=cli_dir,
                claude_dir=claude_dir,
                ag_plugins_dir=ag_plugins_dir,
                project_dir=project_dir,
                kit_root=kit_root,
            )
        )
    conflicts = [r for r in all_rows if r["state"].startswith(("conflict-", "missing-"))]
    if conflicts:
        return 2, [f"REFUSED: {r['item']} -> {r['state']} ({r['dst']})" for r in conflicts]

    actions: List[str] = []
    for r in all_rows:
        if r["state"] == "linked":
            actions.append(f"ok (already linked): {r['item']}")
            continue
        dst = Path(r["dst"])
        src = Path(r["src"])
        if r["item"] == "antigravity:plugin.json":
            if apply:
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
                actions.append(f"wrote: {dst}")
            else:
                actions.append(f"[dry-run] would write: {dst}")
            continue
        if apply:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_symlink():
                dst.unlink()
            dst.symlink_to(src)
            actions.append(f"linked: {dst} -> {src}")
        else:
            actions.append(f"[dry-run] would link: {dst} -> {src}")
    return 0, actions


def unlink_targets(
    targets: Sequence[str],
    *,
    apply: bool = False,
    cli_dir: Path,
    claude_dir: Path,
    ag_plugins_dir: Path,
    project_dir: Optional[Path] = None,
    kit_root: Path = KIT_ROOT,
) -> Tuple[int, List[str]]:
    actions: List[str] = []
    for t in targets:
        rows = inspect_target(
            t,
            cli_dir=cli_dir,
            claude_dir=claude_dir,
            ag_plugins_dir=ag_plugins_dir,
            project_dir=project_dir,
            kit_root=kit_root,
        )
        for r in rows:
            dst = Path(r["dst"])
            if r["item"] == "antigravity:plugin.json":
                if r["state"] in ("linked", "outdated-manifest"):
                    if apply:
                        dst.unlink()
                        actions.append(f"removed: {dst}")
                    else:
                        actions.append(f"[dry-run] would remove: {dst}")
                continue
            if _is_owned_symlink(dst, Path(r["root"])) or r["state"] == "stale-link":
                if apply:
                    dst.unlink()
                    actions.append(f"unlinked: {dst}")
                else:
                    actions.append(f"[dry-run] would unlink: {dst}")
            elif dst.exists() or dst.is_symlink():
                actions.append(f"skipped (not owned by review-kit): {dst}")
            else:
                actions.append(f"absent: {r['item']}")
    return 0, actions


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Manage Review Kit v3 CLI, Claude Code, Antigravity Plugin, and project skill links."
    )
    ap.add_argument("action", choices=["status", "link", "unlink"])
    ap.add_argument(
        "--target",
        default="all",
        help="Comma-separated targets: cli, claude, antigravity, project, or all (default: all)",
    )
    ap.add_argument("--cli-dir", default=str(_default_cli_dir()), help="CLI bin directory (default: ~/.local/bin)")
    ap.add_argument("--claude-dir", default=str(_default_claude_dir()), help="Claude config dir (default: ~/.claude)")
    ap.add_argument(
        "--antigravity-plugins-dir",
        default=str(_default_antigravity_plugins_dir()),
        help="Antigravity plugins dir (default: ~/.gemini/config/plugins)",
    )
    ap.add_argument("--project-dir", help="Target project root when --target includes 'project'")
    ap.add_argument("--apply", action="store_true", help="Apply filesystem changes (default is dry-run)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    targets = expand_targets(args.target)
    cli_dir = Path(args.cli_dir).expanduser()
    claude_dir = Path(args.claude_dir).expanduser()
    ag_dir = Path(args.antigravity_plugins_dir).expanduser()
    proj_dir = Path(args.project_dir).expanduser() if args.project_dir else None

    if args.action == "status":
        for t in targets:
            for r in inspect_target(
                t, cli_dir=cli_dir, claude_dir=claude_dir, ag_plugins_dir=ag_dir, project_dir=proj_dir
            ):
                print(f"{r['item']:30s} {r['state']:24s} {r['dst']}")
        return 0
    if args.action == "link":
        code, lines = link_targets(
            targets,
            apply=args.apply,
            cli_dir=cli_dir,
            claude_dir=claude_dir,
            ag_plugins_dir=ag_dir,
            project_dir=proj_dir,
        )
        for ln in lines:
            print(ln)
        return code
    if args.action == "unlink":
        code, lines = unlink_targets(
            targets,
            apply=args.apply,
            cli_dir=cli_dir,
            claude_dir=claude_dir,
            ag_plugins_dir=ag_dir,
            project_dir=proj_dir,
        )
        for ln in lines:
            print(ln)
        return code
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
