#!/usr/bin/env python3
"""Zero-Token Workspace Onboard Scanner & Profile Draft Firewall for Review Kit v3.1.

Powers the 3-stage AI-assisted onboarding workflow (`rk-onboard`):
  1. `build_onboard_pack(target_path)`:
     Read-only bounded scan of a single git repo or multi-repo workspace emitting
     a compact `review-kit.onboard-pack.v1` JSON (~3-8k tokens) containing repo metadata,
     shallow folder trees, manifest snippets (`go.mod`, `package.json`, `pyproject.toml`,
     `buf.yaml`, `codegen.*`, `Makefile`, Helm/Terraform/workflows), SSOT/linter doc
     inventories, and deterministic `candidate_edges[]`.
  2. `verify_profile_draft(draft, ...)`:
     Deterministic 4-gate firewall for AI-generated profile drafts:
       - Gate 1: Schema & regex compilation (`custom_rules[]` + `proposed_rules[]`)
       - Gate 2: Path & evidence grounding on disk (blocks hallucinated paths)
       - Gate 3: Topology DAG Kahn topological sort & auto-derived config checks
       - Gate 4: Bounded codebase dry-run of declarative rules (hit counts & noise flags)
  3. `apply_profile_draft(draft, ...)`:
     Strips draft-only fields, promotes user-approved `proposed_rules`, computes
     topological `stack_order` & `consumer_map`, and performs non-destructive `--refresh`
     merges that preserve user-curated `brand`, `trackers`, `custom_probes`, and rules.

Python 3.9+ standard library only. Strictly read-only on target repositories.
"""

from __future__ import annotations

import copy
import datetime as dt
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from core import profile_loader as pl
from core import rk_common as rk
from packs.stacks import match_file_glob

GH_REMOTE_RE = re.compile(
    r"(?:git@github\.com:|https?://github\.com/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?$"
)

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "__pycache__",
    ".venv",
    "venv",
    "target",
    "coverage",
    ".terraform",
    ".turbo",
    ".cache",
    "out",
}

LINTER_CONFIG_NAMES = {
    ".eslintrc",
    ".eslintrc.js",
    ".eslintrc.cjs",
    ".eslintrc.json",
    ".eslintrc.yml",
    ".eslintrc.yaml",
    "eslint.config.js",
    "eslint.config.mjs",
    "eslint.config.ts",
    "biome.json",
    ".golangci.yml",
    ".golangci.yaml",
    "ruff.toml",
    ".flake8",
    "mypy.ini",
    ".prettierrc",
    ".prettierrc.json",
    "tsconfig.json",
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "buf.yaml",
    "buf.gen.yaml",
    "sqlc.yaml",
    "sqlc.yml",
}

CODEGEN_RE = re.compile(r"^(?:codegen|graphql\.config|openapi|swagger|buf\.gen)\.", re.I)
MAKEFILE_TARGET_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]{0,48})\s*:(?!=)")
GO_MODULE_RE = re.compile(r"^\s*module\s+(\S+)")
GO_REQ_LINE_RE = re.compile(r"^\s*(?:require\s+)?([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)\s+(v[0-9][^\s]*)")
PY_DEP_RE = re.compile(r"([A-Za-z0-9_.-]+)\s*(?:@|==|>=|<=|~=|!=|>|<|$)")
VALID_SEVERITIES = set(rk.SEVERITY_ORDER)


def discover_repo_dirs(target_path: Path) -> List[Path]:
    """Discover one git repo or all git repos inside a workspace folder (read-only)."""
    root = target_path.expanduser().resolve()
    if not root.is_dir():
        raise rk.ReviewKitError(f"target directory does not exist: {root}")
    if (root / ".git").exists():
        return [root]

    repo_dirs: List[Path] = []
    for child in sorted(root.iterdir()):
        if child.is_dir() and not child.name.startswith(".") and (child / ".git").exists():
            repo_dirs.append(child)
    if not repo_dirs:
        proj_sub = root / "projects"
        if proj_sub.is_dir():
            for child in sorted(proj_sub.iterdir()):
                if child.is_dir() and not child.name.startswith(".") and (child / ".git").exists():
                    repo_dirs.append(child)
    return repo_dirs or [root]


def _git_remote_owner_repo(repo_dir: Path) -> Tuple[str, str]:
    proc = rk.run_cmd(
        ["git", "-C", str(repo_dir.resolve()), "remote", "get-url", "origin"],
        check=False,
        timeout=10,
    )
    if proc.returncode == 0:
        m = GH_REMOTE_RE.search(proc.stdout.strip())
        if m:
            return m.group(1), m.group(2)
    return "", repo_dir.name


def _git_default_branch(repo_dir: Path) -> str:
    proc = rk.run_cmd(
        ["git", "-C", str(repo_dir.resolve()), "symbolic-ref", "--short", "refs/remotes/origin/HEAD"],
        check=False,
        timeout=10,
    )
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip().split("/")[-1]
    return "main"


def _safe_read_text(path: Path, max_bytes: int = 48_000) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
        if b"\x00" in raw[:1024]:
            return ""
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _parse_go_mod(path: Path, rel_file: str) -> Dict[str, Any]:
    txt = _safe_read_text(path, max_bytes=32_000)
    mod_name = ""
    requires: List[str] = []
    for line in txt.splitlines():
        if "// indirect" in line:
            continue
        clean = line.split("//", 1)[0].strip()
        if not clean:
            continue
        if not mod_name:
            mm = GO_MODULE_RE.match(clean)
            if mm:
                mod_name = mm.group(1)
                continue
        rm = GO_REQ_LINE_RE.match(clean)
        if rm:
            dep = rm.group(1)
            if dep not in requires:
                requires.append(dep)
    return {"file": rel_file, "module": mod_name, "requires": requires[:25]}


def _parse_package_json(path: Path, rel_file: str) -> Dict[str, Any]:
    txt = _safe_read_text(path, max_bytes=48_000)
    try:
        data = json.loads(txt)
    except Exception:
        return {"file": rel_file}
    if not isinstance(data, dict):
        return {"file": rel_file}
    deps: Dict[str, str] = {}
    for sec in ("dependencies", "devDependencies", "peerDependencies"):
        sec_d = data.get(sec)
        if isinstance(sec_d, dict):
            for k, v in sec_d.items():
                deps[str(k)] = str(v)

    # Keep high-signal architectural dependencies (frameworks, RPC/GraphQL/OpenAPI, org packages, git/workspace refs)
    interesting: Dict[str, str] = {}
    noisy_scopes = (
        "@types/",
        "@babel/",
        "@storybook/",
        "@testing-library/",
        "@emotion/",
        "@eslint/",
        "@vitejs/",
        "@vitest/",
        "@swc/",
        "@playwright/",
        "@radix-ui/",
        "@mui/",
        "@base-ui/",
    )
    signal_tokens = (
        "react",
        "next",
        "vue",
        "svelte",
        "angular",
        "urql",
        "apollo",
        "graphql",
        "grpc",
        "proto",
        "openapi",
        "swagger",
        "trpc",
        "axios",
        "tanstack",
        "prisma",
        "drizzle",
        "pact",
    )
    for k, v in sorted(deps.items()):
        kl = k.lower()
        vl = v.lower()
        if any(kl.startswith(ns) for ns in noisy_scopes):
            continue
        if (
            k.startswith("@")
            or any(tok in kl for tok in signal_tokens)
            or any(tok in vl for tok in ("git+", "github:", "workspace:", "file:"))
        ):
            interesting[k] = v
        if len(interesting) >= 20:
            break

    scripts = list((data.get("scripts") or {}).keys())[:20] if isinstance(data.get("scripts"), dict) else []
    ws = data.get("workspaces")
    ws_list = ws if isinstance(ws, list) else (ws.get("packages") if isinstance(ws, dict) else [])
    return {
        "file": rel_file,
        "name": str(data.get("name") or ""),
        "workspaces": [str(x) for x in (ws_list or [])][:12],
        "scripts": scripts,
        "key_deps": interesting,
    }


def _parse_python_manifest(path: Path, rel_file: str) -> Dict[str, Any]:
    txt = _safe_read_text(path, max_bytes=32_000)
    deps: List[str] = []
    git_refs: List[str] = []
    for line in txt.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "github.com/" in s or "git+" in s:
            git_refs.append(s[:140])
        if path.name == "requirements.txt":
            m = PY_DEP_RE.match(s)
            if m and m.group(1) not in deps:
                deps.append(m.group(1))
        elif path.name == "pyproject.toml":
            for m in re.finditer(r'"([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:\s*(?:==|>=|<=|~=|!=|@)[^"]*)?"', s):
                tok = m.group(1)
                if tok.lower() in (
                    "fastapi",
                    "django",
                    "flask",
                    "sqlalchemy",
                    "pydantic",
                    "grpcio",
                    "protobuf",
                    "strawberry-graphql",
                    "ariadne",
                    "httpx",
                    "celery",
                    "langchain",
                    "langgraph",
                    "boto3",
                ):
                    if tok not in deps:
                        deps.append(tok)
    return {"file": rel_file, "deps": deps[:25], "git_refs": git_refs[:10]}
