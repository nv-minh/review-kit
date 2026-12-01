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


def _scan_single_repo(
    repo_dir: Path,
    workspace_root: Path,
    *,
    max_files: int = 800,
    max_tree_entries: int = 40,
) -> Dict[str, Any]:
    owner, rname = _git_remote_owner_repo(repo_dir)
    default_branch = _git_default_branch(repo_dir)
    try:
        rel_repo = str(repo_dir.resolve().relative_to(workspace_root.resolve()))
    except ValueError:
        rel_repo = str(repo_dir.resolve())
    if not rel_repo:
        rel_repo = "."

    def _ws_rel(p: Path) -> str:
        rel_in = str(p.relative_to(repo_dir)).replace("\\", "/")
        return rel_in if rel_repo == "." else f"{rel_repo}/{rel_in}"

    langs: Set[str] = set()
    has_fe_fw = False
    has_next = False
    has_gql = False
    has_proto = False
    has_tf = False
    has_helm = False

    tree_depth2: List[str] = []
    go_mods: List[Dict[str, Any]] = []
    pkg_jsons: List[Dict[str, Any]] = []
    py_manifests: List[Dict[str, Any]] = []
    codegen_snippets: List[Dict[str, Any]] = []
    doc_files: List[str] = []
    linter_configs: List[str] = []
    workflow_files: List[str] = []
    infra_files: List[str] = []
    infra_text_samples: List[Tuple[str, str]] = []
    proto_sample_files: List[str] = []
    graphql_schema_files: List[str] = []
    makefile_targets: List[str] = []
    service_dirs: List[str] = []

    # Collect shallow depth-2 tree first (deterministic, never truncated by deep directories)
    try:
        for child in sorted(repo_dir.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if child.name in SKIP_DIRS:
                continue
            if child.name.startswith(".") and child.name not in (".github", ".review-kit"):
                continue
            if len(tree_depth2) < max_tree_entries:
                tree_depth2.append(child.name + ("/" if child.is_dir() else ""))
            if child.is_dir():
                if any(
                    (child / marker).is_file()
                    for marker in ("go.mod", "package.json", "pyproject.toml", "Chart.yaml", "Dockerfile")
                ):
                    service_dirs.append(child.name)
                try:
                    for sub in sorted(child.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))[:8]:
                        if sub.name in SKIP_DIRS or (sub.name.startswith(".") and sub.name != ".github"):
                            continue
                        if len(tree_depth2) < max_tree_entries:
                            tree_depth2.append(f"{child.name}/{sub.name}" + ("/" if sub.is_dir() else ""))
                except OSError:
                    pass
    except OSError:
        pass

    # Breadth-first directory walk so monorepo top-level/depth-2 manifests (e.g. apps/*/package.json,
    # services/*/go.mod) are ALWAYS discovered before deep leaf files consume `max_files`.
    from collections import deque as _deque

    scanned = 0
    dir_q: _deque[Tuple[Path, int]] = _deque([(repo_dir, 0)])
    while dir_q and scanned < max_files:
        dp, depth = dir_q.popleft()
        try:
            entries = sorted(dp.iterdir(), key=lambda p: (p.is_dir(), p.name.lower()))
        except OSError:
            continue
        for p in entries:
            fn = p.name
            if p.is_dir():
                if fn not in SKIP_DIRS and (not fn.startswith(".") or fn in (".github", ".review-kit")):
                    if depth < 5:
                        dir_q.append((p, depth + 1))
                continue
            if scanned >= max_files:
                break
            scanned += 1
            low = fn.lower()
            suf = p.suffix.lower()
            rel_in = str(p.relative_to(repo_dir)).replace("\\", "/")
            ws_rel = _ws_rel(p)

            if low == "go.mod":
                langs.add("go")
                if len(go_mods) < 12 and depth <= 3:
                    go_mods.append(_parse_go_mod(p, ws_rel))
            elif suf == ".go":
                langs.add("go")
            elif low == "package.json":
                langs.add("ts")
                if len(pkg_jsons) < 10 and depth <= 2:
                    pj = _parse_package_json(p, ws_rel)
                    pkg_jsons.append(pj)
                    kdeps = {k.lower() for k in (pj.get("key_deps") or {})}
                    if any(k in kdeps for k in ("react", "next", "vue", "svelte")):
                        has_fe_fw = True
                    if "next" in kdeps:
                        has_next = True
                    if any("graphql" in k or "urql" in k or "apollo" in k for k in kdeps):
                        has_gql = True
            elif suf in (".ts", ".tsx", ".js", ".jsx"):
                langs.add("ts")
                if suf in (".tsx", ".jsx"):
                    has_fe_fw = True
            elif low in ("pyproject.toml", "requirements.txt", "setup.py"):
                langs.add("python")
                if len(py_manifests) < 5 and depth <= 2:
                    py_manifests.append(_parse_python_manifest(p, ws_rel))
            elif suf == ".py":
                langs.add("python")
            elif suf == ".sql":
                langs.add("sql")
            elif suf == ".proto" or low in ("buf.yaml", "buf.gen.yaml"):
                langs.add("proto")
                has_proto = True
                if len(proto_sample_files) < 10:
                    proto_sample_files.append(ws_rel)
            elif suf in (".graphql", ".graphqls", ".gql"):
                langs.add("graphql")
                has_gql = True
                if len(graphql_schema_files) < 10:
                    graphql_schema_files.append(ws_rel)
            elif suf in (".tf", ".tfvars"):
                langs.add("infra")
                has_tf = True
                if len(infra_files) < 18:
                    infra_files.append(ws_rel)
                if len(infra_text_samples) < 18:
                    infra_text_samples.append((ws_rel, _safe_read_text(p, 16_000)))
            elif low == "chart.yaml" or (low.startswith("values") and suf in (".yaml", ".yml")):
                langs.add("infra")
                has_helm = True
                if len(infra_files) < 18:
                    infra_files.append(ws_rel)
                if len(infra_text_samples) < 18:
                    infra_text_samples.append((ws_rel, _safe_read_text(p, 16_000)))

            if CODEGEN_RE.match(fn) and len(codegen_snippets) < 6 and depth <= 3:
                lines = _safe_read_text(p, 6_000).splitlines()[:24]
                codegen_snippets.append({"file": ws_rel, "head": "\n".join(lines)})

            if low == "makefile" and depth == 0 and not makefile_targets:
                for ln in _safe_read_text(p, 16_000).splitlines():
                    mt = MAKEFILE_TARGET_RE.match(ln)
                    if mt and not mt.group(1).startswith(".") and mt.group(1) not in makefile_targets:
                        makefile_targets.append(mt.group(1))
                        if len(makefile_targets) >= 24:
                            break

            if low in LINTER_CONFIG_NAMES and depth <= 2 and len(linter_configs) < 15:
                linter_configs.append(ws_rel)
                if low.startswith("next.config"):
                    has_fe_fw = True
                    has_next = True

            if rel_in.startswith(".github/workflows/") and suf in (".yml", ".yaml") and len(workflow_files) < 12:
                workflow_files.append(ws_rel)

            if (
                fn in ("REVIEW.md", "AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md", "README.md")
                and depth <= 2
                and len(doc_files) < 20
            ):
                doc_files.append(ws_rel)
            elif suf == ".md" and ("docs/" in rel_in or "doc/" in rel_in) and depth <= 3 and len(doc_files) < 20:
                doc_files.append(ws_rel)

    # Role heuristic (refined later by topological sort on real edges)
    rlow = rname.lower()
    if has_proto and ("proto" in rlow or any("buf.yaml" in p.lower() for p in proto_sample_files) or not (langs - {"proto", "go"})):
        role = "contract"
    elif (has_tf or has_helm) and (
        any(tok in rlow for tok in ("infra", "terraform", "k8s", "helm", "deploy", "ops"))
        or (not has_fe_fw and "go" not in langs)
    ):
        role = "infra"
    elif has_fe_fw and "go" not in langs and "python" not in langs:
        role = "frontend"
    elif ("go" in langs or "python" in langs) and not has_fe_fw:
        role = "backend"
    else:
        role = "fullstack"

    doc_list = sorted(dict.fromkeys(doc_files))
    linter_list = sorted(dict.fromkeys(linter_configs))
    style_signals = _extract_style_signals(repo_dir, rel_repo, linter_list, langs)

    return {
        "name": rname,
        "github": f"{owner}/{rname}" if owner else rname,
        "owner": owner,
        "local_path": rel_repo,
        "default_branch": default_branch,
        "languages": sorted(langs),
        "role_guess": role,
        "has_next": has_next,
        "has_graphql": has_gql,
        "has_proto": has_proto,
        "has_helm": has_helm,
        "has_terraform": has_tf,
        "service_dirs": service_dirs[:15],
        "tree_depth2": tree_depth2,
        "manifests": {
            "go_mods": go_mods,
            "package_jsons": pkg_jsons,
            "python_manifests": py_manifests,
            "codegen_snippets": codegen_snippets,
            "proto_samples": proto_sample_files,
            "graphql_schemas": graphql_schema_files,
            "infra_files": infra_files,
            "workflows": workflow_files,
            "makefile_targets": makefile_targets,
        },
        "doc_files": doc_list,
        "linter_configs": linter_list,
        "style_signals": style_signals,
        "_infra_text_samples": infra_text_samples,
    }


def _extract_linter_rule_signals(repo_dir: Path, rel_repo: str, linter_configs: Sequence[str]) -> List[Dict[str, Any]]:
    """Extract high-signal architectural/quality rules from linter & compiler configs (0 LLM tokens)."""
    signals: List[Dict[str, Any]] = []
    for ws_rel in linter_configs[:8]:
        rel_in = ws_rel[len(rel_repo) + 1 :] if (rel_repo != "." and ws_rel.startswith(rel_repo + "/")) else ws_rel
        p = repo_dir / rel_in
        if not p.is_file():
            continue
        low = p.name.lower()
        txt = _safe_read_text(p, max_bytes=32_000)
        if not txt:
            continue
        found_items: List[str] = []

        if "golangci" in low:
            for key in ("depguard", "forbidigo", "funlen", "cyclop", "gocognit", "errorlint", "wrapcheck", "exhaustive", "gosec", "revive", "noctx"):
                if re.search(rf"\b{key}\b", txt):
                    found_items.append(key)
            # Capture explicit forbidigo / depguard deny snippets
            for m in re.finditer(r"\b(?:pkg|pattern):\s*['\"]?([^\s'\"#]+)", txt):
                tok = m.group(1).strip()
                if tok and not tok.endswith(":") and len(tok) <= 80 and f"deny:{tok}" not in found_items:
                    found_items.append(f"deny:{tok}")
                    if len(found_items) >= 14:
                        break
        elif "eslint" in low or "biome" in low:
            for key in (
                "no-restricted-imports",
                "no-restricted-syntax",
                "import/no-cycle",
                "boundaries/element-types",
                "@typescript-eslint/no-explicit-any",
                "no-console",
                "react-hooks/exhaustive-deps",
            ):
                if key in txt:
                    found_items.append(key)
            for m in re.finditer(r"['\"](@[a-z0-9_-]+/[a-z0-9_./*-]+|next/navigation|next/router)['\"]", txt):
                tok = f"ref:{m.group(1)}"
                if tok not in found_items and len(found_items) < 14:
                    found_items.append(tok)
        elif low == "tsconfig.json":
            if re.search(r'"strict"\s*:\s*true', txt):
                found_items.append("strict:true")
            if re.search(r'"noUncheckedIndexedAccess"\s*:\s*true', txt):
                found_items.append("noUncheckedIndexedAccess:true")
            for m in re.finditer(r'"(@[^"]+|~[^"]+)":\s*\[', txt):
                tok = f"alias:{m.group(1)}"
                if tok not in found_items and len(found_items) < 10:
                    found_items.append(tok)
        elif low in ("ruff.toml", ".ruff.toml", "pyproject.toml"):
            for m in re.finditer(r'(?:select|extend-select)\s*=\s*\[([^\]]{1,200})\]', txt):
                ruff_sel = re.sub(r"\s+", " ", m.group(1)).strip()[:100]
                found_items.append(f"ruff-select:{ruff_sel}")
                break

        if found_items:
            signals.append({"file": ws_rel, "highlights": found_items[:14]})
    return signals
