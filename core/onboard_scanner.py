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

# Accepts `git@github.com:o/r`, SSH host aliases that start with "github" (`git@github-work:o/r`),
# `ssh://git@github.com/o/r` and `https://[user[:token]@]github.com/o/r`.
GH_REMOTE_RE = re.compile(
    r"(?:git@github[A-Za-z0-9_.-]*:"
    r"|ssh://git@github[A-Za-z0-9_.-]*(?::\d+)?/"
    r"|https?://(?:[^@/\s]+@)?github\.com/)"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)

# Binary / media assets never carry manifests: they must not consume the per-repo file budget.
BINARY_SUFFIXES = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".svgz", ".psd",
        ".woff", ".woff2", ".ttf", ".otf", ".eot",
        ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
        ".mp3", ".mp4", ".mov", ".avi", ".webm", ".wav", ".ogg",
        ".exe", ".dll", ".so", ".dylib", ".a", ".o", ".class", ".pyc", ".wasm", ".bin", ".dat",
    }
)


def _slug_in(slug: str, text: str) -> bool:
    """True when `owner/repo` occurs in `text` as a whole path segment (optionally followed by `.git`)."""
    if not slug:
        return False
    return bool(re.search(rf"(?<![a-z0-9_.-]){re.escape(slug.lower())}(?:\.git)?(?![a-z0-9_.-])", text.lower()))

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
    if proc.returncode == 0:
        return _parse_default_branch(proc.stdout)
    return "main"


def _parse_default_branch(symbolic_ref_output: str) -> str:
    """`origin/release/2024` -> `release/2024` (only the remote name is stripped, never path segments)."""
    ref = str(symbolic_ref_output or "").strip()
    if ref.startswith("origin/"):
        ref = ref[len("origin/"):]
    return ref or "main"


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
    seen_entries = 0
    max_entries = max(max_files * 25, 5_000)
    try:
        repo_real = repo_dir.resolve()
    except OSError:
        repo_real = repo_dir
    dir_q: _deque[Tuple[Path, int]] = _deque([(repo_dir, 0)])
    while dir_q and scanned < max_files and seen_entries < max_entries:
        dp, depth = dir_q.popleft()
        try:
            entries = sorted(dp.iterdir(), key=lambda p: (p.is_dir(), p.name.lower()))
        except OSError:
            continue
        for p in entries:
            fn = p.name
            seen_entries += 1
            if p.is_symlink():
                # Never follow a link out of the repository: its target is not part of the repo
                # and would be copied into the (shareable) onboarding pack.
                try:
                    p.resolve().relative_to(repo_real)
                except (OSError, ValueError, RuntimeError):
                    continue
            if p.is_dir():
                if fn not in SKIP_DIRS and (not fn.startswith(".") or fn in (".github", ".review-kit")):
                    if depth < 5:
                        dir_q.append((p, depth + 1))
                continue
            if scanned >= max_files:
                break
            low = fn.lower()
            suf = p.suffix.lower()
            if suf in BINARY_SUFFIXES:
                continue
            scanned += 1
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


def _extract_style_signals(
    repo_dir: Path,
    rel_repo: str,
    linter_configs: Sequence[str],
    langs: Set[str],
) -> Dict[str, Any]:
    """Mine house-style fingerprints and clean candidate exemplar files (strictly read-only)."""
    def _ws_rel(rel_in: str) -> str:
        return rel_in if rel_repo == "." else f"{rel_repo}/{rel_in}"

    all_files = _list_repo_files_read_only(repo_dir, max_files=6000)
    arch_dirs: Set[str] = set()
    comp_pascal = 0
    comp_kebab = 0
    hook_use = 0
    hook_other = 0
    go_test_trun = 0
    go_test_total = 0
    idiom_counts: Dict[str, int] = {}

    def _bump(key: str) -> None:
        idiom_counts[key] = idiom_counts.get(key, 0) + 1

    # Candidate exemplars bucketed by rough layer role so AI sees 1 exemplar per layer
    exemplar_buckets: Dict[str, List[Tuple[int, str]]] = {
        "handler_or_api": [],
        "domain_or_service": [],
        "ui_component_or_hook": [],
        "test": [],
    }

    gen_markers = (".pb.go", "_gen.go", ".gen.ts", ".generated.", "/generated/", "/dist/", "/build/", "package-lock", "pnpm-lock", "yarn.lock")
    sampled_source_reads = 0
    reads_per_prefix: Dict[str, int] = {}

    for rel_in in all_files:
        low = rel_in.lower()
        if any(gm in low for gm in gen_markers):
            continue
        parts = low.split("/")
        for d in ("handler", "handlers", "usecase", "usecases", "repository", "repositories", "domain", "service", "services", "features", "components", "hooks", "middleware"):
            if d in parts[:-1]:
                arch_dirs.add(d)

        base = Path(rel_in).name
        stem = Path(rel_in).stem
        suf = Path(rel_in).suffix.lower()

        if "components" in parts[:-1] and suf in (".tsx", ".jsx") and stem not in ("index", "types"):
            if re.match(r"^[A-Z][A-Za-z0-9]+$", stem):
                comp_pascal += 1
            elif "-" in stem and stem == stem.lower():
                comp_kebab += 1
        if "hooks" in parts[:-1] and suf in (".ts", ".tsx") and stem != "index":
            if stem.startswith("use") and len(stem) > 3 and stem[3].isupper():
                hook_use += 1
            else:
                hook_other += 1

        # Bounded read of up to 40 source files spread across monorepo top-level prefixes (max 4 per prefix)
        prefix_key = "/".join(parts[:2]) if len(parts) >= 2 else parts[0]
        if sampled_source_reads >= 40 or reads_per_prefix.get(prefix_key, 0) >= 4 or suf not in (".go", ".ts", ".tsx", ".py"):
            continue
        fpath = repo_dir / rel_in
        try:
            sz = fpath.stat().st_size
            if sz < 700 or sz > 18_000:
                continue
        except OSError:
            continue
        txt = _safe_read_text(fpath, max_bytes=18_000)
        if not txt or "DO NOT EDIT" in txt[:300] or "Code generated by" in txt[:300]:
            continue
        lines_n = txt.count("\n") + 1
        sampled_source_reads += 1
        reads_per_prefix[prefix_key] = reads_per_prefix.get(prefix_key, 0) + 1

        is_test = low.endswith("_test.go") or ".test." in low or ".spec." in low or base.startswith("test_")
        if suf == ".go":
            if is_test:
                go_test_total += 1
                if "t.Run(" in txt:
                    go_test_trun += 1
            else:
                if 'fmt.Errorf(' in txt and '%w' in txt:
                    _bump("go:fmt.Errorf(%w)")
                if "slog." in txt:
                    _bump("go:slog")
                elif "zap." in txt:
                    _bump("go:zap")
                elif "zerolog" in txt:
                    _bump("go:zerolog")
                if "status.Errorf(" in txt or "codes." in txt:
                    _bump("go:grpc-status")
        elif suf in (".ts", ".tsx"):
            if "zod" in txt:
                _bump("ts:zod")
            if "urql" in txt:
                _bump("ts:urql")
            if "@tanstack/react-query" in txt:
                _bump("ts:tanstack-query")
            if "use client" in txt[:120]:
                _bump("ts:nextjs-use-client")
            if "next/navigation" in txt:
                _bump("ts:next-navigation")
        elif suf == ".py":
            if "pydantic" in txt:
                _bump("py:pydantic")
            if "fastapi" in txt:
                _bump("py:fastapi")
            if "structlog" in txt or "logging.getLogger" in txt:
                _bump("py:structured-logging")

        if 40 <= lines_n <= 240:
            ws_path = _ws_rel(rel_in)
            if is_test:
                exemplar_buckets["test"].append((abs(lines_n - 110), ws_path))
            elif any(k in parts[:-1] for k in ("handler", "handlers", "api", "routes", "controllers", "resolvers")):
                exemplar_buckets["handler_or_api"].append((abs(lines_n - 110), ws_path))
            elif any(k in parts[:-1] for k in ("usecase", "usecases", "service", "services", "domain", "repository", "repositories")):
                exemplar_buckets["domain_or_service"].append((abs(lines_n - 110), ws_path))
            elif suf in (".tsx", ".jsx") or any(k in parts[:-1] for k in ("components", "hooks", "features")):
                exemplar_buckets["ui_component_or_hook"].append((abs(lines_n - 110), ws_path))

    observed: List[str] = []
    if arch_dirs:
        observed.append("architectural_dirs:" + ",".join(sorted(arch_dirs)[:10]))
    if comp_pascal + comp_kebab >= 3:
        style = "PascalCase" if comp_pascal >= comp_kebab else "kebab-case"
        observed.append(f"components_naming:{style} ({comp_pascal} Pascal / {comp_kebab} kebab)")
    if hook_use + hook_other >= 2:
        observed.append(f"hooks_naming:useXxx ({hook_use}/{hook_use + hook_other})")
    if go_test_total >= 2:
        observed.append(f"go_tests:table-driven t.Run ({go_test_trun}/{go_test_total} sampled)")
    for k, v in sorted(idiom_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]:
        observed.append(f"{k} ({v} sampled)")

    exemplars: List[Dict[str, str]] = []
    for bucket in ("handler_or_api", "domain_or_service", "ui_component_or_hook", "test"):
        cands = sorted(exemplar_buckets[bucket], key=lambda x: (x[0], x[1]))
        if cands:
            exemplars.append({"role": bucket, "path": cands[0][1]})

    return {
        "linter_rules": _extract_linter_rule_signals(repo_dir, rel_repo, linter_configs),
        "observed_patterns": observed[:12],
        "exemplar_candidates": exemplars[:4],
    }


def _detect_deterministic_edges(
    repo_scans: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Detect verifiable cross-repo links from manifests (zero LLM tokens)."""
    edges: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str, str]] = set()
    derived_stacks_cfg: Dict[str, Any] = {}

    def _add_edge(
        efrom: str,
        eto: str,
        kind: str,
        mechanism: str,
        evidence: List[str],
        trigger_layers: List[str],
        confidence: str = "proven",
    ) -> None:
        if not efrom or not eto or efrom == eto:
            return
        key = (efrom, eto, kind)
        if key in seen:
            return
        seen.add(key)
        edges.append(
            {
                "from": efrom,
                "to": eto,
                "kind": kind,
                "mechanism": mechanism,
                "evidence": evidence[:4],
                "trigger_layers": trigger_layers,
                "confidence": confidence,
            }
        )

    # Index target repos by go module, github slug, repo name, package name, and service dir names
    go_mod_owner: Dict[str, str] = {}
    gh_to_repo: Dict[str, str] = {}
    pkg_to_repo: Dict[str, str] = {}
    repo_by_name: Dict[str, Dict[str, Any]] = {}

    for r in repo_scans:
        rname = str(r["name"])
        repo_by_name[rname] = r
        gh = str(r.get("github") or "").lower()
        if gh:
            gh_to_repo[gh] = rname
        for gm in (r.get("manifests") or {}).get("go_mods") or []:
            mod = str(gm.get("module") or "").strip().lower()
            if mod:
                go_mod_owner[mod] = rname
        for pj in (r.get("manifests") or {}).get("package_jsons") or []:
            pname = str(pj.get("name") or "").strip().lower()
            if pname:
                pkg_to_repo[pname] = rname

    # 1. Go module dependencies (e.g., backend -> protobuf or shared go SDK)
    for r in repo_scans:
        src = str(r["name"])
        for gm in (r.get("manifests") or {}).get("go_mods") or []:
            ev_file = str(gm.get("file") or "")
            for req in gm.get("requires") or []:
                req_l = str(req).lower()
                target_repo = ""
                matched_mod = str(req)
                # Direct match against declared go module
                for mod, owner_repo in go_mod_owner.items():
                    if owner_repo != src and (req_l == mod or req_l.startswith(mod + "/")):
                        target_repo = owner_repo
                        break
                # Fallback: match against github.com/<owner>/<repo>
                if not target_repo:
                    for gh_slug, owner_repo in gh_to_repo.items():
                        if owner_repo != src and _slug_in(f"github.com/{gh_slug}", req_l):
                            target_repo = owner_repo
                            break
                if target_repo:
                    tgt = repo_by_name[target_repo]
                    is_proto = bool(tgt.get("has_proto")) or "proto" in target_repo.lower()
                    kind = "proto_module" if is_proto else "package_dep"
                    _add_edge(
                        src,
                        target_repo,
                        kind,
                        f"go.mod require {matched_mod}",
                        [ev_file] if ev_file else [],
                        ["L1"],
                        "proven",
                    )
                    if is_proto and "proto_grpc" not in derived_stacks_cfg:
                        derived_stacks_cfg["proto_grpc"] = {
                            "proto_module": matched_mod,
                            "proto_repo": target_repo,
                        }

    # 2. JS/TS & Python package dependencies across workspace repos
    for r in repo_scans:
        src = str(r["name"])
        for pj in (r.get("manifests") or {}).get("package_jsons") or []:
            ev_file = str(pj.get("file") or "")
            for dep_name, dep_ver in (pj.get("key_deps") or {}).items():
                dl = dep_name.lower()
                vl = dep_ver.lower()
                target_repo = pkg_to_repo.get(dl, "")
                if not target_repo:
                    for gh_slug, owner_repo in gh_to_repo.items():
                        if owner_repo != src and _slug_in(gh_slug, vl):
                            target_repo = owner_repo
                            break
                if target_repo and target_repo != src:
                    _add_edge(
                        src,
                        target_repo,
                        "package_dep",
                        f"package.json dependency {dep_name} ({dep_ver})",
                        [ev_file] if ev_file else [],
                        ["L1"],
                        "proven",
                    )
        for pm in (r.get("manifests") or {}).get("python_manifests") or []:
            ev_file = str(pm.get("file") or "")
            for gref in pm.get("git_refs") or []:
                gl = gref.lower()
                for gh_slug, owner_repo in gh_to_repo.items():
                    if owner_repo != src and _slug_in(gh_slug, gl):
                        _add_edge(
                            src,
                            owner_repo,
                            "package_dep",
                            f"Python git dependency {gref[:80]}",
                            [ev_file] if ev_file else [],
                            ["L1"],
                            "proven",
                        )

    # 3. GraphQL schema / client links (frontend -> backend defining .graphql schemas)
    gql_providers = [
        r for r in repo_scans if r.get("role_guess") in ("backend", "fullstack") and (r.get("manifests") or {}).get("graphql_schemas")
    ]
    for r in repo_scans:
        src = str(r["name"])
        if r.get("role_guess") != "frontend" or not r.get("has_graphql"):
            continue
        codegen = (r.get("manifests") or {}).get("codegen_snippets") or []
        pjs = (r.get("manifests") or {}).get("package_jsons") or []
        ev_files = [str(c["file"]) for c in codegen if c.get("file")] or [str(p["file"]) for p in pjs[:1] if p.get("file")]
        # Detect GraphQL client library
        client_lib = "auto"
        for pj in pjs:
            kd = {k.lower() for k in (pj.get("key_deps") or {})}
            if "urql" in kd:
                client_lib = "urql"
            elif any("apollo" in k for k in kd):
                client_lib = "apollo"
        if client_lib != "auto" and "graphql" not in derived_stacks_cfg:
            derived_stacks_cfg["graphql"] = {
                "client": client_lib,
                "check_user_errors": True,
                "check_refetch_policy": client_lib == "urql",
            }
        for prov in gql_providers:
            if str(prov["name"]) == src:
                continue
            _add_edge(
                src,
                str(prov["name"]),
                "graphql_client",
                f"Frontend GraphQL client ({client_lib}) consuming backend GraphQL schema",
                ev_files + ((prov.get("manifests") or {}).get("graphql_schemas") or [])[:1],
                ["L1", "L5"],
                "likely",
            )

    # 4. Infra (Helm / Terraform) deploy references to sibling app repos
    for r in repo_scans:
        src = str(r["name"])
        if not (r.get("has_helm") or r.get("has_terraform")):
            continue
        samples = r.get("_infra_text_samples") or []
        if not samples:
            continue
        for other in repo_scans:
            dst = str(other["name"])
            if dst == src or other.get("role_guess") == "infra":
                continue
            # Tokens identifying `other`: repo name and any concrete service dir names (>=5 chars)
            tokens = [dst.lower()] + [
                sd.lower() for sd in (other.get("service_dirs") or []) if len(sd) >= 5
            ]
            matched_files: List[str] = []
            matched_tok = ""
            for frel, ftxt in samples:
                fl = ftxt.lower()
                for tok in tokens:
                    if re.search(rf"(?<![a-z0-9_.-]){re.escape(tok)}(?![a-z0-9_.-])", fl):
                        matched_files.append(frel)
                        if not matched_tok:
                            matched_tok = tok
                        break
            if matched_files:
                kind = "deploy_helm" if r.get("has_helm") else "deploy_terraform"
                _add_edge(
                    src,
                    dst,
                    kind,
                    f"Infra config references '{matched_tok}'",
                    matched_files[:3],
                    ["L0", "L2"],
                    "proven",
                )

    return edges, derived_stacks_cfg


def build_onboard_pack(
    target_path: Path,
    *,
    max_files_per_repo: int = 800,
    max_tree_entries: int = 40,
) -> Dict[str, Any]:
    """Build a compact zero-token `review-kit.onboard-pack.v1` JSON for AI onboarding."""
    root = target_path.expanduser().resolve()
    repo_dirs = discover_repo_dirs(root)
    scans = [
        _scan_single_repo(rdir, root, max_files=max_files_per_repo, max_tree_entries=max_tree_entries)
        for rdir in repo_dirs
    ]
    candidate_edges, derived_stacks_cfg = _detect_deterministic_edges(scans)

    # Compute initial topological stack_order across detected repos
    repo_stubs = [
        {"name": s["name"], "role": s["role_guess"], "stack_order": 99}
        for s in scans
    ]
    topo_order, cycle_repos = pl.compute_topological_stack_order(repo_stubs, candidate_edges)

    owners: List[str] = []
    clean_repos: List[Dict[str, Any]] = []
    for s in scans:
        if s.get("owner") and s["owner"] not in owners:
            owners.append(s["owner"])
        item = {k: v for k, v in s.items() if not k.startswith("_")}
        item["suggested_stack_order"] = topo_order.get(str(s["name"]), 99)
        clean_repos.append(item)
    clean_repos.sort(key=lambda x: (int(x.get("suggested_stack_order", 99)), str(x.get("name", ""))))

    return {
        "schema": "review-kit.onboard-pack.v1",
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "workspace_root": str(root),
        "primary_owner": owners[0] if owners else "",
        "repo_count": len(clean_repos),
        "detected_repos": clean_repos,
        "deterministic_candidate_edges": candidate_edges,
        "suggested_stack_order": topo_order,
        "cycle_repos": cycle_repos,
        "suggested_stacks_config": derived_stacks_cfg,
    }


def _list_repo_files_read_only(repo_path: Path, max_files: int = 50_000) -> List[str]:
    """List repo files read-only via `git -C ... ls-files` (falls back to bounded walk)."""
    if (repo_path / ".git").exists():
        proc = rk.run_cmd(
            ["git", "-C", str(repo_path.resolve()), "ls-files"],
            check=False,
            timeout=15,
        )
        if proc.returncode == 0:
            files = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
            return files[:max_files]
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_path):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        dp = Path(dirpath)
        for fn in sorted(filenames):
            out.append(str((dp / fn).relative_to(repo_path)).replace("\\", "/"))
            if len(out) >= max_files:
                return out
    return out


def _dry_run_single_rule(
    rule: Dict[str, Any],
    *,
    profile_merged: Dict[str, Any],
    workspace_root: Optional[Path],
    section: str,
    max_files_per_repo: int = 250,
) -> Dict[str, Any]:
    from packs.stacks import _import_matches_spec, extract_import_targets

    rid = str(rule.get("id") or "UNNAMED")
    mode = str(rule.get("mode") or "forbid").strip().lower()
    res: Dict[str, Any] = {
        "id": rid,
        "mode": mode,
        "section": section,
        "severity": str(rule.get("severity") or "MEDIUM").upper(),
        "track": str(rule.get("track") or "quality").lower(),
        "files_scanned": 0,
        "hit_files": 0,
        "total_hits": 0,
        "status": "CLEAN",
        "samples": [],
    }
    # Gate 1 reports these errors. A pattern that the ReDoS guard rejects may never finish.
    rule_errors = pl.validate_custom_rule(rule, label=rid)
    if rule_errors:
        res["status"] = "NOT_RUN"
        res["error"] = "; ".join(rule_errors)
        return res
    rx = re.compile(str(rule["pattern"])) if rule.get("pattern") else None
    trig_rx = re.compile(str(rule["trigger_pattern"])) if rule.get("trigger_pattern") else None
    must_rx = re.compile(str(rule["must_contain_pattern"])) if rule.get("must_contain_pattern") else None
    fn_rx = re.compile(str(rule["filename_regex"])) if rule.get("filename_regex") else None
    ex_rx = re.compile(str(rule["exclude_pattern"])) if rule.get("exclude_pattern") else None
    file_rx = re.compile(str(rule["file_regex"])) if rule.get("file_regex") else None
    req_abs_rx = re.compile(str(rule["require_absence_in_file"])) if rule.get("require_absence_in_file") else None

    file_glob = str(rule.get("file_glob") or "")
    repo_filter = [str(r).lower() for r in (rule.get("repos") or [])]
    allow_layers = set(rule.get("layer_ids") or [])
    exclude_layers = set(rule.get("exclude_layers") or ["L7", "L8"])
    allow_tokens = set(rule.get("allow_capture_tokens") or [])
    skip_comments = bool(rule.get("skip_comments", True))
    forb_specs = [str(x) for x in (rule.get("forbidden_imports") or []) if str(x).strip()]
    allow_specs = [str(x) for x in (rule.get("allowed_imports") or []) if str(x).strip()]

    repos_cfg = [r for r in (profile_merged.get("repos") or []) if isinstance(r, dict)]
    if not repos_cfg and workspace_root and workspace_root.is_dir():
        repos_cfg = [{"name": workspace_root.name, "local_path": "."}]

    scanned = 0
    for rc in repos_cfg:
        rname = str(rc.get("name") or "")
        if repo_filter and rname.lower() not in repo_filter:
            continue
        rpath = pl.resolve_repo_local_path(profile_merged, rname, workspace_root=workspace_root)
        if rpath is None and workspace_root and str(rc.get("local_path") or "") == ".":
            rpath = workspace_root
        if rpath is None or not rpath.is_dir():
            continue

        repo_end = scanned + max_files_per_repo
        for rel_f in _list_repo_files_read_only(rpath):
            if scanned >= repo_end:
                break
            if file_glob and not match_file_glob(rel_f, file_glob):
                continue
            if file_rx and not file_rx.search(rel_f):
                continue
            layer = rk.classify_file_layer(rel_f, profile_merged, repo=rname)
            lid = str(layer.get("id") or "")
            if allow_layers and lid not in allow_layers:
                continue
            if not allow_layers and lid in exclude_layers:
                continue

            if mode == "naming":
                if fn_rx is None:
                    continue
                scanned += 1
                target_str = rel_f if bool(rule.get("match_full_path", False)) else Path(rel_f).name
                if not fn_rx.search(target_str):
                    res["total_hits"] += 1
                    res["hit_files"] += 1
                    if len(res["samples"]) < 4:
                        res["samples"].append(f"{rname}:{rel_f}: filename {target_str!r} != /{rule['filename_regex']}/")
                continue

            fpath = rpath / rel_f
            try:
                if not fpath.is_file() or fpath.stat().st_size > 256_000:
                    continue
            except OSError:
                continue

            txt = _safe_read_text(fpath, max_bytes=256_000)
            if not txt:
                continue
            scanned += 1

            if mode == "require_in_file":
                if trig_rx is None or must_rx is None:
                    continue
                if must_rx.search(txt):
                    continue
                for lno, line in enumerate(txt.splitlines(), start=1):
                    stripped = line.strip()
                    if skip_comments and stripped.startswith(("//", "/*", "*", "#", "--")):
                        continue
                    if ex_rx and ex_rx.search(line):
                        continue
                    if trig_rx.search(line):
                        res["total_hits"] += 1
                        res["hit_files"] += 1
                        if len(res["samples"]) < 4:
                            res["samples"].append(f"{rname}:{rel_f}:{lno}: missing required pattern ({stripped[:70]})")
                        break
                continue

            if mode == "import_boundary":
                file_hit = False
                for lno, line in enumerate(txt.splitlines(), start=1):
                    stripped = line.strip()
                    if skip_comments and stripped.startswith(("//", "/*", "*", "#", "--")):
                        continue
                    if ex_rx and ex_rx.search(line):
                        continue
                    for imp in extract_import_targets(line):
                        violated = False
                        if forb_specs and any(_import_matches_spec(imp, sp) for sp in forb_specs):
                            violated = True
                        elif allow_specs and not any(_import_matches_spec(imp, sp) for sp in allow_specs):
                            violated = True
                        if violated:
                            res["total_hits"] += 1
                            if not file_hit:
                                file_hit = True
                                res["hit_files"] += 1
                                if len(res["samples"]) < 4:
                                    res["samples"].append(f"{rname}:{rel_f}:{lno}: import {imp!r}")
                continue

            # Classic `forbid` mode
            if rx is None:
                continue
            if req_abs_rx and req_abs_rx.search(txt):
                continue

            file_hit = False
            for lno, line in enumerate(txt.splitlines(), start=1):
                stripped = line.strip()
                if skip_comments and stripped.startswith(("//", "/*", "*", "#", "--")):
                    continue
                if ex_rx and ex_rx.search(line):
                    continue
                m = rx.search(line)
                if not m:
                    continue
                if allow_tokens:
                    raw_grp = (m.group(1) if m.lastindex else "") or str(rule.get("default_capture") or "")
                    disallowed = [
                        tok.strip() for tok in raw_grp.split(",") if tok.strip() and tok.strip() not in allow_tokens
                    ]
                    if not disallowed:
                        continue
                res["total_hits"] += 1
                if not file_hit:
                    file_hit = True
                    res["hit_files"] += 1
                    if len(res["samples"]) < 4:
                        res["samples"].append(f"{rname}:{rel_f}:{lno}: {stripped[:90]}")

    res["files_scanned"] = scanned
    if res["hit_files"] > 15:
        res["status"] = "NOISY_WARNING"
    elif res["hit_files"] > 0:
        res["status"] = "REVIEW"
    else:
        res["status"] = "CLEAN"
    return res


def _strip_line_suffix(path_str: str) -> str:
    """Strip optional `:12` or `:12-20` line suffix from an evidence file path."""
    s = str(path_str or "").strip()
    m = re.match(r"^(.+?):(\d+)(?:-\d+)?$", s)
    return m.group(1) if m else s


def _grounding_problem(cand: Path, ws: Path, kind: str) -> Optional[str]:
    """Return None when `cand` exists (as `kind`: dir|file|any) INSIDE `ws`, else `"outside"` or `"missing"`.

    Containment is checked first and on the fully resolved path, so absolute paths, `..` escapes and
    symlinks that leave the workspace are refused without revealing whether the target exists.
    """
    try:
        real = cand.resolve(strict=False)
        real.relative_to(ws)
    except (ValueError, OSError, RuntimeError):
        return "outside"
    ok = real.is_dir() if kind == "dir" else real.is_file() if kind == "file" else real.exists()
    return None if ok else "missing"


def verify_profile_draft(
    draft: Dict[str, Any],
    *,
    workspace_root: Optional[Path] = None,
    dry_run_rules: bool = True,
    max_dry_run_files: int = 250,
) -> Dict[str, Any]:
    """Run the 4-gate deterministic verification firewall on an AI-generated profile draft."""
    errors: List[str] = []
    warnings: List[str] = []
    suggestions: List[str] = []

    if not isinstance(draft, dict):
        return {
            "ok": False,
            "errors": ["draft must be a JSON object"],
            "warnings": [],
            "suggestions": [],
            "topology_order": {},
            "rule_dry_run": [],
        }

    # Expand `extends: "default"` in-memory for accurate validation
    default_prof = pl.resolve_profile("default")
    extends = str(draft.get("extends") or "").strip()
    if extends == "default":
        merged = pl._deep_merge(default_prof, {k: v for k, v in draft.items() if k != "extends"})
    elif extends:
        try:
            parent = pl.resolve_profile(extends)
            merged = pl._deep_merge(parent, {k: v for k, v in draft.items() if k != "extends"})
        except Exception as exc:
            errors.append(f"extends={extends!r} could not be resolved: {exc}")
            merged = copy.deepcopy(draft)
    else:
        merged = copy.deepcopy(draft)

    ws = workspace_root.expanduser().resolve() if workspace_root else pl.get_workspace_root(merged)
    grounding_failed = False
    if ws is not None:
        try:
            ws = ws.resolve()
        except OSError:
            pass
    if ws is not None and not ws.is_dir():
        errors.append(f"workspace_root does not exist: {ws}")
        grounding_failed = True
        ws = None
    if ws is None and not grounding_failed:
        warnings.append(
            "Gate 2 (path grounding) SKIPPED: no workspace_root, so repo paths, ssot docs, exemplars and "
            "topology evidence were NOT checked against disk. Re-run with --workspace <dir> before trusting this draft."
        )

    def _ground(label: str, value: str, cand: Path, kind: str, missing_msg: str) -> None:
        nonlocal grounding_failed
        problem = _grounding_problem(cand, ws, kind) if ws is not None else None
        if problem == "outside":
            errors.append(f"{label} {value} is outside the workspace ({ws}); refusing to ground it")
            grounding_failed = True
        elif problem == "missing":
            errors.append(missing_msg)
            grounding_failed = True

    # Gate 1: Core schema + regex + ReDoS validation for `custom_rules`, `proposed_rules`, and `coding_conventions`
    errors.extend(pl.validate_profile(merged))
    for sec in ("custom_rules", "proposed_rules"):
        for idx, cr in enumerate(draft.get(sec) or []):
            if not isinstance(cr, dict):
                if sec == "proposed_rules":
                    errors.append(f"{sec}[{idx}] must be an object")
                continue
            if sec == "proposed_rules":
                errors.extend(pl.validate_custom_rule(cr, label=f"proposed_rules[{idx}]"))
            sev = str(cr.get("severity") or "").upper()
            if sev and sev not in VALID_SEVERITIES:
                errors.append(f"{sec}[{idx}].severity={sev!r} not in {list(rk.SEVERITY_ORDER)}")
            trk = str(cr.get("track") or "quality").lower()
            if trk not in ("quality", "impact"):
                errors.append(f"{sec}[{idx}].track={trk!r} must be 'quality' or 'impact'")

    # Gate 2: Grounding of repos, SSOT docs, coding_conventions exemplars, and topology edge evidence on disk
    repos_cfg = [r for r in (merged.get("repos") or []) if isinstance(r, dict)]
    known_repo_names = {str(r.get("name") or "").strip() for r in repos_cfg if r.get("name")}
    if ws is not None:
        for rc in repos_cfg:
            rname = str(rc.get("name") or "")
            lpath = str(rc.get("local_path") or "")
            if lpath:
                cand = pl.resolve_workspace_path(lpath, merged, workspace_root=ws)
                _ground(
                    f"repos[{rname}].local_path",
                    lpath,
                    cand,
                    "dir",
                    f"repos[{rname}].local_path not found on disk: {lpath} (resolved: {cand})",
                )

        ssot = merged.get("ssot") or {}
        if isinstance(ssot, dict):
            doc_checks: List[Tuple[str, str]] = []
            for d in ssot.get("always") or []:
                doc_checks.append(("ssot.always", str(d)))
            for lang, dlist in (ssot.get("by_language") or {}).items():
                if isinstance(dlist, list):
                    for d in dlist:
                        doc_checks.append((f"ssot.by_language.{lang}", str(d)))
            for label, drel in doc_checks:
                cand = pl.resolve_workspace_path(drel, merged, workspace_root=ws)
                _ground(label, drel, cand, "file", f"{label} file not found on disk: {drel}")

        # Verify coding_conventions[].exemplars[] exist on disk (no hallucinated exemplar files)
        for cidx, conv in enumerate(merged.get("coding_conventions") or []):
            if not isinstance(conv, dict):
                continue
            cid = str(conv.get("id") or f"#{cidx}")
            for ex in conv.get("exemplars") or []:
                clean_ex = _strip_line_suffix(str(ex))
                cand = pl.resolve_workspace_path(clean_ex, merged, workspace_root=ws)
                problem = _grounding_problem(cand, ws, "file")
                if problem == "outside":
                    errors.append(f"coding_conventions[{cid}] exemplar {ex} is outside the workspace ({ws}); refusing to ground it")
                    grounding_failed = True
                elif problem == "missing":
                    # Also try resolving relative to any declared repo local_path
                    found_in_repo = False
                    for rname in conv.get("repos") or known_repo_names:
                        rpath = pl.resolve_repo_local_path(merged, str(rname), workspace_root=ws)
                        if rpath is not None and _grounding_problem(rpath / clean_ex, ws, "file") is None:
                            found_in_repo = True
                            break
                    if not found_in_repo:
                        errors.append(
                            f"coding_conventions[{cid}] exemplar not found on disk: {ex}"
                        )
                        grounding_failed = True

    # Gate 3: Topology grounding & DAG topological ordering
    topo = merged.get("topology") if isinstance(merged.get("topology"), dict) else {}
    edges = [e for e in (topo.get("edges") or []) if isinstance(e, dict)]
    for idx, e in enumerate(edges):
        efrom = str(e.get("from") or "").strip()
        eto = str(e.get("to") or "").strip()
        if known_repo_names:
            if efrom and efrom not in known_repo_names:
                warnings.append(f"topology.edges[{idx}].from={efrom!r} is not listed in repos[]")
            if eto and eto not in known_repo_names:
                warnings.append(f"topology.edges[{idx}].to={eto!r} is not listed in repos[]")
        evs = e.get("evidence") or []
        if not evs:
            warnings.append(f"topology.edges[{idx}] ({efrom}->{eto}) missing 'evidence' file citation")
        elif ws is not None:
            for ev in evs:
                clean_ev = _strip_line_suffix(str(ev))
                cand = pl.resolve_workspace_path(clean_ev, merged, workspace_root=ws)
                _ground(
                    f"topology.edges[{idx}] ({efrom}->{eto}) evidence",
                    str(ev),
                    cand,
                    "any",
                    f"topology.edges[{idx}] ({efrom}->{eto}) evidence not found on disk: {ev}",
                )

    topo_order, cycle_repos = pl.compute_topological_stack_order(repos_cfg, edges)
    if cycle_repos:
        warnings.append(f"topology.edges contains dependency cycle involving: {', '.join(cycle_repos)}")

    # Suggest `stacks_config.proto_grpc` if a proto_module edge exists without proto_module configured
    proto_cfg = (merged.get("stacks_config") or {}).get("proto_grpc") or {}
    if any(str(e.get("kind")) == "proto_module" for e in edges) and not proto_cfg.get("proto_module"):
        suggestions.append(
            "Detected 'proto_module' topology edge; populate stacks_config.proto_grpc.proto_module & proto_repo."
        )

    # Gate 4: Codebase dry-run of declarative rules (all 4 modes)
    dry_run_results: List[Dict[str, Any]] = []
    if dry_run_rules:
        for sec in ("custom_rules", "proposed_rules"):
            for cr in draft.get(sec) or []:
                if not isinstance(cr, dict):
                    continue
                if not any(cr.get(k) for k in ("pattern", "trigger_pattern", "forbidden_imports", "allowed_imports", "filename_regex")):
                    continue
                res = _dry_run_single_rule(
                    cr,
                    profile_merged=merged,
                    workspace_root=ws,
                    section=sec,
                    max_files_per_repo=max_dry_run_files,
                )
                dry_run_results.append(res)
                if res["status"] == "NOISY_WARNING":
                    warnings.append(
                        f"{sec} rule {res['id']!r} matched {res['hit_files']} files ({res['total_hits']} hits) "
                        "in dry-run — tighten pattern/glob before activating."
                    )

    return {
        "ok": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "suggestions": suggestions,
        "topology_order": topo_order,
        "cycle_repos": cycle_repos,
        "rule_dry_run": dry_run_results,
        "gates": {
            "grounding": "FAIL" if grounding_failed else ("SKIPPED" if ws is None else "PASS"),
        },
        "stats": {
            "repos": len(repos_cfg),
            "topology_edges": len(edges),
            "custom_rules": len(draft.get("custom_rules") or []),
            "proposed_rules": len(draft.get("proposed_rules") or []),
            "coding_conventions": len(draft.get("coding_conventions") or []),
        },
    }


def _derive_consumer_map_from_topology(edges: Sequence[Dict[str, Any]]) -> Dict[str, List[str]]:
    cmap: Dict[str, List[str]] = {}
    for e in edges:
        if not isinstance(e, dict):
            continue
        efrom = str(e.get("from") or "").strip()
        ekind = str(e.get("kind") or "").strip().lower()
        if not efrom:
            continue
        if ekind == "proto_module":
            cmap.setdefault("rpc", [])
            if efrom not in cmap["rpc"]:
                cmap["rpc"].append(efrom)
        elif ekind == "graphql_client":
            cmap.setdefault("graphql", [])
            if efrom not in cmap["graphql"]:
                cmap["graphql"].append(efrom)
        elif ekind in ("shared_db", "deploy_helm", "deploy_terraform"):
            cmap.setdefault("table", [])
            if efrom not in cmap["table"]:
                cmap["table"].append(efrom)
    return cmap


def _dicts(items: Any) -> List[Dict[str, Any]]:
    return [x for x in items or [] if isinstance(x, dict)]


def _edge_key(edge: Dict[str, Any]) -> Tuple[str, ...]:
    return tuple(str(edge.get(k) or "").strip().lower() for k in ("from", "to", "kind"))


def _refresh_repos(mine: Sequence[Dict[str, Any]], found: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The repos of the existing profile plus the new ones; the scan only knows better where a repo is and what is in it."""
    left = list(found)
    merged: List[Dict[str, Any]] = []
    for repo in mine:
        same: Dict[str, Any] = {}
        for key in ("name", "github"):
            value = str(repo.get(key) or "").lower()
            same = same or next((f for f in left if value and str(f.get(key) or "").lower() == value), {})
        left = [f for f in left if f is not same]
        merged.append({**same, **repo, **{k: same[k] for k in ("local_path", "languages") if same.get(k)}})
    last = max((int(r.get("stack_order") or 0) for r in merged), default=0)
    return merged + [{**f, "stack_order": last + n} for n, f in enumerate(left, start=1)]


def _refresh_edges(mine: Sequence[Dict[str, Any]], found: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_key = {_edge_key(e): e for e in found}
    merged: List[Dict[str, Any]] = []
    for edge in mine:
        same = by_key.pop(_edge_key(edge), {})
        merged.append({**same, **edge, **{k: same[k] for k in ("evidence",) if same.get(k)}})
    return merged + list(by_key.values())


def not_found_again(draft: Dict[str, Any], refreshed: Dict[str, Any]) -> str:
    """What a refresh kept although the draft does not have it, so that somebody can delete what is really gone."""
    def edges(profile: Dict[str, Any]) -> List[Dict[str, Any]]:
        return _dicts((profile.get("topology") or {}).get("edges"))

    def names(repo: Dict[str, Any]) -> Set[str]:
        return {str(repo.get(k) or "").lower() for k in ("name", "github")} - {""}

    found_repos = {n for r in _dicts(draft.get("repos")) for n in names(r)}
    found_edges = {_edge_key(e) for e in edges(draft)}
    gone = {
        "repo": [str(r.get("name")) for r in _dicts(refreshed.get("repos")) if not names(r) & found_repos],
        "topology": [f"{e.get('from')} -> {e.get('to')} ({e.get('kind')})" for e in edges(refreshed) if _edge_key(e) not in found_edges],
    }
    parts = [f"{label} {', '.join(items)}" for label, items in gone.items() if items]
    return f"kept, but not found by this scan: {'; '.join(parts)}" if parts else ""


def apply_profile_draft(
    draft: Dict[str, Any],
    *,
    existing: Optional[Dict[str, Any]] = None,
    refresh: bool = False,
    accept_rule_ids: Optional[Sequence[str]] = None,
    accept_all_proposed: bool = False,
) -> Dict[str, Any]:
    """Assemble final clean `review-kit.profile.v1` JSON from a verified draft.

    When `refresh=True` and `existing` is supplied, everything in `existing` is kept and the draft adds to it:
    new `repos` and `topology` edges (and where they are now), `stacks_config`, `consumer_map`, `ssot`,
    `coding_conventions` and accepted rules. `brand`, `trackers` and the like are not touched.
    """
    clean = copy.deepcopy(draft)
    proposed = list(clean.pop("proposed_rules", None) or [])
    clean.pop("questions", None)
    clean.pop("_notes", None)
    clean.pop("_meta", None)

    clean.setdefault("schema", "review-kit.profile.v1")
    clean.setdefault("extends", "default")

    # Promote accepted proposed rules into custom_rules
    accepted_set = {str(x).strip() for x in (accept_rule_ids or ()) if str(x).strip()}
    active_rules: List[Dict[str, Any]] = [copy.deepcopy(r) for r in (clean.get("custom_rules") or []) if isinstance(r, dict)]
    active_ids = {str(r.get("id") or "") for r in active_rules}
    for pr in proposed:
        if not isinstance(pr, dict) or not pr.get("id"):
            continue
        pid = str(pr["id"])
        if accept_all_proposed or pid in accepted_set:
            if pid in active_ids:
                active_rules = [x for x in active_rules if str(x.get("id")) != pid]
            rule_copy = {k: v for k, v in pr.items() if k not in ("status", "rationale")}
            active_rules.append(rule_copy)
            active_ids.add(pid)
    clean["custom_rules"] = active_rules

    mine = existing if refresh and isinstance(existing, dict) else None
    if mine is not None:
        if mine.get("repos") and clean.get("repos"):
            clean["repos"] = _refresh_repos(_dicts(mine["repos"]), _dicts(clean["repos"]))
        if mine.get("topology") and clean.get("topology"):
            edges = _refresh_edges(_dicts(mine["topology"].get("edges")), _dicts(clean["topology"].get("edges")))
            clean["topology"] = {**mine["topology"], **clean["topology"], "edges": edges}

    # Normalize stack_order from topology.edges if present
    topo = clean.get("topology") if isinstance(clean.get("topology"), dict) else {}
    edges = [e for e in (topo.get("edges") or []) if isinstance(e, dict)]
    if edges and isinstance(clean.get("repos"), list) and clean["repos"]:
        topo_order, _ = pl.compute_topological_stack_order(clean["repos"], edges)
        for r in clean["repos"]:
            if isinstance(r, dict) and r.get("name") in topo_order:
                r["stack_order"] = topo_order[str(r["name"])]
        clean["repos"].sort(key=lambda x: (int(x.get("stack_order", 99)), str(x.get("name", ""))))
        if not clean.get("consumer_map"):
            derived_cm = _derive_consumer_map_from_topology(edges)
            if derived_cm:
                clean["consumer_map"] = derived_cm

    if mine is None:
        return clean

    # Non-destructive --refresh merge
    out = copy.deepcopy(mine)
    out.pop("_meta", None)
    for k in ("schema", "extends", "id", "workspace_root", "owner", "layers", "generated_patterns_append"):
        if clean.get(k) and not out.get(k):
            out[k] = copy.deepcopy(clean[k])
    if clean.get("workspace_root"):
        out["workspace_root"] = clean["workspace_root"]
    if clean.get("owner") and not out.get("owner"):
        out["owner"] = clean["owner"]

    # Update discovered structural sections
    if clean.get("repos"):
        out["repos"] = copy.deepcopy(clean["repos"])
    if clean.get("topology"):
        out["topology"] = copy.deepcopy(clean["topology"])
    if clean.get("consumer_map"):
        merged_cm = copy.deepcopy(out.get("consumer_map") or {})
        for k, vals in clean["consumer_map"].items():
            cur_list = list(merged_cm.get(k) or [])
            for v in vals:
                if v not in cur_list:
                    cur_list.append(v)
            merged_cm[k] = cur_list
        out["consumer_map"] = merged_cm
    if clean.get("stacks_config"):
        out["stacks_config"] = pl._deep_merge(clean["stacks_config"], out.get("stacks_config") or {})

    # Union-merge SSOT so user-curated docs are never dropped
    if isinstance(clean.get("ssot"), dict):
        cur_ssot = copy.deepcopy(out.get("ssot") or {"always": [], "by_language": {}, "local_spec_dirs": []})
        for key in ("always", "local_spec_dirs"):
            cur_ssot[key] = list(dict.fromkeys([*(cur_ssot.get(key) or []), *(clean["ssot"].get(key) or [])]))
        by_lang = copy.deepcopy(cur_ssot.get("by_language") or {})
        for lang, dlist in (clean["ssot"].get("by_language") or {}).items():
            cur_l = list(by_lang.get(lang) or [])
            for d in dlist or []:
                if d not in cur_l:
                    cur_l.append(d)
            by_lang[lang] = cur_l
        cur_ssot["by_language"] = by_lang
        out["ssot"] = cur_ssot

    # Preserve existing approved custom_rules; append newly accepted ones
    cur_rules = [copy.deepcopy(r) for r in (out.get("custom_rules") or []) if isinstance(r, dict)]
    cur_ids = {str(r.get("id") or "") for r in cur_rules}
    for r in active_rules:
        rid = str(r.get("id") or "")
        if rid and rid not in cur_ids:
            cur_rules.append(copy.deepcopy(r))
            cur_ids.add(rid)
    out["custom_rules"] = cur_rules

    # Preserve existing coding_conventions; union-merge newly discovered ones by id
    if isinstance(clean.get("coding_conventions"), list):
        cur_convs = [copy.deepcopy(c) for c in (out.get("coding_conventions") or []) if isinstance(c, dict)]
        cur_cids = {str(c.get("id") or "") for c in cur_convs}
        for c in clean["coding_conventions"]:
            if isinstance(c, dict):
                cid = str(c.get("id") or "")
                if cid and cid not in cur_cids:
                    cur_convs.append(copy.deepcopy(c))
                    cur_cids.add(cid)
        out["coding_conventions"] = cur_convs
    return out
