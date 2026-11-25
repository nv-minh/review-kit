#!/usr/bin/env python3
"""Zero-effort Project Onboarding Wizard (`rk init`) for Review Kit v3.1.

Scans one local git repository (or a workspace folder containing multiple git
repositories) read-only and either:
  - Generates a minimal `review-kit.profile.v1` JSON extending `default` (with
    deterministic cross-repo `topology.edges[]`, topological `stack_order`,
    `stacks_config`, `consumer_map`, and SSOT docs), OR
  - With `--scan-pack`, emits a compact `review-kit.onboard-pack.v1` JSON (~3-8k tok)
    for the AI onboarding skill (`rk-onboard`) to inspect deeper cross-repo links
    and project conventions.
  - With `--refresh`, non-destructively merges newly discovered repos/topology/ssot
    into an existing `profile.json` while preserving user-curated trackers & rules.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import onboard_scanner as ob
from core import profile_loader as pl
from core import rk_common as rk


def generate_profile_for_path(
    target_path: Path,
    *,
    profile_id: Optional[str] = None,
    brand_name: Optional[str] = None,
    ui_lang: str = "vi",
    comment_lang: str = "en",
    atlassian_site: str = "",
) -> Dict[str, Any]:
    """Inspect a git repo or multi-repo workspace directory and build a `review-kit.profile.v1` dict."""
    pack = ob.build_onboard_pack(target_path)
    root = Path(pack["workspace_root"])
    detected = pack.get("detected_repos") or []
    cand_edges = pack.get("deterministic_candidate_edges") or []
    derived_stacks_cfg = pack.get("suggested_stacks_config") or {}

    repos: List[Dict[str, Any]] = []
    all_langs: Set[str] = set()
    always_docs: List[str] = []
    by_lang_docs: Dict[str, List[str]] = {}
    has_next = False
    has_gql = False

    for d in detected:
        rlangs = list(d.get("languages") or [])
        all_langs.update(rlangs)
        has_next = has_next or bool(d.get("has_next"))
        has_gql = has_gql or bool(d.get("has_graphql"))
        repos.append(
            {
                "name": str(d["name"]),
                "github": str(d["github"]),
                "local_path": str(d["local_path"]),
                "stack_order": int(d.get("suggested_stack_order", 99)),
                "role": str(d.get("role_guess") or "fullstack"),
                "languages": sorted(rlangs),
                "default_branch": str(d.get("default_branch") or "main"),
            }
        )
        for doc_rel in d.get("doc_files") or []:
            fname = Path(doc_rel).name
            if fname in ("REVIEW.md", "AGENTS.md", "CLAUDE.md", "CONTRIBUTING.md"):
                if doc_rel not in always_docs:
                    always_docs.append(doc_rel)

    repos.sort(key=lambda r: (int(r.get("stack_order", 99)), str(r.get("name", ""))))
    for idx, r in enumerate(repos, start=1):
        r["stack_order"] = idx

    raw_id = profile_id or (repos[0]["name"] if len(repos) == 1 else root.name)
    clean_id = re.sub(r"[^a-zA-Z0-9._-]+", "-", raw_id.lower()).strip("-") or "project"
    bname = brand_name or clean_id.replace("-", " ").title()
    short = "".join(w[0] for w in re.split(r"[\s_-]+", bname) if w)[:4].upper() or "RK"

    figma_fw = "react,nextjs" if has_next else ("react" if "ts" in all_langs else "")
    figma_langs = "typescript,css" if "ts" in all_langs else ""

    profile: Dict[str, Any] = {
        "schema": "review-kit.profile.v1",
        "id": clean_id,
        "extends": "default",
        "brand": {
            "name": bname,
            "short": short,
            "ui_lang": ui_lang,
            "comment_lang": comment_lang,
            "default_actor": f"{bname} User",
        },
        "workspace_root": str(root),
        "owner": str(pack.get("primary_owner") or ""),
        "repos": repos,
        "stacks": ["auto"],
        "ssot": {
            "always": always_docs,
            "by_language": by_lang_docs,
            "local_spec_dirs": [],
        },
        "trackers": {
            "github_issues": {"enabled": True},
            "atlassian": {
                "enabled": bool(atlassian_site),
                "site": atlassian_site,
                "space_key": "",
                "folders": {},
            },
            "figma": {
                "enabled": True,
                "files": {},
                "client_frameworks": figma_fw or "react",
                "client_languages": figma_langs or "typescript,css",
            },
        },
        "custom_rules": [],
        "custom_probes": [],
    }
    if cand_edges:
        profile["topology"] = {
            "discovered_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "discovery_mode": "deterministic-init",
            "edges": cand_edges,
        }
        cmap = ob._derive_consumer_map_from_topology(cand_edges)
        if cmap:
            profile["consumer_map"] = cmap

    stacks_cfg: Dict[str, Any] = dict(derived_stacks_cfg)
    if has_gql and "graphql" not in stacks_cfg:
        stacks_cfg["graphql"] = {
            "client": "auto",
            "check_user_errors": False,
            "check_refetch_policy": False,
        }
    if stacks_cfg:
        profile["stacks_config"] = stacks_cfg
    return profile
