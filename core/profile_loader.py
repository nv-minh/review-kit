#!/usr/bin/env python3
"""Profile discovery, inheritance, legacy compatibility, and path resolution for Review Kit v3.

5-level fail-closed profile resolution order:
  1. Explicit `--profile <name|path>` (or legacy `--rules <path>`)
  2. `$REVIEW_KIT_PROFILE` environment variable
  3. Nearest `<git-root>/.review-kit/profile.json` walking up from `cwd`
  4. Auto-match against PR `owner/repo` across `~/.config/review-kit/profiles/` and `<KIT_ROOT>/profiles/`
  5. Built-in Zero-Config Default Profile (`profiles/default/profile.json`)

Python 3.9+ standard library only.
"""

from __future__ import annotations

import copy
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


def _resolve_kit_root() -> Path:
    cand = Path(__file__).resolve().parent.parent
    if (cand / "profiles" / "default" / "profile.json").is_file():
        return cand
    shared = Path(sys.prefix) / "share" / "review-kit"
    if (shared / "profiles" / "default" / "profile.json").is_file():
        return shared
    return cand


KIT_ROOT = _resolve_kit_root()
BUILTIN_PROFILES_DIR = KIT_ROOT / "profiles"


def get_state_dir() -> Path:
    raw = os.environ.get("REVIEW_KIT_STATE_DIR", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".local" / "state" / "review-kit"


def get_user_profiles_dir() -> Path:
    raw = os.environ.get("REVIEW_KIT_PROFILES_DIR", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".config" / "review-kit" / "profiles"


def get_profile_state_dir(profile: Dict[str, Any], state_dir: Optional[Path] = None) -> Path:
    base = state_dir or get_state_dir()
    pid = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(profile.get("id") or "default")).strip("-") or "default"
    return base / "profiles" / pid


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for key, val in override.items():
        if key == "layers" and isinstance(val, list) and isinstance(out.get("layers"), list):
            # Merge layers by id so child profiles can augment or replace individual layers cleanly
            by_id = {str(x.get("id")): copy.deepcopy(x) for x in out["layers"] if isinstance(x, dict)}
            order = [str(x.get("id")) for x in out["layers"] if isinstance(x, dict)]
            for item in val:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                lid = str(item["id"])
                if lid in by_id:
                    merged_layer = copy.deepcopy(by_id[lid])
                    extra_pats = list(item.get("patterns_append") or [])
                    for lk, lv in item.items():
                        if lk == "patterns_append":
                            continue
                        merged_layer[lk] = copy.deepcopy(lv)
                    if extra_pats:
                        existing = list(merged_layer.get("patterns") or [])
                        for p in extra_pats:
                            if p not in existing:
                                existing.append(p)
                        merged_layer["patterns"] = existing
                    by_id[lid] = merged_layer
                else:
                    by_id[lid] = copy.deepcopy(item)
                    order.append(lid)
            out["layers"] = [by_id[lid] for lid in order if lid in by_id]
            continue

        if key == "generated_patterns_append" and isinstance(val, list):
            existing = list(out.get("generated_patterns") or [])
            for p in val:
                if p not in existing:
                    existing.append(p)
            out["generated_patterns"] = existing
            continue

        if key == "protected_rule_prefixes_append" and isinstance(val, list):
            ps = out.setdefault("protected_suppression", {})
            existing = list(ps.get("rule_prefixes") or [])
            for p in val:
                if p not in existing:
                    existing.append(p)
            ps["rule_prefixes"] = existing
            continue

        if key == "custom_rules" and isinstance(val, list):
            existing_rules = list(out.get("custom_rules") or [])
            existing_ids = {str(r.get("id")) for r in existing_rules if isinstance(r, dict)}
            for r in val:
                if isinstance(r, dict) and str(r.get("id")) in existing_ids:
                    existing_rules = [x for x in existing_rules if str(x.get("id")) != str(r.get("id"))]
                existing_rules.append(copy.deepcopy(r))
            out["custom_rules"] = existing_rules
            continue

        if key == "coding_conventions" and isinstance(val, list):
            existing_convs = list(out.get("coding_conventions") or [])
            existing_cids = {str(c.get("id")) for c in existing_convs if isinstance(c, dict)}
            for c in val:
                if isinstance(c, dict) and str(c.get("id")) in existing_cids:
                    existing_convs = [x for x in existing_convs if str(x.get("id")) != str(c.get("id"))]
                existing_convs.append(copy.deepcopy(c))
            out["coding_conventions"] = existing_convs
            continue

        if isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], val)
        else:
            out[key] = copy.deepcopy(val)
    return out


def _adapt_legacy_mint_rules(raw: Dict[str, Any], source_path: Optional[Path]) -> Dict[str, Any]:
    """Upgrade legacy `mint-review-rules.v1` JSON cleanly into `review-kit.profile.v1`."""
    default_prof = _load_raw_json(BUILTIN_PROFILES_DIR / "default" / "profile.json")
    upgraded: Dict[str, Any] = copy.deepcopy(raw)
    upgraded["schema"] = "review-kit.profile.v1"
    upgraded.setdefault("id", "legacy-profile")
    upgraded.setdefault(
        "brand",
        {
            "name": "PR Review Kit",
            "short": "RK",
            "ui_lang": "vi",
            "comment_lang": "en",
            "default_actor": "Operator / System User",
        },
    )
    if not upgraded.get("workspace_root") and source_path is not None:
        # Legacy path: <FM_HOME>/data/review-kit/config/mint-rules.json -> FM_HOME
        cand = source_path.resolve().parent.parent.parent.parent
        if (cand / "projects").is_dir():
            upgraded["workspace_root"] = str(cand)

    # Map legacy confluence_registry -> trackers.atlassian & trackers.figma
    reg = raw.get("confluence_registry") or {}
    trackers = copy.deepcopy(default_prof.get("trackers", {}))
    if isinstance(reg, dict) and reg:
        trackers["atlassian"] = {
            "enabled": bool(reg.get("site")),
            "site": str(reg.get("site") or ""),
            "space_key": str(reg.get("space_key") or ""),
            "folders": dict(reg.get("folders") or {}),
            "common_pages": dict(reg.get("common_pages") or {}),
            "service_erds": dict(reg.get("service_erds") or {}),
        }
        if reg.get("figma_files"):
            trackers["figma"]["files"] = dict(reg.get("figma_files") or {})
        trackers["figma"]["client_frameworks"] = "react,nextjs"
    upgraded["trackers"] = trackers
    upgraded.setdefault("confluence_registry", reg)

    # Map legacy flat ssot dict into structured ssot + preserve legacy keys
    raw_ssot = raw.get("ssot") or {}
    if isinstance(raw_ssot, dict) and "always" not in raw_ssot:
        always = [raw_ssot["review_policy"]] if raw_ssot.get("review_policy") else []
        by_lang: Dict[str, List[str]] = {}
        if raw_ssot.get("go_standards"):
            by_lang["go"] = [raw_ssot["go_standards"]]
        if raw_ssot.get("fe_conventions"):
            by_lang["ts"] = [raw_ssot["fe_conventions"]]
        if raw_ssot.get("platform_topology"):
            by_lang["proto"] = [raw_ssot["platform_topology"]]
            by_lang["infra"] = [raw_ssot["platform_topology"]]
            by_lang["sql"] = [raw_ssot["platform_topology"]]
        ssot_merged = dict(raw_ssot)
        ssot_merged["always"] = always
        ssot_merged["by_language"] = by_lang
        upgraded["ssot"] = ssot_merged

    upgraded.setdefault(
        "signals",
        {
            "ticket_key_pattern": r"\b([A-Z]{2,10}-\d+)\b",
            "screen_id_patterns": [r"\b(FE\d+(?:-\d+)+(?:_\d+)?|SC[-_]?\d+(?:-\d+)*)\b"],
        },
    )
    upgraded.setdefault("stacks", ["auto"])
    upgraded.setdefault(
        "stacks_config",
        {
            "go": {
                "max_func_lines": int((raw.get("quality_thresholds") or {}).get("go_max_func_lines", 70)),
                "high_func_lines": int((raw.get("quality_thresholds") or {}).get("go_high_func_lines", 120)),
                "max_nesting": int((raw.get("quality_thresholds") or {}).get("go_max_nesting", 4)),
                "check_err_wrap": True,
            },
            "proto_grpc": {
                "proto_module": f"github.com/{raw.get('owner', '')}/protobuf" if raw.get("owner") else "",
                "proto_repo": "protobuf",
            },
            "graphql": {
                "client": "urql",
                "check_user_errors": True,
                "check_refetch_policy": True,
            },
        },
    )
    return _deep_merge(default_prof, upgraded)


def _load_raw_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"profile JSON must be an object: {path}")
    return data


def _find_named_profile(name: str) -> Optional[Path]:
    clean = str(name or "").strip()
    if not clean:
        return None
    for root in (get_user_profiles_dir(), BUILTIN_PROFILES_DIR):
        cand_dir = root / clean / "profile.json"
        if cand_dir.is_file():
            return cand_dir
        cand_file = root / f"{clean}.json"
        if cand_file.is_file():
            return cand_file
    return None


def _load_profile_file(path: Path, *, _seen: Optional[set] = None) -> Dict[str, Any]:
    resolved = path.resolve()
    seen = set(_seen or ())
    if str(resolved) in seen:
        raise ValueError(f"cyclic profile inheritance detected at {resolved}")
    seen.add(str(resolved))

    raw = _load_raw_json(resolved)
    schema = str(raw.get("schema") or "")
    if schema == "mint-review-rules.v1":
        merged = _adapt_legacy_mint_rules(raw, resolved)
    elif schema == "review-kit.profile.v1":
        extends = str(raw.get("extends") or "").strip()
        if extends:
            parent_path = _find_named_profile(extends)
            if parent_path is None:
                cand = (resolved.parent / extends)
                if cand.is_dir():
                    cand = cand / "profile.json"
                if cand.is_file():
                    parent_path = cand
            if parent_path is None:
                raise FileNotFoundError(f"parent profile {extends!r} referenced by {resolved} not found")
            parent_data = _load_profile_file(parent_path, _seen=seen)
            child_copy = {k: v for k, v in raw.items() if k != "extends"}
            merged = _deep_merge(parent_data, child_copy)
        else:
            merged = copy.deepcopy(raw)
    else:
        raise ValueError(
            f"unsupported profile schema {schema!r} in {resolved} "
            "(expected 'review-kit.profile.v1' or legacy 'mint-review-rules.v1')"
        )

    # Keep `confluence_registry` view synced from `trackers.atlassian` + `trackers.figma` for downstream compat
    atl = ((merged.get("trackers") or {}).get("atlassian") or {})
    fg = ((merged.get("trackers") or {}).get("figma") or {})
    if atl or fg:
        reg = dict(merged.get("confluence_registry") or {})
        if atl.get("site"):
            reg["site"] = atl["site"]
        if atl.get("space_key"):
            reg["space_key"] = atl["space_key"]
        if atl.get("folders"):
            reg["folders"] = dict(atl["folders"])
        if atl.get("common_pages"):
            reg["common_pages"] = dict(atl["common_pages"])
        if atl.get("service_erds"):
            reg["service_erds"] = dict(atl["service_erds"])
        if fg.get("files"):
            reg["figma_files"] = dict(fg["files"])
        merged["confluence_registry"] = reg

    # Resolve custom_probes relative to profile file directory
    raw_probes = merged.get("custom_probes") or []
    resolved_probes: List[str] = []
    for p in raw_probes:
        pp = Path(str(p)).expanduser()
        if not pp.is_absolute():
            pp = (resolved.parent / pp).resolve()
        resolved_probes.append(str(pp))
    merged["custom_probes"] = resolved_probes

    merged["_meta"] = {
        "source_path": str(resolved),
        "profile_dir": str(resolved.parent),
        "is_default": str(merged.get("id") or "") == "default",
    }
    return merged
