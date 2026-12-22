#!/usr/bin/env python3
"""Profile discovery, inheritance, legacy compatibility, and path resolution for Review Kit v3.

5-level fail-closed profile resolution order:
  1. Explicit `--profile <name|path>` (or legacy `--rules <path>`)
  2. `$REVIEW_KIT_PROFILE` environment variable
  3. Nearest `<git-root>/.review-kit/profile.json` walking up from `cwd` (never past the git root).
     This file lives in the tree under review, so it is UNTRUSTED unless the operator opts in with
     `REVIEW_KIT_TRUST_REPO_PROFILE=1` / `--trust-repo-profile`: only declarative fields are honored.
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
from typing import Any, Dict, List, Optional, Sequence, Tuple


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


TRUST_ENV = "REVIEW_KIT_TRUST_REPO_PROFILE"

# A profile found inside the working tree under review is authored by the PR author.
# Only these declarative keys are honored from it. Everything else (custom_probes, generated_patterns*,
# disabled_rules, layers, stacks*, ssot paths, trackers, security, thresholds, workspace_root, ...) can
# execute code, hide files or findings, widen file reads, or redirect credentials, so it is dropped.
UNTRUSTED_ALLOWED_KEYS = frozenset(
    {
        "schema",
        "id",
        "extends",
        "brand",
        "owner",
        "repos",
        "platform_repos",
        "topology",
        "consumer_map",
        "coding_conventions",
        "custom_rules",
    }
)

# Fields of a `repos[]` / `platform_repos[]` entry that hide files from review or read outside the checkout.
UNTRUSTED_REPO_FIELDS = ("skip_layers", "skip_l4_prefixes", "local_path")

_WARNED: set = set()


def is_review_profile(path: Any) -> bool:
    return "/.review-kit/" in f"/{path or ''}"


def changed_review_profile(slice_data: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The changed files that are, or were, below `.review-kit/`. A profile may even call itself generated."""
    files = [f for key in ("logic_files", "generated_files") for f in slice_data.get(key) or []]
    return [f for f in files if is_review_profile(f.get("filename")) or is_review_profile(f.get("previous_filename"))]


def repo_profile_trusted() -> bool:
    return os.environ.get(TRUST_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def warn_once(message: str) -> None:
    if message in _WARNED:
        return
    _WARNED.add(message)
    sys.stderr.write(f"warning: {message}\n")


def _sanitize_untrusted(raw: Dict[str, Any], source: Path) -> Tuple[Dict[str, Any], List[str]]:
    clean = {k: v for k, v in raw.items() if k in UNTRUSTED_ALLOWED_KEYS}
    dropped = [k for k in raw if k not in UNTRUSTED_ALLOWED_KEYS]
    for key in ("repos", "platform_repos"):
        if not isinstance(clean.get(key), list):
            continue
        entries = [r for r in clean[key] if isinstance(r, dict)]
        dropped += [f"{key}[].{field}" for field in UNTRUSTED_REPO_FIELDS if any(field in r for r in entries)]
        clean[key] = [{k: v for k, v in r.items() if k not in UNTRUSTED_REPO_FIELDS} for r in entries]
    dropped.sort()
    warnings: List[str] = []
    if dropped:
        warnings.append(
            f"ignored untrusted repo profile fields {', '.join(dropped)} from {source}; "
            f"the profile lives in the tree under review. Set {TRUST_ENV}=1 "
            "(or pass --trust-repo-profile) only for repositories you control"
        )
    return clean, warnings


def _load_profile_file(
    path: Path, *, _seen: Optional[set] = None, untrusted: bool = False
) -> Dict[str, Any]:
    resolved = path.resolve()
    seen = set(_seen or ())
    if str(resolved) in seen:
        raise ValueError(f"cyclic profile inheritance detected at {resolved}")
    seen.add(str(resolved))

    raw = _load_raw_json(resolved)
    trust_warnings: List[str] = []
    if untrusted:
        raw, trust_warnings = _sanitize_untrusted(raw, resolved)
    schema = str(raw.get("schema") or "")
    if schema == "mint-review-rules.v1":
        merged = _adapt_legacy_mint_rules(raw, resolved)
    elif schema == "review-kit.profile.v1":
        extends = str(raw.get("extends") or "").strip()
        if extends:
            parent_path = _find_named_profile(extends) if re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", extends) else None
            if parent_path is None and untrusted:
                trust_warnings.append(
                    f"untrusted repo profile extends {extends!r}, which is not a user or built-in profile; using 'default'"
                )
                parent_path = _find_named_profile("default")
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
    if isinstance(raw_probes, list) and all(isinstance(p, str) for p in raw_probes):
        resolved_probes: List[str] = []
        for p in raw_probes:
            pp = Path(p).expanduser()
            if not pp.is_absolute():
                pp = (resolved.parent / pp).resolve()
            resolved_probes.append(str(pp))
        merged["custom_probes"] = resolved_probes
    else:
        # Malformed value: keep it as-is so `validate_profile` reports it (never iterate a str per character)
        merged["custom_probes"] = raw_probes

    merged["_meta"] = {
        "source_path": str(resolved),
        "profile_dir": str(resolved.parent),
        "is_default": str(merged.get("id") or "") == "default",
        "trusted": not untrusted,
        "warnings": list(trust_warnings),
    }
    return merged


def _git_root_of(start: Path) -> Optional[Path]:
    cur = start
    for _ in range(64):
        if (cur / ".git").exists():
            return cur
        if cur.parent == cur:
            return None
        cur = cur.parent
    return None


def _announce_untrusted(prof: Dict[str, Any]) -> None:
    for w in (prof.get("_meta") or {}).get("warnings") or []:
        warn_once(w)


def _discover_cwd_profile(cwd: Optional[Path] = None) -> Optional[Path]:
    """Nearest `.review-kit/profile.json` from `cwd` up to (and including) the git root.

    Never walks past the git root. Outside any git repo only `cwd` itself is checked.
    """
    cur = (cwd or Path.cwd()).resolve()
    root = _git_root_of(cur)
    while True:
        cand = cur / ".review-kit" / "profile.json"
        if cand.is_file():
            return cand
        if root is None or cur == root or cur.parent == cur:
            return None
        cur = cur.parent


def _find_ignored_outer_profile(cwd: Optional[Path] = None) -> Optional[Path]:
    """A profile above the git root (for example a workspace-level one) that discovery deliberately skips."""
    start = (cwd or Path.cwd()).resolve()
    root = _git_root_of(start) or start
    home = Path.home().resolve()
    cur = root.parent
    for _ in range(12):
        cand = cur / ".review-kit" / "profile.json"
        if cand.is_file():
            return cand
        if cur == home or cur.parent == cur:
            break
        cur = cur.parent
    return None


def _looks_like_path(value: str) -> bool:
    return value.startswith(("~", ".")) or value.endswith(".json") or any(s and s in value for s in ("/", os.sep, os.altsep))


def _find_profile_by_id(profile_id: str, cwd: Optional[Path]) -> Optional[Tuple[Path, str, bool]]:
    """Resolve a profile `id` to a file: (path, resolved_via, untrusted).

    The operator's own profiles win over an untrusted repo profile that claims the same id.
    """
    pid = str(profile_id or "").strip()
    if not pid:
        return None
    found = [(Path(row["path"]), f"{row['scope']}-id", False) for row in list_available_profiles() if row["id"] == pid]
    cwd_prof = _discover_cwd_profile(cwd)
    if cwd_prof is not None:
        try:
            claimed = str(_load_raw_json(cwd_prof).get("id") or "")
        except Exception:
            claimed = ""
        if claimed == pid:
            trusted = repo_profile_trusted()
            found.insert(0 if trusted else len(found), (cwd_prof, "cwd-repo-id", not trusted))
    return found[0] if found else None


def _extract_owner_repo_pairs(pr_refs: Sequence[Any]) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    url_re = re.compile(r"https?://github\.com/([^/\s]+)/([^/\s]+)/pull/\d+")
    short_re = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:#\d+)?$")
    for item in pr_refs:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            o, r = str(item[0]).strip().lower(), str(item[1]).strip().lower()
            if o and r and (o, r) not in pairs:
                pairs.append((o, r))
            continue
        if isinstance(item, dict):
            o = str(item.get("owner") or "").strip().lower()
            r = str(item.get("repo") or "").strip().lower()
            if o and r and (o, r) not in pairs:
                pairs.append((o, r))
            continue
        s = str(item or "").strip()
        m = url_re.search(s)
        if m:
            pair = (m.group(1).lower(), m.group(2).lower())
            if pair not in pairs:
                pairs.append(pair)
            continue
        m2 = short_re.match(s)
        if m2:
            pair = (m2.group(1).lower(), m2.group(2).lower())
            if pair not in pairs:
                pairs.append(pair)
    return pairs


def list_available_profiles() -> List[Dict[str, Any]]:
    """List all discovered user and built-in profiles (excluding `_template`)."""
    results: List[Dict[str, Any]] = []
    seen_ids: set = set()
    for scope, root in (("user", get_user_profiles_dir()), ("builtin", BUILTIN_PROFILES_DIR)):
        if not root.is_dir():
            continue
        for child in sorted(root.iterdir()):
            if child.name.startswith("_"):
                continue
            pfile = (child / "profile.json") if child.is_dir() else (child if child.suffix == ".json" else None)
            if not pfile or not pfile.is_file():
                continue
            try:
                raw = _load_raw_json(pfile)
            except Exception:
                continue
            pid = str(raw.get("id") or child.stem)
            if pid in seen_ids:
                continue
            seen_ids.add(pid)
            results.append(
                {
                    "id": pid,
                    "scope": scope,
                    "path": str(pfile.resolve()),
                    "brand": str((raw.get("brand") or {}).get("name") or pid),
                    "owner": str(raw.get("owner") or ""),
                    "repos": [
                        str(r.get("github") or r.get("name") or "")
                        for r in (raw.get("repos") or [])
                        if isinstance(r, dict)
                    ],
                }
            )
    return results


def _match_profile_by_repos(pairs: Sequence[Tuple[str, str]]) -> Optional[Path]:
    if not pairs:
        return None
    pair_set = set(pairs)
    for root in (get_user_profiles_dir(), BUILTIN_PROFILES_DIR):
        if not root.is_dir():
            continue
        for child in sorted(root.iterdir()):
            if child.name.startswith("_") or child.name == "default":
                continue
            pfile = (child / "profile.json") if child.is_dir() else (child if child.suffix == ".json" else None)
            if not pfile or not pfile.is_file():
                continue
            try:
                raw = _load_raw_json(pfile)
            except Exception:
                continue
            owner_def = str(raw.get("owner") or "").strip().lower()
            for r in raw.get("repos") or []:
                if not isinstance(r, dict):
                    continue
                gh = str(r.get("github") or "").strip().lower()
                rname = str(r.get("name") or "").strip().lower()
                if "/" in gh:
                    ro, rr = gh.split("/", 1)
                    if (ro, rr) in pair_set:
                        return pfile
                elif owner_def and rname and (owner_def, rname) in pair_set:
                    return pfile
    return None


def resolve_profile(
    profile_arg: Optional[str] = None,
    *,
    rules_path: Optional[Path] = None,
    pr_refs: Sequence[Any] = (),
    cwd: Optional[Path] = None,
    recorded_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve and load the active Review Kit profile using the 5-level cascade.

    `profile_arg` is the operator's choice; `recorded_id` is the id an earlier stage wrote to its output.
    """
    # Level 1a: legacy --rules path
    if rules_path is not None:
        rp = Path(rules_path).expanduser()
        if not rp.is_file():
            raise FileNotFoundError(f"rules/profile file not found: {rp}")
        prof = _load_profile_file(rp)
        prof["_meta"]["resolved_via"] = "explicit-rules"
        return prof

    # Level 1b: explicit --profile <path|name|id>, else the id an earlier stage recorded
    explicit = str(profile_arg or "").strip()
    wanted = explicit or str(recorded_id or "").strip()
    if wanted:
        is_path = _looks_like_path(wanted)
        local = Path(wanted).expanduser()
        if local.is_dir():
            local = local / "profile.json"
        # The current directory is usually the checkout under review, where a pull request could plant a folder
        # called `default` and have its probes executed. So a bare name is never looked up there, and a recorded id
        # (which that checkout may have chosen) is never opened as a path at all.
        if explicit and is_path and local.is_file():
            prof = _load_profile_file(local)
            prof["_meta"]["resolved_via"] = "explicit-path"
            return prof
        named = _find_named_profile(wanted) if explicit or not is_path else None
        if named is not None:
            prof = _load_profile_file(named)
            prof["_meta"]["resolved_via"] = "explicit-name"
            return prof
        by_id = _find_profile_by_id(wanted, cwd)
        if by_id is not None:
            id_path, via, id_untrusted = by_id
            prof = _load_profile_file(id_path, untrusted=id_untrusted)
            prof["_meta"]["resolved_via"] = via
            _announce_untrusted(prof)
            return prof
        hint = "If it is a repo profile (<repo>/.review-kit/profile.json), run from inside that repo or pass --profile <path>"
        if explicit and local.is_file():
            hint = f"To load the local folder, pass it as a path: --profile ./{explicit}"
        raise FileNotFoundError(
            f"profile {wanted!r} not found (checked profile names and ids in {get_user_profiles_dir()} and {BUILTIN_PROFILES_DIR}). {hint}"
        )

    # Level 2: $REVIEW_KIT_PROFILE
    env_prof = os.environ.get("REVIEW_KIT_PROFILE", "").strip()
    if env_prof:
        prof = resolve_profile(env_prof, cwd=cwd)
        prof["_meta"]["resolved_via"] = "env"
        return prof

    # Level 3: <git-root>/.review-kit/profile.json, unless it is untrusted and the operator has a profile for this repo
    pairs = _extract_owner_repo_pairs(pr_refs)
    matched = _match_profile_by_repos(pairs)
    cwd_prof = _discover_cwd_profile(cwd)
    if cwd_prof is not None and (matched is None or repo_profile_trusted()):
        prof = _load_profile_file(cwd_prof, untrusted=not repo_profile_trusted())
        prof["_meta"]["resolved_via"] = "cwd-repo"
        _announce_untrusted(prof)
        return prof

    outer_warning = ""
    outer = _find_ignored_outer_profile(cwd)
    if outer is not None:
        outer_warning = (
            f"profile {outer} is above the git root and is not used automatically; "
            "pass --profile <path> (or set REVIEW_KIT_PROFILE) to use it"
        )
        warn_once(outer_warning)

    # Level 4: Auto-match by PR owner/repo
    if matched is not None:
        prof = _load_profile_file(matched)
        prof["_meta"]["resolved_via"] = "auto-pr-match"
        if cwd_prof is not None:
            prof["_meta"]["warnings"].append(
                f"ignored the untrusted repo profile {cwd_prof} because {matched} covers this repository; "
                f"set {TRUST_ENV}=1 to use the repo profile instead"
            )
            _announce_untrusted(prof)
        if outer_warning:
            prof["_meta"]["warnings"].append(outer_warning)
        return prof

    # Level 5: Zero-Config Default Profile
    default_path = BUILTIN_PROFILES_DIR / "default" / "profile.json"
    prof = _load_profile_file(default_path)
    prof["_meta"]["resolved_via"] = "default-zero-config"
    if outer_warning:
        prof["_meta"]["warnings"].append(outer_warning)
    if pairs and not prof.get("owner"):
        prof["owner"] = pairs[0][0]
    return prof


def get_workspace_root(profile: Dict[str, Any], override: Optional[Path] = None) -> Optional[Path]:
    if override is not None:
        return Path(override).expanduser().resolve()
    env_ws = os.environ.get("REVIEW_KIT_WORKSPACE", "").strip()
    if env_ws:
        return Path(env_ws).expanduser().resolve()
    ws = str(profile.get("workspace_root") or "").strip()
    if ws:
        return Path(ws).expanduser().resolve()
    # If profile came from `<repo>/.review-kit/profile.json`, repo parent is workspace root
    meta = profile.get("_meta") or {}
    pdir = str(meta.get("profile_dir") or "")
    if pdir and Path(pdir).name == ".review-kit":
        return Path(pdir).parent.resolve()
    return None


def resolve_workspace_path(
    rel_or_abs: str,
    profile: Dict[str, Any],
    workspace_root: Optional[Path] = None,
) -> Path:
    p = Path(str(rel_or_abs)).expanduser()
    if p.is_absolute():
        return p
    base = get_workspace_root(profile, override=workspace_root)
    if base is not None:
        return base / p
    return Path.cwd() / p


def find_repo_entry(profile: Dict[str, Any], repo_name: str) -> Optional[Dict[str, Any]]:
    target = str(repo_name or "").strip().lower()
    if not target:
        return None
    for r in profile.get("repos") or []:
        if not isinstance(r, dict):
            continue
        if str(r.get("name") or "").strip().lower() == target:
            return r
        gh = str(r.get("github") or "").strip().lower()
        if gh == target or gh.endswith("/" + target):
            return r
    for pr in profile.get("platform_repos") or []:
        if isinstance(pr, dict) and str(pr.get("name") or "").strip().lower() == target:
            return pr
    return None


def resolve_repo_local_path(
    profile: Dict[str, Any],
    repo_name: str,
    workspace_root: Optional[Path] = None,
) -> Optional[Path]:
    checkout = ((profile.get("_meta") or {}).get("checkouts") or {}).get(repo_name)  # from `--repo-path`
    if checkout:
        return Path(checkout)
    entry = find_repo_entry(profile, repo_name)
    if entry and entry.get("local_path"):
        cand = resolve_workspace_path(str(entry["local_path"]), profile, workspace_root)
        if cand.is_dir():
            return cand
    base = get_workspace_root(profile, override=workspace_root)
    if base is not None:
        for rel in (repo_name, f"projects/{repo_name}"):
            cand = base / rel
            if cand.is_dir():
                return cand
        if base.name.lower() == repo_name.lower() and (base / ".git").exists():
            return base
    # Check cwd itself
    cwd = Path.cwd()
    if cwd.name.lower() == repo_name.lower() and (cwd / ".git").exists():
        return cwd
    return None


VALID_TOPOLOGY_KINDS = {
    "proto_module",
    "graphql_client",
    "openapi_client",
    "http_rpc_call",
    "package_dep",
    "shared_db",
    "event_pubsub",
    "deploy_helm",
    "deploy_terraform",
    "ci_trigger",
    "other",
}


def compute_topological_stack_order(
    repos: Sequence[Dict[str, Any]],
    edges: Sequence[Dict[str, Any]],
) -> Tuple[Dict[str, int], List[str]]:
    """Compute 1-based stack_order via Kahn's topological sort on `topology.edges[]`.

    Edge direction: `{"from": A, "to": B}` means A depends on / calls / deploys B,
    so B (upstream contract/service) MUST rank BEFORE A (`stack_order[B] < stack_order[A]`).
    Returns `(order_map, cycle_repos)`.
    """
    repo_names: List[str] = []
    role_rank_map = {"contract": 1, "backend": 2, "fullstack": 2, "frontend": 3, "infra": 4}
    tie_meta: Dict[str, Tuple[int, int, str]] = {}
    for r in repos:
        if not isinstance(r, dict) or not r.get("name"):
            continue
        name = str(r["name"]).strip()
        if not name or name in tie_meta:
            continue
        repo_names.append(name)
        role_r = role_rank_map.get(str(r.get("role") or "").lower(), 5)
        explicit_ord = int(r.get("stack_order") or 99)
        tie_meta[name] = (role_r, explicit_ord, name.lower())

    known = set(repo_names)
    in_degree: Dict[str, int] = {n: 0 for n in repo_names}
    downstream: Dict[str, List[str]] = {n: [] for n in repo_names}
    seen_pairs: set = set()

    for e in edges or ():
        if not isinstance(e, dict):
            continue
        src = str(e.get("from") or "").strip()
        dst = str(e.get("to") or "").strip()
        if not src or not dst or src == dst or src not in known or dst not in known:
            continue
        if (src, dst) in seen_pairs:
            continue
        seen_pairs.add((src, dst))
        # dst is upstream of src -> dst comes first, src waits on dst
        downstream[dst].append(src)
        in_degree[src] += 1

    def _sort_key(name: str) -> Tuple[int, int, str]:
        return tie_meta.get(name, (5, 99, name.lower()))

    ready = sorted([n for n, d in in_degree.items() if d == 0], key=_sort_key)
    ordered: List[str] = []
    while ready:
        cur = ready.pop(0)
        ordered.append(cur)
        for nxt in sorted(downstream.get(cur, ()), key=_sort_key):
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                ready.append(nxt)
        ready.sort(key=_sort_key)

    cycle_repos = sorted([n for n in repo_names if n not in set(ordered)], key=_sort_key)
    ordered.extend(cycle_repos)
    return {name: idx for idx, name in enumerate(ordered, start=1)}, cycle_repos


def get_downstream_repos(
    profile: Dict[str, Any],
    source_repo: str,
    *,
    layer_id: Optional[str] = None,
    kinds: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """Return topology edges whose upstream target `to` matches `source_repo`.

    If `layer_id` is given, edges declaring non-empty `trigger_layers` only match when
    `layer_id` is included (edges without `trigger_layers` always match).
    """
    target = str(source_repo or "").strip().lower()
    if not target:
        return []
    topo = profile.get("topology") or {}
    edges = topo.get("edges") if isinstance(topo, dict) else None
    if not isinstance(edges, list):
        return []
    allowed_kinds = {str(k).strip().lower() for k in kinds} if kinds else None
    matches: List[Dict[str, Any]] = []
    for e in edges:
        if not isinstance(e, dict):
            continue
        to_name = str(e.get("to") or "").strip().lower()
        from_name = str(e.get("from") or "").strip()
        if not from_name or to_name != target:
            continue
        ekind = str(e.get("kind") or "other").strip().lower()
        if allowed_kinds and ekind not in allowed_kinds:
            continue
        if layer_id:
            t_layers = [str(x).strip().upper() for x in (e.get("trigger_layers") or []) if str(x).strip()]
            if t_layers and str(layer_id).strip().upper() not in t_layers:
                continue
        matches.append(e)
    return matches


VALID_RULE_MODES = {"forbid", "require_in_file", "import_boundary", "naming"}

# Legacy textual heuristics. Rules 1-2 are only used when the regex parser is unavailable; the
# structural check below is exact about nested quantifiers and avoids their false positives.
_REDOS_TEXT_NESTED = (
    (
        re.compile(r"\((?:\?:)?[^()\\]*(?:[+*]|\{\d+,\})\)\s*(?:[+*]|\{\d+,\})"),
        "nested unbounded quantifier (catastrophic backtracking risk)",
    ),
    (
        re.compile(r"\((?:\?:)?(?:\\[wdsWD]|[.\[])(?:[^()]*?)(?:[+*]|\{\d+,\})\)\s*(?:[+*]|\{\d+,\})"),
        "nested character-class quantifier (catastrophic backtracking risk)",
    ),
)
_REDOS_PATTERNS = (
    (
        re.compile(r"(?:\.\*){2,}|(?:\.\+){2,}"),
        "adjacent wildcard quantifiers (.*.* or .+.+)",
    ),
    (
        re.compile(r"\((?:\?:)?([^()|]+)\|\1\)\s*(?:[+*]|\{\d+,\})"),
        "overlapping identical alternation under quantifier",
    ),
)


def _regex_parser():
    """Return `(parser_module, constants_module)` for the stdlib regex parser, or None."""
    try:
        import re._constants as consts  # type: ignore[import-not-found]
        import re._parser as parser  # type: ignore[import-not-found]

        return parser, consts
    except ImportError:
        pass
    try:  # Python < 3.11
        import sre_constants as consts  # type: ignore[no-redef]
        import sre_parse as parser  # type: ignore[no-redef]

        return parser, consts
    except ImportError:
        return None


def _structural_redos(pattern: str) -> Optional[str]:
    """Detect `(X+Y?)+`-style ambiguity from the parsed regex tree.

    An unbounded repeat whose body both *starts* and *ends* with an unbounded repeat (ignoring
    optional parts in between/after) can split the same input many ways, which is the
    catastrophic-backtracking shape (`(a+)+`, `(\\w+\\s?)+$`, `(x+x?)+y`). A body that ends in a
    mandatory delimiter, such as `(\\w+,)+` or `(?:_[a-z]+)*`, is unambiguous and allowed.
    """
    mods = _regex_parser()
    if mods is None:
        return None
    parser, consts = mods
    try:
        tree = parser.parse(pattern)
    except Exception:
        return None
    big = 1 << 16
    repeats = {consts.MAX_REPEAT, consts.MIN_REPEAT}
    for name in ("POSSESSIVE_REPEAT",):
        if hasattr(consts, name):
            repeats.add(getattr(consts, name))
    atomic = getattr(consts, "ATOMIC_GROUP", None)

    def min_width(items) -> int:
        try:
            return parser.SubPattern(tree.state, list(items)).getwidth()[0]
        except Exception:
            return 1

    def edge_open(sub, from_end: bool) -> bool:
        seq = list(sub.data)
        if from_end:
            seq.reverse()
        for op, av in seq:
            if op in repeats:
                _lo, hi, body = av
                if hi >= big:
                    return True
                if min_width([(op, av)]) == 0:
                    continue
                return False
            if op == consts.SUBPATTERN:
                inner = av[-1]
                if edge_open(inner, from_end):
                    return True
                if min_width(inner.data) == 0:
                    continue
                return False
            if op == consts.BRANCH:
                branches = av[1]
                if any(edge_open(b, from_end) for b in branches):
                    return True
                if min(min_width(b.data) for b in branches) == 0:
                    continue
                return False
            if atomic is not None and op == atomic:
                return False
            if min_width([(op, av)]) == 0:
                continue
            return False
        return False

    def walk(sub) -> Optional[str]:
        for op, av in sub.data:
            if op in repeats:
                _lo, hi, body = av
                if hi >= big and edge_open(body, False) and edge_open(body, True):
                    return "nested unbounded quantifier (catastrophic backtracking risk)"
                found = walk(body)
                if found:
                    return found
            elif op == consts.SUBPATTERN:
                found = walk(av[-1])
                if found:
                    return found
            elif op == consts.BRANCH:
                for b in av[1]:
                    found = walk(b)
                    if found:
                        return found
            elif op in (consts.ASSERT, consts.ASSERT_NOT):
                found = walk(av[1])
                if found:
                    return found
        return None

    return walk(tree)


def check_regex_safety(pattern: str) -> Optional[str]:
    """Deterministic ReDoS guard for user/AI-supplied regex rules.

    Returns an actionable error message if the pattern looks unsafe, or None if safe.
    """
    s = str(pattern or "")
    if len(s) > 500:
        return f"regex length {len(s)} exceeds safe cap (500 chars)"
    structural = _structural_redos(s)
    if structural:
        return structural
    rules = _REDOS_PATTERNS if _regex_parser() is not None else _REDOS_TEXT_NESTED + _REDOS_PATTERNS
    for rx, reason in rules:
        if rx.search(s):
            return reason
    return None


def validate_custom_rule(cr: Any, label: str = "custom_rule") -> List[str]:
    """Validate a single declarative custom_rule across all 4 supported modes + ReDoS safety."""
    errors: List[str] = []
    if not isinstance(cr, dict):
        return [f"{label} must be an object"]
    mode = str(cr.get("mode") or "forbid").strip().lower()
    if mode not in VALID_RULE_MODES:
        errors.append(f"{label}.mode={mode!r} not in {sorted(VALID_RULE_MODES)}")
        return errors
    for req_f in ("id", "severity", "title"):
        if not cr.get(req_f):
            errors.append(f"{label} missing required field {req_f!r}")

    if mode == "forbid":
        if not cr.get("pattern"):
            errors.append(f"{label} (mode=forbid) missing required field 'pattern'")
    elif mode == "require_in_file":
        if not cr.get("trigger_pattern"):
            errors.append(f"{label} (mode=require_in_file) missing required field 'trigger_pattern'")
        if not cr.get("must_contain_pattern"):
            errors.append(f"{label} (mode=require_in_file) missing required field 'must_contain_pattern'")
    elif mode == "import_boundary":
        forb = cr.get("forbidden_imports")
        allow = cr.get("allowed_imports")
        if not (isinstance(forb, list) and forb) and not (isinstance(allow, list) and allow):
            errors.append(
                f"{label} (mode=import_boundary) requires non-empty 'forbidden_imports' or 'allowed_imports'"
            )
        for field_name, items in (("forbidden_imports", forb), ("allowed_imports", allow)):
            if not isinstance(items, list):
                continue
            for idx, item in enumerate(items):
                spec = str(item or "").strip()
                if spec.startswith("re:"):
                    pat = spec[3:]
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        errors.append(f"{label}.{field_name}[{idx}] invalid regex: {exc}")
                        continue
                    redos_err = check_regex_safety(pat)
                    if redos_err:
                        errors.append(f"{label}.{field_name}[{idx}] rejected by ReDoS guard: {redos_err}")
    elif mode == "naming":
        if not cr.get("filename_regex"):
            errors.append(f"{label} (mode=naming) missing required field 'filename_regex'")

    for rx_field in (
        "pattern",
        "exclude_pattern",
        "file_regex",
        "require_absence_in_file",
        "trigger_pattern",
        "must_contain_pattern",
        "filename_regex",
    ):
        raw_rx = cr.get(rx_field)
        if raw_rx:
            try:
                re.compile(str(raw_rx))
            except re.error as exc:
                errors.append(f"{label}.{rx_field} invalid regex: {exc}")
                continue
            redos_err = check_regex_safety(str(raw_rx))
            if redos_err:
                errors.append(f"{label}.{rx_field} rejected by ReDoS guard: {redos_err}")
    return errors


def validate_profile(profile: Dict[str, Any]) -> List[str]:
    """Validate structural integrity of a loaded review-kit profile."""
    errors: List[str] = []
    if not isinstance(profile, dict):
        return ["profile must be a JSON object"]
    if profile.get("schema") not in ("review-kit.profile.v1", "mint-review-rules.v1"):
        errors.append(f"unsupported profile schema: {profile.get('schema')!r}")
    if not profile.get("id"):
        errors.append("profile missing non-empty 'id'")
    layers = profile.get("layers")
    if not isinstance(layers, list) or not layers:
        errors.append("profile missing non-empty 'layers' list")
    else:
        layer_ids = {str(x.get("id")) for x in layers if isinstance(x, dict)}
        for req_l in ("L0", "L3", "L7", "L8"):
            if req_l not in layer_ids:
                errors.append(f"profile layers missing required core layer {req_l!r}")
    for idx, cr in enumerate(profile.get("custom_rules") or []):
        errors.extend(validate_custom_rule(cr, label=f"custom_rules[{idx}]"))

    dr_global = profile.get("disabled_rules")
    if dr_global is not None and not isinstance(dr_global, list):
        errors.append("disabled_rules must be a list of rule ID strings")

    for list_key in ("custom_probes", "generated_patterns", "generated_patterns_append", "stacks", "disabled_rules"):
        lv = profile.get(list_key)
        if lv is None:
            continue
        if not isinstance(lv, list):
            if list_key != "disabled_rules":
                errors.append(f"{list_key} must be a list of strings (got {type(lv).__name__})")
        elif not all(isinstance(x, str) and x.strip() for x in lv):
            errors.append(f"{list_key} must contain only non-empty strings")
    for gp in profile.get("generated_patterns") or []:
        if isinstance(gp, str):
            try:
                re.compile(gp)
            except re.error as exc:
                errors.append(f"generated_patterns entry {gp!r} is not a valid regex: {exc}")
    for obj_key in ("ssot", "trackers", "signals", "stacks_config", "quality_thresholds", "protected_suppression"):
        ov = profile.get(obj_key)
        if ov is not None and not isinstance(ov, dict):
            errors.append(f"{obj_key} must be an object (got {type(ov).__name__})")

    sec_cfg = profile.get("security")
    if sec_cfg is not None:
        if not isinstance(sec_cfg, dict):
            errors.append("security must be an object")
        else:
            if sec_cfg.get("allowed_registries") is not None and not isinstance(sec_cfg.get("allowed_registries"), list):
                errors.append("security.allowed_registries must be a list of hostnames")
            if sec_cfg.get("exclude_fp_categories") is not None and not isinstance(sec_cfg.get("exclude_fp_categories"), list):
                errors.append("security.exclude_fp_categories must be a list of strings")
            sca_mode = str(sec_cfg.get("sca") or "auto").strip().lower()
            if sca_mode not in ("auto", "osv-api", "osv-cli", "off", "none"):
                errors.append(f"security.sca={sca_mode!r} must be one of auto|osv-api|osv-cli|off")
    sc = profile.get("stacks_config")
    if isinstance(sc, dict):
        for st_name, st_cfg in sc.items():
            if isinstance(st_cfg, dict) and st_cfg.get("disabled_rules") is not None:
                if not isinstance(st_cfg.get("disabled_rules"), list):
                    errors.append(f"stacks_config.{st_name}.disabled_rules must be a list")

    convs = profile.get("coding_conventions")
    if convs is not None:
        if not isinstance(convs, list):
            errors.append("coding_conventions must be a list")
        else:
            for idx, conv in enumerate(convs):
                if not isinstance(conv, dict):
                    errors.append(f"coding_conventions[{idx}] must be an object")
                    continue
                for req_f in ("id", "title", "good_pattern"):
                    if not str(conv.get(req_f) or "").strip():
                        errors.append(f"coding_conventions[{idx}] missing required field {req_f!r}")
                for list_f in ("languages", "repos", "layers", "exemplars"):
                    lv = conv.get(list_f)
                    if lv is not None and not isinstance(lv, list):
                        errors.append(f"coding_conventions[{idx}].{list_f} must be a list")

    topo = profile.get("topology")
    if topo is not None:
        if not isinstance(topo, dict):
            errors.append("topology must be an object")
        else:
            edges = topo.get("edges")
            if edges is not None and not isinstance(edges, list):
                errors.append("topology.edges must be a list")
            elif isinstance(edges, list):
                for idx, e in enumerate(edges):
                    if not isinstance(e, dict):
                        errors.append(f"topology.edges[{idx}] must be an object")
                        continue
                    efrom = str(e.get("from") or "").strip()
                    eto = str(e.get("to") or "").strip()
                    ekind = str(e.get("kind") or "").strip()
                    if not efrom or not eto:
                        errors.append(f"topology.edges[{idx}] missing 'from' or 'to'")
                    elif efrom == eto:
                        errors.append(f"topology.edges[{idx}] self-edge not allowed ({efrom!r})")
                    if ekind and ekind not in VALID_TOPOLOGY_KINDS:
                        errors.append(
                            f"topology.edges[{idx}].kind={ekind!r} not in {sorted(VALID_TOPOLOGY_KINDS)}"
                        )
    return errors
