#!/usr/bin/env python3
"""Autonomous Multi-Hop Context Investigator & Multi-Transport Figma Reader
for Review Kit v3.

Given a `review-kit.slice.v1` JSON (or explicit PR signals), discovers business
and technical context across 4 bounded, relevance-scored hops without spending
LLM tokens:
  Hop 1: Jira ticket hydration + Parent Epic + Linked sibling tickets (or Jira
         search fallback when a teammate's PR omits the ticket key)
  Hop 2: Targeted Confluence folder CQL searches (FE PRDs, Mapping Docs,
         API Docs, Screen Test Cases, DB ERDs) + Cross-product Rovo Search
  Hop 3: Confluence child tree expansion + embedded link chasing (Confluence,
         Figma, Google Drive / Sheets)
  Hop 4: Multi-transport Figma discovery & extraction (Figma MCP call plans,
         Figma REST API via FIGMA_ACCESS_TOKEN, or pre-fetched figma-items.json)

Python 3.9+ standard library only. Strictly read-only on project repos and remote
APIs. Never logs or serializes secret tokens.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk
from packs.trackers import github_issues as gh_tracker


URL_RE = re.compile(r"https?://[^\s)\]>\"'`]+")
CONFLUENCE_PAGE_ID_RE = re.compile(r"atlassian\.net/wiki/(?:spaces/[^/]+/)?pages/(\d+)")
JIRA_BROWSE_RE = re.compile(r"atlassian\.net/browse/([A-Z]{2,10}-\d+)")

CQL_UNSAFE_RE = re.compile(r"[\"'\\*?~()\[\]{}|&^!<>]")

GENERIC_STOPWORDS = {
    "get", "set", "list", "create", "update", "delete", "remove", "add", "edit",
    "index", "page", "pages", "modal", "dialog", "button", "table", "form", "input",
    "common", "shared", "utils", "util", "types", "type", "hooks", "hook", "components",
    "component", "containers", "features", "modules", "helpers", "constants", "styles",
    "test", "tests", "mock", "mocks", "data", "file", "files", "item", "items",
    "error", "errors", "loading", "empty", "status", "result", "response", "request",
    "query", "mutation", "select", "where", "values", "schema", "public", "main",
}

FIGMA_STATE_KEYWORDS = (
    ("empty", ("empty", "no data", "0件", "データがありません", "空")),
    ("loading", ("loading", "skeleton", "spinner", "読み込み", "ローディング")),
    ("error", ("error", "invalid", "alert", "エラー", "バリデーション", "警告")),
    ("disabled", ("disabled", "inactive", "非活性", "無効", "グレーアウト")),
    ("selected", ("selected", "checked", "active", "選択中", "選択済")),
    ("hover", ("hover", "focus", "ホバー")),
    ("modal", ("modal", "dialog", "confirm", "モーダル", "ダイアログ", "確認")),
)


def sanitize_cql_term(term: str) -> str:
    """Strip CQL metacharacters and whitespace so untrusted PR strings never break CQL."""
    cleaned = CQL_UNSAFE_RE.sub(" ", str(term or ""))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:80]


def filter_meaningful_terms(terms: Sequence[str], *, min_len: int = 3) -> List[str]:
    """Filter generic stopwords while preserving screen IDs, CamelCase ops, and CJK text."""
    out: List[str] = []
    for raw in terms:
        t = sanitize_cql_term(raw)
        if not t:
            continue
        low = t.lower()
        if low in GENERIC_STOPWORDS:
            continue
        has_cjk = bool(re.search(r"[\u3040-\u30ff\u4e00-\u9fff]", t))
        if not has_cjk and len(t) < min_len:
            continue
        if t not in out:
            out.append(t)
    return out


def _extract_text_from_adf(node: Any) -> str:
    """Lightweight plain-text + link extractor for Jira ADF JSON."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return "\n".join(x for x in (_extract_text_from_adf(c) for c in node) if x)
    if not isinstance(node, dict):
        return str(node)
    ntype = str(node.get("type", ""))
    if ntype == "text":
        txt = str(node.get("text", ""))
        for mk in node.get("marks") or []:
            if isinstance(mk, dict) and mk.get("type") == "link":
                href = (mk.get("attrs") or {}).get("href", "")
                if href:
                    return f"{txt} {href}"
        return txt
    if ntype == "inlineCard":
        return str((node.get("attrs") or {}).get("url", ""))
    return "\n".join(
        x for x in (_extract_text_from_adf(c) for c in (node.get("content") or [])) if x
    )


def _unescape_md_url(url: str) -> str:
    """Undo Confluence/twg Markdown escapes inside URLs (e.g. `App\\_Screen` -> `App_Screen`)."""
    s = str(url or "").strip().rstrip(".,;)>]\"'")
    return s.replace("\\_", "_").replace("\\-", "-").replace("\\&", "&").replace("\\=", "=")


def _extract_urls_from_text(text: str) -> List[str]:
    seen: List[str] = []
    for u in URL_RE.findall(text or ""):
        clean = _unescape_md_url(u)
        if clean and clean not in seen:
            seen.append(clean)
    return seen


def _extract_shorthand_figma_urls(
    text: str,
    figma_files_map: Dict[str, str],
) -> List[str]:
    """Resolve profile-mapped Confluence shorthand Figma refs like `<FileName> — node 14660-367710`."""
    if not text or not figma_files_map:
        return []
    unescaped = text.replace("\\_", "_").replace("\\-", "-")
    found: List[str] = []
    for fname, fkey in figma_files_map.items():
        if not fname or not fkey or fname.lower() not in unescaped.lower():
            continue
        for ln in unescaped.splitlines():
            if fname.lower() not in ln.lower():
                continue
            for nid in re.findall(r"\b(\d{2,7}[-:]\d{2,8})\b", ln):
                url_nid = nid.replace(":", "-")
                cand = f"https://www.figma.com/design/{fkey}/{fname}?node-id={url_nid}"
                if cand not in found:
                    found.append(cand)
    return found


def _read_confluence_markdown(page_obj: Dict[str, Any]) -> str:
    """Resolve Confluence markdown body (including twg outputFile indirection) into inline text."""
    body = page_obj.get("markdown") if page_obj.get("markdown") is not None else page_obj.get("body")
    if isinstance(body, dict):
        out_file = body.get("outputFile")
        if out_file and Path(str(out_file)).is_file():
            return Path(str(out_file)).read_text(encoding="utf-8", errors="replace")
        return str((body.get("storage") or {}).get("value") or body.get("value") or "")
    return str(body or "")


def _unwrap_twg_items(data: Any) -> List[Dict[str, Any]]:
    """Unwrap twg JSON envelopes (`data`, `data.results`, `items`, or bare dict/list)."""
    if data is None:
        return []
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("items"), list):
        return [x for x in data["items"] if isinstance(x, dict)]
    inner = data.get("data")
    if isinstance(inner, list):
        return [x for x in inner if isinstance(x, dict)]
    if isinstance(inner, dict):
        if isinstance(inner.get("results"), list):
            return [x for x in inner["results"] if isinstance(x, dict)]
        if isinstance(inner.get("items"), list):
            return [x for x in inner["items"] if isinstance(x, dict)]
        return [inner]
    if isinstance(data.get("results"), list):
        return [x for x in data["results"] if isinstance(x, dict)]
    return [data]


def build_figma_mcp_calls(
    parsed: Dict[str, Any],
    *,
    include_design_context: bool = True,
    include_variable_defs: bool = False,
    include_comments: bool = True,
    client_frameworks: str = "react",
    client_languages: str = "typescript,css",
) -> List[Dict[str, Any]]:
    """Construct token-budgeted, schema-valid MCP call plans for Antigravity `figma_figma` & Claude Code Figma MCP."""
    fk = parsed["file_key"]
    nid = parsed.get("normalized_node_id") or ""
    kind = parsed.get("kind", "design")
    calls: List[Dict[str, Any]] = []

    if kind in ("design", "file", "proto"):
        if nid:
            if include_design_context:
                calls.append(
                    {
                        "server": "figma_figma",
                        "tool": "get_design_context",
                        "requires_skill": "figma-design-to-code",
                        "arguments": {
                            "fileKey": fk,
                            "nodeId": nid,
                            "clientFrameworks": client_frameworks or "react",
                            "clientLanguages": client_languages or "typescript,css",
                        },
                    }
                )
            else:
                # Token-saving secondary node path: compact XML tree (~1-3k tok) instead of full JSX dump
                calls.append(
                    {
                        "server": "figma_figma",
                        "tool": "get_metadata",
                        "arguments": {"fileKey": fk, "nodeId": nid},
                    }
                )
            if include_comments:
                calls.append(
                    {
                        "server": "figma_figma",
                        "tool": "get_comments",
                        "arguments": {"fileKey": fk, "nodeId": nid},
                    }
                )
            if include_variable_defs:
                calls.append(
                    {
                        "server": "figma_figma",
                        "tool": "get_variable_defs",
                        "arguments": {"fileKey": fk, "nodeId": nid},
                    }
                )
            calls.append(
                {
                    "server": "figma_figma",
                    "tool": "get_screenshot",
                    "arguments": {"fileKey": fk, "nodeId": nid, "maxDimension": 1024},
                }
            )
        else:
            # Never guess nodeId — omit nodeId so get_metadata lists top-level pages first
            calls.append(
                {
                    "server": "figma_figma",
                    "tool": "get_metadata",
                    "arguments": {"fileKey": fk},
                }
            )
            if include_comments:
                calls.append(
                    {
                        "server": "figma_figma",
                        "tool": "get_comments",
                        "arguments": {"fileKey": fk},
                    }
                )
    elif kind == "board":
        args: Dict[str, Any] = {"fileKey": fk}
        if nid:
            args["nodeId"] = nid
        calls.append({"server": "figma_figma", "tool": "get_figjam", "arguments": args})
        if nid:
            calls.append(
                {
                    "server": "figma_figma",
                    "tool": "get_screenshot",
                    "arguments": {"fileKey": fk, "nodeId": nid, "maxDimension": 1024},
                }
            )
        if include_comments:
            calls.append({"server": "figma_figma", "tool": "get_comments", "arguments": {"fileKey": fk}})
    elif kind == "make":
        calls.append(
            {
                "server": "figma_figma",
                "tool": "get_design_context",
                "requires_skill": "figma-design-to-code",
                "arguments": {"fileKey": fk, "nodeId": nid or "0:1"},
            }
        )
        if include_comments:
            calls.append({"server": "figma_figma", "tool": "get_comments", "arguments": {"fileKey": fk}})
    else:
        if include_comments:
            calls.append({"server": "figma_figma", "tool": "get_comments", "arguments": {"fileKey": fk}})

    return calls


def extract_figma_tree_to_items(
    figma_payload: Dict[str, Any],
    *,
    file_key: str,
    node_id: str,
    screen: str,
    figma_url: str = "",
    comments: Sequence[Dict[str, Any]] = (),
    screenshot_path: str = "",
) -> Dict[str, Any]:
    """Deterministically convert a Figma REST `/nodes` or `/files` JSON tree into `figma-items.json`."""
    items: List[Dict[str, Any]] = []
    states: List[Dict[str, Any]] = []
    seen_labels: Set[Tuple[str, str]] = set()
    seen_states: Set[Tuple[str, str]] = set()

    roots: List[Dict[str, Any]] = []
    if isinstance(figma_payload.get("nodes"), dict):
        for entry in figma_payload["nodes"].values():
            if isinstance(entry, dict) and isinstance(entry.get("document"), dict):
                roots.append(entry["document"])
    elif isinstance(figma_payload.get("document"), dict):
        roots.append(figma_payload["document"])
    elif isinstance(figma_payload, dict) and figma_payload.get("id"):
        roots.append(figma_payload)

    def _infer_element_type(name: str, parent_name: str, ntype: str) -> str:
        combo = f"{parent_name} {name}".lower()
        if any(k in combo for k in ("button", "btn", "cta", "ボタン")):
            return "button"
        if any(k in combo for k in ("input", "field", "textbox", "select", "dropdown", "入力")):
            return "input"
        if any(k in combo for k in ("table", "column", "header", "th", "見出し", "ヘッダ")):
            return "column"
        if any(k in combo for k in ("tab", "nav", "menu", "タブ")):
            return "tab"
        if any(k in combo for k in ("error", "alert", "toast", "banner", "エラー", "警告")):
            return "message"
        if any(k in combo for k in ("modal", "dialog", "モーダル", "ダイアログ")):
            return "modal"
        return "text" if ntype == "TEXT" else ntype.lower()

    def walk(node: Dict[str, Any], parent_name: str = "", depth: int = 0) -> None:
        if depth > 18 or not isinstance(node, dict):
            return
        if node.get("visible") is False:
            return
        nid = str(node.get("id") or "")
        name = str(node.get("name") or "").strip()
        ntype = str(node.get("type") or "").upper()
        chars = str(node.get("characters") or "").strip()

        # Detect UI state frames/variants (Empty, Error, Loading, Disabled, Selected, Modal)
        if ntype in ("FRAME", "COMPONENT", "COMPONENT_SET", "INSTANCE", "SECTION", "GROUP") and name:
            low_name = name.lower()
            for state_key, kws in FIGMA_STATE_KEYWORDS:
                if any(kw in low_name for kw in kws):
                    s_sig = (state_key, name)
                    if s_sig not in seen_states and len(states) < 40:
                        seen_states.add(s_sig)
                        # Gather short child text preview for context
                        child_texts: List[str] = []
                        for ch in node.get("children") or []:
                            if isinstance(ch, dict) and ch.get("characters"):
                                t = str(ch["characters"]).strip()
                                if t and t not in child_texts:
                                    child_texts.append(t)
                        note = f"Figma frame/variant `{name}`"
                        if child_texts:
                            note += f" — copy: {' / '.join(child_texts[:3])}"
                        states.append({"name": state_key, "note": note, "node": nid or node_id})
                    break

        if ntype == "TEXT" and chars:
            clean = re.sub(r"\s+", " ", chars).strip()
            if len(clean) >= 1 and len(items) < 120:
                is_req = ("*" in clean) or ("必須" in clean) or ("required" in f"{parent_name} {name}".lower())
                sig = (clean, nid)
                if sig not in seen_labels:
                    seen_labels.add(sig)
                    items.append(
                        {
                            "label": clean[:160],
                            "type": _infer_element_type(name, parent_name, ntype),
                            "required": True if is_req else None,
                            "node": nid or node_id,
                        }
                    )

        for child in node.get("children") or []:
            if isinstance(child, dict):
                walk(child, parent_name=name or parent_name, depth=depth + 1)

    for root in roots:
        walk(root)

    parsed_comments: List[Dict[str, str]] = []
    for c in comments or []:
        if not isinstance(c, dict):
            continue
        if c.get("resolved_at"):
            continue
        msg = str(c.get("message") or "").strip()
        if not msg:
            continue
        author = str((c.get("user") or {}).get("handle") or (c.get("user") or {}).get("name") or "")
        c_node = str((c.get("client_meta") or {}).get("node_id") or node_id)
        # Keep comments exclusively in `comments[]` (spec-ingest turns them into business_rules once; avoids 3x duplication)
        parsed_comments.append({"author": author, "message": msg[:400], "node": c_node})

    out: Dict[str, Any] = {
        "screen": screen or file_key,
        "source": f"figma://{file_key}/{node_id}" if node_id else f"figma://{file_key}",
        "figma_url": figma_url,
        "status": "ok",
        "items": items,
        "states": states,
        "comments": parsed_comments,
    }
    if screenshot_path:
        out["screenshot"] = screenshot_path
    return out


def _site_host(site: str) -> str:
    """`https://Acme.atlassian.net/wiki`, `acme.atlassian.net` and `acme` all name the same site."""
    host = re.sub(r"^https?://", "", site.strip(), flags=re.IGNORECASE).split("/", 1)[0].lower()
    return f"{host}.atlassian.net" if host and "." not in host else host


def _default_figma_rest_fetch(
    endpoint: str,
    *,
    token: str,
    timeout: int = 30,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Read-only Figma REST API GET helper using Python stdlib urllib (never logs token)."""
    url = f"https://api.figma.com/v1/{endpoint.lstrip('/')}"
    req = urllib.request.Request(url, headers={"X-Figma-Token": token, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), None
    except urllib.error.HTTPError as exc:
        return None, f"Figma REST HTTP {exc.code}"
    except Exception as exc:
        return None, f"Figma REST request failed: {exc}"


def _default_download_binary(url: str, dest: Path, timeout: int = 30) -> bool:
    try:
        req = urllib.request.Request(url, headers={"Accept": "image/png,*/*"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(resp.read())
        return dest.is_file() and dest.stat().st_size > 0
    except Exception:
        return False


def _score_confluence_candidate(
    *,
    title: str,
    excerpt: str,
    folder_kind: str,
    hop: int,
    signals: Dict[str, Any],
    explicit: bool = False,
    from_epic: bool = False,
    from_tree: bool = False,
) -> int:
    """Deterministic 0..100 relevance score so noise pages are never fetched."""
    if explicit:
        return 100
    score = 40 if from_epic else 25
    t_low = (title or "").lower()
    e_low = (excerpt or "").lower()

    for sid in signals.get("screen_ids", []):
        if sid.lower() in t_low:
            score += 55
            break
        if sid.lower() in e_low:
            score += 35
            break

    for jk in signals.get("jira_keys", []):
        if jk.lower() in t_low:
            score += 50
            break
        if jk.lower() in e_low:
            score += 30
            break

    for op in list(signals.get("rpc_ops", [])) + list(signals.get("graphql_ops", [])):
        if op.lower() in t_low:
            score += 45
            break
        if op.lower() in e_low:
            score += 25
            break

    for svc in signals.get("services", []):
        if svc.lower() in t_low or svc.replace("-", " ").lower() in t_low:
            score += 25
            break

    for lbl in signals.get("ui_labels_ja", []):
        if lbl in (title or ""):
            score += 40
            break
        if lbl in (excerpt or ""):
            score += 20
            break

    for rt in signals.get("routes", []):
        if rt.lower() in t_low:
            score += 25
            break

    if folder_kind in ("fe_prds", "mapping_docs", "api_docs", "screen_testcases"):
        score += 12
    elif folder_kind == "db_erds":
        score += 20
    if from_tree:
        # Explicit Confluence child page of an already high-relevance parent
        score = max(score, 65)

    return max(0, min(100, score))


def investigate_context(
    *,
    slice_data: Optional[Dict[str, Any]],
    rules: Dict[str, Any],
    site: Optional[str] = None,
    explicit_jira_keys: Sequence[str] = (),
    explicit_confluence_ids: Sequence[str] = (),
    explicit_figma_urls: Sequence[str] = (),
    cache_dir: Optional[Path] = None,
    offline: bool = False,
    use_cache: bool = True,
    refresh: bool = False,
    max_pages_override: Optional[int] = None,
    include_figma_vars: bool = False,
    twg_runner: Optional[Callable[[Sequence[str]], Tuple[Optional[Any], Optional[str]]]] = None,
    figma_fetcher: Optional[Callable[[str, str], Tuple[Optional[Dict[str, Any]], Optional[str]]]] = None,
    image_downloader: Optional[Callable[[str, Path], bool]] = None,
    figma_token: Optional[str] = None,
    fm_home: Optional[Path] = None,
    workspace_root: Optional[Path] = None,
    gh_issue_fetcher: Optional[Callable[[str, str, int], Tuple[Optional[Dict[str, Any]], Optional[str]]]] = None,
) -> Dict[str, Any]:
    """Execute the 4-Hop Autonomous Context Investigation Pipeline (GitHub Issues + Atlassian + Figma).

    Copies saved in `cache_dir` (by an earlier run, or by an agent that used an MCP) are read before the network.
    With `refresh` it is the other way round: a copy is only used for what cannot be fetched, and marked `stale`.
    """
    trackers = rules.get("trackers") or {}
    atl_cfg = trackers.get("atlassian") or {}
    figma_cfg = trackers.get("figma") or {}
    gh_issues_cfg = trackers.get("github_issues") or {"enabled": True}

    reg = rules.get("confluence_registry", {})
    limits = rules.get("discovery_limits", {})
    target_site = _site_host(str(site or atl_cfg.get("site") or reg.get("site") or ""))
    space_key = str(atl_cfg.get("space_key") or reg.get("space_key") or "").strip()
    folders = dict(atl_cfg.get("folders") or reg.get("folders") or {})
    service_erds = dict(atl_cfg.get("service_erds") or reg.get("service_erds") or {})
    figma_files_map: Dict[str, str] = dict(figma_cfg.get("files") or reg.get("figma_files") or {})
    figma_frameworks = str(figma_cfg.get("client_frameworks") or "react")
    figma_languages = str(figma_cfg.get("client_languages") or "typescript,css")

    max_jira = int(limits.get("max_jira_issues", 4))
    max_gh_issues = int(limits.get("max_github_issues", 4))
    max_queries = int(limits.get("max_search_queries", 6))
    max_trees = int(limits.get("max_tree_expansions", 2))
    max_pages = int(max_pages_override if max_pages_override is not None else limits.get("max_confluence_pages", 8))
    max_figma = int(limits.get("max_figma_nodes", 6))
    max_figma_dc = int(limits.get("max_figma_design_context_nodes", 2))
    min_score = int(limits.get("min_relevance_score", 45))

    ws = workspace_root or fm_home
    transports = rk.detect_transports(profile=rules, workspace_root=ws)
    has_twg = bool(twg_runner is not None or (not offline and rk.resolve_binary("twg")))
    run_twg = twg_runner or (lambda args: rk.twg_run_json(args))
    offline_note = "local and --offline reviews do not fetch tickets"
    no_twg = offline_note if offline else "`twg` is not installed"

    token_val = (
        figma_token
        if figma_token is not None
        else (os.environ.get("FIGMA_ACCESS_TOKEN") or os.environ.get("FIGMA_TOKEN") or "")
    )
    fetch_figma = (
        figma_fetcher
        or (lambda ep, tok: _default_figma_rest_fetch(ep, token=tok))
    )
    dl_image = image_downloader or _default_download_binary

    # Seed PR signals from slice.json + explicit CLI args
    base_signals = dict((slice_data or {}).get("signals") or {})
    pr_signals: Dict[str, List[Any]] = {
        "primary_jira_keys": list(base_signals.get("primary_jira_keys") or []),
        "jira_keys": list(base_signals.get("jira_keys") or []),
        "github_issues": list(base_signals.get("github_issues") or []),
        "screen_ids": list(base_signals.get("screen_ids") or []),
        "services": list(base_signals.get("services") or []),
        "rpc_ops": list(base_signals.get("rpc_ops") or []),
        "graphql_ops": list(base_signals.get("graphql_ops") or []),
        "db_tables": list(base_signals.get("db_tables") or []),
        "routes": list(base_signals.get("routes") or []),
        "ui_labels_ja": list(base_signals.get("ui_labels_ja") or []),
        "explicit_urls": list(base_signals.get("explicit_urls") or []),
    }

    if slice_data:
        if not pr_signals["github_issues"]:
            pr_signals["github_issues"] = gh_tracker.extract_github_issue_refs(slice_data)
        for pr in slice_data.get("prs", []):
            for k in rk.extract_jira_keys(pr.get("title"), pr.get("head"), pr.get("body"), profile=rules):
                if k not in pr_signals["jira_keys"]:
                    pr_signals["jira_keys"].append(k)
            for sid in rk.extract_screen_ids(pr.get("title"), pr.get("head"), pr.get("body"), profile=rules):
                if sid not in pr_signals["screen_ids"]:
                    pr_signals["screen_ids"].append(sid)
            for u in _extract_urls_from_text(str(pr.get("body") or "")):
                if u not in pr_signals["explicit_urls"]:
                    pr_signals["explicit_urls"].append(u)

    for k in explicit_jira_keys:
        for jk in rk.extract_jira_keys(k):
            if jk not in pr_signals["jira_keys"]:
                pr_signals["jira_keys"].insert(0, jk)
            if jk not in pr_signals["primary_jira_keys"]:
                pr_signals["primary_jira_keys"].insert(0, jk)
    for u in explicit_figma_urls:
        if u and u not in pr_signals["explicit_urls"]:
            pr_signals["explicit_urls"].append(u)

    discovery_log: List[Dict[str, Any]] = []
    mcp_handoff_queries: List[Dict[str, Any]] = []
    jira_context: Dict[str, List[Dict[str, Any]]] = {
        "primary_issues": [],
        "parent_epics": [],
        "linked_issues": [],
    }
    confluence_candidates: Dict[str, Dict[str, Any]] = {}
    figma_registry: Dict[Tuple[str, str], Dict[str, Any]] = {}
    google_drive_links: List[Dict[str, Any]] = []
    seen_drive_urls: Set[str] = set()

    def log_lookup(source: str, target: str, status: str, note: str, hop: int = 1) -> None:
        """`unavailable`: could not be read. `stale`: could not be read again, so the saved copy is used."""
        discovery_log.append({"hop": hop, "source": source, "target": target, "status": status, "note": note})

    def saved_copy(name: str) -> Optional[Any]:
        return rk.read_json_file(cache_dir / name) if cache_dir and use_cache else None

    def save_as(name: str) -> str:
        return str(cache_dir / name) if cache_dir else name

    def register_confluence_candidate(
        page_id: str,
        *,
        title: str = "",
        url: str = "",
        folder_kind: str = "",
        hop: int = 2,
        how_found: str = "",
        excerpt: str = "",
        explicit: bool = False,
        from_epic: bool = False,
        from_tree: bool = False,
        score_override: Optional[int] = None,
    ) -> None:
        pid = str(page_id or "").strip()
        if not pid.isdigit():
            return
        score = (
            score_override
            if score_override is not None
            else _score_confluence_candidate(
                title=title,
                excerpt=excerpt,
                folder_kind=folder_kind,
                hop=hop,
                signals=pr_signals,
                explicit=explicit,
                from_epic=from_epic,
                from_tree=from_tree,
            )
        )
        full_url = url or f"https://{target_site}/wiki/spaces/{space_key}/pages/{pid}"
        if full_url.startswith("/"):
            full_url = f"https://{target_site}/wiki{full_url}"
        existing = confluence_candidates.get(pid)
        if existing:
            if score > existing["relevance_score"]:
                existing["relevance_score"] = score
                existing["how_found"] = how_found or existing["how_found"]
            if title and (not existing["title"] or existing["title"].startswith("Confluence ")):
                existing["title"] = title
            if folder_kind and not existing["folder_kind"]:
                existing["folder_kind"] = folder_kind
            return
        confluence_candidates[pid] = {
            "page_id": pid,
            "title": title or f"Confluence {pid}",
            "url": full_url,
            "folder_kind": folder_kind,
            "hop": hop,
            "how_found": how_found,
            "relevance_score": score,
            "fetched": False,
            "cached_path": "",
        }

    def register_url(
        url: str,
        *,
        found_in: str,
        hop: int,
        from_epic: bool = False,
        title_hint: str = "",
        screen_context: str = "",
    ) -> None:
        nonlocal target_site
        clean = _unescape_md_url(url)
        if not clean:
            return
        low = clean.lower()
        host = (urllib.parse.urlsplit(clean).hostname or "").lower()
        if host.endswith(".atlassian.net"):
            if not target_site:
                target_site = host  # no site in the profile: the first one linked is the project's
            elif host != target_site and target_site.endswith(".atlassian.net"):
                # Page ids and ticket keys are only unique within one site.
                kind = "confluence" if "/wiki" in low else "jira"
                log_lookup(kind, clean, "unavailable", f"it is on {host}, and this review reads {target_site}")
                return
        m_cf = CONFLUENCE_PAGE_ID_RE.search(clean)
        if m_cf:
            if hop == 1:
                ov = 85 if from_epic else 100
            else:
                # Hop 3 embedded links inside Confluence pages are scored dynamically so primary screen docs win
                ov = None
            register_confluence_candidate(
                m_cf.group(1),
                title=title_hint,
                url=clean,
                hop=hop,
                how_found=f"Embedded link in {found_in}",
                explicit=(hop == 1 and not from_epic),
                from_epic=from_epic,
                score_override=ov,
            )
            return
        if "figma.com/" in low:
            parsed = rk.parse_figma_url(clean)
            if parsed:
                if parsed.get("file_name") and parsed.get("file_key"):
                    figma_files_map.setdefault(parsed["file_name"].replace(" ", "_"), parsed["file_key"])
                fkey = (parsed["file_key"], parsed["normalized_node_id"])
                if fkey not in figma_registry and len(figma_registry) < max_figma:
                    local_screens = rk.extract_screen_ids(screen_context, title_hint, found_in)
                    screen_hint = (
                        local_screens[0]
                        if local_screens
                        else (
                            pr_signals["screen_ids"][0]
                            if pr_signals["screen_ids"]
                            else (parsed["file_name"] or parsed["file_key"])
                        )
                    )
                    figma_registry[fkey] = {
                        **parsed,
                        "screen_hint": screen_hint,
                        "found_in": found_in,
                        "hop": hop,
                        "status": "pending_mcp" if transports["figma"]["kind"] == "mcp" else "unavailable",
                        "mcp_calls": [],  # Finalized in Hop 4 under max_figma_design_context_nodes budget
                        "items_json_path": "",
                        "screenshot_path": "",
                        "reason": "",
                    }
            return
        if "docs.google.com/" in low or "drive.google.com/" in low:
            if clean not in seen_drive_urls:
                seen_drive_urls.add(clean)
                google_drive_links.append(
                    {
                        "url": clean,
                        "title": "Google Sheets / Drive spec",
                        "found_in": found_in,
                        "note": "Export workbook as .xlsx or .csv locally and pass via `--doc` if detailed sheet rows are needed.",
                    }
                )

    # Seed explicit URLs from PR & external-sources.md
    for u in pr_signals["explicit_urls"]:
        register_url(u, found_in="PR metadata/comments", hop=1)
    for pid in explicit_confluence_ids:
        register_confluence_candidate(
            str(pid),
            hop=1,
            how_found="Explicit --confluence-id argument",
            explicit=True,
        )

    # Check profile local external-sources.md if configured (0 network calls)
    ext_rel = str((rules.get("ssot") or {}).get("external_sources") or "").strip()
    ext_path = rk.resolve_workspace_path(ext_rel, rules, workspace_root=ws) if ext_rel else None
    if ext_path is not None and ext_path.is_file() and pr_signals["jira_keys"]:
        active_key: Optional[str] = None
        for ln in ext_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("## "):
                matched = [k for k in pr_signals["jira_keys"] if rk.mentions_key(ln, k)]
                active_key = matched[0] if matched else None
                continue
            if active_key:
                for u in _extract_urls_from_text(ln):
                    register_url(u, found_in=f"external-sources.md ({active_key})", hop=1)

    # =========================================================================
    # HOP 1a: Native GitHub Issues Hydration (zero-config non-Jira projects)
    # =========================================================================
    hydrated_github_issues: List[Dict[str, Any]] = []
    if gh_issues_cfg.get("enabled", True) and pr_signals["github_issues"]:
        issue_refs = pr_signals["github_issues"]
        no_network = offline and gh_issue_fetcher is None
        if no_network:
            # A bare `#45` in a commit subject is usually a pull request, and offline nobody can tell.
            issue_refs = [r for r in issue_refs if r.get("closing", True)]
        hydrated_github_issues, gh_log = gh_tracker.hydrate_github_issues(
            issue_refs[:max_gh_issues],
            cache_dir=cache_dir if use_cache else None,
            gh_fetcher=(lambda *_ref: (None, offline_note)) if no_network else gh_issue_fetcher,
            refresh=refresh,
        )
        discovery_log.extend(gh_log)
        for ref in issue_refs[max_gh_issues:]:
            if ref.get("closing"):
                log_lookup("github-issue", ref["key"], "unavailable", f"over the limit max_github_issues={max_gh_issues}")
        for gi in hydrated_github_issues:
            issue_texts = [gi.get("title", ""), gi.get("body", "")] + [
                str(c.get("body", "")) for c in (gi.get("comments") or [])
            ]
            combined = "\n".join(t for t in issue_texts if t)
            for u in _extract_urls_from_text(combined):
                register_url(u, found_in=f"GitHub Issue {gi['key']}", hop=1)
            for sid in rk.extract_screen_ids(combined, profile=rules):
                if sid not in pr_signals["screen_ids"]:
                    pr_signals["screen_ids"].append(sid)

    atlassian_active = bool(
        target_site
        and (
            atl_cfg.get("enabled")
            or site
            or explicit_jira_keys
            or explicit_confluence_ids
            or any("atlassian.net" in str(u).lower() for u in pr_signals["explicit_urls"])
        )
    )

    # =========================================================================
    # HOP 1b: Jira Ticket Hydration + Parent Epic + Linked Sibling Tickets
    # =========================================================================
    hydrated_jira_keys: Set[str] = set()

    def _hydrate_jira_batch(keys: Sequence[str], bucket: str, reason: str) -> List[Dict[str, Any]]:
        if not atlassian_active:
            return []
        pending = [k for k in keys if k and k not in hydrated_jira_keys]
        remaining_budget = max(0, max_jira - len(hydrated_jira_keys))
        if bucket == "primary_issues":
            for k in pending[remaining_budget:]:
                log_lookup("jira", f"https://{target_site}/browse/{k}", "unavailable", f"over the limit max_jira_issues={max_jira}")
        pending = pending[:remaining_budget]
        if not pending:
            return []

        items: List[Dict[str, Any]] = []
        cache_path_by_key: Dict[str, Optional[Path]] = {
            k: (cache_dir / f"twg-jira-{k}.json") if cache_dir else None for k in pending
        }
        copies = {k: saved_copy(f"twg-jira-{k}.json") for k in pending}
        to_fetch = [k for k in pending if has_twg and (refresh or copies[k] is None)]
        j_err = None if has_twg else no_twg
        if to_fetch:
            j_data, j_err = run_twg(
                ["jira", "workitem", "get", *to_fetch, "--site", target_site, "--full", "-o", "json"]
            )
            # A batch has a row for every key; the ones that could not be read hold an error instead of fields.
            fetched_items = [i for i in _unwrap_twg_items(j_data) if i.get("fields") or i.get("summary")]
            for iss in fetched_items:
                ik = str(iss.get("key") or "").strip()
                if ik and cache_dir:
                    cp = cache_dir / f"twg-jira-{ik}.json"
                    cp.parent.mkdir(parents=True, exist_ok=True)
                    cp.write_text(
                        json.dumps({"data": [iss]}, ensure_ascii=False, separators=(",", ":")) + "\n",
                        encoding="utf-8",
                    )
                    cache_path_by_key[ik] = cp
            items.extend(fetched_items)

        fetched_keys = {str(i.get("key") or "").strip() for i in items}
        for k in pending if len(items) < len(pending) else ():  # a moved ticket comes back under its new key
            if k in fetched_keys:
                continue
            ticket_url = f"https://{target_site}/browse/{k}"
            if copies[k] is not None:
                items.extend(_unwrap_twg_items(copies[k]))
                if refresh:
                    log_lookup("jira", ticket_url, "stale", j_err or "`twg` did not return it")
                continue
            log_lookup("jira", ticket_url, "unavailable", j_err or "`twg` did not return it")
            if not has_twg:
                mcp_handoff_queries.append(
                    {
                        "hop": 1,
                        "capability": "atlassian",
                        "tool": "mcp__atlassian__getJiraIssue",
                        "arguments": {"cloudId": target_site, "issueIdOrKey": k},
                        "save_as": save_as(f"twg-jira-{k}.json"),
                        "reason": reason,
                    }
                )

        loaded: List[Dict[str, Any]] = []
        for iss in items:
            key = str(iss.get("key") or "").strip()
            if not key or key in hydrated_jira_keys:
                continue
            hydrated_jira_keys.add(key)
            fields = iss.get("fields") if isinstance(iss.get("fields"), dict) else iss
            summary = str(fields.get("summary") or "")
            issue_type = (
                str((fields.get("issuetype") or {}).get("name") or "")
                if isinstance(fields.get("issuetype"), dict)
                else str(fields.get("issuetype") or fields.get("issueType") or "")
            )
            status_name = (
                str((fields.get("status") or {}).get("name") or "")
                if isinstance(fields.get("status"), dict)
                else str(fields.get("status") or "")
            )
            desc_text = _extract_text_from_adf(fields.get("description"))
            comments_raw = iss.get("comments") or (fields.get("comment") or {}).get("comments") or []
            comment_texts = [
                _extract_text_from_adf(c.get("body"))
                for c in comments_raw
                if isinstance(c, dict)
            ]
            remote_links_raw = iss.get("remoteLinks") or iss.get("remote_links") or fields.get("remoteLinks") or []
            remote_urls: List[str] = []
            for rl in remote_links_raw:
                if not isinstance(rl, dict):
                    continue
                u = str((rl.get("object") or {}).get("url") or rl.get("url") or "").strip()
                if u:
                    remote_urls.append(u)

            all_text = "\n".join([summary, desc_text, *comment_texts, *remote_urls])
            for sid in rk.extract_screen_ids(all_text):
                if sid not in pr_signals["screen_ids"]:
                    pr_signals["screen_ids"].append(sid)
            for u in _extract_urls_from_text(all_text):
                register_url(
                    u,
                    found_in=f"jira:{key}",
                    hop=1,
                    from_epic=(bucket == "parent_epics"),
                    screen_context=summary,
                )

            parent_obj = fields.get("parent") if isinstance(fields.get("parent"), dict) else None
            parent_key = str(parent_obj.get("key") or "").strip() if parent_obj else ""
            linked_keys: List[str] = []
            for lk in fields.get("issuelinks") or iss.get("issuelinks") or []:
                if not isinstance(lk, dict):
                    continue
                for side in ("inwardIssue", "outwardIssue"):
                    target = lk.get(side)
                    if isinstance(target, dict) and target.get("key"):
                        tk = str(target["key"]).strip()
                        if tk and tk not in linked_keys:
                            linked_keys.append(tk)

            issue_cache = cache_path_by_key.get(key)
            rec = {
                "key": key,
                "summary": summary,
                "issue_type": issue_type,
                "status": status_name,
                "url": str(iss.get("url") or f"https://{target_site}/browse/{key}"),
                "parent_key": parent_key,
                "linked_keys": linked_keys,
                "cached_path": str(issue_cache) if issue_cache and issue_cache.is_file() else "",
            }
            jira_context[bucket].append(rec)
            loaded.append(rec)

        discovery_log.append(
            {
                "hop": 1,
                "tool": "twg.jira.get" if has_twg else "mcp_handoff.jira",
                "query": ", ".join(pending),
                "hits_count": len(loaded),
                "selected_ids": [x["key"] for x in loaded],
                "note": j_err or reason,
            }
        )
        return loaded

    # If no Jira key was present in the PR, try discovering one via Rovo Jira search using Screen ID / RPC op
    if atlassian_active and not pr_signals["jira_keys"] and has_twg:
        seed_terms = filter_meaningful_terms(
            pr_signals["screen_ids"] + pr_signals["rpc_ops"] + pr_signals["graphql_ops"] + pr_signals["ui_labels_ja"]
        )
        if seed_terms:
            q_term = seed_terms[0]
            r_data, r_err = run_twg(
                ["rovo", "search", f'"{q_term}"', "--app", "jira", "--limit", "5", "-o", "json"]
            )
            found_keys: List[str] = []
            for it in _unwrap_twg_items(r_data):
                for k in rk.extract_jira_keys(str(it.get("url") or ""), str(it.get("title") or "")):
                    if k not in found_keys:
                        found_keys.append(k)
            discovery_log.append(
                {
                    "hop": 1,
                    "tool": "twg.rovo.jira_fallback",
                    "query": q_term,
                    "hits_count": len(found_keys),
                    "selected_ids": found_keys[:2],
                    "note": r_err or "PR omitted Jira key; inferred candidate ticket(s) from screen/op signals",
                }
            )
            for fk in found_keys[:2]:
                if fk not in pr_signals["jira_keys"]:
                    pr_signals["jira_keys"].append(fk)

    primary_loaded = _hydrate_jira_batch(
        pr_signals["primary_jira_keys"] or pr_signals["jira_keys"],
        bucket="primary_issues",
        reason="Hydrate primary Jira ticket(s) from PR",
    )

    # Follow Parent Epic (1 hop up) + up to 2 linked sibling BE/FE tickets
    epic_keys = [x["parent_key"] for x in primary_loaded if x.get("parent_key")]
    if epic_keys:
        _hydrate_jira_batch(epic_keys[:1], bucket="parent_epics", reason="Hydrate parent Epic for overarching biz & Figma links")
    sibling_keys: List[str] = []
    for x in primary_loaded:
        for lk in x.get("linked_keys", []):
            if lk not in hydrated_jira_keys and lk not in sibling_keys:
                sibling_keys.append(lk)
    if sibling_keys:
        _hydrate_jira_batch(sibling_keys[:2], bucket="linked_issues", reason="Hydrate linked sibling BE/FE ticket(s)")

    # =========================================================================
    # HOP 2: Targeted Confluence Folder CQL + Cross-Product Rovo Search
    # =========================================================================
    # 2a. Zero-search DB ERD lookup for profile-configured services
    for svc in pr_signals["services"]:
        erd_entry = service_erds.get(svc)
        if isinstance(erd_entry, dict):
            if erd_entry.get("erd"):
                register_confluence_candidate(
                    str(erd_entry["erd"]),
                    title=f"{svc} DB ERD",
                    folder_kind="db_erds",
                    hop=2,
                    how_found=f"Service ERD registry match for `{svc}`",
                    score_override=72,
                )
            if erd_entry.get("columns"):
                register_confluence_candidate(
                    str(erd_entry["columns"]),
                    title=f"{svc} DB Column Descriptions",
                    folder_kind="db_erds",
                    hop=2,
                    how_found=f"Service ERD column registry match for `{svc}`",
                    score_override=72,
                )

    queries_used = 0

    def _run_cql_search(cql: str, *, folder_kind: str, label: str) -> int:
        nonlocal queries_used
        if queries_used >= max_queries:
            return 0
        queries_used += 1
        if not has_twg:
            mcp_handoff_queries.append(
                {
                    "hop": 2,
                    "capability": "atlassian",
                    "tool": "mcp__atlassian__searchConfluenceUsingCql",
                    "arguments": {"cloudId": target_site, "cql": cql, "limit": 6},
                    "reason": label,
                }
            )
            discovery_log.append(
                {
                    "hop": 2,
                    "tool": "mcp_handoff.cql",
                    "query": cql,
                    "hits_count": 0,
                    "selected_ids": [],
                    "note": f"twg unavailable; emitted CQL MCP handoff ({label})",
                }
            )
            return 0

        res, err = run_twg(
            [
                "confluence", "search", "query",
                "--cql", cql,
                "--site", target_site,
                "--limit", "6",
                "--excerpt",
                "-o", "json",
            ]
        )
        rows = _unwrap_twg_items(res)
        selected: List[str] = []
        for row in rows:
            content = row.get("content") if isinstance(row.get("content"), dict) else row
            pid = str(content.get("id") or content.get("pageId") or row.get("id") or "").strip()
            title = str(content.get("title") or row.get("title") or "")
            excerpt = str(row.get("excerpt") or "")
            webui = str((content.get("_links") or {}).get("webui") or "")
            if pid.isdigit():
                register_confluence_candidate(
                    pid,
                    title=title,
                    url=webui,
                    folder_kind=folder_kind,
                    hop=2,
                    how_found=label,
                    excerpt=excerpt,
                )
                selected.append(pid)
        discovery_log.append(
            {
                "hop": 2,
                "tool": "twg.confluence.cql",
                "query": cql,
                "hits_count": len(rows),
                "selected_ids": selected,
                "note": err or label,
            }
        )
        return len(selected)

    def _run_rovo_search(query: str, *, label: str) -> int:
        nonlocal queries_used
        if queries_used >= max_queries:
            return 0
        queries_used += 1
        if not has_twg:
            return 0
        res, err = run_twg(
            [
                "rovo", "search", query,
                "--app", "confluence",
                "--app", "jira",
                "--app", "google-drive",
                "--limit", "8",
                "-o", "json",
            ]
        )
        rows = _unwrap_twg_items(res)
        selected: List[str] = []
        for it in rows:
            src = str(it.get("source") or "").lower()
            url = str(it.get("url") or "")
            title = str(it.get("title") or "")
            snippet = str(it.get("snippet") or it.get("text") or "")
            if src == "confluence":
                m_cf = CONFLUENCE_PAGE_ID_RE.search(url)
                if m_cf:
                    register_confluence_candidate(
                        m_cf.group(1),
                        title=title,
                        url=url,
                        folder_kind="rovo",
                        hop=2,
                        how_found=label,
                        excerpt=snippet,
                    )
                    selected.append(m_cf.group(1))
            elif src == "google-drive" and url:
                if url not in seen_drive_urls:
                    seen_drive_urls.add(url)
                    google_drive_links.append(
                        {
                            "url": url,
                            "title": title or "Google Drive document",
                            "found_in": f"Rovo search ({query})",
                            "note": snippet[:180] or "Discovered via Rovo Google Drive connector",
                        }
                    )
                    selected.append(title[:40] or url)
            elif src == "jira" and url:
                m_j = JIRA_BROWSE_RE.search(url)
                if m_j and m_j.group(1) not in hydrated_jira_keys and len(hydrated_jira_keys) < max_jira:
                    _hydrate_jira_batch([m_j.group(1)], bucket="linked_issues", reason=f"Discovered via Rovo ({query})")
                    selected.append(m_j.group(1))
        discovery_log.append(
            {
                "hop": 2,
                "tool": "twg.rovo.search",
                "query": query,
                "hits_count": len(rows),
                "selected_ids": selected,
                "note": err or label,
            }
        )
        return len(selected)

    # Prioritized Hop 2 query schedule (only when Atlassian tracker is active; uses profile folders or space_key)
    scheduled_hop2: List[Tuple[str, str, str, str]] = []
    if atlassian_active:
        if pr_signals["jira_keys"]:
            pk = sanitize_cql_term(pr_signals["jira_keys"][0])
            if pk:
                scheduled_hop2.append(("rovo", f'"{pk}"', "rovo", f"Rovo search for ticket {pk}"))

        clean_screens = filter_meaningful_terms(pr_signals["screen_ids"], min_len=3)
        if clean_screens:
            s0 = clean_screens[0]
            for fkey, flabel in (
                ("fe_prds", "FE PRD"),
                ("mapping_docs", "Mapping Doc"),
                ("screen_testcases", "Screen Test Case"),
            ):
                fid = str(folders.get(fkey) or "").strip()
                if fid:
                    scheduled_hop2.append(
                        ("cql", f'ancestor = {fid} AND type = page AND (title ~ "{s0}" OR text ~ "{s0}")', fkey, f"{flabel} folder search for screen `{s0}`")
                    )
            if not any(folders.get(k) for k in ("fe_prds", "mapping_docs", "screen_testcases")) and space_key:
                scheduled_hop2.append(
                    ("cql", f'space = "{sanitize_cql_term(space_key)}" AND type = page AND (title ~ "{s0}" OR text ~ "{s0}")', "space", f"Confluence space search for screen `{s0}`")
                )

        clean_ops = filter_meaningful_terms(
            pr_signals["rpc_ops"] + pr_signals["graphql_ops"], min_len=5
        )
        if clean_ops:
            op0 = clean_ops[0]
            api_folder = str(folders.get("api_docs") or "").strip()
            if api_folder:
                scheduled_hop2.append(
                    ("cql", f'ancestor = {api_folder} AND type = page AND (title ~ "{op0}" OR text ~ "{op0}")', "api_docs", f"API Design Doc folder search for op `{op0}`")
                )
            elif space_key:
                scheduled_hop2.append(
                    ("cql", f'space = "{sanitize_cql_term(space_key)}" AND type = page AND (title ~ "{op0}" OR text ~ "{op0}")', "space", f"Confluence space search for op `{op0}`")
                )

        scheduled_hop2 = scheduled_hop2[:max_queries]

    def _exec_hop2_item(item: Tuple[str, str, str, str]) -> Tuple[Tuple[str, str, str, str], Optional[Any], Optional[str]]:
        kind, q_str, _fk, _lbl = item
        if not has_twg:
            return item, None, None
        if kind == "rovo":
            res, err = run_twg(
                ["rovo", "search", q_str, "--app", "confluence", "--app", "jira", "--app", "google-drive", "--limit", "8", "-o", "json"]
            )
            return item, res, err
        res, err = run_twg(
            ["confluence", "search", "query", "--cql", q_str, "--site", target_site, "--limit", "6", "--excerpt", "-o", "json"]
        )
        return item, res, err

    hop2_results: List[Tuple[Tuple[str, str, str, str], Optional[Any], Optional[str]]] = []
    if scheduled_hop2:
        if has_twg and len(scheduled_hop2) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(scheduled_hop2))) as pool:
                futs = [pool.submit(_exec_hop2_item, it) for it in scheduled_hop2]
                hop2_results = [fut.result() for fut in futs]
        else:
            hop2_results = [_exec_hop2_item(it) for it in scheduled_hop2]

    for (kind, q_str, fk, lbl), res, err in hop2_results:
        queries_used += 1
        if not has_twg:
            if kind == "cql":
                mcp_handoff_queries.append(
                    {
                        "hop": 2,
                        "capability": "atlassian",
                        "tool": "mcp__atlassian__searchConfluenceUsingCql",
                        "arguments": {"cloudId": target_site, "cql": q_str, "limit": 6},
                        "reason": lbl,
                    }
                )
                discovery_log.append(
                    {
                        "hop": 2,
                        "tool": "mcp_handoff.cql",
                        "query": q_str,
                        "hits_count": 0,
                        "selected_ids": [],
                        "note": f"twg unavailable; emitted CQL MCP handoff ({lbl})",
                    }
                )
            continue
        rows = _unwrap_twg_items(res)
        selected: List[str] = []
        if kind == "rovo":
            for it in rows:
                src = str(it.get("source") or "").lower()
                url = str(it.get("url") or "")
                title = str(it.get("title") or "")
                snippet = str(it.get("snippet") or it.get("text") or "")
                if src == "confluence":
                    m_cf = CONFLUENCE_PAGE_ID_RE.search(url)
                    if m_cf:
                        register_confluence_candidate(
                            m_cf.group(1),
                            title=title,
                            url=url,
                            folder_kind="rovo",
                            hop=2,
                            how_found=lbl,
                            excerpt=snippet,
                        )
                        selected.append(m_cf.group(1))
                elif src == "google-drive" and url:
                    if url not in seen_drive_urls:
                        seen_drive_urls.add(url)
                        google_drive_links.append(
                            {
                                "url": url,
                                "title": title or "Google Drive document",
                                "found_in": f"Rovo search ({q_str})",
                                "note": snippet[:180] or "Discovered via Rovo Google Drive connector",
                            }
                        )
                        selected.append(title[:40] or url)
                elif src == "jira" and url:
                    m_j = JIRA_BROWSE_RE.search(url)
                    if m_j and m_j.group(1) not in hydrated_jira_keys and len(hydrated_jira_keys) < max_jira:
                        _hydrate_jira_batch([m_j.group(1)], bucket="linked_issues", reason=f"Discovered via Rovo ({q_str})")
                        selected.append(m_j.group(1))
            discovery_log.append(
                {
                    "hop": 2,
                    "tool": "twg.rovo.search",
                    "query": q_str,
                    "hits_count": len(rows),
                    "selected_ids": selected,
                    "note": err or lbl,
                }
            )
        else:
            for row in rows:
                content = row.get("content") if isinstance(row.get("content"), dict) else row
                pid = str(content.get("id") or content.get("pageId") or row.get("id") or "").strip()
                title = str(content.get("title") or row.get("title") or "")
                excerpt = str(row.get("excerpt") or "")
                webui = str((content.get("_links") or {}).get("webui") or "")
                if pid.isdigit():
                    register_confluence_candidate(
                        pid,
                        title=title,
                        url=webui,
                        folder_kind=fk,
                        hop=2,
                        how_found=lbl,
                        excerpt=excerpt,
                    )
                    selected.append(pid)
            discovery_log.append(
                {
                    "hop": 2,
                    "tool": "twg.confluence.cql",
                    "query": q_str,
                    "hits_count": len(rows),
                    "selected_ids": selected,
                    "note": err or lbl,
                }
            )

    # Query 5: Fallback search by Japanese UI label or route if fewer than 2 Confluence hits so far
    high_hits = [c for c in confluence_candidates.values() if c["relevance_score"] >= min_score]
    if atlassian_active and space_key and len(high_hits) < 2 and queries_used < max_queries:
        fallback_terms = filter_meaningful_terms(
            pr_signals["ui_labels_ja"] + pr_signals["routes"], min_len=3
        )
        if fallback_terms:
            ft = fallback_terms[0]
            _run_cql_search(
                f'space = "{space_key}" AND type = page AND (title ~ "{ft}" OR text ~ "{ft}")',
                folder_kind="space_fallback",
                label=f"Confluence space fallback search for `{ft}`",
            )

    # =========================================================================
    # HOP 3: Confluence Child Tree Expansion & Top-K Full Page Fetch + Link Chase
    # =========================================================================
    if not has_twg and use_cache and cache_dir:
        # Searches are handed to the Atlassian MCP too; the pages the agent picked are the ones it saved here.
        for saved_page in sorted(cache_dir.glob("twg-confluence-*.json")):
            page_id = saved_page.stem[len("twg-confluence-"):]
            register_confluence_candidate(page_id, how_found="Page saved in the run folder", explicit=True)
    sorted_initial = sorted(
        [c for c in confluence_candidates.values() if c["relevance_score"] >= min_score],
        key=lambda x: (-x["relevance_score"], x["hop"], x["page_id"]),
    )

    if has_twg and max_trees > 0:
        tree_targets = [
            c for c in sorted_initial
            if c.get("folder_kind") in ("api_docs", "fe_prds", "") or c["relevance_score"] >= 80
        ][:max_trees]

        def _fetch_tree(parent_c: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[Any], Optional[str]]:
            t_res, t_err = run_twg(
                [
                    "confluence", "tree",
                    "--target", parent_c["page_id"],
                    "--depth", "2",
                    "--site", target_site,
                    "-o", "json",
                ]
            )
            return parent_c, t_res, t_err

        tree_results: List[Tuple[Dict[str, Any], Optional[Any], Optional[str]]] = []
        if len(tree_targets) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(tree_targets))) as pool:
                tree_results = [f.result() for f in [pool.submit(_fetch_tree, p) for p in tree_targets]]
        else:
            tree_results = [_fetch_tree(p) for p in tree_targets]

        for parent_c, t_res, t_err in tree_results:
            descendants = []
            if isinstance(t_res, dict):
                descendants = (t_res.get("data") or {}).get("descendants") or []
            added_children: List[str] = []
            for d in descendants:
                if not isinstance(d, dict):
                    continue
                if d.get("type") not in ("page", "live_doc"):
                    continue
                cid = str(d.get("id") or "").strip()
                ctitle = str(d.get("title") or "")
                if cid.isdigit() and cid != parent_c["page_id"]:
                    register_confluence_candidate(
                        cid,
                        title=ctitle,
                        folder_kind=parent_c.get("folder_kind", "child"),
                        hop=3,
                        how_found=f"Child page under `{parent_c['title']}` ({parent_c['page_id']})",
                        from_tree=True,
                        score_override=max(65, parent_c["relevance_score"] - 12),
                    )
                    added_children.append(cid)
            discovery_log.append(
                {
                    "hop": 3,
                    "tool": "twg.confluence.tree",
                    "query": parent_c["page_id"],
                    "hits_count": len(descendants),
                    "selected_ids": added_children,
                    "note": t_err or f"Expanded child tree of {parent_c['title']}",
                }
            )

    # Fetch top-K highest-relevance Confluence pages concurrently (with 1 bounded pass for newly embedded links)
    fetched_ids: Set[str] = set()
    for _pass in range(2):
        ranked = sorted(
            [
                c for c in confluence_candidates.values()
                if c["relevance_score"] >= min_score and c["page_id"] not in fetched_ids
            ],
            key=lambda x: (-x["relevance_score"], x["hop"], x["page_id"]),
        )
        slots_left = max(0, max_pages - len(fetched_ids))
        batch = ranked[:slots_left]
        if not batch:
            break
        newly_discovered_links = 0

        def _fetch_page(cand: Dict[str, Any]) -> Tuple[Dict[str, Any], Optional[Any], Optional[str], bool]:
            """Return (candidate, page, why it was not fetched, whether the page is a saved copy)."""
            pid = cand["page_id"]
            copy = saved_copy(f"twg-confluence-{pid}.json")
            if not has_twg or (copy is not None and not refresh):
                return cand, copy, None if has_twg else no_twg, copy is not None
            c_data, c_err = run_twg(
                [
                    "confluence", "content", "get", pid,
                    "--site", target_site,
                    "--detail", "full",
                    "--format", "md",
                    "-o", "json",
                ]
            )
            if c_data is None and copy is not None:
                return cand, copy, c_err, True
            return cand, c_data, c_err, False

        page_results: List[Tuple[Dict[str, Any], Optional[Any], Optional[str], bool]] = []
        if len(batch) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(batch))) as pool:
                page_results = [f.result() for f in [pool.submit(_fetch_page, c) for c in batch]]
        else:
            page_results = [_fetch_page(batch[0])]

        for cand, c_data, c_err, from_cache in page_results:
            pid = cand["page_id"]
            fetched_ids.add(pid)
            c_cache = cache_dir / f"twg-confluence-{pid}.json" if cache_dir else None
            if c_data is not None:
                if from_cache and refresh:
                    log_lookup("confluence", cand["url"], "stale", c_err or "`twg` did not return it", hop=3)
                # Materialize external twg body.outputFile inline so cached JSON stays self-contained
                page_obj = (c_data.get("data") if isinstance(c_data, dict) and isinstance(c_data.get("data"), dict) else c_data)
                md_text = _read_confluence_markdown(page_obj) if isinstance(page_obj, dict) else ""
                if isinstance(page_obj, dict) and md_text:
                    page_obj["markdown"] = md_text
                    if page_obj.get("title"):
                        cand["title"] = str(page_obj["title"])
                if c_cache:
                    if not from_cache or not c_cache.is_file():
                        c_cache.parent.mkdir(parents=True, exist_ok=True)
                        c_cache.write_text(
                            json.dumps(c_data, ensure_ascii=False, separators=(",", ":")) + "\n",
                            encoding="utf-8",
                        )
                    cand["cached_path"] = str(c_cache)
                cand["fetched"] = True

                # Harvest secondary embedded Confluence / Figma / Google Drive links from the page body
                before_cf = len(confluence_candidates)
                md_link_labels: Dict[str, str] = {}
                for lm in re.finditer(r"\[([^\]]{2,120})\]\((https?://[^)\s]+)\)", md_text):
                    md_link_labels[_unescape_md_url(lm.group(2))] = lm.group(1).replace("\\_", "_").strip()
                for u in _extract_urls_from_text(md_text):
                    register_url(
                        u,
                        found_in=f"confluence:{pid}",
                        hop=3,
                        title_hint=md_link_labels.get(u, ""),
                        screen_context=cand["title"],
                    )
                for su in _extract_shorthand_figma_urls(md_text, figma_files_map):
                    register_url(
                        su,
                        found_in=f"confluence:{pid} (shorthand)",
                        hop=3,
                        screen_context=cand["title"],
                    )
                newly_discovered_links += max(0, len(confluence_candidates) - before_cf)
            else:
                log_lookup("confluence", cand["url"], "unavailable", c_err or "`twg` did not return it", hop=3)
                if not has_twg:
                    mcp_handoff_queries.append(
                        {
                            "hop": 3,
                            "capability": "atlassian",
                            "tool": "mcp__atlassian__getConfluencePage",
                            "arguments": {"cloudId": target_site, "pageId": pid, "contentFormat": "markdown"},
                            "save_as": save_as(f"twg-confluence-{pid}.json"),
                            "reason": cand["how_found"],
                        }
                    )
        if newly_discovered_links == 0:
            break

    # =========================================================================
    # HOP 4: Multi-Transport Figma Extraction (Local -> MCP -> REST API -> Honest Fallback)
    # =========================================================================
    figma_targets: List[Dict[str, Any]] = []
    # Index any pre-existing local figma-items*.json inside cache_dir
    local_figma_files: List[Tuple[Path, Dict[str, Any]]] = []
    if cache_dir and cache_dir.is_dir():
        for fp in sorted(cache_dir.glob("figma-items*.json")):
            try:
                fdata = json.loads(fp.read_text(encoding="utf-8"))
                if isinstance(fdata, dict):
                    local_figma_files.append((fp, fdata))
            except Exception:
                continue

    figma_comments_cache: Dict[str, List[Dict[str, Any]]] = {}
    mcp_file_comments_emitted: Set[str] = set()
    dc_budget_used = 0

    def _use_local_items(target: Dict[str, Any], lp: Path, ldata: Dict[str, Any]) -> None:
        target["items_json_path"] = str(lp)
        target["screenshot_path"] = str(ldata.get("screenshot") or "")
        if ldata.get("status") == "ok":
            target["status"] = "parsed"
            target["reason"] = f"Loaded pre-fetched Figma items ({len(ldata.get('items', []))} items, {len(ldata.get('states', []))} states)"
        else:
            target["status"] = "unavailable"
            target["reason"] = str(ldata.get("reason") or "Marked unavailable in local figma-items.json")
        figma_targets.append(target)

    for (_fk, _nid), target in figma_registry.items():
        fk = target["file_key"]
        nid = target["normalized_node_id"]
        safe_id = re.sub(r"[^A-Za-z0-9_-]+", "_", f"{fk}_{nid or 'root'}")[:60]

        # Build token-budgeted MCP call plan: reserve heavy get_design_context for top-N primary nodes
        use_dc = bool(nid and dc_budget_used < max_figma_dc)
        if use_dc:
            dc_budget_used += 1
        emit_comments = bool(nid) or (fk not in mcp_file_comments_emitted)
        if not nid:
            mcp_file_comments_emitted.add(fk)
        target["mcp_calls"] = build_figma_mcp_calls(
            target,
            include_design_context=use_dc,
            include_variable_defs=include_figma_vars,
            include_comments=emit_comments,
            client_frameworks=figma_frameworks,
            client_languages=figma_languages,
        )

        # Priority A: Check pre-fetched local figma-items*.json (e.g. written by Figma MCP or user)
        own_copy = f"figma-items-{safe_id}.json"  # written by this function, or by the agent as `save_as` says
        can_fetch = bool(token_val and not offline and target["kind"] in ("design", "file", "proto", "board"))
        matched_local: Optional[Tuple[Path, Dict[str, Any]]] = None
        for lp, ldata in local_figma_files:
            src_str = str(ldata.get("source") or "") + " " + str(ldata.get("figma_url") or "")
            if fk in src_str and (not nid or nid in src_str or target["node_id"] in src_str):
                matched_local = (lp, ldata)
                break
        is_old_copy = bool(refresh and matched_local and matched_local[0].name == own_copy)
        if matched_local and not (is_old_copy and can_fetch):
            _use_local_items(target, *matched_local)
            if is_old_copy:
                log_lookup("figma", target["url"], "stale", "it can only be read through the Figma MCP", hop=4)
            continue

        # Priority B: Figma REST API CLI transport when token is provided (headless/CI friendly)
        if can_fetch:
            ep = (
                f"files/{urllib.parse.quote(fk)}/nodes?ids={urllib.parse.quote(nid)}"
                if nid
                else f"files/{urllib.parse.quote(fk)}?depth=3"
            )
            f_json, f_err = fetch_figma(ep, token_val)
            if f_json is not None:
                # Cache Figma file comments per file_key so N nodes in the same file only call /comments once
                if fk not in figma_comments_cache:
                    c_json, _ = fetch_figma(f"files/{urllib.parse.quote(fk)}/comments", token_val)
                    figma_comments_cache[fk] = (c_json or {}).get("comments", []) if isinstance(c_json, dict) else []
                comments_list = figma_comments_cache[fk]
                shot_path = ""
                if nid and cache_dir:
                    img_json, _ = fetch_figma(
                        f"images/{urllib.parse.quote(fk)}?ids={urllib.parse.quote(nid)}&format=png&scale=1",
                        token_val,
                    )
                    img_url = str(((img_json or {}).get("images") or {}).get(nid) or "")
                    if img_url:
                        dest_png = cache_dir / f"fig-{safe_id}.png"
                        if dl_image(img_url, dest_png):
                            shot_path = str(dest_png)

                items_obj = extract_figma_tree_to_items(
                    f_json,
                    file_key=fk,
                    node_id=nid,
                    screen=target["screen_hint"],
                    figma_url=target["url"],
                    comments=comments_list,
                    screenshot_path=shot_path,
                )
                if cache_dir:
                    cache_dir.mkdir(parents=True, exist_ok=True)
                    out_items = cache_dir / own_copy
                    out_items.write_text(
                        json.dumps(items_obj, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8",
                    )
                    target["items_json_path"] = str(out_items)
                target["screenshot_path"] = shot_path
                target["status"] = "parsed"
                target["reason"] = f"Fetched via Figma REST API ({len(items_obj['items'])} labels, {len(items_obj['states'])} states)"
                discovery_log.append(
                    {
                        "hop": 4,
                        "tool": "figma.rest_api",
                        "query": f"{fk}/{nid or 'root'}",
                        "hits_count": len(items_obj["items"]),
                        "selected_ids": [nid or fk],
                        "note": target["reason"],
                    }
                )
                figma_targets.append(target)
                continue
            if matched_local:
                _use_local_items(target, *matched_local)
                log_lookup("figma", target["url"], "stale", str(f_err), hop=4)
                continue
            target["reason"] = f"Figma REST API failed ({f_err}); fall back to Figma MCP"

        # Priority C: Emit exact Figma MCP call plan (`figma_figma` / `mcp__figma__*`) or honest unavailable
        if transports["figma"]["kind"] == "mcp":
            target["status"] = "pending_mcp"
            target["reason"] = (
                target["reason"]
                or f"Ready for Figma MCP ({transports['figma']['active']}): execute mcp_calls[] and save {own_copy}"
            )
            for mc in target["mcp_calls"]:
                mcp_handoff_queries.append(
                    {
                        "hop": 4,
                        "capability": "figma",
                        "server": mc["server"],
                        "tool": mc["tool"],
                        "requires_skill": mc.get("requires_skill", ""),
                        "arguments": mc["arguments"],
                        "save_as": save_as(own_copy),
                        "reason": f"Figma link discovered in {target['found_in']}",
                    }
                )
        else:
            target["status"] = "unavailable"
            target["reason"] = (
                target["reason"]
                or "Figma MCP not connected and FIGMA_ACCESS_TOKEN unset; install Figma plugin, set FIGMA_ACCESS_TOKEN, or provide figma-items.json"
            )
        discovery_log.append(
            {
                "hop": 4,
                "tool": "figma.mcp_handoff" if target["status"] == "pending_mcp" else "figma.unavailable",
                "query": f"{fk}/{nid or 'root'}",
                "hits_count": 0,
                "selected_ids": [],
                "note": target["reason"],
            }
        )
        figma_targets.append(target)

    # Order final Confluence list by relevance desc
    all_confluence = sorted(
        confluence_candidates.values(),
        key=lambda x: (-int(x["relevance_score"]), int(x["hop"]), x["page_id"]),
    )

    inv_id = str(
        (slice_data or {}).get("review_id")
        or (pr_signals["jira_keys"][0] if pr_signals["jira_keys"] else "")
        or (hydrated_github_issues[0]["key"] if hydrated_github_issues else "context-investigation")
    )
    payload = {
        "schema": "review-kit.investigation.v1",
        "profile_id": str(rules.get("id") or "default"),
        "investigation_id": inv_id,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "site": target_site,
        "transports": transports,
        "pr_signals": pr_signals,
        "github_issues": hydrated_github_issues,
        "jira_context": jira_context,
        "confluence_pages": all_confluence,
        "figma_targets": figma_targets,
        "google_drive_links": google_drive_links,
        "discovery_log": discovery_log,
        "unavailable_sources": [
            {"type": e["source"], "ref": e["target"], "reason": e["note"]}
            for e in discovery_log
            if e.get("status") == "unavailable"
        ],
        "mcp_handoff_queries": mcp_handoff_queries,
        "summary": {
            "github_issues_hydrated": len(hydrated_github_issues),
            "jira_hydrated": len(hydrated_jira_keys),
            "confluence_discovered": len(all_confluence),
            "confluence_fetched": sum(1 for c in all_confluence if c["fetched"]),
            "figma_discovered": len(figma_targets),
            "figma_parsed": sum(1 for f in figma_targets if f["status"] == "parsed"),
            "figma_pending_mcp": sum(1 for f in figma_targets if f["status"] == "pending_mcp"),
            "google_drive_discovered": len(google_drive_links),
            "mcp_handoff_count": len(mcp_handoff_queries),
        },
    }
    errs = rk.validate_context_investigation(payload)
    if errs:
        raise rk.ReviewKitError("context investigation validation failed: " + "; ".join(errs))
    return payload


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Autonomous 4-hop GitHub Issues / Jira / Confluence / Drive / Figma context investigator."
    )
    ap.add_argument("--slice", help="Path to review-kit.slice.v1 JSON")
    ap.add_argument("--site", help="Atlassian site domain (default from profile)")
    ap.add_argument("--jira-key", action="append", default=[], help="Explicit Jira key to seed investigation; repeatable")
    ap.add_argument("--confluence-id", action="append", default=[], help="Explicit Confluence page ID; repeatable")
    ap.add_argument("--figma-url", action="append", default=[], help="Explicit Figma URL; repeatable")
    ap.add_argument("--cache-dir", help="Directory to cache fetched Issue/Jira/Confluence/Figma snapshots")
    ap.add_argument("--max-pages", type=int, help="Override max Confluence pages to fetch")
    ap.add_argument("--no-cache", action="store_true", help="Ignore cached snapshots")
    ap.add_argument("--offline", action="store_true", help="Never perform network calls (emit MCP handoffs only)")
    ap.add_argument("--include-figma-vars", action="store_true", help="Include get_variable_defs in Figma MCP handoff plans")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--workspace", help="Optional local workspace root")
    ap.add_argument("--out", help="Destination JSON file (defaults to stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    slice_data = None
    if args.slice:
        sp = Path(args.slice)
        if not sp.is_file():
            raise rk.ReviewKitError(f"slice JSON not found: {sp}")
        slice_data = json.loads(sp.read_text(encoding="utf-8"))
    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        recorded_id=(slice_data or {}).get("profile_id"),
        pr_refs=(slice_data or {}).get("prs") or (),
    )

    cache_dir = Path(args.cache_dir) if args.cache_dir else (Path(args.out).parent / "specs" if args.out else None)
    payload = investigate_context(
        slice_data=slice_data,
        rules=rules,
        site=args.site,
        explicit_jira_keys=args.jira_key,
        explicit_confluence_ids=args.confluence_id,
        explicit_figma_urls=args.figma_url,
        cache_dir=cache_dir,
        offline=args.offline,
        use_cache=not args.no_cache,
        max_pages_override=args.max_pages,
        include_figma_vars=args.include_figma_vars,
        workspace_root=Path(args.workspace) if args.workspace else None,
    )
    out_text = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text + "\n", encoding="utf-8")
        st = payload["summary"]
        print(
            f"investigation written: {out_path} (GH-Issues={st['github_issues_hydrated']}, "
            f"Jira={st['jira_hydrated']}, "
            f"Confluence={st['confluence_fetched']}/{st['confluence_discovered']}, "
            f"Figma={st['figma_parsed']}/{st['figma_discovered']} [pending_mcp={st['figma_pending_mcp']}], "
            f"Drive={st['google_drive_discovered']})"
        )
    else:
        print(out_text)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
