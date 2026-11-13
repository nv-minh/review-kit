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
