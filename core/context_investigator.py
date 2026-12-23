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
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk
from packs.trackers import github_issues as gh_tracker


URL_RE = re.compile(r"https?://[^\s)\]>\"'`]+")
CONFLUENCE_PAGE_ID_RE = re.compile(r"atlassian\.net/wiki/(?:spaces/[^/]+/)?pages/(\d+)")
JIRA_BROWSE_RE = re.compile(r"atlassian\.net/browse/([A-Z]{2,10}-\d+)")

MD_LINK_RE = re.compile(r"\[([^\]]{2,120})\]\((https?://[^)\s]+)\)")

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

SIGNAL_NAMES = (
    "primary_jira_keys", "jira_keys", "github_issues", "screen_ids", "services", "rpc_ops",
    "graphql_ops", "db_tables", "routes", "ui_labels_ja", "explicit_urls",
)

# How relevant a page is that a ticket links. What another ticket links is mostly about other work.
LINK_RELEVANCE = {"primary_issues": 100, "parent_epics": 85, "linked_issues": 70}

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
        with rk.open_url(req, timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), None
    except urllib.error.HTTPError as exc:
        return None, f"Figma REST HTTP {exc.code}"
    except Exception as exc:
        return None, f"Figma REST request failed: {exc}"


def _default_download_binary(url: str, dest: Path, timeout: int = 30) -> bool:
    try:
        req = urllib.request.Request(url, headers={"Accept": "image/png,*/*"})
        with rk.open_url(req, timeout) as resp:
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
    from_tree: bool = False,
) -> int:
    """Deterministic 0..100 relevance score so noise pages are never fetched."""
    if explicit:
        return 100
    score = 25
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


class _Search(NamedTuple):
    kind: str  # "cql": Confluence only; "rovo": Confluence, Jira and Google Drive
    query: str
    folder_kind: str
    label: str


TwgAnswer = Tuple[Optional[Any], Optional[str]]


def _in_parallel(fn: Callable[[Any], Any], items: Sequence[Any]) -> List[Any]:
    """The results of `fn` for each item, in the order of the items."""
    if len(items) < 2:
        return [fn(item) for item in items]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(items))) as pool:
        return list(pool.map(fn, items))


class _Investigation:
    """What one investigation has found so far. Each hop adds to it and follows the links that earlier hops found."""

    def __init__(
        self,
        rules: Dict[str, Any],
        signals: Dict[str, List[Any]],
        *,
        site: Optional[str],
        cache_dir: Optional[Path],
        offline: bool,
        use_cache: bool,
        refresh: bool,
        workspace_root: Optional[Path],
        twg_runner: Optional[Callable[[Sequence[str]], TwgAnswer]],
    ) -> None:
        trackers = rules.get("trackers") or {}
        self.atlassian = trackers.get("atlassian") or {}
        self.figma = trackers.get("figma") or {}
        self.registry = rules.get("confluence_registry", {})
        self.rules, self.signals = rules, signals
        self.cache_dir, self.use_cache, self.refresh, self.offline = cache_dir, use_cache, refresh, offline
        self.workspace_root = workspace_root
        self.site = _site_host(str(site or self.atlassian.get("site") or self.registry.get("site") or ""))
        self.space_key = str(self.atlassian.get("space_key") or self.registry.get("space_key") or "").strip()
        self.figma_files: Dict[str, str] = dict(self.figma.get("files") or self.registry.get("figma_files") or {})
        self.max_jira = self.limit("max_jira_issues", 4)
        self.max_figma = self.limit("max_figma_nodes", 6)
        self.min_score = self.limit("min_relevance_score", 45)

        self.transports = rk.detect_transports(profile=rules, workspace_root=workspace_root)
        self.has_twg = bool(twg_runner is not None or (not offline and rk.resolve_binary("twg")))
        self.run_twg = twg_runner or (lambda args: rk.twg_run_json(args))
        self.offline_note = "local and --offline reviews do not fetch tickets"
        self.no_twg = self.offline_note if offline else "`twg` is not installed"

        self.discovery_log: List[Dict[str, Any]] = []
        self.handoffs: List[Dict[str, Any]] = []
        self.github_issues: List[Dict[str, Any]] = []
        self.tickets: Dict[str, List[Dict[str, Any]]] = {"primary_issues": [], "parent_epics": [], "linked_issues": []}
        self.tickets_read: Set[str] = set()
        self.pages: Dict[str, Dict[str, Any]] = {}
        self.designs: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.designs_left_out: Set[Tuple[str, str]] = set()
        self.drive_links: Dict[str, Dict[str, Any]] = {}

    def limit(self, name: str, default: int) -> int:
        return int(self.rules.get("discovery_limits", {}).get(name, default))

    # --- what was looked up -------------------------------------------------

    def log_lookup(self, source: str, target: str, status: str, note: str, hop: int = 1) -> None:
        """`unavailable`: could not be read. `stale`: could not be read again, so the saved copy is used."""
        self.discovery_log.append({"hop": hop, "source": source, "target": target, "status": status, "note": note})

    def log_query(self, hop: int, tool: str, query: str, hits: int, selected: List[str], note: str) -> None:
        self.discovery_log.append(
            {"hop": hop, "tool": tool, "query": query, "hits_count": hits, "selected_ids": selected, "note": note}
        )

    def saved_copy(self, name: str) -> Optional[Any]:
        return rk.read_json_file(self.cache_dir / name) if self.cache_dir and self.use_cache else None

    def save(self, name: str, data: Any) -> None:
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            text = json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"
            (self.cache_dir / name).write_text(text, encoding="utf-8")

    def save_as(self, name: str) -> str:
        return str(self.cache_dir / name) if self.cache_dir else name

    def hand_over(self, hop: int, tool: str, arguments: Dict[str, Any], reason: str, **more: str) -> None:
        """Ask the agent to look something up with its Atlassian MCP."""
        self.handoffs.append(
            {"hop": hop, "capability": "atlassian", "tool": f"mcp__atlassian__{tool}", "arguments": {"cloudId": self.site, **arguments}, **more, "reason": reason}
        )

    # --- what was found -----------------------------------------------------

    def add_screens(self, screen_ids: Sequence[str]) -> None:
        self.signals["screen_ids"].extend(s for s in screen_ids if s not in self.signals["screen_ids"])

    def register_page(
        self,
        page_id: str,
        *,
        title: str = "",
        url: str = "",
        folder_kind: str = "",
        hop: int = 2,
        how_found: str = "",
        excerpt: str = "",
        explicit: bool = False,
        from_tree: bool = False,
        score_override: Optional[int] = None,
    ) -> None:
        """Add a Confluence page, or raise the score of one that is already known."""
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
                signals=self.signals,
                explicit=explicit,
                from_tree=from_tree,
            )
        )
        full_url = url or f"https://{self.site}/wiki/spaces/{self.space_key}/pages/{pid}"
        if full_url.startswith("/"):
            full_url = f"https://{self.site}/wiki{full_url}"
        existing = self.pages.get(pid)
        if existing:
            if score > existing["relevance_score"]:
                existing["relevance_score"] = score
                existing["how_found"] = how_found or existing["how_found"]
            if title and (not existing["title"] or existing["title"].startswith("Confluence ")):
                existing["title"] = title
            if folder_kind and not existing["folder_kind"]:
                existing["folder_kind"] = folder_kind
            return
        self.pages[pid] = {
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
        self,
        url: str,
        *,
        found_in: str,
        hop: int,
        relevance: int = 100,
        title_hint: str = "",
        screen_context: str = "",
    ) -> None:
        """Add what a link leads to: a Confluence page, a design or a Google Drive file. Other links are ignored.

        `relevance` is the score of a page linked in hop 1: 100 when the pull request, its ticket or its issue has the link.
        In hop 3 it is the score of the page that has the link. A design that a document with 100 links is a part of the spec.
        """
        clean = _unescape_md_url(url)
        low = clean.lower()
        host = (urllib.parse.urlsplit(clean).hostname or "").lower()
        if host.endswith(".atlassian.net"):
            if not self.site:
                self.site = host  # no site in the profile: the first one linked is the project's
            elif host != self.site and self.site.endswith(".atlassian.net"):
                # Page ids and ticket keys are only unique within one site.
                kind = "confluence" if "/wiki" in low else "jira"
                self.log_lookup(kind, clean, "unavailable", f"it is on {host}, and this review reads {self.site}")
                return
        page = CONFLUENCE_PAGE_ID_RE.search(clean)
        if page:
            # Links inside Confluence pages (hop 3) are scored by their text, so that the main screen documents win.
            self.register_page(
                page.group(1),
                title=title_hint,
                url=clean,
                hop=hop,
                how_found=f"Embedded link in {found_in}",
                score_override=relevance if hop == 1 else None,
            )
        elif "figma.com/" in low:
            context = f"{screen_context}\n{title_hint}\n{found_in}"
            self._register_design(clean, found_in=found_in, hop=hop, screen_context=context, is_spec=relevance >= 100)
        elif "docs.google.com/" in low or "drive.google.com/" in low:
            self.register_drive_file(
                clean,
                title="Google Sheets / Drive spec",
                found_in=found_in,
                note="Export workbook as .xlsx or .csv locally and pass via `--doc` if detailed sheet rows are needed.",
            )

    def _register_design(self, url: str, *, found_in: str, hop: int, screen_context: str, is_spec: bool) -> None:
        parsed = rk.parse_figma_url(url)
        if not parsed:
            return
        if parsed.get("file_name") and parsed.get("file_key"):
            self.figma_files.setdefault(parsed["file_name"].replace(" ", "_"), parsed["file_key"])
        key = (parsed["file_key"], parsed["normalized_node_id"])
        if key in self.designs:
            self.designs[key]["is_spec"] |= is_spec
        if key in self.designs or key in self.designs_left_out:
            return
        if len(self.designs) >= self.max_figma:
            if is_spec and hop == 1:
                self.designs_left_out.add(key)
                self.log_lookup("figma", parsed["url"], "unavailable", f"over the limit max_figma_nodes={self.max_figma}", hop=hop)
            return
        screens = rk.extract_screen_ids(screen_context) or self.signals["screen_ids"]
        self.designs[key] = {
            **parsed,
            "screen_hint": screens[0] if screens else (parsed["file_name"] or parsed["file_key"]),
            "found_in": found_in,
            "is_spec": is_spec,
            "hop": hop,
            "status": "pending_mcp" if self.transports["figma"]["kind"] == "mcp" else "unavailable",
            "mcp_calls": [],  # planned in hop 4, when the number of designs is known
            "items_json_path": "",
            "screenshot_path": "",
            "reason": "",
        }

    def register_drive_file(self, url: str, *, title: str, found_in: str, note: str) -> bool:
        """False when the file is already known."""
        if url in self.drive_links:
            return False
        self.drive_links[url] = {"url": url, "title": title, "found_in": found_in, "note": note}
        return True

    # --- hop 1: links and tickets of the pull request -----------------------

    def follow_given_links(self, confluence_ids: Sequence[str]) -> None:
        """Links in the pull request, page ids from the command line, and links in the project's `external_sources`."""
        for url in self.signals["explicit_urls"]:
            self.register_url(url, found_in="PR metadata/comments", hop=1)
        for page_id in confluence_ids:
            self.register_page(str(page_id), hop=1, how_found="Explicit --confluence-id argument", explicit=True)

        listed = str((self.rules.get("ssot") or {}).get("external_sources") or "").strip()
        path = rk.resolve_workspace_path(listed, self.rules, workspace_root=self.workspace_root) if listed else None
        if path is None or not path.is_file() or not self.signals["jira_keys"]:
            return
        active_key: Optional[str] = None
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("## "):
                active_key = next((k for k in self.signals["jira_keys"] if rk.mentions_key(line, k)), None)
            elif active_key:
                for url in _extract_urls_from_text(line):
                    self.register_url(url, found_in=f"external-sources.md ({active_key})", hop=1)

    def read_github_issues(
        self, fetcher: Optional[Callable[[str, str, int], Tuple[Optional[Dict[str, Any]], Optional[str]]]]
    ) -> None:
        config = (self.rules.get("trackers") or {}).get("github_issues") or {"enabled": True}
        refs = self.signals["github_issues"]
        if not config.get("enabled", True) or not refs:
            return
        no_network = self.offline and fetcher is None
        if no_network:
            # A bare `#45` in a commit subject is usually a pull request, and offline nobody can tell.
            refs = [r for r in refs if r.get("closing", True)]
        most = self.limit("max_github_issues", 4)
        self.github_issues, log = gh_tracker.hydrate_github_issues(
            refs[:most],
            cache_dir=self.cache_dir if self.use_cache else None,
            gh_fetcher=(lambda *_ref: (None, self.offline_note)) if no_network else fetcher,
            refresh=self.refresh,
        )
        self.discovery_log.extend(log)
        for ref in refs[most:]:
            if ref.get("closing"):
                self.log_lookup("github-issue", ref["key"], "unavailable", f"over the limit max_github_issues={most}")
        for issue in self.github_issues:
            texts = [issue.get("title", ""), issue.get("body", ""), *(str(c.get("body", "")) for c in issue.get("comments") or [])]
            combined = "\n".join(t for t in texts if t)
            for url in _extract_urls_from_text(combined):
                relevance = LINK_RELEVANCE["primary_issues" if issue["is_spec"] else "linked_issues"]
                self.register_url(url, found_in=f"GitHub Issue {issue['key']}", hop=1, relevance=relevance)
            self.add_screens(rk.extract_screen_ids(combined, profile=self.rules))

    def read_tickets(self) -> None:
        """The Jira tickets of the pull request, their epic, and up to two linked tickets."""
        if not self.signals["jira_keys"] and self.has_twg:
            self._find_ticket_by_search()
        primary = self._read_ticket_batch(
            self.signals["primary_jira_keys"] or self.signals["jira_keys"], "primary_issues", "Hydrate primary Jira ticket(s) from PR"
        )
        epics = [t["parent_key"] for t in primary if t["parent_key"]]
        self._read_ticket_batch(epics[:1], "parent_epics", "Hydrate parent Epic for overarching biz & Figma links")
        linked = dict.fromkeys(k for t in primary for k in t["linked_keys"] if k not in self.tickets_read)
        self._read_ticket_batch(list(linked)[:2], "linked_issues", "Hydrate linked sibling BE/FE ticket(s)")

    def _find_ticket_by_search(self) -> None:
        """The pull request names no ticket: search Jira for its screen or operation."""
        signals = self.signals
        terms = filter_meaningful_terms(signals["screen_ids"] + signals["rpc_ops"] + signals["graphql_ops"] + signals["ui_labels_ja"])
        if not terms:
            return
        data, error = self.run_twg(["rovo", "search", f'"{terms[0]}"', "--app", "jira", "--limit", "5", "-o", "json"])
        rows = _unwrap_twg_items(data)
        found = list(dict.fromkeys(k for row in rows for k in rk.extract_jira_keys(str(row.get("url") or ""), str(row.get("title") or ""))))
        note = error or "PR omitted Jira key; inferred candidate ticket(s) from screen/op signals"
        self.log_query(1, "twg.rovo.jira_fallback", terms[0], len(found), found[:2], note)
        signals["jira_keys"].extend(found[:2])

    def _ticket_url(self, key: str) -> str:
        return f"https://{self.site}/browse/{key}"

    def _read_ticket_batch(self, keys: Sequence[str], bucket: str, reason: str) -> List[Dict[str, Any]]:
        pending = [k for k in keys if k and k not in self.tickets_read]
        budget = max(0, self.max_jira - len(self.tickets_read))
        if bucket == "primary_issues":
            for key in pending[budget:]:
                self.log_lookup("jira", self._ticket_url(key), "unavailable", f"over the limit max_jira_issues={self.max_jira}")
        pending = pending[:budget]
        if not pending:
            return []
        issues, error = self._fetch_tickets(pending, reason)
        loaded: List[Dict[str, Any]] = []
        for issue in issues:
            key = str(issue.get("key") or "").strip()
            if key and key not in self.tickets_read:
                self.tickets_read.add(key)
                loaded.append(self._ticket_record(key, issue, LINK_RELEVANCE[bucket]))
        self.tickets[bucket].extend(loaded)
        tool = "twg.jira.get" if self.has_twg else "mcp_handoff.jira"
        self.log_query(1, tool, ", ".join(pending), len(loaded), [t["key"] for t in loaded], error or reason)
        return loaded

    def _fetch_tickets(self, keys: List[str], reason: str) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """The tickets that `twg` returns, saved copies of the others, and why `twg` did not return them all."""
        copies = {k: self.saved_copy(f"twg-jira-{k}.json") for k in keys}
        to_fetch = [k for k in keys if self.has_twg and (self.refresh or copies[k] is None)]
        issues: List[Dict[str, Any]] = []
        error = None if self.has_twg else self.no_twg
        if to_fetch:
            data, error = self.run_twg(["jira", "workitem", "get", *to_fetch, "--site", self.site, "--full", "-o", "json"])
            # A batch has a row for every key; the ones that could not be read hold an error instead of fields.
            issues = [i for i in _unwrap_twg_items(data) if i.get("fields") or i.get("summary")]
        fetched = {str(i.get("key") or "").strip(): i for i in issues}
        for key, issue in fetched.items():
            if key:
                self.save(f"twg-jira-{key}.json", {"data": [issue]})
        for key in keys if len(issues) < len(keys) else ():  # a moved ticket comes back under its new key
            if key in fetched:
                continue
            if copies[key] is not None:
                issues.extend(_unwrap_twg_items(copies[key]))
                if self.refresh:
                    self.log_lookup("jira", self._ticket_url(key), "stale", error or "`twg` did not return it")
                continue
            self.log_lookup("jira", self._ticket_url(key), "unavailable", error or "`twg` did not return it")
            if not self.has_twg:
                self.hand_over(1, "getJiraIssue", {"issueIdOrKey": key}, reason, save_as=self.save_as(f"twg-jira-{key}.json"))
        return issues, error

    def _ticket_record(self, key: str, issue: Dict[str, Any], link_relevance: int) -> Dict[str, Any]:
        """What later steps need from a ticket. Follows the links and screens that its texts name."""
        fields = issue["fields"] if isinstance(issue.get("fields"), dict) else issue

        def name_of(value: Any) -> str:
            return str((value.get("name") if isinstance(value, dict) else value) or "")

        summary = str(fields.get("summary") or "")
        comments = issue.get("comments") or (fields.get("comment") or {}).get("comments") or []
        remote_links = issue.get("remoteLinks") or issue.get("remote_links") or fields.get("remoteLinks") or []
        remote_urls = [str((r.get("object") or {}).get("url") or r.get("url") or "").strip() for r in remote_links if isinstance(r, dict)]
        text = "\n".join(
            [
                summary,
                _extract_text_from_adf(fields.get("description")),
                *(_extract_text_from_adf(c.get("body")) for c in comments if isinstance(c, dict)),
                *(url for url in remote_urls if url),
            ]
        )
        self.add_screens(rk.extract_screen_ids(text))
        for url in _extract_urls_from_text(text):
            self.register_url(url, found_in=f"jira:{key}", hop=1, relevance=link_relevance, screen_context=summary)

        links = [lk for lk in fields.get("issuelinks") or issue.get("issuelinks") or [] if isinstance(lk, dict)]
        targets = [lk.get(side) for lk in links for side in ("inwardIssue", "outwardIssue")]
        linked = dict.fromkeys(str(t["key"]).strip() for t in targets if isinstance(t, dict) and t.get("key"))
        parent = fields["parent"] if isinstance(fields.get("parent"), dict) else {}
        copy = self.cache_dir / f"twg-jira-{key}.json" if self.cache_dir else None
        return {
            "key": key,
            "summary": summary,
            "issue_type": name_of(fields.get("issuetype") or fields.get("issueType")),
            "status": name_of(fields.get("status")),
            "url": str(issue.get("url") or self._ticket_url(key)),
            "parent_key": str(parent.get("key") or "").strip(),
            "linked_keys": [k for k in linked if k],
            "cached_path": str(copy) if copy and copy.is_file() else "",
        }

    # --- hop 2: searches ----------------------------------------------------

    def add_service_pages(self) -> None:
        """The database pages that the profile lists for a changed service."""
        service_erds = self.atlassian.get("service_erds") or self.registry.get("service_erds") or {}
        for service in self.signals["services"]:
            entry = service_erds.get(service)
            for field, title, how in (("erd", "DB ERD", "ERD"), ("columns", "DB Column Descriptions", "ERD column")):
                if isinstance(entry, dict) and entry.get(field):
                    self.register_page(
                        str(entry[field]),
                        title=f"{service} {title}",
                        folder_kind="db_erds",
                        how_found=f"Service {how} registry match for `{service}`",
                        score_override=72,
                    )

    def search_pages(self) -> None:
        """Search for the ticket, the first screen and the first operation; then for a label if too little was found."""
        most = self.limit("max_search_queries", 6)
        searches = self._planned_searches()[:most]
        for search, (data, error) in zip(searches, _in_parallel(self._run_search, searches)):
            self._take_search_results(search, data, error)

        hits = [p for p in self.pages.values() if p["relevance_score"] >= self.min_score]
        terms = filter_meaningful_terms(self.signals["ui_labels_ja"] + self.signals["routes"], min_len=3)
        if self.space_key and len(hits) < 2 and len(searches) < most and terms:
            query = self._cql(f'space = "{self.space_key}"', terms[0])
            search = _Search("cql", query, "space_fallback", f"Confluence space fallback search for `{terms[0]}`")
            self._take_search_results(search, *self._run_search(search))

    @staticmethod
    def _cql(where: str, term: str) -> str:
        return f'{where} AND type = page AND (title ~ "{term}" OR text ~ "{term}")'

    def _planned_searches(self) -> List[_Search]:
        searches: List[_Search] = []
        folders = self.atlassian.get("folders") or self.registry.get("folders") or {}
        space = f'space = "{sanitize_cql_term(self.space_key)}"' if self.space_key else ""
        ticket = sanitize_cql_term(self.signals["jira_keys"][0]) if self.signals["jira_keys"] else ""
        if ticket:
            searches.append(_Search("rovo", f'"{ticket}"', "rovo", f"Rovo search for ticket {ticket}"))

        screens = filter_meaningful_terms(self.signals["screen_ids"], min_len=3)
        operations = filter_meaningful_terms(self.signals["rpc_ops"] + self.signals["graphql_ops"], min_len=5)
        screen_folders = [("fe_prds", "FE PRD"), ("mapping_docs", "Mapping Doc"), ("screen_testcases", "Screen Test Case")]
        for terms, what, wanted in ((screens, "screen", screen_folders), (operations, "op", [("api_docs", "API Design Doc")])):
            if not terms:
                continue
            for kind, label in wanted:
                folder = str(folders.get(kind) or "").strip()
                if folder:
                    searches.append(_Search("cql", self._cql(f"ancestor = {folder}", terms[0]), kind, f"{label} folder search for {what} `{terms[0]}`"))
            if space and not any(folders.get(kind) for kind, _ in wanted):
                searches.append(_Search("cql", self._cql(space, terms[0]), "space", f"Confluence space search for {what} `{terms[0]}`"))
        return searches

    def _run_search(self, search: _Search) -> TwgAnswer:
        if not self.has_twg:
            return None, None
        if search.kind == "rovo":
            apps = ["--app", "confluence", "--app", "jira", "--app", "google-drive"]
            return self.run_twg(["rovo", "search", search.query, *apps, "--limit", "8", "-o", "json"])
        return self.run_twg(
            ["confluence", "search", "query", "--cql", search.query, "--site", self.site, "--limit", "6", "--excerpt", "-o", "json"]
        )

    def _take_search_results(self, search: _Search, data: Optional[Any], error: Optional[str]) -> None:
        if not self.has_twg:
            if search.kind == "cql":
                self.hand_over(2, "searchConfluenceUsingCql", {"cql": search.query, "limit": 6}, search.label)
                self.log_query(2, "mcp_handoff.cql", search.query, 0, [], f"twg unavailable; emitted CQL MCP handoff ({search.label})")
            return
        rows = _unwrap_twg_items(data)
        take = self._take_rovo_row if search.kind == "rovo" else self._take_page_row
        selected = [found for found in (take(row, search) for row in rows) if found]
        tool = "twg.rovo.search" if search.kind == "rovo" else "twg.confluence.cql"
        self.log_query(2, tool, search.query, len(rows), selected, error or search.label)

    def _take_page_row(self, row: Dict[str, Any], search: _Search) -> str:
        """Register the page of a Confluence search result and return its id."""
        content = row["content"] if isinstance(row.get("content"), dict) else row
        page_id = str(content.get("id") or content.get("pageId") or row.get("id") or "").strip()
        if not page_id.isdigit():
            return ""
        self.register_page(
            page_id,
            title=str(content.get("title") or row.get("title") or ""),
            url=str((content.get("_links") or {}).get("webui") or ""),
            folder_kind=search.folder_kind,
            how_found=search.label,
            excerpt=str(row.get("excerpt") or ""),
        )
        return page_id

    def _take_rovo_row(self, row: Dict[str, Any], search: _Search) -> str:
        """Register the page, file or ticket of a Rovo search result and return its id; empty when it is not used."""
        source, url = str(row.get("source") or "").lower(), str(row.get("url") or "")
        title, snippet = str(row.get("title") or ""), str(row.get("snippet") or row.get("text") or "")
        page = CONFLUENCE_PAGE_ID_RE.search(url) if source == "confluence" else None
        if page:
            self.register_page(page.group(1), title=title, url=url, folder_kind="rovo", how_found=search.label, excerpt=snippet)
            return page.group(1)
        if source == "google-drive" and url:
            found_in, note = f"Rovo search ({search.query})", snippet[:180] or "Discovered via Rovo Google Drive connector"
            return (title[:40] or url) if self.register_drive_file(url, title=title or "Google Drive document", found_in=found_in, note=note) else ""
        ticket = JIRA_BROWSE_RE.search(url) if source == "jira" else None
        if ticket and ticket.group(1) not in self.tickets_read and len(self.tickets_read) < self.max_jira:
            self._read_ticket_batch([ticket.group(1)], "linked_issues", f"Discovered via Rovo ({search.query})")
            return ticket.group(1)
        return ""

    # --- hop 3: read the best pages, and what they link to ------------------

    def ranked_pages(self) -> List[Dict[str, Any]]:
        """The most relevant pages first. Pages that count alike stay in the order in which they were found."""
        return sorted(self.pages.values(), key=lambda p: (-p["relevance_score"], p["hop"]))

    def _best_pages(self) -> List[Dict[str, Any]]:
        return [p for p in self.ranked_pages() if p["relevance_score"] >= self.min_score]

    def add_saved_pages(self) -> None:
        """Without `twg` the searches are handed to the agent too; the pages it picked are the ones it saved here."""
        if not self.has_twg and self.use_cache and self.cache_dir:
            for path in sorted(self.cache_dir.glob("twg-confluence-*.json")):
                page_id = path.stem[len("twg-confluence-"):]
                if self.pages.get(page_id, {}).get("relevance_score", 0) < self.min_score:
                    self.register_page(page_id, how_found="Page saved in the run folder", score_override=80)

    def add_child_pages(self) -> None:
        """The pages below the best ones."""
        most = self.limit("max_tree_expansions", 2)
        if not self.has_twg or most <= 0:
            return
        parents = [p for p in self._best_pages() if p["folder_kind"] in ("api_docs", "fe_prds", "") or p["relevance_score"] >= 80][:most]

        def fetch_tree(parent: Dict[str, Any]) -> TwgAnswer:
            return self.run_twg(["confluence", "tree", "--target", parent["page_id"], "--depth", "2", "--site", self.site, "-o", "json"])

        for parent, (data, error) in zip(parents, _in_parallel(fetch_tree, parents)):
            below = ((data.get("data") or {}).get("descendants") or []) if isinstance(data, dict) else []
            added: List[str] = []
            for child in below:
                if not isinstance(child, dict) or child.get("type") not in ("page", "live_doc"):
                    continue
                child_id = str(child.get("id") or "").strip()
                if child_id.isdigit() and child_id != parent["page_id"]:
                    self.register_page(
                        child_id,
                        title=str(child.get("title") or ""),
                        folder_kind=parent["folder_kind"],
                        hop=3,
                        how_found=f"Child page under `{parent['title']}` ({parent['page_id']})",
                        from_tree=True,
                        score_override=max(65, parent["relevance_score"] - 12),
                    )
                    added.append(child_id)
            self.log_query(3, "twg.confluence.tree", parent["page_id"], len(below), added, error or f"Expanded child tree of {parent['title']}")

    def read_pages(self, most: int) -> None:
        """Read the best pages, then once more the best of the pages that they link to."""
        tried: Set[str] = set()
        for _pass in range(2):
            batch = [p for p in self._best_pages() if p["page_id"] not in tried][: max(0, most - len(tried))]
            known = len(self.pages)
            for page, (data, error, from_copy) in zip(batch, _in_parallel(self._fetch_page, batch)):
                tried.add(page["page_id"])
                if data is None:
                    self._report_unread_page(page, error)
                else:
                    self._take_page(page, data, error, from_copy)
            if len(self.pages) == known:
                break
        for page in self.pages.values():
            linked_directly = page["hop"] == 1 and page["relevance_score"] == 100
            if linked_directly and page["page_id"] not in tried:
                self.log_lookup("confluence", page["url"], "unavailable", f"over the limit max_confluence_pages={most}", hop=3)

    def _fetch_page(self, page: Dict[str, Any]) -> Tuple[Optional[Any], Optional[str], bool]:
        """Return the page, why it was not fetched, and whether it is a saved copy."""
        page_id = page["page_id"]
        copy = self.saved_copy(f"twg-confluence-{page_id}.json")
        if not self.has_twg or (copy is not None and not self.refresh):
            return copy, None if self.has_twg else self.no_twg, copy is not None
        data, error = self.run_twg(
            ["confluence", "content", "get", page_id, "--site", self.site, "--detail", "full", "--format", "md", "-o", "json"]
        )
        if data is None and copy is not None:
            return copy, error, True
        return data, error, False

    def _report_unread_page(self, page: Dict[str, Any], error: Optional[str]) -> None:
        self.log_lookup("confluence", page["url"], "unavailable", error or "`twg` did not return it", hop=3)
        if not self.has_twg:
            name = f"twg-confluence-{page['page_id']}.json"
            arguments = {"pageId": page["page_id"], "contentFormat": "markdown"}
            self.hand_over(3, "getConfluencePage", arguments, page["how_found"], save_as=self.save_as(name))

    def _take_page(self, page: Dict[str, Any], data: Any, error: Optional[str], from_copy: bool) -> None:
        """Save the page and follow the links in its text."""
        page_id, name = page["page_id"], f"twg-confluence-{page['page_id']}.json"
        if from_copy and self.refresh:
            self.log_lookup("confluence", page["url"], "stale", error or "`twg` did not return it", hop=3)
        body = data["data"] if isinstance(data, dict) and isinstance(data.get("data"), dict) else data
        text = _read_confluence_markdown(body) if isinstance(body, dict) else ""
        if text:
            body["markdown"] = text  # `twg` may keep the text in a file of its own; the saved copy holds all of it
            if body.get("title"):
                page["title"] = str(body["title"])
        if self.cache_dir:
            if not from_copy or not (self.cache_dir / name).is_file():
                self.save(name, data)
            page["cached_path"] = str(self.cache_dir / name)
        page["fetched"] = True

        labels = {_unescape_md_url(m.group(2)): m.group(1).replace("\\_", "_").strip() for m in MD_LINK_RE.finditer(text)}
        found = {"hop": 3, "relevance": page["relevance_score"], "screen_context": page["title"]}
        for url in _extract_urls_from_text(text):
            self.register_url(url, found_in=f"confluence:{page_id}", title_hint=labels.get(url, ""), **found)
        for url in _extract_shorthand_figma_urls(text, self.figma_files):
            self.register_url(url, found_in=f"confluence:{page_id} (shorthand)", **found)


class _DesignReader:
    """Hop 4: reads designs from a saved answer, with a Figma token, or plans the calls for the agent's Figma MCP."""

    def __init__(
        self,
        inv: _Investigation,
        *,
        token: str,
        fetch: Callable[[str, str], Tuple[Optional[Dict[str, Any]], Optional[str]]],
        download: Callable[[str, Path], bool],
        include_variables: bool,
    ) -> None:
        self.inv, self.token, self.fetch, self.download = inv, token, fetch, download
        self.include_variables = include_variables
        self.full_plans_left = inv.limit("max_figma_design_context_nodes", 2)
        self.comments: Dict[str, List[Dict[str, Any]]] = {}  # by file: designs of one file share them
        self.comments_planned: Set[str] = set()
        self.local: List[Tuple[Path, Dict[str, Any]]] = []
        if inv.cache_dir and inv.cache_dir.is_dir():
            for path in sorted(inv.cache_dir.glob("figma-items*.json")):
                data = rk.read_json_file(path)
                if isinstance(data, dict):
                    self.local.append((path, data))

    def read(self, target: Dict[str, Any]) -> None:
        file_key, node = target["file_key"], target["normalized_node_id"]
        safe_id = re.sub(r"[^A-Za-z0-9_-]+", "_", f"{file_key}_{node or 'root'}")[:60]
        own_copy = f"figma-items-{safe_id}.json"  # written here, or by the agent as `save_as` says
        self._plan_calls(target)

        can_fetch = bool(self.token and not self.inv.offline and target["kind"] in ("design", "file", "proto", "board"))
        copy = self._saved_answer(target)
        is_old_copy = bool(self.inv.refresh and copy and copy[0].name == own_copy)
        if copy and not (is_old_copy and can_fetch):
            self._use_saved_answer(target, *copy)
            if is_old_copy:
                self.inv.log_lookup("figma", target["url"], "stale", "it can only be read through the Figma MCP", hop=4)
            return
        if can_fetch:
            error = self._read_with_token(target, own_copy, safe_id)
            if not error:
                return
            if copy:
                self._use_saved_answer(target, *copy)
                self.inv.log_lookup("figma", target["url"], "stale", error, hop=4)
                return
            target["reason"] = f"Figma REST API failed ({error}); fall back to Figma MCP"
        self._hand_over(target, own_copy)

    def _plan_calls(self, target: Dict[str, Any]) -> None:
        """Only the first designs get the expensive `get_design_context`; the comments of a whole file are read once."""
        file_key, node = target["file_key"], target["normalized_node_id"]
        in_full = bool(node and self.full_plans_left > 0)
        self.full_plans_left -= in_full
        target["mcp_calls"] = build_figma_mcp_calls(
            target,
            include_design_context=in_full,
            include_variable_defs=self.include_variables,
            include_comments=bool(node) or file_key not in self.comments_planned,
            client_frameworks=str(self.inv.figma.get("client_frameworks") or "react"),
            client_languages=str(self.inv.figma.get("client_languages") or "typescript,css"),
        )
        if not node:
            self.comments_planned.add(file_key)

    def _saved_answer(self, target: Dict[str, Any]) -> Optional[Tuple[Path, Dict[str, Any]]]:
        file_key, node = target["file_key"], target["normalized_node_id"]
        for path, data in self.local:
            origin = f"{data.get('source') or ''} {data.get('figma_url') or ''}"
            if file_key in origin and (not node or node in origin or target["node_id"] in origin):
                return path, data
        return None

    def _use_saved_answer(self, target: Dict[str, Any], path: Path, data: Dict[str, Any]) -> None:
        target["items_json_path"] = str(path)
        target["screenshot_path"] = str(data.get("screenshot") or "")
        if data.get("status") == "ok":
            target["status"] = "parsed"
            target["reason"] = f"Loaded pre-fetched Figma items ({len(data.get('items', []))} items, {len(data.get('states', []))} states)"
        else:
            target["status"] = "unavailable"
            target["reason"] = str(data.get("reason") or "Marked unavailable in local figma-items.json")

    def _read_with_token(self, target: Dict[str, Any], own_copy: str, safe_id: str) -> str:
        """Read the design through the REST API and save it. Return the error, or nothing."""
        file_key, node, cache_dir = target["file_key"], target["normalized_node_id"], self.inv.cache_dir
        file_path = f"files/{urllib.parse.quote(file_key)}"
        data, error = self.fetch(f"{file_path}/nodes?ids={urllib.parse.quote(node)}" if node else f"{file_path}?depth=3", self.token)
        if data is None:
            return str(error)
        if file_key not in self.comments:
            answer, _ = self.fetch(f"{file_path}/comments", self.token)
            self.comments[file_key] = (answer or {}).get("comments", []) if isinstance(answer, dict) else []
        items = extract_figma_tree_to_items(
            data,
            file_key=file_key,
            node_id=node,
            screen=target["screen_hint"],
            figma_url=target["url"],
            comments=self.comments[file_key],
            screenshot_path=self._download_picture(file_key, node, cache_dir / f"fig-{safe_id}.png") if node and cache_dir else "",
        )
        if cache_dir:
            cache_dir.mkdir(parents=True, exist_ok=True)
            (cache_dir / own_copy).write_text(json.dumps(items, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            target["items_json_path"] = str(cache_dir / own_copy)
        target["screenshot_path"] = items.get("screenshot", "")
        target["status"] = "parsed"
        target["reason"] = f"Fetched via Figma REST API ({len(items['items'])} labels, {len(items['states'])} states)"
        self.inv.log_query(4, "figma.rest_api", f"{file_key}/{node or 'root'}", len(items["items"]), [node or file_key], target["reason"])
        return ""

    def _download_picture(self, file_key: str, node: str, path: Path) -> str:
        endpoint = f"images/{urllib.parse.quote(file_key)}?ids={urllib.parse.quote(node)}&format=png&scale=1"
        answer, _ = self.fetch(endpoint, self.token)
        url = str(((answer or {}).get("images") or {}).get(node) or "")
        return str(path) if url and self.download(url, path) else ""

    def _hand_over(self, target: Dict[str, Any], own_copy: str) -> None:
        """Nothing could be read here: ask the agent to call its Figma MCP, or say what is missing."""
        transport = self.inv.transports["figma"]
        by_mcp = transport["kind"] == "mcp"
        if by_mcp:
            target["status"] = "pending_mcp"
            hint = f"Ready for Figma MCP ({transport['active']}): execute mcp_calls[] and save {own_copy}"
            for call in target["mcp_calls"]:
                self.inv.handoffs.append(
                    {
                        "hop": 4,
                        "capability": "figma",
                        "server": call["server"],
                        "tool": call["tool"],
                        "requires_skill": call.get("requires_skill", ""),
                        "arguments": call["arguments"],
                        "save_as": self.inv.save_as(own_copy),
                        "reason": f"Figma link discovered in {target['found_in']}",
                    }
                )
        else:
            target["status"] = "unavailable"
            hint = "Figma MCP not connected and FIGMA_ACCESS_TOKEN unset; install Figma plugin, set FIGMA_ACCESS_TOKEN, or provide figma-items.json"
        target["reason"] = target["reason"] or hint
        query = f"{target['file_key']}/{target['normalized_node_id'] or 'root'}"
        self.inv.log_query(4, "figma.mcp_handoff" if by_mcp else "figma.unavailable", query, 0, [], target["reason"])


def _collect_signals(
    slice_data: Dict[str, Any], rules: Dict[str, Any], jira_keys: Sequence[str], figma_urls: Sequence[str]
) -> Dict[str, List[Any]]:
    """What the pull requests and the command line name: tickets, issues, screens, services, operations, links."""
    base = slice_data.get("signals") or {}
    signals: Dict[str, List[Any]] = {name: list(base.get(name) or []) for name in SIGNAL_NAMES}

    def add(name: str, values: Sequence[Any]) -> None:
        signals[name].extend(v for v in dict.fromkeys(values) if v not in signals[name])

    if slice_data and not signals["github_issues"]:
        signals["github_issues"] = gh_tracker.extract_github_issue_refs(slice_data)
    for pr in slice_data.get("prs", []):
        texts = (pr.get("title"), pr.get("head"), pr.get("body"))
        add("jira_keys", rk.extract_jira_keys(*texts, profile=rules))
        add("screen_ids", rk.extract_screen_ids(*texts, profile=rules))
        add("explicit_urls", _extract_urls_from_text(str(pr.get("body") or "")))
    for key in (k for given in jira_keys for k in rk.extract_jira_keys(given)):
        for name in ("jira_keys", "primary_jira_keys"):
            if key not in signals[name]:
                signals[name].insert(0, key)
    add("explicit_urls", [u for u in figma_urls if u])
    return signals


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
    twg_runner: Optional[Callable[[Sequence[str]], TwgAnswer]] = None,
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
    signals = _collect_signals(slice_data or {}, rules, explicit_jira_keys, explicit_figma_urls)
    inv = _Investigation(
        rules, signals, site=site, cache_dir=cache_dir, offline=offline, use_cache=use_cache, refresh=refresh,
        workspace_root=workspace_root or fm_home, twg_runner=twg_runner,
    )
    inv.follow_given_links(explicit_confluence_ids)
    inv.read_github_issues(gh_issue_fetcher)
    asked_for = inv.atlassian.get("enabled") or site or explicit_jira_keys or explicit_confluence_ids
    uses_atlassian = bool(inv.site and (asked_for or any("atlassian.net" in str(u).lower() for u in signals["explicit_urls"])))
    if uses_atlassian:
        inv.read_tickets()
    inv.add_service_pages()
    if uses_atlassian:
        inv.search_pages()
    inv.add_saved_pages()
    inv.add_child_pages()
    inv.read_pages(int(max_pages_override if max_pages_override is not None else inv.limit("max_confluence_pages", 8)))
    if figma_token is None:
        figma_token = os.environ.get("FIGMA_ACCESS_TOKEN") or os.environ.get("FIGMA_TOKEN") or ""
    reader = _DesignReader(
        inv,
        token=figma_token,
        fetch=figma_fetcher or (lambda endpoint, token: _default_figma_rest_fetch(endpoint, token=token)),
        download=image_downloader or _default_download_binary,
        include_variables=include_figma_vars,
    )
    designs = list(inv.designs.values())
    for target in designs:
        reader.read(target)

    pages = inv.ranked_pages()
    first_issue = inv.github_issues[0]["key"] if inv.github_issues else "context-investigation"
    first_key = signals["jira_keys"][0] if signals["jira_keys"] else ""
    payload = {
        "schema": "review-kit.investigation.v1",
        "profile_id": str(rules.get("id") or "default"),
        "investigation_id": str((slice_data or {}).get("review_id") or first_key or first_issue),
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "site": inv.site,
        "transports": inv.transports,
        "pr_signals": signals,
        "github_issues": inv.github_issues,
        "jira_context": inv.tickets,
        "confluence_pages": pages,
        "figma_targets": designs,
        "google_drive_links": list(inv.drive_links.values()),
        "discovery_log": inv.discovery_log,
        "unavailable_sources": [
            {"type": e["source"], "ref": e["target"], "reason": e["note"]}
            for e in inv.discovery_log
            if e.get("status") == "unavailable"
        ],
        "mcp_handoff_queries": inv.handoffs,
        "summary": {
            "github_issues_hydrated": len(inv.github_issues),
            "jira_hydrated": len(inv.tickets_read),
            "confluence_discovered": len(pages),
            "confluence_fetched": sum(1 for p in pages if p["fetched"]),
            "figma_discovered": len(designs),
            "figma_parsed": sum(1 for d in designs if d["status"] == "parsed"),
            "figma_pending_mcp": sum(1 for d in designs if d["status"] == "pending_mcp"),
            "google_drive_discovered": len(inv.drive_links),
            "mcp_handoff_count": len(inv.handoffs),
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
    slice_data = rk.load_json_object(args.slice, "slice JSON") if args.slice else None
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
