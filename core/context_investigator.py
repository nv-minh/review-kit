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
import contextlib
import datetime as dt
import functools
import hashlib
import itertools
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk, spec_ingest
from core.doc_links import Link, Mention, find_links, link_titles, mentions_in, read_link, site_host, struck_links, valid_links, with_site
from core.document_text import dicts_in, fields_of, figma_text, goes_on, is_longer, is_picture, related_tickets, still_valid, ticket_to_markdown, unheard_in, why_unreadable
from core.tool_answers import (
    MOST_WORDS, NO_LAYER, ONLY_NAMES, RESOLVED, how_much, is_gone, is_unknown, joined, pages_below_in, read_comments, read_design, read_page, read_rows, read_tickets, rows_in, threads, words_in, words_of,
)
from core.twg import NOT_RETURNED, get_page, get_tickets, to_keep
from packs.trackers import github_issues as gh_tracker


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
    "primary_jira_keys", "jira_keys", "possible_jira_keys", "github_issues", "screen_ids", "services", "rpc_ops",
    "graphql_ops", "db_tables", "routes", "ui_labels_ja", "explicit_urls",
)

# How relevant a page is that a ticket links. What another ticket links is mostly about other work.
# A page that a search finds for the ticket or the screen of the change has 55 and more. When neither its title nor the line shown names one of them, it waits like a linked one.
LINK_RELEVANCE = {"primary_issues": 100, "parent_epics": 85, "linked_issues": 50, "code": 50, "search": 50}
OF_THE_CHANGE = 100  # so relevant is what belongs to the change itself: its ticket, its issue, and the pages and designs that these link
NAMES_THE_CHANGE = 45  # so relevant is a page at least when its title, or the line that a search shows, names something of the change
SCREEN_VALUE = 10  # so much closer is a line about a part of the screen of the change than one with a word of it, and twice as much one about the screen itself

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
            for nid in re.findall(r"\b(\d{2,7}[-:]\d{2,8})\b", ln, re.ASCII):
                url_nid = nid.replace(":", "-")
                cand = f"https://www.figma.com/design/{fkey}/{fname}?node-id={url_nid}"
                if cand not in found:
                    found.append(cand)
    return found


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


# What Figma calls a layer when nobody gives it a name, and words that only say how a screen is put together
_NO_NAME_RE = re.compile(
    r"(?:(?:frame|group|section|component|instance|rectangle|ellipse|line|arrow|vector|polygon|star|slice|image|union|subtract|intersect|exclude|(?:mask|clip path) group"
    r"|shape|path|layer|page|document|text|container|content|wrapper|background|box|row|column|stack)(?: \(stroke\))?)?[\s_-]*\d*",
    re.IGNORECASE,
)


def _looks_of(node: Dict[str, Any]) -> str:
    """Which variant of a component a layer shows, such as `State: Locked`."""
    given = node.get("componentProperties")
    looks = [(name.partition("#")[0], look.get("value")) for name, look in given.items() if isinstance(look, dict) and look.get("type") in ("VARIANT", "BOOLEAN")] if isinstance(given, dict) else []
    return ", ".join(f"{name}: {str(value).lower() if isinstance(value, bool) else value}" for name, value in looks)


def extract_figma_tree_to_items(
    figma_payload: Dict[str, Any],
    *,
    file_key: str,
    node_id: str,
    screen: str,
    figma_url: str = "",
    comments: Sequence[Dict[str, Any]] = (),
    links: Sequence[Dict[str, Any]] = (),
    screenshot_path: str = "",
    missing: Sequence[str] = (),
) -> Dict[str, Any]:
    """Deterministically convert a Figma REST `/nodes` or `/files` JSON tree into `figma-items.json`. `missing` names what was not read.

    `comments` and `links` are those of its file. What designers write at a layer for developers becomes a comment too, with its `kind`.
    `notes` say what a component is for, and where a layer leads to.
    """
    items: List[Dict[str, Any]] = []
    states: List[Dict[str, Any]] = []
    seen_labels: Set[Tuple[str, str]] = set()
    seen_states: Set[Tuple[str, str]] = set()

    answers = [figma_payload, *dicts_in(list((figma_payload.get("nodes") or {}).values()))]
    parts = [part for answer in answers for kind in ("components", "componentSets") for part in dicts_in(list((answer.get(kind) or {}).values()))]
    about: Dict[str, List[str]] = {}  # the words about a component or a layer
    for part in parts:
        about[f"component {part.get('name')}"] = [str(part.get("description") or ""), *(str(link.get("uri") or "") for link in part.get("documentationLinks") or [])]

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

    remarks: List[Dict[str, str]] = []
    arrows: List[Tuple[Dict[str, Any], List[str], str]] = []  # each with the nodes at its ends
    leads: Dict[str, List[str]] = {}  # the nodes and addresses that a click leads to
    said: Dict[str, str] = {}
    layers: Dict[Tuple[str, str], str] = {}  # the names that people gave them, each with the first layer that has it
    # A list instead of a function that calls itself: a design may have any depth. The next node to read is the last one.
    waiting: List[Tuple[Dict[str, Any], str]] = [(root, "") for root in reversed(roots)]
    while waiting:
        node, parent_name = waiting.pop()
        if node.get("visible") is False:
            continue
        nid = str(node.get("id") or "")
        name = str(node.get("name") or "").strip()
        ntype = str(node.get("type") or "").upper()
        children = dicts_in(node.get("children"))

        # Detect UI state frames/variants (Empty, Error, Loading, Disabled, Selected, Modal)
        if ntype in ("FRAME", "COMPONENT", "COMPONENT_SET", "INSTANCE", "SECTION", "GROUP") and name:
            state_key = next((key for key, kws in FIGMA_STATE_KEYWORDS if any(kw in name.lower() for kw in kws)), "")
            if state_key and (state_key, name) not in seen_states:
                seen_states.add((state_key, name))
                # A short preview; the texts themselves are in `items`
                child_texts = list(dict.fromkeys(filter(None, (still_valid(figma_text(ch)).strip() for ch in children if ch.get("visible") is not False))))
                note = f"Figma frame/variant `{name}`" + (f" — copy: {' / '.join(child_texts[:3])}" if child_texts else "")
                states.append({"name": state_key, "note": note, "node": nid or node_id})

        # A text, but also a sticky note, a shape or a table cell of a FigJam board
        clean = figma_text(node) or (name if ntype in ("LINK_UNFURL", "EMBED", "WIDGET") else "")
        said[nid] = clean or name
        looks = _looks_of(node)
        if not clean and (looks or not _NO_NAME_RE.fullmatch(name)):
            layers.setdefault((ntype.lower(), f"{name} ({looks})" if looks else name), nid)
        notes = [("annotation", note.get("label") or note.get("labelMarkdown")) for note in dicts_in(node.get("annotations"))]
        notes += [(str(status.get("type")).replace("_", " ").lower(), status.get("description")) for status in dicts_in([node.get("devStatus")])]
        remarks += [{"kind": kind, "author": "", "message": " ".join(words.split()), "node": nid} for kind, words in notes if words]
        actions = [action for what in dicts_in(node.get("interactions")) for action in dicts_in(what.get("actions")) if action.get("type") in ("NODE", "URL")]
        leads[nid] = [str(action.get("url") or action.get("destinationId") or "") for action in actions if action.get("navigation") != "CHANGE_TO"]  # that is only another look
        ends = [str((node.get(end) or {}).get("endpointNodeId") or "") for end in ("connectorStart", "connectorEnd")]
        if (clean or any(ends)) and (clean, nid) not in seen_labels:
            seen_labels.add((clean, nid))
            is_req = ("*" in clean) or ("必須" in clean) or ("required" in f"{parent_name} {name}".lower())
            items.append(
                {
                    "label": clean,
                    "type": _infer_element_type(name, parent_name, ntype),
                    "required": True if is_req else None,
                    "node": nid or node_id,
                }
            )
            if any(ends):
                has_head = tuple(node.get(cap, "NONE") != "NONE" for cap in ("connectorStartStrokeCap", "connectorEndStrokeCap"))
                arrows.append((items[-1], ends, {(False, True): "→", (True, False): "←", (True, True): "↔"}.get(has_head, "—")))

        waiting.extend((child, name or parent_name) for child in reversed(children))

    for arrow, ends, sign in arrows:  # a flow on a board: what leads to what
        arrow["label"] = f" {sign} ".join(said.get(end) or "?" for end in ends) + (f": {arrow['label']}" if arrow["label"] else "")
    for nid, targets in leads.items():
        about[f"{said[nid]} ({nid}) leads to"] = [said.get(target) or (target if "://" in target else f"node {target}") for target in targets if target]
    for link in links:
        if link.get("node_id") in said:
            about.setdefault(f"{said[link['node_id']]} ({link['node_id']}) is linked to", []).append(f"[{link.get('name') or link.get('url')}]({link.get('url')})")

    parsed_comments: List[Dict[str, str]] = remarks
    for c in threads(comments):
        if not isinstance(c, dict):
            continue
        msg = str(c.get("message") or "").strip()
        if not msg:
            continue
        user, place = (value if isinstance(value, dict) else {} for value in (c.get("user"), c.get("client_meta")))
        author, layer = str(user.get("handle") or user.get("name") or ""), str(place.get("node_id") or "")
        # Keep comments exclusively in `comments[]` (spec-ingest turns them into business_rules once; avoids 3x duplication)
        is_done = c.get("kind") == RESOLVED
        if not is_done or not layer or layer in said:  # the file may have hundreds of them on its other designs
            parsed_comments.append({"author": author, "message": msg, "node": layer or node_id, **({"kind": RESOLVED} if is_done else {})})

    out: Dict[str, Any] = {
        "screen": screen or file_key,
        "source": f"figma://{file_key}/{node_id}" if node_id else f"figma://{file_key}",
        "figma_url": figma_url,
        "status": "ok",
        "items": items,
        "states": states,
        "comments": parsed_comments,
        "layers": [{"name": name, "type": kind, "node": nid} for (kind, name), nid in layers.items()],
        "missing": list(missing),
    }
    if screenshot_path:
        out["screenshot"] = screenshot_path
    if any(map(any, about.values())):
        out["notes"] = {name: ", ".join(" ".join(part.split()) for part in words if part) for name, words in about.items() if any(words)}
    return out


def _figma_key(address: str) -> Tuple[str, str]:
    """The file and the node that an address leads to. Both are empty when it leads to no design."""
    parsed = rk.parse_figma_url(address)
    if parsed:
        return parsed["file_key"], parsed["normalized_node_id"]
    link = read_link(address)
    file_key, _, node = link.name.partition("/")
    return (file_key, node) if link.kind == "figma" else ("", "")


def _figma_url(file_key: str, node: str) -> str:
    return f"https://www.figma.com/design/{file_key}" + (f"?node-id={node.replace(':', '-')}" if node else "")


# Where the agent saves what its Figma MCP answers, by the tool. All the others show the design itself.
FIGMA_ANSWERS = {"get_comments": "figma-comments-{}.json", "get_variable_defs": "figma-variables-{}.json", "get_screenshot": "fig-{}.png"}


_FIGMA_ANSWER_RE = re.compile(r"figma-[a-z]+-([0-9A-Za-z]{20,})_")  # with the key of the Figma file


def _figma_answer_file(tool: str, file_key: str, node: str) -> str:
    """The name of the file for an answer about one design. A long one ends with a digest, because the names of many nodes begin alike."""
    name = re.sub(r"[^A-Za-z0-9_-]+", "_", f"{file_key}_{node or 'root'}")
    if len(name) > 60:
        name = f"{name[:50]}_{hashlib.sha256(f'{file_key}/{node}'.encode('utf-8')).hexdigest()[:8]}"
    return FIGMA_ANSWERS.get(tool, "figma-items-{}.json").format(name)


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
    names_the_code: bool = False,
    explicit: bool = False,
) -> int:
    """Deterministic 0..100 relevance score so noise pages are never fetched."""
    if explicit:
        return 100
    score = 25
    t_low = (title or "").lower()
    e_low = (excerpt or "").lower()

    for sid in signals.get("screen_ids", []):
        if rk.mentions_key(t_low, sid.lower()):
            score += 55
            break
        if rk.mentions_key(e_low, sid.lower()):
            score += 35
            break

    for jk in signals.get("jira_keys", []):
        if rk.mentions_key(t_low, jk.lower()):
            score += 50
            break
        if rk.mentions_key(e_low, jk.lower()):
            score += 30
            break

    operations = [op.lower() for op in (*signals.get("rpc_ops", []), *signals.get("graphql_ops", []))]
    if names_the_code or any(op in t_low for op in operations):
        score += 45
    elif any(op in e_low for op in operations):
        score += 25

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

    return max(0, min(100, score))


class _Search(NamedTuple):
    kind: str  # "cql": Confluence only; "rovo": Confluence, Jira and Google Drive
    term: str  # what is searched for
    query: str
    folder_kind: str
    label: str

    @property
    def most(self) -> int:
        """So many hits are asked for. A page with the key of the ticket is about the change; one with the name of a screen only may be."""
        return 20 if self.kind == "rovo" else 6


TwgAnswer = Tuple[Optional[Any], Optional[str]]
_PAGE_ID_RE = re.compile(r"(?:ari:.*:(?:page|blogpost|content)/)?(\d+)")


def _page_number(*rows: Dict[str, Any]) -> str:
    """The number of a Confluence page, from the first of these rows that has one."""
    ids = (_PAGE_ID_RE.fullmatch(str(row.get(name) or "").strip()) for row in rows for name in ("id", "pageId", "contentId"))
    return next((found[1] for found in ids if found), "")


def _words(rows: Any) -> str:
    """The first words of an answer, for a person who wants to know what it was about."""
    return ", ".join(words_in(rows))[:MOST_WORDS]


class Incomplete(NamedTuple):
    """Why a search did not find all that there is, so that it does not look like one that found nothing."""

    why: str
    is_gap: bool  # it may have missed the ticket or a page of the change


def _why_incomplete(data: Optional[Any], error: str) -> Incomplete:
    if data is None:
        return Incomplete(f"the search failed: {error}", True)
    # Without Google Drive, or with a mere warning, a search still finds the tickets and pages that there are.
    only_drive = re.search("drive", error, re.IGNORECASE) and not re.search("confluence|jira", error, re.IGNORECASE)
    return Incomplete(f"the search is not complete: {error}", not error.startswith("twg warns") and not only_drive)


AT_ONCE = 4  # so many programs run beside each other


def _in_parallel(fn: Callable[[Any], Any], items: Sequence[Any], failed: Callable[[str], Any]) -> List[Any]:
    """The results of `fn` for each item, in the order of the items. Where it breaks, the result is what `failed` makes of the reason."""

    def result(item: Any) -> Any:
        try:
            return fn(item)
        except Exception as exc:
            return failed(why_unreadable(exc))

    if len(items) < 2:
        return [result(item) for item in items]
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(AT_ONCE, len(items))) as pool:
        return list(pool.map(result, items))


@contextlib.contextmanager
def _or(miss: Callable[[str], Any]) -> Iterator[None]:
    """Whatever is wrong with one document, the others are read, and `miss` gets the reason why this one is not."""
    try:
        yield
    except Exception as exc:
        miss(why_unreadable(exc))


def _some(names: Sequence[str]) -> str:
    return ", ".join(rk.first_of(names, 20))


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
        change: spec_ingest.Change,
        files: Sequence[Dict[str, Any]] = (),
        max_pages: Optional[int] = None,
    ) -> None:
        trackers = rules.get("trackers") or {}
        self.atlassian = trackers.get("atlassian") or {}
        self.figma = trackers.get("figma") or {}
        self.registry = rules.get("confluence_registry", {})
        self.rules, self.signals, self.change = rules, signals, change
        self.knows_the_screen = bool(signals["screen_ids"])  # from the change itself, and not only from another ticket
        self.cache_dir, self.use_cache, self.refresh, self.offline = cache_dir, use_cache, refresh, offline
        self.workspace_root = workspace_root
        # Of the code and the documents that the change brings itself, by file. In a test a link may be an example, so `rk spec` only lists it.
        self.new_lines = {str(file.get("filename") or ""): rk.new_lines(file) for file in files if not rk.is_test_file(str(file.get("filename") or ""))}
        self.site = site_host(str(site or self.atlassian.get("site") or self.registry.get("site") or ""))
        self.space_key = str(self.atlassian.get("space_key") or self.registry.get("space_key") or "").strip()
        self.figma_files: Dict[str, str] = dict(self.figma.get("files") or self.registry.get("figma_files") or {})
        self.max_jira = self.limit("max_jira_issues", 10)
        self.max_issues = self.limit("max_github_issues", 8)
        self.max_trees = self.limit("max_tree_expansions", AT_ONCE)
        self.max_figma = self.limit("max_figma_nodes", 6)
        self.max_pages = self.limit("max_confluence_pages", 30) if max_pages is None else max_pages
        self.min_score = self.limit("min_relevance_score", NAMES_THE_CHANGE)

        self.transports = rk.detect_transports(profile=rules, workspace_root=workspace_root)
        self.has_twg = bool(twg_runner is not None or (not offline and rk.resolve_binary("twg")))
        self.run_twg = twg_runner or (lambda args: rk.twg_run_json(args))
        self.offline_note = "local and --offline reviews do not fetch tickets"
        self.no_twg = self.offline_note if offline else "`twg` is not installed"

        self.discovery_log: List[Dict[str, Any]] = []
        self.handoffs: List[Dict[str, Any]] = []
        self.links_atlassian = False  # whether something of the change links a page or a ticket there
        self.github_issues: List[Dict[str, Any]] = []
        self.issues_tried: Set[str] = set()
        self.places_for_issues, self.places_for_trees = rk.Places(self.max_issues), rk.Places(self.max_trees)
        self.issues_around: Dict[str, Dict[str, Any]] = {}  # the ones that a document of the change links
        self.issues_struck_out: Dict[str, Dict[str, Any]] = {}  # in the text of the pull request or of its issue
        self.fetch_issue: Optional[Callable[[str, str, int], Tuple[Optional[Dict[str, Any]], Optional[str]]]] = None
        self.tickets: Dict[str, List[Dict[str, Any]]] = {"primary_issues": [], "parent_epics": [], "linked_issues": []}
        self.places_for_tickets = rk.Places(self.max_jira)
        self.tickets_read: Set[str] = set()
        self.tickets_tried: Set[str] = set()
        self.tickets_around: Dict[str, str] = {}  # the ones that the change or a document of it links, with their titles
        self.tickets_mentioned: List[str] = []  # by the documents given for this review and by the issues of the change
        self.pages: Dict[str, Dict[str, Any]] = {}
        self.pages_tried: Set[str] = set()
        self.places_for_pages = rk.Places(self.max_pages)
        self.trees_tried: Set[str] = set()  # the pages below which somebody looked
        self.pages_below: Set[str] = set()  # and what they found there
        self.linked_by: Dict[str, int] = {}  # page -> how relevant the best document is that links it, that it is below, or whose ticket a search found it for
        self.mentions: Dict[str, List[Mention]] = {}  # document -> what others say where they link it
        self.linked_by_the_change: Set[str] = set()  # by its pull request, its ticket or its issue, or named by hand. A given file may link a hundred others
        self.designs: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.drive_links: Dict[str, Dict[str, Any]] = {}
        self.searches_failed: Dict[Incomplete, Dict[str, None]] = {}  # why searches found not all pages -> what they searched for
        self.ticket_search_failed: Optional[Tuple[str, Incomplete]] = None

    def limit(self, name: str, default: int) -> int:
        return rk.limit(self.rules, name, default)

    # --- what was looked up -------------------------------------------------

    def log_lookup(self, source: str, target: str, status: str, note: str, hop: int = 1, *, title: str = "", background: bool = False, elsewhere: bool = False) -> None:
        """`unavailable`: could not be read; `background` when the change itself does not link it, `elsewhere` when it links it for another screen.

        `stale`: could not be read again, so the saved copy is used.
        """
        more = {"title": title, "from": "background" if background or elsewhere else "", "of_another_screen": elsewhere}
        self.discovery_log.append({"hop": hop, "source": source, "target": target, "status": status, "note": note, **{k: v for k, v in more.items() if v}})

    def log_query(self, hop: int, tool: str, query: str, hits: int, selected: List[str], note: str) -> None:
        self.discovery_log.append(
            {"hop": hop, "tool": tool, "query": query, "hits_count": hits, "selected_ids": selected, "note": note}
        )

    def saved_copy(self, name: str, read: Callable[..., Any], *what: str) -> Tuple[Any, str]:
        """What `read` finds in a file that an earlier run or the agent saved, and why it finds nothing there."""
        path = self.cache_dir / name if self.cache_dir and self.use_cache else None
        if path is None or not path.is_file():
            return None, ""
        try:
            return read(path, *what), ""
        except Exception as exc:
            return None, why_unreadable(exc)

    def saved_page(self, page_id: str) -> Tuple[Any, str]:
        return self.saved_copy(f"twg-confluence-{page_id}.json", read_page, page_id)

    def save(self, name: str, data: Any) -> None:
        if self.cache_dir:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            text = json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"
            (self.cache_dir / name).write_text(text, encoding="utf-8")

    def save_as(self, name: str) -> str:
        return str(self.cache_dir / name) if self.cache_dir else name

    def hand_over(self, hop: int, tool: str, arguments: Dict[str, Any], reason: str, name: str, older: Optional[Tuple[str, Dict[str, Any]]] = None) -> None:
        """Ask the agent to look something up with its Atlassian MCP and to save the answer as `name`. `older` is the tool for it that the servers before 2026 have."""

        def call(tool: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
            return {"tool": f"mcp__atlassian__{tool}", "arguments": {"cloudId": self.site, **arguments}}

        more: Dict[str, Any] = {"older_server": call(*older)} if older else {}
        if self.use_cache and self.cache_dir and (self.cache_dir / name).is_file():
            more["asked_before"] = True  # and what was saved is no answer that helps, or this would not be asked for again
        self.handoffs.append({"hop": hop, "capability": "atlassian", **call(tool, arguments), **more, "save_as": self.save_as(name), "reason": reason})

    # --- what was found -----------------------------------------------------

    def add_screens(self, screen_ids: Sequence[str], relevance: int) -> None:
        """The screens that the change is about. What another ticket is about only helps while nothing of the change names one."""
        known, is_own = self.signals["screen_ids"], relevance >= OF_THE_CHANGE
        if is_own and screen_ids and not self.knows_the_screen:
            known.clear()
            self.knows_the_screen = True
        new = [screen for screen in screen_ids if screen not in known]
        if new and (is_own or not known):
            known.extend(new)
            for page in list(self.pages.values()):  # its title may name one of them
                self.register_page(page["page_id"], title=page["title"], folder_kind=page["folder_kind"])

    def learn_the_screen(self, title: str, text: str, relevance: int = 0) -> None:
        """A page of the change, or one that names its ticket, has in its title the screen that the change is about."""
        if relevance >= OF_THE_CHANGE or any(rk.mentions_key(text, key) for key in self.own_tickets):
            self.add_screens(rk.extract_screen_ids(title, profile=self.rules), OF_THE_CHANGE)

    def _about_the_screen(self, text: str) -> Optional[int]:
        """Whether a text is about the screen of the change (2), about a part of it (1), as `SCR-12_3` is one of `SCR-12`, or about another one (0). The first line that names a screen says it. None when no line does."""
        screens, own = next(filter(None, (rk.extract_screen_ids(line, profile=self.rules) for line in text.splitlines())), []), self.signals["screen_ids"]
        if not screens:
            return None
        return 2 if {*screens} & {*own} else int(any(rk.is_part_of(a, b) or rk.is_part_of(b, a) for a in screens for b in own))

    def _closeness(self, key: str, title: str = "") -> Tuple[int, int, int]:
        """How much a document has to do with the change: first by its title and the words of the links to it, then by what stands around these links, then by the titles of the texts that have them."""

        def of(text: str) -> int:
            return SCREEN_VALUE * (self._about_the_screen(text) or 0) + self.change.closeness(text)

        return max([(of(title), 0, 0), *((of(mention.words), of(mention.around), of(mention.title)) for mention in self.mentions.get(key, ()))])

    def _is_for_another_screen(self, key: str, title: str = "") -> bool:
        """Whether each text that links a document says there that it is for another screen than that of the change, which does not link it itself."""
        if not self.knows_the_screen or key in self.linked_by_the_change or self._about_the_screen(title):
            return False
        texts = [f"{mention.words}\n{mention.around}\n{mention.title}" for mention in self.mentions.get(key, ())] or [title]
        return all(self._about_the_screen(text) == 0 for text in texts)

    def _place(self, key: str, title: str = "") -> Tuple[bool, bool, int, int, int]:
        """In which order documents are read that count alike: first what the change itself links, then what is closest to it. What is only linked for other screens comes last."""
        at_the_link, around, by_title = self._closeness(key, title)
        return self._is_for_another_screen(key, title), key not in self.linked_by_the_change, -at_the_link, -around, -by_title

    def _in_order(self, kind: str, names: Iterable[str]) -> List[str]:
        return sorted(names, key=lambda name: self._place(f"{kind}:{name}"))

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
                title=title, excerpt=excerpt, folder_kind=folder_kind, hop=hop, signals=self.signals, names_the_code=bool(self.change.code_names_in(title)), explicit=explicit
            )
        )
        built_url = f"https://{self.site}/wiki/" + (f"spaces/{self.space_key}/pages/{pid}" if self.space_key else f"pages/viewpage.action?pageId={pid}")
        full_url = f"https://{self.site}/wiki{url}" if url.startswith("/") else url or built_url
        existing = self.pages.get(pid)
        if existing:
            if existing["url"] == built_url:
                existing["url"] = full_url
            if score > existing["relevance_score"]:
                existing["relevance_score"] = score
                existing["how_found"] = how_found or existing["how_found"]
            existing["title"] = existing["title"] or title
            if folder_kind and not existing["folder_kind"]:
                existing["folder_kind"] = folder_kind
            return
        self.pages[pid] = {
            "page_id": pid,
            "title": title,  # empty when nobody knows it yet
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
        in_code: bool = False,
        by_the_change: bool = False,
        mention: Optional[Mention] = None,
    ) -> None:
        """Add what a link leads to: a Confluence page, a ticket, an issue, a design or a Google Drive file. `rk spec` lists the links to everything else.

        `relevance` is that of the text which has the link. What a text of the change itself links is a part of the spec, wherever it is.
        A new line of the code (`in_code`) counts less than its documents, and it does not say which site is the project's.
        """
        link = read_link(url)
        if mention and link.key:
            self.mentions.setdefault(link.key, []).append(mention)
        if by_the_change and link.key:
            self.linked_by_the_change.add(link.key)
        in_a_page = hop == 3  # a page of a wiki links much that is not about the change
        is_near = relevance >= OF_THE_CHANGE or in_code  # what other documents link is mostly about other work
        if link.host.endswith(".atlassian.net"):
            if not self.site and in_code:
                return
            self.links_atlassian |= relevance >= OF_THE_CHANGE
            if not self.site:
                self.site = link.host  # no site in the profile: the first one linked is the project's
            elif self._is_on_another_site(link):
                if link.kind:
                    self._miss_other_site(link, url, title_hint, background=in_a_page or relevance < OF_THE_CHANGE)
                return
        on_our_site = link.host == self.site or link.host.endswith(".atlassian.net")
        if link.is_page and on_our_site:
            self.linked_by[link.name] = max(relevance, self.linked_by.get(link.name, 0))
            # Links inside Confluence pages (hop 3) are scored by their text, so that the main screen documents win.
            self.register_page(
                link.name,
                title=title_hint,
                url=url,
                hop=hop,
                how_found=f"Embedded link in {found_in}",
                score_override=None if in_a_page else relevance,
            )
        elif link.kind == "jira" and on_our_site and is_near:
            self.tickets_around.setdefault(link.name, title_hint)
        elif link.kind == "github_issue" and is_near:
            for ref in gh_tracker.extract_github_issue_refs({"prs": [{"body": url}]}):
                self.issues_around.setdefault(ref["key"].lower(), {**ref, "is_spec": False})
        elif link.kind == "figma":
            said = [words for mention in self.mentions.get(link.key, ()) for words in (mention.words, mention.around)]
            self._register_design(url, found_in=found_in, hop=hop, screen_context="\n".join([*said, screen_context, title_hint, found_in]), relevance=relevance)
        elif link.kind in ("google_sheets", "google_drive"):
            self.register_drive_file(url, title=title_hint or "Google Sheets / Drive spec", found_in=found_in, is_spec=relevance >= 100)

    def _is_on_another_site(self, link: Link) -> bool:
        """Page ids and ticket keys are only unique within one site."""
        return link.host != self.site and link.host.endswith(".atlassian.net") and self.site.endswith(".atlassian.net")

    def _miss_other_site(self, link: Link, url: str, title: str, *, background: bool) -> None:
        self.log_lookup(link.kind, url, "unavailable", f"it is on {link.host}, and this review reads {self.site}", title=title, background=background)

    def _register_design(self, url: str, *, found_in: str, hop: int, screen_context: str, relevance: int) -> None:
        parsed = rk.parse_figma_url(url)
        if not parsed:
            return
        if parsed.get("file_name") and parsed.get("file_key"):
            self.figma_files.setdefault(parsed["file_name"].replace(" ", "_"), parsed["file_key"])
        key = (parsed["file_key"], parsed["normalized_node_id"])
        if key in self.designs:
            relevance = max(relevance, self.designs[key]["relevance"])
            self.designs[key].update(relevance=relevance, is_spec=relevance >= 100)
            return
        screens = rk.extract_screen_ids(screen_context, profile=self.rules) or self.signals["screen_ids"]
        screen = screens[0] if screens else (parsed["file_name"] or parsed["file_key"])
        self._add_design(key, parsed, screen_hint=screen, found_in=found_in, hop=hop, relevance=relevance)

    def _add_design(self, key: Tuple[str, str], about: Dict[str, Any], *, screen_hint: str, found_in: str, hop: int, relevance: int) -> None:
        self.designs[key] = {
            **about,
            "screen_hint": screen_hint,
            "found_in": found_in,
            "relevance": relevance,
            "is_spec": relevance >= 100,
            "hop": hop,
            "status": "pending_mcp" if self.transports["figma"]["kind"] == "mcp" else "unavailable",
            "mcp_calls": [],  # planned in hop 4, when the number of designs is known
            "items_json_path": "",
            "screenshot_path": "",
            "reason": "",
        }

    def add_saved_design(self, path: Path, key: Tuple[str, str], design: Dict[str, Any]) -> None:
        """A design that somebody saved is read too when no link leads to it. It counts like the other designs of its Figma file."""
        near = [other["relevance"] for other in self.designs.values() if key[0] and other["file_key"] == key[0]]
        about = rk.parse_figma_url(design["figma_url"] if _figma_key(design["figma_url"]) == key else _figma_url(*key))
        if not about:  # nobody knows its address
            key, about = ("", str(path)), dict.fromkeys(("url", "kind", "file_key", "node_id", "normalized_node_id"), "")
            about["file_name"] = path.name
        self._add_design(key, about, screen_hint=design["screen"] or about["file_name"] or key[0], found_in=f"the saved file {path.name}", hop=4, relevance=max(near, default=80))
        self.designs[key]["items_json_path"] = str(path)

    def ranked_designs(self) -> List[Tuple[Tuple[str, str], Dict[str, Any]]]:
        """Those of the change first."""
        return sorted(self.designs.items(), key=lambda row: (-row[1]["relevance"], self._place(read_link(row[1]["url"]).key)))

    def name_of_design(self, design: Dict[str, Any]) -> str:
        """The words of its link, or its row in a table. A sentence says little, and so does the name of a file, which has many designs: so both together."""
        mentions = self.mentions.get(read_link(design["url"]).key, [])
        name, sentence = (next((m.words[:MOST_WORDS] for m in mentions if m.words and m.is_name == is_name), "") for is_name in (True, False))
        file_name = str(design["file_name"])
        return name or (f"{file_name}: {sentence}" if file_name and sentence else file_name)

    def name_unread_design(self, design: Dict[str, Any], why: str) -> None:
        """A design that the documents only link for other screens is no gap in the spec of this one, when the change itself does not link it."""
        is_elsewhere = self._is_for_another_screen(read_link(design["url"]).key)
        self.log_lookup("figma", design["url"], "unavailable", why, hop=design["hop"], title=self.name_of_design(design), background=not design["is_spec"], elsewhere=is_elsewhere)

    def register_drive_file(self, url: str, *, title: str, found_in: str, is_spec: bool) -> bool:
        """False when the file is already known."""
        key = read_link(url).key or url
        if key in self.drive_links:
            self.drive_links[key]["is_spec"] |= is_spec
            return False
        self.drive_links[key] = {"url": url, "title": title, "found_in": found_in, "is_spec": is_spec}
        return True

    # --- hop 1: links and tickets of the pull request -----------------------

    def follow_given_links(self, confluence_ids: Sequence[str], docs: Sequence[Path], prs: Sequence[Dict[str, Any]]) -> None:
        """Links in the pull request, page ids from the command line, and what the documents link that are already there."""
        for _, text in (said for pr in prs for said in rk.pr_texts(pr)):
            self.follow_links(text, found_in="PR metadata/comments", hop=1, relevance=OF_THE_CHANGE, by_the_change=True)
        for url in self.signals["explicit_urls"]:
            self.register_url(url, found_in="PR metadata/comments", hop=1, by_the_change=True)

        local, self.tickets_mentioned = spec_ingest.read_local_documents(
            docs, site=self.site, prs=prs, rules=self.rules, tickets=self.signals["jira_keys"], workspace_root=self.workspace_root,
            own_tickets=[*self.own_tickets, *self.signals["possible_jira_keys"]],
        )
        for mention in local.mentions():
            self.mentions.setdefault(read_link(mention.url).key, []).append(mention)
        self.linked_by_the_change.update(read_link(url).key for url in local.links_of_the_ticket())
        for name, row in local.unread.items():
            relevance = LINK_RELEVANCE["linked_issues" if row.get("from") else "primary_issues"]
            self.register_url(row["ref"], found_in=local.linked_in[name], hop=1, relevance=relevance, title_hint=row.get("title", ""))
        for page_id in confluence_ids if self.site else ():
            self.linked_by_the_change.add(f"confluence:{page_id}")
            self.register_page(page_id, hop=1, how_found="Explicit --confluence-id argument", explicit=True)

    def name_what_nobody_can_look_up(self, tickets: Sequence[str], pages: Sequence[str], designs: Sequence[str]) -> None:
        """What somebody asked for by hand, and what no search of this review can find."""
        no_site = "nobody knows on which Atlassian site it is; name the site with `--site` or in the profile"
        rows = [("jira", key, no_site) for key in tickets if not self.site]
        rows += [("confluence", page, no_site if page.isdigit() else "it is not the number of a page") for page in pages if page not in self.pages]
        rows += [("figma", url, "it is not the address of a design") for url in designs if not _figma_key(url)[0]]
        for kind, name, why in rows:
            self.log_lookup(kind, name, "unavailable", why)

    def follow_links_in_the_code(self) -> None:
        for name, text in self.new_lines.items():
            self.follow_links(text, found_in=name, hop=1, relevance=LINK_RELEVANCE["code"], in_code=True)

    @property
    def own_tickets(self) -> List[str]:
        """The tickets in the title or the branch of the pull request. When there are none, all that it names."""
        return self.signals["primary_jira_keys"] or self.signals["jira_keys"]

    def read_github_issues(
        self, fetcher: Optional[Callable[[str, str, int], Tuple[Optional[Dict[str, Any]], Optional[str]]]]
    ) -> None:
        """The issues that the pull request names, then the ones that its own issues name."""
        refs = self.signals["github_issues"]
        if self.offline and fetcher is None:
            # A bare `#45` in a commit subject is usually a pull request, and offline nobody can tell.
            refs = [r for r in refs if r.get("closing", True)]
            fetcher = lambda *_ref: (None, self.offline_note)  # noqa: E731
        self.fetch_issue = fetcher
        self._read_issue_batch([ref for ref in refs if not ref.get("struck_out")])
        named = gh_tracker.extract_github_issue_refs({"prs": [issue for issue in self.github_issues if issue["is_spec"]]})
        self._read_issue_batch([{**ref, "is_spec": False} for ref in named if not ref["struck_out"]])
        self.issues_struck_out = {ref["key"].lower(): ref for ref in [*refs, *named] if ref.get("struck_out")}

    def read_linked_issues(self) -> int:
        """The issues that a document of the change links, as far as those of the pull request leave room for them. How many are new."""
        return self._read_issue_batch([self.issues_around[key] for key in self._in_order("github_issue", self.issues_around)])

    def read_struck_out_issues(self) -> None:
        self._read_issue_batch(list(self.issues_struck_out.values()))

    def _read_issue_batch(self, refs: Sequence[Dict[str, Any]]) -> int:
        refs = [ref for ref in refs if ref["key"].lower() not in self.issues_tried]
        places, no_room = self.places_for_issues, f"over the limit max_github_issues={self.max_issues}"
        if not ((self.rules.get("trackers") or {}).get("github_issues") or {}).get("enabled", True):
            refs = [ref for ref in refs if ref.get("closing")]  # `#12` alone may be anything
            places, no_room = rk.Places(0), "the profile has switched `trackers.github_issues` off"
        self.issues_tried.update(ref["key"].lower() for ref in refs)
        rest = list(refs)
        for batch in places.batches(rest):
            places.give_back(self._read_these_issues(batch))
        for ref in rest:
            if ref.get("closing"):
                self.log_lookup("github-issue", ref["key"], "unavailable", no_room, background=not ref.get("is_spec"))
        # `#12` may be an issue, a pull request, or no number of either. So these are one entry, however many there are.
        mentioned = [ref["key"] for ref in rest if not ref.get("closing")]
        if mentioned:
            self.log_lookup("github-issue", _some(mentioned), "unavailable", f"only mentioned, and {no_room}", background=True)
        return len(refs)

    def _read_these_issues(self, refs: Sequence[Dict[str, Any]]) -> int:
        """Read them and follow their links. How many of them are no issue, or do not exist."""
        issues, log = gh_tracker.hydrate_github_issues(refs, cache_dir=self.cache_dir if self.use_cache else None, gh_fetcher=self.fetch_issue, refresh=self.refresh)
        self.github_issues += issues
        for row in log:
            is_elsewhere = self._is_for_another_screen(f"github_issue:{row['target'].lower()}")
            self.discovery_log.append({**row, "from": "background", "of_another_screen": True} if is_elsewhere else row)
        for issue in issues:
            texts = [issue.get("title", ""), issue.get("body", ""), *(str(c.get("body", "")) for c in issue.get("comments") or [])]
            combined = "\n".join(t for t in texts if t)
            relevance = LINK_RELEVANCE["primary_issues" if issue["is_spec"] else "linked_issues"]
            self.follow_links(combined, found_in=f"GitHub Issue {issue['key']}", hop=1, relevance=relevance, by_the_change=relevance >= OF_THE_CHANGE)
            self.add_screens(rk.extract_screen_ids(combined, profile=self.rules), relevance)
            self.tickets_mentioned += rk.extract_jira_keys(combined, profile=self.rules) if issue["is_spec"] else []
        return sum(row["status"] == "skipped" or (row["status"] == "unavailable" and is_unknown(row["note"])) for row in log)

    def follow_links(self, text: str, **found: Any) -> None:
        """Add what a text links. Every document that is read comes through here, so that none of its links is lost. What is struck out there is no longer a part of the spec."""
        titles, struck = link_titles(text), struck_links(text)
        old = {**found, "relevance": min(found["relevance"], LINK_RELEVANCE["linked_issues"]), "by_the_change": False}
        for mention in mentions_in((("", line) for line in text.splitlines()), found.get("screen_context", "")):
            self.register_url(mention.url, title_hint=titles.get(mention.url, ""), mention=mention, **(old if mention.url in struck else found))

    def read_tickets(self) -> None:
        """The Jira tickets of the pull request and their parents, then the tickets around them: those that the pull request or its ticket names or links, and its sub-tasks."""
        primary = self._read_ticket_batch(self.signals["possible_jira_keys"], "primary_issues", "Hydrate what may be the ticket in the branch", is_sure=False)
        for name in ("primary_jira_keys", "jira_keys"):
            self.signals[name] = list(dict.fromkeys([*self.signals[name], *(ticket["key"] for ticket in primary)]))
        if not self.signals["jira_keys"] and self.has_twg:
            self._find_ticket_by_search()
        own = self.own_tickets
        projects = {key.rpartition("-")[0] for key in own if not rk.may_be_no_ticket(key, self.rules)}  # with `SCR` as one, each screen would be a ticket
        primary += self._read_ticket_batch(own, "primary_issues", "Hydrate primary Jira ticket(s) from PR")
        self._read_ticket_batch([t["parent_key"] for t in primary], "parent_epics", "Hydrate parent Epic for overarching biz & Figma links")

        in_the_change = [key for key in self.signals["jira_keys"] if key not in own]
        in_the_code = rk.extract_jira_keys(*self.new_lines.values(), profile=self.rules)  # many a constant looks like the key of another project
        in_the_ticket = [key for t in primary for key in t["named_keys"]]
        around = self._in_order("jira", self.tickets_around)
        sure = [*(k for k in in_the_change if k.rpartition("-")[0] in projects), *around, *(k for k in [*in_the_ticket, *in_the_code] if k.rpartition("-")[0] in projects)]
        reason = "Hydrate the tickets around it"
        self._read_ticket_batch(sure, "linked_issues", reason)
        self._read_ticket_batch([*in_the_change, *in_the_ticket, *self.tickets_mentioned], "linked_issues", reason, is_sure=False)

    def read_linked_tickets(self) -> int:
        """The tickets that a document of the change links, as far as there is room for them. How many are new."""
        before = len(self.tickets_tried)
        self._read_ticket_batch(self._in_order("jira", self.tickets_around), "linked_issues", "Hydrate the tickets that its documents link")
        return len(self.tickets_tried) - before

    def _find_ticket_by_search(self) -> None:
        """The pull request names no ticket: search Jira for its screen or operation."""
        signals = self.signals
        terms = filter_meaningful_terms(signals["screen_ids"] + signals["rpc_ops"] + signals["graphql_ops"] + signals["ui_labels_ja"])
        if not terms:
            return
        data, error = self.run_twg(["rovo", "search", f'"{terms[0]}"', "--app", "jira", "--limit", "5", "-o", "json"])
        rows = rows_in(data) or []
        links = [read_link(str(row.get("url") or "")) for row in rows]
        found = list(dict.fromkeys(link.name for link in links if link.kind == "jira"))
        nameless = [row for row in rows if not row.get("url")]
        if error or nameless:
            self.ticket_search_failed = (terms[0], _why_incomplete(data, error) if error else Incomplete(f"what the search found has no address: {_words(nameless)}", False))
        note = error or "PR omitted Jira key; inferred candidate ticket(s) from screen/op signals"
        self.log_query(1, "twg.rovo.jira_fallback", terms[0], len(found), found[:2], note)
        signals["jira_keys"].extend(found[:2])
        self.tickets_around.update(dict.fromkeys(found[2:], ""))

    def _ticket_url(self, key: str) -> str:
        return f"https://{self.site}/browse/{key}"

    def _read_ticket_batch(self, keys: Sequence[str], bucket: str, reason: str, *, is_sure: bool = True) -> List[Dict[str, Any]]:
        pending = [k for k in dict.fromkeys(keys) if k and k not in self.tickets_tried]
        if not is_sure:
            pending.sort(key=lambda key: rk.may_be_no_ticket(key, self.rules))  # what may as well be a screen comes last
        loaded: List[Dict[str, Any]] = []
        for batch in self.places_for_tickets.batches(pending):
            tickets, gone = self._read_these_tickets(batch, bucket, reason, is_sure)
            loaded += tickets
            self.places_for_tickets.give_back(gone)
        no_room = f"over the limit max_jira_issues={self.max_jira}"
        if is_sure:
            for key in pending:
                self._miss_ticket(key, no_room, bucket=bucket)
            self.tickets_tried.update(pending)
        else:
            self._miss_mentioned(dict.fromkeys(pending, no_room))
        return loaded

    def _read_these_tickets(self, keys: List[str], bucket: str, reason: str, is_sure: bool) -> Tuple[List[Dict[str, Any]], int]:
        """The tickets, and how many of the others do not exist."""
        self.tickets_tried.update(keys)
        issues, why = self._fetch_tickets(keys, bucket, reason, is_sure)
        loaded: List[Dict[str, Any]] = []
        for issue in issues:
            key = str(issue.get("key") or "").strip()
            if key and key not in self.tickets_read:
                with _or(functools.partial(self._miss_ticket, key, bucket=bucket)):
                    loaded.append(self._ticket_record(key, issue, LINK_RELEVANCE[bucket]))
                    self.tickets_read.add(key)
        self.tickets[bucket].extend(loaded)
        tool = "twg.jira.get" if self.has_twg else "mcp_handoff.jira"
        self.log_query(1, tool, ", ".join(keys), len(loaded), [t["key"] for t in loaded], next(iter(why.values()), "") or reason)
        return loaded, sum(map(is_unknown, why.values()))

    def _miss_ticket(self, key: str, why: str, *, bucket: str) -> None:
        # A screen in the title looks like a ticket. It is none when the pull request names one that is, or when Jira does not know it.
        tickets = [k for k in self.own_tickets if not rk.may_be_no_ticket(k, self.rules)]
        is_gap = bucket == "primary_issues" and (key in tickets or not (tickets or is_unknown(why)))
        self.log_lookup("jira", self._ticket_url(key), "unavailable", why, title=self.tickets_around.get(key, ""), background=not is_gap)

    def _miss_mentioned(self, missed: Dict[str, str]) -> None:
        """Tickets that a text only mentions, each with the reason why nobody read it. `SCR-12` and `GPT-5` look like tickets too: the kit looks for screens in other
        ways, and what Jira does not know is only missed when the pull request itself names it."""
        rows: Dict[str, List[str]] = {}
        for key, why in missed.items():
            is_word = key not in self.signals["jira_keys"] and is_unknown(why)
            if not (is_word or rk.may_be_no_ticket(key, self.rules)):
                rows.setdefault(why, []).append(key)
        for why, names in rows.items():
            self.log_lookup("jira", _some(names), "unavailable", f"only mentioned, and not read: {why}", background=True)

    def _fetch_tickets(self, keys: List[str], bucket: str, reason: str, is_sure: bool) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
        """The tickets that `twg` returns, saved copies of the others, and why `twg` did not return them all."""
        copies = {k: self._saved_tickets(k) for k in keys}
        to_fetch = [k for k in keys if self.has_twg and (self.refresh or not copies[k][0])]
        issues, why = get_tickets(self.run_twg, self.site, to_fetch) if self.has_twg else ([], {k: copies[k][1] or self.no_twg for k in keys})
        mentioned: Dict[str, str] = {}
        for key in keys:
            if key in to_fetch and key not in why:
                continue
            if copies[key][0]:
                issues.extend(copies[key][0])
                if self.refresh:
                    self.log_lookup("jira", self._ticket_url(key), "stale", why.get(key, NOT_RETURNED))
                continue
            if is_sure:
                self._miss_ticket(key, why.get(key, NOT_RETURNED), bucket=bucket)
            else:
                mentioned[key] = why.get(key, NOT_RETURNED)
            if not self.has_twg and (is_sure or not (is_unknown(why[key]) or rk.may_be_no_ticket(key, self.rules))):
                older = ("getJiraIssue", {"issueIdOrKey": key, "fields": ["*all", "comment"]})
                self.hand_over(1, "getJiraIssue", {"issueIdOrKey": key, "view": "evidence"}, reason, f"twg-jira-{key}.json", older)
                self._ask_for_comments(key)
        self._miss_mentioned(mentioned)
        for issue in issues:  # what the agent saved gets the form that `twg` returns
            self.save(f"twg-jira-{str(issue.get('key') or '').strip()}.json", {"data": [issue]})
        return issues, why

    def _saved_tickets(self, key: str) -> Tuple[Any, str]:
        """The ticket that was saved, with what people wrote in it. An MCP gives that in an answer of its own, and some views of a ticket lack its description."""
        tickets, why = self.saved_copy(f"twg-jira-{key}.json", read_tickets, key)
        if not tickets or self.has_twg:
            return tickets, why
        ticket, not_there = tickets[0], "the answer that was saved does not have"
        gaps = {} if "description" in fields_of(ticket) else {"the description": f"{not_there} it"}
        unheard = unheard_in(ticket)
        if unheard != "":
            answer, broken = self.saved_copy(f"twg-jira-{key}-comments.json", read_comments)
            if answer:
                said, gaps["the comments"] = answer
                ticket = {**ticket, "comments": said}
            else:
                self._ask_for_comments(key)
                gaps["the comments"] = broken or ("" if unheard else f"{not_there} them")  # the text of the ticket says how many it lacks
        known = [what for what in ticket.get("missing") or [] if not str(what).startswith(("the description: ", "the comments: "))]  # an earlier run may have said it
        return [{**ticket, "missing": [*known, *(f"{what}: {reason}" for what, reason in gaps.items() if reason)]}, *tickets[1:]], why

    def _ask_for_comments(self, key: str) -> None:
        ask = "What people wrote in the ticket. Not needed when the answer for the ticket has it"
        self.hand_over(1, "listJiraIssueComments", {"issueIdOrKey": key, "maxResults": 100, "view": "evidence"}, ask, f"twg-jira-{key}-comments.json")

    def _ticket_record(self, key: str, issue: Dict[str, Any], relevance: int) -> Dict[str, Any]:
        """What later steps need from a ticket. Follows the links and screens that its texts name."""
        fields = fields_of(issue)

        def name_of(value: Any) -> str:
            return str((value.get("name") if isinstance(value, dict) else value) or "")

        summary = str(fields.get("summary") or "")
        text, _ = ticket_to_markdown(issue)
        self.add_screens(rk.extract_screen_ids(text, profile=self.rules), relevance)
        around, is_own = related_tickets(issue), relevance >= OF_THE_CHANGE
        for ticket in around if is_own else ():
            if ticket.relation != "parent":
                self.linked_by_the_change.add(f"jira:{ticket.key}")
                self.tickets_around.setdefault(ticket.key, ticket.summary)
        self.follow_links(with_site(text, self.site), found_in=f"jira:{key}", hop=1, relevance=relevance, screen_context=summary, by_the_change=is_own)

        copy = self.cache_dir / f"twg-jira-{key}.json" if self.cache_dir else None
        return {
            "key": key,
            "summary": summary,
            "issue_type": name_of(fields.get("issuetype") or fields.get("issueType")),
            "status": name_of(fields.get("status")),
            "url": str(issue.get("url") or self._ticket_url(key)),
            "parent_key": next((t.key for t in around if t.relation == "parent"), ""),
            "linked_keys": list(dict.fromkeys(t.key for t in around if t.relation not in ("parent", "sub-task"))),
            "named_keys": [k for k in rk.extract_jira_keys(text, profile=self.rules) if k != key],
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
        """Search for the tickets, screens and operations of the change, as far as the limit allows; then for a label if too little was found."""
        most = self.limit("max_search_queries", 12)
        planned = self._planned_searches()
        for search, answer in zip(planned, _in_parallel(self._run_search, planned[:most], lambda why: (None, why))):
            self._take_answer(search, *answer)

        hits = [p for p in self.pages.values() if p["relevance_score"] >= self.min_score]
        terms = filter_meaningful_terms(self.signals["ui_labels_ja"] + self.signals["routes"], min_len=3)
        if len(hits) < 2 and len(planned) < most and terms:
            search = _Search("cql", terms[0], self._cql(self._space(), terms[0]), "space_fallback", f"Confluence fallback search for `{terms[0]}`")
            self._take_answer(search, *self._run_search(search))

        # Nothing links a page that only a search finds, so nobody else would say that it is missing.
        for (why, is_gap), found_little in self.searches_failed.items():
            self.log_lookup("search", f"pages about {_some(list(found_little))}", "unavailable", why, hop=2, background=not is_gap)
        if self.ticket_search_failed and self.ticket_search_failed[1] not in self.searches_failed:
            term, (why, is_gap) = self.ticket_search_failed
            self.log_lookup("search", f"tickets about {term}", "unavailable", why, background=not is_gap)
        if planned[most:]:
            terms = list(dict.fromkeys(search.term for search in planned[most:]))
            self.log_lookup("search", f"pages about {_some(terms)}", "unavailable", f"not searched for everywhere: over the limit max_search_queries={most}", hop=2, background=True)

    def _space(self) -> str:
        """Where to search when the profile names no folder: in the space of the project, or on the whole site."""
        return f'space = "{sanitize_cql_term(self.space_key)}"' if self.space_key else ""

    def _cql(self, where: str, term: str) -> str:
        return " AND ".join(filter(None, (where, "type = page", f'(title ~ "{term}" OR text ~ "{term}")')))

    def _planned_searches(self) -> List[_Search]:
        """The tickets first, then the screens and the operations in turns."""
        folders = self.atlassian.get("folders") or self.registry.get("folders") or {}
        tickets = [sanitize_cql_term(key) for key in self.own_tickets]
        searches = [_Search("rovo", key, f'"{key}"', "rovo", f"Rovo search for ticket {key}") for key in tickets if key]

        screens = filter_meaningful_terms(self.signals["screen_ids"], min_len=3)
        operations = filter_meaningful_terms(self.signals["rpc_ops"] + self.signals["graphql_ops"], min_len=5)
        screen_folders = [("fe_prds", "FE PRD"), ("mapping_docs", "Mapping Doc"), ("screen_testcases", "Screen Test Case")]
        for turn in itertools.zip_longest(screens, operations):
            for term, what, wanted in zip(turn, ("screen", "op"), (screen_folders, [("api_docs", "API Design Doc")])):
                if not term:
                    continue
                for kind, label in wanted:
                    folder = str(folders.get(kind) or "").strip()
                    if folder:
                        searches.append(_Search("cql", term, self._cql(f"ancestor = {folder}", term), kind, f"{label} folder search for {what} `{term}`"))
                if not any(folders.get(kind) for kind, _ in wanted):
                    searches.append(_Search("cql", term, self._cql(self._space(), term), "space", f"Confluence search for {what} `{term}`"))
        return searches

    def _run_search(self, search: _Search) -> TwgAnswer:
        if not self.has_twg:
            answer, why = self.saved_copy(self._answer_file(search), read_rows)
            return answer or (None, why)
        if search.kind == "rovo":
            apps = ["--app", "confluence", "--app", "jira", "--app", "google-drive"]
            return self.run_twg(["rovo", "search", search.query, *apps, "--limit", str(search.most), "-o", "json"])
        return self.run_twg(
            ["confluence", "search", "query", "--cql", search.query, "--site", self.site, "--limit", str(search.most), "--excerpt", "-o", "json"]
        )

    @staticmethod
    def _answer_file(search: _Search) -> str:
        """Where the agent saves what its MCP answers to a search."""
        return f"twg-search-{search.folder_kind}-{re.sub(r'[^A-Za-z0-9]+', '-', search.term)[:40]}-{hashlib.sha256(search.query.encode('utf-8')).hexdigest()[:8]}.json"

    def _take_answer(self, search: _Search, data: Optional[Any], error: Optional[str]) -> None:
        with _or(functools.partial(self._miss_hits, search, is_gap=True)):
            self._take_search_results(search, data, error)

    def _take_search_results(self, search: _Search, data: Optional[Any], error: Optional[str]) -> None:
        rows = rows_in(data) or []
        take = self._take_rovo_row if search.kind == "rovo" and self.has_twg else self._take_page_row
        selected: List[str] = []
        nameless: List[Dict[str, Any]] = []
        for row in rows:
            with _or(functools.partial(self._miss_hits, search, is_gap=True)):
                name = take(row, search)
                if name:
                    selected.append(name)
                elif name is None and _words(row):
                    nameless.append(row)
        if rows and not selected and not self.has_twg:
            data, error = None, f"the answer that was saved names no page: {_words(rows)}"
        if data is None and not self.has_twg:
            query = self._cql(self._space(), search.term) if search.kind == "rovo" else search.query  # an MCP searches Confluence only
            asked = {"cql": query, "limit": search.most}
            self.hand_over(2, "searchConfluence", asked, search.label, self._answer_file(search), ("searchConfluenceUsingCql", asked))
            self.log_query(2, "mcp_handoff.cql", query, 0, [], f"twg unavailable; emitted CQL MCP handoff ({search.label})")
            self._miss_hits(search, *(_why_incomplete(data, error) if error else Incomplete(f"nobody searched for them: {self.no_twg}", not self.offline)))
            return
        if nameless:
            self._miss_hits(search, f"a hit of the search has no address: {_words(nameless)}", is_gap=False)
        if error or len(rows) >= search.most or is_longer(data, len(rows)):
            self._miss_hits(search, *(_why_incomplete(data, error) if error else Incomplete(f"there may be more than the first {len(rows)} hits of the search", False)))
        tool = "twg.rovo.search" if search.kind == "rovo" else "twg.confluence.cql"
        self.log_query(2, tool, search.query, len(rows), selected, error or search.label)

    def _miss_hits(self, search: _Search, why: str, is_gap: bool) -> None:
        self.searches_failed.setdefault(Incomplete(why, is_gap), {})[search.term] = None

    def _take_page_row(self, row: Dict[str, Any], search: _Search) -> Optional[str]:
        """Register the page of a Confluence search result and return its id; None when nobody can tell which one it is."""
        content = row["content"] if isinstance(row.get("content"), dict) else row
        words = "\n".join(words_in(row))
        links = [(url, read_link(url)) for url in find_links(words)]
        addresses = {link.name: url for url, link in links if link.is_page and link.host == self.site}
        page_id = _page_number(content, row) or next(iter(addresses), "")
        url = addresses.get(page_id, "")
        title, excerpt = str(content.get("title") or row.get("title") or link_titles(words).get(url, "")), str(row.get("excerpt") or row.get("text") or "")
        self.register_page(
            page_id, title=title, url=str((content.get("_links") or {}).get("webui") or url), folder_kind=search.folder_kind, how_found=search.label, excerpt=excerpt
        )
        self.learn_the_screen(title, f"{title}\n{excerpt}")
        return page_id or None

    def _take_rovo_row(self, row: Dict[str, Any], search: _Search) -> Optional[str]:
        """Register the page, file or ticket of a Rovo search result and return its id; empty when it is not used, None when nobody can tell what it is.

        Its address says what it is. What `twg` calls the place where it found something can change.
        """
        url, title, snippet = str(row.get("url") or ""), str(row.get("title") or ""), str(row.get("snippet") or row.get("text") or "")
        link = read_link(url)
        if link.kind and self._is_on_another_site(link):
            self._miss_other_site(link, url, title, background=True)
        elif link.is_page:
            self.register_page(link.name, title=title, url=url, folder_kind="rovo", how_found=search.label, excerpt=snippet)
            self.linked_by.setdefault(link.name, LINK_RELEVANCE["search"])
            self.learn_the_screen(title, f"{title}\n{snippet}")
            return link.name
        elif link.kind == "confluence":
            self._miss_board(url, title)
        elif link.kind in ("google_sheets", "google_drive"):
            is_new = self.register_drive_file(url, title=title or "Google Drive document", found_in=f"Rovo search ({search.query})", is_spec=False)
            return (title[:40] or url) if is_new else ""
        elif link.kind == "jira" and link.name not in self.tickets_tried:
            self.tickets_around.setdefault(link.name, title)
            self._read_ticket_batch([link.name], "linked_issues", f"Discovered via Rovo ({search.query})")
            return link.name if link.name in self.tickets_read else ""
        elif not url:
            return None
        elif link.kind != "jira" and not link.host.endswith(".atlassian.net"):  # a board or a filter of Jira is no document
            self.log_lookup("search", url, "unavailable", "only a search found it, and the kit does not read this kind of document", hop=2, title=title, background=True)
        return ""

    # --- hop 3: read the best pages, and what they link to ------------------

    def ranked_pages(self) -> List[Dict[str, Any]]:
        """The most relevant pages first."""
        return sorted(self.pages.values(), key=lambda p: (-p["relevance_score"], self._place(f"confluence:{p['page_id']}", p["title"]), p["hop"]))

    def _best_pages(self, at_least: int = 0) -> List[Dict[str, Any]]:
        return [p for p in self.ranked_pages() if p["relevance_score"] >= max(at_least, self.min_score)]

    def _pages_not_opened_up(self, at_least: int = 0) -> List[Dict[str, Any]]:
        """The best pages below which nobody looked. What stands below another page came with those below it."""
        return [p for p in self._best_pages(at_least) if p["page_id"] not in self.trees_tried | self.pages_below and (self.has_twg or p["fetched"])]

    def add_saved_pages(self) -> None:
        """Without `twg` the searches are handed to the agent too; the pages it picked are the ones it saved here."""
        if not self.has_twg and self.use_cache and self.cache_dir:
            for path in sorted(self.cache_dir.glob("twg-confluence-*.json")):
                page_id = path.stem[len("twg-confluence-"):]
                if page_id.isdigit() and self.pages.get(page_id, {}).get("relevance_score", 0) < self.min_score:
                    self.register_page(page_id, how_found="Page saved in the run folder", score_override=80)

    def add_child_pages(self, at_least: int) -> int:
        """The pages below the best ones: worth reading, after all that name something of the change. How many of these are new."""
        parents = self._pages_not_opened_up(at_least)[: self.places_for_trees.left] if self.has_twg else []
        self.trees_tried.update(p["page_id"] for p in parents)
        self.places_for_trees.left -= len(parents)

        def fetch_tree(parent: Dict[str, Any]) -> TwgAnswer:
            return self.run_twg(["confluence", "tree", "--target", parent["page_id"], "--depth", "2", "--site", self.site, "-o", "json"])

        for parent, (data, error) in zip(parents, _in_parallel(fetch_tree, parents, lambda why: (None, why))):
            below: Optional[List[Dict[str, Any]]] = None
            try:
                below = pages_below_in(data)
                error = error or ("the answer has no list of pages" if below is None else "the answer says that there are more" if goes_on(data) else None)
            except Exception as exc:
                error = why_unreadable(exc)
            added: List[str] = []
            for child in below or []:
                child_id = _page_number(child)
                if not child_id and _words(child):
                    error = error or f"a page in the answer has no number: {_words(child)}"
                if child_id in ("", parent["page_id"]):
                    continue
                title, kind = str(child.get("title") or ""), str(child.get("type") or "").lower()
                if kind in ("whiteboard", "database", "embed"):
                    self._miss_board(f"https://{self.site}/wiki/spaces/{self.space_key or '~'}/{kind}/{child_id}", title)
                elif kind != "folder":  # its own pages are in the list too
                    self.register_page(
                        child_id,
                        title=title,
                        folder_kind=parent["folder_kind"],
                        hop=3,
                        how_found=f"Child page under `{parent['title']}` ({parent['page_id']})",
                    )
                    self.linked_by[child_id] = max(parent["relevance_score"], self.linked_by.get(child_id, 0))
                    self.pages_below.add(child_id)
                    added.append(child_id)
            self.log_query(3, "twg.confluence.tree", parent["page_id"], len(below or []), added, error or f"Expanded child tree of {parent['title']}")
            if error:
                self.places_for_trees.give_back(is_unknown(error))
                self.log_lookup("search", f"pages below {parent['url']}", "unavailable", _why_incomplete(data, error).why, hop=3, background=True)
        return len(parents)

    def _miss_board(self, url: str, title: str) -> None:
        self.log_lookup("confluence", url, "unavailable", "the kit does not read whiteboards and databases; export it, and pass that with `--doc`", hop=3, title=title, background=True)

    def read_pages(self, at_least: int) -> int:
        """Read the best pages, then the best of those that they link to, until nothing is left or the limit is reached. How many are new."""
        before = len(self.pages_tried)
        while batch := self._next_pages(at_least)[: min(AT_ONCE, self.places_for_pages.left)]:  # each of them may link a better one
            self.places_for_pages.left -= len(batch)
            for page, (content, why, from_copy) in zip(batch, _in_parallel(self._fetch_page, batch, lambda why: (None, why, False))):
                self.pages_tried.add(page["page_id"])
                if content is None:
                    self.places_for_pages.give_back(is_unknown(why))
                    self._report_unread_page(page, why)
                    continue
                with _or(functools.partial(self._report_unread_page, page)):
                    self._take_page(page, content, why, from_copy)
        return len(self.pages_tried) - before

    def _next_pages(self, at_least: int) -> List[Dict[str, Any]]:
        """The pages that seem to be about the change. When there are none left: what they link and what is below them, the closest ones first and the others in turns.

        What the documents of the change itself link comes before all others.
        """
        best = [p for p in self._best_pages(at_least) if p["page_id"] not in self.pages_tried]
        if best or at_least:
            return best
        waiting: List[Tuple[Tuple[Any, ...], Dict[str, Any]]] = []
        turns: Dict[str, int] = {}  # the list a page came from -> how many of it had their turn
        for page in self.pages.values():
            turns[page["how_found"]] = turns.get(page["how_found"], 0) + 1
            if page["page_id"] in self.linked_by and page["page_id"] not in self.pages_tried:
                relevance = self.linked_by[page["page_id"]]
                *place, by_title = self._place(f"confluence:{page['page_id']}", page["title"])
                waiting.append(((relevance < OF_THE_CHANGE, place, turns[page["how_found"]], by_title, -relevance), page))
        return [page for _, page in sorted(waiting, key=lambda row: row[0])]

    def name_unread_pages(self) -> None:
        """List the pages below which nobody looked for others, and those that nobody tried to read."""
        not_opened_up = [p["title"] or p["url"] for p in self._pages_not_opened_up()]
        if not_opened_up:
            why = f"over the limit max_tree_expansions={self.max_trees}" if self.has_twg else self.no_twg
            self.log_lookup("search", f"pages below {_some(not_opened_up)}", "unavailable", f"not looked for: {why}", hop=3, background=True)
        for page in self.ranked_pages():
            if page["page_id"] not in self.pages_tried:
                score = page["relevance_score"]
                too_low = f"its score of {score} is below the limit min_relevance_score={self.min_score}" if score >= NAMES_THE_CHANGE else "a search found it, but its title and the lines shown there name nothing of this change"
                worth_it = score >= self.min_score or page["page_id"] in self.linked_by
                self._miss_page(page, f"over the limit max_confluence_pages={self.max_pages}" if worth_it else too_low)

    def _miss_page(self, page: Dict[str, Any], why: str) -> None:
        is_elsewhere = self._is_for_another_screen(f"confluence:{page['page_id']}", page["title"])
        self.log_lookup("confluence", page["url"], "unavailable", why, hop=3, title=page["title"], background=page["relevance_score"] < OF_THE_CHANGE, elsewhere=is_elsewhere)

    def _fetch_page(self, page: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str, bool]:
        """Return the page, why it was not fetched, and whether it is a saved copy."""
        copy, broken = self.saved_page(page["page_id"])
        if not self.has_twg or (copy is not None and not self.refresh):
            return copy, broken or self.no_twg, copy is not None
        content, why = get_page(self.run_twg, self.site, page["page_id"])
        return content or copy, why, content is None and copy is not None

    def _report_unread_page(self, page: Dict[str, Any], why: str) -> None:
        self._miss_page(page, why)
        if not self.has_twg:
            name = f"twg-confluence-{page['page_id']}.json"
            arguments = {"contentId": page["page_id"], "detail": "full", "content_format": "html"}  # Markdown has no form for a status, a panel or a macro
            self.hand_over(3, "getConfluenceContent", arguments, page["how_found"], name, ("getConfluencePage", {"pageId": page["page_id"], "contentFormat": "html"}))

    def _take_page(self, page: Dict[str, Any], content: Dict[str, Any], why: str, from_copy: bool) -> None:
        """Save the page and follow the links in its text."""
        page_id, name = page["page_id"], f"twg-confluence-{page['page_id']}.json"
        if from_copy and self.refresh:
            self.log_lookup("confluence", page["url"], "stale", why, hop=3)
        kept = to_keep(content, page_id, page["title"] or f"Confluence {page_id}")
        text, page["title"] = kept["markdown"], kept["title"]
        if self.cache_dir:
            self.save(name, {"data": kept})
            page["cached_path"] = str(self.cache_dir / name)
        page["fetched"] = True
        self.learn_the_screen(page["title"], text, page["relevance_score"])

        found = {"hop": 3, "relevance": page["relevance_score"], "screen_context": page["title"]}
        self.follow_links(with_site(text, self.site), found_in=f"confluence:{page_id}", **found)
        for url in _extract_shorthand_figma_urls(text, self.figma_files):
            self.register_url(url, found_in=f"confluence:{page_id} (shorthand)", **found)


class _SavedDesign(NamedTuple):
    """A file about a design that an agent or a person saved."""

    path: Path
    design: Dict[str, Any]  # empty when nothing can be read there
    why_not: str  # why the design is not in there
    key: Tuple[str, str]  # the file and the node of its address


def _saved_design(path: Path) -> _SavedDesign:
    try:
        design = read_design(path)
    except Exception as exc:
        return _SavedDesign(path, {}, why_unreadable(exc), ("", ""))
    keys = [key for key in (_figma_key(design["figma_url"]), _figma_key(design["source"])) if key[0]]
    key = next((key for key in keys if key[1]), keys[0] if keys else ("", ""))
    return _SavedDesign(path, design if design["status"] == "ok" else {}, design["reason"] if design["status"] != "ok" else "", key)


class _DesignReader:
    """Hop 4: reads designs from saved answers, with a Figma token, or plans the calls for the agent's Figma MCP."""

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
        self.of_files: Dict[Tuple[str, str], Tuple[List[Dict[str, Any]], str]] = {}  # the comments and links that the designs of a file share; and why there are none
        self.comments_planned: Set[str] = set()
        in_folder = inv.cache_dir.glob("figma-*.json") if inv.cache_dir else ()
        self.saved = [_saved_design(path) for path in sorted(in_folder)]
        self.tried: Set[Tuple[str, str]] = set()
        self.places = rk.Places(inv.max_figma)  # for designs that nobody has saved
        self.full_plans_back = 0  # so many of those that no longer exist were to be read in full

    @staticmethod
    def _was_asked_for(saved: _SavedDesign, design: Dict[str, Any]) -> bool:
        """Whether a file has the name that the kit gives to an answer about this design. The parts of a large design have their own node behind it."""
        names = [_figma_answer_file(tool, design["file_key"], design["normalized_node_id"]) for tool in ("", *FIGMA_ANSWERS)]
        return saved.path.name in names or saved.path.name.startswith(f"{Path(names[0]).stem}-")

    def _is_about(self, saved: _SavedDesign, design: Dict[str, Any]) -> bool:
        """A saved file is about a design when it has its address. When it has none, or only that of the Figma file, its name decides."""
        key = design["file_key"], design["normalized_node_id"]
        if str(saved.path) == design["items_json_path"] or (saved.key == key and key[0]):
            return True
        has_another = saved.key[1] or saved.key[0] not in ("", key[0])
        return not has_another and self._was_asked_for(saved, design)

    def add_saved_designs(self) -> None:
        """What somebody saved about a design is read, also when no link leads to it. Only the answers of an earlier run may be about another change."""
        linked = list(self.inv.designs.values())
        files = {design["file_key"] for design in linked}
        for saved in self.saved:
            if any(self._is_about(saved, design) for design in linked):
                continue
            asked_for = _FIGMA_ANSWER_RE.match(saved.path.name)
            is_old = bool(self.inv.refresh and asked_for and asked_for[1] not in files)
            if saved.design and not is_old:
                self.inv.add_saved_design(saved.path, saved.key, saved.design)
            else:
                reason = "an earlier run saved it, and nothing in this change links it" if is_old else saved.why_not
                self.inv.log_lookup("figma", _figma_url(*saved.key) if saved.key[0] else str(saved.path), "unavailable", reason, hop=4, background=True)

    def read_designs(self, at_least: int) -> int:
        """Read the designs that nobody tried yet, as far as the limit allows. What somebody has saved counts for no limit. How many are new."""
        before = len(self.tried)
        for key, design in self.inv.ranked_designs():
            if key in self.tried or design["relevance"] < at_least:
                continue
            by_hand = [saved for saved in self.saved if saved.design and self._is_about(saved, design) and not self._was_asked_for(saved, design)]
            if by_hand:
                design["items_json_path"] = str(by_hand[0].path)
            if design["items_json_path"] or self.places.left:
                self.places.left -= not design["items_json_path"]
                self.tried.add(key)
                self.read(design)
                if design["status"] != "parsed" and is_gone(design["reason"]) and self.places.give_back(1):
                    self.full_plans_back += not design["outline_only"]
        return len(self.tried) - before

    def name_unread_designs(self) -> None:
        for key, design in self.inv.ranked_designs():
            if key not in self.tried:
                self.inv.name_unread_design(design, f"over the limit max_figma_nodes={self.inv.max_figma}")

    def read(self, target: Dict[str, Any]) -> None:
        files = [saved for saved in self.saved if self._is_about(saved, target)]
        self._plan_calls(target, is_new=not files)
        is_old = self.inv.refresh and any(saved.design and self._was_asked_for(saved, target) for saved in files)
        can_fetch = bool(self.token and not self.inv.offline and target["kind"] in ("design", "file", "proto", "board"))
        failed = ""
        if can_fetch and (is_old or not any(saved.design.get("has_words") for saved in files)):
            copy: Optional[Path] = None
            try:
                copy, failed = self._read_with_token(target)
            except Exception as exc:
                failed = why_unreadable(exc)
            if copy:
                files, is_old = [_saved_design(copy), *(saved for saved in files if not self._was_asked_for(saved, target))], False
        design = self._use(target, files, failed)
        if design:
            found_in = f"figma:{target['file_key']}/{target['normalized_node_id']}"
            self.inv.follow_links(words_of(design), found_in=found_in, hop=4, relevance=target["relevance"], screen_context=target["screen_hint"])
        if design and is_old:
            self.inv.log_lookup("figma", target["url"], "stale", failed or "it can only be read through the Figma MCP", hop=4)
        self._hand_over(target, design)

    def _use(self, target: Dict[str, Any], files: Sequence[_SavedDesign], failed: str) -> Optional[Dict[str, Any]]:
        """What the saved files say about a design, and what is missing there. None when nobody can read any of them."""
        usable = sorted((saved for saved in files if saved.design), key=lambda saved: not saved.design["has_words"])
        comments = [saved for saved in files if saved.path.name.startswith("figma-comments")]
        broken = [saved for saved in files if saved.why_not and saved not in comments]
        why = broken[0].why_not if broken else f"Figma REST API failed ({failed}); fall back to Figma MCP" if failed else ""
        if not usable:
            target["reason"] = why
            return None
        design = joined([saved.design for saved in usable])
        target.update(status="parsed", saved_files=[str(saved.path) for saved in usable], items_json_path=str(usable[0].path))
        picture = self.inv.cache_dir / _figma_answer_file("get_screenshot", target["file_key"], target["normalized_node_id"]) if self.inv.cache_dir else None
        target["screenshot_path"] = design["screenshot"] or (str(picture) if picture and picture.is_file() and is_picture(picture.read_bytes()) else "")
        target["reason"] = target["reason"] or f"Read from what was saved ({how_much(design) or 'no words'})"

        missing = design["missing"]
        if not design["has_words"]:
            why = why or ("only its comments were saved" if design["comments"] else "the answer that was saved has no words of it")
            missing = [f"what it shows: {why}", *missing]
        else:
            is_whole_file = bool(target["file_key"] and not target["normalized_node_id"])
            is_an_answer = all(self._was_asked_for(saved, target) for saved in usable if saved.design["has_words"])  # not what a person wrote down
            if is_an_answer and design["is_outline"] is not False and (target["outline_only"] or is_whole_file):
                limit = f"over the limit max_figma_design_context_nodes={self.inv.limit('max_figma_design_context_nodes', 2)}"
                what = "what is in the pages of the file: only their names were asked for (link a frame of it)" if is_whole_file else f"{ONLY_NAMES}: only an outline of it was asked for ({limit})"
                missing = [what, *(other for other in missing if other != ONLY_NAMES)]
            missing = [*missing, *(f"what {saved.path.name} has: {saved.why_not}" for saved in broken)]
        if design["comments"] is None and any(call["tool"] == "get_comments" for call in target["mcp_calls"]):
            missing = [*missing, f"the comments: {next((saved.why_not for saved in comments if saved.why_not), 'nobody saved them')}"]
        if missing:
            target["missing"] = missing
        return design

    def _plan_calls(self, target: Dict[str, Any], *, is_new: bool) -> None:
        """Only the first designs get the expensive `get_design_context`, and new ones in the place of those that are gone; the comments of a whole file are read once."""
        file_key, node = target["file_key"], target["normalized_node_id"]
        is_first = bool(node and self.full_plans_left > 0)
        in_full = is_first or bool(node and is_new and self.full_plans_back > 0)
        self.full_plans_left -= is_first
        self.full_plans_back -= in_full and not is_first
        target["outline_only"] = bool(node) and not in_full
        if not file_key:
            return  # nobody knows its address
        target["mcp_calls"] = build_figma_mcp_calls(
            target,
            include_design_context=in_full,
            include_variable_defs=self.include_variables,
            include_comments=bool(node) or file_key not in self.comments_planned,
            client_frameworks=str(self.inv.figma.get("client_frameworks") or "react"),
            client_languages=str(self.inv.figma.get("client_languages") or "typescript,css"),
        )
        for call in target["mcp_calls"]:
            call["save_as"] = self.inv.save_as(_figma_answer_file(call["tool"], file_key, node))
        if not node:
            self.comments_planned.add(file_key)

    def _read_with_token(self, target: Dict[str, Any]) -> Tuple[Optional[Path], str]:
        """Read the design through the REST API and save it. Return the file, or why there is none."""
        file_key, node, cache_dir = target["file_key"], target["normalized_node_id"], self.inv.cache_dir
        if cache_dir is None:
            return None, "there is no `--cache-dir` to save it in"
        file_path = f"files/{urllib.parse.quote(file_key)}"
        data, error = self.fetch(f"{file_path}/nodes?ids={urllib.parse.quote(node)}" if node else f"{file_path}?depth=3", self.token)
        if data is None:
            return None, str(error)
        if node and not any((data.get("nodes") or {}).values()):  # somebody deleted it; Figma answers with an empty place
            return None, f"there is no layer {node} in the file"
        comments, no_comments = self._of_the_file(file_key, "comments")
        links, no_links = self._of_the_file(target["root_file_key"], "dev_resources")
        too_deep = "" if node else "what is deeper than three levels in the file (link a frame of it)"
        items = extract_figma_tree_to_items(
            data,
            file_key=file_key,
            node_id=node,
            screen=target["screen_hint"],
            figma_url=target["url"],
            comments=comments,
            links=links,
            screenshot_path=self._download_picture(file_key, node, cache_dir / _figma_answer_file("get_screenshot", file_key, node)) if node else "",
            missing=[what for what in (too_deep, no_comments and f"the comments ({no_comments})", no_links and f"the links that Dev Mode shows ({no_links})") if what],
        )
        cache_dir.mkdir(parents=True, exist_ok=True)
        copy = cache_dir / _figma_answer_file("", file_key, node)
        copy.write_text(json.dumps(items, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        target["reason"] = f"Fetched via Figma REST API ({len(items['items'])} labels, {len(items['states'])} states)"
        self.inv.log_query(4, "figma.rest_api", f"{file_key}/{node or 'root'}", len(items["items"]), [node or file_key], target["reason"])
        return copy, ""

    def _of_the_file(self, file_key: str, rows: str) -> Tuple[List[Dict[str, Any]], str]:
        if (file_key, rows) not in self.of_files:
            answer, why = self.fetch(f"files/{urllib.parse.quote(file_key)}/{rows}", self.token)
            self.of_files[file_key, rows] = ((answer or {}).get(rows) or [], "" if answer is not None else str(why))
        return self.of_files[file_key, rows]

    def _download_picture(self, file_key: str, node: str, path: Path) -> str:
        endpoint = f"images/{urllib.parse.quote(file_key)}?ids={urllib.parse.quote(node)}&format=png&scale=1"
        answer, _ = self.fetch(endpoint, self.token)
        url = str(((answer or {}).get("images") or {}).get(node) or "")
        return str(path) if url and self.download(url, path) else ""

    def _hand_over(self, target: Dict[str, Any], design: Optional[Dict[str, Any]]) -> None:
        """Ask the agent to call its Figma MCP for what nobody has saved yet, or say what is missing."""
        transport = self.inv.transports["figma"]
        by_mcp = transport["kind"] == "mcp" and not (design is None and is_gone(target["reason"]))
        is_there = bool(design and design["has_words"])
        for call in target["mcp_calls"] if by_mcp else ():
            was_saved = Path(call["save_as"]).is_file()
            is_known = {"get_comments": bool(design and design["comments"] is not None), "get_variable_defs": was_saved, "get_screenshot": is_there or was_saved}
            if is_known.get(call["tool"], bool(design and is_there and NO_LAYER not in design["missing"])):
                continue
            self.inv.handoffs.append(
                {
                    "hop": 4,
                    "capability": "figma",
                    "server": call["server"],
                    "tool": call["tool"],
                    "requires_skill": call.get("requires_skill", ""),
                    "arguments": call["arguments"],
                    **({"asked_before": True} if was_saved else {}),
                    "save_as": call["save_as"],
                    "reason": f"Figma link discovered in {target['found_in']}",
                }
            )
        if design:
            return
        if by_mcp:
            target["status"] = "pending_mcp"
            hint = f"Ready for Figma MCP ({transport['active']}): execute mcp_calls[] and save each answer in its save_as"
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
        texts = [text for _, text in rk.pr_texts(pr)]
        own = rk.own_ticket_keys(pr, rules)
        add("primary_jira_keys", own)
        add("possible_jira_keys", rk.possible_ticket_keys(pr, rules))
        add("jira_keys", [*own, *rk.extract_jira_keys(*texts, profile=rules)])
        add("screen_ids", rk.extract_screen_ids(*texts, profile=rules))
        add("explicit_urls", [url for text in texts for url in valid_links(text)])
    links = [read_link(url) for url in signals["explicit_urls"]]
    add("jira_keys", [link.name for link in links if link.kind == "jira"])
    for name in ("jira_keys", "primary_jira_keys"):
        signals[name] = list(dict.fromkeys([*rk.given_ticket_keys(jira_keys, rules), *signals[name]]))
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
    doc_paths: Sequence[Path] = (),
) -> Dict[str, Any]:
    """Execute the 4-Hop Autonomous Context Investigation Pipeline (GitHub Issues + Atlassian + Figma).

    What is found is read, and what that links is found too, until nothing is new. `doc_paths` are documents given for this review, besides those in the slice.
    Copies saved in `cache_dir` (by an earlier run, or by an agent that used an MCP) are read before the network.
    With `refresh` it is the other way round: a copy is only used for what cannot be fetched, and marked `stale`.
    """
    slice_data = slice_data or {}
    signals = _collect_signals(slice_data, rules, explicit_jira_keys, explicit_figma_urls)
    inv = _Investigation(
        rules, signals, site=site, cache_dir=cache_dir, offline=offline, use_cache=use_cache, refresh=refresh,
        workspace_root=workspace_root or fm_home, twg_runner=twg_runner, change=spec_ingest.Change(slice_data), files=slice_data.get("logic_files") or (), max_pages=max_pages_override,
    )
    docs = dict.fromkeys(Path(doc) for doc in [*doc_paths, *((slice_data.get("given") or {}).get("docs") or ())])
    inv.follow_given_links(explicit_confluence_ids, list(docs), slice_data.get("prs") or [])
    inv.read_github_issues(gh_issue_fetcher)
    asked_for = inv.atlassian.get("enabled") or site or explicit_jira_keys or explicit_confluence_ids
    uses_atlassian = bool(inv.site and (asked_for or inv.links_atlassian))
    if uses_atlassian:
        inv.read_tickets()
    inv.add_service_pages()
    if uses_atlassian:
        inv.search_pages()
    inv.follow_links_in_the_code()
    inv.add_saved_pages()
    if figma_token is None:
        figma_token = os.environ.get("FIGMA_ACCESS_TOKEN") or os.environ.get("FIGMA_TOKEN") or ""
    reader = _DesignReader(
        inv,
        token=figma_token,
        fetch=figma_fetcher or (lambda endpoint, token: _default_figma_rest_fetch(endpoint, token=token)),
        download=image_downloader or _default_download_binary,
        include_variables=include_figma_vars,
    )

    def read_what_is_new(at_least: int) -> None:
        while sum((inv.add_child_pages(at_least), inv.read_pages(at_least), reader.read_designs(at_least), inv.read_linked_tickets(), inv.read_linked_issues())):
            pass  # each of them may link others

    read_what_is_new(OF_THE_CHANGE)  # first, so that the limits hit the documents around it
    inv.read_struck_out_issues()
    read_what_is_new(0)
    reader.add_saved_designs()
    read_what_is_new(0)
    inv.name_unread_pages()
    reader.name_unread_designs()
    inv.name_what_nobody_can_look_up(rk.given_ticket_keys(explicit_jira_keys, rules), explicit_confluence_ids, explicit_figma_urls)

    pages = inv.ranked_pages()
    designs = [{**design, "title": inv.name_of_design(design)} for key, design in inv.ranked_designs() if key in reader.tried]
    first_issue = inv.github_issues[0]["key"] if inv.github_issues else "context-investigation"
    first_key = signals["jira_keys"][0] if signals["jira_keys"] else ""
    payload = {
        "schema": "review-kit.investigation.v1",
        "profile_id": str(rules.get("id") or "default"),
        "investigation_id": str(slice_data.get("review_id") or first_key or first_issue),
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
            {"type": e["source"], "ref": e["target"], "reason": e["note"], **{k: e[k] for k in ("title", "from", "of_another_screen") if k in e}}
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
    rules = rk.rules_of_run(args, slice_data)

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
        workspace_root=rk.workspace_of_run(args, slice_data),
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
