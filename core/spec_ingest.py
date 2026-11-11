#!/usr/bin/env python3
"""Unified Deterministic Spec Compiler for Review Kit v3.

Normalizes heterogeneous business input documents into a versioned, citable
`review-kit.spec.v1` JSON artifact before any LLM inspects the code:
  - Multi-tab `.xlsx` workbooks (Python 3.9 stdlib zipfile + ElementTree;
    expands merged cells, preserves Japanese text, extracts cell comments & 備考)
  - `.csv` exports (UTF-8 / Shift-JIS / CP932 fallback)
  - `.md` / `.txt` specs (AC checklists, Confluence Markdown exports, Mapping
    Doc tables, Given/When/Then & rule constraints)
  - `.json` artifacts (`figma-items.json`, GitHub Issue / Jira / Confluence JSON,
    or existing `review-kit.spec.v1`)
  - Auto-discovery of ticket keys & remote links from `slice.json` and
    profile-declared `ssot.external_sources` / `ssot.local_spec_dirs`

Python 3.9+ standard library only. Strictly read-only on project repos.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk


XML_MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
XML_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
XML_PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"

URL_RE = re.compile(r"https?://[^\s)\]>\"']+")
CONFLUENCE_PAGE_ID_RE = re.compile(r"atlassian\.net/wiki/(?:spaces/[^/]+/)?pages/(\d+)")
AC_ID_RE = re.compile(r"\b((?:AC|REQ|BIZ|FR|NFR)-[A-Za-z0-9][A-Za-z0-9._-]*)\b")
CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
COUNT_ONLY_RE = re.compile(r"^\d+(?:\s*[×xX*]\s*\d+)?$")
NON_SPEC_HEADING_RE = re.compile(
    r"(how\s+has\s+this\s+been\s+tested|test\s+results?|test\s+configuration|type\s+of\s+change|checklist|screenshots?|local\s+test|deploy|changelog|revision\s+history|change\s+history|table\s+of\s+contents|related\s+(?:pages|docs|links)|references|更新履歴|変更履歴|関連リンク|目次)",
    re.IGNORECASE,
)
METADATA_TABLE_HEADERS = {
    "version", "date", "author", "owner", "status", "link", "links", "url",
    "figma", "jira", "ticket", "pr", "repo", "repository", "reviewer",
    "updated", "created", "revision", "section", "page", "doc", "document",
    "更新日", "作成日", "作成者", "担当者", "版", "ステータス", "リンク", "参照",
}
MD_UNESCAPE_RE = re.compile(r"\\([_\.\-\[\]\(\)\*\#\&\`\|])")
MD_STRIP_DECOR_RE = re.compile(r"[*`_~]+")


def _unescape_md_text(text: str) -> str:
    """Undo Confluence/twg Markdown backslash escapes (e.g. `file\\_format` -> `file_format`)."""
    return MD_UNESCAPE_RE.sub(r"\1", str(text or ""))


def _meaningful_len(text: str) -> int:
    """Length after stripping markdown emphasis/backticks and whitespace."""
    return len(re.sub(r"\s+", " ", MD_STRIP_DECOR_RE.sub("", text or "")).strip())


def _is_metadata_table(headers: Sequence[str], role_to_idx: Optional[Dict[str, int]] = None) -> bool:
    normed = [_norm_header(h) for h in headers if _norm_header(h)]
    if not normed:
        return True
    # Never treat a table with real spec/behavior/validation columns as metadata
    if role_to_idx and any(r in role_to_idx for r in ("note", "expected", "req_title", "condition", "error")):
        return False
    meta_hits = sum(
        1 for h in normed
        if h in METADATA_TABLE_HEADERS or any(h.startswith(m + " ") for m in METADATA_TABLE_HEADERS)
    )
    if len(normed) == 2 and set(normed) <= {"key", "value", "item", "detail", "property", "attribute", "field", "link", "url", "figma", "doc", "page", "項目", "内容", "値"}:
        return True
    return (meta_hits / len(normed)) >= 0.5
RULE_SIGNAL_RE = re.compile(
    r"(\b(?:MUST(?:\s+NOT)?|SHALL(?:\s+NOT)?|REQUIRED|FORBIDDEN|MAX(?:IMUM)?|MIN(?:IMUM)?|ONLY|EXACTLY|AT\s+LEAST|AT\s+MOST)\b"
    r"|<=|>=|!=|必須|不可|禁止|上限|下限|最大|最小|以上|以下|未満|以外|のみ|同一案件|削除済|非活性|無効|エラー|ex\d{3}|ex###|include_deleted)",
    re.IGNORECASE,
)

# Column semantic matching (Japanese + English Mint specs + Confluence Validation tables)
COL_ALIASES: Dict[str, Tuple[str, ...]] = {
    "no": ("no", "no.", "#", "項番", "番号", "id", "req id", "ac id"),
    "rpc": ("rpc", "operation", "endpoint", "method", "api"),
    "param": ("parameter", "param", "field", "errorfield", "error field"),
    "condition": ("condition", "when", "rule", "trigger", "条件", "制約"),
    "error": ("error", "error code", "status", "エラー"),
    "item": ("item", "item name", "screen item", "項目", "項目名", "画面項目", "フィールド", "要素"),
    "display": ("display", "label", "表示", "表示名", "ラベル", "画面表示"),
    "io": ("io", "i/o", "in/out", "入出力", "区分", "種別", "type", "型"),
    "required": ("required", "mandatory", "必須", "任意", "必須/任意"),
    "db_table": ("db table", "table", "テーブル", "テーブル名", "dbテーブル"),
    "db_column": ("db column", "column", "カラム", "カラム名", "dbカラム"),
    "db_path": ("db path", "path", "graphql", "proto", "パス"),
    "note": ("note", "notes", "remarks", "validation", "備考", "補足", "仕様", "バリデーション", "説明", "チェック"),
    "expected": ("expected", "behavior", "action", "outcome", "message", "期待", "期待結果", "動作", "挙動", "メッセージ"),
    "req_title": ("requirement", "title", "feature", "scenario", "要件", "機能", "シナリオ", "観点", "acceptance criteria"),
}


def _col_letters_to_idx(letters: str) -> int:
    idx = 0
    for ch in letters.upper():
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return idx - 1


def _parse_cell_ref(ref: str) -> Tuple[int, int]:
    """Return 1-based row, 0-based col from e.g. 'C12'."""
    m = CELL_REF_RE.match(ref.strip())
    if not m:
        return 1, 0
    return int(m.group(2)), _col_letters_to_idx(m.group(1))


def _norm_header(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def _match_col_role(header_text: str) -> Optional[str]:
    h = _norm_header(header_text)
    if not h:
        return None
    # Pass 1: exact header match across all roles first (prevents short aliases like `no`/`io` stealing `notes`/`section`)
    for role, aliases in COL_ALIASES.items():
        if h in aliases:
            return role
    # Pass 2: word-boundary match for ASCII aliases (or substring for CJK aliases >= 2 chars)
    for role, aliases in COL_ALIASES.items():
        for alias in aliases:
            if not alias:
                continue
            is_ascii = alias.isascii()
            if is_ascii:
                if len(alias) >= 3 and re.search(r"\b" + re.escape(alias) + r"\b", h):
                    return role
            else:
                if len(alias) >= 2 and alias in h:
                    return role
    return None


def _is_truthy_required(val: str) -> Optional[bool]:
    s = str(val or "").strip().lower()
    if not s or s in ("-", "—", "n/a"):
        return None
    if s in ("true", "yes", "y", "1", "○", "◯", "●", "required", "必須", "○（必須）", "mandatory"):
        return True
    if "必須" in s and "非必須" not in s and "任意" not in s:
        return True
    if s in ("false", "no", "n", "0", "×", "optional", "任意", "非必須"):
        return False
    return None


def _classify_url(url: str) -> str:
    low = url.lower()
    if "atlassian.net/wiki" in low or "confluence" in low:
        return "confluence"
    if "atlassian.net/browse" in low or "/jira/" in low:
        return "jira"
    if "figma.com" in low:
        return "figma"
    if "docs.google.com/spreadsheets" in low:
        return "google_sheets"
    if "drive.google.com" in low or "docs.google.com" in low:
        return "google_drive"
    return "external_link"


def _mcp_hint_for_url(url_type: str, url: str) -> str:
    if url_type == "confluence":
        return f"Fetch via Atlassian MCP (getConfluencePage / searchConfluenceUsingCql) or export Markdown: {url}"
    if url_type == "jira":
        return f"Fetch via Atlassian MCP (getJiraIssue) or export issue JSON: {url}"
    if url_type == "figma":
        return f"Fetch via Figma MCP into figma-items.json (per figma-reading.md): {url}"
    if url_type in ("google_sheets", "google_drive"):
        return f"Export workbook as .xlsx locally and pass via `--doc <file.xlsx>` (per reading-sheets.md): {url}"
    return f"Remote reference discovered (not fetched automatically): {url}"


def adf_to_markdown(node: Any) -> str:
    """Recursively convert Atlassian Document Format (ADF) JSON into clean Markdown with links."""
    if node is None:
        return ""
    if isinstance(node, str):
        return node
    if isinstance(node, list):
        return "\n".join(x for x in (adf_to_markdown(c) for c in node) if x)
    if not isinstance(node, dict):
        return str(node)

    ntype = str(node.get("type", ""))
    content = node.get("content") or []

    if ntype == "text":
        txt = str(node.get("text", ""))
        for mk in node.get("marks") or []:
            if isinstance(mk, dict) and mk.get("type") == "link":
                href = (mk.get("attrs") or {}).get("href", "")
                if href:
                    return f"[{txt}]({href})"
        return txt
    if ntype == "inlineCard":
        url = (node.get("attrs") or {}).get("url", "")
        return url
    if ntype == "hardBreak":
        return "\n"
    if ntype == "heading":
        lvl = int((node.get("attrs") or {}).get("level", 2))
        inner = "".join(adf_to_markdown(c) for c in content).strip()
        return f"\n{'#' * max(1, min(6, lvl))} {inner}\n"
    if ntype == "paragraph":
        return "".join(adf_to_markdown(c) for c in content).strip()
    if ntype in ("bulletList", "orderedList"):
        items = []
        for idx, child in enumerate(content, start=1):
            body = adf_to_markdown(child).strip()
            if body:
                prefix = f"{idx}. " if ntype == "orderedList" else "- "
                items.append(prefix + body.replace("\n", " "))
        return "\n".join(items)
    if ntype == "listItem":
        return "\n".join(x for x in (adf_to_markdown(c) for c in content) if x)
    if ntype == "codeBlock":
        inner = "".join(adf_to_markdown(c) for c in content)
        return f"```\n{inner}\n```"
    if ntype == "table":
        rows_md: List[str] = []
        for r_idx, rnode in enumerate(content):
            cells = [adf_to_markdown(c).replace("\n", " ").strip() for c in (rnode.get("content") or [])]
            if not cells:
                continue
            rows_md.append("| " + " | ".join(cells) + " |")
            if r_idx == 0:
                rows_md.append("|" + "|".join(["---"] * len(cells)) + "|")
        return "\n".join(rows_md)
    return "\n".join(x for x in (adf_to_markdown(c) for c in content) if x)
