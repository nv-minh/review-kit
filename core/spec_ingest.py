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


class SpecAccumulator:
    """Builds a deduplicated, sequentially numbered `review-kit.spec.v1`."""

    def __init__(self, spec_id: str, *, max_total_reqs: int = 120) -> None:
        self.spec_id = spec_id
        self.max_total_reqs = max_total_reqs
        self.jira_keys: List[str] = []
        self.sources: List[Dict[str, Any]] = []
        self.unavailable_sources: List[Dict[str, Any]] = []
        self.requirements: List[Dict[str, Any]] = []
        self.field_mappings: List[Dict[str, Any]] = []
        self.ui_states: List[Dict[str, Any]] = []
        self.business_rules: List[Dict[str, Any]] = []
        self.discovery_lineage: List[Dict[str, Any]] = []
        self.figma_targets: List[Dict[str, Any]] = []
        self.jira_context: Dict[str, Any] = {}
        self.github_issues: List[Dict[str, Any]] = []
        self.google_drive_links: List[Dict[str, Any]] = []
        self.mcp_handoff_queries: List[Dict[str, Any]] = []
        self._req_ids: Set[str] = set()
        self._rule_ids: Set[str] = set()
        self._req_sigs: Set[str] = set()
        self._rule_sigs: Set[str] = set()
        self._source_digests: Set[str] = set()
        self._source_keys: Set[Tuple[str, str]] = set()
        self._unavail_refs: Set[str] = set()
        self._parsed_tokens: Set[str] = set()
        self._doc_req_counts: Dict[str, int] = {}
        self._active_doc_cap: Optional[int] = None
        self._counters = {"REQ": 0, "BIZ": 0, "MAP": 0, "UI": 0, "NFR": 0, "RULE": 0}

    def add_jira_keys(self, *texts: Optional[str]) -> None:
        for k in rk.extract_jira_keys(*texts):
            if k not in self.jira_keys:
                self.jira_keys.append(k)

    def _next_id(self, prefix: str, pool: Optional[Set[str]] = None) -> str:
        target_pool = pool if pool is not None else self._req_ids
        while True:
            self._counters[prefix] = self._counters.get(prefix, 0) + 1
            cand = f"{prefix}-{self._counters[prefix]:02d}"
            if cand not in target_pool:
                target_pool.add(cand)
                return cand

    def mark_content_seen(self, text: str) -> bool:
        """Return True if normalized content was already ingested (prevents PR body double-load)."""
        norm = re.sub(r"\s+", " ", text or "").strip()[:600]
        if not norm:
            return False
        if norm in self._source_digests:
            return True
        self._source_digests.add(norm)
        return False

    def clear_unavailable_ref(self, substr: str) -> None:
        tok = str(substr or "").strip()
        if not tok:
            return
        self._parsed_tokens.add(tok)
        self.unavailable_sources = [
            u for u in self.unavailable_sources if tok not in str(u.get("ref", ""))
        ]
        self._unavail_refs = {k for k in self._unavail_refs if tok not in k}

    def add_source(self, src_type: str, title: str, ref: str, status: str = "parsed", note: str = "") -> None:
        skey = (src_type, ref)
        if skey in self._source_keys:
            return
        self._source_keys.add(skey)
        self.sources.append(
            {
                "type": src_type,
                "title": _unescape_md_text(title),
                "ref": ref,
                "status": status,
                "note": note,
            }
        )

    def add_unavailable(self, src_type: str, ref: str, reason: str, *, force: bool = False) -> None:
        # Never re-add a source token (Confluence page ID, Jira key, exact Figma URL/node) that was already parsed!
        if not force and any(tok in ref for tok in self._parsed_tokens):
            return
        key = f"{src_type}:{ref}"
        if key in self._unavail_refs:
            return
        self._unavail_refs.add(key)
        self.unavailable_sources.append(
            {"type": src_type, "ref": ref, "reason": reason}
        )

    def add_requirement(
        self,
        *,
        title: str,
        statement: str,
        source_ref: str,
        category: str = "functional",
        explicit_id: Optional[str] = None,
        acceptance_criteria: Optional[List[str]] = None,
        priority: str = "MUST",
    ) -> str:
        clean_title = re.sub(r"\s+", " ", _unescape_md_text(title)).strip()[:180]
        clean_stmt = re.sub(r"\s+", " ", _unescape_md_text(statement)).strip()
        if not clean_title or not clean_stmt:
            return ""
        # Enforce global & per-doc caps (always allow explicit AC-/REQ- IDs)
        if not explicit_id:
            if len(self.requirements) >= self.max_total_reqs:
                return ""
            doc_key = source_ref.split("!")[0].split("#")[0]
            if self._active_doc_cap is not None and self._doc_req_counts.get(doc_key, 0) >= self._active_doc_cap:
                return ""
        sig = f"{category}:{clean_title.lower()}:{clean_stmt[:120].lower()}"
        if sig in self._req_sigs:
            return ""
        self._req_sigs.add(sig)

        prefix_map = {
            "business_rule": "BIZ",
            "field_mapping": "MAP",
            "ui_state": "UI",
            "nfr": "NFR",
        }
        prefix = prefix_map.get(category, "REQ")
        if explicit_id and explicit_id not in self._req_ids:
            rid = explicit_id
            self._req_ids.add(rid)
        else:
            rid = self._next_id(prefix)

        doc_key = source_ref.split("!")[0].split("#")[0]
        self._doc_req_counts[doc_key] = self._doc_req_counts.get(doc_key, 0) + 1
        self.requirements.append(
            {
                "id": rid,
                "category": category,
                "title": clean_title,
                "statement": clean_stmt,
                "acceptance_criteria": acceptance_criteria or [],
                "source_ref": source_ref,
                "priority": priority,
            }
        )
        return rid

    def add_field_mapping(
        self,
        *,
        screen_item: str,
        source_ref: str,
        io: str = "",
        required: Optional[bool] = None,
        db_table: str = "",
        db_column: str = "",
        db_path: str = "",
        note: str = "",
    ) -> str:
        clean_item = re.sub(r"\s+", " ", _unescape_md_text(screen_item)).strip()
        if not clean_item:
            return ""
        mid = self._next_id("MAP")
        if not db_path and db_table and db_column:
            db_path = f"{db_table}.{db_column}"
        self.field_mappings.append(
            {
                "id": mid,
                "screen_item": clean_item,
                "io": _unescape_md_text(io).strip(),
                "required": required,
                "db_table": _unescape_md_text(db_table).strip(),
                "db_column": _unescape_md_text(db_column).strip(),
                "db_path": _unescape_md_text(db_path).strip(),
                "note": re.sub(r"\s+", " ", _unescape_md_text(note)).strip(),
                "source_ref": source_ref,
            }
        )
        return mid

    def add_ui_state(
        self,
        *,
        screen: str,
        label: str,
        source_ref: str,
        element_type: str = "",
        state_name: str = "default",
        expected_behavior: str = "",
        figma_node: str = "",
        required: Optional[bool] = None,
    ) -> str:
        uid = self._next_id("UI")
        self.ui_states.append(
            {
                "id": uid,
                "screen": screen,
                "label": label,
                "element_type": element_type,
                "required": required,
                "state_name": state_name,
                "expected_behavior": expected_behavior,
                "figma_node": figma_node,
                "source_ref": source_ref,
            }
        )
        return uid

    def add_business_rule(
        self,
        *,
        rule_name: str,
        condition: str,
        expected_outcome: str,
        source_ref: str,
        inputs: Optional[List[str]] = None,
        boundary_cases: Optional[List[str]] = None,
    ) -> str:
        rname = re.sub(r"\s+", " ", _unescape_md_text(rule_name)).strip()[:160]
        cond = re.sub(r"\s+", " ", _unescape_md_text(condition)).strip()
        exp = re.sub(r"\s+", " ", _unescape_md_text(expected_outcome)).strip()
        if not rname or not exp:
            return ""
        rsig = f"{rname.lower()}:{exp[:120].lower()}"
        if rsig in self._rule_sigs:
            return ""
        self._rule_sigs.add(rsig)
        bid = self._next_id("RULE", pool=self._rule_ids)
        self.business_rules.append(
            {
                "id": bid,
                "rule_name": rname,
                "inputs": inputs or [],
                "condition": cond,
                "expected_outcome": exp,
                "boundary_cases": boundary_cases or [],
                "source_ref": source_ref,
            }
        )
        return bid

    def to_payload(self) -> Dict[str, Any]:
        return {
            "schema": "review-kit.spec.v1",
            "spec_id": self.spec_id,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "jira_keys": self.jira_keys,
            "transports": rk.detect_transports(),
            "sources": self.sources,
            "unavailable_sources": self.unavailable_sources,
            "summary": {
                "sources_parsed": sum(1 for s in self.sources if s["status"] == "parsed"),
                "sources_unavailable": len(self.unavailable_sources),
                "requirements_count": len(self.requirements),
                "field_mappings_count": len(self.field_mappings),
                "ui_states_count": len(self.ui_states),
                "business_rules_count": len(self.business_rules),
            },
            "requirements": self.requirements,
            "field_mappings": self.field_mappings,
            "ui_states": self.ui_states,
            "business_rules": self.business_rules,
            "discovery_lineage": self.discovery_lineage,
            "figma_targets": self.figma_targets,
            "jira_context": self.jira_context,
            "github_issues": self.github_issues,
            "google_drive_links": self.google_drive_links,
            "mcp_handoff_queries": self.mcp_handoff_queries,
        }


# ---------------------------------------------------------------------------
# Tabular extraction shared by .xlsx, .csv, and Markdown tables
# ---------------------------------------------------------------------------

def _ingest_table_rows(
    acc: SpecAccumulator,
    headers: List[str],
    rows: List[Tuple[int, List[str], Optional[str]]],
    *,
    source_prefix: str,
    harvest_jira_keys: bool = True,
) -> int:
    """Ingest a structured table into field_mappings, requirements, and business_rules."""
    role_to_idx: Dict[str, int] = {}
    for idx, h in enumerate(headers):
        role = _match_col_role(h)
        if role and role not in role_to_idx:
            role_to_idx[role] = idx

    is_mapping_table = (
        ("item" in role_to_idx or "display" in role_to_idx)
        and any(k in role_to_idx for k in ("db_table", "db_column", "db_path", "required", "io"))
    )
    is_validation_table = (
        "condition" in role_to_idx and ("error" in role_to_idx or "param" in role_to_idx)
    )
    if not is_mapping_table and not is_validation_table and _is_metadata_table(headers, role_to_idx):
        return 0
    extracted = 0

    for row_num, cells, cell_comment in rows:
        def get_col(role: str) -> str:
            cidx = role_to_idx.get(role)
            if cidx is None or cidx >= len(cells):
                return ""
            return _unescape_md_text(str(cells[cidx] or "")).strip()

        non_empty = [_unescape_md_text(str(c)).strip() for c in cells if str(c or "").strip()]
        if not non_empty:
            continue
        row_text = " | ".join(non_empty)
        if harvest_jira_keys:
            acc.add_jira_keys(row_text)
        source_ref = f"{source_prefix}!R{row_num}"

        note = get_col("note")
        if cell_comment:
            note = f"{note} [comment: {cell_comment}]".strip()
        expected = get_col("expected")

        if is_validation_table:
            rpc_v = get_col("rpc")
            param_v = get_col("param") or non_empty[0]
            cond_v = get_col("condition")
            err_v = get_col("error") or expected or note
            if not cond_v or COUNT_ONLY_RE.match(cond_v):
                continue
            rname = f"{rpc_v + ' · ' if rpc_v else ''}{param_v}: {cond_v}".strip()
            acc.add_business_rule(
                rule_name=rname,
                condition=f"{param_v} -> {cond_v}",
                expected_outcome=err_v or "Validation error",
                inputs=[param_v],
                source_ref=source_ref,
            )
            acc.add_requirement(
                title=f"Validation [{param_v}]: {cond_v}",
                statement=f"{rname} => {err_v}",
                category="business_rule",
                source_ref=source_ref,
            )
            extracted += 1
        elif is_mapping_table:
            item_name = get_col("item") or get_col("display")
            if not item_name or COUNT_ONLY_RE.match(item_name):
                continue
            req_bool = _is_truthy_required(get_col("required"))
            acc.add_field_mapping(
                screen_item=item_name,
                io=get_col("io"),
                required=req_bool,
                db_table=get_col("db_table"),
                db_column=get_col("db_column"),
                db_path=get_col("db_path"),
                note=(note + (" " + expected if expected else "")).strip(),
                source_ref=source_ref,
            )
            extracted += 1
            # Promote domain rules embedded in 備考 / validation cells into business_rules (without duplicating into requirements)
            rule_text = " ".join(x for x in (note, expected) if x).strip()
            if rule_text and _meaningful_len(rule_text) >= 12 and RULE_SIGNAL_RE.search(rule_text):
                acc.add_business_rule(
                    rule_name=f"{item_name} constraint",
                    condition=f"Field `{item_name}` ({get_col('db_path') or get_col('db_column') or 'screen item'})",
                    expected_outcome=rule_text,
                    inputs=[item_name],
                    source_ref=source_ref,
                )
        else:
            req_title = get_col("req_title") or get_col("item") or non_empty[0]
            if COUNT_ONLY_RE.match(req_title) or (len(req_title) <= 2 and not AC_ID_RE.search(row_text)):
                continue
            stmt_parts = [p for p in (req_title, expected, note) if p]
            # If matched columns only yielded the 1st cell, combine remaining cells so 2-col spec tables aren't truncated into 1-word headings!
            if len(stmt_parts) <= 1 and len(non_empty) >= 2:
                stmt_parts = non_empty[:4]
            statement = " — ".join(dict.fromkeys(stmt_parts)) if stmt_parts else row_text
            m_id = AC_ID_RE.search(row_text)
            explicit_id = m_id.group(1) if m_id else None
            # Reject single-word/short table fragments (<18 meaningful chars) unless they carry an explicit AC/REQ ID or rule signal
            if not explicit_id and _meaningful_len(statement) < 18 and not RULE_SIGNAL_RE.search(statement):
                continue
            # Also reject single-cell heading rows (e.g. `**Processing**`) that have no description column
            if not explicit_id and len(non_empty) < 2 and not RULE_SIGNAL_RE.search(statement):
                continue
            cat = "business_rule" if RULE_SIGNAL_RE.search(statement) else "functional"
            rid = acc.add_requirement(
                title=req_title,
                statement=statement,
                category=cat,
                explicit_id=explicit_id,
                source_ref=source_ref,
            )
            if rid:
                extracted += 1
            if expected and _meaningful_len(expected) >= 14 and RULE_SIGNAL_RE.search(expected):
                acc.add_business_rule(
                    rule_name=req_title,
                    condition=note or req_title,
                    expected_outcome=expected,
                    source_ref=source_ref,
                )
    return extracted


# ---------------------------------------------------------------------------
# Zero-dependency OOXML (.xlsx) Parser
# ---------------------------------------------------------------------------

def _read_xlsx_shared_strings(zf: zipfile.ZipFile) -> List[str]:
    if "xl/sharedStrings.xml" not in zf.namelist():
        return []
    root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
    out: List[str] = []
    for si in root.findall(f"{{{XML_MAIN_NS}}}si"):
        parts = [t.text or "" for t in si.iter(f"{{{XML_MAIN_NS}}}t")]
        out.append("".join(parts))
    return out


def _read_xlsx_comments(zf: zipfile.ZipFile, sheet_path: str) -> Dict[Tuple[int, int], str]:
    """Load cell comments linked to a worksheet (e.g. xl/comments1.xml)."""
    base = Path(sheet_path)
    rels_path = f"{base.parent.as_posix()}/_rels/{base.name}.rels"
    if rels_path not in zf.namelist():
        return {}
    rels_root = ET.fromstring(zf.read(rels_path))
    comment_target = ""
    for rel in rels_root.findall(f"{{{XML_PKG_REL_NS}}}Relationship"):
        rtype = rel.attrib.get("Type", "")
        if rtype.endswith("/comments"):
            comment_target = rel.attrib.get("Target", "")
            break
    if not comment_target:
        return {}
    # Normalize relative target like ../comments1.xml -> xl/comments1.xml
    resolved = str((Path(sheet_path).parent / comment_target).as_posix())
    parts: List[str] = []
    for seg in resolved.split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg and seg != ".":
            parts.append(seg)
    norm_target = "/".join(parts)
    if norm_target not in zf.namelist():
        return {}

    croot = ET.fromstring(zf.read(norm_target))
    comments: Dict[Tuple[int, int], str] = {}
    for cnode in croot.iter(f"{{{XML_MAIN_NS}}}comment"):
        ref = cnode.attrib.get("ref", "")
        if not ref:
            continue
        text = "".join(t.text or "" for t in cnode.iter(f"{{{XML_MAIN_NS}}}t")).strip()
        if text:
            comments[_parse_cell_ref(ref)] = text
    return comments


def parse_xlsx_file(acc: SpecAccumulator, path: Path) -> None:
    """Parse all tabs of an OOXML `.xlsx` file with merged-cell expansion."""
    try:
        zf = zipfile.ZipFile(path, "r")
    except Exception as exc:
        acc.add_source("xlsx", path.name, str(path), status="unavailable", note=f"invalid xlsx: {exc}")
        acc.add_unavailable("xlsx", str(path), f"failed to open xlsx: {exc}")
        return

    with zf:
        if "xl/workbook.xml" not in zf.namelist():
            acc.add_source("xlsx", path.name, str(path), status="unavailable", note="missing xl/workbook.xml")
            return
        shared_strings = _read_xlsx_shared_strings(zf)

        # Map rId -> target path
        rel_map: Dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in zf.namelist():
            rroot = ET.fromstring(zf.read("xl/_rels/workbook.xml.rels"))
            for rel in rroot.findall(f"{{{XML_PKG_REL_NS}}}Relationship"):
                rid = rel.attrib.get("Id", "")
                target = rel.attrib.get("Target", "").lstrip("/")
                if target and not target.startswith("xl/"):
                    target = "xl/" + target
                rel_map[rid] = target

        wb_root = ET.fromstring(zf.read("xl/workbook.xml"))
        sheets_meta: List[Tuple[str, str]] = []
        for snode in wb_root.iter(f"{{{XML_MAIN_NS}}}sheet"):
            sname = snode.attrib.get("name", "Sheet")
            rid = snode.attrib.get(f"{{{XML_REL_NS}}}id", "")
            spath = rel_map.get(rid, "")
            if spath and spath in zf.namelist():
                sheets_meta.append((sname, spath))

        total_rows = 0
        for sname, spath in sheets_meta:
            sroot = ET.fromstring(zf.read(spath))
            comments = _read_xlsx_comments(zf, spath)
            grid: Dict[Tuple[int, int], str] = {}
            max_row = 0
            max_col = 0

            for row_el in sroot.iter(f"{{{XML_MAIN_NS}}}row"):
                row_idx_attr = row_el.attrib.get("r")
                fallback_col = 0
                for c_el in row_el.findall(f"{{{XML_MAIN_NS}}}c"):
                    ref = c_el.attrib.get("r")
                    if ref:
                        r_num, c_num = _parse_cell_ref(ref)
                    else:
                        r_num = int(row_idx_attr or (max_row + 1))
                        c_num = fallback_col
                    fallback_col = c_num + 1

                    ctype = c_el.attrib.get("t", "")
                    val = ""
                    if ctype == "s":
                        v_el = c_el.find(f"{{{XML_MAIN_NS}}}v")
                        if v_el is not None and v_el.text and v_el.text.isdigit():
                            sidx = int(v_el.text)
                            if 0 <= sidx < len(shared_strings):
                                val = shared_strings[sidx]
                    elif ctype == "inlineStr":
                        val = "".join(t.text or "" for t in c_el.iter(f"{{{XML_MAIN_NS}}}t"))
                    elif ctype == "b":
                        v_el = c_el.find(f"{{{XML_MAIN_NS}}}v")
                        val = "TRUE" if (v_el is not None and v_el.text == "1") else "FALSE"
                    else:
                        v_el = c_el.find(f"{{{XML_MAIN_NS}}}v")
                        if v_el is not None and v_el.text is not None:
                            val = v_el.text
                    val = val.strip()
                    if val:
                        grid[(r_num, c_num)] = val
                        max_row = max(max_row, r_num)
                        max_col = max(max_col, c_num)

            # Expand merged cells so every row inherits the merged header/category
            for mc in sroot.iter(f"{{{XML_MAIN_NS}}}mergeCell"):
                mref = mc.attrib.get("ref", "")
                if ":" not in mref:
                    continue
                start_ref, end_ref = mref.split(":", 1)
                r1, c1 = _parse_cell_ref(start_ref)
                r2, c2 = _parse_cell_ref(end_ref)
                anchor_val = grid.get((r1, c1), "")
                if not anchor_val:
                    continue
                for rr in range(r1, r2 + 1):
                    for cc in range(c1, c2 + 1):
                        if (rr, cc) not in grid:
                            grid[(rr, cc)] = anchor_val
                            max_row = max(max_row, rr)
                            max_col = max(max_col, cc)

            if max_row == 0:
                continue

            # Detect header row within first 12 non-empty rows
            header_row_num = 0
            best_score = 0
            candidate_rows = sorted({r for r, _ in grid.keys()})
            for r_num in candidate_rows[:12]:
                score = sum(
                    1
                    for c_num in range(max_col + 1)
                    if _match_col_role(grid.get((r_num, c_num), "")) is not None
                )
                if score > best_score:
                    best_score = score
                    header_row_num = r_num

            if best_score >= 2 and header_row_num > 0:
                headers = [grid.get((header_row_num, c), "") for c in range(max_col + 1)]
                data_rows: List[Tuple[int, List[str], Optional[str]]] = []
                for r_num in candidate_rows:
                    if r_num <= header_row_num:
                        continue
                    row_vals = [grid.get((r_num, c), "") for c in range(max_col + 1)]
                    row_comments = [
                        comments[(r_num, c)]
                        for c in range(max_col + 1)
                        if (r_num, c) in comments
                    ]
                    data_rows.append((r_num, row_vals, "; ".join(row_comments) if row_comments else None))
                total_rows += len(data_rows)
                _ingest_table_rows(
                    acc,
                    headers,
                    data_rows,
                    source_prefix=f"xlsx:{path.name}:{sname}",
                )
            else:
                # Freeform sheet (notes/messages/transitions)
                for r_num in candidate_rows:
                    vals = [grid.get((r_num, c), "") for c in range(max_col + 1) if grid.get((r_num, c), "")]
                    if not vals:
                        continue
                    total_rows += 1
                    line = " — ".join(vals)
                    for u in URL_RE.findall(line):
                        ut = _classify_url(u)
                        acc.add_unavailable(ut, u, _mcp_hint_for_url(ut, u))
                    if RULE_SIGNAL_RE.search(line) or AC_ID_RE.search(line):
                        m_id = AC_ID_RE.search(line)
                        acc.add_requirement(
                            title=vals[0][:140],
                            statement=line,
                            category="business_rule" if RULE_SIGNAL_RE.search(line) else "functional",
                            explicit_id=m_id.group(1) if m_id else None,
                            source_ref=f"xlsx:{path.name}:{sname}!R{r_num}",
                        )

        acc.add_source(
            "xlsx",
            path.name,
            str(path),
            status="parsed",
            note=f"{len(sheets_meta)} tab(s), {total_rows} row(s)",
        )


# ---------------------------------------------------------------------------
# CSV, Markdown, and JSON Adapters
# ---------------------------------------------------------------------------

def parse_csv_file(acc: SpecAccumulator, path: Path) -> None:
    raw = path.read_bytes()
    text = None
    for enc in ("utf-8-sig", "cp932", "shift_jis", "latin-1"):
        try:
            text = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    if text is None:
        acc.add_unavailable("csv", str(path), "unable to decode CSV encoding")
        return
    reader = list(csv.reader(io.StringIO(text)))
    if not reader:
        acc.add_source("csv", path.name, str(path), status="parsed", note="empty CSV")
        return
    headers = reader[0]
    data_rows = [(idx + 2, row, None) for idx, row in enumerate(reader[1:])]
    _ingest_table_rows(acc, headers, data_rows, source_prefix=f"csv:{path.name}")
    acc.add_source("csv", path.name, str(path), status="parsed", note=f"{len(data_rows)} row(s)")


def parse_markdown_text(
    acc: SpecAccumulator,
    text: str,
    *,
    src_type: str,
    title: str,
    ref: str,
    source_prefix: str,
    harvest_jira_keys: bool = True,
) -> None:
    if acc.mark_content_seen(text):
        return
    lines = text.splitlines()
    if harvest_jira_keys:
        acc.add_jira_keys(text)

    # Extract external links so Confluence/Figma/Sheets references are tracked
    for u in URL_RE.findall(text):
        u = u.replace("\\_", "_").replace("\\-", "-").replace("\\&", "&")
        ut = _classify_url(u)
        if ut in ("confluence", "jira", "figma", "google_sheets", "google_drive"):
            acc.add_unavailable(ut, u, _mcp_hint_for_url(ut, u))

    cur_heading = ""
    in_code_fence = False
    i = 0
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()

        # Track fenced code blocks (` ``` ` / `~~~`) so SQL/Go/JSON/ASCII blocks are never misparsed as specs
        if stripped.startswith("```") or stripped.startswith("~~~"):
            in_code_fence = not in_code_fence
            i += 1
            continue
        if in_code_fence:
            i += 1
            continue

        # Headings
        hm = re.match(r"^(#{1,6})\s+(.+)$", stripped)
        if hm:
            cur_heading = _unescape_md_text(hm.group(2).strip())
            i += 1
            continue

        skip_section = bool(NON_SPEC_HEADING_RE.search(cur_heading))

        # Markdown pipe tables
        if stripped.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|?$", lines[i + 1].strip()):
            headers = [c.strip() for c in stripped.strip("|").split("|")]
            i += 2
            t_rows: List[Tuple[int, List[str], Optional[str]]] = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                t_rows.append((i + 1, cells, None))
                i += 1
            if not skip_section:
                _ingest_table_rows(
                    acc,
                    headers,
                    t_rows,
                    source_prefix=f"{source_prefix}",
                    harvest_jira_keys=harvest_jira_keys,
                )
            continue

        # Checklist items or bullets with AC/REQ IDs or under AC/Requirements headings
        bm = re.match(r"^(?:[-*+]\s+(?:\[[ xX]\]\s+)?|\d+\.\s+)(.+)$", stripped)
        if bm and not skip_section:
            body = _unescape_md_text(bm.group(1).strip())
            if _meaningful_len(body) < 12 and not AC_ID_RE.search(body):
                i += 1
                continue
            m_id = AC_ID_RE.search(body)
            in_req_section = bool(
                re.search(
                    r"(acceptance|criteria|requirement|spec|logic|behaviour|behavior|validation|business\s+rule|constraint|edge\s+case|要件|仕様|受入|ルール|制約)",
                    cur_heading,
                    re.IGNORECASE,
                )
            )
            has_rule_sig = bool(RULE_SIGNAL_RE.search(body))
            if m_id or in_req_section or has_rule_sig:
                cat = "business_rule" if (has_rule_sig and not m_id) else "functional"
                if re.search(r"(nfr|latency|timeout|idempoten|rate\s+limit|security|authz)", cur_heading + " " + body, re.IGNORECASE):
                    cat = "nfr"
                # Avoid double-booking: pure rule bullets outside AC/REQ sections go to business_rules; AC/REQ sections go to requirements
                if m_id or in_req_section:
                    acc.add_requirement(
                        title=body[:120],
                        statement=(f"[{cur_heading}] {body}" if cur_heading else body),
                        category=cat,
                        explicit_id=m_id.group(1) if m_id else None,
                        source_ref=f"{source_prefix}#L{i + 1}",
                    )
                    if has_rule_sig and not m_id and re.search(r"(<=|>=|!=|\d+\s*[-–~]\s*\d+|ex\d{3}|ex###|include_deleted|PERMISSION_DENIED|INVALID_ARGUMENT|必須|禁止|上限|下限)", body):
                        acc.add_business_rule(
                            rule_name=(cur_heading or body[:80]),
                            condition=cur_heading or "Spec constraint",
                            expected_outcome=body,
                            source_ref=f"{source_prefix}#L{i + 1}",
                        )
                elif has_rule_sig:
                    acc.add_business_rule(
                        rule_name=(cur_heading or body[:80]),
                        condition=cur_heading or "Spec constraint",
                        expected_outcome=body,
                        source_ref=f"{source_prefix}#L{i + 1}",
                    )
        i += 1

    acc.add_source(src_type, title, ref, status="parsed", note=f"{len(lines)} line(s)")
