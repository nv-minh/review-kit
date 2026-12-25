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
import contextlib
import csv
import datetime as dt
import functools
import io
import itertools
import json
import math
import os
import posixpath
import re
import sys
import tempfile
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Container, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple
from urllib.parse import quote

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core import rk_common as rk
from core.diff_slicer import GENERIC_SIGNAL_STOPWORDS
from core.doc_links import (
    DOCUMENT_FILE_RE, Mention, design_key, find_links, find_places, link_titles, mentions_in, read_link, site_host, struck_links, valid_links, with_site,
)
from core.document_text import (
    DAMAGED, NO_WORDS, Unreadable, beside_documents, comments_of, count_pictures, counted, cut_into_parts, decode, doubt_about_letters, has_a_name, is_an_export, is_longer, join_runs,
    links_without_address, numbered_lines, office_xml,
    page_to_markdown, pages_in, read_file, read_run, sheet_line, split_line, split_place, still_valid, struck_out, ticket_to_markdown, tickets_in, what_a_page_lacks, why_unreadable, without_data, without_escapes,
)
from core.number_format import KNOWN_FORMATS, shown_number
from core.secret_patterns import redact
from core.tool_answers import OUTSIDE, RESOLVED, how_much, is_unknown, joined, name_of_the_frame, read_design, shows_layers, unwrapped
from core.twg import NOT_RETURNED, get_page, get_tickets, to_keep


XML_MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
XML_REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
XML_PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
XML_DRAWING_NS = "{http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing}"
XML_WORDS_NS = "{http://schemas.openxmlformats.org/drawingml/2006/main}"

AC_ID_RE = re.compile(r"\b((?:AC|REQ|BIZ|FR|NFR)-[A-Za-z0-9][A-Za-z0-9._-]*)\b", re.ASCII)
# At the start of a line also `AC1`, `AC 1` or `AC1.2`, but not a range such as `AC1-3`.
_AC_ID = r"(?:AC|REQ|BIZ|FR|NFR)(?:-[A-Za-z0-9][A-Za-z0-9._-]*|[ #_]?\d{1,3}[a-z]?(?:\.\d{1,3}){0,3}(?![A-Za-z0-9]|[-\u2013]\d|\s?[-\u2013]\s?(?:AC|REQ|BIZ|FR|NFR)))"
FIRST_AC_ID_RE = re.compile(rf"^[*_\s]*({_AC_ID})")
CELL_REF_RE = re.compile(r"^([A-Za-z]+)(\d+)$")
COUNT_ONLY_RE = re.compile(r"^\d+(?:\s*[×xX*]\s*\d+)?$")
NON_SPEC_HEADING_RE = re.compile(
    r"(?<![A-Za-z])(?:how\s+has\s+this\s+been\s+tested|test\s+results?|test\s+configuration|type\s+of\s+change|checklist|screenshots?|local\s+test|deploy(?:ment|ments|ing|ed)?|changelog|revision\s+history|change\s+history|table\s+of\s+contents|related\s+(?:pages|docs|links)|references|(?:out\s+of|not\s+in)\s+scope|non[- ]?goals?)(?![A-Za-z])"
    r"|更新履歴|変更履歴|関連リンク|目次|対象外|範囲外"
    r"|ngoài phạm vi|không (?:thuộc|nằm trong) phạm vi|kết quả (?:kiểm thử|test)|cách (?:kiểm thử|test)|ảnh chụp|lịch sử thay đổi|mục lục|tài liệu (?:liên quan|tham khảo)",
    re.IGNORECASE,
)
SPEC_HEADING_RE = re.compile(
    r"\b(?:acceptance|criteri(?:a|on)|requirements?|specs?|specifications?|logic|behaviou?rs?|validations?|business\s+rules?|constraints?|edge\s+cases?)\b"
    r"|要件|仕様|受入|ルール|制約"
    r"|yêu cầu|tiêu chí|điều kiện|quy tắc|nghiệp vụ|ràng buộc|đặc tả",
    re.IGNORECASE,
)
# Sub-headings of a spec section that do not state requirements themselves.
ASIDE_HEADING_RE = re.compile(
    r"\b(?:background|context|motivation|notes?|open\s+questions?|examples?|links?|resources|appendix|glossary|faq|history)\b|背景|補足|参考|備考"
    r"|bối cảnh|ghi chú|lưu ý|ví dụ|câu hỏi|phụ lục|thuật ngữ",
    re.IGNORECASE,
)
BOLD_LEVEL, LEAD_IN_LEVEL = 7, 8  # a bold line and `Some words:` rank below the six levels of real headings
LIST_ITEM_RE = re.compile(r"^(?:[-*+]\s+(?:\[[ xX]\]\s+)?|\d+[.)]\s+)")
FENCE_RE = re.compile(r"^(`{3,})[^`]*$|^(~{3,})")
PLAIN_AC_LINE_RE = re.compile(rf"^[*_]{{0,2}}{_AC_ID}(?:[*_]{{0,2}}\s*[:.)\-\u2013]|[*_]{{2}}\s)\s*\S")
# A line that starts something new, so it does not continue the list item above it.
NEW_BLOCK_RE = re.compile(rf"{LIST_ITEM_RE.pattern}|{PLAIN_AC_LINE_RE.pattern}|^(?:#{{1,6}}\s|\||>|(?:-{{3,}}|\*{{3,}}|_{{3,}}|={{3,}})$)")
GWT_START_RE = re.compile(r"^(?:[-*+]\s+)?(?:\*\*)?given(?:\*\*)?\s+\S", re.IGNORECASE)
GWT_STEP_RE = re.compile(r"^(?:[-*+]\s+)?(?:\*\*)?(given|when|then|and|but)(?:\*\*)?\s+\S", re.IGNORECASE)
GHERKIN_KEYWORD_RE = re.compile(r"^(feature|rule|background|scenario|scenario (?:outline|template)|example)\s*:\s*(.*)$", re.IGNORECASE)
PR_BODY_MAX_REQS = 20
# A word of a text or a part of a name: `LoadPreview` and `preview_rows` have the word "preview" in common.
WORD_RE = re.compile(r"[A-Z\u00c0-\u00de]?[a-z\u00df-\u024f\u1e00-\u1eff]+|[A-Z]+(?![a-z])|\d+|[\u3005\u4e00-\u9fff]{2,}|[\u30a1-\u30fc]{2,}")
# A number with a unit is a limit that the code has to keep: "2 GB", "25-second", "10 million rows", "10万件". A number in a name is none
# (`S3 files`, `PAY-7 files`), nor one in a date (12月23日, 23 tháng 12) or in an order (第1回, 2行目).
_WORD_END = r"(?![a-z\u00df-\u024f\u1e00-\u1eff])"
QUANTITY_RE = re.compile(
    r"(?<![A-Za-z\d.,_$€£¥年月時第])(?<![A-Za-z]-)(?P<number>\d+(?:[.,]\d+)*(?:[KM](?=[\s-]))?)"
    rf"(?P<scale>[\s-]?(?:thousand|million|billion|nghìn|ngàn|triệu|tỷ){_WORD_END}|[千万億]+)?"
    rf"(?:[\s-]?(?:(?P<length>(?:characters?|digits?|ký tự){_WORD_END}|文字|桁)"
    rf"|(?P<price>(?:USD|EUR|JPY|VND|yen|dollars?|đồng){_WORD_END}|円|%)"
    rf"|(?P<size>(?:[KMGT]i?B|(?:kilo|mega|giga|tera)?bytes?){_WORD_END}|(?:キロ|メガ|ギガ|テラ)?バイト)"
    rf"|(?P<time>(?:m?s|secs?|(?:milli)?seconds?|mins?|minutes?|giây|phút){_WORD_END}|(?:ミリ)?秒|分(?!の))"
    r"|(?P<count>(?:h|hours?|days?|weeks?|months?|years?|rows?|records?|lines?|items?|files?|requests?|users?|times"
    rf"|giờ|ngày|tuần|(?:tháng|năm)(?!\s?\d)|dòng|bản ghi|lần|người dùng){_WORD_END}"
    r"|(?:時間|日間?(?!まで)|週間|[かカヶ]月|年間|件|行|回|人(?![日月時])|名)(?!目))))?",
    re.IGNORECASE,
)
# "ETA: 10h" or "Preview: 6h (with tests)". Behind some labels, it is how long people work on the ticket.
LABELED_TIME_RE = re.compile(
    r"(?P<label>[^:：]{1,80})[:：]\s*(?:~\s*)?(?P<number>\d+(?:[.,]\d+)?)\s*(?P<unit>h|hours?|d|days?|w|weeks?|m|mins?|minutes?|時間|日|人日|giờ|ngày|phút)\s*(?:[(（,、-].*)?",
    re.IGNORECASE,
)
EFFORT_LABEL_RE = re.compile(r"(?<![A-Za-z])(?:ETA|est|estimate[sd]?(?: (?:time|effort))?|efforts?|工数|見積(?:も?り)?|ước (?:tính|lượng)|công sức)\W*$", re.IGNORECASE)
SMALL_NUMBER_RE = re.compile(r"\d{1,3}(?:[.,]\d{1,2})?|(?:19|20)\d\d")  # or a year
KINDS_OF_LIMITS = ("size", "time", "count", "other")
# The half-width forms of full-width letters, digits and signs. One character stays one, so that places in a text stay the same.
HALF_WIDTH = {0x3000: 0x20, **{0xFF01 + n: 0x21 + n for n in range(94)}}
QUANTITY_VALUE = 1.0  # a requirement with a size, a number or a time comes before another one that is as far from the change
MAX_LIMITS_IN_PROSE = 120  # `rk pack` shows a few of them
MORE_SENTENCES = 2  # so many sentences about a name, besides the one that is closest to the change
SUBJECT_VALUE = 3.0  # as much as three words of its code: a word of the title, of a file name or of a function that the change is in
OWN_VALUE = 2.0  # so much closer is a document of the pull request itself than the same words in a page that a search found
NAME_VALUE = 1.0  # what each name of the new code adds to the closeness of a text
CODE_NAMES_OF_A_DESIGN = 3  # a page with so many names of the new code is about it
MOST_CODE_NAMES = 8  # so many names of the new code are listed for a document, the rarest first
MOST_OF_A_TICKET = 80  # so many of its requirements are kept, whatever the limit for the other documents is
MOST_DOCUMENT_CHARS = 400_000  # of the text of one document; the rest is only counted
COMMON_COLUMNS = frozenset("userid createdat updatedat deletedat createdby updatedby".split())  # but every table has these
# Words of a title or a path that say nothing about what a change is about.
EMPTY_WORDS = GENERIC_SIGNAL_STOPWORDS | frozenset(
    (
        "about after again all also before between both during each every first into last more most new next now old one only other out over own per same some than "
        "then their them they two under until via "
        "allow change changes chore docs enable feat find fix implement improve make move refactor rename show support "
        "api cmd controller core handler internal lib module pkg repository service services testing unit web "
        "一覧 作成 修正 処理 削除 変更 実装 対応 更新 機能 表示 追加 エラー ファイル データ"
    ).split()
)
# The words of a programming language around the name of a function.
KEYWORD_RE = re.compile(
    r"\b(?:abstract|async|await|class|const|def|enum|export|extends|final|fn|func|function|impl|implements|import|interface|internal|let|override|package|private|promise|protected"
    r"|pub|readonly|return|self|static|string|struct|throws?|var|void)\b", re.IGNORECASE
)
# Names of data in a text or in code. `\w` would also match the words around them in "プレビューはpreview.csvを読む".
DATA_FILE_TYPES = frozenset("csv tsv json jsonl ndjson parquet avro orc xls xlsx zip gz txt xml".split())
# What code says that works with data files, also when it names none. Most code has `json`, `xml`, `txt` and `zip` for something else.
FILE_WORDS = DATA_FILE_TYPES - frozenset("json xml txt zip gz".split()) | frozenset("file files ファイル bucket blob gcs upload download".split())
DATA_FILE_RE = re.compile(
    rf"(?<![A-Za-z0-9_.-])[A-Za-z0-9_.-]{{0,100}}[A-Za-z0-9_-]\.(?:{'|'.join(sorted(DATA_FILE_TYPES))})(?![A-Za-z0-9(])", re.IGNORECASE
)
# `"%s_error.csv"` or `name + "_error.csv"`: the end of many names.
FILE_ENDING_RE = re.compile(rf"""(?:(?<=%[a-z])|(?<=[}}"'`]))[_-][A-Za-z0-9_.-]{{0,100}}\.(?:{'|'.join(sorted(DATA_FILE_TYPES))})(?![A-Za-z0-9(])""", re.IGNORECASE)
PATH_RE = re.compile(r"(?<![^\s`|])[^\s`|/]*/[^\s`|]*[._{}:]\w[^\s`|]*")  # `s3://exports/{order_id}/preview.csv`, but not "and/or"
_NAME, _SNAKE_NAME = r"[A-Za-z_][A-Za-z0-9_.$]{0,100}", r"[A-Za-z][A-Za-z0-9]{0,50}(?:_[A-Za-z0-9]{1,50}){1,20}"
# `order_id`, `loadOrder` or `FindOpenOrder`. A name of two words may be a product, such as GitHub or BigQuery, so the new code has to define it.
CODE_NAME_RE = re.compile(rf"(?<![A-Za-z0-9])(?:{_SNAKE_NAME}|(?:[a-z][a-z0-9]{{1,50}}|[A-Z][A-Za-z0-9]{{0,50}}?[a-z0-9])[A-Z][A-Za-z0-9]{{0,100}})")
TWO_WORDS_RE = re.compile(r"(?:[A-Z][a-z0-9]+|[A-Z]+)(?:[A-Z][a-z0-9]+|[A-Z]+)")
DEFINED_NAME_RE = re.compile(r"\b(?:type|class|interface|struct|enum|message|service|rpc|trait|record|def|fn|func|function|const|var|val|let)\s+(?:\([^()\n]{0,100}\)\s*)?([A-Z][A-Za-z0-9]{1,100})")
# "the table below" names nothing, so a table needs backticks or an underscore; what stands right before テーブル is always a name.
TABLE_RE = re.compile(
    rf"(?:\b[Tt]ables?|テーブル|\b[Bb]ảng)\s?[:：]?\s?(?:`({_NAME})`|({_SNAKE_NAME})(?![A-Za-z0-9_]))"
    rf"|(?:`({_NAME})`|(?<![A-Za-z0-9_])({_SNAKE_NAME}))\s?(?:の\s?)?(?:[Tt]ables?\b|テーブル)"
    rf"|(?<![A-Za-z0-9_.])({_NAME})\s?テーブル"
)
SQL_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER)\s")
SQL_TABLE_RE = re.compile(
    rf"\b(?:FROM|JOIN|INTO|TABLE(?:\s+IF(?:\s+NOT)?\s+EXISTS)?)\s+[`\"\[]?({_NAME})|\bUPDATE\s+[`\"\[]?({_NAME})[`\"\]]?\s+SET\b"
)
IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
SENTENCE_END_RE = re.compile(r"(?<!\be\.g)(?<!\bi\.e)[.!?][)\"'`]*\s+(?=[^\Wa-z0-9_]|`)|[。！？]")
METADATA_TABLE_HEADERS = {
    "version", "date", "author", "owner", "status", "link", "links", "url",
    "figma", "jira", "ticket", "pr", "repo", "repository", "reviewer",
    "updated", "created", "revision", "section", "page", "doc", "document",
    "更新日", "作成日", "作成者", "担当者", "版", "ステータス", "リンク", "参照",
}
MD_STRIP_DECOR_RE = re.compile(r"[*`_~]+")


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
    r"|<=|>=|!=|必須|不可|禁止|上限|下限|最大|最小|以上|以下|未満|以外|のみ|同一案件|削除済|非活性|無効|エラー|ex\d{3}|ex###|include_deleted"
    r"|\b(?:(?<!bên )phải|bắt buộc|không được|tối đa|tối thiểu|ít nhất|nhiều nhất)\b)",
    re.IGNORECASE,
)

PRECISE_RULE_RE = re.compile(
    r"(<=|>=|!=|\d+\s*[-–~]\s*\d+|ex\d{3}|ex###|include_deleted|PERMISSION_DENIED|INVALID_ARGUMENT|必須|禁止|上限|下限)"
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
    return re.sub(r"\s+", " ", str(text or "").strip(" \t\n*").lower())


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


HOW_TO_READ = {
    "confluence": "read it with the Atlassian MCP or export it as Markdown, and pass that with `--doc`",
    "jira": "read it with the Atlassian MCP or export it as JSON, and pass that with `--doc`",
    "github_issue": "name it in the description of the pull request, or save it and pass that with `--doc`",
    "github_pr": "it is not part of this review; when both belong together, review them together with `--prs`",
    "figma": "read it with the Figma MCP into a figma-items.json",
    "google_sheets": "export it as .xlsx, and pass that with `--doc`",
    "google_drive": "export it as .docx or .xlsx, and pass that with `--doc`",
    "file": "a document links it, and nobody gave it for this review; pass it with `--doc` too",
    "web": "nothing here opens web pages; if it is about the change, save it as a file, and pass that with `--doc`",
}
NOT_FETCHED = "nothing here can open it; save it as a file, and pass that with `--doc`"


def _words(text: str) -> Set[str]:
    return {w.lower() for w in WORD_RE.findall(unicodedata.normalize("NFKC", text)) if len(w) > 2 or ord(w[0]) > 0x3000}


def _flat(name: str) -> str:
    """What the names `order_id` and `OrderID` have in common."""
    return re.sub(r"[_-]", "", name.lower())


def _table_stem(name: str) -> str:
    """What the names `shop.order_items` and `OrderItem` have in common."""
    flat = _flat(name.rpartition(".")[2])
    return re.sub(r"(?:ies|es|s)$", "", flat) if len(flat) > 5 else flat


def _data_names(text: str) -> Iterator[Tuple[str, str, int]]:
    """The data files and the database tables that a text names: the kind, the name and its place. Linked documents are not data."""
    linked = {name.lower() for url in find_links(text) for name in DATA_FILE_RE.findall(url)}
    for m in DATA_FILE_RE.finditer(text):
        name = m.group().lstrip("._-")
        if name.lower() not in linked:
            yield "file", name, m.start()
    for m in [*TABLE_RE.finditer(text), *(SQL_TABLE_RE.finditer(text) if SQL_RE.search(text) else ())]:
        yield "table", next(filter(None, m.groups())), m.start()


def _quantities(text: str) -> Iterator[Tuple[int, str]]:
    """Where a text says how much or how long something is, and what: `length` of a text, or one of `KINDS_OF_LIMITS`.

    `time` is a short one and `count` a large number. A long time, a price and a small number are `other`. "0 rows" says that there are none.
    """
    for m in QUANTITY_RE.finditer(text.translate(HALF_WIDTH)):
        if not m["number"].strip("0.,"):
            continue
        kind = next((name for name in ("length", "price", "size", "time") if m[name]), "count" if m["scale"] or m["count"] else "")
        if kind == "price" or kind == "count" and not m["scale"] and SMALL_NUMBER_RE.fullmatch(m["number"]):
            kind = "other"
        if kind:
            yield m.start(), kind


def _is_effort(text: str) -> bool:
    """Whether a text only says how long people work on a ticket."""
    time = LABELED_TIME_RE.fullmatch(text.strip(" .。"))
    return bool(time and EFFORT_LABEL_RE.search(time["label"]))


def _sentence_at(text: str, at: int) -> str:
    """The sentence around a place in a text, or the part that is nearest when it is very long."""
    before, after = text[max(0, at - 160):at], text[at:at + 160]
    starts = [m.end() for m in SENTENCE_END_RE.finditer(before)]
    end = SENTENCE_END_RE.search(after)
    left = before[starts[-1]:] if starts else ("…" if at > 160 else "") + before
    right = after[:end.end()] if end else after + ("…" if at + 160 < len(text) else "")
    return left.lstrip() + right.rstrip()


class Change:
    """What the pull requests change, as far as a text can be compared with it."""

    def __init__(self, slice_data: Optional[Dict[str, Any]] = None) -> None:
        about = [rk.JIRA_KEY_RE.sub(" ", str(pr.get("title") or "")) for pr in (slice_data or {}).get("prs") or []]
        new_code: List[str] = []
        old_code: List[str] = []
        new_lines: List[str] = []
        for changed in (slice_data or {}).get("logic_files") or []:
            hunks = rk.get_file_hunks(changed)
            path, functions = str(changed.get("filename") or ""), [str(hunk.get("context") or "") for hunk in hunks]
            about += [path, *(KEYWORD_RE.sub(" ", function) for function in functions)]
            new_code += [path, *functions]
            for raw in (line for hunk in hunks for line in hunk.get("raw_lines", [])[1:]):
                (old_code if raw[:1] == "-" else new_code).append(raw[1:])
                if raw[:1] == "+":
                    new_lines.append(raw[1:])
        text = "\n".join(new_code)
        said = "\n".join([*about, *new_lines])
        self.works_with_files = bool(FILE_WORDS & _words(said) or DATA_FILE_RE.search(said))
        # The name of the product is in every path and on every page, so it does not say what this change is about.
        product = _words(" ".join(f"{pr.get('owner')} {pr.get('repo')}" for pr in (slice_data or {}).get("prs") or []))
        self.subject = {word for word in _words("\n".join(about)) - EMPTY_WORDS - product if not word.isdigit()}
        self.words = self.subject | _words("\n".join([text, *old_code]))
        # `full_preview.csv` in the code is also `preview.csv`, but `mypreview.csv` is another file.
        self._files = {name[m.start():].lower() for name in DATA_FILE_RE.findall(text) for m in re.finditer(r"[A-Za-z0-9]+", name)}
        self._file_endings = tuple({ending.lower() for ending in FILE_ENDING_RE.findall(text)})
        self._identifiers = " ".join({_flat(name) for name in IDENTIFIER_RE.findall(text)})
        defined = set(DEFINED_NAME_RE.findall(text))
        self._code_names = {_flat(name) for name in CODE_NAME_RE.findall(text) if name in defined or not TWO_WORDS_RE.fullmatch(name)} - COMMON_COLUMNS

    def __bool__(self) -> bool:
        return bool(self._identifiers)

    def has(self, kind: str, name: str) -> bool:
        """Whether the new code names this data file or table."""
        if kind == "file":
            return name.lower() in self._files or name.lower().endswith(self._file_endings)
        return _table_stem(name) in self._identifiers

    def code_names_in(self, text: str) -> Set[str]:
        """The names of columns, functions and the like that a text and the new code share."""
        return set(map(_flat, self.names_in(text)))

    def closeness(self, text: str) -> int:
        """How much a title, or the line around a link, has to do with the change. A name of the new code counts like three words of its title, its files and its functions."""
        return 3 * len(self.code_names_in(text)) + len(_words(text) & self.subject)

    def names_in(self, text: str) -> "Counter[str]":
        """How often a text has each of these names, as the text writes them."""
        return Counter(name for name in CODE_NAME_RE.findall(text) if _flat(name) in self._code_names)


def files_for_the_change(change: Change, names_not_in_diff: Sequence[Dict[str, Any]], aside: Container[str] = ()) -> List[Dict[str, Any]]:
    """The data files that seem to be for this change by their own name: `preview.csv`, when the title or a function says "preview".

    One of `aside` is for something else when its name also has a word that is not about the change.
    """
    subject = change.subject - rk.GENERAL_WORDS - DATA_FILE_TYPES

    def is_for_it(name: str) -> bool:
        words = _words(name) - rk.GENERAL_WORDS - DATA_FILE_TYPES
        return bool(words & subject) and (words <= subject or name.lower() not in aside)

    return [n for n in names_not_in_diff if n.get("kind") == "file" and is_for_it(str(n.get("name") or ""))]


def _in_turns(groups: Sequence[Tuple[float, Sequence[Dict[str, Any]]]]) -> List[Dict[str, Any]]:
    """Merge weighted lists. Every beginning of the result has from each list a part that fits its weight, until the list ends."""
    places = [((n + 1) / weight, g, row) for g, (weight, rows) in enumerate(groups) for n, row in enumerate(rows)]
    return [row for _, _, row in sorted(places, key=lambda place: place[:2])]


class _Passage(NamedTuple):
    """A heading, paragraph, list item, table row or code block of a document."""

    text: str
    source_ref: str
    heading: str  # the one above it
    document: str
    is_own: bool  # of a document of the pull request itself
    is_code: bool = False  # or a diagram, an example or a tree of folders

    def sentence_at(self, at: int) -> str:
        return (f"[{self.heading}] " if self.heading else "") + _sentence_at(self.text, at)

    def row(self, sentence: str) -> Dict[str, Any]:
        return {"text": sentence, "source_ref": self.source_ref, **({} if self.is_own else {"from": "background"})}


class _Comparison:
    """What the documents say that a change has to agree with: names of data that it does not have, and limits.

    Whole documents are read, also what states no requirement, such as prose. A document around the pull request, such as an epic or a
    page that a search found, may be about something else. It counts when it has some names of the new code, and else only
    its sentences with a word of the title, of a file or of a function that the change is in.
    """

    def __init__(self, passages: Sequence[_Passage], change: Change) -> None:
        self._passages, self._change = passages, change
        count = Counter(word for p in passages for word in self._telling_words(f"{p.heading} {p.text}") & change.words)
        # A rare word says much more than one that is everywhere.
        self._weight = {w: math.log(1 + len(passages) / n) * (SUBJECT_VALUE if w in change.subject else 1) for w, n in count.items()}
        code_names: Dict[str, Set[str]] = {}
        for p in passages:
            if not p.is_own:
                code_names.setdefault(p.document, set()).update(change.code_names_in(p.text))
        self._designs = {document for document, names in code_names.items() if len(names) >= CODE_NAMES_OF_A_DESIGN}

    @staticmethod
    def _telling_words(text: str) -> Set[str]:
        return _words(text) - rk.GENERAL_WORDS - DATA_FILE_TYPES

    def closeness(self, text: str) -> float:
        """How much of a text is about the change. A long text is not closer because it has more words, but each name of the new code counts."""
        words = self._telling_words(text)
        return math.fsum(self._weight.get(word, 0.0) for word in words) / math.sqrt(len(words) or 1) + NAME_VALUE * len(self._change.code_names_in(text))

    def distance(self, text: str, is_own: bool) -> Tuple[float, bool]:
        """What to sort by, so that the closest text comes first. Of two that are as close, it is the one of the pull request itself."""
        return -self.closeness(text) * (OWN_VALUE if is_own else 1), not is_own

    def is_design(self, document: str) -> bool:
        """Whether a document around the pull request has some names of the new code."""
        return document in self._designs

    def _counts(self, passage: _Passage, sentence: str) -> bool:
        return passage.is_own or self.is_design(passage.document) or not self._change.subject.isdisjoint(self._telling_words(sentence))

    def names_not_in_diff(self) -> List[Dict[str, Any]]:
        """The data files, and then the tables, that the new code does not name. The closest to the change come first.

        Of the sentences about a name, the first one is what a person reads. It is from a document of the pull request, or else from a page about
        its code. A diagram has more names of the code than any sentence, and does not say what a file is for. Neither does a name alone.
        """
        mentions: Dict[Tuple[str, str], List[Tuple[Tuple[bool, bool, bool, float, bool, bool], str, Dict[str, Any]]]] = {}
        for p in self._passages if self._change else ():
            for kind, name, at in _data_names(p.text):
                sentence = p.sentence_at(at)
                if self._change.has(kind, name) or not self._counts(p, sentence):
                    continue
                said = PATH_RE.sub(" ", sentence)  # a path says where a file is, not what it is for
                about_it = DATA_FILE_RE.sub(" ", said)
                is_name_alone = not _words(about_it.replace(f"[{p.heading}]", " ", 1))
                rank = (not p.is_own, not self.is_design(p.document), p.is_code, -self.closeness(about_it), is_name_alone, name not in said)
                mentions.setdefault((kind, name.lower()), []).append((rank, name, p.row(sentence)))
        rows = []
        for (kind, _), found in mentions.items():
            found.sort(key=lambda mention: mention[0])
            (is_background, *_), name, _ = found[0]
            distance = min(rank[3] for rank, _, _ in found if rank[0] == is_background)
            sentences: Dict[str, Dict[str, Any]] = {}
            for _, _, row in found:
                sentences.setdefault(row["text"], row)
            best, *more = sentences.values()
            named = {"name": name, "kind": kind, **best, **({"more": more[:MORE_SENTENCES]} if more else {})}
            rows.append(((kind != "file", (distance - self.closeness(name)) * (1 if is_background else OWN_VALUE), is_background), named))
        return [named for _, named in sorted(rows, key=lambda row: row[0])]

    def _plans(self) -> Set[_Passage]:
        """The lines that add up to the time for the whole work: "Preview: 6h" and "Mail: 4h" next to "ETA: 10h"."""
        plans: Set[_Passage] = set()
        times = [(p, LABELED_TIME_RE.fullmatch(p.text)) for p in self._passages]
        for _, near in itertools.groupby(times, key=lambda time: (time[0].document, time[0].heading, bool(time[1]))):
            lines = [(p, _is_effort(p.text), m["unit"][0].lower(), float(m["number"].replace(",", "."))) for p, m in near if m]
            total = [number for _, is_total, _, number in lines if is_total]
            parts = [number for _, is_total, _, number in lines if not is_total]
            if len(total) == 1 and len({unit for _, _, unit, _ in lines}) == 1 and math.isclose(sum(parts), total[0]):
                plans.update(p for p, *_ in lines)
        return plans

    def limits(self) -> List[Dict[str, Any]]:
        """The sentences with a size, a time or a number, of each kind the closest to the change first.

        The kinds take turns: a lens needs to know how large an input can be and also how long the work may take.
        Last are the times that people seem to work on the ticket.
        """
        plans = self._plans()
        found: Dict[str, Tuple[bool, str, _Passage]] = {}
        for p in self._passages:
            for at, kind in _quantities(p.text):
                sentence = p.sentence_at(at)
                # A table can state the length of every field, and that is not how much work there is.
                if kind == "length" or not self._counts(p, sentence):
                    continue
                is_work = p in plans or _is_effort(_sentence_at(p.text, at))
                _, other, first = found.get(sentence, (is_work, kind, p))
                found[sentence] = (is_work, min(kind, other, key=KINDS_OF_LIMITS.index), p if p.is_own and not first.is_own else first)
        ranked = sorted(found.items(), key=lambda row: self.distance(row[0], row[1][2].is_own))
        limits = _in_turns([(1, [p.row(sentence) for sentence, (is_work, kind, p) in ranked if kind == wanted and not is_work]) for wanted in KINDS_OF_LIMITS])
        return [*limits, *(p.row(sentence) for sentence, (is_work, _, p) in ranked if is_work)][:MAX_LIMITS_IN_PROSE]


@dataclass
class _Text:
    """What a document says, line by line."""

    src: str = ""  # with the place of a line, this is the `source_ref` of what stands there
    lines: List[Tuple[str, str]] = field(default_factory=list)  # places and words
    headers: Set[str] = field(default_factory=set)  # the places of the headers of its tables, when a reader knows them
    missing: List[str] = field(default_factory=list)  # what the document has and these lines have not

    def add(self, other: "_Text") -> None:
        self.src = self.src or other.src
        self.lines += other.lines
        self.headers |= other.headers
        self.missing += other.missing


@dataclass
class _Document:
    source: Dict[str, Any]  # its entry in `sources`
    limit: Optional[int]  # how many of its requirements may be kept; None for a document of the pull request itself
    requirements: Dict[str, Dict[str, Any]] = field(default_factory=dict)  # all that it states, by id and in reading order, with their places in it
    text: _Text = field(default_factory=_Text)

    @property
    def is_own(self) -> bool:
        return self.limit is None

    @property
    def is_ticket(self) -> bool:
        return rk.is_ticket(self.source)

    @property
    def distance(self) -> int:
        """How far it is from the change: its ticket, its other documents, those around it, and last what the author of the pull request writes."""
        return 3 if self.source["type"] == "pr_body" else 2 if not self.is_own else 0 if self.is_ticket else 1


class SpecAccumulator:
    """Builds a deduplicated, sequentially numbered `review-kit.spec.v1`."""

    def __init__(
        self, spec_id: str, *, max_total_reqs: int = 120, slice_data: Optional[Dict[str, Any]] = None, site: str = "", rules: Optional[Dict[str, Any]] = None
    ) -> None:
        self.spec_id = spec_id
        self.rules = rules or {}
        self.max_total_reqs = max_total_reqs
        self.site = site  # the numbers of pages and tickets are only unique within one Atlassian site
        self._owners = {str(pr.get("owner") or "") for pr in (slice_data or {}).get("prs") or []}
        self._change = Change(slice_data)
        self._passages: List[_Passage] = []
        self.jira_keys: List[str] = []
        self.sources: List[Dict[str, Any]] = []
        self.unread: Dict[str, Dict[str, Any]] = {}  # the documents that were found and not read, by what they are
        self.linked_in: Dict[str, str] = {}  # the first text that names each of them
        self.old_copies: Dict[str, str] = {}  # why only the copy of an earlier run is there, by what the document is
        self.comments_missed: Dict[str, List[str]] = {}  # why nobody read what people wrote on some pages -> the titles of these pages
        self._stated: Dict[str, Dict[str, Any]] = {}  # each requirement by its words, in reading order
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
        self._plain_explicit_ids: Set[str] = set()
        self._rule_ids: Set[str] = set()
        self._rule_sigs: Set[str] = set()
        self._rows: Set[str] = set()  # the field mappings and the states of the interface
        self._texts_read: Dict[str, Tuple[str, str]] = {}  # the text of each document, and its key in `_documents`
        self._documents: Dict[Tuple[str, str], _Document] = {}
        self._here: Dict[str, Dict[str, Any]] = {}  # what the document states that is read now
        self.own_tickets: Sequence[str] = ()  # those that the change is for
        self._url, self._limit = "", None  # type: Tuple[str, Optional[int]]
        self._text = _Text()  # of the document that is read now
        self.folder: Optional[Path] = None  # where that document stands, when it is a file
        self._files: Dict[Path, Tuple[str, ...]] = {}  # the folders and the name of each local file that is known here
        self._explicit_ids: Set[str] = set()
        self._read: Set[str] = set()  # what they are, for the documents that were read
        self._of_other_screens: Set[str] = set()  # and for the pages and designs that are only linked for other screens than that of the change
        self.about: Dict[str, bool] = {}  # the tickets that a file is about, and whether it has the name of the ticket
        self._pr_body_counts: Dict[str, int] = {}
        self.stated = 0  # everything the documents state, also what another document said before
        self._counters = {"REQ": 0, "BIZ": 0, "MAP": 0, "UI": 0, "NFR": 0, "RULE": 0}

    @property
    def requirements(self) -> List[Dict[str, Any]]:
        """All that the documents state. `to_payload` chooses which ones to keep."""
        return list(self._stated.values())

    def add_tickets(self, *keys: str) -> None:
        """Tickets that the change or one of its documents names."""
        self.jira_keys += [key for key in dict.fromkeys(keys) if key and key not in self.jira_keys]

    def set_own_tickets(self, keys: Sequence[str]) -> None:
        """The tickets that the change is for. What may as well be a screen, `SCR-12`, only counts when there is no other."""
        self.own_tickets = [key for key in keys if not rk.may_be_no_ticket(key, self.rules)] or keys

    def add_jira_keys(self, *texts: Optional[str]) -> None:
        self.add_tickets(*rk.extract_jira_keys(*texts, profile=self.rules))

    def _next_id(self, prefix: str, pool: Optional[Set[str]] = None) -> str:
        target_pool = pool if pool is not None else self._req_ids
        while True:
            self._counters[prefix] = self._counters.get(prefix, 0) + 1
            cand = f"{prefix}-{self._counters[prefix]:02d}"
            if cand not in target_pool and rk.plain_req_id(cand) not in self._plain_explicit_ids:
                target_pool.add(cand)
                return cand

    def read_before(self, text: str, src_type: str, ref: str) -> Optional[_Document]:
        """The earlier document with the same text. When there is none, this one is remembered."""
        words = " ".join(text.split())
        if words in self._texts_read:
            return self._documents.get(self._texts_read[words])
        self._texts_read[words] = (src_type, ref)
        return None

    def add_copy(self, of: _Document, src_type: str, title: str, ref: str) -> None:
        """Record another document with the same text. The text counts as that of the one which is closer to the change."""
        copy = self.add_source(src_type, title, ref, note=f"the same text as `{of.source['title']}`")
        if self._limit is not None:
            return
        of.limit = None
        of.source.pop("from", None)
        self._passages = [p._replace(is_own=True) if p.document == of.source.get("url", "") else p for p in self._passages]
        if rk.is_ticket(copy):
            of.source.setdefault("ticket", copy.get("ticket") or title)

    def _name_of(self, src_type: str, ref: str) -> str:
        """What a document is: the same for all its addresses."""
        if src_type == "github-issue":
            return f"github_issue:{ref.lower()}"
        link = read_link(ref, self._owners)
        if link.host.endswith(".atlassian.net") and self.site and link.host != self.site:
            return f"{link.host} {link.key}"
        return link.key or f"{src_type}:{link.host and link.name or ref}"  # only an address can have several forms

    def mark_read(self, name: str) -> None:
        """Take a document off the list of unread ones. `name` is a `Link.key`, such as `confluence:900` or `jira:PAY-7`."""
        self._read.add(name)
        self.unread.pop(name, None)

    def add_unavailable(self, src_type: str, ref: str, reason: str, *, title: str = "", background: Optional[bool] = None, linked_in: str = "") -> None:
        """List a document that was found and not read, once and with the first reason that somebody found by a try.

        `from: background` stands there while only documents around the pull request link it. Unless `background` says so,
        that is decided by the document that is read now.
        """
        name = self._name_of(src_type, ref)
        if name in self._read:
            return
        self.linked_in.setdefault(name, linked_in or self._text.src.rstrip(":#!"))
        row = self.unread.setdefault(name, {"type": src_type, "ref": ref, "reason": reason, "from": "background"})
        if row["reason"] == HOW_TO_READ.get(row["type"], NOT_FETCHED):
            row["reason"] = reason
        if title and not row.get("title"):
            row["title"] = title
        if name in self._of_other_screens:
            row["from"] = "background"
        elif not (self._limit is not None if background is None else background):
            row.pop("from", None)

    def note_links(self, text: str, background: Optional[bool] = None) -> None:
        """List the documents that `text` links to as not read yet. Reading one takes it off the list.

        Other pull requests and the addresses that nobody here knows are only listed for a document of the change itself, and never as a gap.
        A link that is struck out is no gap either.
        """
        links = find_links(text)
        titles, struck = (link_titles(text), struck_links(text)) if links else ({}, set())
        around = self._limit is not None if background is None else background
        for url in links:
            link = read_link(url, self._owners)
            kind = link.kind or ("web" if link.name else "")
            is_aside = kind in ("web", "github_pr")
            if kind and not (is_aside and around):
                self.add_unavailable(kind, url, HOW_TO_READ.get(kind, NOT_FETCHED), title=titles.get(url, ""), background=around or is_aside or url in struck)

    def note_files(self, text: str) -> List[str]:
        """List the files that `text` links by their place, as in `[Limits](../limits.md)`. The result are those that are not there."""
        gone = []
        for place in find_places(text):
            if self.folder and os.path.isfile(self.folder / place):  # `Path.is_file` fails when a name is too long
                self.add_unavailable("file", str((self.folder / place).resolve()), HOW_TO_READ["file"])
            else:
                gone.append(place)
        return gone

    def knows(self, src_type: str, ref: str) -> bool:
        """Whether a document was read, or is listed with the reason why not."""
        name = self._name_of(src_type, ref)
        return name in self._read or name in self.unread

    def note_file_about(self, name: str, text: str, tickets: Iterable[str]) -> bool:
        """Whether a file is about one of these tickets. It is when its path or its first lines name the ticket."""
        named = {key: rk.mentions_key(name, key) for key in tickets if rk.mentions_key(f"{name}\n{text[:FIRST_CHARS]}", key)}
        self.about.update({key: in_name or self.about.get(key, False) for key, in_name in named.items()})
        return bool(named)

    def add_files(self, paths: Iterable[Path]) -> None:
        """Make known which files there are, before the first one is read and gets its name."""
        self._files.update((path.resolve(), Path(os.path.abspath(path)).parts) for path in paths)

    def name_of_file(self, path: Path, name: str) -> str:
        """What to call a file: its name, with as many of its folders in front as it takes to mean no other file, as in `admin/spec.md`."""
        self.add_files([path])
        parts = self._files[path.resolve()]
        others = [folders for file, folders in self._files.items() if file != path.resolve()]
        size = name.count("/") + 1
        while size < len(parts) and any("/".join(other[-size:]).casefold() == "/".join(parts[-size:]).casefold() for other in others):
            size += 1
        return "/".join(parts[-size:])

    def was_read(self, path: Path) -> bool:
        return self._name_of("file", str(path.resolve())) in self._read

    def is_unread(self, path: Path) -> bool:
        return self._name_of("file", str(path.resolve())) in self.unread

    @contextlib.contextmanager
    def reading(self, url: str, limit: Optional[int]) -> Iterator[None]:
        """What is read inside is the document at `url`. It keeps at most `limit` requirements, and more only when they have an ID.

        Without a limit (`None`, as everywhere else) a document counts as the spec of the pull request itself.
        """
        before = self._url, self._limit
        self._url, self._limit = url, limit
        why = self.old_copies.get(self._name_of("", url))
        self.note_missing(f"what changed since an earlier run, because it could not be read again: {why}" if why else "")
        try:
            yield
        finally:
            self._url, self._limit = before

    def add_source(self, src_type: str, title: str, ref: str, status: str = "parsed", note: str = "") -> Dict[str, Any]:
        """Record a document after reading it: what was added since the document before it belongs to this one. The result is its entry in `sources`."""
        key = (src_type, ref)
        if key not in self._documents:
            source = {"type": src_type, "title": title, "ref": ref, "status": status, "note": note}
            if self._url:
                source["url"] = self._url
            if self._limit is not None:
                source["from"] = "background"
            if src_type in ("markdown", "slice_spec") and (ticket := self._ticket_in(title)):
                source["ticket"] = ticket
            self.sources.append(source)
            self._documents[key] = _Document(source, self._limit)
        document = self._documents[key]
        document.requirements.update(self._here)
        self._here = {}
        document.text.add(self._text)
        self._text = _Text()
        if document.text.missing:
            document.source["missing"] = document.text.missing
        return document.source

    def _ticket_in(self, name: str) -> str:
        """The ticket of the change that the text of a file is, as somebody exported it: the name of the file or the first line begins with its key."""
        beginnings = (posixpath.basename(name), *(line for _, line in self._text.lines[:1]))
        return next((key for key in self.own_tickets for text in beginnings if re.match(rf"[\W_]*(?:(?:jira|ticket|issue)[\W_]+)?{re.escape(key)}(?!\d)", text, re.IGNORECASE)), "")

    def add_lines(self, src: str, lines: Iterable[Tuple[str, str]], headers: Iterable[str] = ()) -> None:
        """Keep the text of the document that is read now: the place and the words of each line. `src` and a place are a `source_ref`."""
        text = self._text
        text.src = text.src or src
        text.headers.update(headers)
        room = MOST_DOCUMENT_CHARS - sum(len(line) for _, line in text.lines)
        left_out: Set[str] = set()
        is_page = src.startswith("confluence:") or None  # a page of a wiki links much that is not about the change, even when the ticket names the page
        only_names: Dict[str, None] = {}
        for place, line in lines:
            words = " ".join(line.splitlines())  # a line end in a value, such as a list in a workbook, would move all rows behind it
            self.note_links(words, background=is_page)
            only_names.update(dict.fromkeys([*links_without_address(words), *self.note_files(words)]))
            room -= len(words)
            if room >= 0:
                text.lines.append((place, words))
            else:
                left_out.add(place)
        by_name = f"what it links only by a name: {', '.join(rk.first_of(list(only_names), 10))}" if only_names else ""
        self.note_missing(by_name, counted(len(left_out), "more line"))

    def mentions(self) -> Iterator[Mention]:
        """What the documents say where they link others."""
        for document in self._documents.values():
            yield from mentions_in(document.text.lines)

    def links_of_the_ticket(self) -> List[str]:
        """What a ticket links that somebody saved as a file. What is struck out there does not count."""
        texts = ("\n".join(line for _, line in document.text.lines) for document in self._documents.values() if document.source.get("ticket"))
        return [url for text in texts for url in valid_links(text)]

    def note_missing(self, *what: str) -> None:
        """Say that the document that is read now has something which its text here has not."""
        self._text.missing += [part for part in what if part and part not in self._text.missing]

    def add_table(self, src_type: str, title: str, ref: str, note: str, *, before: int) -> None:
        """Record a file of tables that was read. One in which nobody can read a word was not read."""
        if not self._text.lines:
            raise Unreadable(NO_WORDS + (f" (not read: {', '.join(self._text.missing)})" if self._text.missing else ""))
        self.add_parsed_source(src_type, title, ref, note, before=before)

    @contextlib.contextmanager
    def one_of_many(self, name: str, ref: str) -> Iterator[None]:
        """Whatever is wrong with the document that is read inside, the others are read, and this one is listed with the reason."""
        try:
            yield
        except Exception as exc:
            self.add_broken(Path(name), why_unreadable(exc), ref)

    def add_broken(self, path: Path, why: str, ref: str = "") -> None:
        """The file of the document that is read now cannot be read to its end. What there is of it stays, and the rest is named as missing."""
        ref = ref or self._url or str(path)
        link = read_link(ref, self._owners)
        kind = link.kind if link.host else "file"
        if self._text.lines or self._here:
            self.note_missing(f"the rest of it: {why}")
            self.add_source(kind, path.name, ref)
            self.mark_read(self._name_of(kind, ref))
        else:
            self._text = _Text()
            self.add_unavailable(kind, ref, why)

    def add_gaps(self, rows: Iterable[Dict[str, Any]]) -> None:
        """Take over the unread documents that an investigation or another contract lists. What a contract around the change lists is around it too."""
        for row in rows:
            around = self._limit is not None or row.get("from") == "background"
            if row.get("of_another_screen"):
                self._of_other_screens.add(self._name_of(str(row.get("type")), str(row.get("ref"))))
            self.add_unavailable(str(row.get("type")), str(row.get("ref")), str(row.get("reason")), title=str(row.get("title") or ""), background=around)

    def add_passage(self, text: str, source_ref: str, heading: str = "", is_code: bool = False) -> None:
        """Remember a part of a document for its names and limits, also when it states no requirement."""
        self._passages.append(_Passage(text, source_ref, heading, self._url, self._limit is None, is_code))

    def add_parsed_source(self, src_type: str, title: str, ref: str, note: str, *, before: int) -> None:
        """Record a document that was read. `before` is the value of `stated` from before reading it."""
        empty = self.stated == before
        self.add_source(src_type, title, ref, "parsed_empty" if empty else "parsed", note + (", 0 requirements/rules extracted" if empty else ""))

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
        clean_title = re.sub(r"\s+", " ", title).strip()[:180]
        clean_stmt = re.sub(r"\s+", " ", statement).strip()
        if not clean_title or not clean_stmt:
            return ""
        self.stated += 1
        sig = f"{category}:{clean_title.lower()}:{clean_stmt.lower()}"
        if sig in self._stated:
            known = self._stated[sig]
            self._here.setdefault(known["id"], {**known, "source_ref": source_ref})
            return ""
        if source_ref.startswith("pr:"):  # the author must not be able to flood the spec with self-numbered items
            doc_key = re.sub(r"[#!][LR]\d+$", "", source_ref)
            if self._pr_body_counts.get(doc_key, 0) >= PR_BODY_MAX_REQS:
                return ""
            self._pr_body_counts[doc_key] = self._pr_body_counts.get(doc_key, 0) + 1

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
        if explicit_id:
            self._explicit_ids.add(rid)
            self._plain_explicit_ids.add(rk.plain_req_id(rid))

        self._stated[sig] = self._here[rid] = {
            "id": rid,
            "category": category,
            "title": clean_title,
            "statement": clean_stmt,
            "acceptance_criteria": acceptance_criteria or [],
            "source_ref": source_ref,
            "priority": priority,
        }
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
        clean_item = re.sub(r"\s+", " ", screen_item).strip()
        if not clean_item:
            return ""
        self.stated += 1
        if not db_path and db_table and db_column:
            db_path = f"{db_table}.{db_column}"
        row = {
            "screen_item": clean_item,
            "io": io.strip(),
            "required": required,
            "db_table": db_table.strip(),
            "db_column": db_column.strip(),
            "db_path": db_path.strip(),
            "note": re.sub(r"\s+", " ", note).strip(),
            "source_ref": source_ref,
        }
        if not self._is_new(row):
            return ""
        if re.fullmatch(_NAME, db_table):
            self.add_passage(f"{clean_item}: {db_path} (table `{db_table}`)", source_ref)
        mid = self._next_id("MAP")
        self.field_mappings.append({"id": mid, **row})
        return mid

    def _is_new(self, row: Dict[str, Any]) -> bool:
        """Whether nobody said this before at this place. A document can be there twice: as it is now, and in a contract."""
        size = len(self._rows)
        self._rows.add(repr(row))
        return len(self._rows) > size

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
        design: Optional[str] = None,
        required: Optional[bool] = None,
    ) -> str:
        self.stated += 1
        row = {
            "screen": screen,
            "label": label,
            "element_type": element_type,
            "required": required,
            "state_name": state_name,
            "expected_behavior": expected_behavior,
            "figma_node": figma_node,
            "design": design,
            "source_ref": source_ref,
        }
        if not self._is_new(row):
            return ""
        uid = self._next_id("UI")
        self.ui_states.append({"id": uid, **row})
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
        same_as: str = "",
    ) -> str:
        """`same_as` is the id of the requirement that was made from the same words."""
        rname = re.sub(r"\s+", " ", rule_name).strip()[:160]
        cond = re.sub(r"\s+", " ", condition).strip()
        exp = re.sub(r"\s+", " ", expected_outcome).strip()
        if not rname or not exp:
            return ""
        self.stated += 1
        rsig = f"{rname.lower()}:{exp.lower()}"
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
                **({"same_as": same_as} if same_as else {}),
            }
        )
        return bid

    def _forget_stand_ins(self) -> None:
        """A file with the name of a ticket stands for the ticket only when that is not there itself."""
        there = {doc.text.src for doc in self._documents.values()}
        for source in self.sources:
            if f"jira:{source.get('ticket')}#" in there:
                del source["ticket"]

    def _documents_with(self) -> Dict[str, List[Tuple[int, Dict[str, Any]]]]:
        """Each requirement by its id: the documents that state it, as their places in `sources`, with the row of each. The first one is the closest to the change."""
        documents = list(self._documents.values())
        stated: Dict[str, List[Tuple[int, Dict[str, Any]]]] = defaultdict(list)
        for n in sorted(range(len(documents)), key=lambda n: documents[n].distance):
            for rid, row in documents[n].requirements.items():
                stated[rid].append((n, row))
        return stated

    def _by_importance(self, compared: _Comparison, stated: Dict[str, List[Tuple[int, Dict[str, Any]]]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """The requirements of the ticket, and the others that may be kept, both in the order in which they get the places.

        What has an ID comes first in a document of the pull request, and then what is closest to the change. These documents take turns, and
        share the places evenly with the documents around them: a page that only a search found may be the one that describes the change.
        The description of the pull request comes last.
        """
        def distance(r: Dict[str, Any]) -> float:
            return -compared.closeness(r["statement"]) - (QUANTITY_VALUE if any(_quantities(r["statement"])) else 0)

        of_ticket: List[Tuple[float, List[Dict[str, Any]]]] = []
        own: List[Tuple[float, List[Dict[str, Any]]]] = []
        around: List[Dict[str, Any]] = []
        last: List[Dict[str, Any]] = []
        for n, doc in enumerate(self._documents.values()):
            rows = [row for rid, row in doc.requirements.items() if stated[rid][0][0] == n]
            if not doc.is_own:
                around += sorted(rows, key=distance)[: doc.limit]
                continue
            best = sorted(rows, key=lambda r: (r["id"] not in self._explicit_ids, distance(r)))
            if doc.source["type"] == "pr_body":
                last += best
            else:
                (of_ticket if doc.is_ticket else own).append((1, best))
        return _in_turns(of_ticket), _in_turns([(1, _in_turns(own)), (1, sorted(around, key=distance))]) + last

    def _keep_requirements(self, compared: _Comparison) -> List[Dict[str, Any]]:
        """The requirements that fit into the limits, in reading order.

        `rank` 1 is the one to keep first, `source` is the place of its document in `sources`, and `also_in` are the places in other documents with the same words.
        """
        stated, documents = self._documents_with(), list(self._documents.values())
        of_ticket, others = self._by_importance(compared, stated)
        rank = {r["id"]: n for n, r in enumerate([*of_ticket, *others], 1)}
        own = {rid for rid, ((n, _), *_) in stated.items() if documents[n].distance < 2}
        kept = own & self._explicit_ids | {r["id"] for r in (*of_ticket[:MOST_OF_A_TICKET], *others[: self.max_total_reqs])}
        rows = []
        for r in self.requirements:
            if r["id"] in kept:
                (n, row), *others_with_it = stated[r["id"]]
                places = {row["source_ref"]: n}
                for at, other in others_with_it:
                    if documents[at].source["type"] != "pr_body":
                        places.setdefault(other["source_ref"], at)
                also_in = [{"source": at, "source_ref": place} for place, at in places.items()][1:]
                rows.append({**row, **({"also_in": also_in} if also_in else {}), "rank": rank[r["id"]], "source": n})
        return rows

    def _report_cuts(self, kept: Sequence[Dict[str, Any]]) -> List[str]:
        """Write next to each document how much of it is kept, if that is not all, and return the warnings.

        Only a cut in a document of the pull request itself is a warning: an epic or an old page is not the spec of this change.
        """
        ids = {r["id"] for r in kept}
        warnings: List[str] = []
        for doc in self._documents.values():
            there, stated = sum(rid in ids for rid in doc.requirements), max(len(doc.requirements), doc.source.get("requirements_stated", 0))
            if there < stated:
                doc.source.update(requirements_kept=there, requirements_stated=stated)
                if doc.limit is None and doc.source["type"] != "pr_body":
                    limit = f"a ticket has at most {MOST_OF_A_TICKET}" if doc.is_ticket else f"max_total_spec_requirements={self.max_total_reqs}"
                    warnings.append(f"`{doc.source['title']}`: only {there} of its {stated} requirements are kept ({limit})")
        return warnings

    def _whole_texts(self, compared: _Comparison) -> List[Dict[str, Any]]:
        """The text of each document, without credentials. Where all of it has no room, the `parts` with the lowest `rank` say the most about the change.

        The ticket comes first, and then one part of each other document of the pull request, because nobody can compare the words of another language
        with the names of the code. A part of a document around it that has no word of the change has no rank.
        `names` are the names of the new code that a document has, and how often. A search for them finds the places that are about this code.
        """
        texts: List[Dict[str, Any]] = []
        ranked: List[Tuple[Tuple[bool, bool, bool, float, bool], Dict[str, Any]]] = []
        names = [self._change.names_in("\n".join(line for _, line in doc.text.lines)) for doc in self._documents.values()]
        documents_with = Counter(name for here in names for name in set(map(_flat, here)))
        for n, doc in enumerate(self._documents.values()):
            if not doc.text.lines:
                continue
            words = redact("\n".join(line for _, line in doc.text.lines)).split("\n")
            lines = [(place, line) for (place, _), line in zip(doc.text.lines, words)]
            parts = cut_into_parts(lines, doc.text.headers)
            is_design = doc.source["type"] == "figma"
            closeness = [compared.closeness("\n".join(words[part["first"]: part["first"] + part["count"]])) for part in parts]
            first = closeness.index(max(closeness)) if doc.is_own and not is_design else -1
            for at, (part, near) in enumerate(zip(parts, closeness)):
                is_outside = all(place == OUTSIDE for place, _ in lines[part["first"]: part["first"] + part["count"]])
                if doc.is_own:
                    ranked.append(((not doc.is_ticket, at != first, is_outside, -near * OWN_VALUE, False), part))
                elif near:
                    ranked.append(((True, True, is_outside, -near, True), part))
            mark: Dict[str, Any] = {}
            if not doc.is_own:
                mark = {"from": "background", **({"names_the_code": True} if compared.is_design(str(doc.source.get("url") or "")) else {})}
                doc.source.update(mark)
            rarest = sorted(names[n], key=lambda name: (documents_with[_flat(name)], names[n][name], name))[:MOST_CODE_NAMES]
            mark.update({"names": {name: names[n][name] for name in rarest}} if rarest else {})
            texts.append({"source": n, "title": doc.source["title"], "src": doc.text.src, **mark, "text": [f"{place} {line}" for place, line in lines], "parts": parts})
        for rank, (_, part) in enumerate(sorted(ranked, key=lambda row: row[0]), 1):
            part["rank"] = rank
        return texts

    @staticmethod
    def _with_ranks(rows: List[Dict[str, Any]], said_in: Sequence[str], compared: _Comparison) -> List[Dict[str, Any]]:
        """The same rows. Those that share a word with the change have a `rank`, and 1 is the closest."""
        closeness = [compared.closeness(" ".join(str(row.get(name) or "") for name in said_in)) for row in rows]
        rank = {n: place for place, n in enumerate(sorted((n for n in range(len(rows)) if closeness[n]), key=lambda n: -closeness[n]), 1)}
        return [{**row, **({"rank": rank[n]} if n in rank else {})} for n, row in enumerate(rows)]

    def _how_found(self) -> List[Dict[str, Any]]:
        """How each document was found, with the name, the address and the state that it has in the lists of read and unread ones."""
        rows = []
        for row in self.discovery_lineage:
            name = self._name_of(row["source_type"], row["ref"])
            unread = self.unread.get(name)
            now = {"ref": unread["ref"], "title": unread.get("title") or row["title"]} if unread else {"status": "parsed"} if name in self._read else {}
            rows.append({**row, **now})
        return rows

    def to_payload(self) -> Dict[str, Any]:
        for why, titles in self.comments_missed.items():
            self.add_unavailable("search", f"comments on {', '.join(rk.first_of(titles, 20))}", f"nobody read them: {why}", background=True)
        self._forget_stand_ins()
        compared = _Comparison(self._passages, self._change)
        requirements = self._keep_requirements(compared)
        warnings = self._report_cuts(requirements)
        empty = [f"`{doc.source['title']}`" for doc in self._documents.values() if doc.distance < 2 and doc.source["status"] == "parsed_empty"]
        if empty:  # what is only around the change need not state any
            names = ", ".join(rk.first_of(empty, 5))
            warnings.insert(0, f"no requirement was recognised in {names} (parsed_empty): the lenses read the text, but the RTM has no row for it")
        return {
            "schema": "review-kit.spec.v1",
            "spec_id": self.spec_id,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "jira_keys": self.jira_keys,
            "transports": rk.detect_transports(),
            "sources": self.sources,
            "documents": self._whole_texts(compared),
            "unavailable_sources": list(self.unread.values()),
            "warnings": warnings,
            "summary": {
                "sources_parsed": sum(1 for s in self.sources if s["status"] == "parsed"),
                "sources_parsed_empty": sum(1 for s in self.sources if s["status"] == "parsed_empty"),
                "sources_unavailable": len(self.unread),
                "requirements_count": len(requirements),
                "field_mappings_count": len(self.field_mappings),
                "ui_states_count": len(self.ui_states),
                "business_rules_count": len(self.business_rules),
            },
            "requirements": requirements,
            "field_mappings": self._with_ranks(self.field_mappings, ("screen_item", "db_path", "note"), compared),
            "ui_states": self._with_ranks(self.ui_states, ("screen", "label", "expected_behavior"), compared),
            "business_rules": self._with_ranks(self.business_rules, ("rule_name", "condition", "expected_outcome"), compared),
            "limits_in_prose": compared.limits(),
            "names_not_in_diff": compared.names_not_in_diff(),
            "discovery_lineage": self._how_found(),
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
    row_sign: str = "!R",
    harvest_jira_keys: bool = True,
) -> int:
    """Ingest a structured table into field_mappings, requirements, and business_rules.

    The number of a row stands behind `row_sign` in its `source_ref`. In a page it is the number of the line, `#L`.

    A column without a field of its own ends up in the text as `Header: cell`: it may hold a limit or a default.
    """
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
        def get_col(role: str, cells: List[str] = cells) -> str:
            cidx = role_to_idx.get(role)
            if cidx is None or cidx >= len(cells):
                return ""
            return str(cells[cidx] or "").strip()

        def text_of_columns(
            *,
            skip: Sequence[str] = (),
            skip_idx: int = -1,
            plain: Sequence[str] = ("expected", "note"),
            cells: List[str] = cells,
            cell_comment: Optional[str] = cell_comment,
        ) -> List[str]:
            """The cells in order, without those of the roles `skip`. Cells outside the roles `plain` keep their header."""
            skipped = {skip_idx, *(role_to_idx.get(r) for r in ("no", *skip))}
            out: List[str] = []
            for idx, raw_cell in enumerate(cells):
                header = headers[idx].strip() if idx < len(headers) else ""
                cell = str(raw_cell or "").strip()
                if idx in skipped or not cell or FIRST_AC_ID_RE.fullmatch(cell):
                    continue
                if not header or idx in {role_to_idx.get(r) for r in plain}:
                    out.append(cell)
                elif idx in role_to_idx.values() or _norm_header(header) not in METADATA_TABLE_HEADERS:
                    out.append(f"{header}: {cell}")
            return out + ([f"[comment: {cell_comment}]"] if cell_comment else [])

        non_empty = [str(c).strip() for c in cells if str(c or "").strip()]
        if not non_empty:
            continue
        row_text = " | ".join(non_empty)
        if harvest_jira_keys:
            acc.add_jira_keys(row_text)
        source_ref = f"{source_prefix}{row_sign}{row_num}"
        # The first cell with text that is not just the row number.
        filled = [idx for idx, c in enumerate(cells) if str(c or "").strip()]
        first_idx = next((idx for idx in filled if idx != role_to_idx.get("no")), filled[0])
        first_text = str(cells[first_idx]).strip()

        note = get_col("note")
        if cell_comment:
            note = f"{note} [comment: {cell_comment}]".strip()
        expected = get_col("expected")

        if is_validation_table:
            rpc_v = get_col("rpc")
            param_v = get_col("param") or first_text
            cond_v = get_col("condition")
            err_v = " — ".join(text_of_columns(
                skip=("rpc", "param", "condition"), skip_idx=-1 if get_col("param") else first_idx, plain=("error", "expected", "note")
            ))
            if not cond_v or COUNT_ONLY_RE.match(cond_v):
                continue
            rname = f"{rpc_v + ' · ' if rpc_v else ''}{param_v}: {cond_v}".strip()
            rid = acc.add_requirement(
                title=f"Validation [{param_v}]: {cond_v}",
                statement=f"{rname} => {err_v}",
                category="business_rule",
                source_ref=source_ref,
            )
            acc.add_business_rule(
                rule_name=rname,
                condition=f"{param_v} -> {cond_v}",
                expected_outcome=err_v or "Validation error",
                inputs=[param_v],
                source_ref=source_ref,
                same_as=rid,
            )
            extracted += 1
        elif is_mapping_table:
            name_role = "item" if get_col("item") else "display"
            item_name = get_col(name_role)
            rule_text = " — ".join(text_of_columns(skip=(name_role, "io", "required", "db_table", "db_column", "db_path")))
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
                note=rule_text,
                source_ref=source_ref,
            )
            extracted += 1
            # Promote domain rules embedded in 備考 / validation cells into business_rules (without duplicating into requirements)
            if rule_text and _meaningful_len(rule_text) >= 12 and RULE_SIGNAL_RE.search(rule_text):
                acc.add_business_rule(
                    rule_name=f"{item_name} constraint",
                    condition=f"Field `{item_name}` ({get_col('db_path') or get_col('db_column') or 'screen item'})",
                    expected_outcome=rule_text,
                    inputs=[item_name],
                    source_ref=source_ref,
                )
        else:
            title_idx = next((role_to_idx[r] for r in ("req_title", "item") if get_col(r)), first_idx)
            req_title = str(cells[title_idx]).strip()
            explicit_id = _criterion_id(row_text)
            if COUNT_ONLY_RE.match(req_title) or (len(req_title) <= 2 and not explicit_id):
                continue
            statement = " — ".join(dict.fromkeys([req_title, *text_of_columns(skip_idx=title_idx)]))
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
                    same_as=rid,
                )
    return extracted


# ---------------------------------------------------------------------------
# Zero-dependency OOXML (.xlsx) Parser
# ---------------------------------------------------------------------------

def _find_header_row(rows: Sequence[Sequence[str]]) -> int:
    """Index of the row, among the first 12, that names the most known columns; -1 when none names two.

    Exact names count first and every column counts once: a merged title repeats itself in each column, and a row
    of prose contains words like "error" or "required".
    """
    best, best_rank = -1, (0, 0)
    for idx, row in enumerate(rows[:12]):
        roles = {role for role in map(_match_col_role, row) if role}
        names = {_norm_header(c) for c in row}
        rank = (sum(1 for role in roles if names & set(COL_ALIASES[role])), len(roles))
        if len(roles) >= 2 and rank > best_rank:
            best, best_rank = idx, rank
    return best


def _row_text(cells: Iterable[str]) -> str:
    """The cells of a row of a spreadsheet as one line."""
    return " — ".join(filter(None, (" ".join(cell.split()) for cell in cells)))


def _xlsx_text(node: Optional[ET.Element]) -> str:
    """Text of an `si`, `is` or `text` element: one `t`, or one per formatted run. `rPh` (furigana) is not text."""
    if node is None:
        return ""
    ns = f"{{{XML_MAIN_NS}}}"
    return join_runs([
        *(read_run(t.text or "", None) for t in node.findall(f"{ns}t")),
        *(read_run(t.text or "", run.find(f"{ns}rPr")) for run in node.findall(f"{ns}r") for t in run.findall(f"{ns}t")),
    ])


class _Workbook:
    """The parts of an `.xlsx` file. One that is damaged is named as missing, and the others are read."""

    def __init__(self, file: zipfile.ZipFile, acc: SpecAccumulator) -> None:
        self.file, self.acc, self.names = file, acc, file.namelist()
        self.shapes_without_words = 0

    def part(self, name: str, what: str) -> Optional[ET.Element]:
        """The content of a part. None when there is no such part, or when it is damaged."""
        if name not in self.names:
            return None
        try:
            return office_xml(self.file.read(name))
        except DAMAGED as exc:
            self.acc.note_missing(f"{what}, because it is damaged ({exc})")
            return None


class _Look(NamedTuple):
    """What a cell of a workbook says without words."""

    is_struck: bool = False
    format: str = ""  # of its number, such as `yyyy/mm/dd`


def _xlsx_looks(book: _Workbook) -> List[_Look]:
    """The looks of the cells in a workbook. A cell has only the number of its look."""
    root, ns = book.part("xl/styles.xml", "which cells are struck out, and which numbers are dates"), f"{{{XML_MAIN_NS}}}"
    if root is None:
        return []
    struck = dict(enumerate(read_run("", font).is_struck for font in root.findall(f"{ns}fonts/{ns}font")))
    formats = {str(row.get("numFmtId")): str(row.get("formatCode")) for row in root.iter(f"{ns}numFmt")}
    looks = ((struck.get(int(cell.get("fontId") or 0), False), str(cell.get("numFmtId"))) for cell in root.findall(f"{ns}cellXfs/{ns}xf"))
    return [_Look(is_struck, {**KNOWN_FORMATS, **formats}.get(number, "")) for is_struck, number in looks]


def _xlsx_value(cell: ET.Element, shared: Sequence[str], looks: Sequence[_Look], first_day: dt.datetime) -> str:
    """What people see in a cell."""
    ns, kind, style = f"{{{XML_MAIN_NS}}}", cell.get("t", ""), cell.get("s", "")
    value, formula = cell.findtext(f"{ns}v") or "", cell.findtext(f"{ns}f")
    look = looks[int(style)] if style.isdecimal() and int(style) < len(looks) else _Look()
    if kind == "s":
        text = shared[int(value)] if value.isdecimal() and int(value) < len(shared) else ""
    elif kind == "inlineStr":
        text = _xlsx_text(cell.find(f"{ns}is"))
    elif kind == "b":
        text = "TRUE" if value == "1" else "FALSE"
    elif kind not in ("", "n"):
        text = value
    else:
        text = f"={formula}" if formula and not value else shown_number(value, look.format, first_day)  # a program that writes a formula need not calculate it
    return struck_out(text.strip()) if look.is_struck else text.strip()


class _Sheet(NamedTuple):
    book: _Workbook
    name: str
    path: str


def _xlsx_relations(sheet: _Sheet) -> Iterator[Tuple[str, str, str]]:
    """What a sheet refers to: the number, the kind (`comments`, `drawing`, `hyperlink`) and the target."""
    base = PurePosixPath(sheet.path)
    root = sheet.book.part(f"{base.parent}/_rels/{base.name}.rels", f"what the sheet `{sheet.name}` refers to")
    for relation in root.iter(f"{{{XML_PKG_REL_NS}}}Relationship") if root is not None else ():
        yield relation.attrib.get("Id", ""), relation.attrib.get("Type", "").rpartition("/")[2], relation.attrib.get("Target", "")


def _read_xlsx_parts(sheet: _Sheet, wanted: str) -> Iterator[ET.Element]:
    """The parts of a workbook that belong to a sheet, such as its `comments` or its `drawing`."""
    for _, kind, target in _xlsx_relations(sheet):
        name = posixpath.normpath(target.lstrip("/") if target.startswith("/") else f"{PurePosixPath(sheet.path).parent}/{target}")
        root = sheet.book.part(name, f"the {wanted} of the sheet `{sheet.name}`") if kind == wanted else None
        if root is not None:
            yield root


def _read_xlsx_links(sheet: _Sheet, root: ET.Element) -> Iterator[Tuple[str, str]]:
    """The cells of a sheet that lead somewhere, and their addresses. The cells themselves only show some words."""
    addresses = {key: target for key, kind, target in _xlsx_relations(sheet) if kind == "hyperlink"}
    for link in root.iter(f"{{{XML_MAIN_NS}}}hyperlink"):
        address = addresses.get(link.attrib.get(f"{{{XML_REL_NS}}}id", ""), "")
        if address:
            yield link.attrib.get("ref", ""), address
    for cell in root.iter(f"{{{XML_MAIN_NS}}}c"):
        for address in find_links(cell.findtext(f"{{{XML_MAIN_NS}}}f") or ""):
            yield cell.attrib.get("r", ""), address


def _read_xlsx_comments(sheet: _Sheet) -> Dict[Tuple[int, int], Tuple[str, str]]:
    """The comments of a sheet: by row and column, the name of the cell and the text."""
    comments: Dict[Tuple[int, int], Tuple[str, str]] = {}
    for part in _read_xlsx_parts(sheet, "comments"):
        for comment in part.iter(f"{{{XML_MAIN_NS}}}comment"):
            ref, text = comment.attrib.get("ref", ""), _xlsx_text(comment.find(f"{{{XML_MAIN_NS}}}text")).strip()
            if ref and text:
                comments[_parse_cell_ref(ref)] = (ref, " ".join(text.split()))
    return comments


def _read_xlsx_shapes(sheet: _Sheet) -> Iterator[Tuple[int, str]]:
    """The texts in the shapes of a sheet, such as the boxes of a flow chart: the row where each begins, and its words."""
    for part in _read_xlsx_parts(sheet, "drawing"):
        for anchor in part:
            row = anchor.find(f"{XML_DRAWING_NS}from/{XML_DRAWING_NS}row")
            for shape in anchor.iter():
                if shape.tag in (f"{XML_DRAWING_NS}sp", f"{XML_DRAWING_NS}cxnSp"):
                    words = " ".join("".join(t.text or "" for t in line.iter(f"{XML_WORDS_NS}t")) for line in shape.iter(f"{XML_WORDS_NS}p"))
                    if words.strip():
                        yield int(row.text or 0) + 1 if row is not None else 1, " ".join(words.split())
                    else:
                        sheet.book.shapes_without_words += 1


def _xlsx_lines(sheet: _Sheet, root: ET.Element, grid: Dict[Tuple[int, int], str], comments: Dict[Tuple[int, int], Tuple[str, str]]) -> Iterator[Tuple[str, str]]:
    """Every row of a sheet, and next to it what stands around the cells: texts in shapes, comments, addresses, lists of allowed values."""
    columns = sorted({column for _, column in grid})
    rows: List[Tuple[int, int, str]] = [(row, 0, sheet_line(grid.get((row, column), "") for column in columns)) for row in {row for row, _ in grid}]
    rows += [(row, 1, f"[text box] {words}") for row, words in _read_xlsx_shapes(sheet)]
    rows += [(row, 2, f"[comment on {ref}] {words}") for (row, _), (ref, words) in comments.items()]
    rows += [(_parse_cell_ref(ref.partition(":")[0])[0], 2, f"[link on {ref}] {address}") for ref, address in _read_xlsx_links(sheet, root)]
    for rule in root.iter():
        if not rule.tag.endswith("}dataValidation") or rule.get("type") != "list":
            continue
        about = {part.tag.rpartition("}")[2]: "".join(part.itertext()) for part in rule}  # with the cells as a part, when the values are in another sheet
        values, cells = about.get("formula1", "").strip('"'), rule.get("sqref") or about.get("sqref", "")
        if values and cells:
            rows.append((_parse_cell_ref(re.split(r"[ :]", cells)[0])[0], 3, f"[allowed in {cells}] {values}"))
    for row, _, words in sorted(rows, key=lambda r: r[:2]):
        yield from ((f"{sheet.name}!R{row}", part) for part in split_line(words))


def parse_xlsx_file(acc: SpecAccumulator, path: Path, name: str) -> None:
    """Parse all tabs of an OOXML `.xlsx` file with merged-cell expansion."""
    with zipfile.ZipFile(path) as zf:
        book = _Workbook(zf, acc)
        shared = book.part("xl/sharedStrings.xml", "the texts of many cells")
        shared_strings = [_xlsx_text(si) for si in shared.findall(f"{{{XML_MAIN_NS}}}si")] if shared is not None else []

        # Map rId -> target path
        rel_map: Dict[str, str] = {}
        if "xl/_rels/workbook.xml.rels" in book.names:
            rroot = office_xml(zf.read("xl/_rels/workbook.xml.rels"))
            for rel in rroot.findall(f"{{{XML_PKG_REL_NS}}}Relationship"):
                rid = rel.attrib.get("Id", "")
                target = rel.attrib.get("Target", "").lstrip("/")
                if target and not target.startswith("xl/"):
                    target = "xl/" + target
                rel_map[rid] = target

        wb_root = office_xml(zf.read("xl/workbook.xml"))
        looks = _xlsx_looks(book)
        counts_from_1904 = any(about.get("date1904") in ("1", "true") for about in wb_root.iter(f"{{{XML_MAIN_NS}}}workbookPr"))
        first_day = dt.datetime(1904, 1, 1) if counts_from_1904 else dt.datetime(1899, 12, 30)
        sheets_meta: List[Tuple[str, str]] = []
        for snode in wb_root.iter(f"{{{XML_MAIN_NS}}}sheet"):
            sname = snode.attrib.get("name", "Sheet")
            rid = snode.attrib.get(f"{{{XML_REL_NS}}}id", "")
            spath = rel_map.get(rid, "")
            if spath in book.names:
                sheets_meta.append((sname, spath))
            else:
                acc.note_missing(f"the sheet `{sname}`, because the file has no data of it")

        before = acc.stated
        total_rows = 0
        for sname, spath in sheets_meta:
            sheet, sroot = _Sheet(book, sname, spath), book.part(spath, f"the sheet `{sname}`")
            if sroot is None:
                continue
            comments = _read_xlsx_comments(sheet)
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

                    val = _xlsx_value(c_el, shared_strings, looks, first_day)
                    if val:
                        grid[(r_num, c_num)] = val
                        max_row = max(max_row, r_num)
                        max_col = max(max_col, c_num)

            acc.add_lines(f"xlsx:{name}:", _xlsx_lines(sheet, sroot, grid, comments))
            grid = {cell: valid for cell, text in grid.items() for valid in [still_valid(text).strip()] if valid}
            for r_num, row_cells in itertools.groupby(sorted(grid), key=lambda cell: cell[0]):
                acc.add_passage(_row_text(grid[cell] for cell in row_cells), f"xlsx:{name}:{sname}!R{r_num}", sname)

            # Expand merged cells so every row inherits the merged header/category. A merge may span whole rows
            # or columns (`A1:XFD1`), so it is filled in only as far as the sheet has cells.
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
                for rr in range(r1, min(r2, max_row) + 1):
                    for cc in range(c1, min(c2, max_col) + 1):
                        grid.setdefault((rr, cc), anchor_val)

            if max_row == 0:
                continue

            candidate_rows = sorted({r for r, _ in grid.keys()})
            cells_by_row = [[grid.get((r_num, c), "") for c in range(max_col + 1)] for r_num in candidate_rows]
            header_idx = _find_header_row(cells_by_row)
            if header_idx >= 0:
                headers = cells_by_row[header_idx]
                acc.add_lines("", (), headers=[f"{sname}!R{candidate_rows[header_idx]}"])
                data_rows: List[Tuple[int, List[str], Optional[str]]] = []
                for r_num, row_vals in list(zip(candidate_rows, cells_by_row))[header_idx + 1 :]:
                    row_comments = [comments[(r_num, c)][1] for c in range(max_col + 1) if (r_num, c) in comments]
                    data_rows.append((r_num, row_vals, "; ".join(row_comments) if row_comments else None))
                total_rows += len(data_rows)
                _ingest_table_rows(
                    acc,
                    headers,
                    data_rows,
                    source_prefix=f"xlsx:{name}:{sname}",
                )
            else:
                # Freeform sheet (notes/messages/transitions)
                for r_num, row_vals in zip(candidate_rows, cells_by_row):
                    vals = [v for v in row_vals if v]
                    total_rows += 1
                    line = " — ".join(vals)
                    own_id = _criterion_id(line)
                    if RULE_SIGNAL_RE.search(line) or own_id:
                        acc.add_requirement(
                            title=vals[0][:140],
                            statement=line,
                            category="business_rule" if RULE_SIGNAL_RE.search(line) else "functional",
                            explicit_id=own_id,
                            source_ref=f"xlsx:{name}:{sname}!R{r_num}",
                        )

        for folder, what in (("xl/media/", "picture"), ("xl/charts/chart", "chart"), ("xl/diagrams/data", "diagram")):
            acc.note_missing(counted(sum(part.startswith(folder) for part in book.names), what))
        acc.note_missing(counted(book.shapes_without_words, "shape", " without words, such as arrows and frames"))
        acc.add_table("xlsx", name, str(path), f"{len(sheets_meta)} tab(s), {total_rows} row(s)", before=before)


# ---------------------------------------------------------------------------
# CSV, Markdown, and JSON Adapters
# ---------------------------------------------------------------------------

def parse_csv_file(acc: SpecAccumulator, path: Path, name: str) -> None:
    """Read a table whose cells are divided by commas, tabs or, as a European Excel writes it, by semicolons."""
    text = decode(path.read_bytes())
    before = acc.stated
    first_line = next((line for line in text.splitlines() if line.strip()), "")
    csv.field_size_limit(max(csv.field_size_limit(), len(text)))  # with a quote that never ends, the rest of the file is one cell
    reader = list(csv.reader(io.StringIO(text), delimiter=max(",\t;", key=first_line.count)))
    for number, row in enumerate(reader, 1):
        acc.add_passage(_row_text(row), f"csv:{name}!R{number}")
    header_idx = max(0, _find_header_row(reader))
    lines = ((f"R{number}", part) for number, row in enumerate(reader, 1) for part in split_line(sheet_line(row)))
    acc.add_lines(f"csv:{name}!", lines, headers=[f"R{header_idx + 1}"])
    data_rows: List[Tuple[int, List[str], Optional[str]]] = [(idx + 1, row, None) for idx, row in enumerate(reader) if idx > header_idx]
    if data_rows:
        _ingest_table_rows(acc, reader[header_idx], data_rows, source_prefix=f"csv:{name}")
    acc.add_table("csv", name, str(path), f"{len(data_rows)} row(s)", before=before)


def _criterion_id(text: str) -> str:
    """The ID of the criterion that `text` states: `AC-1` anywhere in it, or `AC1` at its start. Empty when there is none."""
    m = AC_ID_RE.search(text)
    if m:
        return m.group(1)
    m = FIRST_AC_ID_RE.match(text)
    return re.sub(r"[ #_]", "", m.group(1)) if m else ""


def _gherkin_scenarios(block: Sequence[Tuple[int, str]]) -> Dict[int, Tuple[str, str]]:
    """The scenarios in the numbered lines of a Gherkin block: the line where each starts, its name and its steps.

    The steps of `Background:` belong to each scenario. Tables and examples belong to the step above them.
    """
    found: List[Tuple[int, str, str, List[str]]] = []
    background = ""
    part = "feature"  # what the next line belongs to; the description of a feature is not kept
    complete = False
    for i, line in block:
        keyword = GHERKIN_KEYWORD_RE.match(line)
        kind = keyword.group(1).lower() if keyword else ""
        if not line or line.startswith(("#", "@")):
            continue
        if kind in ("feature", "rule", "background"):
            part = kind
            background = "" if kind == "background" else background
        elif keyword or (GWT_START_RE.match(line) and (complete if part == "scenario" else part != "background")):
            part, complete = "scenario", False
            found.append((i, keyword.group(2) if keyword else "", background, [] if keyword else [line]))
        elif part == "background":
            background = f"{background} {line}".strip()[:500]
        elif part == "scenario":
            found[-1][3].append(line)
            complete = complete or _has_outcome([line])
    return {i: (name or steps[0], " ".join([context, *steps]).strip()) for i, name, context, steps in found if _has_outcome(steps)}


def _has_outcome(steps: Sequence[str]) -> bool:
    return any(re.match(r"(?:\*\*)?(?:when|then)\b", s, re.IGNORECASE) for s in steps)


def _spec_lines(text: str) -> Tuple[List[str], Dict[int, Tuple[str, str]]]:
    """The lines of `text` that can state a requirement, where the index is still the line number, and the scenarios in its code blocks.

    Code blocks become empty lines, and a wrapped list item or scenario step becomes one line.
    """
    raw_lines = text.splitlines()
    lines: List[str] = []
    scenarios: Dict[int, Tuple[str, str]] = {}
    fence = ""
    gherkin: Optional[bool] = None  # None until the first line of a code block without a language tells
    block: List[Tuple[int, str]] = []
    for i, line in enumerate(map(str.strip, raw_lines)):
        opening = FENCE_RE.match(line)
        if fence:
            if line.startswith(fence) and not line.strip(fence[0]):
                fence = ""
            elif gherkin is None and line:
                gherkin = bool(GHERKIN_KEYWORD_RE.match(line) or GWT_START_RE.match(line))
            if fence and gherkin:
                block.append((i, line))
            elif not fence:
                scenarios.update(_gherkin_scenarios(block))
            line = ""
        elif opening:
            fence = opening.group(1) or opening.group(2)
            language = line.strip("`~ ").lower()
            gherkin = language in ("gherkin", "cucumber", "feature") if language else None
            block = []
            line = ""
        lines.append(line)
    if fence:
        scenarios.update(_gherkin_scenarios(block))

    item = -1  # the item that the next line may continue
    after_gap = in_scenario = False
    for i, line in enumerate(lines):
        if not line:
            after_gap = True
            continue
        indented = raw_lines[i][:1] in (" ", "\t")
        is_step = bool(GWT_STEP_RE.match(line)) and (in_scenario or bool(GWT_START_RE.match(line)))
        starts_block = bool(NEW_BLOCK_RE.match(line)) or (in_scenario and is_step)
        if item >= 0 and not starts_block and (indented or not (after_gap or _heading_at(lines, i))):
            lines[item] += " " + line
            lines[i] = ""
        else:
            in_scenario = is_step
            item = i if is_step or LIST_ITEM_RE.match(line) or PLAIN_AC_LINE_RE.match(line) else -1
        after_gap = False
    return lines, scenarios


def _blocks(text: str) -> Iterator[Tuple[int, str, str, bool]]:
    """The headings, paragraphs, list items, table rows and code blocks of a text: the first line, the heading above it, the words, and whether it is code."""
    lines = [*map(str.strip, text.splitlines()), ""]
    heading, first, fence = "", 0, ""
    block: List[str] = []
    for i, line in enumerate(lines):
        title, mark = _heading_at(lines, i), FENCE_RE.match(line)
        if block and (not line or title or mark or NEW_BLOCK_RE.match(line)):
            yield first, heading, " ".join(block), bool(fence)
            block = []
        if title:
            yield i + 1, "", title[1], bool(fence)
            heading = title[1]
        elif line and not mark:
            first = first if block else i + 1
            block.append(line if block else LIST_ITEM_RE.sub("", line))
        if fence and line.startswith(fence) and not line.strip(fence[0]):
            fence = ""
        elif mark and not fence:
            fence = mark[1] or mark[2]


def _table_cells(line: str) -> List[str]:
    """The cells of a Markdown table row; `\\|` is a pipe inside a cell."""
    return [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", re.sub(r"^\||(?<!\\)\|$", "", line))]


def _heading_at(lines: Sequence[str], i: int) -> Optional[Tuple[int, str]]:
    """(level, text) of the heading in line `i`, also when people write it as a bold line or as `Some words:` above a list."""
    line = lines[i]
    m = re.match(r"^(#{1,6})\s+(.+)$", line)
    if m:
        return len(m.group(1)), m.group(2).strip()
    m = re.match(r"^(\*\*|__)([^*_]+)\1\s*[:：]?$", line)
    if m:
        return BOLD_LEVEL, m.group(2).strip(" :：")
    if line.endswith((":", "：")) and len(line) <= 100 and not LIST_ITEM_RE.match(line) and not GWT_START_RE.match(line):
        following = next((ln for ln in lines[i + 1 : i + 4] if ln), "")
        if LIST_ITEM_RE.match(following):
            return LEAD_IN_LEVEL, line[:-1].strip()
    return None


def _section_kind(headings: Sequence[str]) -> str:
    """What the closest telling heading makes of the lines below it: "spec", "skip", or "" when none tells."""
    for h in reversed(headings):
        if NON_SPEC_HEADING_RE.search(h) and not re.search(r"acceptance|criteria|requirement|受入|要件|yêu cầu|tiêu chí", h, re.IGNORECASE):
            return "skip"
        if SPEC_HEADING_RE.search(h) or _criterion_id(h):
            return "spec"
        if ASIDE_HEADING_RE.search(h):
            return ""
    return ""


def _read_scenario(lines: Sequence[str], i: int) -> Tuple[List[str], int]:
    """The Given/When/Then steps from line `i` on, and the index of the first line after them."""
    steps = [LIST_ITEM_RE.sub("", lines[i])]
    seen_then = False
    j = i + 1
    while j < len(lines):
        if lines[j]:
            if not GWT_STEP_RE.match(lines[j]) or (seen_then and GWT_START_RE.match(lines[j])):
                break
            steps.append(LIST_ITEM_RE.sub("", lines[j]))
            seen_then = seen_then or bool(re.match(r"(?:\*\*)?then\b", steps[-1], re.IGNORECASE))
        j += 1
    return steps, j


def _add_list_item(acc: SpecAccumulator, body: str, heading: str, *, in_spec_section: bool, source_ref: str) -> None:
    """A list item is a requirement in a spec section or with an ID, and else a rule when it sounds like one."""
    own_id = _criterion_id(body)
    if _meaningful_len(body) < 12 and not own_id:
        return
    is_rule, rid = bool(RULE_SIGNAL_RE.search(body)), ""
    if own_id or in_spec_section:
        category = "business_rule" if (is_rule and not own_id) else "functional"
        if re.search(r"(nfr|latency|timeout|idempoten|rate\s+limit|security|authz)", heading + " " + body, re.IGNORECASE):
            category = "nfr"
        rid = acc.add_requirement(
            title=body[:120],
            statement=(f"[{heading}] {body}" if heading else body),
            category=category,
            explicit_id=own_id,
            source_ref=source_ref,
        )
        # Only a precise rule is booked twice, as a requirement and as a business rule.
        is_rule = is_rule and not own_id and bool(PRECISE_RULE_RE.search(body))
    if is_rule:
        acc.add_business_rule(
            rule_name=(heading or body[:80]),
            condition=heading or "Spec constraint",
            expected_outcome=body,
            source_ref=source_ref,
            same_as=rid,
        )


def parse_markdown_text(
    acc: SpecAccumulator,
    text: str,
    *,
    src_type: str,
    title: str,
    ref: str,
    source_prefix: str,
    harvest_jira_keys: bool = True,
    has_escapes: bool = True,
) -> None:
    """Read a text and what it requires. `has_escapes`: it is Markdown as people or tools write it, and not a plain text or one that this kit made."""
    text = unicodedata.normalize("NFC", without_data(rk.strip_html_comments(text)))
    text = without_escapes(text) if has_escapes else text
    same = acc.read_before(text, src_type, ref)
    if same:
        if src_type != "pr_body":
            acc.add_copy(same, src_type, title, ref)
        return
    if harvest_jira_keys:
        acc.add_jira_keys(text)
    valid = still_valid(text)  # the text of the document shows what is struck out, and no requirement comes from it
    if src_type != "pr_body":
        acc.add_lines(f"{source_prefix}#", numbered_lines(text))
        acc.note_missing(counted(count_pictures(text), "picture"))
        for number, above, words, is_code in _blocks(valid):
            acc.add_passage(words, f"{source_prefix}#L{number}", above, is_code)

    before = acc.stated
    lines, scenarios = _spec_lines(valid)
    # A ticket or page starts with its own title, which may contain words like "checklist" or "deploy".
    has_title = src_type in ("jira", "github_issue", "confluence")
    heading = ""
    path: List[Tuple[int, str]] = []  # the headings above the current line, without the title of the document
    first_heading = True
    kind = ""
    criterion_end = 0  # up to here the lines are part of a criterion that has its own heading
    no_scenario_until = 0  # up to here a "Given" was followed by no When or Then
    previous = ""
    i = 0
    while i < len(lines):
        line = lines[i]
        source_ref = f"{source_prefix}#L{i + 1}"
        found = _heading_at(lines, i)
        if found and (found[0] < LEAD_IN_LEVEL or i >= criterion_end):
            level, heading = found
            is_title = first_heading and level == 1 and (has_title or not re.search(r"acceptance\s+criteria|受入", heading, re.IGNORECASE))
            first_heading = False
            path = [p for p in path if p[0] < level] + ([] if is_title else [(level, heading)])
            kind = _section_kind([h for _, h in path] or [heading])
            if is_title and has_title and kind == "skip":
                kind = ""
            criterion = _criterion_id(heading)
            if criterion and not (is_title and has_title) and not NON_SPEC_HEADING_RE.search(heading):
                # `### AC-1: Title` with the criterion in the lines below it. Tables are read on their own.
                detail: List[str] = []
                criterion_end = i + 1
                while criterion_end < len(lines):
                    nxt = lines[criterion_end]
                    below = _heading_at(lines, criterion_end)
                    if (below and (below[0] < LEAD_IN_LEVEL or FIRST_AC_ID_RE.match(below[1]))) or PLAIN_AC_LINE_RE.match(nxt):
                        break
                    if nxt and not nxt.startswith("|"):
                        detail.append(LIST_ITEM_RE.sub("", nxt))
                    detail.extend(scenarios.get(criterion_end, ())[1:])
                    criterion_end += 1
                acc.add_requirement(
                    title=heading[:120],
                    statement=heading + (": " + " ".join(detail) if detail else ""),
                    explicit_id=criterion,
                    source_ref=source_ref,
                )
        elif line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|?$", lines[i + 1]):
            headers = _table_cells(line)
            rows: List[Tuple[int, List[str], Optional[str]]] = []
            i += 2
            while i < len(lines) and lines[i].startswith("|"):
                rows.append((i + 1, _table_cells(lines[i]), None))
                i += 1
            if kind != "skip":
                _ingest_table_rows(acc, headers, rows, source_prefix=source_prefix, row_sign="#L", harvest_jira_keys=harvest_jira_keys)
            continue
        elif i in scenarios and i >= criterion_end and kind != "skip":
            name, statement = scenarios[i]
            acc.add_requirement(
                title=f"Scenario: {name}"[:120],
                statement=(f"[{heading}] {statement}" if heading else statement),
                explicit_id=_criterion_id(name),
                source_ref=source_ref,
            )
        elif line and kind != "skip":
            steps, after = _read_scenario(lines, i) if i >= no_scenario_until and GWT_START_RE.match(line) else ([], i)
            if _has_outcome(steps):
                if i >= criterion_end:
                    named = re.match(r"^[*_]*scenario[^:]*:\s*(.*)$", previous, re.IGNORECASE)
                    name = named.group(1).strip("*_ ") if named else ""
                    statement = " ".join(steps)
                    acc.add_requirement(
                        title=("Scenario: " + (name or steps[0]))[:120],
                        statement=(f"[{heading}] {statement}" if heading else statement),
                        source_ref=source_ref,
                    )
                previous = lines[i]
                i = after
                continue
            no_scenario_until = max(no_scenario_until, after)
            item = LIST_ITEM_RE.match(line)
            if item or PLAIN_AC_LINE_RE.match(line):
                _add_list_item(
                    acc,
                    (line[item.end():] if item else line).strip(),
                    heading,
                    in_spec_section=kind == "spec" and i >= criterion_end,
                    source_ref=source_ref,
                )
        previous = line or previous
        i += 1
    acc.add_parsed_source(src_type, title, ref, f"{len(lines)} line(s)", before=before)


MARKDOWN_FILES = (".md", ".mdx", ".markdown", ".mkd")


def _parse_text(acc: SpecAccumulator, path: Path, text: str, name: str, src_type: str = "markdown") -> None:
    if not rk.strip_html_comments(text).strip():
        raise Unreadable(NO_WORDS)
    prefix = "md" if src_type == "markdown" else "slice"
    parse_markdown_text(acc, text, src_type=src_type, title=name, ref=str(path), source_prefix=f"{prefix}:{name}", has_escapes=path.suffix.lower() in MARKDOWN_FILES)


FIGMA_XML_TAGS = ("text", "frame", "component", "instance", "section")
_LINKED_RE = re.compile(r"\[([^\[\]]+)\]\(https?://[^\s()]*(?:\([^\s()]*\)[^\s()]*)*\)")


MOST_LAYERS = 100  # of a design are states of the interface. All of them are lines of its text.


def _shows_a_design(name: str, data: Any) -> bool:
    """Whether a JSON file has a design: its name says so, or it has the form of the kit, or that of an answer of Figma."""
    name = posixpath.basename(name).lower()  # without the folders that tell it from another file with this name
    if name.startswith("figma-"):
        return True
    if not isinstance(data, dict):
        return isinstance(data, str) and shows_layers(data)
    in_our_form = any(part in data for part in ("screen", "items", "states")) and ("states" in data or "figma" in str(data.get("source", "")).lower())
    return in_our_form or ("figma" in name and isinstance(data.get("comments"), list))


def parse_design(acc: SpecAccumulator, path: Path, name: str, *, others: Sequence[Path] = (), screen: str = "", missing: Sequence[str] = ()) -> None:
    """Read what was saved of a design in a file, and in the `others` about it. `missing` is what an investigation knows to be not in there."""
    design = joined([read_design(file) for file in (path, *others)])
    screen = design["screen"] or screen or path.stem
    if design["status"] == "unavailable":
        acc.add_unavailable("figma", design["figma_url"] or design["source"] or str(path), design["reason"])
        return
    add_ui_state = functools.partial(acc.add_ui_state, screen=screen, design=design_key(acc._url or design["figma_url"] or design["source"], path))

    def say(node: Any, words: str) -> None:
        acc.add_lines(f"figma:{screen}:", ((str(node or "root"), part) for part in split_line(" ".join(words.split()))))

    def shown(words: Any) -> str:
        """A label as the screen has it: without what is struck out, and without the address of a link."""
        return " ".join(_LINKED_RE.sub(r"\1", still_valid(str(words or ""))).split())

    def add_rule(what: str, said: str, node: str, author: str = "") -> None:
        by = f" ({author})" if author else ""
        acc.add_business_rule(rule_name=f"Figma {what} [{screen}]{by}", condition=f"Figma node {node}", expected_outcome=said, source_ref=f"figma:{screen}:{node}")

    for item in design["items"] or []:
        label, kind, node = str(item.get("label") or ""), str(item.get("type") or ""), str(item.get("node") or "")
        required = item.get("required")
        source_ref = f"figma:{screen}:{node or 'root'}"
        say(node, f"[{kind or 'text'}{', required' if required else ''}] {label}")
        label = shown(label)
        if not label:
            continue
        add_ui_state(
            label=label, element_type=kind, required=required, state_name="label",
            expected_behavior=f"Exact label '{label}'" + (" (required)" if required else ""), figma_node=node, source_ref=source_ref,
        )
        if required:
            statement = f"Screen {screen} renders required {kind or 'field'} labeled '{label}' (Figma node {node})."
            acc.add_requirement(title=f"UI item [{screen}]: {label}", statement=statement, category="ui_state", source_ref=source_ref)
    for state in design["states"] or []:
        title, note, node = str(state.get("name") or "state"), str(state.get("note") or ""), str(state.get("node") or "")
        source_ref = f"figma:{screen}:{node or 'root'}"
        say(node, f"[state {title}] {note}")
        note = shown(note)
        add_ui_state(label=title, element_type="state", state_name=title, expected_behavior=note, figma_node=node, source_ref=source_ref)
        acc.add_requirement(title=f"UI state [{screen}] {title}", statement=f"Screen {screen} handles '{title}' state: {note}", category="ui_state", source_ref=source_ref)
    for comment in design["comments"] or []:
        said, author, node = str(comment["message"]).strip(), str(comment.get("author") or ""), str(comment.get("node") or "root")
        what = str(comment.get("kind") or "comment")
        say(node, f"[{what}{f' by {author}' if author else ''}] {said}")
        if what != RESOLVED:
            add_rule(what, said, node, author)
    layers: List[Tuple[str, str, str]] = []
    for node, words in design["lines"]:
        say(node, words)
        row = re.match(r"\[(\w+)\] (.+)", words)
        if row and row[1] == "annotation":
            add_rule(row[1], row[2], node)
        elif row and row[1] in FIGMA_XML_TAGS and shown(row[2]):
            layers.append((node, row[1], shown(row[2])))
    for layer in design["layers"] or []:
        say(layer.get("node"), f"[{layer.get('type') or 'layer'}] {layer['name']}")
    for node, kind, name in layers[:MOST_LAYERS]:
        add_ui_state(
            label=name[:140], element_type=kind, state_name="structure",
            expected_behavior=f"Figma {kind} `{name}` (node {node})", figma_node=node, source_ref=f"figma:{screen}:{node}",
        )
    acc.note_missing(*(missing or design["missing"]))
    links = [link for link in map(read_link, (design["figma_url"], design["source"], acc._url)) if link.kind == "figma"]
    for link in links:
        acc.mark_read(link.key)  # the file and the node: another node of the file is another design
    linked = next(filter(None, (link.name.partition("/")[2] for link in links)), "")
    frame = name_of_the_frame(design, linked)
    name = frame if screen in frame else f"{screen}: {frame}" if frame else screen
    acc.add_source("figma", f"Figma {name}" + (f" ({linked})" if linked else ""), design["figma_url"] or str(path), note=how_much(design))


def parse_json_file(acc: SpecAccumulator, path: Path, name: str) -> None:
    text = decode(path.read_bytes())
    data = unwrapped(text)
    if _shows_a_design(name, data):
        parse_design(acc, path, name)
        return
    if isinstance(data, str):  # words, or JSON with comments
        _parse_text(acc, path, data, name)
        return

    # 1. Existing spec contract JSON
    if isinstance(data, dict) and rk._schema_matches(data.get("schema"), "spec"):
        _ingest_contract(acc, path, name, data)
        return

    # 2. investigation JSON passed directly via --doc
    if isinstance(data, dict) and rk._schema_matches(data.get("schema"), "investigation"):
        ingest_investigation_data(acc, data)
        return

    # 3. Jira / Confluence JSON (twg CLI, Atlassian MCP, or REST export). At an address, it is a copy of what the kit asked for.
    if ("://" in acc._url or is_an_export(data)) and _ingest_json_data(acc, data, ref=str(path)):
        rest = beside_documents(data)
        if rest:
            _parse_text(acc, path, json.dumps(rest, ensure_ascii=False, indent=1), f"the rest of {name}")
        if is_longer(data, len(tickets_in(data)) + len(pages_in(data))) and "://" not in acc._url:
            # The file itself is read, and what has its name is not listed any more.
            acc.add_unavailable("file", f"{path}#the rest", "the list in it is longer: export all of it, and pass that with `--doc`", title=f"the rest of {name}")
        return

    # Something else, such as the description of an API. It is a text too; one without line ends gets some.
    _parse_text(acc, path, text if text.count("\n") > 1 else json.dumps(data, ensure_ascii=False, indent=1), name)


def _ingest_contract(acc: SpecAccumulator, path: Path, name: str, data: Dict[str, Any]) -> None:
    """Read a contract that `rk spec` or a person wrote. Its documents say what they said the first time: each has its type, what it states, and its distance from the change.

    What belongs to none of them, as in a contract that somebody wrote by hand, is of the file itself.
    """
    sources = [source if isinstance(source, dict) else {} for source in data.get("sources") or []]
    documents: Dict[int, Dict[str, Any]] = {}
    for document in data.get("documents") or []:
        n = document.get("source")
        if n not in range(len(sources)) or n in documents:  # somebody wrote it by hand
            sources.append({**(sources[n] if n in documents else {}), "title": document.get("title")})
            n = len(sources) - 1
        documents[n] = document

    def source_of(row: Dict[str, Any]) -> Optional[int]:
        if row.get("source") in range(len(sources)):
            return int(row["source"])
        return next((n for n, document in documents.items() if document.get("src") and str(row.get("source_ref") or "").startswith(document["src"])), None)

    rows: Dict[Tuple[Optional[int], str], List[Dict[str, Any]]] = defaultdict(list)
    for kind in ("requirements", "field_mappings", "ui_states", "business_rules"):
        for row in data.get(kind) or []:
            for place in (row, *row.get("also_in", ())):
                rows[source_of(place), kind].append({"source_ref": f"json:{name}", **row, **place})
    new_ids: Dict[Any, str] = {}

    def add_rows(n: Optional[int]) -> None:
        for req in rows[n, "requirements"]:
            rid = acc.add_requirement(
                title=req.get("title", ""),
                statement=req.get("statement", ""),
                category=req.get("category", "functional"),
                explicit_id=req.get("id"),
                acceptance_criteria=req.get("acceptance_criteria"),
                source_ref=req["source_ref"],
                priority=req.get("priority", "MUST"),
            )
            new_ids.setdefault(req.get("id"), rid)
        for fm in rows[n, "field_mappings"]:
            acc.add_field_mapping(
                screen_item=fm.get("screen_item", ""),
                io=fm.get("io", ""),
                required=fm.get("required"),
                db_table=fm.get("db_table", ""),
                db_column=fm.get("db_column", ""),
                db_path=fm.get("db_path", ""),
                note=fm.get("note", ""),
                source_ref=fm["source_ref"],
            )
        for us in rows[n, "ui_states"]:
            acc.add_ui_state(
                screen=us.get("screen", ""),
                label=us.get("label", ""),
                element_type=us.get("element_type", ""),
                required=us.get("required"),
                state_name=us.get("state_name", "default"),
                expected_behavior=us.get("expected_behavior", ""),
                figma_node=us.get("figma_node", ""),
                design=us.get("design"),
                source_ref=us["source_ref"],
            )
        for br in rows[n, "business_rules"]:
            acc.add_business_rule(
                rule_name=br.get("rule_name", ""),
                condition=br.get("condition", ""),
                expected_outcome=br.get("expected_outcome", ""),
                inputs=br.get("inputs"),
                boundary_cases=br.get("boundary_cases"),
                source_ref=br["source_ref"],
                same_as=new_ids.get(br.get("same_as"), ""),
            )

    acc.add_tickets(*map(str, data.get("jira_keys") or []))
    add_rows(None)
    acc.add_source("spec_json", name, str(path), note="merged contract")
    given_limit = acc._limit
    for n, source in enumerate(sources):
        kind, title, address = str(source.get("type") or "spec_json"), str(source.get("title") or name), str(source.get("url") or source.get("ref") or "")
        document = documents.get(n, {})
        src = str(document.get("src") or "")
        lines = [split_place(src, line) for line in document.get("text") or [] if " " in line]
        is_claim = kind == "pr_body"  # what the author of a pull request writes. That of this one is read last, and then both are one source.
        ref = address if is_claim else f"{path}#{n}"
        with acc.reading(address, len(rows[n, "requirements"]) if source.get("from") and given_limit is None else given_limit):
            add_rows(n)
            acc.note_missing(*source.get("missing") or ())
            copy_of = acc.read_before("\n".join(words for _, words in lines), kind, ref) if lines else None
            if copy_of:
                acc.add_copy(copy_of, kind, title, ref)
            else:
                acc.add_lines(src, lines, headers={lines[at][0] for part in document.get("parts") or [] for at in part.get("above", ())})
                for place, words, above, is_code in _passages_in(acc._text.lines) if kind != "figma" else ():
                    acc.add_passage(words, src + place, above, is_code)
                note = "; ".join(filter(None, [str(source.get("note") or ""), "from a merged contract"]))
                added = acc.add_source(kind, title, ref, str(source.get("status") or "parsed"), note)
                added.update({key: source[key] for key in ("ticket", "requirements_kept", "requirements_stated") if source.get(key)})
        if documents and not is_claim:  # a contract of before has no texts, and here only a copy has none
            acc.mark_read(acc._name_of(kind, address))
            acc.mark_read(src.rstrip("#"))  # of a ticket in a file, only this has the key
    acc.add_gaps(data.get("unavailable_sources") or [])


def _passages_in(lines: Sequence[Tuple[str, str]]) -> Iterator[Tuple[str, str, str, bool]]:
    """The passages of a document of which only the lines are there: the place of each, the words, the heading above it, and whether it is code."""
    if not all(re.fullmatch(r"L\d+", place) for place, _ in lines):
        yield from ((place, _row_text(_table_cells(still_valid(words))), place.rpartition("!")[0], False) for place, words in lines)
        return
    spaced: List[Tuple[str, str]] = []  # with an empty line where the document had some, because that ends a paragraph
    for place, words in lines:
        spaced += [(place, "")] if spaced and int(place[1:]) > int(spaced[-1][0][1:]) + 1 else []
        spaced.append((place, words))
    for number, above, words, is_code in _blocks(still_valid("\n".join(words for _, words in spaced))):
        yield spaced[number - 1][0], words, above, is_code


def _ingest_jira_obj(acc: SpecAccumulator, issue: Dict[str, Any], ref: str) -> None:
    """Ingest a Jira workitem from twg CLI, Atlassian MCP, or Jira REST JSON."""
    key = str(issue["key"])
    acc.add_tickets(key)
    text, missing = ticket_to_markdown(issue)
    text = with_site(text, acc.site)
    summary = text.partition("\n")[0][len(f"# {key}: "):]
    acc.note_missing(*missing)
    parse_markdown_text(
        acc,
        text,
        src_type="jira",
        title=f"Jira {key}: {summary[:60]}",
        ref=str(issue.get("url") or ref),
        source_prefix=f"jira:{key}",
        has_escapes=False,
    )
    acc.mark_read(f"jira:{key}")


def _ingest_confluence_obj(acc: SpecAccumulator, page: Dict[str, Any]) -> None:
    """Ingest a Confluence page from twg CLI, Atlassian MCP, or REST JSON."""
    pid, title = str(page.get("pageId") or page["id"]).strip(), str(page["title"])
    acc.note_missing(*what_a_page_lacks(page))
    parse_markdown_text(
        acc,
        f"# {title}\n\n{with_site(page_to_markdown(page), acc.site)}",
        src_type="confluence",
        title=f"{title} ({pid})",
        ref=f"confluence:{pid}",
        source_prefix=f"confluence:{pid}",
        harvest_jira_keys=False,
        has_escapes=False,
    )
    acc.mark_read(f"confluence:{pid}")
    why = page.get("comments_missed", "" if comments_of(page) or "comments" in page else "the answer that was saved does not have them")
    if why:
        acc.comments_missed.setdefault(str(why), []).append(title)


def _ingest_json_data(acc: SpecAccumulator, data: Any, *, ref: str) -> bool:
    """Read the Jira tickets or the Confluence pages in an answer of `twg`, of an MCP or of the REST API. False when it is something else."""
    tickets, found = tickets_in(data), pages_in(data)
    pages = [page for page in found if has_a_name(page)]
    if not tickets and len(pages) < len(found):
        return False
    is_file = "://" not in (acc._url or ref)  # it may have many, and each is a document of its own
    for ticket in tickets:
        place = f"{ref}#{ticket['key']}" if is_file else ref
        with acc.one_of_many(str(ticket["key"]), acc._url or place):
            _ingest_jira_obj(acc, ticket, place)
    for page in pages:
        with acc.one_of_many(str(page["title"]), acc._url or (f"{ref}#{page['title']}" if is_file else ref)):
            _ingest_confluence_obj(acc, page)
    return bool(tickets or pages)


def fetch_atlassian_via_cli(
    acc: SpecAccumulator,
    *,
    site: str,
    explicit_page_ids: Sequence[str] = (),
    explicit_jira_keys: Sequence[str] = (),
    max_tickets: int,
    max_pages: int,
    cache_dir: Optional[Path] = None,
) -> None:
    """Read the tickets that are known by now, then the pages that they link, with the `twg` command. Without it, nothing happens."""
    if not rk.resolve_binary("twg"):
        return

    def save(name: str, data: Any) -> None:
        if cache_dir:
            cache_dir.mkdir(parents=True, exist_ok=True)
            (cache_dir / name).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    keys = list(dict.fromkeys(k for k in [*explicit_jira_keys, *acc.jira_keys] if k))
    places, rest, why = rk.Places(max_tickets), list(keys), {}
    for batch in places.batches(rest):
        issues, said = get_tickets(rk.twg_run_json, site, batch)
        places.give_back(sum(map(is_unknown, said.values())))
        why.update(said)
        for issue in issues:
            url = f"https://{site}/browse/{issue['key']}"
            with acc.one_of_many(str(issue["key"]), url):
                save(f"twg-jira-{issue['key']}.json", {"data": [issue]})
                _ingest_json_data(acc, {"data": [issue]}, ref=url)
    for key in keys:  # the ones that were read just now are skipped by `add_unavailable`
        reason = f"over the limit max_jira_issues={max_tickets}" if key in rest else f"{why.get(key, NOT_RETURNED)}; an Atlassian MCP may be able to read it"
        acc.add_unavailable("jira", f"https://{site}/browse/{key}", reason)

    links = [read_link(str(row["ref"])) for row in acc.unread.values()]
    pages = dict.fromkeys([*(str(p).strip() for p in explicit_page_ids), *(link.name for link in links if link.is_page and link.host == site)])
    places = rk.Places(max_pages)
    for page_id in filter(str.isdigit, pages):
        url = f"https://{site}/wiki/pages/{page_id}"
        if not places.left:
            acc.add_unavailable("confluence", url, f"over the limit max_confluence_pages={max_pages}")
            continue
        places.left -= 1
        with acc.one_of_many(page_id, url):
            page, why_not = get_page(rk.twg_run_json, site, page_id)
            if page is None:
                places.give_back(is_unknown(why_not))
                acc.add_unavailable("confluence", url, f"{why_not}; an Atlassian MCP may be able to read it")
                continue
            kept = {"data": to_keep(page, page_id, f"Confluence {page_id}")}
            save(f"twg-confluence-{page_id}.json", kept)
            _ingest_json_data(acc, kept, ref=url)


def _links_by_ticket(text: str, keys: Sequence[str], rules: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    """The links in the list of a project, each with the ticket that it belongs to, one of `keys`. The link is empty where a ticket is only named.

    A list may have a heading for each ticket, a table, or a line with the ticket before its links. Below the heading of a ticket everything belongs to it.
    """
    lines = text.splitlines()
    active, depth, column = "", 0, 0  # how deep the heading of the active ticket is, or where its line begins
    for n, line in enumerate(lines):
        words, start = re.sub(r"https?://\S+", " ", line), len(line) - len(line.lstrip())
        here = next((key for key in keys if rk.mentions_key(words, key)), "") or next((key for key in keys if rk.mentions_key(line, key)), "")
        sharp = re.match(r"\s{0,3}(#{1,6})\s", line)
        under = lines[n + 1].strip() if n + 1 < len(lines) else ""
        is_words = bool(line.strip()) and not re.match(r"\s*(?:[-*+]\s|\d+[.)]\s|[>|])", line) and (here or not find_links(line))  # below a list or a link, `---` only ends a part
        level = len(sharp[1]) if sharp else {"=": 1, "-": 2}[under[0]] if is_words and re.fullmatch(r"={3,}|-{3,}", under) else 0
        if level and (here or level <= depth or not depth):
            active, depth = here, level if here else 0
        elif not depth and (here or (start <= column and rk.extract_jira_keys(words, profile=rules))):
            active, column = here, start
        if here and (level or not depth):
            yield here, ""
        yield from ((active, url) for url in find_links(line) if active)


def discover_external_sources(
    acc: SpecAccumulator,
    *,
    rules: Dict[str, Any],
    ticket_keys: Sequence[str] = (),
    fm_home: Optional[Path] = None,
    workspace_root: Optional[Path] = None,
) -> None:
    """Read what the profile names for the tickets: the links in `ssot.external_sources`, and the files in `ssot.local_spec_dirs`.

    `ticket_keys` are the tickets of the change itself. What is about another ticket that somebody mentions is background.
    """
    ws = workspace_root or fm_home
    ssot = rules.get("ssot") or {}
    own_keys = list(ticket_keys) or acc.jira_keys

    def named(place: str) -> List[Path]:
        given = ssot.get(place) or []
        return [rk.resolve_workspace_path(str(path).strip(), rules, workspace_root=ws) for path in ([given] if isinstance(given, str) else given)]

    for ext_path in named("external_sources"):
        text, is_about_it = "", False
        if not ext_path.is_file():
            acc.add_unavailable("file", str(ext_path), "`ssot.external_sources` in the profile names this file, and there is none")
            continue
        try:
            text = read_file(ext_path)
        except Exception as exc:
            acc.add_unavailable("file", str(ext_path), f"`ssot.external_sources` in the profile names this file: {why_unreadable(exc)}")
            continue
        titles = link_titles(text)
        for key, url in _links_by_ticket(text, [*own_keys, *acc.jira_keys], rules):
            is_about_it = True
            acc.about.setdefault(key, False)
            kind = read_link(url).kind if url else "jira"
            if url and not (kind == "jira" and read_link(url).name == key):
                reason = f"[{key} in {ext_path.name}] {HOW_TO_READ.get(kind, NOT_FETCHED)}"
                acc.add_unavailable(kind or "external_link", url, reason, title=titles.get(url, ""), background=key not in own_keys, linked_in=f"{ext_path.name} ({key})")
        if not is_about_it:
            reason = "no ticket of this change is named in it" if acc.jira_keys else "nobody looked in it: the change names no ticket"
            acc.add_unavailable("file", str(ext_path), reason, background=True)

    background = rk.limit(rules, "max_reqs_per_background_doc", 15)
    for folder in named("local_spec_dirs"):
        if not folder.is_dir():
            acc.add_unavailable("file", str(folder), "`ssot.local_spec_dirs` in the profile names this folder, and there is none", background=not own_keys)
        elif not acc.jira_keys:
            acc.add_unavailable("file", str(folder), "nobody looked in it: the change names no ticket", background=True)
            continue
        no_words: List[str] = []
        others: List[str] = []
        is_about_it = False
        there, not_entered = _files_below(folder, ws or folder)
        files = {path: path.relative_to(folder).as_posix() for path in there}
        for path, name in files.items():
            text = _words_in_file(path)
            is_own = acc.note_file_about(name, text, own_keys)
            if is_own or any(rk.mentions_key(f"{name}\n{text}", k) for k in acc.jira_keys):
                is_about_it = True
                with acc.reading("" if is_own else str(path), None if is_own else background):
                    parse_file(acc, path, name=name, src_type="slice_spec")
            elif not text and not _MEDIA_FILE_RE.search(name) and not rk.extract_jira_keys(name, profile=rules):
                no_words.append(name)
            elif text:
                others.append(name)
        linked: Set[Path] = set()  # by the files about the ticket, and by what these link
        while more := [path for path in files if path not in linked and acc.is_unread(path)]:
            linked.update(more)
            for path in more:
                with acc.reading(str(path), background):
                    parse_file(acc, path, name=files[path], src_type="slice_spec")
        no_words = [name for name in no_words if folder / name not in linked]
        reasons = [f"nobody can see here whether they are about this change: {', '.join(rk.first_of(no_words, 10))}"] if no_words else []
        reasons += [f"no ticket of this change is named in {', '.join(rk.first_of(others, 10))}"] if others and not is_about_it else []
        reasons += not_entered
        if reasons:
            acc.add_unavailable("file", str(folder), "; ".join(reasons), background=True)


def read_local_documents(
    docs: Sequence[Path], *, site: str, prs: Sequence[Dict[str, Any]], rules: Dict[str, Any], tickets: Sequence[str], own_tickets: Sequence[str], workspace_root: Optional[Path]
) -> Tuple[SpecAccumulator, List[str]]:
    """Read what is there before anybody looks something up: the documents given for this review, and what the profile names for its tickets.

    An investigation follows the links in them, which are the `unread` ones here. The second result are the tickets that the given documents are about.
    """
    acc = SpecAccumulator("local", slice_data={"prs": list(prs)}, site=site, rules=rules)
    acc.add_tickets(*tickets)
    acc.set_own_tickets(own_tickets)
    there = [doc for doc in docs if doc.is_file()]
    for doc in there:
        parse_file(acc, doc)
    discover_external_sources(acc, rules=rules, ticket_keys=own_tickets, workspace_root=workspace_root)
    return acc, rk.extract_jira_keys(*(f"{doc.parent.name}/{doc.name}\n{_words_in_file(doc)[:FIRST_CHARS]}" for doc in there), profile=rules)


FIRST_CHARS = 400  # A file that names a ticket here, or in its path, is about this ticket.
_MEDIA_FILE_RE = re.compile(r"\.(?:png|jpe?g|gif|webp|bmp|ico|icns|tiff?|heic|mp[34]|m4[av]|mov|avi|webm|wav|[ot]tf|woff2?)$", re.IGNORECASE)  # texts show these
# Between two pieces of one text in a Word file or a workbook: only tags, and none that ends the paragraph or the cell.
_IN_ONE_TEXT_RE = re.compile(r"</(?:\w+:)?t>(?:<(?!/(?:\w+:)?(?:p|si|is|comment|text)>)[^>]*>)*<(?:\w+:)?t(?: [^>]*)?>")


_PROJECT_FILES = frozenset("package.json go.mod composer.json pom.xml build.gradle build.gradle.kts Gemfile Cargo.toml pyproject.toml setup.py Makefile mkdocs.yml .git".split())


def _files_below(folder: Path, workspace: Path) -> Tuple[List[Path], List[str]]:
    """The files in a folder and in the folders below it, without hidden ones and what tools put there. The second result says which other folders nobody looked in."""
    found: List[Path] = []
    not_entered: List[str] = []
    seen = {folder.resolve()}

    def closed(exc: OSError) -> None:
        not_entered.append(f"nobody could look in {Path(str(exc.filename)).relative_to(folder).as_posix()} ({exc.strerror})")

    for base, folders, names in os.walk(folder, onerror=closed, followlinks=True):
        by_tools = {"node_modules", *(("vendor", "dist", "build") if _PROJECT_FILES & {*names, *folders} else ())}
        inside = sorted(Path(base, name) for name in folders if not name.startswith(".") and name not in by_tools)
        folders.clear()
        for path in inside:
            real = path.resolve()
            if path.is_symlink() and workspace.resolve() not in (real, *real.parents):
                not_entered.append(f"nobody looked in {path.relative_to(folder).as_posix()}: it leads out of the workspace; name that folder itself in `ssot.local_spec_dirs`")
            elif real not in seen:
                seen.add(real)
                folders.append(path.name)
        found += [Path(base, name) for name in names if not name.startswith((".", "~$")) and name.lower() not in ("thumbs.db", "desktop.ini")]
    return sorted(found), not_entered


def _words_in_file(path: Path) -> str:
    """The words in a file, to see which tickets it names. Empty when they cannot be read here."""
    with contextlib.suppress(Exception):  # whatever is wrong with the file, `parse_file` says it, and the others are read
        if not zipfile.is_zipfile(path):
            return read_file(path)
        with zipfile.ZipFile(path) as file:
            parts = [file.read(name).decode("utf-8", errors="replace") for name in file.namelist() if name.endswith(".xml")]
        return " ".join(" ".join(re.sub(r"<[^>]*>", " ", _IN_ONE_TEXT_RE.sub("", part)) for part in parts).split())
    return ""


def parse_markup_file(acc: SpecAccumulator, path: Path, name: str) -> None:
    """The code or the outline that the MCP of Figma gives is a design. Any other file with tags is a text."""
    text = read_file(path)
    if shows_layers(text):
        parse_design(acc, path, name)
    else:
        _parse_text(acc, path, text, name)


def ingest_investigation_data(
    acc: SpecAccumulator,
    inv_data: Dict[str, Any],
    *,
    rules: Optional[Dict[str, Any]] = None,
    given: Container[Path] = (),
) -> None:
    """Ingest all cached GitHub/Jira/Confluence/Figma artifacts and lineage from `review-kit.investigation.v1`.

    `given` are files that somebody gave for this review, so a design in one of them is about the change.
    """
    primary, background = (rk.limit(rules or {}, name, most) for name, most in (("max_reqs_per_primary_doc", 45), ("max_reqs_per_background_doc", 15)))
    signals = inv_data.get("pr_signals") or {}
    acc.add_tickets(*map(str, signals.get("jira_keys") or []))

    acc.jira_context = dict(inv_data.get("jira_context") or {})
    acc.github_issues = list(inv_data.get("github_issues") or [])
    acc.figma_targets = list(inv_data.get("figma_targets") or [])
    acc.google_drive_links = list(inv_data.get("google_drive_links") or [])
    acc.mcp_handoff_queries = list(inv_data.get("mcp_handoff_queries") or [])
    acc.site = acc.site or str(inv_data.get("site") or "")
    acc.old_copies = {acc._name_of(str(e.get("source")), str(e.get("target"))): str(e.get("note")) for e in inv_data.get("discovery_log") or [] if e.get("status") == "stale"}
    acc.add_gaps(inv_data.get("unavailable_sources") or [])

    seen_cached: Set[str] = set()

    def read_issues(is_spec: bool, how_found: str, limit: Optional[int]) -> None:
        for gi in acc.github_issues:
            if not isinstance(gi, dict) or bool(gi.get("is_spec", True)) != is_spec:
                continue
            gkey = str(gi.get("key") or f"#{gi.get('number', '')}")
            gtitle = str(gi.get("title") or gkey)
            gurl = str(gi.get("url") or gkey)
            acc.discovery_lineage.append(
                {
                    "hop": 1,
                    "source_type": "github_issue",
                    "title": f"{gkey}: {gtitle}".strip(": "),
                    "ref": gurl,
                    "how_found": how_found,
                    "status": "parsed",
                    "relevance": 100 if is_spec else 70,
                }
            )
            parts = [f"# {gkey}: {gtitle}", "", str(gi.get("body") or "")]
            c_lines = [
                f"- [{c.get('author', 'comment')}] {str(c.get('body') or '').strip()}"
                for c in (gi.get("comments") or [])
                if isinstance(c, dict) and str(c.get("body") or "").strip()
            ]
            if c_lines:
                parts.extend(["", "## Issue Comments", *c_lines])
            acc.mark_read(read_link(gurl).key or f"github_issue:{gkey.lower()}")
            acc.note_missing(counted(int(gi.get("comments_left_out") or 0), "comment", " by people without access to the repository"))
            with acc.reading(gurl, limit):
                parse_markdown_text(
                    acc,
                    "\n".join(parts),
                    src_type="github_issue",
                    title=f"GitHub Issue {gkey}: {gtitle[:60]}",
                    ref=gurl,
                    source_prefix=f"gh:{gkey}",
                )

    def read_tickets(bucket: str, hop_label: str, limit: Optional[int]) -> None:
        for iss in (acc.jira_context.get(bucket) or []):
            if not isinstance(iss, dict):
                continue
            acc.discovery_lineage.append(
                {
                    "hop": 1,
                    "source_type": "jira",
                    "title": f"{iss.get('key', '')}: {iss.get('summary', '')}".strip(": "),
                    "ref": str(iss.get("url") or iss.get("key") or ""),
                    "how_found": hop_label,
                    "status": "parsed" if iss.get("cached_path") else "discovered",
                    "relevance": 100 if bucket == "primary_issues" else 85,
                }
            )
            cp = str(iss.get("cached_path") or "")
            if not Path(cp).is_file():
                reason = f"found ({hop_label}), but not fetched; {HOW_TO_READ['jira']}"
                acc.add_unavailable("jira", str(iss.get("url") or iss.get("key") or ""), reason, title=str(iss.get("summary") or ""), background=bucket != "primary_issues")
            elif cp not in seen_cached:
                seen_cached.add(cp)
                with acc.reading(str(iss.get("url") or iss.get("key") or ""), limit):
                    parse_file(acc, Path(cp))

    def read_pages(cf_pages: Sequence[Dict[str, Any]]) -> None:
        for cp_obj in cf_pages:
            pid = str(cp_obj.get("page_id") or "")
            cached = str(cp_obj.get("cached_path") or "")
            rel_score = int(cp_obj.get("relevance_score") or 50)
            fetched = bool(cp_obj.get("fetched")) and Path(cached).is_file()
            acc.discovery_lineage.append(
                {
                    "hop": int(cp_obj.get("hop") or 2),
                    "source_type": "confluence",
                    "title": str(cp_obj.get("title") or f"Confluence {pid}"),
                    "ref": str(cp_obj.get("url") or f"confluence:{pid}"),
                    "how_found": str(cp_obj.get("how_found") or "Confluence search"),
                    "status": "parsed" if fetched else "discovered",
                    "relevance": rel_score,
                }
            )
            if fetched and cached not in seen_cached:
                seen_cached.add(cached)
                with acc.reading(str(cp_obj.get("url") or f"confluence:{pid}"), None if rel_score >= 100 else primary if rel_score >= 80 else background):
                    parse_file(acc, Path(cached))
            elif not fetched and pid:
                reason = f"found ({cp_obj.get('how_found') or 'by a search'}), but not fetched; {HOW_TO_READ['confluence']}"
                acc.add_unavailable("confluence", str(cp_obj.get("url") or f"confluence:{pid}"), reason, title=str(cp_obj.get("title") or ""), background=rel_score < 100)

    pages = sorted(
        [c for c in (inv_data.get("confluence_pages") or []) if isinstance(c, dict)],
        key=lambda x: (-int(x.get("relevance_score") or 0), int(x.get("hop") or 2)),
    )
    own_pages = [p for p in pages if int(p.get("relevance_score") or 0) >= 100]
    # 1. The issue, the ticket and the pages that they link are the spec of this pull request, so they are read first.
    read_issues(True, "Linked GitHub Issue", None)
    read_tickets("primary_issues", "Jira ticket (PR)", None)
    read_pages(own_pages)
    # 2. What is around them, most relevant pages first
    read_issues(False, "Mentioned GitHub Issue", background)
    read_tickets("parent_epics", "Parent Epic", background)
    read_tickets("linked_issues", "Linked sibling ticket", background)
    read_pages(pages[len(own_pages):])

    # 3. Figma targets
    for ft in acc.figma_targets:
        if not isinstance(ft, dict):
            continue
        files = [Path(file) for file in ft.get("saved_files") or [ft.get("items_json_path")] if file] if ft.get("status") == "parsed" else []
        there = [file for file in files if file.is_file()]
        gone = [str(file) for file in files if file not in there]
        address = str(ft.get("url") or "")
        acc.discovery_lineage.append(
            {
                "hop": int(ft.get("hop") or 4),
                "source_type": "figma",
                "title": f"{ft.get('screen_hint') or ft.get('file_name') or ft.get('file_key')} ({ft.get('normalized_node_id') or 'root'})",
                "ref": address,
                "how_found": f"Embedded in {ft.get('found_in', 'spec')}",
                "status": "parsed" if there else "unavailable" if gone else str(ft.get("status") or "unavailable"),
                "relevance": 95,
            }
        )
        lost = f"what was saved of it is no longer there: {', '.join(gone)}" if gone else ""
        if there:
            is_spec = ft.get("is_spec") or any(file.resolve() in given for file in there)
            with acc.reading(address, None if is_spec else primary):
                missing = [*(ft.get("missing") or ()), *filter(None, [lost])]
                parse_file(acc, there[0], reader=functools.partial(parse_design, others=there[1:], screen=str(ft.get("screen_hint") or ""), missing=missing))
        elif address or gone:
            reason = lost or str(ft.get("reason") or HOW_TO_READ["figma"])
            acc.add_unavailable("figma", address or gone[0], reason, title=str(ft.get("title") or ft.get("file_name") or ""), background=not ft.get("is_spec", True))

    # 4. Google Drive / Sheets links
    for gd in acc.google_drive_links:
        if not isinstance(gd, dict) or not gd.get("url"):
            continue
        acc.discovery_lineage.append(
            {
                "hop": 2,
                "source_type": "google_drive",
                "title": str(gd.get("title") or "Google Drive / Sheets"),
                "ref": str(gd["url"]),
                "how_found": str(gd.get("found_in") or "Spec link"),
                "status": "discovered",
                "relevance": 70,
            }
        )
        kind = read_link(str(gd["url"])).kind or "google_drive"
        acc.add_unavailable(kind, str(gd["url"]), HOW_TO_READ[kind], title=str(gd.get("title") or ""), background=not gd.get("is_spec", True))


_Reader = Callable[[SpecAccumulator, Path, str], None]


def _is_workbook(path: Path) -> bool:
    if not zipfile.is_zipfile(path):
        return False
    with zipfile.ZipFile(path) as file:
        return "xl/workbook.xml" in file.namelist()


def parse_file(acc: SpecAccumulator, path: Path, *, name: str = "", src_type: str = "markdown", reader: Optional[_Reader] = None) -> None:
    """Read a file with the reader for its kind. Whatever is wrong with one file, the others are read, and this one is listed with the reason."""
    readers: Dict[str, _Reader] = {
        ".csv": parse_csv_file, ".tsv": parse_csv_file, ".json": parse_json_file, ".xml": parse_markup_file, ".tsx": parse_markup_file, ".jsx": parse_markup_file,
    }
    if acc.was_read(path):
        return  # somebody gave it, and it lies in the folder of the profile, too
    name = acc.name_of_file(path, name or path.name)
    acc.folder = path.parent
    try:
        acc.note_missing(doubt_about_letters(path.read_bytes()))
        reader = reader or (parse_xlsx_file if _is_workbook(path) else readers.get(path.suffix.lower()))
        if reader:
            reader(acc, path, name)
        else:
            _parse_text(acc, path, read_file(path), name, src_type)
        acc.mark_read(acc._name_of("file", str(path.resolve())))
    except Exception as exc:
        acc.add_broken(path, why_unreadable(exc))
    finally:
        acc.folder = None


def note_changed_files(acc: SpecAccumulator, pr: Dict[str, Any], files: Sequence[Dict[str, Any]], given: Sequence[Path]) -> None:
    """The documents that a pull request brings itself, and those that its new lines link. The diff shows a new one, so it is read. What a diff cannot show is named, unless somebody gives the file."""

    def address_of(name: str) -> str:
        return f"https://github.com/{pr.get('owner')}/{pr.get('repo')}/blob/{pr.get('sha') or 'HEAD'}/{quote(name)}" if pr.get("url") else name

    for file in files:
        name, text = str(file.get("filename") or ""), rk.new_lines(file)
        acc.note_links(text, background=True)
        for place in find_places(text):
            other = posixpath.normpath(posixpath.join(posixpath.dirname(name), place)).lstrip("/")
            if not other.startswith("../"):  # that is outside the repository
                acc.add_unavailable("github", address_of(other), HOW_TO_READ.get("github", NOT_FETCHED), background=True)
        if file.get("status") == "removed":
            continue
        address = address_of(name)
        link = read_link(address, [str(pr.get("owner") or "")])
        if file.get("patch") and file.get("status") == "added":
            acc.mark_read(link.key)
        elif file.get("not_shown") == "binary" and DOCUMENT_FILE_RE.search(name) and not rk.is_test_file(name) and not any(path.as_posix().endswith(f"/{name}") for path in given):
            acc.add_unavailable(link.kind or "file", address, "the pull request changes it, and a diff does not show what is in it; pass the file with `--doc`", background=True)


def ingest_specs(
    *,
    spec_id: str,
    doc_paths: Sequence[Path],
    inline_texts: Sequence[str] = (),
    slice_data: Optional[Dict[str, Any]],
    rules: Dict[str, Any],
    discover_external: bool = True,
    fetch_atlassian: bool = False,
    investigate: bool = False,
    investigation_data: Optional[Dict[str, Any]] = None,
    atlassian_site: str = "",
    confluence_ids: Sequence[str] = (),
    jira_keys: Sequence[str] = (),
    cache_dir: Optional[Path] = None,
    fm_home: Optional[Path] = None,
    workspace_root: Optional[Path] = None,
) -> Dict[str, Any]:
    ws = workspace_root or fm_home
    resolved_site = (
        atlassian_site
        or str(((rules.get("trackers") or {}).get("atlassian") or {}).get("site") or "")
        or str((rules.get("confluence_registry") or {}).get("site") or "")
    )
    acc = SpecAccumulator(
        spec_id=spec_id,
        max_total_reqs=rk.limit(rules, "max_total_spec_requirements", 60),
        slice_data=slice_data,
        site=site_host(resolved_site),
        rules=rules,
    )
    prs = (slice_data or {}).get("prs") or []
    jira_keys = rk.given_ticket_keys(jira_keys, rules)
    ticket_keys = [*jira_keys, *(k for pr in prs for k in [*rk.own_ticket_keys(pr, rules), *rk.possible_ticket_keys(pr, rules)])]
    acc.add_tickets(*ticket_keys)
    acc.set_own_tickets(ticket_keys)
    acc.add_jira_keys(*(text for pr in prs for _, text in rk.pr_texts(pr)))

    of_designs = {Path(file).resolve() for ft in (investigation_data or {}).get("figma_targets") or [] if ft.get("status") == "parsed" for file in ft.get("saved_files") or ()}
    acc.add_files(p for p in doc_paths if p.is_file())
    for p in doc_paths:
        if not p.is_file():
            acc.add_unavailable("file", str(p), "there is no such file")
            continue
        acc.note_file_about(f"{p.parent.name}/{p.name}", _words_in_file(p), ticket_keys)
        if p.resolve() not in of_designs:  # these are read below, together with what else was saved about the same design
            parse_file(acc, p)

    for idx, txt in enumerate(inline_texts, start=1):
        if txt.strip():
            parse_markdown_text(
                acc,
                txt,
                src_type="inline_text",
                title=f"Inline Spec #{idx}",
                ref=f"inline:{idx}",
                source_prefix=f"inline:{idx}",
            )

    if discover_external:
        discover_external_sources(acc, rules=rules, ticket_keys=ticket_keys, workspace_root=ws)

    for pr in prs:
        acc.mark_read(f"github_pr:{pr.get('owner')}/{pr.get('repo')}#{pr.get('number')}".lower())
    for pr in prs:
        for _, said in rk.pr_texts(pr):
            acc.note_links(rk.strip_html_comments(said))
        for what, why in (pr.get("not_read") or {}).items():
            acc.add_unavailable("github-pr", f"{pr.get('owner')}/{pr.get('repo')}#{pr.get('number')} {what}", str(why))
        note_changed_files(acc, pr, [file for file in (slice_data or {}).get("logic_files") or [] if file.get("pr_id") == pr.get("id")], doc_paths)

    if investigation_data is not None:
        ingest_investigation_data(acc, investigation_data, rules=rules, given={p.resolve() for p in doc_paths})
    elif investigate:
        from core import context_investigator as inv_mod
        with contextlib.ExitStack() as stack:
            inv_payload = inv_mod.investigate_context(
                slice_data=slice_data,
                rules=rules,
                site=resolved_site or None,
                explicit_jira_keys=jira_keys,
                explicit_confluence_ids=confluence_ids,
                cache_dir=cache_dir or Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="rk-specs-"))),  # the texts are read from there
                workspace_root=ws,
                doc_paths=doc_paths,
            )
            ingest_investigation_data(acc, inv_payload, rules=rules)
    elif fetch_atlassian and resolved_site:
        fetch_atlassian_via_cli(
            acc,
            site=acc.site,
            explicit_page_ids=confluence_ids,
            explicit_jira_keys=jira_keys,
            max_tickets=rk.limit(rules, "max_jira_issues", 10),
            max_pages=rk.limit(rules, "max_confluence_pages", 30),
            cache_dir=cache_dir,
        )

    asked_for = [("jira", key) for key in jira_keys] + [("confluence", page) for page in confluence_ids]
    for kind, name in asked_for:  # what was read is not listed, and a reason that somebody found by a try stays
        acc.add_unavailable(kind, name, f"nobody looked it up; {HOW_TO_READ[kind]}")
    jira = (rules.get("trackers") or {}).get("atlassian") or {}
    can_ask_jira = jira.get("site") and jira.get("enabled")
    own: Dict[str, bool] = {}  # the tickets of the change, and whether they are surely some
    for pr in prs:
        for key in rk.own_ticket_keys(pr, rules):
            own[key] = own.get(key, False) or rk.is_surely_a_ticket(pr, key, rules)
        for key in rk.possible_ticket_keys(pr, rules) if investigation_data is None or not can_ask_jira else ():
            own.setdefault(key, False)
    way = HOW_TO_READ["jira"] if can_ask_jira else "set `site` and `enabled: true` in `trackers.atlassian` of the profile, or export the ticket and pass that with `--doc`"
    for key in [key for key in own if not acc.knows("jira", key) and not acc.about.get(key)]:  # a file with its name is the ticket
        acc.add_unavailable("jira", key, f"nobody looked it up; {way}", background=not own[key] or key in acc.about)

    # Last, because the author often pastes the criteria: the ticket keeps its ids and stays the source of its text.
    for pr in prs:
        if pr.get("body"):
            parse_markdown_text(
                acc,
                str(pr["body"]),
                src_type="pr_body",
                title=f"PR {pr.get('id', '')}",
                ref=str(pr.get("url", pr.get("id", ""))),
                source_prefix=f"pr:{pr.get('id', '')}",
            )

    payload = acc.to_payload()
    errs = rk.validate_spec_contract(payload)
    if errs:
        raise rk.ReviewKitError("spec-contract validation failed: " + "; ".join(errs))
    return payload


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Compile business docs (.xlsx, .csv, .md, GitHub Issues, Jira/Confluence/Figma JSON/XML) into review-kit.spec.v1."
    )
    ap.add_argument("--spec-id", help="Identifier for the spec contract (defaults to ticket key or slice id)")
    ap.add_argument("--slice", help="Optional path to review-kit.slice.v1 JSON")
    ap.add_argument("--doc", action="extend", nargs="+", default=[], help="Input spec files (.xlsx, .csv, .md, .txt, .json, .xml), or a pattern such as 'specs/*.md'; repeatable")
    ap.add_argument("--text", action="append", default=[], help="Inline business requirement text; repeatable")
    ap.add_argument("--discover-external", action="store_true", help="Discover matching links from profile external_sources & local_spec_dirs")
    ap.add_argument("--fetch-atlassian", action="store_true", help="Auto-fetch discovered Jira/Confluence specs via `twg` CLI when installed")
    ap.add_argument("--investigate", action="store_true", help="Run full 4-hop autonomous discovery via context_investigator")
    ap.add_argument("--investigation", help="Path to an existing review-kit.investigation.v1 JSON to ingest (default: the one that `rk prepare` left next to the slice)")
    ap.add_argument("--site", default="", help="Atlassian site domain override (defaults to profile)")
    ap.add_argument("--confluence-id", action="append", default=[], help="Explicit Confluence page ID to fetch via `twg`; repeatable")
    ap.add_argument("--jira-key", action="append", default=[], help="Explicit Jira issue key to fetch via `twg`; repeatable")
    ap.add_argument("--cache-dir", help="Directory to save raw fetched snapshots (default: `specs` next to --out)")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--workspace", help="Optional local workspace root")
    ap.add_argument("--out", help="Destination JSON file (defaults to stdout)")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    slice_data = rk.load_json_object(args.slice, "slice JSON") if args.slice else None
    rules = rk.rules_of_run(args, slice_data)

    investigation = args.investigation or (None if args.investigate or args.fetch_atlassian else rk.of_the_run("investigation.json", args.slice, slice_data))
    inv_data = rk.load_json_object(investigation, "investigation JSON") if investigation else None

    spec_id = args.spec_id or ""
    if not spec_id and slice_data:
        keys = [key for pr in slice_data.get("prs", []) for key in rk.own_ticket_keys(pr, rules)]
        spec_id = keys[0] if keys else str(slice_data.get("review_id", "spec"))
    spec_id = spec_id or "spec-contract"

    given = (slice_data or {}).get("given") or {}  # what `rk prepare` was given for this review
    docs = {Path(doc).expanduser().resolve(): Path(doc) for doc in [*(given.get("docs") or []), *rk.expand_files(args.doc)]}
    payload = ingest_specs(
        spec_id=spec_id,
        doc_paths=list(docs.values()),
        inline_texts=args.text,
        slice_data=slice_data,
        rules=rules,
        discover_external=args.discover_external or "given" in (slice_data or {}),  # as `rk prepare` does
        fetch_atlassian=args.fetch_atlassian,
        investigate=args.investigate,
        investigation_data=inv_data,
        atlassian_site=args.site,
        confluence_ids=args.confluence_id,
        jira_keys=args.jira_key,
        cache_dir=Path(args.cache_dir) if args.cache_dir else Path(args.out).parent / "specs" if args.out else None,
        workspace_root=rk.workspace_of_run(args, slice_data),
    )
    out_text = json.dumps(payload, ensure_ascii=False, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text + "\n", encoding="utf-8")
    else:
        print(out_text)
    for w in rk.spec_warnings(payload):
        sys.stderr.write(f"warning: {w}\n")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
