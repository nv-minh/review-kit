#!/usr/bin/env python3
"""SQL & Database Migration deterministic stack pack.

Covers:
  - REV-SQL-DESTRUCTIVE (or profile-configured platform data-repo rule_id):
      DROP/ALTER/RENAME in L0 SQL migrations + optional downstream data-plane repo grep
  - REV-PAGINATION: SELECT ... LIMIT/OFFSET without unique ORDER BY tiebreaker
  - REV-LIKE-ESCAPE: SQL LIKE/ILIKE without ESCAPE wildcard guard (strict Go prose filter)
"""

from __future__ import annotations

import re
from typing import Dict, List

from packs.stacks import ProbeContext

DESTRUCTIVE_SQL_RE = re.compile(
    r"\b(DROP\s+COLUMN|DROP\s+TABLE|ALTER\s+COLUMN|RENAME\s+COLUMN|ALTER\s+TABLE\s+\S+\s+RENAME)\b",
    re.IGNORECASE,
)
ADDITIVE_SQL_RE = re.compile(
    r"\b(CREATE\s+TABLE|ADD\s+COLUMN|ALTER\s+TABLE)\b", re.IGNORECASE
)
SQL_TABLE_RE = re.compile(
    r"\b(?:CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?|ALTER\s+TABLE|DROP\s+TABLE)\s+(?:public\.)?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?",
    re.IGNORECASE,
)
SQL_SELECT_RE = re.compile(r"\bSELECT\b", re.IGNORECASE)
SQL_LIMIT_RE = re.compile(r"\b(?:LIMIT|OFFSET)\s+(?:\$|\?|%|\d|:|@|[a-z_]+)", re.IGNORECASE)
SQL_ORDER_BY_RE = re.compile(r"\bORDER\s+BY\s+([^\n;`\"]+)", re.IGNORECASE)
TIEBREAKER_COL_RE = re.compile(r"(^|[,\s.])([a-z_]*id|pk|uuid)\b", re.IGNORECASE)
SQL_LIKE_RE = re.compile(r"\b(I?LIKE)\b", re.IGNORECASE)
SQL_GO_LIKE_UPPER_RE = re.compile(r"\b(?:I?LIKE)\b")
SQL_CLAUSE_RE = re.compile(r"\b(?:SELECT|WHERE|AND|OR|HAVING|ILIKE)\b", re.IGNORECASE)
SQL_ESCAPE_RE = re.compile(r"\bESCAPE\b|EscapeLike|escapeLike|escapeWildcard", re.IGNORECASE)

SQL_INJ_GO_RE = re.compile(
    r"""\bfmt\.Sprintf\s*\(\s*["`][^"`]*\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"`]*%[svdq]""",
    re.IGNORECASE,
)
SQL_INJ_PY_RE = re.compile(
    r"""\bf["'][^"']*\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"']*\{[^}]+\}"""
    r"""|\.execute\s*\(\s*["'][^"']*\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"']*["']\s*(?:\+|%|\.format\s*\()""",
    re.IGNORECASE,
)
SQL_INJ_TS_RE = re.compile(
    r"""(?<![A-Za-z0-9_$])`[^`]*\b(?:SELECT\s+.+\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^`]*\$\{[^}]+\}""",
    re.IGNORECASE,
)
SQL_WRITE_STMT_RE = re.compile(
    r"""\b(?:DELETE\s+FROM\s+[a-zA-Z_"`][a-zA-Z0-9_."`]*|UPDATE\s+[a-zA-Z_"`][a-zA-Z0-9_."`]*\s+SET\b)""",
    re.IGNORECASE,
)
SQL_SAFE_WRITE_CTX_RE = re.compile(r"\b(?:ON\s+(?:DELETE|UPDATE)\b|DO\s+UPDATE\s+SET\b)", re.IGNORECASE)
