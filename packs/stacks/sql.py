#!/usr/bin/env python3
"""SQL & Database Migration deterministic stack pack.

Covers:
  - REV-SQL-DESTRUCTIVE (or profile-configured platform data-repo rule_id):
      DROP/ALTER/RENAME/TRUNCATE in L0 migrations, in SQL or through a migration library (Alembic, Django,
      TypeORM, Knex, Sequelize, Rails) + optional downstream data-plane repo grep
  - REV-PAGINATION: SELECT ... LIMIT/OFFSET without unique ORDER BY tiebreaker
  - REV-LIKE-ESCAPE: SQL LIKE/ILIKE without ESCAPE wildcard guard (strict Go prose filter)
  - REV-SQL-INJECTION: values put into the text of a query, also when it spans several lines
  - REV-SQL-UNSAFE-WRITE: UPDATE/DELETE without WHERE
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from core import regex_guard, rk_common as rk
from packs.stacks import ProbeContext, is_comment_line
from packs.stacks.statements import Line, Statement, StringExpression, language_of, new_side, statements, strings

DESTRUCTIVE_SQL_RE = re.compile(
    r"\bDROP\s+(?:COLUMN|TABLE|SCHEMA|DATABASE)\b|\bRENAME\s+COLUMN\b|^\s*RENAME\s+TABLE\b"
    r"|(?:^\s*|\b(?:BEGIN|THEN)\s+|[\"'`]\s*)TRUNCATE\s+[A-Za-z_\"`\[]"
    r"|\bALTER\s+COLUMN\b(?!\s+\S+\s+(?:SET\s+DEFAULT|DROP\s+NOT\s+NULL|SET\s+STATISTICS|SET\s+STORAGE)\b)",
    re.IGNORECASE,
)
ALTER_TABLE_RE = re.compile(r"\bALTER\s+TABLE\b", re.IGNORECASE)
# Inside ALTER TABLE the word COLUMN is optional. Constraints and indexes do not hold data.
DESTRUCTIVE_ALTER_RE = re.compile(
    r"\bDROP\s+(?!(?:CONSTRAINT|INDEX|KEY|PRIMARY|FOREIGN|CHECK|UNIQUE|DEFAULT|NOT|IDENTITY|EXPRESSION|PARTITION)\b)"
    r"|\bRENAME\s+(?!(?:CONSTRAINT|INDEX|KEY)\b)"
    r"|\b(?:MODIFY|CHANGE)\s+(?:COLUMN\s+)?[\w\"`]"
    r"|\bALTER\s+[\w\"`]+\s+(?:SET\s+DATA\s+)?TYPE\b",
    re.IGNORECASE,
)
# The same operations in Alembic, Django, TypeORM, Knex, Sequelize and Rails. Retyping in Alembic is told by its arguments.
DESTRUCTIVE_CALL_RE = re.compile(
    r"\b(?:drop_(?:column|table)|rename_(?:column|table)|remove_(?:columns?|references?|belongs_to)|change_column"
    r"|drop(?:Column|Table)s?(?:IfExists)?|rename(?:Column|Table)|removeColumn|changeColumns?|clearTable"
    r"|RemoveField|DeleteModel|RenameField|RenameModel)\b"
    r"|\balter_column\s*\((?=.*\b(?:type_|new_column_name)\s*=)",
    re.DOTALL,
)
MIGRATION_CALL_TABLE_RE = re.compile(r"\b\w+\s*\(?\s*(?:model_name\s*=\s*|name\s*=\s*)?[:\"']([A-Za-z_]\w*)")
ADDITIVE_SQL_RE = re.compile(
    r"\b(CREATE\s+TABLE|ADD\s+COLUMN|ALTER\s+TABLE)\b", re.IGNORECASE
)
SQL_TABLE_RE = re.compile(
    r"\b(?:CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?|ALTER\s+TABLE(?:\s+IF\s+EXISTS)?(?:\s+ONLY)?"
    r"|DROP\s+TABLE(?:\s+IF\s+EXISTS)?|TRUNCATE(?:\s+TABLE)?)\s+(?:public\.)?\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?",
    re.IGNORECASE,
)
SQL_SELECT_RE = re.compile(r"\bSELECT\b", re.IGNORECASE)
SQL_LIMIT_RE = re.compile(r"\b(?:LIMIT|OFFSET)\s+(?:\$|\?|%|\d|:|@|\{|[a-z_]+)", re.IGNORECASE)
SQL_ONE_ROW_RE = re.compile(r"LIMIT\s+1\b(?!\s*,)", re.IGNORECASE)
SQL_OFFSET_RE = re.compile(r"\bOFFSET\b", re.IGNORECASE)
SQL_ORDER_BY_RE = re.compile(r"\bORDER\s+BY\b", re.IGNORECASE)
TIEBREAKER_COL_RE = re.compile(r"(?:^|[^\w])([a-z_]*id|pk|uuid)\b", re.IGNORECASE)
SQL_LIKE_RE = re.compile(r"\b(I?LIKE)\b", re.IGNORECASE)
SQL_GO_LIKE_UPPER_RE = re.compile(r"\b(?:I?LIKE)\b")
# `LIKE 'A%'`: the whole pattern is written in the query, so no user input is in it.
SQL_LIKE_CONSTANT_RE = re.compile(r"\bI?LIKE\s+[EN]?'(?:[^'%{$?:@]|%(?![svdq(]))*'(?!\s*(?:\|\||\+))", re.IGNORECASE)
# Case-sensitive on purpose: prose and identifiers ("or", "and") must not count as SQL context.
SQL_STRICT_CLAUSE_RE = re.compile(r"\b(?:SELECT|WHERE|HAVING|FROM)\b")
SQL_ESCAPE_RE = re.compile(r"\bESCAPE\b|EscapeLike|escapeLike|escapeWildcard", re.IGNORECASE)

# Hard cap on the characters of one added line that any probe below will inspect.
# Minified bundles and generated blobs would otherwise make every regex pay for megabytes.
MAX_SCAN_LINE_LEN = regex_guard.MAX_LINE_LEN

# A SQL statement must START the string literal (statement position), after comments such as `-- name: GetUser :one`.
# Prose such as "Failed to delete from bucket" therefore never qualifies.
SQL_STMT_START_RE = re.compile(
    r"(?:\s*--[^\n]*\n)*\s*(SELECT\b|INSERT\s+INTO\b|UPDATE\s+[\w.\"`]+\s+SET\b|DELETE\s+FROM\b|WITH\s+(?:RECURSIVE\s+)?\w+[^;()]*(?:\([^()]*\)\s*)?\bAS\b)",
    re.IGNORECASE,
)
SQL_UPPER_KEYWORD_RE = re.compile(r"SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH")
# A part that is added to a query later: `sql += " ORDER BY created_at"`.
SQL_FRAGMENT_RE = re.compile(r"\s*(?:WHERE|AND|OR|SET|FROM|(?:LEFT\s+|INNER\s+)?JOIN|GROUP\s+BY|ORDER\s+BY|HAVING|LIMIT|OFFSET)\b", re.IGNORECASE)
SQL_FROM_RE = re.compile(r"\bFROM\b", re.IGNORECASE)
SQL_VALUE_POSITION_RE = re.compile(r"(?:['%=<>]|\bLIKE|\bBETWEEN|\b(?:IN|VALUES)\s*\([^()]*)\s*$", re.IGNORECASE)
# `'${name.replace(/'/g, "''")}'`, `strings.ReplaceAll(name, "'", "''")`: the escape that SQL defines for a quoted value.
DOUBLED_QUOTES_RE = re.compile(r"""\$?\{?\s*[\w$.()\[\]]{1,80}[(,]\s*(?:/'/g|"'"|'\\'')\s*,\s*(?:"''"|'\\'\\'')""")
DB_CALL_RE = re.compile(
    r"\.(?:execute\w*|exec\w*|query\w*|raw|prepare\w*|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:\w*ctx\w*\s*,\s*)?$",
    re.IGNORECASE,
)
DB_SINK_RE = re.compile(
    r"\b(?:execute\w*|exec\w*|query\w*|queryrow\w*|raw|prepare|\$queryRawUnsafe|\$executeRawUnsafe|sequelize\.query|knex\.raw|sql\.raw)\b",
    re.IGNORECASE,
)
LOGGING_CONTEXT_RE = re.compile(
    r"\b(?:log|logger|logging|slog|zap|logrus|console|toast|snackbar|notify|print|println|printf|panic|fatalf?|warn(?:ing)?)\b",
    re.IGNORECASE,
)
# sql`…`, Prisma.sql`…` and $queryRaw<User[]>`…` pass their values as parameters; `=>` followed by a template is no tag.
TS_TAG_RE = re.compile(r"(?:[\w$]|(?<!=)>)$")
SQL_WRITE_STMT_RE = re.compile(
    r"""\b(?:DELETE\s+FROM\s+[a-zA-Z_"`][a-zA-Z0-9_."`]*|UPDATE\s+[a-zA-Z_"`][a-zA-Z0-9_."`]*\s+SET\b)""",
    re.IGNORECASE,
)
SQL_SAFE_WRITE_CTX_RE = re.compile(r"\b(?:ON\s+(?:DELETE|UPDATE)\b|DO\s+UPDATE\s+SET\b)", re.IGNORECASE)
SQL_WHERE_RE = re.compile(r"\bWHERE\b", re.IGNORECASE)
MAX_WRITE_FINDINGS = 5  # different statements per file
SQL_MARK_RE = re.compile(r"--|/\*|[;'\"`]")

INJECTION_EXTS = (".go", ".py", ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs")
# Files whose strings `statements.strings` can read; in others (heredocs of Ruby and PHP) all text counts as SQL.
STRING_EXTS = INJECTION_EXTS + (".java", ".kt", ".cs", ".rs", ".scala", ".swift")
MIGRATION_EXTS = INJECTION_EXTS + (".sql", ".rb", ".php", ".java", ".kt")

DOWN_MIGRATION_FILE_RE = re.compile(r"(?:^|\.)down\.\w+$", re.IGNORECASE)
PAIRED_DOWN_FILE_RE = re.compile(r"([_-])down(\.\w+)$", re.IGNORECASE)
MIGRATION_UP_MARKER_RE = re.compile(r"^\s*--\s*(?:\+goose\s+up\b|\+migrate\s+up\b|migrate:up\b|\+micrate\s+up\b)", re.IGNORECASE)
MIGRATION_DOWN_MARKER_RE = re.compile(
    r"^\s*--(?:\s*(?:\+goose\s+down\b|\+migrate\s+down\b|migrate:down\b|\+micrate\s+down\b)|[\s=*#-]*rollback[\s:=*#-]*$)", re.IGNORECASE
)
_DIRECTION = r"^\s*(?:(?:export|public|static|default|override|async|suspend|const|let|def|func|fun|function)\s+)*(?:(?:module\.)?exports\.)?"
UP_FUNCTION_RE = re.compile(_DIRECTION + r"(?:up(?:grade)?|change|Up\w*)\s*(?:[(:=]|$)")
DOWN_FUNCTION_RE = re.compile(_DIRECTION + r"(?:down(?:grade)?|Down\w*)\s*(?:[(:=]|$)")


def _cap(text: str) -> str:
    return text if len(text) <= MAX_SCAN_LINE_LEN else text[:MAX_SCAN_LINE_LEN]


def _looks_like_sql(body: str, *, db_sink: bool, require_from: bool) -> bool:
    """True when the literal body *starts* with a SQL statement.

    Without a database sink in the same call, the keyword must be upper case so lower-case prose
    ("Delete from cart failed") is not mistaken for a query.
    """
    m = SQL_STMT_START_RE.match(body)
    if not m:
        return False
    if not db_sink and not SQL_UPPER_KEYWORD_RE.match(m.group(1)):
        return False
    if require_from and m.group(1).upper() == "SELECT":
        return bool(SQL_FROM_RE.search(body, m.end()))
    return True


def _text_before(stmt: Statement, expr: StringExpression) -> str:
    """The code that leads to a string, in the same statement: `rows = cur.execute(`."""
    return stmt.text[max(0, expr.start - 1000) : expr.start].rsplit(";", 1)[-1]


def _injection_line(stmt: Statement, language: str) -> int:
    """The added line of a SQL string that has a value put into its text, or 0."""
    for expr in strings(stmt.text, language):
        if not expr.values or not SQL_STMT_START_RE.match(expr.body):
            continue
        before = _text_before(stmt, expr)
        if LOGGING_CONTEXT_RE.search(before) or (language == "ts" and stmt.text[expr.start] == "`" and TS_TAG_RE.search(before)):
            continue
        in_call = bool(DB_CALL_RE.search(before[-80:]))
        if not _looks_like_sql(expr.body, db_sink=bool(DB_SINK_RE.search(before)), require_from=not in_call):
            continue
        # Outside a database call, `"… FROM t " + where` mostly joins two parts that the program itself wrote.
        for value in expr.values:
            sql_before = expr.text_before(value)[-MAX_SCAN_LINE_LEN:]
            if not (value.inline or in_call or SQL_VALUE_POSITION_RE.search(sql_before)):
                continue
            if sql_before.endswith("'") and DOUBLED_QUOTES_RE.match(stmt.text, value.offset):
                continue
            if stmt.added_line(value.offset):
                return stmt.added_line(expr.start, expr.end)
    return 0


def _split_sql_line(text: str, still_open: str) -> Tuple[List[str], str]:
    """One line of SQL without comments, cut at each `;`, and the delimiter of a string or comment that goes on."""
    pieces = [""]
    i = 0
    while i < len(text):
        if still_open:
            end = text.find(still_open, i)
            stop = len(text) if end < 0 else end + len(still_open)
            if still_open != "*/":
                pieces[-1] += text[i:stop]
            if end < 0:
                # An identifier in double quotes or backticks ends on its line.
                return pieces, still_open if still_open in ("*/", "'") else ""
            i, still_open = stop, ""
            continue
        m = SQL_MARK_RE.search(text, i)
        if m is None:
            pieces[-1] += text[i:]
            break
        pieces[-1] += text[i : m.start()]
        i, mark = m.end(), m.group(0)
        if mark == "--":
            break
        if mark == "/*":
            still_open = "*/"
        elif mark == ";":
            pieces.append("")
        else:
            pieces[-1] += mark
            still_open = mark
    return pieces, still_open


class _Query(NamedTuple):
    """SQL text and where it is: a statement of a .sql file, or a string in `source`."""

    body: str
    source: Statement
    expr: Optional[StringExpression]
    complete: bool  # its end is visible in the hunk

    def added_line(self, start: int, end: int) -> int:
        if self.expr is None:
            return self.source.added_line(start, end)
        return self.source.added_line(self.expr.source_offset(start), self.expr.source_offset(end - 1) + 1)


def _sql_statements(lines: Sequence[Line]) -> Iterator[_Query]:
    """The statements of SQL lines, without comments."""
    current: List[Line] = []
    still_open = ""
    for number, text, added in lines:
        pieces, still_open = _split_sql_line(text, still_open)
        for idx, piece in enumerate(pieces):
            if idx:
                stmt = Statement(current)
                yield _Query(stmt.text, stmt, None, True)
                current = []
            if piece.strip():
                current.append((number, piece, added))
    if current:
        stmt = Statement(current)
        # Nothing follows an added last line; after an unchanged one the file may go on.
        yield _Query(stmt.text, stmt, None, bool(lines[-1][2]))


def _queries(hunk: Dict, fname: str) -> List[_Query]:
    """The SQL in a hunk, in the order of the file."""
    if not fname.endswith(STRING_EXTS):
        found = _sql_statements(new_side(hunk))
        return [q for q in found if fname.endswith(".sql") or SQL_SELECT_RE.search(q.body) or SQL_WRITE_STMT_RE.search(q.body)]
    language = language_of(fname)
    out: List[_Query] = []
    for stmt in statements(hunk, fname):
        for expr in strings(stmt.text, language):
            body = expr.body
            if (SQL_STMT_START_RE.match(body) or SQL_FRAGMENT_RE.match(body)) and not LOGGING_CONTEXT_RE.search(_text_before(stmt, expr)):
                out.append(_Query(body, stmt, expr, expr.closed))
    return out


def _unstable_page_line(queries: Sequence[_Query]) -> int:
    """The added line of the first LIMIT/OFFSET whose query does not end its ORDER BY with a unique column, or 0."""
    before = ""
    for query in queries:
        if query.expr is None or SQL_STMT_START_RE.match(query.body):
            before = ""
        m = SQL_LIMIT_RE.search(query.body)
        text = before + "\n" + (query.body[: m.start()] if m else query.body)
        before = text
        if not m or (SQL_ONE_ROW_RE.match(query.body, m.start()) and not SQL_OFFSET_RE.search(query.body)):
            continue
        if not SQL_FRAGMENT_RE.search(text) and not SQL_SELECT_RE.search(text):
            continue
        order_by = ""
        start = m.start()
        for found in reversed(list(SQL_ORDER_BY_RE.finditer(text))):
            columns = text[found.end() :]
            if columns.count(")") <= columns.count("("):
                order_by = columns
                start = max(0, m.start() - (len(text) - found.start()))
                break
        if TIEBREAKER_COL_RE.search(order_by):
            continue
        line = query.added_line(m.start(), m.end()) or query.added_line(start, m.end())
        if line:
            return line
    return 0


def _unsafe_writes(queries: Sequence[_Query]) -> Iterator[Tuple[int, str]]:
    """The added line and the start of every UPDATE/DELETE that has no WHERE."""
    for idx, query in enumerate(queries):
        for m in SQL_WRITE_STMT_RE.finditer(query.body):
            if SQL_SAFE_WRITE_CTX_RE.search(query.body, max(0, m.start() - 12), m.end()) or SQL_WHERE_RE.search(query.body, m.end()):
                continue
            later = [q.body for q in queries[idx + 1 :]] if query.expr is not None else []
            rest = next((i for i, body in enumerate(later) if SQL_STMT_START_RE.match(body)), len(later))
            if not query.complete or any(SQL_WHERE_RE.search(body) for body in later[:rest]):
                continue
            line = query.added_line(m.start(), m.end())
            if line:
                words = m.group(0).split()
                yield line, " ".join(words[:-1] if words[-1].upper() == "SET" else words)
class _Drop(NamedTuple):
    line: int
    text: str
    hunk: Dict


def _up_sql(hunks: Sequence[Dict]) -> Iterator[Tuple[Dict, List[_Query]]]:
    """The statements of a .sql migration that belong to its *up* direction, for each hunk."""
    in_down = False
    for hunk in hunks:
        lines: List[Line] = []
        for number, text, added in new_side(hunk):
            if MIGRATION_UP_MARKER_RE.match(text):
                in_down = False
            elif MIGRATION_DOWN_MARKER_RE.match(text):
                in_down = True
            elif not in_down:
                lines.append((number, text, added))
        yield hunk, list(_sql_statements(lines)) if lines else []


def _up_calls(hunks: Sequence[Dict], fname: str) -> Iterator[Tuple[Dict, Statement]]:
    """The statements of a migration script that belong to its *up* direction."""
    in_down = False
    for hunk in hunks:
        context = str(hunk.get("context") or "")
        if UP_FUNCTION_RE.match(context) or DOWN_FUNCTION_RE.match(context):
            in_down = bool(DOWN_FUNCTION_RE.match(context))
        for stmt in statements(hunk, fname):
            first = stmt.lines[0][1]
            if DOWN_FUNCTION_RE.match(first):
                in_down = True
            elif UP_FUNCTION_RE.match(first) or (fname.endswith(".py") and first[:1].strip()):
                in_down = False
            if not in_down:
                yield hunk, stmt


def _destructive_matches(text: str) -> List["re.Match[str]"]:
    """Every destructive operation in one SQL statement: `ALTER TABLE t DROP COLUMN a, DROP COLUMN b`."""
    table = ALTER_TABLE_RE.search(text)
    in_alter = list(DESTRUCTIVE_ALTER_RE.finditer(text, table.end())) if table else []
    return sorted([*DESTRUCTIVE_SQL_RE.finditer(text), *in_alter], key=lambda m: m.start())


def _is_down_migration(ctx: ProbeContext, repo: str, fname: str) -> bool:
    """`x.down.sql` or `x/down.sql`; `x_down.sql` only next to `x_up.sql`, because `0008_slow_down.sql` goes up."""
    if DOWN_MIGRATION_FILE_RE.search(Path(fname).name):
        return True
    other_half = PAIRED_DOWN_FILE_RE.sub(r"\1up\2", fname).lower()
    return other_half != fname.lower() and any(
        (repo, other_half) == (str(f.get("repo", "")), str(f.get("filename", "")).lower()) for f in ctx.logic_files
    )


def _read_migration(fname: str, hunks: Sequence[Dict]) -> Tuple[List[str], Optional[_Drop]]:
    """The tables a migration touches on its way up, and its first destructive change.

    `Down` sections and `downgrade()` are destructive on purpose and are skipped.
    """
    tables: List[str] = []
    drop: Optional[_Drop] = None

    def note(hunk: Dict, stmt: Statement, matches: Sequence["re.Match[str]"]) -> None:
        nonlocal drop
        line = next(filter(None, (stmt.added_line(m.start(), m.end()) for m in matches)), 0)
        if line and drop is None:
            drop = _Drop(line, next(text for number, text, _ in stmt.lines if number == line).strip(), hunk)

    if fname.endswith(".sql"):
        for hunk, queries in _up_sql(hunks):
            for query in queries:
                if query.source.added_line():
                    tables.extend(SQL_TABLE_RE.findall(query.body))
                note(hunk, query.source, _destructive_matches(query.source.flat))
        return tables, drop
    for hunk, stmt in _up_calls(hunks, fname):
        text = stmt.flat.split("reverse_sql", 1)[0]
        if "RunSQL" in text:  # its second argument is the way back
            first = next(iter(strings(stmt.text, language_of(fname))), None)
            text = text[: first.end] if first else text
        matches = list(DESTRUCTIVE_CALL_RE.finditer(text)) or _destructive_matches(text)
        if stmt.added_line():
            tables.extend(SQL_TABLE_RE.findall(text))
            tables.extend(table.group(1) for table in (MIGRATION_CALL_TABLE_RE.match(text, m.start()) for m in matches) if table)
        note(hunk, stmt, matches)
    return tables, drop


def _check_migration(ctx: ProbeContext, fentry: Dict, hunks: List[Dict], data_repo: Optional[Dict]) -> None:
    """REV-SQL-DESTRUCTIVE, and what the change means for a data-platform repo of the profile."""
    repo = str(fentry.get("repo", ""))
    fname = str(fentry.get("filename", ""))
    pr_id = str(fentry.get("pr_id", ""))
    found_tables, drop = ([], None) if _is_down_migration(ctx, repo, fname) else _read_migration(fname, hunks)
    tables_touched = sorted(set(found_tables))
    for tbl in tables_touched:
        ctx.changed_symbols.append(("table", tbl, repo, fname))

    data_repo_name = str(data_repo.get("name") or "") if data_repo else ""
    data_repo_dir = ctx.resolve_repo_path(data_repo_name) if data_repo_name else None
    data_cloned = bool(data_repo_dir and data_repo_dir.is_dir())
    plane = str(data_repo.get("plane") or "data") if data_repo else "data"

    if drop:
        found, not_searched = ctx.search_repo(data_repo_name, tables_touched) if data_repo_name else ({}, {})
        hits = list(dict.fromkeys(hit for lines in found.values() for hit in lines))
        if not data_repo_name:
            note = "Verify expand-contract rollout compatibility with running application instances."
        elif hits:
            note = f"{data_repo_name} references found: {', '.join(rk.first_of(hits, 3))}"
        elif not_searched:
            note = f"{data_repo_name} was not searched ({'; '.join(not_searched)}); downstream impact is UNCONFIRMED."
        else:
            note = f"Checked local {data_repo_name}; verify column-level downstream refs."

        ctx.add_finding(
            severity="HIGH",
            confidence=80,
            verification_status="LIKELY",
            pass_name="Cross-repo platform impact" if data_repo_name else "DB Migration Safety",
            rule_id=str(data_repo.get("rule_id") or "REV-SQL-DESTRUCTIVE") if data_repo else "REV-SQL-DESTRUCTIVE",
            category="IMPACT",
            repo=repo,
            filename=fname,
            line=drop.line,
            pr_id=pr_id,
            title=f"Destructive DB schema change in migration ({drop.text[:50]})",
            why=f"Dropping, renaming, retyping or emptying columns or tables can break running pods during zero-downtime rollout. {note}",
            action=(
                f"Verify backward-compatible expand-contract rollout and confirm no {data_repo_name} consumers break before merging."
                if data_repo_name
                else "Verify backward-compatible expand-contract rollout and confirm no running queries depend on the removed/altered column or table."
            ),
            evidence_tier="T2" if not_searched and not hits else "T4",
            snippet=ctx.slice_hunk_snippet(drop.hunk, drop.line),
            draft_comment=(
                f"This migration alters/drops an existing column or table. Have we checked rollout compatibility and whether any {data_repo_name} views/consumers depend on it?"
                if data_repo_name
                else "This migration alters/drops an existing column or table. Have we verified zero-downtime rollout compatibility with running instances?"
            ),
        )
        if data_repo_name:
            ctx.platform_checks.append(
                {
                    "plane": plane,
                    "repo": data_repo_name,
                    "status": "impacted" if hits else ("unconfirmed" if not_searched else "check_needed"),
                    "trigger_file": fname,
                    "detail": note,
                }
            )

    all_added_text = "\n".join(_cap(str(a["text"])) for h in hunks for a in h.get("added", []))
    if (
        data_repo_name
        and not any(pc["trigger_file"] == fname for pc in ctx.platform_checks)
        and ADDITIVE_SQL_RE.search(all_added_text)
    ):
        ctx.platform_checks.append(
            {
                "plane": plane,
                "repo": data_repo_name,
                "status": "unconfirmed" if not data_cloned else "checked_additive",
                "trigger_file": fname,
                "detail": (
                    f"Additive schema change on {', '.join(tables_touched) or fname}. "
                    + (
                        f"{data_repo_name} not cloned locally."
                        if not data_cloned
                        else f"Confirm if new columns need exposure in {data_repo_name}."
                    )
                ),
            }
        )


def _check_pagination(ctx: ProbeContext, fentry: Dict, queries_by_hunk: List[Tuple[Dict, List[_Query]]]) -> None:
    for h, queries in queries_by_hunk:
        line_no = _unstable_page_line(queries)
        if not line_no:
            continue
        ctx.add_finding(
            severity="HIGH",
            pass_name="Correctness",
            rule_id="REV-PAGINATION",
            repo=str(fentry.get("repo", "")),
            filename=str(fentry.get("filename", "")),
            line=line_no,
            pr_id=str(fentry.get("pr_id", "")),
            title="Paged SQL query may lack unique `ORDER BY` tiebreaker",
            why="Paginated queries (LIMIT/OFFSET) must terminate their ORDER BY with a unique tiebreaker (e.g. `id`) to prevent duplicate or skipped rows across pages.",
            action="Confirm the full SQL query ends its ORDER BY with a unique column such as `id`.",
            evidence_tier="T3",
            snippet=ctx.slice_hunk_snippet(h, line_no),
            draft_comment="Does this paged query include a unique tiebreaker (like `id`) at the end of `ORDER BY` to keep pagination stable?",
        )
        return


def _check_like(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    fname = str(fentry.get("filename", ""))
    is_sql_file = fname.endswith(".sql")
    all_added_text = "\n".join(_cap(str(a["text"])) for h in hunks for a in h.get("added", []))
    if SQL_ESCAPE_RE.search(all_added_text):
        return
    for h in hunks:
        hunk_added_text = "\n".join(_cap(str(a["text"])) for a in h.get("added", []))
        if not is_sql_file and not SQL_STRICT_CLAUSE_RE.search(hunk_added_text):
            continue
        for a in h.get("added", []):
            line_txt = _cap(str(a["text"]))
            if is_comment_line(line_txt.strip(), fname):
                continue
            line_txt = SQL_LIKE_CONSTANT_RE.sub("", line_txt)
            if not (SQL_LIKE_RE if is_sql_file else SQL_GO_LIKE_UPPER_RE).search(line_txt) and not re.search(r"\bILIKE\b", line_txt, re.IGNORECASE):
                continue
            ctx.add_finding(
                severity="HIGH",
                pass_name="Security",
                rule_id="REV-LIKE-ESCAPE",
                category="SECURITY",
                confidence=70,
                verification_status="LIKELY",
                repo=str(fentry.get("repo", "")),
                filename=fname,
                line=int(a["line"]),
                pr_id=str(fentry.get("pr_id", "")),
                title="SQL `LIKE`/`ILIKE` without `ESCAPE` wildcard guard",
                why="LIKE/ILIKE queries accepting user input must escape `%`/`_` wildcards and declare `ESCAPE '\\'` to prevent wildcard injection and full-table scan DoS.",
                action="Escape user search terms with a wildcard-escape helper and add `ESCAPE '\\'` to the query.",
                evidence_tier="T3",
                snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                draft_comment="This `LIKE`/`ILIKE` query should escape `%`/`_` wildcards and include `ESCAPE '\\'` to avoid unintended wildcard matching.",
            )
            break


def _check_injection(ctx: ProbeContext, fentry: Dict, hunks: List[Dict]) -> None:
    fname = str(fentry.get("filename", ""))
    language = language_of(fname)
    for h in hunks:
        ln = next((line for line in (_injection_line(stmt, language) for stmt in statements(h, fname)) if line), 0)
        if not ln:
            continue
        ctx.add_finding(
            severity="HIGH",
            pass_name="Security",
            rule_id="REV-SQL-INJECTION",
            category="SECURITY",
            confidence=75,
            verification_status="LIKELY",
            repo=str(fentry.get("repo", "")),
            filename=fname,
            line=ln,
            pr_id=str(fentry.get("pr_id", "")),
            title="Dynamic SQL string interpolation / concatenation (SQL Injection risk)",
            why="Interpolating variables directly into SQL strings (`fmt.Sprintf`, f-strings, `+`, or untagged template literals) exposes SQL injection vulnerabilities.",
            action="Use parameterized placeholders (`$1`, `?`, `:name`) or a vetted typed query builder / tagged SQL template.",
            evidence_tier="T3",
            snippet=ctx.slice_hunk_snippet(h, ln),
            draft_comment="This SQL query interpolates variables directly into the query string. Please switch to parameterized placeholders (`$1`/`?`) to prevent SQL injection.",
        )
        return


def _check_unsafe_write(ctx: ProbeContext, fentry: Dict, queries_by_hunk: List[Tuple[Dict, List[_Query]]]) -> None:
    # One finding for each statement: a finding that somebody dismisses hides all others with its title.
    first: Dict[str, Tuple[int, Dict]] = {}
    for h, queries in queries_by_hunk:
        for ln, write in _unsafe_writes(queries):
            first.setdefault(write, (ln, h))
    others = rk.also_in_lines([ln for ln, _ in list(first.values())[MAX_WRITE_FINDINGS:]])
    for n, (write, (ln, h)) in enumerate(list(first.items())[:MAX_WRITE_FINDINGS], 1):
        ctx.add_finding(
            severity="HIGH",
            pass_name="Data Safety",
            rule_id="REV-SQL-UNSAFE-WRITE",
            category="CORRECTNESS",
            confidence=78,
            verification_status="LIKELY",
            repo=str(fentry.get("repo", "")),
            filename=str(fentry.get("filename", "")),
            line=ln,
            pr_id=str(fentry.get("pr_id", "")),
            title=f"`{write[:80]}` has no visible `WHERE` clause",
            why="Executing `UPDATE` or `DELETE` without a `WHERE` predicate mutates or wipes every row in the table." + (others if n == MAX_WRITE_FINDINGS else ""),
            action="Add an explicit `WHERE` filter (or confirm an intentional full-table migration with a review note).",
            evidence_tier="T4",
            snippet=ctx.slice_hunk_snippet(h, ln),
            draft_comment=f"`{write[:80]}` has no visible `WHERE` clause — please verify it cannot unintentionally modify or delete the whole table.",
        )


def run_impact_probes(ctx: ProbeContext) -> None:
    data_repo: Optional[Dict] = next(
        (
            pr
            for pr in (ctx.profile.get("platform_repos") or [])
            if isinstance(pr, dict) and "L0" in (pr.get("trigger_layers") or [])
        ),
        None,
    )

    for f in ctx.logic_files:
        fname = str(f.get("filename", ""))
        lid = str(f.get("layer_id", ""))
        if lid in ("L7", "L8"):
            continue
        hunks = ctx.get_file_hunks(f)
        if not hunks:
            continue
        if lid == "L0" and fname.endswith(MIGRATION_EXTS):
            _check_migration(ctx, f, hunks, data_repo)
        if (fname.endswith(".sql") or lid == "L4") and not fname.endswith(("_test.go", "_stub.go")):
            queries_by_hunk = [(h, _queries(h, fname)) for h in hunks]
            _check_pagination(ctx, f, queries_by_hunk)
            _check_unsafe_write(ctx, f, queries_by_hunk)
        if fname.endswith((".sql", ".go", ".py", ".ts", ".java", ".kt")) and not fname.endswith("_test.go"):
            _check_like(ctx, f, hunks)
        if fname.endswith(INJECTION_EXTS) and not fname.endswith("_test.go"):
            _check_injection(ctx, f, hunks)
