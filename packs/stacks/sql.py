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


def run_impact_probes(ctx: ProbeContext) -> None:
    data_platform_repos: List[Dict] = [
        pr
        for pr in (ctx.profile.get("platform_repos") or [])
        if isinstance(pr, dict) and "L0" in (pr.get("trigger_layers") or [])
    ]

    for f in ctx.logic_files:
        repo = str(f.get("repo", ""))
        fname = str(f.get("filename", ""))
        lid = str(f.get("layer_id", ""))
        pr_id = str(f.get("pr_id", ""))
        if lid in ("L7", "L8"):
            continue
        hunks = ctx.get_file_hunks(f)
        if not hunks:
            continue
        all_added_text = "\n".join(a["text"] for h in hunks for a in h.get("added", []))

        # 1. Destructive or additive SQL migrations (L0)
        if lid == "L0" and fname.endswith(".sql"):
            tables_touched = sorted(set(SQL_TABLE_RE.findall(all_added_text)))
            for tbl in tables_touched:
                ctx.changed_symbols.append(("table", tbl, repo, fname))

            data_repo = data_platform_repos[0] if data_platform_repos else None
            data_repo_name = str(data_repo.get("name") or "") if data_repo else ""
            data_repo_dir = ctx.resolve_repo_path(data_repo_name) if data_repo_name else None
            data_cloned = bool(data_repo_dir and data_repo_dir.is_dir())
            data_rule_id = (
                str(data_repo.get("rule_id") or "REV-SQL-DESTRUCTIVE")
                if data_repo
                else "REV-SQL-DESTRUCTIVE"
            )

            for h in hunks:
                for a in h.get("added", []):
                    if DESTRUCTIVE_SQL_RE.search(a["text"]):
                        hits: List[str] = []
                        if data_cloned and data_repo_dir is not None:
                            for tbl in tables_touched[:4]:
                                hits.extend(ctx.read_only_grep(data_repo_dir, tbl, max_hits=4))
                        if data_repo_name:
                            note = (
                                f"{data_repo_name} references found: {', '.join(hits[:3])}"
                                if hits
                                else (
                                    f"{data_repo_name} is not cloned locally; downstream impact is UNCONFIRMED."
                                    if not data_cloned
                                    else f"Checked local {data_repo_name}; verify column-level downstream refs."
                                )
                            )
                        else:
                            note = "Verify expand-contract rollout compatibility with running application instances."

                        ctx.add_finding(
                            severity="BLOCKER",
                            pass_name="Cross-repo platform impact" if data_repo_name else "DB Migration Safety",
                            rule_id=data_rule_id,
                            category="IMPACT",
                            repo=repo,
                            filename=fname,
                            line=int(a["line"]),
                            pr_id=pr_id,
                            title=f"Destructive DB schema change in migration ({a['text'].strip()[:50]})",
                            why=f"Dropping/renaming/retyping columns or tables can break running pods during zero-downtime rollout. {note}",
                            action=(
                                f"Verify backward-compatible expand-contract rollout and confirm no {data_repo_name} consumers break before merging."
                                if data_repo_name
                                else "Verify backward-compatible expand-contract rollout and confirm no running queries depend on the removed/altered column or table."
                            ),
                            evidence_tier="T4" if (data_cloned or not data_repo_name) else "T2",
                            snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                            draft_comment=(
                                f"This migration alters/drops an existing column or table. Have we checked rollout compatibility and whether any {data_repo_name} views/consumers depend on it?"
                                if data_repo_name
                                else "This migration alters/drops an existing column or table. Have we verified zero-downtime rollout compatibility with running instances?"
                            ),
                        )
                        if data_repo_name:
                            ctx.platform_checks.append(
                                {
                                    "plane": str(data_repo.get("plane") or "data"),
                                    "repo": data_repo_name,
                                    "status": "impacted" if hits else ("unconfirmed" if not data_cloned else "check_needed"),
                                    "trigger_file": fname,
                                    "detail": note,
                                }
                            )
                        break

            if (
                data_repo_name
                and not any(pc["trigger_file"] == fname for pc in ctx.platform_checks)
                and ADDITIVE_SQL_RE.search(all_added_text)
            ):
                ctx.platform_checks.append(
                    {
                        "plane": str(data_repo.get("plane") or "data"),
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

        # 2. REV-PAGINATION: SQL SELECT + LIMIT/OFFSET without unique ORDER BY tiebreaker
        if (fname.endswith(".sql") or lid == "L4") and not fname.endswith("_test.go") and not fname.endswith("_stub.go"):
            for h in hunks:
                code_added = [
                    a
                    for a in h.get("added", [])
                    if not a["text"].strip().startswith(("//", "--", "/*", "*", "#"))
                ]
                hunk_text = "\n".join(a["text"] for a in code_added)
                if SQL_LIMIT_RE.search(hunk_text) and (fname.endswith(".sql") or SQL_SELECT_RE.search(hunk_text)):
                    om = SQL_ORDER_BY_RE.search(hunk_text)
                    if not om or not TIEBREAKER_COL_RE.search(om.group(1)):
                        line_no = next(
                            (int(a["line"]) for a in code_added if SQL_LIMIT_RE.search(a["text"])),
                            int(h["new_start"]),
                        )
                        ctx.add_finding(
                            severity="HIGH",
                            pass_name="Correctness",
                            rule_id="REV-PAGINATION",
                            repo=repo,
                            filename=fname,
                            line=line_no,
                            pr_id=pr_id,
                            title="Paged SQL query may lack unique `ORDER BY` tiebreaker",
                            why="Paginated queries (LIMIT/OFFSET) must terminate their ORDER BY with a unique tiebreaker (e.g. `id`) to prevent duplicate or skipped rows across pages.",
                            action="Confirm the full SQL query ends its ORDER BY with a unique column such as `id`.",
                            evidence_tier="T3",
                            snippet=ctx.slice_hunk_snippet(h, line_no),
                            draft_comment="Does this paged query include a unique tiebreaker (like `id`) at the end of `ORDER BY` to keep pagination stable?",
                        )
                        break

        # 3. REV-LIKE-ESCAPE: LIKE/ILIKE without ESCAPE wildcard guard
        if fname.endswith((".sql", ".go", ".py", ".ts", ".java", ".kt")) and not fname.endswith("_test.go"):
            is_sql_file = fname.endswith(".sql")
            for h in hunks:
                hunk_added_text = "\n".join(a["text"] for a in h.get("added", []))
                has_sql_ctx = is_sql_file or bool(SQL_CLAUSE_RE.search(hunk_added_text))
                for a in h.get("added", []):
                    line_txt = str(a["text"])
                    if line_txt.strip().startswith(("//", "--", "/*", "*", "#")):
                        continue
                    matched_like = (
                        bool(SQL_LIKE_RE.search(line_txt))
                        if is_sql_file
                        else (
                            bool(SQL_GO_LIKE_UPPER_RE.search(line_txt))
                            or (has_sql_ctx and bool(re.search(r"\bILIKE\b", line_txt, re.IGNORECASE)))
                        )
                    )
                    if matched_like and not SQL_ESCAPE_RE.search(all_added_text):
                        ctx.add_finding(
                            severity="CRITICAL",
                            pass_name="Security",
                            rule_id="REV-LIKE-ESCAPE",
                            category="SECURITY",
                            repo=repo,
                            filename=fname,
                            line=int(a["line"]),
                            pr_id=pr_id,
                            title="SQL `LIKE`/`ILIKE` without `ESCAPE` wildcard guard",
                            why="LIKE/ILIKE queries accepting user input must escape `%`/`_` wildcards and declare `ESCAPE '\\'` to prevent wildcard injection and full-table scan DoS.",
                            action="Escape user search terms with a wildcard-escape helper and add `ESCAPE '\\'` to the query.",
                            evidence_tier="T3",
                            snippet=ctx.slice_hunk_snippet(h, int(a["line"])),
                            draft_comment="This `LIKE`/`ILIKE` query should escape `%`/`_` wildcards and include `ESCAPE '\\'` to avoid unintended wildcard matching.",
                        )
                        break

        # 4. REV-SQL-INJECTION: dynamic string interpolation/concatenation inside SQL queries
        if fname.endswith((".go", ".py", ".ts", ".tsx", ".js", ".jsx")) and not fname.endswith("_test.go"):
            inj_rx = (
                SQL_INJ_GO_RE
                if fname.endswith(".go")
                else (SQL_INJ_PY_RE if fname.endswith(".py") else SQL_INJ_TS_RE)
            )
            found_sqli = False
            for h in hunks:
                for a in h.get("added", []):
                    line_txt = str(a["text"])
                    if line_txt.strip().startswith(("//", "--", "/*", "*", "#")):
                        continue
                    if inj_rx.search(line_txt):
                        ln = int(a["line"])
                        ctx.add_finding(
                            severity="BLOCKER",
                            pass_name="Security",
                            rule_id="REV-SQL-INJECTION",
                            category="SECURITY",
                            confidence=96,
                            verification_status="PROVEN",
                            repo=repo,
                            filename=fname,
                            line=ln,
                            pr_id=pr_id,
                            title="Dynamic SQL string interpolation / concatenation (SQL Injection risk)",
                            why="Interpolating variables directly into SQL strings (`fmt.Sprintf`, f-strings, `+`, or untagged template literals) exposes SQL injection vulnerabilities.",
                            action="Use parameterized placeholders (`$1`, `?`, `:name`) or a vetted typed query builder / tagged SQL template.",
                            evidence_tier="T4",
                            snippet=ctx.slice_hunk_snippet(h, ln),
                            draft_comment="This SQL query interpolates variables directly into the query string. Please switch to parameterized placeholders (`$1`/`?`) to prevent SQL injection.",
                        )
                        found_sqli = True
                        break
                if found_sqli:
                    break

        # 5. REV-SQL-UNSAFE-WRITE: UPDATE/DELETE without WHERE clause in SQL / L4
        if (fname.endswith(".sql") or lid == "L4") and not fname.endswith(("_test.go", "_stub.go")):
            found_unsafe_write = False
            for h in hunks:
                added_list = list(h.get("added", []))
                for idx_a, a in enumerate(added_list):
                    line_txt = str(a["text"])
                    if line_txt.strip().startswith(("//", "--", "/*", "*", "#")):
                        continue
                    if SQL_WRITE_STMT_RE.search(line_txt) and not SQL_SAFE_WRITE_CTX_RE.search(line_txt):
                        window = "\n".join(str(x["text"]) for x in added_list[idx_a : idx_a + 7])
                        if not re.search(r"\bWHERE\b", window, re.IGNORECASE):
                            ln = int(a["line"])
                            ctx.add_finding(
                                severity="CRITICAL",
                                pass_name="Data Safety",
                                rule_id="REV-SQL-UNSAFE-WRITE",
                                category="CORRECTNESS",
                                confidence=92,
                                verification_status="PROVEN",
                                repo=repo,
                                filename=fname,
                                line=ln,
                                pr_id=pr_id,
                                title="SQL `UPDATE`/`DELETE` statement appears to lack a `WHERE` clause",
                                why="Executing `UPDATE` or `DELETE` without a `WHERE` predicate mutates or wipes every row in the table.",
                                action="Add an explicit `WHERE` filter (or confirm an intentional full-table migration with a review note).",
                                evidence_tier="T4",
                                snippet=ctx.slice_hunk_snippet(h, ln),
                                draft_comment="This `UPDATE`/`DELETE` has no visible `WHERE` clause — please verify it cannot unintentionally modify or delete the whole table.",
                            )
                            found_unsafe_write = True
                            break
                if found_unsafe_write:
                    break
