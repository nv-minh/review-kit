#!/usr/bin/env python3
"""CI & Reporting Exporters (GitHub-Flavored Markdown + SARIF 2.1.0 + Exit Gate).

Consumes a validated `review-kit.board.v1` JSON and emits:
  - `--format markdown`: crisp PR summary for GitHub PR comments, Slack, or Jira
  - `--format sarif`: SARIF 2.1.0 JSON for GitHub Code Scanning / VS Code SARIF Viewer / CI
  - `--fail-on blocker|critical|high|medium`: deterministic CI exit code (`1` on violation)

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from urllib.parse import quote
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import __version__ as RK_VERSION
from core import cwe_catalog as cwe_cat
from core import rk_common as rk

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_SEV_TO_SARIF_LEVEL = {
    "BLOCKER": "error",
    "CRITICAL": "error",
    "HIGH": "warning",
    "MEDIUM": "warning",
    "LOW": "note",
}

_SEV_ICON = {
    "BLOCKER": "🚫",
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
}


def _parse_line(value: Any, default: int = 1) -> int:
    """First positive integer in `value` ("12", 12, "10-12" -> 10); `default` when none."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value if value >= 1 else default
    m = re.search(r"\d+", str(value if value is not None else ""))
    if not m:
        return default
    return max(1, int(m.group(0)))


def _safe_int(value: Any) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return 0


def _line_hash(f: Dict[str, Any], uri: str, line_no: int, seen: Dict[str, int]) -> str:
    """`primaryLocationLineHash` in the GitHub `<hash>:<occurrence>` convention.

    The hash covers rule, file and the line content (snippet when present, else title + line), so
    findings of one rule in one file stay distinct and survive unrelated edits above them. The
    occurrence suffix separates identical contents.
    """
    rid = str(f.get("rule_id") or f.get("id") or "RK-FINDING").strip().upper()
    content = str(f.get("snippet") or "").strip() or f"{f.get('title') or ''}@{line_no}"
    digest = hashlib.sha256(f"{rid}\x00{uri}\x00{content}".encode("utf-8")).hexdigest()[:32]
    seen[digest] = seen.get(digest, 0) + 1
    return f"{digest}:{seen[digest]}"


def check_fail_on_gate(board: Dict[str, Any], fail_on: str) -> Tuple[bool, int]:
    """Return `(failed, matching_count)` for a severity threshold (`none|blocker|critical|high|medium|low`)."""
    thresh = str(fail_on or "none").strip().upper()
    if not thresh or thresh == "NONE":
        return False, 0
    if thresh not in rk.SEVERITY_RANK:
        raise rk.ReviewKitError(f"invalid --fail-on severity: {fail_on!r} (expected none|blocker|critical|high|medium|low)")
    cutoff = rk.SEVERITY_RANK[thresh]
    # Fail closed: a severity value we do not recognise counts as the most severe, never as "below the bar".
    hits = [
        f
        for f in (board.get("findings") or [])
        if isinstance(f, dict) and rk.SEVERITY_RANK.get(str(f.get("severity") or "LOW").strip().upper(), -1) <= cutoff
    ]
    return bool(hits), len(hits)


def _more(rows: Sequence[Any], shown: int) -> List[str]:
    """The last line of a list that has more rows than it shows."""
    return [f"- _+{len(rows) - shown} more in the Cockpit_"] if len(rows) > shown else []


def _questions(board: Dict[str, Any]) -> List[str]:
    """What the reviewer can ask the author, in the language of the page."""
    is_en = str((board.get("project_brand") or {}).get("ui_lang") or "vi").lower().startswith("en")
    first, second = ("draft_en", "question_vi") if is_en else ("question_vi", "draft_en")
    rows = []
    for q in (board.get("ticket_brief") or {}).get("reviewer_questions") or []:
        text = " ".join(str(q.get(first) or q.get(second) or "").split()) if isinstance(q, dict) else ""
        if text:
            rows.append(f"- **{q.get('priority') or 'MEDIUM'}** {text}" + (f" ({q['source_ref']})" if q.get("source_ref") else ""))
    return rows


def _description(board: Dict[str, Any]) -> List[str]:
    """Whether the author says what the diff does, as `rk-brief` found."""
    said = ((board.get("ticket_brief") or {}).get("tech_summary") or {}).get("author_intent_vs_diff") or {}
    if not said.get("status"):
        return []
    both = [f"{name}: {' '.join(str(said[key]).split())}" for name, key in (("Description", "pr_claimed"), ("Diff", "diff_actual")) if said.get(key)]
    return [f"- **Description vs. diff:** `{said['status']}`" + (f". {' '.join(both)}" if both and said["status"] == "DRIFT_DETECTED" else "")]


# What the headline counts as open, the worst first. Of the cases and the fields, only those are open where the code differs.
_OPEN_STATUSES = ("MISSING", "GAP", "DRIFT", "PARTIAL", "SCOPE_CREEP", "UNVERIFIABLE")


def _open_points(board: Dict[str, Any]) -> List[str]:
    """Where the change is not as its documents say, or where nobody could compare the two. The headline has only their number."""

    def rows(table: str, *statuses: str) -> List[Dict[str, Any]]:
        return [row for row in board.get(table) or [] if isinstance(row, dict) and row.get("status") in statuses]

    points = [
        *((row, row.get("req_id"), row.get("requirement") or row.get("title"), "") for row in rows("spec_coverage", *_OPEN_STATUSES)),
        *((row, row.get("rule_id"), f"{row.get('input_condition') or ''}: {row.get('spec_expected') or ''}", row.get("code_actual")) for row in rows("business_truth_table", "MISSING", "DRIFT")),
        *((row, row.get("screen_item"), row.get("required_spec"), row.get("code_mapping")) for row in rows("field_mapping_checks", "MISSING", "DRIFT")),
    ]
    lines = []
    for row, name, said, in_code in sorted(points, key=lambda point: _OPEN_STATUSES.index(point[0]["status"])):
        what = rk.shorten(" ".join(f"{name or ''}: {said or ''}".split()).strip(": "), 160)
        code = f". In the code: {rk.shorten(' '.join(str(in_code).split()), 100)}" if in_code else ""
        place = f" ({row['source_ref']})" if row.get("source_ref") else ""
        findings = ", ".join(rk.as_str_list(row.get("finding_ids")))
        lines.append(f"- **{row['status']}** {what}{code}{place}" + (f" See {findings}." if findings else ""))
    return ["", f"### Open Points of the Spec ({len(lines)})", *lines[:8], *_more(lines, 8)] if lines else []


def _unread(board: Dict[str, Any]) -> List[str]:
    """The documents of the change that nobody could read, by reason. The Cockpit also has those that only a document around it links."""
    unread = [doc for doc in board.get("spec_sources") or [] if doc.get("status") == "unavailable" and doc.get("from") != "background"]
    names = [(str(doc.get("title") or ""), str(doc.get("ref") or "")) for doc in unread]
    told = rk.by_reason((f"[{title}]({ref})" if title not in ("", ref) else ref, doc.get("note")) for doc, (title, ref) in zip(unread, names))
    rows = [f"- {reason}: {', '.join(rk.first_of(docs, 5))}" for reason, docs in told]
    return ["", f"### Documents That Nobody Read ({len(unread)})", *rows[:15], *_more(rows, 15)] if rows else []


def export_markdown(board: Dict[str, Any], *, max_findings: int = 30) -> str:
    """Render a concise GitHub-Flavored Markdown review summary."""
    brand = (board.get("project_brand") or {}).get("name") or "Review Kit"
    verdict = board.get("verdict") or {}
    summary = board.get("summary") or {}
    sc = board.get("scorecards") or {}
    cq = sc.get("code_quality") or {}
    biz = sc.get("business_accuracy") or {}
    delta = board.get("delta_summary") or {}
    findings = [f for f in (board.get("findings") or []) if isinstance(f, dict)]
    resolved = [r for r in (board.get("resolved_findings") or []) if isinstance(r, dict)]
    prs = [p for p in (board.get("prs") or []) if isinstance(p, dict)]
    brief = board.get("ticket_brief") or {}

    lines: List[str] = [
        f"## {brand} — {board.get('title') or board.get('review_id') or 'PR Review'}",
        "",
        *([f"- **Change:** {' '.join(str(brief['one_liner']).split())}"] if brief.get("one_liner") else []),
        *_description(board),
        f"- **Verdict:** `{verdict.get('status', 'UNKNOWN')}` — {verdict.get('headline', '')}",
        f"- **Scope:** {summary.get('prod_loc', summary.get('real_loc', 0)):,} prod LOC · "
        f"{summary.get('logic_files', 0)} logic file(s) · "
        f"{summary.get('noise_stripped_pct', 0)}% generated noise stripped · "
        f"~{summary.get('est_review_minutes', 0)} min",
    ]
    if prs:
        pr_refs = ", ".join(
            f"[`{p.get('id', '')}`]({p['url']})" if p.get("url") else f"`{p.get('id', '')}`"
            for p in prs
        )
        lines.append(f"- **PR(s):** {pr_refs}")

    if cq or biz:
        cq_str = f"**{cq.get('score', '—')}/100** (`{cq.get('grade', '—')}`)" if cq else "—"
        biz_str = (
            f"**{biz.get('score', '—')}/100** (`{biz.get('status', 'NO_SPEC')}`)"
            if biz and biz.get("score") is not None
            else f"`{(biz or {}).get('status', 'NO_SPEC')}`"
        )
        aside = (biz or {}).get("out_of_scope_reqs")
        note = f", without {aside} requirement(s) that `rk-biz` calls not about this change" if aside else ""
        lines.append(f"- **Dual Scorecard:** Code Quality {cq_str} · Business Accuracy {biz_str}{note}")

    secp = board.get("security_posture") or {}
    if secp and (secp.get("total_security_findings") or secp.get("triggers")):
        cwes = ", ".join(rk.first_of([f"`{k}`×{v}" for k, v in (secp.get("cwe_counts") or {}).items()], 5))
        sc_ran = ", ".join(
            str(s.get("scanner"))
            for s in (secp.get("scanners") or [])
            if isinstance(s, dict) and str(s.get("status") or "").startswith("ran")
        ) or "builtin-diff-sec"
        lines.append(
            f"- **Security Posture:** **{secp.get('total_security_findings', 0)}** finding(s) · "
            f"Surface `{secp.get('surface_score', 0)}/100` · Scanners: `{sc_ran}`"
            + (f" · CWEs: {cwes}" if cwes else "")
        )

    if delta:
        lines.append(
            f"- **Round-2+ Delta (vs `{delta.get('previous_review_id', '')}`):** "
            f"**{delta.get('resolved_count', 0)}** resolved · "
            f"**{delta.get('still_open_count', 0)}** still open · "
            f"**{delta.get('new_count', 0)}** new"
            + (f" ({delta.get('new_commits', 0)} new commit(s))" if delta.get("new_commits") else "")
        )

    hmc = verdict.get("human_must_check") or []
    if hmc:
        lines.extend(["", "### Human Must-Check"])
        lines += [*(f"- [ ] {item}" for item in hmc[:5]), *_more(hmc, 5)]

    questions = _questions(board)
    if questions:
        lines.extend(["", "### Questions for the Author", *questions[:5], *_more(questions, 5)])
    lines.extend(_open_points(board))
    lines.extend(_unread(board))

    lines.extend(["", f"### Verified Findings ({len(findings)})"])
    if not findings:
        lines.append("_No blocking or quality findings reported._")
    else:
        lines.append("| ID | Sev | Cat | Location | Finding | Action |")
        lines.append("|---|---|---|---|---|---|")
        for f in findings[:max_findings]:
            sev = str(f.get("severity") or "MEDIUM")
            icon = _SEV_ICON.get(sev, "•")
            dtag = (f" (judge: {f['judge_severity']})" if f.get("judge_severity") else "") + (f" `{f['delta_status']}`" if f.get("delta_status") else "")
            cat = str(f.get("category") or "QUALITY")
            loc = rk.table_cell(", ".join(f"`{place}`" for place in (f"{f.get('repo', '')}/{f.get('file', '')}:{f.get('line', 1)}", *rk.as_str_list(f.get("also_in")))))
            why = rk.shorten(" ".join(str(f.get("why") or "").split()), 200) if rk.SEVERITY_RANK.get(sev, 9) <= rk.SEVERITY_RANK["HIGH"] else ""
            title = rk.table_cell(f"{f.get('title')}: {why}" if why else f.get("title"))
            sec_meta = " ".join(
                f"`{tok}`" for tok in (f.get("cwe"), f.get("owasp"), f.get("scanner")) if tok and str(tok) != "builtin"
            )
            if sec_meta:
                title = f"{title} ({sec_meta})"
            action = rk.table_cell(f"Disproved: {f.get('challenge_note')}" if f.get("disproved") else f.get("draft_comment") or f.get("action"), 180)
            lines.append(f"| `{f.get('id', '')}` | {icon} **{sev}**{dtag} | `{cat}` | {loc} | {title} | {action} |")
        if len(findings) > max_findings:
            lines.append(f"\n_... +{len(findings) - max_findings} additional finding(s) omitted._")
    folded = [f"{' '.join(str(f.get('title') or '').split())} (`{f.get('file', '')}:{f.get('line', 1)}`)" for f in (board.get("low_omitted") or [])[:5]]
    if board.get("low_omitted_count"):
        rest = int(board["low_omitted_count"]) - len(folded)
        lines.append(f"\n{board['low_omitted_count']} more LOW remarks: {', '.join([*folded, *([f'+{rest}'] if rest > 0 else [])])}")

    if resolved:
        lines.extend(["", f"### Resolved Since Previous Round ({len(resolved)})"])
        for r in resolved[:15]:
            title = " ".join(str(r.get("title") or "").split())
            lines.append(
                f"- ~~`[{r.get('severity', 'MEDIUM')}]` `{r.get('repo', '')}/{r.get('file', '')}:{r.get('line', 1)}` — {title}~~ ({r.get('resolution_hint', 'resolved')})"
            )
        lines += _more(resolved, 15)

    tour = board.get("reading_tour") or []
    if tour:
        lines.extend(["", "### Guided Reading Tour"])
        for st in tour[:8]:
            lines.append(
                f"{st.get('stop_no', '?')}. **[{st.get('layer_id', '')}] {st.get('title', '')}** "
                f"(`{st.get('real_loc', 0)} LOC`, highest: `{st.get('highest_severity', 'CLEAN')}`)"
            )
        lines += _more(tour, 8)

    lines.append("")
    return "\n".join(lines)


def export_sarif(board: Dict[str, Any], *, prefix_repo: Optional[bool] = None) -> Dict[str, Any]:
    """Convert a validated `review-kit.board.v1` JSON into standard SARIF 2.1.0.

    For single-repo boards, emits repo-relative `artifactLocation.uri` (`src/app.py`)
    so GitHub Code Scanning maps annotations cleanly onto PR diff lines.
    Automatically prefixes `{repo}/` for multi-repo boards (or when `prefix_repo=True`).
    """
    findings = [f for f in (board.get("findings") or []) if isinstance(f, dict)]
    prs = [p for p in (board.get("prs") or []) if isinstance(p, dict)]
    distinct_repos = {
        str(x.get("repo") or "").strip()
        for x in (*prs, *findings)
        if str(x.get("repo") or "").strip()
    }
    should_prefix = (len(distinct_repos) > 1) if prefix_repo is None else bool(prefix_repo)
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    hash_seen: Dict[str, int] = {}

    def physical(repo: str, file: str, line: int) -> Dict[str, Any]:
        path = f"{repo}/{file}" if should_prefix and repo and file and not file.startswith("(") else file or "(slice)"
        return {"artifactLocation": {"uri": quote(path, safe="/")}, "region": {"startLine": line}}

    for f in findings:
        rid = str(f.get("rule_id") or f.get("id") or "RK-FINDING").strip()
        sev = str(f.get("severity") or "MEDIUM").upper()
        level = _SEV_TO_SARIF_LEVEL.get(sev, "warning")
        cat = str(f.get("category") or rk.infer_finding_category(f))

        if rid not in rules_map:
            tags = [cat.lower(), sev.lower(), "review-kit"]
            rprops: Dict[str, Any] = {"category": cat, "tags": tags}
            cwe = cwe_cat.normalize_cwe(f.get("cwe"))
            if cat == "SECURITY":
                if "security" not in tags:
                    tags.append("security")
                rprops["security-severity"] = cwe_cat.security_severity_score(f)
            if cwe:
                ctag = cwe_cat.cwe_to_sarif_tag(cwe)
                if ctag and ctag not in tags:
                    tags.append(ctag)
                if cwe not in tags:
                    tags.append(cwe)
            if f.get("owasp"):
                otag = f"OWASP-{f['owasp']}"
                if otag not in tags:
                    tags.append(otag)
            rules_map[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": str(f.get("title") or rid)[:140]},
                "fullDescription": {"text": str(f.get("why") or f.get("title") or rid)},
                "defaultConfiguration": {"level": level},
                "properties": rprops,
            }

        line_no = _parse_line(f.get("line"))
        here = physical(str(f.get("repo") or "").strip(), str(f.get("file") or "").strip(), line_no)
        others = [rk.place_of(place[0]) for place in rk.findings_by_place(f)[1:]]
        msg_parts = [str(f.get("title") or "")]
        if f.get("why"):
            msg_parts.append(str(f["why"]))
        if others:
            msg_parts.append(f"Also in: {', '.join(rk.also_in(f))}")
        if f.get("action"):
            msg_parts.append(f"Action: {f['action']}")

        res: Dict[str, Any] = {
            "ruleId": rid,
            "level": level,
            "message": {"text": " — ".join(p for p in msg_parts if p)},
            "locations": [{"physicalLocation": here}],
            **({"relatedLocations": [{"id": n, "physicalLocation": physical(repo, file, max(1, line))} for n, (repo, file, line) in enumerate(others, 1)]} if others else {}),
            "partialFingerprints": {
                "primaryLocationLineHash": _line_hash(f, here["artifactLocation"]["uri"], line_no, hash_seen),
                "reviewKitFingerprint/v1": rk.compute_finding_fingerprint(f),
            },
            "properties": {
                "finding_id": str(f.get("id") or ""),
                "severity": sev,
                "category": cat,
                "confidence": _safe_int(f.get("confidence")),
                "evidence_tier": str(f.get("evidence_tier") or "T1"),
                "verification_status": str(f.get("verification_status") or "UNVERIFIED"),
            },
        }
        if f.get("delta_status"):
            res["properties"]["delta_status"] = f["delta_status"]
        if f.get("cwe"):
            res["properties"]["cwe"] = str(f["cwe"])
        if f.get("owasp"):
            res["properties"]["owasp"] = str(f["owasp"])
        if f.get("scanner"):
            res["properties"]["scanner"] = str(f["scanner"])
        if f.get("exploit_scenario"):
            res["properties"]["exploit_scenario"] = str(f["exploit_scenario"])
        results.append(res)

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Review Kit",
                        "version": RK_VERSION,
                        "informationUri": "https://github.com/nv-minh/review-kit",
                        "rules": list(rules_map.values()),
                    }
                },
                "automationDetails": {
                    "id": str(board.get("review_id") or "review-kit"),
                },
                "results": results,
            }
        ],
    }


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Export a validated Review Kit board to Markdown or SARIF 2.1.0 with optional CI fail-on gate."
    )
    ap.add_argument("json_path", help="Path to review-kit.board.v1 JSON")
    ap.add_argument("--format", choices=["markdown", "sarif"], default="markdown", help="Export format (default: markdown)")
    ap.add_argument("--prefix-repo", action="store_true", help="Always prefix SARIF artifact URIs with `{repo}/` even for single-repo boards")
    ap.add_argument("--out", help="Destination output file (default: stdout)")
    ap.add_argument(
        "--fail-on",
        choices=["none", "blocker", "critical", "high", "medium", "low"],
        default="none",
        help="Exit 1 if any finding meets or exceeds this severity (default: none)",
    )
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    board = rk.load_json_object(args.json_path, "board JSON")
    if not rk._schema_matches(board.get("schema"), "board"):
        raise rk.ReviewKitError(f"expected review-kit.board.v1 JSON, got schema={board.get('schema')!r}")

    if args.format == "sarif":
        out_text = json.dumps(
            export_sarif(board, prefix_repo=True if args.prefix_repo else None),
            ensure_ascii=False,
            indent=2,
        ) + "\n"
    else:
        out_text = export_markdown(board)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(out_text, encoding="utf-8")
        print(f"exported ({args.format}): {out_path}")
    else:
        print(out_text, end="" if out_text.endswith("\n") else "\n")

    failed, count = check_fail_on_gate(board, args.fail_on)
    if failed:
        sys.stderr.write(
            f"CI gate FAILED: {count} finding(s) at or above severity {args.fail_on.upper()}\n"
        )
        return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
