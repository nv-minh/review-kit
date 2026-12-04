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
import json
import sys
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


def check_fail_on_gate(board: Dict[str, Any], fail_on: str) -> Tuple[bool, int]:
    """Return `(failed, matching_count)` for a severity threshold (`none|blocker|critical|high|medium|low`)."""
    thresh = str(fail_on or "none").strip().upper()
    if not thresh or thresh == "NONE":
        return False, 0
    if thresh not in rk.SEVERITY_RANK:
        raise rk.ReviewKitError(f"invalid --fail-on severity: {fail_on!r} (expected none|blocker|critical|high|medium|low)")
    cutoff = rk.SEVERITY_RANK[thresh]
    hits = [
        f
        for f in (board.get("findings") or [])
        if isinstance(f, dict) and rk.SEVERITY_RANK.get(str(f.get("severity") or "LOW").upper(), 9) <= cutoff
    ]
    return bool(hits), len(hits)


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

    lines: List[str] = [
        f"## {brand} — {board.get('title') or board.get('review_id') or 'PR Review'}",
        "",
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
        lines.append(f"- **Dual Scorecard:** Code Quality {cq_str} · Business Accuracy {biz_str}")

    secp = board.get("security_posture") or {}
    if secp and (secp.get("total_security_findings") or secp.get("triggers")):
        cwes = ", ".join(f"`{k}`×{v}" for k, v in list((secp.get("cwe_counts") or {}).items())[:5])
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
        for item in hmc[:5]:
            lines.append(f"- [ ] {item}")

    lines.extend(["", f"### Verified Findings ({len(findings)})"])
    if not findings:
        lines.append("_No blocking or quality findings reported._")
    else:
        lines.append("| Sev | Cat | Location | Finding | Action |")
        lines.append("|---|---|---|---|---|")
        for f in findings[:max_findings]:
            sev = str(f.get("severity") or "MEDIUM")
            icon = _SEV_ICON.get(sev, "•")
            dtag = f" `{f['delta_status']}`" if f.get("delta_status") else ""
            cat = str(f.get("category") or "QUALITY")
            loc = f"`{f.get('repo', '')}/{f.get('file', '')}:{f.get('line', 1)}`"
            title = str(f.get("title") or "").replace("|", "\\|")
            sec_meta = " ".join(
                f"`{tok}`" for tok in (f.get("cwe"), f.get("owasp"), f.get("scanner")) if tok and str(tok) != "builtin"
            )
            if sec_meta:
                title = f"{title} ({sec_meta})"
            action = str(f.get("draft_comment") or f.get("action") or "").replace("|", "\\|").replace("\n", " ")[:180]
            lines.append(f"| {icon} **{sev}**{dtag} | `{cat}` | {loc} | {title} | {action} |")
        if len(findings) > max_findings:
            lines.append(f"\n_... +{len(findings) - max_findings} additional finding(s) omitted._")

    if resolved:
        lines.extend(["", f"### Resolved Since Previous Round ({len(resolved)})"])
        for r in resolved[:15]:
            lines.append(
                f"- ~~`[{r.get('severity', 'MEDIUM')}]` `{r.get('repo', '')}/{r.get('file', '')}:{r.get('line', 1)}` — {r.get('title', '')}~~ ({r.get('resolution_hint', 'resolved')})"
            )

    tour = board.get("reading_tour") or []
    if tour:
        lines.extend(["", "### Guided Reading Tour"])
        for st in tour[:8]:
            lines.append(
                f"{st.get('stop_no', '?')}. **[{st.get('layer_id', '')}] {st.get('title', '')}** "
                f"(`{st.get('real_loc', 0)} LOC`, highest: `{st.get('highest_severity', 'CLEAN')}`)"
            )

    lines.append("")
    return "\n".join(lines)
