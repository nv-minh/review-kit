#!/usr/bin/env python3
"""Fail-closed HTML Board Renderer & Lavish Launcher for Review Kit v3.

Consumes either:
  - `review-kit.triage.v1` (or legacy `mint-triage-board.v1`) -> `assets/triage-template.html`
  - `review-kit.board.v1` (or legacy `mint-review-board.v1`) -> `assets/cockpit-template.html`

Writes a self-contained portable HTML artifact under `$REVIEW_KIT_STATE_DIR/boards/`
(or `--out <path>`) and optionally opens/reopens it in Lavish Editor via `lavish-axi`.
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

if str(Path(__file__).resolve().parent.parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import profile_loader as pl
from core import rk_common as rk

DATA_SLOT = "<!-- MINT_REVIEW_DATA_SLOT -->"
ALT_DATA_SLOT = "<!-- REVIEW_KIT_DATA_SLOT -->"
MAX_INLINE_IMG_BYTES = 1_500_000
ALLOWED_IMG_EXTS = {".png", ".jpg", ".jpeg", ".webp"}


def _detect_image_mime(raw: bytes) -> Optional[str]:
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


def _is_under_allowed_roots(path: Path, roots: Sequence[Path]) -> bool:
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return False
    for r in roots:
        try:
            r_res = r.resolve(strict=False)
            if resolved == r_res or str(resolved).startswith(str(r_res) + os.sep):
                return True
        except OSError:
            continue
    return False


def _default_allowed_roots(rules: Optional[Dict[str, Any]] = None) -> List[Path]:
    roots = [
        rk.KIT_ROOT,
        pl.get_state_dir(),
        Path(tempfile.gettempdir()),
    ]
    ws = pl.get_workspace_root(rules or {})
    if ws is not None:
        roots.append(ws / ".lavish")
        roots.append(ws / "data")
    return roots


def _inline_figma_screenshots(
    payload: Dict[str, Any],
    *,
    allowed_roots: Optional[Sequence[Path]] = None,
    rules: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Safely inline local Figma PNG/JPG/WEBP thumbnails as data URIs (path- & magic-byte-verified)."""
    tb = payload.get("ticket_brief")
    if not isinstance(tb, dict):
        return payload
    bz = tb.get("biz_summary")
    if not isinstance(bz, dict):
        return payload
    highlights = bz.get("ui_figma_highlights")
    if not isinstance(highlights, list) or not highlights:
        return payload

    roots = list(allowed_roots) if allowed_roots is not None else _default_allowed_roots(rules)
    candidates: List[Tuple[int, str]] = []
    for idx, fg in enumerate(highlights):
        if not isinstance(fg, dict) or fg.get("screenshot_data_uri"):
            continue
        sp = str(fg.get("screenshot_path") or "").strip()
        if not sp:
            continue
        p = Path(sp)
        if p.suffix.lower() not in ALLOWED_IMG_EXTS or not p.is_file():
            continue
        if not _is_under_allowed_roots(p, roots):
            continue
        try:
            raw = p.read_bytes()
            if not (0 < len(raw) <= MAX_INLINE_IMG_BYTES):
                continue
            mime = _detect_image_mime(raw)
            if not mime:
                continue
            candidates.append((idx, f"data:{mime};base64,{base64.b64encode(raw).decode('ascii')}"))
        except Exception:
            continue

    if not candidates:
        return payload

    cloned = copy.deepcopy(payload)
    for idx, uri in candidates:
        cloned["ticket_brief"]["biz_summary"]["ui_figma_highlights"][idx]["screenshot_data_uri"] = uri
    return cloned


def render_html(
    payload: Dict[str, Any],
    *,
    rules: Optional[Dict[str, Any]] = None,
    assets_dir: Optional[Path] = None,
    allowed_image_roots: Optional[Sequence[Path]] = None,
) -> Tuple[str, str]:
    """Validate payload fail-closed and return (html_text, default_filename)."""
    schema = payload.get("schema")
    low_cap = int((rules or {}).get("low_cap", 5))
    adir = assets_dir or (rk.KIT_ROOT / "assets")

    if rk._schema_matches(schema, "triage"):
        errors = rk.validate_triage_payload(payload)
        template_path = adir / "triage-template.html"
        pid = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(payload.get("profile_id") or "review")).strip("-")
        default_name = f"{pid or 'review'}-triage.html"
    elif rk._schema_matches(schema, "board"):
        errors = rk.validate_review_payload(payload, low_cap=low_cap)
        template_path = adir / "cockpit-template.html"
        rid = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(payload.get("review_id", "review"))).strip("-")
        default_name = f"{rid or 'review'}-cockpit.html"
    elif rk._schema_matches(schema, "audit_report"):
        from core import audit_report as ar

        return ar.render_audit_html(payload, assets_dir=adir)
    else:
        raise rk.ReviewKitError(
            f"unsupported board schema: {schema!r} (expected review-kit.triage.v1, review-kit.board.v1, or review-kit.audit-report.v1)"
        )

    if errors:
        raise rk.ReviewKitError("board payload failed validation:\n- " + "\n- ".join(errors))

    if not template_path.is_file():
        raise rk.ReviewKitError(f"template not found: {template_path}")

    template = template_path.read_text(encoding="utf-8")
    slot = ALT_DATA_SLOT if ALT_DATA_SLOT in template else DATA_SLOT
    if slot not in template:
        raise rk.ReviewKitError(f"template missing data slot marker: {template_path}")

    embed_payload = (
        _inline_figma_screenshots(payload, allowed_roots=allowed_image_roots, rules=rules)
        if rk._schema_matches(schema, "board")
        else payload
    )
    if rk._schema_matches(schema, "board"):
        # The text that the reviewer sees, changes and sends: it names every place of the defect, as `rk action` does.
        findings = [{**f, "draft_comment": rk.comment_text(f)} if f.get("also_in") else f for f in embed_payload.get("findings") or []]
        embed_payload = {**embed_payload, "findings": findings}
    # Inject default brand if missing from legacy payload
    if isinstance(embed_payload, dict) and not embed_payload.get("project_brand"):
        embed_payload = dict(embed_payload)
        embed_payload["project_brand"] = dict((rules or {}).get("brand") or {"name": "PR Review Kit", "short": "RK", "ui_lang": "vi"})

    safe_json = rk.safe_json_for_html_script(embed_payload)
    html = template.replace(slot, safe_json, 1)
    return html, default_name


def open_in_lavish(html_path: Path, *, reopen: bool = False, require_lavish: bool = False) -> str:
    lavish_bin = rk.resolve_binary("lavish-axi")
    if not lavish_bin:
        if require_lavish:
            raise rk.ReviewKitError("lavish-axi binary not found on PATH")
        return f"note: lavish-axi not found; open portable HTML directly: file://{html_path.resolve()}"
    argv = [lavish_bin, str(html_path.resolve())]
    if reopen:
        argv.append("--reopen")
    proc = rk.run_cmd(argv, check=True, timeout=60)
    return proc.stdout.strip()


def _default_board_dir() -> Path:
    env_dir = os.environ.get("REVIEW_KIT_BOARD_DIR", "").strip()
    if env_dir:
        return Path(env_dir).expanduser()
    return pl.get_state_dir() / "boards"


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="Render a validated Review Kit board JSON into interactive HTML, Markdown, or SARIF."
    )
    ap.add_argument("json_path", help="Path to review-kit.triage.v1 or review-kit.board.v1 JSON")
    ap.add_argument("--format", choices=["html", "markdown", "sarif"], default="html", help="Output format (default: html)")
    ap.add_argument("--out", help="Destination output path (default: $REVIEW_KIT_STATE_DIR/boards/<default-name>)")
    ap.add_argument("--profile", help="Profile name or path to profile.json")
    ap.add_argument("--rules", help="Legacy alias for --profile")
    ap.add_argument("--open", action="store_true", help="Open the rendered HTML in lavish-axi")
    ap.add_argument("--reopen", action="store_true", help="Pass --reopen to lavish-axi")
    ap.add_argument(
        "--fail-on",
        choices=["none", "blocker", "critical", "high", "medium", "low"],
        default="none",
        help="Optional CI exit gate when exporting a review board",
    )
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    from core import exporters

    args = parse_args(argv)
    jpath = Path(args.json_path)
    payload = rk.load_json_object(jpath, "board JSON")

    if args.format in ("markdown", "sarif"):
        if not rk._schema_matches(payload.get("schema"), "board"):
            raise rk.ReviewKitError(f"--format {args.format} requires review-kit.board.v1 JSON")
        out_text = (
            json.dumps(exporters.export_sarif(payload), ensure_ascii=False, indent=2) + "\n"
            if args.format == "sarif"
            else exporters.export_markdown(payload)
        )
        if args.out:
            out_path = Path(args.out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(out_text, encoding="utf-8")
            print(f"board ({args.format}): {out_path}")
        else:
            print(out_text, end="" if out_text.endswith("\n") else "\n")
        failed, count = exporters.check_fail_on_gate(payload, args.fail_on)
        if failed:
            sys.stderr.write(f"CI gate FAILED: {count} finding(s) at or above {args.fail_on.upper()}\n")
            return 1
        return 0

    rules = rk.load_rules(
        Path(args.rules) if args.rules else None,
        profile=args.profile,
        recorded_id=payload.get("profile_id"),
        pr_refs=payload.get("prs") or (),
    )

    html, default_name = render_html(payload, rules=rules)
    out_path = Path(args.out) if args.out else (_default_board_dir() / default_name)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    print(f"board: {out_path}")

    if args.open or args.reopen:
        lavish_out = open_in_lavish(out_path, reopen=args.reopen)
        if lavish_out:
            print(lavish_out)
    if args.fail_on != "none" and rk._schema_matches(payload.get("schema"), "board"):
        failed, count = exporters.check_fail_on_gate(payload, args.fail_on)
        if failed:
            sys.stderr.write(f"CI gate FAILED: {count} finding(s) at or above {args.fail_on.upper()}\n")
            return 1
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except rk.ReviewKitError as exc:
        sys.stderr.write(f"error: {exc}\n")
        raise SystemExit(1)
