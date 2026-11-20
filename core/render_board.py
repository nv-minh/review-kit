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
