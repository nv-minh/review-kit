#!/usr/bin/env python3
"""Shared line-length guard for heuristic regex probes (Python 3.9+ stdlib only).

Probes run regexes over attacker-controlled diff lines.
Even a well written pattern can degrade to quadratic time on a minified bundle or a crafted line.
The guard bounds the work per line: every heuristic regex sees at most `MAX_LINE_LEN` characters of a line.
Linear provider-token patterns (fixed literal prefix, no nested quantifiers) may use `MAX_SECRET_SCAN_LEN` instead.

Usage in a stack pack:

    from core import regex_guard
    hunks = regex_guard.clip_hunks(ctx.get_file_hunks(fentry))   # once per file
    hit = regex_guard.search(MY_RE, text)                          # for ad-hoc strings

Patterns added to the packs must still avoid nested quantifiers.
The guard is a safety net, not a licence to write catastrophic regexes.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

MAX_LINE_LEN = 4000
MAX_SECRET_SCAN_LEN = 262_144


def clip_line(text: Any, limit: int = MAX_LINE_LEN) -> str:
    """Return `text` as `str`, truncated to `limit` characters."""
    s = text if isinstance(text, str) else str(text)
    return s if len(s) <= limit else s[:limit]


def is_overlong(text: Any, limit: int = MAX_LINE_LEN) -> bool:
    return len(text) > limit if isinstance(text, str) else len(str(text)) > limit


def search(rx: "re.Pattern[str]", text: Any, limit: int = MAX_LINE_LEN) -> Optional["re.Match[str]"]:
    """`rx.search` over a bounded prefix of `text`."""
    return rx.search(clip_line(text, limit))


def clip_hunks(hunks: Sequence[Dict[str, Any]], limit: int = MAX_LINE_LEN) -> List[Dict[str, Any]]:
    """Return shallow hunk copies whose added/removed line texts are clipped to `limit`.

    Each returned hunk carries `clipped_lines` (count of lines that were shortened).
    Hunks without overlong lines are returned unchanged (same object).
    """
    out: List[Dict[str, Any]] = []
    for h in hunks:
        clipped = 0
        new_h: Optional[Dict[str, Any]] = None
        for key in ("added", "removed"):
            rows = h.get(key) or []
            if not any(is_overlong(str(r.get("text", "")), limit) for r in rows):
                continue
            if new_h is None:
                new_h = dict(h)
            fixed: List[Dict[str, Any]] = []
            for r in rows:
                txt = str(r.get("text", ""))
                if len(txt) > limit:
                    clipped += 1
                    r = dict(r)
                    r["text"] = txt[:limit]
                fixed.append(r)
            new_h[key] = fixed
        if new_h is None:
            out.append(h)
        else:
            new_h["clipped_lines"] = clipped
            raw = new_h.get("raw_lines")
            if isinstance(raw, list):
                new_h["raw_lines"] = [ln if len(ln) <= limit + 1 else ln[: limit + 1] for ln in raw]
            out.append(new_h)
    return out
