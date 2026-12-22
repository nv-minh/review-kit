#!/usr/bin/env python3
"""Credential shapes shared by the secret scanner, finding snippets and the audit ledger.

One list on purpose: a token the scanner can recognise must also be masked wherever Review Kit writes text.
"""

from __future__ import annotations

import re
from typing import Callable, Tuple

PEM_LABEL = "Private Key PEM Block"

SECRET_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("GitLab Token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{12,}\b")),
    ("Stripe Live Secret Key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("OpenAI Project Key", re.compile(r"\bsk-proj-[A-Za-z0-9_-]{24,}\b")),
    ("Anthropic API Key", re.compile(r"\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{24,}\b")),
    ("SendGrid API Key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("npm Access Token", re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b")),
    ("PyPI API Token", re.compile(r"\bpypi-[A-Za-z0-9_-]{36,}\b")),
    (PEM_LABEL, re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
)

# Bounded lengths: with open-ended ones a line full of `redis://a:` takes quadratic time.
CONN_STRING_RE = re.compile(
    r"""\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://"""
    r"""([A-Za-z0-9._-]{1,128}):([^@\s'"`]{4,512})@([A-Za-z0-9._:-]+)"""
)

_BEARER_RE = re.compile(r"\bBearer\s+([A-Za-z0-9._-]{16,})", re.IGNORECASE)
# An unterminated block (cut off by a snippet window or a length limit) is masked to the end of the text.
_PEM_BLOCK_RE = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)([\s\S]*?)(-----END [A-Z ]*PRIVATE KEY-----|\Z)")


def mask_token(token: str) -> str:
    """Keep the first four characters so a reader can tell which credential it was."""
    return (token[:4] + "***") if len(token) > 4 else "***"


def redact(text: str, mask: Callable[[str], str] = mask_token) -> str:
    """Replace every credential in `text` (provider tokens, bearer tokens, connection passwords, private keys)."""
    out = _PEM_BLOCK_RE.sub(lambda m: m.group(1) + (mask(m.group(2)) if m.group(2).strip() else m.group(2)) + m.group(3), text)
    for label, rx in SECRET_PATTERNS:
        if label != PEM_LABEL:
            out = rx.sub(lambda m: mask(m.group(0)), out)
    for rx, group in ((_BEARER_RE, 1), (CONN_STRING_RE, 2)):
        out = rx.sub(
            lambda m, g=group: m.group(0)[: m.start(g) - m.start()] + mask(m.group(g)) + m.group(0)[m.end(g) - m.start() :],
            out,
        )
    return out
