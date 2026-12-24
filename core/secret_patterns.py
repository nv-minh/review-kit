#!/usr/bin/env python3
"""Credential shapes shared by the secret scanner, finding snippets and the audit ledger.

One list on purpose: a token the scanner can recognise must also be masked wherever Review Kit writes text.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Callable, Dict, NamedTuple, Optional, Tuple

PEM_LABEL = "Private Key PEM Block"

# Japanese goes on without a space, so all of these begin and end where ASCII does: `トークンはghp_…です`. That is what `(?a:\b)` means.
SECRET_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("AWS Access Key ID", re.compile(r"(?a:\b)(?:AKIA|ASIA)[0-9A-Z]{16}(?a:\b)")),
    ("GitHub Token", re.compile(r"(?a:\b)(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})(?a:\b)")),
    ("GitLab Token", re.compile(r"(?a:\b)glpat-[A-Za-z0-9_-]{20,}")),
    ("Slack Token", re.compile(r"(?a:\b)xox[baprs]-[0-9A-Za-z-]{12,}(?a:\b)")),
    ("Stripe Live Secret Key", re.compile(r"(?a:\b)(?:sk|rk)_live_[0-9A-Za-z]{20,}(?a:\b)")),
    ("Google API Key", re.compile(r"(?a:\b)AIza[0-9A-Za-z_-]{35}(?a:\b)")),
    ("OpenAI Project Key", re.compile(r"(?a:\b)sk-proj-[A-Za-z0-9_-]{24,}(?a:\b)")),
    ("Anthropic API Key", re.compile(r"(?a:\b)sk-ant-(?:api\d+-)?[A-Za-z0-9_-]{24,}(?a:\b)")),
    ("SendGrid API Key", re.compile(r"(?a:\b)SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?a:\b)")),
    ("npm Access Token", re.compile(r"(?a:\b)npm_[A-Za-z0-9]{30,}(?a:\b)")),
    ("PyPI API Token", re.compile(r"(?a:\b)pypi-[A-Za-z0-9_-]{36,}(?a:\b)")),
    (PEM_LABEL, re.compile(r"-----BEGIN (?:(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----")),
)

# Bounded lengths: with open-ended ones a line full of `redis://a:` takes quadratic time.
CONN_STRING_RE = re.compile(
    r"""(?a:\b)(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|clickhouse|mongodb|rediss?|amqps?)(?:\+[a-z0-9_]{1,32})?://"""
    r"""([A-Za-z0-9._-]{0,128}):([^@\s'"`]{4,512})@([A-Za-z0-9._:-]+)"""
)
# `https://deploy:<password>@host`. A `/` ends the host, so `https://host:8443/@1.2` has no password.
URL_LOGIN_RE = re.compile(r"""(?a:\b)(?:https?|s?ftps?|smtps?|ldaps?)://([A-Za-z0-9._-]{0,128}):([^@/\s'"`]{4,512})@([A-Za-z0-9._:-]+)""")

# --- Credentials assigned to a name -----------------------------------------------------------------------------------
# The credential word may be the tail of a longer identifier (`STRIPE_API_KEY`, `stripeApiKey`) or a quoted key
# (`"api_key": "..."`, `cfg["api_key"] = "..."`). The prefix is bounded so that long lines stay linear.
_MACHINE_NAME = (
    r"(?a:\b)[A-Za-z0-9_]{0,40}?(?:api[_-]?key|api[_-]?secret|client[_-]?secret|jwt[_-]?secret|signing[_-]?key|"
    r"private[_-]?key|secret[_-]?key|secret[_-]?access[_-]?key|account[_-]?key|access[_-]?token|auth[_-]?token|"
    r"webhook[_-]?secret|encryption[_-]?key|master[_-]?key)"
)
_HUMAN_NAME = r"(?a:\b)[A-Za-z0-9_]{0,30}?(?:password|passwd|pwd|passphrase|secret|token)"
# `password: string = "…"`, `apiKey string = "…"`; the last two are a fallback: `process.env.DB_PASSWORD || "…"`.
_TYPE = r"(?:\??\s{0,4}:\s{0,4}[A-Za-z_][\w.\[\]]{0,30}(?=\s{0,4}=)|\s{1,4}string(?=\s{0,4}=))?"
_ASSIGN = rf"""["']?[\])]?{_TYPE}\s*(?::=|=|:|\|\||\?\?|\bor\b)\s*"""
_MACHINE_VALUE = r"[A-Za-z0-9+/=_-]{24,128}"
# In a file of plain `name=value` or `name: value` lines the value needs no quotes and ends the line, or its word.
_PLAIN_END = r"(?=[^!-~]|$)"
_HUMAN_VALUE = r"""[^"'\s]{8,128}"""
# `getenv("DB_PASSWORD", "…")`: the value counts when the variable is not set.
_ENV_CALL = r"""(?a:\b)\w{0,20}env\w{0,20}(?:\.\w{1,12})?\(\s{0,4}["']"""
_ENV_DEFAULT = r"""["']\s{0,4},\s{0,4}"""
_MACHINE_QUOTED_RE = re.compile(_MACHINE_NAME + _ASSIGN + rf"""["']({_MACHINE_VALUE})["']""", re.IGNORECASE)
_MACHINE_DEFAULT_RE = re.compile(_ENV_CALL + _MACHINE_NAME + _ENV_DEFAULT + rf"""["']({_MACHINE_VALUE})["']""", re.IGNORECASE)
_MACHINE_PLAIN_RE = re.compile(_MACHINE_NAME + _ASSIGN + rf"({_MACHINE_VALUE}){_PLAIN_END}", re.IGNORECASE)
# Chosen by a person: shorter than machine keys, so they need more structure to count as secrets.
_HUMAN_QUOTED_RE = re.compile(_HUMAN_NAME + _ASSIGN + rf"""["']({_HUMAN_VALUE})["']""", re.IGNORECASE)
_HUMAN_DEFAULT_RE = re.compile(_ENV_CALL + _HUMAN_NAME + _ENV_DEFAULT + rf"""["']({_HUMAN_VALUE})["']""", re.IGNORECASE)
_HUMAN_PLAIN_RE = re.compile(_HUMAN_NAME + _ASSIGN + rf"""([^"'\s,;(){{}}\[\]][^"'\s(){{}}\[\]]{{7,127}}){_PLAIN_END}""", re.IGNORECASE)

PLACEHOLDER_RE = re.compile(
    r"(?:EXAMPLE|YOUR_|DUMMY|FAKE|PLACEHOLDER|REDACTED|TEST_KEY|SAMPLE|CHANGEME|REPLACE_ME|XXXX|\*\*\*\*)",
    re.IGNORECASE,
)
DUMMY_PASSWORDS = {
    "pass", "password", "passwd", "secret", "postgres", "root", "admin",
    "test", "testing", "dev", "local", "example", "changeme", "dummy", "fake", "1234", "123456",
}
# Templates, and references that a secret manager resolves (`ENC[…]`, `vault:…`, `op://…`).
_TEMPLATED_VALUE_RE = re.compile(
    r"[${}<>%]|://|^(?:your|my|enter|insert|xxx|todo|none|null|undefined|changeme|env|ENC\[|vault:|arn:|ref\+|ssm:|file:|!|@)",
    re.IGNORECASE,
)
_PURE_HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_WORD_RE = re.compile(r"[A-Za-z]{1,15}\d{0,3}|\d{1,4}")
# Japanese and Chinese have no spaces, so the sentence may go on right behind a password.
_TYPED_RE = re.compile(r"[^\u2e80-\U0010ffff]+")
# What a rule about passwords is made of: `A-Za-z0-9`, or words and numbers with these signs between them. Such words can be a password as well, so one of them has to say how a password looks, or where it is.
_RANGES_RE = re.compile(r"(?:A-[ZF]|a-[zf]|[01]-9)+")
_BETWEEN_RULES_RE = re.compile(r"[|,;=+.:/()\[\]_-]+")
_RULE_WORD_RE = re.compile(r"(?:[A-Z]?[a-z]{2,}|[A-Z]{2,})(?:[A-Z][a-z]+){0,5}\d{0,4}|\d{1,5}[a-z]{0,8}")
_SAYS_HOW_RE = re.compile(
    r"(?<![a-z])(?:(?:min|max|len|[gl]te?)(?:length)?(?:[:=]|(?=\d{1,3}(?!\d)))\d|required|nullable|optional|string(?![a-z])|varchar|alpha_?num|httponly|samesite|max-?age|expires|bearer|jwt|[rhe]s256|sha256|bcrypt|argon2)"
    r"|^[a-z]+[./][a-z]*(?:password|token|secret)[a-z]*$",
    re.IGNORECASE,
)
_CAMEL_NAME_RE = re.compile(r"[A-Za-z][a-z]{2,14}\d{0,2}(?:[A-Z][a-z]{2,14}\d{0,2}){2,}")

_MAX_ASSIGN_LINE = 4000
_PLAIN_VALUE_EXTS = (".env", ".properties", ".ini", ".cfg", ".conf", ".yml", ".yaml", ".sh", ".bash", ".zsh", ".envrc")


def has_plain_values(filename: str) -> bool:
    """True for files where a value needs no quotes, such as `.env.production`, YAML or a Dockerfile."""
    name = Path(filename).name.lower()
    return name.endswith(_PLAIN_VALUE_EXTS) or name.startswith((".env", "dockerfile", "containerfile")) or name.endswith(".dockerfile")


def shannon_entropy(s: str) -> float:
    """Bits per character."""
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_label(value: str) -> bool:
    """`X-CSRF-Token-Header1`, `AccessTokenProvider2Factory`: a name made of three or more words, or a path."""
    words = re.split(r"[-_./:]+", value.strip("-_./:"))
    if len(words) < 3 and not value.startswith(("/", "./", "../")):
        return bool(_CAMEL_NAME_RE.fullmatch(value))
    return all(_WORD_RE.fullmatch(w) or _CAMEL_NAME_RE.fullmatch(w) for w in words)


def _is_machine_key(value: str) -> bool:
    if PLACEHOLDER_RE.search(value) or _PURE_HEX_RE.match(value) or _UUID_RE.match(value) or "://" in value or _is_label(value):
        return False
    if "/" in value[:8] and len(value) != 40:  # a path, unless it has the length of an AWS secret key
        return False
    classes = (
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(c in "+/=_-" for c in value),
    )
    return sum(classes) >= 3 and shannon_entropy(value) >= 4.3


def _is_rule(value: str) -> bool:
    """`required|min:8|max:64`, `HttpOnly;Secure`, `users.passwordHash`: what a document or a form says about a password. One word such as `AuthService` is a name."""
    is_said = value.isalpha() or _SAYS_HOW_RE.search(value)
    return bool(is_said) and all(map(_RULE_WORD_RE.fullmatch, filter(None, _BETWEEN_RULES_RE.split(value))))


def _is_password(value: str, sentence: str) -> bool:
    """`sentence` is all that stands there without a space: the value, and Japanese words right behind it. Its signs count, too, so `abc12345、必須` has a password."""
    typed = _RANGES_RE.sub("", value)
    if not re.search(r"[!-~]{8}", typed) or _is_rule(typed):
        return False
    if _TEMPLATED_VALUE_RE.search(value) or PLACEHOLDER_RE.search(value) or _is_label(value):
        return False
    if value.lower() in DUMMY_PASSWORDS or len(set(value)) < 5:
        return False
    classes = (
        any(c.islower() for c in value),
        any(c.isupper() for c in value),
        any(c.isdigit() for c in value),
        any(not c.isalnum() for c in sentence),
    )
    return sum(classes) >= 3 and shannon_entropy(sentence) >= 3.0


class AssignedCredential(NamedTuple):
    value: str
    machine: bool  # True for a generated key, False for a password that a person chose


def assigned_credential(line: str, plain: bool = False) -> Optional[AssignedCredential]:
    """The first credential that `line` assigns to a name such as `api_key`. `plain`: also without quotes."""
    for machine, patterns in (
        (True, (_MACHINE_QUOTED_RE, _MACHINE_DEFAULT_RE, _MACHINE_PLAIN_RE)),
        (False, (_HUMAN_QUOTED_RE, _HUMAN_DEFAULT_RE, _HUMAN_PLAIN_RE)),
    ):
        for rx in patterns if plain else patterns[:-1]:
            for m in rx.finditer(line):
                for value in _TYPED_RE.findall(m.group(1)):
                    if _is_machine_key(value) if machine else _is_password(value, m.group(1)):
                        return AssignedCredential(value, machine)
    return None


_BEARER_RE = re.compile(r"(?a:\b)Bearer\s+(?![a-z]+(?:[._-][a-z]+)+(?![A-Za-z0-9._-]))([A-Za-z0-9._-]{16,})", re.IGNORECASE)  # but not `bearer authorization_code`
# A private key up to its end mark. One that is cut off, by a snippet window or a length limit, ends with its hunk or with the text.
_KEY_BLOCK_RE = re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)((?:(?!-----(?:BEGIN|END) |\n@@ )[\s\S])*)")
# What stands between the first mark and the key: line ends, quotes, the sign of a diff. And how a key begins: base64, or a header such as
# `Proc-Type: 4,ENCRYPTED`. After other text it is no key: `pem.startsWith("-----BEGIN PRIVATE KEY-----")`.
KEY_GLUE_RE = re.compile(r"""^(?:\\[nrt]|[\s"'`+,;\\-])*""")
KEY_BODY_RE = re.compile(r"""[A-Za-z0-9+/=]{16,}(?=[\s"'`\\]|$)|[A-Z][A-Za-z-]+: """)
_KEY_LINE_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")  # in a comment, or between `%0A`
_DIFF_INDENT_RE = re.compile(r"[ +-]?[ \t]*")


def mask_token(token: str) -> str:
    """Keep the first four characters so a reader can tell which credential it was."""
    return (token[:4] + "***") if len(token) > 4 else "***"


# A whole line of an `.env`, YAML or Dockerfile. Code writes spaces around `=` or ends the line with `,` or `;`.
_PLAIN_LINE_RE = re.compile(r"""[ +-]?\s*(?:-\s+)?(?:(?:export|ENV|ARG)\s+)?["']?[\w.-]{1,80}["']?(?:=|:\s+)\S*[^\s,;]""")


def _redact_assigned(line: str, mask: Callable[[str], str]) -> str:
    plain = bool(_PLAIN_LINE_RE.fullmatch(line.rstrip()))
    found = assigned_credential(line, plain)
    while found and (masked := line.replace(found.value, mask(found.value))) != line:
        line, found = masked, assigned_credential(masked, plain)
    return line


def _redact_key(m: "re.Match[str]", mask: Callable[[str], str]) -> str:
    """Mask each line of a private key on its own, so that a diff keeps its lines and their numbers."""
    first_mark, body = m.groups()
    start, closed = KEY_GLUE_RE.sub("", body, count=1), m.string.startswith("-----END ", m.end())
    if not (KEY_BODY_RE.match(start) or _KEY_LINE_RE.search(body if closed else start.split("\n", 1)[0])):
        return m.group(0)
    lines = [(line, _DIFF_INDENT_RE.match(line)) for line in body.split("\n")]
    return first_mark + "\n".join(line[: indent.end()] + mask("") if indent and indent.end() < len(line) else line for line, indent in lines)


def redact(text: str, mask: Callable[[str], str] = mask_token) -> str:
    """Replace every credential in `text`: tokens, connection passwords, private keys, values assigned to `password`, … The lines stay the same."""
    out = _KEY_BLOCK_RE.sub(lambda m: _redact_key(m, mask), text)
    for label, rx in SECRET_PATTERNS:
        if label != PEM_LABEL:
            out = rx.sub(lambda m: mask(m.group(0)), out)

    def mask_group(m: "re.Match[str]", group: int) -> str:
        return m.string[m.start() : m.start(group)] + mask(m.group(group)) + m.string[m.end(group) : m.end()]

    out = _BEARER_RE.sub(lambda m: mask_group(m, 1), out)
    for rx in (CONN_STRING_RE, URL_LOGIN_RE):
        out = rx.sub(lambda m: mask_group(m, 2), out)
    return "\n".join(_redact_assigned(line, mask) if len(line) <= _MAX_ASSIGN_LINE else line for line in out.split("\n"))
