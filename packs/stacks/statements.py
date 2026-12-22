#!/usr/bin/env python3
"""Read a diff hunk as statements and strings, so that a rule can see what spans several lines.

A hunk is a cut-out of a file, so this only follows brackets, comments and strings, and a statement ends after
`MAX_LINES` lines at the latest. Unchanged lines are included: they show what an added line belongs to.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from core import regex_guard
from packs.stacks import is_comment_line

MAX_LINES = 40
MAX_CHARS = 8000

Line = Tuple[int, str, bool]  # (line number in the new file, text, added by the pull request)

# The body of a callback starts here, and its statements are not part of the call around it.
_BODY_OPENS_RE = re.compile(r"(?:=>|\b(?:function|func)\b[^{]*)\s*\{\s*$")
_SHELL_LIKE = {".sh", ".bash", ".zsh", ".yml", ".yaml", ".dockerfile", ".containerfile", ".mk"}
_CODE_MARK_RE = re.compile(r"//|/\*|#|[\"'`]")
_PY_PREFIX_RE = re.compile(r"(?<!\w)[fFrRbBuU]{1,2}$")


def new_side(hunk: Dict[str, Any]) -> List[Line]:
    """The lines of a hunk as they are after the change."""
    raw = hunk.get("raw_lines") or []
    if not raw:
        return [(int(a["line"]), regex_guard.clip_line(a["text"]), True) for a in hunk.get("added", [])]
    out: List[Line] = []
    number = int(hunk.get("new_start", 1))
    for line in raw[1:]:
        if line.startswith(("-", "\\")):
            continue
        out.append((number, regex_guard.clip_line(line[1:]), line.startswith("+")))
        number += 1
    return out


class Statement:
    """Consecutive lines that belong together. `text` keeps the line breaks; in `flat` they are spaces."""

    def __init__(self, lines: Sequence[Line]) -> None:
        self.lines = list(lines)
        self.text = "\n".join(text for _, text, _ in self.lines)
        self.flat = self.text.replace("\n", " ")

    def added_line(self, start: int = 0, end: Optional[int] = None) -> int:
        """The first added line between two offsets of `text`, or 0 if all of that was there before."""
        stop = len(self.text) if end is None else max(end, start + 1)
        pos = 0
        for number, text, added in self.lines:
            if added and pos < stop and start <= pos + len(text):
                return number
            pos += len(text) + 1
        return 0


def language_of(filename: str) -> str:
    name = Path(filename).name.lower()
    ext = Path(filename).suffix.lower()
    if ext in _SHELL_LIKE or name.startswith(("dockerfile", "containerfile", "makefile")):
        return "shell"
    return {".py": "py", ".pyi": "py", ".rb": "py", ".go": "go"}.get(ext, "ts")


def _template_end(text: str, start: int) -> Tuple[int, List[Tuple[int, str]]]:
    """Offset after the backtick that closes a template, and the `${…}` in it. A value may hold templates itself."""
    values: List[Tuple[int, str]] = []
    inside = ["`"]
    opened = start
    i, n = start, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 1
        elif ch == "`":
            if inside[-1] == "`":
                inside.pop()
                if not inside:
                    return i + 1, values
            else:
                inside.append("`")
        elif inside[-1] == "`":
            if ch == "$" and text.startswith("{", i + 1):
                inside.append("{")
                if len(inside) == 2:
                    opened = i
                i += 1
        elif ch == "{":
            inside.append("{")
        elif ch == "}":
            inside.pop()
            if len(inside) == 1:
                values.append((opened, text[opened + 2 : i]))
        i += 1
    return -1, values


def _quote_end(text: str, start: int, quote: str, escapes: bool = True) -> int:
    """Offset after the closing `quote`, or -1."""
    i = text.find(quote, start)
    while escapes and i > 0:
        before = text[start:i]
        if (len(before) - len(before.rstrip("\\"))) % 2 == 0:
            break
        i = text.find(quote, i + 1)
    return -1 if i < 0 else i + len(quote)


def _string_at(text: str, i: int, language: str) -> str:
    """The quote of the string that starts at offset `i` of `text`, or an empty string."""
    if language == "py" and text.startswith(('"""', "'''"), i):
        return text[i : i + 3]
    return text[i] if text[i : i + 1] in ('"', "'") or (text[i : i + 1] == "`" and language != "py") else ""


def _code_of(line: str, still_open: str, language: str) -> Tuple[str, str]:
    """`line` without comments and string contents, and the delimiter of a string or comment that goes on."""
    out: List[str] = []
    i = 0
    while i < len(line):
        if still_open:
            end = _quote_end(line, i, still_open, escapes=still_open == "`" and language == "ts")
            if end < 0:
                return "".join(out), still_open
            i, still_open = end, ""
            continue
        m = _CODE_MARK_RE.search(line, i)
        if m is None:
            out.append(line[i:])
            break
        out.append(line[i : m.start()])
        i, mark = m.end(), m.group(0)
        if mark in ("#", "//", "/*") and (mark == "#") != (language == "py"):
            out.append(mark)
        elif mark == "/*":
            still_open = "*/"
        elif mark in ("#", "//"):
            break
        else:
            quote = _string_at(line, m.start(), language)
            out.append('""' if quote else mark)
            if quote in ('"', "'"):
                end = _quote_end(line, i, quote)
                i = len(line) if end < 0 else end
            elif quote:
                i, still_open = m.start() + len(quote), quote
    return "".join(out), still_open


def statements(hunk: Dict[str, Any], filename: str) -> List[Statement]:
    """The statements of the new side of `hunk`; full-line comments are left out."""
    language = language_of(filename)
    side = new_side(hunk)
    out: List[Statement] = []
    current: List[Line] = []
    depth = size = 0
    still_open = ""
    for idx, (number, text, added) in enumerate(side):
        stripped = text.strip()
        if not still_open and (not stripped or is_comment_line(stripped, filename)):
            if stripped.startswith("/*"):
                still_open = _code_of(text, "", language)[1]
            continue
        in_comment = still_open == "*/"
        if language == "shell":
            goes_on = stripped.endswith("\\")
        else:
            code, still_open = _code_of(text, still_open, language)
            if in_comment and not code.strip():
                continue
            depth = max(0, depth + code.count("(") + code.count("[") - code.count(")") - code.count("]"))
            if _BODY_OPENS_RE.search(code):
                goes_on = False
            else:
                follows = side[idx + 1][1].lstrip() if idx + 1 < len(side) else ""
                goes_on = bool(still_open or depth or code.rstrip().endswith(("+", "=", "\\")) or follows.startswith(("+ ", ".")))
        current.append((number, text, added))
        size += len(text)
        if goes_on and len(current) < MAX_LINES and size < MAX_CHARS:
            continue
        out.append(Statement(current))
        current = []
        depth = size = 0
    if current:
        out.append(Statement(current))
    return out


# --- Workflow scripts --------------------------------------------------------------------------------------------------

_YAML_KEY_RE = re.compile(r"\s*(?:-\s+)*(?:[\w.$-]+|\"[^\"]*\"|'[^']*')\s*:(?:\s|$)")
_SCRIPT_KEY_RE = re.compile(r"\s*(?:-\s+)?(?:run|script)\s*:")
_EXPRESSION_RE = re.compile(r"\$\{\{((?:[^}$]|\}(?!\})|\$(?!\{\{))*)\}\}")
# These only answer yes or no, so the text of the field does not reach the script.
_YES_NO_RE = re.compile(r"\b(?:contains|startsWith|endsWith)\s*\([^()]*\)|[\w.]+\s*[!=]=\s*(?:'[^']*'|\w+)", re.IGNORECASE)


def workflow_script_lines(hunk: Dict[str, Any]) -> List[Line]:
    """The lines of a GitHub workflow that are code: `run:`, and `script:` of actions such as github-script."""
    out: List[Line] = []
    in_script = True  # The hunk may start inside a script; the first YAML key tells.
    key_indent = -1
    for number, text, added in new_side(hunk):
        stripped = text.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(text) - len(text.lstrip(" "))
        if _SCRIPT_KEY_RE.match(text) and (not in_script or key_indent < 0 or indent <= key_indent):
            in_script = True
            # Where the key itself starts, after a `- `, so that `env:` below it ends the script.
            key_indent = len(text) - len(text.lstrip(" -"))
        elif key_indent < 0:
            in_script = in_script and not _YAML_KEY_RE.match(text)
        elif indent <= key_indent:
            in_script = False
        if in_script:
            out.append((number, text, added))
    return out


def expression_with(text: str, field: "re.Pattern[str]") -> str:
    """The first `${{ … }}` in `text` that writes the value of `field` there, or an empty string."""
    for m in _EXPRESSION_RE.finditer(text):
        if field.search(_YES_NO_RE.sub("", m.group(1))):
            return m.group(0)
    return ""


# --- Strings ---------------------------------------------------------------------------------------------------------

_LITERAL = r"""(?:"[^"{$]*"|'[^'{$]*'|`[^`$]*`)"""
# Values that cannot carry text from a user: a constant, a number, a quoted name, one of two literals.
_HARMLESS_VALUE_RE = re.compile(
    r"\s*(?:"
    r"(?:(?:self|cls|this|[A-Z]\w*)\.)?_?[A-Z][A-Z0-9_]{2,}"
    r"|(?:\w+\.)+[A-Z][A-Z0-9]*_[A-Z0-9_]+"
    r"|-?\d+(?:\.\d+)?"
    r"|(?:int|float|len|Number|parseInt|parseFloat|BigInt|strconv\.(?:Itoa|FormatInt|FormatUint))\s*\(.*\)"
    # `unquote` does the opposite, and `re.escape` leaves quotes as they are.
    r"|(?i:(?![\w$.]*(?:un_?(?:quote|escape)|quote_?meta|escape_?reg)|re\.escape)(?:[\w$]+\.)*\w*(?:quote|escape|sanitize)\w*\s*\(.*\))"
    r"|(?i:(?:[\w$]+\.)*\w*placeholder\w*)"
    rf"|{_LITERAL}\s+if\b.*\belse\s+{_LITERAL}"
    rf"|[^?]*\?\s*{_LITERAL}\s*:\s*{_LITERAL}"
    rf"|{_LITERAL}"
    r")\s*(?:![rsa])?(?::[^{}\"']*)?",
    re.DOTALL,
)
# `", ".join(["%s"] * n)`, `ids.map(() => "?").join()`, `strings.Repeat("?,", n)`: a list of placeholders.
_PLACEHOLDER_LIST_RE = re.compile(
    r"""(?=.*\b(?:[jJ]oin|[rR]epeat)\s*\()(?=.*(?:["'`]\s*(?:\?|%s|\$\$\{[\w\s+]+\})\s*,?\s*["'`]|[pP]laceholder)).*""",
    re.DOTALL,
)
_MAX_VALUE = 300
_MAX_VALUE_SCAN = 600
_FORMAT_CALL_RE = re.compile(r"\b(?:Sprintf|Fprintf|Appendf)\s*\(\s*(?:\w+\s*,\s*)?$")
_METHOD_RE = re.compile(r"\.\s*(\w+)\s*\(")
_VERBS_RE = {
    "%": re.compile(r"%(?:\(\w+\)|\[\d+\])?[-+# 0]*[\d.*]*[svqrxX]"),  # `%d` cannot carry text
    "{": re.compile(r"\{[^{}]*\}"),
}


def is_harmless(value: str) -> bool:
    """True when a value put into a string is a constant, a number, a quoted name or a list of placeholders."""
    if len(value) > _MAX_VALUE:
        return False
    return bool(_HARMLESS_VALUE_RE.fullmatch(value) or _PLACEHOLDER_LIST_RE.fullmatch(value))


class Value(NamedTuple):
    """A value in a string that may carry text from a user."""

    offset: int  # in the source
    inline: bool  # named inside the string, as in an f-string, a template or `Sprintf`; False when joined by `+` or formatted later


class StringExpression:
    """A string as the program builds it: literals joined by `+` or side by side, and the values put into them."""

    def __init__(self, start: int) -> None:
        self.start = self.end = start
        self.closed = True  # False when the end of a string is not visible
        self.pieces: List[Tuple[int, str]] = []  # (offset in the source, text); a joined value is kept as its source
        self.values: List[Value] = []

    @property
    def body(self) -> str:
        return "".join(text for _, text in self.pieces)

    def source_offset(self, body_offset: int) -> int:
        """Where a character of `body` is in the source."""
        for offset, text in self.pieces:
            if body_offset < len(text):
                return offset + body_offset
            body_offset -= len(text)
        return self.end

    def text_before(self, value: Value) -> str:
        """The part of `body` in front of `value`."""
        out = ""
        for offset, text in self.pieces:
            if offset <= value.offset < offset + max(1, len(text)):
                return out + text[: value.offset - offset]
            out += text
        return out


def _skip_space(text: str, i: int, language: str) -> int:
    """The next offset that is neither white space nor a comment."""
    while i < len(text):
        if text[i].isspace():
            i += 1
        elif text.startswith("#" if language == "py" else "//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
        elif language != "py" and text.startswith("/*", i):
            end = text.find("*/", i)
            i = len(text) if end < 0 else end + 2
        else:
            break
    return i


def _starts_string(text: str, i: int, language: str) -> int:
    """Offset of the quote when a string starts at `i`, with or without a prefix such as `f`; else -1."""
    at = i
    while language == "py" and at < i + 2 and text[at : at + 1] in tuple("fFrRbBuU"):
        at += 1
    return at if _string_at(text, at, language) else -1


def _value_end(text: str, i: int, language: str, stops: str) -> int:
    """Offset where the value that starts at `i` ends: one of `stops`, outside brackets and strings.

    It gives up after `_MAX_VALUE_SCAN` characters, because nested calls would be read again and again.
    """
    depth = 0
    limit = min(len(text), i + _MAX_VALUE_SCAN)
    while i < limit:
        ch = text[i]
        quote = _string_at(text, i, language)
        if quote:
            end = _template_end(text, i + 1)[0] if quote == "`" and language == "ts" else _quote_end(text, i + len(quote), quote)
            i = len(text) if end < 0 else end
            continue
        if ch in "([{":
            depth += 1
        elif depth and ch in ")]}":
            depth -= 1
        elif not depth and (ch in stops or ch in ")]};"):
            break
        i += 1
    return i


def argument_at(text: str, i: int, language: str) -> str:
    """The argument of a call that starts at offset `i`."""
    return text[i : _value_end(text, i, language, ",")]


def _arguments(text: str, i: int, language: str) -> List[str]:
    """The arguments from offset `i` up to the bracket that closes the call."""
    out: List[str] = []
    while i < len(text):
        end = _value_end(text, i, language, ",")
        out.append(text[i:end])
        if text[end : end + 1] != ",":
            break
        i = end + 1
    return [a for a in out if a.strip()]


def _braced_values(body: str) -> List[Tuple[int, str]]:
    """The `{…}` of a Python f-string with their offsets."""
    out: List[Tuple[int, str]] = []
    i = body.find("{")
    while i >= 0:
        if body.startswith("{{", i):
            i = body.find("{", i + 2)
            continue
        end = _value_end(body, i + 1, "py", "")
        out.append((i, body[i + 1 : end]))
        i = body.find("{", end)
    return out


def _read_string(text: str, start: int, language: str) -> StringExpression:
    """Read the string expression whose first quote (or prefix) is at `start`."""
    expr = StringExpression(start)
    literals: List[Tuple[int, str]] = []
    # `("a" "b") % x`: the bracket only groups the strings when nothing is called with them.
    before = text[max(0, start - 80) : start].rstrip()
    grouped = before.endswith("(") and not re.search(r"[\w)\]]$", before[:-1].rstrip()[-1:]) if language == "py" else False
    verbs = "%" if language == "go" and _FORMAT_CALL_RE.search(text[max(0, start - 80) : start]) else ""
    arguments: List[str] = []
    i = start
    while True:
        at = _starts_string(text, i, language)
        if at >= 0:
            quote = _string_at(text, at, language)
            body_at = at + len(quote)
            values: List[Tuple[int, str]] = []
            if quote == "`" and language == "ts":
                end, values = _template_end(text, body_at)
            else:
                end = _quote_end(text, body_at, quote, escapes=quote != "`")
            expr.closed = expr.closed and end >= 0
            stop = len(text) if end < 0 else end - len(quote)
            body = text[body_at:stop]
            if "f" in text[i:at].lower():
                values = [(body_at + offset, value) for offset, value in _braced_values(body)]
            expr.pieces.append((body_at, body))
            expr.values.extend(Value(offset, True) for offset, value in values if not is_harmless(value))
            literals.append((body_at, body))
            expr.end = i = len(text) if end < 0 else end
        else:
            end = _value_end(text, i, language, "+,\n")
            value = text[i:end]
            expr.pieces.append((i, value))
            if value.strip() and not is_harmless(value):
                expr.values.append(Value(i, False))
            expr.end = i = max(end, i + 1)
        following = _skip_space(text, i, language)
        if grouped and text[following : following + 1] == ")":
            following = _skip_space(text, following + 1, language)
        if language == "py" and _starts_string(text, following, language) >= 0:
            i = following
            continue
        method = _METHOD_RE.match(text, following)
        if method and at >= 0:
            arguments = _arguments(text, method.end(), language)
            expr.end = i = min(len(text), _value_end(text, method.end(), language, "") + 1)
            if method.group(1) == "format":
                verbs = "{"
            elif method.group(1) in ("join", "concat") and not is_harmless(text[start:i]):
                expr.values.append(Value(following, False))
            following = _skip_space(text, i, language)
        elif language == "py" and at >= 0 and text[following : following + 1] == "%":
            verbs = "%"
            operand = _skip_space(text, following + 1, language)
            expr.end = i = _value_end(text, operand, language, ",\n")
            value = text[operand:i].strip()
            arguments = _arguments(value[1:-1], 0, language) if value.startswith("(") else [value]
            following = _skip_space(text, i, language)
        if text[following : following + 1] == "+" and text[following + 1 : following + 2] not in ("+", "="):
            i = _skip_space(text, following + 1, language)
            if i < len(text):
                continue
        break
    if verbs == "%" and language == "go":
        rest = _skip_space(text, expr.end, language)
        arguments = _arguments(text, rest + 1, language) if text[rest : rest + 1] == "," else ["?"]
    if verbs and not (arguments and all(is_harmless(a.split("=", 1)[-1]) for a in arguments)):
        for offset, body in literals:
            expr.values.extend(Value(offset + m.start(), language == "go") for m in _VERBS_RE[verbs].finditer(body))
    return expr


def strings(text: str, language: str) -> List[StringExpression]:
    """Every string expression in `text`, from left to right."""
    out: List[StringExpression] = []
    i = 0
    while i < len(text):
        m = _CODE_MARK_RE.search(text, i)
        if m is None:
            break
        i = m.start()
        skipped = _skip_space(text, i, language)
        if skipped != i:
            i = skipped
            continue
        if not _string_at(text, i, language):
            i = m.end()
            continue
        prefix = _PY_PREFIX_RE.search(text[max(0, i - 3) : i]) if language == "py" else None
        expr = _read_string(text, i - len(prefix.group(0)) if prefix else i, language)
        out.append(expr)
        i = max(expr.end, i + 1)
    return out
