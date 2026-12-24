"""Turns every kind of document into Markdown: Atlassian's formats, HTML, Word files, mails and text in any encoding.

Nothing gets lost in silence. What is not known here keeps its text, what has no text (a picture, a diagram) leaves a mark such as
`![flow.png]()`, and a file that cannot be read raises `Unreadable` with the reason.
"""

from __future__ import annotations

import codecs
import contextlib
import datetime as dt
import email
import html
import io
import itertools
import json
import posixpath
import re
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
import zlib
from email.errors import MessageError
from email.header import decode_header
from email.message import Message
from html.parser import HTMLParser
from pathlib import Path, PurePath
from typing import Any, Callable, Container, Dict, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

from core.list_numbers import W as _W, ParagraphStyles, number_as

LONGEST_LINE = 1000  # characters; tools that show a file cut very long lines
PART_CHARS = 1200  # a section of a text that is longer is cut into parts
MOST_SPANNED = 100  # columns of one merged cell
MOST_ROWS = 65_534  # of one merged cell in HTML
DEEPEST = 60  # tags inside of each other

_NAME = r"(?:[^\[\]\n]|\[[^\[\]\n]{0,100}\])"  # a sign of a name, or a part of it in brackets
PICTURE_RE = re.compile(rf"!\[{_NAME}*\](?:\([^)\n]*\)|\[[^\]\n]*\])|<img\b", re.IGNORECASE)
_ONLY_A_NAME_RE = re.compile(rf"(?<![A-Za-z0-9_!`\\])\[({_NAME}{{1,300}})\]\(\)")  # `rows[0]()` is code
# Pictures and files that somebody wrote into a text as data, with an address and without one.
_DATA_ADDRESS_RE = re.compile(
    r"(?<![A-Za-z0-9_])data:([\w.+-]+/[\w.+-]+)?(?:;[\w.-]+=[^;,\s]{1,100})*"
    r"(?:;base64,(?:[A-Za-z0-9+/=%]|\s+(?=[A-Za-z0-9+/]{60})|\s+(?=[A-Za-z0-9+/]+=*\s*[\"'>)]))*|,[^\s\"'<>()\[\]\\]{100,})",
    re.IGNORECASE,
)
_DATA_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{60,}(?:(?:\\[nr]|\s)+[A-Za-z0-9+/]{60,})*(?:(?:(?:\\[nr]|\s)+[A-Za-z0-9+/]{1,59})?={1,2})?")
_ESCAPED_RE = re.compile(r"\\([\\_.\-\[\]()*#&`|])")
_ESCAPED_IN_TABLE_RE = re.compile(r"\\([\\_.\-\[\]()*#&`])")
_CODE_OR_WORD_RE = re.compile(r"`[^`\n]+`|(?:\\`|[^\s`])+")
_ESCAPED_NAME_RE = re.compile(r"(?<=\w)\\_(?=\w)")
_TYPED_BACKSLASH_RE = re.compile(r"(?<!\\)(?:\\\\)*\\[A-Za-z0-9]")
# Words that are struck out, behind a code block that may look like them. A blank line ends them, as in every tool that shows Markdown.
_STRUCK_RE = re.compile(r"^[ \t]*(`{3,}|~{3,}).*?(?:^[ \t]*\1|\Z)|(?<!~)~~(?![~\s])((?:(?!~~|\n[ \t]*\n).)+)(?<!\s)~~(?!~) ?", re.MULTILINE | re.DOTALL)
_BEFORE_WORDS_RE = re.compile(r"\s*(?:(?:[-*+>]|\d+\.|#{1,6})\s+)*(?:\[[ x]\]\s+)?")
_CELL_RE = re.compile(r"(?<=\| )(?:[^|\\]|\\.)+(?= \|)")
_FENCE_RE = re.compile(r"\s*(`{3,}|~{3,})")
_WORD_END_RE = re.compile(r"[\s。、．，；：）」』】]")
_HEADING_RE = re.compile(r"#{1,6}\s|\*\*[^*]+\*\*[:：]?$")


class Unreadable(Exception):
    """Why a file has no text that this kit can read."""


def why_unreadable(exc: Exception) -> str:
    """The words for a document that nobody can read. What nobody expected names the kind of the error too."""
    return str(exc) if isinstance(exc, Unreadable) else f"it cannot be read here ({type(exc).__name__}: {exc})"


# What goes wrong with a damaged or locked file that is a zip of XML parts, such as a workbook or a Word file.
DAMAGED = (zipfile.BadZipFile, zlib.error, ET.ParseError, LookupError, ValueError, EOFError, RuntimeError, OSError)


def counted(count: int, what: str, more: str = "") -> str:
    """`2 pictures`; nothing when there are none."""
    return f"{count} {what}{'s' if count > 1 else ''}{more}" if count else ""


def links_without_address(text: str) -> List[str]:
    """The pages and files that a document links only by their names, as Confluence stores such links."""
    return list(dict.fromkeys(_ONLY_A_NAME_RE.findall(text)))


def count_pictures(text: str) -> int:
    """How many pictures, diagrams and other things without a text a document has."""
    return len(PICTURE_RE.findall(text))


def without_data(text: str) -> str:
    """A text without the pictures and files that are written into it as data. They say nothing here, and can be longer than all the words around them."""
    text = _DATA_ADDRESS_RE.sub(lambda m: f"data:{m[1] or ''}", text)
    return _DATA_RE.sub(lambda m: "![data]()" if len(m[0]) >= 500 and all(re.search(kind, m[0]) for kind in ("[0-9]", "[A-Z]", "[a-z]")) else m[0], text)


def _around(text: str, change: Callable[[str], str]) -> str:
    """Change the words of a text. The spaces around them stay outside."""
    words = text.strip()
    return text.replace(words, change(words), 1) if words else text


def raised(text: str) -> str:
    """What stands higher than the other words: `10^6` is not `106`."""
    return _around(text, lambda words: f"^{words}")


def struck_out(text: str) -> str:
    """Words that no longer hold, marked line by line as Markdown does it, and in a table cell by cell."""
    lines: List[str] = []
    for line in text.replace("~~", "").split("\n"):
        before = _BEFORE_WORDS_RE.match(line)
        start = before.end() if before else 0
        if line.startswith("|"):
            lines.append(_CELL_RE.sub(lambda cell: _around(cell[0], lambda words: f"~~{words}~~"), line))
        else:
            lines.append(line if line.startswith("```") else line[:start] + _around(line[start:], lambda words: f"~~{words}~~"))
    return "\n".join(lines)


def still_valid(text: str) -> str:
    """A text without the words that are struck out. Each line keeps its number."""
    return _STRUCK_RE.sub(lambda m: m[0] if m[1] else "\n" * m[2].count("\n"), text) if "~~" in text else text


class Run(NamedTuple):
    """A piece of a text in a Word file or a workbook."""

    text: str
    is_struck: bool = False


def read_run(text: str, look: Optional[ET.Element]) -> Run:
    """A piece of a text with what its look says: that it no longer holds, or that it is a power."""
    given = {part.tag.rpartition("}")[2]: next((value for name, value in part.attrib.items() if name.rpartition("}")[2] == "val"), "1") for part in (look if look is not None else ())}
    is_struck = any(given.get(name, "0").lower() not in ("0", "false", "off") for name in ("strike", "dstrike"))
    return Run(raised(text) if given.get("vertAlign") == "superscript" else text, is_struck)


def join_runs(runs: Iterable[Run]) -> str:
    groups = [(is_struck, "".join(run.text for run in group)) for is_struck, group in itertools.groupby(runs, key=lambda run: run.is_struck)]
    return "".join(struck_out(text) if is_struck else text for is_struck, text in groups)


def _without_escapes_in(line: str) -> str:
    escaped = _ESCAPED_IN_TABLE_RE if line.lstrip().startswith("|") else _ESCAPED_RE  # `\\|` keeps a cell in one piece

    def read(word: "re.Match[str]") -> str:
        return word[0] if word[0].startswith("`") or _TYPED_BACKSLASH_RE.search(word[0]) else escaped.sub(r"\1", word[0])

    return _CODE_OR_WORD_RE.sub(read, line) if not re.match(r"\s*\\#+\s", line) else line[:line.index("#")] + _without_escapes_in(line[line.index("#"):])


def _with_plain_names(line: str) -> str:
    """`file\\_format` in a page is `file_format`: people write Markdown somewhere else and paste it. Any other backslash is one that somebody typed."""

    def read(word: "re.Match[str]") -> str:
        plain = _ESCAPED_NAME_RE.sub("_", word[0])
        return word[0] if word[0].startswith("`") or "\\" in plain.replace("\\|", "") else plain

    return _CODE_OR_WORD_RE.sub(read, line)


def without_escapes(text: str, read: Callable[[str], str] = _without_escapes_in) -> str:
    """Markdown without the backslashes that a converter wrote: `file\\_format` is `file_format`. Only what is read as Markdown may have them, and only once.

    In code they are a part of the text. So they are in a word such as `^\\d+\\.\\d$`, because a converter writes two of them before a letter.
    """
    if "\\" not in text:
        return text
    lines: List[str] = []
    fence = ""
    for line in text.splitlines(keepends=True):
        mark = _FENCE_RE.match(line)
        if mark and mark[1].startswith(fence):
            fence = "" if fence else mark[1]
        lines.append(line if fence else read(line))
    return "".join(lines)


def numbered_lines(text: str, *, longest: int = LONGEST_LINE) -> List[Tuple[str, str]]:
    """The lines of a text, each with its place: `("L3", "- the third line")`. Without empty lines.

    A line that is too long goes on in the next row, with the same place.
    """
    return [(f"L{number}", part) for number, line in enumerate(text.splitlines(), 1) for part in split_line(line.rstrip(), longest)]


_ROW_OF_A_SHEET_RE = re.compile(r".+?!R\d+(?= |$)")


def split_place(src: str, line: str) -> Tuple[str, str]:
    """A line of a document in its two parts: the place, such as `L12`, and the words. `src` is the address of the document.

    In a workbook, a place has the name of the sheet, and that can have several words: `Order list!R5`.
    """
    row = _ROW_OF_A_SHEET_RE.match(line) if src.startswith("xlsx:") else None
    place = row[0] if row else line.partition(" ")[0]
    return place, line[len(place) + 1 :]


def split_line(line: str, longest: int = LONGEST_LINE) -> List[str]:
    """A line in parts that are not too long. Each one ends with a word, if there is one in its second half."""
    parts: List[str] = []
    while len(line) > longest:
        ends = [m.end() for m in _WORD_END_RE.finditer(line, longest // 2, longest)]
        cut = ends[-1] if ends else longest
        parts.append(line[:cut].rstrip())
        line = line[cut:]
    return [*parts, line] if line.strip() else parts


def cut_into_parts(lines: Sequence[Tuple[str, str]], headers: Container[str] = ()) -> List[Dict[str, Any]]:
    """The sections of a text, and long sections in parts: the index of the `first` line of each and their `count`.

    `above` are the lines that a part needs to be understood: its heading, and the header of its table. In a workbook, `headers` are the places of
    those headers, and a new sheet is a new part.
    """
    parts: List[Dict[str, Any]] = []
    heading = table = -1
    size, sheet, previous = 0, "", ""
    for n, (place, line) in enumerate(lines):
        is_heading, is_row = bool(_HEADING_RE.match(line)), line.startswith("|")
        is_header = place in headers if headers else not previous.startswith("|")
        if place.rpartition("!")[0] != sheet:
            sheet, heading, table, size = place.rpartition("!")[0], -1, -1, PART_CHARS
        if not parts or size >= PART_CHARS or (is_heading and size >= PART_CHARS // 4):
            above = [at for at, is_this in ((heading, is_heading), (table, is_header or not is_row)) if at >= 0 and not is_this]
            parts.append({"first": n, "count": 0, **({"above": above} if above else {})})
            size = 0
        parts[-1]["count"] += 1
        size += len(line)
        heading = n if is_heading else heading
        table = n if is_header else table
        previous = line
    return parts


Cell = Tuple[Optional[str], Any, Any]  # its text, or None when that is in the cell above it, and how many columns and rows it covers


def _span(value: Any, most: int = MOST_SPANNED) -> int:
    return max(1, min(int(value), most)) if str(value).isdecimal() else 1


def _again(text: str) -> str:
    """The text of a merged cell in the other places that it covers. The first one has it as a whole."""
    return text if len(text) <= 201 else text[:200] + "…"


def _table(rows: Iterable[Iterable[Cell]]) -> str:
    """A Markdown table. A merged cell is written into each place that it covers, so that no value moves under another header."""
    lines: List[str] = []
    cells: Dict[int, str] = {}
    from_above: Dict[int, Tuple[str, int]] = {}  # column -> the text of a cell that covers more rows, and how many of them are left
    for row in rows:
        above, cells = cells, {column: text for column, (text, _) in from_above.items()}
        from_above = {column: (text, left - 1) for column, (text, left) in from_above.items() if left > 1}
        column = 0
        for text, columns, height in row:
            shown = " ".join((text or "").split()).replace("|", "\\|")
            left = (MOST_ROWS if str(height) == "0" else _span(height, MOST_ROWS)) - 1
            for _ in range(_span(columns)):
                while column in cells:
                    column += 1
                cells[column] = _again(above.get(column, "")) if text is None else shown
                if left:
                    from_above[column] = (_again(shown), left)
        if cells:
            lines.append("| " + " | ".join(cells.get(n, "") for n in range(max(cells) + 1)) + " |")
            if len(lines) == 1:
                lines.append("|" + "---|" * (max(cells) + 1))
    return "\n".join(lines)


def _item(sign: str, text: str) -> str:
    """A list item; what follows its first line is indented, so that it belongs to the item."""
    return f"{sign} " + text.strip().replace("\n", "\n   ")


def _link(text: str, url: str) -> str:
    return url if text in ("", url) else f"[{text}]({url})"


def _mark(name: str, details: Iterable[str] = (), url: str = "") -> str:
    """What stands for something that is no text."""
    said = ", ".join(" ".join(d.split()).replace("]", ")")[:200] + ("…" if len(d) > 200 else "") for d in details if d)
    url = url.strip()
    return f"![{name}{': ' + said if said else ''}]({re.split('[;,]', url, maxsplit=1)[0] if url.startswith('data:') else url})"


def figma_text(layer: Dict[str, Any]) -> str:
    """The words of a layer in one line, as the REST API of Figma returns them, with what their look says: struck out, a power, a link, or the points of a list."""
    looks, numbers = layer.get("styleOverrideTable") or {}, iter(layer.get("characterStyleOverrides") or ())
    letters = [([next(numbers, 0) for _ in range(2 if letter > "\uffff" else 1)][0], letter) for letter in str(layer.get("characters") or "")]  # Figma counts 😀 twice
    runs: List[Run] = []
    for number, group in itertools.groupby(letters, key=lambda row: row[0]):
        look, text = {**(layer.get("style") or {}), **(looks.get(str(number)) or {})}, "".join(letter for _, letter in group)
        url = str((look.get("hyperlink") or {}).get("url") or "")
        text = raised(text) if look.get("fontVariantPosition") == "SUPER" else text
        words = text.strip()
        runs.append(Run(text.replace(words, _link(words, url), 1) if words and url else text, look.get("textDecoration") == "STRIKETHROUGH"))
    kinds = [*(layer.get("lineTypes") or ())]
    lines = [f"- {line}" if line.strip() and kinds[n:n + 1] not in ([], ["NONE"]) else line for n, line in enumerate(join_runs(runs).split("\n"))]
    return " ".join(" ".join(lines).split())


# ---------------------------------------------------------------------------
# Jira and Confluence: Atlassian Document Format (JSON)
# ---------------------------------------------------------------------------

_SPOKEN = ("mention", "status", "placeholder")  # nodes whose words are in their attributes
_CARDS = ("inlineCard", "blockCard", "embedCard")
_JOINED = {"paragraph": "", "heading": "", "codeBlock": "", "caption": "", "taskItem": "", "decisionItem": "", "listItem": "\n"}
# Nodes that say nothing when they are empty. Another one without a text stands for something that a text cannot show, such as a diagram.
_BLANK = frozenset(
    "doc rule panel blockquote expand nestedExpand layoutSection layoutColumn listItem decisionItem table tableRow tableCell tableHeader mediaSingle mediaGroup caption"
    " extensionFrame".split()
)
_ONLY_ABOUT_THE_PAGE = ("toc", "anchor")  # macros that repeat what the page says


def adf_to_markdown(node: Any) -> str:
    """Atlassian's document format as Markdown."""
    if isinstance(node, list):
        return "\n\n".join(filter(None, map(adf_to_markdown, node)))
    if not isinstance(node, dict):
        return "" if node is None else str(node)
    kind = str(node.get("type") or "")
    attrs: Dict[str, Any] = node["attrs"] if isinstance(node.get("attrs"), dict) else {}
    children: List[Any] = node["content"] if isinstance(node.get("content"), list) else []
    if kind == "text":
        return _marked_text(node)
    if kind == "hardBreak":
        return "\n"
    if kind in ("bulletList", "orderedList", "decisionList"):
        first = int(attrs["order"]) if str(attrs.get("order") or "").isdecimal() else 1
        return "\n".join(_item(f"{n}." if kind == "orderedList" else "-", text) for n, text in enumerate(map(adf_to_markdown, children), first) if text.strip())
    if kind == "taskList":
        return "\n".join(filter(None, map(_task, children)))
    if kind == "table":
        rows = [dicts_in(child.get("content")) if isinstance(child, dict) else [] for child in children]
        around = [adf_to_markdown(child) for child, cells in zip(children, rows) if not cells]
        return "\n\n".join(filter(None, [*around, _table(map(_adf_cell, cells) for cells in rows)]))

    inside = _JOINED.get(kind, "\n\n").join(filter(None, map(adf_to_markdown, children)))
    if kind == "paragraph":
        is_bold = all(isinstance(c, dict) and any(m.get("type") == "strong" for m in c.get("marks") or []) for c in children)
        return f"**{inside.strip()}**" if is_bold and inside.strip() else inside.strip()  # people write headings like this
    if kind == "heading":
        level = int(attrs["level"]) if str(attrs.get("level") or "").isdecimal() else 2
        return f"{'#' * max(1, min(6, level))} {' '.join(inside.split())}" if inside.strip() else ""
    if kind == "codeBlock":
        return f"```{attrs.get('language') or ''}\n{inside}\n```"
    if str(attrs.get("title") or "").strip():
        return f"**{str(attrs['title']).strip()}**\n\n{inside}".strip()
    if kind == "date":
        return _day(attrs.get("timestamp"))
    if kind == "emoji":
        return str(attrs.get("text") or attrs.get("shortName") or "")
    if kind in _SPOKEN:
        return str(attrs.get("text") or "")
    if kind in _CARDS:
        data: Dict[str, Any] = attrs["data"] if isinstance(attrs.get("data"), dict) else {}
        return str(attrs.get("url") or data.get("url") or data.get("name") or "")
    if kind in ("media", "mediaInline"):
        return _mark(str(attrs.get("alt") or "file"), url=str(attrs.get("url") or ""))
    if attrs.get("extensionKey"):
        return _extension(str(attrs["extensionKey"]), attrs.get("parameters"), list(map(adf_to_markdown, children)), title=str(attrs.get("text") or ""))
    if inside or kind in _BLANK:
        return inside
    return str(attrs.get("text") or "") or _mark(kind)


def _extension(name: str, parameters: Any, bodies: Sequence[str], title: str = "") -> str:
    """A macro of the new editor: its texts under the titles that only its parameters have. Without a text it leaves a mark, with the `title` that its app gives it."""
    if name in _ONLY_ABOUT_THE_PAGE:
        return ""
    parameters = parameters if isinstance(parameters, dict) else {}
    values = parameters["macroParams"] if isinstance(parameters.get("macroParams"), dict) else {}
    given = {key: str(value.get("value") or "") if isinstance(value, dict) else str(value or "") for key, value in values.items()}
    if name == "jira" and given.get("key"):
        return given["key"]
    if any(bodies):
        titles = [str(tab.get("title") or "") for tab in dicts_in(parameters.get("tabs"))] or [given.get("title", "")]
        rows = itertools.zip_longest(titles, bodies, fillvalue="")
        return "\n\n".join(part for title, body in rows for part in (f"**{title}**" if title else "", body) if part)
    url = next((value for value in given.values() if _is_address(value)), "")
    return _mark(title or name, [value for value in given.values() if value != url], url)


def _is_address(value: str) -> bool:
    return value.startswith(("http://", "https://"))


def _adf_cell(cell: Dict[str, Any]) -> Cell:
    attrs = cell.get("attrs") or {}
    return adf_to_markdown(cell), attrs.get("colspan"), attrs.get("rowspan")


def _marked_text(node: Dict[str, Any]) -> str:
    """Words with what changes their meaning: a name in code, something that no longer holds, a link."""
    text = str(node.get("text") or "")
    marks = {str(m.get("type")): m.get("attrs") or {} for m in node.get("marks") or [] if isinstance(m, dict)}
    if "code" in marks:
        text = _around(text, lambda words: f"`{words}`")
    if marks.get("subsup", {}).get("type") == "sup":
        text = raised(text)
    if "strike" in marks:
        text = struck_out(text)
    href = str(marks.get("link", {}).get("href") or "")
    return _around(text, lambda words: _link(words, href)) if href else text


def _task(node: Any) -> str:
    if not isinstance(node, dict) or not isinstance(node.get("content"), list):
        return adf_to_markdown(node)
    if node.get("type") == "taskList":
        return "  " + adf_to_markdown(node).replace("\n", "\n  ")
    parts = map(adf_to_markdown, node["content"])
    text = " ".join(("" if node.get("type") == "taskItem" else " ").join(parts).split())
    is_done = str((node.get("attrs") or {}).get("state") or "").upper() == "DONE"
    return f"- [{'x' if is_done else ' '}] {text}" if text else ""


def _day(milliseconds: Any) -> str:
    try:
        return dt.datetime.fromtimestamp(int(milliseconds) / 1000, dt.timezone.utc).date().isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return str(milliseconds or "")


# ---------------------------------------------------------------------------
# What a tool returned: the text of a field or a page, in whatever form
# ---------------------------------------------------------------------------

_HTML_RE = re.compile(
    r"\s*(?:<!--.*?-->\s*|<\?xml[^>]*>\s*)*<(?:!doctype|html|body|p|h[1-6]|ul|ol|dl|table|div|section|article|aside|header|footer|main|nav|figure|details|pre|blockquote|hr|a|strong|em|ac:[\w-]+)\b",
    re.IGNORECASE | re.DOTALL,
)
# Markdown can start with a tag too. A blank line ends that HTML, and a heading, a list or a table behind it is Markdown. HTML has those only in its code.
_MARKDOWN_RE = re.compile(r"\n[ \t]*\n {0,3}(?:#{1,6} |[-*+] |\d+\. |\||```)")
_CODE_RE = re.compile(r"</?pre\b|<!\[CDATA\[|\]\]>", re.IGNORECASE)
_NAMES_OF_A_FORMAT = ("format", "representation", "type", "contentFormat", "content_format")
_FORMS_OF_HTML = {"html", "storage", "view", "export_view"}


def _is_html(text: str) -> bool:
    return bool(_HTML_RE.match(text)) and not _MARKDOWN_RE.search("".join(_CODE_RE.split(text)[::2]))


def rich_text(value: Any) -> str:
    """What people wrote, as Markdown without the backslashes of a converter. An MCP returns HTML where Markdown has no form for a part of the text."""
    if isinstance(value, str) and value.lstrip().startswith("{"):
        with contextlib.suppress(ValueError):
            value = json.loads(value)
    if isinstance(value, dict) and value.get("type") != "doc":
        return json.dumps(value, ensure_ascii=False, indent=1)
    text = adf_to_markdown(value)
    if not isinstance(value, str):
        return text
    return html_to_markdown(text) if _is_html(text) else without_escapes(text)


KEPT = "Markdown of this kit"  # the format of a page that was read before; a tag in its text is a word of the page
CUT = "the rest of it: the answer says that it is cut"
LOST_IN_MARKDOWN = "what Markdown has no form for, such as status marks and macros"


def _said_of(answer: Any) -> Dict[str, Any]:
    """What an answer says of itself: `hasMore`, `has_more` and `HasMore` are the same."""
    return {re.sub("[^a-z]", "", str(name).lower()): value for name, value in answer.items()} if isinstance(answer, dict) else {}


def is_cut(answer: Any) -> bool:
    """Whether an answer says that it is only the beginning of a text."""
    said = _said_of(answer)
    return bool(said.get("truncated") or said.get("istruncated"))


def _said_around(answer: Any) -> List[Dict[str, Any]]:
    """What an answer with a list says of the list, in all the places where an answer does that."""
    said = _said_of(answer)
    return [said, *(row for name in ("data", "links", "pageinfo", "meta") if isinstance(said.get(name), dict) for row in _said_around(said[name]))]


def goes_on(answer: Any) -> bool:
    """Whether an answer with a list says that the list is longer."""
    names = ("next", "nextpage", "nextcursor", "nextpagetoken", "hasmore", "hasnextpage")
    return any(is_cut(said) or any(said.get(name) for name in names) or said.get("islast") is False for said in _said_around(answer))


def _total_of(answer: Any) -> int:
    """How many rows there are, as far as an answer with some of them says it."""
    totals = (str(said.get(name)) for said in _said_around(answer) for name in ("total", "totalsize", "totalcount"))
    return next((int(total) for total in totals if total.isdecimal()), 0)


def is_longer(answer: Any, count: int) -> bool:
    """Whether the list in an answer has more than these rows, as far as the answer says so."""
    return _total_of(answer) > count or goes_on(answer)


def _missing_in(answer: Dict[str, Any], *more: str) -> List[str]:
    """What is not in the text of an answer: known from the one who asked for it, what the answer says itself, and `more`."""
    known = answer.get("missing")
    cut = CUT if is_cut(answer) or is_cut(answer.get("body")) else ""
    return list(dict.fromkeys(str(what) for what in [*(known if isinstance(known, list) else [known]), cut, *more] if what))


def what_a_page_lacks(page: Dict[str, Any]) -> List[str]:
    """What a tool did not return of a page."""
    body = _body(page)
    lossy = isinstance(body, dict) and body.get("lossyConversion")
    return _missing_in(page, LOST_IN_MARKDOWN if lossy else "", counted(len(_files_of(page)), "attachment"), *(_spoken(said)[1] for said in comments_of(page)))


def page_to_markdown(page: Dict[str, Any]) -> str:
    """The text of a Confluence page, as `twg`, an MCP or the REST API returned it, with the comments below it."""
    if page.get("format") == KEPT:
        return str(page["markdown"])
    text, spoken = _text_in(page), [row for said in comments_of(page) for row in _spoken(said)[0]]
    metadata = page.get("metadata")
    labels = _field_text(_rows_in(page.get("labels") or (metadata.get("labels") if isinstance(metadata, dict) else None)))
    status = _field_text(page.get("status"))
    about = [f"- Labels: {labels}" if labels else "", f"- Status: {status}" if status not in ("", "current") else ""]
    parts = [("Fields", list(filter(None, about))), ("Attachments", [f"- {name}" for name in _files_of(page)]), ("Comments", spoken)]
    parts.append(("Also in the answer", _not_yet_in("\n".join([str(page.get("title") or ""), text, *(row for _, rows in parts for row in rows)]), page)))
    return "\n\n".join([text, *(part for title, rows in parts if rows for part in (f"## {title}", "\n".join(rows)))])


def _text_in(page: Dict[str, Any]) -> str:
    """The text of a page or of a comment, whatever its form is."""
    body = _body(page)
    form = ""
    if isinstance(body, dict):
        form = next((str(body[name]) for name in _NAMES_OF_A_FORMAT if body.get(name)), "").lower()
        if body.get("outputFile") and Path(str(body["outputFile"])).is_file():
            body = Path(str(body["outputFile"])).read_text(encoding="utf-8", errors="replace")
        else:
            forms = [(name, body.get(name)) for name in ("storage", "atlas_doc_format", "view", "export_view")]
            values = [(name, value.get("value")) for name, value in [*forms, (form, body)] if isinstance(value, dict)]
            form, body = next((row for row in values if row[1]), (form, body))
    return html_to_markdown(body) if form in _FORMS_OF_HTML and isinstance(body, str) and "<" in body else rich_text(body)


def _body(page: Dict[str, Any]) -> Any:
    """The text of a page or of a comment, whatever its name is. An empty one counts only when there is no other."""
    bodies = [page[name] for name in ("markdown", "body", "text") if page.get(name) is not None]
    bodies += [page[name] for name in ("content", "html") if isinstance(page.get(name), str)]
    return next(filter(None, bodies), bodies[0] if bodies else None)


def comments_of(page: Dict[str, Any]) -> List[Any]:
    """The comments on a page. Those on some words of it can be in a list of their own."""
    return [page[name] for name in ("comments", "footerComments", "inlineComments", "footer_comments", "inline_comments") if page.get(name) is not None]


def _comments_in(said: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """The comments in an answer, whatever is around them, and what is said about their list."""
    if isinstance(said, str):
        return [{"body": said}] if said.strip() else [], {}
    if isinstance(said, dict):
        body = _body(said) or said.get("comment") or (said.get("message") if said.get("author") else None)
        if body and (isinstance(body, str) or "comments" not in body):
            return [{**said, "body": body}], {}
    about = {name: value for name, value in said.items() if not isinstance(value, (dict, list))} if isinstance(said, dict) else {}
    comments: List[Dict[str, Any]] = []
    for row in said.values() if isinstance(said, dict) else said if isinstance(said, list) else ():
        if isinstance(said, list) or isinstance(row, (dict, list)):
            found, more = _comments_in(row)
            comments += found
            about.update(more)
    return comments, about


def spoken_in(answer: Any) -> List[str]:
    return _spoken(answer)[0]


def _spoken(said: Any, is_reply: bool = False) -> Tuple[List[str], str]:
    """The comments in an answer, each as an item of a list with its replies behind it, and which ones are not in the answer."""
    if isinstance(said, int):
        return [], counted(said, "comment")
    comments, about = _comments_in(said)
    rows: List[str] = []
    lacks: List[str] = []
    for comment in comments:
        words = _text_in(comment).strip()
        place = " ".join(str(comment.get("inlineOriginalSelection") or "").split())
        readers = comment["visibility"].get("value") if isinstance(comment.get("visibility"), dict) else ""
        marks = [f'about "{place}"' if place else "", "in reply" if is_reply or comment.get("parentId") else "", "resolved" if str(comment.get("resolutionStatus")).lower() == "resolved" else ""]
        marks += [f"only for {readers}" if readers else "", "internal" if comment.get("jsdPublic") is False else ""]
        if words:
            rows.append(f"- [{', '.join(filter(None, [_person(comment.get('author') or comment.get('authorName')) or 'comment', *marks]))}] {words}")
        replies, what = _spoken([comment.get(name) for name in ("replies", "children", "comments")], is_reply=True)
        rows += replies
        lacks.append(what)
    more = _total_of(about) - len(comments)
    if more > 0:
        lacks.insert(0, ("1 reply" if more == 1 else f"{more} replies") if is_reply else counted(more, "comment"))
    elif goes_on(about):
        lacks.insert(0, "some replies" if is_reply else f"the comments after the first {len(comments)}")
    return rows, ", ".join(dict.fromkeys(filter(None, lacks)))


# ---------------------------------------------------------------------------
# Jira: a ticket with everything that people wrote in it
# ---------------------------------------------------------------------------

# Fields that say who works on a ticket and when, or that are shown in a place of their own.
_IN_A_PLACE_OF_ITS_OWN = frozenset("fields renderedfields data summary description comment comments subtasks parent issuelinks attachment attachments customfields remotelinks remote_links".split())
_NOT_ABOUT_THE_WORK = _IN_A_PLACE_OF_ITS_OWN | frozenset(
    "id key self url weburl link type expand names schema changelog operations transitions editmeta errors warnings missing format truncated istruncated is_truncated "
    "assignee creator reporter created updated duedate resolutiondate lastviewed statuscategory statuscategorychangedate project issuetype issuerestriction "
    "votes watches worklog worklogs workratio progress aggregateprogress timetracking timespent timeestimate timeoriginalestimate "
    "aggregatetimespent aggregatetimeestimate aggregatetimeoriginalestimate security rank sprint development thumbnail".split()
)
# What else a program says: how a status is meant, who changed a page and when, where it is, and how long somebody has for an answer.
_OF_A_PROGRAM = (_NOT_ABOUT_THE_WORK - _IN_A_PLACE_OF_ITS_OWN) | frozenset(
    "status priority resolution author version history space container _links _expandable lastmodified friendlylastmodified when friendlywhen size mediatype iconurl avatarurls avatarid "
    "haslink showfield hasepiclinkfielddependency noneditablereason currentstatus helptext completedcycles ongoingcycle friendly".split()
)
_TICKET_KEY_RE = re.compile(r"[A-Z][A-Z0-9_]+-\d+$")
_COUNT_RE = re.compile(r"comments?_?(?:count|total)", re.IGNORECASE)
_OF_A_PLUGIN_RE = re.compile(r"\d+\|[0-9a-z]+:[0-9a-z]*|\{(?:[\w-]+=.*)?\}", re.DOTALL)  # a rank, and what the panel "Development" keeps


def _is_of_a_program(name: str, names: Container[str]) -> bool:
    """Whether an answer has this name from a program. People begin the name of a field with a capital letter: `URL`, `Format`."""
    return name.lower() in names and not name[:1].isupper()


def fields_of(issue: Dict[str, Any]) -> Dict[str, Any]:
    """The fields of a ticket. The REST API has them in a part of their own, other answers have them beside the key."""
    fields = issue.get("fields")
    return fields if isinstance(fields, dict) else issue


def ticket_to_markdown(issue: Dict[str, Any]) -> Tuple[str, List[str]]:
    """A Jira ticket as Markdown, as `twg`, an MCP or the REST API returned it, and what is not in this text.

    Teams keep acceptance criteria in fields of their own, so every field with words is here, under the name that people see.
    """
    fields = fields_of(issue)
    names: Dict[str, Any] = issue["names"] if isinstance(issue.get("names"), dict) else {}
    rendered = issue.get("renderedFields")
    description = fields.get("description") or (rendered.get("description") if isinstance(rendered, dict) else None)
    blocks = [f"# {issue.get('key') or ''}: {fields.get('summary') or ''}", rich_text(description).strip()]
    lines: List[str] = []
    for name, value, words in _ticket_fields({**issue, **fields}, names):
        if "\n" in words or isinstance(value, dict) and value.get("type") == "doc":
            blocks += [f"## {name}", words]
        elif words:
            lines.append(f"- {name}: {words}")
    lists = [("Fields", lines), ("Tickets around it", _tickets_around(issue)), ("Links", _remote_links(issue, fields))]
    files = _files_of(fields) or _files_of(issue)
    lists.append(("Attachments", [f"- {name}" for name in files]))
    spoken, unheard = _comments_on(issue)
    lists.append(("Jira Comments", spoken))
    lists.append(("Also in the answer", _not_yet_in("\n".join([*blocks, *(row for _, rows in lists for row in rows)]), issue, names)))
    for title, rows in lists:
        blocks += [f"## {title}", "\n".join(rows)] if rows else []
    return "\n\n".join(filter(None, blocks)), _missing_in(issue, counted(len(files), "attachment"), unheard or "")


def _comments_on(issue: Dict[str, Any]) -> Tuple[List[str], Optional[str]]:
    """The comments on a ticket, and which ones the answer does not have. It may tell of them in several places, or only how many there are."""
    fields = fields_of(issue)
    lists = [_spoken(said) for said in (issue.get("comments"), fields.get("comments"), fields.get("comment")) if said is not None]
    counts = [value for part in (issue, fields) for name, value in part.items() if _COUNT_RE.fullmatch(name) and isinstance(value, int)]
    if not lists and not counts:
        return [], None
    rows, unheard = max(lists, key=lambda found: len(found[0]), default=([], ""))
    more = max(counts, default=0) - len(rows)
    return rows, unheard or (counted(more, "comment") if more > 0 else "")


def unheard_in(issue: Dict[str, Any]) -> Optional[str]:
    """Which comments the answer for a ticket does not have, such as `28 comments`; None when it says nothing about comments."""
    return _comments_on(issue)[1]


def tickets_in(answer: Any) -> List[Dict[str, Any]]:
    """The Jira tickets in an answer of `twg`, of an MCP or of the REST API, whatever is around them.

    An MCP gives the comments of a ticket on their own. Saved as `comments` next to the ticket, they belong to it.
    """
    if isinstance(answer, list):
        return [ticket for row in answer for ticket in tickets_in(row)]
    if not isinstance(answer, dict):
        return []
    if _TICKET_KEY_RE.match(str(answer.get("key"))) and (isinstance(answer.get("fields"), dict) or answer.get("summary") or answer.get("description")):
        return [answer]
    found = [ticket for value in answer.values() for ticket in tickets_in(value)]
    if len(found) == 1 and answer.get("comments") is not None:
        found = [{**found[0], "comments": answer["comments"]}]
    return found


def pages_in(answer: Any) -> List[Dict[str, Any]]:
    """The Confluence pages in such an answer. One that has no text here, for example only a summary, is not among them."""
    if isinstance(answer, list):
        return [page for row in answer for page in pages_in(row)]
    if not isinstance(answer, dict):
        return []
    body = _body({**answer, "text": None})
    if body is None:
        return [page for name, value in answer.items() if name != "comments" for page in pages_in(value)]
    in_a_file = str(body.get("outputFile") or "") if isinstance(body, dict) else ""
    if in_a_file and not Path(in_a_file).is_file():
        return []
    return [{**(answer["metadata"] if isinstance(answer.get("metadata"), dict) else {}), **answer}]


def has_a_name(page: Dict[str, Any]) -> bool:
    return isinstance(page.get("title"), str) and bool(page["title"]) and isinstance(page.get("pageId") or page.get("id"), (str, int))


# What only the answers of Atlassian have, and what else a page or a ticket has that somebody wrote down by hand.
_OF_A_PAGE = frozenset("pageid contentid spaceid spacekey space ancestors markdown".split())
_OF_A_TICKET = frozenset("fields summary issuetype renderedfields customfields assignee reporter issuelinks subtasks".split())
_OF_A_NOTE = frozenset("id title body text content html url link comments".split())
_ADDRESS_RE = re.compile(r"/browse/|/rest/api/|/wiki/|/spaces/|\.atlassian\.net\b")


def _is_of_atlassian(document: Dict[str, Any], names: Container[str]) -> bool:
    body = document.get("body")
    addresses = [document.get(name) for name in ("url", "self", "webUrl", "link", "_links")]
    return (
        any(str(name).lower() in names for name, value in document.items() if value not in (None, ""))
        or isinstance(body, dict) and any(name in body for name in (*_NAMES_OF_A_FORMAT, *_FORMS_OF_HTML, "atlas_doc_format", "outputFile"))
        or bool(_ADDRESS_RE.search(json.dumps(addresses, ensure_ascii=False)))
    )


def is_an_export(data: Any) -> bool:
    """Whether a file has tickets of Jira or pages of Confluence. Many another file has a `key` with a `description`, or a `title` with a `body`."""
    tickets, pages = tickets_in(data), [page for page in pages_in(data) if has_a_name(page)]
    if any(_is_of_atlassian(ticket, _OF_A_TICKET) for ticket in tickets) or any(_is_of_atlassian(page, _OF_A_PAGE) for page in pages):
        return True
    are_notes = all(isinstance(_body(page), str) and {str(name).lower() for name in page} <= _OF_A_NOTE for page in pages)
    return bool(pages) and not tickets and are_notes and beside_documents(data) is None


def _has_words(value: Any) -> bool:
    """Whether a person wrote a part of a file. Numbers, addresses and single words are notes of the program that made it."""
    if isinstance(value, (dict, list)):
        return any(map(_has_words, value.values() if isinstance(value, dict) else value))
    return isinstance(value, str) and bool(re.search(r"\s|[^\x00-\x7f]", value.strip()))


def beside_documents(data: Any) -> Any:
    """What else is in a file with tickets or pages, such as a page of which it has only the title. None when that is nothing that people wrote."""
    if isinstance(data, list):
        return [rest for rest in map(beside_documents, data) if rest] or None
    if not isinstance(data, dict):
        return data if _has_words(data) else None
    tickets, pages = tickets_in(data), [page for page in pages_in(data) if has_a_name(page)]
    if not tickets and not pages:
        return data if data.get("title") or data.get("key") or _has_words(data) else None
    if tickets == [data] or _body({**data, "text": None}) is not None:
        return None
    # The comments beside a single ticket are its own.
    return {name: rest for name, value in data.items() if (name != "comments" or len(tickets) != 1) and (rest := beside_documents(value))} or None


def dicts_in(value: Any) -> List[Dict[str, Any]]:
    """The rows of a list, without what is no row."""
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _rows_in(value: Any) -> List[Any]:
    """The rows of a list, whether it stands alone or in an object such as `{"results": […]}`."""
    if isinstance(value, dict):
        value = next((rows for rows in value.values() if isinstance(rows, list)), None)
    return value if isinstance(value, list) else []


def _files_of(answer: Dict[str, Any]) -> List[str]:
    """The names of the files at a ticket or a page."""
    children = answer.get("children")
    places = (answer.get("attachment"), answer.get("attachments"), children.get("attachment") if isinstance(children, dict) else None)
    return [str(file.get("filename") or file.get("name") or file.get("title") or "a file") for place in places for file in dicts_in(_rows_in(place))]


def _person(value: Any) -> str:
    return str((value.get("displayName") or value.get("name") if isinstance(value, dict) else value) or "")


def _is_person(value: Any) -> bool:
    return isinstance(value, dict) and ("displayName" in value or "accountId" in value)


# ---------------------------------------------------------------------------
# What a reader does not expect. Its words are in the text all the same
# ---------------------------------------------------------------------------

_CODE_OF_A_PAGE_RE = re.compile(r"<(script|style)\b.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_BETWEEN_WORDS_RE = re.compile(r"<[^<>]*>|\n")


def _letters(text: str) -> str:
    return "".join(re.findall(r"[^\W_]+", text)).casefold()


def _not_yet_in(text: str, answer: Any, names: Optional[Dict[str, Any]] = None) -> List[str]:
    """What people wrote in an answer and its text does not have, as items of a list, each with the name that it has there.

    `names` are those that people see, for fields such as `customfield_1`. Every form that is known here is read before. This is for the others, so that no words get lost because nobody thought of a form.
    """
    said, at = _letters(text), 0
    rows: Dict[str, None] = {}

    def is_said(words: str) -> bool:
        nonlocal at
        wanted = _letters(html.unescape(words).strip().removeprefix("Re: "))
        found = said.find(wanted, at)
        found = said.find(wanted) if found < 0 else found
        at = max(found, 0)
        return found >= 0

    def look(value: Any, name: str) -> None:
        if isinstance(value, dict) and not _is_person(value):
            for key, row in value.items():
                shown = str((names or {}).get(key) or key)
                if not _is_of_a_program(str(key), _OF_A_PROGRAM) and shown.lower() != "sprint":
                    look(row, shown)
        elif isinstance(value, list):
            for row in value:
                look(row, name)
        elif isinstance(value, str) and _has_words(value):
            if value.lstrip().startswith(("{", "[")):
                with contextlib.suppress(ValueError):
                    look(json.loads(value), name)
                    return
            parts = [part.strip() for part in _BETWEEN_WORDS_RE.split(_CODE_OF_A_PAGE_RE.sub("", value)) if _has_words(part)]
            new = [part for part in parts if not is_said(part)]
            if new:
                words = html.unescape(" ".join(new)) if len(new) < len(parts) else html_to_markdown(value) if "</" in value else value
                rows[f"- {name}: " + words.strip().replace("\n", "\n  ")] = None

    look(answer, "")
    return list(rows)


def _ticket_fields(fields: Dict[str, Any], names: Dict[str, Any]) -> Iterator[Tuple[str, Any, str]]:
    """The fields that may say something about the work, each with its words, long texts first."""
    own = fields.get("customFields")
    more = own.items() if isinstance(own, dict) else [(str(row.get("name") or row.get("id") or ""), row.get("value")) for row in dicts_in(own)]
    known: List[Tuple[str, Any]] = []
    for key, value in fields.items():
        if _is_of_a_program(key, _NOT_ABOUT_THE_WORK) or _COUNT_RE.fullmatch(key):
            continue
        if key.startswith("customfield") and isinstance(value, dict) and value.get("name") and "value" in value:  # some servers put both there
            known.append((str(value["name"]), value["value"]))
        else:
            known.append((str(names.get(key) or (key if key.startswith("customfield") or key[:1].isupper() else key.capitalize())), value))
    named = [(name, value, _field_text(value)) for name, value in (*known, *more) if name.lower() != "sprint"]  # that is only about when
    order = {"Environment": -1, "Labels": 1, "Components": 2, "Priority": 3, "Status": 4}  # what a team added itself comes before the rest
    return iter(sorted(named, key=lambda row: order.get(row[0], 0)))


def _field_text(value: Any) -> str:
    """The value of a field as people read it. Empty for a person, and for what a plugin keeps for itself."""
    if isinstance(value, list):
        rows = [text for text in map(_field_text, value) if text]
        return "\n".join(f"- {row}" for row in rows) if len(rows) > 1 and any(re.search(r"\w: ", row) for row in rows) else ", ".join(rows)
    if isinstance(value, dict):
        if value.get("type") == "doc":
            return rich_text(value).strip()
        option = next((value[name] for name in ("value", "name") if value.get(name) not in (None, "")), None)
        if _is_person(value) or option is not None:
            return "" if _is_person(value) else ", ".join(filter(None, (_field_text(option), _field_text(value.get("child")))))
        if value.get("url") and value.get("title"):
            return _link(str(value["title"]), str(value["url"]))
        parts = [(name, _field_text(row)) for name, row in value.items() if name.lower() not in _OF_A_PROGRAM]
        if len(parts) == 1 and parts[0][0] == "fields":
            return parts[0][1]
        return "; ".join(f"{name}: " + ("\n" if text.startswith("- ") else "") + text for name, text in parts if text)
    if not isinstance(value, str):
        return "" if value is None else str(value).lower() if isinstance(value, bool) else f"{value:.15g}" if isinstance(value, float) else str(value)
    if _OF_A_PLUGIN_RE.fullmatch(value.strip()):
        return ""
    if value.lstrip().startswith("{"):
        with contextlib.suppress(ValueError):
            return _field_text(json.loads(value))
    return rich_text(value).strip()


class RelatedTicket(NamedTuple):
    relation: str  # "parent", "sub-task", or how Jira names the link, such as "blocks"
    key: str
    summary: str = ""
    status: str = ""


def related_tickets(issue: Dict[str, Any]) -> List[RelatedTicket]:
    """The parent, the sub-tasks and the linked tickets of a ticket."""
    fields = fields_of(issue)

    def ticket(relation: str, value: Any) -> RelatedTicket:
        value = value if isinstance(value, dict) else {"key": value}
        about = fields_of(value)
        return RelatedTicket(relation, str(value.get("key") or "").strip(), str(about.get("summary") or ""), _field_text(about.get("status")))

    def rows(*keys: str) -> List[Any]:
        return next((value for key in keys for value in (fields.get(key), issue.get(key)) if isinstance(value, list)), [])

    found = [ticket("parent", fields.get("parent")), *(ticket("sub-task", child) for child in rows("subtasks", "subTasks"))]
    for link in rows("issuelinks", "issueLinks"):
        kind = link.get("type") if isinstance(link, dict) else None
        ends = {side: value for side, value in link.items() if isinstance(value, dict) and value.get("key")} if isinstance(link, dict) else {}
        for side, value in (ends or {"": link}).items():
            relation = kind.get(side[: -len("Issue")]) if isinstance(kind, dict) else kind  # REST: {"inward": "is blocked by"} for `inwardIssue`
            found.append(ticket(str(relation or "linked"), value))
    return [t for t in found if t.key]


def _tickets_around(issue: Dict[str, Any]) -> List[str]:
    return [f"- {t.relation} {t.key}" + (f": {t.summary}" if t.summary else "") + (f" ({t.status})" if t.status else "") for t in related_tickets(issue)]


def _remote_links(issue: Dict[str, Any], fields: Dict[str, Any]) -> List[str]:
    rows = dicts_in(issue.get("remoteLinks") or issue.get("remote_links") or fields.get("remoteLinks"))
    links = [row["object"] if isinstance(row.get("object"), dict) else row for row in rows]
    return [f"- {_link(str(link.get('title') or ''), str(link['url']))}" for link in links if link.get("url")]


# ---------------------------------------------------------------------------
# Confluence's storage format, and other HTML
# ---------------------------------------------------------------------------

_NO_END = frozenset("area base br col embed hr img input link meta param source track wbr".split())
_NOT_SHOWN = frozenset("head script style template noscript ac:adf-attribute ac:adf-fallback ac:task-id ac:task-uuid".split())
_BLOCKS = frozenset(
    "address article aside blockquote body center dd details dialog div dl dt fieldset figcaption figure footer form h1 h2 h3 h4 h5 h6 header hr html iframe li main nav ol p pre "
    "section summary table tbody td tfoot th thead tr ul ac:layout ac:layout-section ac:layout-cell ac:rich-text-body ac:task-list ac:task ac:adf-extension ac:adf-content "
    "select datalist optgroup option button textarea svg text foreignobject".split()
)
# A tag that ends an open one of the same kind, and what it does not reach behind.
_ENDS = {"li": ("li",), "option": ("option",), "p": ("p",), "tr": ("tr", "td", "th"), "td": ("td", "th"), "th": ("td", "th"), "dt": ("dt", "dd"), "dd": ("dt", "dd")}
_WALLS = {"li": ("ul", "ol"), "option": ("select", "datalist"), "p": ("td", "th", "li", "div"), "tr": ("table",), "td": ("table",), "th": ("table",), "dt": ("dl",), "dd": ("dl",)}
_INLINE_MACROS = ("status", "jira", *_ONLY_ABOUT_THE_PAGE)
# Tags of the HTML that Atlassian's own tools return. These say nothing when they are empty; another one, such as `sync-block`, shows something.
_BLANK_TYPE_RE = re.compile(r"(?:panel|layout|column|task|decision|expand|nested-expand|extension-frame|media-single|media-group|status|mention|placeholder)\b")


class _Tag:
    __slots__ = ("name", "attrs", "children", "is_block", "is_struck")

    def __init__(self, name: str, attrs: Dict[str, str]) -> None:
        self.name, self.attrs = name, attrs
        self.children: List[Union[str, _Tag]] = []
        self.is_block = name in _BLOCKS or (name == "ac:structured-macro" and attrs.get("ac:name") not in _INLINE_MACROS)
        self.is_struck = name in ("del", "s", "strike") or "line-through" in attrs.get("style", "")

    def all(self, *names: str) -> List["_Tag"]:
        """The nearest tags with one of these names, however deep they are. None of them is in another one."""
        found: List[_Tag] = []
        waiting = [c for c in reversed(self.children) if isinstance(c, _Tag)]
        while waiting:
            tag = waiting.pop()
            if tag.name in names:
                found.append(tag)
            else:
                waiting += [c for c in reversed(tag.children) if isinstance(c, _Tag)]
        return found

    def parts(self, *names: str) -> List[Union[str, "_Tag"]]:
        """The same tags, with everything that stands around them: such as the caption of a table between its rows."""
        found: List[Union[str, _Tag]] = []
        for child in self.children:
            if isinstance(child, str) or child.name in names or not child.all(*names):
                found.append(child)
            else:
                found += child.parts(*names)
        return found

    def raw(self) -> str:
        """All the text inside, with its spaces and line ends."""
        return "".join(c if isinstance(c, str) else "\n" if c.name == "br" else c.raw() for c in self.children)


class _TreeBuilder(HTMLParser):
    """The tags of a page as a tree, also when some of them are never closed."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.root = _Tag("", {})
        self.open = [self.root]
        self.struck: Set[str] = set()  # the classes of what is struck out; Google Docs and Excel say it like this

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        for n in range(len(self.open) - 1, 0, -1):
            if self.open[n].name in _WALLS.get(tag, ()) or tag not in _ENDS:
                break
            if self.open[n].name in _ENDS[tag]:
                del self.open[n:]
        node = self._add(tag, attrs)
        if tag not in _NO_END and len(self.open) < DEEPEST:
            self.open.append(node)

    def handle_startendtag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        self._add(tag, attrs)

    def _add(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> _Tag:
        node = _Tag(tag, {name: value or "" for name, value in attrs})
        node.is_struck = node.is_struck or not self.struck.isdisjoint(node.attrs.get("class", "").split())
        self.open[-1].children.append(node)
        if node.is_block:
            for parent in reversed(self.open):
                if parent.is_block:
                    break
                parent.is_block = True
        return node

    def handle_endtag(self, tag: str) -> None:
        for n in range(len(self.open) - 1, 0, -1):
            if self.open[n].name == tag:
                for rule in self.open[n].raw().split("}") if tag == "style" else ():
                    selector, _, look = rule.partition("{")
                    self.struck.update(re.findall(r"\.([\w-]+)", selector) if "line-through" in look else ())
                del self.open[n:]
                return

    def handle_data(self, data: str) -> None:
        self.open[-1].children.append(data)


def _without_cdata(markup: str) -> Iterator[str]:
    """The marked text of code macros as normal text. The parsers of different Python versions do not agree on where it ends."""
    shown = 0
    while True:
        start = markup.find("<![CDATA[", shown)
        if start < 0:
            yield markup[shown:]
            return
        end = markup.find("]]>", start)
        end = end if end >= 0 else len(markup)
        yield markup[shown:start] + html.escape(markup[start + 9 : end], quote=False)
        shown = end + 3


def html_to_markdown(markup: str) -> str:
    """A page of Confluence in storage format, or any HTML, as Markdown."""
    builder = _TreeBuilder()
    builder.feed("".join(_without_cdata(markup)))
    builder.close()
    return without_escapes(re.sub(r"\n{3,}", "\n\n", _blocks_in(builder.root)).strip(), _with_plain_names)


def _blocks_in(tag: _Tag, between: str = "\n\n") -> str:
    """What stands in a tag: words next to each other are one block, and each table, list or paragraph is one. The spaces in an inline tag belong to its text."""
    blocks: List[str] = []
    words: List[str] = []
    for child in [*tag.children, None]:
        if child is None or (isinstance(child, _Tag) and child.is_block):
            text = re.sub(r"[ \t]*\n[ \t]*", "\n", re.sub(r"[ \t]+", " ", "".join(words)))
            blocks.append(text.strip() if tag.is_block else text)
            words = []
        if isinstance(child, str):
            words.append(re.sub(r"\s+", " ", child))
        elif child is not None:
            (blocks if child.is_block else words).append(_render(child))
    text = between.join(filter(None, blocks))
    return struck_out(text) if tag.is_struck else text


def _words(part: Union[str, _Tag]) -> str:
    return " ".join(part.split()) if isinstance(part, str) else _render(part)


def _row_cells(row: _Tag) -> Iterator[Cell]:
    for part in row.parts("td", "th"):
        if isinstance(part, _Tag) and part.name in ("td", "th"):
            yield _blocks_in(part), part.attrs.get("colspan"), part.attrs.get("rowspan")
        elif _words(part):
            yield _words(part), None, None


_FORMS_OF_A_NUMBER = {"a": "lowerLetter", "A": "upperLetter", "i": "lowerRoman", "I": "upperRoman"}


def _render(tag: _Tag) -> str:
    name, attrs = tag.name, tag.attrs
    if name in _NOT_SHOWN:
        return ""
    if name == "br":
        return "\n"
    if name == "pre":
        language = next((m[1] for code in tag.all("code") for m in [re.search(r"language-(\w+)", code.attrs.get("class", ""))] if m), "")
        return _code(tag.raw(), language)
    if name in ("ul", "ol", "select", "datalist"):
        return "\n".join(_list_items(tag))
    if name == "table":
        around = [_words(part) for part in tag.parts("tr") if isinstance(part, str) or part.name != "tr"]
        return "\n\n".join(filter(None, [*around, _table(map(_row_cells, tag.all("tr")))]))
    if name == "ac:task-list":
        return "\n".join(filter(None, (_render_task(part) if isinstance(part, _Tag) and part.name == "ac:task" else _words(part) for part in tag.parts("ac:task"))))
    if name == "ac:structured-macro":
        return _render_macro(tag)
    if name == "ac:link":
        return _render_page_link(tag)
    if name in ("img", "iframe", "video", "audio", "canvas", "object", "embed", "ac:image"):
        files = [r.attrs.get("ri:filename", "") for r in tag.all("ri:attachment")]
        urls = [attrs.get("src"), attrs.get("data"), *(r.attrs.get("ri:value") or r.attrs.get("src") for r in tag.all("ri:url", "source"))]
        mark = _mark(attrs.get("ac:alt") or attrs.get("alt") or next(filter(None, files), "") or name, url=next(filter(None, urls), None) or "")
        said = [_blocks_in(caption) for caption in tag.all("ac:caption")] if name == "ac:image" else [_blocks_in(tag)]
        return "\n\n".join(filter(None, [mark, *said]))
    if name == "time":
        return attrs.get("datetime") or tag.raw()
    if name == "input" and attrs.get("type") in ("checkbox", "radio"):
        return "[x] " if "checked" in attrs else "[ ] "
    if name == "input":
        return "" if attrs.get("type") == "hidden" else attrs.get("value") or attrs.get("placeholder") or ""
    if attrs.get("data-type", "").endswith("extension"):
        inner = [c for c in tag.children if isinstance(c, _Tag)]
        frames = inner if any(c.attrs.get("data-type") == "extension-frame" for c in inner) else [tag]
        parameters = None
        with contextlib.suppress(ValueError):
            parameters = json.loads(attrs.get("data-parameters", ""))
        return _extension(attrs.get("data-extension-key") or "macro", parameters, list(map(_blocks_in, frames)))
    if name == "ac:emoticon":
        return attrs.get("ac:emoji-fallback") or attrs.get("ac:emoji-shortname") or f":{attrs.get('ac:name', name)}:"
    if name.startswith("ri:"):  # without a title it has the key of a space, the number of a page, or the name of another tool and a key in it
        return next((attrs[key] for key in ("ri:content-title", "ri:filename", "ri:value") if attrs.get(key)), "@user" if name == "ri:user" else " ".join(attrs.values()))

    inside = _blocks_in(tag)
    line = " ".join(inside.split())
    if not line:
        return _shown_without_words(attrs) or inside
    if re.fullmatch("h[1-6]", name):
        return f"{'#' * int(name[1])} {line}"
    if name == "summary" or (name == "p" and _is_bold(tag)):
        return f"**{line}**"  # people write headings like this
    if name == "a":
        href = attrs.get("href", "")
        return inside if not href or href.startswith("#") else _around(inside, lambda words: _link(words, href))
    if name == "code" and not tag.is_block:
        return _around(inside, lambda words: f"`{words}`")
    if name == "sup":
        return raised(inside)
    return f"\n{inside}" if name == "tspan" and ("y" in attrs or "dy" in attrs) else inside  # a new line in a diagram


def _list_items(tag: _Tag) -> Iterator[str]:
    """The rows of a list, each with the number that people see. An empty one counts, too."""
    form = _FORMS_OF_A_NUMBER.get(tag.attrs.get("type", ""), "decimal")
    step = -1 if "reversed" in tag.attrs else 1
    first = 1 if step > 0 else sum(isinstance(child, _Tag) and child.name == "li" for child in tag.children)
    number = (int(tag.attrs["start"]) if tag.attrs.get("start", "").isdecimal() else first) - step
    for child in tag.children:
        if isinstance(child, _Tag) and child.name in ("li", "option"):
            number = int(child.attrs["value"]) if child.attrs.get("value", "").isdecimal() else number + step
            sign, text = f"{number_as(number, form)}." if tag.name == "ol" else "-", _blocks_in(child, "\n")
        else:  # such as a list that stands directly in this one: it belongs to the row above it
            sign, text = "  ", _words(child)
        if text:
            yield _item(sign, text)


def _shown_without_words(attrs: Dict[str, str]) -> str:
    """What people see where a tag has no words: a card for its address, a sign, a picture."""
    kind = attrs.get("data-type", "")
    address = next((value for name, value in attrs.items() if (name == "href" or name.startswith("data-")) and _is_address(value)), "")
    if kind.startswith("media") and not _BLANK_TYPE_RE.match(kind):
        return _mark(attrs.get("data-alt") or "file", url=address)
    return address or attrs.get("data-shortname") or (_mark(kind) if kind and not _BLANK_TYPE_RE.match(kind) else "")


def _is_bold(tag: _Tag) -> bool:
    return all(isinstance(c, _Tag) and c.name in ("strong", "b") or isinstance(c, str) and not c.strip() for c in tag.children)


def _code(text: str, language: str = "") -> str:
    return f"```{language}\n{text.strip(chr(10))}\n```"


def _render_task(task: _Tag) -> str:
    is_done = "".join(status.raw() for status in task.all("ac:task-status")).strip().lower() == "complete"
    text = " ".join(" ".join(map(_blocks_in, task.all("ac:task-body"))).split())
    return f"- [{'x' if is_done else ' '}] {text}" if text else ""


def _render_macro(tag: _Tag) -> str:
    name = tag.attrs.get("ac:name", "")
    given = {p.attrs.get("ac:name", ""): " ".join(_blocks_in(p).split()) for p in tag.children if isinstance(p, _Tag) and p.name == "ac:parameter"}
    title = given.get("title", "")
    plain = [c for c in tag.children if isinstance(c, _Tag) and c.name == "ac:plain-text-body"]
    rich = "\n\n".join(filter(None, (_words(c) for c in tag.children if isinstance(c, str) or c.name not in ("ac:parameter", "ac:plain-text-body"))))
    if name in _ONLY_ABOUT_THE_PAGE:
        return ""
    if name == "status":
        return title
    if name == "jira" and given.get("key"):
        return given["key"]
    if not (plain or rich or tag.all("ac:rich-text-body")):
        return _mark(name or "macro", given.values())
    code = _code("".join(p.raw() for p in plain), given.get("language", "") if name in ("code", "noformat") else name) if plain else ""  # also a diagram as code: `mermaid`, `plantuml`
    return "\n\n".join(filter(None, [f"**{title}**" if title else "", code, rich]))


def _render_page_link(tag: _Tag) -> str:
    """A link to a page or a file that has no address here, only a name."""
    target = next(filter(None, (_render(c) for c in tag.children if isinstance(c, _Tag) and c.name.startswith("ri:"))), "")
    said = " ".join(" ".join(_blocks_in(c) for c in tag.all("ac:link-body", "ac:plain-text-link-body")).split())
    if target == "@user":
        return said or target
    return f"[{said + ': ' if said not in ('', target) else ''}{target}]()" if target else said


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

_MARKUP_RE = re.compile(r"\s*(?:<\?xml[^>]*>\s*|<!--.*?-->\s*)*<(?:!doctype\s+)?(html|svg)\b", re.IGNORECASE | re.DOTALL)
_ENCODING_RE = re.compile(rb"(?:charset|encoding)\s*=\s*[\"']?(?:x-)?([A-Za-z][\w.:-]{2,30})")
_AS_A_WINDOWS_READS_IT = {"shift_jis": "cp932", "gb2312": "gb18030", "gbk": "gb18030", "iso8859-1": "cp1252"}  # what browsers take these names for
_KANA_RE = re.compile(r"[\u3041-\u3096\u30a1-\u30fa]")
_LETTERS_OF_A_JAPANESE_WINDOWS_RE = re.compile(rb"(?:[\x81-\x9f][\x40-\x7e\x80-\xfc]){2}")
# What `é` or `’` of another Windows look like in Japanese: signs that are none, or one letter alone in a Latin word.
_NOT_JAPANESE_RE = re.compile(r"[\x80-\xa0\ue000-\uf8ff]|(?<=[A-Za-z])[^\x00-\x7f]{1,2}(?=[A-Za-z])|(?<=[a-z])[^\x00-\x7f](?![^\x00-\x7f])|(?<![^\x00-\x7f])[^\x00-\x7f](?=[a-z])")
_VIETNAMESE_RE = re.compile(rb"[\xc2\xc3\xca\xd4\xd5\xdd\xe2\xe3\xea\xf4\xf5\xfd][\xcc\xd2\xde\xec\xf2]")  # a tone behind a letter such as `ê` or `ơ`; no other language has that
LETTERS = "the right letters, if some look odd: nothing in the file says its encoding, so save it as UTF-8"
_HALF_WIDTH_RE = re.compile(r"[\x00-\x7f\uff61-\uff63\uff66-\uff9f]*")  # without ､ and ･, which a Windows shows for each ひらがな and カタカナ of a Unix
_LINK_ID = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
_LINK_FIELD_RE = re.compile(r'HYPERLINK\s+"(https?://[^"]+)"')
_FIXED_SIGNS = {"tab": "\t", "br": "\n", "cr": "\n", "noBreakHyphen": "-"}
# Signs that Word writes as a place in a font, and not as a letter.
_SIGNS_OF_A_FONT = {
    "Wingdings": {0xFC: "✓", 0xFB: "✗", 0xFE: "☑", 0xFD: "☒", 0xA8: "☐", 0x6F: "☐", 0xE0: "→", 0xDF: "←", 0x6C: "●", 0xA1: "○", 0x6E: "■"},
    "Wingdings 2": {0x50: "✓", 0x4F: "✗", 0x52: "☑", 0x54: "☒", 0xA3: "☐"},
    "Symbol": {0xA3: "≤", 0xB3: "≥", 0xB9: "≠", 0xB1: "±", 0xB4: "×", 0xB7: "•", 0xAE: "→", 0xAC: "←"},
}
_M = "{http://schemas.openxmlformats.org/officeDocument/2006/math}"
_PARTS_OF_AN_EQUATION = {f"{_M}{name}" for name in ("d", "nary", "eqArr", "m")}
_SIGNS_OF_AN_EQUATION = {"sup": "^", "num": "", "den": "/", "rad": "√"}  # what stands before a part of it, when it is written in one line
_PICTURES = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"RIFF", b"II*", b"MM")
_STRICT_NAME_RE = re.compile(rb"http://purl\.oclc\.org/ooxml/(\w+)/(\w+)")
NO_WORDS = "it has no words that can be read here; save what it shows as text or as a Word file, and pass that with `--doc`"


def is_picture(raw: bytes) -> bool:
    return raw.startswith(_PICTURES) and b"\x00" in raw[:8192]


def read_file(path: Path) -> str:
    """The text of a file that is Markdown, plain text, HTML, a mail or a Word file, whatever its name says."""
    return _text_of(path.read_bytes(), path.name)


def _text_of(raw: bytes, name: str) -> str:
    suffix = PurePath(name).suffix.lower()
    if raw.lstrip()[:5] == b"%PDF-":
        raise Unreadable("a PDF cannot be read here; save it as text or as a Word file, and pass that with `--doc`")
    if raw.lstrip()[:5] == b"{\\rtf":
        raise Unreadable("Rich Text Format cannot be read here; save it as text or as a Word file, and pass that with `--doc`")
    if is_picture(raw):
        raise Unreadable("it is a picture; describe in a text what it shows, and pass that with `--doc`")
    if raw.startswith(b"PK\x03\x04") and (suffix == ".docx" or b"word/document.xml" in raw):
        text = _read_word_file(raw)
    elif _is_mail(raw):
        text = _read_mail(email.message_from_bytes(raw))
    else:
        text = decode(raw)
        if not text.strip():
            raise Unreadable("the file is empty")
        markup = _MARKUP_RE.match(text)
        if markup or suffix in (".html", ".htm", ".xhtml"):
            text = html_to_markdown(text)
        if markup and markup[1].lower() == "svg" and text:
            text = f"{_mark(name)}\n\n{text}"  # its words are not all that it shows
    if not text.strip():
        raise Unreadable(NO_WORDS)
    return text


def decode(raw: bytes) -> str:
    """The text in some bytes, also when a Japanese Windows, Unix or mail program wrote them. Data in it, such as a picture, is left out."""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return without_data(raw.decode("utf-16", errors="replace"))
    if raw.startswith(b"\xd0\xcf\x11\xe0"):
        raise Unreadable("it has a password, or an old Office wrote it; save it without a password as .docx or .xlsx, and pass that with `--doc`")
    if b"\x00" in raw[:8192] or raw.startswith(b"PK\x03\x04"):
        raise Unreadable("it has no text that can be read here; save it as text, Word or Excel (.docx, .xlsx), and pass that with `--doc`")
    return without_data(_decoded(raw)[0])


def doubt_about_letters(raw: bytes) -> str:
    """Why some letters of a file may be wrong here. Empty when it says its encoding, or when its letters do."""
    no_text = b"\x00" in raw[:8192] or raw.startswith((b"\xff\xfe", b"\xfe\xff", b"\xd0\xcf\x11\xe0", b"PK\x03\x04", b"%PDF-", b"{\\rtf"))
    return LETTERS if not no_text and not _is_mail(raw) and _decoded(raw)[1] else ""


_JAPANESE_RE = re.compile(rb"\x1b\$[@B]((?:[!-~]{2})*)")
_KANA_OF_A_MAIL_RE = re.compile(rb"\x1b\(I([!-_]*)")
_SIGNS_OF_A_WINDOWS = str.maketrans("～∥－￠￡￢", "〜‖−¢£¬")  # which are others in a mail


def _from_a_japanese_mail(raw: bytes) -> str:
    """ISO-2022-JP, also with the signs that only a Windows writes into it, such as ① and 髙. So the text is read as a Windows would."""

    def as_a_windows_has_it(said: "re.Match[bytes]") -> bytes:
        places = [(row - 0x21, cell - 0x21) for row, cell in zip(said[1][::2], said[1][1::2])]
        return bytes(byte for row, cell in places for byte in (row // 2 + (0x81 if row < 62 else 0xC1), cell + (0x9F if row % 2 else 0x40 if cell < 63 else 0x41)))

    text = _KANA_OF_A_MAIL_RE.sub(lambda said: bytes(byte | 0x80 for byte in said[1]), _JAPANESE_RE.sub(as_a_windows_has_it, raw))
    return re.sub(rb"\x1b\([BJ]", b"", text).decode("cp932", errors="replace").translate(_SIGNS_OF_A_WINDOWS)


def _decoded(raw: bytes) -> Tuple[str, bool]:
    """The text, and whether its encoding is only a guess."""
    if b"\x1b" in raw and raw.isascii():
        return _from_a_japanese_mail(raw), False
    with contextlib.suppress(UnicodeDecodeError):
        return raw.decode("utf-8-sig"), False
    named = _ENCODING_RE.search(raw[:1024])
    if named:
        with contextlib.suppress(UnicodeDecodeError, LookupError):
            name = codecs.lookup(named[1].decode()).name
            return raw.decode(_AS_A_WINDOWS_READS_IT.get(name, name)), False
    texts: Dict[str, str] = {}
    for encoding in ("cp932", "euc_jp"):
        with contextlib.suppress(UnicodeDecodeError):
            texts[encoding] = raw.decode(encoding)
    is_unix = "euc_jp" in texts and not _HALF_WIDTH_RE.fullmatch(texts.get("cp932", "\ufffd"))  # for a Windows such a text is a mix of ｶﾀｶﾅ and rare letters
    text = texts["euc_jp"] if is_unix else texts.get("cp932", "")
    is_japanese = bool(_KANA_RE.search(text) or (text and _LETTERS_OF_A_JAPANESE_WINDOWS_RE.search(raw)))
    if is_japanese or (text and not _NOT_JAPANESE_RE.search(text)):
        return text, not is_japanese
    text = raw.decode("utf-8-sig", errors="replace")  # a file that was cut, or with a broken letter
    if text.count("\ufffd") * 10 < sum(letter > "\x7f" for letter in text):
        return text, False
    return unicodedata.normalize("NFC", raw.decode("cp1258" if _VIETNAMESE_RE.search(raw) else "cp1252", errors="replace")), True


# The same text in several forms: the one with tables and links first.
_FORMS_OF_A_MAIL = ("text/html", "multipart/related", "multipart/mixed", "text/plain")


def _is_mail(raw: bytes) -> bool:
    head = re.split(rb"\r?\n\r?\n", raw[:65536].lstrip(), maxsplit=1)[0]
    return bool(re.match(rb"[A-Za-z][\w-]*:", head) and re.search(rb"^mime-version:", head, re.IGNORECASE | re.MULTILINE))


def _read_mail(mail: Message) -> str:
    """A mail. Confluence exports a page "to Word" in this form, and a browser saves a page like this (`.mht`)."""
    head = [f"{name}: {_mail_header(mail[name])}" for name in ("Subject", "From", "Date") if mail[name]]
    return "\n\n".join(filter(None, ["\n".join(head), *_mail_parts(mail)]))


def _mail_header(value: Any) -> str:
    """The words of a line such as `Subject`. As it stands there when nobody can read it, for example because it was cut."""
    words = str(value)
    with contextlib.suppress(MessageError):
        words = "".join(said if isinstance(said, str) else _said_in(said, letters) for said, letters in decode_header(words))
    return " ".join(words.split())


def _said_in(raw: bytes, letters: Optional[str]) -> str:
    """The text in some bytes of a mail. What it says about its letters can be wrong."""
    with contextlib.suppress(LookupError, UnicodeDecodeError):
        return raw.decode(letters or "ascii")
    return _decoded(raw)[0]


def _mail_parts(mail: Message) -> Iterator[str]:
    """The texts of a mail. What is attached and cannot be read leaves a mark."""
    kind = mail.get_content_type()
    parts: List[Message] = [part for part in mail.get_payload() if isinstance(part, Message)] if mail.is_multipart() else []
    if kind == "message/rfc822":
        yield from map(_read_mail, parts)
    elif kind == "multipart/alternative":
        order = {form: n for n, form in enumerate(_FORMS_OF_A_MAIL)}
        texts = ("\n\n".join(_mail_parts(part)) for part in sorted(parts, key=lambda part: order.get(part.get_content_type(), len(order))))
        yield next(filter(None, texts), "")
    elif mail.is_multipart():
        for n, part in enumerate(parts):
            if not (n and kind == "multipart/related" and _is_a_look(part)):
                yield from _mail_parts(part)
    else:
        name, raw, text = _mail_header(mail.get_filename() or ""), mail.get_payload(decode=True), ""
        with contextlib.suppress(Unreadable):
            if isinstance(raw, bytes):
                with contextlib.suppress(LookupError, UnicodeDecodeError):  # what a mail says about its letters can be wrong
                    raw = raw.decode(mail.get_content_charset() or "").encode()
                text = _text_of(raw, "a.html" if kind == "text/html" else name).strip()
        if name or not (text or kind.startswith("text/")):
            text = f"## {name}\n\n{text}" if text else _mark(name or kind)
        yield text


def _is_a_look(part: Message) -> bool:
    """Whether a part that belongs to a page is only what the page looks like. Of its pictures the page itself has the marks."""
    kind = part.get_content_type()
    return bool(re.match(r"image/|font/|text/css|(?:text|application)/(?:x-)?javascript", kind)) or not (part.get_filename() or kind in ("text/html", "text/plain", "text/csv") or part.is_multipart())


def office_xml(data: bytes) -> ET.Element:
    """A part of a Word or Excel file. In one that was saved as "Strict Open XML" the same things have other names."""
    return ET.fromstring(_STRICT_NAME_RE.sub(rb"http://schemas.openxmlformats.org/\1/2006/\2", data))


def _read_word_file(raw: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as file:
            given = sorted(file.namelist())
            around = [name[5:-4] for name in given if re.fullmatch(r"word/(?:header|footer)\d*\.xml", name)]
            parts = {name: office_xml(file.read(f"word/{name}.xml")) for name in ("document", "styles", "numbering", "comments", "footnotes", "endnotes", *around) if f"word/{name}.xml" in given}
            for name in parts:
                if f"word/_rels/{name}.xml.rels" in given:
                    _put_addresses_in(parts[name], office_xml(file.read(f"word/_rels/{name}.xml.rels")), file)
        body = parts["document"].find(f"{_W}body")
    except DAMAGED as exc:
        raise Unreadable(f"the Word file is broken: {exc}") from exc

    def every(part: str, tag: str) -> Iterable[ET.Element]:
        return parts[part].iter(f"{_W}{tag}") if part in parts else ()

    styles = ParagraphStyles(*(parts[name] if name in parts else () for name in ("styles", "numbering")))
    blocks = list(_word_blocks(body if body is not None else [], styles))
    comments = [f"[{c.get(f'{_W}author') or 'comment'}] " + "\n".join(_word_blocks(c, styles)) for c in every("comments", "comment")]
    notes = ["\n".join(_word_blocks(note, styles)) for note in [*every("footnotes", "footnote"), *every("endnotes", "endnote")]]
    on_each_page = dict.fromkeys("\n".join(_word_blocks(parts[name], styles)) for name in around)
    pages = [text for text in on_each_page if re.search(r"[^\W\d]", text)]  # without those that only have the number of the page
    for heading, items in (("## Comments", comments), ("## Notes", [note for note in notes if note]), ("## Headers and footers", pages)):
        blocks += [heading, "\n".join(_item("-", item) for item in items)] if items else []
    return re.sub(r"(?m)^((?: {3})*(?:-|\d+[.)]) .*)\n\n(?=(?: {3})*(?:-|\d+[.)]) )", r"\1\n", "\n\n".join(blocks))


def _put_addresses_in(part: ET.Element, relations: ET.Element, file: zipfile.ZipFile) -> None:
    """A link in a Word file has only the number of its address, which stands in another part of the file. So has a text that another tool put in as a whole."""
    addresses = {relation.get("Id"): relation.get("Target") for relation in relations}
    for link in part.iter(f"{_W}hyperlink"):
        link.set("address", addresses.get(link.get(_LINK_ID)) or "")
    for chunk in part.iter(f"{_W}altChunk"):
        name = posixpath.normpath(posixpath.join("/word", addresses.get(chunk.get(_LINK_ID)) or "")).lstrip("/")
        chunk.text = _mark(PurePath(name).name)
        with contextlib.suppress(Unreadable, KeyError):
            chunk.text = _text_of(file.read(name), name)


def _nearest(parent: ET.Element, tag: str) -> Iterator[ET.Element]:
    """The rows of a table or the cells of a row, also those with a control around them, but not those of a table inside."""
    for element in parent:
        if element.tag == tag:
            yield element
        else:
            yield from _nearest(element, tag)


def _sign(element: ET.Element) -> str:
    font, place = str(element.get(f"{_W}font")), str(element.get(f"{_W}char"))
    with contextlib.suppress(ValueError):
        number = int(place, 16)
        known = _SIGNS_OF_A_FONT.get(font, {}).get(number & 0xFF) if number < 0x100 or number >> 8 == 0xF0 else chr(number)
        if known:
            return known
    return _mark(f"{font} {place}")


def _word_blocks(parent: Iterable[ET.Element], styles: ParagraphStyles, *, in_cell: bool = False) -> Iterator[str]:
    """The paragraphs and tables of a Word file. Content controls and the like only wrap them."""
    for element in parent:
        if element.tag == f"{_W}p":
            yield from _word_paragraph(element, styles, in_cell=in_cell)
        elif element.tag == f"{_W}tbl":
            yield _table([*_word_gap(row), *(_word_cell(cell, styles) for cell in _nearest(row, f"{_W}tc"))] for row in _nearest(element, f"{_W}tr"))
        elif element.tag == f"{_W}altChunk":
            yield element.text or ""
        elif not element.tag.endswith(("}sectPr", "}pPr", "}tcPr", "}del", "}moveFrom", "}Fallback")):
            yield from _word_blocks(element, styles, in_cell=in_cell)


def _word_gap(row: ET.Element) -> List[Cell]:
    """The place of the columns that a row leaves out at its beginning."""
    before = row.find(f"{_W}trPr/{_W}gridBefore")
    return [] if before is None else [("", before.get(f"{_W}val"), None)]


def _word_cell(cell: ET.Element, styles: ParagraphStyles) -> Cell:
    merged, down = (cell.find(f"{_W}tcPr/{_W}{name}") for name in ("gridSpan", "vMerge"))
    goes_on = down is not None and down.get(f"{_W}val") != "restart"
    text = "\n".join(_word_blocks(cell, styles, in_cell=not goes_on))
    return None if goes_on and not text else text, None if merged is None else merged.get(f"{_W}val"), None


def _signs_of(part: ET.Element) -> Dict[str, str]:
    """The signs that a part of a formula names for itself, such as `{"begChr": "⌊"}`."""
    look = part.find(f"{part.tag}Pr")
    return {sign.tag.rpartition("}")[2]: sign.get(f"{_M}val", "") for sign in (look if look is not None else ())}


def _signed(sign: str, words: str) -> str:
    """A part of a formula with the sign before it: `^2`, `/(a+b)`."""
    return sign + (words if re.fullmatch(r"[\w.,]+", words) else f"({words})") if words else ""


def _word_paragraph(paragraph: ET.Element, styles: ParagraphStyles, *, in_cell: bool = False) -> Iterator[str]:
    runs: List[Run] = []
    boxes: List[str] = []
    address, begin = "", 0  # of the link that is read now, when a field code names it

    def inside(element: ET.Element) -> str:
        start = len(runs)
        read(element)
        text = join_runs(runs[start:])
        del runs[start:]
        return text

    def formula(part: ET.Element) -> str:
        """Brackets, sums, cases and tables in a formula, in one line."""
        kind, signs = part.tag.rpartition("}")[2], _signs_of(part)
        if kind == "nary":
            words = {inner.tag.rpartition("}")[2]: inside(inner) for inner in part}
            return f"{signs.get('chr', '∫')}{_signed('_', words.get('sub', ''))}{_signed('^', words.get('sup', ''))} {words.get('e', '')}"
        if kind == "m":
            return "; ".join(map(formula, part.findall(f"{_M}mr")))
        parts = [inside(inner) for inner in part.findall(f"{_M}e")]
        if kind == "d":
            return f"{signs.get('begChr', '(')}{signs.get('sepChr', '|').join(parts)}{signs.get('endChr', ')')}" if any(parts) else ""
        return (", " if kind == "mr" else "; ").join(parts)

    def read(element: ET.Element) -> None:
        nonlocal address, begin
        for child in element:
            kind = child.tag.rpartition("}")[2]
            leads_to = child.get("address") or "".join(_LINK_FIELD_RE.findall(child.get(f"{_W}instr") or ""))
            if kind in ("t", "sym"):
                runs.append(read_run(_sign(child) if kind == "sym" else child.text or "", element.find(f"{_W}rPr")))
            elif leads_to:
                runs.append(Run(_link(inside(child), leads_to)))
            elif kind == "instrText" and _LINK_FIELD_RE.search(child.text or ""):
                address, begin = _LINK_FIELD_RE.findall(child.text or "")[0], len(runs)
            elif kind == "fldChar" and child.get(f"{_W}fldCharType") == "end" and address:
                runs[begin:] = [Run(_link(join_runs(runs[begin:]), address))]
                address = ""
            elif kind in _FIXED_SIGNS:
                runs.append(Run(_FIXED_SIGNS[kind]))
            elif kind in _SIGNS_OF_AN_EQUATION:
                runs.append(Run(_signed(_SIGNS_OF_AN_EQUATION[kind], inside(child))))
            elif child.tag in _PARTS_OF_AN_EQUATION:
                runs.append(Run(formula(child)))
            elif kind in ("docPr", "imagedata"):
                runs.append(Run(_mark(child.get("descr") or child.get("title") or child.get("name") or "picture")))
            elif kind == "txbxContent":
                boxes.extend(_word_blocks(child, styles))
            elif kind not in ("del", "moveFrom", "Fallback", "pPr", "rPr"):
                read(child)

    place = styles.place(paragraph)
    read(paragraph)
    text = join_runs(runs).strip()
    level = re.fullmatch(r"(?:heading)?\s*([1-6])", styles.name(paragraph))
    if text and level:
        yield f"{'#' * int(level[1])} {' '.join([*(place or ())[1:], *text.split()]).strip()}"
    elif text and place:
        depth, number = place
        yield "   " * depth + (_item(number, text) if re.fullmatch(r"\d+[.)]", number) else _item("-", f"{number} {text}"))
    elif text:
        yield text
    elif in_cell and place:  # a column of numbers that Word counts has nothing else
        yield place[1]
    yield from boxes


def sheet_line(cells: Iterable[str]) -> str:
    """A row of a spreadsheet as a row of a table. Empty cells keep their place, except the last ones."""
    filled = [" ".join(cell.split()).replace("|", "\\|") for cell in cells]
    while filled and not filled[-1]:
        filled.pop()
    return "| " + " | ".join(filled) + " |" if filled else ""
