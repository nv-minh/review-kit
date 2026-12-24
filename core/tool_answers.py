"""What a tool answered: Atlassian's `twg`, an MCP server of Atlassian or Figma, or an agent that saved such an answer.

An answer that is an error, or that says itself what it lacks, must not look like one that found nothing. And a document
must not get lost because an agent saved it in another form than the last one did.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import json
import re
from html import unescape
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from core.document_text import CUT, Unreadable, counted, decode, is_cut, numbered_lines, pages_in, rich_text, spoken_in, struck_out, tickets_in

MOST_WORDS = 300  # characters of a reason that are shown


def words_in(value: Any) -> List[str]:
    """Every text in an answer, however deep it is."""
    if isinstance(value, str):
        return [" ".join(value.split())] if value.strip() else []
    rows = [row for name, row in value.items() if name != "type"] if isinstance(value, dict) else value if isinstance(value, list) else []
    return [text for row in rows for text in words_in(row)]


def _said(values: List[Any]) -> str:
    return ", ".join(dict.fromkeys(text for value in values for text in words_in(value)))[:MOST_WORDS]


def what_it_lacks(answer: Any, tool: str = "twg") -> str:
    """What a tool says itself about the parts of its answer that are missing. It says so in answers that count as a success, too."""
    parts = [answer, *(answer.get(name) for name in ("data", "meta"))] if isinstance(answer, dict) else []
    parts += [part.get("resultInfo") for part in parts if isinstance(part, dict)]
    about = [part for part in parts if isinstance(part, dict)]
    missing = [part.get(name) for name in ("partial", "skipped", "failures") for part in about]
    warnings = [part.get("warnings") for part in about]
    if not any(missing):
        return f"{tool} warns: {_said(warnings)}" if any(warnings) else CUT if any(map(is_cut, about)) else ""
    said = _said([*missing, *warnings])
    return f"{tool} returned partial results" + (f": {said}" if said else "")


def error_in(answer: Any) -> str:
    """The words of an answer, or of one row of it, that is an error instead of what was asked for."""
    if not isinstance(answer, dict):
        return ""
    status = answer.get("statusCode") or answer.get("status")
    failed = answer.get("ok") is False or (isinstance(status, int) and status >= 400) or any(answer.get(name) for name in ("error", "errors", "errorMessages", "isError"))
    if not failed:
        return ""
    said = [answer.get(name) for name in ("errorMessages", "message", "error", "errors", "reason", "guidance", "detail", "content")]
    return _said(said) or "the answer is an error without a reason"


_UNKNOWN_RE = re.compile(r"\bnot exist\b|\b(?:can)?not (?:be )?found\b|\bno longer exists\b|\bthere is no \w+ with\b|\bdid not return it\b|\b404\b", re.IGNORECASE)


def is_unknown(why: str) -> bool:
    """Whether the words of an error say that there is no such ticket or page. Other errors say nothing about that."""
    return bool(_UNKNOWN_RE.search(why))


_GONE_RE = re.compile(r"\bthere is no layer\b|\b(?:node|layer)\b[^.]{0,60}\b(?:not (?:be )?found|not exist|no longer exists|invalid)\b", re.IGNORECASE)


def is_gone(why: str) -> bool:
    """Whether the words of an error say that a file has no such design. Then no other tool and no other account can read it."""
    return bool(_GONE_RE.search(why))


def errors_in(answer: Any) -> Dict[str, str]:
    """Why a batch lacks some of what was asked for, by its key or its number."""
    if isinstance(answer, dict):
        name = next((str(answer[name]) for name in ("key", "input", "issueKey", "id") if answer.get(name)), "")
        said = error_in(answer)
        if name and said:
            return {name: said}
    rows = answer.values() if isinstance(answer, dict) else answer if isinstance(answer, list) else ()
    return {name: said for row in rows for name, said in errors_in(row).items()}


def rows_in(answer: Any) -> Optional[List[Dict[str, Any]]]:
    """The results in the answer of a search, whatever is around them. An empty list is a search that found nothing; None is no list at all."""
    if isinstance(answer, list):
        rows = [row for row in answer if isinstance(row, dict)]
        return rows if rows or not answer else None
    lists = [rows for rows in map(rows_in, answer.values()) if rows is not None] if isinstance(answer, dict) else []
    return next(filter(None, lists), lists[0] if lists else None)


def pages_below_in(answer: Any) -> Optional[List[Dict[str, Any]]]:
    """The pages in the answer about a tree of pages, also when one stands inside of another. None when it has no list of them."""
    data = answer.get("data", answer) if isinstance(answer, dict) else answer
    rows = rows_in(data["descendants"] if isinstance(data, dict) and "descendants" in data else data)
    return None if rows is None else [page for row in rows for page in (row, *(pages_below_in(row.get("children")) or []))]


# ---------------------------------------------------------------------------
# What an agent saved
# ---------------------------------------------------------------------------

NO_TEXT = "the answer has no text of it"
EMPTY = "the answer that was saved is empty"
_RESULT = {"content", "structuredContent", "isError", "_meta"}  # the names in a result of the MCP protocol
_BLOCKS = {"text": "text", "resource": "resource", "resource_link": "uri", "image": "data", "audio": "data"}  # and the parts of its content, with what each of them has
# How a tool says in a sentence that it has no answer: it speaks of what it was asked for, and of what happened. A document tells what always holds
# (`The page is not found when …`), or goes on (`Page not found is shown when …`).
_ASKED_FOR = r"(?:issue|ticket|work item|page|content|space|file|design|frame|layer|node|url|link|key|id)"
_NUMBER = r"(?:[A-Z][A-Z0-9_]+-\d+|\d{4,})"
_NAMED = rf"(?:(?:the |this )?(?:(?:provided|given|requested|specified|figma|jira|confluence) )*{_ASKED_FOR}(?: {_ASKED_FOR})*(?: with id)?(?: \S*\d\S*)?(?: provided| given)?|{_NUMBER})"
_NOT_THERE = r"(?:does(?: not|n't) exist|no longer exists|(?:(?:was|could|can)(?: not|n't)|cannot|not) (?:be )?(?:found|accessed|opened)|was (?:invalid|not valid|not available|unavailable))"
_SENTENCES = (
    rf"{_NAMED} {_NOT_THERE}", rf"(?:{_ASKED_FOR} )?{_NUMBER} is not found", rf"no {_ASKED_FOR} (?:was |could be )?found", rf"there is no {_ASKED_FOR} with (?:the|this)(?: given)? id",
    r"you (?:do not|don't) have (?:access|permission)", r"you(?: have|'ve) (?:reached|exceeded) [^.]{0,60}\blimit", r"you currently have nothing selected", r"rate limit (?:exceeded|reached)", r"too many requests",
)
_REFUSAL_RE = re.compile(
    r"(?:mcp )?error(?: -?\d+)?:|(?:http )?[45]\d\d (?:bad|unauthorized|forbidden|not found|too many|internal|service|gateway|error)|request (?:failed|timed out)"
    r"|(?:unauthorized|forbidden|access denied|permission denied|not found|timed? ?out)\b"
    rf"|(?:{'|'.join(_SENTENCES)})\b(?! (?:is|are|must|should|shall|will|may|can|when|if|while|after|before|page|message|error)\b)",
    re.IGNORECASE,
)
MOST_CHARS_OF_A_REFUSAL = 1000  # a longer text is a document, whatever it begins with
MOST_CHARS_OF_AN_EXCERPT = 500  # a search and a short view of a page give a few words of it
_ELSEWHERE_RE = re.compile(r"(?:<persisted-output>\s*)?output too large", re.IGNORECASE)  # an agent saw only the beginning, and the rest is in another file


def _json_in(text: str) -> List[Any]:
    """The JSON values that a text consists of, also in a code fence; nothing when it is something else."""
    text = text.strip()
    if text.startswith("```") and text.endswith("```"):
        text = text[text.find("\n") + 1 : -3].strip()
    if not text.startswith(("{", "[", '"')):
        return []
    values, at, decoder = [], 0, json.JSONDecoder(strict=False)
    try:
        while at < len(text):
            value, at = decoder.raw_decode(text, at)
            values.append(value)
            while at < len(text) and text[at].isspace():
                at += 1
    except ValueError:
        return []
    return values


def _is_block(part: Any) -> bool:
    return isinstance(part, dict) and part.get(_BLOCKS.get(str(part.get("type")), "")) is not None


def unwrapped(answer: Any) -> Any:
    """What is inside an answer: its data or its words, without the MCP protocol, a code fence or a JSON text around them."""
    if isinstance(answer, str):
        values = _json_in(answer)
        return answer if not values else unwrapped(values[0] if len(values) == 1 else values)
    is_result = isinstance(answer, dict) and set(answer) <= _RESULT
    if is_result and answer.get("isError"):
        return {"isError": True, "message": unwrapped({"content": answer.get("content")})}
    if is_result and answer.get("structuredContent"):
        return unwrapped(answer["structuredContent"])
    blocks = answer.get("content") if is_result else answer
    if isinstance(blocks, list) and blocks and all(map(_is_block, blocks)):
        texts = [(block["resource"] if isinstance(block.get("resource"), dict) else block).get("text") for block in blocks]
        parts = [unwrapped(text) for text in texts if isinstance(text, str)]
        data = [part for part in parts if not isinstance(part, str)]
        return "\n\n".join(parts) if not data else data[0] if len(data) == 1 else data
    if isinstance(answer, dict) and "type" not in answer:  # with a type it is a part of a document of Atlassian's editor
        return {name: unwrapped(value) if isinstance(value, (dict, list)) else value for name, value in answer.items()}
    return answer


def _read(path: Path) -> Tuple[Any, str]:
    """What an agent saved in a file, and what is wrong with it: an error, or the parts that are missing."""
    text = decode(path.read_bytes())
    answer = "" if text.strip() in ("null", "undefined", "None") else unwrapped(text)
    if error_in(answer):
        return answer, f"the answer that was saved is an error: {error_in(answer)}"
    if not isinstance(answer, str):
        return answer, what_it_lacks(answer, "the MCP") or ("" if words_in(answer) else EMPTY)
    if shows_layers(answer):
        return answer, ""  # a design may be about an error, and an outline has its words in its tags
    words = " ".join(rich_text(answer).strip("# \n").split())
    if _ELSEWHERE_RE.match(words) or (len(words) <= MOST_CHARS_OF_A_REFUSAL and _REFUSAL_RE.match(words.replace("’", "'"))):
        return None, f"the answer that was saved is an error: {words[:MOST_WORDS]}"
    broken = re.match(r'\s*(?:\{\s*"|\[\s*[\[{"])', answer)
    return answer, "a part of it may be missing: what was saved is no valid JSON" if broken else "" if words else EMPTY


def _names(answer: Any, name: str) -> bool:
    """Whether some row of an answer is this ticket or page."""
    if isinstance(answer, dict):
        return any(str(answer.get(key)) == name for key in ("key", "id", "pageId", "contentId")) or any(_names(value, name) for value in answer.values())
    return isinstance(answer, list) and any(_names(row, name) for row in answer)


def _spelled_out(value: Any, name: str = "", read: Callable[[str], str] = rich_text) -> List[str]:
    """Every word of an answer in a form that nobody here knows, below the name that it has there."""
    if isinstance(value, (dict, list)):
        rows = value.items() if isinstance(value, dict) else ((name, row) for row in value)
        return [text for key, row in rows for text in _spelled_out(row, str(key), read)]
    text = "" if value is None else read(value) if isinstance(value, str) else str(value)
    return [f"{name}:\n\n{text}" if "\n" in text else f"{name}: {text}" if name else text] if text else []


def _text_of(answer: Any, wrong: str, name: str) -> str:
    """All words of an answer in which no ticket and no page was recognised. `Unreadable` says why there are none."""
    text = answer if isinstance(answer, str) else "\n\n".join(_spelled_out(answer))
    if not words_in(answer) or error_in(answer):
        raise Unreadable(wrong)
    if _names(answer, name) and max(map(len, words_in(answer))) < MOST_CHARS_OF_AN_EXCERPT:
        raise Unreadable(NO_TEXT)
    return text


def read_tickets(path: Path, key: str) -> List[Dict[str, Any]]:
    """The ticket that an agent saved, or `Unreadable`. Whatever form it has, all its words are there."""
    answer, wrong = _read(path)
    tickets = tickets_in(answer) or [{"key": key, "fields": {"summary": "", "description": _text_of(answer, wrong, key)}}]
    return [{**ticket, "missing": list(filter(None, [*(ticket.get("missing") or []), wrong]))} for ticket in tickets]


def read_page(path: Path, page_id: str) -> Dict[str, Any]:
    """The page that an agent saved, or `Unreadable`. Whatever form it has, all its words are there."""
    answer, wrong = _read(path)
    pages = pages_in(answer) or [{"id": page_id, "markdown": _text_of(answer, wrong, page_id)}]
    page = next((page for page in pages if _names(page, page_id)), pages[0])
    others = [str(other.get("title") or other.get("id")) for other in pages if other.get("id") != page.get("id")]
    return {**page, "missing": [*(page.get("missing") or []), wrong, *(f"the page {other}, which is in the same file" for other in others)]}


def read_rows(path: Path) -> Tuple[Any, str]:
    """The answer to a search that an agent saved, and what is wrong with it, or `Unreadable`. It may say that there are more results. A text has a result in each line."""
    answer, wrong = _read(path)
    rows = [{"text": line} for line in answer.splitlines() if line.strip()] if isinstance(answer, str) else rows_in(answer)
    if not rows and (rows is None or error_in(answer) or isinstance(answer, str)):
        raise Unreadable(wrong or "the answer that was saved has no results")
    return answer if isinstance(answer, dict) else rows or [], "" if wrong == EMPTY else wrong


def read_comments(path: Path) -> Tuple[Any, str]:
    """What people wrote in a ticket, which an MCP gives in an answer of its own, and what is wrong with it, or `Unreadable`."""
    answer, wrong = _read(path)
    rows = [{"body": answer}] if isinstance(answer, str) and answer.strip() else rows_in(answer)
    if rows is None or error_in(answer):
        raise Unreadable(wrong or "the answer that was saved has no comments")
    known = answer if isinstance(answer, dict) else rows
    return known if spoken_in(known) or not rows else [{"body": "\n\n".join(_spelled_out(answer))}], "" if wrong == EMPTY else wrong


# ---------------------------------------------------------------------------
# What an agent saved of a design. The MCP of Figma gives the code of a page, or an outline in XML
# ---------------------------------------------------------------------------

ONLY_NAMES = "the annotations, and the texts that are not the names of their layers"
NO_LAYER = "its layers: the answer that was saved names none"
_ABOUT = ("status", "reason", "screen", "source", "figma_url", "screenshot")
_FINE = {"", "ok", "success", "done", "complete", "completed", "parsed", "true", "200"}
_LISTS = {  # the rows of a design in the form of the kit: what has their words, and what else is known of them
    "items": (("label",), ("type", "required", "node")), "states": (("name", "note"), ("node",)), "comments": (("message",), ("author", "node", "kind")),
    "layers": (("name",), ("type", "node")),
}
_REMARKS = {"figma-comments": "comment", "figma-variables": "variable"}  # the answers that have something else than the design, by the names of their files
_NOT_SAID = {"id", "uuid", "file_key", "parent_id", "order_id", "created_at", "resolved_at", "reactions", "user", "client_meta"}  # what else Figma has of a comment
_REMARK_LINK_RE = re.compile(r"https://(?:www\.)?figma\.com/[^\s\"'<>)]+#\d+")  # the address of a comment, which is no other design

_VALUE = r"""(?:"[^"]*"|'[^']*'|\{(?:[^{}]|\{[^{}]*\})*\})"""
_LAYER_RE = re.compile(r"(?=<[A-Za-z][\w.-]*[\s/>])")
_TAG_RE = re.compile(rf"<([\w.-]+)(?:\s+[\w:.-]+(?:={_VALUE})?)*\s*/?>")
_NODE_RE = re.compile(r"""\s(?:data-node-id|id)=["']([\w:;-]+)["']""")
_FIGMA_NODE_RE = re.compile(r"""<[\w.-]+\s[^<>]*?\b(?:data-node-)?id=["']I?\d+:\d""")
_NAMED_RE = re.compile(r"""<([\w.-]+)\s+(?:data-)?name=(["'])(.*?)\2\s*/?>""", re.DOTALL)
_BARE_RE = re.compile(r"<(?:a|b|br|button|del|div|em|h\d|i|img|input|label|li|ol|p|path|s|section|span|strike|strong|svg|table|tbody|td|th|thead|tr|u|ul|g|defs)\s*/?>")
# How a layer looks and where it is. Its node stands before its words.
_LOOKS_RE = re.compile(rf"\s(?:className|class|style|src|x|y|width|height|data-node-id|id|d|viewBox|xmlns|points|transform|preserveAspectRatio|(?:fill|stroke)[\w-]*)={_VALUE}|\salt=\"\"")
_PICTURE_RE = re.compile(r"""\bimport [^;"'<>]* from (["'])\.[^"']*\1;?|\bconst (?:img|image|svg|assetPathPrefix)\w* = (["'`])(?:https?:|\.?/|\$\{assetPathPrefix\}/)[^"'`]*\2;?""")
_QUOTED_RE = re.compile(r"""\{(["'`])((?:(?!\1)[^{}])*)\1\}""")  # a text in the code: {`Pay now`}
_WORDS = r"\2"  # of such a text
_CLOSED_RE = re.compile(r"</[\w.-]*>|<>|^\s*return \($", re.MULTILINE)
_ANNOTATION_RE = re.compile(rf"\sdata-(?:[\w-]+-)?annotations?=({_VALUE})")  # what a designer wrote there for developers
_STRUCK_TAGS = ("s", "del", "strike")
_BRACKETS = " \t{}()[]<>;,=/"
_END_OF_CODE_RE = re.compile(r"^\}[ \t]*$", re.MULTILINE)
_TOOL_SAYS_RE = re.compile(  # what the agent is to do next, with the steps of it, and how the answer is made
    r"^[ \t]*(?:Node ids have been added to the code|The generated code contains image\b)[^\n]*"
    r"|^[ \t]*\[Image: source: [^\]\n]*\]"
    r"|^[ \t]*(?:SUPER CRITICAL|IMPORTANT): (?=[^\n]*(?:\bcode MUST be converted\b|\bget_(?:design_context|interaction_context|metadata|screenshot|figjam|code|image)\b))[^\n]*(?:\n[ \t]*(?:\d+\. |DO NOT )[^\n]*)*",
    re.MULTILINE,
)


def shows_layers(text: str) -> bool:
    """Whether a text is a design in the form that the MCP of Figma gives it."""
    return bool(_FIGMA_NODE_RE.search(text))


def _with_struck_out(code: str) -> str:
    """The code of a design with the marks of Markdown around words that are struck out. That is only a look there, and looks are left out."""
    if not re.search(r"line-through|<(?:s|del|strike)\b", code):
        return code
    parts: List[str] = []
    around: List[Tuple[str, bool]] = []  # the tags around the words, and whether what is in there is struck out
    for part in re.split(r"(?=</?[A-Za-z])", code):
        closed, opened = re.match(r"</([\w.-]+)>", part), _TAG_RE.match(part)
        tag, names = closed or opened, [name for name, _ in around]
        if closed and closed[1] in names:
            del around[len(names) - 1 - names[::-1].index(closed[1]):]
        elif opened and not opened[0].endswith("/>"):
            is_struck = opened[1] in _STRUCK_TAGS or any("line-through" in look for look in _LOOKS_RE.findall(opened[0]))
            around.append((opened[1], is_struck or bool(around and around[-1][1])))
        start = tag.end() if tag else 0
        parts.append(part[:start] + struck_out(_QUOTED_RE.sub(_WORDS, part[start:])) if around and around[-1][1] else part)
    return "".join(parts)


def _layers_in(text: str) -> List[Tuple[str, str]]:
    """The words and the names in an answer about a design, each with its node. A tag that nobody here knows stays as it is."""
    text = _PICTURE_RE.sub("", text)
    ends = [end.end() for end in _END_OF_CODE_RE.finditer(text)] if "data-node-id" in text else []
    end = ends[-1] if ends else text.rfind(">") + 1  # behind it is only what the tool says about the design
    layers = _LAYER_RE.split(_with_struck_out(text[:end])) if re.search(r"</|/>", text) else []
    if len(layers) < 2:
        return numbered_lines(_TOOL_SAYS_RE.sub("", text))
    rows, node = [(OUTSIDE, line) for line in _CLOSED_RE.sub("", _TOOL_SAYS_RE.sub("", layers[0])).splitlines()], ""
    for part in layers[1:]:
        tag = _TAG_RE.match(part)
        head, words = (tag[0], part[tag.end():]) if tag else ("", part)
        layer = _NODE_RE.search(head or part)
        node = layer[1] if layer else node
        rows.append((node, _BARE_RE.sub("", _NAMED_RE.sub(r"[\1] \3", _LOOKS_RE.sub("", _ANNOTATION_RE.sub("", head))))))
        rows += [(node, f"[annotation] {_QUOTED_RE.sub(_WORDS, note) if note[0] == '{' else note[1:-1]}") for note in _ANNOTATION_RE.findall(head)]
        end_of_code = _END_OF_CODE_RE.search(words) if ends else None  # behind it is the code of the next component
        words, code = (words[: end_of_code.start()], words[end_of_code.end():]) if end_of_code else (words, "")
        lines = _CLOSED_RE.sub("", _QUOTED_RE.sub(_WORDS, words)).splitlines()
        rows += [(node, f"[text] {line}" if node and tag else line) for line in lines if line.strip(_BRACKETS)]
        rows += [(OUTSIDE, line) for line in _CLOSED_RE.sub("", code).splitlines()]
    rows += [(OUTSIDE, line) for line in _TOOL_SAYS_RE.sub("", text[end:]).splitlines()]
    return [(place or "root", " ".join(unescape(words).split())) for place, words in rows if words.strip(_BRACKETS)]


def _is_outline(text: str) -> Optional[bool]:
    """Whether an answer about a design has only the names of its layers. None when it does not show that."""
    if not re.search(r"</|/>", text):
        return None
    return "data-node-id" not in text and bool(_NODE_RE.search(text)) and not re.search(r">[^<>]*\w[^<>]*</", text)


RESOLVED = "resolved comment"
OUTSIDE = "outside"  # the place of what stands before and behind the layers of a design: imports, and what the tool says about its answer


def _is_resolved(row: Any) -> bool:
    return isinstance(row, dict) and bool(row.get("resolved_at"))


def threads(rows: Sequence[Any], place: Any = None, is_resolved: bool = False) -> Iterator[Any]:
    """The comments of a design, each followed by its replies. A reply stands where its comment does. What somebody has resolved comes last, as a `kind` of its own.

    Replies are in their comment, or they are rows of their own with its `parent_id`.
    """
    below: Dict[str, List[Any]] = {str(row["id"]): [] for row in rows if isinstance(row, dict) and row.get("id")}
    for row in sorted((row for row in rows if isinstance(row, dict)), key=lambda row: str(row.get("created_at") or "")):
        below.get(str(row.get("parent_id") or ""), []).append(row)
    for row in sorted(rows, key=_is_resolved):
        if not isinstance(row, dict):
            yield row
        elif str(row.get("parent_id") or "") not in below:
            inside = {name: value for name, value in row.items() if isinstance(value, list) and any(isinstance(part, dict) and part.get("message") for part in value)}
            is_done = is_resolved or _is_resolved(row)
            comment = {**{name: value for name, value in row.items() if name not in inside}, "client_meta": row.get("client_meta") or place, **({"kind": RESOLVED} if is_done else {})}
            yield comment
            for replies in (*inside.values(), below.get(str(row.get("id") or ""), [])):
                yield from threads(replies, comment["client_meta"], is_done)


def _row(row: Any, words: Sequence[str], more: Sequence[str]) -> Tuple[Dict[str, Any], List[str]]:
    """A label, a state or a comment in the form of the kit, and what has no place there."""
    if not isinstance(row, dict):
        return {words[0]: "" if row is None else str(row)}, []
    known = {name: row[name] for name in (*words, *more) if row.get(name) is not None and (isinstance(row[name], bool) if name == "required" else not isinstance(row[name], (dict, list)))}
    rest = {name: value for name, value in row.items() if name not in known}
    if "message" not in words:
        return known, _spelled_out(rest, read=str)
    user, place = (value if isinstance(value, dict) else {} for value in (row.get("user"), row.get("client_meta")))
    others = _spelled_out({name: value for name, value in rest.items() if name not in _NOT_SAID}, read=lambda text: _REMARK_LINK_RE.sub("", text))
    said = [" ".join(str(known.get("message") or "").split()), "; ".join(others)]
    known = {"author": user.get("handle") or user.get("name") or "", "node": place.get("node_id") or "", **known}
    return {**known, "message": f"{said[0]} ({said[1]})" if all(said) else "".join(said)}, []


def _design_in(answer: Any) -> Tuple[Dict[str, Any], str]:
    """An answer in the form that the kit gives to a design, and its text that has no place there."""
    rest = dict(answer) if isinstance(answer, dict) else {}
    missing = rest.pop("missing", None)
    design: Dict[str, Any] = {name: "" for name in _ABOUT}
    design.update({name: str(rest.pop(name)) for name in _ABOUT if rest.get(name) and not isinstance(rest[name], (dict, list))})
    if design["screenshot"].startswith(("![", "data:")):
        design["screenshot"] = ""  # it was the picture itself
    design.update(lines=[], missing=[str(what) for what in (missing if isinstance(missing, list) else [missing]) if what], is_outline=None if missing is None else False)
    for name, (words, more) in _LISTS.items():
        found = rest.pop(name) if isinstance(rest.get(name), list) else None
        rows = None if found is None else [_row(row, words, more) for row in (threads(found) if name == "comments" else found)]
        design[name] = None if rows is None else [known for known, _ in rows if any(map(known.get, words))]
        design["lines"] += [(str(known.get("node") or "root"), text) for known, others in rows or [] for text in others]
    return design, answer if isinstance(answer, str) else "\n".join(_spelled_out(rest if isinstance(answer, dict) else answer, read=str))


def _read_remarks(answer: Any, wrong: str, what: str) -> Dict[str, Any]:
    if error_in(answer) or not (isinstance(answer, (dict, list)) or answer):
        raise Unreadable(wrong)
    design, text = _design_in({"comments": answer} if isinstance(answer, list) else answer)
    lines = [*design["lines"], *_layers_in(_REMARK_LINK_RE.sub("", text))]
    design.update(lines=[(place, f"[{what}] {words}") for place, words in lines], has_words=False)
    if what == "comment":
        design["comments"] = design["comments"] or []
    return {**design, "status": "ok", "missing": [f"the {what}s: {wrong}"] if wrong and wrong != EMPTY else design["missing"]}


def read_design(path: Path) -> Dict[str, Any]:
    """What an agent or a person saved of a design, in the form of the kit, or `Unreadable`. Words that have no place in it are its `lines`.

    `status` is `ok` or `unavailable`; then the file only has its address and the `reason`. `has_words` is false when it does not show the design,
    but at most its comments or variables. `comments` is None when the file says nothing about them. `is_outline` is None when nobody can see that.
    """
    answer, wrong = _read(path)
    for start, what in _REMARKS.items():
        if path.name.startswith(start):
            return _read_remarks(answer, wrong, what)
    design, text = _design_in(answer)
    design["lines"] += _layers_in(text)
    design["has_words"] = any(design[name] for name in ("items", "states", "lines", "layers"))
    if error_in(answer) or not words_in(answer) or not (design["has_words"] or isinstance(answer, dict)):
        raise Unreadable(wrong or NO_TEXT)
    is_fine = design["status"].lower() in _FINE
    reason = design["reason"] or ("" if is_fine else f"it is marked as {design['status']}")
    if design["status"] == "unavailable" or (reason and not (design["has_words"] or design["comments"])):
        return {**design, "status": "unavailable", "reason": reason}
    if reason and is_fine:
        design["lines"].append(("root", f"reason: {reason}"))
    says_all = design["is_outline"] is not None  # it says itself what it lacks, so it may have no words
    if not says_all:
        design["is_outline"] = _is_outline(text)
    form = ONLY_NAMES if design["is_outline"] else NO_LAYER if isinstance(answer, str) and design["is_outline"] is None and not wrong else ""
    design["missing"] += [what for what in (form, "" if wrong == EMPTY else wrong, "" if is_fine else reason) if what]  # words that are only in tags look empty before
    return {**design, "status": "ok", "has_words": design["has_words"] or says_all}


def words_of(design: Dict[str, Any]) -> str:
    """All that a design says, in one text."""
    rows = [row for name in _LISTS for row in design[name] or ()]
    return "\n".join([*words_in(rows), *(words for _, words in design["lines"])])


def name_of_the_frame(design: Dict[str, Any], node: str) -> str:
    """What the designer calls the layer that a link leads to. Many links of a project lead to one file, so the name of the file does not say which design it is."""
    rows = [re.match(r"\[(?!text\]|annotation\])[\w-]+\] (.+)", words) for place, words in design["lines"] if place == node]
    named = [row[1] for row in rows if row] + [str(layer.get("name") or "") for layer in design["layers"] or () if layer.get("node") == node]
    return named[0][:MOST_WORDS] if node and named else ""


def how_much(design: Dict[str, Any]) -> str:
    """What there is of a design, in numbers."""
    return ", ".join(filter(None, (counted(len(design[rows] or ()), what) for rows, what in (("items", "label"), ("states", "state"), ("comments", "comment"), ("lines", "other line"), ("layers", "name")))))


def joined(designs: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """What several files say about one design, each thing once."""
    shown = [design for design in designs if design["has_words"]]
    whole: Dict[str, Any] = {name: next(filter(None, (design[name] for design in designs)), "") for name in _ABOUT}
    for name in ("lines", *_LISTS):
        rows = [design[name] for design in designs if design[name] is not None]
        whole[name] = list({repr(row): row for part in rows for row in part}.values()) if rows else None
    outlines = {design["is_outline"] for design in shown or designs}
    # What one file lacks, another one may have
    missing = [what for design in designs for what in design["missing"] if what not in (ONLY_NAMES, NO_LAYER) or all(what in other["missing"] for other in shown)]
    return {**whole, "missing": list(dict.fromkeys(missing)), "is_outline": False if False in outlines else None if None in outlines else True, "has_words": bool(shown)}
