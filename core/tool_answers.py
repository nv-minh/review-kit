"""What a tool answered: Atlassian's `twg`, an MCP server, or an agent that saved such an answer.

An answer that is an error, or that says itself what it lacks, must not look like one that found nothing. And a document
must not get lost because an agent saved it in another form than the last one did.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.document_text import Unreadable, decode, pages_in, rich_text, spoken_in, tickets_in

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
        return f"{tool} warns: {_said(warnings)}" if any(warnings) else ""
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


_UNKNOWN_RE = re.compile(r"\bnot exist\b|\bnot (?:be )?found\b|\bno longer exists\b|\b404\b", re.IGNORECASE)


def is_unknown(why: str) -> bool:
    """Whether the words of an error say that there is no such ticket or page. Other errors say nothing about that."""
    return bool(_UNKNOWN_RE.search(why))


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


# ---------------------------------------------------------------------------
# What an agent saved
# ---------------------------------------------------------------------------

NO_TEXT = "the answer has no text of it"
_RESULT = {"content", "structuredContent", "isError", "_meta"}  # the names in a result of the MCP protocol
_BLOCKS = {"text": "text", "resource": "resource", "resource_link": "uri", "image": "data", "audio": "data"}  # and the parts of its content, with what each of them has
_REFUSAL_RE = re.compile(
    r"(?:mcp )?error(?: -?\d+)?:|(?:http )?[45]\d\d (?:bad|unauthorized|forbidden|not found|too many|internal|service|gateway|error)|request (?:failed|timed out)"
    r"|(?:unauthorized|forbidden|access denied|permission denied|not found|timed? ?out)\b"
    r"|(?:(?:the |this )?(?:issue|ticket|work item|page|content|space)(?: with id)?(?: \S*\d\S*)?|[A-Z][A-Z0-9_]+-\d+|\d{5,}) (?:does not exist|(?:(?:was|is|could|can) ?)?not (?:be )?found)\b",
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
    is_result = isinstance(answer, dict) and bool(answer) and set(answer) <= _RESULT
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
        return answer, what_it_lacks(answer, "the MCP") if words_in(answer) else "the answer that was saved is empty"
    words = " ".join(rich_text(answer).strip("# \n").split())
    if _ELSEWHERE_RE.match(words) or (len(words) <= MOST_CHARS_OF_A_REFUSAL and _REFUSAL_RE.match(words)):
        return None, f"the answer that was saved is an error: {words[:MOST_WORDS]}"
    broken = re.match(r'\s*(?:\{\s*"|\[\s*[\[{"])', answer)
    return answer, "a part of it may be missing: what was saved is no valid JSON" if broken else "" if words else "the answer that was saved is empty"


def _names(answer: Any, name: str) -> bool:
    """Whether some row of an answer is this ticket or page."""
    if isinstance(answer, dict):
        return any(str(answer.get(key)) == name for key in ("key", "id", "pageId", "contentId")) or any(_names(value, name) for value in answer.values())
    return isinstance(answer, list) and any(_names(row, name) for row in answer)


def _spelled_out(value: Any, name: str = "") -> List[str]:
    """Every word of an answer in a form that nobody here knows, below the name that it has there."""
    if isinstance(value, (dict, list)):
        rows = value.items() if isinstance(value, dict) else ((name, row) for row in value)
        return [text for key, row in rows for text in _spelled_out(row, str(key))]
    text = "" if value is None else rich_text(value) if isinstance(value, str) else str(value)
    return [f"{name}:\n\n{text}" if "\n" in text else f"{name}: {text}" if name else text] if text else []


def _text_of(answer: Any, wrong: str, name: str) -> str:
    """All words of an answer in which no ticket and no page was recognised. `Unreadable` says why there are none."""
    text = answer if isinstance(answer, str) else "\n\n".join(_spelled_out(answer))
    if not words_in(answer) or error_in(answer):
        raise Unreadable(wrong or "the answer that was saved is empty")
    if _names(answer, name) and max(map(len, words_in(answer))) < MOST_CHARS_OF_AN_EXCERPT:
        raise Unreadable(NO_TEXT)
    return text


def read_tickets(path: Path, key: str) -> List[Dict[str, Any]]:
    """The ticket that an agent saved, or `Unreadable`. Whatever form it has, all its words are there."""
    answer, wrong = _read(path)
    tickets = tickets_in(answer) or [{"key": key, "fields": {"summary": "", "description": _text_of(answer, wrong, key)}}]
    return [{**ticket, "missing": [*(ticket.get("missing") or []), wrong]} for ticket in tickets] if wrong else tickets


def read_page(path: Path, page_id: str) -> Dict[str, Any]:
    """The page that an agent saved, or `Unreadable`. Whatever form it has, all its words are there."""
    answer, wrong = _read(path)
    pages = pages_in(answer) or [{"id": page_id, "markdown": _text_of(answer, wrong, page_id)}]
    page = next((page for page in pages if _names(page, page_id)), pages[0])
    others = [str(other.get("title") or other.get("id")) for other in pages if other.get("id") != page.get("id")]
    return {**page, "missing": [*(page.get("missing") or []), wrong, *(f"the page {other}, which is in the same file" for other in others)]}


def read_rows(path: Path) -> Tuple[List[Dict[str, Any]], str]:
    """The results of a search that an agent saved, and what is wrong with them, or `Unreadable`. A text has a result in each line."""
    answer, wrong = _read(path)
    rows = [{"text": line} for line in answer.splitlines() if line.strip()] if isinstance(answer, str) else rows_in(answer)
    if not rows and (rows is None or error_in(answer) or isinstance(answer, str)):
        raise Unreadable(wrong or "the answer that was saved has no results")
    return rows or [], wrong if rows else ""


def read_comments(path: Path) -> Any:
    """What people wrote in a ticket, which an MCP gives in an answer of its own, or `Unreadable`."""
    answer, wrong = _read(path)
    rows = [{"body": answer}] if isinstance(answer, str) and answer.strip() else rows_in(answer)
    if rows is None or error_in(answer):
        raise Unreadable(wrong or "the answer that was saved has no comments")
    known = answer if isinstance(answer, dict) else rows
    return known if spoken_in(known) or not rows else [{"body": "\n\n".join(_spelled_out(answer))}]
