"""What a tool answered: Atlassian's `twg`, an MCP server, or an agent that saved such an answer.

An answer that is an error, or that says itself what it lacks, must not look like one that found nothing.

Python 3.9+ standard library only.
"""

from __future__ import annotations

from typing import Any, Dict, List

MOST_WORDS = 300  # characters of a reason that are shown


def words_in(value: Any) -> List[str]:
    """Every text in an answer, however deep it is."""
    if isinstance(value, str):
        return [" ".join(value.split())] if value.strip() else []
    rows = [row for name, row in value.items() if name != "type"] if isinstance(value, dict) else value if isinstance(value, list) else []
    return [text for row in rows for text in words_in(row)]


def _said(values: List[Any]) -> str:
    return ", ".join(dict.fromkeys(text for value in values for text in words_in(value)))[:MOST_WORDS]


def what_it_lacks(answer: Any) -> str:
    """What `twg` says itself about the parts of an answer that are missing. It says so in answers that count as a success, too."""
    parts = [answer, *(answer.get(name) for name in ("data", "meta"))] if isinstance(answer, dict) else []
    parts += [part.get("resultInfo") for part in parts if isinstance(part, dict)]
    about = [part for part in parts if isinstance(part, dict)]
    missing = [part.get(name) for name in ("partial", "skipped", "failures") for part in about]
    warnings = [part.get("warnings") for part in about]
    if not any(missing):
        return f"twg warns: {_said(warnings)}" if any(warnings) else ""
    said = _said([*missing, *warnings])
    return "twg returned partial results" + (f": {said}" if said else "")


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


def errors_in(answer: Any) -> Dict[str, str]:
    """Why a batch lacks some of what was asked for, by its key or its number."""
    if isinstance(answer, dict):
        name = next((str(answer[name]) for name in ("key", "input", "issueKey", "id") if answer.get(name)), "")
        said = error_in(answer)
        if name and said:
            return {name: said}
    rows = answer.values() if isinstance(answer, dict) else answer if isinstance(answer, list) else ()
    return {name: said for row in rows for name, said in errors_in(row).items()}
