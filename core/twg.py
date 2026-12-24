"""Asks Atlassian's command `twg` for tickets and pages, so that every part of the kit gets all that it has of them.

`run` takes the arguments of the command and returns the data and an error, like `rk_common.twg_run_json`.

Python 3.9+ standard library only.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.document_text import KEPT, LOST_IN_MARKDOWN, page_to_markdown, pages_in, tickets_in, what_a_page_lacks, why_unreadable
from core.tool_answers import NO_TEXT, errors_in

Run = Callable[[Sequence[str]], Tuple[Optional[Any], Optional[str]]]
NOT_RETURNED = "`twg` did not return it"
MOST_COMMENTS = "250"  # what one call can return


def get_tickets(run: Run, site: str, keys: Sequence[str]) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """The tickets with all their fields and comments, and why the others are not among them. A moved ticket comes back under its new key."""
    if not keys:
        return [], {}
    data, error = run(["jira", "workitem", "get", *keys, "--site", site, "--full", "-o", "json"])
    issues: List[Dict[str, Any]] = []
    said: Dict[str, str] = {}
    try:
        issues, said = tickets_in(data), errors_in(data)
    except Exception as exc:
        error = why_unreadable(exc)
    if len(keys) > 1 and not issues and not said and "timed out" not in str(error):  # an old `twg` gives up at the first key that is no ticket
        alone = [get_tickets(run, site, [key]) for key in keys]
        return [issue for found, _ in alone for issue in found], {key: why for _, missed in alone for key, why in missed.items()}
    if len(issues) >= len(keys):  # what the answer lacks is a part of these tickets
        return [{**issue, "missing": [error]} for issue in issues] if error else issues, {}
    read = {issue["key"] for issue in issues}
    unread = {key: said.get(key) or error or NOT_RETURNED for key in keys if key not in read}
    without_a_word = unread.keys() - said.keys()
    if len(without_a_word) == len(read - set(keys)):  # they are the tickets that came back under a new key
        unread = {key: why for key, why in unread.items() if key in said}
    return issues, unread


def get_page(run: Run, site: str, page_id: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """The page with what people wrote on it, or why there is none."""
    why = ""
    for form in ("html", "md"):  # HTML has a form for everything on a page, but an old `twg` may only know Markdown
        data, error = run(["confluence", "content", "get", page_id, "--site", site, "--detail", "full", "--format", form, "-o", "json"])
        page = next(iter(pages_in(data)), None)
        if page is None:
            why = error or (NO_TEXT if data else NOT_RETURNED)
            continue
        whole = ["--include-replies", "true", "--limit", MOST_COMMENTS, "--body-format", "md"]
        comments, unheard = run(["confluence", "content", "comments", "list", "--id", page_id, *whole, "--site", site, "-o", "json"])
        try:
            what_a_page_lacks({"comments": comments})
        except Exception as exc:
            comments, unheard = None, why_unreadable(exc)
        missing = [LOST_IN_MARKDOWN if form == "md" else "", error, f"some comments: {unheard}" if comments and unheard else ""]
        return {**page, "missing": missing, "comments": comments, "comments_missed": "" if comments is not None else unheard or NOT_RETURNED}, ""
    return None, why


def to_keep(page: Dict[str, Any], page_id: str, title: str) -> Dict[str, Any]:
    """A page in the form in which the kit saves it: all its words in one text. `twg` may keep a long text in a file of its own, which goes away."""
    kept = {"id": page_id, "title": str(page.get("title") or title), "markdown": page_to_markdown(page), "format": KEPT, "missing": what_a_page_lacks(page)}
    return {**page, **kept, "body": None, **({"comments": None} if "comments" in page else {})}
