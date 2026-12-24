#!/usr/bin/env python3
"""What the documents of a review say, for the lenses that compare the change with them (`review-kit.spec-pack.v1`).

Every lens reads `llm-pack.json`. The documents are often much longer than the change, and most lenses do not need them, so `rk pack` writes them
into files of their own next to it:
  - `spec-pack.json`: the requirements, the passages that are closest to the change, and a list of all documents
  - `spec-texts/`: each document as a whole, with the place of each line. A search there finds what the pack does not show.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import contextlib
import math
import re
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Set, Tuple

from core import rk_common as rk
from core.doc_links import read_link
from core.document_text import split_place


FILE = "spec-pack.json"
TEXTS = "spec-texts"  # the folder next to it
# So many rows of each list. Of a longer list, only those with a word of the change are shown.
MOST_ROWS = {"business_rules": 25, "field_mappings": 25, "ui_states": 20, "names_not_in_diff": 12}
MOST_LIMITS = 12  # sentences with a size, a time or a number, in the pack of every lens
MAX_DOCUMENT_CHARS = 24_000  # of the texts of all documents, unless `discovery_limits.max_document_chars` says otherwise
MAX_UNREAD = 30
MAX_SECTIONS = 25  # of a document of the pull request that is not shown as a whole
_TEXT_FILE_RE = re.compile(r"\d{2,}-[\w-]*\.txt")
_HEADING_RE = re.compile(r"(L\d+) (#{1,6}) +(.+)")


class SpecPack(NamedTuple):
    pack: Dict[str, Any]
    texts: Dict[str, str]  # the documents as a whole, by the names of their files


def limits(spec_data: Dict[str, Any]) -> Dict[str, Any]:
    """The sentences with a limit that the work of the change may have to keep, and how many there are more."""
    rows = spec_data.get("limits_in_prose") or []
    return rk.prune_empty({"limits_in_prose": [_sentence(row) for row in rows[:MOST_LIMITS]], "limits_in_prose_omitted": len(rows[MOST_LIMITS:]) or None})


def build(spec_data: Dict[str, Any], document_chars: int = MAX_DOCUMENT_CHARS) -> SpecPack:
    """The pack of a `review-kit.spec.v1`, without empty fields. `omitted` counts what each list leaves out."""
    documents, files = _list_documents(spec_data, document_chars)
    sources = spec_data.get("sources") or []
    order = {d["source"]: n for n, d in enumerate(documents)}
    requirements = [r for r in spec_data.get("requirements") or [] if isinstance(r, dict)]
    requirements.sort(key=lambda r: order.get(r.get("source"), len(order)))
    told = {r["id"] for r in requirements if r.get("id")}
    stated = {name: [row for row in spec_data.get(name) or [] if row.get("same_as") not in told] for name in MOST_ROWS}
    rows = {name: _closest([row for row in stated[name] if not _is_a_layer(row)], most) for name, most in MOST_ROWS.items()}
    unread = sorted(spec_data.get("unavailable_sources") or [], key=lambda u: u.get("from") == "background")
    omitted = {name: len(stated[name]) - len(kept) for name, kept in rows.items()}
    omitted["unavailable_sources"] = len(unread[MAX_UNREAD:])
    pack: Dict[str, Any] = {
        "schema": "review-kit.spec-pack.v1",
        "requirements": [
            {
                "id": r.get("id"),
                "title": r.get("title") if str(r.get("title") or "") not in str(r.get("statement") or "") else "",
                "stmt": r.get("statement"),
                "criteria": r.get("acceptance_criteria"),
                "src": r.get("source_ref"),
                "from": sources[r["source"]].get("from") if isinstance(r.get("source"), int) and r["source"] < len(sources) else None,
            }
            for r in requirements
        ],
        "business_rules": [
            {
                "id": b.get("id"),
                "name": b.get("rule_name"),
                "cond": b.get("condition") if b.get("condition") != b.get("rule_name") else "",
                "inputs": b.get("inputs"),
                "expect": b.get("expected_outcome"),
                "cases": b.get("boundary_cases"),
                "src": b.get("source_ref"),
            }
            for b in rows["business_rules"]
        ],
        "field_mappings": [
            {
                "id": m.get("id"),
                "item": m.get("screen_item"),
                "io": m.get("io"),
                "req": m.get("required"),
                "db": m.get("db_path") or f"{m.get('db_table', '')}.{m.get('db_column', '')}".strip("."),
                "note": m.get("note"),
                "src": m.get("source_ref"),
            }
            for m in rows["field_mappings"]
        ],
        "ui_states": [
            {
                "id": u.get("id"),
                "screen": u.get("screen"),
                "label": u.get("label"),
                "state": u.get("state_name"),
                "expect": u.get("expected_behavior") if u.get("state_name") != "structure" else "",
                "node": u.get("figma_node"),
            }
            for u in rows["ui_states"]
        ],
        "names_not_in_diff": [
            {"name": n.get("name"), "kind": n.get("kind"), **_sentence(n), "more": [_sentence(m) for m in n.get("more") or []]} for n in rows["names_not_in_diff"]
        ],
        "figma_targets": [
            {
                "screen": fg.get("screen_hint") or fg.get("file_name"),
                "node": fg.get("normalized_node_id") or fg.get("node_id"),
                "status": fg.get("status"),
                "url": fg.get("url"),
                "screenshot_path": fg.get("screenshot_path"),
                "reason": fg.get("reason"),
            }
            for fg in spec_data.get("figma_targets") or []
        ],
        "documents": [{key: value for key, value in d.items() if key != "source"} for d in documents],
        "omitted": {name: count for name, count in omitted.items() if count},
        "unavailable_count": len(unread),
        "unavailable_sources": _list_unread(unread[:MAX_UNREAD]),
    }
    return SpecPack(rk.prune_empty(pack), files)


def write(folder: Path, spec: Optional[SpecPack], pack_text: str = "") -> None:
    """Write both, and remove the files of an earlier run that are no longer true. A file that somebody else put there stays."""
    texts, new = folder / TEXTS, spec.texts if spec else {}
    for old in list(texts.glob("*.txt")):
        if _TEXT_FILE_RE.fullmatch(old.name) and old.name not in new:
            old.unlink()
    if spec:
        (folder / FILE).write_text(pack_text + "\n", encoding="utf-8")
        texts.mkdir(exist_ok=True)
        for name, words in new.items():
            (texts / name).write_text(words, encoding="utf-8")
        return
    (folder / FILE).unlink(missing_ok=True)
    with contextlib.suppress(OSError):  # there is none, or something else is in it
        texts.rmdir()


def _is_a_layer(row: Dict[str, Any]) -> bool:
    """Whether a row only has the name of a layer of a design, such as `TableCell`. That tells how somebody built the page, and not what it says."""
    return row.get("state_name") == "structure" and row.get("element_type") != "text"


def _closest(rows: Sequence[Dict[str, Any]], most: int) -> Sequence[Dict[str, Any]]:
    """The rows with the best rank, in reading order. When nobody could compare any of them with the change, it is the first ones."""
    if len(rows) <= most:
        return rows
    ranked = sorted((n for n, row in enumerate(rows) if isinstance(row.get("rank"), int)), key=lambda n: rows[n]["rank"])
    return [rows[n] for n in sorted(ranked[:most])] or rows[:most]


def _sentence(row: Dict[str, Any]) -> Dict[str, Any]:
    """A sentence of a document, where it stands, and whether the pull request does not link that document."""
    return rk.prune_empty({"text": row.get("text"), "src": row.get("source_ref"), "from": row.get("from")})


def _list_documents(spec_data: Dict[str, Any], room: int) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Every document, the one that says the most about the change first, with the passages that have room. And the files with the whole texts.

    The description of the pull request is in the pack that every lens reads.
    """
    documents = spec_data.get("documents") or []
    of_source = {d["source"]: (d, shown) for d, shown in zip(documents, _choose_lines(documents, room))}
    best = {d["source"]: min((part["rank"] for part in d["parts"] if "rank" in part), default=math.inf) for d in documents}
    sources = spec_data.get("sources") or []
    rows: List[Dict[str, Any]] = []
    files: Dict[str, str] = {}
    for n in sorted((n for n, source in enumerate(sources) if source.get("type") != "pr_body"), key=lambda n: (best.get(n, math.inf), n not in best)):
        source, (document, shown) = sources[n], of_source.get(n, (None, set()))
        row: Dict[str, Any] = {"source": n, "title": source.get("title"), "type": source.get("type")}
        if document:
            lines = document["text"]
            name = f"{len(files) + 1:02d}-{re.sub(r'[^A-Za-z0-9]+', '-', document['src']).strip('-')[:60]}.txt"
            files[name] = _whole_text(document)
            left_out = len(lines) - len(shown)
            row.update(src=document["src"], file=name, compare=rk.is_of_the_change(document) or None, lines=len(lines), names=document.get("names"), lines_left_out=left_out or None)
            row["sections"] = _sections(document) if left_out and not source.get("from") else None
        else:
            row["status"] = source.get("status")
        row.update({key: source.get(key) for key in ("from", "requirements_kept", "requirements_stated", "missing")})
        row["text"] = _with_gaps(document["text"], shown) if document and shown else None
        rows.append(row)
    return rows, files


def _choose_lines(documents: Sequence[Dict[str, Any]], room: int) -> List[Set[int]]:
    """The lines of each document to show: its parts with the best rank, as long as there is room. A part without a rank is only in the file."""
    chosen: List[Set[int]] = [set() for _ in documents]
    ranked = [(part["rank"], n, part) for n, d in enumerate(documents) for part in d["parts"] if "rank" in part]
    for _, n, part in sorted(ranked, key=lambda row: row[0]):
        lines = {*part.get("above", []), *range(part["first"], part["first"] + part["count"])} - chosen[n]
        size = sum(len(documents[n]["text"][at]) for at in lines)
        if size <= room:  # a small part may still have a place where a large one has none
            chosen[n] |= lines
            room -= size
    return chosen


def _with_gaps(lines: Sequence[str], shown: Set[int]) -> List[str]:
    """These lines in reading order. `... (+N lines)` stands for the others."""
    text: List[str] = []
    for before, at in zip([-1, *sorted(shown)], [*sorted(shown), len(lines)]):
        gap = at - before - 1
        text += [f"... (+{gap} line{'s' if gap > 1 else ''})"] if gap else []
        text += lines[at: at + 1]
    return text


def _whole_text(document: Dict[str, Any]) -> str:
    lines = document["text"]
    first = split_place(document["src"], lines[0])[0] if lines else ""
    how_to_cite = f"A line begins with its place. To cite it, write that behind {document['src']}, for example {document['src']}{first}"
    return rk.TAG_CHARS_RE.sub("", "\n".join([" ".join(str(document["title"]).split()), how_to_cite, *lines])) + "\n"


def _sections(document: Dict[str, Any]) -> List[str]:
    """What there is to look up in a document: the sheets of a workbook, or its headings, as many levels of them as have room."""
    src, lines = document["src"], document["text"]
    sheets = dict.fromkeys(split_place(src, line)[0].rpartition("!R")[0] for line in lines) if src.startswith("xlsx:") else {}
    headings = [heading for heading in map(_HEADING_RE.match, lines) if heading]
    levels = [level for level in range(1, 7) if sum(len(heading[2]) <= level for heading in headings) <= MAX_SECTIONS]
    top = max(levels, default=min((len(heading[2]) for heading in headings), default=0))
    names = [*sheets] or [f"{heading[1]} {heading[3]}" for heading in headings if len(heading[2]) <= top]
    more = len(names) - MAX_SECTIONS
    return [*names[:MAX_SECTIONS], *([f"... (+{more} more)"] if more > 0 else [])]


def _list_unread(unread: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The documents that were found and not read, by reason. `from` stands where only a document around the change links them."""
    by_reason: Dict[Tuple[Any, str], List[str]] = {}
    for u in unread:
        ref = str(u.get("ref") or "")
        link = read_link(ref)
        name = rk.shorten(ref if link.kind in ("", "document", "github") else link.key, 200)
        by_reason.setdefault((u.get("from"), str(u.get("reason") or "")), []).append(f"{name} {u['title']}" if u.get("title") else name)
    return [{"reason": reason, "from": origin, "documents": names} for (origin, reason), names in by_reason.items()]
