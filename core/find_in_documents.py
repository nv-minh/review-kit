#!/usr/bin/env python3
"""`rk find`: where the documents of a run have a name of the code (`review-kit.spec.v1` in, text out).

The documents of a review are often much longer than the change, so a lens does not read them all: it looks up one name after another. A plain
text search finds only one way to write a name, and prints whole table rows. This command knows `order_id`, `orderId` and `Order ID` as one
name, shows the lines that are closest to the change first, each with its place to cite, and counts the others.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import argparse
import math
import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence

from core import rk_common as rk
from core.document_text import split_place

MOST_LINES = 8  # for each name
LINES_AROUND = 6  # before and after a place
BEFORE, MOST_OF_A_LINE = 110, 320  # characters of a long line: before the name, and in all
MOST_OF_A_HEADING = 80
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+|[^\W\d_A-Za-z]+")
PARTED = r"[\W_]{0,3}"  # what can stand between the words of a name
_LATIN = r"a-z0-9\u00c0-\u024f\u1e00-\u1eff"  # with the letters of Vietnamese; `A-Z` begin the next word of `orderId`
_RANGE_RE = re.compile(r"((?:.+?!)?)[LR](\d+)(?:\s?[-–~]\s?(?:.+?!)?[LR]?(\d+))?")  # `L12`, `L12-L15`, or `Order list!R5` in a workbook


class Hit(NamedTuple):
    rank: float
    document: Dict[str, Any]
    at: int  # the line in its text
    found: "re.Match[str]"  # in the words of the line

    def show(self) -> str:
        place, words = split_place(self.document["src"], self.document["text"][self.at])
        shown = words
        if len(words) > MOST_OF_A_LINE:
            start = max(0, self.found.start() - BEFORE)
            shown = ("…" if start else "") + words[start : start + MOST_OF_A_LINE] + ("…" if start + MOST_OF_A_LINE < len(words) else "")
        heading = _heading_above(self.document, self.at)
        return f"{self.document['src']}{place} {f'[{heading}] ' if heading else ''}{shown}"


def _pattern_of(name: str) -> "re.Pattern[str]":
    """A name however somebody writes it: `order_id` is also `orderId`, `ORDER-IDs` and `Order ID`, but no part of `reorder_idle`.

    Japanese has no spaces, so its words have no borders: `出力` is a word of `CSV出力は`.
    """
    name = unicodedata.normalize("NFC", name)
    words = _WORD_RE.findall(name)
    if not words:
        return re.compile(re.escape(name))
    begins = rf"(?:(?<![A-Z{_LATIN}])|(?<=[a-z0-9])(?=[A-Z]))" if re.match(f"[A-Z{_LATIN}]", words[0]) else ""
    ends = rf"[sS]?(?![{_LATIN}])" if re.search(f"[A-Z{_LATIN}]$", words[-1]) else ""
    return re.compile(rf"{begins}(?i:{PARTED.join(map(re.escape, words))}){ends}")


def _part_of(document: Dict[str, Any], at: int) -> Dict[str, Any]:
    return next((part for part in document.get("parts") or [] if part["first"] <= at < part["first"] + part["count"]), {})


def _heading_above(document: Dict[str, Any], at: int) -> str:
    """The heading that a line stands under, or the first row of its table in a workbook."""
    lines = [split_place(document["src"], line)[1] for line in document["text"][: at + 1]]
    if lines[at].startswith("#"):
        return ""
    above = [lines[n] for n in _part_of(document, at).get("above") or [] if n < at]
    heading = next((line for line in reversed(lines[:at]) if line.startswith("#")), above[-1] if above else "")
    return rk.shorten(heading.strip("#*| "), MOST_OF_A_HEADING)


def find_name(documents: Sequence[Dict[str, Any]], name: str, most: int, only: str = "") -> List[str]:
    """The lines with a name, the closest to the change first. `only` says which documents these are, when they are not all."""
    pattern = _pattern_of(name)
    hits: List[Hit] = []
    for document in documents:
        for at, line in enumerate(document["text"]):
            found = pattern.search(split_place(document["src"], line)[1])
            if found:
                hits.append(Hit(_part_of(document, at).get("rank", math.inf), document, at, found))
    if not hits:
        return [f"`{name}`: no document {f'called `{only}` ' if only else ''}has it"]
    hits.sort(key=lambda hit: hit.rank)
    others = Counter(hit.document["src"] for hit in hits[most:])
    count = len({hit.document["src"] for hit in hits})
    lines = [f"`{name}`: {len(hits)} line{'s' * (len(hits) > 1)} in {count} document{'s' * (count > 1)}", *(hit.show() for hit in hits[:most])]
    left = sum(others.values())
    return [*lines, f"(+{left} line{'s' * (left > 1)}: {', '.join(f'{n} in {src}' for src, n in others.most_common())})"] if left else lines


def find_place(documents: Sequence[Dict[str, Any]], place: str, around: int) -> Optional[List[str]]:
    """The lines around a place such as `confluence:900#L24` or `#L24-L30`. None when the text does not begin like the address of a document."""
    if place.startswith("pr:"):
        return [f"`{place}`: the description of a pull request is in `prs` of `llm-pack.json`"]
    src = max((d["src"] for d in documents if re.match(rf"{re.escape(d['src'][:-1])}(?!\w)", place)), key=len, default="")
    if not src:
        return None
    named = [d for d in documents if d["src"] == src]  # several designs in one file of Figma, with different layers
    shown: List[str] = []
    for document in named:
        lines = _lines_at(document, place[len(src):])
        if lines:
            shown += [f"`{place}`: {document['title']}", *document["text"][max(0, lines[0] - around) : lines[-1] + around + 1]]
    return shown or [f"`{place}`: {', '.join(d['title'] for d in named)} {'has' if len(named) == 1 else 'have'} no such place"]


def _lines_at(document: Dict[str, Any], wanted: str) -> List[int]:
    """The lines of a document that stand at a place, or in a range of places. For an empty line it is the next one, and without a place the first one."""
    places = [split_place(document["src"], line)[0] for line in document["text"]]
    exact = [n for n, place in enumerate(places) if place == wanted or not wanted and n == 0]
    asked = _RANGE_RE.fullmatch(wanted)
    if exact or not asked:
        return exact
    first, last = int(asked[2]), int(asked[3] or asked[2])
    there = ((n, _RANGE_RE.fullmatch(place)) for n, place in enumerate(places))
    behind = [(n, int(row[2])) for n, row in there if row and row[1] == asked[1] and int(row[2]) >= first]
    return [n for n, number in behind if number <= max(last, behind[0][1])]


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="rk find", description="Show where the documents of a run have a name of the code, or what stands around a place in them")
    ap.add_argument("run", type=Path, help="Folder of the run, with its `spec-contract.json`")
    ap.add_argument("names", nargs="+", metavar="name", help="A column, file, function, screen or phrase, or a place such as `confluence:900#L24`")
    ap.add_argument("--in", dest="document", metavar="document", help="Search only documents with this text in their title or address")
    ap.add_argument("--most", type=int, default=MOST_LINES, help=f"Lines to show for each name (default: {MOST_LINES})")
    ap.add_argument("--around", type=int, default=LINES_AROUND, help=f"Lines to show before and after a place (default: {LINES_AROUND})")
    return ap.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    documents = rk.load_json_object(args.run / "spec-contract.json", "spec contract").get("documents") or []
    if args.document:
        documents = [d for d in documents if args.document.lower() in f"{d['title']} {d['src']}".lower()]
        if not documents:
            raise rk.ReviewKitError(f"no document is called `{args.document}`")
    answers = [find_place(documents, name, args.around) or find_name(documents, name, args.most, args.document or "") for name in args.names]
    print("\n\n".join(rk.TAG_CHARS_RE.sub("", "\n".join(lines)) for lines in answers))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
