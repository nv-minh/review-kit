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
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence

from core import rk_common as rk

MOST_LINES = 8  # for each name
LINES_AROUND = 6  # before and after a place
BEFORE, MOST_OF_A_LINE = 110, 320  # characters of a long line: before the name, and in all
MOST_OF_A_HEADING = 80
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+|[^\W\d_A-Za-z]+")


class Hit(NamedTuple):
    rank: float
    document: Dict[str, Any]
    at: int  # the line in its text
    found: "re.Match[str]"

    def show(self) -> str:
        place, _, words = self.document["text"][self.at].partition(" ")
        shown = words
        if len(words) > MOST_OF_A_LINE:
            start = max(0, self.found.start() - len(place) - 1 - BEFORE)
            shown = ("…" if start else "") + words[start : start + MOST_OF_A_LINE] + ("…" if start + MOST_OF_A_LINE < len(words) else "")
        heading = _heading_above(self.document, self.at)
        return f"{self.document['src']}{place} {f'[{heading}] ' if heading else ''}{shown}"


def _pattern_of(name: str) -> "re.Pattern[str]":
    """A name however somebody writes it: `order_id` is also `orderId`, `ORDER-IDs` and `Order ID`, but no part of `reorder_idle`."""
    words = r"[\W_]{0,3}".join(map(re.escape, _WORD_RE.findall(name)))
    if not words:
        return re.compile(re.escape(name))
    return re.compile(rf"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))(?i:{words})[sS]?(?![a-z0-9])")


def _part_of(document: Dict[str, Any], at: int) -> Dict[str, Any]:
    return next((part for part in document.get("parts") or [] if part["first"] <= at < part["first"] + part["count"]), {})


def _heading_above(document: Dict[str, Any], at: int) -> str:
    """The heading that a line stands under, or the first row of its table in a workbook."""
    lines = [line.partition(" ")[2] for line in document["text"][: at + 1]]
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
            found = pattern.search(line, line.find(" ") + 1)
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
    """The lines around a place such as `confluence:900#L24`. None when the text does not begin like the place of a document."""
    document = max((d for d in documents if place.startswith(d["src"])), key=lambda d: len(d["src"]), default=None)
    if document is None:
        return None
    text, wanted = document["text"], place[len(document["src"]):]
    at = next((n for n, line in enumerate(text) if wanted and line.startswith(f"{wanted} ")), None)
    if at is None:
        return [f"`{place}`: {document['title']} has no such place"]
    return [f"`{place}`: {document['title']}", *text[max(0, at - around) : at + around + 1]]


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
