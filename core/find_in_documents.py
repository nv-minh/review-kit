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
from core.document_places import Documents, Place
from core.document_text import split_place

MOST_LINES = 8  # for each name
MOST_AT_ONCE = 40  # to ask for, when a name is in more lines than an AI should read
LINES_AROUND = 6  # before and after a place
BEFORE, MOST_OF_A_LINE = 110, 320  # characters of a long line: before the name, and in all
MOST_OF_A_HEADING = 80
_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+|[^\W\d_A-Za-z]+")
PARTED = r"[\W_]{0,3}"  # what can stand between the words of a name
_LATIN = r"a-z0-9\u00c0-\u024f\u1e00-\u1eff"  # with the letters of Vietnamese; `A-Z` begin the next word of `orderId`


class Hit(NamedTuple):
    rank: float
    document: Dict[str, Any]
    at: int  # the line in its text
    found: "re.Match[str]"  # in the words of the line

    @property
    def place(self) -> str:
        return str(self.document["src"] + split_place(self.document["src"], self.document["text"][self.at])[0])

    @property
    def is_long(self) -> bool:
        return len(self.found.string) > MOST_OF_A_LINE

    def show(self) -> str:
        words = self.found.string
        if self.is_long:
            start = max(0, self.found.start() - BEFORE)
            words = ("…" if start else "") + words[start : start + MOST_OF_A_LINE] + ("…" if start + MOST_OF_A_LINE < len(words) else "")
        heading = _heading_above(self.document, self.at)
        return f"{self.place} {f'[{heading}] ' if heading else ''}{words}"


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


def find_name(documents: Documents, name: str, most: int, only: str = "") -> List[str]:
    """The lines with a name, the closest to the change first. `only` says which documents these are, when they are not all."""
    pattern = _pattern_of(name)
    hits: List[Hit] = []
    for document in documents.documents:
        for at, line in enumerate(document["text"]):
            found = pattern.search(split_place(document["src"], line)[1])
            if found:
                hits.append(Hit(_part_of(document, at).get("rank", math.inf), document, at, found))
    if not hits:
        named = [documents.documents[n]["src"][:-1] for n in documents.only_names(name)]
        return [f"`{name}`: no line has it. It is the document `{named[0]}`." if named else f"`{name}`: no document {f'called `{only}` ' if only else ''}has it"]
    hits.sort(key=lambda hit: hit.rank)
    shown, others = hits[:most], Counter(hit.document["src"] for hit in hits[most:])
    count = len({hit.document["src"] for hit in hits})
    lines = [f"`{name}`: {len(hits)} line{'s' * (len(hits) > 1)} in {count} document{'s' * (count > 1)}", *(hit.show() for hit in shown)]
    lines += [f"(`…` is a cut: the place, such as `{hit.place}`, shows the whole line)" for hit in shown if hit.is_long][:1]
    left = sum(others.values())
    if left:
        next_step = MOST_AT_ONCE if most < MOST_AT_ONCE < len(hits) else len(hits)
        how = f"`--most {next_step}` shows {'all' if next_step == len(hits) else 'more'}"
        if len(hits) > MOST_AT_ONCE and count > 1:
            how = f"`--in {others.most_common(1)[0][0][:-1]}` shows more of that document"
        lines.append(f"(+{left} line{'s' * (left > 1)}: {', '.join(f'{n} in {src}' for src, n in others.most_common())}. {how})")
    return lines


def find_place(documents: Documents, text: str, around: int) -> Optional[List[str]]:
    """The lines around the places that a text names, such as `confluence:900#L24, L30`. None when it names no place, and is something to search for."""
    if text.startswith("pr:"):
        return [f"`{text}`: the description of a pull request is in `prs` of `llm-pack.json`"]
    mentions, with_address = documents.mentions(text, by_title=True), documents.with_address(text)
    if not with_address and not any(mention.places for mention in mentions):
        return None
    shown: List[str] = []
    without: List[str] = []
    for n in dict.fromkeys([mention.document for mention in mentions] or with_address):
        document, here = documents.documents[n], [mention for mention in mentions if mention.document == n]
        places = {place: documents.lines_at(place) for mention in here for place in mention.places or [Place(n)] * (not mention.has_more)}
        lines = sorted({at for found in places.values() if found for at in range(max(0, found[0] - around), min(len(document["text"]), found[-1] + around + 1))})
        if lines:
            missing = [f"({document['title']} has no line {place.first}{f' in {place.part}' if place.part else ''})" for place, found in places.items() if not found]
            shown += [f"`{text}`: {document['title']}", *(document["text"][at] for at in lines), *missing]
        else:
            without.append(document["title"])
    return [*shown, *([f"`{text}`: {', '.join(without)} {'has' if len(without) == 1 else 'have'} no such place"] if without else ())]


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
    spec = rk.load_json_object(args.run / "spec-contract.json", "spec contract")
    wanted = [d for d in spec.get("documents") or [] if (args.document or "").lower() in f"{d['title']} {d['src']}".lower()]
    if args.document and not wanted:
        raise rk.ReviewKitError(f"no document is called `{args.document}`")
    documents = Documents(wanted, spec.get("sources") or [])
    answers = [find_place(documents, name, args.around) or find_name(documents, name, args.most, args.document or "") for name in args.names]
    print("\n\n".join(rk.TAG_CHARS_RE.sub("", "\n".join(lines)) for lines in answers))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
