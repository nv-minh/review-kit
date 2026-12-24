#!/usr/bin/env python3
"""Reads how a text points at the documents of a review: `confluence:900#L24`, `Refund (900), line 24`, `Screens.xlsx:Order list!A2`.

The kit writes one form of an address, and an AI writes many. Whoever asks what a text names asks this module, so that `rk find`, the comparison
with the results of `rk-biz` and the board cannot take the same words for different documents. What can mean two documents names none: then a point
stays open and a person looks at it.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from typing import Any, Dict, Iterator, List, NamedTuple, Sequence, Set, Tuple

from core import rk_common as rk
from core.doc_links import read_link
from core.document_text import split_place

# After the title of a document: where in it. The page "Refund" says nothing about a "Refund service".
DETAIL = r"\s*[(\[:!§#>|–—]|\s+(?:-|(?:mục|phần|trang|dòng|bảng|section|page|line|table)(?![^\W\d_])|[lr]\d)"
_BEHIND_A_TITLE_RE = re.compile(rf"\s*(?:$|[,;])|{DETAIL}")
_NUMBER_IN_A_TITLE_RE = re.compile(r" \([a-z]?\d[\di:;]*\)$")  # of the page or the layer, as in `Refund (900)`
_LAYER_RE = re.compile(r"[a-z0-9]+(?:[:;][a-z0-9]+)*")
_ANOTHER_FILE_RE = re.compile(r"[a-z_]\w*\.[a-z]\w{0,4}(?!\w)")  # `svc/a.py, line 11` stands behind the name of a document, too


class _Lines(NamedTuple):
    """Regular expressions for lines, each with the first and the last one."""

    behind_a_name: "re.Pattern[str]"  # `#L3`, `:3`, and `?plain=1#L3` for the rest of an address
    behind_a_line: "re.Pattern[str]"  # `, 9`
    anywhere: "re.Pattern[str]"  # `(L3)`, `line 3`; in `svc/a.py#L3` it belongs to the word in front of it


def _patterns(words: str, letters: str, to: str) -> _Lines:
    """`words` always mean a line of this kind of document. `letters` do so only behind a sign or another line: `R2` can be the name of a rule."""
    line, dash = rf"(?:(?:{words}) ?|{letters})", rf"(?:[-‐–—~〜{to}]|\.\.)"
    end = rf"(?:(?: ?{dash} ?| to | đến ){line}(\d{{1,9}})|{dash}(\d{{1,9}}))?(?![a-z0-9_]|[.-][a-z0-9])"
    return _Lines(
        re.compile(rf"(?:[/?+&%][^\s,;]*)? ?[#!:](?: ?{line})?(\d{{1,9}}){end}"),
        re.compile(rf" ?(?:[,;/&+]|and |và ) ?#?{line}?(\d{{1,9}}){end}(?= ?(?:$|[,;/&+()\[\]]|and |và ))"),
        re.compile(rf"(?<![a-z0-9_.-])(?<![\w)][#!:])(?:{words}) ?(\d{{1,9}}){end}"),
    )


_OF_A_TEXT = _patterns("l|lines?|dòng", "[lr]", "")
_OF_A_TABLE = _patterns("[lr]|lines?|rows?|dòng|hàng", "[a-z]{1,3}", ":")  # with the cells `A2:D5`


class Place(NamedTuple):
    """Lines of a document, which is its index in the list of documents. `part` is a sheet of a workbook or a layer of a design. Without lines it is all of that."""

    document: int
    part: str = ""
    first: int = 0
    last: int = 0

    def holds(self, other: "Place") -> bool:
        is_inside = not self.part and not self.first or self.part == other.part and (not self.first or self.first <= other.first and other.last <= self.last)
        return self.document == other.document and is_inside


class Mention(NamedTuple):
    """A document that a text names, with the places behind its name. When there is none and `has_more`, the text says something else about it."""

    document: int
    places: Tuple[Place, ...]
    has_more: bool


class _Name(NamedTuple):
    start: int
    end: int
    owners: Set[Tuple[int, str]]  # the documents, each with a sheet when the name has one
    is_title: bool  # that can be a word of any sentence, such as `Refund`


class Documents:
    """The `documents` of a `review-kit.spec.v1` contract, or some of them, and all its `sources`."""

    def __init__(self, documents: Sequence[Dict[str, Any]], sources: Sequence[Dict[str, Any]]) -> None:
        self.documents = documents = [d for d in documents if d.get("src")]  # in a contract that somebody wrote, one can have no address
        self.sources = [next(iter(sources[d["source"] :]), {}) if "source" in d else {} for d in documents]
        self._keys = [[_key_of(d["src"], split_place(d["src"], line)[0]) for line in d.get("text") or []] for d in documents]  # the part and the number of each line
        self._parts = [dict.fromkeys(part for part, _ in keys if part) for keys in self._keys]
        self._owners: Dict[str, Set[Tuple[int, str]]] = defaultdict(set)
        titles: Dict[str, Set[Tuple[int, str]]] = defaultdict(set)
        for n, (document, source) in enumerate(zip(documents, self.sources)):
            names = [plain(name) for name in _names_of(document, source) if name and not str(name).isdigit()]
            title = plain(document.get("title"))
            for name in {title, _NUMBER_IN_A_TITLE_RE.sub("", title)}:
                (self._owners if any(rk.mentions_key(name, own) for own in names) else titles)[name].add((n, ""))
            for name in names:
                self._owners[name].add((n, ""))
            if document["src"].startswith("xlsx:"):
                for sheet in self._parts[n]:
                    for name in (*names, "xlsx"):  # an AI leaves the name of the workbook out, too
                        self._owners[f"{name}:{sheet}"].add((n, sheet))
        self._titles = {name: owners for name, owners in titles.items() if name not in self._owners and re.search(r"[^\W\d_]{2}", name)}
        self._names = sorted([*self._owners, *self._titles], key=len, reverse=True)

    def mentions(self, text: Any, *, by_title: bool = False) -> List[Mention]:
        """The documents that a text names. A title that can be a word of any sentence counts only `by_title`, and only where a reference begins."""
        said = plain(text)
        names = [name for name in self._names_in(said) if self._is_clear(name) and (not name.is_title or by_title and _is_a_reference(said, name))]
        found: List[Mention] = []
        for n, name in enumerate(names):
            following = names[n + 1] if n + 1 < len(names) else None
            behind = said[name.end : following.start if following else len(said)]
            if following and following.owners == name.owners and not re.search(r"[\w,;]", behind):
                continue  # two names of one document: `confluence:900 — Refund (900)#L3`
            read = [Mention(at, tuple(self._places_in(at, part, behind)), bool(re.search(r"\w", behind))) for at, part in sorted(name.owners)]
            found += read if len(read) == 1 else [mention for mention in read if mention.places]  # designs in one file of Figma: the layer tells which
        return found

    def with_address(self, text: Any) -> List[int]:
        """The documents whose address begins a text, whatever stands behind it. Several designs in one file of Figma have the same one."""
        first = next(self._names_in(plain(text)), None)
        return sorted(n for n, _ in first.owners if plain(text).startswith(plain(self.documents[n]["src"][:-1]))) if first else []

    def only_names(self, text: Any) -> Set[int]:
        """The documents that a text names when it says nothing else. `Refund (900), section Mails` is a part of one, and no name of it."""
        said, end = plain(text), 0
        groups: List[Set[Tuple[int, str]]] = [set()]  # between two commas stands one document
        for name in self._names_in(said):
            between, end = said[end : name.start], name.end
            if re.search(r"\w", between):
                return set()
            groups += [set()] if re.search(r"[,;]", between) else []
            groups[-1] |= name.owners
        return set() if re.search(r"\w", said[end:]) else {n for group in groups if len(group) == 1 for n, part in group if not part}

    def lines_at(self, place: Place) -> List[int]:
        """Where a place is in the `text` of its document. For an empty line it is the next one, and for a whole document or sheet the first one."""
        keys = self._keys[place.document]
        here = [(n, number) for n, (part, number) in enumerate(keys) if part == place.part or not place.part and not place.first]
        if not place.first:
            return [n for n, number in here if not number and place.part] or [n for n, _ in here[:1]]
        behind = [(n, number) for n, number in here if number >= place.first]
        return [n for n, number in behind if number <= max(place.last, behind[0][1])]

    def _names_in(self, said: str) -> Iterator[_Name]:
        """All names in a text. The longest one counts: `New rules.xlsx` does not name `rules.xlsx`, and `PAY-7 Mails` is a page and not the ticket."""
        here = [("" if name[0] in "([" else r"(?<![a-z0-9_.-])") + re.escape(name) for name in self._names if name in said]
        for found in re.finditer(rf"(?:{'|'.join(here)})(?![a-z0-9_])", said) if here else ():
            is_title = found[0] in self._titles
            yield _Name(*found.span(), self._titles[found[0]] if is_title else self._owners[found[0]], is_title)

    def _is_clear(self, name: _Name) -> bool:
        return len(name.owners) == 1 or len({self.documents[n]["src"] for n, _ in name.owners}) == 1

    def _places_in(self, document: int, part: str, text: str) -> Iterator[Place]:
        """The places in what stands behind the name of a document, or of a sheet in it."""
        src, parts = self.documents[document]["src"], self._parts[document]
        if src.startswith("figma:"):
            for word in _LAYER_RE.findall(text.replace("-", ":")):
                yield from (Place(document, layer) for layer in ([word] if word in parts else word.split(";")) if layer in parts)
            return
        patterns = _OF_A_TABLE if src.startswith(("xlsx:", "csv:")) else _OF_A_TEXT
        sheets = "|".join(map(re.escape, sorted(parts, key=len, reverse=True)))
        pieces = re.split(rf"(?<![a-z0-9_])({sheets})(?![a-z0-9_])", re.sub(rf"(?<=[-‐–—~〜]) ?(?:{sheets})!", "", text)) if sheets else [text]
        part = part or (next(iter(parts)) if len(parts) == 1 else "")
        for n, (sheet, behind) in enumerate(zip([part, *pieces[1::2]], pieces[::2])):
            behind, *of_another_file = _ANOTHER_FILE_RE.split(behind, maxsplit=1)
            lines = list(_lines_in(behind, patterns)) if sheet or not parts else []
            yield from (Place(document, sheet, *sorted(line)) for line in lines)
            is_next_to_the_name = n == 0 or n == 1 and not re.search(r"\w", pieces[0].replace("sheet", ""))
            if sheet and not lines and is_next_to_the_name and len(parts) > 1:
                yield Place(document, sheet)
            if of_another_file:
                return


def plain(text: Any) -> str:
    """Capital letters, quotation marks, the wide signs of Japanese and zeros in front of a number make no difference. A new line is a `;`."""
    lines = unicodedata.normalize("NFKC", str(text or "")).translate(dict.fromkeys(map(ord, "`\"'“”‘’*"))).splitlines()
    return re.sub(r"(?<!\d)0+(?=\d)", "", " ".join("; ".join(lines).lower().split()))


def _key_of(src: str, place: str) -> Tuple[str, int]:
    """The part and the number of a place: `L12`, `Order list!R5`, and `12:480` for a layer."""
    row = None if src.startswith("figma:") else re.fullmatch(r"(?:(.+)!)?[lr](\d{1,9})", plain(place))
    return (row[1] or "", int(row[2])) if row else (plain(place), 0)


def _names_of(document: Dict[str, Any], source: Dict[str, Any]) -> List[Any]:
    """What means a document wherever it stands."""
    address = str(document["src"])[:-1]
    kind, _, name = address.partition(":")
    names = [address, source.get("ref"), source.get("url"), *re.findall(r"#\d+$", name)]
    if name.isdigit():
        return [*names, f"pages/{name}", f"pageId={name}", f"({name})"]
    if kind != "figma":
        return [*names, name]
    node = read_link(str(source.get("url") or "")).name.partition("/")[2]  # `Shop` is the name of the file, and not of the design in it
    return [*names, *([f"{address}:{node}", f"figma {node}", f"node {node}", f"({node})"] if node else ())]


def _is_a_reference(said: str, name: _Name) -> bool:
    """Whether a title stands where a reference begins, with nothing or a place behind it."""
    return said[: name.start].rstrip()[-1:] in ("", ",", ";") and _BEHIND_A_TITLE_RE.match(said, name.end) is not None


def _lines_in(text: str, patterns: _Lines) -> Iterator[List[int]]:
    """The first and the last line of each place in what stands behind a name."""
    end = -1
    while True:
        found = (patterns.behind_a_name.match(text) if end < 0 else patterns.behind_a_line.match(text, end)) or patterns.anywhere.search(text, max(end, 0))
        if not found:
            return
        end = found.end()
        yield [int(found[1]), int(found[2] or found[3] or found[1])]
