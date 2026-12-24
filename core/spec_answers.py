#!/usr/bin/env python3
"""What the results of `rk-biz` say about the documents of a review (`review-kit.spec.v1` and `review-kit.lens.v1` in).

A document often describes more than one change, so `rk-biz` may say that a part of it is about something else. This module knows what cannot be
set aside, and what the lens says nothing about. A person has to see both: a gap in the comparison looks the same as a clean result.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set

from core import rk_common as rk
from core.doc_links import read_link
from core.document_text import split_place


class SpecAnswers:
    """`outputs` are the results of `rk-biz`. Documents are named by their place in the `sources` of the spec, and `aside` has why some are not about this change."""

    def __init__(self, spec_data: Optional[Dict[str, Any]], outputs: Sequence[Dict[str, Any]], is_en: bool = False) -> None:
        spec = spec_data or {}
        self._is_en = is_en
        self._outputs = outputs
        self._documents = [d for d in spec.get("documents") or [] if d.get("src") and "source" in d]
        self._sources = spec.get("sources") or []
        self._fields = spec.get("field_mappings") or []
        self._said = _plain("\n".join(rk.texts_in(outputs)))
        with_address = Counter(map(_address, self._documents))
        self._places = {d["source"]: _places_in(d) for d in self._documents if with_address[_address(d)] > 1}  # two designs in one file of Figma
        self._names = self._names_of_each()
        stated = [row for table in rk.SPEC_LISTS for row in spec.get(table) or [] if row.get("id")]
        self._ids = {d["source"]: [_plain(row["id"]) for row in stated if self._is_in(row.get("source_ref"), d)] for d in self._documents}
        self._owners: Dict[str, Set[int]] = defaultdict(set)  # of each title, with and without the number of the page or the layer: two can share one
        for d in self._documents:
            title = _title(self._source_of(d).get("title"))
            for name in {title, re.sub(r" \(i?\d[\di:;]*\)$", "", title)} - {""}:
                self._owners[name].add(d["source"])
        self._tickets = {d["source"]: d for d in self._documents if self._source_of(d).get("type") in rk.TICKETS and not d.get("from")}
        self.set_aside = [row for output in outputs for row in output.get("not_about_this_change") or []]
        self.aside: Dict[int, str] = {}
        for row in self.set_aside:
            for name in rk.as_str_list(row.get("documents")):
                for n in _named_in(_plain(name), self._names) | self._owner_of(_title(name)):
                    self.aside.setdefault(n, self.reason(row))

    def reason(self, row: Dict[str, Any]) -> str:
        """Why the lens sets something aside."""
        return str(row.get("why") or "").strip() or ("rk-biz gives no reason" if self._is_en else "rk-biz không nêu lý do")

    def is_asked_by_the_ticket(self, *places: Any) -> bool:
        """Whether one of these places is in a ticket of the change. What it asks for is about the change, whatever a lens says."""
        return any(self._is_in(place, ticket) for place in places for ticket in self._tickets.values())

    def tickets_aside(self) -> List[str]:
        """The titles of the tickets of the change that the lens calls not about it."""
        return [str(self._source_of(ticket).get("title")) for n, ticket in self._tickets.items() if n in self.aside]

    def not_named(self) -> Set[int]:
        """The documents to compare that no result names: not by address, not by the id of what they state, and not by title where a place stands.

        The lens got their text. When it does not even say that one is about something else, nobody knows whether it compared the change with it.
        """
        named = set(self.aside) | _named_in(self._said, self._names) | _named_in(self._said, self._ids)
        # `Refund` can be the title of a page and a word of any sentence, so a title counts only where a place begins, and something else than a word is behind it.
        titles = "|".join(map(re.escape, sorted(self._owners, key=len, reverse=True)))
        for place in _source_refs(self._outputs):
            for found in re.finditer(rf"(?:^|[,;]) ?({titles})(?= ?(?:$|[^\w ]|[lr]?\d))", _title(place)) if titles else ():
                named |= self._owner_of(found[1])
        return {d["source"] for d in self._documents if rk.is_of_the_change(d)} - named

    def fields_left_out(self) -> List[Dict[str, Any]]:
        """The fields in the documents to compare that no result names, the closest to the change first."""
        checked = {_letters(row.get(key)) for output in self._outputs for row in output.get("field_mapping_checks") or [] for key in ("field", "screen_item", "db_target")}
        elsewhere = [d for d in self._documents if not rk.is_of_the_change(d) or d["source"] in self.aside and d["source"] not in self._tickets]

        def is_left_out(field: Dict[str, Any]) -> bool:
            names = {_letters(name) for name in (field.get("screen_item"), field.get("db_column"), db_target(field))} - {""}
            keys = [_plain(field[key]) for key in ("source_ref", "id") if field.get(key)]
            return not names & checked and not any(rk.mentions_key(self._said, key) for key in keys) and not any(self._is_in(field.get("source_ref"), d) for d in elsewhere)

        return sorted(filter(is_left_out, self._fields), key=lambda field: field.get("rank") or math.inf)

    def _source_of(self, document: Dict[str, Any]) -> Dict[str, Any]:
        return next(iter(self._sources[document["source"]:]), {})

    def _is_in(self, place: Any, document: Dict[str, Any]) -> bool:
        """Whether the `source_ref` of a row is a place in this document."""
        places = self._places.get(document["source"])
        return rk.mentions_key(str(place or ""), _address(document)) and (places is None or _plain(place) in places)

    def _names_of_each(self) -> Dict[int, List[str]]:
        """What means each document wherever it stands. A name that several of them have means none, and then their places tell them apart."""
        names = {d["source"]: self._names_of(d) for d in self._documents}
        count = Counter(name for own in names.values() for name in set(own))
        used = {n for n, places in self._places.items() if any(name in self._said for name in names[n])}  # a design can have thousands of layers
        return {n: [*(name for name in own if count[name] == 1), *(self._places[n] if n in used else ())] for n, own in names.items()}

    def _names_of(self, document: Dict[str, Any]) -> List[str]:
        source, (kind, _, name) = self._source_of(document), _address(document).partition(":")
        names = [_address(document), source.get("ref"), source.get("url"), *re.findall(r"#\d+$", name)]
        if name.isdigit():
            names += [f"pages/{name}", f"pageId={name}", f"({name})"]
        elif kind == "figma":  # `Shop` is the name of the file, and not of the design in it
            names.append(read_link(str(source.get("url") or "")).name.partition("/")[2])
        else:
            names.append(name)
        return [_plain(key) for key in names if key]

    def _owner_of(self, title: str) -> Set[int]:
        owners = self._owners.get(title, set())
        return owners if len(owners) == 1 else set()


def db_target(field: Dict[str, Any]) -> str:
    return str(field.get("db_path") or f"{field.get('db_table', '')}.{field.get('db_column', '')}".strip("."))


def _address(document: Dict[str, Any]) -> str:
    """`confluence:900`, `gh:acme/shop#70` or `xlsx:Rules.xlsx`, without the sign in front of a place."""
    return str(document["src"])[:-1]


def _places_in(document: Dict[str, Any]) -> Set[str]:
    return {_plain(document["src"] + split_place(document["src"], line)[0]) for line in document.get("text") or []}


def _named_in(text: str, names: Dict[int, List[str]]) -> Set[int]:
    """Those of these documents that a text names. The longest name counts: `New rules.xlsx` does not name `rules.xlsx`."""
    owners: Dict[str, Set[int]] = defaultdict(set)
    for n, own in names.items():
        for name in own:
            if name in text:
                owners[name].add(n)
    pattern = "|".join(map(rk.key_pattern, sorted(owners, key=len, reverse=True)))
    return {n for found in re.finditer(pattern, text) for n in owners[found[0]]} if owners else set()


def _plain(text: Any) -> str:
    """Capital letters, zeros in front of a number, and the ways to write a row (`confluence:900!R7`, `confluence:900#L7`) make no difference."""
    return re.sub(r"[!#][lr](?=\d)", "#r", rk.plain_req_id(text))


def _title(text: Any) -> str:
    return " ".join(_plain(str(text or "").replace("`", "")).split())


def _letters(text: Any) -> str:
    """`order_id`, `orderId` and `Order ID` are one name."""
    return re.sub(r"[\W_]+", "", str(text or "")).lower()


def _source_refs(value: Any) -> Iterator[str]:
    """Each `source_ref` in nested rows."""
    if isinstance(value, dict):
        yield str(value.get("source_ref") or "")
    if isinstance(value, (dict, list, tuple)):
        for part in value.values() if isinstance(value, dict) else value:
            yield from _source_refs(part)
