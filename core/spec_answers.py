#!/usr/bin/env python3
"""What the results of `rk-biz` say about the documents of a review (`review-kit.spec.v1` and `review-kit.lens.v1` in).

A document often describes more than one change, so `rk-biz` may say that a part of it is about something else. This module knows what cannot be
set aside, and what the lens says nothing about. A person has to see both: a gap in the comparison looks the same as a clean result. So what
nobody can tell for sure stays open.

Python 3.9+ standard library only.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections import defaultdict
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Set

from core import rk_common as rk
from core.document_places import Documents, plain

_LISTED_RE = re.compile(r" ?[,;/&+|、‐–—-]? ?(?:and|và)? ?")  # between two ids of a list
_TO = r"(?:[‐–—~〜]|\.\.+|to|đến)"
# `ac1-ac5` and `ac1 to 5`. The number in `ac1 – 100 rows` is no id.
_RANGE_RE = re.compile(rf"(?<![\w.-])([^\W\d_][\w.-]*?)(\d{{1,9}}) ?(?:(?:-|{_TO}) ?\1(\d{{1,9}})(?![\w-]|\.\d)|{_TO} ?(\d{{1,9}})(?= ?(?:$|[,;:/&+|、])))")


class SpecAnswers:
    """`outputs` are the results of `rk-biz`. Documents are named by their place in the `sources` of the spec, and `aside` has why some are not about this change."""

    def __init__(self, spec_data: Optional[Dict[str, Any]], outputs: Sequence[Dict[str, Any]], is_en: bool = False) -> None:
        spec = spec_data or {}
        self.lens_ran = bool(outputs)
        self._own = {name: [row for row in spec.get(name) or [] if not row.get("from")] for name in ("sources", "documents")}
        self._documents = Documents([d for d in spec.get("documents") or [] if "source" in d], spec.get("sources") or [])
        self._fields = spec.get("field_mappings") or []
        self._requirements = _Ids(spec.get("requirements") or [])
        self._field_rows = [row for output in outputs for row in output.get("field_mapping_checks") or []]
        self.aside: Dict[int, str] = {}
        self.requirements_aside: Dict[int, str] = {}  # each by its `id()`
        self.unknown_ids: List[str] = []  # what the lens sets aside as a requirement, and is none
        stated = _Ids(row for table in rk.SPEC_LISTS for row in spec.get(table) or [])
        self._named = [row for output in outputs for check in output.get("spec_coverage") or [] for row in stated.listed_in(check.get("req_id"))]
        for row in (row for output in outputs for row in output.get("not_about_this_change") or []):
            why = str(row.get("why") or "").strip() or ("rk-biz gives no reason" if is_en else "rk-biz không nêu lý do")
            for name in rk.as_str_list(row.get("documents")):
                for n in self._documents.only_names(name):
                    self.aside.setdefault(self._source_of(n), why)
            for name in rk.as_str_list(row.get("requirements")):
                found = stated.listed_in(name)
                self._named += found
                self.unknown_ids += [] if found else [name]
                for requirement in self.requirements_in(name):
                    self.requirements_aside.setdefault(id(requirement), why)
        places = dict.fromkeys([*_source_refs(outputs), *(name for output in outputs for row in output.get("not_about_this_change") or [] for name in rk.as_str_list(row.get("documents")))])
        texts = dict.fromkeys(rk.texts_in(outputs))
        self._named += stated.in_text("\n".join(texts))
        self._mentions = [mention for text in texts for mention in self._documents.mentions(text)]
        self._mentions += [mention for place in places for mention in self._documents.mentions(place, by_title=True)]

    def requirements_in(self, text: Any) -> List[Dict[str, Any]]:
        """The requirements that a `req_id` means."""
        return self._requirements.listed_in(text)

    def names_a_document(self, place: Any) -> bool:
        return bool(self._documents_in(place))

    def is_asked_by_the_ticket(self, *places: Any) -> bool:
        """Whether one of these places is in a ticket of the change. What it asks for is about the change, whatever a lens says."""
        return any(self._is_a_ticket(n) for place in places for n in self._documents_in(place))

    def is_about_the_change(self, place: Any) -> bool:
        """Whether a place is in no document that only stands around the change."""
        return all(rk.is_of_the_change(self._documents.documents[n]) for n in self._documents_in(place))

    def has_own_spec(self) -> bool:
        """Whether a document of the change itself says what it must do. Somebody linked or gave it for this change, so a lens cannot set all of them aside."""
        return rk.has_spec(self._own)

    def tickets_aside(self) -> List[str]:
        """The titles of the tickets of the change that the lens calls not about it."""
        return [str(source.get("title")) for n, source in enumerate(self._documents.sources) if self._is_a_ticket(n) and self._source_of(n) in self.aside]

    def not_named(self) -> Set[int]:
        """The documents to compare that no result names: not by a name of their own, and not by the id of what they state.

        The lens got their text. When it does not even say that one is about something else, nobody knows whether it compared the change with it.
        """
        named = {mention.document for mention in self._mentions}.union(*(self._documents_in(place.get("source_ref")) for row in self._named for place in (row, *row.get("also_in", ()))))
        return {self._source_of(n) for n, d in enumerate(self._documents.documents) if rk.is_of_the_change(d) and n not in named} - set(self.aside)

    def fields_left_out(self) -> List[str]:
        """The fields in the documents to compare that no result compares, the closest to the change first. A name that several of them have comes with the column.

        A result names a field by its id, its line or its column. A name alone does only when no other column has it.
        """
        columns = [_letters(db_target(field)) if "." in db_target(field) else f"#{n}" for n, field in enumerate(self._fields)]
        meant: Dict[str, Set[str]] = defaultdict(set)  # the columns that have a name
        for field, column in zip(self._fields, columns):
            for name in (field.get("screen_item"), field.get("db_column")):
                meant[_letters(name)].add(column)
        cells = [str(row.get(key) or "") for row in self._field_rows for key in ("field", "screen_item", "db_target")]
        names = {_letters(name) for cell in cells for name in (cell, *re.split(r"[,;/+&、\n]", cell))} - {""}
        compared = (names & set(columns)).union(*(meant[name] for name in names if len(meant[name]) == 1))
        # A row about the table of a page cites many lines of it, and compares its fields only when it is a row about fields.
        places = [place for mention in self._mentions for place in mention.places if place.first and place.first == place.last]
        places += [place for ref in _source_refs(self._field_rows) for mention in self._documents.mentions(ref, by_title=True) for place in mention.places if place.first]
        by_id = {id(row) for row in self._named}
        elsewhere = {n for n, d in enumerate(self._documents.documents) if not rk.is_of_the_change(d) or self._source_of(n) in self.aside and not self._is_a_ticket(n)}
        to_compare = []
        for field, column in zip(self._fields, columns):
            found = self._documents.mentions(field.get("source_ref"))
            if not elsewhere.intersection(mention.document for mention in found):
                to_compare.append((field, column))
            if id(field) in by_id or any(place.holds(line) for mention in found for line in mention.places for place in places):
                compared.add(column)
        left = sorted((field for field, column in to_compare if column not in compared), key=lambda field: field.get("rank") or math.inf)
        names_left = [(str(field.get("screen_item") or db_target(field)), db_target(field) or field.get("source_ref")) for field in left]
        return [f"{name} ({column})" if len(meant[_letters(name)]) > 1 else name for name, column in names_left]

    def _source_of(self, n: int) -> int:
        return int(self._documents.documents[n]["source"])

    def _is_a_ticket(self, n: int) -> bool:
        return rk.is_ticket(self._documents.sources[n]) and not self._documents.documents[n].get("from")

    def _documents_in(self, place: Any) -> Set[int]:
        return {mention.document for mention in self._documents.mentions(place, by_title=True)}


class _Ids:
    """What a spec states, by its id. `REQ-01` and `req 1` are one, unless the spec has both `REQ-1` and `REQ-01`: then only the exact one is meant."""

    def __init__(self, rows: Iterable[Dict[str, Any]]) -> None:
        self._rows: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for row in rows:
            if row.get("id"):
                self._rows[rk.plain_req_id(row["id"])].append(row)

    def in_text(self, text: str) -> List[Dict[str, Any]]:
        """All that a text names. An id without a number can be any word there."""
        return self._meant_by((found[0] for found in self._find(text) if re.search(r"[^\W\d_].*\d", found[0])), text)

    def listed_in(self, text: Any) -> List[Dict[str, Any]]:
        """What a field for ids means: the first id in it, and those of a list or a range that begins with it. `AC1 (see AC2)` says nothing about AC2."""
        text = re.sub(r"\([^()]*\)", " ", unicodedata.normalize("NFKC", str(text or "")))
        names: List[str] = []
        end = 0
        for found in self._find(text):
            if names and not _LISTED_RE.fullmatch(found.string, end, found.start()):
                break
            names.append(found[0])
            end = found.end()
        return self._meant_by(names, text)

    def _find(self, text: str) -> Iterator["re.Match[str]"]:
        """Where a text has an id, with all those between the two ends of a range. The longest one counts.

        `req1` is not in `req1.2`, `req1-b` and `new-req1`, but it is in `pay7-req1`.
        """
        said = _RANGE_RE.sub(self._all_between, rk.plain_req_id(plain(text)))
        names = "|".join(map(re.escape, sorted(filter(said.__contains__, self._rows), key=len, reverse=True)))
        return re.finditer(rf"(?<![a-z0-9_])(?<![^\W\d_]-)(?:{names})(?![a-z0-9_]|\.\d|-\w)", said) if names else iter(())

    def _all_between(self, ends: "re.Match[str]") -> str:
        numbers = {name: name[len(ends[1]) :] for name in self._rows if name.startswith(ends[1])}
        return ", ".join(name for name, number in numbers.items() if number.isdecimal() and int(ends[2]) <= int(number) <= int(ends[3] or ends[4])) or ends[0]

    def _meant_by(self, names: Iterable[str], text: str) -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for alike in (self._rows[name] for name in dict.fromkeys(names)):
            rows += alike if len(alike) == 1 else [row for row in alike if rk.mentions_key(text.lower(), str(row["id"]).lower())]
        return rows


def db_target(field: Dict[str, Any]) -> str:
    return str(field.get("db_path") or f"{field.get('db_table', '')}.{field.get('db_column', '')}".strip("."))


def _letters(text: Any) -> str:
    """`order_id`, `orderId` and `Order ID` are one name."""
    return re.sub(r"[\W_]+", "", str(text or "")).lower()


def _source_refs(value: Any) -> Iterator[str]:
    """Each `source_ref` in nested rows."""
    if isinstance(value, dict):
        yield from rk.as_str_list(value.get("source_ref"))
    if isinstance(value, (dict, list, tuple)):
        for part in value.values() if isinstance(value, dict) else value:
            yield from _source_refs(part)
