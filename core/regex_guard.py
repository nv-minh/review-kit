#!/usr/bin/env python3
"""Guards against regular expressions that never finish (Python 3.9+ stdlib only).

Probes run regexes over attacker-controlled diff lines.
Even a well written pattern can degrade to quadratic time on a minified bundle or a crafted line.
The guard bounds the work per line: every heuristic regex sees at most `MAX_LINE_LEN` characters of a line.
Linear provider-token patterns (fixed literal prefix, no nested quantifiers) may use `MAX_SECRET_SCAN_LEN` instead.

Usage in a stack pack:

    from core import regex_guard
    hunks = regex_guard.clip_hunks(ctx.get_file_hunks(fentry))   # once per file
    hit = regex_guard.search(MY_RE, text)                          # for ad-hoc strings

Patterns added to the packs must still avoid nested quantifiers.
The guard is a safety net, not a licence to write catastrophic regexes.

`check_regex_safety` examines the expressions of a profile before they run.
"""

from __future__ import annotations

import functools
import importlib
import operator
import re
import sys
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

MAX_LINE_LEN = 4000
MAX_SECRET_SCAN_LEN = 262_144
MAX_PATTERN_LEN = 500
MAX_LOOP_STEPS = 5_000  # parts of an expression that are examined, repeated parts more than once
MAX_LOOP_PAIRS = 300_000  # comparisons per loop

_sre: Any = importlib.import_module("re._parser" if sys.version_info >= (3, 11) else "sre_parse")


def clip_line(text: Any, limit: int = MAX_LINE_LEN) -> str:
    """Return `text` as `str`, truncated to `limit` characters."""
    s = text if isinstance(text, str) else str(text)
    return s if len(s) <= limit else s[:limit]


def is_overlong(text: Any, limit: int = MAX_LINE_LEN) -> bool:
    return len(text) > limit if isinstance(text, str) else len(str(text)) > limit


def search(rx: "re.Pattern[str]", text: Any, limit: int = MAX_LINE_LEN) -> Optional["re.Match[str]"]:
    """`rx.search` over a bounded prefix of `text`."""
    return rx.search(clip_line(text, limit))


def clip_hunks(hunks: Sequence[Dict[str, Any]], limit: int = MAX_LINE_LEN) -> List[Dict[str, Any]]:
    """Return shallow hunk copies whose added/removed line texts are clipped to `limit`.

    Each returned hunk carries `clipped_lines` (count of lines that were shortened).
    Hunks without overlong lines are returned unchanged (same object).
    """
    out: List[Dict[str, Any]] = []
    for h in hunks:
        clipped = 0
        new_h: Optional[Dict[str, Any]] = None
        for key in ("added", "removed"):
            rows = h.get(key) or []
            if not any(is_overlong(str(r.get("text", "")), limit) for r in rows):
                continue
            if new_h is None:
                new_h = dict(h)
            fixed: List[Dict[str, Any]] = []
            for r in rows:
                txt = str(r.get("text", ""))
                if len(txt) > limit:
                    clipped += 1
                    r = dict(r)
                    r["text"] = txt[:limit]
                fixed.append(r)
            new_h[key] = fixed
        if new_h is None:
            out.append(h)
        else:
            new_h["clipped_lines"] = clipped
            raw = new_h.get("raw_lines")
            if isinstance(raw, list):
                new_h["raw_lines"] = [ln if len(ln) <= limit + 1 else ln[: limit + 1] for ln in raw]
            out.append(new_h)
    return out


def check_regex_safety(pattern: str) -> Optional[str]:
    """Why an expression could keep `re` busy for years, or None.

    A loop that can match one text in several ways, such as `(a+)+`, `(\\w|\\w\\w)+` or `(\\d{1,3})+`, is tried in
    each of these ways when the text after it does not match. Their number doubles with every few characters.
    """
    text = str(pattern or "")
    if len(text) > MAX_PATTERN_LEN:
        return f"regex length {len(text)} exceeds safe cap ({MAX_PATTERN_LEN} chars)"
    if re.search(r"(?:\.\*){2,}|(?:\.\+){2,}", text):
        return "adjacent wildcard quantifiers (.*.* or .+.+)"
    try:
        tree = _sre.parse(text)
    except re.error:
        return None  # whoever compiles it reports the error
    try:
        todo = list(_outer_loops(tree, tree.state.flags))
        while todo:
            loop = _Loop(text)
            body, flags = todo.pop()
            states = loop.sequence(body, flags)
            loop.link(states[2], states[1])
            if loop.is_ambiguous():
                return "a loop can match the same text in several ways (catastrophic backtracking risk)"
            todo += [inner for part, part_flags in loop.lookarounds for inner in _outer_loops(part, part_flags)]
    except (_TooComplex, RecursionError):
        return "nested loops that are too complex to check for catastrophic backtracking"
    return None


class _TooComplex(Exception):
    pass


def _outer_loops(items: Any, flags: int) -> Iterator[Tuple[Any, int]]:
    """The body and the flags of every unbounded loop that is not inside another one."""
    for op, value in items:
        parts = _parts(op.name, value, flags)
        if op.name.endswith("_REPEAT") and value[1] == _sre.MAXREPEAT:
            yield parts[0]
        else:
            for part, part_flags in parts:
                yield from _outer_loops(part, part_flags)


def _parts(op: str, value: Any, flags: int) -> List[Tuple[Any, int]]:
    """The expressions inside one element of a parsed expression, with their flags."""
    if op.endswith("_REPEAT"):  # (least, most, body)
        return [(value[2], flags)]
    if op == "SUBPATTERN":  # (group, flags to add, flags to remove, body)
        return [(value[3], (flags | value[1]) & ~value[2])]
    if op == "BRANCH":  # (None, alternatives)
        return [(part, flags) for part in value[1]]
    if op == "GROUPREF_EXISTS":  # (group, yes, no)
        return [(part or [], flags) for part in value[1:]]
    if op in ("ASSERT", "ASSERT_NOT"):  # (direction, body)
        return [(value[1], flags)]
    return [(value, flags)] if op == "ATOMIC_GROUP" else []


_States = Dict[int, int]  # state -> number of ways to reach it; 2 stands for more


def _add(target: _States, states: _States, times: int = 1) -> _States:
    for state, ways in states.items() if times else ():
        target[state] = min(2, target.get(state, 0) + ways * times)
    return target


class _Loop:
    """The body of a loop as an automaton with one state for each character that the expression consumes.

    A part of the body is described by the number of ways in which it matches nothing, its first and its last states.
    """

    def __init__(self, pattern: str) -> None:
        self.chars = [chr(i) for i in range(128)] + sorted({*"\x85\xa0\u2028\u0663\xe9\u4e2d", *(c for c in pattern if ord(c) > 127)})
        self.accepted: List[int] = []  # by state: bit mask over `chars`
        self.follow: List[_States] = []
        self.lookarounds: List[Tuple[Any, int]] = []
        self.steps = 0

    def link(self, last: _States, first: _States) -> None:
        for state, ways in last.items():
            _add(self.follow[state], first, ways)

    def state(self, mask: int) -> Tuple[int, _States, _States]:
        self.accepted.append(mask)
        self.follow.append({})
        new = len(self.accepted) - 1
        return 0, {new: 1}, {new: 1}

    def sequence(self, items: Any, flags: int) -> Tuple[int, _States, _States]:
        parts = (self.element(op.name, value, flags) for op, value in items)
        return self._joined(parts)

    def _joined(self, parts: Any) -> Tuple[int, _States, _States]:
        empty = 1
        first: _States = {}
        last: _States = {}
        for part_empty, part_first, part_last in parts:
            self.link(last, part_first)
            _add(first, part_first, empty)
            last = _add(dict(part_last), last, part_empty)
            empty = min(2, empty * part_empty)
        return empty, first, last

    def element(self, op: str, value: Any, flags: int) -> Tuple[int, _States, _States]:
        self.steps += 1
        if self.steps > MAX_LOOP_STEPS:
            raise _TooComplex
        parts = _parts(op, value, flags)
        if op in ("ATOMIC_GROUP", "POSSESSIVE_REPEAT"):  # never entered again, so it is like one character
            before = len(self.accepted)
            can_be_empty = self.sequence(*parts[0])[0] > 0 or (op == "POSSESSIVE_REPEAT" and value[0] == 0)
            _, first, last = self.state(functools.reduce(operator.or_, self.accepted[before:], 0))
            return int(can_be_empty), first, last
        if op in ("MAX_REPEAT", "MIN_REPEAT"):
            return self._repeat(value[0], value[1], *parts[0])
        if op in ("BRANCH", "GROUPREF_EXISTS"):
            empty, first, last = 0, {}, {}
            for part in parts:
                part_empty, part_first, part_last = self.sequence(*part)
                empty = min(2, empty + part_empty)
                _add(first, part_first)
                _add(last, part_last)
            return empty, first, last
        if op == "SUBPATTERN":
            return self.sequence(*parts[0])
        if op in ("ASSERT", "ASSERT_NOT", "AT"):
            self.lookarounds += parts
            return 1, {}, {}
        known = op in ("LITERAL", "NOT_LITERAL", "ANY", "IN")
        return self.state(sum(1 << i for i, ch in enumerate(self.chars) if not known or _accepts(op, value, ch, flags)))

    def _repeat(self, least: int, most: int, body: Any, flags: int) -> Tuple[int, _States, _States]:
        """`x{2,3}` as `xx(x)?`, and `x{2,}` as `xx+`. Higher counts than four are not needed to see an ambiguity."""
        endless = most == _sre.MAXREPEAT
        copies = min(4, max(1, least) if endless else most)
        needed = copies if least == most else min(least, copies if endless else copies - 1)
        whole: Tuple[int, _States, _States] = (1, {}, {})
        for i in reversed(range(copies)):
            empty, first, last = self.sequence(body, flags)
            if endless and i == copies - 1:
                self.link(last, first)
                empty = min(1, empty)
            if i < copies - 1:
                empty, first, last = self._joined([(empty, first, last), whole])
            if i >= needed:
                empty = 1 if endless else min(2, empty + 1)
            whole = empty, first, last
        return whole

    def is_ambiguous(self) -> bool:
        """Whether two different walks that start in one state and read the same text can meet again."""
        if any(ways > 1 for states in self.follow for ways in states.values()):
            return True
        todo = [(state, state) for state in range(len(self.follow))]
        seen = set(todo)
        compared = 0
        while todo:
            a, b = todo.pop()
            compared += len(self.follow[a]) * len(self.follow[b])
            if compared > MAX_LOOP_PAIRS:
                raise _TooComplex
            for c in self.follow[a]:
                for d in self.follow[b]:
                    if self.accepted[c] & self.accepted[d]:
                        if c == d and a != b:
                            return True
                        pair = (min(c, d), max(c, d))
                        if pair not in seen:
                            seen.add(pair)
                            todo.append(pair)
        return False


def _accepts(op: str, value: Any, ch: str, flags: int) -> bool:
    if op == "ANY":
        return ch != "\n" or bool(flags & re.DOTALL)
    if op == "NOT_LITERAL":
        return not _accepts("LITERAL", value, ch, flags)
    if op == "IN":
        items = [(item.name, item_value) for item, item_value in value]
        return any(_accepts(name, v, ch, flags) for name, v in items if name != "NEGATE") != (items[0][0] == "NEGATE")
    if op == "CATEGORY":
        kind = value.name
        found = ch.isdigit() if "DIGIT" in kind else ch.isspace() if "SPACE" in kind else ch.isalnum() or ch == "_"
        return found != ("NOT" in kind)
    low, high = value if op == "RANGE" else (value, value)
    return any(low <= ord(c) <= high for c in ({ch, *ch.lower(), *ch.upper()} if flags & re.IGNORECASE else {ch}))
