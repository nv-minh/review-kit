"""What people see in a cell of a workbook that has a number.

A workbook keeps `46366`, `0.05` or `1`, and the format of the cell says that this is a day, `5%` or `yes`. The text of
a document has what people see. When nobody here can say what that is, it has the number, and never another value.
"""

from __future__ import annotations

import datetime as dt
import functools
import math
import operator
import re
from decimal import Decimal
from typing import Dict, Optional, Sequence, Set, Tuple

# The formats that every Excel knows by their number, as far as they change what a number means.
KNOWN_FORMATS = {
    "9": "0%", "10": "0.00%", "22": "d h", "46": "[h]:mm:ss", "47": "mm:ss.0", **dict.fromkeys(("18", "19", "20", "21", "32", "33", "45"), "h:mm:ss"),
    **dict.fromkeys(("14", "15", "16", "17", "27", "28", "29", "30", "31", "34", "35", "36", *map(str, range(50, 59))), "d"),
}
MOST_CHARS = 1000  # of a format; Excel allows 255
_NEXT_PART_RE = re.compile(r';(?=(?:[^"]*"[^"]*")*[^"]*$)')  # a semicolon that is no word
_CONDITION_RE = re.compile(r"\[(<=|>=|<>|<|>|=) *(-?[\d.]+)\]")
_COMPARE = {"<": operator.lt, ">": operator.gt, "<=": operator.le, ">=": operator.ge, "=": operator.eq, "<>": operator.ne}
# Words, a sign, a currency, space, a place of digits, a part of a day (in brackets: all hours, also those of other days), a colour or a condition, and any other sign.
_TOKEN_RE = re.compile(
    r'"(?P<words>[^"]*)"|\\(?P<sign>.)|\[\$(?P<money>[^\]-]*)[^\]]*\]|[_*].|am/pm|a/p|(?P<place>General|[0#?][0#?,.]*(?:E[+-]0+)?)'
    r"|(?:\[(?P<all>h+|m+|s+)\]|(?P<unit>(?P<letter>[a-z])(?P=letter)*))(?P<dot>\.0+)?|\[[^\]]*\]|(?P<other>.)",
    re.IGNORECASE | re.DOTALL,
)
_Token = Dict[str, str]


def shown_number(value: str, code: str, first_day: dt.datetime) -> str:
    """A number of a workbook as people see it in a format, such as `yyyy/mm/dd`. A day is always `2026-12-10`, and no digit gets lost."""
    try:
        is_whole = value.lstrip("-").isdecimal()
        if not math.isfinite(float(value)):
            return value
        number = Decimal(value if is_whole else f"{float(value):.15g}")  # 1.1 can be 1.1000000000000001 in the file
    except ValueError:
        return value
    if not code or len(code) > MOST_CHARS:
        return _bare(number)
    try:
        part, says_minus = _part_for(number, code)
        tokens = _tokens(part)
        units = {token["letter"].lower() for token in tokens} - {""}
        if any(token["all"] for token in tokens):
            return _length_of_time(number, tokens)
        if not units:
            return _with_words(number, tokens, says_minus)
        return _bare(number) if any(token["place"] for token in tokens) else _moment(number, units, _digits_of_a_second(tokens), first_day)
    except (ValueError, ArithmeticError):
        return _bare(number)


def _bare(number: Decimal) -> str:
    text = f"{number:f}" if abs(number) < 10**21 else f"{number:.15g}"
    return text.rstrip("0").rstrip(".") if "." in text and "e" not in text else text


@functools.lru_cache(maxsize=1000)
def _tokens(part: str) -> Tuple[_Token, ...]:
    return tuple(match.groupdict(default="") for match in _TOKEN_RE.finditer(part))


@functools.lru_cache(maxsize=1000)
def _parts(code: str) -> Tuple[Tuple[str, Optional[Tuple[str, Decimal]]], ...]:
    """The parts of a format, each with its condition, such as `>` and 100."""
    parts = _NEXT_PART_RE.split(code)
    if "@" in parts[-1]:  # for texts
        parts.pop()
    conditions = [_CONDITION_RE.search(part) for part in parts]
    return tuple((part, (found[1], Decimal(found[2])) if found else None) for part, found in zip(parts, conditions))


def _part_for(number: Decimal, code: str) -> Tuple[str, bool]:
    """The part of a format that is for this number, and whether it is only for those below zero, so that its words replace the minus."""
    parts = _parts(code)
    if not any(condition for _, condition in parts):
        at = 1 if number < 0 and len(parts) > 1 else 2 if number == 0 and len(parts) > 2 else 0
        return (parts[at][0] if parts else ""), at == 1
    for part, condition in parts:
        if condition and _COMPARE[condition[0]](number, condition[1]):
            return part, condition in (("<", 0), ("<=", 0))
    if parts[-1][1] or not all(condition for _, condition in parts[:-1]):
        raise ValueError("nobody here knows which part Excel takes")
    return parts[-1][0], False


def _digits_of_a_second(tokens: Sequence[_Token]) -> int:
    return max(0, max(len(token["dot"]) for token in tokens) - 1)


def _moment(number: Decimal, units: Set[str], digits: int, first_day: dt.datetime) -> str:
    """A day, a time of a day, or both. `units` are the letters of the format, such as `y` and `m`."""
    has_time = bool(units & {"h", "s"})
    has_day = bool(units - {"h", "m", "s"}) or not has_time
    if units - set("ymdhsgebar") or number < 0 or (number < 1 and not has_time):
        raise ValueError("no moment")
    is_before_march = first_day.year == 1899 and 1 <= number < 60  # Excel has a 29 February 1900, and the calendar has not
    moment = first_day + dt.timedelta(days=int(is_before_march), seconds=float(round(number * 86400, digits)))
    day, time = moment.date().isoformat(), moment.time().isoformat("milliseconds" if digits else "seconds" if moment.second else "minutes")
    if not has_day or number < 1:
        return time
    return f"{day} {time}" if has_time and time != "00:00" else day


def _length_of_time(number: Decimal, tokens: Sequence[_Token]) -> str:
    """Hours, minutes or seconds that go on after a day, such as `36:00`."""
    digits, sizes, shown = _digits_of_a_second(tokens), {"h": (3600, 24), "m": (60, 60), "s": (1, 60)}, ""
    seconds = round(abs(number) * 86400, digits)
    for token in tokens:
        unit = (token["all"] or token["unit"]).lower()
        if not unit:
            shown += _words(token)
        elif unit[0] not in sizes:
            raise ValueError("a day in a length of time")
        else:
            size, most = sizes[unit[0]]
            count = int(seconds // size)
            shown += str(count if token["all"] else count % most).zfill(len(unit)) + (f"{seconds % 1:.{digits}f}"[1:] if token["dot"] else "")
    return ("-" if number < 0 else "") + shown


def _words(token: _Token) -> str:
    return token["words"] or token["sign"] or token["money"] or token["other"]


def _with_words(number: Decimal, tokens: Sequence[_Token], says_minus: bool) -> str:
    """A number between the words of its format, such as `¥` and `days`, or the words that stand in its place, such as `none` for zero."""
    at = [n for n, token in enumerate(tokens) if token["place"]]
    if not at:
        words = "".join(map(_words, tokens))
        return words if words.strip(" -") else _bare(number)
    places = [tokens[n]["place"] for n in at]
    before, behind = ("".join(map(_words, part)) for part in (tokens[: at[0]], tokens[at[-1] + 1 :]))
    amount = abs(number) * 100 ** sum(token["other"] == "%" for token in tokens) / 1000 ** (len(places[-1]) - len(places[-1].rstrip(",")))
    is_whole = amount == int(amount)
    if len(places) > 1 and (not is_whole or "?" in "".join(places)):
        return _bare(number)  # a fraction, such as `1/2`
    shown = _bare(amount)
    if is_whole and (len(places) > 1 or set(places[0]) == {"0"}):
        shown = _in_places(shown, tokens[at[0] : at[-1] + 1])
    minus = "-" if number < 0 and not (says_minus and (before + behind).strip()) else ""
    return f"{minus}{before}{shown}{behind}"


def _in_places(digits: str, tokens: Sequence[_Token]) -> str:
    """The digits of a number in the places of its format, from the right: 123456 is `012-3456` in `000-0000`."""
    shown = ""
    for n, token in reversed(list(enumerate(tokens))):
        place = token["place"]
        if place:
            taken = digits[-len(place) :] if n else digits  # the first place has room for all that is left
            digits = digits[: len(digits) - len(taken)]
        shown = (taken.zfill(place.count("0")) if place else _words(token)) + shown
    return shown
