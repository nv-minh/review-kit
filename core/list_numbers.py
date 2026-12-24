"""The numbers that Word puts before the paragraphs of its lists, such as `2.1` or `AC-2`.

Nobody types them, so the text of the file does not have them. It has only the plan of each list. But other documents,
the title of the pull request and the file itself call a paragraph by its number.
"""

from __future__ import annotations

import re
import unicodedata
import xml.etree.ElementTree as ET
from typing import Dict, Iterable, NamedTuple, Optional, Set, Tuple

W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

_ROMAN = ((1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I"))
_DIGITS = "〇一二三四五六七八九"
_ABC = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
_KANA = "ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾄﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜｦﾝ"
_IROHA = "ｲﾛﾊﾆﾎﾍﾄﾁﾘﾇﾙｦﾜｶﾖﾀﾚｿﾂﾈﾅﾗﾑｳヰﾉｵｸﾔﾏｹﾌｺｴﾃｱｻｷﾕﾒﾐｼヱﾋﾓｾｽﾝ"
_SIGNS = {  # the signs of a form in their order
    "decimalEnclosedCircle": "".join(map(chr, (*range(0x2460, 0x2474), *range(0x3251, 0x3260), *range(0x32B1, 0x32C0)))), "decimalEnclosedParen": "".join(map(chr, range(0x2474, 0x2488))),
    "decimalEnclosedFullstop": "".join(map(chr, range(0x2488, 0x249C))), "aiueo": _KANA, "aiueoFullWidth": unicodedata.normalize("NFKC", _KANA), "iroha": _IROHA, "irohaFullWidth": unicodedata.normalize("NFKC", _IROHA),
    "ideographTraditional": "甲乙丙丁戊己庚辛壬癸", "ideographZodiac": "子丑寅卯辰巳午未申酉戌亥",
}
_COUNTED_IN_KANJI = {"japaneseCounting", "chineseCounting", "chineseCountingThousand", "taiwaneseCounting", "taiwaneseCountingThousand"}
_WRITTEN_IN_KANJI = {"ideographDigital", "japaneseDigitalTenThousand", "taiwaneseDigital"}


def number_as(number: int, form: str) -> str:
    """A number in the letters of a list. In digits when nobody here knows its form, or when that has no sign for it."""
    if form in ("upperLetter", "lowerLetter") and number > 0:  # after Z comes AA, and then BB
        letters = _ABC[(number - 1) % 26] * ((number - 1) // 26 + 1)
        return letters if form == "upperLetter" else letters.lower()
    if form in ("upperRoman", "lowerRoman") and number > 0:
        letters = ""
        for value, sign in _ROMAN:
            letters, number = letters + sign * (number // value), number % value
        return letters if form == "upperRoman" else letters.lower()
    if 0 < number <= len(_SIGNS.get(form, "")):
        return _SIGNS[form][number - 1]
    if form in _COUNTED_IN_KANJI and 0 < number < 10_000:
        parts = [(number // unit % 10, sign) for unit, sign in ((1000, "千"), (100, "百"), (10, "十"), (1, ""))]
        return "".join(("" if digit == 1 and sign else _DIGITS[digit]) + sign for digit, sign in parts if digit)
    digits = str(number)
    if form in _WRITTEN_IN_KANJI | _COUNTED_IN_KANJI:
        return "".join(_DIGITS[int(digit)] for digit in digits)
    if form.startswith("decimalFullWidth"):
        return "".join(chr(ord(digit) + 0xFEE0) for digit in digits)
    if form == "ordinal":
        return digits + ("th" if number % 100 in (11, 12, 13) else {1: "st", 2: "nd", 3: "rd"}.get(number % 10, "th"))
    first = re.match(r"custom:(0+1)\b", form)
    return digits.zfill(2 if form == "decimalZero" else len(first[1]) if first else 1)


class _Level(NamedTuple):
    text: str = ""  # with a place for the number of each level, such as `%1.%2`
    form: str = "bullet"
    start: int = 1
    starts_again_below: Optional[int] = None  # the levels that let it start again. None: all above it
    in_digits: bool = False
    look: str = ""  # the style whose paragraphs are on this level


_Levels = Dict[int, _Level]


def _value(parent: Optional[ET.Element], path: str) -> str:
    """The value of a setting. Empty when there is none."""
    found = parent.find("/".join(W + name for name in path.split("/"))) if parent is not None else None
    return str(found.get(f"{W}val") or "") if found is not None else ""


def _whole(value: str, default: int) -> int:
    return int(value) if value.isdecimal() else default


def _levels_of(plan: ET.Element) -> _Levels:
    levels: _Levels = {}
    for level in plan.findall(f"{W}lvl"):
        form = next(level.iter(f"{W}numFmt"), None)
        kind = "" if form is None else f"custom:{form.get(f'{W}format')}" if form.get(f"{W}val") == "custom" else str(form.get(f"{W}val"))
        again = _value(level, "lvlRestart")
        levels[_whole(str(level.get(f"{W}ilvl")), 0)] = _Level(
            _value(level, "lvlText"), kind or "decimal", _whole(_value(level, "start"), 1), int(again) if again.isdecimal() else None, level.find(f"{W}isLgl") is not None, _value(level, "pStyle"),
        )
    return levels


class ParagraphStyles:
    """What the paragraphs of a Word file are: their styles, and their places in lists. It counts, so each paragraph is asked once, in order."""

    def __init__(self, styles: Iterable[ET.Element] = (), numbering: Iterable[ET.Element] = ()) -> None:
        self.styles = {str(style.get(f"{W}styleId")): style for style in styles if style.tag == f"{W}style"}
        numbering = list(numbering)
        self.plans = {str(plan.get(f"{W}abstractNumId")): plan for plan in numbering if plan.tag == f"{W}abstractNum"}
        self.lists = {str(row.get(f"{W}numId")): row for row in numbering if row.tag == f"{W}num"}
        self.known: Dict[str, Tuple[str, _Levels, Dict[int, int]]] = {}
        self.counts: Dict[str, Dict[int, int]] = {}  # by plan: lists with the same plan go on where the other one stopped
        self.begun: Set[str] = set()

    def name(self, paragraph: ET.Element) -> str:
        style_id = _value(paragraph, "pPr/pStyle")
        return (_value(self.styles.get(style_id), "name") or style_id).lower()

    def place(self, paragraph: ET.Element) -> Optional[Tuple[int, str]]:
        """The level of a paragraph in its list, and what Word shows before it. None when it is in no list."""
        given = paragraph.find(f"{W}pPr/{W}numPr")
        number, depth, look = _value(given, "numId"), _value(given, "ilvl"), _value(paragraph, "pPr/pStyle")
        seen: Set[str] = set()
        while look in self.styles and look not in seen and not (number and depth):
            seen.add(look)
            style = self.styles[look]
            by_style, its_depth = _value(style, "pPr/numPr/numId"), _value(style, "pPr/numPr/ilvl")
            if by_style and not number:
                number = by_style
                depth = depth or its_depth or next((str(level) for level, of in self._plan_of(number)[1].items() if of.look == look), "")
            look = _value(style, "basedOn")
        if given is None and not number or number == "0":
            return None
        level = min(_whole(depth, 0), 8)
        mark = paragraph.find(f"{W}pPr/{W}rPr")
        is_removed = mark is not None and any(mark.find(W + name) is not None for name in ("del", "moveFrom"))
        return level, "" if is_removed else self._next(number, level)

    def _plan_of(self, number: str) -> Tuple[str, _Levels, Dict[int, int]]:
        """The plan of a list with its levels, and the levels that this list starts anew."""
        if number not in self.known:
            row = self.lists.get(number)
            name = _value(row, "abstractNumId")
            seen: Set[str] = set()
            while name in self.plans and name not in seen and _value(self.plans[name], "numStyleLink"):  # the plan stands in a style
                seen.add(name)
                style = self.styles.get(_value(self.plans[name], "numStyleLink"))
                name = _value(self.lists.get(_value(style, "pPr/numPr/numId")), "abstractNumId")
            levels = _levels_of(self.plans[name]) if name in self.plans else {}
            starts: Dict[int, int] = {}
            for other in row.findall(f"{W}lvlOverride") if row is not None else ():
                levels.update(_levels_of(other))
                start = _value(other, "startOverride")
                if start.isdecimal():
                    starts[_whole(str(other.get(f"{W}ilvl")), 0)] = int(start)
            self.known[number] = name, levels, starts
        return self.known[number]

    def _next(self, number: str, level: int) -> str:
        name, levels, starts = self._plan_of(number)
        if level not in levels:
            return ""
        counts = self.counts.setdefault(name, {})
        if number not in self.begun:
            self.begun.add(number)
            counts.update({at: start - 1 for at, start in starts.items()})
        counts[level] = counts.get(level, levels[level].start - 1) + 1
        for below, plan in levels.items():
            if below > level and (plan.starts_again_below is None or level < plan.starts_again_below):
                counts.pop(below, None)
        if levels[level].form == "bullet":
            return ""

        def shown(place: "re.Match[str]") -> str:
            at = int(place[1]) - 1
            of = levels.get(at, _Level())
            form = "decimal" if levels[level].in_digits else of.form
            return "" if form in ("bullet", "none") else number_as(counts.get(at, of.start - 1), form)

        return re.sub(r"%([1-9])", shown, levels[level].text).strip()
