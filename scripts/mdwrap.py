#!/usr/bin/env python3
# Picard, the next-generation MusicBrainz tagger
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, see <https://www.gnu.org/licenses/>.

"""Rewrap the prose of Markdown files, and nothing else.

Paragraphs, list items and block quotes are joined, then broken again so that no line is longer than the width
(when it can be avoided). The break is made at the best place that leaves the line full enough:

1. after the end of a sentence, or a semicolon (at least 50% of the width)
2. after a comma or a colon (70%)
3. after the same inside parentheses, double quotes or bold text (85%)
4. at any other space

Nothing is broken inside backticks, and a line never starts like a list item, a heading or a quote.

Left as they are: code blocks (fenced or indented), tables, headings, HTML, horizontal rules, link reference
definitions, blank lines, and paragraphs that have a hard break (a line ending with two spaces or a backslash).
Blank lines are never added or removed. The result is stable: running the script on its own output changes nothing.

Usage:
    mdwrap.py [--width N] [--check] FILE...

Options:
    --width N  longest line wanted (default: 120)
    --check    change nothing, list the files that would change, exit with 1 if any
"""

import argparse
from dataclasses import (
    dataclass,
    field,
)
from pathlib import Path
import re


DEFAULT_WIDTH = 120

# For each level of break (1 is the best), how much of the line has to be filled to break there.
MIN_FILL = {1: 0.5, 2: 0.7, 3: 0.85, 4: 0.0}

_FENCE = re.compile(r'^\s*(`{3,}|~{3,})')
_LIST_ITEM = re.compile(r'^\s*(?:[-*+]|\d+[.)])\s+(?=\S)')
_QUOTE = re.compile(r'^\s*>\s?')
# Lines that are never rewrapped: headings, horizontal rules, tables, HTML, link reference definitions.
_UNTOUCHED = re.compile(
    r'^\s*(?:\||<|\[[^\]]+\]:\s)'
    r'|^\s{0,3}(?:#{1,6}(?:\s|$)|([-*_])(?:\s*\1){2,}\s*$|=+\s*$)'
)
_ABBREVIATION = re.compile(r'\b(?:e\.g|i\.e|etc|vs)\.$')
# A line that starts like this would be read as something else than text.
_LOOKS_LIKE_MARKUP = re.compile(r'(?:[-+*>|#]|\d+[.)])(?:\s|$)|```|~~~')


def _break_levels(text: str) -> list[tuple[int, int]]:
    """Give the spaces of ``text`` where it may be broken, as ``(index of the space, level)``.

    The level is from 1 (the best) to 4, see the module documentation. A space inside backticks is not one.
    """
    breaks = []
    in_code = in_quotes = in_bold = False
    depth = 0
    skip_next = False
    for index, char in enumerate(text):
        if skip_next:  # the second star of a bold marker
            skip_next = False
        elif char == '`':
            in_code = not in_code
        elif in_code:
            continue
        elif text.startswith('**', index):
            in_bold = not in_bold
            skip_next = True
        elif char == '"':
            in_quotes = not in_quotes
        elif char in '()':
            depth = max(0, depth + (1 if char == '(' else -1))
        elif char == ' ':
            previous = text[index - 1] if index else ''
            nested = depth > 0 or in_quotes or in_bold
            if previous not in {'.', ';', ',', ':'} or _ABBREVIATION.search(text[:index]):
                level = 4
            elif nested:
                level = 3
            else:
                level = 1 if previous in {'.', ';'} else 2
            breaks.append((index, level))
    return breaks


def wrap_text(text: str, room: int) -> list[str]:
    """Break ``text`` in lines of at most ``room`` characters, if it can be done."""
    breaks = [(index, level) for index, level in _break_levels(text) if not _LOOKS_LIKE_MARKUP.match(text, index + 1)]
    lines = []
    start = 0
    while len(text) - start > room:
        cut = None
        for level, fill in MIN_FILL.items():
            fitting = [index for index, lvl in breaks if lvl == level and max(fill * room, 1) <= index - start <= room]
            if fitting:
                cut = max(fitting)
                break
        if cut is None:  # a word longer than the line: break after it
            cut = next((index for index, _ in breaks if index - start > room), None)
        if cut is None:
            break
        lines.append(text[start:cut])
        start = cut + 1
    lines.append(text[start:])
    return lines


@dataclass
class Block:
    """A paragraph, a list item or a quote: its lines as written, and how the lines of its text start."""

    first_prefix: str
    other_prefix: str
    original: list[str] = field(default_factory=list)
    texts: list[str] = field(default_factory=list)

    def add(self, line: str, text: str) -> None:
        self.original.append(line)
        self.texts.append(text.strip())

    def lines(self, width: int) -> list[str]:
        if any(line.endswith(('  ', '\\')) for line in self.original[:-1]):  # hard breaks: not ours to change
            return self.original
        wrapped = wrap_text(' '.join(self.texts), max(width - len(self.first_prefix), 20))
        return [self.first_prefix + wrapped[0]] + [self.other_prefix + line for line in wrapped[1:]]


def rewrap(source: str, width: int = DEFAULT_WIDTH) -> str:
    """Return ``source`` with its prose rewrapped to ``width``."""
    out: list[str] = []
    block: Block | None = None
    fence = ''

    def flush() -> None:
        nonlocal block
        if block:
            out.extend(block.lines(width))
            block = None

    def after_blank() -> bool:
        return not out or not out[-1].strip()

    for line in source.split('\n'):
        marker = _FENCE.match(line)
        if fence:  # inside a code block, up to a fence of the same kind that is at least as long
            if marker and marker.group(1)[0] == fence[0] and len(marker.group(1)) >= len(fence):
                fence = ''
            out.append(line)
        elif marker:
            flush()
            fence = marker.group(1)
            out.append(line)
        elif not line.strip() or _UNTOUCHED.match(line):
            flush()
            out.append(line)
        elif item := _LIST_ITEM.match(line):
            flush()
            prefix = item.group()
            block = Block(prefix, ' ' * len(prefix))
            block.add(line, line[len(prefix) :])
        elif quote := _QUOTE.match(line):
            if not (block and block.first_prefix == quote.group()):
                flush()
                block = Block(quote.group(), quote.group())
            block.add(line, line[len(quote.group()) :])
        elif block:  # the paragraph goes on, or the item (the lines of an item need not be indented)
            block.add(line, line)
        elif after_blank() and line.startswith(('    ', '\t')):  # an indented code block
            out.append(line)
        else:
            indent = line[: len(line) - len(line.lstrip())]
            block = Block(indent, indent)
            block.add(line, line)
    flush()
    return '\n'.join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Rewrap the prose of Markdown files.')
    parser.add_argument('files', nargs='+', type=Path, metavar='FILE')
    parser.add_argument('--width', type=int, default=DEFAULT_WIDTH, help='longest line wanted (default: %(default)s)')
    parser.add_argument('--check', action='store_true', help='change nothing, list the files that would change')
    args = parser.parse_args(argv)

    changed = []
    for path in args.files:
        source = path.read_text(encoding='utf-8')
        result = rewrap(source, args.width)
        if result != source:
            changed.append(path)
            if not args.check:
                path.write_text(result, encoding='utf-8')
    for path in changed:
        print(path if args.check else f'rewrapped {path}')
    return 1 if args.check and changed else 0


if __name__ == '__main__':
    raise SystemExit(main())
