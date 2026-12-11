"""The Redacted mark (logo A: a page with one line redacted) as text.

Uses only block characters present in the Linux console font, so it renders
on the server's own screen and over iDRAC, not just in a terminal emulator.
The SVG and PNG versions live in assets/.
"""

from __future__ import annotations

from rich.text import Text

MARK = ["▄▄▄▄▄", "█████", "▀▀▀  "]


def mark(line: str, bar: str) -> Text:
    """Three-line mark: page lines in ``line`` colour, redaction bar in ``bar`` colour."""
    out = Text(no_wrap=True)
    out.append(MARK[0] + "\n", style=line)
    out.append(MARK[1] + "\n", style=f"bold {bar}")
    out.append(MARK[2], style=line)
    return out


def lockup(line: str, bar: str, word: str) -> Text:
    """Mark with the spaced wordmark beside the bar."""
    out = Text(no_wrap=True)
    out.append(MARK[0] + "\n", style=line)
    out.append(MARK[1], style=f"bold {bar}")
    out.append("  R E D A C T E D\n", style=f"bold {word}")
    out.append(MARK[2], style=line)
    return out
