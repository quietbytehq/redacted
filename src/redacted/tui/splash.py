"""Opening sequence: the Quiet Byte logo as text art, "presents", REDACTED, disclaimer.

The logo is drawn with block characters in the brand colours. No image files.
"""

from __future__ import annotations

from rich.align import Align
from rich.console import Group
from rich.text import Text
from textual.app import ComposeResult
from textual.events import Key, MouseDown
from textual.screen import Screen
from textual.widgets import Static

# Quiet Byte brand colours, sampled from the logo
QB_BG = "#0d0a34"
QB_GLOW = "#29268e"
QB_CORAL = "#fa4c60"
QB_WHITE = "#ffffff"
QB_MUTED = "#b1afc5"

BRACE_L = [
    "   ▄██",
    "   ██ ",
    "  ▄█▀ ",
    "██▀   ",
    "  ▀█▄ ",
    "   ██ ",
    "   ▀██",
]
BRACE_R = [line[::-1] for line in BRACE_L]

Q = [
    " ▄█████▄  ",
    "██▀   ▀██ ",
    "██     ██ ",
    "██     ██ ",
    "██  ▀▄ ██ ",
    "██▄  ▀██▀ ",
    " ▀█████▀█▄",
]
B = [
    "███████▄ ",
    "██    ▀██",
    "██    ▄█▀",
    "███████  ",
    "██    ▀█▄",
    "██    ▄██",
    "███████▀ ",
]

# 5-row block font, only the letters REDACTED needs
FONT = {
    "R": ["████▄", "█   █", "████▀", "█  ▀▄", "█   █"],
    "E": ["█████", "█    ", "████ ", "█    ", "█████"],
    "D": ["████▄", "█   █", "█   █", "█   █", "████▀"],
    "A": ["▄███▄", "█   █", "█████", "█   █", "█   █"],
    "C": ["▄████", "█    ", "█    ", "█    ", "▀████"],
    "T": ["█████", "  █  ", "  █  ", "  █  ", "  █  "],
}

DISCLAIMER = (
    "DISCLAIMER\n\n"
    "Redacted is provided \"AS IS\", without warranties or conditions of any kind, "
    "as set out in the Apache License 2.0. Quiet Byte and the contributors accept no "
    "responsibility or liability for any loss, damage, data loss, legal consequence or "
    "other harm arising from the use or misuse of this software.\n\n"
    "You alone are responsible for being authorised to examine this machine, for "
    "following the law and your organisation's policies, and for how you handle the evidence.\n\n"
    "Redacted is designed never to write to the subject's disks, but no tool is perfect. "
    "Verify its findings independently before relying on them in any legal, disciplinary "
    "or insurance matter.\n\n"
    "Not affiliated with or endorsed by any government or law-enforcement agency."
)


def logo() -> Text:
    out = Text(justify="left")
    for i in range(len(Q)):
        out.append(BRACE_L[i], style=f"bold {QB_CORAL}")
        out.append("  ")
        out.append(Q[i], style=f"bold {QB_WHITE}")
        out.append(" ")
        out.append(B[i], style=f"bold {QB_WHITE}")
        out.append("  ")
        out.append(BRACE_R[i], style=f"bold {QB_CORAL}")
        out.append("\n")
    return out


def wordmark() -> Text:
    return Text("Q U I E T   B Y T E", style=f"bold {QB_WHITE}")


def title(word: str = "REDACTED", revealed: int | None = None) -> Text:
    """Big REDACTED. Letters at index >= revealed are shown as solid redaction bars."""
    out = Text()
    for row in range(5):
        for i, ch in enumerate(word):
            hidden = revealed is not None and i >= revealed
            glyph = "█████" if hidden else FONT[ch][row]
            out.append(glyph, style=f"bold {QB_CORAL if hidden else QB_WHITE}")
            out.append(" ")
        out.append("\n")
    return out


class SplashScreen(Screen):
    """Logo -> presents -> REDACTED -> disclaimer -> any key."""

    DEFAULT_CSS = """
    SplashScreen { background: #000000; align: center middle; }
    SplashScreen #splash { width: 100%; height: auto; }
    """

    def __init__(self, effects: bool = True):
        super().__init__()
        self.effects = effects
        self.stage = 0 if effects else 99
        self.revealed = 0
        self.blink = True

    def compose(self) -> ComposeResult:
        yield Static("", id="splash")

    def on_mount(self) -> None:
        self.render_splash()
        if self.effects:
            self.set_interval(0.08, self.advance)
        self.set_interval(0.6, self.toggle_blink)

    @property
    def ready(self) -> bool:
        return self.stage >= 40

    def advance(self) -> None:
        self.stage += 1
        if 14 <= self.stage <= 30 and self.revealed < 8 and self.stage % 2 == 0:
            self.revealed += 1
        self.render_splash()

    def toggle_blink(self) -> None:
        self.blink = not self.blink
        if self.ready:
            self.render_splash()

    def render_splash(self) -> None:
        s = self.stage
        parts: list = [Align.center(logo()), Align.center(wordmark())]
        if s >= 8:
            parts += [Text(""), Align.center(Text("presents", style=f"italic {QB_MUTED}")), Text("")]
        if s >= 12:
            parts.append(Align.center(title(revealed=None if s >= 99 else self.revealed)))
            parts.append(Align.center(Text("read-only forensic live system for incident response",
                                           style=QB_MUTED)))
        if s >= 34:
            box = Text(DISCLAIMER, style=QB_WHITE)
            box.stylize(f"bold {QB_CORAL}", 0, len("DISCLAIMER"))
            from rich.panel import Panel
            parts += [Text(""), Align.center(Panel(box, border_style=QB_CORAL, width=78, padding=(0, 2)))]
        if self.ready:
            prompt = "PRESS ANY KEY TO CONTINUE" if self.blink else " "
            parts += [Text(""), Align.center(Text(prompt, style=f"bold {QB_CORAL}"))]
        self.query_one("#splash", Static).update(Group(*parts))

    def _continue(self) -> None:
        if not self.ready:          # first key skips the animation
            self.stage, self.revealed = 99, 8
            self.render_splash()
            return
        self.app.splash_done()      # type: ignore[attr-defined]

    def on_key(self, event: Key) -> None:
        if event.key in ("ctrl+c", "ctrl+q"):
            return
        event.stop()
        self._continue()

    def on_mouse_down(self, _: MouseDown) -> None:
        self._continue()
