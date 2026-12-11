"""Briefing-room look. A fictional tribute: no real seals, logos or agency names."""

from __future__ import annotations

from dataclasses import dataclass

CLASSIFICATION = "TOP SECRET // INCIDENT RESPONSE // EYES ONLY"
PLAIN_TITLE = "REDACTED: INCIDENT RESPONSE, READ-ONLY"
GUARD_OK = "WRITE GUARD: ENGAGED, SUBJECT DRIVES LOCKED READ-ONLY"
GUARD_PENDING = "WRITE GUARD: SEALING SUBJECT DRIVES..."
GUARD_BREACH = "WRITE GUARD: BREACH, SUBJECT DRIVE WRITABLE. SESSION HALTED"

NOTICE = (
    "AUTHORISED USE ONLY\n\n"
    "Redacted is a defensive incident-response tool. Use it only on systems you own "
    "or are authorised to examine. It never writes to the subject's disks, does no "
    "password cracking and bypasses no encryption. Every action you take is recorded "
    "in a hash-chained chain-of-custody log under your name."
)


@dataclass(frozen=True)
class Theme:
    name: str
    fg: str
    dim: str
    bg: str
    alert: str
    effects: bool

    @property
    def title(self) -> str:
        return CLASSIFICATION if self.effects else PLAIN_TITLE

    def css(self) -> str:
        return f"""
        Screen {{ background: {self.bg}; color: {self.fg}; }}
        #classification {{ background: {self.alert if self.effects else self.bg}; color: {self.bg if self.effects else self.fg};
            text-style: bold; content-align: center middle; height: 1; }}
        #meta {{ height: 1; color: {self.dim}; padding: 0 1; }}
        #guard {{ height: 1; padding: 0 1; text-style: bold; color: {self.fg}; }}
        #guard.breach {{ background: {self.alert}; color: white; }}
        #guard.ok {{ color: {self.fg}; }}
        #stamps {{ height: auto; margin: 1 2 0 2; }}
        .stamp {{ border: heavy {self.alert}; color: {self.alert}; text-style: bold;
            width: auto; height: 3; padding: 0 2; margin: 0 2 0 0; }}
        * {{ scrollbar-color: {self.dim}; scrollbar-color-hover: {self.fg};
            scrollbar-color-active: {self.fg}; scrollbar-background: {self.bg}; }}
        DataTable > .datatable--header {{ background: {self.bg}; color: {self.fg}; text-style: bold; }}
        DataTable > .datatable--cursor {{ background: {self.fg}; color: {self.bg}; }}
        .page {{ border: double {self.dim}; padding: 0 2; margin: 1 2; }}
        .heading {{ text-style: bold; color: {self.fg}; margin-top: 1; }}
        .dim {{ color: {self.dim}; }}
        #notice {{ border: heavy {self.alert}; padding: 1 2; margin: 1 4; color: {self.fg}; }}
        Input {{ background: {self.bg}; color: {self.fg}; border: tall {self.dim}; }}
        Input:focus {{ border: tall {self.fg}; }}
        Button {{ background: {self.bg}; color: {self.fg}; border: tall {self.fg}; }}
        #briefing {{ padding: 1 2; }}
        #summary {{ text-style: bold; padding: 1 2; border: heavy {self.fg}; margin: 1 2; }}
        #breach-banner {{ background: {self.alert}; color: white; text-style: bold;
            padding: 2 4; margin: 2 4; content-align: center middle; }}
        DataTable {{ background: {self.bg}; color: {self.fg}; }}
        Footer {{ background: {self.bg}; color: {self.dim}; }}
        """


AMBER = Theme("amber", "#ffb000", "#a86f00", "#000000", "#d22b2b", True)
GREEN = Theme("green", "#33ff66", "#1d9e40", "#000000", "#d22b2b", True)
PLAIN = Theme("plain", "#e0e0e0", "#9a9a9a", "#101010", "#c0392b", False)


def pick(plain: bool = False, green: bool = False) -> Theme:
    if plain:
        return PLAIN
    return GREEN if green else AMBER
