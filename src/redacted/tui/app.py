"""Full-screen text interface: start, briefing (live sealing and probing), dossier, custody log."""

from __future__ import annotations

import time

from datetime import datetime
from typing import TYPE_CHECKING

from rich.align import Align
from rich.console import Group
from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import Screen
from textual.widgets import Button, DataTable, Footer, Input, Label, Static

from .. import __version__
from ..custody import iter_entries
from ..dossier import Dossier
from ..session import Backend, Session, default_case_number
from . import brand, splash
from . import theme as T

if TYPE_CHECKING:
    from ..custody import VerifyResult

MARKS = {"step": "▶", "ok": "  ✓", "warn": "  !", "breach": "  ✗", "done": "■", "finding": "  ·"}
REDACT = "█"


class CaseHeader(Horizontal):
    DEFAULT_CSS = """
    CaseHeader { height: 3; }
    CaseHeader #mark { width: 7; padding: 0 1; }
    CaseHeader #rows { height: 3; }
    """

    def compose(self) -> ComposeResult:
        th = self.app.theme_  # type: ignore[attr-defined]
        yield Static(brand.mark(th.fg, th.alert if th.effects else th.fg), id="mark")
        with Vertical(id="rows"):
            yield Static(th.title, id="classification")
            yield Static("", id="meta")
            yield Static(T.GUARD_PENDING, id="guard")

    def on_mount(self) -> None:
        self.refresh_state()
        self.set_interval(1, self.refresh_state)

    def refresh_state(self) -> None:
        app: RedactedApp = self.app  # type: ignore[assignment]
        now = datetime.now().astimezone()
        meta = Text()
        meta.append(f"CASE {app.case or '—'}", style="bold")
        meta.append(f"   OPERATOR {app.operator or '—'}")
        meta.append(f"   {now:%Y-%m-%d %H:%M:%S %Z}")
        meta.append(f"   v{__version__}")
        if app.demo:
            meta.append("   [DEMO DATA]", style="bold reverse")
        self.query_one("#meta", Static).update(meta)
        guard = self.query_one("#guard", Static)
        guard.update({"ok": T.GUARD_OK, "breach": T.GUARD_BREACH}.get(app.guard, T.GUARD_PENDING))
        guard.set_class(app.guard == "breach", "breach")
        guard.set_class(app.guard == "ok", "ok")


class Typewriter(Static):
    """Shows lines one character at a time; instantly in plain mode."""

    def __init__(self, effects: bool, **kw):
        super().__init__("", **kw)
        self.effects = effects
        self.done_text = Text()
        self.queue: list[tuple[str, str]] = []
        self.current: tuple[str, str] | None = None
        self.pos = 0

    def on_mount(self) -> None:
        if self.effects:
            self.set_interval(0.012, self.tick)

    def add(self, kind: str, text: str) -> None:
        if self.effects:
            self.queue.append((kind, text))
        else:
            self._commit(kind, text)
            self.update(self.done_text)

    def _style(self, kind: str) -> str:
        return {"step": "bold", "breach": "bold red", "warn": "yellow", "done": "bold reverse"}.get(kind, "")

    def _commit(self, kind: str, text: str) -> None:
        if kind == "step" and self.done_text:
            self.done_text.append("\n")
        self.done_text.append(f"{MARKS.get(kind, ' ')} {text}\n", style=self._style(kind))

    @property
    def idle(self) -> bool:
        return not self.queue and self.current is None

    def tick(self) -> None:
        if self.current is None:
            if not self.queue:
                return
            self.current, self.pos = self.queue.pop(0), 0
        kind, text = self.current
        line = f"{MARKS.get(kind, ' ')} {text}"
        self.pos = min(len(line), self.pos + 3)
        partial = self.done_text.copy()
        if kind == "step" and self.done_text:
            partial.append("\n")
        partial.append(line[: self.pos] + ("▌" if self.pos < len(line) else ""), style=self._style(kind))
        self.update(partial)
        if self.pos >= len(line):
            self._commit(kind, text)
            self.current = None
            self.update(self.done_text)


class StartScreen(Screen):
    def compose(self) -> ComposeResult:
        app: RedactedApp = self.app  # type: ignore[assignment]
        yield CaseHeader()
        with VerticalScroll(id="center"), Vertical(id="form"):
            yield Static(Group(Align.center(splash.logo()), Align.center(splash.wordmark()),
                               Text(""),
                               Align.center(brand.lockup(splash.QB_WHITE, splash.QB_CORAL, splash.QB_WHITE))),
                         id="brand")
            yield Static(T.NOTICE, id="notice")
            yield Label("Operator name (recorded in every log entry)")
            yield Input(value=app.operator, placeholder="e.g. J. Smith", id="operator")
            yield Label("Case number")
            yield Input(value=app.case or default_case_number(), id="case")
            yield Button("I AM AUTHORISED. BEGIN", id="begin")
            yield Static("", id="error", classes="dim")

    def on_mount(self) -> None:
        self.query_one("#operator" if not self.app.operator else "#begin").focus()  # type: ignore[attr-defined]

    def on_input_submitted(self, _: Input.Submitted) -> None:
        self.begin()

    def on_button_pressed(self, _: Button.Pressed) -> None:
        self.begin()

    def begin(self) -> None:
        operator = self.query_one("#operator", Input).value.strip()
        case = self.query_one("#case", Input).value.strip()
        if not operator or not case:
            self.query_one("#error", Static).update("Operator name and case number are required.")
            return
        app: RedactedApp = self.app  # type: ignore[assignment]
        app.operator, app.case = operator, case
        app.start_session()


class BriefingScreen(Screen):
    BINDINGS = [Binding("enter", "open_dossier", "Open case file", show=True)]

    def compose(self) -> ComposeResult:
        app: RedactedApp = self.app  # type: ignore[assignment]
        yield CaseHeader()
        with VerticalScroll():
            yield Typewriter(app.theme_.effects, id="briefing")
        yield Footer()

    def emit(self, kind: str, text: str) -> None:
        self.query_one(Typewriter).add(kind, text)
        self.query_one(VerticalScroll).scroll_end(animate=False)

    def action_open_dossier(self) -> None:
        app: RedactedApp = self.app  # type: ignore[assignment]
        if app.guard == "ok" and app.session_done:
            app.switch_screen("dossier")


class BreachScreen(Screen):
    BINDINGS = [Binding("q", "app.quit", "Quit")]

    def __init__(self, message: str):
        super().__init__()
        self.message = message

    def compose(self) -> ComposeResult:
        yield CaseHeader()
        yield Static(Text(
            "WRITE GUARD BREACH\n\nA subject drive is writable. The session has stopped and "
            "nothing was mounted.\n\n" + self.message +
            "\n\nDo not continue on this machine. Power off and report this result.",
            justify="center"), id="breach-banner")
        yield Footer()


SECTIONS = [
    ("SUBJECT HARDWARE", "hardware"),
    ("STORAGE", "disk"),
    ("OPERATING SYSTEM", "os"),
    ("VIRTUAL MACHINES", "vm"),
    ("ENCRYPTION", "encryption"),
    ("NOTES", "note"),
]


def dossier_text(d: Dossier, revealed: int | None = None) -> Text:
    """The case-file page. Findings past ``revealed`` are shown as redaction bars."""
    out = Text()
    n = 0
    for title, cat in SECTIONS:
        items = [f for f in d.findings if f.category == cat]
        if not items:
            continue
        out.append(f"\n{title}\n", style="bold underline")
        if cat == "vm":
            vms = [f for f in items if f.key == "virtual_machine"]
            disks = [f for f in items if f.key == "virtual_disk"]
            bad = [f for f in disks if f.confidence.value != "high"]
            out.append(f"  {len(vms)} virtual machine(s), {len(disks)} virtual disk file(s), "
                       f"{len(bad)} failing header checks\n")
            items = vms + bad
        for f in items:
            value = str(f.value)
            hidden = revealed is not None and n >= revealed
            label = f.key.replace("_", " ")
            out.append(f"  {label:<20} ")
            out.append(REDACT * min(len(value), 60) if hidden else value,
                       style="red" if cat == "encryption" and not hidden else "")
            out.append(f"   [{f.confidence.value}]\n", style="dim")
            n += 1
    return out


class DossierScreen(Screen):
    BINDINGS = [Binding("e", "app.switch_screen('evidence')", "Evidence"),
                Binding("l", "app.switch_screen('custody')", "Custody log"),
                Binding("b", "app.switch_screen('briefing')", "Briefing"),
                Binding("q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield CaseHeader()
        with VerticalScroll():
            with Horizontal(id="stamps"):
                yield Static("CLASSIFIED", classes="stamp")
                yield Static("EYES ONLY", classes="stamp")
                yield Static("EVIDENCE LOCKED", classes="stamp")
            yield Static("", id="summary")
            yield Static("", id="case-file", classes="page")
        yield Footer()

    def on_mount(self) -> None:
        app: RedactedApp = self.app  # type: ignore[assignment]
        d = app.session.dossier if app.session else Dossier(app.case)
        self.query_one("#stamps").display = app.theme_.effects
        self.query_one("#summary", Static).update(Text(d.summary()))
        self.revealed = 0 if app.theme_.effects else None
        self.total = len(d.findings)
        self.render_page()
        if app.theme_.effects:
            self.set_interval(0.04, self.reveal)

    def render_page(self) -> None:
        app: RedactedApp = self.app  # type: ignore[assignment]
        self.query_one("#case-file", Static).update(dossier_text(app.session.dossier, self.revealed))

    def reveal(self) -> None:
        if self.revealed is not None and self.revealed <= self.total:
            self.revealed += 1
            self.render_page()


class CustodyScreen(Screen):
    BINDINGS = [Binding("d", "app.switch_screen('dossier')", "Dossier"),
                Binding("e", "app.switch_screen('evidence')", "Evidence"),
                Binding("r", "reload", "Reload / verify"),
                Binding("q", "app.quit", "Quit")]

    def compose(self) -> ComposeResult:
        yield CaseHeader()
        yield Static("", id="verify")
        yield DataTable(zebra_stripes=False, cursor_type="row")
        yield Footer()

    def on_mount(self) -> None:
        table = self.query_one(DataTable)
        table.add_columns("#", "time (UTC)", "operator", "action", "detail", "hash")
        self.action_reload()

    def on_screen_resume(self) -> None:
        self.action_reload()

    def action_reload(self) -> None:
        app: RedactedApp = self.app  # type: ignore[assignment]
        table = self.query_one(DataTable)
        table.clear()
        for e in iter_entries(app.session.log.path):
            table.add_row(str(e["seq"]), e["ts"][11:19], e["operator"], e["action"],
                          Text(e.get("detail", "")[:70]), e["hash"][:12])
        result: VerifyResult = app.session.verify_log()
        msg = (f"CHAIN OF CUSTODY VERIFIED: {result.entries} entries, hash chain intact"
               if result.ok else f"CHAIN OF CUSTODY BROKEN at entry {result.bad_seq}: {result.reason}")
        self.query_one("#verify", Static).update(Text(msg, style="bold" if result.ok else "bold red"))


class RedactedApp(App):
    TITLE = "Redacted"
    BINDINGS = [Binding("ctrl+c", "quit", "Quit", show=False)]

    def __init__(self, operator: str = "", case: str = "", plain: bool = False, green: bool = False,
                 backend: Backend | None = None, case_root=None, show_splash: bool = True,
                 amber: bool = False):
        self.show_splash = show_splash
        self.theme_ = T.pick(plain, green, amber)
        self.CSS = self.theme_.css()
        super().__init__()
        self.operator, self.case = operator, case
        self.backend = backend
        self.case_root = case_root
        self.demo = bool(backend and backend.demo)
        self.guard = "pending"
        self.session: Session | None = None
        self.session_done = False
        self.log_target = "briefing"

    def on_mount(self) -> None:
        self.install_screen(BriefingScreen(), "briefing")
        if self.show_splash:
            self.push_screen(splash.SplashScreen(effects=self.theme_.effects))
        else:
            self.push_screen(StartScreen())

    def splash_done(self) -> None:
        self.switch_screen(StartScreen())

    def start_session(self) -> None:
        kw = {"case_root": self.case_root} if self.case_root else {}
        self.session = Session(self.operator, self.case, self._emit, self.backend, **kw)
        self.switch_screen("briefing")
        self.run_worker(self._run, thread=True, exclusive=True)

    def _emit(self, kind: str, text: str) -> None:
        self.call_from_thread(self._on_emit, kind, text)

    def _on_emit(self, kind: str, text: str) -> None:
        self.get_screen(self.log_target).emit(kind, text)  # type: ignore[attr-defined]

    def _run(self) -> None:
        assert self.session
        ok = self.session.run()
        self.call_from_thread(self._finished, ok)

    def _finished(self, ok: bool) -> None:
        self.session_done = True
        if not ok:
            self.guard = "breach"
            self.push_screen(BreachScreen(str(self.session.breach)))  # type: ignore[union-attr]
            return
        self.guard = "ok"
        self.install_screen(DossierScreen(), "dossier")
        self.install_screen(CustodyScreen(), "custody")
        self.install_screen(EvidenceScreen(), "evidence")
        self._on_emit("step", "CASE FILE READY. PRESS ENTER TO OPEN")

    async def action_quit(self) -> None:
        if self.session:
            self.session.close()
        self.exit()


# --- evidence screen -----------------------------------------------------------

from textual.screen import ModalScreen  # noqa: E402


class Confirm(ModalScreen[bool]):
    DEFAULT_CSS = """
    Confirm { align: center middle; }
    Confirm > Vertical { width: 80; height: auto; border: heavy $warning; padding: 1 2; background: $surface; }
    Confirm Horizontal { height: auto; margin-top: 1; }
    Confirm Button { margin-right: 2; }
    """

    def __init__(self, text: str, yes: str):
        super().__init__()
        self.text, self.yes = text, yes

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(Text(self.text))
            with Horizontal():
                yield Button(self.yes, id="yes", variant="error")
                yield Button("Cancel", id="no")

    def on_mount(self) -> None:
        self.query_one("#no", Button).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(event.button.id == "yes")


def _gib(n: int) -> str:
    return f"{n / 2**30:,.1f} GiB" if n < 2**40 else f"{n / 2**40:,.2f} TiB"


class EvidenceScreen(Screen):
    BINDINGS = [Binding("d", "back", "Dossier"), Binding("l", "app.switch_screen('custody')", "Custody log")]
    DEFAULT_CSS = """
    EvidenceScreen #actions { height: auto; padding: 0 2; }
    EvidenceScreen #actions Button { width: 100%; margin-top: 1; }
    EvidenceScreen #intro { padding: 1 2 0 2; }
    EvidenceScreen #progress { height: 1fr; border: round $secondary; margin: 1 2; padding: 0 1; }
    EvidenceScreen #working { padding: 0 2; height: 1; text-style: bold; }
    """

    def compose(self) -> ComposeResult:
        yield CaseHeader()
        yield Static("", id="intro")
        yield Vertical(id="actions")
        yield Static("", id="working")
        with VerticalScroll(id="progress"):
            yield Typewriter(False, id="evlog")
        yield Footer()

    async def on_mount(self) -> None:
        self.busy = False
        self.started = 0.0
        self.set_interval(1.0, self.tick)
        await self.refresh_actions()

    def tick(self) -> None:
        """A clock that moves while a job runs, so a long step never looks frozen."""
        line = self.query_one("#working", Static)
        if not self.busy:
            line.update("")
            return
        secs = int(time.monotonic() - self.started)
        spin = "|/-\\"[secs % 4]
        line.update(f"{spin} WORKING  {secs // 3600:d}:{secs // 60 % 60:02d}:{secs % 60:02d} elapsed"
                    "   do not unplug any drive")

    def action_back(self) -> None:
        if not self.busy:
            self.app.switch_screen("dossier")

    def emit(self, kind: str, text: str) -> None:
        self.query_one("#evlog", Typewriter).add(kind, text)
        self.query_one("#progress", VerticalScroll).scroll_end(animate=False)

    async def refresh_actions(self) -> None:
        app: RedactedApp = self.app  # type: ignore[assignment]
        s = app.session
        box = self.query_one("#actions", Vertical)
        await box.remove_children()
        intro = self.query_one("#intro", Static)
        self.actions: dict[str, tuple] = {}
        if s is None:
            return
        if s.evidence is None:
            cands = s.evidence_candidates()
            if not cands:
                intro.update(Text(
                    "No evidence drive found. Connect a USB disk whose partition is labelled REDACTED-EV,\n"
                    "then press Rescan. Prepare it on another computer, for example:\n"
                    "  sudo mkfs.exfat -L REDACTED-EV /dev/sdX1\n"
                    "Redacted never formats anything and writes only to that drive."))
            else:
                intro.update(Text("Choose the evidence drive. Only this drive will be unlocked and written to."))
            for i, d in enumerate(cands):
                disk = next((x for x in s.devices if x.path == d.parent), d)
                label = (f"Use {d.path}  {d.fstype}  {_gib(d.size)}  "
                         f"{(disk.model or '').strip()} serial {disk.serial or 'n/a'}")
                self.actions[f"use{i}"] = ("use", d)
                box.mount(Button(label, id=f"use{i}"))
            self.actions["rescan"] = ("rescan", None)
            box.mount(Button("Rescan for drives", id="rescan"))
            return
        free = s.evidence.free_bytes()
        intro.update(Text(f"Evidence drive {s.evidence.device.path}: case folder {s.evidence.case_dir.name}, "
                          f"{_gib(free)} free. Every file is hashed and logged."))
        self.actions["collect"] = ("collect", None)
        box.mount(Button("Collect logs, configs, ransom notes and timeline (minutes)", id="collect"))
        disks = [d for d in s.devices if d.role.value == "subject" and d.is_whole_disk
                 and d.type == "disk" and d.size > 0]
        for i, d in enumerate(disks):
            warn = "" if free >= d.size else "  (larger than free space)"
            self.actions[f"img{i}"] = ("image", d)
            box.mount(Button(f"Image {d.path}  {_gib(d.size)}  {(d.model or '').strip()}{warn}", id=f"img{i}"))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if self.busy or event.button.id not in self.actions:
            return
        kind, dev = self.actions[event.button.id]
        app: RedactedApp = self.app  # type: ignore[assignment]
        s = app.session
        if kind == "rescan":
            self.run_job(lambda: s.rescan())
        elif kind == "use":
            text = (f"Unlock {dev.path} ({dev.label}) and write the case to it?\n\n"
                    "This is the only disk that will be made writable. Every subject disk stays locked.")
            self.app.push_screen(Confirm(text, "Use this drive"),
                                 lambda ok: ok and self.run_job(lambda: s.attach_evidence(dev)))
        elif kind == "collect":
            self.run_job(lambda: s.collect())
        elif kind == "image":
            free = s.evidence.free_bytes()
            small = free < dev.size
            text = (f"Make a full E01 image of {dev.path} ({_gib(dev.size)})?\n\n"
                    "The disk stays locked read-only. Large disks take hours (about 1 hour per 300-500 GiB "
                    "over USB 3). Do not unplug the evidence drive.")
            if small:
                text += (f"\n\nWARNING: only {_gib(free)} free. Compression may make it fit, "
                         "but encrypted data does not compress.")
            self.app.push_screen(Confirm(text, "Start imaging"),
                                 lambda ok: ok and self.run_job(lambda: s.image(dev, allow_small_drive=small)))

    def run_job(self, fn) -> None:
        self.busy = True
        self.started = time.monotonic()
        self.tick()
        for b in self.query("#actions Button"):
            b.disabled = True
        app: RedactedApp = self.app  # type: ignore[assignment]
        app.log_target = "evidence"

        def work():
            try:
                fn()
            except Exception as exc:          # show any failure on screen, never crash the console
                app.call_from_thread(self.emit, "breach", f"{type(exc).__name__}: {exc}")
                if app.session:
                    app.session.log.append("evidence_error", str(exc))
            app.call_from_thread(self.job_done)

        self.app.run_worker(work, thread=True, exclusive=True)

    async def job_done(self) -> None:
        app: RedactedApp = self.app  # type: ignore[assignment]
        if app.session and app.session.breach:
            app.guard = "breach"
            app.push_screen(BreachScreen(str(app.session.breach)))
            return
        await self.refresh_actions()
        self.busy = False
