"""Drive the full-screen interface headless, the way an operator would."""

import asyncio

import pytest

textual = pytest.importorskip("textual")

from redacted.session import demo_backend  # noqa: E402
from redacted.tui import splash  # noqa: E402
from redacted.tui.app import (BreachScreen, CustodyScreen, DossierScreen,  # noqa: E402
                              RedactedApp, StartScreen, Typewriter, dossier_text)


async def _to_case_file(app, pilot):
    await pilot.click("#begin")
    for _ in range(200):
        await pilot.pause(0.05)
        if app.session_done and app.get_screen("briefing").query_one(Typewriter).idle:
            return
    raise AssertionError("session did not finish")


@pytest.mark.parametrize("plain", [False, True])
def test_operator_flow(tmp_path, plain):
    async def go():
        app = RedactedApp("A. Operator", "IR-TUI-001", plain=plain, backend=demo_backend(), case_root=tmp_path,
                          show_splash=False)
        async with app.run_test(size=(120, 40)) as pilot:
            assert isinstance(app.screen, StartScreen)
            await _to_case_file(app, pilot)
            assert app.guard == "ok"
            await pilot.press("enter")
            await pilot.pause(0.2)
            assert isinstance(app.screen, DossierScreen)
            await pilot.press("l")
            await pilot.pause(0.2)
            assert isinstance(app.screen, CustodyScreen)
            assert "VERIFIED" in str(app.screen.query_one("#verify").render())
            await pilot.press("q")
        assert app.session.verify_log().ok
        assert '"session_end"' in app.session.log.path.read_text().splitlines()[-1]
    asyncio.run(go())


def test_operator_name_required(tmp_path):
    async def go():
        app = RedactedApp("", "IR-1", backend=demo_backend(), case_root=tmp_path, show_splash=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.click("#begin")
            await pilot.pause(0.1)
            assert isinstance(app.screen, StartScreen) and app.session is None
    asyncio.run(go())


def test_breach_shows_red_screen_and_blocks_dossier(tmp_path):
    async def go():
        app = RedactedApp("A. Operator", "IR-B", backend=demo_backend(breach=True), case_root=tmp_path,
                          show_splash=False)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.click("#begin")
            for _ in range(100):
                await pilot.pause(0.05)
                if isinstance(app.screen, BreachScreen):
                    break
            assert isinstance(app.screen, BreachScreen)
            assert app.guard == "breach"
            await pilot.press("enter")
            assert isinstance(app.screen, BreachScreen)
    asyncio.run(go())


def test_redaction_bars_hide_unrevealed_findings(tmp_path):
    from redacted.dossier import Confidence, Dossier
    d = Dossier("c")
    d.add("hardware", "vendor", "Dell Inc.", Confidence.HIGH, "dmi")
    d.add("hardware", "model", "PowerEdge R730", Confidence.HIGH, "dmi")
    partial = dossier_text(d, revealed=1).plain
    assert "Dell Inc." in partial and "PowerEdge" not in partial and "█" * 14 in partial
    assert "PowerEdge R730" in dossier_text(d).plain


def test_splash_first_key_skips_animation_second_continues(tmp_path):
    async def go():
        app = RedactedApp("A. Operator", "IR-S", backend=demo_backend(), case_root=tmp_path)
        async with app.run_test(size=(120, 48)) as pilot:
            await pilot.pause(0.1)
            assert isinstance(app.screen, splash.SplashScreen) and not app.screen.ready
            await pilot.press("x")
            assert isinstance(app.screen, splash.SplashScreen) and app.screen.ready
            await pilot.press("x")
            await pilot.pause(0.1)
            assert isinstance(app.screen, StartScreen)
            assert app.session is None          # nothing starts without the operator
    asyncio.run(go())


def test_splash_text_art():
    art = splash.logo().plain.splitlines()
    assert len(art) == 7 and len({len(line) for line in art}) == 1
    assert "AS IS" in splash.DISCLAIMER and "no responsibility" in splash.DISCLAIMER
    title = splash.title().plain.splitlines()
    assert len(title) == 5 and "█████" in title[0]
    hidden = splash.title(revealed=0).plain
    assert set(hidden.replace(" ", "").replace("\n", "")) == {"█"}


def test_default_theme_is_quiet_byte_navy():
    from redacted.tui import theme as T
    assert T.pick() is T.NAVY and T.NAVY.bg == "#0d0a34"
    assert T.pick(amber=True) is T.AMBER and T.pick(green=True) is T.GREEN and T.pick(plain=True) is T.PLAIN


def test_brand_mark_uses_console_safe_blocks():
    from redacted.tui import brand
    text = brand.mark("#fff", "#fa4c60").plain + brand.lockup("#fff", "#fa4c60", "#fff").plain
    assert set(text) <= set("▄█▀ \nREDACT")
    assert brand.mark("#fff", "#f00").plain.splitlines() == brand.MARK


def test_evidence_screen_flow(tmp_path):
    from redacted.custody import verify
    from redacted.tui.app import Confirm, EvidenceScreen

    async def wait_idle(app, pilot):
        for _ in range(200):
            await pilot.pause(0.05)
            if not app.get_screen("evidence").busy:
                return

    async def go():
        app = RedactedApp("A. Operator", "IR-EV", backend=demo_backend(), case_root=tmp_path, show_splash=False)
        async with app.run_test(size=(120, 44)) as pilot:
            await _to_case_file(app, pilot)
            await pilot.press("enter")
            await pilot.pause(0.2)
            await pilot.press("e")
            await pilot.pause(0.2)
            scr = app.screen
            assert isinstance(scr, EvidenceScreen)
            await pilot.click("#use0")
            await pilot.pause(0.2)
            assert isinstance(app.screen, Confirm)
            await pilot.click("#yes")
            await wait_idle(app, pilot)
            assert app.session.evidence is not None
            await pilot.click("#collect")
            await wait_idle(app, pilot)
            assert (app.session.evidence.case_dir / "timeline.csv").exists()
            await pilot.click("#img1")                      # /dev/sdb
            await pilot.pause(0.2)
            assert isinstance(app.screen, Confirm)
            await pilot.click("#yes")
            await wait_idle(app, pilot)
            text = app.screen.query_one("#evlog").done_text.plain
            assert "IMAGE VERIFIED: /dev/sdb" in text and "COLLECTION COMPLETE" in text
        assert verify(app.session.log.path).ok
    asyncio.run(go())
