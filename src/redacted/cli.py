"""Command line entry point: `redacted` or `python -m redacted`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .session import Session, default_case_number, demo_backend
from .tui import theme as T
from .tui.splash import DISCLAIMER


def parse(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="redacted", description="Read-only forensic incident-response console.")
    p.add_argument("--operator", default="", help="operator name, recorded in every log entry")
    p.add_argument("--case", default="", help=f"case number (default {default_case_number()})")
    p.add_argument("--plain", action="store_true", help="no effects: plain colours, no typewriter or redaction")
    p.add_argument("--amber", action="store_true", help="amber phosphor on black instead of Quiet Byte navy")
    p.add_argument("--green", action="store_true", help="green phosphor on black instead of Quiet Byte navy")
    p.add_argument("--no-splash", action="store_true", help="skip the opening logo and disclaimer")
    p.add_argument("--console", action="store_true", help="no full-screen interface; print progress and the dossier")
    p.add_argument("--demo", action="store_true", help="run against built-in demo data (no disks touched)")
    p.add_argument("--demo-breach", action="store_true", help="demo of a failed write guard")
    p.add_argument("--case-root", type=Path, help="where case folders are kept (default /run/redacted/cases)")
    p.add_argument("--version", action="version", version=f"Redacted {__version__}")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse(argv)
    demo = args.demo or args.demo_breach
    backend = demo_backend(breach=args.demo_breach) if demo else None
    case_root = args.case_root
    if demo and case_root is None:
        case_root = Path(backend.mount_base).parent / "cases"     # type: ignore[union-attr]
    if not demo and os.geteuid() != 0:
        print("Redacted must run as root on the live system (use --demo to try it).", file=sys.stderr)
        return 2

    if args.console:
        if not args.operator:
            print("--console needs --operator", file=sys.stderr)
            return 2
        print(T.pick(args.plain, args.green, args.amber).title)
        print(T.NOTICE)
        print()
        print(DISCLAIMER)
        print()
        if demo:
            print("*** DEMO DATA: no disks are read or touched ***")
        kw = {"case_root": case_root} if case_root else {}
        session = Session(args.operator, args.case or default_case_number(),
                          lambda kind, text: print(f"[{kind:>6}] {text}"), backend, **kw)
        ok = session.run()
        if ok:
            print(json.dumps(session.dossier.to_dict(), indent=2))
        session.close()
        result = session.verify_log()
        print(f"custody log: {session.log.path}")
        print(f"custody chain: {'VERIFIED' if result.ok else 'BROKEN'} ({result.entries} entries)"
              + ("" if result.ok else f" at entry {result.bad_seq}: {result.reason}"))
        return 0 if ok else 3

    from .tui.app import RedactedApp
    RedactedApp(args.operator, args.case, args.plain, args.green, backend, case_root,
                show_splash=not args.no_splash, amber=args.amber).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
