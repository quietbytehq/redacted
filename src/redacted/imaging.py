"""Full disk images with ewfacquire (E01, SHA-256), verified with ewfverify.

The source is opened read-only by ewfacquire and is already locked read-only
at the block layer. Images go only to the evidence drive.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

PROGRESS = re.compile(r"(\d{1,3})%")
SHA256 = re.compile(r"SHA256 hash (?:calculated over data|stored in file):\s*([0-9a-fA-F]{64})")


@dataclass
class ImageResult:
    device: str
    target: str                # path prefix of the E01 set, without extension
    sha256: str
    verified: bool
    detail: str


def acquire_argv(device: str, target: Path, case: str, examiner: str, description: str) -> list[str]:
    return [
        "ewfacquire", "-u",                      # unattended: no prompts
        "-t", str(target),                       # writes target.E01, .E02 ...
        "-f", "encase6", "-c", "fast",           # widely readable format, quick compression
        "-d", "sha256",                          # extra digest besides MD5
        "-S", "2GiB",                            # segment size safe on exFAT/FAT
        "-C", case, "-D", description, "-e", examiner, "-E", Path(device).name,
        "-N", "Acquired read-only by Redacted; source locked at the block layer",
        "-l", f"{target}.acquire.log",
        device,
    ]


def verify_argv(target: Path) -> list[str]:
    return ["ewfverify", "-d", "sha256", "-l", f"{target}.verify.log", f"{target}.E01"]


def _stream(argv: list[str], on_line: Callable[[str], None]) -> tuple[int, str]:
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    out = []
    assert proc.stdout is not None
    for line in proc.stdout:
        out.append(line)
        on_line(line.rstrip())
    return proc.wait(), "".join(out)


def acquire(device: str, target: Path, case: str, examiner: str, description: str,
            progress: Callable[[int], None] = lambda pct: None,
            stream: Callable[..., tuple[int, str]] = _stream,
            verify_progress: Callable[[int], None] = lambda pct: None) -> ImageResult:
    target.parent.mkdir(parents=True, exist_ok=True)

    def watcher(report: Callable[[int], None]) -> Callable[[str], None]:
        last = [-1]

        def on_line(line: str) -> None:
            m = PROGRESS.search(line)
            if m and "Status" in line:
                pct = int(m.group(1))
                if pct != last[0]:
                    last[0] = pct
                    report(pct)
        return on_line

    rc, out = stream(acquire_argv(device, target, case, examiner, description), watcher(progress))
    m = SHA256.search(out)
    if rc != 0 or not m:
        return ImageResult(device, str(target), "", False, f"ewfacquire failed (exit {rc})")
    acquired = m.group(1).lower()
    rc, vout = stream(verify_argv(target), watcher(verify_progress))
    vm = SHA256.search(vout)
    ok = rc == 0 and vm is not None and vm.group(1).lower() == acquired
    detail = "image verified: hash of the stored data matches the acquisition hash" if ok \
        else f"verification failed (exit {rc})"
    return ImageResult(device, str(target), acquired, ok, detail)
