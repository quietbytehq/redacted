"""Recognise the boot medium after ``toram``.

With ``toram`` the live image is copied into RAM and the boot stick is
unmounted, so nothing in lsblk marks it as ours. The running root filesystem is
a loop device backed by ``filesystem.squashfs``; a candidate stick is the boot
medium only if the squashfs on it has the same size and the same SHA-256 over
three 4 MiB samples (start, middle, end). Anything less stays a subject.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

SQUASHFS = "live/filesystem.squashfs"
SAMPLE = 4 << 20


def running_image(sysroot: Path = Path("/")) -> Path | None:
    """The squashfs file backing the running root filesystem, if any."""
    for bf in sorted((sysroot / "sys/block").glob("loop*/loop/backing_file")):
        try:
            target = Path(bf.read_text().strip())
        except OSError:
            continue
        if target.name == "filesystem.squashfs":
            real = sysroot / str(target).lstrip("/")
            if real.is_file():
                return real
    return None


def _samples(path: Path, size: int) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for off in sorted({0, max(0, size // 2 - SAMPLE // 2), max(0, size - SAMPLE)}):
            f.seek(off)
            h.update(f.read(SAMPLE))
    return h.hexdigest()


def same_image(candidate_root: Path, running: Path | None) -> bool:
    """True if the filesystem mounted at ``candidate_root`` carries the running image."""
    if running is None:
        return False
    other = candidate_root / SQUASHFS
    try:
        if not other.is_file() or other.is_symlink():
            return False
        size = running.stat().st_size
        if other.stat().st_size != size or size == 0:
            return False
        return _samples(other, size) == _samples(running, size)
    except OSError:
        return False
