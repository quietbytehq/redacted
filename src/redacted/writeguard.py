"""Write guard: lock subject disks read-only at the block layer and prove it.

The self-test makes a *real* write attempt that can never change data:

1. ``BLKROGET`` must report the device read-only.
2. The device is opened for writing. Linux allows this even on a read-only
   device, so an open that is refused (EACCES/EPERM/EROFS) also counts as a pass.
3. A **zero-byte** ``write()`` is issued. On a read-only block device the
   kernel rejects it with EPERM before looking at the length. On a writable
   device it returns 0 and writes nothing. So a pass proves the lock, and a
   failure is detected without altering a single byte.

Verified on Linux 6.18 with a loop device: open allowed, write(b"") -> EPERM,
image SHA-256 unchanged. The QEMU proof re-checks this on every release.
"""

from __future__ import annotations

import array
import errno
import fcntl
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from .devices import Device, Role

BLKROSET = 0x125D
BLKROGET = 0x125E
REFUSED = {errno.EPERM, errno.EACCES, errno.EROFS}
# No medium in the drive (empty floppy, card reader, virtual media slot): nothing
# can be written to it. If a medium is inserted later, udev locks it on arrival.
NO_MEDIUM = {errno.ENXIO, errno.ENOMEDIUM}
STATE_DIR = Path("/run/redacted")


class GuardBreach(RuntimeError):
    """A subject disk is writable. The session must stop."""

    def __init__(self, failures: list["TestResult"]):
        self.failures = failures
        names = ", ".join(f.device for f in failures)
        super().__init__(f"WRITE GUARD BREACH: subject disk(s) writable: {names}")


@dataclass(frozen=True)
class TestResult:
    device: str
    ok: bool
    stage: str      # flag | open | write | error
    detail: str


class BlockOps:
    """Thin wrapper over the kernel calls, replaceable in tests."""

    def get_ro(self, path: str) -> bool:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            buf = array.array("i", [0])
            fcntl.ioctl(fd, BLKROGET, buf, True)
            return bool(buf[0])
        finally:
            os.close(fd)

    def set_ro(self, path: str, ro: bool) -> None:
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            fcntl.ioctl(fd, BLKROSET, array.array("i", [1 if ro else 0]))
        finally:
            os.close(fd)

    def open_write(self, path: str) -> int:
        return os.open(path, os.O_WRONLY | os.O_CLOEXEC)

    def write_empty(self, fd: int) -> int:
        return os.write(fd, b"")

    def close(self, fd: int) -> None:
        os.close(fd)


def self_test(path: str, ops: BlockOps | None = None) -> TestResult:
    ops = ops or BlockOps()
    try:
        if not ops.get_ro(path):
            return TestResult(path, False, "flag", "kernel reports the device writable")
    except OSError as exc:
        if exc.errno in NO_MEDIUM:
            return TestResult(path, True, "nomedium", "no medium in the drive (nothing to write to)")
        return TestResult(path, False, "error", f"cannot read ro flag: {exc.strerror}")

    try:
        fd = ops.open_write(path)
    except OSError as exc:
        if exc.errno in NO_MEDIUM:
            return TestResult(path, True, "nomedium", "no medium in the drive (nothing to write to)")
        if exc.errno in REFUSED:
            return TestResult(path, True, "open", f"open for write refused ({errno.errorcode[exc.errno]})")
        return TestResult(path, False, "error", f"unexpected open error: {exc.strerror}")

    try:
        try:
            ops.write_empty(fd)
        except OSError as exc:
            if exc.errno in REFUSED:
                return TestResult(path, True, "write", f"write refused ({errno.errorcode[exc.errno]})")
            return TestResult(path, False, "error", f"unexpected write error: {exc.strerror}")
        return TestResult(path, False, "write", "zero-byte write accepted (no data was written)")
    finally:
        ops.close(fd)


def lock(devices: Iterable[Device], ops: BlockOps | None = None) -> None:
    ops = ops or BlockOps()
    for d in devices:
        if d.role is Role.SUBJECT:
            try:
                ops.set_ro(d.path, True)
            except OSError:
                pass  # the self-test reports it


def verify_all(devices: Iterable[Device], ops: BlockOps | None = None,
               log: Callable[[TestResult], None] | None = None) -> list[TestResult]:
    """Self-test every subject. Raises GuardBreach if any is writable."""
    results = [self_test(d.path, ops) for d in devices if d.role is Role.SUBJECT]
    for r in results:
        if log:
            log(r)
    failures = [r for r in results if not r.ok]
    if failures:
        raise GuardBreach(failures)
    return results


def unlock_evidence(target: Device, devices: list[Device], ops: BlockOps | None = None,
                    state_dir: Path = STATE_DIR) -> list[str]:
    """Make the chosen evidence disk writable. Refuses anything not classified as evidence."""
    if target.role is not Role.EVIDENCE:
        raise PermissionError(f"{target.path} is {target.role.value}, not the evidence drive")
    ops = ops or BlockOps()
    root = target.path if target.parent is None else target.parent
    members = [d for d in devices if d.path == root or d.parent == root]
    if any(d.role is not Role.EVIDENCE for d in members):
        raise PermissionError("evidence disk has members not classified as evidence")
    state_dir.mkdir(parents=True, exist_ok=True)
    unlocked: list[str] = []
    with open(state_dir / "unlocked", "a", encoding="utf-8") as f:
        for d in members:          # register first so udev change events don't re-lock it
            f.write(d.path + "\n")
    for d in members:
        ops.set_ro(d.path, False)
        unlocked.append(d.path)
    return unlocked
