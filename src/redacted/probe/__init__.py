"""Passive probing: build the Subject Dossier without writing anything.

Every command here only reads. Commands run through a ``Runner`` so tests can
replace them with recorded output.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Callable, Protocol

from ..devices import Device, Role
from ..dossier import Dossier
from ..mounts import Kind, plan_for


class Runner(Protocol):
    def __call__(self, argv: list[str]) -> str: ...


def run(argv: list[str]) -> str:
    """Run a read-only command and return stdout ('' if it fails)."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def mount_subjects(devices: list[Device], base: Path, runner: Callable[[list[str]], int] | None = None,
                   on_skip: Callable[[Device, str], None] | None = None) -> dict[str, Path]:
    """Mount each subject filesystem read-only under ``base``. Returns {device: mountpoint}."""
    def default_runner(argv: list[str]) -> int:
        return subprocess.run(argv, capture_output=True, timeout=300).returncode

    runner = runner or default_runner
    mounted: dict[str, Path] = {}
    for d in devices:
        if d.role is not Role.SUBJECT or not d.fstype:
            continue
        target = base / d.name
        plan = plan_for(d.fstype, d.path, str(target))
        if plan.kind in (Kind.REPORT, Kind.LOCKED, Kind.ZFS):
            if on_skip:
                on_skip(d, plan.note)
            continue
        target.mkdir(parents=True, exist_ok=True)
        if runner(plan.argv) == 0:
            mounted[d.path] = target
        elif d.fstype in ("VMFS_volume_member", "vmfs") and runner(["vmfs-fuse", d.path, str(target)]) == 0:
            mounted[d.path] = target      # VMFS 3/5 fallback
        elif on_skip:
            on_skip(d, "mount failed")
    return mounted


def probe_all(dossier: Dossier, devices: list[Device], mounts: dict[str, Path],
              runner: Runner = run, sysroot: Path = Path("/")) -> Dossier:
    from . import disks, hardware, os_detect, vdisks

    hardware.probe(dossier, runner, sysroot)
    disks.probe(dossier, devices, runner)
    for dev, root in mounts.items():
        os_detect.probe(dossier, root, dev)
        vdisks.probe(dossier, root, dev)
    os_detect.conclude(dossier)
    return dossier
