"""Enumerate block devices and classify each one.

Roles:
  live      the medium Redacted booted from (and its partitions)
  evidence  the drive the operator chose for output (and its partitions)
  system    loop, zram and ram devices created by the live system itself
  subject   everything else: the machine under examination

Anything that is not positively identified as live, evidence or system is a
subject. The default is always the safe one.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable

LSBLK_COLUMNS = "NAME,PATH,TYPE,SIZE,RO,RM,TRAN,FSTYPE,LABEL,UUID,PTTYPE,MOUNTPOINTS,MODEL,SERIAL"
LIVE_MOUNTS = ("/run/live/medium", "/lib/live/mount/medium")


class Role(str, Enum):
    LIVE = "live"
    EVIDENCE = "evidence"
    SYSTEM = "system"
    SUBJECT = "subject"


@dataclass
class Device:
    name: str
    path: str
    type: str
    size: int
    ro: bool
    removable: bool
    fstype: str = ""
    label: str = ""
    uuid: str = ""
    pttype: str = ""
    model: str = ""
    serial: str = ""
    transport: str = ""
    mountpoints: list[str] = field(default_factory=list)
    parent: str | None = None
    role: Role = Role.SUBJECT

    @property
    def is_whole_disk(self) -> bool:
        return self.parent is None


def _flatten(nodes: Iterable[dict[str, Any]], parent: str | None = None) -> list[Device]:
    out: list[Device] = []
    for n in nodes:
        dev = Device(
            name=n.get("name", ""),
            path=n.get("path") or f"/dev/{n.get('name', '')}",
            type=n.get("type", ""),
            size=int(n.get("size") or 0),
            ro=bool(n.get("ro")),
            removable=bool(n.get("rm")),
            fstype=n.get("fstype") or "",
            label=n.get("label") or "",
            uuid=n.get("uuid") or "",
            pttype=n.get("pttype") or "",
            model=(n.get("model") or "").strip(),
            serial=(n.get("serial") or "").strip(),
            transport=n.get("tran") or "",
            mountpoints=[m for m in (n.get("mountpoints") or []) if m],
            parent=parent,
        )
        out.append(dev)
        out.extend(_flatten(n.get("children") or [], parent=dev.path))
    return out


def parse_lsblk(text: str) -> list[Device]:
    return _flatten(json.loads(text).get("blockdevices", []))


def read_lsblk() -> list[Device]:
    out = subprocess.run(["lsblk", "--json", "--bytes", "-o", LSBLK_COLUMNS],
                         check=True, capture_output=True, text=True).stdout
    return parse_lsblk(out)


def _root_of(dev: Device, by_path: dict[str, Device]) -> Device:
    while dev.parent and dev.parent in by_path:
        dev = by_path[dev.parent]
    return dev


def classify(devices: list[Device], evidence: Iterable[str] = (), live: Iterable[str] = ()) -> list[Device]:
    """Assign a role to every device. Mutates and returns the list.

    ``live`` names devices already proven to be the boot medium (see
    ``live.same_image``); they keep the LIVE role across rescans.
    """
    by_path = {d.path: d for d in devices}
    evidence_roots = {_root_of(by_path[p], by_path).path for p in evidence if p in by_path}
    live_roots = {
        _root_of(d, by_path).path
        for d in devices
        if any(m in LIVE_MOUNTS for m in d.mountpoints)
    } | {_root_of(by_path[p], by_path).path for p in live if p in by_path}
    overlap = live_roots & evidence_roots
    if overlap:
        raise ValueError(f"evidence drive cannot be the live medium: {sorted(overlap)}")

    # With `toram` the image is copied to RAM and the boot stick is no longer
    # mounted; it falls through to SUBJECT (locked read-only) until the session
    # proves it is the boot medium by comparing images. An optical drive that is not the live medium (sr*)
    # is also a subject.
    for d in devices:
        root = _root_of(d, by_path).path
        if root in live_roots:
            d.role = Role.LIVE
        elif root in evidence_roots:
            d.role = Role.EVIDENCE
        elif d.name.startswith(("loop", "zram", "ram")):
            d.role = Role.SYSTEM
        else:
            d.role = Role.SUBJECT
    return devices


def live_paths(devices: list[Device]) -> list[str]:
    return [d.path for d in devices if d.role is Role.LIVE]


def subjects(devices: list[Device]) -> list[Device]:
    return [d for d in devices if d.role is Role.SUBJECT]
