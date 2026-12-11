"""Disk layout, filesystem signatures, encryption headers and SMART identity.

SMART is read with ``smartctl -i -H`` only: identity and overall health.
Self-tests are never started.
"""

from __future__ import annotations

import json

from ..devices import Device, Role
from ..dossier import Confidence, Dossier

ENCRYPTED = {"crypto_LUKS": "LUKS", "BitLocker": "BitLocker"}
LAYOUT = {
    "linux_raid_member": "Linux md RAID member",
    "LVM2_member": "LVM physical volume",
    "zfs_member": "ZFS pool member",
    "VMFS_volume_member": "VMFS datastore",
    "refs": "ReFS volume (reported only)",
}


def gib(n: int) -> str:
    return f"{n / 2**30:,.1f} GiB"


def parse_smart(text: str) -> dict:
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return {}
    out = {
        "model": data.get("model_name") or data.get("scsi_model_name") or "",
        "serial": data.get("serial_number") or "",
        "firmware": data.get("firmware_version") or "",
    }
    status = data.get("smart_status", {})
    if "passed" in status:
        out["health"] = "PASSED" if status["passed"] else "FAILED"
    return out


def probe(dossier: Dossier, devices: list[Device], runner) -> None:
    for d in devices:
        if d.role is not Role.SUBJECT:
            continue
        if d.is_whole_disk:
            smart = parse_smart(runner(["smartctl", "-i", "-H", "--json", d.path]))
            model = smart.get("model") or d.model or "unknown model"
            serial = smart.get("serial") or d.serial or "no serial"
            desc = f"{d.path} {model} ({serial}) {gib(d.size)}"
            if d.pttype:
                desc += " " + {"gpt": "GPT", "dos": "MBR"}.get(d.pttype, d.pttype)
            if smart.get("health"):
                desc += f" SMART {smart['health']}"
            dossier.add("disk", "disk", desc, Confidence.HIGH, "lsblk + smartctl -i -H")
            continue
        if d.fstype in ENCRYPTED:
            dossier.add("encryption", "volume", f"{d.path} {ENCRYPTED[d.fstype]}", Confidence.HIGH, "blkid")
        elif d.fstype == "VMFS_volume_member":
            dossier.add("disk", "datastore", d.label or d.path, Confidence.HIGH, f"VMFS label on {d.path}")
        elif d.fstype in LAYOUT:
            dossier.add("disk", "layout", f"{d.path} {LAYOUT[d.fstype]}", Confidence.HIGH, "blkid")
        if d.fstype:
            label = f' "{d.label}"' if d.label else ""
            dossier.add("disk", "filesystem", f"{d.path} {d.fstype}{label} {gib(d.size)}",
                        Confidence.HIGH, "blkid")
