"""Read-only mount plans for every filesystem Redacted understands.

This module only *builds* commands; it never runs them. Every plan is
checked by :func:`assert_read_only` so a writable option cannot slip in.
The block device itself must already be set read-only by the write guard;
these options are a second layer that also stops journal and log replay.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Kind(str, Enum):
    KERNEL = "kernel"      # mount -t <fs> -o <opts>
    FUSE = "fuse"          # a read-only FUSE driver
    ZFS = "zfs"            # zpool import -o readonly=on
    REPORT = "report"      # detected and reported only, never mounted
    LOCKED = "locked"      # encrypted: needs a user-supplied key


@dataclass(frozen=True)
class Plan:
    fstype: str
    kind: Kind
    argv: list[str] = field(default_factory=list)
    note: str = ""


# fstype as reported by blkid -> (kind, mount type or helper, options)
_KERNEL: dict[str, tuple[str, str]] = {
    "ext2": ("ext2", "ro,noload,noexec,nodev,nosuid"),
    "ext3": ("ext3", "ro,noload,noexec,nodev,nosuid"),
    "ext4": ("ext4", "ro,noload,noexec,nodev,nosuid"),
    "xfs": ("xfs", "ro,norecovery,noexec,nodev,nosuid"),
    "btrfs": ("btrfs", "ro,rescue=nologreplay,noexec,nodev,nosuid"),
    "ntfs": ("ntfs3", "ro,noexec,nodev,nosuid"),
    "vfat": ("vfat", "ro,noexec,nodev,nosuid"),
    "exfat": ("exfat", "ro,noexec,nodev,nosuid"),
    "hfsplus": ("hfsplus", "ro,noexec,nodev,nosuid"),
    "ufs": ("ufs", "ro,ufstype=ufs2,noexec,nodev,nosuid"),
    "iso9660": ("iso9660", "ro,noexec,nodev,nosuid"),
}

_FUSE: dict[str, list[str]] = {
    "VMFS_volume_member": ["vmfs6-fuse"],   # tried first; falls back to vmfs-fuse for VMFS 3/5
    "vmfs": ["vmfs6-fuse"],
    "apfs": ["apfs-fuse", "-o", "ro"],
}

_REPORT = {
    "refs": "ReFS has no reliable Linux reader; reported only.",
    "linux_raid_member": "Assembled read-only by mdadm, then the array is probed.",
    "LVM2_member": "Activated read-only by LVM, then each volume is probed.",
    "swap": "Swap partition: never activated.",
}

_LOCKED = {
    "crypto_LUKS": "LUKS",
    "BitLocker": "BitLocker",
    "FileVault": "FileVault",
}

WRITE_OPTIONS = {"rw", "remount", "recovery", "load", "force", "-f", "--force", "-w", "--rw"}


def plan_for(fstype: str, device: str, target: str) -> Plan:
    if fstype in _KERNEL:
        mtype, opts = _KERNEL[fstype]
        plan = Plan(fstype, Kind.KERNEL, ["mount", "-t", mtype, "-o", opts, device, target])
    elif fstype in _FUSE:
        helper = _FUSE[fstype]
        plan = Plan(fstype, Kind.FUSE, [*helper, device, target],
                    "Read-only by design.")
    elif fstype == "zfs_member":
        plan = Plan(fstype, Kind.ZFS,
                    ["zpool", "import", "-N", "-o", "readonly=on", "-R", target, "-d", device],
                    "Pool imported read-only and not mounted until chosen. Never uses -f.")
    elif fstype in _LOCKED:
        plan = Plan(fstype, Kind.LOCKED, [],
                    f"{_LOCKED[fstype]} encrypted volume: detected and reported. "
                    "Opened read-only only with a key you supply.")
    else:
        plan = Plan(fstype, Kind.REPORT, [],
                    _REPORT.get(fstype, f"Unknown filesystem '{fstype or 'none'}': reported only."))
    assert_read_only(plan)
    return plan


def assert_read_only(plan: Plan) -> None:
    """Raise if a plan could mount anything writable."""
    tokens = set(plan.argv)
    for t in plan.argv:
        tokens.update(t.split(","))
    bad = tokens & WRITE_OPTIONS
    if bad:
        raise ValueError(f"write option {sorted(bad)} in plan for {plan.fstype}")
    if plan.kind is Kind.KERNEL:
        opts = plan.argv[plan.argv.index("-o") + 1].split(",")
        if "ro" not in opts:
            raise ValueError(f"kernel mount for {plan.fstype} lacks 'ro'")
    if plan.kind is Kind.ZFS and "readonly=on" not in plan.argv:
        raise ValueError("zpool import without readonly=on")


def mdadm_assemble_argv(md: str, members: list[str]) -> list[str]:
    return ["mdadm", "--assemble", "--readonly", md, *members]


def lvm_activate_argv(vg: str) -> list[str]:
    return ["vgchange", "--activate", "y", "--readonly", "--config",
            "activation{read_only_volume_list=[\"*\"]}", vg]


def known_fstypes() -> list[str]:
    return sorted({*_KERNEL, *_FUSE, "zfs_member", *_LOCKED, *_REPORT})
