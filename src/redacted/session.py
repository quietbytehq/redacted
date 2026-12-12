"""One examination session: seal the subject drives, probe, record everything.

The session is independent of the interface. It reports progress through an
``emit(kind, text)`` callback, so the text interface, the plain console and
tests all drive the same code.

kinds: step | ok | warn | breach | finding | done
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

from . import __version__
from .custody import CustodyLog, verify
from .devices import Device, Role, classify, read_lsblk, subjects
from .dossier import Dossier
from .probe import mount_subjects, probe_all
from .probe import run as run_cmd
from .writeguard import BlockOps, GuardBreach, lock, verify_all

Emit = Callable[[str, str], None]
CASE_ROOT = Path("/run/redacted/cases")    # RAM; the evidence drive arrives in v0.2


def default_case_number(now: datetime | None = None) -> str:
    now = now or datetime.now()
    return f"IR-{now:%Y-%m%d}-001"


@dataclass
class Backend:
    """Everything that touches the machine. Replaced by DemoBackend for demos and tests."""
    read_devices: Callable[[], list[Device]] = read_lsblk
    ops: BlockOps = field(default_factory=BlockOps)
    mount_runner: Callable[[list[str]], int] | None = None
    probe_runner: Callable[[list[str]], str] = run_cmd
    sysroot: Path = Path("/")
    mount_base: Path = Path("/run/redacted/subject")
    demo: bool = False

    def mounts(self, devices: list[Device], on_skip) -> dict[str, Path]:
        return mount_subjects(devices, self.mount_base, self.mount_runner, on_skip)

    def unmount(self, mounts: dict[str, Path]) -> None:
        for target in mounts.values():
            subprocess.run(["umount", str(target)], capture_output=True)


class Session:
    def __init__(self, operator: str, case: str, emit: Emit, backend: Backend | None = None,
                 case_root: Path = CASE_ROOT):
        self.backend = backend or Backend()
        self.emit = emit
        self.case = case
        self.case_dir = case_root / case
        self.case_dir.mkdir(parents=True, exist_ok=True)
        self.log = CustodyLog(self.case_dir / "custody.jsonl", operator, case)
        self.dossier = Dossier(case)
        self.devices: list[Device] = []
        self.mounts: dict[str, Path] = {}
        self.breach: GuardBreach | None = None

    # --- phases ------------------------------------------------------------

    def run(self) -> bool:
        """Full sequence. Returns False if the write guard failed (session must stop)."""
        self.emit("step", "INITIALISING EVIDENCE HANDLING PROTOCOL")
        self.log.append("session_start", f"Redacted {__version__} on {platform.release()}"
                        + (" (DEMO DATA)" if self.backend.demo else ""))
        if not self.seal():
            return False
        self.probe()
        return True

    def seal(self) -> bool:
        self.emit("step", "SEALING SUBJECT DRIVES")
        self.devices = classify(self.backend.read_devices())
        subj = subjects(self.devices)
        for d in self.devices:
            if d.role is not Role.SUBJECT and d.is_whole_disk:
                self.emit("ok", f"{d.path:<14} {d.role.value.upper():<8} not a subject")
        lock(self.devices, self.backend.ops)

        def record(r):
            self.log.append("write_guard_test", f"{r.device}: {'PASS' if r.ok else 'FAIL'} {r.detail}")
            state = "NO MEDIUM" if r.stage == "nomedium" else "LOCKED" if r.ok else "WRITABLE"
            self.emit("ok" if r.ok else "breach", f"{r.device:<14} {state}  {r.detail}")

        try:
            verify_all(self.devices, self.backend.ops, log=record)
        except GuardBreach as exc:
            self.breach = exc
            self.log.append("write_guard_breach", str(exc))
            self.emit("breach", str(exc))
            return False
        self.log.append("write_guard_engaged", f"{len(subj)} subject device(s) locked and verified")
        self.emit("ok", f"WRITE GUARD ENGAGED: {len(subj)} subject device(s) locked read-only")
        return True

    def probe(self) -> Dossier:
        self.emit("step", "PROBING SUBJECT SYSTEM")

        def skipped(d: Device, why: str):
            self.log.append("not_mounted", f"{d.path} {d.fstype}: {why}")
            self.emit("warn", f"{d.path:<14} not mounted: {why}")

        self.mounts = self.backend.mounts(self.devices, skipped)
        for dev, target in self.mounts.items():
            self.log.append("mounted_read_only", f"{dev} -> {target}")
            self.emit("ok", f"{dev:<14} mounted read-only")

        self.emit("step", "FINGERPRINTING OPERATING SYSTEM")
        probe_all(self.dossier, self.devices, self.mounts, self.backend.probe_runner, self.backend.sysroot)

        out = self.case_dir / "dossier.json"
        out.write_text(json.dumps(self.dossier.to_dict(), indent=2))
        self.log.record_artifact("dossier_written", out, "dossier.json sha256 recorded")
        self.emit("done", self.dossier.summary())
        return self.dossier

    def close(self) -> None:
        if self.mounts and not self.backend.demo:
            self.backend.unmount(self.mounts)
        self.log.append("session_end", "operator closed the session")

    def verify_log(self):
        return verify(self.log.path)


# --- demo backend: fixed fake machine, clearly labelled -----------------------

class DemoOps(BlockOps):
    def __init__(self, writable: set[str] | None = None):
        self.ro: dict[str, bool] = {}
        self.writable = writable or set()

    def get_ro(self, path):
        return path not in self.writable and self.ro.get(path, False)

    def set_ro(self, path, ro):
        self.ro[path] = ro

    def open_write(self, path):
        return 0

    def write_empty(self, fd):
        raise OSError(1, "Operation not permitted")

    def close(self, fd):
        pass


def _demo_tree(base: Path) -> dict[str, Path]:
    def put(rel, data):
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())

    put("sda5/boot.cfg", "kernelopt=autoPartition=FALSE\nmodules=b.b00 --- s.v00\nbuild=6.7.0-3.139.15160138\n")
    put("sda5/state.tgz", b"\x1f\x8b")
    put("sda2/log/shell.log", "2026-12-08T01:12:44Z shell[2201]: esxcli vm process list\n")
    names = ["App01", "LMS01", "DC01", "FileSrv", "SQL01", "Mail01", "WSUS", "Print01",
             "Backup01", "Web01", "Web02", "HR-App", "Finance01", "Intranet"]
    for i, n in enumerate(names):
        put(f"sda3/{n}/{n}.vmx", f'displayName = "{n}"\n')
        put(f"sda3/{n}/{n}.vmdk", "# Disk DescriptorFile\n")
        if i < 3:
            put(f"sda3/{n}/{n}-flat.vmdk", os.urandom(4096))           # encrypted
        else:
            put(f"sda3/{n}/{n}-flat.vmdk", b"\xeb\x63\x90" + bytes(4093))
    put("sda3/LMS01/LMS01-flat.vmdk.akira", os.urandom(4096))
    return {"/dev/sda5": base / "sda5", "/dev/sda2": base / "sda2", "/dev/sda3": base / "sda3"}


DEMO_LSBLK = {"blockdevices": [
    {"name": "loop0", "path": "/dev/loop0", "type": "loop", "size": 900 << 20, "ro": True,
     "fstype": "squashfs", "mountpoints": ["/run/live/rootfs/filesystem.squashfs"]},
    {"name": "sda", "path": "/dev/sda", "type": "disk", "size": 3_840_000_000_000, "pttype": "gpt",
     "model": "PERC H730P Mini", "serial": "6C81F660D2E8", "children": [
        {"name": "sda2", "path": "/dev/sda2", "type": "part", "size": 4 << 30, "fstype": "vfat",
         "label": "scratch"},
        {"name": "sda3", "path": "/dev/sda3", "type": "part", "size": 3_700_000_000_000,
         "fstype": "VMFS_volume_member", "label": "datastore1"},
        {"name": "sda5", "path": "/dev/sda5", "type": "part", "size": 250 << 20, "fstype": "vfat",
         "label": "BOOTBANK1"}]},
    {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 1_200_000_000_000, "pttype": "gpt",
     "model": "PERC H730P Mini", "serial": "6C81F660D2E9", "children": [
        {"name": "sdb1", "path": "/dev/sdb1", "type": "part", "size": 1_200_000_000_000,
         "fstype": "VMFS_volume_member", "label": "SAN-Backups"}]},
    {"name": "sdc", "path": "/dev/sdc", "type": "disk", "size": 32_000_000_000, "rm": True, "tran": "usb",
     "model": "Redacted Stick", "children": [
        {"name": "sdc1", "path": "/dev/sdc1", "type": "part", "size": 2 << 30, "ro": True,
         "fstype": "iso9660", "label": "REDACTED", "mountpoints": ["/run/live/medium"]}]},
]}

DEMO_DMI = {
    "system-manufacturer": "Dell Inc.", "system-product-name": "PowerEdge R730",
    "system-serial-number": "DEMO000", "bios-vendor": "Dell Inc.", "bios-version": "2.17.0",
    "bios-release-date": "03/13/2023", "processor-version": "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
}


def demo_backend(breach: bool = False) -> Backend:
    from .devices import parse_lsblk

    base = Path(tempfile.mkdtemp(prefix="redacted-demo-"))
    mounts = _demo_tree(base / "subject")
    put = base / "sys/proc/meminfo"
    put.parent.mkdir(parents=True)
    put.write_text("MemTotal:       263921588 kB\n")
    nic = base / "sys/sys/class/net/eno1/address"
    nic.parent.mkdir(parents=True)
    nic.write_text("18:66:da:00:00:01\n")

    class Demo(Backend):
        def mounts(self, devices, on_skip):
            for d in devices:
                if d.role is Role.SUBJECT and d.fstype and d.path not in mounts:
                    on_skip(d, "not included in the demo data")
            return dict(mounts)

    return Demo(
        read_devices=lambda: parse_lsblk(json.dumps(DEMO_LSBLK)),
        ops=DemoOps({"/dev/sdb1"} if breach else None),
        probe_runner=lambda argv: DEMO_DMI.get(argv[-1], ""),
        sysroot=base / "sys",
        mount_base=base / "subject",
        demo=True,
    )
