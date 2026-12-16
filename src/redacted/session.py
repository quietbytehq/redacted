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
from . import collect as C
from . import imaging
from . import live as L
from .custody import CustodyLog, verify
from .devices import Device, Role, classify, live_paths, read_lsblk, subjects
from .dossier import Confidence, Dossier
from .evidence import LABEL as EVIDENCE_LABEL
from .evidence import EvidenceDrive, EvidenceError, candidates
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

    def running_image(self) -> Path | None:
        return L.running_image(self.sysroot)

    def mounts(self, devices: list[Device], on_skip) -> dict[str, Path]:
        return mount_subjects(devices, self.mount_base, self.mount_runner, on_skip)

    def unmount(self, mounts: dict[str, Path]) -> None:
        for target in mounts.values():
            subprocess.run(["umount", str(target)], capture_output=True)

    def attach_evidence(self, device: Device, session: "Session") -> EvidenceDrive:
        return EvidenceDrive.attach(device, session.devices, session.case, session.log, self.ops)

    def image(self, device: str, target: Path, case: str, examiner: str, description: str,
              progress) -> imaging.ImageResult:
        return imaging.acquire(device, target, case, examiner, description, progress)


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
        self.operator = operator
        self.evidence: EvidenceDrive | None = None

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

        # A prepared evidence drive is never mounted or examined as a subject.
        examined = []
        for d in self.devices:
            if d.label.upper() == EVIDENCE_LABEL:
                self.log.append("evidence_candidate", f"{d.path} labelled {EVIDENCE_LABEL}: not examined")
                self.emit("ok", f"{d.path:<14} evidence drive candidate ({EVIDENCE_LABEL}), not examined")
            else:
                examined.append(d)
        self._find_boot_medium(examined)
        examined = [d for d in examined if d.role is Role.SUBJECT]
        self.mounts = self.backend.mounts(examined, skipped)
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

    def _find_boot_medium(self, devices: list[Device]) -> None:
        """Mark the Redacted stick LIVE when its image matches the one running.

        Only ISO 9660 subjects are tried. A match needs the same squashfs size and
        sampled SHA-256; the stick stays locked read-only either way."""
        isos = [d for d in devices if d.role is Role.SUBJECT and d.fstype == "iso9660"]
        running = self.backend.running_image() if isos else None
        if running is None:
            return
        for d in isos:
            if d.role is not Role.SUBJECT:
                continue
            m = self.backend.mounts([d], lambda *_: None)
            try:
                match = any(L.same_image(root, running) for root in m.values())
            finally:
                self.backend.unmount(m)
            if match:
                self.devices = classify(self.devices, evidence=[x.path for x in self.devices
                                                                if x.role is Role.EVIDENCE],
                                        live=live_paths(self.devices) + [d.path])
                root = next(x for x in self.devices if x.path == d.path)
                while root.parent:
                    root = next(x for x in self.devices if x.path == root.parent)
                self.log.append("boot_medium", f"{root.path} {root.model} serial {root.serial or 'n/a'}: "
                                               "carries the running Redacted image; not examined")
                self.emit("ok", f"{root.path:<14} Redacted boot stick, not examined")

    # --- evidence -------------------------------------------------------------

    def evidence_candidates(self) -> list[Device]:
        return candidates(self.devices)

    def rescan(self) -> bool:
        """Re-read devices (e.g. evidence drive plugged in after boot). New disks are
        subjects until chosen: they are locked and lock-tested like the rest."""
        ev = [d.path for d in self.devices if d.role is Role.EVIDENCE]
        known = {d.path for d in self.devices}
        devices = classify(self.backend.read_devices(), evidence=ev, live=live_paths(self.devices))
        new = [d for d in devices if d.path not in known]
        lock(devices, self.backend.ops)
        try:
            verify_all([d for d in devices if d.path not in known or d.role is Role.SUBJECT], self.backend.ops)
        except GuardBreach as exc:
            self.breach = exc
            self.log.append("write_guard_breach", str(exc))
            self.emit("breach", str(exc))
            return False
        self.devices = devices
        if new:
            self.log.append("devices_added", ", ".join(f"{d.path} {d.label}".strip() for d in new))
            self.emit("ok", f"new device(s) locked and verified: {', '.join(d.path for d in new)}")
        return True

    def attach_evidence(self, device: Device) -> EvidenceDrive:
        self.emit("step", "UNSEALING EVIDENCE DRIVE")
        drive = self.backend.attach_evidence(device, self)
        drive.adopt_log(self.log)
        self.evidence = drive
        drive.write_text("dossier.json", json.dumps(self.dossier.to_dict(), indent=2), self.log, "dossier_saved")
        free = drive.free_bytes()
        self.emit("ok", f"evidence drive {device.path} ready: case folder {drive.case_dir.name}, "
                        f"{free / 2**30:,.1f} GiB free")
        return drive

    def collect(self) -> dict[str, int]:
        """Targeted collection plus triage from every read-only subject mount."""
        if not self.evidence:
            raise EvidenceError("choose the evidence drive first")
        self.emit("step", "COLLECTING ARTIFACTS")
        counts = {"files": 0, "bytes": 0, "notes": 0, "skipped": 0}
        per_fs: dict[str, C.Triage] = {}
        for dev, root in self.mounts.items():
            tag = C.safe_tag(dev)
            plan = C.Plan()
            for collector in (C.esxi, C.vms, C.windows, C.linux):
                collector(plan, root, tag)
            seen = set()
            if plan.items:
                total = len({d for _, d in plan.items})
                self.emit("ok", f"{dev:<14} copying {total} file(s)")
            for src, dest in plan.items:
                if dest in seen:
                    continue
                seen.add(dest)
                try:
                    r = self.evidence.copy(src, dest, self.log, f"{dev}:{src.relative_to(root)}")
                    counts["files"] += 1
                    counts["bytes"] += r.size
                except (OSError, EvidenceError) as exc:
                    counts["skipped"] += 1
                    self.log.append("collect_failed", f"{dev}:{src.relative_to(root)}: {exc}")
            for note in plan.notes:
                counts["skipped"] += 1
                self.log.append("collect_skipped", note)
            if plan.items:
                self.emit("ok", f"{dev:<14} {len(seen)} file(s) collected")

            self.emit("ok", f"{dev:<14} triage: scanning file names and modification times")
            t = C.triage(root, progress=lambda n, dev=dev: self.emit("ok", f"{dev:<14} ... {n:,} files scanned"))
            self.emit("ok", f"{dev:<14} triage done: {t.files:,} files scanned")
            per_fs[dev] = t
            for p, _st in t.notes[:200]:
                try:
                    self.evidence.copy(p, f"{tag}/ransom-notes/{p.relative_to(root)}", self.log,
                                       f"{dev}:{p.relative_to(root)}")
                    counts["notes"] += 1
                except (OSError, EvidenceError):
                    pass
            if t.notes:
                names = ", ".join(f"{n} x{c}" for n, c in t.note_names())
                self.dossier.add("encryption", "ransom_note",
                                 f"{len(t.notes)} ransom note(s) on {dev}: {names}",
                                 Confidence.HIGH, "file name and ransom wording in the text")
                self.emit("warn", f"{dev:<14} {len(t.notes)} RANSOM NOTE(S) FOUND: {names}")
            top = C.busiest(t.hours, 1)
            if top:
                self.dossier.add("note", "busiest_hour", f"{dev}: {top[0][1]} files modified in {top[0][0]} UTC",
                                 Confidence.MEDIUM, "file modification times")

        self.evidence.write_text("timeline.csv", C.timeline_csv(per_fs), self.log, "timeline_written")
        self.evidence.write_text("dossier.json", json.dumps(self.dossier.to_dict(), indent=2), self.log,
                                 "dossier_saved")
        self.emit("done", f"COLLECTION COMPLETE: {counts['files']} files ({counts['bytes'] / 2**20:,.1f} MiB), "
                          f"{counts['notes']} ransom note(s), {counts['skipped']} skipped")
        return counts

    def image(self, device: Device, allow_small_drive: bool = False) -> imaging.ImageResult:
        """Full E01 image of one subject disk onto the evidence drive."""
        if not self.evidence:
            raise EvidenceError("choose the evidence drive first")
        if device.role is not Role.SUBJECT:
            raise EvidenceError(f"{device.path} is not a subject disk")
        free = self.evidence.free_bytes()
        if free < device.size and not allow_small_drive:
            raise EvidenceError(f"evidence drive has {free / 2**30:,.1f} GiB free, {device.path} is "
                                f"{device.size / 2**30:,.1f} GiB; confirm to try anyway (compression may help)")
        name = C.safe_tag(device.path)
        target = self.evidence.case_dir / "images" / name / name
        self.emit("step", f"IMAGING {device.path} ({device.size / 2**30:,.1f} GiB)")
        self.log.append("image_started", f"{device.path} {device.model} serial {device.serial or 'n/a'} "
                                         f"-> images/{name}/{name}.E01")
        last = [-10]

        def progress(pct: int) -> None:
            if pct >= last[0] + 5 or pct == 100:
                last[0] = pct
                self.emit("ok", f"{device.path:<14} imaging {pct}%")

        r = self.backend.image(device.path, target, self.case, self.operator,
                               f"{device.model or 'disk'} serial {device.serial or 'n/a'}", progress)
        if r.verified:
            self.log.append("image_verified", f"{device.path}: {r.detail}",
                            artifact=f"images/{name}/{name}.E01", artifact_sha256=r.sha256)
            self.emit("done", f"IMAGE VERIFIED: {device.path} sha256 {r.sha256}")
        else:
            self.log.append("image_failed", f"{device.path}: {r.detail}")
            self.emit("breach", f"IMAGE FAILED: {device.path}: {r.detail}")
        return r

    def close(self):
        """End the session. Returns the custody verification, taken before the
        evidence drive is unmounted (the log lives on it by then)."""
        if self.mounts and not self.backend.demo:
            self.backend.unmount(self.mounts)
        self.log.append("session_end", "operator closed the session")
        if self.evidence and not self.backend.demo:
            self.log.append("evidence_detached", f"{self.evidence.device.path} synced and unmounted")
        result = verify(self.log.path)
        if self.evidence and not self.backend.demo:
            self.evidence.detach(self.log, record=False)
        return result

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
    {"name": "sdd", "path": "/dev/sdd", "type": "disk", "size": 4_000_000_000_000, "rm": False, "tran": "usb",
     "model": "Evidence SSD", "serial": "EV0001", "children": [
        {"name": "sdd1", "path": "/dev/sdd1", "type": "part", "size": 4_000_000_000_000,
         "fstype": "exfat", "label": "REDACTED-EV"}]},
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

        def attach_evidence(self, device, session):
            # demo: a folder stands in for the drive; nothing is unlocked or mounted
            classify(session.devices, evidence=[device.path], live=live_paths(session.devices))
            root = base / "evidence"
            root.mkdir(exist_ok=True)
            drive = EvidenceDrive(device, root, session.case)
            drive.case_dir.mkdir(parents=True, exist_ok=True)
            session.log.append("evidence_mounted", f"{device.path} -> {root} (DEMO DATA)")
            return drive

        def image(self, device, target, case, examiner, description, progress):
            target.parent.mkdir(parents=True, exist_ok=True)
            Path(f"{target}.E01").write_bytes(b"EVF demo image")
            for pct in (0, 25, 50, 75, 100):
                progress(pct)
            return imaging.ImageResult(device, str(target), "0" * 64, True,
                                       "demo: no real image was made")

    return Demo(
        read_devices=lambda: parse_lsblk(json.dumps(DEMO_LSBLK)),
        ops=DemoOps({"/dev/sdb1"} if breach else None),
        probe_runner=lambda argv: DEMO_DMI.get(argv[-1], ""),
        sysroot=base / "sys",
        mount_base=base / "subject",
        demo=True,
    )
