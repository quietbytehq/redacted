"""The evidence drive: the only disk Redacted ever writes to.

Rules:
- Only a filesystem labelled exactly ``REDACTED-EV`` qualifies. The operator
  prepares it beforehand on another machine; Redacted never formats anything,
  so a subject disk can never be chosen by mistake.
- Its whole disk is unlocked (and only it); udev leaves it unlocked from then on.
- Every file copied to it is hashed while it is read from the subject, hashed
  again on the drive, listed in ``manifest.csv`` and recorded in the custody log.
"""

from __future__ import annotations

import csv
import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Callable

from .custody import CustodyLog, sha256_file
from .devices import Device, Role, classify
from .writeguard import BlockOps, unlock_evidence

LABEL = "REDACTED-EV"
MOUNTABLE = {"ext4", "ext3", "ext2", "exfat", "vfat", "xfs", "ntfs"}
CHUNK = 4 << 20


def candidates(devices: list[Device]) -> list[Device]:
    """Partitions (or whole disks) carrying the evidence label, not the live medium."""
    return [d for d in devices
            if d.label.upper() == LABEL and d.fstype in MOUNTABLE and d.role is not Role.LIVE]


@dataclass
class CopyResult:
    source: str
    dest: str
    size: int
    sha256: str


class EvidenceError(RuntimeError):
    pass


class EvidenceDrive:
    def __init__(self, device: Device, root: Path, case: str):
        self.device = device
        self.root = root                       # mountpoint
        self.case_dir = root / case
        self.manifest = self.case_dir / "manifest.csv"

    # --- attach / detach ----------------------------------------------------

    @classmethod
    def attach(cls, device: Device, devices: list[Device], case: str, log: CustodyLog,
               ops: BlockOps | None = None, mount_base: Path = Path("/run/redacted/evidence"),
               run: Callable[[list[str]], int] | None = None,
               state_dir: Path = Path("/run/redacted")) -> "EvidenceDrive":
        if device.label.upper() != LABEL:
            raise EvidenceError(f"{device.path} is not labelled {LABEL}; refusing to write to it")
        if device.role is Role.LIVE:
            raise EvidenceError("the boot medium cannot be the evidence drive")
        run = run or (lambda argv: subprocess.run(argv, capture_output=True).returncode)
        classify(devices, evidence=[device.path], live=[d.path for d in devices if d.role is Role.LIVE])
        unlocked = unlock_evidence(device, devices, ops, state_dir)
        log.append("evidence_unlocked", f"{device.path} ({device.model or 'unknown model'}, "
                                       f"serial {device.serial or 'n/a'}): unlocked {', '.join(unlocked)}")
        mount_base.mkdir(parents=True, exist_ok=True)
        opts = "rw,noatime,nodev,nosuid,noexec"
        if run(["mount", "-o", opts, device.path, str(mount_base)]) != 0:
            raise EvidenceError(f"could not mount {device.path} ({device.fstype})")
        drive = cls(device, mount_base, case)
        drive.case_dir.mkdir(parents=True, exist_ok=True)
        log.append("evidence_mounted", f"{device.path} -> {mount_base}, case folder {drive.case_dir.name}")
        return drive

    def adopt_log(self, log: CustodyLog) -> None:
        """Move the custody log from RAM onto the evidence drive and keep appending there."""
        dest = self.case_dir / "custody.jsonl"
        if log.path != dest:
            shutil.copy2(log.path, dest)
            log.path = dest
            log.append("custody_log_moved", f"custody log continues on the evidence drive: {dest.name}")

    def detach(self, log: CustodyLog, run: Callable[[list[str]], int] | None = None, record: bool = True) -> None:
        run = run or (lambda argv: subprocess.run(argv, capture_output=True).returncode)
        os.sync()
        if record:
            log.append("evidence_detached", f"{self.device.path} synced and unmounted")
            os.sync()
        run(["umount", str(self.root)])

    # --- space --------------------------------------------------------------

    def free_bytes(self) -> int:
        return shutil.disk_usage(self.root).free

    # --- hashed copy ----------------------------------------------------------

    def copy(self, src: Path, rel_dest: str, log: CustodyLog, source_label: str) -> CopyResult:
        """Copy one file from a (read-only) subject mount, hashing on the way, then verify."""
        try:
            st = os.stat(src)
            times = (st.st_atime_ns, st.st_mtime_ns)
        except OSError:
            times = None
        return self.copy_stream(lambda: open(src, "rb"), rel_dest, log, source_label, times)

    def copy_stream(self, opener: Callable[[], BinaryIO], rel_dest: str, log: CustodyLog, source_label: str,
                    times_ns: tuple[int, int] | None = None, limit: int | None = None) -> CopyResult:
        """Copy from any read-only stream (a datastore file, for one), hashing on the way, then verify."""
        dest = self.case_dir / "artifacts" / rel_dest
        dest.parent.mkdir(parents=True, exist_ok=True)
        h = hashlib.sha256()
        size = 0
        fin = opener()
        try:
            with open(dest, "wb") as fout:
                while block := fin.read(CHUNK if limit is None else min(CHUNK, limit - size)):
                    h.update(block)
                    fout.write(block)
                    size += len(block)
                    if limit is not None and size >= limit:
                        break
                fout.flush()
                os.fsync(fout.fileno())
        finally:
            close = getattr(fin, "close", None)
            if close:
                close()
        digest = h.hexdigest()
        if sha256_file(dest) != digest:
            log.append("copy_verify_failed", f"{source_label} -> {rel_dest}", artifact=str(dest),
                       artifact_sha256=None)
            raise EvidenceError(f"copy of {source_label} does not match its source hash")
        if times_ns:
            try:
                os.utime(dest, ns=times_ns)      # keep original times on the copy
            except OSError:
                pass
        self._manifest_row(source_label, rel_dest, size, digest)
        log.append("collected", source_label, artifact=f"artifacts/{rel_dest}", artifact_sha256=digest)
        return CopyResult(source_label, rel_dest, size, digest)

    def write_text(self, name: str, text: str, log: CustodyLog, action: str) -> Path:
        p = self.case_dir / name
        p.write_text(text, encoding="utf-8")
        with open(p, "rb") as f:
            os.fsync(f.fileno())
        log.record_artifact(action, p, name)
        return p

    def _manifest_row(self, source: str, rel: str, size: int, digest: str) -> None:
        new = not self.manifest.exists()
        with open(self.manifest, "a", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            if new:
                w.writerow(["collected_utc", "source", "file", "bytes", "sha256"])
            w.writerow([datetime.now(timezone.utc).isoformat(timespec="seconds"), source,
                        f"artifacts/{rel}", size, digest])
