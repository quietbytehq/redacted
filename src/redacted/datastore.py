"""Read VMFS 5 and VMFS 6 datastores straight from the locked block device.

Uses Fox-IT's dissect.vmfs (AGPL-3.0, bundled unmodified as a separate
component) instead of vmfs-tools, which failed on a real VMFS 5 datastore in
the field ("FSInfo: invalid magic number"). Nothing is mounted: the device is
opened O_RDONLY and parsed in Python, so the write guard and this module are
two independent reasons nothing can be written.

When no reader can open a datastore, :func:`raw_sweep` scans its raw bytes
for file names and ransom-note text, so the operator still learns what was
on it and whether it was hit.
"""

from __future__ import annotations

import io
import math
import os
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import BinaryIO, Callable, Iterator

MAX_ENTRIES = 500_000
MAX_DEPTH = 16
SAMPLE = 64 << 10
HIGH_ENTROPY = 7.5

# Files worth copying from a datastore: small VM configuration and logs, never disk data.
COLLECT = re.compile(r"(\.vmx|\.vmxf|\.vmsd|\.nvram|\.vmsn|\.log|\.hlog|\.vmtx|\.vmdk|\.vmx\.lck)$|"
                     r"(^vmware(-\d+)?\.log$)", re.I)
COLLECT_MAX = 64 << 20         # a .vmsn holding memory can be large; descriptors and logs are small
DESCRIPTOR_MAX = 1 << 20       # a .vmdk this small is a descriptor, not disk data
DISK_DATA = re.compile(r"(-flat|-delta|-sesparse|-ctk|-rdm|-rdmp|-\d{6})\.vmdk$", re.I)
SYSTEM_FILE = re.compile(r"^\.[a-z0-9]{2,4}\.sf$", re.I)
KNOWN_EXT = (".vmx", ".vmxf", ".vmsd", ".vmsn", ".vmss", ".nvram", ".vmdk", ".log", ".vswp", ".hlog",
             ".vmem", ".vmtx", ".lck", ".iso", ".ovf", ".mf", ".scoreboard", ".vmx~", ".vmx.lck")


class DatastoreError(RuntimeError):
    pass


@dataclass
class Entry:
    path: str                  # "/VM01/VM01.vmx"
    size: int
    mtime: float | None
    is_dir: bool


@dataclass
class DiskSample:
    path: str
    size: int
    entropy: float
    zeros: float               # fraction of zero bytes in the samples
    kind: str                  # flat | sparse | descriptor | unknown

    @property
    def looks_encrypted(self) -> bool:
        return self.kind in ("flat", "unknown") and self.entropy >= HIGH_ENTROPY and self.zeros < 0.01


@dataclass
class Survey:
    version: str = ""
    label: str = ""
    entries: list[Entry] = field(default_factory=list)
    vms: dict[str, str] = field(default_factory=dict)          # vmx path -> displayName
    disks: list[DiskSample] = field(default_factory=list)
    renamed: list[str] = field(default_factory=list)           # files with an unknown extra extension
    truncated: bool = False


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _ts(value) -> float | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.timestamp()
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


class Datastore:
    """One VMFS datastore opened read-only. ``source`` is a block device or an image file."""

    def __init__(self, source: str, fs, handles: list[BinaryIO]):
        self.source = source
        self.fs = fs
        self._handles = handles

    @classmethod
    def open(cls, *sources: str) -> "Datastore":
        try:
            from dissect.vmfs import lvm, vmfs          # bundled in /usr/lib/redacted/vendor
        except ImportError as exc:                     # pragma: no cover - image always has it
            raise DatastoreError(f"VMFS reader not available: {exc}") from exc
        handles: list[BinaryIO] = []
        try:
            for s in sources:
                fd = os.open(s, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
                handles.append(io.BufferedReader(io.FileIO(fd, "rb", closefd=True), 1 << 20))
            try:
                volume = lvm.LVM(handles if len(handles) > 1 else handles[0]).volumes[0].open()
            except Exception:                          # no LVM header: a bare filesystem
                volume = handles[0]
            fs = vmfs.VMFS(volume)
            fs.get("/").listdir()                      # fail now, not halfway through collection
        except Exception as exc:
            for h in handles:
                h.close()
            raise DatastoreError(f"{type(exc).__name__}: {exc}") from exc
        return cls(sources[0], fs, handles)

    def close(self) -> None:
        for h in self._handles:
            h.close()
        self._handles = []

    @property
    def version(self) -> str:
        if self.fs.is_vmfs6:
            return "VMFS 6"
        if self.fs.is_vmfs5:
            return "VMFS 5"
        return f"VMFS {getattr(self.fs, 'major_version', '?')}"

    @property
    def label(self) -> str:
        return str(getattr(self.fs, "label", "") or "")

    def walk(self, max_entries: int = MAX_ENTRIES, progress: Callable[[int], None] | None = None,
             every: int = 2000) -> Iterator[Entry]:
        count = 0
        stack: list[tuple[str, object, int]] = [("/", self.fs.get("/"), 0)]
        while stack:
            path, node, depth = stack.pop()
            try:
                children = node.listdir()
            except Exception:
                continue
            for name, de in children.items():
                if name in (".", ".."):
                    continue
                count += 1
                if count > max_entries:
                    raise WalkLimit(count)
                if progress and count % every == 0:
                    progress(count)
                child = str(PurePosixPath(path) / name)
                try:
                    fd = de.fd
                    is_dir = bool(fd.is_dir())
                    size = 0 if is_dir else int(fd.size or 0)
                    mtime = _ts(getattr(fd, "mtime", None))
                except Exception:
                    continue
                yield Entry(child, size, mtime, is_dir)
                if is_dir and depth < MAX_DEPTH and not SYSTEM_FILE.match(name):
                    stack.append((child, fd, depth + 1))

    def open_file(self, path: str) -> BinaryIO:
        return self.fs.get(path).open()

    def sample(self, path: str, size: int) -> bytes:
        """Up to three 64 KiB samples: start, 1 MiB in, and the middle."""
        out = b""
        f = self.open_file(path)
        for off in sorted({0, min(1 << 20, max(0, size - SAMPLE)), max(0, size // 2 - SAMPLE // 2)}):
            if off >= size:
                continue
            f.seek(off)
            out += f.read(SAMPLE)
        return out


class WalkLimit(Exception):
    """Walk hit its entry limit."""


def classify_disk(path: str, size: int, data: bytes) -> DiskSample:
    name = PurePosixPath(path).name.lower()
    head = data[:1024]
    if data[:4] in (b"KDMV", b"COWD"):
        kind = "sparse"
    elif b"# Disk DescriptorFile" in head:
        kind = "descriptor"
    elif DISK_DATA.search(name) or name.endswith(".vmdk"):
        kind = "flat"
    else:
        kind = "unknown"
    zeros = data.count(0) / len(data) if data else 1.0
    return DiskSample(path, size, round(entropy(data), 2), round(zeros, 3), kind)


def has_unknown_suffix(name: str) -> bool:
    """foo.vmdk.akira, foo.vmx.args: a known VM extension with something appended."""
    lower = name.lower()
    for ext in KNOWN_EXT:
        i = lower.find(ext + ".")
        if i > 0 and not lower.endswith(KNOWN_EXT):
            return True
    return False


def survey(ds: Datastore, progress: Callable[[int], None] | None = None) -> Survey:
    """List every file, name the VMs, and sample each VM disk for encryption."""
    s = Survey(version=ds.version, label=ds.label)
    try:
        for e in ds.walk(progress=progress):
            s.entries.append(e)
    except WalkLimit:
        s.truncated = True
    for e in s.entries:
        if e.is_dir:
            continue
        name = PurePosixPath(e.path).name
        lower = name.lower()
        if has_unknown_suffix(name):
            s.renamed.append(e.path)
        if lower.endswith(".vmx"):
            s.vms[e.path] = _display_name(ds, e)
        elif lower.endswith(".vmdk") or (has_unknown_suffix(name) and ".vmdk" in lower):
            if e.size <= DESCRIPTOR_MAX and not DISK_DATA.search(lower) and not has_unknown_suffix(name):
                continue                                # descriptor: collected, not sampled
            try:
                s.disks.append(classify_disk(e.path, e.size, ds.sample(e.path, e.size)))
            except Exception:
                continue
    return s


def _display_name(ds: Datastore, e: Entry) -> str:
    try:
        text = ds.open_file(e.path).read(65536).decode("utf-8", "replace")
        m = re.search(r'^\s*displayName\s*=\s*"([^"]*)"', text, re.M | re.I)
        if m:
            return m.group(1)
    except Exception:
        pass
    return PurePosixPath(e.path).stem


def wanted(e: Entry) -> bool:
    """Small VM configuration, logs and descriptors; never disk data."""
    if e.is_dir:
        return False
    name = PurePosixPath(e.path).name
    if SYSTEM_FILE.match(name):
        return False
    lower = name.lower()
    if lower.endswith(".vmdk"):
        return e.size <= DESCRIPTOR_MAX and not DISK_DATA.search(lower)
    return bool(COLLECT.search(lower)) and e.size <= COLLECT_MAX


def inventory_csv(device: str, s: Survey) -> str:
    rows = ["device,path,bytes,modified_utc,type"]
    for e in s.entries:
        when = (datetime.fromtimestamp(e.mtime, timezone.utc).isoformat(timespec="seconds")
                if e.mtime else "")
        path = '"' + e.path.replace('"', '""') + '"'
        rows.append(f"{device},{path},{e.size},{when},{'dir' if e.is_dir else 'file'}")
    return "\n".join(rows) + "\n"


# --- raw sweep: when no reader can open the datastore -------------------------

SWEEP_EXT = re.compile(rb"\.(?:vmx|vmdk|vmsd|vmxf|nvram|vswp|log)(?:\.[A-Za-z0-9_-]{1,16})?(?![A-Za-z0-9])", re.I)
SWEEP_KEYS = (b"crypt", b"CRYPT", b"Crypt", b"your files", b"YOUR FILES", b"Your files")
PRINTABLE = frozenset(range(0x20, 0x7f)) - {ord("/"), ord("\\")}
NOTE_WINDOW = 600


def _key_hits(data: bytes) -> list[int]:
    """Offsets of note keywords; plain bytes.find is ~30x faster than a case-insensitive regex."""
    hits = []
    for key in SWEEP_KEYS:
        i = data.find(key)
        while i != -1 and len(hits) < 10_000:
            hits.append(i)
            i = data.find(key, i + 1)
    return sorted(hits)


def _name_before(data: bytes, end_ext: int, start_ext: int) -> str:
    """Walk back from an extension to the start of the printable file name."""
    i = start_ext
    stop = max(0, start_ext - 160)
    while i > stop and data[i - 1] in PRINTABLE:
        i -= 1
    return data[i:end_ext].decode("ascii", "replace").strip()


@dataclass
class Sweep:
    scanned: int = 0
    names: Counter = field(default_factory=Counter)
    notes: list[str] = field(default_factory=list)
    stopped_early: bool = False


def raw_sweep(device: str, limit: int, progress: Callable[[int, int], None] | None = None,
              chunk: int = 16 << 20, every_s: float = 10.0, max_notes: int = 20) -> Sweep:
    """Read the first ``limit`` bytes of ``device`` and pull out VM file names and note text.

    File names in VMFS directory blocks are stored as plain text, so they survive
    even when the filesystem metadata cannot be parsed."""
    from .collect import note_text_matches

    sw = Sweep()
    last = time.monotonic()
    overlap = b""
    with open(device, "rb", buffering=0) as f:
        while sw.scanned < limit:
            block = f.read(min(chunk, limit - sw.scanned))
            if not block:
                break
            sw.scanned += len(block)
            data = overlap + block
            for m in SWEEP_EXT.finditer(data):
                name = _name_before(data, m.end(), m.start())
                if len(name) > len(m.group(0)) and len(name) < 200:
                    sw.names[name] += 1
            if len(sw.notes) < max_notes:
                last_end = -1
                for start in _key_hits(data):
                    if start < last_end:
                        continue
                    lo, hi = max(0, start - NOTE_WINDOW), min(len(data), start + NOTE_WINDOW)
                    last_end = hi
                    text = "".join(ch if ch.isprintable() or ch in "\r\n\t" else " "
                                   for ch in data[lo:hi].decode("latin-1"))
                    text = " ".join(text.split())
                    if note_text_matches(text) and text not in sw.notes:
                        sw.notes.append(text)
                        if len(sw.notes) >= max_notes:
                            break
            overlap = block[-512:]
            if progress and time.monotonic() - last >= every_s:
                progress(sw.scanned, limit)
                last = time.monotonic()
    return sw
