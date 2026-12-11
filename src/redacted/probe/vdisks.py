"""Find virtual disks and VM configs, and check each header against its format.

Only the first 4 KiB (and the last 512 bytes for VHD) of each file is read.
A disk whose header no longer matches its format and looks random is flagged:
that is what a ransomware-encrypted VMDK or VHDX looks like.
"""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ..dossier import Confidence as C
from ..dossier import Dossier

HEAD = 4096
MAX_ENTRIES = 300_000
MAX_DEPTH = 12
HIGH_ENTROPY = 7.5          # bits per byte; compressed or encrypted data is close to 8

DISK_EXT = {".vmdk", ".vhd", ".vhdx", ".qcow2", ".ova", ".avhdx"}
VM_EXT = {".vmx", ".vmcx"}


@dataclass(frozen=True)
class DiskCheck:
    path: str
    kind: str          # vmdk | vmdk-descriptor | vmdk-flat | vhd | vhdx | qcow2 | ova | unknown
    healthy: bool
    entropy: float
    note: str


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _read(path: Path) -> tuple[bytes, bytes]:
    with open(path, "rb") as f:
        head = f.read(HEAD)
        tail = b""
        size = os.fstat(f.fileno()).st_size
        if size >= 512:
            f.seek(size - 512)
            tail = f.read(512)
    return head, tail


def base_ext(name: str) -> tuple[str, bool]:
    """Extension of a disk file, and whether something was appended after it (foo.vmdk.locked)."""
    lower = name.lower()
    for ext in DISK_EXT | VM_EXT:
        if lower.endswith(ext):
            return ext, False
        if ext + "." in lower:
            return ext, True
    return "", False


def check(path: Path) -> DiskCheck:
    ext, renamed = base_ext(path.name)
    try:
        head, tail = _read(path)
    except OSError as exc:
        return DiskCheck(str(path), "unknown", False, 0.0, f"unreadable: {exc.strerror}")
    ent = round(entropy(head), 2)

    if head[:4] == b"KDMV":
        kind, ok = "vmdk", True
    elif head[:4] == b"COWD":
        kind, ok = "vmdk", True                       # ESX 3.x sparse
    elif b"# Disk DescriptorFile" in head[:1024]:
        kind, ok = "vmdk-descriptor", True
    elif head[:8] == b"vhdxfile":
        kind, ok = "vhdx", True
    elif tail[:8] == b"conectix" or head[:8] == b"conectix":
        kind, ok = "vhd", True
    elif head[:4] == b"QFI\xfb":
        kind, ok = "qcow2", True
    elif len(head) > 262 and head[257:262] == b"ustar":
        kind, ok = "ova", True
    elif ext == ".vmdk" and path.name.lower().endswith("-flat.vmdk"):
        # raw disk data: no header to check; an unencrypted disk starts with
        # a partition table or boot code, rarely with uniform random bytes
        kind, ok = "vmdk-flat", ent < HIGH_ENTROPY
    else:
        kind, ok = "unknown", False

    notes = []
    if renamed:
        notes.append("extension appended after the disk extension")
        ok = False
    if not ok and ent >= HIGH_ENTROPY:
        notes.append("header does not match and data looks random: possibly encrypted")
    elif not ok and kind == "unknown":
        notes.append(f"header does not match {ext or 'any known format'}")
    return DiskCheck(str(path), kind, ok, ent, "; ".join(notes) or "header OK")


def walk(root: Path):
    """Yield files under root without following links, within size limits."""
    count = 0
    stack = [(root, 0)]
    while stack:
        current, depth = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for e in entries:
            count += 1
            if count > MAX_ENTRIES:
                return
            if e.is_dir(follow_symlinks=False):
                if depth < MAX_DEPTH:
                    stack.append((Path(e.path), depth + 1))
            elif e.is_file(follow_symlinks=False):
                yield Path(e.path)


def vmx_name(path: Path) -> str:
    try:
        text = path.read_bytes()[:65536].decode("utf-8", "replace")
    except OSError:
        return path.stem
    m = re.search(r'^\s*displayName\s*=\s*"([^"]*)"', text, re.M | re.I)
    return m.group(1) if m else path.stem


def probe(dossier: Dossier, root: Path, device: str) -> list[DiskCheck]:
    checks: list[DiskCheck] = []
    for f in walk(root):
        ext, renamed = base_ext(f.name)
        if not ext:
            continue
        rel = f"{device}:{f.relative_to(root)}"
        if ext == ".vmx" and not renamed:
            dossier.add("vm", "virtual_machine", vmx_name(f), C.HIGH, rel)
            continue
        if ext == ".vmcx" and not renamed:
            dossier.add("vm", "virtual_machine", f.stem, C.MEDIUM, rel)
            continue
        if ext in VM_EXT:  # renamed VM config
            dossier.add("encryption", "suspected_ransomware", f"renamed VM config {rel}", C.MEDIUM, rel)
            continue
        c = check(f)
        checks.append(c)
        dossier.add("vm", "virtual_disk", f"{rel} [{c.kind}] {c.note}",
                    C.HIGH if c.healthy else C.MEDIUM, rel)
        if not c.healthy and ("random" in c.note or "appended" in c.note):
            dossier.add("encryption", "suspected_ransomware", f"{rel}: {c.note}", C.MEDIUM, rel)
    return checks
