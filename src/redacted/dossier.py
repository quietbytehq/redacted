"""The Subject Dossier: what the machine is, with a confidence for each finding."""

from __future__ import annotations

import re

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Confidence(str, Enum):
    HIGH = "high"        # read directly from an authoritative file or firmware
    MEDIUM = "medium"    # strong indirect evidence (layout, labels, several signs)
    LOW = "low"          # a single weak sign


@dataclass
class Finding:
    category: str        # hardware | disk | os | vm | encryption | note
    key: str
    value: Any
    confidence: Confidence
    source: str          # where it came from, e.g. "dmidecode", "/etc/os-release on sda2"


@dataclass
class Dossier:
    case: str
    findings: list[Finding] = field(default_factory=list)

    def add(self, category: str, key: str, value: Any, confidence: Confidence, source: str) -> Finding:
        f = Finding(category, key, value, confidence, source)
        self.findings.append(f)
        return f

    def best(self, category: str, key: str) -> Finding | None:
        order = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}
        matches = [f for f in self.findings if f.category == category and f.key == key]
        return min(matches, key=lambda f: order[f.confidence]) if matches else None

    def version_for(self, name: "Finding") -> "Finding | None":
        """The best OS version found on the same disk as ``name`` (never another disk's OS)."""
        disk = source_disk(name.source)
        if disk is None:                       # no device named: nothing to pair by
            return self.best("os", "version")
        order = {Confidence.HIGH: 0, Confidence.MEDIUM: 1, Confidence.LOW: 2}
        same = [f for f in self.findings if f.category == "os" and f.key == "version"
                and source_disk(f.source) == disk]
        return min(same, key=lambda f: order[f.confidence]) if same else None

    def count(self, category: str, key: str) -> int:
        return sum(1 for f in self.findings if f.category == category and f.key == key)

    def summary(self) -> str:
        """One line, e.g. 'SUBJECT: Dell PowerEdge R730 / VMware ESXi 6.7 / 3 datastores / ...'."""
        parts: list[str] = []
        vendor = self.best("hardware", "vendor")
        model = self.best("hardware", "model")
        machine = " ".join(str(f.value) for f in (vendor, model) if f)
        parts.append(machine or "Unknown machine")

        os_ = self.best("os", "name")
        version = self.version_for(os_) if os_ else None
        if os_:
            parts.append(" ".join(str(f.value) for f in (os_, version) if f))
        else:
            parts.append("OS not identified")

        datastores = self.count("disk", "datastore")
        if datastores:
            parts.append(f"{datastores} datastore{'s' if datastores != 1 else ''}")
        vms = self.count("vm", "virtual_machine")
        if vms:
            parts.append(f"{vms} virtual machine{'s' if vms != 1 else ''}")

        enc = [f for f in self.findings if f.category == "encryption"]
        if any(f.key == "volume" for f in enc):
            parts.append("ENCRYPTED VOLUMES PRESENT")
        if any(f.key == "suspected_ransomware" for f in enc):
            parts.append("ENCRYPTION SUSPECTED")
        return "SUBJECT: " + " / ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "case": self.case,
            "summary": self.summary(),
            "findings": [{**asdict(f), "confidence": f.confidence.value} for f in self.findings],
        }


def source_disk(source: str) -> str | None:
    """'/dev/sdb5' -> 'sdb', '/dev/nvme0n1p2' -> 'nvme0n1', from a finding's source text."""
    m = re.search(r"/dev/([A-Za-z0-9_-]+)", source or "")
    if not m:
        return None
    name = m.group(1)
    whole = re.match(r"((?:nvme\d+n\d+)|(?:mmcblk\d+)|(?:md\d+)|(?:loop\d+))(?:p\d+)?$", name)
    if whole:
        return whole.group(1)
    return re.sub(r"\d+$", "", name)
