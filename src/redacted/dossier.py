"""The Subject Dossier: what the machine is, with a confidence for each finding."""

from __future__ import annotations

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
        version = self.best("os", "version")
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
