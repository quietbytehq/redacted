"""Append-only, hash-chained chain-of-custody log.

Each line is one JSON entry. Every entry stores the SHA-256 of the previous
entry (``prev``) and its own SHA-256 (``hash``), computed over the entry's
canonical JSON without the ``hash`` field. Editing, removing or reordering
any line breaks the chain, and :func:`verify` reports the first bad entry.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def entry_hash(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def sha256_file(path: str | os.PathLike, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
    return h.hexdigest()


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    entries: int
    bad_seq: int | None = None
    reason: str = ""


class CustodyLog:
    """Writer for one case's custody log. Only ever appends."""

    def __init__(self, path: str | os.PathLike, operator: str, case: str):
        if not operator.strip():
            raise ValueError("operator name is required")
        self.path = Path(path)
        self.operator = operator.strip()
        self.case = case.strip()
        self._seq, self._prev = self._tail()

    def _tail(self) -> tuple[int, str]:
        last = None
        if self.path.exists():
            for last in iter_entries(self.path):
                pass
        if last is None:
            return 0, GENESIS
        return int(last["seq"]) + 1, str(last["hash"])

    def append(self, action: str, detail: str = "", artifact: str | None = None,
               artifact_sha256: str | None = None, now: datetime | None = None) -> dict[str, Any]:
        ts = (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")
        entry: dict[str, Any] = {
            "seq": self._seq,
            "ts": ts,
            "case": self.case,
            "operator": self.operator,
            "action": action,
            "detail": detail,
            "prev": self._prev,
        }
        if artifact is not None:
            entry["artifact"] = artifact
            entry["artifact_sha256"] = artifact_sha256
        entry["hash"] = entry_hash(entry)
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        try:
            os.write(fd, line.encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        self._seq += 1
        self._prev = entry["hash"]
        return entry

    def record_artifact(self, action: str, path: str | os.PathLike, detail: str = "") -> dict[str, Any]:
        return self.append(action, detail, artifact=str(path), artifact_sha256=sha256_file(path))


def iter_entries(path: str | os.PathLike) -> Iterator[dict[str, Any]]:
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify(path: str | os.PathLike) -> VerifyResult:
    prev = GENESIS
    n = 0
    try:
        for n, entry in enumerate(iter_entries(path)):
            if entry.get("seq") != n:
                return VerifyResult(False, n, n, f"sequence gap: expected {n}, found {entry.get('seq')}")
            if entry.get("prev") != prev:
                return VerifyResult(False, n, n, "previous-hash link broken")
            if entry.get("hash") != entry_hash(entry):
                return VerifyResult(False, n, n, "entry content does not match its hash")
            prev = entry["hash"]
        else:
            n = n + 1 if prev != GENESIS else 0
    except (json.JSONDecodeError, KeyError) as exc:
        return VerifyResult(False, n, n, f"unreadable entry: {exc}")
    return VerifyResult(True, n)
