"""Read files inside a mounted subject filesystem without escaping it.

A subject's symlinks are resolved *inside* its own mount. An absolute link
such as /etc/os-release -> /usr/lib/os-release must not read the live
system's file by mistake.
"""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

MAX_LINKS = 40


def resolve(root: Path, rel: str) -> Path | None:
    """Map a path inside the subject to a real path under ``root``. None if it escapes or loops."""
    root = Path(os.path.abspath(root))
    parts = list(PurePosixPath(rel.lstrip("/")).parts)
    current = root
    hops = 0
    while parts:
        part = parts.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            current = current.parent if current != root else root
            continue
        candidate = current / part
        if candidate.is_symlink():
            hops += 1
            if hops > MAX_LINKS:
                return None
            target = os.readlink(candidate)
            if target.startswith("/"):
                current = root
            parts = list(PurePosixPath(target.lstrip("/")).parts) + parts
            continue
        current = candidate
    if os.path.commonpath([root, current]) != str(root):
        return None
    return current


def read_text(root: Path, rel: str, limit: int = 1 << 20) -> str | None:
    p = resolve(root, rel)
    if p is None or not p.is_file():
        return None
    try:
        with open(p, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def exists(root: Path, rel: str) -> bool:
    p = resolve(root, rel)
    return p is not None and p.exists()


def find_ci(root: Path, rel: str) -> Path | None:
    """Case-insensitive lookup, for Windows paths on NTFS mounted case-sensitively."""
    current = Path(root)
    for part in PurePosixPath(rel).parts:
        try:
            match = next((c for c in current.iterdir() if c.name.lower() == part.lower()), None)
        except OSError:
            return None
        if match is None or match.is_symlink():
            return None
        current = match
    return current
