"""Targeted collection and triage from read-only subject mounts.

Each collector returns (source path, path on the evidence drive) pairs. Only
files are read; nothing on the subject is opened for writing. Sizes are capped
so a collection finishes in minutes; full copies are what disk images are for.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .probe import rootfs

MAX_FILE = 512 << 20          # 512 MiB per collected file
MAX_WALK = 2_000_000          # entries examined per filesystem for notes and timeline
MAX_DEPTH = 24

# A ransom note is reported only when BOTH its name and its text look like one.
# Names are matched broadly (many families just use README.txt); the text must
# talk about encryption AND give a way to pay or make contact. Ordinary readme,
# licence, icon and Windows component files fail the text test.
NOTE_NAME_HINTS = ("readme", "read_me", "read-me", "decrypt", "restore", "recover", "how_to", "how-to",
                   "!!!", "ransom", "instruction", "your_files", "your-files", "encrypted", "unlock",
                   "attention", "important", "help_", "info")
NOTE_EXTENSIONS = {".txt", ".html", ".htm", ".hta", ".rtf", ""}
NOTE_ENCRYPTION = ("encrypt", "decrypt", "crypted", "locked your", "been locked")
NOTE_VICTIM = ("your files", "your data", "your network", "your company", "your servers", "your systems",
               "your documents", "all your", "been encrypted", "were encrypted", "are encrypted")
NOTE_CONTACT = ("bitcoin", " btc", "monero", " xmr", ".onion", "tor browser", "torproject", "private key",
                "decryption key", "decryptor", "decrypt tool", "contact us", "write to us", "our email",
                "leak", "publish", "unique id", "personal id", "your id", "ransom", "pay ")
RANSOM_NOTE_MAX = 1 << 20
DISK_DATA = re.compile(r"(-flat|-delta|-sesparse|-ctk|-rdm|-rdmp|-\d{6})\.vmdk$", re.I)
NOTE_READ = 64 << 10


@dataclass
class Plan:
    items: list[tuple[Path, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, src: Path, dest: str) -> None:
        try:
            if src.is_file() and not src.is_symlink() and src.stat().st_size <= MAX_FILE:
                self.items.append((src, dest))
            elif src.is_file():
                self.notes.append(f"skipped (over {MAX_FILE >> 20} MiB): {dest}")
        except OSError as exc:
            self.notes.append(f"unreadable: {dest}: {exc.strerror}")


def _walk(root: Path, max_entries: int = MAX_WALK) -> Iterator[tuple[Path, os.stat_result]]:
    count = 0
    stack = [(root, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            entries = list(os.scandir(cur))
        except OSError:
            continue
        for e in entries:
            count += 1
            if count > max_entries:
                return
            try:
                if e.is_dir(follow_symlinks=False):
                    if depth < MAX_DEPTH:
                        stack.append((Path(e.path), depth + 1))
                elif e.is_file(follow_symlinks=False):
                    yield Path(e.path), e.stat(follow_symlinks=False)
            except OSError:
                continue


def _add_dir(plan: Plan, root: Path, rel_dir: str, tag: str, pattern: str = "*", recursive: bool = True) -> None:
    base = rootfs.resolve(root, rel_dir) if not rel_dir.startswith("/") else None
    if base is None or not base.is_dir():
        return
    it = base.rglob(pattern) if recursive else base.glob(pattern)
    for p in it:
        if p.is_file() and not p.is_symlink():
            plan.add(p, f"{tag}/{p.relative_to(root)}")


def _ci(root: Path, rel: str) -> Path | None:
    return rootfs.find_ci(root, rel)


# --- per-system collectors -----------------------------------------------------

def esxi(plan: Plan, root: Path, tag: str) -> None:
    # Bootbanks are FAT: names may read back in upper case (BOOT.CFG), so match case-insensitively.
    for name in ("boot.cfg", "state.tgz", "local.tgz", "jumpstrt.gz", "imgdb.tgz", "useropts.gz",
                 "features.gz"):
        p = _ci(root, name)
        if p and p.is_file() and not p.is_symlink():
            plan.add(p, f"{tag}/{p.relative_to(root)}")
    for d in ("log", "var/log", "vmware", "core", "var/core", "downloads"):
        base = _ci(root, d)
        if base and base.is_dir() and not base.is_symlink():
            for p in base.rglob("*"):
                if p.is_file() and not p.is_symlink():
                    plan.add(p, f"{tag}/{p.relative_to(root)}")
    for f in ("etc/vmware/esx.conf", "etc/passwd", "etc/shadow", "etc/ssh/sshd_config",
              "etc/rc.local.d/local.sh", "etc/ssh/keys-root/authorized_keys", "etc/vmware/hostd/vmInventory.xml"):
        p = rootfs.resolve(root, f)
        if p and p.is_file():
            plan.add(p, f"{tag}/{f}")


def vms(plan: Plan, root: Path, tag: str) -> None:
    """VM configuration and logs on a datastore (not the disk data: image the disk for that)."""
    small = ("*.vmx", "*.vmxf", "*.vmsd", "*.vmsn", "*.nvram", "vmware*.log", "*.vmx.*", "*.vmdk")
    for p, st in _walk(root):
        name = p.name.lower()
        if any(fnmatch.fnmatch(name, pat) for pat in small):
            # .vmdk only when it is a small descriptor, never disk data (however small)
            if name.endswith(".vmdk") and (st.st_size > (1 << 20) or DISK_DATA.search(name)):
                continue
            plan.add(p, f"{tag}/{p.relative_to(root)}")


def windows(plan: Plan, root: Path, tag: str) -> None:
    win = _ci(root, "Windows")
    if win is None:
        return
    for rel in ("System32/config/SYSTEM", "System32/config/SOFTWARE", "System32/config/SAM",
                "System32/config/SECURITY", "System32/config/DEFAULT", "AppCompat/Programs/Amcache.hve"):
        p = rootfs.find_ci(win, rel)
        if p:
            plan.add(p, f"{tag}/{p.relative_to(root)}")
    for rel, pat in (("System32/winevt/Logs", "*.evtx"), ("Prefetch", "*.pf"), ("System32/Tasks", "*")):
        d = rootfs.find_ci(win, rel)
        if d and d.is_dir():
            for p in d.rglob(pat):
                if p.is_file():
                    plan.add(p, f"{tag}/{p.relative_to(root)}")
    users = _ci(root, "Users")
    if users and users.is_dir():
        for u in users.iterdir():
            for rel in ("NTUSER.DAT", "AppData/Local/Microsoft/Windows/UsrClass.dat",
                        "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"):
                p = rootfs.find_ci(u, rel)
                if p:
                    plan.add(p, f"{tag}/{p.relative_to(root)}")


def linux(plan: Plan, root: Path, tag: str) -> None:
    if not (rootfs.exists(root, "etc/os-release") or rootfs.exists(root, "usr/lib/os-release")):
        return
    _add_dir(plan, root, "var/log", tag)
    for f in ("etc/passwd", "etc/group", "etc/shadow", "etc/crontab", "etc/hosts", "etc/os-release",
              "etc/ssh/sshd_config", "root/.bash_history", "root/.ssh/authorized_keys"):
        p = rootfs.resolve(root, f)
        if p and p.is_file():
            plan.add(p, f"{tag}/{f}")
    for d in ("etc/cron.d", "etc/cron.daily", "etc/cron.hourly", "var/spool/cron", "etc/systemd/system"):
        _add_dir(plan, root, d, tag)
    home = rootfs.resolve(root, "home")
    if home and home.is_dir():
        for u in home.iterdir():
            for f in (".bash_history", ".ssh/authorized_keys", ".zsh_history"):
                p = u / f
                if p.is_file() and not p.is_symlink():
                    plan.add(p, f"{tag}/{p.relative_to(root)}")


# --- triage: ransom notes and the modification timeline ------------------------

def note_name_candidate(name: str) -> bool:
    n = name.lower()
    if Path(n).suffix not in NOTE_EXTENSIONS:
        return False
    return any(h in n for h in NOTE_NAME_HINTS)


def _decode(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff") or raw.count(b"\x00") > len(raw) // 4:
        try:
            return raw.decode("utf-16", errors="ignore")
        except UnicodeError:
            pass
    return raw.decode("utf-8", errors="ignore")


def note_text_matches(text: str) -> bool:
    t = " " + " ".join(text.lower().split())
    return (any(k in t for k in NOTE_ENCRYPTION) and any(k in t for k in NOTE_VICTIM)
            and any(k in t for k in NOTE_CONTACT))


def is_ransom_note(path: Path, size: int | None = None) -> bool:
    """Name hint plus ransom wording in the first 64 KiB. Reads, never writes."""
    if not note_name_candidate(path.name):
        return False
    try:
        if size is None:
            size = path.stat().st_size
        if size == 0 or size > RANSOM_NOTE_MAX:
            return False
        with open(path, "rb") as f:
            raw = f.read(NOTE_READ)
    except OSError:
        return False
    return note_text_matches(_decode(raw))


@dataclass
class Triage:
    notes: list[tuple[Path, os.stat_result]] = field(default_factory=list)
    hours: Counter = field(default_factory=Counter)        # "YYYY-MM-DD HH:00" -> files modified
    extensions: Counter = field(default_factory=Counter)
    files: int = 0

    def note_names(self, top: int = 3) -> list[tuple[str, int]]:
        return Counter(p.name for p, _ in self.notes).most_common(top)


def triage(root: Path, progress=None, every: int = 100_000) -> Triage:
    t = Triage()
    for p, st in _walk(root):
        t.files += 1
        if progress and t.files % every == 0:
            progress(t.files)
        hour = datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%d %H:00")
        t.hours[hour] += 1
        ext = p.suffix.lower()[:16] or "(none)"
        t.extensions[ext] += 1
        if is_ransom_note(p, st.st_size):
            t.notes.append((p, st))
    return t


def busiest(hours: Counter, top: int = 5) -> list[tuple[str, int]]:
    return hours.most_common(top)


def timeline_csv(per_fs: dict[str, Triage]) -> str:
    rows = ["filesystem,hour_utc,files_modified"]
    for fs, t in per_fs.items():
        for hour in sorted(t.hours):
            rows.append(f"{fs},{hour},{t.hours[hour]}")
    return "\n".join(rows) + "\n"


def safe_tag(device: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", device.strip("/").replace("dev/", ""))
