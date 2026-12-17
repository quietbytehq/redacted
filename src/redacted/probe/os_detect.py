"""Identify the operating system from evidence on a read-only mounted filesystem.

Each detector looks at one mounted partition and records findings with a
confidence level and the exact file it read. Nothing is executed from the
subject; files are only read.
"""

from __future__ import annotations

import plistlib
import re
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from ..dossier import Confidence as C
from ..dossier import Dossier
from . import rootfs


def parse_kv(text: str) -> dict[str, str]:
    """os-release / VERSION style KEY="value" lines."""
    out = {}
    for line in text.splitlines():
        m = re.match(r'\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"?(.*?)"?\s*$', line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def dpkg_version(root: Path, package: str) -> str | None:
    text = rootfs.read_text(root, "var/lib/dpkg/status", limit=64 << 20)
    if not text:
        return None
    for block in text.split("\n\n"):
        if re.search(rf"^Package: {re.escape(package)}$", block, re.M):
            m = re.search(r"^Version: (\S+)$", block, re.M)
            return m.group(1) if m else None
    return None


# ---- Windows ---------------------------------------------------------------

def read_windows_version(hive: Path) -> dict[str, object]:
    """Read CurrentVersion from a SOFTWARE hive with hivex (opened read-only)."""
    with open(hive, "rb") as f:
        if f.read(4) != b"regf":
            raise ValueError("not a registry hive (no regf signature)")
    import hivex  # python3-hivex, bundled in the image

    h = hivex.Hivex(str(hive))
    node = h.root()
    for name in ("Microsoft", "Windows NT", "CurrentVersion"):
        node = h.node_get_child(node, name)
        if not node:
            return {}
    out: dict[str, object] = {}
    for v in h.node_values(node):
        key = h.value_key(v)
        vtype, raw = h.value_value(v)
        if vtype in (1, 2):      # REG_SZ, REG_EXPAND_SZ
            out[key] = raw.decode("utf-16-le", "replace").rstrip("\x00")
        elif vtype == 4 and len(raw) >= 4:  # REG_DWORD
            out[key] = struct.unpack("<I", raw[:4])[0]
    return out


def windows_summary(info: dict[str, object]) -> tuple[str, str]:
    name = str(info.get("ProductName") or "Windows")
    build = str(info.get("CurrentBuild") or info.get("CurrentBuildNumber") or "")
    if build.isdigit() and int(build) >= 22000 and "Windows 10" in name:
        name = name.replace("Windows 10", "Windows 11")   # Windows 11 still reports "Windows 10"
    display = str(info.get("DisplayVersion") or info.get("ReleaseId") or "")
    version = " ".join(x for x in (display, f"build {build}" if build else "") if x)
    return name, version


def detect_windows(d: Dossier, root: Path, src: str, reader: Callable = read_windows_version) -> bool:
    hive = rootfs.find_ci(root, "Windows/System32/config/SOFTWARE")
    if hive is None:
        return False
    try:
        info = reader(hive)
    except Exception as exc:  # unreadable or damaged hive (also: hivex missing)
        info = {}
        d.add("note", "windows_hive", f"SOFTWARE hive unreadable: {exc}", C.LOW, f"{src}")
    if info:
        name, version = windows_summary(info)
        d.add("os", "name", name, C.HIGH, f"SOFTWARE hive on {src}")
        if version:
            d.add("os", "version", version, C.HIGH, f"SOFTWARE hive on {src}")
        if isinstance(info.get("InstallDate"), int) and info["InstallDate"]:
            when = datetime.fromtimestamp(int(info["InstallDate"]), timezone.utc)
            d.add("os", "install_date", when.date().isoformat(), C.HIGH, f"SOFTWARE hive on {src}")
    else:
        d.add("os", "name", "Windows", C.MEDIUM, f"Windows directory on {src}")
    if rootfs.find_ci(root, "Windows/System32/vmms.exe"):
        d.add("os", "role", "Hyper-V host", C.MEDIUM, f"vmms.exe on {src}")
    if rootfs.find_ci(root, "Program Files/Veeam/Backup and Replication"):
        d.add("os", "role", "Veeam Backup & Replication server", C.MEDIUM, f"Program Files on {src}")
    return True


# ---- VMware ESXi -------------------------------------------------------------

ESXI_VERSION = [
    re.compile(r"VMware ESXi?\s+(\d+\.\d+\.\d+)\s+build-(\d+)"),
    re.compile(r"esx-base[_-](\d+\.\d+\.\d+)-[\d.]+\.(\d+)"),
    re.compile(r"[Vv]ersion[: ]+(\d+\.\d+\.\d+)[, ]+build[- ](\d+)"),
]
ESXI_ONLY = ("hostd.log", "vmkernel.log", "vmksummary.log", "vpxa.log", "vmkwarning.log", "shell.log")
ESXI_LOGS = ("hostd.log", "vmkernel.log", "vmksummary.log", "vpxa.log", "shell.log", "auth.log", "syslog.log")


def _ci_text(root: Path, rel: str, limit: int = 1 << 20) -> str | None:
    p = rootfs.find_ci(root, rel)
    if p is None or not p.is_file():
        return None
    try:
        with open(p, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def esxi_version(text: str) -> tuple[str, str] | None:
    for rx in ESXI_VERSION:
        m = rx.search(text)
        if m:
            return m.group(1), m.group(2)
    return None


def detect_esxi(d: Dossier, root: Path, src: str) -> bool:
    """Bootbank (boot.cfg) or persistent scratch (log/). FAT names are matched case-insensitively."""
    found = False
    cfg = _ci_text(root, "boot.cfg")
    if cfg and ("kernelopt" in cfg or "modules=" in cfg):
        kv = parse_kv(cfg)
        build = kv.get("build", "")
        d.add("os", "name", "VMware ESXi", C.HIGH, f"boot.cfg on {src}")
        if build:
            ver = build.partition("-")[0]
            d.add("os", "version", ver, C.HIGH, f"boot.cfg build={build} on {src}")
        else:
            v = esxi_version(cfg) or esxi_version(" ".join(cfg.split()))
            if v:
                d.add("os", "version", f"{v[0]} build {v[1]}", C.HIGH, f"boot.cfg on {src}")
            elif rootfs.find_ci(root, "s.v00"):
                d.add("note", "esxi_bootbank", f"boot.cfg has no build line on {src}; version from logs",
                      C.MEDIUM, src)
        if rootfs.find_ci(root, "state.tgz"):
            d.add("note", "esxi_bootbank", f"bootbank with state.tgz on {src}", C.HIGH, src)
        found = True
    logdir = rootfs.find_ci(root, "log")          # scratch keeps logs in /log, not /var/log
    if logdir and logdir.is_dir() and not rootfs.find_ci(root, "etc/os-release"):
        names = {p.name.lower(): p for p in logdir.iterdir() if p.is_file()}
        hits = [n for n in ESXI_LOGS if n in names]
        if any(n in names for n in ESXI_ONLY):
            d.add("note", "esxi_scratch", f"ESXi persistent scratch logs on {src}", C.HIGH, f"log/{hits[0]}")
            if not d.best("os", "name"):
                d.add("os", "name", "VMware ESXi", C.MEDIUM, f"scratch logs ({', '.join(hits[:3])}) on {src}")
            for n in ("hostd.log", "vmkernel.log", "vmksummary.log", "syslog.log"):
                if n in names and not d.best("os", "version"):
                    try:
                        with open(names[n], "rb") as f:
                            text = f.read(4 << 20).decode("utf-8", "replace")
                    except OSError:
                        continue
                    v = esxi_version(text)
                    if v:
                        d.add("os", "version", f"{v[0]} build {v[1]}", C.MEDIUM, f"log/{n} on {src}")
            found = True
    return found


# ---- Linux family ------------------------------------------------------------

def detect_proxmox(d: Dossier, root: Path, src: str) -> bool:
    db = rootfs.resolve(root, "var/lib/pve-cluster/config.db")
    if db is None or not db.is_file():
        return False
    d.add("os", "name", "Proxmox VE", C.HIGH, f"pve-cluster config.db on {src}")
    version = dpkg_version(root, "pve-manager")
    if version:
        d.add("os", "version", version, C.HIGH, f"dpkg status pve-manager on {src}")
    try:
        # immutable=1: SQLite never writes, locks or creates a journal
        con = sqlite3.connect(f"file:{db}?mode=ro&immutable=1", uri=True)
        try:
            names = [r[0] for r in con.execute("SELECT name FROM tree")]
        finally:
            con.close()
        for n in names:
            if re.fullmatch(r"\d+\.conf", n or ""):
                d.add("vm", "virtual_machine", f"guest {n[:-5]}", C.MEDIUM, f"config.db on {src}")
    except sqlite3.Error as exc:
        d.add("note", "pve_db", f"config.db unreadable: {exc}", C.LOW, src)
    return True


def detect_truenas(d: Dossier, root: Path, src: str) -> bool:
    if not rootfs.exists(root, "data/freenas-v1.db"):
        return False
    version = (rootfs.read_text(root, "etc/version") or "").strip()
    if not version:
        import json
        try:
            version = json.loads(rootfs.read_text(root, "data/manifest.json") or "{}").get("version", "")
        except ValueError:
            version = ""
    edition = "TrueNAS CORE" if rootfs.exists(root, "bin/freebsd-version") else "TrueNAS SCALE"
    d.add("os", "name", edition, C.MEDIUM, f"data/freenas-v1.db on {src}")
    if version:
        d.add("os", "version", version, C.MEDIUM, f"version file on {src}")
    return True


def detect_freebsd(d: Dossier, root: Path, src: str) -> bool:
    text = rootfs.read_text(root, "bin/freebsd-version")
    if not text:
        return False
    kv = parse_kv(text)
    d.add("os", "name", "FreeBSD", C.HIGH, f"bin/freebsd-version on {src}")
    if kv.get("USERLAND_VERSION"):
        d.add("os", "version", kv["USERLAND_VERSION"], C.HIGH, f"bin/freebsd-version on {src}")
    return True


def detect_linux(d: Dossier, root: Path, src: str) -> bool:
    text = rootfs.read_text(root, "etc/os-release") or rootfs.read_text(root, "usr/lib/os-release")
    if not text:
        return False
    kv = parse_kv(text)
    d.add("os", "name", kv.get("NAME") or "Linux", C.HIGH, f"os-release on {src}")
    if kv.get("VERSION_ID") or kv.get("VERSION"):
        d.add("os", "version", kv.get("VERSION") or kv["VERSION_ID"], C.HIGH, f"os-release on {src}")
    return True


def detect_nas(d: Dossier, root: Path, src: str) -> bool:
    syno = rootfs.read_text(root, "etc.defaults/VERSION")
    if syno and "productversion" in syno:
        kv = parse_kv(syno)
        d.add("os", "name", "Synology DSM", C.HIGH, f"etc.defaults/VERSION on {src}")
        d.add("os", "version", kv.get("productversion", ""), C.HIGH, f"etc.defaults/VERSION on {src}")
        return True
    if rootfs.exists(root, "etc/config/uLinux.conf"):
        d.add("os", "name", "QNAP QTS", C.MEDIUM, f"etc/config/uLinux.conf on {src}")
        return True
    host = (rootfs.read_text(root, "etc/hostname") or "").strip()
    if "mycloud" in host.lower():
        d.add("os", "name", "WD My Cloud firmware", C.LOW, f"hostname '{host}' on {src}")
        return True
    shares = {p.name for p in root.iterdir() if p.is_dir()} if root.is_dir() else set()
    if "Public" in shares and shares & {"SmartWare", "TimeMachineBackup"}:
        d.add("os", "role", "WD My Cloud data volume", C.MEDIUM, f"default WD shares on {src}")
        return True
    return False


# ---- macOS -------------------------------------------------------------------

def detect_macos(d: Dossier, root: Path, src: str) -> bool:
    p = rootfs.resolve(root, "System/Library/CoreServices/SystemVersion.plist")
    if p is None or not p.is_file():
        return False
    try:
        info = plistlib.loads(p.read_bytes())
    except Exception:
        info = {}
    d.add("os", "name", info.get("ProductName", "macOS"), C.HIGH, f"SystemVersion.plist on {src}")
    if info.get("ProductVersion"):
        d.add("os", "version", info["ProductVersion"], C.HIGH, f"SystemVersion.plist on {src}")
    return True


# Order matters: more specific systems first (Proxmox and TrueNAS also have os-release).
DETECTORS: list[Callable[[Dossier, Path, str], bool]] = [
    detect_windows, detect_esxi, detect_proxmox, detect_truenas, detect_freebsd,
    detect_macos, detect_nas, detect_linux,
]


def probe(dossier: Dossier, root: Path, device: str) -> str | None:
    """Run detectors on one mounted filesystem. Returns the name of the first that matched."""
    for detector in DETECTORS:
        if detector(dossier, root, device):
            return detector.__name__.removeprefix("detect_")
    return None


def conclude(dossier: Dossier) -> None:
    """Add a fallback finding when no OS was identified."""
    if dossier.best("os", "name"):
        return
    esxi_part = any(f.key == "filesystem" and '"ESXi"' in str(f.value) for f in dossier.findings)
    vmfs = any(f.key in ("datastore", "datastore_contents") for f in dossier.findings)
    if esxi_part and vmfs:
        dossier.add("os", "name", "VMware ESXi", C.MEDIUM, "partition labelled ESXi plus a VMFS datastore")
        return
    raid = [f for f in dossier.findings if f.key == "layout" and "md RAID" in str(f.value)]
    if raid:
        dossier.add("os", "role", "NAS-like: Linux md RAID with no readable system volume", C.LOW,
                    "disk layout")
