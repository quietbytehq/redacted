"""Hardware identity from firmware tables (dmidecode) and the kernel."""

from __future__ import annotations

from pathlib import Path

from ..dossier import Confidence, Dossier

DMI_KEYS = {
    "vendor": "system-manufacturer",
    "model": "system-product-name",
    "serial": "system-serial-number",
    "bios_vendor": "bios-vendor",
    "bios_version": "bios-version",
    "bios_date": "bios-release-date",
    "cpu": "processor-version",
}

PLACEHOLDERS = {"", "to be filled by o.e.m.", "not specified", "default string", "none",
                "system product name", "system manufacturer", "0123456789", "not present"}


def clean(value: str) -> str | None:
    # dmidecode -s prints one line per socket for processor-version; keep unique lines
    lines = [ln.strip() for ln in value.splitlines() if ln.strip() and not ln.startswith("#")]
    uniq = list(dict.fromkeys(lines))
    text = " + ".join(uniq)
    return None if text.lower() in PLACEHOLDERS else text


def mem_total_bytes(meminfo: str) -> int | None:
    for line in meminfo.splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) * 1024
    return None


def nics(sysroot: Path) -> list[tuple[str, str, str]]:
    """(interface, MAC, driver) for every physical-looking interface."""
    out = []
    base = sysroot / "sys/class/net"
    if not base.is_dir():
        return out
    for iface in sorted(base.iterdir()):
        if iface.name == "lo":
            continue
        try:
            mac = (iface / "address").read_text().strip()
        except OSError:
            continue
        drv_link = iface / "device/driver"
        driver = drv_link.resolve().name if drv_link.exists() else ""
        out.append((iface.name, mac, driver))
    return out


def probe(dossier: Dossier, runner, sysroot: Path = Path("/")) -> None:
    for key, dmi in DMI_KEYS.items():
        value = clean(runner(["dmidecode", "-s", dmi]))
        if value:
            dossier.add("hardware", key, value, Confidence.HIGH, f"dmidecode -s {dmi}")
    try:
        total = mem_total_bytes((sysroot / "proc/meminfo").read_text())
    except OSError:
        total = None
    if total:
        dossier.add("hardware", "ram_gib", round(total / 2**30, 1), Confidence.HIGH, "/proc/meminfo")
    for name, mac, driver in nics(sysroot):
        dossier.add("hardware", "nic", f"{name} {mac} {driver}".strip(), Confidence.HIGH, "/sys/class/net")
