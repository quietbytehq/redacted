"""Detector tests on small fixture trees that mimic each kind of system."""

import json
import os
import plistlib
import sqlite3
from pathlib import Path


from redacted.devices import Device, Role
from redacted.dossier import Dossier
from redacted.probe import disks, hardware, mount_subjects, os_detect, rootfs, vdisks


def put(root: Path, rel: str, data: str | bytes = "") -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    return p


def values(d: Dossier, category: str, key: str):
    return [f.value for f in d.findings if f.category == category and f.key == key]


# ---- rootfs: never escape the subject ----------------------------------------

def test_absolute_symlink_resolves_inside_subject(tmp_path):
    put(tmp_path, "usr/lib/os-release", 'NAME="Subject Linux"\n')
    (tmp_path / "etc").mkdir()
    os.symlink("/usr/lib/os-release", tmp_path / "etc/os-release")
    assert rootfs.read_text(tmp_path, "etc/os-release") == 'NAME="Subject Linux"\n'


def test_dotdot_cannot_escape(tmp_path):
    put(tmp_path, "etc/passwd", "subject")
    os.symlink("../../../../etc/passwd", tmp_path / "escape")
    assert rootfs.read_text(tmp_path, "escape") == "subject"


def test_symlink_loop_returns_none(tmp_path):
    os.symlink("b", tmp_path / "a")
    os.symlink("a", tmp_path / "b")
    assert rootfs.resolve(tmp_path, "a") is None


# ---- operating systems -------------------------------------------------------

def test_windows_from_hive(tmp_path):
    put(tmp_path, "WINDOWS/system32/config/SOFTWARE", b"regf")
    put(tmp_path, "WINDOWS/system32/vmms.exe", b"MZ")      # same dirs, odd case, as on NTFS
    info = {"ProductName": "Windows 10 Pro", "DisplayVersion": "23H2",
            "CurrentBuild": "22631", "InstallDate": 1700000000}
    d = Dossier("c")
    assert os_detect.detect_windows(d, tmp_path, "/dev/sda3", reader=lambda p: info)
    assert d.best("os", "name").value == "Windows 11 Pro"
    assert d.best("os", "version").value == "23H2 build 22631"
    assert values(d, "os", "install_date") == ["2023-11-14"]
    assert "Hyper-V host" in values(d, "os", "role")


def test_windows_with_unreadable_hive_still_identified(tmp_path):
    put(tmp_path, "Windows/System32/config/SOFTWARE", b"garbage")

    def broken(_):
        raise RuntimeError("bad hive")

    d = Dossier("c")
    os_detect.detect_windows(d, tmp_path, "/dev/sda2", reader=broken)
    assert d.best("os", "name").value == "Windows"
    assert d.best("os", "name").confidence.value == "medium"


def test_esxi_bootbank(tmp_path):
    put(tmp_path, "boot.cfg", "bootstate=0\nkernel=b.b00\nkernelopt=autoPartition=FALSE\n"
                              "modules=b.b00 --- s.v00\nbuild=6.7.0-1.28.10302608\nupdated=3\n")
    put(tmp_path, "state.tgz", b"\x1f\x8b")
    d = Dossier("c")
    assert os_detect.probe(d, tmp_path, "/dev/sda5") == "esxi"
    assert d.best("os", "name").value == "VMware ESXi"
    assert d.best("os", "version").value == "6.7.0"


def test_esxi_scratch_logs(tmp_path):
    put(tmp_path, "log/shell.log", "2026-12-08T01:02:03Z shell[1]: rm -rf")
    d = Dossier("c")
    assert os_detect.detect_esxi(d, tmp_path, "/dev/sda2")
    assert values(d, "note", "esxi_scratch")


def test_proxmox_with_guests(tmp_path):
    put(tmp_path, "etc/os-release", 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\n')
    put(tmp_path, "var/lib/dpkg/status",
        "Package: bash\nVersion: 5.2\n\nPackage: pve-manager\nStatus: install ok installed\nVersion: 8.2.4\n")
    db = tmp_path / "var/lib/pve-cluster/config.db"
    db.parent.mkdir(parents=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE tree (inode INTEGER, parent INTEGER, name TEXT, data BLOB)")
    con.executemany("INSERT INTO tree VALUES (?,?,?,?)",
                    [(1, 0, "qemu-server", None), (2, 1, "100.conf", b""), (3, 1, "101.conf", b""),
                     (4, 0, "storage.cfg", b"")])
    con.commit()
    con.close()
    before = db.read_bytes()
    d = Dossier("c")
    assert os_detect.probe(d, tmp_path, "/dev/pve/root") == "proxmox"
    assert d.best("os", "name").value == "Proxmox VE"
    assert d.best("os", "version").value == "8.2.4"
    assert d.count("vm", "virtual_machine") == 2
    assert db.read_bytes() == before
    assert not (tmp_path / "var/lib/pve-cluster/config.db-journal").exists()


def test_truenas_core(tmp_path):
    put(tmp_path, "data/freenas-v1.db", b"SQLite")
    put(tmp_path, "etc/version", "TrueNAS-13.0-U6.1\n")
    put(tmp_path, "bin/freebsd-version", 'USERLAND_VERSION="13.1-RELEASE-p9"\n')
    d = Dossier("c")
    assert os_detect.probe(d, tmp_path, "/dev/ada0p2") == "truenas"
    assert d.best("os", "name").value == "TrueNAS CORE"
    assert d.best("os", "version").value == "TrueNAS-13.0-U6.1"


def test_freebsd(tmp_path):
    put(tmp_path, "bin/freebsd-version", '#!/bin/sh\nUSERLAND_VERSION="14.1-RELEASE"\n')
    d = Dossier("c")
    assert os_detect.probe(d, tmp_path, "/dev/ada0p2") == "freebsd"
    assert d.best("os", "version").value == "14.1-RELEASE"


def test_plain_linux(tmp_path):
    put(tmp_path, "etc/os-release", 'NAME="Ubuntu"\nVERSION="24.04.1 LTS (Noble Numbat)"\nVERSION_ID="24.04"\n')
    d = Dossier("c")
    assert os_detect.probe(d, tmp_path, "/dev/sda2") == "linux"
    assert d.best("os", "name").value == "Ubuntu"
    assert d.best("os", "version").value == "24.04.1 LTS (Noble Numbat)"


def test_macos(tmp_path):
    put(tmp_path, "System/Library/CoreServices/SystemVersion.plist",
        plistlib.dumps({"ProductName": "macOS", "ProductVersion": "14.6"}))
    d = Dossier("c")
    assert os_detect.probe(d, tmp_path, "/dev/disk0s2") == "macos"
    assert d.best("os", "version").value == "14.6"


def test_wd_my_cloud_data_volume(tmp_path):
    for share in ("Public", "SmartWare", "TimeMachineBackup", "Shared"):
        (tmp_path / share).mkdir()
    d = Dossier("c")
    assert os_detect.probe(d, tmp_path, "/dev/md1") == "nas"
    assert "WD My Cloud data volume" in values(d, "os", "role")


def test_synology(tmp_path):
    put(tmp_path, "etc.defaults/VERSION", 'majorversion="7"\nproductversion="7.2.1"\n')
    d = Dossier("c")
    os_detect.probe(d, tmp_path, "/dev/md0")
    assert d.best("os", "name").value == "Synology DSM"


def test_unknown_with_md_raid_concludes_nas_like():
    d = Dossier("c")
    d.add("disk", "layout", "/dev/sda1 Linux md RAID member", os_detect.C.HIGH, "blkid")
    os_detect.conclude(d)
    assert values(d, "os", "role")[0].startswith("NAS-like")


# ---- virtual disks -----------------------------------------------------------

def test_virtual_disks_and_ransomware_signs(tmp_path):
    ds = tmp_path / "vm1"
    put(ds, "vm1.vmx", '.encoding = "UTF-8"\ndisplayName = "App01"\n')
    put(ds, "vm1.vmdk", "# Disk DescriptorFile\nversion=1\n")
    put(ds, "vm1-flat.vmdk", b"\xeb\x63\x90" + b"\x00" * 8000)
    put(ds, "vm2.vmdk", b"KDMV" + b"\x00" * 600)
    put(ds, "vm3.vhdx", b"vhdxfile" + b"\x00" * 600)
    put(ds, "vm4.qcow2", b"QFI\xfb" + b"\x00" * 600)
    put(ds, "lms-flat.vmdk", os.urandom(8192))                 # encrypted raw disk
    put(ds, "lms.vmdk.lockbit", os.urandom(8192))              # renamed by ransomware
    d = Dossier("c")
    checks = {Path(c.path).name: c for c in vdisks.probe(d, tmp_path, "/dev/sda3")}
    assert values(d, "vm", "virtual_machine") == ["App01"]
    for ok in ("vm1.vmdk", "vm1-flat.vmdk", "vm2.vmdk", "vm3.vhdx", "vm4.qcow2"):
        assert checks[ok].healthy, ok
    assert not checks["lms-flat.vmdk"].healthy and "encrypted" in checks["lms-flat.vmdk"].note
    assert "appended" in checks["lms.vmdk.lockbit"].note
    assert d.count("encryption", "suspected_ransomware") == 2
    assert "ENCRYPTION SUSPECTED" in d.summary()


def test_vhd_footer_detected(tmp_path):
    p = put(tmp_path, "old.vhd", b"\x00" * 4096 + b"conectix" + b"\x00" * 504)
    assert vdisks.check(p).kind == "vhd"


def test_entropy_bounds():
    assert vdisks.entropy(b"\x00" * 100) == 0
    assert vdisks.entropy(bytes(range(256))) == 8


# ---- hardware and disks ------------------------------------------------------

DMI = {
    "system-manufacturer": "Dell Inc.\n", "system-product-name": "PowerEdge R730\n",
    "system-serial-number": "7XK2Q42\n", "bios-vendor": "Dell Inc.\n", "bios-version": "2.17.0\n",
    "bios-release-date": "03/13/2023\n",
    "processor-version": "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\nIntel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n",
}


def test_hardware(tmp_path):
    put(tmp_path, "proc/meminfo", "MemTotal:       263921588 kB\nMemFree: 1 kB\n")
    put(tmp_path, "sys/class/net/eno1/address", "18:66:da:aa:bb:cc\n")
    put(tmp_path, "sys/class/net/lo/address", "00:00:00:00:00:00\n")
    d = Dossier("c")
    hardware.probe(d, lambda argv: DMI.get(argv[-1], ""), tmp_path)
    assert d.best("hardware", "vendor").value == "Dell Inc."
    assert d.best("hardware", "cpu").value == "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz"
    assert d.best("hardware", "ram_gib").value == 251.7
    assert values(d, "hardware", "nic") == ["eno1 18:66:da:aa:bb:cc"]


def test_placeholder_dmi_ignored():
    assert hardware.clean("To Be Filled By O.E.M.\n") is None


def mk(name, fstype="", parent=None, label="", size=2**30, pttype=""):
    return Device(name, f"/dev/{name}", "part" if parent else "disk", size, False, False,
                  fstype=fstype, label=label, parent=parent, pttype=pttype, role=Role.SUBJECT)


def test_disks_layout_encryption_and_smart():
    devs = [mk("sda", pttype="gpt", size=600 * 2**30), mk("sda3", "VMFS_volume_member", "/dev/sda", "datastore1"),
            mk("sdb2", "crypto_LUKS", "/dev/sdb"), mk("sdc1", "linux_raid_member", "/dev/sdc")]
    smart = json.dumps({"model_name": "PERC H730", "serial_number": "00a1", "smart_status": {"passed": True}})
    d = Dossier("c")
    disks.probe(d, devs, lambda argv: smart)
    assert values(d, "disk", "disk") == ["/dev/sda PERC H730 (00a1) 600.0 GiB GPT SMART PASSED"]
    assert values(d, "disk", "datastore") == ["datastore1"]
    assert values(d, "encryption", "volume") == ["/dev/sdb2 LUKS"]
    assert any("md RAID" in v for v in values(d, "disk", "layout"))


def test_mount_subjects_uses_readonly_plans_and_skips_locked(tmp_path):
    devs = [mk("sda1", "ext4", "/dev/sda"), mk("sdb2", "crypto_LUKS", "/dev/sdb"),
            mk("sdc1", "ntfs", "/dev/sdc")]
    devs.append(Device("sdd1", "/dev/sdd1", "part", 1, False, False, fstype="ext4",
                       parent="/dev/sdd", role=Role.EVIDENCE))
    calls, skipped = [], []
    mounted = mount_subjects(devs, tmp_path, runner=lambda a: calls.append(a) or 0,
                             on_skip=lambda d, why: skipped.append(d.name))
    assert set(mounted) == {"/dev/sda1", "/dev/sdc1"}
    assert all("ro" in a[a.index("-o") + 1].split(",") for a in calls)
    assert skipped == ["sdb2"]


def test_esxi6_detection_fat_case_and_logs(tmp_path):
    """Field case: ESXi 6.x, bootbank names upper case on FAT, version only in the logs."""
    from redacted.dossier import Dossier
    from redacted.probe import os_detect

    boot = tmp_path / "sdb5"
    boot.mkdir()
    (boot / "BOOT.CFG").write_text("bootstate=0\ntitle=Loading VMware ESXi\nkernel=tboot.b00\n"
                                   "kernelopt=no-auto-partition\nmodules=b.b00 --- jumpstrt.gz --- s.v00\n")
    (boot / "STATE.TGZ").write_bytes(b"\x1f\x8b")
    scratch = tmp_path / "sdb2"
    (scratch / "log").mkdir(parents=True)
    (scratch / "log" / "hostd.log").write_text("2026-12-08T01:00:00Z info hostd[1] Log for VMware ESXi, "
                                               "pid=1, version=6.7.0, build=15160138, option=Release\n"
                                               "Product: VMware ESXi 6.7.0 build-15160138\n")
    d = Dossier("IR-T")
    assert os_detect.probe(d, boot, "/dev/sdb5") == "esxi"
    assert os_detect.probe(d, scratch, "/dev/sdb2") == "esxi"
    assert d.best("os", "name").value == "VMware ESXi"
    assert d.best("os", "version").value == "6.7.0 build 15160138"
    assert "VMware ESXi 6.7.0" in d.summary()


def test_linux_auth_log_is_not_esxi(tmp_path):
    from redacted.dossier import Dossier
    from redacted.probe import os_detect

    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/os-release").write_text('NAME="Debian GNU/Linux"\nVERSION_ID="13"\n')
    (tmp_path / "log").mkdir()
    (tmp_path / "log/auth.log").write_text("x")
    d = Dossier("IR-T")
    assert os_detect.probe(d, tmp_path, "/dev/sda1") != "esxi"


def test_esxi_from_layout_when_nothing_mounts():
    from redacted.dossier import Confidence, Dossier
    from redacted.probe import os_detect

    d = Dossier("IR-T")
    d.add("disk", "filesystem", '/dev/sdb1 vfat "ESXi" 0.0 GiB', Confidence.HIGH, "blkid")
    d.add("disk", "datastore", "/dev/sdb3", Confidence.HIGH, "blkid")
    os_detect.conclude(d)
    assert d.best("os", "name").value == "VMware ESXi"
