"""VMFS datastores, tested against Fox-IT's real VMFS 5 and VMFS 6 sample volumes.

The samples come from the dissect.vmfs source package (pinned by SHA-256 in
CI, see .github/workflows/ci.yml) and are unpacked to $REDACTED_VMFS_SAMPLES
as vmfs5.bin and vmfs6.bin. Without them these tests are skipped locally.
"""

import json
import os
from pathlib import Path

import pytest

from redacted import datastore as V
from redacted.devices import Role, parse_lsblk
from redacted.session import Backend, DemoOps, Session

SAMPLES = Path(os.environ.get("REDACTED_VMFS_SAMPLES", "/nonexistent"))
dissect = pytest.importorskip("dissect.vmfs")
needs_samples = pytest.mark.skipif(not (SAMPLES / "vmfs5.bin").exists(), reason="VMFS samples not unpacked")


@needs_samples
@pytest.mark.parametrize("name,version", [("vmfs5", "VMFS 5"), ("vmfs6", "VMFS 6")])
def test_open_and_survey_real_datastore(name, version):
    ds = V.Datastore.open(str(SAMPLES / f"{name}.bin"))
    try:
        assert ds.version == version and ds.label == name
        s = V.survey(ds)
        paths = {e.path for e in s.entries}
        assert {"/small", "/normal.vmdk", "/normal-flat.vmdk", "/directory"} <= paths
        assert any(e.path.startswith("/directory/") for e in s.entries)        # walked into subfolders
        flat = next(d for d in s.disks if d.path == "/normal-flat.vmdk")
        assert flat.kind == "flat" and not flat.looks_encrypted                # thin, all zeros
        wanted = {e.path for e in s.entries if V.wanted(e)}
        assert "/normal.vmdk" in wanted                                        # descriptor: collected
        assert "/normal-flat.vmdk" not in wanted and "/.fdc.sf" not in wanted  # disk data, metadata: never
        assert ds.open_file("/small").read() == b"tiny\n"
        csv = V.inventory_csv("/dev/sdb3", s)
        assert csv.splitlines()[0] == "device,path,bytes,modified_utc,type" and '"/small",5,' in csv
    finally:
        ds.close()


def test_open_garbage_fails_cleanly(tmp_path):
    junk = tmp_path / "junk.bin"
    junk.write_bytes(os.urandom(4 << 20))
    with pytest.raises(V.DatastoreError):
        V.Datastore.open(str(junk))


def test_encryption_and_rename_rules():
    rnd = os.urandom(3 * V.SAMPLE)
    assert V.classify_disk("/vm/vm-flat.vmdk", 10 << 30, rnd).looks_encrypted
    assert not V.classify_disk("/vm/vm-flat.vmdk", 10 << 30, bytes(3 * V.SAMPLE)).looks_encrypted
    assert not V.classify_disk("/vm/vm.vmdk", 10 << 30, b"KDMV" + rnd).looks_encrypted     # sparse header
    assert V.has_unknown_suffix("vm-flat.vmdk.akira") and V.has_unknown_suffix("vm.vmx.args")
    assert not V.has_unknown_suffix("vm.vmx.lck") and not V.has_unknown_suffix("vmware-3.log")
    assert not V.has_unknown_suffix("vm-flat.vmdk")


@needs_samples
def test_raw_sweep_finds_names_and_notes(tmp_path):
    sw = V.raw_sweep(str(SAMPLES / "vmfs5.bin"), 256 << 20)
    assert "normal-flat.vmdk" in sw.names and "normal.vmdk" in sw.names
    note = tmp_path / "blob.bin"
    note.write_bytes(os.urandom(1 << 20) + b"\x00ALL YOUR FILES HAVE BEEN ENCRYPTED. To get the decryptor "
                     b"contact us at abc.onion\x00" + os.urandom(1 << 20) + b"\x00vm01-flat.vmdk.akira\x00")
    seen = []
    sw = V.raw_sweep(str(note), 8 << 20, progress=lambda d, t: seen.append(d), every_s=0, chunk=1 << 20)
    assert sw.notes and "abc.onion" in sw.notes[0]
    assert "vm01-flat.vmdk.akira" in sw.names and seen


LSBLK = {"blockdevices": [
    {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 1800 << 30, "pttype": "gpt",
     "model": "PERC H730 Mini", "children": [
        {"name": "sdb1", "path": "/dev/sdb1", "type": "part", "size": 4 << 20, "fstype": "vfat", "label": "ESXi"},
        {"name": "sdb3", "path": "/dev/sdb3", "type": "part", "size": 1668 << 30,
         "fstype": "VMFS_volume_member"},
        {"name": "sdb4", "path": "/dev/sdb4", "type": "part", "size": 1600 << 30,
         "fstype": "VMFS_volume_member"}]},
    {"name": "sdc", "path": "/dev/sdc", "type": "disk", "size": 62 << 30, "children": [
        {"name": "sdc1", "path": "/dev/sdc1", "type": "part", "size": 62 << 30, "fstype": "exfat",
         "label": "REDACTED-EV"}]},
]}


@needs_samples
def test_session_collects_from_datastore_and_sweeps_unreadable_one(tmp_path):
    """sdb3 opens with the reader; sdb4 does not and is scanned raw instead."""
    unreadable = tmp_path / "sdb4.bin"
    unreadable.write_bytes(os.urandom(1 << 20) + b"\x00DC01-flat.vmdk.akira\x00" + os.urandom(1 << 20))
    sources = {"/dev/sdb3": str(SAMPLES / "vmfs5.bin"), "/dev/sdb4": str(unreadable)}
    from redacted.evidence import EvidenceDrive

    class B(Backend):
        def open_datastore(self, device):
            return V.Datastore.open(sources[device])

        def raw_sweep(self, device, limit, progress):
            return V.raw_sweep(sources[device], min(limit, 4 << 20), progress, every_s=0, chunk=1 << 20)

        def mounts(self, devices, on_skip):
            for d in devices:
                if d.fstype:
                    on_skip(d, "mount failed")
            return {}

        def unmount(self, m):
            pass

        def attach_evidence(self, device, session):
            root = tmp_path / "ev"
            root.mkdir(exist_ok=True)
            drive = EvidenceDrive(device, root, session.case)
            drive.case_dir.mkdir(parents=True, exist_ok=True)
            return drive

    events = []
    s = Session("A. Operator", "IR-T", lambda k, t: events.append((k, t)),
                B(read_devices=lambda: parse_lsblk(json.dumps(LSBLK)), ops=DemoOps(), probe_runner=lambda a: ""),
                case_root=tmp_path / "cases")
    assert s.run()
    assert set(s.datastores) == {"/dev/sdb3"} and [d.path for d in s.unreadable_vmfs] == ["/dev/sdb4"]
    assert any("VMFS 5 datastore 'vmfs5' opened read-only" in t for _, t in events)
    ev = next(d for d in s.devices if d.path == "/dev/sdc1")
    s.attach_evidence(ev)
    counts = s.collect()
    case = s.evidence.case_dir
    manifest = (case / "manifest.csv").read_text()
    assert "artifacts/sdb3/normal.vmdk" in manifest
    assert "normal-flat.vmdk" not in manifest                     # disk data is never copied
    assert (case / "datastore-sdb3.csv").exists()
    scan = (case / "raw-scan-sdb4.txt").read_text()
    assert "DC01-flat.vmdk.akira" in scan
    assert counts["files"] >= 1
    findings = {(f.category, f.key) for f in s.dossier.findings}
    assert ("disk", "datastore_contents") in findings and ("note", "raw_scan") in findings
    assert ("encryption", "suspected_ransomware") in findings     # the .akira name from the raw scan
    assert s.close().ok
