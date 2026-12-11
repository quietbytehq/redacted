import json

import pytest

from redacted.devices import Role, classify, parse_lsblk, subjects

LSBLK = {
    "blockdevices": [
        {"name": "loop0", "path": "/dev/loop0", "type": "loop", "size": 900000000, "ro": True, "rm": False,
         "fstype": "squashfs", "mountpoints": ["/run/live/rootfs/filesystem.squashfs"]},
        {"name": "sda", "path": "/dev/sda", "type": "disk", "size": 600000000000, "ro": False, "rm": False,
         "model": "PERC H730 Mini", "serial": "00a1", "tran": "", "mountpoints": [None],
         "children": [
             {"name": "sda1", "path": "/dev/sda1", "type": "part", "size": 4000000, "ro": False, "rm": False,
              "fstype": "vfat", "mountpoints": [None]},
             {"name": "sda3", "path": "/dev/sda3", "type": "part", "size": 500000000000, "ro": False, "rm": False,
              "fstype": "VMFS_volume_member", "label": "datastore1", "mountpoints": [None]},
         ]},
        {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 32000000000, "ro": False, "rm": True,
         "tran": "usb", "model": "Redacted Stick", "mountpoints": [None],
         "children": [
             {"name": "sdb1", "path": "/dev/sdb1", "type": "part", "size": 2000000000, "ro": True, "rm": True,
              "fstype": "iso9660", "label": "REDACTED", "mountpoints": ["/run/live/medium"]},
         ]},
        {"name": "sdc", "path": "/dev/sdc", "type": "disk", "size": 1000000000000, "ro": False, "rm": False,
         "tran": "usb", "model": "Evidence SSD", "mountpoints": [None],
         "children": [
             {"name": "sdc1", "path": "/dev/sdc1", "type": "part", "size": 1000000000000, "ro": False,
              "rm": False, "fstype": "ext4", "label": "EVIDENCE", "mountpoints": [None]},
         ]},
        {"name": "sr0", "path": "/dev/sr0", "type": "rom", "size": 0, "ro": False, "rm": True,
         "mountpoints": [None]},
    ]
}


@pytest.fixture
def devs():
    return parse_lsblk(json.dumps(LSBLK))


def roles(devices):
    return {d.name: d.role for d in devices}


def test_parse_flattens_children(devs):
    assert [d.name for d in devs] == ["loop0", "sda", "sda1", "sda3", "sdb", "sdb1", "sdc", "sdc1", "sr0"]
    assert next(d for d in devs if d.name == "sda3").parent == "/dev/sda"


def test_default_everything_unknown_is_subject(devs):
    r = roles(classify(devs))
    assert r["sda"] is r["sda1"] is r["sda3"] is Role.SUBJECT
    assert r["sdc"] is r["sdc1"] is Role.SUBJECT        # no evidence chosen yet
    assert r["sr0"] is Role.SUBJECT
    assert r["sdb"] is r["sdb1"] is Role.LIVE
    assert r["loop0"] is Role.SYSTEM


def test_choosing_evidence_partition_marks_whole_disk(devs):
    r = roles(classify(devs, evidence=["/dev/sdc1"]))
    assert r["sdc"] is r["sdc1"] is Role.EVIDENCE
    assert {d.name for d in subjects(devs)} == {"sda", "sda1", "sda3", "sr0"}


def test_evidence_cannot_be_live_medium(devs):
    with pytest.raises(ValueError):
        classify(devs, evidence=["/dev/sdb1"])


def test_unknown_evidence_path_is_ignored(devs):
    r = roles(classify(devs, evidence=["/dev/nope"]))
    assert r["sdc"] is Role.SUBJECT
