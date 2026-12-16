import json
from pathlib import Path

from redacted import live as L
from redacted.devices import Role, classify, parse_lsblk
from redacted.session import Backend, Session

LSBLK = {"blockdevices": [
    {"name": "loop0", "path": "/dev/loop0", "type": "loop", "size": 1, "ro": True, "fstype": "squashfs",
     "mountpoints": ["/run/live/rootfs/filesystem.squashfs"]},
    {"name": "sda", "path": "/dev/sda", "type": "disk", "size": 62 << 30, "fstype": "iso9660", "label": "REDACTED",
     "pttype": "dos", "model": "DataTraveler 3.0", "children": [
        {"name": "sda1", "path": "/dev/sda1", "type": "part", "size": 1 << 30, "fstype": "iso9660",
         "label": "REDACTED"},
        {"name": "sda2", "path": "/dev/sda2", "type": "part", "size": 1 << 20, "fstype": "vfat"}]},
    {"name": "sdb", "path": "/dev/sdb", "type": "disk", "size": 62 << 30, "fstype": "iso9660", "label": "OTHER",
     "children": []},
    {"name": "nvme0n1", "path": "/dev/nvme0n1", "type": "disk", "size": 512 << 30, "children": [
        {"name": "nvme0n1p2", "path": "/dev/nvme0n1p2", "type": "part", "size": 500 << 30, "fstype": "ext4"}]},
]}


def _image(path: Path, seed: bytes, size: int = 9 << 20) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((seed * (size // len(seed) + 1))[:size])
    return path


def test_same_image(tmp_path):
    run = _image(tmp_path / "ram/filesystem.squashfs", b"abc")
    _image(tmp_path / "stick/live/filesystem.squashfs", b"abc")
    _image(tmp_path / "other/live/filesystem.squashfs", b"abd")
    assert L.same_image(tmp_path / "stick", run)
    assert not L.same_image(tmp_path / "other", run)
    assert not L.same_image(tmp_path / "missing", run)
    assert not L.same_image(tmp_path / "stick", None)


def test_running_image(tmp_path):
    sq = _image(tmp_path / "run/live/medium/live/filesystem.squashfs", b"x", 10)
    bf = tmp_path / "sys/block/loop0/loop/backing_file"
    bf.parent.mkdir(parents=True)
    bf.write_text("/run/live/medium/live/filesystem.squashfs\n")
    assert L.running_image(tmp_path) == sq


def test_live_survives_rescan():
    devs = classify(parse_lsblk(json.dumps(LSBLK)), live=["/dev/sda1"])
    roles = {d.path: d.role for d in devs}
    assert roles["/dev/sda"] is roles["/dev/sda2"] is Role.LIVE
    assert roles["/dev/sdb"] is roles["/dev/nvme0n1p2"] is Role.SUBJECT


def test_session_marks_boot_stick(tmp_path):
    run = _image(tmp_path / "ram/filesystem.squashfs", b"img")
    trees = {"/dev/sda": _image(tmp_path / "m/sda/live/filesystem.squashfs", b"img").parents[1],
             "/dev/sdb": _image(tmp_path / "m/sdb/live/filesystem.squashfs", b"zzz").parents[1],
             "/dev/nvme0n1p2": tmp_path / "m/nvme"}
    (tmp_path / "m/nvme/etc").mkdir(parents=True)
    tried = []

    class B(Backend):
        def running_image(self):
            return run

        def mounts(self, devices, on_skip):
            out = {}
            for d in devices:
                if d.role is Role.SUBJECT and d.path in trees:
                    tried.append(d.path)
                    out[d.path] = trees[d.path]
                elif d.role is Role.SUBJECT and d.fstype:
                    on_skip(d, "mount failed")
            return out

        def unmount(self, mounts):
            pass

    from redacted.session import DemoOps
    events = []
    s = Session("A. Operator", "IR-T", lambda k, t: events.append((k, t)),
                B(read_devices=lambda: parse_lsblk(json.dumps(LSBLK)), ops=DemoOps(), probe_runner=lambda a: ""),
                case_root=tmp_path / "cases")
    assert s.run()
    roles = {d.path: d.role for d in s.devices}
    assert roles["/dev/sda"] is roles["/dev/sda1"] is roles["/dev/sda2"] is Role.LIVE
    assert roles["/dev/sdb"] is Role.SUBJECT                    # an ISO, but not the running image
    assert "/dev/sda" not in s.mounts and "/dev/sdb" in s.mounts
    assert not any("sda" in t for k, t in events if k == "warn")  # no "mount failed" noise
    assert any("Redacted boot stick" in t for _, t in events)
    assert '"boot_medium"' in (s.case_dir / "custody.jsonl").read_text()
    assert not any(str(f.value).startswith("/dev/sda") for f in s.dossier.findings)
