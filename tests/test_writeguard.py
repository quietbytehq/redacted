import errno
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from redacted.devices import Device, Role
from redacted.writeguard import (BlockOps, GuardBreach, lock, self_test,
                                 unlock_evidence, verify_all)

SCRIPT = Path(__file__).parents[1] / "image/config/includes.chroot/usr/lib/redacted/writeguard.sh"


class FakeOps(BlockOps):
    """Simulates a disk: ro flag, and how the kernel answers open/write."""

    def __init__(self, ro=True, open_errno=None, write_errno=errno.EPERM, ro_errno=None):
        self.ro_errno = ro_errno
        self.ro = {}
        self.default_ro = ro
        self.open_errno = open_errno
        self.write_errno = write_errno
        self.bytes_written = 0
        self.closed = 0

    def get_ro(self, path):
        if self.ro_errno:
            raise OSError(self.ro_errno, os.strerror(self.ro_errno))
        return self.ro.get(path, self.default_ro)

    def set_ro(self, path, ro):
        self.ro[path] = ro

    def open_write(self, path):
        if self.open_errno:
            raise OSError(self.open_errno, os.strerror(self.open_errno))
        return 99

    def write_empty(self, fd):
        if self.write_errno:
            raise OSError(self.write_errno, os.strerror(self.write_errno))
        return 0

    def close(self, fd):
        self.closed += 1


def dev(name, role=Role.SUBJECT, parent=None):
    return Device(name=name, path=f"/dev/{name}", type="part" if parent else "disk",
                  size=1, ro=False, removable=False, parent=parent, role=role)


def test_locked_disk_passes_on_write_refusal():
    ops = FakeOps()
    r = self_test("/dev/sda", ops)
    assert r.ok and r.stage == "write" and "EPERM" in r.detail
    assert ops.closed == 1


def test_open_refusal_also_passes():
    r = self_test("/dev/sda", FakeOps(open_errno=errno.EACCES))
    assert r.ok and r.stage == "open"


def test_writable_flag_fails_before_any_open():
    ops = FakeOps(ro=False)
    r = self_test("/dev/sda", ops)
    assert not r.ok and r.stage == "flag" and ops.closed == 0


def test_flag_set_but_write_accepted_fails():
    r = self_test("/dev/sda", FakeOps(write_errno=None))
    assert not r.ok and "accepted" in r.detail


@pytest.mark.parametrize("err", [errno.ENXIO, errno.ENOMEDIUM])
def test_empty_drive_is_not_a_breach(err):
    # QEMU/iDRAC empty floppy or card reader: the kernel cannot even read its flag
    r = self_test("/dev/fd0", FakeOps(ro_errno=err))
    assert r.ok and r.stage == "nomedium"
    r = self_test("/dev/sdx", FakeOps(open_errno=err))
    assert r.ok and r.stage == "nomedium"


def test_other_flag_errors_still_fail():
    r = self_test("/dev/sda", FakeOps(ro_errno=errno.EIO))
    assert not r.ok and r.stage == "error"


def test_unexpected_error_is_not_a_pass():
    assert not self_test("/dev/sda", FakeOps(write_errno=errno.EIO)).ok


def test_verify_all_raises_breach_and_names_disk():
    devices = [dev("sda"), dev("sdb"), dev("sdc", Role.EVIDENCE)]
    ops = FakeOps()
    ops.ro["/dev/sdb"] = False
    with pytest.raises(GuardBreach) as exc:
        verify_all(devices, ops)
    assert [f.device for f in exc.value.failures] == ["/dev/sdb"]


def test_lock_only_touches_subjects():
    devices = [dev("sda"), dev("sdc", Role.EVIDENCE), dev("loop0", Role.SYSTEM)]
    ops = FakeOps(ro=False)
    lock(devices, ops)
    assert ops.ro == {"/dev/sda": True}


def test_unlock_refuses_subject(tmp_path):
    with pytest.raises(PermissionError):
        unlock_evidence(dev("sda"), [dev("sda")], FakeOps(), tmp_path)


def test_unlock_evidence_disk_and_partitions(tmp_path):
    disk = dev("sdc", Role.EVIDENCE)
    part = dev("sdc1", Role.EVIDENCE, parent="/dev/sdc")
    ops = FakeOps()
    out = unlock_evidence(part, [dev("sda"), disk, part], ops, tmp_path)
    assert out == ["/dev/sdc", "/dev/sdc1"]
    assert ops.ro == {"/dev/sdc": False, "/dev/sdc1": False}
    assert (tmp_path / "unlocked").read_text().split() == ["/dev/sdc", "/dev/sdc1"]


# --- the boot script, with a fake sysfs and a fake blockdev -------------------

@pytest.fixture
def sandbox(tmp_path):
    sysfs = tmp_path / "sys/class/block"
    sysfs.mkdir(parents=True)
    for name in ("sda", "sda1", "sdb", "loop0", "zram0", "nvme0n1"):
        (sysfs / name).mkdir()
    calls = tmp_path / "calls"
    fake = tmp_path / "blockdev"
    fake.write_text(f'#!/bin/sh\necho "$@" >> {calls}\n[ "$2" != /dev/sdb ]\n')
    fake.chmod(0o755)
    env = {**os.environ, "REDACTED_SYSFS": str(tmp_path / "sys"),
           "REDACTED_STATE": str(tmp_path / "state"), "REDACTED_BLOCKDEV": str(fake)}
    return tmp_path, env, calls


def test_script_locks_all_but_system_devices(sandbox):
    tmp, env, calls = sandbox
    subprocess.run(["sh", str(SCRIPT), "lock-all"], env=env, check=True)
    assert calls.read_text().split("\n")[:-1] == [
        "--setro /dev/nvme0n1", "--setro /dev/sda", "--setro /dev/sda1", "--setro /dev/sdb"]
    assert (tmp / "state/lock-failed").read_text() == "/dev/sdb\n"


def test_script_skips_unlocked_evidence(sandbox):
    tmp, env, calls = sandbox
    (tmp / "state").mkdir()
    (tmp / "state/unlocked").write_text("/dev/sda\n")
    subprocess.run(["sh", str(SCRIPT), "lock", "/dev/sda"], env=env, check=True)
    assert not calls.exists()


def test_script_rejects_bad_usage(sandbox):
    _, env, _ = sandbox
    assert subprocess.run(["sh", str(SCRIPT), "wipe"], env=env).returncode == 2


# --- real kernel check, runs only where loop devices are usable (CI as root) --

def _loop_usable():
    return os.geteuid() == 0 and shutil.which("losetup") and os.path.exists("/dev/loop-control")


@pytest.mark.skipif(not _loop_usable(), reason="needs root and loop devices")
def test_real_loop_device_is_proven_locked_and_unchanged(tmp_path):
    img = tmp_path / "subject.img"
    img.write_bytes(os.urandom(1 << 20))
    before = hashlib.sha256(img.read_bytes()).hexdigest()
    loop = subprocess.run(["losetup", "-f", "--show", str(img)], capture_output=True,
                          text=True, check=True).stdout.strip()
    try:
        ops = BlockOps()
        ops.set_ro(loop, False)
        assert not self_test(loop, ops).ok          # writable: detected
        ops.set_ro(loop, True)
        r = self_test(loop, ops)
        assert r.ok, r.detail                        # locked: proven
    finally:
        subprocess.run(["losetup", "-d", loop], check=False)
    assert hashlib.sha256(img.read_bytes()).hexdigest() == before
