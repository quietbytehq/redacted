import pytest

from redacted.mounts import (Kind, Plan, assert_read_only, known_fstypes,
                             lvm_activate_argv, mdadm_assemble_argv, plan_for)


@pytest.mark.parametrize("fstype", known_fstypes())
def test_every_known_fstype_is_read_only(fstype):
    plan = plan_for(fstype, "/dev/sdz1", "/mnt/subject/sdz1")
    assert "rw" not in plan.argv
    if plan.kind is Kind.KERNEL:
        opts = plan.argv[plan.argv.index("-o") + 1].split(",")
        assert "ro" in opts and "rw" not in opts


@pytest.mark.parametrize("fstype,needed", [
    ("ext4", "noload"), ("xfs", "norecovery"), ("btrfs", "rescue=nologreplay"),
])
def test_journal_replay_blocked(fstype, needed):
    plan = plan_for(fstype, "/dev/sdz1", "/mnt/x")
    assert needed in plan.argv[plan.argv.index("-o") + 1].split(",")


def test_zfs_is_readonly_and_never_forced():
    plan = plan_for("zfs_member", "/dev/sdz", "/mnt/x")
    assert plan.kind is Kind.ZFS
    assert "readonly=on" in plan.argv and "-f" not in plan.argv


@pytest.mark.parametrize("fstype", ["crypto_LUKS", "BitLocker"])
def test_encrypted_is_never_mounted(fstype):
    plan = plan_for(fstype, "/dev/sdz2", "/mnt/x")
    assert plan.kind is Kind.LOCKED and plan.argv == []


def test_unknown_is_report_only():
    plan = plan_for("mystery_fs", "/dev/sdz3", "/mnt/x")
    assert plan.kind is Kind.REPORT and plan.argv == []


def test_guard_rejects_writable_plans():
    with pytest.raises(ValueError):
        assert_read_only(Plan("ext4", Kind.KERNEL, ["mount", "-t", "ext4", "-o", "rw", "/dev/x", "/m"]))
    with pytest.raises(ValueError):
        assert_read_only(Plan("ext4", Kind.KERNEL, ["mount", "-t", "ext4", "-o", "noload", "/dev/x", "/m"]))
    with pytest.raises(ValueError):
        assert_read_only(Plan("zfs_member", Kind.ZFS, ["zpool", "import", "-f", "tank"]))


def test_raid_and_lvm_helpers_are_readonly():
    assert "--readonly" in mdadm_assemble_argv("/dev/md0", ["/dev/sda1", "/dev/sdb1"])
    assert "--readonly" in lvm_activate_argv("vg0")
