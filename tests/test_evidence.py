import csv
import hashlib
import os

import pytest

from redacted import collect as C
from redacted.custody import CustodyLog, verify
from redacted.devices import Device, Role
from redacted.evidence import LABEL, EvidenceDrive, EvidenceError, candidates
from redacted.imaging import ImageResult, acquire, acquire_argv
from redacted.session import Session, demo_backend


def dev(name, label="", fstype="", parent=None, role=Role.SUBJECT, size=1 << 30):
    return Device(name, f"/dev/{name}", "part" if parent else "disk", size, False, False,
                  fstype=fstype, label=label, parent=parent, role=role)


class Ops:
    def __init__(self):
        self.ro = {}

    def set_ro(self, path, ro):
        self.ro[path] = ro


def test_only_labelled_drives_are_candidates():
    devs = [dev("sda"), dev("sda1", "DATA", "ext4", "/dev/sda"),
            dev("sdb"), dev("sdb1", "redacted-ev", "exfat", "/dev/sdb"),
            dev("sdc1", LABEL, "squashfs", "/dev/sdc"),
            dev("sr0", LABEL, "exfat", role=Role.LIVE)]
    assert [d.name for d in candidates(devs)] == ["sdb1"]


def test_attach_refuses_unlabelled_drive(tmp_path):
    d = dev("sda1", "WINDOWS", "ntfs", "/dev/sda")
    log = CustodyLog(tmp_path / "c.jsonl", "op", "case")
    with pytest.raises(EvidenceError):
        EvidenceDrive.attach(d, [dev("sda"), d], "case", log, Ops(), tmp_path / "m", run=lambda a: 0,
                             state_dir=tmp_path)


def test_attach_unlocks_only_evidence_disk_and_mounts_rw(tmp_path):
    subj = [dev("sda"), dev("sda1", "", "ext4", "/dev/sda")]
    ev = [dev("sdb"), dev("sdb1", LABEL, "exfat", "/dev/sdb")]
    log = CustodyLog(tmp_path / "c.jsonl", "op", "IR-1")
    ops, calls = Ops(), []
    drive = EvidenceDrive.attach(ev[1], subj + ev, "IR-1", log, ops, tmp_path / "mnt",
                                 run=lambda a: calls.append(a) or 0, state_dir=tmp_path)
    assert ops.ro == {"/dev/sdb": False, "/dev/sdb1": False}           # nothing else touched
    assert calls[0][:3] == ["mount", "-o", "rw,noatime,nodev,nosuid,noexec"] and calls[0][3] == "/dev/sdb1"
    assert subj[0].role is Role.SUBJECT and ev[0].role is Role.EVIDENCE
    assert drive.case_dir.is_dir()
    assert (tmp_path / "unlocked").read_text().split() == ["/dev/sdb", "/dev/sdb1"]


def test_hashed_copy_manifest_and_log_move(tmp_path):
    src = tmp_path / "subject" / "log" / "hostd.log"
    src.parent.mkdir(parents=True)
    src.write_bytes(b"hostd evidence\n" * 1000)
    os.utime(src, (1_700_000_000, 1_700_000_000))
    log = CustodyLog(tmp_path / "ram.jsonl", "op", "IR-1")
    log.append("session_start")
    drive = EvidenceDrive(dev("sdb1", LABEL, "exfat"), tmp_path / "ev", "IR-1")
    drive.case_dir.mkdir(parents=True)
    drive.adopt_log(log)
    r = drive.copy(src, "sda2/log/hostd.log", log, "/dev/sda2:log/hostd.log")
    dest = drive.case_dir / "artifacts/sda2/log/hostd.log"
    assert r.sha256 == hashlib.sha256(src.read_bytes()).hexdigest() == hashlib.sha256(dest.read_bytes()).hexdigest()
    assert int(dest.stat().st_mtime) == 1_700_000_000                   # original time kept
    rows = list(csv.DictReader(open(drive.manifest)))
    assert rows[0]["sha256"] == r.sha256 and rows[0]["source"] == "/dev/sda2:log/hostd.log"
    assert log.path == drive.case_dir / "custody.jsonl"
    assert verify(log.path).ok and verify(log.path).entries == 3      # start, moved, collected


def test_collectors_and_triage(tmp_path):
    root = tmp_path
    for rel, data in {"boot.cfg": "build=6.7.0-1\n", "state.tgz": "x", "log/shell.log": "esxcli",
                      "vm1/vm1.vmx": 'displayName = "A"', "vm1/vm1.vmdk": "# Disk DescriptorFile",
                      "vm1/vm1-flat.vmdk": "x" * (2 << 20), "vm1/vmware.log": "log",
                      "vm1/HOW_TO_DECRYPT.txt": "Your files are encrypted. Pay in Bitcoin for the decryptor.", "Docs/report.docx.locked": "zz",
                      "Docs/README.txt": "normal readme"}.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data)
    plan = C.Plan()
    C.esxi(plan, root, "t")
    C.vms(plan, root, "t")
    dests = sorted(d for _, d in plan.items)
    assert "t/boot.cfg" in dests and "t/state.tgz" in dests and "t/log/shell.log" in dests
    assert "t/vm1/vm1.vmx" in dests and "t/vm1/vmware.log" in dests and "t/vm1/vm1.vmdk" in dests
    assert "t/vm1/vm1-flat.vmdk" not in dests                           # disk data: image it instead
    t = C.triage(root)
    assert [p.name for p, _ in t.notes] == ["HOW_TO_DECRYPT.txt"]
    assert t.files == 10 and sum(t.hours.values()) == 10
    assert C.timeline_csv({"/dev/x": t}).splitlines()[0] == "filesystem,hour_utc,files_modified"


def test_windows_and_linux_collectors(tmp_path):
    w = tmp_path / "w"
    for rel in ("WINDOWS/System32/config/SYSTEM", "WINDOWS/System32/winevt/Logs/Security.evtx",
                "Users/bob/NTUSER.DAT"):
        p = w / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x")
    plan = C.Plan()
    C.windows(plan, w, "w")
    got = {d for _, d in plan.items}
    assert any(d.endswith("SYSTEM") for d in got) and any(d.endswith("NTUSER.DAT") for d in got)
    assert any(d.endswith("Security.evtx") for d in got)
    lx = tmp_path / "l"
    for rel in ("etc/os-release", "var/log/auth.log", "root/.bash_history", "home/ann/.bash_history"):
        p = lx / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("x")
    plan = C.Plan()
    C.linux(plan, lx, "l")
    assert {"l/var/log/auth.log", "l/root/.bash_history", "l/home/ann/.bash_history"} <= {d for _, d in plan.items}


def test_imaging_parses_tool_output(tmp_path):
    h = "ab" * 32
    calls = []

    def stream(argv, on_line):
        calls.append(argv[0])
        if argv[0] == "ewfacquire":
            on_line("Status: at 50%.")
            return 0, f"Status: at 50%.\nSHA256 hash calculated over data:\t{h}\n"
        return 0, f"SHA256 hash stored in file:\t{h}\nSHA256 hash calculated over data:\t{h}\n"

    seen = []
    r = acquire("/dev/sda", tmp_path / "img" / "sda", "IR", "op", "disk", seen.append, stream)
    assert r.verified and r.sha256 == h and calls == ["ewfacquire", "ewfverify"] and seen == [50]
    assert "-u" in acquire_argv("/dev/sda", tmp_path / "x", "c", "e", "d")
    bad = acquire("/dev/sda", tmp_path / "img2" / "sda", "IR", "op", "d", stream=lambda a, f: (1, ""))
    assert not bad.verified


def test_session_collect_and_image_demo(tmp_path):
    events = []
    s = Session("op", "IR-EV", lambda k, t: events.append((k, t)), demo_backend(), case_root=tmp_path)
    assert s.run()
    [cand] = s.evidence_candidates()
    assert cand.path == "/dev/sdd1"
    drive = s.attach_evidence(cand)
    counts = s.collect()
    assert counts["files"] > 20 and (drive.case_dir / "timeline.csv").exists()
    sdb = next(d for d in s.devices if d.path == "/dev/sdb")
    r = s.image(sdb, allow_small_drive=True)
    assert isinstance(r, ImageResult) and r.verified
    assert verify(s.log.path).ok and s.log.path.parent == drive.case_dir
    with pytest.raises(EvidenceError):
        s.image(next(d for d in s.devices if d.path == "/dev/sdd"))      # the evidence disk itself


def test_manifest_uses_unix_line_endings(tmp_path):
    src = tmp_path / "f"
    src.write_text("x")
    log = CustodyLog(tmp_path / "c.jsonl", "op", "IR")
    drive = EvidenceDrive(dev("sdb1", LABEL, "exfat"), tmp_path / "ev", "IR")
    drive.case_dir.mkdir(parents=True)
    drive.copy(src, "a/f", log, "src:f")
    assert b"\r" not in drive.manifest.read_bytes()


def test_close_verifies_before_detaching(tmp_path):
    s = Session("op", "IR-C", lambda k, t: None, demo_backend(), case_root=tmp_path)
    assert s.run()
    s.attach_evidence(s.evidence_candidates()[0])
    result = s.close()
    assert result.ok and result.entries > 3


NOTE = "!!! ALL YOUR FILES HAVE BEEN ENCRYPTED !!!\nTo buy the decryptor visit http://abc.onion and enter your personal ID."


def test_ransom_notes_need_ransom_wording(tmp_path):
    """Names alone are not enough: the laptop test found 435 harmless matches."""
    real = {"akira_readme.txt": NOTE, "README.txt": NOTE, "how_to_restore.html": f"<p>{NOTE}</p>",
            "info.hta": NOTE, "RECOVER-abcde-FILES.txt": NOTE,
            "README-utf16.txt": NOTE.encode("utf-16")}
    decoys = {"README_en.txt": "Hyphenation dictionary for English, LGPL.",
              "_readme.txt": "CLDR unit test data. See LICENSE.",
              "document-edit-decrypt.svg": NOTE,                       # wrong type
              "gmreadme.txt": "General MIDI instrument set readme.",
              "NetIPsecMainModeCryptoSet.cmdletDefinition.cdxml": "<x/>",
              "how_to_play.md": "Press space to jump.",
              "gnupg-README.txt": "GnuPG can encrypt and decrypt files with your private key.",
              "readme-empty.txt": ""}
    for name, data in {**real, **decoys}.items():
        p = tmp_path / name
        p.write_bytes(data if isinstance(data, bytes) else data.encode())
    t = C.triage(tmp_path)
    assert sorted(p.name for p, _ in t.notes) == sorted(real)
    assert t.note_names()[0][1] == 1


def test_triage_progress(tmp_path):
    for i in range(25):
        (tmp_path / f"f{i}").write_text("x")
    seen = []
    t = C.triage(tmp_path, progress=seen.append, every=10)
    assert t.files == 25 and seen == [10, 20]


def test_small_flat_vmdk_is_never_collected(tmp_path):
    for rel, data in {"vm/vm.vmdk": "# Disk DescriptorFile\n", "vm/vm-flat.vmdk": "x" * 4096,
                      "vm/vm-000001-delta.vmdk": "x"}.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data)
    plan = C.Plan()
    C.vms(plan, tmp_path, "t")
    assert sorted(d for _, d in plan.items) == ["t/vm/vm.vmdk"]
