from redacted.dossier import Confidence as C
from redacted.dossier import Dossier


def test_esxi_summary():
    d = Dossier("IR-2026-0001-001")
    d.add("hardware", "vendor", "Dell", C.HIGH, "dmidecode")
    d.add("hardware", "model", "PowerEdge R730", C.HIGH, "dmidecode")
    d.add("os", "name", "VMware ESXi", C.HIGH, "boot.cfg")
    d.add("os", "version", "6.7", C.MEDIUM, "bootbank")
    for ds in ("datastore1", "datastore2", "SAN-01"):
        d.add("disk", "datastore", ds, C.HIGH, "VMFS label")
    for i in range(14):
        d.add("vm", "virtual_machine", f"vm{i}", C.MEDIUM, ".vmx")
    d.add("encryption", "suspected_ransomware", "high-entropy VMDK headers", C.MEDIUM, "entropy")
    assert d.summary() == ("SUBJECT: Dell PowerEdge R730 / VMware ESXi 6.7 / 3 datastores / "
                           "14 virtual machines / ENCRYPTION SUSPECTED")


def test_best_prefers_higher_confidence():
    d = Dossier("c")
    d.add("os", "name", "Linux", C.LOW, "guess")
    d.add("os", "name", "Proxmox VE", C.HIGH, "/etc/pve")
    assert d.best("os", "name").value == "Proxmox VE"


def test_unknown_machine():
    assert Dossier("c").summary() == "SUBJECT: Unknown machine / OS not identified"


def test_to_dict_is_json_ready():
    import json
    d = Dossier("c")
    d.add("encryption", "volume", "/dev/sda2 LUKS2", C.HIGH, "blkid")
    out = json.loads(json.dumps(d.to_dict()))
    assert out["findings"][0]["confidence"] == "high"
    assert "ENCRYPTED VOLUMES PRESENT" in out["summary"]


def test_summary_pairs_os_version_with_its_own_disk():
    """Proof run: ESXi on vdb and Debian on vdc must not read 'VMware ESXi 12 (bookworm)'."""
    from redacted.dossier import Confidence, Dossier, source_disk

    d = Dossier("c")
    d.add("os", "name", "VMware ESXi", Confidence.HIGH, "boot.cfg on /dev/vdb4")
    d.add("os", "version", "6.7.0 build 15160138", Confidence.MEDIUM, "log/hostd.log on /dev/vdb2")
    d.add("os", "name", "Debian GNU/Linux", Confidence.HIGH, "os-release on /dev/vdc1")
    d.add("os", "version", "12 (bookworm)", Confidence.HIGH, "os-release on /dev/vdc1")
    assert "VMware ESXi 6.7.0 build 15160138" in d.summary()
    assert source_disk("x on /dev/nvme0n1p2") == "nvme0n1" and source_disk("/dev/sdb3:LMS01") == "sdb"
