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
