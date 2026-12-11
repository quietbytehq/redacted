import json

from redacted.cli import main
from redacted.custody import iter_entries
from redacted.session import Session, default_case_number, demo_backend


def run_demo(tmp_path, breach=False):
    events = []
    s = Session("A. Operator", "IR-TEST-001", lambda k, t: events.append((k, t)),
                demo_backend(breach=breach), case_root=tmp_path)
    ok = s.run()
    return s, ok, events


def test_demo_session_end_to_end(tmp_path):
    s, ok, events = run_demo(tmp_path)
    assert ok
    steps = [t for k, t in events if k == "step"]
    assert steps == ["INITIALISING EVIDENCE HANDLING PROTOCOL", "SEALING SUBJECT DRIVES",
                     "PROBING SUBJECT SYSTEM", "FINGERPRINTING OPERATING SYSTEM"]
    assert s.dossier.summary() == ("SUBJECT: Dell Inc. PowerEdge R730 / VMware ESXi 6.7.0 / 2 datastores / "
                                   "14 virtual machines / ENCRYPTION SUSPECTED")
    saved = json.loads((tmp_path / "IR-TEST-001/dossier.json").read_text())
    assert saved["summary"] == s.dossier.summary()
    actions = [e["action"] for e in iter_entries(s.log.path)]
    assert actions[0] == "session_start" and "write_guard_engaged" in actions
    assert actions[-1] == "dossier_written"
    assert s.verify_log().ok


def test_breach_stops_before_anything_is_mounted(tmp_path):
    s, ok, events = run_demo(tmp_path, breach=True)
    assert not ok
    assert s.mounts == {} and s.dossier.findings == []
    assert "PROBING SUBJECT SYSTEM" not in [t for _, t in events]
    actions = [e["action"] for e in iter_entries(s.log.path)]
    assert "write_guard_breach" in actions and "mounted_read_only" not in actions
    assert "/dev/sdb1" in str(s.breach)


def test_case_number_format():
    from datetime import datetime
    assert default_case_number(datetime(2026, 3, 14)) == "IR-2026-0314-001"


def test_cli_console_demo(tmp_path, capsys):
    rc = main(["--demo", "--console", "--operator", "Tester", "--case", "IR-X", "--case-root", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0 and "DEMO DATA" in out and "ENCRYPTION SUSPECTED" in out
    assert (tmp_path / "IR-X/custody.jsonl").exists()


def test_cli_console_breach_exit_code(tmp_path):
    assert main(["--demo-breach", "--console", "--operator", "T", "--case-root", str(tmp_path)]) == 3


def test_cli_refuses_non_root_without_demo(monkeypatch):
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert main(["--console", "--operator", "T"]) == 2
