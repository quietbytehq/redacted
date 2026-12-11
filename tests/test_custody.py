import json
from datetime import datetime, timezone

import pytest

from redacted.custody import GENESIS, CustodyLog, iter_entries, verify

T0 = datetime(2026, 12, 8, 9, 0, tzinfo=timezone.utc)


def make_log(tmp_path, n=4):
    path = tmp_path / "custody.jsonl"
    log = CustodyLog(path, operator="A. Operator", case="IR-2026-0001-001")
    for i in range(n):
        log.append(f"action-{i}", f"detail {i}", now=T0)
    return path


def rewrite(path, entries):
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries))


def test_fresh_log_verifies(tmp_path):
    path = make_log(tmp_path)
    result = verify(path)
    assert result.ok and result.entries == 4
    first = next(iter_entries(path))
    assert first["prev"] == GENESIS and first["seq"] == 0


def test_reopening_continues_the_chain(tmp_path):
    path = make_log(tmp_path, 2)
    CustodyLog(path, "A. Operator", "IR-2026-0001-001").append("later", now=T0)
    result = verify(path)
    assert result.ok and result.entries == 3


def test_edited_entry_fails(tmp_path):
    path = make_log(tmp_path)
    entries = list(iter_entries(path))
    entries[2]["detail"] = "tampered"
    rewrite(path, entries)
    result = verify(path)
    assert not result.ok and result.bad_seq == 2


def test_edited_and_rehashed_entry_breaks_next_link(tmp_path):
    from redacted.custody import entry_hash
    path = make_log(tmp_path)
    entries = list(iter_entries(path))
    entries[1]["detail"] = "tampered"
    entries[1]["hash"] = entry_hash(entries[1])
    rewrite(path, entries)
    result = verify(path)
    assert not result.ok and result.bad_seq == 2


def test_deleted_entry_fails(tmp_path):
    path = make_log(tmp_path)
    entries = list(iter_entries(path))
    del entries[1]
    rewrite(path, entries)
    assert not verify(path).ok


def test_artifact_hash_recorded(tmp_path):
    artifact = tmp_path / "hostd.log"
    artifact.write_bytes(b"evidence")
    log = CustodyLog(tmp_path / "c.jsonl", "op", "case")
    entry = log.record_artifact("collected", artifact)
    import hashlib
    assert entry["artifact_sha256"] == hashlib.sha256(b"evidence").hexdigest()
    assert verify(tmp_path / "c.jsonl").ok


def test_operator_required(tmp_path):
    with pytest.raises(ValueError):
        CustodyLog(tmp_path / "c.jsonl", "  ", "case")
