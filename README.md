# Redacted

**A read-only forensic live USB for incident response after a ransomware attack.**

Boot a compromised machine from Redacted and it never writes to the machine's own disks. It identifies what the machine is, mounts everything read-only, collects evidence onto a separate evidence drive, and lets investigators review it locally or over an isolated network. It works with any operating system: Windows, Linux, VMware ESXi, Proxmox, TrueNAS/FreeBSD, macOS and NAS appliances.

> **Status:** v0.1 in development. No ISO to download yet. See [docs/PLAN-v0.1.md](docs/PLAN-v0.1.md).

## Try the interface (demo data, touches no disks)

```
pip install textual
PYTHONPATH=src python3 -m redacted --demo           # amber briefing-room look
PYTHONPATH=src python3 -m redacted --demo --plain   # no effects
PYTHONPATH=src python3 -m redacted --demo-breach    # what a failed write guard looks like
```

Keys: Enter opens the case file, `l` custody log, `d` dossier, `b` briefing, `q` quit.

## ⚠️ Authorised use only

Redacted is a defensive tool for systems you own or are authorised to examine. It does no password cracking, no encryption bypass and has no evasion features. An encrypted volume is opened only when you supply its key or recovery file.

## Principles

1. **Forensic soundness.** Subject disks are set read-only at the block layer before anything is mounted. A write-guard self-test runs at boot; if any subject disk is writable, Redacted stops with a red banner.
2. **Offline by default.** No internet, no telemetry, no update checks. Everything is in the image.
3. **Evidence goes only to an evidence drive** you choose (a second USB or SSD), or to RAM if none is attached.
4. **Everything is logged** in a hash-chained chain-of-custody log, so any edit is detectable.

## Roadmap

| Version | Scope |
|---|---|
| v0.1 | Boot, write guard, passive probing, Subject Dossier, local text interface |
| v0.2 | Ransomware triage, log collectors, evidence drive, case report |
| v0.3 | Isolated network, SSH, web UI |
| v0.4 | Imaging mode, YARA and IOC loading |
| v0.5 | More filesystems and OS detectors, polish, docs |

## Licence

Apache-2.0. Copyright 2026 Quiet Byte. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
