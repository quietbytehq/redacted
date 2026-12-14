<p align="center"><img src="assets/redacted-256.png" width="128" alt="Redacted logo"></p>

# Redacted

**A read-only forensic live USB for incident response after a ransomware attack.**

Boot a compromised machine from Redacted and it never writes to the machine's own disks. It identifies what the machine is, mounts everything read-only, collects evidence onto a separate evidence drive, and lets investigators review it locally or over an isolated network. It works with any operating system: Windows, Linux, VMware ESXi, Proxmox, TrueNAS/FreeBSD, macOS and NAS appliances.

> **Status:** v0.1.0: boots, locks every subject disk read-only, identifies the machine and shows the Subject Dossier on screen. Network review, triage and evidence collection come in v0.2 and v0.3 ([roadmap](docs/ROADMAP.md)). See the [field guide](docs/FIELD-GUIDE.md) and the [investigation workflow](docs/WORKFLOW.md).
>
> Every release ISO is built on GitHub Actions and must pass a write-guard proof first: it is booted in QEMU with test disks (NTFS, ext4, XFS, LUKS, an encrypted VMFS-like disk) attached writable, runs a full session, and the build fails if any disk changes by a single byte.

## Try the interface (demo data, touches no disks)

```
pip install textual
PYTHONPATH=src python3 -m redacted --demo           # Quiet Byte navy (--amber, --green for phosphor looks)
PYTHONPATH=src python3 -m redacted --demo --plain   # no effects
PYTHONPATH=src python3 -m redacted --demo-breach    # what a failed write guard looks like
```

Opens with the Quiet Byte logo and disclaimer (any key continues; `--no-splash` skips it). Keys: Enter opens the case file, `l` custody log, `d` dossier, `b` briefing, `q` quit.

## ⚠️ Authorised use only

Redacted is a defensive tool for systems you own or are authorised to examine. It does no password cracking, no encryption bypass and has no evasion features. An encrypted volume is opened only when you supply its key or recovery file.

## Disclaimer

Redacted is provided "AS IS", without warranties or conditions of any kind, as set out in the Apache License 2.0. Quiet Byte and the contributors accept no responsibility or liability for any loss, damage, data loss, legal consequence or other harm arising from the use or misuse of this software. You alone are responsible for being authorised to examine a machine, for following the law and your organisation's policies, and for how you handle the evidence. Redacted is designed never to write to the subject's disks, but no tool is perfect: verify its findings independently before relying on them in any legal, disciplinary or insurance matter. Not affiliated with or endorsed by any government or law-enforcement agency.

## Principles

1. **Forensic soundness.** Subject disks are set read-only at the block layer before anything is mounted. A write-guard self-test runs at boot; if any subject disk is writable, Redacted stops with a red banner.
2. **Offline by default.** No internet, no telemetry, no update checks. Everything is in the image.
3. **Evidence goes only to an evidence drive** you choose (a second USB or SSD), or to RAM if none is attached.
4. **Everything is logged** in a hash-chained chain-of-custody log, so any edit is detectable.

## Roadmap

| Version | Scope |
|---|---|
| v0.1 | Boot, write guard, passive probing, Subject Dossier, local text interface |
| v0.2 | Remote review: network port and IP chosen at boot, firewall, web UI, read-only SSH menu, read-only access for AI agents, log viewers (ESXi, Windows, Linux) |
| v0.3 | Ransomware triage (ransom notes, encryption timeline, persistence), evidence drive, case report, AI briefing pack, plaso |
| v0.4 | Imaging mode, YARA and IOC loading |
| v0.5 | More filesystems and OS detectors, polish, docs |

See [docs/ROADMAP.md](docs/ROADMAP.md) for details.

## Licence

Apache-2.0. Copyright 2026 Quiet Byte. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
