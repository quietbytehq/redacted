# Redacted: project brief

You are building **Redacted**, a new open-source QuietByte project (GitHub org `quietbytehq`, licence Apache-2.0, copyright 2026 Quiet Byte, same NOTICE style as Quiet Byte's Ferry project). It is a **bootable live USB / ISO for incident response after a ransomware attack**. You boot a compromised machine from it, it **never writes to the machine's own disks**, it probes and identifies what the machine is, mounts everything read-only, collects evidence and logs onto a separate evidence drive, and lets investigators review it locally or over an isolated network. It must work for **any operating system**, not only VMware.

## Why

Organisations hit by ransomware often have encrypted VMware hosts and NAS appliances. Investigators need a safe way to examine infected hosts without altering the evidence and without trusting the infected operating system. Responders are often remote, so the image must also boot through Dell iDRAC virtual media, not only from a physical stick.

## Principles (non-negotiable)

1. **Forensic soundness.** Nothing is ever written to a source (subject) disk. This is enforced at the block layer, not by good behaviour. The boot console shows a **write-guard self-test** (try a write to a subject disk, show it fail) before any other step. If any subject disk is found writable, stop and show a red banner.
2. **Offline by default.** No internet, no telemetry, no update checks, no CDN assets. Every dependency is bundled in the image.
3. **Evidence output goes only to a separate evidence drive** the investigator selects (a second USB or SSD), or to RAM when none is attached. The app refuses to write to anything classified as a subject disk.
4. **Everything is logged.** An append-only chain-of-custody log where every entry includes the SHA-256 of the previous entry, so edits are detectable. Log who (operator name typed at start), what, when, and the hash of every artifact collected or viewed.
5. **Authorised use only.** This is a defensive tool for systems the user owns or may examine. No password cracking, no encryption bypass (an encrypted volume can be opened only if the user supplies the key), no evasion features. Add a clear notice on first screen and in the README.

## What it must do

### A. Boot and protection
- Debian stable `live-build` image, x86_64, UEFI (with Secure Boot via signed shim) and legacy BIOS, runs entirely from RAM (`toram` option). Also boots from a virtual-media ISO.
- Before any mount: a udev rule and early systemd unit set **every non-live, non-evidence block device read-only** (`blockdev --setro`), disable udisks auto-mount, disable swap, mask automounts, and block `fsck` and journal replay.
- Per-filesystem read-only options: ext2/3/4 `ro,noload`; XFS `ro,norecovery`; btrfs `ro,rescue=nologreplay`; NTFS read-only; FAT/exFAT `ro`; ZFS `zpool import -o readonly=on` (never `-f` without a warning); mdadm `--readonly` (`md_mod.start_ro=1`); LVM activated read-only; VMFS via `vmfs6-tools` (`vmfs6-fuse`) and `vmfs-tools`; HFS+/APFS via read-only FUSE drivers; UFS (FreeBSD/TrueNAS CORE) `ro`; ReFS best effort, read-only.
- Encrypted volumes (LUKS, BitLocker, FileVault) are **detected and reported**; opened read-only only if the user provides a key or recovery file.
- Hardware RAID: the controller presents a virtual disk, so read it like any disk, and never run controller utilities that write (clear, import, initialise).

### B. System detection ("probing")
A passive scan builds a **Subject Dossier** with a confidence level for each finding, with no writes:
- Hardware: vendor, model, serial, BIOS date, CPU, RAM, NICs and MACs (`dmidecode`, `lshw`), disks with SMART identity and health only (no self-tests), partition tables (GPT/MBR), filesystem signatures, RAID and LVM layout, encryption headers.
- Operating system by evidence: Windows (SOFTWARE hive: edition, build, install date), Linux (`os-release`), VMware ESXi (`boot.cfg`, bootbank, `state.tgz`, VMFS datastore labels), Proxmox, FreeBSD/TrueNAS, macOS, Hyper-V host, NAS firmware (e.g. WD My Cloud: Linux md RAID with a data volume), Veeam server, and unknown. Also list virtual disk files found (VMDK, VHD/VHDX, QCOW2, OVA) and their health by magic bytes.
- Output a plain-language summary, for example: "SUBJECT: Dell PowerEdge R730 / VMware ESXi 6.7 / 3 datastores / 14 virtual machines / ENCRYPTION SUSPECTED".

### C. Ransomware triage
- Ransom note finder (common name patterns, content patterns), reported with path and timestamps.
- File census: extension counts, and an **entropy sampling** of file headers to spot encrypted files (for example a VMDK or DOCX whose header no longer matches its magic and is high-entropy). Updatable list of known ransomware extensions.
- **Timeline of mass modification:** histogram of modification and change times to estimate when encryption started and ended.
- Suspicious binaries and scripts in recent locations (temp, scratch, `/tmp`, user profiles, downloads), with hashes.
- Persistence: Windows run keys, services and scheduled tasks; Linux cron, systemd units, `authorized_keys`, shell histories; ESXi SSH state, `shell.log`, `auth.log`.
- Log collectors per OS: Windows event logs (Security, System, RDP, PowerShell, Sysmon if present), Linux journal, `auth.log`, `wtmp`, `lastlog`, ESXi `hostd`, `vpxa`, `vmkernel`, `shell.log`, `auth.log` (including persistent scratch logs), Veeam logs, NAS logs. Copy to the evidence drive with hashes.
- IOC matching: a folder of YARA rules and hash lists, loadable from the evidence drive.
- Optional **imaging mode** (`ewfacquire`, `dc3dd` or `ddrescue`) to the evidence drive, with hash and verification, behind a confirmation. The source stays read-only.

### D. Review, locally and over a private network
- **Local:** a full-screen text interface (Textual or similar) with the case dashboard, dossier, findings and log viewer.
- **Isolated network (off by default, switched on by the operator):** fixed addresses, default `10.77.77.10/24` on the live system and `10.77.77.20` for the investigator laptop, configurable at build time and from a config file on the evidence drive. **No gateway, no DNS, no DHCP client, no IPv6, no mDNS, no LLDP, no routing.** `nftables` default-drop, allowing only SSH (key-only, from the one investigator address) and an HTTPS web UI (self-generated certificate at boot, token login). Never bridge interfaces.
- **SSH:** an `investigator` user in a restricted, read-only shell with a command menu, every command logged to the chain-of-custody log.
- **Web UI:** offline, no external assets. Read-only file browser, log viewer with search and filters, timeline view, findings and dossier, button to "copy to evidence drive", and a report download. Every view and download is logged with the file hash.
- Case report generator: HTML and PDF containing the dossier, findings, timeline, artifact list with hashes, and the chain of custody.

### E. Look and feel: top-secret briefing room
This is a fun requirement, and it must stay usable. A `--plain` mode turns the effects off.
- Black screen, amber or green phosphor text, monospaced font, subtle typewriter effect for the probing output, redaction bars that "reveal" findings, stamps like `CLASSIFIED`, `EYES ONLY`, `EVIDENCE LOCKED`.
- Persistent header on every screen: `TOP SECRET // INCIDENT RESPONSE // EYES ONLY`, case number (editable, e.g. `IR-2026-0001-001`), operator, clock, and a status strip `WRITE GUARD: ENGAGED, SUBJECT DRIVES LOCKED READ-ONLY`.
- Boot splash and menu styled like a briefing: "INITIALISING EVIDENCE HANDLING PROTOCOL", "PROBING SUBJECT SYSTEM", "FINGERPRINTING OPERATING SYSTEM", "SEALING SUBJECT DRIVES", then the dossier as a page that looks like a case file.
- **Do not use any real agency seal, logo or name (including FBI)** and do not claim any government affiliation. The style is a fictional tribute only.

## Technical choices

- Python 3.11+ for the tools and the text interface; a small web service (FastAPI or similar) for the web UI with bundled static files; shell only for boot glue.
- Parsers: use proven tools (`hivex`, `python-evtx`, `libvmdk`, `plaso` if size allows, `yara`, `ewf-tools`, `sleuthkit`). Do not write your own forensic parsers when a good library exists. Keep the ISO under about 2 GB if practical.
- Repository layout: `image/` (live-build config), `src/redacted/` (tools), `web/`, `tests/`, `docs/`, `.github/workflows/`. Release by tag `vX.Y.Z` through GitHub Actions: build the ISO, publish it with `SHA256SUMS`, pin actions to exact commits, checksum every downloaded tool (same approach as Ferry).
- Writing the stick: document using any USB writer (for example Quiet Byte's Burn It!), and document the iDRAC virtual-media route.

## Testing (required before any release)

- **Write-guard proof in QEMU:** boot the ISO with synthetic subject images attached (NTFS, ext4, XFS, a fake "encrypted" VMFS-like layout, LUKS), run a full session including collection, then verify every subject image's SHA-256 is **identical** before and after. Fail the build if not.
- Unit tests for the detectors using small fixture images (Windows-like, Linux-like, ESXi-like, NAS-like).
- A scripted fake "ransomware scene" (renamed extensions, high-entropy headers, ransom notes) to test triage and the timeline.
- Chain-of-custody log: a test that edits an entry and confirms the verification fails.

## Milestones

- v0.1: boot, write guard, passive probing, Subject Dossier, local interface.
- v0.2: ransomware triage, log collectors, evidence drive, report.
- v0.3: isolated network, SSH, web UI.
- v0.4: imaging mode, YARA and IOC loading.
- v0.5: more filesystems and OS detectors, polish, docs.

## Rules for you

- Start with a short plan and the file list for v0.1, then **wait for my go-ahead** before writing code.
- Work in small steps. Show me output as you go. Do not push, tag or publish without my yes.
- **Builds:** do not build the ISO on a developer laptop. Build with GitHub Actions; any other build host must be memory-capped, run one build at a time, and never auto-retry a failed build.
- Locally on my laptop run only unit tests, in the same memory-capped, low-priority way, one at a time.
- Never store or print secrets. Keep UI text short and plain, with the theatrical styling as an option.
