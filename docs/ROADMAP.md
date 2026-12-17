# Roadmap

Order changed in December 2026: remote review moves ahead of triage, because responders are often remote and want to read the subject's logs (themselves or through an AI agent) as soon as it boots.

## v0.1: boot and see (done, v0.1.0)

- [x] Custody log, read-only mount rules, device roles, dossier model
- [x] Write guard: initramfs, udev and systemd locking; self-test that proves each lock without writing
- [x] Passive probing: hardware, disks, OS (Windows, ESXi, Proxmox, TrueNAS, FreeBSD, macOS, NAS, Linux), virtual disks
- [x] Local text interface: splash, start screen, briefing, case file, custody log, breach screen
- [x] Live image: Debian live-build config, safe kernel options on every boot entry, package list, kiosk console, ISO built and verified by GitHub Actions
- [x] QEMU proof: boot the ISO with synthetic subject disks (NTFS, ext4 in GPT, XFS, encrypted VMFS-like, LUKS) attached writable, run a full session, fail the build if any disk hash changes (first pass: run 48917143462)
- [x] Main screen starts Redacted on boot, in the full-colour navy console (cage + foot), plain console as fallback

## v0.1.1: evidence collection (brought forward, December 2026)

- [x] Evidence drive: only a filesystem labelled REDACTED-EV is ever unlocked; never formats; custody log moves onto it
- [x] Targeted collection: ESXi logs/config, VM .vmx/vmware.log, Windows hives/event logs, Linux logs/histories/cron; hashed on read and verified after copy; manifest.csv
- [x] Triage: ransom-note finder, modification timeline (timeline.csv), busiest hour in the dossier
- [x] Verified E01 disk images with ewfacquire/ewfverify (SHA-256)
- [x] Evidence screen in the console; --collect/--image in console mode
- [x] QEMU proof also collects and images, and checks the E01 equals the source disk

## v0.1.2: field fixes (December 2026)

- [x] Ransom notes need ransom wording, not just a name (435 false alarms on a normal laptop)
- [x] The boot stick is recognised after `toram` and not examined
- [x] Progress lines during collection

## v0.2.0: ESXi datastores (December 2026, after the first field visit)

The first real ESXi 6.x host (Dell R730, PERC H730, one 1.6 TiB VMFS 5 datastore) showed that
vmfs-tools cannot open a real VMFS 5 datastore and that ESXi on FAT bootbanks was not identified.

- [x] VMFS 5 and 6 read directly from the locked device with Fox-IT's dissect.vmfs (AGPL, bundled unmodified)
- [x] Datastore survey: every file listed, VMs named, every VM disk sampled for encryption, renamed files flagged
- [x] Datastore collection: .vmx, vmware.log, snapshot and descriptor files; inventory CSV; ransom notes by content
- [x] Raw-scan fallback for a datastore no reader can open: VM file names and ransom-note text from raw blocks
- [x] ESXi 6.x identified from FAT bootbanks (any name case), scratch logs, or the disk layout
- [x] Imaging and verification show percentage and time left; a running clock while any job works; version on screen
- [x] Tests and QEMU proof use Fox-IT's real VMFS 5 and 6 sample volumes, an ESXi-style disk and a damaged datastore

## v0.3: remote review

- Boot-time network prompt: list ports with link state, choose one, enter IP (default `10.77.77.10/24`); also readable from a config file
- No gateway, DNS, DHCP, IPv6, mDNS or LLDP; nftables default-drop in and out, allowing only the investigator address
- Read-only SSH: `investigator` user, key login, lands in a menu (dossier, logs, timeline, VMs, custody); every command logged
- Web UI over HTTPS (certificate generated at boot, token login): dossier, file browser, log viewer with search, downloads hashed and logged
- Read-only access for AI agents: the same menu with machine-readable output, so an agent on the investigator laptop can read and analyse
- Log viewers: ESXi (hostd, vpxa, vmkernel, shell, auth, persistent scratch), Windows event logs (python-evtx), Linux journal, auth.log, wtmp

## v0.4: triage and evidence

- Ransom-note finder, file census with entropy sampling, known ransomware extensions
- Encryption timeline: when mass modification started and ended
- Suspicious binaries and scripts; persistence (Windows run keys, services, tasks; Linux cron, systemd, authorized_keys; ESXi SSH state, local.sh)
- Evidence drive: choose and unlock only that disk; collected artifacts hashed and logged
- Case report (HTML, PDF); AI briefing pack export with personal data masked; plaso timeline

## v0.5: imaging and IOCs

- Imaging mode (ewfacquire, dc3dd, ddrescue) with hash verification, behind a confirmation
- YARA rules and hash lists loaded from the evidence drive

## v0.6: coverage and polish

- More filesystems (APFS, ReFS, wider ZFS) and OS detectors
- Documentation: iDRAC virtual media, writing the USB stick (Burn It!), investigator laptop setup
