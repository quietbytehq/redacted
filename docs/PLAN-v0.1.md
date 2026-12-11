# Redacted v0.1 plan

Scope: boot, write guard, passive probing, Subject Dossier, local text interface.
The full brief is in [BRIEF.md](BRIEF.md). No code is written until this plan is approved.

## Steps

1. **Python core, tested on the laptop (unit tests only).**
   Device classification, the read-only mount-option table, the hash-chained custody log and the dossier model. These are pure logic and can be tested without root or real disks.
2. **Write guard.**
   A udev rule sets every new block device read-only (`blockdev --setro`) the moment it appears, unless it is the live medium. A oneshot systemd unit runs before `local-fs-pre.target` to re-apply it, turn swap off and mask udisks2, automount and fsck. The operator later *unlocks* only the disk they pick as the evidence drive.
3. **Write-guard self-test that never writes.** For each subject disk: check `BLKROGET` reports read-only, then try `open(O_WRONLY)` and require it to fail with `EACCES`/`EROFS`. Opening for write on a read-only block device is refused before any data moves, so the test itself cannot alter evidence. Any disk that passes the open shows the red banner and the session stops.
4. **Passive probing.** `lsblk --json`, `blkid -p` (low-level probe, no cache writes), `dmidecode`, `lshw`, `smartctl -i -H` (identity and health only), then read-only mounts per filesystem and OS detection from files (SOFTWARE hive via `hivex`, `os-release`, ESXi `boot.cfg`, and so on). Every finding carries a confidence level.
5. **Subject Dossier and local interface.** Textual app: header strip, dossier page, log viewer. `--plain` turns the briefing-room effects off.
6. **Live image.** Debian 13 (trixie) `live-build`, amd64, UEFI with signed shim + GRUB, legacy BIOS via isolinux, `toram` boot entry, ISO also usable as iDRAC virtual media.
7. **Proof in QEMU (required before release).** GitHub Actions boots the ISO with synthetic subject images (NTFS, ext4, XFS, fake VMFS-like, LUKS), runs a full probe session, and fails the build unless every image's SHA-256 is identical before and after.

## File list for v0.1

```
pyproject.toml
src/redacted/
  __init__.py
  __main__.py              # `python -m redacted`
  cli.py                   # entry point: --plain, --case, --operator
  devices.py               # enumerate and classify: live / evidence / subject
  writeguard.py            # setro, verify, non-writing self-test
  mounts.py                # per-filesystem read-only options table + mount/unmount
  custody.py               # append-only, SHA-256 hash-chained log + verify
  dossier.py               # findings with confidence, one-line summary
  probe/
    __init__.py
    hardware.py            # dmidecode, lshw, NICs/MACs
    disks.py               # partitions, fs signatures, RAID/LVM, encryption headers, SMART identity
    os_detect.py           # Windows, Linux, ESXi, Proxmox, FreeBSD/TrueNAS, macOS, NAS, Veeam
    vdisks.py              # VMDK/VHD(X)/QCOW2/OVA by magic bytes
  tui/
    __init__.py
    app.py                 # Textual app: dashboard, dossier, log viewer
    theme.py               # briefing-room and plain themes, stamps, header strip
image/
  auto/config              # live-build options (trixie, amd64, toram, bootloaders)
  auto/build
  auto/clean
  config/package-lists/redacted.list.chroot
  config/hooks/live/0100-redacted-lockdown.hook.chroot   # mask udisks2, automount, swap, fsck
  config/includes.chroot/etc/udev/rules.d/00-redacted-readonly.rules
  config/includes.chroot/usr/lib/systemd/system/redacted-writeguard.service
  config/includes.chroot/usr/lib/redacted/writeguard.sh
  config/bootloaders/grub-pc/ and isolinux/  # briefing-style menu, kernel args below
tests/
  test_custody.py          # includes: edit one entry -> verify fails
  test_mounts.py           # every filesystem gets its ro options, never a writable one
  test_devices.py          # classification from recorded lsblk JSON
  test_dossier.py          # summary line from fixture findings
  test_os_detect.py        # Windows-like, Linux-like, ESXi-like, NAS-like trees
  fixtures/make_fixtures.sh
  qemu/writeguard_proof.sh # boots ISO, runs session, compares hashes
.github/workflows/
  ci.yml                   # unit tests on push/PR
  release.yml              # on tag vX.Y.Z: build ISO, SHA256SUMS, publish (actions pinned to commits)
  qemu-proof.yml           # write-guard proof; release depends on it
docs/
  BRIEF.md
  PLAN-v0.1.md
```

Kernel arguments on every boot entry: `toram noswap md_mod.start_ro=1 systemd.gpt_auto=0 rd.systemd.gpt_auto=0` (final list confirmed during step 6). udisks2, fsck, mdadm and LVM auto-activation and ZFS import units are masked in the image itself.

### Write-guard layers (step 2, done)

1. **initramfs:** the udev rule and `writeguard.sh lock-all` run before live-boot searches disks for its medium.
2. **udev (00-redacted-readonly.rules):** any device that appears later, such as a USB disk plugged in mid-session, is locked first.
3. **systemd (redacted-writeguard.service):** `lock-all` again before `local-fs-pre.target`, plus `swapoff -a`.
4. **Self-test:** `BLKROGET` must say read-only, then a zero-byte `write()` must be refused with EPERM. Tested on a real loop device: the image's SHA-256 does not change.
5. **Evidence unlock:** only a disk classified as evidence can be made writable. It is registered first, so udev does not re-lock it.

## Read-only mount table (v0.1)

| Filesystem | Options |
|---|---|
| ext2/3/4 | `ro,noload` |
| XFS | `ro,norecovery` |
| btrfs | `ro,rescue=nologreplay` |
| NTFS | `ntfs3` `ro` (fallback `ntfs-3g -o ro`) |
| FAT / exFAT | `ro` |
| ZFS | `zpool import -o readonly=on -N` (no `-f` without a warning) |
| mdadm | `--readonly` + `md_mod.start_ro=1` |
| LVM | `vgchange -ay --readonly` with `locking_type=4` equivalent |
| VMFS 5/6 | `vmfs-fuse` / `vmfs6-fuse` (read-only by design) |
| HFS+ / APFS | read-only FUSE (`hfsplus ro`, `apfs-fuse`) |
| UFS | `ro,ufstype=ufs2` |
| ReFS | detected and reported only (no reliable Linux reader yet) |
| LUKS / BitLocker / FileVault | detected and reported; opened read-only only with a user-supplied key |

## Open questions for you

1. Phosphor colour default: amber or green?
2. ISO size target ~2 GB: plaso moves out of v0.1 (decided: it arrives with triage in v0.3).
3. Builds: GitHub Actions only, or also the LAN build container?
