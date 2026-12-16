#!/bin/sh
# Create synthetic subject disks for the write-guard proof and record their
# SHA-256. Run as root on the build host (needs loop devices).
#   make_subjects.sh OUTDIR
set -eu
OUT=$1
mkdir -p "$OUT"
cd "$OUT"
M=$(mktemp -d)

# 1. Windows-like NTFS, whole disk, with a synthetic ransom note and a renamed file
truncate -s 96M windows-ntfs.img
mkntfs -F -Q -q -L WINDOWS windows-ntfs.img 2>/dev/null   # warnings about Windows boot geometry are expected
ntfs-3g windows-ntfs.img "$M"
mkdir -p "$M/Windows/System32/config" "$M/Users/Public/Documents"
head -c 8192 /dev/urandom > "$M/Windows/System32/config/SOFTWARE"
printf 'All your files have been encrypted. To get the decryptor, contact us at example.onion with your personal ID. (synthetic test note)\n' > "$M/Users/Public/Documents/README_RESTORE.txt"
# decoys that must NOT be reported: ordinary readmes and "decrypt" in a file name
printf 'Hyphenation patterns for English. See LICENSE.\n' > "$M/Users/Public/Documents/README_en.txt"
printf '<svg xmlns="http://www.w3.org/2000/svg"/>\n' > "$M/Users/Public/Documents/document-edit-decrypt.svg"
head -c 65536 /dev/urandom > "$M/Users/Public/Documents/report.docx.locked"
umount "$M"

# 2. Linux root on ext4 inside a GPT partition
truncate -s 96M linux-ext4-gpt.img
printf 'label: gpt\n,,L\n' | sfdisk -q linux-ext4-gpt.img
# open the partition by byte offset: works with or without udev partition nodes
START=$(sfdisk -J linux-ext4-gpt.img | python3 -c 'import json,sys; print(json.load(sys.stdin)["partitiontable"]["partitions"][0]["start"])')
SIZE=$(sfdisk -J linux-ext4-gpt.img | python3 -c 'import json,sys; print(json.load(sys.stdin)["partitiontable"]["partitions"][0]["size"])')
LOOP=$(losetup -f --show -o $((START * 512)) --sizelimit $((SIZE * 512)) linux-ext4-gpt.img)
mkfs.ext4 -q -L rootfs "$LOOP"
mount "$LOOP" "$M"
mkdir -p "$M/etc" "$M/var/log"
printf 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\n' > "$M/etc/os-release"
printf 'Dec  8 01:02:03 host sshd[1]: Accepted password for root\n' > "$M/var/log/auth.log"
umount "$M"
losetup -d "$LOOP"

# 3. XFS with ESXi-style persistent scratch logs and a virtual machine folder
truncate -s 320M esxi-scratch-xfs.img
mkfs.xfs -q -L scratch esxi-scratch-xfs.img
mount -o loop esxi-scratch-xfs.img "$M"
mkdir -p "$M/log" "$M/vm1"
printf '2026-12-08T01:12:44Z shell[2201]: esxcli vm process list\n' > "$M/log/shell.log"
printf 'displayName = "App01"\n' > "$M/vm1/vm1.vmx"
printf '# Disk DescriptorFile\nversion=1\n' > "$M/vm1/vm1.vmdk"
head -c 65536 /dev/urandom > "$M/vm1/vm1-flat.vmdk"
umount "$M"

# 4. "Encrypted VMFS": nothing but random data, as a ransomware-encrypted datastore looks
head -c 96M /dev/urandom > vmfs-encrypted.img

# 5. LUKS2 volume; Redacted is given no key and must leave it closed
truncate -s 64M luks.img
head -c 64 /dev/urandom > "$M.key"
cryptsetup luksFormat --batch-mode --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000 \
    --key-file "$M.key" luks.img
rm -f "$M.key"
rmdir "$M"

sha256sum ./*.img > before.sha256
cat before.sha256

# Evidence drive (not a subject: kept in its own folder, not in before.sha256)
mkdir -p evidence
truncate -s 1G evidence/evidence.img
mkfs.ext4 -q -L REDACTED-EV evidence/evidence.img
