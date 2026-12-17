#!/bin/sh
# shellcheck disable=SC2046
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

# 6. ESXi 6.x server disk, laid out like the field case: a FAT partition
#    labelled ESXi, FAT scratch with logs, a real VMFS 5 datastore (Fox-IT
#    sample) and a FAT bootbank whose names read back in upper case.
if [ -n "${VMFS_SAMPLES:-}" ] && [ -f "$VMFS_SAMPLES/vmfs5.bin" ]; then
    DS_SECTORS=$(( $(stat -c %s "$VMFS_SAMPLES/vmfs5.bin") / 512 ))
    truncate -s $(( (DS_SECTORS + 2048 * 200) * 512 )) esxi6-server.img
    printf 'label: gpt\nsize=8MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B\nsize=64MiB, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\nsize=%s, type=AA31E02A-400F-11DB-9590-000C2911D1B8\nsize=64MiB, type=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n' \
        "$DS_SECTORS" | sfdisk -q esxi6-server.img
    # shellcheck disable=SC2046  # "offset size" is split into $1 $2 on purpose
    part() {  # N -> "offset size" in bytes
        sfdisk -J esxi6-server.img | python3 -c "import json,sys; p=json.load(sys.stdin)['partitiontable']['partitions'][$1-1]; print(p['start']*512, p['size']*512)"
    }
    set -- $(part 1); L=$(losetup -f --show -o "$1" --sizelimit "$2" esxi6-server.img); mkfs.vfat -n ESXi "$L" >/dev/null; losetup -d "$L"
    set -- $(part 2); L=$(losetup -f --show -o "$1" --sizelimit "$2" esxi6-server.img); mkfs.vfat -n SCRATCH "$L" >/dev/null
    mount "$L" "$M"; mkdir -p "$M/log"
    printf '2026-12-08T01:00:00Z info hostd[2101] Log for VMware ESXi, pid=2101, version=6.7.0, build=15160138\n2026-12-08T01:00:01Z info hostd[2101] Product: VMware ESXi 6.7.0 build-15160138\n' > "$M/log/hostd.log"
    printf '2026-12-08T01:12:44Z shell[2201]: esxcli vm process list\n' > "$M/log/shell.log"
    umount "$M"; losetup -d "$L"
    set -- $(part 3); dd if="$VMFS_SAMPLES/vmfs5.bin" of=esxi6-server.img bs=4M seek="$1" oflag=seek_bytes conv=notrunc,sparse status=none
    set -- $(part 4); L=$(losetup -f --show -o "$1" --sizelimit "$2" esxi6-server.img); mkfs.vfat -n BOOTBANK1 "$L" >/dev/null
    mount -o shortname=winnt "$L" "$M"
    printf 'bootstate=0\ntitle=Loading VMware ESXi\nkernel=tboot.b00\nkernelopt=no-auto-partition\nmodules=b.b00 --- jumpstrt.gz --- s.v00\n' > "$M/BOOT.CFG"
    printf '\037\213' > "$M/STATE.TGZ"
    umount "$M"; losetup -d "$L"

    # 7. A damaged VMFS 5 datastore: the volume header still says VMFS (as
    #    blkid saw in the field) but the filesystem descriptor is gone, so no
    #    reader can open it. Redacted must fall back to the raw scan.
    cp --sparse=always "$VMFS_SAMPLES/vmfs5.bin" vmfs-damaged.img
    dd if=/dev/zero of=vmfs-damaged.img bs=1M seek=19 count=1 conv=notrunc status=none
    printf '\000DC01-flat.vmdk.akira\000DC01.vmx\000' | dd of=vmfs-damaged.img bs=1M seek=600 conv=notrunc status=none
    printf '\000Hi friends! All your files have been encrypted. To get the decryptor contact us at akiral2iz6a7qgd3ayp.onion with your personal ID.\000' \
        | dd of=vmfs-damaged.img bs=1M seek=900 conv=notrunc status=none
    # QEMU with cache=none needs image sizes in whole 4 KiB blocks
    for img in esxi6-server.img vmfs-damaged.img; do
        truncate -s %4M "$img"
    done
else
    echo "VMFS_SAMPLES not set: skipping the ESXi server and damaged-datastore disks"
fi
rmdir "$M"

sha256sum ./*.img > before.sha256
cat before.sha256

# Evidence drive (not a subject: kept in its own folder, not in before.sha256)
mkdir -p evidence
truncate -s 1G evidence/evidence.img
mkfs.ext4 -q -L REDACTED-EV evidence/evidence.img
