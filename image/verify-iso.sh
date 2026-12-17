#!/bin/sh
# shellcheck disable=SC2015  # ok() only prints; A && ok || bad is safe here
# Open a built ISO and fail unless the write-guard pieces are really inside it.
# Usage: sudo sh image/verify-iso.sh path/to/redacted.iso
# Needs: xorriso, squashfs-tools, initramfs-tools-core (unmkinitramfs).
set -eu
ISO=$1
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fail=0
ok()  { echo "  ok    $1"; }
bad() { echo "  FAIL  $1"; fail=1; }
has() { if [ -e "$W/$1" ] || [ -L "$W/$1" ]; then ok "$2"; else bad "$2 ($1 missing)"; fi; }

xorriso -osirrox on -indev "$ISO" -extract / "$W/iso" >/dev/null 2>&1

echo "Boot entries:"
# Every menu file on the ISO. An entry that starts the live kernel must carry
# every guard option; an entry that would boot the subject's own disk fails.
for f in $(find "$W/iso/boot/grub" "$W/iso/isolinux" -name '*.cfg' 2>/dev/null | sort); do
    cfg=${f#"$W"/iso/}
    echo "  -- $cfg"
    grep -nE '^\s*(linux|append|kernel|chainloader|COM32|com32|localboot|LOCALBOOT)\s' "$f" | sed 's/^/       /' || true
    if grep -qE '^\s*(chainloader|localboot|LOCALBOOT)\s|chain\.c32' "$f"; then
        bad "$cfg: has an entry that boots a local disk (would start the subject's OS)"
    fi
    live=$(grep -E '^\s*(linux|append)\s' "$f" | grep -c 'boot=live' || true)
    [ "$live" -gt 0 ] || continue
    for opt in toram noswap nopersistence md_mod.start_ro=1 systemd.gpt_auto=0 rd.systemd.gpt_auto=0; do
        n=$(grep -E '^\s*(linux|append)\s' "$f" | grep 'boot=live' | grep -c -- " $opt\( \|$\)" || true)
        [ "$n" -eq "$live" ] && ok "$cfg: $opt on all $live live entries" \
                             || bad "$cfg: $opt on only $n of $live live entries"
    done
    if grep -E '^\s*(linux|append)\s' "$f" | grep -q 'boot=live.* components'; then
        bad "$cfg: live-config components enabled"
    fi
done

echo "UEFI / Secure Boot:"
has iso/EFI/boot/bootx64.efi "EFI loader present"
if find "$W/iso/EFI" -iname 'grubx64.efi' | grep -q .; then ok "signed GRUB next to shim"; else bad "grubx64.efi missing (no Secure Boot chain)"; fi

echo "Initramfs (runs before live-boot scans disks):"
mkdir -p "$W/initrd"
unmkinitramfs "$W/iso/live/initrd.img" "$W/initrd" >/dev/null 2>&1
R=$(find "$W/initrd" -maxdepth 2 -type d -name scripts -printf '%h\n' | tail -1)
has "${R#"$W"/}/scripts/init-premount/redacted" "init-premount lock script"
has "${R#"$W"/}/usr/lib/redacted/writeguard.sh" "writeguard.sh"
[ -x "$R/usr/lib/redacted/writeguard.sh" ] && ok "writeguard.sh is executable" || bad "writeguard.sh is not executable (boot would stop)"
[ -x "$R/usr/sbin/blockdev" ] || [ -x "$R/sbin/blockdev" ] && ok "blockdev present" || bad "blockdev missing from initramfs"
has "${R#"$W"/}/usr/lib/udev/rules.d/00-redacted-readonly.rules" "udev read-only rule"
grep -q redacted "$R/scripts/init-premount/ORDER" 2>/dev/null && ok "premount script registered in ORDER" || bad "premount script not in ORDER"

echo "Live filesystem:"
unsquashfs -q -n -d "$W/fs" "$W/iso/live/filesystem.squashfs" \
    etc/systemd/system usr/bin/redacted usr/lib/redacted root/.bash_profile \
    etc/shadow etc/udev/rules.d etc/lvm/lvmlocal.conf etc/mdadm/mdadm.conf etc/network \
    usr/lib/live lib/live \
    usr/lib/systemd/system/redacted-writeguard.service usr/lib/systemd/system/redacted-proof.service \
    usr/lib/systemd/system/redacted-diag.service \
    usr/share/redacted >/dev/null
has fs/usr/bin/redacted "launcher"
has fs/usr/lib/redacted/src/redacted/writeguard.py "Redacted code"
has fs/usr/lib/redacted/vendor/textual "bundled Textual"
has fs/usr/lib/redacted/vendor/dissect/vmfs "bundled VMFS reader (dissect.vmfs)"
has fs/usr/lib/redacted/src/redacted/datastore.py "datastore module"
has fs/usr/lib/redacted/redacted-console "console script"
has fs/root/.bash_profile "tty1 autostart"
has "fs/etc/systemd/system/getty@tty1.service.d/zz-redacted-autologin.conf" "tty1 autologin applied last"
if find "$W/fs/etc/systemd/system" "$W/fs/usr/lib/systemd/system" -path '*getty@*.service.d/*' -type f \
        -exec grep -l -- '--autologin' {} + 2>/dev/null | grep -v 'getty@tty1.service.d/zz-redacted-autologin.conf' | grep -q .; then
    bad "another getty drop-in sets autologin"
else
    ok "only tty1 has autologin (root)"
fi
[ -d "$W/fs/usr/lib/live/config" ] || [ -d "$W/fs/lib/live/config" ] && bad "live-config is still installed" || ok "live-config removed"
has fs/etc/udev/rules.d/00-redacted-readonly.rules "udev rule in live system"
has fs/etc/systemd/system/sysinit.target.wants/redacted-writeguard.service "write-guard service enabled"
has fs/usr/share/redacted/redacted-logo.svg "logo assets"
for unit in udisks2.service smartd.service smartmontools.service live-config.service \
            systemd-fsck@.service systemd-fsck-root.service mdmonitor.service \
            mdcheck_start.timer xfs_scrub_all.timer e2scrub_all.timer fstrim.timer \
            dm-event.socket lvm2-monitor.service systemd-networkd.service ssh.service \
            ifup@.service networking.service ifupdown-pre.service apt-daily.timer apt-daily-upgrade.timer; do
    [ "$(readlink "$W/fs/etc/systemd/system/$unit" 2>/dev/null)" = /dev/null ] \
        && ok "masked $unit" || bad "$unit is not masked"
done
has fs/etc/systemd/system/multi-user.target.wants/redacted-proof.service "proof service installed (runs only with redacted.autorun=proof)"
grep -q 'ConditionKernelCommandLine=redacted.autorun=proof' "$W/fs/usr/lib/systemd/system/redacted-proof.service" 2>/dev/null \
    && ok "proof service is gated by its boot option" || bad "proof service not gated by redacted.autorun=proof"
grep -q 'ConditionKernelCommandLine=redacted.diag=1' "$W/fs/usr/lib/systemd/system/redacted-diag.service" 2>/dev/null \
    && ok "diagnostics service is gated by its boot option" || bad "diagnostics service not gated by redacted.diag=1"
grep -qE 'inet (dhcp|static)' "$W/fs/etc/network/interfaces" 2>/dev/null && bad "network interfaces configured" || ok "no network interface configured"
grep -q '^root:[!*]' "$W/fs/etc/shadow" && ok "root password locked" || bad "root has a usable password"
grep -q 'AUTO -all' "$W/fs/etc/mdadm/mdadm.conf" && ok "mdadm auto-assembly off" || bad "mdadm AUTO -all missing"
grep -q 'event_activation = 0' "$W/fs/etc/lvm/lvmlocal.conf" && ok "LVM event activation off" || bad "LVM event activation on"

[ "$fail" -eq 0 ] && echo "ISO verified." || { echo "ISO verification FAILED"; exit 1; }
