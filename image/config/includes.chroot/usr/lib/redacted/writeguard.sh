#!/bin/sh
# Redacted write guard: set block devices read-only at the kernel level.
#
#   writeguard.sh lock /dev/sdX     lock one device (called by udev)
#   writeguard.sh lock-all          lock every block device (boot, initramfs)
#
# Skips loop, ram and zram devices (the live system's own) and anything the
# operator unlocked as the evidence drive (listed in $STATE/unlocked).
# Also used inside the initramfs, so it is plain POSIX sh.

set -u
SYSFS="${REDACTED_SYSFS:-/sys}"
STATE="${REDACTED_STATE:-/run/redacted}"
BLOCKDEV="${REDACTED_BLOCKDEV:-blockdev}"

mkdir -p "$STATE" 2>/dev/null || true

is_unlocked() {
    [ -f "$STATE/unlocked" ] && grep -qxF "$1" "$STATE/unlocked"
}

lock_one() {
    dev="$1"
    case "${dev##*/}" in
        loop*|ram*|zram*) return 0 ;;
    esac
    if is_unlocked "$dev"; then
        return 0
    fi
    if "$BLOCKDEV" --setro "$dev" 2>/dev/null; then
        echo "$dev" >> "$STATE/locked"
    else
        echo "$dev" >> "$STATE/lock-failed"
    fi
}

case "${1:-}" in
    lock)
        [ -n "${2:-}" ] || { echo "usage: $0 lock /dev/X" >&2; exit 2; }
        lock_one "$2"
        ;;
    lock-all)
        for entry in "$SYSFS"/class/block/*; do
            [ -e "$entry" ] || continue
            lock_one "/dev/${entry##*/}"
        done
        ;;
    *)
        echo "usage: $0 lock /dev/X | lock-all" >&2
        exit 2
        ;;
esac
exit 0
