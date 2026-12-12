#!/bin/sh
# shellcheck disable=SC2015
# Write-guard proof: boot the real ISO in QEMU with synthetic subject disks
# attached read-write, run a full session, then require every disk's SHA-256
# to be unchanged. Also boots once normally to screenshot the console.
#   run_proof.sh ISO SUBJECT_DIR OUT_DIR
set -eu
ISO=$(realpath "$1"); SUBJ=$(realpath "$2"); OUT=$3
HERE=$(dirname "$(realpath "$0")")
mkdir -p "$OUT"; OUT=$(realpath "$OUT")
W=$(mktemp -d)

# The exact kernel, initramfs and boot options the ISO's first menu entry uses
xorriso -osirrox on -indev "$ISO" -extract /live/vmlinuz "$W/vmlinuz" \
    -extract /live/initrd.img "$W/initrd.img" -extract /isolinux/live.cfg "$W/live.cfg" >/dev/null 2>&1
OPTS=$(grep -m1 -E '^\s*append ' "$W/live.cfg" | sed -E 's/^\s*append //; s/initrd=[^ ]+//')
echo "ISO boot options: $OPTS"

ACCEL=tcg; [ -w /dev/kvm ] && ACCEL=kvm
echo "accelerator: $ACCEL"
DRIVES=""
for img in "$SUBJ"/*.img; do
    # attached writable on purpose: only Redacted's own guard may protect them
    DRIVES="$DRIVES -drive file=$img,format=raw,if=virtio,cache=none"
done

boot() {  # name extra-options
    name=$1; extra=$2
    # shellcheck disable=SC2086
    qemu-system-x86_64 -machine "accel=$ACCEL" -m 4096 -smp 2 -no-reboot \
        -cdrom "$ISO" -kernel "$W/vmlinuz" -initrd "$W/initrd.img" \
        -append "$(echo "$OPTS" | sed 's/ quiet//') console=tty0 console=ttyS0,115200 systemd.show_status=1 $extra" \
        $DRIVES -vga std -display none \
        -serial "file:$OUT/serial-$name.log" -qmp "unix:$W/qmp-$name,server,nowait" &
    QPID=$!
    echo "$name: qemu pid $QPID"
}
shot() {  # name label
    python3 "$HERE/qmp.py" "$W/qmp-$1" screendump "$W/$2.ppm" 2>/dev/null \
        && convert "$W/$2.ppm" "$OUT/$2.png" 2>/dev/null && echo "  screenshot $2" || true
}

# 1. Proof boot: unattended session, powers off by itself
boot proof "redacted.autorun=proof"
t=0
while kill -0 "$QPID" 2>/dev/null; do
    sleep 10; t=$((t + 10))
    [ $((t % 30)) -eq 0 ] && shot proof "proof-$(printf %03d $t)s"
    if [ "$t" -ge 900 ]; then echo "proof boot did not finish in 900 s"; kill "$QPID"; break; fi
done
wait "$QPID" || true

# 2. Normal boot: screenshot the full-colour console, splash then start screen
boot ui "redacted.diag=1"
sleep 100; shot ui ui-1-splash-animating
sleep 20;  shot ui ui-2-splash-disclaimer
python3 "$HERE/qmp.py" "$W/qmp-ui" key spc 2>/dev/null || true; sleep 2
python3 "$HERE/qmp.py" "$W/qmp-ui" key spc 2>/dev/null || true; sleep 5
shot ui ui-3-start-screen
python3 "$HERE/qmp.py" "$W/qmp-ui" quit 2>/dev/null || kill "$QPID" 2>/dev/null || true
wait "$QPID" 2>/dev/null || true

# 3. Verdict
echo "---- proof session (serial log) ----"
sed -n '/REDACTED-PROOF-BEGIN/,/REDACTED-PROOF-END/p' "$OUT/serial-proof.log" | tr -d '\r' | tee "$OUT/proof-session.txt"
fail=0
check() { if grep -q -- "$2" "$OUT/proof-session.txt"; then echo "  ok    $1"; else echo "  FAIL  $1"; fail=1; fi; }
echo "---- checks ----"
check "session ran and ended"            "REDACTED-PROOF-END"
check "write guard engaged"              "WRITE GUARD ENGAGED"
check "session finished cleanly"         "REDACTED-PROOF-SESSION rc=0"
check "dossier produced"                 "SUBJECT:"
if sed -n '/REDACTED-PROOF-SESSION/,/REDACTED-PROOF-END/p' "$OUT/proof-session.txt" | grep -qE ' inet6? ' ; then
    echo "  FAIL  a network interface has an address (must stay offline)"; fail=1
else
    echo "  ok    no network interface has an address"
fi
check "custody chain verified"           "custody chain: VERIFIED"
if grep -q "WRITABLE" "$OUT/proof-session.txt"; then echo "  FAIL  a subject disk tested writable"; fail=1; fi
echo "---- subject disk hashes ----"
if (cd "$SUBJ" && sha256sum -c before.sha256); then
    echo "  ok    every subject disk is bit-for-bit unchanged"
else
    echo "  FAIL  a subject disk changed"; fail=1
fi
(cd "$SUBJ" && sha256sum ./*.img > "$OUT/after.sha256"; cp before.sha256 "$OUT/")
rm -rf "$W"
echo "---- console markers from the normal boot ----"
grep -a "redacted:" "$OUT/serial-ui.log" | tr -d '\r' | cut -c1-200 || true
if grep -aq "redacted: console login on tty1" "$OUT/serial-ui.log"; then
    echo "  ok    the main screen logged in and started Redacted"
else
    echo "  FAIL  the main screen never started Redacted"; fail=1
fi
if grep -aq "Authentication failure" "$OUT/serial-ui.log"; then echo "  FAIL  a console login failed"; fail=1; fi
if grep -aq "redacted: full-colour console failed" "$OUT/serial-ui.log"; then
    echo "  FAIL  the full-colour console failed and fell back to plain"; fail=1
elif sed -n '/--- processes ---/,/REDACTED-DIAG-END/p' "$OUT/serial-ui.log" | grep -aqE '\bcage\b' \
     && sed -n '/--- processes ---/,/REDACTED-DIAG-END/p' "$OUT/serial-ui.log" | grep -aqE '\bfoot\b'; then
    echo "  ok    the full-colour console (cage + foot) is running"
else
    echo "  FAIL  the full-colour console is not running"; fail=1
fi
echo "---- main screen diagnostics from the normal boot ----"
sed -n '/REDACTED-DIAG-BEGIN/,/REDACTED-DIAG-END/p' "$OUT/serial-ui.log" | tr -d '\r' | cut -c1-200
if [ "$fail" -ne 0 ]; then
    for log in proof ui; do
        echo "---- last 120 lines of serial-$log.log ----"
        tail -n 120 "$OUT/serial-$log.log" | tr -d '\r' | cut -c1-220
    done
    echo "WRITE-GUARD PROOF FAILED"
    exit 1
fi
echo "WRITE-GUARD PROOF PASSED"
