# Redacted: tty1 logs in automatically and starts the investigation console.

# Unattended proof mode (used by the QEMU write-guard test): boot option
# redacted.autorun=proof runs one full read-only session, prints the result
# to the serial port and powers off. It never unlocks anything.
if [ "$(tty)" = /dev/tty1 ] && grep -qw 'redacted.autorun=proof' /proc/cmdline; then
    {
        echo "REDACTED-PROOF-BEGIN"
        /usr/bin/redacted --console --plain --operator "QEMU proof" --case IR-PROOF-0001
        echo "REDACTED-PROOF-SESSION rc=$?"
        lsblk -o NAME,RO,TYPE,SIZE,FSTYPE,MOUNTPOINTS
        echo "REDACTED-PROOF-END"
    } 2>&1 | tee /dev/ttyS0
    sync
    systemctl poweroff
    exit 0
fi

if [ "$(tty)" = /dev/tty1 ] && [ -z "${REDACTED_STARTED:-}" ]; then
    export REDACTED_STARTED=1
    /usr/lib/redacted/redacted-console
    echo
    echo "Redacted has closed. Subject drives stay locked read-only."
    echo "  redacted    start it again"
    echo "  poweroff    shut down"
    echo
fi
