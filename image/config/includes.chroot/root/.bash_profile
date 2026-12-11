# Redacted: tty1 logs in automatically and starts the investigation console.

if [ "$(tty)" = /dev/tty1 ] && [ -z "${REDACTED_STARTED:-}" ]; then
    export REDACTED_STARTED=1
    echo "redacted: console login on tty1, starting Redacted" > /dev/kmsg 2>/dev/null || true
    /usr/lib/redacted/redacted-console
    echo
    echo "Redacted has closed. Subject drives stay locked read-only."
    echo "  redacted    start it again"
    echo "  poweroff    shut down"
    echo
fi
