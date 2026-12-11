#!/bin/sh
# Stage Redacted's code, the pinned Python libraries and the logo into the
# image tree before `lb build`. Runs on the build host, not in the chroot.
set -eu
cd "$(dirname "$0")/.."

DEST=image/config/includes.chroot/usr/lib/redacted
SHARE=image/config/includes.chroot/usr/share/redacted
WHEELS=$(mktemp -d)
trap 'rm -rf "$WHEELS"' EXIT

rm -rf "$DEST/src" "$DEST/vendor" "$SHARE"
mkdir -p "$DEST/src" "$DEST/vendor" "$SHARE"

# Every wheel must match its SHA-256 in requirements-image.txt, or this fails.
python3 -m pip download --quiet --require-hashes --no-deps --only-binary=:all: \
    -r image/requirements-image.txt -d "$WHEELS"
for wheel in "$WHEELS"/*.whl; do
    python3 -m zipfile -e "$wheel" "$DEST/vendor"
done

cp -r src/redacted "$DEST/src/"
find "$DEST" -name __pycache__ -prune -exec rm -rf {} +
cp assets/redacted-logo.svg assets/redacted-mono.svg assets/favicon.svg assets/redacted-*.png "$SHARE/"

echo "staged: $(find "$DEST/src" -name '*.py' | wc -l) source files, $(find "$WHEELS" -name "*.whl" | wc -l) pinned wheels"
