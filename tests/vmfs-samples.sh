#!/bin/sh
# Fetch Fox-IT's real VMFS 5 and VMFS 6 sample volumes from the dissect.vmfs
# 3.13 source package (pinned by SHA-256) and unpack them into $1.
# Used by CI unit tests and the QEMU proof. The data is not kept in this repo.
set -eu
OUT=${1:?usage: vmfs-samples.sh DIR}
SDIST=dissect_vmfs-3.13.tar.gz
SHA=904a4116b944acfc6a7a9de013ae1db14c760cb76138fd77c6a5b510b98c828d
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
python3 -m pip download --quiet --no-deps --no-binary :all: "dissect.vmfs==3.13" -d "$TMP"
echo "$SHA  $TMP/$SDIST" | sha256sum -c -
mkdir -p "$OUT"
tar -xzf "$TMP/$SDIST" -C "$TMP" dissect_vmfs-3.13/tests/_data/vmfs/vmfs5.bin.gz dissect_vmfs-3.13/tests/_data/vmfs/vmfs6.bin.gz
for v in vmfs5 vmfs6; do
    gunzip -c "$TMP/dissect_vmfs-3.13/tests/_data/vmfs/$v.bin.gz" > "$OUT/$v.bin"
done
echo "VMFS samples in $OUT: $(ls "$OUT")"
