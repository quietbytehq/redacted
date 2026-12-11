#!/bin/sh
# Inside the debian:trixie build container: enable the archive areas the image
# uses, then confirm every listed package exists before the long build starts.
set -eu
cd "$(dirname "$0")"

sed -i 's/^Components: main$/Components: main contrib non-free-firmware/' \
    /etc/apt/sources.list.d/debian.sources
apt-get update -qq

missing=""
pkgs=$(cat config/package-lists/*.list.chroot | sed 's/#.*//' | awk 'NF { print $1 }')
for pkg in $pkgs; do
    apt-cache show "$pkg" >/dev/null 2>&1 || missing="$missing $pkg"
done
if [ -n "$missing" ]; then
    echo "Packages not found in trixie:$missing" >&2
    exit 1
fi
echo "preflight: all packages present in trixie"
