#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Clone melonDS at the pinned commit into $1 (default: ./melonDS-src) and
# apply the patch series from patches/.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dest=${1:-melonDS-src}
url=$(sed -n 's/^url=//p' "$here/upstream.txt")
commit=$(sed -n 's/^commit=//p' "$here/upstream.txt")

if [ ! -d "$dest/.git" ]; then
    git clone --quiet "$url" "$dest"
fi
cd "$dest"
git checkout --quiet --detach "$commit"
set -- "$here"/patches/*.patch
if [ -e "$1" ]; then
    git -c user.name=kart-wpa -c user.email=kart-wpa@localhost am --quiet "$@"
fi
echo "melonDS ready in $(pwd)"
