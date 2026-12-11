#!/bin/sh
# Assembles the release zip of the split view plugin. It holds every firmware folder under apps/split/qmd/, because
# install.sh picks the one that matches the tablet exactly and refuses on any other.
# Usage: tools/package-split.sh <tag> <out-dir>
# Output: <out-dir>/rm-split-<tag>.zip with one top-level folder, rm-split/ (install.sh, uninstall.sh, lib.sh, qmd/,
# LICENSE, NOTICE). Unzip it on the PC, scp the folder to the tablet and run install.sh there (docs/split/USER.md §3).
set -eu

[ $# -eq 2 ] || { echo "usage: package-split.sh <tag> <out-dir>" >&2; exit 2; }
tag=$1 out=$2
case "$tag" in ''|*[!0-9A-Za-z._-]*|.*) echo "bad tag: $tag" >&2; exit 2 ;; esac

repo=$(cd "$(dirname "$0")/.." && pwd)
src=$repo/apps/split
for f in install.sh uninstall.sh lib.sh LICENSE NOTICE; do
  [ -f "$src/$f" ] || { echo "missing: $src/$f" >&2; exit 1; }
done
[ -n "$(find "$src/qmd" -mindepth 2 -type f 2>/dev/null | head -n 1)" ] || { echo "no patch files in $src/qmd" >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/rm-split"
cp -R "$src/qmd" "$stage/rm-split/qmd"
for f in install.sh uninstall.sh lib.sh LICENSE NOTICE; do cp "$src/$f" "$stage/rm-split/$f"; done
chmod 0755 "$stage/rm-split/install.sh" "$stage/rm-split/uninstall.sh"
# A fixed mtime, so building the same tag twice gives the same zip.
find "$stage" -exec touch -d '2000-01-01 00:00:00 UTC' {} +

mkdir -p "$out"
zipfile="$(cd "$out" && pwd)/rm-split-$tag.zip"
rm -f "$zipfile"
(cd "$stage" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 zip -X -q "$zipfile")
echo "$zipfile"
