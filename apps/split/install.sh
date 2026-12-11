#!/bin/sh
# Installs the split view patches (docs/split/DESIGN.md §8). Tethered: it starts xovi once by hand and never creates a
# systemd unit or drop-in. It never copies user data on the tablet; it prints the backup command for the PC instead.
# Usage: install.sh [--yes]     (--yes skips the backup confirmation, for tests)
# RM_SPLIT_ROOT puts everything under a fake root (CI); on the tablet it is unset and the paths are the real ones.
set -eu

# SPIKE.md §2. The bundle carries xovi and the extensions together.
XOVI_SHA256=d4df820c25c634c511de11067279d8310fa4f656dc52bd4540db6beac4ffd446
QRR_SHA256=6726f561557406f36347e43fc2b44a88deef4fb273d2ece88f48f427dad8800f

die() { echo "install.sh: $1" >&2; exit 1; }

yes=0
case "${1:-}" in
  "") ;;
  --yes) yes=1 ;;
  *) die "unknown argument '$1' (usage: install.sh [--yes])" ;;
esac

src=$(cd "$(dirname "$0")" && pwd)
. "$src/lib.sh"
root=${RM_SPLIT_ROOT:-}
root=${root%/}
# A fake root is for tests: "/" would be the tablet itself, so it is never accepted, and only a test run may replace
# the pinned hashes.
[ -z "${RM_SPLIT_ROOT:-}" ] || [ -n "$root" ] || die "RM_SPLIT_ROOT must not be /"
home=$root/home/root
xovi=$home/xovi
dest=$xovi/exthome/qt-resource-rebuilder
plugin_dir=$home/rm-plugins/split
manifest=$plugin_dir/manifest
if [ -n "$root" ] && [ "${RM_SPLIT_TEST:-}" = 1 ]; then
  XOVI_SHA256=${RM_SPLIT_XOVI_SHA256:-$XOVI_SHA256}
  QRR_SHA256=${RM_SPLIT_QRR_SHA256:-$QRR_SHA256}
fi

# Firmware: exact folder name match, never a prefix (qmd hashes change between point releases).
[ -r "$root/etc/os-release" ] || die "cannot read $root/etc/os-release: refusing to install on an unknown firmware"
version=$(sed -n 's/^IMG_VERSION=//p' "$root/etc/os-release" | tr -d '"' | head -n 1)
[ -n "$version" ] || die "IMG_VERSION not found in /etc/os-release: refusing to install on an unknown firmware"
[ -d "$src/qmd" ] || die "$src/qmd is missing: the plugin files are incomplete"
supported=$(find "$src/qmd" -mindepth 1 -maxdepth 1 -type d -exec basename {} \;)
printf '%s\n' "$supported" | grep -Fxq -- "$version" ||
  die "firmware $version is not supported (supported: $(echo $supported)). Nothing was changed. A new version needs a tested patch folder first."

# xovi and qt-resource-rebuilder are not installed by this script: they must be the pinned ones (SPIKE.md §2).
check_pinned() { # <file> <sha256> <name>
  [ -f "$1" ] || die "$3 not found at $1: install the pinned xovi bundle first (docs/split/SPIKE.md §2)"
  [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ] ||
    die "$3 at $1 is not the pinned version: refusing to mix versions (docs/split/SPIKE.md §2)"
}
check_pinned "$xovi/xovi.so" "$XOVI_SHA256" xovi
check_pinned "$xovi/extensions.d/qt-resource-rebuilder.so" "$QRR_SHA256" qt-resource-rebuilder
[ -x "$xovi/start" ] || die "$xovi/start is missing or not executable: the xovi install is incomplete"

patches=$src/qmd/$version
[ -d "$patches" ] || die "$patches is not a directory"
# Loose on purpose: any mention of AppLoad (even in a comment) blocks the install, because AppLoad lines made xochitl
# fail to start (DESIGN §8). A read error (status 2) must not pass as "no match".
rc=0; grep -rilq apploa "$patches" || rc=$?
[ "$rc" -eq 1 ] || die "a patch file in $patches mentions AppLoad or could not be read: refusing to install it"

# First install = no manifest. The backup must be off the tablet: a copy there fills the user partition.
if [ ! -f "$manifest" ] && [ "$yes" -eq 0 ]; then
  cat <<MSG
First install. Back up your documents to your PC before going on. Run this on the PC:

  scp -O -r root@10.11.99.1:/home/root/.local/share/remarkable/xochitl ./xochitl-backup

MSG
  printf 'Type "yes" once the backup is on your PC: '
  answer=
  read -r answer || true
  [ "$answer" = yes ] || die "backup not confirmed: nothing was changed"
fi

new=$(mktemp)
all=$(mktemp)
trap 'rm -f "$new" "$all" "$manifest.tmp"' EXIT
(cd "$patches" && find . -type f ! -name '._*' | sed 's|^\./||' | sort) > "$new"
[ -s "$new" ] || die "no patch files in $patches"
mkdir -p "$dest" "$plugin_dir"
while IFS= read -r rel; do printf '%s\n' "$dest/$rel"; done < "$new" > "$all"

# The manifest lists old and new files before anything is copied, so a failed copy (full disk) can still be undone
# with uninstall.sh. It is cut down to the new files at the end.
if [ -f "$manifest" ]; then cat "$manifest" "$all" | sort -u > "$manifest.tmp"; else cp "$all" "$manifest.tmp"; fi
mv "$manifest.tmp" "$manifest"
while IFS= read -r rel; do
  mkdir -p "$(dirname "$dest/$rel")"
  cp -- "$patches/$rel" "$dest/$rel" || die "could not copy $rel to $dest: run uninstall.sh to remove the partial install"
done < "$new"
# Files the previous install had and this one does not.
old=$(mktemp); trap 'rm -f "$new" "$all" "$old" "$manifest.tmp"' EXIT
cp "$manifest" "$old"
remove_entries "$old" "$all"
remove_empty_dirs "$old"
rm -f "$old"
cp "$all" "$manifest.tmp"
mv "$manifest.tmp" "$manifest"

[ ! -d "$home/.cache" ] || find "$home/.cache" -type d -name qmlcache -prune -exec rm -rf {} +

echo "Installed $version patches into $dest (manifest: $manifest). Starting xovi by hand; it does not start on boot."
cd "$home"
xovi/start || die "xovi/start failed: run $(dirname "$0")/uninstall.sh to return to stock"
