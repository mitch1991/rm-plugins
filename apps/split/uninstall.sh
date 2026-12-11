#!/bin/sh
# Removes the split view patches: only the files in the manifest, then the qmlcache. User data is left alone, and xovi
# stays installed because other plugins may use it (docs/split/DESIGN.md §8). Safe to run twice.
# Usage: uninstall.sh [--purge]     (--purge also removes the plugin's own settings, split.conf)
# RM_SPLIT_ROOT puts everything under a fake root (CI).
set -eu

die() { echo "uninstall.sh: $1" >&2; exit 1; }

purge=0
case "${1:-}" in
  "") ;;
  --purge) purge=1 ;;
  *) die "unknown argument '$1' (usage: uninstall.sh [--purge])" ;;
esac

root=${RM_SPLIT_ROOT:-}
home=$root/home/root
dest=$home/xovi/exthome/qt-resource-rebuilder
plugin_dir=$home/rm-plugins/split
manifest=$plugin_dir/manifest

if [ -f "$manifest" ]; then
  while IFS= read -r f; do
    # The manifest is ours, but never delete outside the patch directory, whatever it says.
    case "$f" in
      *..*) echo "uninstall.sh: skipping suspicious manifest entry: $f" >&2 ;;
      "$dest"/*) rm -f -- "$f" || die "could not remove $f" ;;
      *) echo "uninstall.sh: skipping manifest entry outside $dest: $f" >&2 ;;
    esac
  done < "$manifest"
  rm -f -- "$manifest"
  # Only empty directories go; rmdir refuses anything that still holds a file.
  rmdir "$dest/rmsplit" 2>/dev/null || true
  rmdir "$plugin_dir" 2>/dev/null || true
  echo "Removed the split view patches listed in the manifest."
else
  echo "No manifest at $manifest: nothing to remove."
fi

[ ! -d "$home/.cache" ] || find "$home/.cache" -type d -name qmlcache -prune -exec rm -rf {} +

if [ "$purge" -eq 1 ]; then
  rm -f -- "$home/.local/share/rm-plugins/split/split.conf"
  rmdir "$home/.local/share/rm-plugins/split" 2>/dev/null || true
  echo "Removed split.conf. Your documents are untouched."
fi
echo "Reboot the tablet to return to stock."
