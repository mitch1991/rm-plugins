#!/bin/sh
# Assembles the release zip of the VPN plugin for one software version.
# Usage: tools/package-release.sh <fw-version> <tag> <bin-dir> <kmods-dir> <rm-vpn.so> <out-dir>
#   bin-dir    holds the static aarch64 binaries rm-vpnd and rm-vpn
#   kmods-dir  is out/kmods (one <uname -r>/ directory per kernel, from apps/vpn/kmods/build.sh)
# Output: <out-dir>/rm-vpn-<tag>-fw<fw-version>.zip. Its top level is the layout tools/deploy.sh unpacks:
#   plugin/   -> /home/root/rm-plugins/vpn/   (bin/, kmods/)
#   xovi/     -> /home/root/xovi/             (extensions.d/rm-vpn.so, exthome/...)
# The zip carries its own SHA256SUMS; the checksum of the zip itself is added by the release workflow.
set -eu

[ $# -eq 6 ] || { echo "usage: package-release.sh <fw-version> <tag> <bin-dir> <kmods-dir> <rm-vpn.so> <out-dir>" >&2; exit 2; }
fw=$1 tag=$2 bin=$3 kmods=$4 so=$5 out=$6

# Both end up in file names, so keep them plain.
case "$fw" in ''|*[!0-9.]*) echo "bad firmware version: $fw" >&2; exit 2 ;; esac
case "$tag" in ''|*[!0-9A-Za-z._-]*|.*) echo "bad tag: $tag" >&2; exit 2 ;; esac

repo=$(cd "$(dirname "$0")/.." && pwd)
qmd="$repo/apps/vpn/qmd/$fw"
for f in "$bin/rm-vpnd" "$bin/rm-vpn" "$so" "$qmd/rm-vpn.qmd" "$qmd/VpnTile.qml" "$qmd/VpnSettings.qml" \
         "$qmd/VpnValidate.js" "$qmd/VpnFormat.js" "$qmd/vpn-network.svg" "$qmd/vpn-network-error.svg"; do
  [ -f "$f" ] || { echo "missing: $f" >&2; exit 1; }
done
# At least one kernel directory, and in each every module its deps.txt lists as shipped (a partial build must not ship).
found=0
for d in "$kmods"/*/; do
  [ -d "$d" ] || continue
  [ -f "${d}deps.txt" ] || { echo "incomplete or missing kmods in $d (no deps.txt)" >&2; exit 1; }
  shipped=$(sed -n 's/^shipped //p' "${d}deps.txt")
  [ -n "$shipped" ] || { echo "incomplete or missing kmods in $d (nothing shipped)" >&2; exit 1; }
  for m in $shipped; do
    [ -f "$d$m.ko" ] || [ -f "$d$(printf '%s' "$m" | tr _ -).ko" ] \
      || { echo "incomplete or missing kmods in $d: $m.ko" >&2; exit 1; }
  done
  found=1
done
[ "$found" = 1 ] || { echo "no kmods in $kmods" >&2; exit 1; }

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/plugin/bin" "$stage/plugin/kmods" "$stage/xovi/extensions.d" \
  "$stage/xovi/exthome/rm-vpn/$fw" "$stage/xovi/exthome/qt-resource-rebuilder"
install -m 0755 "$bin/rm-vpnd" "$bin/rm-vpn" "$stage/plugin/bin/"
cp -R "$kmods"/. "$stage/plugin/kmods/"
install -m 0644 "$so" "$stage/xovi/extensions.d/rm-vpn.so"
install -m 0644 "$qmd/rm-vpn.qmd" "$stage/xovi/exthome/qt-resource-rebuilder/rm-vpn-$fw.qmd"
install -m 0644 "$qmd/VpnTile.qml" "$qmd/VpnSettings.qml" "$qmd/VpnValidate.js" "$qmd/VpnFormat.js" \
  "$qmd/vpn-network.svg" "$qmd/vpn-network-error.svg" "$stage/xovi/exthome/rm-vpn/$fw/"
printf '%s\n' "$fw" > "$stage/FIRMWARE"
(cd "$stage" && find . -type f ! -name SHA256SUMS -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > SHA256SUMS)
# A fixed mtime, so building the same tag twice gives the same zip.
find "$stage" -exec touch -d '2000-01-01 00:00:00 UTC' {} +

mkdir -p "$out"
zipfile="$(cd "$out" && pwd)/rm-vpn-$tag-fw$fw.zip"
rm -f "$zipfile"
(cd "$stage" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 zip -X -q "$zipfile")
echo "$zipfile"
