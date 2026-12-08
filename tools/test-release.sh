#!/bin/sh
# Tests of tools/package-release.sh and the argument checks of tools/deploy.sh (no tablet needed).
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $1" >&2; exit 1; }

mkdir -p "$t/bin" "$t/kmods/6.12.49-imx" "$t/kmods2/6.12.49-imx"
for f in rm-vpnd rm-vpn; do echo "$f" > "$t/bin/$f"; done
echo so > "$t/rm-vpn.so"
for f in tun.ko wireguard.ko deps.txt; do echo "$f" > "$t/kmods/6.12.49-imx/$f"; done
echo x > "$t/kmods2/6.12.49-imx/tun.ko"

zip=$(sh "$repo/tools/package-release.sh" 3.29.1.0 v0.1.0 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/out")
[ "$(basename "$zip")" = "rm-vpn-v0.1.0-fw3.29.1.0.zip" ] || fail "zip name: $zip"
mkdir "$t/x" && unzip -q "$zip" -d "$t/x"
for p in plugin/bin/rm-vpnd plugin/bin/rm-vpn plugin/kmods/6.12.49-imx/wireguard.ko xovi/extensions.d/rm-vpn.so \
         xovi/exthome/qt-resource-rebuilder/rm-vpn-3.29.1.0.qmd xovi/exthome/rm-vpn/3.29.1.0/VpnTile.qml FIRMWARE SHA256SUMS; do
  [ -f "$t/x/$p" ] || fail "missing in zip: $p"
done
[ -x "$t/x/plugin/bin/rm-vpn" ] || fail "rm-vpn is not executable"
[ "$(cat "$t/x/FIRMWARE")" = "3.29.1.0" ] || fail "FIRMWARE"
(cd "$t/x" && sha256sum -c --quiet SHA256SUMS) || fail "SHA256SUMS of the zip content"

# Refusals: partial kmods, a tag with a path, a missing binary.
sh "$repo/tools/package-release.sh" 3.29.1.0 v0.1.0 "$t/bin" "$t/kmods2" "$t/rm-vpn.so" "$t/o2" 2>/dev/null && fail "partial kmods accepted"
sh "$repo/tools/package-release.sh" 3.29.1.0 ../v1 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/o2" 2>/dev/null && fail "bad tag accepted"
sh "$repo/tools/package-release.sh" 9.9.9 v0.1.0 "$t/bin" "$t/kmods" "$t/rm-vpn.so" "$t/o2" 2>/dev/null && fail "version without patches accepted"

# deploy.sh refuses before it connects anywhere.
sh "$repo/tools/deploy.sh" "$zip" -oProxyCommand=x 2>/dev/null && fail "option-like host accepted"
sh "$repo/tools/deploy.sh" "$t/missing.zip" 2>/dev/null && fail "missing zip accepted"
echo "ok"
