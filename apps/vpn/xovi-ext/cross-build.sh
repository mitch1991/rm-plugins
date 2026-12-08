#!/usr/bin/env bash
# Cross-builds rm-vpn.so for one reMarkable software version listed in firmware.toml, with that version's SDK and
# the qmake6 it ships (Qt 6, mkspec linux-oe-g++, in the SDK's native sysroot).
# Usage: apps/vpn/xovi-ext/cross-build.sh <version> [device]   (in the apps/vpn/kmods image, or a host with its tools)
# Output: out/xovi-ext/<version>/rm-vpn.so (debug info stripped) and its SHA-256. Fails unless the library is an
# AArch64 shared object without INTERP, RPATH/RUNPATH or TEXTREL, carries the xovi sections, and needs only
# libraries present in the SDK's target sysroot.
# KMODS_CACHE (downloads, SDK; shared with kmods/build.sh), XOVI_WORK (build tree) and XOVI_OUT default to out/.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
cache=${KMODS_CACHE:-$repo/out/cache}
work_root=${XOVI_WORK:-$repo/out/xovi-work}
out_root=${XOVI_OUT:-$repo/out/xovi-ext}

die() { echo "cross-build.sh: $*" >&2; exit 1; }
[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: cross-build.sh <version> [device]"
[ -f "$here/rm-vpn.pro" ] || die "$here/rm-vpn.pro not found"

fw_vars=$(python3 -I "$repo/apps/vpn/kmods/kmods.py" fw "$repo/firmware.toml" "$@") || die "cannot read firmware.toml"
eval "$fw_vars"
# shellcheck source=SCRIPTDIR/../kmods/sdk.sh
. "$repo/apps/vpn/kmods/sdk.sh"
[ "$fw_arch" = aarch64 ] || die "unsupported arch $fw_arch"

mkdir -p "$cache"
exec 9>"$cache/.lock"
flock 9
sdk_install "$cache"
exec 9>&-
# The Yocto setup script reads unset variables.
set +u
# shellcheck disable=SC1090
. "$sdk_env"
set -u
# Qt aborts on some paths and warns on every call without a UTF-8 locale.
export LC_ALL=C.UTF-8
qmake=$(command -v qmake6) || die "the SDK has no qmake6"
# A host Qt earlier in PATH would build for x86_64 against the wrong headers.
[[ "$qmake" == "$OECORE_NATIVE_SYSROOT"/* ]] || die "qmake6 at $qmake is not the SDK's"
echo "qmake6: Qt $("$qmake" -query QT_VERSION), spec $("$qmake" -query QMAKE_XSPEC)"

work="$work_root/$fw_version-$fw_device"
rm -rf "$work"
mkdir -p "$work"
(cd "$work" && "$qmake" "$here/rm-vpn.pro" && make -j"$(nproc)")
so="$work/rm-vpn.so"
[ -f "$so" ] || die "qmake/make did not produce rm-vpn.so"

kind=$(file -b "$so")
echo "file: $kind"
[[ "$kind" == "ELF 64-bit LSB shared object, ARM aarch64"* ]] || die "not an AArch64 shared object"
headers=$("$READELF" -lW "$so")
dynamic=$("$READELF" -dW "$so")
sections=$("$READELF" -SW "$so")
# An INTERP header would make the library a PIE executable; RPATH/RUNPATH would point into the build machine's
# SDK; TEXTREL needs writable code pages.
! grep -q '^ *INTERP' <<<"$headers" || die "rm-vpn.so has an INTERP program header"
! grep -Eq '\((RPATH|RUNPATH|TEXTREL)\)' <<<"$dynamic" || die "rm-vpn.so has RPATH, RUNPATH or TEXTREL"
for section in .xovi_info .xovi; do
  grep -qF " $section " <<<"$sections" || die "section $section missing (xovi entry points)"
done
# Every needed library must exist in the target sysroot, so it is part of the firmware the SDK was built from.
needed=$(sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p' <<<"$dynamic")
[ -n "$needed" ] || die "rm-vpn.so needs no libraries, expected Qt"
while IFS= read -r lib; do
  [ -e "$OECORE_TARGET_SYSROOT/usr/lib/$lib" ] || [ -e "$OECORE_TARGET_SYSROOT/lib/$lib" ] \
    || die "needed library $lib is not in the SDK's target sysroot"
done <<<"$needed"

# Assembled next to the final directory and moved into place only when complete.
out="$out_root/$fw_version.tmp"
rm -rf "$out"
mkdir -p "$out"
"$STRIP" --strip-debug -o "$out/rm-vpn.so" "$so"
(cd "$out" && sha256sum rm-vpn.so >rm-vpn.so.sha256)
rm -rf "${out%.tmp}" && mv "$out" "${out%.tmp}" && out=${out%.tmp}

echo "rm-vpn.so for $fw_version in $out, needs: ${needed//$'\n'/ }"
cat "$out/rm-vpn.so.sha256"
