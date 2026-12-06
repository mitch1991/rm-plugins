#!/usr/bin/env bash
# Builds tun.ko and wireguard.ko for one reMarkable software version listed in firmware.toml.
# Usage: apps/vpn/kmods/build.sh <version> [device]   (in the ./Dockerfile image, or a host with the same tools)
# Output: out/kmods/<uname -r>/*.ko plus deps.txt (load order, "shipped" or "stock" per module). Fails when the
# .config differs from stock ferrari_defconfig beyond config-allowlist.txt, any vermagic differs from firmware.toml,
# or the exported symbols differ from a plain ferrari_defconfig build (also built here, see check_symvers in kmods.py).
# KMODS_CACHE (downloads, SDK; kept), KMODS_WORK (kernel tree; replaced each run) and KMODS_OUT default to out/.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
cache=${KMODS_CACHE:-$repo/out/cache}
work_root=${KMODS_WORK:-$repo/out/work}
out_root=${KMODS_OUT:-$repo/out/kmods}
helper=(python3 -I "$here/kmods.py")

die() { echo "build.sh: $*" >&2; exit 1; }
[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: build.sh <version> [device]"

fw_vars=$("${helper[@]}" fw "$repo/firmware.toml" "$@") || die "cannot read firmware.toml"
eval "$fw_vars"
[ "$fw_arch" = aarch64 ] || die "unsupported arch $fw_arch"

# Downloads into the cache and verifies the SHA-256, also for files cached by an earlier run.
fetch() {
  local url=$1 sha=$2 dest=$3
  if [ -f "$dest" ] && echo "$sha  $dest" | sha256sum -c --status; then
    return
  fi
  rm -f "$dest" "$dest.part"
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$dest.part" "$url"
  echo "$sha  $dest.part" | sha256sum -c --quiet || { rm -f "$dest.part"; die "checksum mismatch: $url"; }
  mv "$dest.part" "$dest"
}

mkdir -p "$cache"
# Parallel builds (T4 matrix) share the cache: serialise downloads and the SDK install.
exec 9>"$cache/.lock"
flock 9
fetch "$fw_sdk_url" "$fw_sdk_sha256" "$cache/$fw_sdk_installer"
fetch "$fw_kernel_tarball_url" "$fw_kernel_tarball_sha256" "$cache/$fw_kernel_tarball"

# Installed once per installer checksum. The installer writes absolute paths into the SDK, so the marker holds
# the install path and a moved cache (host run, then Docker) reinstalls. It is written last.
sdk="$(cd "$cache" && pwd -P)/sdk-$fw_sdk_sha256"
if [ "$(cat "$sdk/.installed" 2>/dev/null)" != "$sdk" ]; then
  rm -rf "$sdk"
  sh "$cache/$fw_sdk_installer" -y -d "$sdk"
  echo "$sdk" >"$sdk/.installed"
fi
exec 9>&-
env_setup=("$sdk"/environment-setup-*)
[ ${#env_setup[@]} -eq 1 ] && [ -f "${env_setup[0]}" ] || die "expected one environment-setup-* in $sdk"
# The Yocto setup script reads unset variables.
set +u
# shellcheck disable=SC1090
. "${env_setup[0]}"
set -u
[ "${ARCH:-}" = arm64 ] && [ -n "${CROSS_COMPILE:-}" ] || die "SDK did not set ARCH=arm64 and CROSS_COMPILE"
# Userspace flags from the SDK must not leak into the kernel build (KCFLAGS is read by kbuild).
unset CFLAGS CPPFLAGS CXXFLAGS LDFLAGS KCFLAGS KAFLAGS KCPPFLAGS CC LD AS
command -v "${CROSS_COMPILE}gcc" >/dev/null || die "${CROSS_COMPILE}gcc not found"

work="$work_root/$fw_version-$fw_device"
rm -rf "$work"
mkdir -p "$work/src"
tar -xzf "$cache/$fw_kernel_tarball" --no-same-owner -C "$work/src"
tops=("$work/src"/*/)
[ ${#tops[@]} -eq 1 ] && [ -f "${tops[0]}Makefile" ] || die "expected one kernel tree directory in the tarball"
src=${tops[0]%/}
defconfig=ferrari_defconfig
[ -f "$src/arch/arm64/configs/$defconfig" ] || die "$defconfig not found"

kmake() { make -C "$src" O="$1" ARCH=arm64 CROSS_COMPILE="$CROSS_COMPILE" "${@:2}"; }

stock="$work/stock"
build="$work/build"
kmake "$stock" -s "$defconfig"
kmake "$build" -s "$defconfig"
"$src/scripts/config" --file "$build/.config" --module TUN --module WIREGUARD --set-str LOCALVERSION ""
kmake "$build" -s olddefconfig

new_symbols=$("${helper[@]}" config-diff "$stock/.config" "$build/.config" "$here/config-allowlist.txt") \
  || die "config diff guard failed"
[[ ",$new_symbols," == *,CONFIG_TUN,* && ",$new_symbols," == *,CONFIG_WIREGUARD,* ]] || die "TUN and WIREGUARD did not both become =m"
echo "new =m symbols: $new_symbols"

# The whole suffix after the kernel version goes into LOCALVERSION. CONFIG_LOCALVERSION was emptied above
# because the published defconfig value is not the one the device kernel was built with (see kmods.py).
# The stock tree gets the same, so the two builds differ only in the allowlisted symbols.
"$src/scripts/config" --file "$stock/.config" --set-str LOCALVERSION ""
kmake "$stock" -s syncconfig
kmake "$build" -s syncconfig
base_release=$(kmake "$build" -s LOCALVERSION= kernelrelease)
[[ "$fw_uname_r" == "$base_release"* ]] || die "kernel release $base_release is not a prefix of $fw_uname_r"
localversion=${fw_uname_r#"$base_release"}
for tree in "$stock" "$build"; do
  release=$(kmake "$tree" -s LOCALVERSION="$localversion" kernelrelease)
  [ "$release" = "$fw_uname_r" ] || die "kernel release $release in $tree, expected $fw_uname_r"
  kmake "$tree" LOCALVERSION="$localversion" -j"$(nproc)" modules
done

# Assembled next to the final directory and moved into place only when complete.
out="$out_root/$release.tmp"
rm -rf "$out"
mkdir -p "$out"
shipped=$("${helper[@]}" deps "$build" "$src" "$stock" "$new_symbols" "${CROSS_COMPILE}objcopy" \
  "$fw_vermagic" tun,wireguard "$out/deps.txt") || die "module checks failed"
while IFS= read -r ko; do
  install -m 0644 "$build/$ko" "$out/"
  # Same as INSTALL_MOD_STRIP=1: keeps .modinfo and the symbol CRCs, drops debug info.
  "${CROSS_COMPILE}strip" --strip-debug "$out/$(basename "$ko")"
done <<<"$shipped"
rm -rf "${out%.tmp}" && mv "$out" "${out%.tmp}" && out=${out%.tmp}

echo "modules for $release in $out:"
cat "$out/deps.txt"
