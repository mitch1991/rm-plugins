#!/bin/sh
# Read-only device info collector for the WireGuard module spike (docs/vpn/SPIKE.md).
# Usage: ssh root@<device> 'sh -s' < tools/spike/collect-info.sh > spike-info.txt
# It only reads: it loads nothing, writes nothing and changes no settings. It prints the kernel release, the loaded
# modules, the stock module files and modinfo for the modules WireGuard depends on. It deliberately never reads
# addresses, MACs, hostnames, serial numbers, Wi-Fi or routing data, so the output is safe to paste into an issue.
set -u

# Modules WireGuard links against, or that the stock kernel may already provide (names as in `lsmod`).
deps="udp_tunnel ip6_udp_tunnel libchacha libchacha20poly1305 libcurve25519_generic libcurve25519 libpoly1305 \
chacha_neon poly1305_neon libblake2s curve25519_neon tun wireguard"

section() { printf '\n=== %s ===\n' "$1"; }

section "uname -r"
uname -r

section "lsmod"
lsmod

release=$(uname -r)
section "stock module files (/lib/modules/$release)"
if [ -d "/lib/modules/$release" ]; then
  (cd "/lib/modules/$release" && find . -type f \( -name '*.ko' -o -name '*.ko.*' \) | sort)
else
  echo "missing: /lib/modules/$release"
fi

for m in $deps; do
  section "modinfo $m"
  # A module that is built in or absent is a finding, not an error: report it and keep going.
  modinfo "$m" 2>&1 || echo "modinfo failed for $m (built in or not installed)"
done
