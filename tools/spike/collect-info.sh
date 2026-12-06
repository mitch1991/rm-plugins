#!/bin/sh
# Read-only device info collector for the WireGuard module spike (docs/vpn/SPIKE.md).
# Usage: ssh root@<device> 'sh -s' < tools/spike/collect-info.sh > spike-info.txt
# It only reads: it loads nothing, writes nothing and changes no settings. It prints the kernel release, the loaded
# modules, kernel state (taint, signature enforcement, module config), the stock module files and modinfo for the
# modules WireGuard depends on. It deliberately never reads
# addresses, MACs, hostnames, serial numbers, Wi-Fi or routing data, so the output is safe to paste into an issue.
set -u

# Modules WireGuard links against, or that the stock kernel may already provide (names as in `lsmod`).
deps="udp_tunnel ip6_udp_tunnel libchacha libchacha20poly1305 libcurve25519_generic libcurve25519 libpoly1305 \
chacha_neon poly1305_neon libblake2s curve25519_neon tun wireguard"

section() { printf '\n=== %s ===\n' "$1"; }

section "uname -r"
uname -r

section "kernel state"
echo "tainted: $(cat /proc/sys/kernel/tainted 2>&1)"
echo "modules_disabled: $(cat /proc/sys/kernel/modules_disabled 2>&1)"
echo "sig_enforce: $(cat /sys/module/module/parameters/sig_enforce 2>&1)"
if [ -r /proc/config.gz ]; then
  zcat /proc/config.gz | grep -E 'CONFIG_(MODVERSIONS|MODULE_SIG|MODULE_FORCE_LOAD|WIREGUARD|TUN)[= ]'
else
  echo "no /proc/config.gz"
fi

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
  section "module $m"
  # /sys/module/<name> exists for loaded and built-in modules; built-in ones have no initstate.
  if [ ! -d "/sys/module/$m" ]; then
    echo "state: not loaded"
  elif [ -r "/sys/module/$m/initstate" ]; then
    echo "state: $(cat "/sys/module/$m/initstate")"
  else
    echo "state: built in"
  fi
  [ -r "/sys/module/$m/srcversion" ] && echo "srcversion: $(cat "/sys/module/$m/srcversion")"
  echo "-- modinfo (stock, from /lib/modules)"
  modinfo "$m" 2>&1 || echo "no stock module file for $m"
  # The spike copies modules to /tmp/spike; show what was actually loaded from there too.
  if [ -f "/tmp/spike/$m.ko" ]; then
    echo "-- modinfo (/tmp/spike/$m.ko)"
    modinfo "/tmp/spike/$m.ko" 2>&1
  fi
done
