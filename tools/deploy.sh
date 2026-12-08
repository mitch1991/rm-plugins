#!/bin/sh
# Installs or updates the VPN plugin on a tablet over USB SSH, from a release zip.
# Usage: tools/deploy.sh <rm-vpn-...-fwX.zip> [host]      host defaults to root@10.11.99.1
# Holds no secrets: authentication is whatever your ssh setup already uses. The checksum and software-version checks
# run before anything is written. Re-running it updates in place; keys and profile
# (/home/root/.local/share/rm-plugins/vpn) are never touched. The systemd unit is (re)installed by `rm-vpn repair`.
set -eu

[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: deploy.sh <release.zip> [host]" >&2; exit 2; }
zip=$1 host=${2:-root@10.11.99.1}
[ -f "$zip" ] || { echo "no such file: $zip" >&2; exit 1; }
# A host starting with '-' would be read by ssh as an option.
case "$host" in -*|'') echo "bad host: $host" >&2; exit 2 ;; esac

# Verify against the release's SHA256SUMS when it lies next to the zip.
dir=$(dirname "$zip")
if [ -f "$dir/SHA256SUMS" ]; then
  (cd "$dir" && grep -F " $(basename "$zip")" SHA256SUMS | sha256sum -c -) \
    || { echo "checksum of $zip does not match SHA256SUMS" >&2; exit 1; }
else
  echo "warning: no SHA256SUMS next to the zip, its integrity is not checked" >&2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -q "$zip" -d "$work"
(cd "$work" && sha256sum -c --quiet SHA256SUMS) || { echo "zip content does not match its SHA256SUMS" >&2; exit 1; }
fw=$(cat "$work/FIRMWARE")

# The modules and UI patches are built for one software version: refuse a mismatch before writing anything.
device_fw=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" \
  "sed -n 's/^IMG_VERSION=\"\{0,1\}\([^\"]*\)\"\{0,1\}\$/\1/p' /etc/os-release" | head -n 1)
[ "$device_fw" = "$fw" ] || { echo "tablet runs '${device_fw:-unknown}', this release is for '$fw'" >&2; exit 1; }

# tar over ssh: no sftp server is needed on the tablet. Existing files are replaced.
tar -C "$work" -cf - plugin xovi | ssh -o BatchMode=yes "$host" '
  set -e
  tmp=$(mktemp -d)
  trap "rm -rf \"$tmp\"" EXIT
  tar -C "$tmp" -xf -
  mkdir -p /home/root/rm-plugins/vpn /home/root/xovi
  cp -R "$tmp/plugin/." /home/root/rm-plugins/vpn/
  cp -R "$tmp/xovi/." /home/root/xovi/
  /home/root/rm-plugins/vpn/bin/rm-vpn repair'

echo "installed for $fw. Restart xovi (xovi/start) so the UI extension and patches load."
