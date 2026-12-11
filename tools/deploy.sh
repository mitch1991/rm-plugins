#!/bin/sh
# Installs or updates a plugin (VPN or split view) on a tablet over USB SSH, from a release zip. The zip decides
# which one: rm-vpn-<tag>-fw<version>.zip (VPN) or rm-split-<tag>.zip (split view).
# Usage: tools/deploy.sh [--no-verify] [--backup-done] <release.zip> [host]      host defaults to root@10.11.99.1
# --backup-done (split view only) answers install.sh's backup question with yes. Without it install.sh asks on the
# terminal at the first install, and prints the scp command for the backup (which must go to the PC, not the tablet).
# Holds no secrets: authentication is whatever your ssh setup already uses. The zip must be checked against the
# release's SHA256SUMS (download it into the same directory); --no-verify skips that, for a zip you built yourself.
# The software-version check runs before anything is written. Re-running it updates in place; keys and profile
# (/home/root/.local/share/rm-plugins/vpn) are never touched. The systemd unit is (re)installed by `rm-vpn repair`.
set -eu

verify=1 backup_done=0
while [ $# -gt 0 ]; do
  case "$1" in
    --no-verify) verify=0; shift ;;
    --backup-done) backup_done=1; shift ;;
    *) break ;;
  esac
done
[ $# -ge 1 ] && [ $# -le 2 ] || { echo "usage: deploy.sh [--no-verify] [--backup-done] <release.zip> [host]" >&2; exit 2; }
zip=$1 host=${2:-root@10.11.99.1}
[ -f "$zip" ] || { echo "no such file: $zip" >&2; exit 1; }
# A host starting with '-' would be read by ssh as an option.
case "$host" in -*|'') echo "bad host: $host" >&2; exit 2 ;; esac

dir=$(dirname "$zip")
name=$(basename "$zip")
if [ "$verify" = 1 ]; then
  [ -f "$dir/SHA256SUMS" ] || { echo "no SHA256SUMS next to $name: download it from the release, or pass --no-verify" >&2; exit 1; }
  # Whole-name match: a substring such as another zip's name must not select the wrong line.
  line=$(awk -v f="$name" '$2 == f || $2 == "*" f' "$dir/SHA256SUMS")
  [ -n "$line" ] || { echo "$name is not listed in $dir/SHA256SUMS" >&2; exit 1; }
  (cd "$dir" && printf '%s\n' "$line" | sha256sum -c --quiet -) \
    || { echo "checksum of $name does not match SHA256SUMS" >&2; exit 1; }
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unzip -q "$zip" -d "$work"
if [ -d "$work/rm-split" ]; then
  # Split view: the zip holds a patch folder per software version and install.sh matches it exactly, so the check
  # here only saves a pointless copy. install.sh does the real work (firmware check, backup question, manifest).
  out=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "cat /etc/os-release") \
    || { echo "cannot reach $host over ssh (cable, host key, key login?)" >&2; exit 1; }
  device_fw=$(printf '%s\n' "$out" | sed -n 's/^IMG_VERSION="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' | head -n 1)
  [ -n "$device_fw" ] && [ -d "$work/rm-split/qmd/$device_fw" ] \
    || { echo "tablet runs '${device_fw:-unknown}', which this split view release has no patches for" >&2; exit 1; }
  tar -C "$work" -cf - rm-split | ssh -o BatchMode=yes "$host" '
    set -e
    stage=/home/root/rm-plugins/.deploy-stage
    rm -rf "$stage"
    mkdir -p "$stage"
    trap "rm -rf $stage" EXIT
    tar -C "$stage" -xf -
    rm -rf /home/root/rm-plugins/split-src
    mv "$stage/rm-split" /home/root/rm-plugins/split-src'
  flag=""
  [ "$backup_done" = 1 ] && flag=" --yes"
  # -t: install.sh may ask for the backup confirmation. It restarts xochitl with the patches (xovi/start).
  ssh -t "$host" "cd /home/root/rm-plugins/split-src && sh install.sh$flag"
  echo "split view installed for $device_fw. Remove it with: sh /home/root/rm-plugins/split-src/uninstall.sh"
  exit 0
fi
[ -f "$work/FIRMWARE" ] || { echo "$name is neither a VPN nor a split view release zip" >&2; exit 1; }
# Only a consistency check (a damaged or partly copied zip); the outer SHA256SUMS is what proves where it came from.
(cd "$work" && sha256sum -c --quiet SHA256SUMS) || { echo "zip content does not match its SHA256SUMS" >&2; exit 1; }
fw=$(cat "$work/FIRMWARE")

# The modules and UI patches are built for one software version: refuse a mismatch before writing anything.
out=$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "cat /etc/os-release") \
  || { echo "cannot reach $host over ssh (cable, host key, key login?)" >&2; exit 1; }
device_fw=$(printf '%s\n' "$out" | sed -n 's/^IMG_VERSION="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' | head -n 1)
[ "$device_fw" = "$fw" ] || { echo "tablet runs '${device_fw:-unknown}', this release is for '$fw'" >&2; exit 1; }

# tar over ssh: no sftp server is needed on the tablet. Everything is staged on the same filesystem first. Each file
# is then renamed into place: a running rm-vpnd (ETXTBSY) and the rm-vpn.so mapped by xochitl keep their old inode,
# where copying over them would fail or crash xochitl. The daemon is stopped first (its teardown restores routes and
# DNS) and `rm-vpn repair` starts the new one.
tar -C "$work" -cf - plugin xovi | ssh -o BatchMode=yes "$host" '
  set -e
  stage=/home/root/rm-plugins/.deploy-stage
  rm -rf "$stage"
  mkdir -p "$stage"
  trap "rm -rf $stage" EXIT
  tar -C "$stage" -xf -
  swap() {
    (cd "$1" && find . -type f) | while read -r f; do
      mkdir -p "$2/$(dirname "$f")"
      mv -f "$1/$f" "$2/$f"
    done
  }
  systemctl stop rm-vpnd.service 2>/dev/null || true
  swap "$stage/plugin" /home/root/rm-plugins/vpn
  swap "$stage/xovi" /home/root/xovi
  /home/root/rm-plugins/vpn/bin/rm-vpn repair'

echo "installed for $fw. Restart xovi (xovi/start) so the UI extension and patches load."
